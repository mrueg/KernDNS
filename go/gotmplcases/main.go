// gotmplcases runs templates through Go's text/template the way CoreDNS's
// template plugin does (same FuncMap, same templateData, the request as a
// *dns.Msg unpacked from the wire) and writes the results as JSON, for the
// Rust port's tests (crates/plugins/src/template/testdata/gotmpl.json):
//
//	cd go/gotmplcases && go run . ../../crates/plugins/src/template/testdata/gotmpl.json
//
// The output holds the requests in wire format, so the Rust side decodes
// exactly the message Go saw.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	gotmpl "text/template"

	"github.com/miekg/dns"
)

// templateData is CoreDNS's (plugin/template/template.go), with metadata
// values instead of metadata.Func (Meta returns the same strings).
type templateData struct {
	Zone     string
	Name     string
	Regex    string
	Match    []string
	Group    map[string]string
	Class    string
	Type     string
	Message  *dns.Msg
	Question *dns.Question
	Remote   string
	Var      map[string]any
	md       map[string]string
}

func (data *templateData) Meta(metaName string) string {
	if data.md == nil {
		return ""
	}
	if v, ok := data.md[metaName]; ok {
		return v
	}
	return ""
}

func newTemplate(name, text string) (*gotmpl.Template, error) {
	funcMap := gotmpl.FuncMap{
		"parseInt": strconv.ParseUint,
	}
	return gotmpl.New(name).Funcs(funcMap).Parse(text)
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

// request returns the query in wire format and as CoreDNS sees it.
func request(full bool) ([]byte, *dns.Msg) {
	m := new(dns.Msg)
	m.Id = 4242
	m.RecursionDesired = true
	m.Question = []dns.Question{{Name: "Ip-10-95-12-8.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	if full {
		m.Answer = []dns.RR{rr("a.example. 60 IN A 192.0.2.1"), rr("a.example. 60 IN AAAA 2001:db8::1")}
		m.Ns = []dns.RR{
			rr("example. 300 IN SOA ns.example. hostmaster.example. 1 7200 3600 1209600 300"),
			rr("example. 300 IN NS ns.example."),
		}
		m.Extra = []dns.RR{
			rr(`t.example. 60 IN TXT "a b" "c\"d" "\195\169"`),
			rr("m.example. 60 IN MX 10 mail.example."),
			rr("_s._tcp.example. 60 IN SRV 1 2 53 srv.example."),
			rr("c.example. 60 IN CNAME a.example."),
			rr("p.example. 60 IN PTR a.example."),
			rr("d.example. 60 IN DNAME a.example."),
		}
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(4096)
		o.SetDo()
		o.Option = append(o.Option,
			&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6b65726e"},
			&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0").To4()},
			&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		)
		m.Extra = append(m.Extra, o)
	}
	wire, err := m.Pack()
	if err != nil {
		panic(err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(wire); err != nil {
		panic(err)
	}
	return wire, r
}

func data(full bool) *templateData {
	_, msg := request(full)
	q := msg.Question[0]
	matches := []string{"ip-10-95-12-8.example.", "", "95", "12", "8"}
	group := map[string]string{"b": "95", "c": "12", "d": "8"}
	for i, m := range matches {
		group[strconv.Itoa(i)] = m
	}
	d := &templateData{
		Zone:     "example.",
		Name:     "ip-10-95-12-8.example.",
		Regex:    "(^|[.])ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$",
		Match:    matches,
		Group:    group,
		Class:    "IN",
		Type:     "A",
		Message:  msg,
		Question: &q,
		Remote:   "10.240.0.1",
	}
	if full {
		d.Var = map[string]any{"ttl": 60, "f": 3.5, "b": true, "l": []any{"x", "y"}, "n": nil, "s": "str"}
		d.md = map[string]string{"foo": "myfoo", "bar": "mybar"}
	}
	return d
}

type result struct {
	Text  string  `json:"t"`
	Plain bool    `json:"plain,omitempty"`
	Tree  *string `json:"tree,omitempty"`
	Out   *string `json:"out,omitempty"`
	Err   *string `json:"err,omitempty"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: gotmplcases OUTPUT.json")
		os.Exit(2)
	}
	full, plain := data(true), data(false)
	var results []result
	run := func(text string, isPlain bool) {
		r := result{Text: text, Plain: isPlain}
		t, err := newTemplate("answer", text)
		if err == nil {
			// the "template" label of CoreDNS's failure metrics
			tree := t.Tree.Root.String()
			r.Tree = &tree
			var buf bytes.Buffer
			d := full
			if isPlain {
				d = plain
			}
			err = t.Execute(&buf, d)
			if err == nil {
				s := buf.String()
				r.Out = &s
			}
		}
		if err != nil {
			// CoreDNS's type is template.templateData
			s := strings.ReplaceAll(err.Error(), "main.templateData", "template.templateData")
			r.Err = &s
		}
		results = append(results, r)
	}
	for _, c := range cases {
		run(c, false)
	}
	for _, c := range plainCases {
		run(c, true)
	}
	fullWire, _ := request(true)
	plainWire, _ := request(false)
	out := map[string]any{
		"full":  hex.EncodeToString(fullWire),
		"plain": hex.EncodeToString(plainWire),
		"cases": results,
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], append(b, '\n'), 0o644); err != nil {
		panic(err)
	}
}

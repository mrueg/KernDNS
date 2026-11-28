// Package golookup is a test plugin for the bridge's upstream lookups and
// metadata (crates/server/tests/bridge.rs). It goes first in
// dnsserver.Directives.
//
//	golookup ZONE TARGET
//
// answers a query for NAME.ZONE with a CNAME to NAME.TARGET and resolves
// that through the server (upstream.Lookup), as etcd does for a CNAME
// target outside its zones. Queries outside every ZONE go to the next
// plugin. It sets the metadata golookup/qname (the query name) before
// either, and as a metadata.Provider golookup/client (the client's IP).
// After calling next it adds a TXT record to the response's additional
// section with the value of log/type, which `log` (later in the chain)
// sets.
package golookup

import (
	"context"
	"strings"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/pkg/upstream"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

func init() {
	dnsserver.Directives = append([]string{"golookup"}, dnsserver.Directives...)
	plugin.Register("golookup", setup)
}

type rule struct{ zone, target string }

func setup(c *caddy.Controller) error {
	g := &golookup{up: upstream.New()}
	for c.Next() {
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.ArgErr()
		}
		g.rules = append(g.rules, rule{dns.Fqdn(args[0]), dns.Fqdn(args[1])})
	}
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		g.next = next
		return g
	})
	return nil
}

type golookup struct {
	next  plugin.Handler
	rules []rule
	up    *upstream.Upstream
}

func (g *golookup) Name() string { return "golookup" }

// Metadata implements metadata.Provider.
func (g *golookup) Metadata(ctx context.Context, state request.Request) context.Context {
	ip := state.IP()
	metadata.SetValueFunc(ctx, "golookup/client", func() string { return ip })
	return ctx
}

func (g *golookup) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	qname := state.Name()
	metadata.SetValueFunc(ctx, "golookup/qname", func() string { return qname })
	for _, ru := range g.rules {
		if !dns.IsSubDomain(ru.zone, qname) {
			continue
		}
		target := strings.TrimSuffix(qname, ru.zone) + ru.target
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{&dns.CNAME{
			Hdr:    dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: target,
		}}
		if up, err := g.up.Lookup(ctx, state, target, state.QType()); err == nil && up != nil {
			m.Answer = append(m.Answer, up.Answer...)
		}
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}
	return plugin.NextOrFailure(g.Name(), g.next, ctx, &metaWriter{ResponseWriter: w, ctx: ctx}, r)
}

// metaWriter adds log/type, as the context has it when the response is
// written, to the response.
type metaWriter struct {
	dns.ResponseWriter
	ctx context.Context
}

func (w *metaWriter) WriteMsg(m *dns.Msg) error {
	if f := metadata.ValueFunc(w.ctx, "log/type"); f != nil {
		m.Extra = append(m.Extra, &dns.TXT{
			Hdr: dns.RR_Header{Name: "log-type.golookup.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: []string{f()},
		})
	}
	return w.ResponseWriter.WriteMsg(m)
}

// exprcases runs expressions through expr-lang the way CoreDNS's view and
// template plugins do (expression.DefaultEnv, template's group() and its
// typed `var` declarations, expr.DisableBuiltin("type")) and writes what
// each one compiles to, evaluates to and prints as, for the Rust port's
// tests (crates/plugins/src/expr/testdata/exprcases.json):
//
//	cd go/exprcases && TZ=UTC GOTOOLCHAIN=go1.26.11 go run . ../../crates/plugins/src/expr/testdata/exprcases.json
//
// With the Go version CoreDNS's go.mod asks for (encoding/json changed in
// later ones), and TZ=UTC: time.Local is then a zone named UTC, which the
// Rust side pins too.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/pkg/expression"
	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/request"
	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/builtin"
	"github.com/expr-lang/expr/vm"
	"github.com/miekg/dns"
)

// The template's match regex and the request name it runs on.
const (
	qname   = "ip-10-0-0-1.example.org."
	matchRe = `^(?P<host>[a-z0-9-]+)\.(?P<zone>.*)$`
)

type result struct {
	Expr     string      `json:"expr"`
	Vars     [][2]string `json:"vars,omitempty"`
	Template bool        `json:"template,omitempty"`
	// Nondet: only compiling and the type are compared (now(), map order).
	Nondet     bool   `json:"nondet,omitempty"`
	CompileErr string `json:"compile_err,omitempty"`
	Type       string `json:"type,omitempty"`
	RunErr     string `json:"run_err,omitempty"`
	Value      any    `json:"value,omitempty"`
	Str        string `json:"str,omitempty"`
	// IsNil distinguishes a nil result from a missing one.
	IsNil bool `json:"is_nil,omitempty"`
}

func main() {
	if os.Getenv("TZ") != "UTC" {
		fmt.Fprintln(os.Stderr, "run with TZ=UTC")
		os.Exit(2)
	}
	m := new(dns.Msg)
	m.SetQuestion(qname, dns.TypeA)
	m.Id = 4242
	m.SetEdns0(1232, true)
	wire, err := m.Pack()
	if err != nil {
		panic(err)
	}
	w := &test.ResponseWriter{}
	ctx := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctx, "view/name", func() string { return "v1" })
	metadata.SetValueFunc(ctx, "test/label", func() string { return "10.0.0.1" })

	re := regexp.MustCompile(matchRe)
	group := map[string]string{}
	matches := re.FindStringSubmatch(qname)
	for i, s := range matches {
		group[strconv.Itoa(i)] = s
	}
	for i, n := range re.SubexpNames() {
		if n != "" {
			group[n] = matches[i]
		}
	}

	var out []result
	for _, c := range cases {
		state := request.Request{W: w, Req: m}
		out = append(out, run(ctx, &state, group, c))
	}
	doc := map[string]any{
		"request": hex.EncodeToString(wire),
		"remote":  w.RemoteAddr().String(),
		"local":   w.LocalAddr().String(),
		"regex":   matchRe,
		"cases":   out,
	}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], append(b, '\n'), 0o644); err != nil {
		panic(err)
	}
}

// exprEnv is plugin/template's.
func exprEnv(ctx context.Context, state *request.Request, group map[string]string) map[string]any {
	env := expression.DefaultEnv(ctx, state)
	env["group"] = func(name any) string {
		switch n := name.(type) {
		case int:
			return group[strconv.Itoa(n)]
		case string:
			return group[n]
		}
		return ""
	}
	return env
}

func run(ctx context.Context, state *request.Request, group map[string]string, c tcase) (r result) {
	r = result{Expr: c.expr, Vars: c.vars, Template: c.template, Nondet: c.nondet}
	defer func() {
		if p := recover(); p != nil {
			r.RunErr = fmt.Sprintf("panic: %v", p)
		}
	}()
	var compileEnv map[string]any
	if c.template {
		compileEnv = exprEnv(context.Background(), nil, nil)
	} else {
		compileEnv = expression.DefaultEnv(context.Background(), nil)
	}
	// template's `var` declarations (plugin/template/setup.go)
	type variable struct {
		name string
		prog *vm.Program
	}
	var vars []variable
	for _, v := range c.vars {
		_, isEnv := compileEnv[v[0]]
		_, isBuiltin := builtin.Index[v[0]]
		if isEnv || isBuiltin {
			r.CompileErr = fmt.Sprintf("variable name %q is reserved", v[0])
			return
		}
		prog, err := expr.Compile(v[1], expr.Env(compileEnv), expr.DisableBuiltin("type"))
		if err != nil {
			r.CompileErr = "var " + v[0] + ": " + err.Error()
			return
		}
		if rt := prog.Node().Type(); rt == nil || rt.Kind() == reflect.Interface {
			compileEnv[v[0]] = new(any)
		} else {
			compileEnv[v[0]] = reflect.Zero(rt).Interface()
		}
		vars = append(vars, variable{v[0], prog})
	}
	prog, err := expr.Compile(c.expr, expr.Env(compileEnv), expr.DisableBuiltin("type"))
	if err != nil {
		r.CompileErr = err.Error()
		return
	}
	if t := prog.Node().Type(); t != nil {
		r.Type = t.String()
	} else {
		r.Type = "<nil>"
	}
	var env map[string]any
	if c.template {
		env = exprEnv(ctx, state, group)
	} else {
		env = expression.DefaultEnv(ctx, state)
	}
	for _, v := range vars {
		res, err := expr.Run(v.prog, env)
		if err != nil {
			r.RunErr = "var " + v.name + ": " + err.Error()
			return
		}
		env[v.name] = res
	}
	res, err := expr.Run(prog, env)
	if err != nil {
		r.RunErr = err.Error()
		return
	}
	if c.nondet {
		return
	}
	r.Value = canon(res)
	r.IsNil = res == nil
	r.Str = fmt.Sprintf("%v", res)
	return
}

// canon is a value in a form both sides can produce: tagged with the
// kind of value, numbers as text.
func canon(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case bool:
		return map[string]any{"bool": x}
	case string:
		return map[string]any{"str": x}
	case float64:
		return map[string]any{"float": strconv.FormatFloat(x, 'g', -1, 64)}
	case []byte:
		return map[string]any{"bytes": base64.StdEncoding.EncodeToString(x)}
	case time.Time:
		return map[string]any{"time": x.Format(time.RFC3339Nano), "loc": x.Location().String()}
	case time.Duration:
		return map[string]any{"dur": strconv.FormatInt(int64(x), 10)}
	case time.Month:
		return map[string]any{"month": strconv.Itoa(int(x))}
	case time.Weekday:
		return map[string]any{"weekday": strconv.Itoa(int(x))}
	case *time.Location:
		return map[string]any{"location": x.String()}
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return map[string]any{"int": strconv.FormatInt(rv.Int(), 10)}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"int": strconv.FormatUint(rv.Uint(), 10)}
	case reflect.Slice, reflect.Array:
		l := []any{}
		for i := 0; i < rv.Len(); i++ {
			l = append(l, canon(rv.Index(i).Interface()))
		}
		return map[string]any{"list": l}
	case reflect.Map:
		type kv struct {
			k   string
			val []any
		}
		var kvs []kv
		for _, k := range rv.MapKeys() {
			kvs = append(kvs, kv{fmt.Sprint(k.Interface()), []any{canon(k.Interface()), canon(rv.MapIndex(k).Interface())}})
		}
		sort.Slice(kvs, func(i, j int) bool { return kvs[i].k < kvs[j].k })
		entries := []any{}
		for _, e := range kvs {
			entries = append(entries, e.val)
		}
		return map[string]any{"map": entries, "type": rv.Type().String()}
	}
	return map[string]any{"other": fmt.Sprintf("%T %v", v, v), "kind": strings.ToLower(rv.Kind().String())}
}

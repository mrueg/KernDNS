// Package main is the KernDNS Go bridge: a c-shared library that runs
// CoreDNS plugins (compiled in through plugins_gen.go) inside a KernDNS
// plugin chain. The C interface is described in docs/PLAN.md ("Go bridge").
//
// Each directive is set up with a throwaway caddy controller, the way
// CoreDNS's own tests do. Its handler is wrapped around rustNext, which
// hands the request back to the Rust chain and parks the goroutine until
// Rust answers, so no OS thread is ever blocked inside a callback.
package main

/*
#include <stdlib.h>
#include "callbacks.h"
*/
import "C"

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/ready"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

func main() {}

// instance is one set-up directive.
type instance struct {
	name    string
	handler plugin.Handler
	caddy   *caddy.Instance
}

var (
	handles   sync.Map // int64 -> *instance
	nextID    atomic.Int64
	waits     sync.Map // uint64 -> chan nextResult
	nextToken atomic.Uint64
)

// tokenKey holds the request's *call in the context.
type tokenKey struct{}

// call is one request served for the host.
type call struct {
	token uint64
	// ctx holds the request's metadata (nil without the host's metadata
	// plugin, so SetValueFunc is a no-op as in CoreDNS).
	ctx context.Context
	mu  sync.Mutex
	// sent is the metadata the host has: what it passed in and what
	// flushMeta sent back since.
	sent map[string]string
}

type nextResult struct {
	rcode int
	msgs  [][]byte
	err   string
	meta  map[string]string
}

func cstr(s string) *C.char { return C.CString(s) }

func bytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

//export kb_version
func kb_version() C.int { return 2 }

//export kb_init
func kb_init(w C.kb_write_fn, n C.kb_next_fn, d C.kb_done_fn) {
	C.kb_set_callbacks(w, n, d)
}

// kb_init2 registers the callbacks added after interface version 2: a Go
// plugin's upstream lookups, which resolve through the host's server, and
// the metadata Go plugins set. Optional: with an older host, lookups find
// no server (as before) and metadata stays on the Go side.
//
//export kb_init2
func kb_init2(l C.kb_lookup_fn, m C.kb_meta_fn) {
	C.kb_set_callbacks2(l, m)
	hasLookup.Store(l != nil)
	hasMeta.Store(m != nil)
}

// Whether the host registered the lookup and metadata callbacks (kb_init2).
var hasLookup, hasMeta atomic.Bool

// kb_log_format switches the bridge's CoreDNS logging to format ("text"
// or "json", from KernDNS's -log-format), so Go plugins log like the
// Rust ones. It returns NULL or an error. Optional: older KernDNS builds
// don't call it.
//
//export kb_log_format
func kb_log_format(format *C.char) *C.char {
	if err := clog.Configure(C.GoString(format), os.Stdout); err != nil {
		return cstr(err.Error())
	}
	return nil
}

//export kb_free
func kb_free(p *C.char) { C.free(unsafe.Pointer(p)) }

// kb_list_plugins returns the directives compiled into the bridge (JSON).
//
//export kb_list_plugins
func kb_list_plugins() *C.char {
	out := []string{}
	for _, n := range caddy.ListPlugins()["others"] {
		// server type plugins are listed as "dns.etcd"
		if name, ok := strings.CutPrefix(n, "dns."); ok {
			out = append(out, name)
		}
	}
	b, _ := json.Marshal(out)
	return cstr(string(b))
}

// kb_directives returns the bridge's directive order, dnsserver.Directives
// (JSON), which out-of-tree plugins extend with their own directives.
//
//export kb_directives
func kb_directives() *C.char {
	b, _ := json.Marshal(dnsserver.Directives)
	return cstr(string(b))
}

// caddyInstance digs the instance out of a test controller; caddy keeps
// it unexported, but its hooks (OnStartup, ...) are what we need to run.
func caddyInstance(c *caddy.Controller) *caddy.Instance {
	f := reflect.ValueOf(c).Elem().FieldByName("instance")
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(*caddy.Instance)
}

// kb_setup runs the setup of directive name on input (the directive's
// Corefile text), for a server block with the given keys (JSON array).
// It returns a handle, or 0 and sets *errOut.
//
//export kb_setup
func kb_setup(name, input, keysJSON, root *C.char, errOut **C.char) C.longlong {
	h, err := setup(C.GoString(name), C.GoString(input), C.GoString(keysJSON), C.GoString(root))
	if err != nil {
		*errOut = cstr(err.Error())
		return 0
	}
	return C.longlong(h)
}

func setup(name, input, keysJSON, root string) (h int64, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("plugin/%s: setup panicked: %v", name, r)
		}
	}()
	var keys []string
	if err := json.Unmarshal([]byte(keysJSON), &keys); err != nil {
		return 0, err
	}
	action, err := caddy.DirectiveAction("dns", name)
	if err != nil {
		return 0, err
	}
	c := caddy.NewTestController("dns", input)
	c.ServerBlockKeys = keys
	cfg := dnsserver.GetConfig(c)
	cfg.Root = root
	if len(keys) > 0 {
		cfg.Zone = keys[0]
	}
	if err := action(c); err != nil {
		return 0, err
	}
	var handler plugin.Handler = rustNext{}
	for i := len(cfg.Plugin) - 1; i >= 0; i-- {
		handler = cfg.Plugin[i](handler)
	}
	id := nextID.Add(1)
	handles.Store(id, &instance{name: name, handler: handler, caddy: caddyInstance(c)})
	return id, nil
}

func get(h C.longlong) *instance {
	v, ok := handles.Load(int64(h))
	if !ok {
		return nil
	}
	return v.(*instance)
}

func runHooks(hooks []func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("hook panicked: %v", r)
		}
	}()
	for _, f := range hooks {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}

//export kb_startup
func kb_startup(h C.longlong, errOut **C.char) C.int {
	in := get(h)
	if in == nil {
		*errOut = cstr("unknown handle")
		return 1
	}
	if err := runHooks(append(append([]func() error{}, in.caddy.OnFirstStartup...), in.caddy.OnStartup...)); err != nil {
		*errOut = cstr(err.Error())
		return 1
	}
	return 0
}

//export kb_shutdown
func kb_shutdown(h C.longlong) C.int {
	in := get(h)
	if in == nil {
		return 1
	}
	err := runHooks(append(append([]func() error{}, in.caddy.OnShutdown...), in.caddy.OnFinalShutdown...))
	handles.Delete(int64(h))
	if err != nil {
		return 1
	}
	return 0
}

// kb_ready: 1 if the plugin is ready (or doesn't report readiness).
//
//export kb_ready
func kb_ready(h C.longlong) C.int {
	in := get(h)
	if in == nil {
		return 0
	}
	if r, ok := in.handler.(ready.Readiness); ok && !r.Ready() {
		return 0
	}
	return 1
}

// kb_provides_metadata: 1 if the plugin is a metadata.Provider, whose
// values the host's metadata plugin collects before the chain runs
// (kb_metadata). Optional, like kb_metadata.
//
//export kb_provides_metadata
func kb_provides_metadata(h C.longlong) C.int {
	in := get(h)
	if in == nil {
		return 0
	}
	if _, ok := in.handler.(metadata.Provider); ok {
		return 1
	}
	return 0
}

// kb_metadata runs the plugin's metadata.Provider for a request on the
// calling thread and returns the values it set (a JSON object of
// strings), or NULL.
//
//export kb_metadata
func kb_metadata(h C.longlong, msg *C.uint8_t, n C.size_t, remote, local, proto, server *C.char) (out *C.char) {
	in := get(h)
	if in == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			clog.Errorf("plugin/%s: metadata panicked: %v", in.name, r)
			out = nil
		}
	}()
	p, ok := in.handler.(metadata.Provider)
	if !ok {
		return nil
	}
	m := new(dns.Msg)
	if err := m.Unpack(C.GoBytes(unsafe.Pointer(msg), C.int(n))); err != nil {
		return nil
	}
	ps := C.GoString(proto)
	ctx := context.WithValue(context.Background(), dnsserver.Key{}, lookupServer(C.GoString(server)))
	ctx = metadata.ContextWithMetadata(ctx)
	w := &bridgeWriter{call: &call{}, remote: addr(C.GoString(remote), ps), local: addr(C.GoString(local), ps)}
	ctx = p.Metadata(ctx, request.Request{W: w, Req: m})
	vals := map[string]string{}
	for k, f := range metadata.ValueFuncs(ctx) {
		if f != nil {
			vals[k] = f()
		}
	}
	b, _ := json.Marshal(vals)
	return cstr(string(b))
}

// kb_gather_metrics encodes the Go registry for a scrape with the given
// Accept header (text or delimited protobuf, so the host can append it to
// its own output), without the go_ and process_ families the host already
// exports. It returns malloc'd bytes and sets *n and *contentType.
//
//export kb_gather_metrics
func kb_gather_metrics(accept *C.char, n *C.size_t, contentType **C.char) *C.uint8_t {
	g := prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
		mfs, err := prometheus.DefaultGatherer.Gather()
		out := mfs[:0]
		for _, mf := range mfs {
			name := mf.GetName()
			if strings.HasPrefix(name, "go_") || strings.HasPrefix(name, "process_") {
				continue
			}
			out = append(out, mf)
		}
		return out, err
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.Header.Set("Accept", C.GoString(accept))
	promhttp.HandlerFor(g, promhttp.HandlerOpts{DisableCompression: true}).ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	*n = C.size_t(len(body))
	*contentType = cstr(rec.Header().Get("Content-Type"))
	return (*C.uint8_t)(C.CBytes(body))
}

func addr(s, proto string) net.Addr {
	host, port, _ := net.SplitHostPort(s)
	ip := net.ParseIP(host)
	p, _ := strconv.Atoi(port)
	if proto == "udp" {
		return &net.UDPAddr{IP: ip, Port: p}
	}
	return &net.TCPAddr{IP: ip, Port: p}
}

// kb_serve serves one request on handle h in a new goroutine; the result
// arrives through the write/next/done callbacks tagged with token.
//
//export kb_serve
func kb_serve(h C.longlong, token C.uint64_t, msg *C.uint8_t, n C.size_t, remote, local, proto, server, metaJSON *C.char) {
	in := get(h)
	buf := C.GoBytes(unsafe.Pointer(msg), C.int(n))
	t := uint64(token)
	rs, ls, ps, srv, mj := C.GoString(remote), C.GoString(local), C.GoString(proto), C.GoString(server), C.GoString(metaJSON)
	go serve(in, t, buf, rs, ls, ps, srv, mj)
}

// kb_serve_sync serves the request on the calling thread and returns
// when the handler has. The callbacks run on this thread too, so the host
// must answer a call to next before its callback returns.
//
//export kb_serve_sync
func kb_serve_sync(h C.longlong, token C.uint64_t, msg *C.uint8_t, n C.size_t, remote, local, proto, server, metaJSON *C.char) {
	in := get(h)
	buf := C.GoBytes(unsafe.Pointer(msg), C.int(n))
	serve(in, uint64(token), buf, C.GoString(remote), C.GoString(local), C.GoString(proto), C.GoString(server), C.GoString(metaJSON))
}

func done(c *call, rcode int, err error) {
	c.flushMeta()
	doneToken(c.token, rcode, err)
}

func doneToken(token uint64, rcode int, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	c := cstr(msg)
	C.kb_call_done(C.uint64_t(token), C.int(rcode), c)
	C.free(unsafe.Pointer(c))
}

// serve runs one request. metaJSON is the host's metadata, or "" when
// the host's server block doesn't run the metadata plugin.
func serve(in *instance, token uint64, buf []byte, remote, local, proto, server, metaJSON string) {
	c := &call{token: token}
	defer func() {
		if r := recover(); r != nil {
			doneToken(token, dns.RcodeServerFailure, fmt.Errorf("panic in Go plugin: %v", r))
		}
	}()
	if in == nil {
		doneToken(token, dns.RcodeServerFailure, errors.New("unknown bridge handle"))
		return
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf); err != nil {
		doneToken(token, dns.RcodeFormatError, err)
		return
	}
	ctx := context.WithValue(context.Background(), tokenKey{}, c)
	ctx = context.WithValue(ctx, dnsserver.Key{}, lookupServer(server))
	if metaJSON != "" {
		ctx = metadata.ContextWithMetadata(ctx)
		c.ctx = ctx
		if metaJSON != "{}" {
			_ = json.Unmarshal([]byte(metaJSON), &c.sent)
		}
		for k, v := range c.sent {
			metadata.SetValueFunc(ctx, k, func() string { return v })
		}
	}
	w := &bridgeWriter{call: c, remote: addr(remote, proto), local: addr(local, proto)}
	rcode, err := in.handler.ServeDNS(ctx, w, m)
	done(c, rcode, err)
}

// flushMeta sends the host the metadata Go plugins set or changed since
// it last heard, before control passes to it (a write, a call to next,
// the result), so Rust plugins see it like CoreDNS plugins would. The
// values are evaluated now; the host keeps strings.
func (c *call) flushMeta() {
	if c.ctx == nil || !hasMeta.Load() {
		return
	}
	funcs := metadata.ValueFuncs(c.ctx)
	if len(funcs) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var changed map[string]string
	for k, f := range funcs {
		if f == nil {
			continue
		}
		v := f()
		if old, ok := c.sent[k]; ok && old == v {
			continue
		}
		if changed == nil {
			changed = map[string]string{}
		}
		if c.sent == nil {
			c.sent = map[string]string{}
		}
		changed[k] = v
		c.sent[k] = v
	}
	if changed == nil {
		return
	}
	b, _ := json.Marshal(changed)
	js := cstr(string(b))
	C.kb_call_meta(C.uint64_t(c.token), js)
	C.free(unsafe.Pointer(js))
}

// takeMeta adds metadata the host set (while running next) to the
// request's, as fixed values.
func (c *call) takeMeta(meta map[string]string) {
	if c.ctx == nil || len(meta) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range meta {
		if old, ok := c.sent[k]; ok && old == v {
			continue
		}
		if c.sent == nil {
			c.sent = map[string]string{}
		}
		c.sent[k] = v
		metadata.SetValueFunc(c.ctx, k, func() string { return v })
	}
}

// lookupServers holds one dnsserver.Server per listener address for
// upstream.Lookup, which finds the server in the context and calls its
// ServeDNS. Its only zone, ".", runs rustLookup: the lookup goes to the
// host's server that received the request.
var lookupServers sync.Map // string -> *dnsserver.Server

func lookupServer(addr string) *dnsserver.Server {
	if !hasLookup.Load() {
		return &dnsserver.Server{Addr: addr}
	}
	if s, ok := lookupServers.Load(addr); ok {
		return s.(*dnsserver.Server)
	}
	cfg := &dnsserver.Config{
		Zone:   ".",
		Plugin: []plugin.Plugin{func(plugin.Handler) plugin.Handler { return rustLookup{} }},
	}
	// NewServer clears debug logging unless a config enables it
	debug := clog.D.Value()
	s, err := dnsserver.NewServer(addr, []*dnsserver.Config{cfg})
	if debug {
		clog.D.Set()
	}
	if err != nil {
		return &dnsserver.Server{Addr: addr}
	}
	v, _ := lookupServers.LoadOrStore(addr, s)
	return v.(*dnsserver.Server)
}

// rustLookup is the plugin chain of a lookup server: it hands the lookup
// to the host, which resolves it through the server that received the
// request (with its nesting limits), and writes what came back.
type rustLookup struct{}

func (rustLookup) Name() string { return "kerndns" }

func (rustLookup) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	c, ok := ctx.Value(tokenKey{}).(*call)
	if !ok {
		return dns.RcodeServerFailure, errors.New("no request to look up for")
	}
	b, err := r.Pack()
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	lt := nextToken.Add(1)
	ch := make(chan nextResult, 1)
	waits.Store(lt, ch)
	p, n := bytesPtr(b)
	C.kb_call_lookup(C.uint64_t(c.token), C.uint64_t(lt), p, n)
	res := <-ch
	for _, raw := range res.msgs {
		m := new(dns.Msg)
		if err := m.Unpack(raw); err != nil {
			return dns.RcodeServerFailure, err
		}
		if err := w.WriteMsg(m); err != nil {
			return dns.RcodeServerFailure, err
		}
	}
	if len(res.msgs) > 0 {
		return dns.RcodeSuccess, nil
	}
	if res.err != "" {
		return res.rcode, errors.New(res.err)
	}
	return res.rcode, nil
}

// bridgeWriter hands written responses to Rust.
type bridgeWriter struct {
	call          *call
	remote, local net.Addr
}

func (w *bridgeWriter) LocalAddr() net.Addr  { return w.local }
func (w *bridgeWriter) RemoteAddr() net.Addr { return w.remote }
func (w *bridgeWriter) Close() error         { return nil }
func (w *bridgeWriter) TsigStatus() error    { return nil }
func (w *bridgeWriter) TsigTimersOnly(bool)  {}
func (w *bridgeWriter) Hijack()              {}
func (w *bridgeWriter) Write(b []byte) (int, error) {
	w.call.flushMeta()
	p, n := bytesPtr(b)
	C.kb_call_write(C.uint64_t(w.call.token), p, n)
	return len(b), nil
}

func (w *bridgeWriter) WriteMsg(m *dns.Msg) error {
	b, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// rustNext is the "next plugin" of every bridged chain: the rest of the
// KernDNS chain.
type rustNext struct{}

func (rustNext) Name() string { return "kerndns" }

func (rustNext) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	c, ok := ctx.Value(tokenKey{}).(*call)
	if !ok {
		return dns.RcodeServerFailure, errors.New("no request to call next for")
	}
	b, err := r.Pack()
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	nt := nextToken.Add(1)
	ch := make(chan nextResult, 1)
	waits.Store(nt, ch)
	c.flushMeta()
	p, n := bytesPtr(b)
	C.kb_call_next(C.uint64_t(c.token), C.uint64_t(nt), p, n)
	res := <-ch
	c.takeMeta(res.meta)
	for _, raw := range res.msgs {
		m := new(dns.Msg)
		if err := m.Unpack(raw); err != nil {
			return dns.RcodeServerFailure, err
		}
		if err := w.WriteMsg(m); err != nil {
			return dns.RcodeServerFailure, err
		}
	}
	if res.err != "" {
		return res.rcode, errors.New(res.err)
	}
	return res.rcode, nil
}

// kb_next_done answers a kb_call_next: the rcode, the messages the Rust
// chain wrote (each prefixed with a 2-byte length) and its error text.
//
//export kb_next_done
func kb_next_done(token C.uint64_t, rcode C.int, data *C.uint8_t, n C.size_t, errText *C.char) {
	nextDone(token, rcode, data, n, errText, nil)
}

// kb_next_done_meta is kb_next_done that also passes the host's metadata
// after its chain ran (a JSON object of strings), so Go plugins see what
// later Rust plugins set. It answers kb_call_lookup too (metaJSON is then
// ignored). Optional: older hosts call kb_next_done.
//
//export kb_next_done_meta
func kb_next_done_meta(token C.uint64_t, rcode C.int, data *C.uint8_t, n C.size_t, errText, metaJSON *C.char) {
	var meta map[string]string
	if metaJSON != nil {
		if s := C.GoString(metaJSON); s != "" && s != "{}" {
			_ = json.Unmarshal([]byte(s), &meta)
		}
	}
	nextDone(token, rcode, data, n, errText, meta)
}

func nextDone(token C.uint64_t, rcode C.int, data *C.uint8_t, n C.size_t, errText *C.char, meta map[string]string) {
	v, ok := waits.LoadAndDelete(uint64(token))
	if !ok {
		return
	}
	buf := C.GoBytes(unsafe.Pointer(data), C.int(n))
	var msgs [][]byte
	for len(buf) >= 2 {
		l := int(binary.BigEndian.Uint16(buf))
		if len(buf) < 2+l {
			break
		}
		msgs = append(msgs, buf[2:2+l])
		buf = buf[2+l:]
	}
	v.(chan nextResult) <- nextResult{rcode: int(rcode), msgs: msgs, err: C.GoString(errText), meta: meta}
}

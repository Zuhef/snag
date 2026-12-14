//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// The trace context the tests' clients send.
const (
	itTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	itParent = "00f067aa0ba902b7"
	itTP     = "00-" + itTrace + "-" + itParent + "-01"
)

// otlpSpan is the part of an exported span these tests read.
type otlpSpan struct {
	TraceID, SpanID, Parent string
	Name                    string
	Kind                    uint64
	Flags                   uint64
	StatusCode              uint64
	Attrs                   map[string]any // string, int64, bool, float64 or []string
	Events                  []otlpEvent
	Resource                map[string]any
}

type otlpEvent struct {
	Name  string
	Attrs map[string]any
}

// otlpReceiver is an OTLP/HTTP trace receiver on loopback that decodes
// every request with its own protobuf reader.
type otlpReceiver struct {
	t   testing.TB
	srv *httptest.Server
	mu  sync.Mutex
	got []otlpSpan
	// paths and types are what each request was posted to and with.
	paths, types []string
}

func startOTLPReceiver(t testing.TB) *otlpReceiver {
	t.Helper()
	r := &otlpReceiver{t: t}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		var spans []otlpSpan
		if err == nil {
			spans, err = decodeOTLP(body)
		}
		if err != nil {
			t.Errorf("receiver: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.mu.Lock()
		r.got = append(r.got, spans...)
		r.paths = append(r.paths, req.URL.Path)
		r.types = append(r.types, req.Header.Get("Content-Type"))
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// URL is the receiver's endpoint (no path: snag posts to /v1/traces).
func (r *otlpReceiver) URL() string { return r.srv.URL }

func (r *otlpReceiver) spans() []otlpSpan {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// wait returns the spans once at least n arrived.
func (r *otlpReceiver) wait(n int) []otlpSpan {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		got := r.spans()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("receiver got %d spans, want %d", len(got), n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// byTrace returns the only span of trace id.
func byTrace(t testing.TB, spans []otlpSpan, id string) otlpSpan {
	t.Helper()
	var out []otlpSpan
	for _, s := range spans {
		if s.TraceID == id {
			out = append(out, s)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d spans of trace %s, want 1: %+v", len(out), id, spans)
	}
	return out[0]
}

// pbField is one protobuf field.
type pbField struct {
	num  uint64
	wire uint64
	v    uint64
	data []byte
}

// pbFields splits one protobuf message into its fields.
func pbFields(b []byte) ([]pbField, error) {
	var out []pbField
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("bad tag")
		}
		b = b[n:]
		f := pbField{num: tag >> 3, wire: tag & 7}
		switch f.wire {
		case 0:
			f.v, n = binary.Uvarint(b)
			if n <= 0 {
				return nil, errors.New("bad varint")
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, errors.New("short fixed64")
			}
			f.v, b = binary.LittleEndian.Uint64(b), b[8:]
		case 5:
			if len(b) < 4 {
				return nil, errors.New("short fixed32")
			}
			f.v, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return nil, errors.New("bad length")
			}
			f.data, b = b[n:n+int(l)], b[n+int(l):]
		default:
			return nil, fmt.Errorf("wire type %d", f.wire)
		}
		out = append(out, f)
	}
	return out, nil
}

// sub returns the fields of every embedded message numbered num in fs.
func sub(fs []pbField, num uint64) [][]pbField {
	var out [][]pbField
	for _, f := range fs {
		if f.num == num && f.wire == 2 {
			if m, err := pbFields(f.data); err == nil {
				out = append(out, m)
			}
		}
	}
	return out
}

// decodeAttrs reads repeated KeyValue fields numbered num.
func decodeAttrs(fs []pbField, num uint64) map[string]any {
	out := map[string]any{}
	for _, kv := range sub(fs, num) {
		var key string
		var val any
		for _, f := range kv {
			switch f.num {
			case 1:
				key = string(f.data)
			case 2:
				val = anyValue(f.data)
			}
		}
		out[key] = val
	}
	return out
}

func anyValue(b []byte) any {
	fs, _ := pbFields(b)
	for _, f := range fs {
		switch f.num {
		case 1:
			return string(f.data)
		case 2:
			return f.v == 1
		case 3:
			return int64(f.v)
		case 4:
			return math.Float64frombits(f.v)
		case 5:
			var out []string
			for _, arr := range sub([]pbField{f}, 5) {
				for _, v := range sub(arr, 1) {
					for _, s := range v {
						out = append(out, string(s.data))
					}
				}
			}
			return out
		}
	}
	return nil
}

// decodeOTLP reads an ExportTraceServiceRequest.
func decodeOTLP(b []byte) ([]otlpSpan, error) {
	top, err := pbFields(b)
	if err != nil {
		return nil, err
	}
	var out []otlpSpan
	for _, rs := range sub(top, 1) {
		res := map[string]any{}
		for _, r := range sub(rs, 1) {
			res = decodeAttrs(r, 1)
		}
		for _, ss := range sub(rs, 2) {
			for _, sp := range sub(ss, 2) {
				s := otlpSpan{Attrs: decodeAttrs(sp, 9), Resource: res}
				for _, f := range sp {
					switch f.num {
					case 1:
						s.TraceID = hex.EncodeToString(f.data)
					case 2:
						s.SpanID = hex.EncodeToString(f.data)
					case 4:
						s.Parent = hex.EncodeToString(f.data)
					case 5:
						s.Name = string(f.data)
					case 6:
						s.Kind = f.v
					case 16:
						s.Flags = f.v
					}
				}
				for _, st := range sub(sp, 15) {
					for _, f := range st {
						if f.num == 3 {
							s.StatusCode = f.v
						}
					}
				}
				for _, ev := range sub(sp, 11) {
					e := otlpEvent{Attrs: decodeAttrs(ev, 3)}
					for _, f := range ev {
						if f.num == 2 {
							e.Name = string(f.data)
						}
					}
					s.Events = append(s.Events, e)
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// wantAttrs checks that span s carries every attribute of want.
func wantAttrs(t testing.TB, s otlpSpan, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if got, ok := s.Attrs[k]; !ok || fmt.Sprint(got) != fmt.Sprint(v) {
			t.Errorf("span %q attribute %s = %v (present %v), want %v", s.Name, k, got, ok, v)
		}
	}
}

// wantNoAttrs checks that span s carries none of keys.
func wantNoAttrs(t testing.TB, s otlpSpan, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if v, ok := s.Attrs[k]; ok {
			t.Errorf("span %q has attribute %s = %v", s.Name, k, v)
		}
	}
}

// wantFaultEvents checks the span's snag.fault events, as "rule/action".
func wantFaultEvents(t testing.TB, s otlpSpan, want ...string) {
	t.Helper()
	var got []string
	for _, e := range s.Events {
		if e.Name == "snag.fault" {
			got = append(got, fmt.Sprintf("%v/%v", e.Attrs["snag.rule"], e.Attrs["snag.action"]))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("span %q fault events %v, want %v", s.Name, got, want)
	}
}

// otelBlock is an otel block exporting to r with a short batch timeout.
func otelBlock(r *otlpReceiver) string {
	return yamlf("otel: {endpoint: %q, batch_timeout: 100ms}\n", r.URL())
}

// logByTrace returns the events /v1/log holds for trace id.
func logByTrace(t testing.TB, snag *snagProc, id string) []client.Event {
	t.Helper()
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{TraceID: id, Limit: 100})
	if err != nil {
		t.Fatalf("log trace_id=%s: %v", id, err)
	}
	return evs
}

// An HTTP request with a traceparent: snag's span is the child of the
// client's span, the upstream's traceparent names snag's span, and the span
// carries the rule and action that fired.
func TestOTelHTTP(t *testing.T) {
	recv := startOTLPReceiver(t)
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(3, up.Addr(), `
  - name: slow
    proxy: web
    match: { path: "/slow" }
    actions:
      - delay: { ms: 50 }
  - name: boom
    proxy: web
    match: { path: "/boom" }
    actions:
      - abort: { status: 503 }
`)+otelBlock(recv))
	if out := snag.CLI("otel"); !strings.Contains(out, recv.URL()) {
		t.Errorf("snag otel does not name the endpoint:\n%s", out)
	}
	hc := httpClient(t)

	// Delayed and forwarded: the parent chain runs through snag.
	code, _, _, err := get(t, hc, "http://"+snag.Addr("web")+"/slow?token=secret", map[string]string{
		"Traceparent": itTP, "Tracestate": "vendor=1"})
	if err != nil || code != 200 {
		t.Fatalf("GET /slow: %d %v", code, err)
	}
	hdr := up.lastHeaders()
	s := byTrace(t, recv.wait(1), itTrace)
	if s.Parent != itParent || s.SpanID == "" || s.SpanID == itParent {
		t.Errorf("span parent %s id %s, want parent %s and a new id", s.Parent, s.SpanID, itParent)
	}
	if got, want := hdr.Get("Traceparent"), "00-"+itTrace+"-"+s.SpanID+"-01"; got != want {
		t.Errorf("upstream traceparent %q, want %q (snag's span)", got, want)
	}
	if got := hdr.Get("Tracestate"); got != "vendor=1" {
		t.Errorf("upstream tracestate %q, want it forwarded", got)
	}
	if s.Name != "GET" || s.Kind != 2 || s.StatusCode != 0 || s.Flags != 0x301 {
		t.Errorf("span name %q kind %d status %d flags %#x", s.Name, s.Kind, s.StatusCode, s.Flags)
	}
	wantAttrs(t, s, map[string]any{
		"snag.proxy": "web", "snag.protocol": "http", "snag.fault.injected": true,
		"snag.rule": "slow", "snag.action": "delay",
		"http.request.method": "GET", "url.path": "/slow", "url.scheme": "http",
		"http.response.status_code": 200,
	})
	wantNoAttrs(t, s, "url.query", "error.type", "client.address", "user_agent.original")
	wantFaultEvents(t, s, "slow/delay")
	if s.Resource["service.name"] != "snag" || s.Resource["snag.seed"] != "3" {
		t.Errorf("resource %v", s.Resource)
	}
	if evs := logByTrace(t, snag, itTrace); len(evs) != 1 || evs[0].SpanID != s.SpanID || evs[0].ParentSpanID != itParent {
		t.Errorf("log trace_id: %+v", evs)
	}

	// Answered by snag: an ERROR span, nothing forwarded.
	hits := up.hits.Load()
	const trace2 = "5bf92f3577b34da6a3ce929d0e0e4736"
	code, _, _, err = get(t, hc, "http://"+snag.Addr("web")+"/boom", map[string]string{"Traceparent": "00-" + trace2 + "-" + itParent + "-01"})
	if err != nil || code != 503 {
		t.Fatalf("GET /boom: %d %v", code, err)
	}
	if up.hits.Load() != hits {
		t.Error("the aborted request reached the upstream")
	}
	s = byTrace(t, recv.wait(2), trace2)
	if s.StatusCode != 2 || s.Parent != itParent {
		t.Errorf("abort span status %d parent %s, want ERROR under the client's span", s.StatusCode, s.Parent)
	}
	wantAttrs(t, s, map[string]any{"error.type": "503", "http.response.status_code": 503, "snag.rule": "boom", "snag.action": "abort"})
	wantFaultEvents(t, s, "boom/abort")

	// No traceparent: a new root, which snag adds to the forwarded request.
	code, _, _, err = get(t, hc, "http://"+snag.Addr("web")+"/plain", nil)
	if err != nil || code != 200 {
		t.Fatalf("GET /plain: %d %v", code, err)
	}
	tp := up.lastHeaders().Get("Traceparent")
	var root otlpSpan
	for _, x := range recv.wait(3) {
		if x.Attrs["url.path"] == "/plain" {
			root = x
		}
	}
	if root.Parent != "" || root.Flags != 0x101 || tp != "00-"+root.TraceID+"-"+root.SpanID+"-01" {
		t.Errorf("root span %+v, upstream traceparent %q", root, tp)
	}
	wantAttrs(t, root, map[string]any{"snag.fault.injected": false})

	recv.mu.Lock()
	paths, types := slices.Clone(recv.paths), slices.Clone(recv.types)
	recv.mu.Unlock()
	if !slices.Equal(slices.Compact(paths), []string{"/v1/traces"}) || !slices.Equal(slices.Compact(types), []string{"application/x-protobuf"}) {
		t.Errorf("posted to %v with %v", paths, types)
	}
	if out := snag.CLI("otel", "test"); !strings.HasPrefix(out, "ok trace=") {
		t.Errorf("snag otel test: %q", out)
	}
	view, err := snag.Client.OTel(ctxFor(t, 10*time.Second))
	if err != nil || view.Status.State != "ok" || view.Status.Exported < 3 {
		t.Errorf("otel status %+v %v", view, err)
	}
}

// traceHealth is a health service that records the traceparent of each
// call.
type traceHealth struct {
	grpc_health_v1.UnimplementedHealthServer
	mu  sync.Mutex
	tps []string
}

func (h *traceHealth) Check(ctx context.Context, _ *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	h.mu.Lock()
	h.tps = append(h.tps, strings.Join(md.Get("traceparent"), ","))
	h.mu.Unlock()
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}

func (h *traceHealth) calls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.tps)
}

// The gRPC counterpart of TestOTelHTTP.
func TestOTelGRPC(t *testing.T) {
	recv := startOTLPReceiver(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	up := &traceHealth{}
	grpc_health_v1.RegisterHealthServer(srv, up)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	snag := startSnag(t, yamlf(`version: 1
seed: 4
proxies:
  - name: rpc
    protocol: grpc
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: slow
    proxy: rpc
    match: { headers: { x-case: slow } }
    actions:
      - delay: { ms: 50 }
  - name: down
    proxy: rpc
    match: { headers: { x-case: down } }
    actions:
      - abort: { code: 14, message: "injected" }
%s`, ln.Addr(), otelBlock(recv)))
	cc, err := grpc.NewClient("passthrough:///"+snag.Addr("rpc"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	hc := grpc_health_v1.NewHealthClient(cc)
	call := func(caseName, tp string) error {
		ctx := metadata.AppendToOutgoingContext(ctxFor(t, 20*time.Second), "x-case", caseName, "traceparent", tp)
		_, err := hc.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
		return err
	}

	if err := call("slow", itTP); err != nil {
		t.Fatal(err)
	}
	s := byTrace(t, recv.wait(1), itTrace)
	if got := up.calls(); len(got) != 1 || got[0] != "00-"+itTrace+"-"+s.SpanID+"-01" {
		t.Errorf("upstream traceparent %q, want snag's span %s", got, s.SpanID)
	}
	if s.Parent != itParent || s.Name != "grpc.health.v1.Health/Check" || s.StatusCode != 0 {
		t.Errorf("span parent %s name %q status %d", s.Parent, s.Name, s.StatusCode)
	}
	wantAttrs(t, s, map[string]any{
		"snag.protocol": "grpc", "snag.fault.injected": true, "snag.rule": "slow", "snag.action": "delay",
		"rpc.system.name": "grpc", "rpc.method": "grpc.health.v1.Health/Check", "rpc.status_code": "OK",
	})
	wantNoAttrs(t, s, "error.type")
	wantFaultEvents(t, s, "slow/delay")

	const trace2 = "6bf92f3577b34da6a3ce929d0e0e4736"
	err = call("down", "00-"+trace2+"-"+itParent+"-01")
	if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
		t.Fatalf("abort: %v", err)
	}
	if n := len(up.calls()); n != 1 {
		t.Errorf("the aborted call reached the upstream (%d calls)", n)
	}
	s = byTrace(t, recv.wait(2), trace2)
	if s.StatusCode != 2 || s.Parent != itParent {
		t.Errorf("abort span status %d parent %s", s.StatusCode, s.Parent)
	}
	wantAttrs(t, s, map[string]any{"rpc.status_code": "UNAVAILABLE", "error.type": "UNAVAILABLE", "snag.rule": "down", "snag.action": "abort"})
	wantFaultEvents(t, s, "down/abort")
}

// A Postgres statement with a sqlcommenter comment continues the comment's
// trace; an injected error gives an ERROR span with its SQLSTATE.
func TestOTelPostgres(t *testing.T) {
	dsn := pgDSN(t)
	recv := startOTLPReceiver(t)
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	snag := startSnag(t, yamlf(`version: 1
seed: 5
log: { pg_statements: true }
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: ser-fail
    proxy: db
    match: { statement: 'snag_otel_it' }
    actions:
      - pg_error: { preset: serialization_failure }
%s`, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), otelBlock(recv)))
	host, port, _ := net.SplitHostPort(snag.Addr("db"))
	p, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port = host, uint16(p)
	c, err := pgx.ConnectConfig(ctxFor(t, 10*time.Second), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })

	err = simple(ctxFor(t, 10*time.Second), c, "SELECT 'snag_otel_it', 42 /*traceparent='"+itTP+"'*/")
	if sqlState(err) != "40001" {
		t.Fatalf("injected error: %v", err)
	}
	s := byTrace(t, recv.wait(1), itTrace)
	if s.Parent != itParent || s.Name != "postgresql" || s.StatusCode != 2 {
		t.Errorf("span parent %s name %q status %d", s.Parent, s.Name, s.StatusCode)
	}
	wantAttrs(t, s, map[string]any{
		"snag.protocol": "pg", "snag.rule": "ser-fail", "snag.action": "pg_error",
		"db.system.name": "postgresql", "db.response.status_code": "40001", "error.type": "40001",
	})
	if q, _ := s.Attrs["db.query.text"].(string); strings.Contains(q, "42") || !strings.Contains(q, "?") {
		t.Errorf("db.query.text %q, want literals replaced", q)
	}
	wantFaultEvents(t, s, "ser-fail/pg_error")
}

// The MySQL counterpart of TestOTelPostgres; db.response.status_code is
// the error number.
func TestOTelMySQL(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		recv := startOTLPReceiver(t)
		e := startMySQLSnag(t, srv, "", `rules:
  - {name: dl, proxy: db, match: {statement: "snag_otel_it"}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
`+otelBlock(recv))
		c := e.dial(t, e.acct, 0)
		_, err := c.Query("SELECT 'snag_otel_it', 42 /*traceparent='" + itTP + "'*/")
		var se *mysqltest.ServerError
		if !errors.As(err, &se) {
			t.Fatalf("injected error: %v", err)
		}
		s := byTrace(t, recv.wait(1), itTrace)
		if s.Parent != itParent || s.Name != "mysql" || s.StatusCode != 2 {
			t.Errorf("span parent %s name %q status %d", s.Parent, s.Name, s.StatusCode)
		}
		wantAttrs(t, s, map[string]any{
			"snag.protocol": "mysql", "snag.rule": "dl", "snag.action": "mysql_error",
			"db.system.name": "mysql", "db.response.status_code": "1213", "error.type": "1213",
		})
		wantFaultEvents(t, s, "dl/mysql_error")
	})
}

// snag run --otel=URL: every span reaches the receiver before snag exits,
// although the batch timeout is far away, and the exit code is the
// child's.
func TestOTelRun(t *testing.T) {
	recv := startOTLPReceiver(t)
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	cfg := httpProxyConfig(9, up.Addr(), `
  - name: half
    proxy: web
    trigger: { every_nth: 2 }
    actions:
      - abort: { status: 503 }
`) + "otel: {batch_timeout: 60s}\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := append(baseEnv(dir), childEnv+"=http-traffic", "SNAG_INTEG_REQUESTS=10", "SNAG_INTEG_EXIT=7")
	code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", cfgPath, "--otel="+recv.URL(), "--", self, "-test.run=^$")
	if code != 7 {
		t.Fatalf("snag run exit code %d, want 7; output:\n%s", code, out)
	}
	// No waiting: the spans must be there when snag has exited.
	spans := recv.spans()
	if len(spans) != 10 {
		t.Fatalf("receiver got %d spans at exit, want 10; output:\n%s", len(spans), out)
	}
	faults := 0
	for _, s := range spans {
		if s.Attrs["snag.fault.injected"] == true {
			faults++
		}
	}
	if faults != 5 {
		t.Errorf("%d fault spans, want 5", faults)
	}
}

// With SNAG_TEST_OTELCOL naming an OpenTelemetry Collector binary, a span
// goes through a real collector into its file exporter.
func TestOTelCollector(t *testing.T) {
	bin := os.Getenv("SNAG_TEST_OTELCOL")
	if bin == "" {
		t.Skip("SNAG_TEST_OTELCOL not set: no OpenTelemetry Collector binary to run the real-collector check")
	}
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	out := filepath.Join(dir, "spans.json")
	conf := filepath.Join(dir, "otelcol.yaml")
	if err := os.WriteFile(conf, []byte(yamlf(`receivers:
  otlp:
    protocols:
      http:
        endpoint: %s
exporters:
  file:
    path: %s
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
`, addr, out)), 0o600); err != nil {
		t.Fatal(err)
	}
	col := exec.Command(bin, "--config", conf)
	var colOut syncBuffer
	col.Stdout, col.Stderr = &colOut, &colOut
	if err := col.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = col.Process.Kill(); _ = col.Wait() })

	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(1, up.Addr(), "  []\n")+yamlf("otel: {endpoint: \"http://%s\", batch_timeout: 100ms}\n", addr))
	hc := httpClient(t)
	deadline := time.Now().Add(30 * time.Second)
	for {
		code, _, _, err := get(t, hc, "http://"+snag.Addr("web")+"/col", map[string]string{"Traceparent": itTP})
		if err != nil || code != 200 {
			t.Fatalf("GET: %d %v", code, err)
		}
		time.Sleep(500 * time.Millisecond)
		b, _ := os.ReadFile(out)
		if bytes.Contains(b, []byte(itTrace)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the collector's file export never named trace %s; collector output:\n%s", itTrace, colOut.String())
		}
	}
}

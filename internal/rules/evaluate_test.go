package rules

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const evalProxies = `
seed: 42
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:1", upstream: "a:1"}
  - {name: rpc, protocol: grpc, listen: "127.0.0.1:2", upstream: "a:1"}
  - {name: db, protocol: pg, listen: "127.0.0.1:3", upstream: "a:1"}
  - {name: raw, protocol: tcp, listen: "127.0.0.1:4", upstream: "a:1"}
  - {name: cache, protocol: redis, listen: "127.0.0.1:5", upstream: "a:1"}
  - {name: sql, protocol: mysql, listen: "127.0.0.1:6", upstream: "a:1"}
rules:
`

func mustRuleSet(t testing.TB, rules string, prev ...*RuleSet) *RuleSet {
	t.Helper()
	c, err := Load([]byte(evalProxies + rules))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rs, err := Compile(c, 1, prev...)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return rs
}

func webReq(method, path string, h http.Header) *Facts {
	f := &Facts{Proxy: "web", Protocol: ProtocolHTTP, Phase: PhaseRequest, Method: method, Path: path, Host: "api.example.com"}
	if h != nil {
		f.Header = func(name string) (string, bool) {
			v, ok := h[http.CanonicalHeaderKey(name)]
			if !ok || len(v) == 0 {
				return "", false
			}
			return v[0], true
		}
	}
	return f
}

func fireSeq(rs *RuleSet, n int, f func(i int) *Facts) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if len(rs.Evaluate(f(i))) > 0 {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

func TestRuleSeedFormula(t *testing.T) {
	// fnv64a over 8 big-endian seed bytes followed by the rule name.
	h := uint64(14695981039346656037)
	in := append([]byte{0, 0, 0, 0, 0, 0, 0, 42}, "pct"...)
	for _, c := range in {
		h ^= uint64(c)
		h *= 1099511628211
	}
	if got := ruleSeed(42, "pct"); got != h || got != 4562214612845150994 {
		t.Fatalf("ruleSeed = %d, want %d", got, h)
	}
}

func TestTriggerSequences(t *testing.T) {
	req := func(int) *Facts { return webReq("GET", "/", nil) }
	cases := []struct {
		trigger string
		want    string
	}{
		{"{percent: 30}", "0000000000011000100100010010000010101000"},
		{"{every_nth: 4}", "0001000100010001000100010001000100010001"},
		{"{first_n: 3}", "1110000000000000000000000000000000000000"},
		{"{after_n: 37}", "0000000000000000000000000000000000000111"},
		{"{always: true}", strings.Repeat("1", 40)},
		{"{}", strings.Repeat("1", 40)},
		{"{percent: 0}", strings.Repeat("0", 40)},
		{"{percent: 100}", strings.Repeat("1", 40)},
	}
	for _, tc := range cases {
		rs := mustRuleSet(t, "  - {name: pct, proxy: web, trigger: "+tc.trigger+", actions: [drop]}\n")
		if got := fireSeq(rs, 40, req); got != tc.want {
			t.Errorf("trigger %s:\n got %s\nwant %s", tc.trigger, got, tc.want)
		}
		// Deterministic: a fresh compile with the same seed repeats it.
		rs2 := mustRuleSet(t, "  - {name: pct, proxy: web, trigger: "+tc.trigger+", actions: [drop]}\n")
		if got := fireSeq(rs2, 40, req); got != tc.want {
			t.Errorf("trigger %s not deterministic", tc.trigger)
		}
	}
}

func TestPercentDependsOnSeedAndName(t *testing.T) {
	req := func(int) *Facts { return webReq("GET", "/", nil) }
	a := fireSeq(mustRuleSet(t, "  - {name: pct, proxy: web, trigger: {percent: 50}, actions: [drop]}\n"), 64, req)
	b := fireSeq(mustRuleSet(t, "  - {name: pct2, proxy: web, trigger: {percent: 50}, actions: [drop]}\n"), 64, req)
	if a == b {
		t.Fatal("different rule names produced the same sequence")
	}
}

func TestEveryNthConcurrent(t *testing.T) {
	const (
		workers = 16
		per     = 1000
		n       = 7
	)
	rs := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 7}, actions: [drop]}\n")
	var fired atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				if len(rs.Evaluate(webReq("GET", "/", nil))) > 0 {
					fired.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got, want := fired.Load(), int64(workers*per/n); got != want {
		t.Fatalf("fired %d, want %d", got, want)
	}
}

func TestScopes(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: by-route, proxy: web, trigger: {every_nth: 2}, scope: route, actions: [drop]}
`)
	seq := []struct {
		path string
		want bool
	}{{"/a", false}, {"/b", false}, {"/a", true}, {"/b", true}, {"/c", false}, {"/a", false}, {"/a", true}}
	for i, s := range seq {
		if got := len(rs.Evaluate(webReq("GET", s.path, nil))) > 0; got != s.want {
			t.Fatalf("step %d (%s): fired=%v", i, s.path, got)
		}
	}
	// Method is part of the route key.
	if len(rs.Evaluate(webReq("POST", "/a", nil))) > 0 {
		t.Fatal("POST /a shares the GET /a counter")
	}

	rs = mustRuleSet(t, "  - {name: by-conn, proxy: web, trigger: {first_n: 1}, scope: connection, actions: [drop]}\n")
	f := func(conn uint64) bool {
		r := webReq("GET", "/", nil)
		r.ConnID = conn
		return len(rs.Evaluate(r)) > 0
	}
	if !f(1) || f(1) || !f(2) || f(2) || f(1) {
		t.Fatal("per-connection first_n wrong")
	}
	rs.ForgetConn(1)
	if !f(1) {
		t.Fatal("ForgetConn did not reset connection 1")
	}
	if f(2) {
		t.Fatal("ForgetConn(1) reset connection 2")
	}
}

func TestStatementAndGRPCRoutes(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: stmt, proxy: db, match: {statement: "^\\s*update"}, trigger: {every_nth: 2}, scope: route, actions: [{pg_error: {preset: deadlock_detected}}]}
  - {name: rpc, proxy: rpc, match: {grpc_service: "pkg.*"}, trigger: {every_nth: 2}, scope: route, actions: [{abort: {code: 14}}]}
`)
	pg := func(q string) bool {
		return len(rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: q})) > 0
	}
	// Literals differ but the fingerprint is the same route.
	if pg("UPDATE t SET a = 1 WHERE id = 5") || !pg("update t set a = 2 where id = 'x'") {
		t.Fatal("statement route counting wrong")
	}
	if pg("SELECT 1") {
		t.Fatal("non-matching statement fired")
	}
	g := func(svc, m string) bool {
		return len(rs.Evaluate(&Facts{Proxy: "rpc", Protocol: ProtocolGRPC, Phase: PhaseRequest, GRPCService: svc, GRPCMethod: m})) > 0
	}
	if g("pkg.Svc", "A") || g("pkg.Svc", "B") || !g("pkg.Svc", "A") || g("other.Svc", "A") {
		t.Fatal("grpc route counting wrong")
	}
}

func TestStatementFingerprint(t *testing.T) {
	cases := map[string]string{
		"SELECT * FROM t WHERE id = 42":                     "select * from t where id = ?",
		"select  *\n from t where id=7":                     "select * from t where id=?",
		"INSERT INTO t VALUES ('it''s', E'a\\'b', 1.5e3)":   "insert into t values (?, ?, ?)",
		"SELECT $1, $$body$$, $tag$x$tag$ -- c\n/* c2 */ x": "select $1, ?, ? x",
		`SELECT "Col1" FROM t1`:                             `select "Col1" from t1`,
		"SELECT 0xFF":                                       "select ?",
	}
	for in, want := range cases {
		if got := StatementFingerprint(in); got != want {
			t.Errorf("StatementFingerprint(%q) = %q, want %q", in, got, want)
		}
	}
	if got := StatementFingerprint(strings.Repeat("select a ", 1000)); len(got) > maxFingerprintLen {
		t.Fatalf("fingerprint length %d", len(got))
	}
}

func TestConnectionStateBounded(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: by-conn, proxy: web, trigger: {every_nth: 2}, scope: connection, actions: [drop]}\n")
	st := rs.byName["by-conn"].st
	for i := 0; i < MaxConnStates+500; i++ {
		r := webReq("GET", "/", nil)
		r.ConnID = uint64(i)
		rs.Evaluate(r)
	}
	if n := st.conns.len(); n != MaxConnStates {
		t.Fatalf("conn states = %d, want cap %d", n, MaxConnStates)
	}
	for i := 0; i < MaxConnStates+500; i++ {
		rs.ForgetConn(uint64(i))
	}
	if n := st.conns.len(); n != 0 {
		t.Fatalf("conn states after ForgetConn = %d", n)
	}
	rr := mustRuleSet(t, "  - {name: by-route, proxy: web, trigger: {every_nth: 2}, scope: route, actions: [drop]}\n")
	for i := 0; i < MaxRouteStates+100; i++ {
		rr.Evaluate(webReq("GET", "/item/"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26), nil))
	}
	if n := rr.byName["by-route"].st.routes.len(); n > MaxRouteStates {
		t.Fatalf("route states = %d", n)
	}
}

func TestStateCarryOver(t *testing.T) {
	req := func(int) *Facts { return webReq("GET", "/", nil) }
	rs1 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 4}, actions: [{abort: {status: 500}}]}\n")
	if got := fireSeq(rs1, 3, req); got != "000" {
		t.Fatal(got)
	}
	// Action-only change: counting continues (4th request fires).
	rs2 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 4}, actions: [{abort: {status: 503}}]}\n", rs1)
	fired := rs2.Evaluate(req(0))
	if len(fired) != 1 || fired[0].Actions[0].Abort.Status != 503 {
		t.Fatalf("carry-over failed: %+v", fired)
	}
	// Trigger change resets.
	rs3 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 2}, actions: [drop]}\n", rs2)
	if got := fireSeq(rs3, 2, req); got != "01" {
		t.Fatalf("after trigger change: %s", got)
	}
	// Scope change resets.
	rs4 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 2}, scope: connection, actions: [drop]}\n", rs3)
	if got := fireSeq(rs4, 2, req); got != "01" {
		t.Fatalf("after scope change: %s", got)
	}
	// Disabling and re-enabling keeps state.
	fireSeq(rs4, 1, req)
	rs5 := mustRuleSet(t, "  - {name: nth, proxy: web, enabled: false, trigger: {every_nth: 2}, scope: connection, actions: [drop]}\n", rs4)
	if got := fireSeq(rs5, 3, req); got != "000" {
		t.Fatalf("disabled rule fired: %s", got)
	}
	rs6 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 2}, scope: connection, actions: [drop]}\n", rs5)
	if got := fireSeq(rs6, 1, req); got != "1" {
		t.Fatalf("re-enabled rule lost its count: %s", got)
	}
	// Seed change resets.
	c, _ := Load([]byte(strings.Replace(evalProxies, "seed: 42", "seed: 43", 1) +
		"  - {name: nth, proxy: web, trigger: {every_nth: 2}, scope: connection, actions: [drop]}\n"))
	rs7, err := Compile(c, 2, rs6)
	if err != nil {
		t.Fatal(err)
	}
	if got := fireSeq(rs7, 2, req); got != "01" {
		t.Fatalf("after seed change: %s", got)
	}
	// No prev: fresh state (reset).
	rs8 := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 4}, actions: [drop]}\n")
	if got := fireSeq(rs8, 4, req); got != "0001" {
		t.Fatalf("fresh compile: %s", got)
	}
}

func TestPercentRNGCarriesOver(t *testing.T) {
	req := func(int) *Facts { return webReq("GET", "/", nil) }
	rule := "  - {name: pct, proxy: web, trigger: {percent: 30}, actions: [drop]}\n"
	want := "0000000000011000100100010010000010101000"
	rs := mustRuleSet(t, rule)
	got := fireSeq(rs, 20, req)
	rs = mustRuleSet(t, rule, rs)
	got += fireSeq(rs, 20, req)
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestWindowTrigger(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: win, proxy: web, trigger: {window: {on: 30s, off: 90s}}, actions: [drop]}\n")
	start := rs.byName["win"].st.created
	for _, tc := range []struct {
		off  time.Duration
		want bool
	}{{0, true}, {29 * time.Second, true}, {30 * time.Second, false}, {119 * time.Second, false},
		{120 * time.Second, true}, {151 * time.Second, false}, {-time.Hour, true}} {
		f := webReq("GET", "/", nil)
		f.Now = start.Add(tc.off)
		if got := len(rs.Evaluate(f)) > 0; got != tc.want {
			t.Errorf("at +%v fired=%v want %v", tc.off, got, tc.want)
		}
	}
}

func TestMatchFiltering(t *testing.T) {
	rs := mustRuleSet(t, `
  - name: m
    proxy: web
    match: {method: post, path: "/v1/charges*", host: "*.EXAMPLE.com", headers: {X-Tenant: "acme*"}}
    actions: [drop]
`)
	h := http.Header{"X-Tenant": {"acme-1"}}
	if len(rs.Evaluate(webReq("POST", "/v1/charges/1", h))) != 1 {
		t.Fatal("expected match")
	}
	for name, f := range map[string]*Facts{
		"method":    webReq("GET", "/v1/charges/1", h),
		"path":      webReq("POST", "/v2/charges", h),
		"header":    webReq("POST", "/v1/charges", http.Header{"X-Tenant": {"other"}}),
		"no header": webReq("POST", "/v1/charges", nil),
	} {
		if len(rs.Evaluate(f)) != 0 {
			t.Errorf("%s: unexpected match", name)
		}
	}
	other := webReq("POST", "/v1/charges/1", h)
	other.Host = "example.org"
	if len(rs.Evaluate(other)) != 0 {
		t.Error("host: unexpected match")
	}
	wrongProxy := webReq("POST", "/v1/charges/1", h)
	wrongProxy.Proxy = "rpc"
	if len(rs.Evaluate(wrongProxy)) != 0 {
		t.Error("other proxy matched")
	}
	wrongPhase := webReq("POST", "/v1/charges/1", h)
	wrongPhase.Phase = PhaseConn
	if len(rs.Evaluate(wrongPhase)) != 0 {
		t.Error("other phase matched")
	}
	if rs.Evaluate(nil) != nil {
		t.Error("nil facts")
	}
	var nilRS *RuleSet
	if nilRS.Evaluate(webReq("GET", "/", nil)) != nil {
		t.Error("nil RuleSet")
	}
}

func TestWildcardRulesRespectProtocolAndOrder(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: first, proxy: "*", actions: [{abort: {status: 503, code: 14}}]}
  - {name: mobile, proxy: "*", actions: [{profile: {name: 3g}}]}
  - {name: second, proxy: web, actions: [{delay: {ms: 5}}]}
`)
	fired := rs.Evaluate(webReq("GET", "/", nil))
	if len(fired) != 2 || fired[0].Rule.Name != "first" || fired[1].Rule.Name != "second" {
		t.Fatalf("fired = %+v", fired)
	}
	if fired[1].Actions[0].Delay.Dist != DistUniform {
		t.Error("delay dist default not applied")
	}
	if got := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement}); len(got) != 0 {
		t.Fatalf("abort rule fired on pg: %+v", got)
	}
	conn := rs.Evaluate(&Facts{Proxy: "raw", Protocol: ProtocolTCP, Phase: PhaseConn})
	if len(conn) != 1 || conn[0].Rule.Name != "mobile" {
		t.Fatalf("conn fired = %+v", conn)
	}
	acts := conn[0].Actions
	if len(acts) != 3 ||
		acts[0].Latency == nil || acts[0].Latency.MS != 75 || acts[0].Latency.Direction != DirectionBoth ||
		acts[1].Bandwidth == nil || acts[1].Bandwidth.Kbps != 1600 || acts[1].Bandwidth.Direction != DirectionDown ||
		acts[2].Bandwidth == nil || acts[2].Bandwidth.Kbps != 768 || acts[2].Bandwidth.Direction != DirectionUp {
		t.Fatalf("profile expansion = %+v %+v %+v", acts[0], acts[1], acts[2])
	}
	if !rs.Wants("raw", ProtocolTCP, PhaseConn) || rs.Wants("raw", ProtocolTCP, PhaseRequest) ||
		!rs.Wants("db", ProtocolPG, PhaseConn) || rs.Wants("db", ProtocolPG, PhaseStatement) {
		t.Fatal("Wants wrong")
	}
}

func TestDefaultsInFiredActions(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: l4, proxy: raw, match: {direction: up}, actions: [{latency: {ms: 5}}, {bandwidth: {kbps: 10, direction: down}}, {limit_data: {bytes: 5}}]}
  - {name: pge, proxy: db, actions: [{pg_error: {preset: admin_shutdown, message: custom}}]}
  - {name: pgs, proxy: db, actions: [{pg_error: {preset: too_many_connections}}]}
  - {name: pgc, proxy: db, actions: [{pg_error: {sqlstate: "XX000"}}]}
`)
	l4 := rs.Evaluate(&Facts{Proxy: "raw", Protocol: ProtocolTCP, Phase: PhaseConn})[0].Actions
	if l4[0].Latency.Direction != DirectionUp || l4[0].Latency.Dist != DistUniform ||
		l4[1].Bandwidth.Direction != DirectionDown || l4[2].LimitData.Direction != DirectionUp {
		t.Fatalf("l4 defaults: %+v %+v %+v", l4[0].Latency, l4[1].Bandwidth, l4[2].LimitData)
	}
	st := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement})
	if len(st) != 2 {
		t.Fatalf("statement fired %d", len(st))
	}
	pe := st[0].Actions[0].PGError
	if pe.SQLState != "57P01" || pe.Severity != SeverityFatal || pe.Phase != PhaseStatement || pe.Message != "custom" {
		t.Fatalf("admin_shutdown = %+v", pe)
	}
	pc := st[1].Actions[0].PGError
	if pc.SQLState != "XX000" || pc.Severity != SeverityError || pc.Phase != PhaseStatement || pc.Message == "" {
		t.Fatalf("custom = %+v", pc)
	}
	su := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStartup})
	if len(su) != 1 || su[0].Actions[0].PGError.SQLState != "53300" || su[0].Actions[0].PGError.Phase != PhaseStartup {
		t.Fatalf("startup = %+v", su)
	}
	// The config rule is unchanged (no defaults leaked into it).
	if rs.Rule("pge").Actions[0].PGError.SQLState != "" {
		t.Fatal("compiled defaults leaked into Rule")
	}
}

func TestParseFaultHeader(t *testing.T) {
	ip := func(n int) *int { return &n }
	cases := []struct {
		in           string
		abort, delay *int
	}{
		{"abort=503", ip(503), nil},
		{"delay=2000", nil, ip(2000)},
		{"abort=503,delay=100", ip(503), ip(100)},
		{" ABORT = 429 , Delay= 5 ", ip(429), ip(5)},
		{"abort=503,abort=502", ip(502), nil},
		{"abort=x", nil, nil},
		{"abort=", nil, nil},
		{"abort", nil, nil},
		{"abort=-1", nil, nil},
		{"abort=600", nil, nil},
		{"delay=3600001", nil, nil},
		{"delay=1e3", nil, nil},
		{"abort=99999999999999999999999", nil, nil},
		{"bogus=1,abort=500", ip(500), nil},
		{"", nil, nil},
		{",,,=,", nil, nil},
		{strings.Repeat("abort=500,", 200), nil, nil},
	}
	eq := func(a, b *int) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	for _, tc := range cases {
		got := ParseFaultHeader(tc.in)
		if !eq(got.Abort, tc.abort) || !eq(got.Delay, tc.delay) {
			t.Errorf("ParseFaultHeader(%q) = %v/%v", tc.in, got.Abort, got.Delay)
		}
	}
}

func TestHeaderTriggerOverrides(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: hdr, proxy: web, trigger: {header: X-Snag-Fault}, actions: [{delay: {ms: 10}}, {abort: {status: 500, headers: {A: b}}}]}
  - {name: ghdr, proxy: rpc, trigger: {header: x-snag-fault}, actions: [{abort: {code: 2}}]}
  - {name: any, proxy: "*", trigger: {header: x-other}, actions: [{delay: {ms: 1}}]}
`)
	if got := rs.Evaluate(webReq("GET", "/", nil)); len(got) != 0 {
		t.Fatal("fired without header")
	}
	if got := rs.Evaluate(webReq("GET", "/", http.Header{})); len(got) != 0 {
		t.Fatal("fired without header")
	}
	got := rs.Evaluate(webReq("GET", "/", http.Header{"X-Snag-Fault": {"abort=503,delay=2000"}}))
	if len(got) != 1 || got[0].Actions[0].Delay.MS != 2000 || got[0].Actions[1].Abort.Status != 503 {
		t.Fatalf("overrides not applied: %+v", got)
	}
	// Plain presence fires with configured values; malformed values are ignored.
	got = rs.Evaluate(webReq("GET", "/", http.Header{"X-Snag-Fault": {"abort=banana"}}))
	if len(got) != 1 || got[0].Actions[0].Delay.MS != 10 || got[0].Actions[1].Abort.Status != 500 {
		t.Fatalf("malformed header: %+v", got)
	}
	// abort=42 is not an HTTP status: ignored.
	got = rs.Evaluate(webReq("GET", "/", http.Header{"X-Snag-Fault": {"abort=42"}}))
	if got[0].Actions[1].Abort.Status != 500 {
		t.Fatal("invalid http status override applied")
	}
	// The compiled actions were not mutated by overrides.
	got = rs.Evaluate(webReq("GET", "/", http.Header{"X-Snag-Fault": {""}}))
	if got[0].Actions[0].Delay.MS != 10 || got[0].Actions[1].Abort.Status != 500 {
		t.Fatal("override leaked into compiled actions")
	}
	g := rs.Evaluate(&Facts{Proxy: "rpc", Protocol: ProtocolGRPC, Phase: PhaseRequest,
		Header: func(n string) (string, bool) {
			if strings.EqualFold(n, "x-snag-fault") {
				return "abort=14", true
			}
			return "", false
		}})
	if len(g) != 1 || *g[0].Actions[0].Abort.Code != 14 {
		t.Fatalf("grpc override: %+v", g)
	}
	if hs := rs.TriggerHeaders("web"); strings.Join(hs, ",") != "x-other,x-snag-fault" {
		t.Fatalf("TriggerHeaders(web) = %v", hs)
	}
	if hs := rs.TriggerHeaders("raw"); strings.Join(hs, ",") != "x-other" {
		t.Fatalf("TriggerHeaders(raw) = %v", hs)
	}
}

func TestRateLimit(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: rl, proxy: web, actions: [{rate_limit: {requests: 2, per: 1s}}]}\n")
	base := time.Unix(1_700_000_000, 0)
	at := func(d time.Duration) []Fired {
		f := webReq("GET", "/", nil)
		f.Now = base.Add(d)
		return rs.Evaluate(f)
	}
	if len(at(0)) != 0 || len(at(0)) != 0 {
		t.Fatal("first two requests limited")
	}
	got := at(0)
	if len(got) != 1 || got[0].Actions[0].RateLimit.Status != 429 || got[0].Actions[0].RateLimit.RetryAfterS != 1 {
		t.Fatalf("third request = %+v", got)
	}
	if len(at(500*time.Millisecond)) != 0 {
		t.Fatal("refilled token not granted")
	}
	if len(at(500*time.Millisecond)) != 1 {
		t.Fatal("bucket over capacity")
	}
	// Bucket state survives an unrelated edit (status change).
	rs = mustRuleSet(t, "  - {name: rl, proxy: web, actions: [{rate_limit: {requests: 2, per: 1s, status: 503, retry_after_s: 7}}]}\n", rs)
	got = at(500 * time.Millisecond)
	if len(got) != 1 || got[0].Actions[0].RateLimit.Status != 503 || got[0].Actions[0].RateLimit.RetryAfterS != 7 {
		t.Fatalf("after edit = %+v", got)
	}
}

func TestPanicMode(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: d, proxy: web, actions: [drop]}\n")
	p := rs.WithPanic(true)
	if !p.Panic() || rs.Panic() {
		t.Fatal("WithPanic must not modify the receiver")
	}
	if p.Evaluate(webReq("GET", "/", nil)) != nil || p.Wants("web", ProtocolHTTP, PhaseRequest) {
		t.Fatal("panic mode evaluated rules")
	}
	if len(rs.Evaluate(webReq("GET", "/", nil))) != 1 {
		t.Fatal("original RuleSet affected")
	}
	// Compile inherits panic from prev.
	next := mustRuleSet(t, "  - {name: d, proxy: web, actions: [drop]}\n", p)
	if !next.Panic() || next.Evaluate(webReq("GET", "/", nil)) != nil {
		t.Fatal("panic not inherited")
	}
	if off := next.WithPanic(false); len(off.Evaluate(webReq("GET", "/", nil))) != 1 {
		t.Fatal("panic off did not restore evaluation")
	}
	if next.Version() != 1 || next.Seed() != 42 {
		t.Fatal("Version/Seed")
	}
}

func TestEvaluateRace(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: a, proxy: web, trigger: {percent: 50}, scope: connection, actions: [{rate_limit: {requests: 5, per: 1s}}]}
  - {name: b, proxy: web, trigger: {every_nth: 3}, scope: route, actions: [drop]}
`)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				f := webReq("GET", "/x"+string(rune('a'+i%5)), nil)
				f.ConnID = uint64(w*10 + i%3)
				rs.Evaluate(f)
				if i%50 == 0 {
					rs.ForgetConn(f.ConnID)
				}
			}
		}(w)
	}
	wg.Wait()
}

func BenchmarkEvaluate(b *testing.B) {
	rs := mustRuleSet(b, `
  - {name: a, proxy: web, match: {method: POST, path: "/v1/charges*"}, trigger: {every_nth: 4}, actions: [{delay: {ms: 1}}]}
  - {name: b, proxy: web, match: {path: "/v2/*"}, trigger: {percent: 5}, actions: [drop]}
`)
	f := webReq("POST", "/v1/charges/abc", nil)
	b.ReportAllocs()
	for b.Loop() {
		rs.Evaluate(f)
	}
}

func TestWildcardSkipsPassthroughProxies(t *testing.T) {
	c, err := Load([]byte(base + `rules:
  - {name: stmt, proxy: "*", actions: [{pg_delay: {ms: 1}}]}
  - {name: l4, proxy: "*", actions: [{latency: {ms: 1}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := rs.Evaluate(&Facts{Proxy: "dbtls", Protocol: ProtocolPG, Phase: PhaseStatement}); len(got) != 0 {
		t.Fatalf("statement rule fired on passthrough proxy: %+v", got)
	}
	if rs.Wants("dbtls", ProtocolPG, PhaseStatement) || !rs.Wants("db", ProtocolPG, PhaseStatement) {
		t.Fatal("Wants ignores passthrough")
	}
	if got := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement}); len(got) != 1 {
		t.Fatalf("statement rule on deny proxy: %+v", got)
	}
	if got := rs.Evaluate(&Facts{Proxy: "dbtls", Protocol: ProtocolPG, Phase: PhaseConn}); len(got) != 1 {
		t.Fatalf("conn rule on passthrough proxy: %+v", got)
	}
}

func TestEmptyScopeIsRuleScope(t *testing.T) {
	// A rule built without ApplyDefaults (scope "") counts like scope rule
	// and keeps its state when later recompiled with scope "rule".
	c, err := Load([]byte(evalProxies + "  - {name: n, proxy: web, trigger: {every_nth: 2}, actions: [drop]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	c.Rules[0].Scope = ""
	rs1, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	if fireSeq(rs1, 1, func(int) *Facts { return webReq("GET", "/", nil) }) != "0" {
		t.Fatal("first request fired")
	}
	c.Rules[0].Scope = ScopeRule
	rs2, err := Compile(c, 2, rs1)
	if err != nil {
		t.Fatal(err)
	}
	if fireSeq(rs2, 1, func(int) *Facts { return webReq("GET", "/", nil) }) != "1" {
		t.Fatal("state did not carry over from scope \"\" to scope rule")
	}
}

func TestPGStartupSeverityDefault(t *testing.T) {
	rs := mustRuleSet(t, `
  - {name: s, proxy: db, actions: [{pg_error: {sqlstate: "53300", phase: startup}}]}
  - {name: e, proxy: db, actions: [{pg_error: {sqlstate: "53300", phase: startup, severity: ERROR}}]}
  - {name: q, proxy: db, actions: [{pg_error: {sqlstate: "40001"}}]}
`)
	su := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStartup})
	if len(su) != 2 || su[0].Actions[0].PGError.Severity != SeverityFatal {
		t.Fatalf("startup default severity: %+v", su)
	}
	if su[1].Actions[0].PGError.Severity != SeverityError {
		t.Fatal("explicit severity overridden")
	}
	st := rs.Evaluate(&Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement})
	if len(st) != 1 || st[0].Actions[0].PGError.Severity != SeverityError {
		t.Fatalf("statement default severity: %+v", st)
	}
}

func TestEveryNthConcurrentKeyed(t *testing.T) {
	// Route and connection scopes count under the rule mutex; totals must
	// be exact per key even under contention.
	const (
		workers = 16
		per     = 996
		n       = 3
	)
	for _, scope := range []string{"route", "connection"} {
		rs := mustRuleSet(t, "  - {name: nth, proxy: web, trigger: {every_nth: 3}, scope: "+scope+", actions: [drop]}\n")
		var fired atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < per; i++ {
					// Two keys (routes or connections) shared by all workers.
					f := webReq("GET", "/k"+string(rune('0'+i%2)), nil)
					f.ConnID = uint64(i % 2)
					if len(rs.Evaluate(f)) > 0 {
						fired.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		// Each key sees workers*per/2 events (an exact multiple of n).
		perKey := int64(workers * per / 2)
		if got, want := fired.Load(), 2*(perKey/n); got != want {
			t.Fatalf("scope %s: fired %d, want %d", scope, got, want)
		}
	}
}

func TestCompileNilConfig(t *testing.T) {
	_, err := Compile(nil, 1)
	var ve ValidationErrors
	if err == nil || !errors.As(err, &ve) {
		t.Fatalf("Compile(nil) = %v (%T), want ValidationErrors", err, err)
	}
}

var emptyHeaderCases = []struct {
	path string
	h    http.Header
	want string
}{
	{"/x", http.Header{"X-A": {"v"}}, ""},
	{"/x", http.Header{"X-A": {""}}, "a"},
	{"/x", http.Header{}, ""},
	{"/ab", http.Header{"X-B": {"v"}}, ""},
	{"/ab", http.Header{"X-B": {""}}, "b"},
}

// A header pattern "" matches only a present, empty header. It once had
// no glob of its own: alone it panicked, beside a path glob it reused that
// glob's result.
func TestEmptyHeaderGlob(t *testing.T) {
	if g := MustCompileGlob("", false); !g.Match("") || g.Match("v") {
		t.Fatal("the glob \"\" no longer matches only \"\"")
	}
	rs := mustRuleSet(t, `
  - {name: a, proxy: web, match: {headers: {X-A: ""}}, actions: [drop]}
  - {name: b, proxy: web, match: {path: "/a*", headers: {X-B: ""}}, actions: [drop]}
`)
	for _, c := range emptyHeaderCases {
		got := ""
		if fired := rs.Evaluate(webReq("GET", c.path, c.h)); len(fired) > 0 {
			got = fired[0].Rule.Name
		}
		if got != c.want {
			t.Errorf("rules: %s %v fired %q, want %q", c.path, c.h, got, c.want)
		}
	}
}

//go:build integration

package integration

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// decisionRun starts snag with seed, sends identical sequential traffic and
// returns the per-request decision sequence read back with
// "snag log --json" (kind and rules, in seq order) and the statuses the
// client saw.
func decisionRun(t *testing.T, up *httpUpstream, seed int) (decisions []string, statuses []int) {
	t.Helper()
	snag := startSnag(t, httpProxyConfig(seed, up.Addr(), `
  - name: flaky-a
    proxy: web
    match: { path: "/a*" }
    trigger: { percent: 40 }
    actions:
      - abort: { status: 503 }
  - name: jitter-any
    proxy: web
    trigger: { percent: 25 }
    actions:
      - set_headers: { response: { x-snag-touched: "1" } }
`))
	defer snag.Stop()
	hc := httpClient(t)
	base := "http://" + snag.Addr("web")
	const n = 120
	for i := 0; i < n; i++ {
		path := "/a"
		if i%3 == 2 {
			path = "/b"
		}
		st, _, _, err := get(t, hc, fmt.Sprintf("%s%s?i=%d", base, path, i), nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		statuses = append(statuses, st)
	}
	out := snag.CLI("log", "--json", "--limit", "10000", "--proxy", "web")
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var lastSeq uint64
	for sc.Scan() {
		var e client.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("snag log --json line is not an event: %v: %s", err, sc.Text())
		}
		if e.Seq <= lastSeq {
			t.Fatalf("snag log --json not in seq order: %d after %d", e.Seq, lastSeq)
		}
		lastSeq = e.Seq
		if e.Kind != client.KindFault && e.Kind != client.KindPass {
			continue
		}
		var rs []string
		for _, a := range e.Applied {
			rs = append(rs, a.Rule+"/"+a.Action)
		}
		decisions = append(decisions, e.Kind+"("+strings.Join(rs, ",")+")@"+e.Path)
	}
	if len(decisions) != n {
		t.Fatalf("got %d decisions from snag log, want %d", len(decisions), n)
	}
	return decisions, statuses
}

func TestDeterminism(t *testing.T) {
	up := startHTTPUpstream(t)
	d1, s1 := decisionRun(t, up, 42)
	d2, s2 := decisionRun(t, up, 42)
	d3, s3 := decisionRun(t, up, 43)

	faults := 0
	for i := range d1 {
		if d1[i] != d2[i] {
			t.Errorf("same seed, request %d: %s vs %s", i, d1[i], d2[i])
		}
		if strings.HasPrefix(d1[i], "fault") {
			faults++
		}
	}
	if fmt.Sprint(s1) != fmt.Sprint(s2) {
		t.Errorf("same seed, different client-visible statuses")
	}
	if faults == 0 || faults == len(d1) {
		t.Fatalf("degenerate decision sequence (%d faults of %d)", faults, len(d1))
	}
	diff := 0
	for i := range d1 {
		if d1[i] != d3[i] {
			diff++
		}
	}
	if diff == 0 || fmt.Sprint(s1) == fmt.Sprint(s3) {
		t.Errorf("seeds 42 and 43 produced identical decisions")
	}
	t.Logf("seed 42: %d faults of %d requests; seed 43 differs in %d decisions", faults, len(d1), diff)
}

// redisDecisionRun starts snag with seed in front of the test server, sends
// the same commands on one connection and returns the positions (by
// request ID order) of the faulted commands and the replies the client saw.
func redisDecisionRun(t *testing.T, srv redisServer, seed int) (faulted []int, replies []string) {
	t.Helper()
	p := startSnag(t, yamlf(`version: 1
seed: %d
proxies:
  - { name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: "%s" }
rules:
  - name: flaky-get
    proxy: cache
    match: { redis_command: get }
    trigger: { percent: 40 }
    actions:
      - redis_error: { preset: redis_loading }
  - name: flaky-any
    proxy: cache
    trigger: { percent: 15 }
    actions:
      - redis_miss
`, seed, srv.addr))
	defer p.Stop()
	e := &redisEnv{srv: srv, snag: p, addr: p.Addr("cache")}
	c := e.dial(t, 2)
	k := e.key(t, "k")
	c.expect("+OK\r\n", "SET", k, "v")
	since := e.lastSeq(t)
	const n = 150
	for i := 0; i < n; i++ {
		if i%3 == 2 {
			replies = append(replies, c.do("EXISTS", k))
		} else {
			replies = append(replies, c.do("GET", k))
		}
	}
	evs := e.waitEvents(t, since, n, func(ev client.Event) bool {
		return ev.Kind == client.KindFault || ev.Kind == client.KindPass
	})
	if len(evs) != n {
		t.Fatalf("%d terminal events, want %d", len(evs), n)
	}
	slices.SortFunc(evs, func(a, b client.Event) int { return cmp.Compare(a.ReqID, b.ReqID) })
	for i, ev := range evs {
		if ev.Kind == client.KindFault {
			faulted = append(faulted, i)
		}
	}
	return faulted, replies
}

// TestRedisDeterminism checks that the same seed and the same command
// sequence fault the same commands, and that another seed does not.
func TestRedisDeterminism(t *testing.T) {
	srv := redisFromEnv(t)
	f1, r1 := redisDecisionRun(t, srv, 42)
	f2, r2 := redisDecisionRun(t, srv, 42)
	f3, r3 := redisDecisionRun(t, srv, 43)
	if !slices.Equal(f1, f2) {
		t.Errorf("same seed, faulted positions differ:\n%v\n%v", f1, f2)
	}
	if !slices.Equal(r1, r2) {
		t.Errorf("same seed, client-visible replies differ")
	}
	if len(f1) == 0 || len(f1) == len(r1) {
		t.Fatalf("degenerate decision sequence (%d faults of %d)", len(f1), len(r1))
	}
	if slices.Equal(f1, f3) || slices.Equal(r1, r3) {
		t.Errorf("seeds 42 and 43 faulted the same commands")
	}
	t.Logf("seed 42: %d of %d commands faulted", len(f1), len(r1))
}

// mysqlDecisionRun starts snag with seed in front of srv, runs the same
// statements on one connection and returns each statement's decision (kind
// and applied rules, by request ID order) and the answers the client saw.
func mysqlDecisionRun(t *testing.T, srv mysqlServer, seed int) (decisions, replies []string) {
	t.Helper()
	p := startSnag(t, yamlf(`version: 1
seed: %d
proxies:
  - { name: db, protocol: mysql, listen: "127.0.0.1:0", upstream: "%s" }
rules:
  - name: flaky-select
    proxy: db
    match: { statement: "^select" }
    trigger: { percent: 40 }
    actions:
      - mysql_error: { preset: mysql_deadlock }
  - name: flaky-any
    proxy: db
    trigger: { percent: 15 }
    actions:
      - mysql_delay: { ms: 1 }
`, seed, srv.addr))
	defer p.Stop()
	c, err := mysqltest.Dial(p.Addr("db"), mysqltest.Config{User: srv.user, Password: srv.pass})
	if err != nil {
		t.Fatalf("login through snag: %v", err)
	}
	defer c.Close()
	const n = 150
	for i := 0; i < n; i++ {
		sql := fmt.Sprintf("SELECT %d", i)
		if i%3 == 2 {
			sql = fmt.Sprintf("DO %d", i)
		}
		res, err := c.Query(sql)
		switch {
		case err != nil:
			replies = append(replies, err.Error())
		case len(res.Rows) == 1:
			replies = append(replies, strings.Join(textRow(t, res.Rows[0]), ","))
		default:
			replies = append(replies, "ok")
		}
	}
	var evs []client.Event
	waitFor(t, "a terminal event per statement", func() bool {
		all, err := p.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "db", Limit: 10000})
		if err != nil {
			t.Fatal(err)
		}
		evs = evs[:0]
		for _, ev := range all {
			if ev.Kind == client.KindFault || ev.Kind == client.KindPass {
				evs = append(evs, ev)
			}
		}
		return len(evs) >= n
	})
	if len(evs) != n {
		t.Fatalf("%d terminal events, want %d", len(evs), n)
	}
	slices.SortFunc(evs, func(a, b client.Event) int { return cmp.Compare(a.ReqID, b.ReqID) })
	for _, ev := range evs {
		var rs []string
		for _, a := range ev.Applied {
			rs = append(rs, a.Rule+"/"+a.Action)
		}
		decisions = append(decisions, ev.Kind+"("+strings.Join(rs, ",")+")")
	}
	return decisions, replies
}

// TestMySQLDeterminism checks on each server that the same seed and the
// same statements give the same decisions and answers, and that another
// seed does not.
func TestMySQLDeterminism(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		d1, r1 := mysqlDecisionRun(t, srv, 42)
		d2, r2 := mysqlDecisionRun(t, srv, 42)
		d3, r3 := mysqlDecisionRun(t, srv, 43)
		if !slices.Equal(d1, d2) {
			t.Errorf("same seed, decisions differ:\n%v\n%v", d1, d2)
		}
		if !slices.Equal(r1, r2) {
			t.Errorf("same seed, client-visible answers differ:\n%v\n%v", r1, r2)
		}
		errs := 0
		for _, r := range r1 {
			if strings.Contains(r, "1213") {
				errs++
			}
		}
		if errs == 0 || errs == len(r1) {
			t.Fatalf("degenerate decision sequence (%d errors of %d)", errs, len(r1))
		}
		if slices.Equal(d1, d3) || slices.Equal(r1, r3) {
			t.Errorf("seeds 42 and 43 made the same decisions")
		}
		t.Logf("seed 42: %d of %d statements failed with 1213", errs, len(r1))
	})
}

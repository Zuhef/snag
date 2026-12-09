package proxy

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

func compileYAML(t *testing.T, doc string, version uint64, prev *rules.RuleSet) *rules.RuleSet {
	t.Helper()
	cfg, err := rules.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ApplyDefaults()
	var rs *rules.RuleSet
	if prev != nil {
		rs, err = rules.Compile(cfg, version, prev)
	} else {
		rs, err = rules.Compile(cfg, version)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// TestShaperNeverGoesBackToAnOlderRuleSet: a lane that loaded the
// previous RuleSet just before another lane switched the shaper to the
// current one must not switch it back. Going back would drop the decision
// for a rule added since, which the next switch would then make again,
// counting its trigger twice (here first_n: 1, so the rule would stop
// applying to the only connection it was decided for).
func TestShaperNeverGoesBackToAnOlderRuleSet(t *testing.T) {
	const proxies = "seed: 1\nproxies: [{name: p, protocol: tcp, listen: \"127.0.0.1:0\", upstream: \"127.0.0.1:1\"}]\n"
	rs1 := compileYAML(t, proxies+"rules: []\n", 1, nil)
	rs2 := compileYAML(t, proxies+"rules:\n  - {name: lag, proxy: p, trigger: {first_n: 1}, actions: [{latency: {ms: 100}}]}\n", 2, rs1)

	var cur atomic.Pointer[rules.RuleSet]
	cur.Store(rs1)
	var stale atomic.Int32 // number of upcoming loads that return rs1
	load := func() *rules.RuleSet {
		if stale.Load() > 0 {
			stale.Add(-1)
			return rs1
		}
		return cur.Load()
	}
	sh, _ := newShaper("p", rules.ProtocolTCP, 1, load, func(events.Event) {}, rs1)
	if p, _ := sh.Params(); p.Up.LatencyMS != 0 {
		t.Fatalf("latency before the rule exists: %d", p.Up.LatencyMS)
	}
	cur.Store(rs2)
	if p, _ := sh.Params(); p.Up.LatencyMS != 100 {
		t.Fatalf("latency after the rule was added: %d", p.Up.LatencyMS)
	}
	stale.Store(1) // the next load observes the previous RuleSet once
	sh.Params()
	if p, _ := sh.Params(); p.Up.LatencyMS != 100 || p.Down.LatencyMS != 100 {
		t.Fatalf("latency after a stale load: up %d down %d, want 100", p.Up.LatencyMS, p.Down.LatencyMS)
	}
}

// TestBuildListenCommit covers the split of Prepare: Build binds nothing,
// Commit refuses an unbound proxy, Listen binds, and Abort releases a
// built proxy whether or not it is bound.
func TestBuildListenCommit(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))

	pp, err := e.m.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	if pp.Addr() != "" {
		t.Fatalf("Build bound %s", pp.Addr())
	}
	if err := e.m.Commit(pp); err == nil || e.m.Running("p") {
		t.Fatalf("Commit of an unbound proxy: err %v, running %v", err, e.m.Running("p"))
	}

	pp, err = e.m.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	pp.Abort() // unbound
	if err := pp.Listen(); err == nil {
		t.Fatal("Listen after Abort succeeded")
	}

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	bad := spec
	bad.Listen = busy.Addr().String()
	pp, err = e.m.Build(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := pp.Listen(); err == nil {
		t.Fatal("Listen on a busy port succeeded")
	}
	pp.Abort()

	pp, err = e.m.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := pp.Listen(); err != nil {
		t.Fatal(err)
	}
	if err := pp.Listen(); err == nil {
		t.Fatal("second Listen succeeded")
	}
	if err := e.m.Commit(pp); err != nil {
		t.Fatal(err)
	}
	rtt(t, dial(t, pp.Addr()))
}

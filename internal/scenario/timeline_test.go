package scenario

import (
	"reflect"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// base is a fixed config for scenarios: an http, a tcp and a pg proxy and
// rules of every phase, all off until a scenario enables them.
const base = `seed: 7
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:1", upstream: "a:1"}
  - {name: raw, protocol: tcp, listen: "127.0.0.1:2", upstream: "a:1"}
  - {name: db, protocol: pg, listen: "127.0.0.1:3", upstream: "a:1"}
rules:
  - {name: shed, proxy: web, enabled: false, match: {path: /api/*}, actions: [{abort: {status: 503}}]}
  - {name: slowweb, proxy: web, enabled: false, trigger: {percent: 50}, actions: [{delay: {ms: 100}}]}
  - {name: stream, proxy: web, enabled: false, actions: [{sse_delay: {first_ms: 10, each_ms: 5}}]}
  - {name: lag, proxy: raw, enabled: false, actions: [{latency: {ms: 5}}]}
  - {name: cut, proxy: '*', enabled: false, trigger: {every_nth: 3}, actions: [{reset_peer: {after_ms: 100}}]}
  - {name: slow, proxy: db, enabled: false, actions: [{pg_delay: {ms: 50}}]}
  - {name: lock, proxy: db, enabled: false, match: {statement: '^update'}, actions: [{pg_error: {sqlstate: '40P01'}}]}
  - {name: auth, proxy: db, enabled: false, actions: [{pg_error: {sqlstate: '53300', phase: startup}}]}
  - {name: steady, proxy: web, actions: [{set_headers: {response: {X-Snag: '1'}}}]}
`

func load(t testing.TB, scenarios string) *rules.Config {
	t.Helper()
	c, err := rules.Load([]byte(base + "scenarios:\n" + scenarios))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// checkSegments checks the invariants of a timeline's segments.
func checkSegments(t testing.TB, tl *Timeline) {
	t.Helper()
	ph := tl.Scenario.Phases
	if len(tl.Segments) != len(ph) || len(tl.Segments) > rules.MaxScenarioPhases {
		t.Fatalf("%d segments for %d phases", len(tl.Segments), len(ph))
	}
	var total time.Duration
	for g, s := range tl.Segments {
		if s.Phase != g || s.Start != total {
			t.Fatalf("segment %d = %+v; want phase %d from %v", g, s, g, total)
		}
		d := ph[g].Duration.D()
		if s.End == 0 {
			if g != len(ph)-1 || d != 0 {
				t.Fatalf("unbounded segment %d of %d", g, len(ph))
			}
			continue
		}
		if s.End-s.Start != d || d <= 0 {
			t.Fatalf("segment %d = %+v; want duration %v", g, s, d)
		}
		total += d
	}
	if n := len(tl.Segments); n > 0 {
		if last := tl.Segments[n-1]; last.End != 0 && last.End != total {
			t.Fatalf("timeline ends at %v; durations sum to %v", last.End, total)
		}
	}
}

func TestFreeze(t *testing.T) {
	c := load(t, `  - name: s
    phases:
      - {name: a, duration: 1s, enable: [shed]}
      - {name: b, duration: 2m, enable: [lag], set: {slow: {actions: [{pg_delay: {ms: 9}}]}}}
      - {name: c, enable: [shed, auth]}
  - name: bounded
    phases: [{name: a, duration: 1s}, {name: b, duration: 1h}]
`)
	tl := Freeze(&c.Scenarios[0])
	checkSegments(t, tl)
	want := []Segment{{0, time.Second, 0}, {time.Second, time.Second + 2*time.Minute, 1}, {time.Second + 2*time.Minute, 0, 2}}
	if !reflect.DeepEqual(tl.Segments, want) {
		t.Fatalf("segments = %v", tl.Segments)
	}
	if !reflect.DeepEqual(tl.Managed, []string{"auth", "lag", "shed", "slow"}) {
		t.Fatalf("managed = %v", tl.Managed)
	}
	for off, g := range map[time.Duration]int{-1: 0, 0: 0, time.Second - 1: 0, time.Second: 1, 2*time.Minute + time.Second: 2, 1000 * time.Hour: 2} {
		if got := tl.At(off); got != g {
			t.Errorf("At(%v) = %d; want %d", off, got, g)
		}
	}

	b := Freeze(&c.Scenarios[1])
	checkSegments(t, b)
	// An empty list, not nil, so a view says "managed": [].
	if b.Managed == nil || len(b.Managed) != 0 || b.At(time.Hour+time.Second-1) != 1 || b.At(time.Hour+time.Second) != 2 {
		t.Fatalf("bounded timeline: %+v, At(end) = %d", b, b.At(time.Hour+time.Second))
	}

	// The timeline is a copy: later edits of the definition do not reach it.
	c.Scenarios[0].Phases[1].Enable[0] = "shed"
	c.Scenarios[0].Phases[1].Set["slow"].Actions[0].PGDelay.MS = 1
	c.Scenarios[0].Phases[1].Set["lock"] = rules.RuleOverride{}
	if p := tl.Scenario.Phases[1]; p.Enable[0] != "lag" || p.Set["slow"].Actions[0].PGDelay.MS != 9 || len(p.Set) != 1 {
		t.Fatal("Freeze shares memory with the definition")
	}
}

func TestOverlay(t *testing.T) {
	c := load(t, `  - name: s
    phases:
      - {name: a, duration: 1s, enable: [shed, lock], set: {shed: {actions: [{abort: {status: 500}}]}, slow: {trigger: {percent: 5}}}}
      - {name: b, enable: [slow]}
`)
	tl := Freeze(&c.Scenarios[0])
	ov := tl.Overlay(0)
	if len(ov) != 3 {
		t.Fatalf("overlay = %v", ov)
	}
	for name, on := range map[string]bool{"shed": true, "lock": true, "slow": false} {
		if r := ov[name]; r.Enabled != on || r.Scenario != "s" || r.ScenarioPhase != "a" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if ov["shed"].Override == nil || ov["lock"].Override != nil {
		t.Fatal("overrides not taken from the phase's set")
	}

	rs, err := rules.CompileOverlay(c, ov, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	shed, slow := rs.Rule("shed"), rs.Rule("slow")
	if !shed.Enabled || shed.Actions[0].Abort.Status != 500 || shed.Match.Path != "/api/*" {
		t.Fatalf("shed = %+v", shed)
	}
	if slow.Enabled || *slow.Trigger.Percent != 5 {
		t.Fatalf("slow = %+v", slow)
	}
	if r := rs.Rule("steady"); !reflect.DeepEqual(*r, c.Rules[8]) {
		t.Fatalf("unmanaged rule changed: %+v", r)
	}

	// The base is read at every compile: an edit of a field the phase
	// does not override shows through.
	c.Rules[0].Match.Path = "/v2/*"
	rs, err = rules.RecompileOverlay(c, ov, 3, rs)
	if err != nil {
		t.Fatal(err)
	}
	if shed := rs.Rule("shed"); shed.Match.Path != "/v2/*" || shed.Actions[0].Abort.Status != 500 {
		t.Fatalf("shed after a base edit = %+v", shed)
	}

	if ov := tl.Overlay(1); !ov["slow"].Enabled || ov["shed"].Enabled || ov["slow"].Override != nil || ov["slow"].ScenarioPhase != "b" {
		t.Fatalf("overlay of b = %v", ov)
	}
}

package scenario

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// sweep compiles every segment of every scenario of c, in timeline order
// with the previous RuleSet as prev, through both overlay paths, and
// checks that they agree with each other and with the overlay.
func sweep(t testing.TB, c *rules.Config) {
	t.Helper()
	var prev *rules.RuleSet
	v := uint64(1)
	for i := range c.Scenarios {
		tl := Freeze(&c.Scenarios[i])
		checkSegments(t, tl)
		for g := range tl.Segments {
			ov := tl.Overlay(g)
			v++
			a, err := rules.CompileOverlay(c, ov, v, prev)
			if err != nil {
				t.Fatalf("scenario %d segment %d: CompileOverlay: %v", i, g, err)
			}
			b, err := rules.RecompileOverlay(c, ov, v, prev)
			if err != nil {
				t.Fatalf("scenario %d segment %d: RecompileOverlay: %v", i, g, err)
			}
			if !reflect.DeepEqual(a.Rules(), b.Rules()) {
				t.Fatalf("scenario %d segment %d: the two paths compiled different rules", i, g)
			}
			for k, r := range a.Rules() {
				o, managed := ov[r.Name]
				as, ap := a.Owner(r.Name)
				bs, bp := b.Owner(r.Name)
				if as != o.Scenario || ap != o.ScenarioPhase || bs != as || bp != ap {
					t.Fatalf("scenario %d segment %d: owner of %s = %q/%q and %q/%q", i, g, r.Name, as, ap, bs, bp)
				}
				if managed && r.Enabled != o.Enabled || !managed && !reflect.DeepEqual(*r, c.Rules[k]) {
					t.Fatalf("scenario %d segment %d: rule %s = %+v", i, g, r.Name, r)
				}
			}
			prev = a
		}
	}
}

// overrides are shape-keeping overrides of the base rules.
var overrides = map[string][]string{
	"shed":    {"{actions: [{abort: {status: 500}}]}", "{match: {path: /v2/*, headers: {X-A: b*}}}", "{trigger: {every_nth: 2}}", "{scope: connection}"},
	"slowweb": {"{actions: [{delay: {ms: 5}}, {set_headers: {response: {X-B: c}}}]}", "{match: {method: POST}}"},
	"stream":  {"{actions: [{sse_delay: {first_ms: 1}}]}", "{trigger: {first_n: 2}}"},
	"lag":     {"{actions: [{latency: {ms: 50}}]}", "{trigger: {percent: 10}}"},
	"cut":     {"{actions: [{reset_peer: {after_ms: 10}}]}"},
	"slow":    {"{actions: [{pg_delay: {ms: 500}}]}", "{match: {statement: '^select'}}"},
	"lock":    {"{match: {statement: '^delete'}}", "{match: {statement: '^update'}, trigger: {after_n: 1}}"},
	"auth":    {"{actions: [{pg_error: {sqlstate: '28P01', phase: startup}}]}"},
}

// genScenarios returns a random scenarios section over base.
func genScenarios(r *rand.Rand) string {
	names := []string{"shed", "slowweb", "stream", "lag", "cut", "slow", "lock", "auth"}
	var b strings.Builder
	for i := range 1 + r.IntN(3) {
		fmt.Fprintf(&b, "  - name: s%d\n    phases:\n", i)
		n := 1 + r.IntN(6)
		for j := range n {
			fmt.Fprintf(&b, "      - {name: p%d", j)
			if j < n-1 || r.IntN(2) == 0 {
				fmt.Fprintf(&b, ", duration: %ds", 1+r.IntN(90))
			}
			var enable, set []string
			for _, name := range names {
				if r.IntN(3) == 0 {
					enable = append(enable, name)
				}
				if r.IntN(4) == 0 {
					o := overrides[name]
					set = append(set, name+": "+o[r.IntN(len(o))])
				}
			}
			fmt.Fprintf(&b, ", enable: [%s], set: {%s}}\n", strings.Join(enable, ", "), strings.Join(set, ", "))
		}
	}
	return b.String()
}

func TestSegmentSweep(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		sweep(t, load(t, genScenarios(r)))
	}
}

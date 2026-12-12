package scenario

import (
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// FuzzScenarioTimeline fuzzes the scenarios section of a config over a
// fixed set of proxies and rules. Every config that loads must flatten
// into a valid timeline whose every segment compiles.
func FuzzScenarioTimeline(f *testing.F) {
	for _, s := range []string{
		"  - {name: s, phases: [{name: a}]}\n",
		"  - {name: s, max_duration: 1h, phases: [{name: a, duration: 1s, enable: [shed, lag, slow, auth]}, {name: b, enable: [stream, cut]}]}\n",
		"  - {name: s, phases: [{name: a, duration: 24h, enable: [lock], set: {lock: {match: {statement: '^(select|update)'}, scope: route}}}, {name: b, duration: 1s, set: {shed: {actions: [{abort: {status: 500}}]}}}]}\n",
		"  - {name: s, phases: [{name: a, set: {stream: {actions: [{sse_delay: {first_ms: 1}}]}, slowweb: {trigger: {header: X-Fault}}}}]}\n",
		"  - {name: a, phases: [{name: a, enable: [shed]}]}\n  - {name: b, phases: [{name: b, duration: 2s, enable: [shed]}, {name: c, enable: []}]}\n",
		"  - {name: s, phases: [{name: a, set: {lag: {actions: [{pg_delay: {ms: 1}}]}}}]}\n",
		"  - {name: s, phases: [{name: a, duration: 0s}, {name: b}]}\n",
		"  - {name: s, phases: [{name: a, set: {slow: {match: {statement: '(?P<'}}}}]}\n",
		"[]\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := rules.Load(append([]byte(base+"scenarios:\n"), data...))
		if err != nil {
			return
		}
		sweep(t, c)
	})
}

package rules

import (
	"fmt"
	"strings"
	"testing"
)

// limitShapes are the shapes of limitsDoc.
var limitShapes = []string{"globs", "match", "paths", "actions"}

// limitsDoc is one large rule with MaxScenarioOverrides overrides of it,
// as a document Load accepts. globs: 64 header globs of 1001 characters,
// and every override sets the trigger; match: 64 header globs of 249
// characters, and every override sets that match through an alias (near
// the largest a*...b glob the 16 MiB alias expansion cap lets through);
// paths: the same with 240 characters, and every override sets its own
// path with those headers; actions: 5000 abort headers and 5000 json_mutate keys, and every
// override sets the trigger.
func limitsDoc(shape string) string {
	var b strings.Builder
	b.WriteString("version: 1\nproxies: [{name: web, protocol: http, listen: ':0', upstream: '127.0.0.1:1'}]\nrules:\n- name: big\n  proxy: web\n")
	if shape == "actions" {
		b.WriteString("  actions:\n  - abort:\n      status: 503\n      headers:\n")
		for i := range 5000 {
			fmt.Fprintf(&b, "        x-h%d: v\n", i)
		}
		b.WriteString("  - json_mutate:\n      set:\n")
		for i := range 5000 {
			fmt.Fprintf(&b, "        k%d: %d\n", i, i)
		}
	} else {
		stars := 500
		switch shape {
		case "match":
			stars = 124
		case "paths":
			stars = 119
		}
		b.WriteString("  match: &m\n    headers: &h\n")
		for i := range MaxMatchHeaders {
			fmt.Fprintf(&b, "      x-h%d: '%sb'\n", i, strings.Repeat("a*", stars))
		}
		b.WriteString("  actions: [{abort: {status: 503}}]\n")
	}
	b.WriteString("scenarios:\n")
	for n := range MaxScenarioOverrides {
		p := n % MaxScenarioPhases
		if p == 0 {
			fmt.Fprintf(&b, "- name: s%d\n  phases:\n", n/MaxScenarioPhases)
		}
		set := fmt.Sprintf("{trigger: {percent: %d}}", 1+n%99)
		switch shape {
		case "match":
			set = "{match: *m}"
		case "paths":
			set = fmt.Sprintf("{match: {path: /p%d, headers: *h}}", n)
		}
		fmt.Fprintf(&b, "  - {name: p%d, duration: 1s, set: {big: %s}}\n", p, set)
	}
	return b.String()
}

// limitsConfig loads limitsDoc(shape).
func limitsConfig(tb testing.TB, shape string) *Config {
	tb.Helper()
	c, err := Load([]byte(limitsDoc(shape)))
	if err != nil {
		tb.Fatalf("%s: %v", shape, err)
	}
	return c
}

func BenchmarkValidateScenarioLimits(b *testing.B) {
	for _, shape := range limitShapes {
		c := limitsConfig(b, shape)
		b.Run(shape, func(b *testing.B) {
			for b.Loop() {
				if err := c.Validate(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

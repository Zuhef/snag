package api

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
)

// FuzzTopLevelKeys feeds arbitrary documents to the /v1/validate shape
// detection, which parses YAML outside rules.DecodeYAML.
func FuzzTopLevelKeys(f *testing.F) {
	for _, s := range []string{
		"version: 1\n", `{"actions":[]}`, "a: &a [*a]", "? [a]\n: b", "- 1\n- 2", "x: [[[[", "\x00\xff",
		"a: &a [x,x]\nb: &b [*a,*a]\nc: [*b,*b]\n", "!!binary aGk=", "%YAML 1.1\n---\na: b", `{"phases":[]}`, `{"responses":[]}`, "null",
	} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Fuzz(func(t *testing.T, data []byte, isYAML bool) {
		keys, ok := topLevelKeys(data, isYAML)
		if !ok && keys != nil {
			t.Fatal("keys without ok")
		}
		switch validateKind(keys) {
		case ValidateKindConfig, ValidateKindRule, ValidateKindProxy, ValidateKindScenario, ValidateKindMockRoute:
		default:
			t.Fatal("unknown kind")
		}
	})
}

// FuzzParseFilterQuery checks that query filters are either refused or
// within the limits, without panicking.
func FuzzParseFilterQuery(f *testing.F) {
	for _, s := range []string{"", "proxy=a", "proxy=a&proxy=b", "kind=%zz", "rule=" + strings.Repeat("x", 200), "a;b", "proxy=&rule=&kind=", "scenario=", "scenario=db-brownout&kind=config"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		flt, _, err := ParseFilterQuery(q)
		if err != nil {
			return
		}
		if len(flt.Proxy) > maxFilterLen || len(flt.Rule) > maxFilterLen || len(flt.Kind) > maxFilterLen ||
			len(flt.Scenario) > events.MaxScenarioBytes {
			t.Fatalf("accepted %q -> %+v", q, flt)
		}
	})
}

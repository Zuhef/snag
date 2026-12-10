package rules

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/resp"
)

// The dashboard keeps hand-written copies of the protocol list, the Redis
// ACL categories and each action's phase and protocols. These tests fail
// when a copy drifts from the Go tables.

func readWeb(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../web/src/lib/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var tsString = regexp.MustCompile(`'([^']*)'`)

// tsList returns the quoted strings of the array literal that follows
// prefix in src.
func tsList(t *testing.T, src, prefix string) []string {
	t.Helper()
	i := strings.Index(src, prefix)
	if i < 0 {
		t.Fatalf("%q not found", prefix)
	}
	rest := src[i+len(prefix):]
	j := strings.Index(rest, "]")
	if j < 0 {
		t.Fatalf("%q: no closing bracket", prefix)
	}
	var out []string
	for _, m := range tsString.FindAllStringSubmatch(rest[:j], -1) {
		out = append(out, m[1])
	}
	return out
}

func protocolStrings(ps []Protocol) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = string(p)
	}
	return out
}

func TestWebProtocolsMirror(t *testing.T) {
	want := protocolStrings(Protocols)
	types := readWeb(t, "types.ts")
	if got := tsList(t, types, "export const PROTOCOLS: readonly Protocol[] = ["); !reflect.DeepEqual(got, want) {
		t.Errorf("types.ts PROTOCOLS = %v, want %v", got, want)
	}
	union := regexp.MustCompile(`export type Protocol = ([^;]*);`).FindStringSubmatch(types)
	if union == nil {
		t.Fatal("types.ts: Protocol union not found")
	}
	var got []string
	for _, m := range tsString.FindAllStringSubmatch(union[1], -1) {
		got = append(got, m[1])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("types.ts Protocol = %v, want %v", got, want)
	}
	if got := tsList(t, readWeb(t, "schema.ts"), "const ALL: Protocol[] = ["); !reflect.DeepEqual(got, want) {
		t.Errorf("schema.ts ALL = %v, want %v", got, want)
	}
}

func TestWebRedisCategoriesMirror(t *testing.T) {
	got := tsList(t, readWeb(t, "schema.ts"), "export const REDIS_CATEGORIES: readonly string[] = [")
	if want := resp.Categories(); !reflect.DeepEqual(got, want) {
		t.Errorf("schema.ts REDIS_CATEGORIES = %v, want %v", got, want)
	}
}

// TestWebActionsMirror checks that schema.ts ACTIONS defines every action
// kind with the phase and protocols the server gives it.
func TestWebActionsMirror(t *testing.T) {
	re := regexp.MustCompile(`kind: '([a-z_]+)',\s*label: '[^']*',\s*phase: '([a-z]+)',\s*protocols: (ALL|\[[^\]]*\])`)
	seen := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(readWeb(t, "schema.ts"), -1) {
		k := ActionKind(m[1])
		seen[m[1]] = true
		if got := Phase(m[2]); got != k.Phase() {
			t.Errorf("%s: phase %q, want %q", k, got, k.Phase())
		}
		got := protocolStrings(Protocols)
		if m[3] != "ALL" {
			got = nil
			for _, s := range tsString.FindAllStringSubmatch(m[3], -1) {
				got = append(got, s[1])
			}
		}
		if want := protocolStrings(k.Protocols()); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: protocols %v, want %v", k, got, want)
		}
	}
	for _, k := range ActionKinds() {
		if !seen[string(k)] {
			t.Errorf("schema.ts ACTIONS has no %s", k)
		}
	}
	if len(seen) != len(ActionKinds()) {
		t.Errorf("schema.ts ACTIONS has %d kinds, want %d", len(seen), len(ActionKinds()))
	}
}

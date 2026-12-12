package rules

import (
	"bytes"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// yamlRoundTrip checks that c exports, loads back equal and exports the
// same bytes again, and returns the export.
func yamlRoundTrip(t *testing.T, c *Config) []byte {
	t.Helper()
	y1, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Load(y1)
	if err != nil {
		t.Fatalf("%v\n%s", err, y1)
	}
	if y2, _ := back.MarshalYAML(); string(y1) != string(y2) || !reflect.DeepEqual(c, back) {
		t.Fatalf("YAML round trip differs:\n%s\n%s", y1, y2)
	}
	return y1
}

// Strings outside mock blocks, including json_mutate.set keys and values
// at any depth, round-trip through MarshalYAML too.
func TestMarshalYAMLFragileStrings(t *testing.T) {
	long := `"` + strings.Repeat("\\t\\n", 400) + `"`
	c, err := Load([]byte(evalProxies + `
  - {name: a, proxy: web, actions: [{abort: {status: 500, body: "\nx"}}]}
  - {name: b, proxy: web, actions: [{json_mutate: {set: {a: "\nx", b: ["\t\n", {c: "\n"}]}}}]}
  - {name: d, proxy: web, actions: [{abort: {status: 500, body: "a\nb\n"}}]}
  - {name: e, proxy: web, actions: [{json_mutate: {set: {"\na": {"\nb": 1}}}}]}
  - {name: f, proxy: web, actions: [{json_mutate: {set: {"\nc": 1}}}]}
  - {name: c, proxy: web, actions: [{json_mutate: {set: {"\na": 1, "\t\n": {"\nb": [{"\t\n": x}], snagqk: 2, snagqkk1z: 3, snagqk0z5: 3, "": 4}, "x": 5, ? ` + long + ` : 6}}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	y := yamlRoundTrip(t, c)
	if !strings.Contains(string(y), "body: |\n") {
		t.Fatalf("a block-safe body is no longer a block scalar:\n%s", y)
	}
	for range 20 { // a new nonce each time; the bytes must not change
		if y2 := yamlRoundTrip(t, c); string(y2) != string(y) {
			t.Fatalf("export not stable:\n%s\n%s", y, y2)
		}
	}
}

// A config without fragile strings exports exactly as yaml.v3 encodes it,
// and so does the rebuilt copy the quoter would encode (Duration,
// Timestamp and other hooks included).
func TestMarshalYAMLPlainUnchanged(t *testing.T) {
	for i, doc := range []string{
		fullYAML,
		evalProxies + scnRules + "scenarios:\n" + scnGood,
		"version: 1\n" + evalProxies + "  - {name: r1, proxy: web, ttl: 90s, expires_at: 2026-12-09T17:30:00.5+01:00, actions: [{delay: {ms: 1}}, {json_mutate: {set: {'a[0]': {b: [1, 2.5, null, true, \"a\\nb\\n\"]}}}}]}\nexpect:\n" + fullExpect,
		evalProxies + "retry_after: {proxies: [web], statuses: [503, 429], source: injected, key_headers: [Authorization], key_client: true, tolerance_ms: 250}\n",
	} {
		c, err := Load([]byte(doc))
		if err != nil {
			t.Fatalf("doc %d: %v", i, err)
		}
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(c); err != nil || enc.Close() != nil {
			t.Fatal(err)
		}
		want := buf.Bytes()
		if got, err := c.MarshalYAML(); err != nil || string(got) != string(want) {
			t.Fatalf("doc %d: MarshalYAML differs from yaml.v3 (%v):\n%s\n%s", i, err, got, want)
		}
		q := &yamlQuoter{nonce: "0", safe: yamlProbes(c)}
		if got, err := yamlIndent2(q.walk(reflect.ValueOf(c)).Interface()); err != nil || len(q.pairs) != 0 || string(got) != string(want) {
			t.Fatalf("doc %d: rebuilt copy encodes differently (%v):\n%s\n%s", i, err, got, want)
		}
	}
}

// A nonce found anywhere in the encoded output (here a field name, then
// inside a string that spells a whole token) is replaced by a fresh one.
func TestEncodeYAMLNonceClash(t *testing.T) {
	c, err := Load([]byte(evalProxies + `
  - {name: a, proxy: web, actions: [{abort: {status: 500, body: "\nx"}}]}
  - {name: b, proxy: web, actions: [{abort: {status: 500, body: "snagqfeedfacefeedfacen0z"}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	nonces := []string{"feedfacefeedface", "proxies", "0123456789abcdef"}
	calls := 0
	defer func(f func() string) { yamlNonce = f }(yamlNonce)
	yamlNonce = func() string { calls++; return nonces[min(calls, len(nonces))-1] }
	if _, err := c.MarshalYAML(); err != nil || calls != len(nonces) {
		t.Fatalf("nonce drawn %d times: %v", calls, err)
	}
	yamlRoundTrip(t, c)
}

type yamlLen struct{ S string }

func (y yamlLen) MarshalYAML() (any, error) { return len(y.S), nil }

// Values with their own YAML hook are encoded by the hook, never rebuilt;
// arrays are walked like slices.
func TestEncodeYAMLHooksAndArrays(t *testing.T) {
	out, err := encodeYAML(map[string]any{"h": yamlLen{"\nab"}, "a": [2]string{"\nx", "y"}})
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		H int
		A [2]string
	}
	if err := yaml.Unmarshal(out, &back); err != nil || back.H != 3 || back.A != [2]string{"\nx", "y"} {
		t.Fatalf("%+v %v\n%s", back, err, out)
	}
}

// A long key that starts like the token prefix keeps the prefix, and so
// every token of its map, short; so does a short fragile key.
func TestEncodeYAMLLongPrefixKey(t *testing.T) {
	m := map[string]any{"snagq" + strings.Repeat("k", 100000): 1}
	for i := range 100 {
		m["\n"+strconv.Itoa(i)] = i
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out, err := encodeYAML(m)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 64<<20 {
		t.Errorf("encoding allocated %d MB", n>>20)
	}
	var back map[string]int
	if err := yaml.Unmarshal(out, &back); err != nil || len(back) != len(m) || back["\n7"] != 7 {
		t.Fatalf("round trip: %v, %d keys", err, len(back))
	}
	keys := []reflect.Value{reflect.ValueOf("snagqk"), reflect.ValueOf("snagqkl"), reflect.ValueOf("snagqkk" + strings.Repeat("k", 1000))}
	if p := tokenPrefix(keys); p != "snagqkm" {
		t.Errorf("prefix = %q", p)
	}
	// A single key equal to the prefix still extends it.
	if p := tokenPrefix(keys[:1]); p != "snagqkk" {
		t.Errorf("one key: prefix = %q", p)
	}
	// A short fragile key stays a simple key, its token short.
	if out, err := encodeYAML(map[string]int{"\na": 1}); err != nil || string(out) != "\"\\na\": 1\n" {
		t.Errorf("short key: %q %v", out, err)
	}
}

// Up to maxYAMLProbes distinct multi-line strings are tested and stay
// block scalars where that loads back; past it every one is quoted.
func TestEncodeYAMLProbeCap(t *testing.T) {
	for _, n := range []int{maxYAMLProbes, maxYAMLProbes + 1} {
		ss := make([]string, n)
		for i := range ss {
			ss[i] = "a\n" + strconv.Itoa(i)
		}
		out, err := encodeYAML(map[string]any{"s": ss})
		if err != nil {
			t.Fatal(err)
		}
		var back map[string][]string
		if err := yaml.Unmarshal(out, &back); err != nil || !reflect.DeepEqual(back["s"], ss) {
			t.Fatalf("%d strings: round trip %v", n, err)
		}
		if block := bytes.Contains(out, []byte("- |-\n")); block != (n == maxYAMLProbes) {
			t.Errorf("%d strings: block scalars %v", n, block)
		}
	}
}

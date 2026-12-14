package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// capDoc is a config with one proxy of each protocol and the given
// captures list (YAML lines under "captures:").
func capDoc(list string) string {
	return "version: 1\n" + evalProxies + "captures:\n" + list
}

func capLoad(t testing.TB, list string) *Config {
	t.Helper()
	c, err := Load([]byte(capDoc(list)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestCaptureDefaults(t *testing.T) {
	c := capLoad(t, "  - {name: a, proxy: web}\n")
	want := CaptureSpec{Name: "a", Proxy: "web", Enabled: true, MaxEntries: DefaultCaptureMaxEntries,
		MaxBytes: DefaultCaptureMaxBytes, MaxBodyBytes: DefaultCaptureMaxBodyBytes}
	if !reflect.DeepEqual(c.Captures, []CaptureSpec{want}) {
		t.Fatalf("defaults = %+v", c.Captures)
	}
	c = capLoad(t, "  - {name: a, proxy: '*', enabled: false, max_entries: 7, max_bytes: 2097152, max_body_bytes: 9}\n")
	want = CaptureSpec{Name: "a", Proxy: "*", MaxEntries: 7, MaxBytes: 2 << 20, MaxBodyBytes: 9}
	if !reflect.DeepEqual(c.Captures, []CaptureSpec{want}) {
		t.Fatalf("explicit = %+v", c.Captures)
	}
	cj, err := LoadJSON([]byte(`{"proxies":[{"name":"web","protocol":"http","listen":"127.0.0.1:1","upstream":"a:1"}],"captures":[{"name":"a","proxy":"web"},{"name":"b","proxy":"web","enabled":false}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cj.Captures[0].Enabled || cj.Captures[1].Enabled || cj.Captures[1].MaxBytes != DefaultCaptureMaxBytes {
		t.Fatalf("JSON = %+v", cj.Captures)
	}
	// Defaults are idempotent, so a second pass (the engine's) changes nothing.
	d := c.DeepCopy()
	d.ApplyDefaults()
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("second ApplyDefaults changed the config: %+v", d.Captures)
	}
}

func TestCaptureRedactNormalized(t *testing.T) {
	c := capLoad(t, "  - {name: a, proxy: web, redact: {headers: [X-Tenant, ' x-tenant ', B, b], params: [Session_Hint, z, SESSION_HINT]}}\n")
	r := c.Captures[0].Redact
	if !reflect.DeepEqual(r.Headers, []string{"x-tenant", "b"}) || !reflect.DeepEqual(r.Params, []string{"session_hint", "z"}) {
		t.Fatalf("redact = %+v", r)
	}
	// 65 names that are one name once normalized are within the limit.
	many := strings.TrimSuffix(strings.Repeat("A, a, ", 33), ", ")
	c = capLoad(t, "  - {name: a, proxy: web, redact: {headers: ["+many+"]}}\n")
	if !reflect.DeepEqual(c.Captures[0].Redact.Headers, []string{"a"}) {
		t.Fatalf("headers = %q", c.Captures[0].Redact.Headers)
	}
}

func TestCaptureRoundTrip(t *testing.T) {
	c := capLoad(t, "  - {name: a, proxy: web, enabled: false, bodies: true, max_body_bytes: 100, redact: {headers: [X-A], params: [Q]}}\n"+
		"  - {name: b, proxy: '*', max_entries: 100000, max_bytes: 134217728}\n"+
		"  - {name: c, proxy: web, redact: {params: [p]}}\n")
	y1, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	cy, err := Load(y1)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, y1)
	}
	y2, _ := cy.MarshalYAML()
	if string(y1) != string(y2) || !reflect.DeepEqual(c, cy) {
		t.Fatalf("YAML round trip differs:\n%s\n%s", y1, y2)
	}
	for _, s := range []string{"enabled: false", "max_entries: 1000", "max_bytes: 16777216", "max_body_bytes: 65536", "- x-a", "- q"} {
		if !strings.Contains(string(y1), s) {
			t.Errorf("YAML lacks %q:\n%s", s, y1)
		}
	}
	j1, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	cj, err := LoadJSON(j1)
	if err != nil {
		t.Fatalf("LoadJSON: %v\n%s", err, j1)
	}
	j2, _ := json.Marshal(cj)
	if string(j1) != string(j2) || !reflect.DeepEqual(c, cj) {
		t.Fatalf("JSON round trip differs:\n%s\n%s", j1, j2)
	}
	if strings.Count(string(j1), `"redact"`) != 2 {
		t.Errorf("JSON must omit an empty redact: %s", j1)
	}
	var c2 Config
	if err := json.Unmarshal(j1, &c2); err != nil {
		t.Fatal(err)
	}
	c2.ApplyDefaults()
	if !reflect.DeepEqual(c.Captures, c2.Captures) {
		t.Fatalf("json.Unmarshal captures = %+v", c2.Captures)
	}

	// Empty forms are canonical: they decode and encode as absent.
	for _, list := range []string{" []\n", " ~\n", "\n"} {
		if c := capLoad(t, list); c.Captures != nil {
			t.Errorf("captures:%q = %#v", list, c.Captures)
		}
	}
	for _, red := range []string{"{}", "{headers: []}", "{headers: [], params: []}"} {
		c := capLoad(t, "  - {name: a, proxy: web, redact: "+red+"}\n")
		if !reflect.DeepEqual(c.Captures[0].Redact, CaptureRedact{}) {
			t.Errorf("redact: %s = %#v", red, c.Captures[0].Redact)
		}
	}
	for _, doc := range []string{`{"captures":[]}`, `{"captures":null}`} {
		c, err := LoadJSON([]byte(doc))
		var plain Config
		if err := json.Unmarshal([]byte(doc), &plain); err != nil {
			t.Fatal(err)
		}
		plain.ApplyDefaults()
		if err != nil || c.Captures != nil || plain.Captures != nil {
			t.Errorf("%s: %#v %#v %v", doc, c.Captures, plain.Captures, err)
		}
	}
	const web = `{"proxies":[{"name":"web","protocol":"http","listen":"127.0.0.1:1","upstream":"a:1"}],"captures":[{"name":"a","proxy":"web","redact":%s}]}`
	for _, red := range []string{`{}`, `{"headers":[]}`, `{"headers":[],"params":[]}`} {
		doc := fmt.Sprintf(web, red)
		var plain Config
		if err := json.Unmarshal([]byte(doc), &plain); err != nil {
			t.Fatal(err)
		}
		c, err := LoadJSON([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(plain.Captures[0].Redact, CaptureRedact{}) || !reflect.DeepEqual(c.Captures[0].Redact, CaptureRedact{}) {
			t.Errorf("%s: %#v %#v", red, plain.Captures[0].Redact, c.Captures[0].Redact)
		}
		if j, _ := json.Marshal(c); strings.Contains(string(j), "redact") {
			t.Errorf("%s encodes as %s", red, j)
		}
	}
}

func TestCaptureDecodeStrict(t *testing.T) {
	var s CaptureSpec
	if err := yaml.Unmarshal([]byte("name: a\nproxy: web\n"), &s); err != nil || !s.Enabled {
		t.Errorf("yaml.Unmarshal: %+v %v", s, err)
	}
	if err := yaml.Unmarshal([]byte("name: a\nfile: x\n"), &s); err == nil {
		t.Error("yaml.Unmarshal accepted an unknown field")
	}
	if err := json.Unmarshal([]byte(`{"name":"a","redact":{"cookies":["x"]}}`), &s); err == nil {
		t.Error("json.Unmarshal accepted an unknown field")
	}
	_, err := Load([]byte(capDoc("  - {name: a, proxy: web, file: x}\n")))
	if ve, ok := err.(ValidationErrors); !ok || !strings.HasPrefix(ve[0].Field, "captures[0].file") {
		t.Errorf("Load: %v", err)
	}
}

// Decoding a whole config replaces the captures: a document without the
// key leaves none, whatever the target held before.
func TestCaptureWholeConfigReplaces(t *testing.T) {
	old := capLoad(t, "  - {name: a, proxy: web}\n")
	doc := "version: 1\n" + evalProxies
	y := old.DeepCopy()
	if err := DecodeYAML([]byte(doc), y); err != nil || y.Captures != nil {
		t.Fatalf("DecodeYAML kept %+v (%v)", y.Captures, err)
	}
	j := old.DeepCopy()
	if err := DecodeJSON([]byte(`{"version":1}`), j); err != nil || j.Captures != nil {
		t.Fatalf("DecodeJSON kept %+v (%v)", j.Captures, err)
	}
	u := old.DeepCopy()
	if err := json.Unmarshal([]byte(`{"version":1}`), u); err != nil || u.Captures != nil {
		t.Fatalf("json.Unmarshal kept %+v (%v)", u.Captures, err)
	}
}

func TestCaptureDeepCopy(t *testing.T) {
	c := capLoad(t, "  - {name: a, proxy: web, redact: {headers: [x-one], params: [one]}}\n")
	d := c.DeepCopy()
	if !reflect.DeepEqual(c, d) {
		t.Fatal("copy differs")
	}
	d.Captures[0].Redact.Headers[0] = "x"
	d.Captures[0].Redact.Params[0] = "x"
	d.Captures[0].Name = "x"
	d.Captures = append(d.Captures[:1], CaptureSpec{Name: "b"})
	want := capLoad(t, "  - {name: a, proxy: web, redact: {headers: [x-one], params: [one]}}\n")
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("copy aliases the original: %+v", c.Captures)
	}
}

func TestCaptureValidation(t *testing.T) {
	long := strings.Repeat("a", MaxCaptureRedactNameBytes)
	names := func(n int) string { return strings.TrimSuffix(strings.Repeat("n, ", n), ", ") }
	distinct := func(n int) string {
		var b []string
		for i := range n {
			b = append(b, fmt.Sprintf("n%d", i))
		}
		return strings.Join(b, ", ")
	}
	cases := []struct {
		list string
		want []string // "field: message"
	}{
		{"  - {name: a, proxy: web}\n  - {name: b, proxy: '*'}\n", nil},
		{"  - {name: A, proxy: web}\n", []string{"captures[0].name: must match [a-z0-9][a-z0-9-]{0,62}"}},
		{"  - {name: _run, proxy: web}\n", []string{"captures[0].name: must match [a-z0-9][a-z0-9-]{0,62}"}},
		{"  - {proxy: web}\n", []string{"captures[0].name: must match [a-z0-9][a-z0-9-]{0,62}"}},
		{"  - {name: a, proxy: web}\n  - {name: a, proxy: '*'}\n", []string{`captures[1].name: duplicate capture name "a"`}},
		{"  - {name: a}\n", []string{`captures[0].proxy: required (a proxy name or "*")`}},
		{"  - {name: a, proxy: nope}\n", []string{`captures[0].proxy: unknown proxy "nope"`}},
		{"  - {name: a, proxy: " + strings.Repeat("x", 70) + "}\n", []string{`captures[0].proxy: unknown proxy "` + strings.Repeat("x", 64) + `..."`}},
		{"  - {name: a, proxy: rpc}\n", []string{`captures[0].proxy: only http proxies can be captured (proxy "rpc" is grpc)`}},
		{"  - {name: a, proxy: db}\n", []string{`captures[0].proxy: only http proxies can be captured (proxy "db" is pg)`}},
		{"  - {name: a, proxy: raw}\n", []string{`captures[0].proxy: only http proxies can be captured (proxy "raw" is tcp)`}},
		{"  - {name: a, proxy: web, max_entries: 1}\n", nil},
		{"  - {name: a, proxy: web, max_entries: 100000}\n", nil},
		{"  - {name: a, proxy: web, max_entries: 100001}\n", []string{"captures[0].max_entries: must be 1..100000"}},
		{"  - {name: a, proxy: web, max_entries: -1}\n", []string{"captures[0].max_entries: must be 1..100000"}},
		{"  - {name: a, proxy: web, max_bytes: 1048576}\n", nil},
		{"  - {name: a, proxy: web, max_bytes: 134217728}\n", nil},
		{"  - {name: a, proxy: web, max_bytes: 1048575}\n", []string{"captures[0].max_bytes: must be 1048576..134217728"}},
		{"  - {name: a, proxy: web, max_bytes: 134217729}\n", []string{"captures[0].max_bytes: must be 1048576..134217728"}},
		{"  - {name: a, proxy: web, max_bytes: -1}\n", []string{"captures[0].max_bytes: must be 1048576..134217728"}},
		{"  - {name: a, proxy: web, max_body_bytes: 1}\n", nil},
		{"  - {name: a, proxy: web, bodies: true, max_body_bytes: 8388608}\n", nil},
		{"  - {name: a, proxy: web, bodies: true, max_body_bytes: 8388609}\n", []string{"captures[0].max_body_bytes: must be 1..8388608"}},
		{"  - {name: a, proxy: web, max_body_bytes: 8388609}\n", []string{"captures[0].max_body_bytes: must be 1..8388608"}},
		{"  - {name: a, proxy: web, max_body_bytes: -1}\n", []string{"captures[0].max_body_bytes: must be 1..8388608"}},
		{"  - {name: a, proxy: web, redact: {headers: [" + names(1) + ", " + distinct(63) + "], params: [" + distinct(64) + "]}}\n", nil},
		{"  - {name: a, proxy: web, redact: {headers: [" + distinct(65) + "]}}\n", []string{"captures[0].redact.headers: at most 64 entries are allowed"}},
		{"  - {name: a, proxy: web, redact: {params: [" + distinct(65) + "]}}\n", []string{"captures[0].redact.params: at most 64 entries are allowed"}},
		{"  - {name: a, proxy: web, redact: {headers: [" + long + "], params: [" + long + "]}}\n", nil},
		{"  - {name: a, proxy: web, redact: {headers: [x, " + long + "a]}}\n", []string{"captures[0].redact.headers[1]: must be 1..128 bytes"}},
		{"  - {name: a, proxy: web, redact: {params: [" + long + "a]}}\n", []string{"captures[0].redact.params[0]: must be 1..128 bytes"}},
		{"  - {name: a, proxy: web, redact: {headers: [' ']}}\n", []string{"captures[0].redact.headers[0]: must be 1..128 bytes"}},
		{"  - {name: a, proxy: web, redact: {params: ['']}}\n", []string{"captures[0].redact.params[0]: must be 1..128 bytes"}},
		{"  - {name: a, proxy: web, redact: {headers: ['a b']}}\n", []string{"captures[0].redact.headers[0]: invalid header name"}},
		{"  - {name: a, proxy: web, redact: {headers: ['x:y']}}\n", []string{"captures[0].redact.headers[0]: invalid header name"}},
		{"  - {name: a, proxy: web, redact: {params: ['a b', 'ü', 'a=b&c']}}\n", nil},
		{"  - {name: a, proxy: web, redact: {params: [\"a\\tb\"]}}\n", []string{"captures[0].redact.params[0]: must be valid UTF-8 without control or format characters"}},
		{"  - {name: a, proxy: web, redact: {params: [\"a\\u202eb\"]}}\n", []string{"captures[0].redact.params[0]: must be valid UTF-8 without control or format characters"}},
		// KELVIN SIGN is not a token, though strings.ToLower makes it "k".
		{"  - {name: a, proxy: web, redact: {headers: [\"\u212a-auth\"]}}\n", []string{"captures[0].redact.headers[0]: invalid header name"}},
		// The bound applies to the lower-cased name: U+023A lower-cases to 3 bytes.
		{"  - {name: a, proxy: web, redact: {params: [" + strings.Repeat("\u023a", 64) + "]}}\n", []string{"captures[0].redact.params[0]: must be 1..128 bytes"}},
		// With a bad name nothing is de-duplicated, so the index is the one written.
		{"  - {name: a, proxy: web, redact: {headers: [X-A, x-a, 'bad name'], params: [p, P, '']}}\n", []string{"captures[0].redact.headers[2]: invalid header name", "captures[0].redact.params[2]: must be 1..128 bytes"}},
		// The cap counts distinct names, also when a bad name keeps duplicates.
		{"  - {name: a, proxy: web, redact: {headers: [" + distinct(63) + ", N0, 'bad name']}}\n", []string{"captures[0].redact.headers[64]: invalid header name"}},
	}
	for _, tc := range cases {
		got := capErrs(t, capDoc(tc.list))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q:\ngot  %q\nwant %q", tc.list, got, tc.want)
		}
	}
	// "*" is valid without any http proxy.
	if got := capErrs(t, "proxies: [{name: raw, protocol: tcp, listen: '127.0.0.1:4', upstream: 'a:1'}]\ncaptures: [{name: a, proxy: '*'}]\n"); got != nil {
		t.Errorf("'*' without http proxies: %q", got)
	}
	// Zero limits only come from Go values: decoders default them.
	c0 := &Config{Version: 1, Captures: []CaptureSpec{{Name: "a", Proxy: "*", MaxBytes: MinCaptureMaxBytes}}}
	if err := c0.Validate(); err == nil || err.Error() != "captures[0].max_entries: must be 1..100000; captures[0].max_body_bytes: must be 1..8388608" {
		t.Errorf("zero limits: %v", err)
	}
	// Invalid UTF-8 only comes from Go values: decoders replace it.
	c := capLoad(t, "  - {name: a, proxy: web}\n")
	c.Captures[0].Redact.Params = []string{"a\xffb"}
	if err := c.Validate(); err == nil || err.Error() != "captures[0].redact.params[0]: must be valid UTF-8 without control or format characters" {
		t.Errorf("invalid UTF-8: %v", err)
	}
	c.ApplyDefaults() // must not hide the bad bytes behind U+FFFD
	if err := c.Validate(); err == nil || err.Error() != "captures[0].redact.params[0]: must be valid UTF-8 without control or format characters" {
		t.Errorf("invalid UTF-8 after defaults: %v", err)
	}
	// Deleting a proxy a capture names fails validation at the capture.
	c = capLoad(t, "  - {name: a, proxy: web}\n")
	c.Proxies = c.Proxies[1:]
	if err := c.Validate(); err == nil || err.Error() != `captures[0].proxy: unknown proxy "web"` {
		t.Errorf("proxy delete: %v", err)
	}
}

func TestCaptureLimits(t *testing.T) {
	list := func(sizes ...string) string {
		var b strings.Builder
		for i, s := range sizes {
			fmt.Fprintf(&b, "  - {name: c%d, proxy: web, max_bytes: %s}\n", i, s)
		}
		return b.String()
	}
	const max = "134217728"
	if got := capErrs(t, capDoc(list(max, max))); got != nil {
		t.Errorf("256 MiB: %q", got)
	}
	want := []string{"captures: total max_bytes exceeds 268435456 bytes"}
	if got := capErrs(t, capDoc(list(max, max, "1048576"))); !reflect.DeepEqual(got, want) {
		t.Errorf("256 MiB + 1 MiB: %q", got)
	}
	if got := capErrs(t, capDoc(list(max, "132120576", "2097153"))); !reflect.DeepEqual(got, want) {
		t.Errorf("256 MiB + 1: %q", got)
	}
	// Values out of range are reported alone and never summed.
	want = []string{"captures[2].max_bytes: must be 1048576..134217728"}
	if got := capErrs(t, capDoc(list(max, max, "-268435456", "9223372036854775807"))); !reflect.DeepEqual(got, append(want, "captures[3].max_bytes: must be 1048576..134217728")) {
		t.Errorf("out of range: %q", got)
	}
	sizes := make([]string, MaxCaptures)
	for i := range sizes {
		sizes[i] = "1048576"
	}
	if got := capErrs(t, capDoc(list(sizes...))); got != nil {
		t.Errorf("16 captures: %q", got)
	}
	want = []string{"captures: at most 16 captures are allowed"}
	if got := capErrs(t, capDoc(list(append(sizes, "1048576")...))); !reflect.DeepEqual(got, want) {
		t.Errorf("17 captures: %q", got)
	}
	// Numbers that do not fit are decode errors with a path.
	for _, v := range []string{"1e30", "1.5", "x", "9223372036854775808"} {
		_, err := Load([]byte(capDoc(list(v))))
		if ve, ok := err.(ValidationErrors); !ok || ve[0].Field != "captures[0].max_bytes" {
			t.Errorf("max_bytes: %s: %v", v, err)
		}
	}
}

// capErrs loads doc and returns its validation errors as "field: message".
func capErrs(t *testing.T, doc string) []string {
	t.Helper()
	_, err := Load([]byte(doc))
	if err == nil {
		return nil
	}
	ve, ok := err.(ValidationErrors)
	if !ok {
		t.Fatalf("%T %v", err, err)
	}
	var got []string
	for _, fe := range ve {
		got = append(got, fe.Field+": "+fe.Message)
	}
	return got
}

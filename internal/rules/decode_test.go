package rules

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const fullYAML = `
version: 1
seed: 18446744073709551615
api: {listen: ":8475"}
log: {capture_bodies: true, max_body_bytes: 1024, pg_statements: true, file: /tmp/snag.jsonl}
proxies:
  - name: web
    protocol: http
    listen: ":18080"
    upstream: api.local:443
    max_conns: 10
    tls: {upstream: true, server_name: api.local, ca_file: /etc/ca.pem}
  - name: db
    protocol: pg
    listen: 127.0.0.1:15432
    upstream: 127.0.0.1:5432
    enabled: false
    pg: {client_tls: passthrough}
rules:
  - name: slow
    proxy: web
    match: {method: POST, path: "/v1/charges*", headers: {X-Tenant: "a*"}}
    trigger: {window: {on: 30s, off: 1m30s}}
    scope: route
    actions:
      - delay: {ms: 3000, jitter_ms: 200, dist: normal}
      - abort: {status: 503, code: 14, headers: {Retry-After: "1"}}
      - rate_limit: {requests: 5, per: 1m}
      - truncate: {fraction: 0.25, fix_length: true}
      - json_mutate: {set: {"a.b[0]": {deep: [1, "x", null, true]}}, delete: [c]}
  - name: l4
    proxy: db
    enabled: false
    trigger: {percent: 0.5}
    actions: [{profile: {name: 3g}}, refuse, {latency: {ms: 37.5}}]
`

func TestYAMLRoundTrip(t *testing.T) {
	c1, err := Load([]byte(fullYAML))
	if err != nil {
		t.Fatal(err)
	}
	if c1.Seed != 18446744073709551615 {
		t.Errorf("seed = %d", c1.Seed)
	}
	if c1.API.Listen != "127.0.0.1:8475" || c1.Proxies[0].Listen != "127.0.0.1:18080" {
		t.Errorf("listen not normalized: %q %q", c1.API.Listen, c1.Proxies[0].Listen)
	}
	if !c1.Proxies[0].Enabled || c1.Proxies[1].Enabled || !c1.Rules[0].Enabled || c1.Rules[1].Enabled {
		t.Error("enabled defaults wrong")
	}
	if c1.Rules[0].Trigger.Window.Off.D() != 90*time.Second {
		t.Errorf("window off = %v", c1.Rules[0].Trigger.Window.Off)
	}
	out, err := c1.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(out)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(c1, c2) {
		t.Fatalf("round trip mismatch\n%#v\n%#v\n%s", c1, c2, out)
	}
	// yaml.Marshal works too and yields the same document.
	out2, err := yaml.Marshal(c1)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := Load(out2)
	if err != nil || !reflect.DeepEqual(c1, c3) {
		t.Fatalf("yaml.Marshal round trip: %v", err)
	}
	// JSON round trip.
	j, err := json.Marshal(c1)
	if err != nil {
		t.Fatal(err)
	}
	c4, err := LoadJSON(j)
	if err != nil {
		t.Fatalf("LoadJSON: %v\n%s", err, j)
	}
	if !reflect.DeepEqual(c1, c4) {
		t.Fatalf("json round trip mismatch\n%s", j)
	}
}

func TestDeepCopyIndependent(t *testing.T) {
	c1, err := Load([]byte(fullYAML))
	if err != nil {
		t.Fatal(err)
	}
	c2 := c1.DeepCopy()
	if !reflect.DeepEqual(c1, c2) {
		t.Fatal("DeepCopy differs")
	}
	c2.Proxies[0].TLS.ServerName = "x"
	c2.Rules[0].Match.Headers["X-Tenant"] = "zzz"
	*c2.Rules[0].Actions[1].Abort.Code = 2
	c2.Rules[0].Actions[1].Abort.Headers["Retry-After"] = "9"
	c2.Rules[0].Actions[4].JSONMutate.Set["a.b[0]"].(map[string]any)["deep"].([]any)[0] = "changed"
	*c2.Rules[1].Trigger.Percent = 99
	c2.Rules[0].Trigger.Window.On = 0
	c3, _ := Load([]byte(fullYAML))
	if !reflect.DeepEqual(c1, c3) {
		t.Fatal("mutating the copy changed the original")
	}
}

func TestDecodeJSONEquivalent(t *testing.T) {
	y := `
proxies: [{name: web, protocol: http, listen: "127.0.0.1:1", upstream: "a:1"}]
rules:
  - name: r
    proxy: web
    trigger: {window: {on: 1s, off: 2s}}
    actions: [drop, {abort: {status: 500}}]
`
	j := `{"proxies":[{"name":"web","protocol":"http","listen":"127.0.0.1:1","upstream":"a:1"}],
"rules":[{"name":"r","proxy":"web","trigger":{"window":{"on":"1s","off":"2s"}},"actions":["drop",{"abort":{"status":500}}]}]}`
	cy, err := Load([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	cj, err := LoadJSON([]byte(j))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cy, cj) {
		t.Fatalf("YAML and JSON decode differ:\n%#v\n%#v", cy, cj)
	}
}

func TestDecodeErrors(t *testing.T) {
	cases := []struct {
		name, doc string
		json      bool
		want      string
	}{
		{"multi doc", "version: 1\n---\nversion: 1\n", false, "multiple YAML documents"},
		{"merge key", "api: {<<: {listen: 'a:1'}}", false, "merge keys"},
		{"dup key", "version: 1\nversion: 1\n", false, "duplicate key"},
		{"syntax", "proxies: [", false, "yaml"},
		{"not object", "- 1\n- 2\n", false, "must be an object"},
		{"json trailing", `{"version":1} {}`, true, "unexpected data"},
		{"json dup", `{"version":1,"version":1}`, true, "duplicate key"},
		{"json syntax", `{"version":`, true, "unexpected end"},
		{"json bad token", `{"version":}`, true, "json"},
		{"json string int", `{"version":"1"}`, true, "must be an integer"},
		{"json float int", `{"version":1.5}`, true, "must be an integer"},
		{"json duration number", `{"rules":[{"name":"r","proxy":"*","trigger":{"window":{"on":30,"off":"1s"}},"actions":["refuse"]}]}`, true, "duration"},
		{"json string for string only", `{"api":{"listen":5}}`, true, "must be a string"},
		{"negative uint", "seed: -1", false, "non-negative integer"},
		{"int overflow", "proxies: [{name: a, max_conns: 99999999999999999999}]", false, "must be an integer"},
		{"inf float", "rules: [{name: r, proxy: '*', trigger: {percent: .inf}, actions: [refuse]}]", false, "finite"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.json {
				_, err = LoadJSON([]byte(tc.doc))
			} else {
				_, err = Load([]byte(tc.doc))
			}
			var ve ValidationErrors
			if err == nil || !errors.As(err, &ve) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ValidationErrors containing %q", err, tc.want)
			}
		})
	}
}

func TestDecodeAliasBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 12; i++ {
		b.WriteString("a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [")
		for j := 0; j < 10; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			b.WriteString("*a" + strconv.Itoa(i-1))
		}
		b.WriteString("]\n")
	}
	start := time.Now()
	_, err := Load([]byte(b.String()))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("alias expansion was not bounded")
	}
}

func TestYAMLScalarsAsStrings(t *testing.T) {
	// YAML scalars that resolve to other types are accepted for string
	// fields (as yaml.v3 does), e.g. an all-digit body or header value.
	c, err := Load([]byte(`
proxies: [{name: web, protocol: http, listen: "127.0.0.1:1", upstream: "a:1"}]
rules:
  - name: r
    proxy: web
    actions: [{abort: {status: 500, body: 12345, headers: {X-Bool: true}}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	ab := c.Rules[0].Actions[0].Abort
	if ab.Body != "12345" || ab.Headers["X-Bool"] != "true" {
		t.Fatalf("abort = %+v", ab)
	}
}

func TestStrictJSONOnSchemaTypes(t *testing.T) {
	var r Rule
	if err := json.Unmarshal([]byte(`{"name":"r","proxy":"*","actions":["refuse"],"bogus":1}`), &r); err == nil {
		t.Fatal("unknown rule field accepted")
	}
	if err := json.Unmarshal([]byte(`{"name":"r","proxy":"*","actions":[{"abort":{"stauts":1}}]}`), &r); err == nil {
		t.Fatal("unknown action param accepted")
	}
	if err := json.Unmarshal([]byte(`{"name":"r","proxy":"*","actions":[{"abort":{},"drop":{}}]}`), &r); err == nil {
		t.Fatal("two-key action accepted")
	}
	if err := json.Unmarshal([]byte(`{"name":"r","proxy":"*","actions":["refuse"]}`), &r); err != nil {
		t.Fatal(err)
	}
	if !r.Enabled || r.Actions[0].Refuse == nil {
		t.Fatalf("rule = %+v", r)
	}
	var p ProxySpec
	if err := json.Unmarshal([]byte(`{"name":"a","protocol":"tcp","listen":":99","upstream":"a:1"}`), &p); err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || p.Listen != "127.0.0.1:99" {
		t.Fatalf("proxy = %+v", p)
	}
	var c Config
	if err := json.Unmarshal([]byte(`{"version":1,"nope":true}`), &c); err == nil {
		t.Fatal("unknown config field accepted")
	}
	// yaml.Unmarshal into schema types is strict as well.
	if err := yaml.Unmarshal([]byte("name: r\nproxy: '*'\nactions: [refuse]\nbogus: 1\n"), &r); err == nil {
		t.Fatal("yaml.Unmarshal accepted unknown field")
	}
	if err := yaml.Unmarshal([]byte("version: 1\nrules: [{name: r, proxy: '*', actions: [refuse]}]\n"), &c); err != nil {
		t.Fatal(err)
	}
	if !c.Rules[0].Enabled {
		t.Fatal("yaml.Unmarshal: enabled default missing")
	}
}

func TestActionKindAndMarshal(t *testing.T) {
	for _, k := range ActionKinds() {
		var a Action
		if err := json.Unmarshal([]byte(`"`+string(k)+`"`), &a); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if a.Kind() != k {
			t.Fatalf("Kind() = %q, want %q", a.Kind(), k)
		}
		if a.Params() == nil {
			t.Fatalf("%s: nil params", k)
		}
		if k.Phase() == "" {
			t.Fatalf("%s: no phase", k)
		}
		if len(k.Protocols()) == 0 {
			t.Fatalf("%s: no protocols", k)
		}
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
			t.Fatalf("%s marshals as %s", k, b)
		}
	}
	if len(ActionKinds()) != 33 {
		t.Fatalf("got %d action kinds", len(ActionKinds()))
	}
}

func TestDurationEncoding(t *testing.T) {
	var w Window
	if err := json.Unmarshal([]byte(`{"on":"1m30s","off":"250ms"}`), &w); err != nil {
		t.Fatal(err)
	}
	if w.On.D() != 90*time.Second || w.Off.D() != 250*time.Millisecond {
		t.Fatalf("window = %v", w)
	}
	b, _ := json.Marshal(w)
	if string(b) != `{"on":"1m30s","off":"250ms"}` {
		t.Fatalf("json = %s", b)
	}
	if err := json.Unmarshal([]byte(`{"on":5,"off":"1s"}`), &w); err == nil {
		t.Fatal("numeric duration accepted")
	}
	var d Duration
	if err := yaml.Unmarshal([]byte(`45s`), &d); err != nil || d.D() != 45*time.Second {
		t.Fatalf("yaml duration = %v, %v", d, err)
	}
}

func TestEmptyDocuments(t *testing.T) {
	for _, doc := range []string{"", "   \n", "# only a comment\n", "~"} {
		c, err := Load([]byte(doc))
		if err != nil {
			t.Fatalf("Load(%q): %v", doc, err)
		}
		if c.Version != 1 || c.API.Listen != DefaultAPIListen || c.Proxies == nil || c.Rules == nil {
			t.Fatalf("defaults not applied: %+v", c)
		}
	}
	if _, err := LoadJSON([]byte("")); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyCollectionsCanonical(t *testing.T) {
	// Explicit empty lists and objects in typed fields decode like absent
	// fields, so encoding (which omits them) round-trips exactly. Empty
	// values inside free-form json_mutate.set values are kept.
	rules := []string{
		"  - {name: a, proxy: web, match: {headers: {}}, actions: [drop]}\n",
		"  - {name: a, proxy: web, actions: [{abort: {status: 500, headers: {}}}]}\n",
		"  - {name: a, proxy: web, actions: [{remove_headers: {request: [], response: [x]}}]}\n",
		"  - {name: a, proxy: web, actions: [{json_mutate: {set: {}, delete: [a]}}]}\n",
		"  - {name: a, proxy: web, actions: [{set_headers: {request: {}, response: {a: b}}}]}\n",
		"  - {name: a, proxy: web, actions: [{json_mutate: {set: {a: {}, b: []}, delete: []}}]}\n",
	}
	for _, r := range rules {
		c, err := Load([]byte(evalProxies + r))
		if err != nil {
			t.Fatalf("%s: %v", r, err)
		}
		out, err := c.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		c2, err := Load(out)
		if err != nil {
			t.Fatalf("reload: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(c, c2) {
			t.Fatalf("YAML round trip mismatch for %s\n%s", r, out)
		}
		j, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		c3, err := LoadJSON(j)
		if err != nil || !reflect.DeepEqual(c, c3) {
			t.Fatalf("JSON round trip mismatch for %s: %v\n%s", r, err, j)
		}
	}
	c, err := Load([]byte(evalProxies + rules[5]))
	if err != nil {
		t.Fatal(err)
	}
	set := c.Rules[0].Actions[0].JSONMutate.Set
	if m, ok := set["a"].(map[string]any); !ok || m == nil || len(m) != 0 {
		t.Fatalf("json_mutate.set.a = %#v, want empty object", set["a"])
	}
	if l, ok := set["b"].([]any); !ok || l == nil || len(l) != 0 {
		t.Fatalf("json_mutate.set.b = %#v, want empty list", set["b"])
	}
	// A top-level empty list still decodes for DecodeYAML callers.
	var acts []Action
	if err := DecodeYAML([]byte("[]"), &acts); err != nil {
		t.Fatalf("DecodeYAML([]) = %v", err)
	}
}

func TestPlainJSONUnmarshalCanonical(t *testing.T) {
	// json.Unmarshal into schema types yields the same canonical value as
	// DecodeJSON for explicit empty collections.
	doc := `{"name":"r","proxy":"*","match":{"headers":{}},"actions":["refuse",` +
		`{"abort":{"status":500,"headers":{}}},{"set_headers":{"request":{},"response":{"a":"b"}}},` +
		`{"remove_headers":{"request":[],"response":["x"]}},{"json_mutate":{"set":{},"delete":["a"]}}]}`
	var plain, decoded Rule
	if err := json.Unmarshal([]byte(doc), &plain); err != nil {
		t.Fatal(err)
	}
	if err := DecodeJSON([]byte(doc), &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, decoded) {
		t.Fatalf("json.Unmarshal and DecodeJSON differ:\n%#v\n%#v", plain, decoded)
	}
	var c Config
	if err := json.Unmarshal([]byte(`{"version":1,"proxies":[],"rules":[]}`), &c); err != nil {
		t.Fatal(err)
	}
	var cd Config
	if err := DecodeJSON([]byte(`{"version":1,"proxies":[],"rules":[]}`), &cd); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, cd) {
		t.Fatalf("Config: json.Unmarshal %#v, DecodeJSON %#v", c, cd)
	}
}

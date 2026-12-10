package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSSEActionsValidateGood(t *testing.T) {
	doc := withRules(`
  - name: sse-all
    proxy: web
    actions:
      - sse_truncate: {after_events: 0}
      - sse_disconnect: {after_ms: 1, end: clean}
      - sse_delay: {first_ms: 0, each_ms: 1, jitter_ms: 5, dist: normal}
      - sse_drop: {percent: 0}
      - sse_duplicate: {every_nth: 9007199254740992}
      - sse_strip_done: {markers: [done, message_stop, response.completed]}
      - sse_error: {provider: anthropic, type: overloaded_error, message: Overloaded, after_events: 1000000, end: abort}
  - name: sse-more
    proxy: web
    actions:
      - sse_truncate: {after_events: 1000000, end: abort}
      - sse_disconnect: {after_ms: 3600000}
      - sse_delay: {first_ms: 3600000}
      - sse_drop: {every_nth: 1}
      - sse_duplicate: {percent: 100}
      - sse_strip_done: {}
      - sse_error: {provider: openai, type: server_error, code: rate_limit_exceeded, message: "x"}
      - set_headers: {response: {X-Snag-Simulated: "true"}}
  - name: sse-resp
    proxy: "*"
    actions:
      - sse_error: {provider: openai-responses, code: server_error}
      - sse_strip_done
`)
	cfg, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rs, err := Compile(cfg, 1)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if !rs.Wants("web", ProtocolHTTP, PhaseRequest) {
		t.Fatal("sse rules not evaluated in the request phase")
	}
	for _, k := range []ActionKind{KindSSETruncate, KindSSEDisconnect, KindSSEDelay, KindSSEDrop,
		KindSSEDuplicate, KindSSEStripDone, KindSSEError} {
		if k.Phase() != PhaseRequest {
			t.Errorf("%s: phase %q", k, k.Phase())
		}
		if ps := k.Protocols(); len(ps) != 1 || ps[0] != ProtocolHTTP {
			t.Errorf("%s: protocols %v", k, ps)
		}
	}
}

func TestSSEActionsValidateBad(t *testing.T) {
	cases := []struct {
		name, actions, field string
	}{
		{"truncate missing", `[{sse_truncate: {}}]`, "rules[0].actions[0].sse_truncate.after_events"},
		{"truncate null", `[{sse_truncate: {after_events: null}}]`, "rules[0].actions[0].sse_truncate.after_events"},
		{"truncate negative", `[{sse_truncate: {after_events: -1}}]`, "rules[0].actions[0].sse_truncate.after_events"},
		{"truncate big", `[{sse_truncate: {after_events: 1000001}}]`, "rules[0].actions[0].sse_truncate.after_events"},
		{"truncate end", `[{sse_truncate: {after_events: 1, end: soft}}]`, "rules[0].actions[0].sse_truncate.end"},
		{"disconnect zero", `[{sse_disconnect: {after_ms: 0}}]`, "rules[0].actions[0].sse_disconnect.after_ms"},
		{"disconnect big", `[{sse_disconnect: {after_ms: 3600001}}]`, "rules[0].actions[0].sse_disconnect.after_ms"},
		{"disconnect end", `[{sse_disconnect: {after_ms: 5, end: x}}]`, "rules[0].actions[0].sse_disconnect.end"},
		{"delay nothing", `[{sse_delay: {jitter_ms: 5}}]`, "rules[0].actions[0].sse_delay"},
		{"delay negative", `[{sse_delay: {first_ms: -1, each_ms: 5}}]`, "rules[0].actions[0].sse_delay.first_ms"},
		{"delay big", `[{sse_delay: {each_ms: 3600001}}]`, "rules[0].actions[0].sse_delay.each_ms"},
		{"delay jitter", `[{sse_delay: {each_ms: 1, jitter_ms: 3600001}}]`, "rules[0].actions[0].sse_delay.jitter_ms"},
		{"delay dist", `[{sse_delay: {each_ms: 1, dist: pareto}}]`, "rules[0].actions[0].sse_delay.dist"},
		{"drop none", `[{sse_drop: {}}]`, "rules[0].actions[0].sse_drop"},
		{"drop both", `[{sse_drop: {percent: 5, every_nth: 2}}]`, "rules[0].actions[0].sse_drop"},
		{"drop percent", `[{sse_drop: {percent: 101}}]`, "rules[0].actions[0].sse_drop.percent"},
		{"drop nth", `[{sse_drop: {every_nth: 0}}]`, "rules[0].actions[0].sse_drop.every_nth"},
		{"dup none", `[{sse_duplicate: {}}]`, "rules[0].actions[0].sse_duplicate"},
		{"dup nth big", `[{sse_duplicate: {every_nth: 9007199254740993}}]`, "rules[0].actions[0].sse_duplicate.every_nth"},
		{"strip empty", `[{sse_strip_done: {markers: []}}]`, "rules[0].actions[0].sse_strip_done.markers"},
		{"strip unknown", `[{sse_strip_done: {markers: [eof]}}]`, "rules[0].actions[0].sse_strip_done.markers[0]"},
		{"strip dup", `[{sse_strip_done: {markers: [done, done]}}]`, "rules[0].actions[0].sse_strip_done.markers[1]"},
		{"error provider", `[{sse_error: {}}]`, "rules[0].actions[0].sse_error.provider"},
		{"error provider unknown", `[{sse_error: {provider: gemini}}]`, "rules[0].actions[0].sse_error.provider"},
		{"error after", `[{sse_error: {provider: openai, after_events: 1000001}}]`, "rules[0].actions[0].sse_error.after_events"},
		{"error end", `[{sse_error: {provider: openai, end: x}}]`, "rules[0].actions[0].sse_error.end"},
		{"anthropic type", `[{sse_error: {provider: anthropic, type: server_error}}]`, "rules[0].actions[0].sse_error.type"},
		{"anthropic code", `[{sse_error: {provider: anthropic, code: x}}]`, "rules[0].actions[0].sse_error.code"},
		{"responses type", `[{sse_error: {provider: openai-responses, type: x}}]`, "rules[0].actions[0].sse_error.type"},
		{"openai type charset", `[{sse_error: {provider: openai, type: "Server Error"}}]`, "rules[0].actions[0].sse_error.type"},
		{"openai type 48", `[{sse_error: {provider: openai, type: "` + strings.Repeat("a", 48) + `"}}]`, "rules[0].actions[0].sse_error.type"},
		{"openai code empty", `[{sse_error: {provider: openai, code: ""}}]`, ""},
		{"openai code 48", `[{sse_error: {provider: openai-responses, code: "` + strings.Repeat("b", 48) + `"}}]`, "rules[0].actions[0].sse_error.code"},
		{"message long", `[{sse_error: {provider: openai, message: "` + strings.Repeat("m", 4097) + `"}}]`, "rules[0].actions[0].sse_error.message"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := withRules("  - name: r\n    proxy: web\n    actions: " + c.actions + "\n")
			_, err := Load([]byte(doc))
			if c.field == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var ve ValidationErrors
			if !errors.As(err, &ve) {
				t.Fatalf("want validation errors, got %v", err)
			}
			found := false
			for _, fe := range ve {
				if fe.Field == c.field {
					found = true
				}
			}
			if !found {
				t.Fatalf("want error on %s, got %v", c.field, err)
			}
		})
	}
}

func TestSSEErrorMessageMustBeUTF8(t *testing.T) {
	cfg, err := Load([]byte(withRules("  - name: r\n    proxy: web\n    actions: [{sse_error: {provider: openai}}]\n")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Rules[0].Actions[0].SSEError.Message = "bad \xff"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "sse_error.message") {
		t.Fatalf("invalid UTF-8 message accepted: %v", err)
	}
}

func TestSSEActionsRejectedOffHTTP(t *testing.T) {
	for _, proxy := range []string{"rpc", "db", "raw"} {
		for _, act := range []string{"{sse_truncate: {after_events: 1}}", "{sse_disconnect: {after_ms: 10}}",
			"{sse_delay: {each_ms: 1}}", "{sse_drop: {percent: 1}}", "{sse_duplicate: {every_nth: 2}}",
			"sse_strip_done", "{sse_error: {provider: openai}}"} {
			doc := withRules("  - name: r\n    proxy: " + proxy + "\n    actions: [" + act + "]\n")
			if _, err := Load([]byte(doc)); err == nil || !strings.Contains(err.Error(), "not supported for protocol") {
				t.Errorf("%s on %s: %v", act, proxy, err)
			}
		}
	}
	// Mixing with a connection-phase action is a phase error.
	doc := withRules("  - name: r\n    proxy: web\n    actions: [{sse_drop: {percent: 1}}, {latency: {ms: 1}}]\n")
	if _, err := Load([]byte(doc)); err == nil || !strings.Contains(err.Error(), "phase") {
		t.Fatalf("mixed phases: %v", err)
	}
}

const sseRoundTripDoc = `version: 1
seed: 3
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:18080", upstream: "127.0.0.1:8080"}
rules:
  - name: s
    proxy: web
    actions:
      - sse_truncate: {after_events: 0}
      - sse_error: {provider: anthropic}
      - sse_strip_done: {markers: [response.completed]}
      - sse_drop: {every_nth: 3}
      - sse_duplicate: {percent: 0}
      - sse_delay: {first_ms: 0, each_ms: 5}
      - sse_disconnect: {after_ms: 100}
`

func TestSSERoundTrip(t *testing.T) {
	cfg, err := Load([]byte(sseRoundTripDoc))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Rules[0].Actions
	if a[0].SSETruncate == nil || a[0].SSETruncate.AfterEvents == nil || *a[0].SSETruncate.AfterEvents != 0 {
		t.Fatalf("after_events 0 lost: %+v", a[0].SSETruncate)
	}
	if a[1].SSEError.End != "" || a[1].SSEError.Type != "" || a[1].SSEError.Message != "" {
		t.Fatalf("defaults were stored: %+v", a[1].SSEError)
	}
	b1, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b1, []byte(`{"sse_truncate":{"after_events":0}}`)) {
		t.Fatalf("after_events 0 not encoded: %s", b1)
	}
	if !bytes.Contains(b1, []byte(`{"sse_error":{"provider":"anthropic"}}`)) {
		t.Fatalf("sse_error encoded with defaults: %s", b1)
	}
	cfg2, err := LoadJSON(b1)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, b1)
	}
	b2, _ := json.Marshal(cfg2)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("JSON round trip differs:\n%s\n%s", b1, b2)
	}
	y, err := yaml.Marshal(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	cfg3, err := Load(y)
	if err != nil {
		t.Fatalf("yaml reload: %v\n%s", err, y)
	}
	b3, _ := json.Marshal(cfg3)
	if !bytes.Equal(b1, b3) {
		t.Fatalf("YAML round trip differs:\n%s\n%s", b1, b3)
	}
	// Deep copies share nothing.
	cp := cfg.DeepCopy()
	*cp.Rules[0].Actions[0].SSETruncate.AfterEvents = 9
	cp.Rules[0].Actions[2].SSEStripDone.Markers[0] = "done"
	*cp.Rules[0].Actions[3].SSEDrop.EveryNth = 4
	*cp.Rules[0].Actions[4].SSEDuplicate.Percent = 4
	if *cfg.Rules[0].Actions[0].SSETruncate.AfterEvents != 0 || cfg.Rules[0].Actions[2].SSEStripDone.Markers[0] != "response.completed" ||
		*cfg.Rules[0].Actions[3].SSEDrop.EveryNth != 3 || *cfg.Rules[0].Actions[4].SSEDuplicate.Percent != 0 {
		t.Fatal("DeepCopy shares SSE parameters")
	}
	for i := range cfg.Rules[0].Actions {
		if cp.Rules[0].Actions[i].Kind() != cfg.Rules[0].Actions[i].Kind() {
			t.Fatalf("DeepCopy lost action %d", i)
		}
	}
}

func TestSSEStripDoneEmptyMarkersRejectedJSON(t *testing.T) {
	doc := `{"version":1,"proxies":[{"name":"web","protocol":"http","listen":"127.0.0.1:1","upstream":"127.0.0.1:2"}],` +
		`"rules":[{"name":"r","proxy":"web","actions":[{"sse_strip_done":{"markers":[]}}]}]}`
	if _, err := LoadJSON([]byte(doc)); err == nil || !strings.Contains(err.Error(), "markers") {
		t.Fatalf("markers [] accepted: %v", err)
	}
	var a Action
	if err := json.Unmarshal([]byte(`{"sse_strip_done":{"markers":[]}}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.SSEStripDone.Markers == nil {
		t.Fatal("markers [] decoded as absent")
	}
	// Encoding keeps the empty list, so a client that re-encodes a decoded
	// rule sends it on to be rejected; absent markers stay absent.
	for _, tc := range []struct {
		m    []string
		want string
	}{{[]string{}, `{"sse_strip_done":{"markers":[]}}`}, {nil, `{"sse_strip_done":{}}`}} {
		b, err := json.Marshal(Action{SSEStripDone: &SSEStripDoneAction{Markers: tc.m}})
		if err != nil || string(b) != tc.want {
			t.Fatalf("markers %#v encoded as %s (%v)", tc.m, b, err)
		}
	}
}

func TestSSECompiledDefaults(t *testing.T) {
	cfg, err := Load([]byte(sseRoundTripDoc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := Compile(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	fired := rs.Evaluate(&Facts{Proxy: "web", Protocol: ProtocolHTTP, Phase: PhaseRequest, Method: "GET", Path: "/"})
	if len(fired) != 1 {
		t.Fatalf("fired = %d", len(fired))
	}
	acts := fired[0].Actions
	if acts[0].SSETruncate.End != SSEEndAbort || acts[1].SSEError.End != SSEEndClean || acts[6].SSEDisconnect.End != SSEEndAbort {
		t.Fatalf("end defaults: %+v %+v %+v", acts[0].SSETruncate, acts[1].SSEError, acts[6].SSEDisconnect)
	}
	if acts[1].SSEError.Type != "overloaded_error" || acts[1].SSEError.Message != "Overloaded" {
		t.Fatalf("anthropic defaults: %+v", acts[1].SSEError)
	}
	if acts[5].SSEDelay.Dist != DistUniform {
		t.Fatalf("delay dist default: %+v", acts[5].SSEDelay)
	}
	// The config itself keeps no defaults.
	if cfg.Rules[0].Actions[0].SSETruncate.End != "" || rs.Rule("s").Actions[1].SSEError.Type != "" {
		t.Fatal("defaults leaked into the config")
	}
	cfg.Rules[0].Actions[2].SSEStripDone.Markers = nil
	rs, _ = Compile(cfg, 2)
	fired = rs.Evaluate(&Facts{Proxy: "web", Protocol: ProtocolHTTP, Phase: PhaseRequest, Method: "GET", Path: "/"})
	if m := fired[0].Actions[2].SSEStripDone.Markers; len(m) != 2 || m[0] != SSEMarkerDone || m[1] != SSEMarkerMessageStop {
		t.Fatalf("default markers = %v", m)
	}

	defs := map[string][3]string{
		"openai":           {"server_error", "", "The server had an error while processing your request (simulated by snag)."},
		"openai-responses": {"", "server_error", "The server had an error while processing your request (simulated by snag)."},
	}
	for p, want := range defs {
		e := SSEErrorAction{Provider: p}
		e.ApplyDefaults()
		if e.Type != want[0] || e.Code != want[1] || e.Message != want[2] || e.End != SSEEndClean {
			t.Errorf("%s defaults = %+v", p, e)
		}
	}
}

func TestSSERuleActiveGenerations(t *testing.T) {
	cfg, err := Load([]byte(sseRoundTripDoc))
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := Compile(cfg, 1)
	g := rs.RuleGen("s")
	// Unchanged: same generation.
	rs2, _ := Compile(cfg, 2, rs)
	if !rs2.RuleActive("s", g) {
		t.Fatal("unchanged rule lost its generation")
	}
	// Changed parameters: new generation.
	cfg.Rules[0].Actions[5].SSEDelay.EachMS = 6
	rs3, _ := Compile(cfg, 3, rs2)
	if rs3.RuleActive("s", g) {
		t.Fatal("changed rule kept its generation")
	}
	// Deleted and re-created with the same name: a different rule.
	cfg.Rules[0].Actions[5].SSEDelay.EachMS = 5
	del := cfg.DeepCopy()
	del.Rules = nil
	rs4, _ := Compile(del, 4, rs3)
	rs5, _ := Compile(cfg, 5, rs4)
	if rs5.RuleActive("s", g) || rs5.RuleActive("s", rs3.RuleGen("s")) {
		t.Fatal("re-created rule is still the old one")
	}
}

func TestSSEActionKindsCount(t *testing.T) {
	n := 0
	for _, k := range ActionKinds() {
		if strings.HasPrefix(string(k), "sse_") {
			n++
		}
	}
	if n != 7 {
		t.Fatalf("got %d sse_ action kinds, want 7", n)
	}
}

// An expect entry can name every sse_* action, to require that a stream
// was actually changed rather than only that its rule fired.
func TestSSEExpectActions(t *testing.T) {
	for _, k := range ActionKinds() {
		if !k.IsSSE() {
			continue
		}
		doc := evalProxies + "  - {name: s, proxy: web, actions: [{sse_truncate: {after_events: 1}}]}\nexpect: {rules: [{name: s, action: " + string(k) + ", min_fired: 1}]}\n"
		c, err := Load([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if err := CheckExpectRefs(c); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
}

package tui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestEventLineRedis(t *testing.T) {
	for _, tc := range []struct {
		info *client.RedisInfo
		want string
	}{
		{&client.RedisInfo{Keys: 3, Error: "READONLY", Reply: "miss", Passthrough: "subscribe", Key: "session:9"},
			"redis keys 3, error READONLY, reply miss, passthrough subscribe, key session:9"},
		{&client.RedisInfo{Error: "LOADING"}, "redis error LOADING"},
		{&client.RedisInfo{Keys: 1, Reply: "watch_abort"}, "redis keys 1, reply watch_abort"},
		{&client.RedisInfo{Key: `a\x00b c,d`}, `redis key a\x00b\x20c\x2cd`},
	} {
		line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "cache", ReqID: 4, Method: "GET", Redis: tc.info, Detail: "tail"})
		if !strings.Contains(line, "  "+tc.want+"  tail") {
			t.Errorf("eventLine(%+v) = %q, want %q", tc.info, line, tc.want)
		}
	}
	// Every command event carries a redis object, usually empty.
	for _, info := range []*client.RedisInfo{nil, {}} {
		if line := eventLine(&client.Event{Kind: client.KindPass, Proxy: "cache", ReqID: 4, Method: "PING", Redis: info}); strings.Contains(line, "redis") {
			t.Errorf("empty redis object rendered: %q", line)
		}
	}
}

func TestEventLineRedisHostile(t *testing.T) {
	const evil = "k\x1b[31m\n<script>alert(1)</script> x\u00a0y, reply miss\r\u202e"
	benign := eventLine(&client.Event{Kind: client.KindFault, Proxy: "cache", ReqID: 4, Method: "GET",
		Redis: &client.RedisInfo{Keys: 1, Error: "ERR", Key: "k"}, Detail: "tail"})
	line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "cache", ReqID: 4, Method: "GET",
		Redis: &client.RedisInfo{Keys: 1, Error: evil, Key: evil}, Detail: "tail"})
	for _, out := range []string{line, fit(line, 400)} {
		assertPlain(t, "eventLine", out)
		if strings.ContainsAny(out, "\n\r\x1b") {
			t.Fatalf("raw control byte in %q", out)
		}
	}
	if got, want := len(strings.Fields(line)), len(strings.Fields(benign)); got != want {
		t.Fatalf("hostile line has %d fields, benign %d:\n%q\n%q", got, want, line, benign)
	}
	if strings.Contains(line, " reply ") || strings.Count(line, ", ") != 2 {
		t.Fatalf("hostile value forged a field: %q", line)
	}
	if !strings.HasSuffix(line, "  tail") {
		t.Fatalf("detail not last: %q", line)
	}
	if !strings.Contains(line, `<script>alert(1)</script>`) {
		t.Fatalf("printable text lost: %q", line)
	}
}

func TestRedisKnobsAndSummaries(t *testing.T) {
	acts := []client.Action{
		{RedisError: &client.RedisErrorAction{Code: "READONLY", Message: "x"}},
		{RedisError: &client.RedisErrorAction{Preset: "redis_loading"}},
		{RedisError: &client.RedisErrorAction{}},
		{RedisDelay: &client.RedisDelayAction{MS: 250, JitterMS: 20}},
		{RedisMiss: &client.Empty{}},
		{RedisWatchAbort: &client.Empty{}},
		{RedisDrop: &client.Empty{}},
		{RedisTerminate: &client.Empty{}},
	}
	r := &client.Rule{Name: "x", Actions: acts}
	labels := map[string]knob{}
	for _, k := range knobsFor(r) {
		labels[k.label] = k
	}
	ms, ok1 := labels["redis_delay.ms"]
	jit, ok2 := labels["redis_delay.jitter_ms"]
	if !ok1 || !ok2 {
		t.Fatalf("redis_delay knobs missing: %v", labels)
	}
	if ms.value(r) != 250 || jit.value(r) != 20 || ms.uiMax != 10000 || jit.uiMax != 5000 {
		t.Fatalf("knob values %v %v uiMax %v %v", ms.value(r), jit.value(r), ms.uiMax, jit.uiMax)
	}
	ms.set(r, ms.adjust(250, 1))
	jit.set(r, jit.adjust(20, -1000))
	if d := r.Actions[3].RedisDelay; d.MS <= 250 || d.JitterMS != 0 {
		t.Fatalf("knobs set %+v", d)
	}
	r.Actions[3].RedisDelay.MS = 250
	want := "redis_error READONLY, redis_error redis_loading, redis_error, redis_delay 250ms, " +
		"redis_miss, redis_watch_abort, redis_drop, redis_terminate"
	if s := actionsSummary(acts); s != want {
		t.Fatalf("summary\n got %q\nwant %q", s, want)
	}
}

func TestRedisPresetItems(t *testing.T) {
	cat := rules.ListPresets()
	items := buildPresets(&cat)
	n := 0
	for _, it := range items {
		if it.kind != "redis" {
			if !reflect.DeepEqual(it.match, client.Match{}) {
				t.Errorf("%s preset %s has a match", it.kind, it.name)
			}
			continue
		}
		n++
		want, _ := rules.PresetMatch(it.name)
		if !reflect.DeepEqual(it.match, want) {
			t.Errorf("%s match %+v, want %+v", it.name, it.match, want)
		}
		if len(it.protocols) != 1 || it.protocols[0] != client.ProtocolRedis {
			t.Errorf("%s protocols %v", it.name, it.protocols)
		}
		if len(it.actions) != 1 || it.actions[0].RedisError == nil || it.actions[0].RedisError.Preset != it.name {
			t.Errorf("%s actions %+v", it.name, it.actions)
		}
		for _, p := range cat.Redis {
			if p.Name == it.name && it.desc != p.Code+" "+p.Message {
				t.Errorf("%s desc %q", it.name, it.desc)
			}
		}
	}
	if n != len(cat.Redis) || n == 0 {
		t.Fatalf("%d redis items for %d presets", n, len(cat.Redis))
	}
}

func TestRedisPresetApply(t *testing.T) {
	m, _ := testModel(t)
	st := sampleState()
	st.Proxies = append(st.Proxies, client.ProxyView{
		ProxySpec: client.ProxySpec{Name: "cache", Protocol: client.ProtocolRedis, Listen: "127.0.0.1:16379", Upstream: "127.0.0.1:6379", Enabled: true},
		Status:    client.ProxyStatus{Listening: true, Addr: "127.0.0.1:16379"}})
	m.applyState(st)
	out := view(m)
	if !strings.Contains(out, " redis up ") || !strings.Contains(out, " http  up ") {
		t.Fatalf("protocol column:\n%s", out)
	}

	var got client.Rule
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/rules" {
			http.Error(w, "unexpected", http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(got)
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m.c = c

	m.Update(kp("n"))
	cat := rules.ListPresets()
	m.Update(presetsMsg{cat: &cat})
	idx := -1
	for i, p := range m.presets {
		if p.name == "redis_readonly" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("redis_readonly not offered")
	}
	m.pickIdx = idx
	out = view(m)
	assertPlain(t, "picker", out)
	if !strings.Contains(out, "redis   redis_readonly") || !strings.Contains(out, "READONLY You can't write") {
		t.Fatalf("picker:\n%s", out)
	}
	m.Update(kp("enter"))
	if len(m.proxyChoices) != 1 || m.proxyChoices[0] != "cache" {
		t.Fatalf("redis preset offered on %v", m.proxyChoices)
	}
	m.Update(kp("enter"))
	if m.input.Value() != "redis-readonly" {
		t.Fatalf("name %q", m.input.Value())
	}
	m.Update(kp("enter"))
	_, cmd := m.Update(kp("enter"))
	if cmd == nil {
		t.Fatal("rule not added")
	}
	if msg, ok := cmd().(addRuleMsg); !ok || msg.err != nil {
		t.Fatalf("add rule: %+v", msg)
	}
	if got.Proxy != "cache" || got.Match.RedisCategory != "write" || got.Match.RedisCommand != "" ||
		len(got.Actions) != 1 || got.Actions[0].RedisError == nil || got.Actions[0].RedisError.Preset != "redis_readonly" {
		t.Fatalf("sent rule %+v", got)
	}
}

// The editor writes a whole rule back; the redis fields survive it.
func TestRedisRuleYAMLRoundTrip(t *testing.T) {
	r := client.Rule{Name: "r", Proxy: "cache", Enabled: true,
		Match: client.Match{RedisCommand: "get*", RedisKey: "session:*", RedisCategory: "read"},
		Actions: []client.Action{
			{RedisError: &client.RedisErrorAction{Code: "BUSY", Message: "busy", Phase: "command"}},
			{RedisDelay: &client.RedisDelayAction{MS: 100, JitterMS: 10}},
		}}
	data, err := ruleYAML(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := decodeRuleYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Match, r.Match) || !reflect.DeepEqual(back.Actions, r.Actions) {
		t.Fatalf("round trip:\n%s\n%+v", data, back)
	}
}

// Redis error codes, preset names and messages from rules or the server's
// catalog render as plain text and never add a line.
func TestRedisRenderHostile(t *testing.T) {
	const evil = "E\x1b[2J\n<script>x</script> y\u202e"
	render := func(v string) (rules, picker string) {
		m, _ := testModel(t)
		st := sampleState()
		st.Rules = append([]client.Rule{{Name: "r", Proxy: "payments-api", Enabled: true, Actions: []client.Action{
			{RedisError: &client.RedisErrorAction{Code: v}},
			{RedisError: &client.RedisErrorAction{Preset: v}},
		}}}, st.Rules...)
		m.applyState(st)
		rules = view(m)
		m.Update(kp("n"))
		m.Update(presetsMsg{cat: &client.PresetCatalog{Redis: []client.RedisPreset{{Name: v, Code: v, Message: v}}}})
		return rules, view(m)
	}
	br, bp := render("E")
	hr, hp := render(evil)
	for _, tc := range []struct{ what, benign, hostile string }{{"rules", br, hr}, {"picker", bp, hp}} {
		assertPlain(t, tc.what, tc.hostile)
		if strings.Contains(tc.hostile, "\x1b") || strings.Count(tc.hostile, "\n") != strings.Count(tc.benign, "\n") {
			t.Fatalf("%s: hostile render differs in lines:\n%s", tc.what, tc.hostile)
		}
		if !strings.Contains(tc.hostile, "<script>") {
			t.Fatalf("%s: hostile value not shown:\n%s", tc.what, tc.hostile)
		}
	}
}

package tui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestEventLineMySQL(t *testing.T) {
	for _, tc := range []struct {
		info *client.MySQLInfo
		want string
	}{
		{&client.MySQLInfo{Command: "query", Errno: 1213, Rollback: true}, "mysql query, errno 1213, rollback"},
		{&client.MySQLInfo{Command: "execute", Skipped: "long_data"}, "mysql execute, skipped long_data"},
		{&client.MySQLInfo{Command: "startup", Errno: 1040}, "mysql startup, errno 1040"},
		// A pass row still shows a rollback snag sent.
		{&client.MySQLInfo{Command: "query", Rollback: true}, "mysql query, rollback"},
		{&client.MySQLInfo{Command: `a\x00b c,d`}, `mysql a\x00b\x20c\x2cd`},
	} {
		line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "db", ReqID: 4, SQLState: "40001",
			Redis: &client.RedisInfo{Keys: 1}, MySQL: tc.info, Detail: "tail"})
		if !strings.Contains(line, "  sqlstate 40001") || !strings.Contains(line, "  redis keys 1  "+tc.want+"  tail") {
			t.Errorf("eventLine(%+v) = %q, want %q", tc.info, line, tc.want)
		}
	}
	for _, info := range []*client.MySQLInfo{nil, {}} {
		if line := eventLine(&client.Event{Kind: client.KindPass, Proxy: "db", ReqID: 4, MySQL: info}); strings.Contains(line, "mysql") {
			t.Errorf("empty mysql object rendered: %q", line)
		}
	}
}

func TestEventLineMySQLHostile(t *testing.T) {
	const evil = "q\x1b[31m\n<script>alert(1)</script> x\u00a0y, errno 1\r\u202e"
	benign := eventLine(&client.Event{Kind: client.KindFault, Proxy: "db", ReqID: 4,
		MySQL: &client.MySQLInfo{Command: "q", Errno: 1213, Rollback: true, Skipped: "s"}, Detail: "tail"})
	line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "db", ReqID: 4,
		MySQL: &client.MySQLInfo{Command: evil, Errno: 1213, Rollback: true, Skipped: evil}, Detail: "tail"})
	for _, out := range []string{line, fit(line, 400)} {
		assertPlain(t, "eventLine", out)
		if strings.ContainsAny(out, "\n\r\x1b") {
			t.Fatalf("raw control byte in %q", out)
		}
	}
	if got, want := len(strings.Fields(line)), len(strings.Fields(benign)); got != want {
		t.Fatalf("hostile line has %d fields, benign %d:\n%q\n%q", got, want, line, benign)
	}
	if strings.Count(line, " errno ") != 1 || strings.Count(line, ", ") != 3 {
		t.Fatalf("hostile value forged a field: %q", line)
	}
	if !strings.HasSuffix(line, "  tail") {
		t.Fatalf("detail not last: %q", line)
	}
	if !strings.Contains(line, `<script>alert(1)</script>`) {
		t.Fatalf("printable text lost: %q", line)
	}
}

func TestMySQLKnobsAndSummaries(t *testing.T) {
	acts := []client.Action{
		{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock", Errno: 1205}},
		{MySQLError: &client.MySQLErrorAction{Errno: 1205, Message: "x"}},
		{MySQLError: &client.MySQLErrorAction{}},
		{MySQLDelay: &client.MySQLDelayAction{MS: 250, JitterMS: 20}},
		{MySQLTerminate: &client.Empty{}},
	}
	r := &client.Rule{Name: "x", Actions: acts}
	labels := map[string]knob{}
	for _, k := range knobsFor(r) {
		labels[k.label] = k
	}
	ms, ok1 := labels["mysql_delay.ms"]
	jit, ok2 := labels["mysql_delay.jitter_ms"]
	if !ok1 || !ok2 {
		t.Fatalf("mysql_delay knobs missing: %v", labels)
	}
	for l := range labels {
		if strings.HasPrefix(l, "mysql_error") {
			t.Fatalf("knob %s on mysql_error", l)
		}
	}
	if ms.value(r) != 250 || jit.value(r) != 20 || ms.uiMax != 10000 || jit.uiMax != 5000 {
		t.Fatalf("knob values %v %v uiMax %v %v", ms.value(r), jit.value(r), ms.uiMax, jit.uiMax)
	}
	ms.set(r, ms.adjust(250, 1))
	jit.set(r, jit.adjust(20, -1000))
	if d := r.Actions[3].MySQLDelay; d.MS <= 250 || d.JitterMS != 0 {
		t.Fatalf("knobs set %+v", d)
	}
	for i := range 3 {
		if e := r.Actions[i].MySQLError; e.Rollback != nil || e.Close != nil {
			t.Fatalf("knobs wrote rollback or close: %+v", e)
		}
	}
	r.Actions[3].MySQLDelay.MS = 250
	want := "mysql_error mysql_deadlock, mysql_error 1205, mysql_error, mysql_delay 250ms, mysql_terminate"
	if s := actionsSummary(acts); s != want {
		t.Fatalf("summary\n got %q\nwant %q", s, want)
	}
}

func TestMySQLPresetItems(t *testing.T) {
	cat := rules.ListPresets()
	items := buildPresets(&cat)
	n := 0
	for _, it := range items {
		if it.kind != "mysql" {
			continue
		}
		n++
		if !reflect.DeepEqual(it.match, client.Match{}) || !reflect.DeepEqual(it.trigger, client.Trigger{}) {
			t.Errorf("%s match %+v trigger %+v", it.name, it.match, it.trigger)
		}
		if len(it.protocols) != 1 || it.protocols[0] != client.ProtocolMySQL {
			t.Errorf("%s protocols %v", it.name, it.protocols)
		}
		if len(it.actions) != 1 || !reflect.DeepEqual(it.actions[0], client.Action{MySQLError: &client.MySQLErrorAction{Preset: it.name}}) {
			t.Errorf("%s actions %+v", it.name, it.actions)
		}
		for _, p := range cat.MySQL {
			if p.Name == it.name && it.desc != strconv.Itoa(p.Errno)+" "+p.Message {
				t.Errorf("%s desc %q", it.name, it.desc)
			}
		}
	}
	if n != len(cat.MySQL) || n == 0 {
		t.Fatalf("%d mysql items for %d presets", n, len(cat.MySQL))
	}
}

func TestMySQLPresetApply(t *testing.T) {
	m, _ := testModel(t)
	st := sampleState()
	st.Proxies = append(st.Proxies, client.ProxyView{
		ProxySpec: client.ProxySpec{Name: "db", Protocol: client.ProtocolMySQL, Listen: "127.0.0.1:13306", Upstream: "127.0.0.1:3306", Enabled: true},
		Status:    client.ProxyStatus{Listening: true, Addr: "127.0.0.1:13306"}})
	m.applyState(st)
	out := view(m)
	if !strings.Contains(out, " mysql up ") || !strings.Contains(out, " http  up ") {
		t.Fatalf("protocol column:\n%s", out)
	}

	var raw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/rules" {
			http.Error(w, "unexpected", http.StatusNotFound)
			return
		}
		var err error
		if raw, err = io.ReadAll(r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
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
		if p.name == "mysql_deadlock" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("mysql_deadlock not offered")
	}
	m.pickIdx = idx
	out = view(m)
	assertPlain(t, "picker", out)
	if !strings.Contains(out, "mysql   mysql_deadlock             1213 Deadlock found") {
		t.Fatalf("picker:\n%s", out)
	}
	m.Update(kp("enter"))
	if len(m.proxyChoices) != 1 || m.proxyChoices[0] != "db" {
		t.Fatalf("mysql preset offered on %v", m.proxyChoices)
	}
	m.Update(kp("enter"))
	if m.input.Value() != "mysql-deadlock" {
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
	var got client.Rule
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Proxy != "db" || !reflect.DeepEqual(got.Match, client.Match{}) ||
		!reflect.DeepEqual(got.Actions, []client.Action{{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock"}}}) {
		t.Fatalf("sent rule %s", raw)
	}
	if s := string(raw); strings.Contains(s, "rollback") || strings.Contains(s, "close") {
		t.Fatalf("sent rule materialised rollback or close: %s", s)
	}
}

// The editor writes a whole rule back; the mysql fields survive it, and an
// absent rollback stays absent next to an explicit false.
func TestMySQLRuleYAMLRoundTrip(t *testing.T) {
	no, yes := false, true
	r := client.Rule{Name: "r", Proxy: "db", Enabled: true,
		Match: client.Match{Statement: `^\s*update`},
		Actions: []client.Action{
			{MySQLError: &client.MySQLErrorAction{Preset: "mysql_deadlock"}},
			{MySQLError: &client.MySQLErrorAction{Errno: 1205, SQLState: "HY000", Message: "wait", Phase: "statement", Rollback: &no, Close: &yes}},
			{MySQLDelay: &client.MySQLDelayAction{MS: 100, JitterMS: 10}},
			{MySQLTerminate: &client.Empty{}},
		}}
	data, err := ruleYAML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "rollback") != 1 || strings.Count(string(data), "close") != 1 {
		t.Fatalf("rollback/close materialised:\n%s", data)
	}
	back, err := decodeRuleYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Match, r.Match) || !reflect.DeepEqual(back.Actions, r.Actions) {
		t.Fatalf("round trip:\n%s\n%+v", data, back)
	}
}

// MySQL preset names and messages from rules or the server's catalog render
// as plain text and never add a line.
func TestMySQLRenderHostile(t *testing.T) {
	const evil = "E\x1b[2J\n<script>x</script> y\u202e"
	render := func(v string) (rules, picker string) {
		m, _ := testModel(t)
		st := sampleState()
		st.Rules = append([]client.Rule{{Name: "r", Proxy: "payments-api", Enabled: true, Actions: []client.Action{
			{MySQLError: &client.MySQLErrorAction{Preset: v}},
		}}}, st.Rules...)
		m.applyState(st)
		rules = view(m)
		m.Update(kp("n"))
		m.Update(presetsMsg{cat: &client.PresetCatalog{MySQL: []client.MySQLPreset{{Name: v, Errno: 1213, Message: v}}}})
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

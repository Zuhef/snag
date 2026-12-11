package events

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPublishCopiesMySQL(t *testing.T) {
	in := &MySQLInfo{
		Command:  "query\x1b" + strings.Repeat("q", 1<<12),
		Errno:    1213,
		Rollback: true,
		Skipped:  strings.Repeat("s", MaxFieldBytes+1),
	}
	orig := *in
	exact := &MySQLInfo{Command: strings.Repeat("c", MaxFieldBytes), Errno: 1062, Skipped: "bind_budget"}
	exactOrig := *exact

	ring, sub, file := publishAndCollect(t,
		Event{Kind: KindFault, Proxy: "db", Protocol: "mysql", ReqID: 1, MySQL: in},
		Event{Kind: KindPass, Proxy: "db", Protocol: "mysql", ReqID: 2, MySQL: exact},
		Event{Kind: KindPass, Proxy: "db", Protocol: "mysql", ReqID: 3},
	)
	if *in != orig || *exact != exactOrig {
		t.Fatalf("caller's MySQLInfo changed: %+v", *in)
	}
	for where, got := range map[string][]Event{"ring": ring, "subscriber": sub, "file": file} {
		m := got[0].MySQL
		if m == nil {
			t.Fatalf("%s: MySQL dropped", where)
		}
		if m == in {
			t.Fatalf("%s: MySQL not copied", where)
		}
		for name, v := range map[string]string{"command": m.Command, "skipped": m.Skipped} {
			if len(v) > MaxFieldBytes || !strings.HasSuffix(v, "…") {
				t.Errorf("%s: %s not capped: %d bytes", where, name, len(v))
			}
		}
		if strings.ContainsAny(m.Command, "\x1b") {
			t.Errorf("%s: command not cleaned: %q", where, m.Command[:8])
		}
		if m.Errno != 1213 || !m.Rollback {
			t.Errorf("%s: scalars changed: %+v", where, *m)
		}
		if *got[1].MySQL != exactOrig {
			t.Errorf("%s: values at the cap changed: %+v", where, *got[1].MySQL)
		}
		if got[2].MySQL != nil {
			t.Errorf("%s: nil MySQL became %+v", where, got[2].MySQL)
		}
	}
	// Changing the caller's struct afterwards does not reach the ring.
	b := newTestBus(t, Options{})
	info := &MySQLInfo{Command: "query", Errno: 1213}
	b.Publish(Event{Kind: KindFault, Proxy: "db", ReqID: 1, MySQL: info})
	info.Command, info.Errno, info.Skipped = "execute", 1, "long_data"
	if m := b.Recent(Query{})[0].MySQL; *m != (MySQLInfo{Command: "query", Errno: 1213}) {
		t.Fatalf("ring event follows the caller's struct: %+v", *m)
	}
}

func TestMySQLEventJSON(t *testing.T) {
	js, _ := json.Marshal(Event{Kind: KindPass, Protocol: "mysql"})
	if strings.Contains(string(js), `"mysql":`) {
		t.Fatalf("nil field present: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindPass, MySQL: &MySQLInfo{}})
	if !strings.HasSuffix(string(js), `"mysql":{"command":""}}`) {
		t.Fatalf("empty info: %s", js)
	}
	full := Event{
		Kind: KindFault, Proxy: "db", Protocol: "mysql", ConnID: 3, ReqID: 7,
		SSE:   &SSEInfo{EventsIn: 1, EventsOut: 1},
		MySQL: &MySQLInfo{Command: "execute", Errno: 1213, Rollback: true, Skipped: "long_data"},
	}
	js, _ = json.Marshal(full)
	want := `"sse":{"events_in":1,"events_out":1},"mysql":{"command":"execute","errno":1213,"rollback":true,"skipped":"long_data"}}`
	if !strings.HasSuffix(string(js), want) {
		t.Fatalf("event JSON: %s\nwant suffix %s", js, want)
	}
	var back Event
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, full) {
		t.Fatalf("round trip: %+v", back)
	}
	for _, c := range []struct {
		info MySQLInfo
		want string
	}{
		{MySQLInfo{Command: "startup", Errno: 1040}, `"mysql":{"command":"startup","errno":1040}`},
		{MySQLInfo{Command: "query", Rollback: true}, `"mysql":{"command":"query","rollback":true}`},
		{MySQLInfo{Command: "query", Skipped: "unclassified"}, `"mysql":{"command":"query","skipped":"unclassified"}`},
	} {
		js, _ := json.Marshal(Event{MySQL: &c.info})
		if !strings.Contains(string(js), c.want) {
			t.Errorf("%+v: %s", c.info, js)
		}
	}
}

func TestNormalizeMySQL(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"SELECT * FROM t WHERE a = 'x' AND b = 42", 0, "SELECT * FROM t WHERE a = ? AND b = ?"},
		{"SELECT `a` # c\n, \"pw\"", 0, "SELECT `a` , ?"},
		{"SELECT abcdef", 8, "SELECT…"},
	} {
		if got := NormalizeMySQL(c.in, c.max); got != c.want {
			t.Errorf("NormalizeMySQL(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

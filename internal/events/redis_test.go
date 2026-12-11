package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/resp"
)

// unescapeKey reverses EscapeKey; ok is false when s is not an escaped key.
func unescapeKey(s string) (out []byte, ok bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+4 > len(s) || s[i+1] != 'x' {
				return nil, false
			}
			h := s[i+2 : i+4]
			if strings.ToLower(h) != h {
				return nil, false
			}
			v, err := strconv.ParseUint(h, 16, 8)
			if err != nil {
				return nil, false
			}
			out = append(out, byte(v))
			i += 3
		case c < 0x20 || c > 0x7e:
			return nil, false
		default:
			out = append(out, c)
		}
	}
	return out, true
}

// checkEscaped asserts the EscapeKey invariants for one input.
func checkEscaped(t *testing.T, key []byte) {
	t.Helper()
	got := EscapeKey(key)
	if len(got) > MaxRedisKeyBytes {
		t.Fatalf("EscapeKey(%q): %d bytes", key, len(got))
	}
	dec, ok := unescapeKey(got)
	if !ok {
		t.Fatalf("EscapeKey(%q) = %q: not printable ASCII with whole \\xNN escapes", key, got)
	}
	if !bytes.HasPrefix(key, dec) {
		t.Fatalf("EscapeKey(%q) = %q decodes to %q, not a prefix", key, got, dec)
	}
	// The cut only happens when the next piece would not fit.
	if len(dec) < len(key) {
		next := 1
		if c := key[len(dec)]; c < 0x20 || c > 0x7e || c == '\\' {
			next = 4
		}
		if len(got)+next <= MaxRedisKeyBytes {
			t.Fatalf("EscapeKey(%q) = %q stopped early at %d bytes", key, got, len(got))
		}
	}
	// Publish leaves an escaped key as it is.
	if c := truncateClean(got, MaxRedisKeyBytes); c != got {
		t.Fatalf("Publish would change %q to %q", got, c)
	}
}

func TestEscapeKey(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"session:9", "session:9"},
		{"a b~{}", "a b~{}"},
		{"\x00", `\x00`},
		{"k\r\nv", `k\x0d\x0av`},
		{"\x1b[2J", `\x1b[2J`},
		{"\x7f", `\x7f`},
		{`a\x00`, `a\x5cx00`}, // a literal backslash is escaped so the output is unambiguous
		{"é", `\xc3\xa9`},
		{"\xff\xfe", `\xff\xfe`},
		{"\u2028", `\xe2\x80\xa8`},
	} {
		if got := EscapeKey([]byte(c.in)); got != c.want {
			t.Errorf("EscapeKey(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	for b := 0; b < 256; b++ {
		got := EscapeKey([]byte{byte(b)})
		want := string(rune(b))
		if b < 0x20 || b > 0x7e || b == '\\' {
			want = fmt.Sprintf(`\x%02x`, b)
		}
		if got != want {
			t.Errorf("EscapeKey(%#x) = %q, want %q", b, got, want)
		}
	}
}

func TestEscapeKeyBound(t *testing.T) {
	if got := EscapeKey(bytes.Repeat([]byte("k"), 64<<10)); got != strings.Repeat("k", MaxRedisKeyBytes) {
		t.Fatalf("long key: %d bytes", len(got))
	}
	if got := EscapeKey(bytes.Repeat([]byte{0}, 64<<10)); got != strings.Repeat(`\x00`, MaxRedisKeyBytes/4) {
		t.Fatalf("long binary key: %q", got)
	}
	// Every length around the cap, with an escape at every offset: the
	// cut never splits a \xNN.
	for n := MaxRedisKeyBytes - 8; n <= MaxRedisKeyBytes+8; n++ {
		for at := max(0, n-8); at < n; at++ {
			key := bytes.Repeat([]byte("a"), n)
			key[at] = 0x01
			checkEscaped(t, key)
		}
	}
	// A whole key that fits is kept whole.
	key := append(bytes.Repeat([]byte("a"), MaxRedisKeyBytes-4), 0)
	if got := EscapeKey(key); len(got) != MaxRedisKeyBytes || !strings.HasSuffix(got, `\x00`) {
		t.Fatalf("exact fit: %q", got[len(got)-8:])
	}
}

func FuzzEscapeKey(f *testing.F) {
	for _, s := range []string{"", "session:9", "\x00", `\`, "é", "\xff", strings.Repeat("a", 199) + "\x00", strings.Repeat("\\", 60)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, key []byte) {
		checkEscaped(t, key)
		checkToken(t, string(key))
	})
}

// checkToken asserts that EscapeToken keeps only printable ASCII other than
// the comma and that the result decodes back to s.
func checkToken(t *testing.T, s string) {
	t.Helper()
	got := EscapeToken(s)
	for _, c := range []byte(got) {
		if c <= ' ' || c >= 0x7f || c == ',' {
			t.Fatalf("EscapeToken(%q) = %q kept byte %#x", s, got, c)
		}
	}
	var dec strings.Builder
	for i := 0; i < len(got); i++ {
		if got[i] == '\\' && i+3 < len(got) && got[i+1] == 'x' {
			if n, err := strconv.ParseUint(got[i+2:i+4], 16, 8); err == nil {
				dec.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		dec.WriteByte(got[i])
	}
	if !strings.Contains(s, `\x`) && dec.String() != s { // a literal \x in s is kept and so ambiguous
		t.Fatalf("EscapeToken(%q) = %q decodes to %q", s, got, dec.String())
	}
}

func TestEscapeToken(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "",
		"session:9":           "session:9",
		"a b,c":               `a\x20b\x2cc`,
		"\x1b[31mx\n<script>": `\x1b[31mx\x0a<script>`,
		"\xff":                `\xff`,
	} {
		if got := EscapeToken(in); got != want {
			t.Errorf("EscapeToken(%q) = %q, want %q", in, got, want)
		}
		checkToken(t, in)
	}
}

// publishAndCollect publishes e to a bus with a subscriber and a JSONL file
// and returns the event as the ring, the subscriber and the file hold it.
func publishAndCollect(t *testing.T, events ...Event) (ring, sub, file []Event) {
	t.Helper()
	path := t.TempDir() + "/events.jsonl"
	b := newTestBus(t, Options{File: path})
	s := b.Subscribe(Filter{})
	defer s.Close()
	for _, e := range events {
		b.Publish(e)
	}
	ring = b.Recent(Query{})
	for range events {
		select {
		case ev := <-s.C():
			sub = append(sub, ev)
		case <-time.After(5 * time.Second):
			t.Fatal("subscriber got no event")
		}
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("file line: %v", err)
		}
		file = append(file, ev)
	}
	if len(ring) != len(events) || len(file) != len(events) {
		t.Fatalf("ring %d, file %d, want %d", len(ring), len(file), len(events))
	}
	return ring, sub, file
}

// Publish copies RedisInfo before capping it: the caller's struct is never
// changed and later changes to it do not reach the published event.
func TestPublishCapsRedis(t *testing.T) {
	if MaxRedisKeys != resp.MaxKeys {
		t.Fatalf("MaxRedisKeys %d, but a command can examine %d keys", MaxRedisKeys, resp.MaxKeys)
	}
	long := strings.Repeat("k", 1<<16) + "\x1b"
	in := &RedisInfo{
		Keys:        65,
		Key:         long,
		Error:       strings.Repeat("E", 1<<10),
		Reply:       "miss\x00" + strings.Repeat("r", 100),
		Passthrough: strings.Repeat("p", 33),
	}
	orig := *in
	escaped := EscapeKey(bytes.Repeat([]byte{0xff, 'a'}, 100))
	if len(escaped) != MaxRedisKeyBytes {
		t.Fatalf("escaped key %d bytes", len(escaped))
	}
	exact := &RedisInfo{Keys: 64, Key: escaped, Error: strings.Repeat("E", MaxRedisFieldBytes), Reply: "watch_abort", Passthrough: "client_reply"}
	exactOrig := *exact
	neg := &RedisInfo{Keys: -1}

	ring, sub, file := publishAndCollect(t,
		Event{Kind: KindFault, Proxy: "cache", Protocol: "redis", ReqID: 1, Method: "get", Redis: in},
		Event{Kind: KindPass, Proxy: "cache", Protocol: "redis", ReqID: 2, Method: "exec", Redis: exact},
		Event{Kind: KindPass, Proxy: "cache", Protocol: "redis", ReqID: 3, Method: "get", Redis: neg},
		Event{Kind: KindPass, Proxy: "cache", Protocol: "redis", ReqID: 4, Method: "get"},
	)
	if *in != orig || *exact != exactOrig || neg.Keys != -1 {
		t.Fatalf("caller's RedisInfo changed: %+v", *in)
	}
	for where, got := range map[string][]Event{"ring": ring, "subscriber": sub, "file": file} {
		r := got[0].Redis
		if r == nil {
			t.Fatalf("%s: Redis dropped", where)
		}
		if r == in {
			t.Fatalf("%s: Redis not copied", where)
		}
		if r.Keys != MaxRedisKeys {
			t.Errorf("%s: Keys %d, want %d", where, r.Keys, MaxRedisKeys)
		}
		if len(r.Key) > MaxRedisKeyBytes || !strings.HasPrefix(r.Key, "kkk") || !strings.HasSuffix(r.Key, "…") {
			t.Errorf("%s: Key %d bytes, %q", where, len(r.Key), r.Key[len(r.Key)-8:])
		}
		for name, v := range map[string]string{"error": r.Error, "reply": r.Reply, "passthrough": r.Passthrough} {
			if len(v) > MaxRedisFieldBytes || !strings.HasSuffix(v, "…") {
				t.Errorf("%s: %s not capped: %q", where, name, v)
			}
		}
		if strings.ContainsAny(r.Reply, "\x00") {
			t.Errorf("%s: reply not cleaned: %q", where, r.Reply)
		}
		if *got[1].Redis != exactOrig {
			t.Errorf("%s: values at the caps changed: %+v", where, *got[1].Redis)
		}
		if got[2].Redis.Keys != 0 {
			t.Errorf("%s: Keys -1 kept as %d", where, got[2].Redis.Keys)
		}
		if got[3].Redis != nil {
			t.Errorf("%s: nil Redis became %+v", where, got[3].Redis)
		}
	}
	// Changing the caller's struct afterwards does not reach the ring.
	b := newTestBus(t, Options{})
	info := &RedisInfo{Keys: 1, Key: "a", Error: "READONLY"}
	b.Publish(Event{Kind: KindFault, Proxy: "cache", ReqID: 1, Redis: info})
	info.Key, info.Error, info.Keys = "secret", "X", 9
	if r := b.Recent(Query{})[0].Redis; r.Key != "a" || r.Error != "READONLY" || r.Keys != 1 {
		t.Fatalf("ring event follows the caller's struct: %+v", *r)
	}
}

func TestRedisEventJSON(t *testing.T) {
	js, _ := json.Marshal(Event{Kind: KindPass, Protocol: "redis"})
	if strings.Contains(string(js), `"redis":`) {
		t.Fatalf("nil field present: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindPass, Redis: &RedisInfo{}})
	if !strings.Contains(string(js), `"redis":{}`) {
		t.Fatalf("empty info: %s", js)
	}
	full := Event{
		Kind: KindFault, Proxy: "cache", Protocol: "redis", ConnID: 3, ReqID: 7, Method: "get",
		RetryAfter: &RetryAfterInfo{ArmedMS: 1},
		Redis:      &RedisInfo{Keys: 2, Key: `s\x00`, Error: "READONLY", Reply: "miss", Passthrough: "subscribe"},
	}
	js, _ = json.Marshal(full)
	want := `"retry_after":{"armed_ms":1},"redis":{"keys":2,"key":"s\\x00","error":"READONLY","reply":"miss","passthrough":"subscribe"}}`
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
		info RedisInfo
		want string
	}{
		{RedisInfo{Keys: 1}, `"redis":{"keys":1}`},
		{RedisInfo{Key: "k"}, `"redis":{"key":"k"}`},
		{RedisInfo{Error: "OOM"}, `"redis":{"error":"OOM"}`},
		{RedisInfo{Reply: "lost"}, `"redis":{"reply":"lost"}`},
		{RedisInfo{Passthrough: "inline"}, `"redis":{"passthrough":"inline"}`},
	} {
		js, _ := json.Marshal(Event{Redis: &c.info})
		if !strings.Contains(string(js), c.want) {
			t.Errorf("%+v: %s", c.info, js)
		}
	}
}

// Redis commands count as requests and their actions as faults.
func TestRedisStats(t *testing.T) {
	b := newTestBus(t, Options{})
	b.Publish(Event{Kind: KindFault, Proxy: "cache", Protocol: "redis", ReqID: 1, Method: "set", Rule: "ro", Action: "redis_error",
		Applied: []Applied{{Rule: "ro", Action: "redis_error"}}, Redis: &RedisInfo{Keys: 1, Error: "READONLY"}})
	b.Publish(Event{Kind: KindPass, Proxy: "cache", Protocol: "redis", ReqID: 2, Method: "get", DurMS: 1, Redis: &RedisInfo{Keys: 1}})
	ps := b.Stats().Proxies["cache"]
	if ps.Requests != 2 || ps.Passes != 1 || ps.Faults != 1 || ps.FaultsByAction["redis_error"] != 1 || ps.RequestsWithErrors != 0 {
		t.Fatalf("stats = %+v", ps)
	}
	var buf bytes.Buffer
	if err := b.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# HELP snag_requests_total Terminal requests (HTTP/gRPC requests, Postgres statements, Redis commands and MySQL statements), passed or faulted.",
		`snag_requests_total{proxy="cache"} 2`,
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, buf.String())
		}
	}
}

// redisCmd encodes argv as a RESP multibulk request.
func redisCmd(args ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b.String()
}

// redisEvent builds the event a Redis command produces, the way the relay
// does: the command name from the table (or "unknown"), the number of
// examined keys and, only with log.redis_keys, the first key escaped.
func redisEvent(t *testing.T, req string, reqID uint64, logKeys bool) Event {
	t.Helper()
	r := resp.NewCommandReader(strings.NewReader(req))
	if k, err := r.Next(); k != resp.Multibulk || err != nil {
		t.Fatalf("Next(%q) = %v, %v", req, k, err)
	}
	info, err := resp.Classify(r)
	if err != nil {
		t.Fatalf("Classify(%q): %v", req, err)
	}
	if err := info.Examine(r); err != nil {
		t.Fatalf("Examine(%q): %v", req, err)
	}
	ri := &RedisInfo{Keys: len(info.Keys)}
	if logKeys && len(info.Keys) > 0 {
		ri.Key = EscapeKey(r.Arg(info.Keys[0]))
	}
	return Event{Kind: KindPass, Proxy: "cache", Protocol: "redis", ConnID: 1, ReqID: reqID, Method: info.Method(), Redis: ri}
}

// No argument of a Redis command reaches an event: not a password, a
// value, a script or a name the table does not know, wherever the event
// goes. Keys appear only when log.redis_keys is on.
func TestRedisEventsCarryNoArguments(t *testing.T) {
	const secret = "Pl4ntedS3cret"
	cases := []struct {
		argv   []string
		method string
		key    string // the logged key with log.redis_keys on
	}{
		{[]string{secret}, "unknown", ""},
		{[]string{secret, "x"}, "unknown", ""},
		{[]string{"AUTH", secret}, "auth", ""},
		{[]string{"AUTH", "user", secret}, "auth", ""},
		{[]string{"HELLO", "3", "AUTH", "default", secret}, "hello", ""},
		{[]string{"CONFIG", "SET", "requirepass", secret}, "config|set", ""},
		{[]string{"ACL", "SETUSER", "u", "on", ">" + secret}, "acl|setuser", ""},
		{[]string{"MIGRATE", "127.0.0.1", "6379", "mk", "0", "5000", "AUTH", secret}, "migrate", "mk"},
		{[]string{"MIGRATE", "127.0.0.1", "6379", "", "0", "5000", "AUTH2", "u", secret, "KEYS", "k1"}, "migrate", ""},
		{[]string{"SET", "session:9", secret}, "set", "session:9"},
		{[]string{"EVAL", "return '" + secret + "'", "1", "k\x00"}, "eval", `k\x00`},
		{[]string{"CLIENT", "SETNAME", secret}, "client|setname", ""},
	}
	for _, logKeys := range []bool{false, true} {
		var evs []Event
		for i, c := range cases {
			evs = append(evs, redisEvent(t, redisCmd(c.argv...), uint64(i+1), logKeys))
		}
		ring, sub, file := publishAndCollect(t, evs...)
		for where, got := range map[string][]Event{"ring": ring, "subscriber": sub, "file": file} {
			for i, e := range got {
				js, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(strings.ToLower(string(js)), strings.ToLower(secret)) {
					t.Errorf("redis_keys=%v %s: %q leaked: %s", logKeys, where, cases[i].argv, js)
				}
				if e.Method != cases[i].method {
					t.Errorf("redis_keys=%v %s: %q method %q, want %q", logKeys, where, cases[i].argv, e.Method, cases[i].method)
				}
				wantKey := ""
				if logKeys {
					wantKey = cases[i].key
				}
				if e.Redis == nil || e.Redis.Key != wantKey {
					t.Errorf("redis_keys=%v %s: %q key %+v, want %q", logKeys, where, cases[i].argv, e.Redis, wantKey)
				}
			}
		}
	}
}

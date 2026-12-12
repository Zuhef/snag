package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestFormatEventRedis(t *testing.T) {
	for _, tc := range []struct {
		info *client.RedisInfo
		want string
	}{
		{&client.RedisInfo{Keys: 1, Error: "READONLY"}, " set redis=keys:1,error:READONLY note"},
		{&client.RedisInfo{Keys: 3, Reply: "miss", Key: "session:9"}, " set redis=keys:3,reply:miss,key:session:9 note"},
		{&client.RedisInfo{Passthrough: "subscribe"}, " set redis=passthrough:subscribe note"},
		{&client.RedisInfo{Keys: 1, Reply: "lost", Key: `a b\x5cc,d`}, ` set redis=keys:1,reply:lost,key:a\x20b\x5cc\x2cd note`},
		// Every command event carries the field, often empty.
		{&client.RedisInfo{}, " set note"},
	} {
		e := &client.Event{Kind: "fault", Proxy: "cache", ReqID: 2, Method: "set", Redis: tc.info, Detail: "note"}
		if got := formatEvent(e); !strings.HasSuffix(got, tc.want) {
			t.Errorf("formatEvent(%+v) = %q, want suffix %q", tc.info, got, tc.want)
		}
	}
	if got := formatEvent(&client.Event{Kind: "pass", Proxy: "web", ReqID: 2}); strings.Contains(got, "redis=") {
		t.Fatalf("no field: %q", got)
	}
}

// A key or error text from a hostile client or server stays inside one
// space-free token of one line, cannot forge another field, and Detail
// stays the last token.
func TestFormatEventRedisHostile(t *testing.T) {
	const hostile = "a\x1b[31m\nb <script>x</script> reply:lost,error:X ‮"
	benign := &client.Event{Kind: "fault", Proxy: "cache", ReqID: 2, Method: "get",
		Redis: &client.RedisInfo{Keys: 1, Error: "E", Reply: "miss", Passthrough: "p", Key: "k"}, Detail: "note"}
	for _, key := range []string{hostile, events.EscapeKey([]byte(hostile))} {
		e := *benign
		e.Redis = &client.RedisInfo{Keys: 1, Error: hostile, Reply: "miss", Passthrough: hostile, Key: key}
		got := formatEvent(&e)
		if strings.ContainsAny(got, "\x1b\n\r ‮") {
			t.Errorf("raw control or space character in %q", got)
		}
		if n, want := len(strings.Fields(got)), len(strings.Fields(formatEvent(benign))); n != want {
			t.Errorf("%d tokens, want %d: %q", n, want, got)
		}
		if f := strings.Fields(got); f[len(f)-1] != "note" {
			t.Errorf("detail is not last: %q", got)
		}
		tok := strings.Fields(got)[len(strings.Fields(got))-2]
		if strings.Count(tok, ",reply:") != 1 || strings.Count(tok, ",error:") != 1 || strings.Count(tok, ",key:") != 1 {
			t.Errorf("forged fields in %q", tok)
		}
		var buf bytes.Buffer
		if err := printEvent(&buf, &e, true); err != nil {
			t.Fatal(err)
		}
		if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") || strings.ContainsAny(out, "\x1b‮") {
			t.Errorf("--json line %q", out)
		}
	}
}

// --action, --match and rule set write the redis fields with their types;
// a numeric-looking key glob stays a string.
func TestCoerceRedisRule(t *testing.T) {
	r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "cache",
		matches: []string{"redis_command=get", "redis_key=123", "redis_category=write"},
		actions: []string{"redis_delay.ms=500", "redis_delay.jitter_ms=5", "redis_miss", "redis_error.code=READONLY"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Match, rules.Match{RedisCommand: "get", RedisKey: "123", RedisCategory: "write"}) {
		t.Fatalf("match %+v", r.Match)
	}
	if len(r.Actions) != 3 || *r.Actions[0].RedisDelay != (rules.RedisDelayAction{MS: 500, JitterMS: 5}) ||
		r.Actions[1].RedisMiss == nil || r.Actions[2].RedisError.Code != "READONLY" {
		t.Fatalf("actions %+v", r.Actions)
	}
	got, err := patchedRule(t, r, "actions[0].redis_delay.ms=250", "match.redis_key=456")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Match, rules.Match{RedisCommand: "get", RedisKey: "456", RedisCategory: "write"}) ||
		got.Actions[0].RedisDelay.MS != 250 || got.Actions[0].RedisDelay.JitterMS != 5 ||
		!reflect.DeepEqual(got.Actions[1:], r.Actions[1:]) {
		t.Fatalf("rule set kept %+v %+v", got.Match, got.Actions)
	}
}

// preset ls prints a Redis table with the suggested match of each preset.
func TestPresetLsRedisTable(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, baseConfig)
	out := mustCLI(t, "preset", "ls")
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			lines[f[0]] = strings.Join(f, " ")
		}
	}
	for name, want := range map[string]string{
		"REDIS":             "REDIS CODE PHASE MATCH DESCRIPTION",
		"redis_readonly":    "redis_readonly READONLY command redis_category=write Writes hitting a replica after failover",
		"redis_noscript":    "redis_noscript NOSCRIPT command redis_command=evalsha*",
		"redis_loading":     "redis_loading LOADING command - ",
		"redis_max_clients": "redis_max_clients ERR startup - ",
	} {
		if !strings.HasPrefix(lines[name], want) {
			t.Errorf("preset ls %s row %q, want prefix %q", name, lines[name], want)
		}
	}
	if !strings.Contains(mustCLI(t, "preset", "ls", "--help"), "network, HTTP, Postgres, Redis and MySQL presets") {
		t.Error("preset ls --help does not name the Redis presets")
	}
}

// proxy add --protocol redis starts a redis proxy.
func TestProxyAddRedis(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, baseConfig)
	out := mustCLI(t, "proxy", "add", "--name", "cache", "--protocol", "redis", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1")
	if !strings.Contains(out, "added proxy cache (redis)") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add: %q", out)
	}
}

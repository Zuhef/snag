package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/resp"
)

// redisFacts frames argv as a multibulk request and classifies it with
// internal/resp, as the redis adapter does, into command-phase facts on
// proxy cache.
func redisFacts(t testing.TB, argv ...string) *Facts {
	t.Helper()
	var b []byte
	b = fmt.Appendf(b, "*%d\r\n", len(argv))
	for _, a := range argv {
		b = fmt.Appendf(b, "$%d\r\n%s\r\n", len(a), a)
	}
	r := resp.NewCommandReader(bytes.NewReader(b))
	if k, err := r.Next(); err != nil || k != resp.Multibulk {
		t.Fatalf("Next = %v, %v", k, err)
	}
	info, err := resp.Classify(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := info.Examine(r); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, len(info.Keys))
	for i, p := range info.Keys {
		keys[i] = string(r.Arg(p))
	}
	return &Facts{
		Proxy: "cache", Protocol: ProtocolRedis, Phase: PhaseCommand,
		RedisCommand: info.Name, RedisKnown: info.Known, RedisProtected: info.Protected,
		RedisKeys: keys, RedisCategories: uint32(info.Categories),
	}
}

// fired returns the names of the rules that fire for f.
func fired(rs *RuleSet, f *Facts) []string {
	var out []string
	for _, fd := range rs.Evaluate(f) {
		out = append(out, fd.Rule.Name)
	}
	return out
}

func TestProtocolsFitProtoSet(t *testing.T) {
	if len(Protocols) > 8 {
		t.Fatalf("%d protocols do not fit the uint8 protoSet", len(Protocols))
	}
	for i, p := range Protocols {
		if protoBit(p) != 1<<i {
			t.Errorf("protoBit(%s) = %b, want bit %d", p, protoBit(p), i)
		}
	}
	if got := allProtocols.list(); !reflect.DeepEqual(got, Protocols) {
		t.Fatalf("allProtocols = %v, want %v", got, Protocols)
	}
	if protoBit("udp") != 0 {
		t.Fatal("unknown protocol has a bit")
	}
	if k := KindLatency.Protocols(); !reflect.DeepEqual(k, Protocols) {
		t.Fatalf("latency supports %v, want every protocol", k)
	}
	for _, k := range []ActionKind{KindRedisError, KindRedisDelay, KindRedisMiss, KindRedisWatchAbort, KindRedisDrop, KindRedisTerminate} {
		if k.Phase() != PhaseCommand || !reflect.DeepEqual(k.Protocols(), []Protocol{ProtocolRedis}) {
			t.Errorf("%s: phase %s, protocols %v", k, k.Phase(), k.Protocols())
		}
	}
}

func TestValidateRedisGood(t *testing.T) {
	y := withRules(`
  - name: replica-failover
    proxy: cache
    match: {redis_category: write}
    trigger: {percent: 5}
    actions: [{redis_error: {preset: redis_readonly}}]
  - name: cold-cache
    proxy: cache
    match: {redis_command: GET, redis_key: "session:*"}
    trigger: {every_nth: 3}
    scope: route
    actions: [redis_miss]
  - name: slow-hgetall
    proxy: cache
    match: {redis_command: hgetall}
    actions: [{redis_delay: {ms: 250, jitter_ms: 50}}]
  - name: lost-reply
    proxy: cache
    match: {redis_command: "incr*"}
    trigger: {first_n: 1}
    scope: connection
    actions: [redis_drop]
  - name: cas-conflict
    proxy: cache
    match: {redis_command: EXEC}
    trigger: {percent: 20}
    actions: [redis_watch_abort]
  - {name: watch-any, proxy: cache, actions: [redis_watch_abort]}
  - {name: crash, proxy: cache, actions: [redis_terminate]}
  - {name: full, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
  - {name: full2, proxy: cache, actions: [{redis_error: {code: ERR, message: "max number of clients reached", phase: startup}}]}
  - {name: full3, proxy: cache, actions: [{redis_error: {preset: redis_max_clients, phase: command}}, {redis_delay: {ms: 1}}]}
  - {name: auth, proxy: cache, match: {redis_command: auth}, actions: [{redis_error: {code: WRONGPASS, message: "invalid password"}}]}
  - {name: no-multi, proxy: cache, match: {redis_command: multi}, actions: [{redis_error: {code: NOPERM}}]}
  - {name: plain, proxy: cache, actions: [{redis_error: {}}]}
  - {name: miss-sub, proxy: cache, match: {redis_command: "OBJECT|encoding"}, actions: [redis_miss]}
  - {name: miss-xread, proxy: cache, match: {redis_command: xread}, actions: [redis_miss]}
  - {name: miss-glob, proxy: cache, match: {redis_command: "s*"}, actions: [redis_miss]}
  - {name: miss-module, proxy: cache, match: {redis_command: "json.get"}, actions: [redis_miss]}
  - {name: miss-setinfo, proxy: cache, match: {redis_command: "client|setinfo"}, actions: [redis_miss]}
  - {name: keys-only, proxy: cache, match: {redis_key: "a?b"}, actions: [{redis_delay: {ms: 3600000, jitter_ms: 0}}]}
  - {name: l4, proxy: cache, actions: [{latency: {ms: 5}}, {reset_peer: {after_ms: 100}}]}
  - {name: wild, proxy: "*", match: {redis_command: "h*"}, actions: [{redis_delay: {ms: 5}}]}
  - {name: wild-start, proxy: "*", actions: [{redis_error: {preset: redis_max_clients}}]}
`)
	c, err := Load([]byte(strings.Replace(y, "seed: 7", "seed: 7\nlog: {redis_keys: true}", 1)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Log.RedisKeys {
		t.Fatal("log.redis_keys not decoded")
	}
	if _, err := Compile(c, 1); err != nil {
		t.Fatalf("Compile: %v", err)
	}
}

func TestValidateRedisBad(t *testing.T) {
	r := func(s string) string { return withRules(s + "\n") }
	cases := []struct {
		name, yaml, field, msg string
	}{
		{"bad protocol lists redis", "proxies: [{name: a, protocol: memcached, listen: '127.0.0.1:1', upstream: 'a:1'}]", "proxies[0].protocol", `must be one of tcp, http, grpc, pg, redis, mysql (got "memcached")`},
		{"pg opts on redis", "proxies: [{name: a, protocol: redis, listen: '127.0.0.1:1', upstream: 'a:1', pg: {client_tls: deny}}]", "proxies[0].pg", "only valid for protocol pg"},
		{"code lower", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: readonly}}]}"), "rules[0].actions[0].redis_error.code", "must be an upper-case error prefix such as READONLY (A-Z, 0-9, _; at most 32)"},
		{"code digit first", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: 1ERR}}]}"), "rules[0].actions[0].redis_error.code", "upper-case error prefix"},
		{"code dash", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: NO-PERM}}]}"), "rules[0].actions[0].redis_error.code", "upper-case error prefix"},
		{"code too long", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: A" + strings.Repeat("B", 32) + "}}]}"), "rules[0].actions[0].redis_error.code", "at most 32"},
		{"code moved", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: MOVED, message: '1 127.0.0.1:7000'}}]}"), "rules[0].actions[0].redis_error.code", "MOVED and ASK are cluster redirections; snag proxies standalone Redis"},
		{"code ask", r("  - {name: r, proxy: cache, actions: [{redis_error: {code: ASK, preset: redis_loading}}]}"), "rules[0].actions[0].redis_error.code", "cluster redirections"},
		{"message crlf", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: \"a\\r\\nb\"}}]}"), "rules[0].actions[0].redis_error.message", "must be at most 512 bytes of text without control characters"},
		{"message lf", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: \"a\\nb\"}}]}"), "rules[0].actions[0].redis_error.message", "without control characters"},
		{"message tab", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: \"a\\tb\"}}]}"), "rules[0].actions[0].redis_error.message", "without control characters"},
		{"message del", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: \"a\\x7Fb\"}}]}"), "rules[0].actions[0].redis_error.message", "without control characters"},
		{"message nul", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: \"a\\0b\"}}]}"), "rules[0].actions[0].redis_error.message", "without control characters"},
		{"message long", r("  - {name: r, proxy: cache, actions: [{redis_error: {message: " + strings.Repeat("m", 513) + "}}]}"), "rules[0].actions[0].redis_error.message", "at most 512 bytes"},
		{"phase", r("  - {name: r, proxy: cache, actions: [{redis_error: {phase: statement}}]}"), "rules[0].actions[0].redis_error.phase", `must be command or startup (got "statement")`},
		{"preset unknown", r("  - {name: r, proxy: cache, actions: [{redis_error: {preset: deadlock_detected}}]}"), "rules[0].actions[0].redis_error.preset", `unknown redis preset "deadlock_detected"`},
		{"pg preset on pg_error", r("  - {name: r, proxy: db, actions: [{pg_error: {preset: redis_readonly}}]}"), "rules[0].actions[0].pg_error.preset", "unknown pg preset"},
		{"delay negative", r("  - {name: r, proxy: cache, actions: [{redis_delay: {ms: -1}}]}"), "rules[0].actions[0].redis_delay.ms", "must be 0..3600000"},
		{"delay over", r("  - {name: r, proxy: cache, actions: [{redis_delay: {ms: 3600001}}]}"), "rules[0].actions[0].redis_delay.ms", "must be 0..3600000"},
		{"jitter over", r("  - {name: r, proxy: cache, actions: [{redis_delay: {ms: 1, jitter_ms: 3600001}}]}"), "rules[0].actions[0].redis_delay.jitter_ms", "must be 0..3600000"},
		{"delay param", r("  - {name: r, proxy: cache, actions: [{redis_delay: {seconds: 1}}]}"), "rules[0].actions[0].redis_delay.seconds", "unknown field"},
		{"miss on write", r("  - {name: r, proxy: cache, match: {redis_command: set}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "set is not a read-only command"},
		{"miss on upper write", r("  - {name: r, proxy: cache, match: {redis_command: SET}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "set is not a read-only command"},
		{"miss on subcommand", r("  - {name: r, proxy: cache, match: {redis_command: \"config|set\"}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "config|set is not a read-only command"},
		{"miss on container", r("  - {name: r, proxy: cache, match: {redis_command: config}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "config is not"},
		{"miss on protected", r("  - {name: r, proxy: cache, match: {redis_command: multi}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "multi is not"},
		{"miss on script", r("  - {name: r, proxy: cache, match: {redis_command: eval_ro}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "eval_ro is not"},
		{"miss on blocking write", r("  - {name: r, proxy: cache, match: {redis_command: blpop}, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "blpop is not"},
		{"miss second action", r("  - {name: r, proxy: cache, match: {redis_command: del}, actions: [{redis_delay: {ms: 1}}, redis_miss]}"), "rules[0].actions[1].redis_miss", "del is not"},
		{"watch abort on get", r("  - {name: r, proxy: cache, match: {redis_command: get}, actions: [redis_watch_abort]}"), "rules[0].actions[0].redis_watch_abort", "redis_watch_abort applies only to exec"},
		{"watch abort on multi", r("  - {name: r, proxy: cache, match: {redis_command: multi}, actions: [redis_watch_abort]}"), "rules[0].actions[0].redis_watch_abort", "applies only to exec"},
		{"command glob long", r("  - {name: r, proxy: cache, match: {redis_command: " + strings.Repeat("a", MaxGlobLen+1) + "}, actions: [redis_drop]}"), "rules[0].match.redis_command", "longer than"},
		{"command long s", r("  - {name: r, proxy: cache, match: {redis_command: \"\u017fet\"}, actions: [redis_miss]}"), "rules[0].match.redis_command", "must be ASCII without spaces or control characters, as Redis command names are"},
		{"command kelvin", r("  - {name: r, proxy: cache, match: {redis_command: \"\u212aeys\"}, actions: [redis_drop]}"), "rules[0].match.redis_command", "must be ASCII without spaces"},
		{"command space", r("  - {name: r, proxy: cache, match: {redis_command: 'client setname'}, actions: [redis_drop]}"), "rules[0].match.redis_command", "must be ASCII without spaces"},
		{"command tab", r("  - {name: r, proxy: cache, match: {redis_command: \"get\\t\"}, actions: [redis_drop]}"), "rules[0].match.redis_command", "must be ASCII without spaces"},
		{"command del", r("  - {name: r, proxy: cache, match: {redis_command: \"get\\x7F\"}, actions: [redis_drop]}"), "rules[0].match.redis_command", "must be ASCII without spaces"},
		{"key glob long", r("  - {name: r, proxy: cache, match: {redis_key: " + strings.Repeat("a", MaxGlobLen+1) + "}, actions: [redis_drop]}"), "rules[0].match.redis_key", "longer than"},
		{"category at", r("  - {name: r, proxy: cache, match: {redis_category: '@write'}, actions: [redis_drop]}"), "rules[0].match.redis_category", `write the category without "@"`},
		{"category unknown", r("  - {name: r, proxy: cache, match: {redis_category: writes}, actions: [redis_drop]}"), "rules[0].match.redis_category", `unknown Redis ACL category "writes" (known: admin, bitmap,`},
		{"category case", r("  - {name: r, proxy: cache, match: {redis_category: Write}, actions: [redis_drop]}"), "rules[0].match.redis_category", "unknown Redis ACL category"},
		{"command on http", r("  - {name: r, proxy: web, match: {redis_command: get}, actions: [drop]}"), "rules[0].match.redis_command", "not supported for protocol http"},
		{"key on pg", r("  - {name: r, proxy: db, match: {redis_key: k}, actions: [{pg_delay: {ms: 1}}]}"), "rules[0].match.redis_key", "not supported for protocol pg"},
		{"category on tcp", r("  - {name: r, proxy: raw, match: {redis_category: read}, actions: [refuse]}"), "rules[0].match.redis_category", "not supported for protocol tcp"},
		{"redis action on pg", r("  - {name: r, proxy: db, actions: [{redis_error: {code: ERR}}]}"), "rules[0].actions[0].redis_error", `not supported for protocol pg (proxy "db"); supported: redis`},
		{"redis miss on http", r("  - {name: r, proxy: web, actions: [redis_miss]}"), "rules[0].actions[0].redis_miss", "not supported for protocol http"},
		{"http action on redis", r("  - {name: r, proxy: cache, actions: [drop]}"), "rules[0].actions[0].drop", "not supported for protocol redis"},
		{"statement on redis", r("  - {name: r, proxy: cache, match: {statement: x}, actions: [redis_drop]}"), "rules[0].match.statement", "not supported for protocol redis"},
		{"command on startup", r("  - {name: r, proxy: cache, match: {redis_command: get}, actions: [{redis_error: {preset: redis_max_clients}}]}"), "rules[0].match.redis_command", "needs phase command, but the rule's actions run in phase startup"},
		{"key on conn", r("  - {name: r, proxy: cache, match: {redis_key: k}, actions: [{latency: {ms: 1}}]}"), "rules[0].match.redis_key", "needs phase command, but the rule's actions run in phase conn"},
		{"category on startup", r("  - {name: r, proxy: cache, match: {redis_category: write}, actions: [{redis_error: {phase: startup}}]}"), "rules[0].match.redis_category", "needs phase command"},
		{"startup mixed", r("  - {name: r, proxy: cache, actions: [{redis_error: {phase: startup}}, {redis_delay: {ms: 1}}]}"), "rules[0].actions[1].redis_delay", "share one phase"},
		{"l4 mixed", r("  - {name: r, proxy: cache, actions: [{latency: {ms: 1}}, redis_drop]}"), "rules[0].actions[1].redis_drop", "share one phase"},
		{"route scope startup", r("  - {name: r, proxy: cache, scope: route, actions: [{redis_error: {preset: redis_max_clients}}]}"), "rules[0].scope", "route scope needs request, statement or command phase actions (rule runs in phase startup)"},
		{"header trigger on redis", r("  - {name: r, proxy: cache, trigger: {header: x-f}, actions: [redis_drop]}"), "rules[0].trigger.header", "not supported for protocol redis"},
		{"wildcard incompatible", r("  - {name: r, proxy: '*', match: {redis_command: get}, actions: [{pg_delay: {ms: 1}}]}"), "rules[0]", "no protocol supports"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("Load succeeded, want error at %s", tc.field)
			}
			if !hasFieldErr(fieldErrs(t, err), tc.field, tc.msg) {
				t.Fatalf("no error %s: ...%s...; got %v", tc.field, tc.msg, err)
			}
		})
	}
	_, err := Load([]byte(r("  - {name: r, proxy: cache, match: {redis_command: SetEx}, actions: [redis_miss]}")))
	if ve := fieldErrs(t, err); len(ve) != 1 || ve[0].Error() != "rules[0].actions[0].redis_miss: setex is not a read-only command" {
		t.Fatalf("redis_miss error = %v", err)
	}
}

// TestRedisErrorMessageText checks the message rule on text YAML cannot
// carry: invalid UTF-8, and each control byte.
func TestRedisErrorMessageText(t *testing.T) {
	check := func(msg string) error {
		c, err := Load([]byte(withRules("  - {name: r, proxy: cache, actions: [{redis_error: {}}]}\n")))
		if err != nil {
			t.Fatal(err)
		}
		c.Rules[0].Actions[0].RedisError.Message = msg
		return c.Validate()
	}
	for _, ok := range []string{"", "x", strings.Repeat("é", 256), "WRONGPASS invalid username-password pair or user is disabled.", "ünïcode ✓ " + strings.Repeat("a", 497)} {
		if err := check(ok); err != nil {
			t.Errorf("message %q (%d bytes): %v", ok, len(ok), err)
		}
	}
	bad := []string{"\xff", "a\xc3", strings.Repeat("é", 256) + "a", "\x7f", "\u0085"[:1]}
	for b := 0; b < 0x20; b++ {
		bad = append(bad, "a"+string(rune(b))+"b")
	}
	for _, m := range bad {
		err := check(m)
		var ve ValidationErrors
		if !errors.As(err, &ve) || !hasFieldErr(ve, "rules[0].actions[0].redis_error.message", "without control characters") {
			t.Errorf("message %q accepted: %v", m, err)
		}
	}
}

// TestRedisErrorDefaults checks what Compile fills into a fired
// redis_error and the error line it renders, for every preset.
func TestRedisErrorDefaults(t *testing.T) {
	for _, p := range presets.RedisPresets() {
		t.Run(p.Name, func(t *testing.T) {
			rs := mustRuleSet(t, fmt.Sprintf("  - {name: r, proxy: cache, actions: [{redis_error: {preset: %s}}]}\n", p.Name))
			phase := PhaseCommand
			if p.Phase == presets.RedisPhaseStartup {
				phase = PhaseStartup
			}
			f := redisFacts(t, "GET", "k")
			f.Phase = phase
			fd := rs.Evaluate(f)
			if len(fd) != 1 {
				t.Fatalf("fired %d rules in phase %s", len(fd), phase)
			}
			a := fd[0].Actions[0].RedisError
			want := RedisErrorAction{Code: p.Code, Message: p.Message, Phase: phase, Preset: p.Name}
			if *a != want {
				t.Fatalf("fired %+v, want %+v", *a, want)
			}
			line := string(resp.ErrorLine(a.Code, a.Message))
			if line != "-"+p.Code+" "+p.Message+"\r\n" || strings.Count(line, "\r") != 1 || strings.Count(line, "\n") != 1 {
				t.Fatalf("line %q", line)
			}
			if p.Category != "" {
				if _, ok := resp.CategoryByName(p.Category); !ok {
					t.Errorf("suggested category %q is not a Redis ACL category", p.Category)
				}
			}
			if p.Command != "" {
				if _, err := CompileGlob(p.Command, true); err != nil {
					t.Errorf("suggested command %q: %v", p.Command, err)
				}
			}
		})
	}
	rs := mustRuleSet(t, `  - {name: plain, proxy: cache, actions: [{redis_error: {}}]}
  - {name: code, proxy: cache, actions: [{redis_error: {code: NOPERM}}]}
  - {name: msg, proxy: cache, actions: [{redis_error: {message: "custom text"}}]}
  - {name: over, proxy: cache, actions: [{redis_error: {preset: redis_readonly, code: OOM}}]}
  - {name: overmsg, proxy: cache, actions: [{redis_error: {preset: redis_readonly, message: other}}]}
  - {name: cmd, proxy: cache, actions: [{redis_error: {preset: redis_max_clients, phase: command}}]}
`)
	want := map[string]RedisErrorAction{
		"plain":   {Code: "ERR", Message: "injected fault", Phase: PhaseCommand},
		"code":    {Code: "NOPERM", Message: "injected fault", Phase: PhaseCommand},
		"msg":     {Code: "ERR", Message: "custom text", Phase: PhaseCommand},
		"over":    {Code: "OOM", Message: "You can't write against a read only replica.", Phase: PhaseCommand, Preset: "redis_readonly"},
		"overmsg": {Code: "READONLY", Message: "other", Phase: PhaseCommand, Preset: "redis_readonly"},
		"cmd":     {Code: "ERR", Message: "max number of clients reached", Phase: PhaseCommand, Preset: "redis_max_clients"},
	}
	fd := rs.Evaluate(redisFacts(t, "GET", "k"))
	if len(fd) != len(want) {
		t.Fatalf("fired %d rules", len(fd))
	}
	for _, f := range fd {
		if got := *f.Actions[0].RedisError; got != want[f.Rule.Name] {
			t.Errorf("%s: fired %+v, want %+v", f.Rule.Name, got, want[f.Rule.Name])
		}
	}
	// The stored rule keeps what was written.
	if a := rs.Rule("plain").Actions[0].RedisError; *a != (RedisErrorAction{}) {
		t.Fatalf("stored action changed: %+v", *a)
	}
}

func TestRedisActionPhase(t *testing.T) {
	for _, tc := range []struct {
		a    RedisErrorAction
		want Phase
	}{
		{RedisErrorAction{}, PhaseCommand},
		{RedisErrorAction{Phase: PhaseStartup}, PhaseStartup},
		{RedisErrorAction{Preset: "redis_max_clients"}, PhaseStartup},
		{RedisErrorAction{Preset: "redis_max_clients", Phase: PhaseCommand}, PhaseCommand},
		{RedisErrorAction{Preset: "redis_oom"}, PhaseCommand},
		{RedisErrorAction{Preset: "nope"}, PhaseCommand},
		{RedisErrorAction{Phase: PhaseStatement}, ""},
		{RedisErrorAction{Phase: "Command"}, ""},
	} {
		a := tc.a
		if got := (Action{RedisError: &a}).Phase(); got != tc.want {
			t.Errorf("%+v: phase %q, want %q", tc.a, got, tc.want)
		}
	}
	for _, a := range []Action{{RedisDelay: &RedisDelayAction{}}, {RedisMiss: &Empty{}}, {RedisWatchAbort: &Empty{}}, {RedisDrop: &Empty{}}, {RedisTerminate: &Empty{}}} {
		if a.Phase() != PhaseCommand {
			t.Errorf("%s: phase %s", a.Kind(), a.Phase())
		}
	}
}

func TestEvaluateRedisMatch(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: any, proxy: cache, match: {redis_command: "*"}, actions: [redis_drop]}
  - {name: get, proxy: cache, match: {redis_command: GeT}, actions: [redis_drop]}
  - {name: cfg, proxy: cache, match: {redis_command: "config|*"}, actions: [redis_drop]}
  - {name: sess, proxy: cache, match: {redis_key: "session:*"}, actions: [redis_drop]}
  - {name: write, proxy: cache, match: {redis_category: write}, actions: [redis_drop]}
  - {name: mod, proxy: cache, match: {redis_command: "json.*"}, actions: [redis_drop]}
  - {name: bare, proxy: cache, actions: [redis_drop]}
  - {name: q, proxy: cache, match: {redis_key: "a?b"}, actions: [redis_drop]}
  - {name: other, proxy: web, actions: [drop]}
`)
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"get", "k"}, "any get bare"},
		{[]string{"GET", "session:1"}, "any get sess bare"},
		{[]string{"MGET", "user:1", "session:9"}, "any sess bare"},
		{[]string{"MGET", "user:1", "user:2"}, "any bare"},
		{[]string{"SET", "session:1", "v"}, "any sess write bare"},
		{[]string{"Config", "SET", "maxmemory", "1"}, "any cfg bare"},
		{[]string{"config|get", "x"}, "bare"},
		{[]string{"JSON.GET", "session:1"}, "any mod bare"},
		{[]string{"ping"}, "any bare"},
		{[]string{"get", "a\xffb"}, "any get bare q"},
		{[]string{"get", "a\xff\xfeb"}, "any get bare"},
		{[]string{"get", "aéb"}, "any get bare q"},
		{[]string{"get", "SESSION:1"}, "any get bare"},
		{[]string{"EVAL", "return 1", "1", "session:1"}, "any sess bare"},
	} {
		f := redisFacts(t, tc.argv...)
		if got := strings.Join(fired(rs, f), " "); got != tc.want {
			t.Errorf("%q: fired %q, want %q (facts %+v)", tc.argv, got, tc.want, *f)
		}
	}
	// An invalid name matches no redis_command glob, not even "*".
	for _, argv := range [][]string{{""}, {strings.Repeat("a", 65)}, {"ge t"}, {"get\x00x"}} {
		f := redisFacts(t, argv...)
		if f.RedisCommand != "" {
			t.Fatalf("%q classified %q", argv, f.RedisCommand)
		}
		if got := strings.Join(fired(rs, f), " "); got != "bare" {
			t.Errorf("invalid name %q: fired %q", argv, got)
		}
	}
	if g := MustCompileGlob("*", true); !g.Match("") {
		t.Fatal("the glob itself matches the empty string; only the rule refuses it")
	}
	// Facts of another protocol or phase never reach redis rules.
	f := redisFacts(t, "get", "k")
	f.Phase = PhaseStartup
	if got := fired(rs, f); got != nil {
		t.Errorf("startup facts fired %v", got)
	}
	f = redisFacts(t, "get", "k")
	f.Protocol = ProtocolTCP
	if got := fired(rs, f); got != nil {
		t.Errorf("tcp facts fired %v", got)
	}
}

// TestRedisKeyMemo checks that rules sharing a redis_key glob get the
// any-key answer, not the first key's, and that the memo keeps
// redis_command and redis_key apart.
func TestRedisKeyMemo(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: a, proxy: cache, match: {redis_key: "b*"}, actions: [redis_drop]}
  - {name: b, proxy: cache, match: {redis_key: "b*"}, actions: [redis_drop]}
  - {name: c, proxy: cache, match: {redis_command: get}, actions: [redis_drop]}
  - {name: d, proxy: cache, match: {redis_key: get}, actions: [redis_drop]}
  - {name: e, proxy: cache, match: {redis_command: "*", redis_key: "b*"}, actions: [redis_drop]}
`)
	if rs.nGlob != 4 {
		t.Fatalf("%d distinct (field, glob) pairs, want 4", rs.nGlob)
	}
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"mget", "a", "b1"}, "a b e"},
		{[]string{"mget", "b1", "a"}, "a b e"},
		{[]string{"mget", "a", "c"}, ""},
		{[]string{"get", "x"}, "c"},
		{[]string{"get", "get"}, "c d"},
		{[]string{"ping"}, ""},
	} {
		if got := strings.Join(fired(rs, redisFacts(t, tc.argv...)), " "); got != tc.want {
			t.Errorf("%q: fired %q, want %q", tc.argv, got, tc.want)
		}
	}
	var gm globMemo
	g := MustCompileGlob("b*", false)
	if !gm.matchAny(globRef{g: g}, []string{"a", "b"}) || gm.matchAny(globRef{g: g}, nil) {
		t.Fatal("matchAny without a memo")
	}
	gm = globMemo{nG: 1}
	if gm.matchAny(globRef{g: g}, []string{"a", "c"}) || gm.matchAny(globRef{g: g}, []string{"b"}) {
		t.Fatal("matchAny result not memoized for the call")
	}
}

// TestRedisKeyGlobInputBound: an NFA key glob does not match a key longer
// than MaxGlobMatchBytes, while a fast-path glob does.
func TestRedisKeyGlobInputBound(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: nfa, proxy: cache, match: {redis_key: "*k?y*"}, actions: [redis_drop]}
  - {name: fast, proxy: cache, match: {redis_key: "pre*"}, actions: [redis_drop]}
`)
	f := redisFacts(t, "get", "x")
	f.RedisKeys = []string{"pre-k1y" + strings.Repeat("x", MaxGlobMatchBytes)}
	if got := strings.Join(fired(rs, f), " "); got != "fast" {
		t.Fatalf("long key fired %q", got)
	}
	f.RedisKeys = append(f.RedisKeys, "short-k1y")
	if got := strings.Join(fired(rs, f), " "); got != "nfa fast" {
		t.Fatalf("long and short key fired %q", got)
	}
}

func TestRedisProtectedCommands(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: star, proxy: cache, match: {redis_command: "*"}, actions: [redis_drop]}
  - {name: mu, proxy: cache, match: {redis_command: "mu*"}, actions: [redis_drop]}
  - {name: multi-q, proxy: cache, match: {redis_command: "mult?"}, actions: [redis_drop]}
  - {name: tx, proxy: cache, match: {redis_category: transaction}, actions: [redis_drop]}
  - {name: fast, proxy: cache, match: {redis_category: fast}, actions: [redis_drop]}
  - {name: conn, proxy: cache, match: {redis_category: connection}, actions: [redis_drop]}
  - {name: bare, proxy: cache, actions: [redis_drop]}
  - {name: keyonly, proxy: cache, match: {redis_key: "*"}, actions: [redis_drop]}
  - {name: multi, proxy: cache, match: {redis_command: multi}, actions: [redis_drop]}
  - {name: multi-upper, proxy: cache, match: {redis_command: MULTI}, actions: [redis_drop]}
  - {name: multi-cat, proxy: cache, match: {redis_command: multi, redis_category: transaction}, actions: [redis_drop]}
  - {name: auth, proxy: cache, match: {redis_command: auth}, actions: [redis_drop]}
  - {name: setinfo, proxy: cache, match: {redis_command: "CLIENT|SetInfo"}, actions: [redis_drop]}
  - {name: setname, proxy: cache, match: {redis_command: "client|setname"}, actions: [redis_drop]}
  - {name: client, proxy: cache, match: {redis_command: client}, actions: [redis_drop]}
  - {name: select-key, proxy: cache, match: {redis_command: select, redis_key: "*"}, actions: [redis_drop]}
`)
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"MULTI"}, "multi multi-upper"},
		{[]string{"multi"}, "multi multi-upper"},
		{[]string{"auth", "secret"}, "auth"},
		{[]string{"AUTH", "user", "secret"}, "auth"},
		{[]string{"hello", "3"}, ""},
		{[]string{"select", "1"}, ""},
		{[]string{"reset"}, ""},
		{[]string{"quit"}, ""},
		{[]string{"client", "SETINFO", "lib-name", "x"}, "setinfo"},
		{[]string{"CLIENT", "setname", "x"}, "setname"},
		{[]string{"client", "list"}, "star conn bare"},
		{[]string{"client", "kill", "id", "1"}, "star conn bare"},
		{[]string{"exec"}, "star tx bare"},
		{[]string{"multiply"}, "star mu bare"},
	} {
		f := redisFacts(t, tc.argv...)
		if got := strings.Join(fired(rs, f), " "); got != tc.want {
			t.Errorf("%q: fired %q, want %q (facts %+v)", tc.argv, got, tc.want, *f)
		}
	}
	// The 7.0 table has no client|setinfo: the command is "client" with
	// the protected name client|setinfo, and a literal "client" rule
	// does not match it.
	f := redisFacts(t, "client", "setinfo", "lib-ver", "1")
	if f.RedisCommand != "client" || !f.RedisKnown || f.RedisProtected != "client|setinfo" {
		t.Fatalf("facts %+v", *f)
	}

	// Unmatched protected commands do not count toward triggers.
	rs = mustRuleSet(t, `  - {name: nth, proxy: cache, trigger: {every_nth: 2}, actions: [redis_drop]}
  - {name: first, proxy: cache, match: {redis_command: "*"}, trigger: {first_n: 1}, actions: [redis_drop]}
`)
	for _, argv := range [][]string{{"auth", "pw"}, {"hello", "3"}, {"select", "0"}, {"client", "setname", "a"}, {"client", "setinfo", "lib-name", "b"}, {"multi"}, {"reset"}} {
		if got := fired(rs, redisFacts(t, argv...)); got != nil {
			t.Fatalf("%q fired %v", argv, got)
		}
	}
	if got := strings.Join(fired(rs, redisFacts(t, "get", "k")), " "); got != "first" {
		t.Fatalf("first command fired %q, want first", got)
	}
	if got := strings.Join(fired(rs, redisFacts(t, "get", "k")), " "); got != "nth" {
		t.Fatalf("second command fired %q, want nth", got)
	}
}

func TestRedisRouteKey(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"GET", "k"}, "get"},
		{[]string{"config", "GET", "x"}, "config|get"},
		{[]string{"config", "nosuch"}, "config"},
		{[]string{"json.get", "k"}, "unknown"},
		{[]string{"s3cr3t-word"}, "unknown"},
		{[]string{""}, "unknown"},
		{[]string{"a b"}, "unknown"},
	} {
		if got := routeKey(redisFacts(t, tc.argv...)); got != tc.want {
			t.Errorf("%q: route %q, want %q", tc.argv, got, tc.want)
		}
	}
	rs := mustRuleSet(t, "  - {name: nth, proxy: cache, scope: route, trigger: {every_nth: 2}, actions: [redis_drop]}\n")
	seq := []string{"get", "set", "get", "nosuch1", "set", "nosuch2", "get", "get"}
	var b strings.Builder
	for _, c := range seq {
		argv := []string{c, "k"}
		if c == "set" {
			argv = append(argv, "v")
		}
		if fired(rs, redisFacts(t, argv...)) != nil {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	if got := b.String(); got != "00101101" {
		t.Fatalf("every second command per route fired %s, want 00101101", got)
	}
	if got := routeCount(rs, "nth", "unknown"); got != 2 {
		t.Fatalf("unknown route count %d, want 2", got)
	}
	if got := routeCount(rs, "nth", "nosuch1"); got != 0 {
		t.Fatal("an unknown command name entered keyed state")
	}
}

func TestRedisWildcardAndWants(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: l4, proxy: "*", actions: [{latency: {ms: 5}}]}
  - {name: rd, proxy: "*", actions: [{redis_delay: {ms: 7}}]}
  - {name: start, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
  - {name: off, proxy: cache, enabled: false, match: {redis_command: get}, actions: [redis_terminate]}
`)
	conn := &Facts{Proxy: "cache", Protocol: ProtocolRedis, Phase: PhaseConn, ConnID: 1}
	if got := fired(rs, conn); len(got) != 1 || got[0] != "l4" {
		t.Fatalf("conn phase fired %v", got)
	}
	if got := fired(rs, redisFacts(t, "get", "k")); len(got) != 1 || got[0] != "rd" {
		t.Fatalf("command phase fired %v", got)
	}
	start := &Facts{Proxy: "cache", Protocol: ProtocolRedis, Phase: PhaseStartup, ConnID: 1}
	if got := fired(rs, start); len(got) != 1 || got[0] != "start" {
		t.Fatalf("startup phase fired %v", got)
	}
	web := webReq("GET", "/", nil)
	for _, fd := range rs.Evaluate(web) {
		t.Fatalf("redis rule %s fired on http", fd.Rule.Name)
	}
	for _, tc := range []struct {
		proxy string
		proto Protocol
		phase Phase
		want  bool
	}{
		{"cache", ProtocolRedis, PhaseCommand, true},
		{"cache", ProtocolRedis, PhaseStartup, true},
		{"cache", ProtocolRedis, PhaseConn, true},
		{"web", ProtocolHTTP, PhaseCommand, false},
		{"db", ProtocolPG, PhaseStartup, false},
		{"other", ProtocolRedis, PhaseStartup, false},
	} {
		if got := rs.Wants(tc.proxy, tc.proto, tc.phase); got != tc.want {
			t.Errorf("Wants(%s, %s, %s) = %v", tc.proxy, tc.proto, tc.phase, got)
		}
	}
	if rs.WithPanic(true).Wants("cache", ProtocolRedis, PhaseCommand) {
		t.Fatal("Wants in panic mode")
	}
}

// redisFullYAML uses every redis field and action.
const redisFullYAML = `
version: 1
seed: 3
log: {pg_statements: true, redis_keys: true}
proxies:
  - name: cache
    protocol: redis
    listen: 127.0.0.1:16379
    upstream: 127.0.0.1:6379
    max_conns: 8
    tls: {upstream: true, server_name: redis.local}
rules:
  - name: err
    proxy: cache
    match: {redis_command: "config|*", redis_key: "a?*", redis_category: admin}
    trigger: {every_nth: 2}
    scope: route
    actions:
      - redis_error: {code: READONLY, message: "You can't write against a read only replica.", phase: command, preset: redis_readonly}
      - redis_delay: {ms: 250, jitter_ms: 50}
  - {name: start, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}
  - {name: miss, proxy: cache, match: {redis_command: get}, actions: [redis_miss]}
  - {name: wa, proxy: cache, match: {redis_command: exec}, actions: [{redis_watch_abort: {}}]}
  - {name: drop, proxy: cache, actions: [redis_drop]}
  - {name: term, proxy: "*", actions: [redis_terminate]}
  - {name: zero, proxy: cache, actions: [{redis_delay: {ms: 0}}]}
`

func TestRedisConfigRoundTrip(t *testing.T) {
	c1, err := Load([]byte(redisFullYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(c1, 1); err != nil {
		t.Fatal(err)
	}
	m := c1.Rules[0].Match
	if m.RedisCommand != "config|*" || m.RedisKey != "a?*" || m.RedisCategory != "admin" || !c1.Log.RedisKeys {
		t.Fatalf("decoded %+v", c1)
	}
	kinds := map[ActionKind]bool{}
	for _, r := range c1.Rules {
		for _, a := range r.Actions {
			kinds[a.Kind()] = true
		}
	}
	if len(kinds) != 6 {
		t.Fatalf("fixture uses %d redis action kinds, want 6", len(kinds))
	}
	out, err := c1.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(out)
	if err != nil || !reflect.DeepEqual(c1, c2) {
		t.Fatalf("YAML round trip: %v\n%s", err, out)
	}
	j, err := json.Marshal(c1)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"redis_keys":true`, `"redis_command":"config|*"`, `"redis_key":"a?*"`, `"redis_category":"admin"`,
		`{"redis_error":{"preset":"redis_max_clients"}}`, `{"redis_miss":{}}`, `{"redis_watch_abort":{}}`, `{"redis_drop":{}}`,
		`{"redis_terminate":{}}`, `{"redis_delay":{"ms":0}}`, `{"redis_delay":{"ms":250,"jitter_ms":50}}`} {
		if !strings.Contains(string(j), s) {
			t.Errorf("JSON lacks %s:\n%s", s, j)
		}
	}
	c3, err := LoadJSON(j)
	if err != nil || !reflect.DeepEqual(c1, c3) {
		t.Fatalf("JSON round trip: %v\n%s", err, j)
	}
	j2, _ := json.Marshal(c3)
	if string(j) != string(j2) {
		t.Fatalf("JSON not stable:\n%s\n%s", j, j2)
	}
	// Empty fields are omitted.
	b, _ := json.Marshal(Match{})
	if string(b) != "{}" {
		t.Fatalf("empty match encodes as %s", b)
	}
	b, _ = json.Marshal(LogConfig{})
	if string(b) != "{}" {
		t.Fatalf("empty log encodes as %s", b)
	}
}

func TestRedisDeepCopyIndependent(t *testing.T) {
	c1, err := Load([]byte(redisFullYAML))
	if err != nil {
		t.Fatal(err)
	}
	c2 := c1.DeepCopy()
	if !reflect.DeepEqual(c1, c2) {
		t.Fatal("DeepCopy differs")
	}
	c2.Rules[0].Actions[0].RedisError.Code = "OOM"
	c2.Rules[0].Actions[1].RedisDelay.MS = 1
	c2.Rules[2].Actions[0].RedisMiss = nil
	c2.Rules[0].Match.RedisKey = "z"
	c2.Log.RedisKeys = false
	c3, _ := Load([]byte(redisFullYAML))
	if !reflect.DeepEqual(c1, c3) {
		t.Fatal("mutating the copy changed the original")
	}
	for _, r := range c1.Rules {
		for _, a := range r.Actions {
			if a.DeepCopy().Kind() != a.Kind() {
				t.Fatalf("DeepCopy lost %s", a.Kind())
			}
		}
	}
}

func TestRedisGlobBudget(t *testing.T) {
	// A redis_command glob folds case, so even a literal costs an NFA word.
	if n := globNFAWords("get", true); n != 1 {
		t.Fatalf("literal redis_command costs %d words", n)
	}
	long := func(i int) string { return fmt.Sprintf("*%s%d", strings.Repeat("a?", 500), i) }
	if globNFAWords(long(0), true) != 16 || globNFAWords(long(0), false) != 16 {
		t.Fatal("fixture glob size changed")
	}
	n := MaxGlobWords / 16
	cmdRules := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  - {name: r%d, proxy: cache, match: {redis_command: '%s'}, actions: [redis_drop]}\n", i, long(i))
		}
		return b.String()
	}
	if _, err := Load([]byte(evalProxies + cmdRules(n))); err != nil {
		t.Fatalf("redis_command at the budget: %v", err)
	}
	_, err := Load([]byte(evalProxies + cmdRules(n) + "  - {name: over, proxy: cache, match: {redis_command: get}, actions: [redis_drop]}\n"))
	if err == nil {
		t.Fatal("a literal redis_command over the budget: accepted")
	}
	ve := fieldErrs(t, err)
	if len(ve) != 1 || !hasFieldErr(ve, fmt.Sprintf("rules[%d].match.redis_command", n), "other than host and redis_command cost nothing") {
		t.Fatalf("errors = %v", ve)
	}

	keyRules := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  - {name: r%d, proxy: cache, match: {redis_key: '%s'}, actions: [redis_drop]}\n", i, long(i))
		}
		return b.String()
	}
	if _, err := Load([]byte(evalProxies + keyRules(n))); err != nil {
		t.Fatalf("redis_key at the budget: %v", err)
	}
	_, err = Load([]byte(evalProxies + keyRules(n+1)))
	if !hasFieldErr(fieldErrs(t, err), fmt.Sprintf("rules[%d].match.redis_key", n), "globs too costly") {
		t.Fatalf("redis_key over the budget: %v", err)
	}
	// The same glob on redis_key and on path counts once per field.
	var mixed strings.Builder
	for i := range n {
		fmt.Fprintf(&mixed, "  - {name: k%d, proxy: cache, match: {redis_key: '%s'}, actions: [redis_drop]}\n", i, long(0))
		fmt.Fprintf(&mixed, "  - {name: p%d, proxy: web, match: {path: '%s'}, actions: [drop]}\n", i, long(0))
	}
	if _, err := Load([]byte(evalProxies + mixed.String())); err != nil {
		t.Fatalf("one glob per field: %v", err)
	}
	if words := 2 * globNFAWords(long(0), false); words*(n/2+1) <= MaxGlobWords {
		t.Fatal("fixture too small")
	}
	var twoFields strings.Builder
	for i := range n/2 + 1 {
		fmt.Fprintf(&twoFields, "  - {name: k%d, proxy: cache, match: {redis_key: '%s', redis_command: '%s'}, actions: [redis_drop]}\n", i, long(i), long(i))
	}
	if _, err := Load([]byte(evalProxies + twoFields.String())); err == nil {
		t.Fatal("redis_command and redis_key globs are not both counted")
	}
}

package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/presets"
	mysqllex "github.com/zuhef/snag/internal/sqllex/mysql"
)

// sqlFacts are statement-phase facts on the mysql proxy sql.
func sqlFacts(stmt string) *Facts {
	return &Facts{Proxy: "sql", Protocol: ProtocolMySQL, Phase: PhaseStatement, ConnID: 1, Statement: stmt}
}

func bptr(b bool) *bool { return &b }

func TestMySQLKinds(t *testing.T) {
	if protoBit(ProtocolMySQL) != 1<<5 {
		t.Fatalf("mysql bit = %b, want bit 5", protoBit(ProtocolMySQL))
	}
	for _, k := range []ActionKind{KindMySQLError, KindMySQLDelay, KindMySQLTerminate} {
		if k.Phase() != PhaseStatement || !reflect.DeepEqual(k.Protocols(), []Protocol{ProtocolMySQL}) {
			t.Errorf("%s: phase %s, protocols %v", k, k.Phase(), k.Protocols())
		}
	}
	for _, tc := range []struct {
		a    MySQLErrorAction
		want Phase
	}{
		{MySQLErrorAction{}, PhaseStatement},
		{MySQLErrorAction{Phase: PhaseStartup}, PhaseStartup},
		{MySQLErrorAction{Preset: "mysql_too_many_connections"}, PhaseStartup},
		{MySQLErrorAction{Preset: "mysql_too_many_connections", Phase: PhaseStatement}, PhaseStatement},
		{MySQLErrorAction{Preset: "mysql_deadlock"}, PhaseStatement},
		{MySQLErrorAction{Preset: "mysql_deadlock", Phase: PhaseStartup}, PhaseStartup},
		{MySQLErrorAction{Preset: "nope"}, PhaseStatement},
		{MySQLErrorAction{Phase: PhaseCommand}, ""},
		{MySQLErrorAction{Phase: "Statement"}, ""},
	} {
		a := tc.a
		if got := (Action{MySQLError: &a}).Phase(); got != tc.want {
			t.Errorf("%+v: phase %q, want %q", tc.a, got, tc.want)
		}
	}
	for _, a := range []Action{{MySQLDelay: &MySQLDelayAction{}}, {MySQLTerminate: &Empty{}}} {
		if a.Phase() != PhaseStatement {
			t.Errorf("%s: phase %s", a.Kind(), a.Phase())
		}
	}
}

func TestValidateMySQLGood(t *testing.T) {
	y := withRules(`
  - {name: deadlock, proxy: sql, trigger: {percent: 5}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: deadlock-norb, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, rollback: false}}]}
  - {name: plain, proxy: sql, actions: [{mysql_error: {errno: 1146}}]}
  - {name: full, proxy: sql, match: {statement: "^insert"}, scope: route, trigger: {every_nth: 2},
     actions: [{mysql_delay: {ms: 250, jitter_ms: 50}}, {mysql_error: {errno: 1205, sqlstate: HY000, message: "Lock wait timeout exceeded", rollback: true, close: true}}]}
  - {name: class02, proxy: sql, actions: [{mysql_error: {errno: 1329, sqlstate: "02000"}}]}
  - {name: edges, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: "0Z000"}}]}
  - {name: edges2, proxy: sql, actions: [{mysql_error: {errno: 65534, sqlstate: ZZZZZ}}]}
  - {name: below-client, proxy: sql, actions: [{mysql_error: {errno: 1999}}]}
  - {name: above-client, proxy: sql, actions: [{mysql_error: {errno: 3000}}]}
  - {name: start, proxy: sql, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
  - {name: start2, proxy: sql, actions: [{mysql_error: {errno: 1040, message: "Too many connections", phase: startup}}]}
  - {name: start3, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, phase: startup}}]}
  - {name: start-as-stmt, proxy: sql, actions: [{mysql_error: {preset: mysql_too_many_connections, phase: statement, rollback: true}}]}
  - {name: shutdown-open, proxy: sql, actions: [{mysql_error: {preset: mysql_server_shutdown, close: false}}]}
  - {name: crash, proxy: sql, actions: [mysql_terminate]}
  - {name: zero, proxy: sql, actions: [{mysql_delay: {ms: 0}}]}
  - {name: max, proxy: sql, actions: [{mysql_delay: {ms: 3600000, jitter_ms: 3600000}}]}
  - {name: l4, proxy: sql, actions: [{latency: {ms: 5}}, {reset_peer: {after_ms: 100}}]}
  - {name: l4-pass, proxy: sqltls, actions: [{latency: {ms: 5}}]}
  - {name: wild, proxy: "*", match: {statement: "select"}, actions: [{mysql_delay: {ms: 5}}]}
  - {name: wild-start, proxy: "*", actions: [{mysql_error: {preset: mysql_host_not_allowed}}]}
  - {name: msg, proxy: sql, actions: [{mysql_error: {errno: 1105, message: "ünïcode ✓"}}]}
`)
	c, err := Load([]byte(strings.Replace(y, "seed: 7", "seed: 7\nlog: {mysql_statements: true}", 1)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Log.MySQLStatements {
		t.Fatal("log.mysql_statements not decoded")
	}
	if _, err := Compile(c, 1); err != nil {
		t.Fatalf("Compile: %v", err)
	}
}

func TestValidateMySQLBad(t *testing.T) {
	r := func(s string) string { return withRules(s + "\n") }
	px := func(s string) string { return "proxies: [" + s + "]" }
	const e = "rules[0].actions[0].mysql_error"
	cases := []struct {
		name, yaml, field, msg string
	}{
		{"bad protocol lists mysql", px("{name: a, protocol: mariadb, listen: '127.0.0.1:1', upstream: 'a:1'}"), "proxies[0].protocol", `must be one of tcp, http, grpc, pg, redis, mysql (got "mariadb")`},
		{"mysql opts on pg", px("{name: a, protocol: pg, listen: '127.0.0.1:1', upstream: 'a:1', mysql: {client_tls: deny}}"), "proxies[0].mysql", "only valid for protocol mysql"},
		{"pg opts on mysql", px("{name: a, protocol: mysql, listen: '127.0.0.1:1', upstream: 'a:1', pg: {client_tls: deny}}"), "proxies[0].pg", "only valid for protocol pg"},
		{"client tls terminate plaintext upstream", px("{name: a, protocol: mysql, listen: '127.0.0.1:1', upstream: 'a:1', mysql: {client_tls: terminate}, tls: {cert_names: [localhost]}}"), "proxies[0].tls.upstream", "must be true with mysql.client_tls: terminate; a TLS client would send its password in cleartext over the plaintext upstream"},
		{"client tls case", px("{name: a, protocol: mysql, listen: '127.0.0.1:1', upstream: 'a:1', mysql: {client_tls: Deny}}"), "proxies[0].mysql.client_tls", `must be deny, passthrough or terminate (got "Deny")`},
		{"passthrough with upstream tls", px("{name: a, protocol: mysql, listen: '127.0.0.1:1', upstream: 'a:1', tls: {upstream: true}, mysql: {client_tls: passthrough}}"), "proxies[0].tls.upstream", "cannot be combined with mysql.client_tls: passthrough"},
		{"passthrough statement rule", r("  - {name: r, proxy: sqltls, actions: [mysql_terminate]}"), "rules[0].actions", `proxy "sqltls" uses mysql.client_tls: passthrough; only connection-phase actions are allowed`},
		{"passthrough startup rule", r("  - {name: r, proxy: sqltls, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}"), "rules[0].actions", `proxy "sqltls" uses mysql.client_tls: passthrough`},
		{"errno required", r("  - {name: r, proxy: sql, actions: [{mysql_error: {sqlstate: HY000}}]}"), e + ".errno", "required (or set preset)"},
		{"errno empty", r("  - {name: r, proxy: sql, actions: [{mysql_error: {}}]}"), e + ".errno", "required (or set preset)"},
		{"errno negative", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: -5}}]}"), e + ".errno", "must be 1..65534"},
		{"errno progress marker", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 65535}}]}"), e + ".errno", "must be 1..65534"},
		{"errno huge", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 4294968509}}]}"), e + ".errno", "must be 1..65534"},
		{"errno client 2000", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 2000}}]}"), e + ".errno", "2000-2999 are client library errors that a server never sends; use mysql_terminate for a lost connection (2013)"},
		{"errno client 2013", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 2013}}]}"), e + ".errno", "2000-2999 are client library errors"},
		{"errno client 2999 over preset", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 2999, preset: mysql_deadlock}}]}"), e + ".errno", "2000-2999 are client library errors"},
		{"sqlstate short", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: zz}}]}"), e + ".sqlstate", "must be 5 characters [0-9A-Z]"},
		{"sqlstate lower", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: hy000}}]}"), e + ".sqlstate", "must be 5 characters [0-9A-Z]"},
		{"sqlstate long", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: HY0000}}]}"), e + ".sqlstate", "must be 5 characters [0-9A-Z]"},
		{"sqlstate success", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: '00000'}}]}"), e + ".sqlstate", "class 00 is success and class 01 a warning; neither is an error"},
		{"sqlstate warning", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, sqlstate: 01ABC}}]}"), e + ".sqlstate", "class 00 is success and class 01 a warning"},
		{"sqlstate at startup", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1040, sqlstate: '08004', phase: startup}}]}"), e + ".sqlstate", "an ERR sent before the handshake carries no SQLSTATE"},
		{"sqlstate at startup preset", r("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: mysql_too_many_connections, sqlstate: '08004'}}]}"), e + ".sqlstate", "carries no SQLSTATE"},
		{"rollback at startup", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1040, phase: startup, rollback: true}}]}"), e + ".rollback", "only valid with phase statement"},
		{"rollback false at startup preset", r("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, phase: startup, rollback: false}}]}"), e + ".rollback", "only valid with phase statement"},
		{"close at startup preset", r("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: mysql_host_not_allowed, close: true}}]}"), e + ".close", "only valid with phase statement"},
		{"message crlf", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, message: \"a\\r\\nb\"}}]}"), e + ".message", "must be at most 512 bytes of text without control characters"},
		{"message tab", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, message: \"a\\tb\"}}]}"), e + ".message", "without control characters"},
		{"message del", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, message: \"a\\x7Fb\"}}]}"), e + ".message", "without control characters"},
		{"message nul", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, message: \"a\\0b\"}}]}"), e + ".message", "without control characters"},
		{"message long", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, message: " + strings.Repeat("m", 513) + "}}]}"), e + ".message", "at most 512 bytes"},
		{"phase", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, phase: command}}]}"), e + ".phase", `must be statement or startup (got "command")`},
		{"preset unknown", r("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: deadlock_detected}}]}"), e + ".preset", `unknown mysql preset "deadlock_detected"`},
		{"preset unknown needs errno", r("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: nope}}]}"), e + ".errno", "required (or set preset)"},
		{"param", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, code: X}}]}"), e + ".code", "unknown field"},
		{"rollback type", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1, rollback: yes}}]}"), e + ".rollback", ""},
		{"delay negative", r("  - {name: r, proxy: sql, actions: [{mysql_delay: {ms: -1}}]}"), "rules[0].actions[0].mysql_delay.ms", "must be 0..3600000"},
		{"delay over", r("  - {name: r, proxy: sql, actions: [{mysql_delay: {ms: 3600001}}]}"), "rules[0].actions[0].mysql_delay.ms", "must be 0..3600000"},
		{"jitter over", r("  - {name: r, proxy: sql, actions: [{mysql_delay: {ms: 1, jitter_ms: 3600001}}]}"), "rules[0].actions[0].mysql_delay.jitter_ms", "must be 0..3600000"},
		{"jitter negative", r("  - {name: r, proxy: sql, actions: [{mysql_delay: {ms: 1, jitter_ms: -1}}]}"), "rules[0].actions[0].mysql_delay.jitter_ms", "must be 0..3600000"},
		{"mysql action on pg", r("  - {name: r, proxy: db, actions: [{mysql_error: {errno: 1}}]}"), e, `not supported for protocol pg (proxy "db"); supported: mysql`},
		{"mysql terminate on redis", r("  - {name: r, proxy: cache, actions: [mysql_terminate]}"), "rules[0].actions[0].mysql_terminate", "not supported for protocol redis"},
		{"pg action on mysql", r("  - {name: r, proxy: sql, actions: [pg_terminate]}"), "rules[0].actions[0].pg_terminate", "not supported for protocol mysql"},
		{"http action on mysql", r("  - {name: r, proxy: sql, actions: [drop]}"), "rules[0].actions[0].drop", "not supported for protocol mysql"},
		{"redis match on mysql", r("  - {name: r, proxy: sql, match: {redis_command: get}, actions: [mysql_terminate]}"), "rules[0].match.redis_command", "not supported for protocol mysql"},
		{"statement on startup", r("  - {name: r, proxy: sql, match: {statement: x}, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}"), "rules[0].match.statement", "needs phase statement, but the rule's actions run in phase startup"},
		{"startup mixed", r("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1040, phase: startup}}, {mysql_delay: {ms: 1}}]}"), "rules[0].actions[1].mysql_delay", "share one phase"},
		{"l4 mixed", r("  - {name: r, proxy: sql, actions: [{latency: {ms: 1}}, mysql_terminate]}"), "rules[0].actions[1].mysql_terminate", "share one phase"},
		{"route scope startup", r("  - {name: r, proxy: sql, scope: route, actions: [{mysql_error: {preset: mysql_host_not_allowed}}]}"), "rules[0].scope", "route scope needs request, statement or command phase actions (rule runs in phase startup)"},
		{"header trigger on mysql", r("  - {name: r, proxy: sql, trigger: {header: x-f}, actions: [mysql_terminate]}"), "rules[0].trigger.header", "not supported for protocol mysql"},
		{"wildcard incompatible", r("  - {name: r, proxy: '*', actions: [{pg_delay: {ms: 1}}, {mysql_delay: {ms: 1}}]}"), "rules[0]", "no protocol supports"},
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
	// One error per problem: an unset errno without a preset is not also
	// reported as out of range.
	_, err := Load([]byte(r("  - {name: r, proxy: sql, actions: [{mysql_error: {}}]}")))
	if ve := fieldErrs(t, err); len(ve) != 1 || ve[0].Error() != "rules[0].actions[0].mysql_error.errno: required (or set preset)" {
		t.Fatalf("errors = %v", err)
	}
}

// TestMySQLErrorMessageText checks the message rule on text YAML cannot
// carry: invalid UTF-8 and each control byte.
func TestMySQLErrorMessageText(t *testing.T) {
	check := func(msg string) error {
		c, err := Load([]byte(withRules("  - {name: r, proxy: sql, actions: [{mysql_error: {errno: 1105}}]}\n")))
		if err != nil {
			t.Fatal(err)
		}
		c.Rules[0].Actions[0].MySQLError.Message = msg
		return c.Validate()
	}
	for _, ok := range []string{"", "x", strings.Repeat("é", 256), "ünïcode ✓ " + strings.Repeat("a", 497)} {
		if err := check(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	bad := []string{"\xff", "a\xc3", strings.Repeat("é", 256) + "a"}
	for b := 0; b < 0x20; b++ {
		bad = append(bad, "a"+string(rune(b))+"b")
	}
	bad = append(bad, "\x7f")
	for _, msg := range bad {
		if !hasFieldErr(fieldErrs(t, check(msg)), "rules[0].actions[0].mysql_error.message", "without control characters") {
			t.Errorf("%q accepted", msg)
		}
	}
}

func TestMySQLProxyDefaults(t *testing.T) {
	c, err := Load([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	var sql, sqltls *ProxySpec
	for i := range c.Proxies {
		switch c.Proxies[i].Name {
		case "sql":
			sql = &c.Proxies[i]
		case "sqltls":
			sqltls = &c.Proxies[i]
		}
		if c.Proxies[i].Protocol != ProtocolMySQL && c.Proxies[i].MySQL != nil {
			t.Errorf("%s got a mysql block", c.Proxies[i].Name)
		}
	}
	if sql.MySQL == nil || sql.MySQL.ClientTLS != ClientTLSDeny || sql.PG != nil {
		t.Fatalf("mysql defaults: %+v", sql)
	}
	if sqltls.MySQL.ClientTLS != ClientTLSPassthrough {
		t.Fatalf("explicit passthrough lost: %+v", sqltls.MySQL)
	}
	before := c.DeepCopy()
	c.ApplyDefaults()
	if !reflect.DeepEqual(before, c) {
		t.Fatal("ApplyDefaults is not idempotent")
	}
	p := ProxySpec{Name: "m", Protocol: ProtocolMySQL, Listen: ":1", MySQL: &MySQLOptions{}}
	p.ApplyDefaults()
	if p.MySQL.ClientTLS != ClientTLSDeny {
		t.Fatalf("empty client_tls not defaulted: %+v", p.MySQL)
	}
}

func TestMySQLErrorDefaults(t *testing.T) {
	for _, p := range presets.MySQLPresets() {
		t.Run(p.Name, func(t *testing.T) {
			rs := mustRuleSet(t, fmt.Sprintf("  - {name: r, proxy: sql, actions: [{mysql_error: {preset: %s}}]}\n", p.Name))
			phase := PhaseStatement
			if p.Phase == presets.MySQLPhaseStartup {
				phase = PhaseStartup
			}
			f := sqlFacts("select 1")
			f.Phase = phase
			fd := rs.Evaluate(f)
			if len(fd) != 1 {
				t.Fatalf("fired %d rules in phase %s", len(fd), phase)
			}
			a := fd[0].Actions[0].MySQLError
			if a.Rollback == nil || a.Close == nil {
				t.Fatalf("fired action has nil rollback or close: %+v", a)
			}
			if a.Errno != p.Errno || a.SQLState != p.SQLState || a.Message != p.Message || a.Phase != phase ||
				*a.Rollback != p.Rollback || *a.Close != p.Close || a.Preset != p.Name {
				t.Fatalf("fired %+v (rollback %v, close %v), want preset %+v", *a, *a.Rollback, *a.Close, p)
			}
		})
	}
	rs := mustRuleSet(t, `  - {name: plain, proxy: sql, actions: [{mysql_error: {errno: 1146}}]}
  - {name: state, proxy: sql, actions: [{mysql_error: {errno: 1146, sqlstate: 42S02}}]}
  - {name: norb, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, rollback: false}}]}
  - {name: over, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, errno: 1205, sqlstate: HY000, message: other, close: true}}]}
  - {name: stay, proxy: sql, actions: [{mysql_error: {preset: mysql_server_shutdown, close: false, rollback: true}}]}
  - {name: start-as-stmt, proxy: sql, actions: [{mysql_error: {preset: mysql_too_many_connections, phase: statement}}]}
  - {name: start, proxy: sql, actions: [{mysql_error: {errno: 1040, phase: startup}}]}
  - {name: stmt-as-start, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock, phase: startup}}]}
`)
	type res struct {
		errno           int
		state, msg      string
		phase           Phase
		rollback, close bool
	}
	want := map[string]res{
		"plain":         {1146, "HY000", "simulated error injected by snag", PhaseStatement, false, false},
		"state":         {1146, "42S02", "simulated error injected by snag", PhaseStatement, false, false},
		"norb":          {1213, "40001", "Deadlock found when trying to get lock; try restarting transaction", PhaseStatement, false, false},
		"over":          {1205, "HY000", "other", PhaseStatement, true, true},
		"stay":          {1053, "08S01", "Server shutdown in progress", PhaseStatement, true, false},
		"start-as-stmt": {1040, "HY000", "Too many connections", PhaseStatement, false, false},
		"start":         {1040, "", "simulated error injected by snag", PhaseStartup, false, false},
		"stmt-as-start": {1213, "", "Deadlock found when trying to get lock; try restarting transaction", PhaseStartup, false, false},
	}
	var got []Fired
	got = append(got, rs.Evaluate(sqlFacts("select 1"))...)
	st := sqlFacts("")
	st.Phase = PhaseStartup
	got = append(got, rs.Evaluate(st)...)
	if len(got) != len(want) {
		t.Fatalf("fired %d rules, want %d", len(got), len(want))
	}
	for _, f := range got {
		a := f.Actions[0].MySQLError
		r := res{a.Errno, a.SQLState, a.Message, a.Phase, *a.Rollback, *a.Close}
		if r != want[f.Rule.Name] {
			t.Errorf("%s: fired %+v, want %+v", f.Rule.Name, r, want[f.Rule.Name])
		}
	}
	// The stored rule keeps what was written, and the fired action shares
	// no pointer with it.
	stored := rs.Rule("norb").Actions[0].MySQLError
	if want := (MySQLErrorAction{Preset: "mysql_deadlock", Rollback: bptr(false)}); !reflect.DeepEqual(*stored, want) {
		t.Fatalf("stored action changed: %+v", *stored)
	}
	for _, f := range rs.Evaluate(sqlFacts("select 1")) {
		if f.Rule.Name == "norb" {
			*f.Actions[0].MySQLError.Rollback = true
		}
	}
	if *rs.Rule("norb").Actions[0].MySQLError.Rollback {
		t.Fatal("writing the fired action changed the stored rule")
	}
	if a := rs.Rule("plain").Actions[0].MySQLError; !reflect.DeepEqual(*a, MySQLErrorAction{Errno: 1146}) {
		t.Fatalf("stored action changed: %+v", *a)
	}
}

func TestMySQLStatementMatchAndRoute(t *testing.T) {
	rs := mustRuleSet(t, `  - {name: pg, proxy: "*", match: {statement: "^update"}, actions: [{pg_delay: {ms: 1}}]}
  - {name: my, proxy: "*", match: {statement: "^update"}, actions: [{mysql_delay: {ms: 1}}]}
  - {name: term, proxy: sql, match: {statement: "^delete"}, actions: [mysql_terminate]}
`)
	if got := fired(rs, sqlFacts("UPDATE t SET a = 1")); !reflect.DeepEqual(got, []string{"my"}) {
		t.Fatalf("mysql statement fired %v", got)
	}
	pg := &Facts{Proxy: "db", Protocol: ProtocolPG, Phase: PhaseStatement, Statement: "update t set a = 1"}
	if got := fired(rs, pg); !reflect.DeepEqual(got, []string{"pg"}) {
		t.Fatalf("pg statement fired %v", got)
	}
	if got := fired(rs, sqlFacts("delete from t")); !reflect.DeepEqual(got, []string{"term"}) {
		t.Fatalf("delete fired %v", got)
	}
	if got := fired(rs, sqlFacts("select 1")); got != nil {
		t.Fatalf("select fired %v", got)
	}
	// Wants follows the action's protocol, not only the statement match.
	rs = mustRuleSet(t, `  - {name: any, proxy: "*", match: {statement: "^select"}, actions: [{mysql_error: {errno: 1105}}]}
`)
	if !rs.Wants("sql", ProtocolMySQL, PhaseStatement) || rs.Wants("db", ProtocolPG, PhaseStatement) {
		t.Fatal("Wants for a mysql statement rule on *")
	}

	f := sqlFacts("SELECT * FROM `t` WHERE id = 42 AND name = 'x'")
	if got, want := routeKey(f), mysqllex.Fingerprint(f.Statement); got != want || got == "" || strings.Contains(got, "42") {
		t.Fatalf("route key %q, want the MySQL fingerprint %q", got, want)
	}
	rs = mustRuleSet(t, "  - {name: nth, proxy: sql, scope: route, trigger: {every_nth: 2}, actions: [{mysql_error: {errno: 1105}}]}\n")
	var b strings.Builder
	for _, q := range []string{"select 1", "select * from t where a = 'x'", "SELECT 2", "select * from t where a = \"y\"", "insert into t values (1)"} {
		if fired(rs, sqlFacts(q)) != nil {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	if got := b.String(); got != "00110" {
		t.Fatalf("every second statement per fingerprint fired %s, want 00110", got)
	}
}

// TestMySQLRoutesBounded: route keys are fingerprints of client SQL, so a
// client sending endless distinct statements is held to MaxRouteStates.
func TestMySQLRoutesBounded(t *testing.T) {
	rs := mustRuleSet(t, "  - {name: r, proxy: sql, scope: route, trigger: {every_nth: 1000000}, actions: [mysql_terminate]}\n")
	for i := range 2*MaxRouteStates + 10 {
		rs.Evaluate(sqlFacts(fmt.Sprintf("select * from t%d", i)))
	}
	if r, _ := keyedEntries(rs); r != MaxRouteStates {
		t.Fatalf("route entries = %d, want %d", r, MaxRouteStates)
	}
}

func TestMySQLPassthroughAndWants(t *testing.T) {
	c, err := Load([]byte(base + `rules:
  - {name: stmt, proxy: "*", actions: [{mysql_delay: {ms: 1}}]}
  - {name: start, proxy: "*", actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
  - {name: l4, proxy: "*", actions: [{latency: {ms: 1}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := Compile(c, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, ph := range []Phase{PhaseStatement, PhaseStartup} {
		if got := rs.Evaluate(&Facts{Proxy: "sqltls", Protocol: ProtocolMySQL, Phase: ph}); len(got) != 0 {
			t.Fatalf("%s rule fired on a passthrough proxy: %+v", ph, got)
		}
		if rs.Wants("sqltls", ProtocolMySQL, ph) || !rs.Wants("sql", ProtocolMySQL, ph) {
			t.Fatalf("Wants ignores passthrough in phase %s", ph)
		}
		if got := rs.Evaluate(&Facts{Proxy: "sql", Protocol: ProtocolMySQL, Phase: ph}); len(got) != 1 {
			t.Fatalf("%s rule on a deny proxy: %+v", ph, got)
		}
	}
	if got := rs.Evaluate(&Facts{Proxy: "sqltls", Protocol: ProtocolMySQL, Phase: PhaseConn}); len(got) != 1 {
		t.Fatalf("conn rule on a passthrough proxy: %+v", got)
	}
	if got := rs.Evaluate(&Facts{Proxy: "web", Protocol: ProtocolHTTP, Phase: PhaseRequest}); len(got) != 0 {
		t.Fatalf("mysql rule fired on http: %+v", got)
	}
	if rs.WithPanic(true).Wants("sql", ProtocolMySQL, PhaseStatement) {
		t.Fatal("Wants in panic mode")
	}
}

// mysqlFullYAML uses every mysql field and action.
const mysqlFullYAML = `
version: 1
seed: 3
log: {mysql_statements: true}
proxies:
  - name: sql
    protocol: mysql
    listen: 127.0.0.1:13306
    upstream: 127.0.0.1:3306
    tls: {upstream: true, server_name: db.local}
    mysql: {client_tls: deny}
  - {name: sqltls, protocol: mysql, listen: 127.0.0.1:13307, upstream: 127.0.0.1:3307, mysql: {client_tls: passthrough}}
  - {name: sqlterm, protocol: mysql, listen: 127.0.0.1:13308, upstream: 127.0.0.1:3306, mysql: {client_tls: terminate}, tls: {upstream: true, cert_names: [DB.localhost, 127.0.0.1]}}
rules:
  - name: err
    proxy: sql
    match: {statement: "^insert"}
    trigger: {every_nth: 2}
    scope: route
    actions:
      - mysql_error: {errno: 1213, sqlstate: "40001", message: "Deadlock found", phase: statement, rollback: false, close: true, preset: mysql_deadlock}
      - mysql_delay: {ms: 250, jitter_ms: 50}
  - {name: unset, proxy: sql, actions: [{mysql_error: {preset: mysql_deadlock}}]}
  - {name: on, proxy: sql, actions: [{mysql_error: {errno: 1105, rollback: true, close: false}}]}
  - {name: start, proxy: sql, actions: [{mysql_error: {preset: mysql_too_many_connections}}]}
  - {name: term, proxy: "*", actions: [mysql_terminate]}
  - {name: zero, proxy: sql, actions: [{mysql_delay: {ms: 0}}]}
  - {name: l4, proxy: sqltls, actions: [{latency: {ms: 1}}]}
`

func TestMySQLConfigRoundTrip(t *testing.T) {
	c1, err := Load([]byte(mysqlFullYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(c1, 1); err != nil {
		t.Fatal(err)
	}
	e := c1.Rules[0].Actions[0].MySQLError
	if e.Rollback == nil || *e.Rollback || e.Close == nil || !*e.Close || !c1.Log.MySQLStatements {
		t.Fatalf("decoded %+v", e)
	}
	if u := c1.Rules[1].Actions[0].MySQLError; u.Rollback != nil || u.Close != nil {
		t.Fatalf("absent rollback/close decoded as set: %+v", u)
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
	for _, s := range []string{`"mysql_statements":true`, `"mysql":{"client_tls":"deny"}`, `"mysql":{"client_tls":"passthrough"}`,
		`"tls":{"upstream":true,"cert_names":["db.localhost","127.0.0.1"],"client_auth":"none"},"mysql":{"client_tls":"terminate"}`,
		`{"mysql_error":{"errno":1213,"sqlstate":"40001","message":"Deadlock found","phase":"statement","rollback":false,"close":true,"preset":"mysql_deadlock"}}`,
		`{"mysql_error":{"preset":"mysql_deadlock"}}`, `{"mysql_error":{"errno":1105,"rollback":true,"close":false}}`,
		`{"mysql_terminate":{}}`, `{"mysql_delay":{"ms":0}}`, `{"mysql_delay":{"ms":250,"jitter_ms":50}}`} {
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
	if !strings.Contains(string(out), "rollback: false") || strings.Count(string(out), "rollback:") != 2 {
		t.Fatalf("YAML does not keep absent and false rollback apart:\n%s", out)
	}
}

func TestMySQLDeepCopyIndependent(t *testing.T) {
	c1, err := Load([]byte(mysqlFullYAML))
	if err != nil {
		t.Fatal(err)
	}
	c2 := c1.DeepCopy()
	if !reflect.DeepEqual(c1, c2) {
		t.Fatal("DeepCopy differs")
	}
	*c2.Rules[0].Actions[0].MySQLError.Rollback = true
	*c2.Rules[0].Actions[0].MySQLError.Close = false
	c2.Rules[0].Actions[0].MySQLError.Errno = 1
	c2.Rules[0].Actions[1].MySQLDelay.MS = 1
	c2.Rules[4].Actions[0].MySQLTerminate = nil
	c2.Proxies[0].MySQL.ClientTLS = ClientTLSPassthrough
	c2.Log.MySQLStatements = false
	c3, _ := Load([]byte(mysqlFullYAML))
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
	a := Action{MySQLError: &MySQLErrorAction{Errno: 1, Rollback: bptr(true), Close: bptr(true)}}
	b := a.DeepCopy()
	if b.MySQLError == a.MySQLError || b.MySQLError.Rollback == a.MySQLError.Rollback || b.MySQLError.Close == a.MySQLError.Close {
		t.Fatal("DeepCopy shares a mysql_error pointer")
	}
}

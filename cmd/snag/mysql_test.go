package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/presets"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// mysqlConfig has a mysql proxy named db (upstream %s) beside an http and
// a tcp proxy; append the rules.
const mysqlConfig = `version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
  - {name: raw, protocol: tcp, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
  - {name: db, protocol: mysql, listen: 127.0.0.1:0, upstream: %s}
`

func TestFormatEventMySQL(t *testing.T) {
	for _, tc := range []struct {
		info *events.MySQLInfo
		want string
	}{
		{&events.MySQLInfo{Command: "query", Errno: 1213, Rollback: true}, " sqlstate=40001 mysql=command:query,errno:1213,rollback:true note"},
		{&events.MySQLInfo{Command: "execute", Skipped: "long_data"}, " sqlstate=40001 mysql=command:execute,skipped:long_data note"},
		{&events.MySQLInfo{Command: "startup", Errno: 1040}, " sqlstate=40001 mysql=command:startup,errno:1040 note"},
		// An empty field prints nothing.
		{&events.MySQLInfo{}, " sqlstate=40001 note"},
	} {
		e := &client.Event{Kind: "fault", Proxy: "db", ReqID: 2, SQLState: "40001", MySQL: tc.info, Detail: "note"}
		if got := formatEvent(e); !strings.HasSuffix(got, tc.want) {
			t.Errorf("formatEvent(%+v) = %q, want suffix %q", tc.info, got, tc.want)
		}
	}
	// A pass row shows the rollback the event reports, and the mysql token
	// follows the redis one.
	e := &client.Event{Kind: "pass", Proxy: "db", ReqID: 3, Redis: &client.RedisInfo{Keys: 1}, MySQL: &events.MySQLInfo{Command: "query", Rollback: true}}
	if got := formatEvent(e); !strings.HasSuffix(got, " pass       db req=3 redis=keys:1 mysql=command:query,rollback:true") {
		t.Errorf("pass row %q", got)
	}
	if got := formatEvent(&client.Event{Kind: "pass", Proxy: "web", ReqID: 2}); strings.Contains(got, "mysql=") {
		t.Fatalf("no field: %q", got)
	}
}

// Text from a hostile event stays inside one space-free token of one line
// and cannot forge another field; Detail stays the last token.
func TestFormatEventMySQLHostile(t *testing.T) {
	const hostile = "a\x1b[31m\nb <script>x</script> errno:1,rollback:true\u00a0\u202e"
	benign := &client.Event{Kind: "fault", Proxy: "db", ReqID: 2,
		MySQL: &events.MySQLInfo{Command: "q", Errno: 1213, Rollback: true, Skipped: "s"}, Detail: "note"}
	e := *benign
	e.MySQL = &events.MySQLInfo{Command: hostile, Errno: 1213, Rollback: true, Skipped: hostile}
	got := formatEvent(&e)
	if strings.ContainsAny(got, "\x1b\n\r\u00a0\u202e") {
		t.Errorf("raw control or space character in %q", got)
	}
	if n, want := len(strings.Fields(got)), len(strings.Fields(formatEvent(benign))); n != want {
		t.Errorf("%d tokens, want %d: %q", n, want, got)
	}
	f := strings.Fields(got)
	if f[len(f)-1] != "note" {
		t.Errorf("detail is not last: %q", got)
	}
	if tok := f[len(f)-2]; strings.Count(tok, ",errno:") != 1 || strings.Count(tok, ",rollback:") != 1 || strings.Count(tok, ",skipped:") != 1 {
		t.Errorf("forged fields in %q", tok)
	}
	var buf bytes.Buffer
	if err := printEvent(&buf, &e, true); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Count(out, "\n") != 1 || strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("--json line %q", out)
	}
}

// --action, --match and rule set write the mysql fields with their types;
// rollback and close stay absent unless given, and null removes them.
func TestCoerceMySQLRule(t *testing.T) {
	r, err := ruleFromDoc(nil, ruleSpec{name: "r", proxy: "db",
		matches: []string{`statement=^\s*update`},
		actions: []string{"mysql_error.errno=1213", "mysql_error.sqlstate=40001", "mysql_error.message=123", "mysql_error.rollback=false",
			"mysql_delay.ms=500", "mysql_delay.jitter_ms=5", "mysql_terminate"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Match, rules.Match{Statement: `^\s*update`}) {
		t.Fatalf("match %+v", r.Match)
	}
	if len(r.Actions) != 3 || r.Actions[0].MySQLError == nil || r.Actions[1].MySQLDelay == nil || r.Actions[2].MySQLTerminate == nil {
		t.Fatalf("actions %+v", r.Actions)
	}
	me := r.Actions[0].MySQLError
	if me.Errno != 1213 || me.SQLState != "40001" || me.Message != "123" || me.Rollback == nil || *me.Rollback || me.Close != nil {
		t.Fatalf("mysql_error %+v", me)
	}
	if *r.Actions[1].MySQLDelay != (rules.MySQLDelayAction{MS: 500, JitterMS: 5}) {
		t.Fatalf("mysql_delay %+v", r.Actions[1].MySQLDelay)
	}

	got, err := patchedRule(t, r, "actions[0].mysql_error.rollback=null", "actions[0].mysql_error.close=true", "actions[1].mysql_delay.ms=250")
	if err != nil {
		t.Fatal(err)
	}
	ge := got.Actions[0].MySQLError
	if ge.Rollback != nil || ge.Close == nil || !*ge.Close || ge.Errno != 1213 || ge.Message != "123" ||
		*got.Actions[1].MySQLDelay != (rules.MySQLDelayAction{MS: 250, JitterMS: 5}) || got.Actions[2].MySQLTerminate == nil {
		t.Fatalf("rule set kept %+v %+v", ge, got.Actions[1:])
	}
}

// preset ls prints a MySQL table; "-" marks an empty SQLSTATE and a false
// rollback or close.
func TestPresetLsMySQLTable(t *testing.T) {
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
		"MYSQL":                      "MYSQL ERRNO SQLSTATE PHASE ROLLBACK CLOSE DESCRIPTION",
		"mysql_deadlock":             "mysql_deadlock 1213 40001 statement true - Tests retry logic; the transaction is rolled back",
		"mysql_lock_wait_timeout":    "mysql_lock_wait_timeout 1205 HY000 statement - - Only the statement fails",
		"mysql_server_shutdown":      "mysql_server_shutdown 1053 08S01 statement - true Failover",
		"mysql_too_many_connections": "mysql_too_many_connections 1040 - startup - - max_connections reached; connection refused",
	} {
		if !strings.HasPrefix(lines[name], want) {
			t.Errorf("preset ls %s row %q, want prefix %q", name, lines[name], want)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "Account host mismatch; connection refused") {
		t.Error("the MySQL table is not last")
	}
	if !strings.Contains(mustCLI(t, "preset", "ls", "--help"), "network, HTTP, Postgres, Redis and MySQL presets") {
		t.Error("preset ls --help does not name the MySQL presets")
	}
	if !strings.Contains(mustCLI(t, "preset", "apply", "--help"), "snag preset apply mysql_deadlock --proxy db") {
		t.Error("preset apply --help has no MySQL example")
	}
	for args, want := range map[string]string{
		"--help":           "Redis error replies, MySQL errors...)",
		"rule add --help":  `snag rule add --name dl --proxy db --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock`,
		"rule set --help":  "snag rule set mysql-deadlock 'actions[0].mysql_error.message=Deadlock found'",
		"proxy add --help": "snag proxy add --name db --protocol mysql --listen :13306 --upstream 127.0.0.1:3306",
	} {
		if !strings.Contains(mustCLI(t, strings.Fields(args)...), want) {
			t.Errorf("snag %s lacks %q", args, want)
		}
	}
}

// MySQL presets list and apply through the generic preset commands, and
// rule set changes only the keys it names.
func TestMySQLPresetsCLI(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, strings.Replace(mysqlConfig, "%s", "127.0.0.1:1", 1)+"rules: []\n")

	var cat struct {
		MySQL []presets.MySQLPreset `json:"mysql"`
	}
	if err := json.Unmarshal([]byte(mustCLI(t, "preset", "ls", "--json")), &cat); err != nil ||
		!reflect.DeepEqual(cat.MySQL, presets.MySQLPresets()) {
		t.Fatalf("preset ls --json mysql: %v %+v", err, cat.MySQL)
	}

	out := mustCLI(t, "preset", "apply", "mysql_deadlock", "--proxy", "db")
	if !strings.Contains(out, "added rule mysql-deadlock on db: on, trigger always, actions mysql_error") {
		t.Fatalf("preset apply: %q", out)
	}
	mustCLI(t, "rule", "add", "--preset", "mysql_server_shutdown", "--proxy", "*", "--match", `statement=^\s*update`)
	rule := func(name string) rules.Rule {
		for _, r := range in.eng.Config().Rules {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("no rule %s", name)
		return rules.Rule{}
	}
	if r := rule("mysql-deadlock"); len(r.Actions) != 1 || r.Actions[0].MySQLError == nil ||
		*r.Actions[0].MySQLError != (rules.MySQLErrorAction{Preset: "mysql_deadlock"}) || !reflect.DeepEqual(r.Match, rules.Match{}) {
		t.Fatalf("mysql-deadlock %+v", r)
	}
	if r := rule("mysql-server-shutdown"); !reflect.DeepEqual(r.Match, rules.Match{Statement: `^\s*update`}) ||
		*r.Actions[0].MySQLError != (rules.MySQLErrorAction{Preset: "mysql_server_shutdown"}) {
		t.Fatalf("mysql-server-shutdown %+v", r)
	}

	// The generic --action and --match syntax builds every mysql kind.
	out = mustCLI(t, "rule", "add", "--name", "gen", "--proxy", "db", "--match", `statement=^\s*update`,
		"--action", "mysql_error.preset=mysql_deadlock", "--action", "mysql_delay.ms=500", "--action", "mysql_terminate")
	if !strings.Contains(out, "added rule gen on db: on, trigger always, actions mysql_error,mysql_delay,mysql_terminate") {
		t.Fatalf("rule add: %q", out)
	}
	if g := rule("gen"); !reflect.DeepEqual(g.Match, rules.Match{Statement: `^\s*update`}) || len(g.Actions) != 3 ||
		g.Actions[1].MySQLDelay.MS != 500 || g.Actions[2].MySQLTerminate == nil {
		t.Fatalf("gen %+v", g)
	}

	// rule set writes the message only; rollback and close stay absent in
	// the served config, so the preset still decides them.
	mustCLI(t, "rule", "set", "mysql-deadlock", "actions[0].mysql_error.message=x")
	cfg := getConfigJSON(t, in)
	var doc struct {
		Rules []struct {
			Name    string                       `json:"name"`
			Actions []map[string]json.RawMessage `json:"actions"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range doc.Rules {
		if r.Name == "mysql-deadlock" {
			found = true
			if got := string(r.Actions[0]["mysql_error"]); got != `{"message":"x","preset":"mysql_deadlock"}` {
				t.Fatalf("GET /v1/config mysql_error %s", got)
			}
		}
	}
	if !found {
		t.Fatalf("no mysql-deadlock in %s", cfg)
	}

	for _, proxy := range []string{"web", "raw"} {
		r := runCLI(t, "preset", "apply", "mysql_deadlock", "--proxy", proxy, "--name", "dl-"+proxy)
		if r.code != 1 || !strings.Contains(r.stderr, "actions[0].mysql_error") || !strings.Contains(r.stderr, "supported: mysql") {
			t.Fatalf("mysql preset on %s: exit %d stderr %q", proxy, r.code, r.stderr)
		}
	}
}

// proxyAddr returns the listen address of a running proxy.
func proxyAddr(t *testing.T, name string) string {
	t.Helper()
	c, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Proxy(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return v.Status.Addr
}

// getConfigJSON returns the body of GET /v1/config.
func getConfigJSON(t *testing.T, in *instance) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, in.baseURL()+"/v1/config", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv(client.EnvToken))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/config: %d %v %s", resp.StatusCode, err, b)
	}
	return b
}

// proxy add --mysql-client-tls reaches the proxy's mysql options, terminate
// with the cert names and upstream TLS it needs; the server refuses it on
// another protocol, an unknown value and terminate without upstream TLS.
func TestProxyAddMySQL(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	createTestCA(t, 0)
	in := startInstance(t, baseConfig)
	out := mustCLI(t, "proxy", "add", "--name", "db", "--protocol", "mysql", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--mysql-client-tls", "passthrough")
	if !strings.Contains(out, "added proxy db (mysql)") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add: %q", out)
	}
	var p rules.ProxySpec
	for _, q := range in.eng.Config().Proxies {
		if q.Name == "db" {
			p = q
		}
	}
	if p.MySQL == nil || p.MySQL.ClientTLS != rules.ClientTLSPassthrough || p.PG != nil {
		t.Fatalf("proxy db %+v", p)
	}
	var views []client.ProxyView
	if err := json.Unmarshal([]byte(mustCLI(t, "proxy", "ls", "--json")), &views); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range views {
		if v.Name == "db" {
			found = v.MySQL != nil && v.MySQL.ClientTLS == rules.ClientTLSPassthrough
		}
	}
	if !found {
		t.Fatalf("proxy ls --json has no passthrough db: %+v", views)
	}
	if out := mustCLI(t, "proxy", "ls"); !hasRow(out, "db", "mysql") {
		t.Fatalf("proxy ls: %s", out)
	}
	if out := mustCLI(t, "proxy", "add", "--name", "dbt", "--protocol", "mysql", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--mysql-client-tls", "terminate", "--tls-upstream", "--tls-cert-name", "localhost"); !strings.Contains(out, "added proxy dbt (mysql)") || !strings.Contains(out, "listening") {
		t.Fatalf("proxy add dbt: %q", out)
	}
	for _, q := range in.eng.Config().Proxies {
		if q.Name == "dbt" && (q.MySQL == nil || q.MySQL.ClientTLS != rules.ClientTLSTerminate || q.TLS == nil ||
			!reflect.DeepEqual(*q.TLS, rules.TLSSpec{Upstream: true, CertNames: []string{"localhost"}, ClientAuth: rules.ClientAuthNone})) {
			t.Fatalf("proxy dbt: mysql %+v tls %+v", q.MySQL, q.TLS)
		}
	}
	if out := mustCLI(t, "proxy", "ls"); !hasRowField(out, "dbt", "client+upstream") {
		t.Fatalf("proxy ls: %s", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--mysql-client-tls", "terminate", "--tls-cert-name", "localhost"}, "  tls.upstream: must be true with mysql.client_tls: terminate; a TLS client would send its password in cleartext over the plaintext upstream"},
		{[]string{"--mysql-client-tls", "terminate", "--tls-upstream"}, "  tls.cert_names: required when snag terminates client TLS"},
		{[]string{"--mysql-client-tls", "on"}, "  mysql.client_tls: must be deny, passthrough or terminate (got \"on\")"},
		{[]string{"--tls-client", "terminate", "--tls-cert-name", "localhost"}, "  tls.client: use mysql.client_tls: terminate on mysql proxies"},
	} {
		r := runCLI(t, append([]string{"proxy", "add", "--name", "x", "--protocol", "mysql", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1"}, c.args...)...)
		if r.code != 1 || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: exit %d stderr %q, want %q", c.args, r.code, r.stderr, c.want)
		}
	}

	r := runCLI(t, "proxy", "add", "--name", "pg2", "--protocol", "pg", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:1",
		"--mysql-client-tls", "deny")
	if r.code != 1 || !strings.Contains(r.stderr, "mysql: only valid for protocol mysql") {
		t.Fatalf("--mysql-client-tls on pg: exit %d stderr %q", r.code, r.stderr)
	}
	help := mustCLI(t, "proxy", "add", "--help")
	if !strings.Contains(help, "--mysql-client-tls string") || !strings.Contains(strings.Join(strings.Fields(help), " "), "mysql only: deny (default), passthrough or terminate (terminate needs --tls-cert-name and --tls-upstream)") {
		t.Fatalf("proxy add --help: %s", help)
	}
}

// hasRow reports whether out has a table row starting with fields.
func hasRow(out string, fields ...string) bool {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= len(fields) && reflect.DeepEqual(f[:len(fields)], fields) {
			return true
		}
	}
	return false
}

// A faulted and a passed statement through a running mysql proxy show up
// in snag log with the mysql token.
func TestLogMySQLLive(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	up := startMySQLUpstream(t)
	startInstance(t, strings.Replace(mysqlConfig, "%s", up, 1)+`rules:
  - name: dl
    proxy: db
    match: {statement: '^update '}
    actions: [{mysql_error: {preset: mysql_deadlock}}]
`)
	addr := proxyAddr(t, "db")
	if got, err := mysqlQueries(addr, "UPDATE t SET v = 'faulted'", 1); err != nil || got["1213"] != 1 {
		t.Fatalf("update: %v %v", got, err)
	}
	if got, err := mysqlQueries(addr, "SELECT 1", 1); err != nil || got["OK"] != 1 {
		t.Fatalf("select: %v %v", got, err)
	}
	var out string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		out = mustCLI(t, "log", "--proxy", "db")
		if strings.Contains(out, " pass ") && strings.Contains(out, " fault ") {
			break
		}
	}
	var fault, pass string
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(l, " fault "):
			fault = l
		case strings.Contains(l, " pass "):
			pass = l
		}
	}
	if !strings.Contains(fault, " [dl/mysql_error] sqlstate=40001") || !strings.HasSuffix(fault, " mysql=command:query,errno:1213,rollback:true") {
		t.Errorf("fault line %q", fault)
	}
	if !strings.HasSuffix(pass, " mysql=command:query") {
		t.Errorf("pass line %q", pass)
	}
	if js := mustCLI(t, "log", "--proxy", "db", "--kind", "fault", "--json"); !strings.Contains(js, `"mysql":{"command":"query","errno":1213,"rollback":true}`) {
		t.Errorf("--json %s", js)
	}
}

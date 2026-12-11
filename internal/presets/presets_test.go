package presets

import (
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestNetworkTableExact(t *testing.T) {
	// Values copied verbatim from the documented network profile table.
	want := []struct {
		name           string
		rtt, down, up  float64
		lighthouseFrom bool
	}{
		{"2g", 400, 280, 256, false},
		{"edge", 420, 240, 200, false},
		{"3gslow", 200, 400, 400, false},
		{"3g", 150, 1600, 768, false},
		{"3gfast", 75, 1600, 768, false},
		{"slow-4g", 150, 1638.4, 750, true},
		{"4g", 85, 9000, 9000, false},
		{"lte", 35, 12000, 12000, false},
		{"dsl", 25, 1500, 384, false},
		{"cable", 14, 5000, 1000, false},
	}
	got := NetworkProfiles()
	if len(got) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.RTTMS != w.rtt || g.DownKbps != w.down || g.UpKbps != w.up {
			t.Errorf("profile %d = %+v, want %+v", i, g, w)
		}
		if w.lighthouseFrom != (g.Source == srcLighthouse) {
			t.Errorf("profile %s source = %q", g.Name, g.Source)
		}
		p, ok := Network(w.name)
		if !ok || p != g {
			t.Errorf("Network(%q) = %+v, %v", w.name, p, ok)
		}
	}
	for _, unsourced := range []string{"satellite", "flaky-wifi"} {
		if _, ok := Network(unsourced); ok {
			t.Errorf("unsourced profile %q must not exist", unsourced)
		}
	}
}

func TestPGTableExact(t *testing.T) {
	// SQLSTATE / phase / severity copied verbatim from the documented Postgres presets.
	want := []struct{ name, code, phase, sev string }{
		{"serialization_failure", "40001", "statement", "ERROR"},
		{"deadlock_detected", "40P01", "statement", "ERROR"},
		{"query_canceled", "57014", "statement", "ERROR"},
		{"lock_not_available", "55P03", "statement", "ERROR"},
		{"read_only_sql_transaction", "25006", "statement", "ERROR"},
		{"unique_violation", "23505", "statement", "ERROR"},
		{"disk_full", "53100", "statement", "ERROR"},
		{"too_many_connections", "53300", "startup", "FATAL"},
		{"cannot_connect_now", "57P03", "startup", "FATAL"},
		{"admin_shutdown", "57P01", "session", "FATAL"},
		{"idle_in_transaction_session_timeout", "25P03", "session", "FATAL"},
		{"connection_failure", "08006", "session", "FATAL"},
	}
	got := PGPresets()
	if len(got) != len(want) {
		t.Fatalf("got %d pg presets, want %d", len(got), len(want))
	}
	code := regexp.MustCompile(`^[0-9A-Z]{5}$`)
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.SQLState != w.code || g.Phase != w.phase || g.Severity != w.sev {
			t.Errorf("pg preset %d = %+v, want %+v", i, g, w)
		}
		if !code.MatchString(g.SQLState) {
			t.Errorf("%s: bad sqlstate %q", g.Name, g.SQLState)
		}
		if g.Message == "" {
			t.Errorf("%s: empty default message", g.Name)
		}
		if p, ok := PG(w.name); !ok || p != g {
			t.Errorf("PG(%q) = %+v, %v", w.name, p, ok)
		}
	}
}

func TestHTTPPresets(t *testing.T) {
	required := []string{
		"http-503-burst", "http-429-retry-after", "openai-429",
		"anthropic-529-overloaded", "github-403-secondary-rate-limit",
	}
	for _, name := range required {
		p, ok := HTTP(name)
		if !ok {
			t.Fatalf("missing HTTP preset %q", name)
		}
		if p.Actions == "" || p.Description == "" {
			t.Errorf("%s: empty actions or description", name)
		}
	}
	for _, p := range HTTPPresets() {
		if strings.Contains(p.Actions, "abort") && !strings.Contains(p.Actions, "X-Snag-Simulated") {
			t.Errorf("%s: abort preset is not marked simulated", p.Name)
		}
	}
	a, _ := HTTP("anthropic-529-overloaded")
	const body = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	if !strings.Contains(a.Actions, "body: '"+body+"'") || !strings.Contains(a.Actions, "status: 529") {
		t.Errorf("anthropic preset body/status mismatch:\n%s", a.Actions)
	}
	if !json.Valid([]byte(body)) {
		t.Fatal("anthropic body is not valid JSON")
	}
}

func TestRedisTableExact(t *testing.T) {
	// Code and message copied verbatim from Redis 7.0.15; phase and suggested match are snag's.
	const misconf = "Redis is configured to save RDB snapshots, but it's currently unable to persist to disk. " +
		"Commands that may modify the data set are disabled, because this instance is configured to report errors " +
		"during writes if RDB snapshotting fails (stop-writes-on-bgsave-error option). " +
		"Please check the Redis logs for details about the RDB error."
	want := []RedisPreset{
		{Name: "redis_readonly", Code: "READONLY", Message: "You can't write against a read only replica.", Phase: "command", Category: "write"},
		{Name: "redis_loading", Code: "LOADING", Message: "Redis is loading the dataset in memory", Phase: "command"},
		{Name: "redis_busy", Code: "BUSY", Message: "Redis is busy running a script. You can only call SCRIPT KILL or SHUTDOWN NOSAVE.", Phase: "command"},
		{Name: "redis_oom", Code: "OOM", Message: "command not allowed when used memory > 'maxmemory'.", Phase: "command", Category: "write"},
		{Name: "redis_misconf", Code: "MISCONF", Message: misconf, Phase: "command", Category: "write"},
		{Name: "redis_masterdown", Code: "MASTERDOWN", Message: "Link with MASTER is down and replica-serve-stale-data is set to 'no'.", Phase: "command"},
		{Name: "redis_noreplicas", Code: "NOREPLICAS", Message: "Not enough good replicas to write.", Phase: "command", Category: "write"},
		{Name: "redis_noscript", Code: "NOSCRIPT", Message: "No matching script. Please use EVAL.", Phase: "command", Command: "evalsha*"},
		{Name: "redis_noauth", Code: "NOAUTH", Message: "Authentication required.", Phase: "command"},
		{Name: "redis_max_clients", Code: "ERR", Message: "max number of clients reached", Phase: "startup"},
	}
	got := RedisPresets()
	if len(got) != len(want) {
		t.Fatalf("got %d redis presets, want %d", len(got), len(want))
	}
	name := regexp.MustCompile(`^redis_[a-z_]+$`)
	for i, w := range want {
		g := got[i]
		if g.Description == "" {
			t.Errorf("%s: empty description", g.Name)
		}
		g.Description = ""
		if g != w {
			t.Errorf("redis preset %d = %+v, want %+v", i, g, w)
		}
		if !name.MatchString(g.Name) {
			t.Errorf("%s: name is not redis_<snake_case>", g.Name)
		}
		if p, ok := Redis(w.Name); !ok || p != got[i] {
			t.Errorf("Redis(%q) = %+v, %v", w.Name, p, ok)
		}
	}
	if RedisPhaseCommand != "command" || RedisPhaseStartup != "startup" {
		t.Fatal("redis phase constants changed")
	}
	if _, ok := Redis("readonly"); ok {
		t.Error("Redis(readonly) found a preset without the family prefix")
	}
	got[0].Code = "X"
	if p, _ := Redis(got[0].Name); p.Code == "X" {
		t.Error("RedisPresets() leaked internal storage")
	}
}

func TestMySQLTableExact(t *testing.T) {
	// Errno and SQLSTATE as the server sends them, the message in its format with snag as the placeholder;
	// phase, rollback and close are snag's. Startup errors go before the greeting and carry no SQLSTATE.
	want := []MySQLPreset{
		{Name: "mysql_deadlock", Errno: 1213, SQLState: "40001", Phase: "statement", Rollback: true,
			Message: "Deadlock found when trying to get lock; try restarting transaction"},
		{Name: "mysql_lock_wait_timeout", Errno: 1205, SQLState: "HY000", Phase: "statement",
			Message: "Lock wait timeout exceeded; try restarting transaction"},
		{Name: "mysql_duplicate_entry", Errno: 1062, SQLState: "23000", Phase: "statement",
			Message: "Duplicate entry 'snag' for key 'PRIMARY'"},
		{Name: "mysql_table_full", Errno: 1114, SQLState: "HY000", Phase: "statement",
			Message: "The table 'snag' is full"},
		{Name: "mysql_read_only", Errno: 1290, SQLState: "HY000", Phase: "statement",
			Message: "The MySQL server is running with the --read-only option so it cannot execute this statement"},
		{Name: "mysql_read_only_transaction", Errno: 1792, SQLState: "25006", Phase: "statement",
			Message: "Cannot execute statement in a READ ONLY transaction."},
		{Name: "mysql_query_interrupted", Errno: 1317, SQLState: "70100", Phase: "statement",
			Message: "Query execution was interrupted"},
		{Name: "mysql_max_execution_time", Errno: 3024, SQLState: "HY000", Phase: "statement",
			Message: "Query execution was interrupted, maximum statement execution time exceeded"},
		{Name: "mysql_server_shutdown", Errno: 1053, SQLState: "08S01", Phase: "statement", Close: true,
			Message: "Server shutdown in progress"},
		{Name: "mysql_too_many_connections", Errno: 1040, Phase: "startup", Message: "Too many connections"},
		{Name: "mysql_host_not_allowed", Errno: 1130, Phase: "startup",
			Message: "Host 'snag' is not allowed to connect to this MySQL server"},
	}
	got := MySQLPresets()
	if len(got) != len(want) {
		t.Fatalf("got %d mysql presets, want %d", len(got), len(want))
	}
	name := regexp.MustCompile(`^mysql_[a-z_]+$`)
	for i, w := range want {
		g := got[i]
		if g.Description == "" {
			t.Errorf("%s: empty description", g.Name)
		}
		g.Description = ""
		if g != w {
			t.Errorf("mysql preset %d = %+v, want %+v", i, g, w)
		}
		if !name.MatchString(g.Name) {
			t.Errorf("%s: name is not mysql_<snake_case>", g.Name)
		}
		if len(g.Message) > 512 {
			t.Errorf("%s: message %d bytes", g.Name, len(g.Message))
		}
		if p, ok := MySQL(w.Name); !ok || p != got[i] {
			t.Errorf("MySQL(%q) = %+v, %v", w.Name, p, ok)
		}
		// No other family uses the name.
		_, n := Network(w.Name)
		_, h := HTTP(w.Name)
		_, p := PG(w.Name)
		_, r := Redis(w.Name)
		if n || h || p || r {
			t.Errorf("%s: name also used by another family", w.Name)
		}
	}
	if p, _ := MySQL("mysql_lock_wait_timeout"); !strings.Contains(p.Description, "innodb_rollback_on_timeout") {
		t.Errorf("mysql_lock_wait_timeout description does not name innodb_rollback_on_timeout: %q", p.Description)
	}
	if MySQLPhaseStatement != "statement" || MySQLPhaseStartup != "startup" || KindMySQL != "mysql" {
		t.Fatal("mysql kind or phase constants changed")
	}
	if _, ok := MySQL("deadlock"); ok {
		t.Error("MySQL(deadlock) found a preset without the family prefix")
	}
	js, err := json.Marshal([]MySQLPreset{got[0], got[9]})
	if err != nil {
		t.Fatal(err)
	}
	wantJS := `[{"name":"mysql_deadlock","errno":1213,"sqlstate":"40001","phase":"statement","rollback":true,` +
		`"message":"Deadlock found when trying to get lock; try restarting transaction","description":` +
		strconv.Quote(got[0].Description) + `},{"name":"mysql_too_many_connections","errno":1040,"phase":"startup",` +
		`"message":"Too many connections","description":` + strconv.Quote(got[9].Description) + `}]`
	if string(js) != wantJS {
		t.Errorf("JSON:\n%s\nwant\n%s", js, wantJS)
	}
	got[0].Errno = 1
	if p, _ := MySQL(got[0].Name); p.Errno == 1 {
		t.Error("MySQLPresets() leaked internal storage")
	}
}

// catalogNames returns each preset name in c with the family it is listed
// under, by reflection so that a family added to Catalog is covered too.
func catalogNames(t *testing.T, c Catalog) map[string][]Kind {
	t.Helper()
	out := map[string][]Kind{}
	v := reflect.ValueOf(c)
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		kind := Kind(strings.Split(f.Tag.Get("json"), ",")[0])
		list := v.Field(i)
		if list.Kind() != reflect.Slice || list.Len() == 0 {
			t.Fatalf("Catalog.%s is not a non-empty slice", f.Name)
		}
		for j := 0; j < list.Len(); j++ {
			n := list.Index(j).FieldByName("Name").String()
			out[n] = append(out[n], kind)
		}
	}
	return out
}

func TestNamesUniqueAndLookup(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range Names() {
		if seen[n] {
			t.Errorf("duplicate preset name %q", n)
		}
		seen[n] = true
	}
	all := catalogNames(t, List())
	if len(all) != len(seen) {
		t.Errorf("List() has %d distinct names, Names() %d", len(all), len(seen))
	}
	for n, kinds := range all {
		if len(kinds) != 1 {
			t.Errorf("preset name %q is used by families %v", n, kinds)
		}
		if !seen[n] {
			t.Errorf("Names() lacks %q", n)
		}
		if got, ok := Lookup(n); !ok || got != kinds[0] {
			t.Errorf("Lookup(%q) = %v, %v; want %v", n, got, ok, kinds[0])
		}
	}
	if !sort.StringsAreSorted(Names()) {
		t.Error("Names() is not sorted")
	}
	cases := map[string]Kind{"3g": KindNetwork, "openai-429": KindHTTP, "deadlock_detected": KindPG, "redis_readonly": KindRedis, "mysql_deadlock": KindMySQL}
	for n, k := range cases {
		if got, ok := Lookup(n); !ok || got != k {
			t.Errorf("Lookup(%q) = %v, %v; want %v", n, got, ok, k)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup(nope) succeeded")
	}
	c := List()
	if len(c.Network) != len(networkProfiles) || len(c.HTTP) != len(httpPresets) || len(c.PG) != len(pgPresets) ||
		len(c.Redis) != len(redisPresets) || len(c.MySQL) != len(mysqlPresets) {
		t.Error("List() is incomplete")
	}
	// Returned slices are copies.
	c.Network[0].RTTMS = -1
	if p, _ := Network(c.Network[0].Name); p.RTTMS == -1 {
		t.Error("List() leaked internal storage")
	}
	c.Redis[0].Message = "x"
	if p, _ := Redis(c.Redis[0].Name); p.Message == "x" {
		t.Error("List() leaked redis storage")
	}
	c.MySQL[0].Errno = -1
	if p, _ := MySQL(c.MySQL[0].Name); p.Errno == -1 {
		t.Error("List() leaked mysql storage")
	}
}

func TestStreamPresets(t *testing.T) {
	want := map[string][]string{
		"openai-stream-error":           {"sse_error: {provider: openai, after_events: 3}"},
		"openai-stream-cut":             {"sse_strip_done: {markers: [done]}", "sse_truncate: {after_events: 5, end: clean}"},
		"openai-responses-stream-error": {"sse_error: {provider: openai-responses, after_events: 3}"},
		"anthropic-stream-overloaded":   {"provider: anthropic, type: overloaded_error, message: Overloaded, after_events: 3"},
		"anthropic-stream-cut":          {"sse_truncate: {after_events: 5, end: abort}"},
		"llm-stream-slow":               {"sse_delay: {first_ms: 5000, each_ms: 250, jitter_ms: 100}"},
	}
	for name, parts := range want {
		p, ok := HTTP(name)
		if !ok {
			t.Fatalf("missing HTTP preset %q", name)
		}
		for _, part := range parts {
			if !strings.Contains(p.Actions, part) {
				t.Errorf("%s: missing %q in\n%s", name, part, p.Actions)
			}
		}
	}
	// Every preset that answers for the upstream or changes the stream
	// marks the response as simulated, with its first action.
	for _, p := range HTTPPresets() {
		if !strings.Contains(p.Actions, "abort") && !strings.Contains(p.Actions, "sse_") {
			continue
		}
		if !strings.Contains(p.Actions, "X-Snag-Simulated") {
			t.Errorf("%s: not marked simulated", p.Name)
		}
		if strings.Contains(p.Actions, "sse_") && !strings.HasPrefix(p.Actions, `- set_headers: {response: {X-Snag-Simulated: "true"}}`) {
			t.Errorf("%s: the stream preset does not set the header first:\n%s", p.Name, p.Actions)
		}
	}
}

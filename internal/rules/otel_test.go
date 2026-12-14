package rules

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func otelLoad(t testing.TB, doc string) *Config {
	t.Helper()
	c, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("Load: %v\n%s", err, doc)
	}
	return c
}

func TestOTelDefaults(t *testing.T) {
	c := otelLoad(t, "version: 1\notel: {}\n")
	want := &OTelConfig{Endpoint: "http://127.0.0.1:4318", Sampler: "parent_based", Propagate: new(true),
		SQLCommenter: new(true), ServiceName: "snag", BatchTimeout: Duration(time.Second), MaxQueueSpans: 2048}
	if !reflect.DeepEqual(c.OTel, want) {
		t.Fatalf("defaults = %+v", c.OTel)
	}
	// An absent block stays absent; so does a null one.
	for _, doc := range []string{"version: 1\n", "version: 1\notel:\n", "version: 1\notel: ~\n"} {
		if c := otelLoad(t, doc); c.OTel != nil {
			t.Errorf("%q: otel = %+v", doc, c.OTel)
		}
	}
	for _, doc := range []string{`{"version":1}`, `{"version":1,"otel":null}`} {
		c, err := LoadJSON([]byte(doc))
		if err != nil || c.OTel != nil {
			t.Errorf("%s: %+v %v", doc, c, err)
		}
	}
	cj, err := LoadJSON([]byte(`{"otel":{}}`))
	if err != nil || !reflect.DeepEqual(cj.OTel, want) {
		t.Fatalf("JSON {} = %+v %v", cj.OTel, err)
	}
	// Explicit values are kept, false included.
	c = otelLoad(t, "otel: {endpoint: 'http://localhost:9/x', sampler: always_on, propagate: false, sql_commenter: false, service_name: svc, batch_timeout: 100ms, max_queue_spans: 64}\n")
	want = &OTelConfig{Endpoint: "http://localhost:9/x", Sampler: "always_on", Propagate: new(false),
		SQLCommenter: new(false), ServiceName: "svc", BatchTimeout: Duration(100 * time.Millisecond), MaxQueueSpans: 64}
	if !reflect.DeepEqual(c.OTel, want) {
		t.Fatalf("explicit = %+v", c.OTel)
	}
	d := c.DeepCopy()
	d.ApplyDefaults()
	if !reflect.DeepEqual(c, d) {
		t.Fatal("a second ApplyDefaults changed the block")
	}
}

func TestOTelRoundTrip(t *testing.T) {
	for _, doc := range []string{
		"otel: {}\n",
		"otel: {propagate: false, sql_commenter: false, sampler: always_on, endpoint: 'http://[::1]:4318/', batch_timeout: 1m, max_queue_spans: 16384}\n",
	} {
		c := otelLoad(t, evalProxies+doc)
		y1, err := c.MarshalYAML()
		if err != nil {
			t.Fatal(err)
		}
		cy := otelLoad(t, string(y1))
		y2, _ := cy.MarshalYAML()
		if string(y1) != string(y2) || !reflect.DeepEqual(c, cy) {
			t.Fatalf("YAML round trip differs:\n%s\n%s", y1, y2)
		}
		j1, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		cj, err := LoadJSON(j1)
		if err != nil {
			t.Fatalf("LoadJSON: %v\n%s", err, j1)
		}
		j2, _ := json.Marshal(cj)
		if string(j1) != string(j2) || !reflect.DeepEqual(c, cj) {
			t.Fatalf("JSON round trip differs:\n%s\n%s", j1, j2)
		}
		if !strings.Contains(string(j1), `"otel":{"endpoint":"http`) || !strings.Contains(string(j1), `"propagate":`) ||
			!strings.Contains(string(j1), `"sql_commenter":`) || !strings.Contains(string(y1), "otel:\n") {
			t.Errorf("defaults not written back:\n%s\n%s", j1, y1)
		}
	}
}

func TestOTelDecodeStrict(t *testing.T) {
	_, err := Load([]byte("otel: {pg_sqlcommenter: false}\n"))
	if ve, ok := err.(ValidationErrors); !ok || !strings.HasPrefix(ve[0].Field, "otel.pg_sqlcommenter") {
		t.Errorf("pg_sqlcommenter: %v", err)
	}
	if _, err := LoadJSON([]byte(`{"otel":{"enabled":true}}`)); err == nil {
		t.Error("enabled was accepted")
	}
	// Decoding a whole config without the key drops the block.
	old := otelLoad(t, "otel: {}\n")
	y := old.DeepCopy()
	if err := DecodeYAML([]byte("version: 1\n"), y); err != nil || y.OTel != nil {
		t.Fatalf("DecodeYAML kept %+v (%v)", y.OTel, err)
	}
	j := old.DeepCopy()
	if err := DecodeJSON([]byte(`{"version":1}`), j); err != nil || j.OTel != nil {
		t.Fatalf("DecodeJSON kept %+v (%v)", j.OTel, err)
	}
}

func TestOTelDeepCopy(t *testing.T) {
	c := otelLoad(t, "otel: {}\n")
	d := c.DeepCopy()
	if !reflect.DeepEqual(c, d) || d.OTel == c.OTel {
		t.Fatal("copy differs or shares the block")
	}
	*d.OTel.Propagate = false
	*d.OTel.SQLCommenter = false
	d.OTel.Endpoint = "http://x:1"
	if !*c.OTel.Propagate || !*c.OTel.SQLCommenter || c.OTel.Endpoint != DefaultOTelEndpoint {
		t.Fatalf("copy aliases the original: %+v", c.OTel)
	}
	if (*OTelConfig)(nil).DeepCopy() != nil {
		t.Fatal("nil copy")
	}
}

func TestOTelValidation(t *testing.T) {
	long := "http://" + strings.Repeat("a", 506) + "/"
	// Endpoints of exactly n bytes, and host names with labels of n bytes.
	endpoint := func(n int) string { return "http://127.0.0.1:4318/" + strings.Repeat("p", n-22) }
	label := func(n int) string { return "http://" + strings.Repeat("a", n) + ".example:4318" }
	name := func(last int) string {
		l := strings.Repeat("a", 63) + "."
		return "http://" + l + l + l + strings.Repeat("b", last) + ":4318"
	}
	for _, tc := range []struct {
		block, field, msg string
	}{
		{"{endpoint: 'https://127.0.0.1:4318'}", "otel.endpoint", "only http:// endpoints are supported; export to a local collector that forwards over TLS"},
		{"{endpoint: 'ftp://127.0.0.1'}", "otel.endpoint", "must be an http:// URL"},
		{"{endpoint: '127.0.0.1:4318'}", "otel.endpoint", "must be a URL like http://127.0.0.1:4318"},
		{"{endpoint: 'http:opaque'}", "otel.endpoint", "must be a URL like http://127.0.0.1:4318"},
		{"{endpoint: '" + long + "'}", "otel.endpoint", "at most 512 bytes"},
		{"{endpoint: '" + endpoint(513) + "'}", "otel.endpoint", "at most 512 bytes"},
		{"{endpoint: \"http://127.0.0.1:4318/a\\u009b\"}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: \"http://127.0.0.1:4318/\\u009b31m\"}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: \"http://127.0.0.1:4318/a\\u0085\"}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: \"http://127.0.0.1:4318/a\\u202e\"}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: \"http://127.0.0.1:4318/a\\e[31m\"}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: 'http://127.0.0.1:4318/a b'}", "otel.endpoint", "must be printable ASCII"},
		{"{endpoint: '" + label(64) + "'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: '" + name(62) + "'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: 'http://a-.b:4318'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: 'http://u:p@127.0.0.1:4318'}", "otel.endpoint", "must not contain user information"},
		{"{endpoint: 'http://127.0.0.1:4318/?a=1'}", "otel.endpoint", "must not contain a query or fragment"},
		{"{endpoint: 'http://127.0.0.1:4318/?'}", "otel.endpoint", "must not contain a query or fragment"},
		{"{endpoint: 'http://127.0.0.1:4318/#f'}", "otel.endpoint", "must not contain a query or fragment"},
		{"{endpoint: 'http://127.0.0.1:0'}", "otel.endpoint", "port must be 1..65535"},
		{"{endpoint: 'http://127.0.0.1:70000'}", "otel.endpoint", "port must be 1..65535"},
		{"{endpoint: 'http://:4318'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: 'http://a_b:4318'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: 'http://-a.b:4318'}", "otel.endpoint", "host must be localhost, an IP address or a DNS name"},
		{"{endpoint: 'http://[fe80::1%25eth0]:4318'}", "otel.endpoint", "host must not have a zone"},
		{"{endpoint: 'http://169.254.169.254'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://2852039166:4318'}", "otel.endpoint", "numeric host must be a dotted-quad IPv4 address"},
		{"{endpoint: 'http://0xa9.0xfe.0xa9.0xfe:4318'}", "otel.endpoint", "numeric host must be a dotted-quad IPv4 address"},
		{"{endpoint: 'http://127.1:4318'}", "otel.endpoint", "numeric host must be a dotted-quad IPv4 address"},
		{"{endpoint: 'http://[::ffff:169.254.169.254]'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://[fe80::1]:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://0.0.0.0:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://0.1.2.3:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://[::]:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://224.0.0.1:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://[ff02::1]:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://255.255.255.255:4318'}", "otel.endpoint", "address class not allowed"},
		{"{endpoint: 'http://127.0.0.1:8475'}", "otel.endpoint", "points at snag's own listener api.listen"},
		{"{endpoint: 'http://127.0.0.1:3/v1/traces'}", "otel.endpoint", "points at snag's own listener db"},
		{"{sampler: always_off}", "otel.sampler", "must be parent_based or always_on"},
		{"{service_name: '" + strings.Repeat("s", 129) + "'}", "otel.service_name", "must be 1..128 bytes"},
		{"{service_name: \"a\\tb\"}", "otel.service_name", "must be valid UTF-8 without control or format characters"},
		{"{service_name: \"a\\u202eb\"}", "otel.service_name", "must be valid UTF-8 without control or format characters"},
		{"{batch_timeout: 99ms}", "otel.batch_timeout", "must be 100ms..60s"},
		{"{batch_timeout: 61s}", "otel.batch_timeout", "must be 100ms..60s"},
		{"{batch_timeout: -1s}", "otel.batch_timeout", "must be 100ms..60s"},
		{"{max_queue_spans: 63}", "otel.max_queue_spans", "must be 64..16384"},
		{"{max_queue_spans: 16385}", "otel.max_queue_spans", "must be 64..16384"},
		{"{max_queue_spans: -1}", "otel.max_queue_spans", "must be 64..16384"},
	} {
		_, err := Load([]byte(evalProxies + "otel: " + tc.block + "\n"))
		want := ValidationErrors{{Field: tc.field, Message: tc.msg}}
		if !reflect.DeepEqual(err, want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.block, err, want)
		}
	}
	for _, ok := range []string{
		"{endpoint: 'http://localhost'}", "{endpoint: 'http://LOCALHOST:4318/custom/path'}", "{endpoint: 'http://[::1]:4318'}",
		"{endpoint: 'http://collector.internal.example:4318'}", "{endpoint: 'http://192.168.1.10:4318'}",
		"{endpoint: 'http://127.0.0.1:1'}", // proxy web listens on 127.0.0.1:1, but it is the port that differs below
		"{endpoint: 'http://127.0.0.2:3'}", "{batch_timeout: 60s, max_queue_spans: 16384, service_name: 日本}",
		"{endpoint: '" + endpoint(512) + "'}", "{endpoint: '" + label(63) + "'}", "{endpoint: '" + name(61) + "'}",
		"{endpoint: 'http://Collector.Example:4318'}", "{service_name: '" + strings.Repeat("s", 128) + "'}",
	} {
		doc := strings.Replace(evalProxies, `listen: "127.0.0.1:1"`, `listen: "127.0.0.1:11"`, 1)
		if _, err := Load([]byte(doc + "otel: " + ok + "\n")); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// A bare ":port" listen is normalized before the comparison.
	_, err := Load([]byte("api: {listen: ':9999'}\notel: {endpoint: 'http://127.0.0.1:9999'}\n"))
	if want := (ValidationErrors{{Field: "otel.endpoint", Message: "points at snag's own listener api.listen"}}); !reflect.DeepEqual(err, want) {
		t.Errorf("api :port: %v", err)
	}
	// The same socket written another way is still snag's own; a listen
	// on port 80 matches an endpoint without a port.
	for _, tc := range []struct{ doc, want string }{
		{"api: {listen: '127.0.0.1:8475'}\notel: {endpoint: 'http://[::ffff:127.0.0.1]:8475'}\n", "api.listen"},
		{"api: {listen: '[::1]:9'}\notel: {endpoint: 'http://[0:0:0:0:0:0:0:1]:9'}\n", "api.listen"},
		{"api: {listen: '127.0.0.1:08475'}\notel: {endpoint: 'http://127.0.0.1:8475'}\n", "api.listen"},
		{"api: {listen: 'localhost:8475'}\notel: {endpoint: 'http://LOCALHOST:8475'}\n", "api.listen"},
		// localhost is 127.0.0.1, the address the exporter dials for it.
		{"api: {listen: '127.0.0.1:8475'}\notel: {endpoint: 'http://localhost:8475'}\n", "api.listen"},
		{"api: {listen: 'localhost:9'}\notel: {endpoint: 'http://127.0.0.1:9'}\n", "api.listen"},
		{"proxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:4318', upstream: 'a:1'}\notel: {endpoint: 'http://Localhost:4318'}\n", "web"},
		{"proxies:\n  - {name: web, protocol: http, listen: 'localhost:4318', upstream: 'a:1'}\notel: {}\n", "web"},
		{"proxies:\n  - {name: web, protocol: http, listen: '127.0.0.1:80', upstream: 'a:1'}\n" +
			"otel: {endpoint: 'http://127.0.0.1/v1/traces'}\n", "web"},
	} {
		_, err := Load([]byte(tc.doc))
		if want := (ValidationErrors{{Field: "otel.endpoint", Message: "points at snag's own listener " + tc.want}}); !reflect.DeepEqual(err, want) {
			t.Errorf("%s: %v", tc.doc, err)
		}
	}
	// Go literals that skipped ApplyDefaults: empty fields are the defaults.
	if err := (&Config{Version: 1, API: APIConfig{Listen: "127.0.0.1:1"}, OTel: &OTelConfig{}}).Validate(); err != nil {
		t.Errorf("empty block: %v", err)
	}
}

func TestOTelTriggerHeader(t *testing.T) {
	const rules = "  - {name: a, proxy: web, trigger: {header: Traceparent}, actions: [drop]}\n" +
		"  - {name: b, proxy: web, trigger: {header: x-fault}, match: {headers: {traceparent: '*', tracestate: '*'}}, actions: [drop]}\n" +
		"  - {name: c, proxy: rpc, trigger: {header: TRACESTATE}, actions: [{delay: {ms: 1}}]}\n"
	const scn = "scenarios:\n  - name: s\n    phases:\n" +
		"      - {name: one, duration: 1s, enable: [b], set: {b: {trigger: {header: Traceparent}}}}\n" +
		"      - {name: two, set: {b: {trigger: {header: x-other}}, c: {trigger: {header: tracestate}}}}\n"
	for _, tc := range []struct {
		otel string
		want ValidationErrors
	}{
		{"otel: {}\n", ValidationErrors{
			{Field: "rules[0].trigger.header", Message: "traceparent is used for trace propagation while otel.propagate is on"},
			{Field: "rules[2].trigger.header", Message: "tracestate is used for trace propagation while otel.propagate is on"},
			{Field: "scenarios[0].phases[0].set.b.trigger.header", Message: "traceparent is used for trace propagation while otel.propagate is on"},
			{Field: "scenarios[0].phases[1].set.c.trigger.header", Message: "tracestate is used for trace propagation while otel.propagate is on"},
		}},
		{"otel: {propagate: true}\n", ValidationErrors{
			{Field: "rules[0].trigger.header", Message: "traceparent is used for trace propagation while otel.propagate is on"},
			{Field: "rules[2].trigger.header", Message: "tracestate is used for trace propagation while otel.propagate is on"},
			{Field: "scenarios[0].phases[0].set.b.trigger.header", Message: "traceparent is used for trace propagation while otel.propagate is on"},
			{Field: "scenarios[0].phases[1].set.c.trigger.header", Message: "tracestate is used for trace propagation while otel.propagate is on"},
		}},
		{"otel: {propagate: false}\n", nil},
		{"", nil},
	} {
		_, err := Load([]byte(evalProxies + rules + scn + tc.otel))
		if tc.want == nil {
			if err != nil {
				t.Errorf("%q: %v", tc.otel, err)
			}
			continue
		}
		if !reflect.DeepEqual(err, tc.want) {
			t.Errorf("%q:\n got %v\nwant %v", tc.otel, err, tc.want)
		}
	}
	// A Go literal without propagate set propagates.
	c := otelLoad(t, evalProxies+rules)
	c.OTel = &OTelConfig{}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "rules[0].trigger.header: traceparent") {
		t.Errorf("unset propagate: %v", err)
	}
}

func TestOTelCompile(t *testing.T) {
	plain := otelLoad(t, evalProxies+"  - {name: r, proxy: web, trigger: {every_nth: 2}, actions: [drop]}\n")
	rs, err := Compile(plain, 1)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Trace() != nil || (*RuleSet)(nil).Trace() != nil {
		t.Fatal("Trace without a block")
	}
	on := plain.DeepCopy()
	on.OTel = &OTelConfig{Sampler: "always_on", Propagate: new(false)}
	on.ApplyDefaults()
	rs2, err := Compile(on, 2, rs)
	if err != nil {
		t.Fatal(err)
	}
	want := TraceSettings{Propagate: false, Sampler: "always_on", SQLCommenter: true}
	if ts := rs2.Trace(); ts == nil || *ts != want {
		t.Fatalf("Trace = %+v", ts)
	}
	// An otel-only change carries the rule's counter over.
	if rs.byName["r"].st != rs2.byName["r"].st {
		t.Error("rule state did not carry over")
	}
	// Compile works on a private copy.
	*on.OTel.Propagate = true
	if rs2.Trace().Propagate {
		t.Error("Trace aliases the config")
	}
	// Defaults when the block skipped ApplyDefaults.
	lit := plain.DeepCopy()
	lit.OTel = &OTelConfig{}
	rs3, err := Compile(lit, 3)
	if err != nil {
		t.Fatal(err)
	}
	if ts := rs3.Trace(); *ts != (TraceSettings{Propagate: true, Sampler: "parent_based", SQLCommenter: true}) {
		t.Fatalf("literal Trace = %+v", ts)
	}
	// Every copy a running engine makes keeps the settings.
	for name, cp := range map[string]*RuleSet{
		"panic on":  rs2.WithPanic(true),
		"panic off": rs2.WithPanic(true).WithPanic(false),
		"mocks":     rs2.WithMocks(nil),
	} {
		if cp.Trace() != rs2.Trace() {
			t.Errorf("%s: Trace = %+v", name, cp.Trace())
		}
	}
	// A recompile while panic is on keeps both panic and the settings
	// (on now propagates: it was flipped above).
	rs5, err := Compile(on, 5, rs2.WithPanic(true))
	if err != nil {
		t.Fatal(err)
	}
	if ts := rs5.Trace(); !rs5.Panic() || ts == nil || *ts != (TraceSettings{Propagate: true, Sampler: "always_on", SQLCommenter: true}) {
		t.Fatalf("panic recompile: panic %v, Trace = %+v", rs5.Panic(), ts)
	}
	ov := Overlay{"r": {Enabled: true, Scenario: "s", ScenarioPhase: "p"}}
	for name, f := range map[string]func(*Config, Overlay, uint64, *RuleSet) (*RuleSet, error){
		"CompileOverlay": CompileOverlay, "RecompileOverlay": RecompileOverlay,
	} {
		rs4, err := f(on, ov, 4, rs2)
		if err != nil {
			t.Fatal(err)
		}
		if ts := rs4.Trace(); ts == nil || *ts != (TraceSettings{Propagate: true, Sampler: "always_on", SQLCommenter: true}) {
			t.Errorf("%s: Trace = %+v", name, ts)
		}
	}
}

func TestParseHostPort(t *testing.T) {
	for _, c := range []struct {
		in   string
		want HostPort
		err  string
	}{
		{"192.0.2.10", HostPort{"192.0.2.10", 4318}, ""},
		{"192.0.2.10:9000", HostPort{"192.0.2.10", 9000}, ""},
		{"[fd00::5]:4318", HostPort{"fd00::5", 4318}, ""},
		{"[fd00::5]", HostPort{"fd00::5", 4318}, ""},
		{"[FD00:0::5]:1", HostPort{"fd00::5", 1}, ""},
		{"[::ffff:192.0.2.10]:4318", HostPort{"192.0.2.10", 4318}, ""},
		{"Otel-Collector:4318", HostPort{"otel-collector", 4318}, ""},
		{"collector.example", HostPort{"collector.example", 4318}, ""},
		{"fd00::5", HostPort{}, "brackets"},
		{"fd00::5:4318", HostPort{}, "brackets"},
		{"host:0", HostPort{}, "port"},
		{"host:65536", HostPort{}, "port"},
		{"host:x", HostPort{}, "port"},
		{"169.254.169.254", HostPort{}, "address class"},
		{"[::ffff:169.254.169.254]:4318", HostPort{}, "address class"},
		{"[fe80::1]", HostPort{}, "address class"},
		{"0.0.0.0", HostPort{}, "address class"},
		{"224.0.0.1:4318", HostPort{}, "address class"},
		{"255.255.255.255", HostPort{}, "address class"},
		{"[fe80::1%eth0]:4318", HostPort{}, "zone"},
		{"2852039166", HostPort{}, "numeric host"},
		{"bad_name", HostPort{}, "DNS name"},
		{"", HostPort{}, "DNS name"},
	} {
		got, err := ParseHostPort(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: %v, %v; want error %q", c.in, got, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q: %v, %v; want %v", c.in, got, err, c.want)
		}
		if again, err := ParseHostPort(got.String()); err != nil || again != got {
			t.Errorf("%q: String %q reads back as %v, %v", c.in, got.String(), again, err)
		}
	}
}

func TestCheckOTelRemote(t *testing.T) {
	ok := []HostPort{{"192.0.2.10", 4318}, {"fd00::5", 1}, {"collector.example", 80}}
	if err := CheckOTelRemote(ok); err != nil {
		t.Fatal(err)
	}
	if err := CheckOTelRemote(nil); err != nil {
		t.Fatal(err)
	}
	nine := make([]HostPort, MaxOTelRemote+1)
	for i := range nine {
		nine[i] = HostPort{"collector.example", 4000 + i}
	}
	for _, bad := range [][]HostPort{nine, {{"169.254.169.254", 4318}}, {{"Collector.example", 4318}},
		{{"::ffff:192.0.2.10", 4318}}, {{"192.0.2.10", 0}}, {{"", 4318}}} {
		if err := CheckOTelRemote(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

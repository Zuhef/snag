package rules

import (
	"errors"
	"strings"
	"testing"
)

// base is a valid config that bad cases extend.
const base = `
version: 1
seed: 7
proxies:
  - {name: web, protocol: http, listen: "127.0.0.1:18080", upstream: "127.0.0.1:8080"}
  - {name: rpc, protocol: grpc, listen: ":19090", upstream: "127.0.0.1:9090"}
  - {name: db, protocol: pg, listen: "127.0.0.1:15432", upstream: "127.0.0.1:5432"}
  - {name: dbtls, protocol: pg, listen: "127.0.0.1:15433", upstream: "127.0.0.1:5433", pg: {client_tls: passthrough}}
  - {name: raw, protocol: tcp, listen: "localhost:16379", upstream: "127.0.0.1:6379"}
  - {name: cache, protocol: redis, listen: "127.0.0.1:16380", upstream: "127.0.0.1:6380"}
  - {name: sql, protocol: mysql, listen: "127.0.0.1:13306", upstream: "127.0.0.1:3306"}
  - {name: sqltls, protocol: mysql, listen: "127.0.0.1:13307", upstream: "127.0.0.1:3307", mysql: {client_tls: passthrough}}
`

func withRules(rules string) string { return base + "rules:\n" + rules }

func TestValidateGood(t *testing.T) {
	good := map[string]string{
		"empty": ``,
		"base":  base,
		"http everything": withRules(`
  - name: slow-charges
    proxy: web
    match: {method: POST, path: "/v1/charges*", host: "*.example.com", headers: {X-Tenant: "acme-?"}}
    trigger: {every_nth: 4}
    scope: route
    actions:
      - delay: {ms: 3000, jitter_ms: 200, dist: normal}
      - abort: {status: 503, body: "x", content_type: text/plain, headers: {X-A: b}, retry_after_s: 3}
  - name: rl
    proxy: web
    actions: [{rate_limit: {requests: 10, per: 1s}}]
  - name: body
    proxy: web
    trigger: {percent: 12.5}
    actions:
      - truncate: {fraction: 0.6}
      - corrupt_body: {percent_bytes: 1}
      - json_mutate: {set: {"a.b[0].c": 1, "x": {y: [1, null]}}, delete: ["d", "[0].e"]}
      - set_headers: {request: {X-A: "1"}, response: {X-B: "2"}}
      - remove_headers: {response: [Server]}
      - delay_body: {after_bytes: 100, ms: 50}
  - name: hdr
    proxy: web
    trigger: {header: x-snag-fault}
    actions: [{abort: {status: 500}}]
  - name: dropper
    proxy: web
    trigger: {first_n: 3}
    scope: connection
    actions: [drop]
`),
		"grpc": withRules(`
  - name: g1
    proxy: rpc
    match: {grpc_service: "pkg.*", grpc_method: "Get?", headers: {x-user: "*"}}
    trigger: {after_n: 0}
    actions: [{abort: {code: 14, message: unavailable}}]
  - name: g2
    proxy: rpc
    actions: [{deadline: {}}, {delay: {ms: 5}}]
  - name: g3
    proxy: rpc
    actions: [reset_stream]
`),
		"pg": withRules(`
  - name: deadlock
    proxy: db
    match: {statement: "^\\s*update"}
    trigger: {percent: 5}
    scope: route
    actions: [{pg_error: {preset: deadlock_detected}}, {pg_delay: {ms: 10}}]
  - name: startup
    proxy: db
    actions: [{pg_error: {preset: too_many_connections}}]
  - name: custom
    proxy: db
    actions: [{pg_error: {sqlstate: "XX000", message: boom, severity: FATAL, phase: statement}}]
  - name: term
    proxy: db
    actions: [pg_terminate]
  - name: passthrough-l4
    proxy: dbtls
    actions: [{latency: {ms: 5}}, {reset_peer: {after_ms: 100}}]
`),
		"l4 and wildcard": withRules(`
  - name: mobile
    proxy: "*"
    actions: [{profile: {name: slow-4g}}]
  - name: l4
    proxy: raw
    match: {direction: up}
    trigger: {window: {on: 30s, off: 90s}}
    actions:
      - latency: {ms: 10.5, jitter_ms: 1, dist: uniform}
      - bandwidth: {kbps: 1638.4, direction: down}
      - slicer: {avg_bytes: 64, var_bytes: 16, delay_us: 100}
      - stall: {after_ms: 10, close_after_ms: 100}
      - slow_close: {ms: 10}
      - limit_data: {bytes: 1000}
      - corrupt_bytes: {percent: 50}
      - accept_delay: {ms: 10}
  - name: refuse-all
    proxy: raw
    enabled: false
    actions: [refuse]
  - name: wild-abort
    proxy: "*"
    actions: [{abort: {status: 503, code: 14}}]
`),
		"remote allowed": base + `  - {name: pub, protocol: tcp, listen: "0.0.0.0:1", upstream: "example.com:1", allow_remote: true}
`,
	}
	for name, y := range good {
		t.Run(name, func(t *testing.T) {
			c, err := Load([]byte(y))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if _, err := Compile(c, 1); err != nil {
				t.Fatalf("Compile: %v", err)
			}
		})
	}
}

func TestValidateBad(t *testing.T) {
	cases := []struct {
		name, yaml, field, msg string
	}{
		{"version", "version: 2", "version", "must be 1"},
		{"unknown top field", "verison: 1", "verison", "unknown field"},
		{"bad proxy name", "proxies: [{name: Web, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1'}]", "proxies[0].name", "must match"},
		{"long proxy name", "proxies: [{name: " + strings.Repeat("a", 64) + ", protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1'}]", "proxies[0].name", "must match"},
		{"dup proxy", base + "  - {name: web, protocol: tcp, listen: '127.0.0.1:2', upstream: 'a:1'}\n", "proxies[8].name", "duplicate"},
		{"bad protocol", "proxies: [{name: a, protocol: udp, listen: '127.0.0.1:1', upstream: 'a:1'}]", "proxies[0].protocol", "must be one of"},
		{"remote listen", "proxies: [{name: a, protocol: tcp, listen: '0.0.0.0:1', upstream: 'a:1'}]", "proxies[0].listen", "allow_remote"},
		{"hostname listen", "proxies: [{name: a, protocol: tcp, listen: 'example.com:1', upstream: 'a:1'}]", "proxies[0].listen", "allow_remote"},
		{"bad port", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:70000', upstream: 'a:1'}]", "proxies[0].listen", "port"},
		{"missing upstream", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1'}]", "proxies[0].upstream", "required"},
		{"upstream port 0", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:0'}]", "proxies[0].upstream", "port"},
		{"max conns", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1', max_conns: -1}]", "proxies[0].max_conns", "must be"},
		{"tls without upstream", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1', tls: {insecure_skip_verify: true}}]", "proxies[0].tls.upstream", "must be true"},
		{"pg opts on http", "proxies: [{name: a, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1', pg: {client_tls: deny}}]", "proxies[0].pg", "only valid"},
		{"pg client tls", "proxies: [{name: a, protocol: pg, listen: '127.0.0.1:1', upstream: 'a:1', pg: {client_tls: on}}]", "proxies[0].pg.client_tls", "deny, passthrough or terminate"},
		{"string port type", "proxies: [{name: a, protocol: tcp, listen: '127.0.0.1:1', upstream: 'a:1', max_conns: lots}]", "proxies[0].max_conns", "must be an integer"},
		{"no actions", withRules("  - {name: r, proxy: web, actions: []}\n"), "rules[0].actions", "1..8"},
		{"nine actions", withRules("  - {name: r, proxy: web, actions: [drop, drop, drop, drop, drop, drop, drop, drop, drop]}\n"), "rules[0].actions", "1..8"},
		{"rule name", withRules("  - {name: R_1, proxy: web, actions: [drop]}\n"), "rules[0].name", "must match"},
		{"dup rule", withRules("  - {name: r, proxy: web, actions: [drop]}\n  - {name: r, proxy: web, actions: [drop]}\n"), "rules[1].name", "duplicate"},
		{"unknown proxy", withRules("  - {name: r, proxy: nope, actions: [drop]}\n"), "rules[0].proxy", "unknown proxy"},
		{"missing proxy", withRules("  - {name: r, actions: [drop]}\n"), "rules[0].proxy", "required"},
		{"scope", withRules("  - {name: r, proxy: web, scope: global, actions: [drop]}\n"), "rules[0].scope", "must be rule"},
		{"status range", withRules("  - {name: r, proxy: web, actions: [{abort: {status: 600}}]}\n"), "rules[0].actions[0].abort.status", "100..599"},
		{"status missing", withRules("  - {name: r, proxy: web, actions: [{abort: {body: x}}]}\n"), "rules[0].actions[0].abort.status", "required"},
		{"grpc code range", withRules("  - {name: r, proxy: rpc, actions: [{abort: {code: 17}}]}\n"), "rules[0].actions[0].abort.code", "0..16"},
		{"grpc code missing", withRules("  - {name: r, proxy: rpc, actions: [{abort: {status: 503}}]}\n"), "rules[0].actions[0].abort.code", "required"},
		{"wildcard abort empty", withRules("  - {name: r, proxy: '*', actions: [{abort: {}}]}\n"), "rules[0].actions[0].abort", "status"},
		{"percent", withRules("  - {name: r, proxy: web, trigger: {percent: 101}, actions: [drop]}\n"), "rules[0].trigger.percent", "0..100"},
		{"every nth", withRules("  - {name: r, proxy: web, trigger: {every_nth: 0}, actions: [drop]}\n"), "rules[0].trigger.every_nth", ">= 1"},
		{"after n", withRules("  - {name: r, proxy: web, trigger: {after_n: -1}, actions: [drop]}\n"), "rules[0].trigger.after_n", ">= 0"},
		{"two triggers", withRules("  - {name: r, proxy: web, trigger: {percent: 1, every_nth: 2}, actions: [drop]}\n"), "rules[0].trigger", "exactly one"},
		{"always false", withRules("  - {name: r, proxy: web, trigger: {always: false}, actions: [drop]}\n"), "rules[0].trigger.always", "must be true"},
		{"window zero", withRules("  - {name: r, proxy: web, trigger: {window: {on: 0s, off: 1s}}, actions: [drop]}\n"), "rules[0].trigger.window.on", "> 0"},
		{"window bad duration", withRules("  - {name: r, proxy: web, trigger: {window: {on: 30, off: 1s}}, actions: [drop]}\n"), "rules[0].trigger.window.on", "duration"},
		{"window unparsable", withRules("  - {name: r, proxy: web, trigger: {window: {on: soon, off: 1s}}, actions: [drop]}\n"), "rules[0].trigger.window.on", "invalid duration"},
		{"header trigger on pg", withRules("  - {name: r, proxy: db, trigger: {header: x-f}, actions: [{pg_delay: {ms: 1}}]}\n"), "rules[0].trigger.header", "not supported for protocol pg"},
		{"header trigger conn phase", withRules("  - {name: r, proxy: web, trigger: {header: x-f}, actions: [{latency: {ms: 1}}]}\n"), "rules[0].trigger.header", "needs phase request"},
		{"framing header trigger", withRules("  - {name: r, proxy: web, trigger: {header: Content-Length}, actions: [drop]}\n"), "rules[0].trigger.header", "protocol header"},
		{"host header trigger", withRules("  - {name: r, proxy: web, trigger: {header: host}, actions: [drop]}\n"), "rules[0].trigger.header", "protocol header"},
		{"grpc reserved trigger", withRules("  - {name: r, proxy: rpc, trigger: {header: grpc-timeout}, actions: [{delay: {ms: 1}}]}\n"), "rules[0].trigger.header", "protocol header"},
		{"bad header name trigger", withRules("  - {name: r, proxy: web, trigger: {header: 'x f'}, actions: [drop]}\n"), "rules[0].trigger.header", "valid header"},
		{"http match on tcp", withRules("  - {name: r, proxy: raw, match: {path: '/x'}, actions: [{latency: {ms: 1}}]}\n"), "rules[0].match.path", "not supported for protocol tcp"},
		{"statement on http", withRules("  - {name: r, proxy: web, match: {statement: 'x'}, actions: [drop]}\n"), "rules[0].match.statement", "not supported for protocol http"},
		{"bad regexp", withRules("  - {name: r, proxy: db, match: {statement: '(a'}, actions: [{pg_delay: {ms: 1}}]}\n"), "rules[0].match.statement", "RE2"},
		{"backreference not RE2", withRules("  - {name: r, proxy: db, match: {statement: '(a)\\1'}, actions: [{pg_delay: {ms: 1}}]}\n"), "rules[0].match.statement", "RE2"},
		{"direction on request rule", withRules("  - {name: r, proxy: web, match: {direction: up}, actions: [drop]}\n"), "rules[0].match.direction", "needs phase conn"},
		{"bad direction", withRules("  - {name: r, proxy: raw, match: {direction: sideways}, actions: [refuse]}\n"), "rules[0].match.direction", "up, down or both"},
		{"grpc match on http", withRules("  - {name: r, proxy: web, match: {grpc_service: x}, actions: [drop]}\n"), "rules[0].match.grpc_service", "not supported for protocol http"},
		{"abort on tcp", withRules("  - {name: r, proxy: raw, actions: [{abort: {status: 500}}]}\n"), "rules[0].actions[0].abort", "not supported for protocol tcp"},
		{"pg error on http", withRules("  - {name: r, proxy: web, actions: [{pg_error: {sqlstate: '40001'}}]}\n"), "rules[0].actions[0].pg_error", "not supported for protocol http"},
		{"drop on grpc", withRules("  - {name: r, proxy: rpc, actions: [drop]}\n"), "rules[0].actions[0].drop", "not supported for protocol grpc"},
		{"mixed phases", withRules("  - {name: r, proxy: web, actions: [{latency: {ms: 1}}, drop]}\n"), "rules[0].actions[1].drop", "share one phase"},
		{"passthrough statement", withRules("  - {name: r, proxy: dbtls, actions: [{pg_delay: {ms: 1}}]}\n"), "rules[0].actions", "passthrough"},
		{"sqlstate lower", withRules("  - {name: r, proxy: db, actions: [{pg_error: {sqlstate: '40p01'}}]}\n"), "rules[0].actions[0].pg_error.sqlstate", "[0-9A-Z]"},
		{"sqlstate length", withRules("  - {name: r, proxy: db, actions: [{pg_error: {sqlstate: '4000'}}]}\n"), "rules[0].actions[0].pg_error.sqlstate", "5 characters"},
		{"sqlstate missing", withRules("  - {name: r, proxy: db, actions: [{pg_error: {message: x}}]}\n"), "rules[0].actions[0].pg_error.sqlstate", "required"},
		{"pg preset unknown", withRules("  - {name: r, proxy: db, actions: [{pg_error: {preset: nope}}]}\n"), "rules[0].actions[0].pg_error.preset", "unknown pg preset"},
		{"pg severity", withRules("  - {name: r, proxy: db, actions: [{pg_error: {sqlstate: '40001', severity: PANIC}}]}\n"), "rules[0].actions[0].pg_error.severity", "ERROR or FATAL"},
		{"pg phase", withRules("  - {name: r, proxy: db, actions: [{pg_error: {sqlstate: '40001', phase: session}}]}\n"), "rules[0].actions[0].pg_error.phase", "statement or startup"},
		{"pg startup mixed", withRules("  - {name: r, proxy: db, actions: [{pg_error: {preset: too_many_connections}}, {pg_delay: {ms: 1}}]}\n"), "rules[0].actions[1].pg_delay", "share one phase"},
		{"statement on startup rule", withRules("  - {name: r, proxy: db, match: {statement: x}, actions: [{pg_error: {preset: cannot_connect_now}}]}\n"), "rules[0].match.statement", "needs phase statement"},
		{"route scope conn phase", withRules("  - {name: r, proxy: raw, scope: route, actions: [refuse]}\n"), "rules[0].scope", "route scope"},
		{"profile unknown", withRules("  - {name: r, proxy: raw, actions: [{profile: {name: satellite}}]}\n"), "rules[0].actions[0].profile.name", "unknown network profile"},
		{"latency negative", withRules("  - {name: r, proxy: raw, actions: [{latency: {ms: -1}}]}\n"), "rules[0].actions[0].latency.ms", "must be"},
		{"latency dist", withRules("  - {name: r, proxy: raw, actions: [{latency: {ms: 1, dist: pareto}}]}\n"), "rules[0].actions[0].latency.dist", "uniform or normal"},
		{"bandwidth zero", withRules("  - {name: r, proxy: raw, actions: [{bandwidth: {kbps: 0}}]}\n"), "rules[0].actions[0].bandwidth.kbps", "> 0"},
		{"slicer var", withRules("  - {name: r, proxy: raw, actions: [{slicer: {avg_bytes: 4, var_bytes: 5}}]}\n"), "rules[0].actions[0].slicer.var_bytes", "avg_bytes"},
		{"corrupt percent", withRules("  - {name: r, proxy: raw, actions: [{corrupt_bytes: {percent: 200}}]}\n"), "rules[0].actions[0].corrupt_bytes.percent", "0..100"},
		{"truncate both", withRules("  - {name: r, proxy: web, actions: [{truncate: {fraction: 0.5, bytes: 3}}]}\n"), "rules[0].actions[0].truncate", "exactly one"},
		{"truncate fraction", withRules("  - {name: r, proxy: web, actions: [{truncate: {fraction: 1}}]}\n"), "rules[0].actions[0].truncate.fraction", "< 1"},
		{"json path", withRules("  - {name: r, proxy: web, actions: [{json_mutate: {delete: ['a..b']}}]}\n"), "rules[0].actions[0].json_mutate.delete[0]", "invalid path"},
		{"json mutate empty", withRules("  - {name: r, proxy: web, actions: [{json_mutate: {}}]}\n"), "rules[0].actions[0].json_mutate", "required"},
		{"rate limit per", withRules("  - {name: r, proxy: web, actions: [{rate_limit: {requests: 1, per: 0s}}]}\n"), "rules[0].actions[0].rate_limit.per", "> 0"},
		{"two rate limits", withRules("  - {name: r, proxy: web, actions: [{rate_limit: {requests: 1, per: 1s}}, {rate_limit: {requests: 1, per: 1s}}]}\n"), "rules[0].actions[1].rate_limit", "at most one"},
		{"header value crlf", withRules("  - {name: r, proxy: web, actions: [{set_headers: {response: {X-A: \"a\\r\\nb\"}}}]}\n"), `rules[0].actions[0].set_headers.response.X-A`, "invalid header value"},
		{"header name", withRules("  - {name: r, proxy: web, actions: [{remove_headers: {request: ['a b']}}]}\n"), "rules[0].actions[0].remove_headers.request[0]", "invalid header name"},
		{"two action keys", withRules("  - {name: r, proxy: web, actions: [{drop: {}, abort: {status: 500}}]}\n"), "rules[0].actions[0]", "exactly one key"},
		{"unknown action", withRules("  - {name: r, proxy: web, actions: [{explode: {}}]}\n"), "rules[0].actions[0].explode", "unknown action"},
		{"unknown bare action", withRules("  - {name: r, proxy: web, actions: [explode]}\n"), "rules[0].actions[0]", "unknown action"},
		{"unknown action param", withRules("  - {name: r, proxy: web, actions: [{abort: {stauts: 500}}]}\n"), "rules[0].actions[0].abort.stauts", "unknown field"},
		{"glob too long", withRules("  - {name: r, proxy: web, match: {path: '" + strings.Repeat("a", MaxGlobLen+1) + "'}, actions: [drop]}\n"), "rules[0].match.path", "longer than"},
		{"wildcard incompatible", withRules("  - {name: r, proxy: '*', match: {statement: x}, actions: [{deadline: {}}]}\n"), "rules[0]", "no protocol supports"},
		{"null action", withRules("  - {name: r, proxy: web, actions: [~]}\n"), "rules[0].actions[0]", "must not be null"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("Load succeeded, want error at %s", tc.field)
			}
			var ve ValidationErrors
			if !errors.As(err, &ve) {
				t.Fatalf("error %T is not ValidationErrors: %v", err, err)
			}
			for _, fe := range ve {
				if fe.Field == tc.field && strings.Contains(fe.Message, tc.msg) {
					return
				}
			}
			t.Fatalf("no error %s: ...%s...; got %v", tc.field, tc.msg, err)
		})
	}
}

func TestValidateCollectsAllErrors(t *testing.T) {
	y := withRules(`
  - {name: a, proxy: web, actions: [{abort: {status: 1}}]}
  - {name: b, proxy: web, trigger: {percent: -1}, actions: [{delay: {ms: -5}}]}
  - {name: c, proxy: nope, actions: [drop]}
`)
	_, err := Load([]byte(y))
	var ve ValidationErrors
	if !errors.As(err, &ve) {
		t.Fatalf("want ValidationErrors, got %v", err)
	}
	want := []string{
		"rules[0].actions[0].abort.status",
		"rules[1].trigger.percent",
		"rules[1].actions[0].delay.ms",
		"rules[2].proxy",
	}
	got := map[string]bool{}
	for _, fe := range ve {
		got[fe.Field] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing error for %s in %v", w, err)
		}
	}
}

func TestValidateFailsClosedOnEmptyHost(t *testing.T) {
	// A config built in Go (not decoded) with a bare ":port" must not pass
	// validation unless ApplyDefaults normalized it.
	c := &Config{Version: 1, Proxies: []ProxySpec{{
		Name: "a", Protocol: ProtocolTCP, Listen: ":1234", Upstream: "127.0.0.1:1", Enabled: true,
	}}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "proxies[0].listen: host is required") {
		t.Fatalf("Validate = %v", err)
	}
	c.ApplyDefaults()
	if c.Proxies[0].Listen != "127.0.0.1:1234" {
		t.Fatalf("listen = %q", c.Proxies[0].Listen)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Compile validates the config as given: it neither accepts nor
	// rewrites a bare ":port".
	c2 := &Config{Version: 1, Proxies: []ProxySpec{{
		Name: "a", Protocol: ProtocolTCP, Listen: ":1234", Upstream: "127.0.0.1:1", Enabled: true,
	}}}
	if _, err := Compile(c2, 1); err == nil || !strings.Contains(err.Error(), "host is required") {
		t.Fatalf("Compile = %v, want listen error", err)
	}
	if c2.Proxies[0].Listen != ":1234" {
		t.Fatal("Compile modified its input")
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for h, want := range map[string]bool{
		"127.0.0.1": true, "127.1.2.3": true, "::1": true, "localhost": true, "LOCALHOST": true,
		"0.0.0.0": false, "::": false, "10.0.0.1": false, "example.com": false, "": false,
	} {
		if got := IsLoopbackHost(h); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v", h, got)
		}
	}
}

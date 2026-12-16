package rules

import (
	"reflect"
	"strings"
	"testing"
)

func FuzzLoad(f *testing.F) {
	seeds := []string{
		"",
		"version: 1",
		fullYAML,
		evalProxies + "  - {name: a, proxy: web, trigger: {every_nth: 4}, actions: [drop]}\n",
		base,
		"rules: [{name: r, proxy: '*', actions: [refuse, {profile: {name: 3g}}]}]",
		"a: &a [1]\nb: *a",
		"rules: [{name: !!str r, proxy: !!str '*', enabled: !!bool true, trigger: !!map {percent: !!float 5}, actions: !!seq [!!str refuse]}]",
		"rules: [{name: !!int 8, proxy: '*', actions: [refuse]}]",
		"rules: [{name: !foo r, proxy: '*', actions: [{json_mutate: {set: {a: !!null ~, b: !!int 0x10}}}]}]",
		"!!map {version: !!int 1, seed: !!float 7}",
		"rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: {a: &x {? !!str k : v}, b: [*x, *x]}}}]}]",
		"proxies: [{name: x, protocol: pg, listen: ':1', upstream: 'a:1', pg: {client_tls: passthrough}}]",
		"rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: {'a[0]': {b: [1, 2.5, null, true]}}}}]}]",
		`{"version": 1, "rules": []}`,
		evalProxies + "  - {name: a, proxy: web, match: {headers: {}}, actions: [{abort: {status: 500, headers: {}}}, {remove_headers: {request: []}}]}\n",
		evalProxies + "  - {name: a, proxy: web, actions: [{json_mutate: {set: {a: {}, b: []}, delete: []}}]}\n",
		evalProxies + "  - {name: h, proxy: '*', trigger: {header: x-f}, scope: connection, actions: [{delay: {ms: 1}}]}\n" +
			"  - {name: s, proxy: db, match: {statement: sel}, scope: route, trigger: {every_nth: 2}, actions: [{pg_error: {sqlstate: '53300', phase: startup}}]}\n",
		"rules: [{name: r, proxy: '*', ttl: 10m, actions: [refuse]}]",
		"rules: [{name: r, proxy: '*', expires_at: 2026-12-09T17:30:00.123456+01:00, actions: [refuse]}]",
		"rules: [{name: r, proxy: '*', ttl: '1s', expires_at: \"2026-12-09T17:30:00Z\", actions: [refuse]}]",
		"rules: [{name: r, proxy: '*', expires_at: !!timestamp 2026-12-09, actions: [refuse]}]",
		`{"rules": [{"name": "r", "proxy": "*", "ttl": null, "expires_at": "9999-12-31T23:59:59.999Z", "actions": ["refuse"]}]}`,
		"version: 1\n" + evalProxies + "  - {name: r1, proxy: web, actions: [{delay: {ms: 1}}]}\nexpect:\n" + fullExpect,
		"expect: {}",
		"expect: {fail_unfired: true, inconclusive: pass, min_samples: 1, rules: [{name: a, min_fired: 0, max_fired: 0}]}",
		"expect: {proxies: [{name: p, max_latency: [{quantile: 0.999, max_ms: 10000}, {quantile: 0.5, max_ms: 1}], max_error_rate: -0, min_fault_rate: 1e-9}]}",
		`{"expect": {"rules": [{"name": "a", "action": "abort", "max_fired": 9007199254740992}], "proxies": [{"name": "p", "min_requests": 0}]}}`,
		"retry_after: {}",
		"retry_after: {proxies: [], key_headers: []}",
		evalProxies + "retry_after: {proxies: [web], statuses: [503, 429, 403], source: injected, key_headers: [Authorization], key_client: true, tolerance_ms: 250, max_keys: 16384, refault: true}\n" +
			"expect: {proxies: [{name: web, max_retry_after_violations: 0}]}\n",
		`{"retry_after": {"statuses": [], "source": "any", "max_keys": 0, "tolerance_ms": 60000}}`,
		"retry_after: {refault: true}",
		"retry_after: ~",
		redisFullYAML,
		evalProxies + "  - {name: a, proxy: cache, match: {redis_command: MULTI, redis_key: 's?*'}, scope: route, trigger: {every_nth: 2}, actions: [{redis_error: {code: NOPERM, message: x}}, {redis_delay: {ms: 1, jitter_ms: 1}}]}\n" +
			"  - {name: b, proxy: '*', match: {redis_category: write}, actions: [redis_miss, redis_drop, redis_terminate, redis_watch_abort]}\n" +
			"  - {name: c, proxy: cache, actions: [{redis_error: {preset: redis_max_clients}}]}\n",
		"log: {redis_keys: true}\nproxies: [{name: c, protocol: redis, listen: ':1', upstream: 'a:1'}]\nrules: [{name: r, proxy: c, match: {redis_command: 'client|setinfo'}, actions: [{redis_error: {phase: command, preset: redis_noauth}}]}]",
		`{"rules": [{"name": "r", "proxy": "*", "match": {"redis_key": "k", "redis_command": "get"}, "actions": ["redis_miss", {"redis_delay": {"ms": 2}}, {"redis_error": null}]}]}`,
		evalProxies + "  - {name: s, proxy: web, actions: [{sse_truncate: {after_events: 0}}, {sse_disconnect: {after_ms: 5, end: clean}}, {sse_delay: {first_ms: 1, each_ms: 2, jitter_ms: 3, dist: normal}}]}\n",
		evalProxies + "  - {name: s, proxy: web, actions: [{sse_drop: {percent: 12.5}}, {sse_duplicate: {every_nth: 3}}, {sse_strip_done: {markers: [done, message_stop, response.completed]}}]}\n",
		evalProxies + "  - {name: s, proxy: web, actions: [{sse_error: {provider: anthropic, type: overloaded_error, message: Overloaded, after_events: 3, end: abort}}]}\n",
		evalProxies + "  - {name: s, proxy: web, actions: [{sse_error: {provider: openai-responses, code: rate_limit_exceeded}}, {sse_strip_done: {markers: []}}]}\n",
		`{"rules": [{"name": "s", "proxy": "*", "actions": [{"sse_truncate": {"after_events": null}}, {"sse_error": {"provider": "openai", "message": "\u00e9\u0000"}}]}]}`,
		"expect: {rules: [{name: s, action: sse_truncate, min_fired: 1}]}",
		mysqlFullYAML,
		evalProxies + "  - {name: a, proxy: sql, match: {statement: '^sel'}, scope: route, trigger: {every_nth: 2}, actions: [{mysql_error: {errno: 1205, sqlstate: HY000, rollback: false}}, {mysql_delay: {ms: 1, jitter_ms: 1}}]}\n" +
			"  - {name: b, proxy: '*', actions: [{mysql_error: {preset: mysql_deadlock, phase: startup}}]}\n" +
			"  - {name: c, proxy: sql, actions: [{mysql_error: {preset: mysql_server_shutdown, close: false}}, mysql_terminate]}\n",
		"log: {mysql_statements: true}\nproxies: [{name: m, protocol: mysql, listen: ':1', upstream: 'a:1', mysql: {client_tls: passthrough}}]\nrules: [{name: r, proxy: m, actions: [{latency: {ms: 1}}]}]",
		`{"rules": [{"name": "r", "proxy": "*", "actions": [{"mysql_error": {"errno": 2013, "rollback": null, "close": true}}, {"mysql_delay": {"ms": 2}}, {"mysql_error": null}]}]}`,
		"expect: {rules: [{name: m, action: mysql_error, min_fired: 1}]}",
		evalProxies + scnRules + "scenarios:\n" + scnGood,
		evalProxies + scnRules + "scenarios: [{name: s, max_duration: 1h, phases: [{name: a, duration: 1s, enable: [], set: {}}, {name: b, enable: [slow, any], set: {any: {match: {}, trigger: {}, scope: '', actions: []}}}]}]\n",
		evalProxies + scnRules + "scenarios: [{name: s, phases: [{name: a, set: {shed: {match: {path: '" + scnLongGlob + "'}}}}]}]\n",
		evalProxies + scnRules + "  - {name: b, proxy: web, match: {host: '" + scnLongGlob + "'}, actions: [drop]}\nscenarios: [{name: s, phases: [{name: a, set: {b: {match: {host: x}}}}]}]\n",
		evalProxies + scnRules + "  - {name: b, proxy: db, match: {statement: '[a'}, actions: [{pg_delay: {ms: 1}}]}\nscenarios: [{name: s, phases: [{name: a, set: {b: {scope: connection}, slow: {match: {statement: '(?P<'}}}}]}]\n",
		`{"scenarios": [{"name": "s", "description": "\u202e", "phases": [{"name": "a", "duration": "25h", "set": {"x": {"ramp": 1}}}]}]}`,
		evalProxies + "captures: [{name: a, proxy: web, enabled: false, bodies: true, max_body_bytes: 1, redact: {headers: [X-A, x-a], params: [' Q ', q]}}, {name: b, proxy: '*', max_entries: 100000, max_bytes: 134217728}]\n",
		"captures: [{name: a, proxy: '*', redact: {}}, {name: b, proxy: '*', redact: {headers: [], params: []}}]",
		"captures: []",
		evalProxies + "captures: [{name: a, proxy: db}, {name: a, proxy: nope, max_bytes: 1e30, redact: {headers: ['a b']}}]\n",
		`{"captures": [{"name": "a", "proxy": "*", "enabled": true, "max_bytes": 1048576, "redact": {"headers": [], "params": ["\u0130", "\u00c9t\u00e9"]}}]}`,
		evalProxies + "captures: [{name: a, proxy: web, redact: {headers: [\u212a-auth, X-A, x-a, 'bad name'], params: [" + strings.Repeat("\u023a", 64) + ", p, P, '']}}]\n",
		evalProxies + "captures: [{name: a, proxy: web, redact: {headers: [\u212a, X], params: [\u212a, K, " + strings.Repeat("\u023a", 42) + "]}}]\n",
		"otel: {}",
		evalProxies + "otel: {endpoint: 'http://[::1]:4318/x', sampler: always_on, propagate: false, sql_commenter: false, service_name: s, batch_timeout: 100ms, max_queue_spans: 64}\n",
		evalProxies + "  - {name: a, proxy: web, trigger: {header: Traceparent}, actions: [drop]}\notel: {endpoint: 'http://127.0.0.1:1'}\n",
		`{"otel": {"endpoint": "https://[fe80::1%25x]:0/?#", "sampler": "", "max_queue_spans": 1e9, "pg_sqlcommenter": true}}`,
		clientTLSYAML,
		"proxies: [{name: a, protocol: grpc, listen: ':1', upstream: 'a:1', tls: {client: terminate, cert_names: [LOCALHOST, '0:0::1', '::ffff:127.0.0.1', x.test], client_auth: none}}]",
		"proxies: [{name: a, protocol: pg, listen: ':1', upstream: 'a:1', pg: {client_tls: terminate}, tls: {cert_names: ['*.localhost', 'a.', '[::1]'], client_auth: require, client_ca_file: ca.pem}}]",
		"proxies: [{name: a, protocol: pg, listen: ':1', upstream: 'a:1', pg: {client_tls: terminate}, tls: {cert_names: [localhost], client_auth: require, client_ca_file: ca.pem}}, {name: b, protocol: pg, listen: ':2', upstream: 'a:1', pg: {client_tls: deny}, tls: {client_auth: optional, client_ca_file: ca.pem}}]",
		`{"proxies": [{"name": "a", "protocol": "tcp", "listen": ":1", "upstream": "a:1", "tls": {"client": "", "cert_names": [], "client_auth": "none", "client_ca_file": ""}}]}`,
		"proxies: [{name: a, protocol: http, listen: ':1', upstream: 'a:1', tls: {client: terminate, cert_names: [localhost], client_auth: optional, client_ca_file: ca.pem}}, {name: b, protocol: redis, listen: ':2', upstream: 'a:1', tls: {client_auth: require, client_ca_file: ''}}]",
		`{"proxies": [{"name": "a", "protocol": "grpc", "listen": ":1", "upstream": "a:1", "tls": {"client": "terminate", "cert_names": ["localhost"], "client_auth": "require", "client_ca_file": "/etc/ca.pem"}}, {"name": "b", "protocol": "http", "listen": ":2", "upstream": "a:1", "tls": {"client_ca_file": "x"}}]}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		diffScenarioChecks(t, data)
		c, err := Load(data)
		if err != nil {
			if _, ok := err.(ValidationErrors); !ok {
				t.Fatalf("Load error is %T, not ValidationErrors: %v", err, err)
			}
			_, _ = LoadJSON(data)
			return
		}
		rs, err := Compile(c, 1)
		if err != nil {
			t.Fatalf("valid config failed to compile: %v", err)
		}
		evaluateAll(rs, c)
		_ = CheckExpectRefs(c)
		out, err := c.MarshalYAML()
		if err != nil {
			t.Fatalf("MarshalYAML: %v", err)
		}
		c2, err := Load(out)
		if err != nil {
			t.Fatalf("round trip Load: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(c, c2) {
			t.Fatalf("round trip mismatch:\n%s", out)
		}
		if !reflect.DeepEqual(c, c.DeepCopy()) {
			t.Fatal("DeepCopy mismatch")
		}
	})
}

// evaluateAll runs every proxy of c through every phase, with headers, a
// statement and a few connections, to check Evaluate never panics.
func evaluateAll(rs *RuleSet, c *Config) {
	hdr := func(name string) (string, bool) {
		if name == "" {
			return "", false
		}
		return "abort=503,delay=1", true
	}
	proxies := []ProxySpec{{Name: "x", Protocol: ProtocolHTTP}}
	proxies = append(proxies, c.Proxies...)
	for _, p := range proxies {
		for _, ph := range []Phase{PhaseConn, PhaseRequest, PhaseStatement, PhaseStartup, PhaseCommand} {
			for conn := uint64(0); conn < 3; conn++ {
				rs.Evaluate(&Facts{
					Proxy: p.Name, Protocol: p.Protocol, Phase: ph, ConnID: conn,
					Method: "GET", Host: "h.example", Path: "/a/b", Header: hdr,
					GRPCService: "pkg.Svc", GRPCMethod: "M", Statement: "select 1 from t where a = 'x'",
				})
				for _, rf := range []Facts{
					{RedisCommand: "get", RedisKnown: true, RedisKeys: []string{"user:1", "session:\xff9"}, RedisCategories: ^uint32(0)},
					{RedisCommand: "client", RedisKnown: true, RedisProtected: "client|setinfo"},
					{RedisProtected: "multi", RedisCommand: "multi", RedisKnown: true},
					{RedisCommand: "", RedisKeys: []string{""}},
					{RedisCommand: "json.get", RedisKeys: []string{}},
				} {
					rf.Proxy, rf.Protocol, rf.Phase, rf.ConnID = p.Name, p.Protocol, ph, conn
					rs.Evaluate(&rf)
				}
				rs.Wants(p.Name, p.Protocol, ph)
			}
		}
		rs.TriggerHeaders(p.Name)
		rs.ForgetConn(1)
	}
}

func FuzzTopLevelKey(f *testing.F) {
	for _, s := range []string{
		`{"name":"r","expires_at":null}`,
		`{"ttl":"10m"}`,
		"name: r\nexpires_at: ~\n",
		"a: &x [1, *x]\n",
		"- 1\n",
		"ttl: !!null\n",
		"",
	} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Fuzz(func(t *testing.T, data []byte, isYAML bool) {
		for _, key := range []string{"ttl", "expires_at", "scenarios"} {
			present, null, err := TopLevelKey(data, isYAML, key)
			if err != nil && (present || null) {
				t.Fatalf("error with present=%v null=%v: %v", present, null, err)
			}
			if null && !present {
				t.Fatal("null but not present")
			}
		}
	})
}

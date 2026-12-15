// Package api is snag's control plane: a REST API under /v1, a WebSocket
// event stream at /v1/events, Prometheus metrics at /metrics, the /auth
// token-to-cookie exchange and the embedded web dashboard, all on top of
// an *engine.Engine.
//
// # Security
//
// The server binds loopback unless Options.AllowRemote is set. Every
// endpoint except GET /auth needs either "Authorization: Bearer <token>"
// or the snag_session cookie that GET /auth?t=<token> issues (HttpOnly,
// SameSite=Strict, Path=/; the response is a 303 to "/"). A Bearer token
// takes precedence over the cookie; Authorization headers with other
// schemes are ignored, and every snag_session cookie of a request is
// checked, not only the first (other ports of the host can plant decoy
// cookies). Browsers send that cookie to every port of the host, so other
// local services receive it: on its own it authenticates only the
// dashboard pages. /v1, /metrics and the event stream also need the
// session's key, which /auth sends only in the redirect's fragment
// ("/#session_key=<key>") and the dashboard keeps in its origin's
// storage; it presents it in the X-Snag-Session-Key header, or as the
// session_key query parameter of the WebSocket upgrade, which is removed
// before the handler sees the query (see SessionKeyHeader).
// Requests whose Host is not 127.0.0.1, localhost or [::1] with
// the bound port get 421 (brackets only around IPv6 literals); mutations
// and upgrades with a foreign Origin get 403; cookie-authenticated
// mutations also need "X-Snag-CSRF: 1". Bodies are capped at 1 MiB (413).
// Wrong tokens drain a token bucket per channel (one for Bearer, one for
// /auth?t=); while a bucket is empty, tokens on that channel are not
// checked (429). When the bound address is not loopback, wrong Bearer
// tokens from loopback connection sources (RemoteAddr, never a header)
// drain a third bucket, so guessing from non-loopback sources cannot lock
// out local clients; traffic forwarded over loopback (sidecars,
// port-forwards, tunnels in the same network namespace) counts as local.
// Any web page can reach /auth, so it has its own bucket
// and cannot lock out Bearer clients; requests a browser marks as
// subresource loads (Sec-Fetch-Dest other than document, Sec-Fetch-Mode
// other than navigate) are refused with 403 before the token is checked,
// so pages cannot drain that bucket either. Session cookies are unguessable and
// are not rate limited. Every response carries the security
// headers listed in docs/API.md, and /v1, /auth and /metrics are no-store.
//
// The dashboard origin http://127.0.0.1:<port> is shared with whatever
// listened on the port before snag. So a successful /auth and dashboard
// 401s send Clear-Site-Data: "cache", "storage" (dropping cached responses
// and service workers left behind), except 401s for requests a browser
// marks as sent from another site or port (Sec-Fetch-Site cross-site or
// same-site), which would let any page wipe the stored session key. Service worker script fetches get
// 404, and index.html loads its assets with Subresource Integrity. A
// generated token is written to the token file only by a successful
// Start, so a failed start never replaces a running instance's token.
//
// # Errors
//
// Errors are JSON ErrorBody values: {"error": "...", "field": "..."}.
// Malformed or non-schema bodies (unknown fields, wrong types) are 400
// with the field path. Documents that decode but fail validation are 422
// {"error":"validation failed","field":<first>,"errors":[{"field","error"}]};
// for endpoints that address one proxy, rule or capture, paths are relative to that
// object (for example "actions[0].abort.status"), for whole configs they are
// absolute. Unknown names are 404, duplicate names 409, and an Apply whose
// listener cannot be bound 409 with the reason.
//
// # Endpoints
//
//	GET    /v1/state                 StateView
//	GET    /v1/proxies               []ProxyView
//	POST   /v1/proxies               ProxySpec (JSON or YAML) -> 201 ProxyView (409 duplicate)
//	GET    /v1/proxies/{name}        ProxyView
//	PUT    /v1/proxies/{name}        ProxySpec (JSON or YAML; name empty or equal) -> ProxyView
//	DELETE /v1/proxies/{name}        204
//	GET    /v1/proxies/{name}/mock   MockView (404 "no mock block")
//	PUT    /v1/proxies/{name}/mock   MockSpec (JSON or YAML) -> MockView
//	DELETE /v1/proxies/{name}/mock   204
//	GET    /v1/proxies/{name}/mock/routes                  []MockRoute
//	POST   /v1/proxies/{name}/mock/routes[?before=ROUTE]   MockRoute -> 201 MockRoute (409 duplicate)
//	GET    /v1/proxies/{name}/mock/routes/{route}          MockRoute
//	PUT    /v1/proxies/{name}/mock/routes/{route}          MockRoute -> MockRoute
//	PATCH  /v1/proxies/{name}/mock/routes/{route}          RFC 7396 merge patch -> MockRoute
//	DELETE /v1/proxies/{name}/mock/routes/{route}          204
//	POST   /v1/proxies/{name}/mock/routes/{route}/enable   -> MockRoute
//	POST   /v1/proxies/{name}/mock/routes/{route}/disable  -> MockRoute
//	POST   /v1/proxies/{name}/mock/reset                   -> VersionView (version unchanged)
//	POST   /v1/proxies/{name}/mock/reload                  -> VersionView
//	GET    /v1/captures              []CaptureView
//	POST   /v1/captures              CaptureSpec (JSON or YAML) -> 201 CaptureView (409 duplicate)
//	GET    /v1/captures/{name}       CaptureView
//	PUT    /v1/captures/{name}       CaptureSpec (JSON or YAML; name empty or equal) -> CaptureView
//	PATCH  /v1/captures/{name}       RFC 7396 merge patch -> CaptureView
//	DELETE /v1/captures/{name}       204
//	POST   /v1/captures/{name}/enable    -> CaptureView
//	POST   /v1/captures/{name}/disable   -> CaptureView
//	POST   /v1/captures/{name}/clear[?through=SEQ]   -> CaptureView (version unchanged)
//	GET    /v1/captures/{name}/har   HAR 1.2 document, streamed; X-Snag-Capture-Seq (HEAD: headers only)
//	GET    /v1/otel                  OTelView
//	POST   /v1/otel/test             -> events.OTelTestResult (409 without an otel block, 429 while a test runs)
//	GET    /v1/ca                    localca.Info: the local CA's root certificate and public facts, never a key
//	GET    /v1/rules                 []Rule
//	POST   /v1/rules                 Rule (JSON or YAML) -> 201 Rule (409 duplicate)
//	GET    /v1/rules/{name}          Rule
//	PUT    /v1/rules/{name}          Rule (JSON or YAML; name empty or equal) -> Rule
//	PATCH  /v1/rules/{name}          RFC 7396 merge patch of the rule's JSON -> Rule
//	DELETE /v1/rules/{name}          204
//	POST   /v1/rules/{name}/enable   -> Rule
//	POST   /v1/rules/{name}/disable  -> Rule
//	POST   /v1/panic                 {"on": bool} -> PanicView
//	POST   /v1/reset                 -> VersionView
//	GET    /v1/config                Config as JSON, or YAML when Accept prefers application/yaml
//	PUT    /v1/config                whole Config, YAML or JSON by Content-Type -> VersionView
//	POST   /v1/validate              ?kind=config|rule|proxy|scenario|mock|mock_route|capture -> ValidateView
//	GET    /v1/presets               rules.PresetCatalog
//	GET    /v1/stats                 events.Snapshot
//	GET    /v1/log                   ?limit&proxy&rule&kind&scenario&trace_id&since_seq -> LogView
//	GET    /v1/events                ?proxy&rule&kind&scenario&trace_id, WebSocket (see below)
//	GET    /metrics                  Prometheus text format 0.0.4
//	GET    /auth?t=<token>           303 to /#session_key=<key> with the session cookie
//	GET    /, /assets/*              dashboard (when Options.ServeUI)
//
// POST and PUT of one rule, proxy or capture take JSON or YAML, chosen by the
// Content-Type as for PUT /v1/config: application/yaml, application/x-yaml,
// text/yaml or text/x-yaml select YAML; application/json (the default
// when there is no Content-Type) selects JSON; anything else is 415. The
// body is the object itself, not a config document. YAML is decoded
// as strictly as the config loader decodes it (one document, no merge
// keys, the same limits on values after alias expansion and on nesting),
// so unknown fields and wrong types are 400 with the field path and
// invalid values 422, exactly as for JSON. Every YAML body (rule, proxy,
// PUT /v1/config, /v1/validate) is also refused with 400 (ok:false from
// /v1/validate) when its keys and values, with aliases expanded, exceed
// the 1 MiB body limit, so aliasing a long string cannot store a huge
// value.
//
// A proxy view omits the mock block (status.mock summarizes it). PUT of a
// proxy without a mock member keeps the block; mock: null deletes it. A
// mock POST, PUT, PATCH or DELETE is one commit, as above. Mock reset
// changes no config: like panic, it leaves the version as it is.
//
// Capture changes are commits like proxy changes; clearing a capture's
// entries changes no config and leaves the version. A capture view is the
// capture plus "status", which a PUT or POST refuses (400). The HAR
// download streams one document from a snapshot taken after waiting at
// most HARBusyWait for the one download slot (then 503, Retry-After: 5).
// It has a write deadline of HARWriteTimeout instead of WriteTimeout,
// and is cut off (the connection is closed before the document ends) when
// the capture is removed or tightened meanwhile or the server shuts down.
// X-Snag-Capture-Seq is the snapshot's last seq; pass it to clear?through=.
// The run recorder (_run) is not a capture here: every path answers 404.
//
// PATCH follows RFC 7396: objects merge, null deletes, arrays (such as
// actions) are replaced whole, so a slider sends the full actions array.
// Because members merge, switching trigger kind needs the old kind set to
// null, e.g. {"trigger":{"every_nth":null,"percent":5}}. The name cannot
// change. The patch Content-Type may be application/merge-patch+json or
// application/json; YAML is refused with 415.
//
// POST /v1/validate decides what it got by shape: an object with a
// top-level "actions" key is a rule, one with "protocol", "upstream" or
// "listen" a proxy, anything else a whole config. A rule or proxy is
// validated inside a copy of the current config (replacing the one with the
// same name, else appended), so references to proxies resolve. It never
// applies anything and always answers 200 with ok and errors. ?kind=
// names the document instead (400 for an unknown kind); a mock block or
// route is checked as the block of a new upstream-less http proxy, or with
// ?proxy=NAME in place of that proxy's block or same-named route as PUT
// or POST there would (404 for an unknown proxy, 400 for other kinds), and
// without ?kind= an object with "responses" is a mock route. Validation
// never reads body_file fixtures.
//
// GET /v1/log answers at most MaxLogResponseBytes (32 MiB). JSON escaping
// can make a captured body six times longer than the bytes the ring
// budgets, so over that size the oldest events of the answer carry the
// body placeholder {"truncated":true} instead of their bodies (the ring
// keeps them), and if even the events without bodies do not fit, the
// oldest events (with since_seq, the newest, which the next page returns)
// are left out.
//
// PUT /v1/config replaces the whole configuration in one Apply. A seed of
// 0 keeps the current seed; api.listen and log.file take effect only on
// restart.
//
// # Event stream
//
// /v1/events sends JSON text frames: EventFrame for each event matching
// the current filter, StatsFrame every second, StateFrame at connect and
// whenever the rule set version or panic mode changes, and DroppedFrame
// when the connection was too slow and lost events.
//
// The initial filter is given as query parameters of the upgrade request,
// GET /v1/events?proxy=&rule=&kind=&scenario= (each optional, at most
// once and at most 128 bytes, scenario 64; empty matches anything; any
// other parameter is refused).
// An invalid query is answered 400 before the upgrade. The server
// subscribes with that filter before it completes the upgrade, so every
// matching event published after the handshake reaches the stream.
//
// The client may send a FilterMessage at any time to replace the filter.
// The server subscribes with the new filter before it drops the old
// subscription and merges what both hold by Seq: every event matching the
// old filter published before the switch and every event matching the new
// one published after it is sent exactly once, in Seq order (around the
// switch, events matching either filter may appear). The switch happens
// when the server reads the message; it is not acknowledged. Client
// messages are limited to 4 KiB; the server pings every 20s and closes
// with 1001 "going away" on shutdown.
//
// Every state-changing call is recorded as one config event by the engine.
//
// # Scenarios
//
//	GET    /v1/scenarios               []scenario.View (config order; no effective rules or phase stats)
//	POST   /v1/scenarios               Scenario (JSON or YAML) -> 201 scenario.View (409 duplicate)
//	GET    /v1/scenarios/{name}        scenario.View with phase stats and, while running, effective_rules
//	PUT    /v1/scenarios/{name}        Scenario (name empty or equal) -> scenario.View (409 while running)
//	DELETE /v1/scenarios/{name}        204 (409 while running)
//	POST   /v1/scenarios/{name}/start  optional {"ttl":"15m"} -> scenario.View (409 running, panic, 16 running, rule conflict)
//	POST   /v1/scenarios/{name}/stop   -> scenario.View once the rules are restored (409 not running)
//
// A view's header values (match headers, abort headers, set_headers) read
// REDACTED: a phase may set credentials, which only GET /v1/config and
// exports carry. /v1/state adds scenarios (the summaries) and
// scenario_rules; the event stream sends a ScenariosFrame after the first
// state frame and whenever ScenarioGen changes. A document with a
// top-level "phases" key (and no "actions") validates as a scenario.
package api

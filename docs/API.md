# Control API reference

`snag up` and `snag run` serve a control API over plain HTTP on a loopback
address (default `127.0.0.1:8475`). The CLI, the terminal UI, the web
dashboard and the Go client (`pkg/client`) all use it. This reference
follows `internal/api` (`doc.go` and the handlers). The schema of proxies,
rules and configs is in [CONFIG.md](CONFIG.md).

- [Authentication](#authentication)
- [Request rules and errors](#request-rules-and-errors)
- [Endpoints](#endpoints)
- [Mock routes](#mock-routes)
- [Examples](#examples)
- [Events](#events)
- [WebSocket stream](#websocket-stream)
- [Statistics and metrics](#statistics-and-metrics)

## Authentication

Every endpoint except `GET /auth` needs one of:

- `Authorization: Bearer <token>`. Only the `Bearer` scheme counts. Other
  schemes are ignored (they neither authenticate nor replace a cookie).
- The `snag_session` cookie issued by `GET /auth?t=<token>` (the
  dashboard's login), plus, outside the dashboard pages, that session's
  key (see *Session key* below).

The token is `SNAG_TOKEN` when `snag up` was started with it. Otherwise
`snag up` generates one and writes it to `$XDG_STATE_HOME/snag/token`, or
`~/.local/state/snag/token` (directory 0700, file 0600), once the API port
is bound. A `snag up` that fails to start (for example because the port is
in use by a running snag) leaves the file alone. The last instance to start
owns the file. In a shell:

```sh
TOKEN=$(cat "${XDG_STATE_HOME:-$HOME/.local/state}/snag/token")
API=http://127.0.0.1:8475
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/state
```

`snag run` passes its own token to the command it runs as `SNAG_TOKEN`, and
the API address as `SNAG_API`. That token is never written to disk.

**Dashboard login.** `GET /auth?t=<token>` (also `HEAD`) checks the token,
sets `snag_session=<random 256-bit id>; Path=/; HttpOnly; SameSite=Strict`
(no expiry: it ends with the browser session) and answers
`303 See Other` with `Location: /#session_key=<key>`:

```
$ curl -s -i "$API/auth?t=$TOKEN" | grep -iE '^(HTTP|location|set-cookie|clear-site-data)'
HTTP/1.1 303 See Other
Clear-Site-Data: "cache", "storage"
Location: /#session_key=<key>
Set-Cookie: snag_session=<id>; Path=/; HttpOnly; SameSite=Strict
```

**Session key.** Browsers send cookies to every port of a host, so every
other service on `127.0.0.1` that the browser visits receives
`snag_session`. The cookie alone therefore authenticates only the
dashboard pages (`/`, `/assets/*`). Requests to `/v1` and `/metrics`
authenticated by cookie, of any method, also need the session key: a
second random 256-bit value that `/auth` sends only in the redirect's
fragment, which the browser never sends to a server. Send it as
`X-Snag-Session-Key: <key>`, or, on the WebSocket upgrade of `/v1/events`
(browsers cannot set headers there), as the query parameter
`session_key=<key>`, which the server removes before it reads the filter
(given twice, it counts as missing). A missing or wrong key is 401. The
dashboard keeps the key in its origin's `localStorage`, which browsers
scope by port, and removes it from the address bar. Bearer requests need
no key.

The `Clear-Site-Data` header makes the browser drop cached responses and
service workers of the dashboard origin before it follows the redirect.
That origin (`http://127.0.0.1:<port>`) also belongs to whatever served the
port before snag. Dashboard pages answered with 401 carry the same header,
unless the browser marks the request as coming from another site or port
(`Sec-Fetch-Site: cross-site` or `same-site`): the session cookie is never
sent on those, and clearing the origin's storage there would let any page
sign the dashboard out.

Requests a browser marks as subresource loads (`Sec-Fetch-Dest` other than
`document`, or `Sec-Fetch-Mode` other than `navigate`) are refused with 403
before the token is checked. Cookie-authenticated requests that change
state must also send `X-Snag-CSRF: 1` (403 otherwise). At most 1024
sessions are kept; when full, the oldest is dropped. Sessions do not
survive a restart.

**Rate limiting.** Wrong tokens drain a token bucket (30 attempts, refilled
at 10 per second). There is one bucket for `Authorization: Bearer` and one
for `/auth?t=`. When the API is bound to a non-loopback address
(`--allow-remote-api`), wrong Bearer tokens from a loopback connection
source drain a third bucket of their own, so guessing from non-loopback
connection sources cannot lock out local clients. Only the connection's
address counts, never a header such as `X-Forwarded-For`, so requests that
a proxy, sidecar or tunnel in the same network namespace forwards over
loopback count as local and share the local bucket. While a bucket is empty, requests that
present a token on that channel get 429 with `Retry-After` and the token is
not checked.
Session cookies are not rate limited.

## Request rules and errors

These checks run on every request, in this order:

| Check | Failure |
|---|---|
| `Host` is `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` with the API's port (brackets only around IPv6). With `--allow-remote-api`, any IP literal on that port is also accepted; DNS names never are. | 421 |
| No `Service-Worker` header: snag serves no service worker, so a worker script fetch is refused (with `Clear-Site-Data: "cache", "storage"`, which also drops a worker registered earlier by another server on that port). | 404 |
| On `POST`, `PUT`, `PATCH`, `DELETE` and WebSocket upgrades: `Origin`, when present, equals `http://<Host>`. | 403 |
| Credentials (see above; cookie requests outside the dashboard pages also need the session key). | 401 (with `WWW-Authenticate: Bearer realm="snag"`), 429 |
| Cookie-authenticated mutations carry `X-Snag-CSRF: 1`. | 403 |

Other limits: request bodies at most 1 MiB (413); a YAML body whose keys
and values exceed 1 MiB once its aliases are expanded is refused with 400
`document too large (more than 1048576 bytes after alias expansion)`, and
one with more than 200,000 values with 400 `document too large (more than
200000 values after alias expansion)` before it is parsed
(`/v1/validate` answers `ok: false` with these errors); request headers at most
64 KiB, `ReadHeaderTimeout` 5s, `ReadTimeout` and `WriteTimeout` 30s (none
on the WebSocket; a HAR download has no read deadline and a 5-minute write
deadline, see [Captures](#captures)), `IdleTimeout` 120s.

Request bodies: JSON bodies need `Content-Type: application/json` (a body
sent without any Content-Type is treated as JSON). Where YAML is accepted,
`application/yaml`, `application/x-yaml`, `text/yaml` and `text/x-yaml`
select it. Any other type is 415. Note that `curl -d` sends
`application/x-www-form-urlencoded`, so pass `-H 'Content-Type: application/json'`.
Decoding is strict: unknown fields are errors.

Every response carries:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

and `Cache-Control: no-store` on `/v1`, `/auth` and `/metrics`. The
dashboard's `index.html` loads its scripts and stylesheets with Subresource
Integrity (`integrity="sha384-..."`, added when it is served), so a cache
entry planted under an asset's name by an earlier server on the port is not
used.

**Errors** are JSON:

```json
{"error": "message", "field": "path.of.the.field"}
```

| Status | When |
|---|---|
| 400 | Malformed body, unknown field or wrong type (`field` names it), YAML body over 1 MiB after alias expansion, bad query parameter. |
| 401 | Missing or wrong credentials. |
| 403 | Foreign `Origin`, missing `X-Snag-CSRF`, `/auth` subresource request. |
| 404 | Unknown proxy, rule or mock route name, a proxy without a mock block (`no mock block`), unknown `/v1` path, service worker script fetch. |
| 405 | Method not allowed on that path. |
| 409 | Name already in use, or a listener could not be bound (the reason is in `error`), or a proxy that terminates client TLS could not be built (no local CA, a CA that cannot be loaded, or a `cert_names` entry the CA does not permit: `apply failed: proxy api: client TLS needs a local CA; run "snag cert init" ...`), or a `tls.client_ca_file` could not be loaded (`apply failed: proxy web: tls.client_ca_file: ...`; while a running proxy's file is missing, or was replaced by one snag cannot load, every config write that keeps that proxy enabled fails this way, a rule write included; reset, panic, starting or stopping a scenario, mock reset and reload, and clearing a capture do not look at the file), or the config kept changing while mock fixtures were read (`config changed while reading mock files; retry`). |
| 413 | Body over 1 MiB (on mock endpoints the message adds `use body_file for large bodies`). |
| 415 | Unsupported Content-Type (for example YAML on PATCH). |
| 421 | `Host` not allowed. |
| 422 | The document decoded but failed validation. |
| 426 | `/v1/events` requested without a WebSocket upgrade. |
| 429 | Failed-authentication limit reached. |
| 503 | snag is shutting down, or reading mock fixtures did not finish (`reading mock files timed out`, `reading mock files: another read is still in progress`). |

A 422 lists every problem. `field` repeats the first one. For endpoints
that address one proxy or rule, paths are relative to that object; for
whole configs they are absolute (`rules[2].actions[0].abort.status`):

```json
{"error":"validation failed","field":"actions[0].abort.status","errors":[{"field":"actions[0].abort.status","error":"must be 100..599"}]}
```

### Reaching the API through a port mapping

The `Host` check compares the port too, so an API reached through a port
mapping (a container port published on another host port, an SSH tunnel)
answers 421: the client names the mapped port. The check is the API's
defence against DNS rebinding, and browsers cannot change `Host`, so the
server does not relax it. Instead, a client that is not a browser sends the
API's own address as `Host` while it connects to the mapped port:

- CLI: `--api-host 127.0.0.1:8475`, or `SNAG_API_HOST=127.0.0.1:8475`
  (the flag wins).
- Go client: `client.WithHostHeader("127.0.0.1:8475")`; `client.FromEnv`
  reads `SNAG_API_HOST`.
- curl: `-H "Host: 127.0.0.1:8475"`.

The value must be `127.0.0.1:PORT`, `localhost:PORT` or `[::1]:PORT`, where
PORT is the port the API listens on (8475 by default), not the mapped one.
It changes only the header: the CLI still connects only to loopback
addresses, and so does the Go client unless `WithAllowRemote` is set. The
dashboard cannot be used through a remapped port.

`modules/snagtc` (see
[Testcontainers (Go)](../README.md#testcontainers-go)) reaches the API of
its container this way: its client connects to the mapped port and sends
`Host: 127.0.0.1:8475`.

## Endpoints

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/state` | | `{version, seed, panic, panic_expires_at, now, proxies: [ProxyView], rules: [Rule], files_root}`; `now` is the server's clock (RFC 3339), `panic_expires_at` is set while timed panic mode is on; `files_root` is the directory `body_file` fixtures are read from (`""` when there is none, see [CONFIG.md](CONFIG.md#files-root)); `captures` is `[CaptureView]` in config order (see [Captures](#captures)); `scenarios` and `scenario_rules` are described under [Scenarios](#scenarios); `otel` is `{state}` of the trace exporter, present only with an `otel` block (see [Trace export](#otel)) |
| GET | `/v1/proxies` | | `[ProxyView]` |
| POST | `/v1/proxies` | ProxySpec (JSON or YAML) | 201 ProxyView; 409 if the name exists or the listener cannot be bound |
| GET | `/v1/proxies/{name}` | | ProxyView |
| PUT | `/v1/proxies/{name}` | ProxySpec (JSON or YAML; `name` empty or equal) | ProxyView; a body without a `mock` member keeps the proxy's mock block (see [Mock routes](#mock-routes)) |
| DELETE | `/v1/proxies/{name}` | | 204; 422 if rules, captures or `retry_after.proxies` still reference it, one entry per reference (`captures[0].proxy: unknown proxy "web"`); a capture of every proxy (`"*"`) does not count |
| GET | `/v1/rules` | | `[Rule]` in evaluation order |
| POST | `/v1/rules` | Rule (JSON or YAML) | 201 Rule (appended); 409 if the name exists |
| GET | `/v1/rules/{name}` | | Rule |
| PUT | `/v1/rules/{name}` | Rule (JSON or YAML; `name` empty or equal) | Rule, position kept; the deadline is kept unless the body has `ttl` or `expires_at` (see [Rule expiry](#rule-expiry)) |
| PATCH | `/v1/rules/{name}` | RFC 7396 merge patch (JSON only) | Rule |
| DELETE | `/v1/rules/{name}` | | 204 |
| POST | `/v1/rules/{name}/enable` | | Rule |
| POST | `/v1/rules/{name}/disable` | | Rule |
| POST | `/v1/panic` | `{"on": true}`, optionally `"ttl": "30s"` | `{panic, version, expires_at}`; `expires_at` only for timed panic mode |
| POST | `/v1/reset` | | `{version}`: every rule disabled, counters and statistics reset, proxies kept |
| GET | `/v1/config` | | Config as JSON, or YAML when `Accept` prefers `application/yaml` |
| PUT | `/v1/config` | Config (YAML or JSON) | `{version, expired}`: the whole config replaced in one step; `expired` lists rules dropped because their deadline had passed |
| POST | `/v1/validate` | config, rule, proxy, scenario, mock block, mock route or capture (JSON or YAML); query `kind`, `proxy` | 200: `{ok, kind, errors: [{field, error}]}`; 400 for an unknown `kind`, 404 for an unknown `proxy` |
| GET | `/v1/presets` | | `{network: [...], http: [...], pg: [...], redis: [...], mysql: [...]}`; a Redis preset is `{name, code, message, phase, category, command, description}`, where `category` and `command` are the suggested `match.redis_category` and `match.redis_command` (absent when the preset suggests none); a MySQL preset is `{name, errno, sqlstate, phase, rollback, close, message, description}`, where `sqlstate` is absent on startup presets and `rollback` and `close` are absent when false |
| GET | `/v1/stats` | | statistics snapshot (see below) |
| GET | `/v1/log` | | `{events: [Event]}`, query `limit`, `proxy`, `rule`, `kind`, `scenario`, `trace_id`, `since_seq` |
| GET | `/v1/events` | | WebSocket, query `proxy`, `rule`, `kind`, `scenario`, `trace_id` |
| GET | `/v1/otel` | | `{config, status}`: the `otel` block (`null` without one) and the exporter's status (see [Trace export](#otel)) |
| POST | `/v1/otel/test` | | `{ok, status_code, error, trace_id, duration_ms, rejected}`: one test span sent; 409 without an `otel` block, 429 while another test runs |
| GET | `/v1/ca` | | the local CA's root certificate and public facts, never a key: see [Local CA](#local-ca) |
| | `/v1/proxies/{name}/mock`... | | see [Mock routes](#mock-routes) |
| | `/v1/captures`... | | see [Captures](#captures) |
| | `/v1/scenarios`... | | see [Scenarios](#scenarios) |
| GET | `/metrics` | | Prometheus text format 0.0.4 |
| GET | `/auth?t=<token>` | | 303 to `/#session_key=<key>` with the session cookie |
| GET | `/`, `/assets/*` | | dashboard (not with `--no-ui` or under `snag run`); unknown non-API paths serve the dashboard's `index.html` |

`ProxyView` is a ProxySpec without its `mock` block, plus its runtime
status. For a proxy with a mock block, `status.mock` summarizes it:
`routes`, `enabled_routes`, `block_unmatched` (the effective value: `true`
also when the proxy has no upstream) and `upstream_less`.

For a running proxy with `tls.client: terminate`,
`pg.client_tls: terminate` or `mysql.client_tls: terminate`, `status.tls` describes
the certificate it presents: `mode` (`terminate`), `cert_names`,
`leaf_not_after` and `leaf_sha256` (the current certificate, renewed
every 3 days), `ca_sha256` (the root of the local CA that issued it),
`client_auth` and, when the certificate can no longer be renewed (the CA
was removed, cannot be loaded or no longer permits the names), `problem`.
It is absent on other proxies and on a disabled one. For example:

```json
{"name":"web","protocol":"http","listen":"127.0.0.1:18000","upstream":"127.0.0.1:8000","enabled":true,
 "status":{"listening":true,"addr":"127.0.0.1:18000","active_conns":0,"error":""}}
{"name":"secure","protocol":"http","listen":"127.0.0.1:18443","upstream":"127.0.0.1:8000","enabled":true,
 "tls":{"client":"terminate","cert_names":["localhost","127.0.0.1"],"client_auth":"none"},
 "status":{"listening":true,"addr":"127.0.0.1:18443","active_conns":0,"error":"",
           "tls":{"mode":"terminate","cert_names":["localhost","127.0.0.1"],"leaf_not_after":"2026-12-22T03:32:54Z",
                  "leaf_sha256":"5f1c...","ca_sha256":"0a11...","client_auth":"none"}}}
{"name":"api","protocol":"http","listen":"127.0.0.1:18130","upstream":"","enabled":true,
 "status":{"listening":true,"addr":"127.0.0.1:18130","active_conns":0,"error":"",
           "mock":{"routes":1,"enabled_routes":0,"block_unmatched":true,"upstream_less":true}}}
```

<a id="local-ca"></a>
**Local CA.** `GET /v1/ca` (and `HEAD`) describes the CA that terminating
proxies get their certificates from, with the usual authentication and
headers. It always answers 200; any other method is 405 with
`Allow: GET, HEAD`. It returns the root certificate and public facts
only, never key material, and no endpoint creates, replaces, imports or
deletes a CA. Fields:

| Field | Meaning |
|---|---|
| `source` | `file` (created by `snag cert init`), `ephemeral` (in memory, from `--ephemeral-ca`) or `none` |
| `path` | the root certificate file (`file` only) |
| `root_pem` | the root certificate, PEM: the certificate clients trust |
| `sha256` | the root's SHA-256 fingerprint, lower-case hex |
| `subject` | the root's subject |
| `not_before`, `not_after` | the root's validity (RFC 3339) |
| `permitted` | the names and ranges the CA can sign: `localhost`, `127.0.0.0/8`, `::1/128` and any extra permits |
| `issuer_sha256` | the fingerprint of the issuing intermediate certificate |
| `error` | why a `file` CA does not load, or why there is none (for example no state directory) |

Fields that do not apply are absent. A `file` CA is read from its public
certificates on each request; its key is not read for this endpoint, so
a key file with bad contents shows only once a proxy needs it, while a
key file with a loose mode or the wrong owner is reported in `error`. For
example:

```json
{"source":"none"}
{"source":"ephemeral","root_pem":"-----BEGIN CERTIFICATE-----\n...","sha256":"0a11...",
 "subject":"CN=snag local CA 1a2b3c4d,O=snag local development CA",
 "not_before":"2026-12-15T09:00:00Z","not_after":"2027-12-15T10:00:00Z",
 "permitted":["localhost","127.0.0.0/8","::1/128"],"issuer_sha256":"77e0..."}
```

The root crosses the API in plain HTTP. On the default loopback address
only local users can see or change it. With `--allow-remote-api` the
token itself crosses plain HTTP, so an attacker on the path can already
reconfigure snag, and checking the fingerprint (`snag cert export
--from-api --expect-sha256`, `CertPoolExpect` in the Go client) does not
make that mode safe; it guards against reading the wrong instance.

Every successful change records one `config` event and increases the
rule-set `version` (`/v1/panic` does not, unless it ends running
scenarios or recompiles after a failed scenario rollback: see
[Scenarios](#scenarios); a scenario run records one `config` event per run
it changes). `POST /v1/proxies/{name}/mock/reset` and
`POST /v1/captures/{name}/clear` are the other exceptions: they change no
config and leave the version as it is. Changes are
atomic: a change that fails validation or cannot bind a listener leaves
everything as it was.

**PATCH** follows RFC 7396. Objects merge, `null` deletes a member, and
arrays, such as `actions`, are replaced whole, so send the complete
`actions` list. Because members merge, switching the trigger kind needs the
old kind set to `null`: `{"trigger":{"every_nth":null,"percent":5}}`.
Otherwise the result has two kinds and fails validation. The name cannot
change. Content-Type `application/merge-patch+json` or `application/json`.
YAML gets 415. (`snag rule set` builds these patches for you, including
index-addressed list edits.)

<a id="rule-expiry"></a>**Rule expiry.** A rule may carry `ttl` (a duration, `10ms`..`168h`) or
`expires_at` (RFC 3339). The server turns a `ttl` into `expires_at` = now +
`ttl` and deletes the rule when that time comes (see
[CONFIG.md](CONFIG.md#expiry)). Responses never contain `ttl`. What a write
does with the deadline:

| Request | Body | Deadline afterwards |
|---|---|---|
| POST, PUT, PATCH | `ttl` set (not null) | now + `ttl`; any `expires_at` in the body is ignored |
| POST, PUT, PATCH | `expires_at` set, no `ttl` | that time; 422 if it is not in the future or more than 168h ahead, unless it is the rule's current deadline |
| POST | neither | none |
| PUT | neither key | unchanged: a client that does not know about deadlines cannot make an expiring rule permanent |
| PUT, PATCH | `"expires_at": null` | none |
| PATCH | neither key | unchanged (merge patch) |
| enable, disable | | unchanged |

A refused deadline answers 422 with
`{"error":"is in the past","field":"expires_at","errors":[{"field":"expires_at","error":"is in the past"}]}`
(or `more than 168h ahead`). A PUT, PATCH, enable or disable of a rule
whose deadline has passed but which the server has not deleted yet deletes
it and answers 404 `rule expired`; after it is deleted, writes get 404
`rule not found`. Every rule in a response is read back from the committed
config.

**POST /v1/panic** with `"ttl"` (a duration, `10ms`..`24h`, only with
`"on": true`) turns panic mode off again
after that long. Every rule then applies again, so use it to pause faults,
not to stop them. `{"on": true}` without `ttl`, and `{"on": false}`, clear
the end time. A `ttl` with `"on": false` or one that is not a duration
string answers 400 with `field: "ttl"`; one outside `10ms`..`24h` answers
422 (`ttl: must be 10ms..24h`).

**PUT /v1/config** replaces everything in one step. Proxies whose spec did
not change keep running with their connections, except a proxy whose
`tls.client_ca_file` changed on disk since it was built: that proxy is
rebuilt, and its connections get 2 seconds to finish. A seed of `0` keeps the
current seed. `api.listen` and `log.file` are stored but take effect only
after a restart. A config is applied as of now: `ttl`s start from the
request and rules whose `expires_at` has passed are dropped and listed in
`expired` (a GET → PUT round trip keeps every other deadline).

**POST /v1/validate** takes the kind of document in the `kind` query
parameter: `config`, `rule`, `proxy`, `scenario`, `mock` (a whole mock
block), `mock_route` (one route) or `capture`; another value answers 400
`unknown kind`. Without `kind` it decides by shape: an object with a
top-level `actions` key is a rule, one with `phases` a scenario, one with
`responses` a mock route, one with `protocol`, `upstream` or `listen` a
proxy, anything else a whole config; a mock block needs `kind=mock` and a
capture `kind=capture`. A
document that is not an object (`null` included) is not ok
(`document must be a JSON or YAML object`). A rule or proxy is
validated inside a copy of the current config (replacing the one with the
same name, else appended), so references to proxies resolve; a proxy
document without `mock` keeps the block of the proxy it replaces, as PUT
does. A mock block or route is checked as the block of a new
upstream-less `http` proxy, or, with `proxy=NAME`, in place of that
proxy's block or of its route with the same name, so the config-wide
limits count as they would for the write (`proxy` with another kind
answers 400, an unknown proxy 404). Because a same-named route is
replaced, validate says ok for a route that `POST .../mock/routes` would
refuse with 409. Validation never reads `body_file` fixtures, nor the
local CA, nor `tls.client_ca_file`: a proxy with `tls.client: terminate`
(or `pg.client_tls: terminate`, or `mysql.client_tls: terminate`) that validates can still fail the write
with 409 `apply failed` when there is no usable CA, the CA does not
permit one of its `cert_names`, or its `client_ca_file` cannot be
loaded. Deadlines are
checked as the matching write would check them: a rule's `expires_at`
(without `ttl`) must lie ahead and at most 168h ahead, as for POST; in a
config, an `expires_at` that differs from the running rule's must be at
most 168h ahead, as for PUT `/v1/config`, while a past one is not an error
(that rule would be dropped). A capture is validated inside a copy of the
current config like a rule; a capture or a config must also leave room in
the 256 MiB total for the recorder of `snag run --har`, when there is one
(error on `captures`). Nothing is applied. Decoding errors are listed up to 1 MiB of field paths and
messages; a last entry with an empty `field` counts the rest
(`N more errors not shown ...`).

**GET /v1/log** returns events from the 10,000-entry ring buffer, oldest
first. `limit` defaults to 200 (at most 10,000). `since_seq=N` returns only
events with `seq > N`. `proxy`, `rule` and `kind` filter (each at most 128
bytes). `trace_id` keeps the events of one trace: exactly 32 lowercase hex
characters, not all zero, else 400 with field `trace_id` (`must be 32
lowercase hex characters`); an empty value matches every event. Without `since_seq` the newest `limit` matching events are
returned, with it the oldest `limit` after `N`.

The encoded answer is at most 32 MiB. JSON escaping makes some captured
bodies up to six times longer (`<` becomes `\u003c`), so with large bodies
(a raised `log.max_body_bytes`) the answer can exceed that. Then the oldest
events of the answer carry `body: {"truncated": true}` instead of their
bodies (the ring keeps them, and the WebSocket stream sends each body as it
arrives), and if the events do not fit even without bodies, the oldest are
left out; with `since_seq`, the newest are left out instead, so the next
page (`since_seq` = the last `seq` received) continues without a gap.

## Mock routes

The mock block of an `http` proxy (see [CONFIG.md](CONFIG.md#mock)) has
its own endpoints. Bodies are JSON or YAML by Content-Type, as for proxies
and rules (PATCH: JSON merge patch only). A document that is not an
object, `null` included, is refused with 400. Every change below except
`reset` is one atomic commit with one `config` event and a new `version`,
and never restarts the proxy's listener unless its `tls.client_ca_file`
changed on disk (see [CONFIG.md](CONFIG.md#proxies); reset and reload
never look at the file). Errors of a change name fields
relative to the block or the route (`routes[0].responses[1].status`,
`responses[0].body_file`).

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/proxies/{name}/mock` | | MockView; 404 `no mock block` |
| PUT | `/v1/proxies/{name}/mock` | MockSpec | MockView: the block created or replaced in one step; 422 `only http proxies support mock` on another protocol |
| DELETE | `/v1/proxies/{name}/mock` | | 204; 422 with field `upstream` (`required`) on a proxy without an upstream, which must keep its block |
| GET | `/v1/proxies/{name}/mock/routes` | | `[MockRoute]` in match order |
| POST | `/v1/proxies/{name}/mock/routes` | MockRoute | 201 MockRoute, appended, or inserted before the route named by `?before=ROUTE` (422 `before: route not found`); 409 `route already exists`; a proxy without a block gets one |
| GET | `/v1/proxies/{name}/mock/routes/{route}` | | MockRoute; 404 `route not found` |
| PUT | `/v1/proxies/{name}/mock/routes/{route}` | MockRoute (`name` empty or equal) | MockRoute, position kept |
| PATCH | `/v1/proxies/{name}/mock/routes/{route}` | RFC 7396 merge patch (JSON only) | MockRoute; `responses` is replaced whole, `headers` maps merge; the name cannot change |
| DELETE | `/v1/proxies/{name}/mock/routes/{route}` | | 204 |
| POST | `/v1/proxies/{name}/mock/routes/{route}/enable`, `/disable` | | MockRoute |
| POST | `/v1/proxies/{name}/mock/reset` | | `{version}`: every route's sequence starts over; the version does not change; one `config` event `mock reset NAME` |
| POST | `/v1/proxies/{name}/mock/reload` | | `{version}`: the block's `body_file` fixtures are read again (a commit; event `mock reload vN: NAME, K files`) |

`MockView` is the block plus its runtime status:

```json
{"routes":[{"name":"get-user","enabled":true,"match":{"method":"GET","path":"/users/*"},
            "responses":[{"status":503,"times":2},{"content_type":"application/json","body":"{\"id\":1}"}]}],
 "status":{"block_unmatched_effective":true,"upstream_less":true,
           "routes":[{"name":"get-user","hits":1,"next_response":1}],"mocked":1,"mock_misses":1}}
```

`hits` counts the requests a route answered since its sequence started,
and `next_response` is the 1-based response its next hit gets. `mocked`
and `mock_misses` are the proxy's statistics (below): a mock reset does
not clear them, `POST /v1/reset` does. `GET` and `PUT` of the block use
`MockView`; send only the block back (the `status` member is not part of
a MockSpec and is refused as an unknown field).

**PUT /v1/proxies/{name} keeps the block.** Proxy views never contain
`mock`, so a client that reads a proxy and writes it back must not lose
its routes: a PUT body without a `mock` member keeps the committed block,
`"mock": null` deletes it (422 on a proxy without an upstream) and
`"mock": {}` empties it. `PUT /v1/config` still replaces everything,
blocks included. Changing a mocked proxy to another protocol without
`"mock": null` answers 422 `mock: only http proxies support mock`.

Fixtures are read when a route that names them is added or its
`responses` change. Re-sending an identical block reads nothing, so after
editing a fixture on disk, call `reload` (or `snag mock reload`). `reset`
restarts sequences only; it neither re-reads fixtures nor clears
statistics.

`GET /v1/config` includes every mock block. A Go client built before
mock support decodes that config strictly and fails with
`unknown field "mock"` once a proxy has a block; its `State`, `Proxies`,
`Proxy` and `PutProxy` keep working, because views omit the block and PUT
keeps it.

Add a route, then read the block:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"get-user","match":{"method":"GET","path":"/users/*"},"responses":[{"status":503,"times":2},{"content_type":"application/json","body":"{\"id\":1}"}]}' \
  $API/v1/proxies/api/mock/routes
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/proxies/api/mock
```

Check a route against the block it would join, without applying it:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"hello","responses":[{"status":700}]}' "$API/v1/validate?kind=mock_route&proxy=api"
```

```json
{"ok":false,"kind":"mock_route","errors":[{"field":"responses[0].status","error":"must be 200..599 (0 = default)"}]}
```

## Captures

The captures of the config (see [CONFIG.md](CONFIG.md#captures), which
also describes the HAR document) have their own endpoints. Bodies are
JSON or YAML by Content-Type, as for proxies and rules (PATCH: JSON merge
patch only). A document that is not an object, `null` included, is
refused with 400. Every change below except `clear` is one atomic commit
with one `config` event and a new `version`. Errors of a change name
fields relative to the capture (`max_bytes`, `redact.headers[0]`), except
the 256 MiB total of all captures, which is reported on `captures`. Only
the config's captures are reachable: the recorder `snag run --har`
installs is not one of them, and its name `_run` is not a valid capture
name, so every `/v1/captures/_run` path answers 404.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/captures` | | `[CaptureView]` in config order |
| POST | `/v1/captures` | CaptureSpec | 201 CaptureView; 409 `capture already exists` |
| GET | `/v1/captures/{name}` | | CaptureView; 404 `capture not found` |
| PUT | `/v1/captures/{name}` | CaptureSpec (`name` empty or equal) | CaptureView, position kept |
| PATCH | `/v1/captures/{name}` | RFC 7396 merge patch (JSON only) | CaptureView; `redact.headers` and `redact.params` are replaced whole; the name cannot change |
| DELETE | `/v1/captures/{name}` | | 204; the entries are dropped |
| POST | `/v1/captures/{name}/enable`, `/disable` | | CaptureView; disabling stops recording and keeps the entries |
| POST | `/v1/captures/{name}/clear` | query `through` | CaptureView after the clear (below); the version does not change |
| GET | `/v1/captures/{name}/har` | | the entries as one HAR 1.2 document, streamed (below) |
| HEAD | `/v1/captures/{name}/har` | | the headers of a download, without `X-Snag-Capture-Seq` and without waiting for another download |

Tightening a capture (a name added to `redact.headers` or
`redact.params`, `bodies` turned off, or `max_body_bytes` lowered while
`bodies` is on) empties it, so that no entry holds what the new settings
hide; loosening it, and changing `max_entries` or `max_bytes`, keep the
entries (the oldest are evicted if they no longer fit).

`CaptureView` is the capture plus its runtime status:

```json
{"name":"api-har","proxy":"api","enabled":true,"max_entries":1000,"max_bytes":16777216,"max_body_bytes":65536,
 "status":{"active":true,"entries":2,"bytes":2768,"evicted":0,
           "dropped":{"too_large":0,"budget_bodies":0,"policy_changed":0},
           "epoch":1,"first_seq":1,"last_seq":2,"started_at":"2026-12-13T10:00:00.5Z"}}
```

- `active`: the capture is recording (`enabled`).
- `entries` and `bytes`: what the store holds; `bytes` is snag's estimate.
- `evicted`: entries removed to stay within `max_entries` and `max_bytes`.
- `dropped`: `too_large` entries did not fit the store even without
  bodies, and `policy_changed` entries were recorded under a redaction
  that was tightened before they finished; both were lost.
  `budget_bodies` entries were kept, without bodies, because the bodies
  being recorded in the whole process had reached 64 MiB.
- `epoch` grows each time a tightening empties the store.
- `first_seq` is the sequence number of the oldest entry held (0 when
  empty), `last_seq` the last one handed out. Sequence numbers start at 1
  and are never reused, not even by a capture removed and added again.
- `started_at` and `stopped_at`: when recording last started and stopped;
  absent until then.

Send only the capture back: `status` is not part of a CaptureSpec and is
refused as an unknown field (400).

**Clear.** `POST /v1/captures/{name}/clear` removes every entry;
`?through=SEQ` removes only those with a sequence number up to `SEQ`, a
decimal of at least 1 given once (anything else, `through=0` included,
is a 400 on field `through`). `through` is the only query parameter: a
query that does not parse, or that names anything else, is a 400 too,
never a clear of everything. It records one `config` event,
`capture NAME cleared through SEQ (N entries)` or
`capture NAME cleared (N entries)`. `POST /v1/reset` leaves captures and
their entries alone.

**Download.** `GET /v1/captures/{name}/har` answers `200` with
`Content-Type: application/json`,
`Content-Disposition: attachment; filename="NAME.har"`,
`Cache-Control: no-store` and `X-Snag-Capture-Seq`: the last sequence
number the capture had handed out when the snapshot was taken. Pass it to
`clear?through=` to remove exactly what was downloaded: entries recorded
since are kept. It can be above the last entry's after clears and
evictions; it is 0 only for a capture that never recorded anything, and
then there is nothing to clear (a clear without `through` would remove
entries recorded since). A download changes nothing.

- Only one download runs at a time. Another waits up to 10 s, then
  answers 503 with `Retry-After: 5`.
- A download has no read deadline and a write deadline of 5 minutes
  instead of `WriteTimeout`.
- The document is written as the snapshot is encoded, not buffered.
  Once the `200` headers are sent, a download whose capture is removed or
  tightened meanwhile, or that is still running when the server shuts
  down, is cut off: the connection closes before the end of the document.
  `snag` treats any document that does not end with `]}}` and a newline
  as failed, and so should every client. No entry ends that way (each
  ends with its `_snag.seq`), so this also catches a document cut
  between entries over a connection that ends cleanly, such as HTTP/1.0.
  Never clear after a failed download.
- Like every `/v1` request, a dashboard (cookie) download needs the
  session key: send it in the `X-Snag-Session-Key` header. The key in the
  URL (`session_key=`) counts only on a request with an `Upgrade` header
  (the event stream), which a download is not.

Download, then clear what was downloaded once the file is complete
(curl fails on a cut-off transfer, `-f` on an error status):

```sh
curl -sSf -D har.headers -o api.har -H "Authorization: Bearer $TOKEN" $API/v1/captures/api-har/har &&
  [ "$(tail -c 4 api.har)" = ']}}' ] &&
  seq=$(tr -d '\r' < har.headers | awk 'tolower($1) == "x-snag-capture-seq:" {print $2}') &&
  [ "$seq" -gt 0 ] &&
  curl -sSf -X POST -H "Authorization: Bearer $TOKEN" "$API/v1/captures/api-har/clear?through=$seq"
```

From Go, `client.DownloadHAR` returns the seq only for a whole document;
call `ClearCapture(ctx, name, seq)` after the file is stored, and only
when the seq is above 0.

`GET /v1/config` includes every capture. A Go client built before capture
support decodes that config strictly and fails with
`unknown field "captures"` once the config has a capture; its `State` and
`Stats` keep working, because they ignore members they do not know.

<a id="otel"></a>
## Trace export

With an [`otel`](CONFIG.md#otel) block, snag exports a span per sampled
HTTP request, gRPC call, Postgres statement and MySQL statement over
OTLP/HTTP. The block is part of the config: `GET /v1/config` shows it
(every field, defaults filled in), and `PUT /v1/config` with or without it
turns export on or off. `POST /v1/validate` also applies the checks that
need the running process: a non-loopback endpoint not allowed by
`--allow-remote-otel`, as `PUT /v1/config` would refuse it (422,
`otel.endpoint`). Changing the block records the change's one `config`
event, as any config change does.

A Go client built before trace export support decodes `GET /v1/config`
strictly and fails with `unknown field "otel"` once the config has an
`otel` block; its `State` and `Stats` keep working, because they ignore
members they do not know.

**Exporter health is reported in stats, metrics and logs, never as
events.** A failing or refused export publishes no `error` or `config`
event, so `snag log`, `expect` checks and the `snag run` report never see
it. It shows in `GET /v1/otel`, `stats.otel` (`GET /v1/stats` and
WebSocket `stats` frames), `state.otel`, the `snag_otel_*` metrics and
snag's own log on stderr: one warning when export starts failing or is
refused, at most one a minute while it lasts, and one line when it
recovers.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/otel` | | `{config, status}` |
| POST | `/v1/otel/test` | | `{ok, status_code, error, trace_id, duration_ms, rejected}`; 409 (field `otel`) without a block, 429 while another test runs |

**GET /v1/otel** answers the block (`null` without one) and the
exporter's status:

```json
{"config":{"endpoint":"http://127.0.0.1:4318","sampler":"parent_based","propagate":true,
           "sql_commenter":true,"service_name":"snag","batch_timeout":"1s","max_queue_spans":2048},
 "status":{"state":"ok","endpoint":"http://127.0.0.1:4318/v1/traces","queue_spans":0,
           "queue_capacity":2048,"queued":120,"exported":120,"rejected":0,
           "dropped":{"export_failed":0,"queue_full":0,"refused":0,"shutdown":0,"too_large":0},
           "exports":4,"export_errors":0,"retries":0,
           "last_export":"2026-12-14T10:42:07.311Z"}}
```

| Status field | Meaning |
|---|---|
| `state` | `off` (no block), `idle` (nothing sent since the block or its endpoint was set), `ok` (the last batch was accepted), `failing` (it failed), `refused` (the destination checks stopped it). |
| `endpoint` | The URL batches are posted to (`/v1/traces` added to an empty path). |
| `queue_spans`, `queue_capacity` | Spans waiting, the batch being sent included, and `max_queue_spans`. |
| `queued`, `exported`, `rejected` | Spans accepted into the queue, spans the collector took, and spans it rejected in a partial success. |
| `dropped` | Spans lost, by reason, every key always present: `queue_full`, `export_failed` (the batch failed), `too_large` (a batch over 4 MiB encoded), `refused` (the destination checks stopped the batch), `shutdown` (still queued when the final flush ran out of time). |
| `exports`, `export_errors`, `retries` | Batches accepted, batches that failed, and repeated attempts within a batch's 10 s budget. |
| `last_export` | When a batch was last accepted (absent before the first). |
| `last_error` | The class of the last failure, never the collector's text: `connection refused`, `connection failed`, `http <code>`, `timeout`, `redirect`, `peer refused`, `own listener`, `address class`. |

The counters describe the exporter, not traffic: `POST /v1/reset` leaves
them alone, and they keep counting across changes of the block. They are
zero until a block has been set; after the block is removed, `GET
/v1/otel` shows state `off` with the counters, `last_export` and
`last_error` as they were.

**POST /v1/otel/test** sends one synthetic span (a new trace named
`snag.test` with the attribute `snag.test=true`) to the committed
endpoint, once and synchronously, through the same destination checks
and transport as export, bypassing the queue. The request carries no
destination: a body is read and ignored. It is a mutation for the
[authentication](#authentication) rules (token, CSRF, `Origin` and
`Host` checks as for any POST), records no event and changes no counter.
One test runs at a time (429 for the others), and it takes at most the
10 s export budget.

```json
{"ok":true,"status_code":200,"trace_id":"1f0e6a8c62d4f0b9a3c5e7d9b1a2c3d4","duration_ms":1.3}
{"ok":false,"error":"connection refused","trace_id":"0c0f1e78f7ccf1f57b0bd2afd2fb29a1","duration_ms":0.4}
```

`ok` is true when the collector answered 2xx and did not reject the span.
`status_code` is the collector's HTTP status (absent without an answer),
`error` the failure class as in `last_error` (absent when the answer was
2xx), and `rejected` is 1 when the collector accepted the request but
rejected the span in a partial success.

## Examples

All examples assume `TOKEN` and `API` as set above and a proxy named `web`.

Add a rule (JSON):

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"slow-4th","proxy":"web","trigger":{"every_nth":4},"actions":[{"delay":{"ms":3000}}]}' \
  $API/v1/rules
```

```json
{"name":"slow-4th","proxy":"web","enabled":true,"trigger":{"every_nth":4},"scope":"rule","actions":[{"delay":{"ms":3000}}]}
```

Add a rule (YAML file):

```sh
cat > rule.yaml <<'EOF'
name: corrupt-5pct
proxy: web
trigger: { percent: 5 }
actions:
  - corrupt_body: { percent_bytes: 1 }
EOF
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/yaml" \
  --data-binary @rule.yaml $API/v1/rules
```

Change the delay (send the whole `actions` list):

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/merge-patch+json" \
  -d '{"actions":[{"delay":{"ms":1500}}]}' $API/v1/rules/slow-4th
```

Switch the trigger from `every_nth` to `percent`:

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/merge-patch+json" \
  -d '{"trigger":{"every_nth":null,"percent":25}}' $API/v1/rules/slow-4th
```

```json
{"name":"slow-4th","proxy":"web","enabled":true,"trigger":{"percent":25},"scope":"rule","actions":[{"delay":{"ms":1500}}]}
```

Add a rule that deletes itself after ten minutes, then give it a new
deadline, then make it permanent again:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"flaky","proxy":"web","ttl":"10m","actions":[{"abort":{"status":503}}]}' $API/v1/rules
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/merge-patch+json" \
  -d '{"ttl":"1h"}' $API/v1/rules/flaky
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/merge-patch+json" \
  -d '{"expires_at":null}' $API/v1/rules/flaky
```

```json
{"name":"flaky","proxy":"web","enabled":true,"scope":"rule","actions":[{"abort":{"status":503}}],"expires_at":"2026-12-09T17:40:00.000Z"}
{"name":"flaky","proxy":"web","enabled":true,"scope":"rule","actions":[{"abort":{"status":503}}],"expires_at":"2026-12-09T18:30:00.000Z"}
{"name":"flaky","proxy":"web","enabled":true,"scope":"rule","actions":[{"abort":{"status":503}}]}
```

Pause every fault for 30 seconds (they return by themselves):

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"on":true,"ttl":"30s"}' $API/v1/panic
```

```json
{"panic":true,"version":5,"expires_at":"2026-12-09T17:30:30.000Z"}
```

Disable a rule, panic on and off, reset:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/rules/slow-4th/disable
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"on":true}' $API/v1/panic
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"on":false}' $API/v1/panic
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/reset
```

Output, run after the examples above (`version` counts configuration
changes, so the numbers depend on what came before; panic does not change
it here, as no scenario runs):

```json
{"name":"slow-4th","proxy":"web","enabled":false,"trigger":{"percent":25},"scope":"rule","actions":[{"delay":{"ms":1500}}]}
{"panic":true,"version":6}
{"panic":false,"version":6}
{"version":7}
```

Export and replace the config:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Accept: application/yaml" $API/v1/config > snag-live.yaml
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/yaml" \
  --data-binary @snag-live.yaml $API/v1/config
```

Validate without applying:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"bad","proxy":"web","actions":[{"abort":{"status":700}}]}' $API/v1/validate
```

```json
{"ok":false,"kind":"rule","errors":[{"field":"actions[0].abort.status","error":"must be 100..599"}]}
```

Errors:

```
$ curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"name":"bad","proxy":"web","actions":[{"abort":{"stauts":500}}]}' $API/v1/rules
{"error":"unknown field (known fields: status, body, content_type, headers, retry_after_s, code, message)","field":"actions[0].abort.stauts"}      # 400
$ curl -s $API/v1/state
{"error":"unauthorized: send Authorization: Bearer \u003ctoken\u003e or open the dashboard URL printed by snag up"}      # 401
$ curl -s -H "Authorization: Bearer $TOKEN" -H "Host: snag.example:8475" $API/v1/state
{"error":"unexpected Host header; use 127.0.0.1, localhost or [::1] with the API port"}      # 421
```

Recent faults:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/log?limit=20&kind=fault"
```

With a session cookie instead of the token (as the dashboard does):

```sh
curl -s -c cookies.txt -o /dev/null "$API/auth?t=$TOKEN"
curl -s -b cookies.txt -H "X-Snag-CSRF: 1" -H "Content-Type: application/json" \
  -d '{"on":false}' $API/v1/panic
```

## Events

`/v1/log`, the WebSocket stream, `snag log --json` and `log.file` use the
same event object:

| Field | Meaning |
|---|---|
| `seq` | Monotonic sequence number. |
| `time` | When the event was published (RFC 3339). |
| `kind` | `fault`, `pass`, `conn_open`, `conn_close`, `error` or `config`. |
| `proxy`, `protocol`, `conn_id` | Where it happened. `protocol` is `tcp`, `http`, `grpc`, `pg`, `redis` or `mysql`. |
| `req_id` | Set on HTTP request, gRPC call, Postgres statement, Redis command and MySQL statement events. Absent on connection-level events and on startup faults. |
| `rule`, `action` | The first rule and action that took effect (mirrors `applied[0]`). |
| `applied` | Every `{rule, action}` that took effect, in order, up to 64 entries. |
| `applied_omitted` | Number of further entries left out of `applied` (absent when none). Statistics still count them; `rule` filters only match the entries kept. |
| `detail` | Redacted detail text, at most 512 bytes. |
| `method`, `path` | HTTP method and path without query string; for gRPC `method` is `grpc` and `path` is `/pkg.Service/Method`; for Redis `method` is the command name as Redis names it (`get`, `config\|set`), `unknown` for a command snag's table does not know and for inline requests, and `path` is empty. |
| `status` | HTTP status or gRPC code sent to the client. |
| `sqlstate` | SQLSTATE of an injected Postgres error, or of the error a MySQL client got in place of a faulted statement (absent on MySQL startup faults, which carry none). |
| `dur_ms` | Duration as seen by snag (request end to end, connection lifetime; for Postgres statements only the injected delay; for Redis commands from the command's first byte to its reply, including injected delays, the wait behind earlier pipelined commands and time spent blocked; for MySQL statements from the statement's first byte until its response is handed to the client, including its injected delay). |
| `bytes` | Response body bytes (HTTP), response message bytes (gRPC), bytes relayed in both directions (`conn_close`). |
| `upstream_error` | `true` on the terminal event of an HTTP request or gRPC call whose upstream could not be reached, failed in the middle of the response or answered with a malformed response (absent otherwise). It can be set on `pass` and `fault` events alike. An `abort` action, a refused `host` override, a body over the mutation cap and a request body the client sent malformed or short do not set it. |
| `retry_after` | Retry-After checker result on the terminal event of an HTTP request on a proxy covered by the [`retry_after`](CONFIG.md#retry_after) block (absent otherwise): `armed_ms` (the wait this request's own response asked for, at least 1), `violation` with `early_ms` (the retry came this long before the deadline minus the tolerance), `honored` with `waited_ms` (time since the arming response), `armed_req_id` (the request whose response armed the deadline) and `refaulted` (snag answered the early retry again). A violation alone does not make the event a `fault`; a refault does, with `{"rule": "_retry_after", "action": "retry_after_refault"}`. Header values used in the route key never appear. |
| `sse` | What the [event-stream actions](CONFIG.md#event-stream-sse-actions) did, on the terminal event of an HTTP request for which one fired and the response was an event stream (absent otherwise): `events_in` and `events_out` (data events received and sent; sent counts duplicates and an injected error event, each once its first byte went out), `dropped`, `duplicated`, `stripped`, `delayed_ms` (total time events were held back), `error_injected` (`<provider>/<type or code>`), `cut` (why snag ended the stream: `events`, `time` or `error`), `end` (`clean` or `abort`) and `passthrough` (why the rest of the stream, or all of it, went through untouched: `encoded`, `oversize`, `budget`, `panic` or `rule_inactive`). Counts of zero and empty values are left out, except the two event counts. A cut stream emits no `error` event. |
| `redis` | On the terminal event of every Redis command (`{}` when nothing is set) and on a Redis startup fault: `keys` (number of keys examined, at most 64), `key` (the first examined key, only with [`log.redis_keys`](CONFIG.md#log); bytes outside printable ASCII and the backslash written as `\xNN`, at most 200 bytes), `error` (code of the injected error, such as `READONLY`), `reply` (what became of the server's reply when the client did not get it as sent: `miss`, `watch_abort`, `dropped`, or `lost` when the connection ended first) and `passthrough` (why the connection is relayed uninspected from this command on: `subscribe`, `monitor`, `client_reply`, `replication`, `inline`, or `framing` and `unsolicited` when the server's reply could not be matched to a command). No other argument and no reply content is ever recorded. A `redis_terminate` event has no `reply`. A `redis_watch_abort` on an EXEC without MULTI is not carried out: the event is a `pass`. |
| `mysql` | On the terminal event of every inspected MySQL statement and on a MySQL startup fault: `command` (`query` for a COM_QUERY, `execute` for an execute of a prepared statement, `startup`), `errno` (the error number the client got in place of a faulted statement: the injected one, or the server's own when the server answered snag's substitute with an error; absent when snag did not replace the statement, so a server error on an untouched statement leaves it out), `rollback` (`true` when snag decided to roll the transaction back before the error: `rollback: true`, a rollback preset, or a faulted COMMIT) and `skipped` (why a `mysql_error` was not applied: `long_data`, `bind_budget` or `unclassified`). The statement text is in `detail`, normalized, only with [`log.mysql_statements`](CONFIG.md#log); `detail` is `startup` on a startup fault. Nothing from the login and no parameter value is ever recorded. A startup that passes produces no event. |
| `mock`, `mock_miss` | On the terminal event of an HTTP request a [mock](CONFIG.md#mock) answered: `mock` names the route (the detail notes `mock <route> #<k>`, k the 1-based response), or `mock_miss` is `true` when no route matched and the block's `unmatched` response answered (detail `mock: no route matched`). Neither makes the event a `fault` or sets `upstream_error`, and a miss produces no `error` event. Absent otherwise. |
| `tls` | On the terminal event (`pass` or `fault`) and the `error` events of an HTTP request or gRPC call, on the terminal event of a Redis command, a Redis startup `fault` and a Redis connection's `error` events after the handshake, on the `pass` or `fault` event of a Postgres statement, a Postgres startup `fault` and a pg `error` event, and on the `pass` or `fault` event of a MySQL statement and a mysql `error` event after the handshake (never on a MySQL startup `fault`, which comes before TLS), over a client TLS session snag terminated (never on `conn_open`, `conn_close` or connection-level faults): `version` (`1.2` or `1.3`), `alpn` (the negotiated protocol, absent when the client offered none and always on Redis and MySQL), `sni` (the client's server name, every character other than ASCII letters, digits, `.`, `-` and `_` replaced by `?`, at most 253 bytes; absent when it sent none), `resumed` (`true` for a resumed session) and `client_cert` (the SHA-256, lowercase hex, of the client certificate when `tls.client_auth` is `optional` or `require` on an `http`, `grpc` or `pg` proxy and the client sent a certificate that was verified; absent otherwise). A failed handshake produces one `error` event without `req_id` whose `detail` is `client TLS handshake failed: <class>`, plus ` (sni=<name>)` when the client sent one; the classes are `timeout` (with ` (an L4 fault was active on this connection)` when a connection action acted on it), `not TLS`, `client rejected the certificate (does it trust the snag CA?)`, `no common application protocol (ALPN)`, `no common TLS version or cipher suite`, `local CA expired`, `local CA unavailable`, `client certificate required`, `client certificate not trusted`, `connection closed` and `other`. A connection that sends nothing and closes produces none. |
| `trace_id`, `span_id`, `parent_span_id` | With an [`otel`](CONFIG.md#otel) block, on the terminal event of a sampled HTTP request, gRPC call, Postgres or MySQL statement: the trace, snag's span and, when the request named a valid parent, the caller's span (32, 16 and 16 lowercase hex characters). The `error` event of the same request (upstream failure, 421) carries the same IDs. Absent otherwise: on unsampled requests, connection-level faults, startup faults, `conn_open`, `conn_close` and `config` events. `span_id`, and the `trace_id` of a trace snag starts, are random, so they differ between runs with the same seed; a continued trace keeps the caller's `trace_id` and `parent_span_id`. |
| `body` | `{encoding, before, after, truncated}` when `log.capture_bodies` is on and a body action changed the body. When retained bodies exceed snag's memory budget (only with a raised `log.max_body_bytes`), older events carry `{"truncated": true}` without `before` and `after`. |

A `config` event records every change of the configuration or panic mode.
When the server deletes rules whose deadline passed, the event's `detail`
is `expire vN: deleted a,b (ttl reached)` and `applied` holds one
`{"rule": NAME, "action": "expire"}` per deleted rule (`rule` and `action`
mirror the first). A change that also drops expired rules adds `; expired
a,b` to its detail and the same `applied` entries. Timed panic mode ending
records `panic off (ttl reached)`. These entries never count as rule fires.

Every HTTP request, gRPC call, inspected Postgres statement, inspected
Redis command and inspected MySQL statement produces exactly one terminal event: `fault` if at least
one action took effect, otherwise `pass`. Connection-level faults produce
`fault` events without `req_id`. Proxy errors (upstream unreachable, body
over the mutation cap, protocol violations) produce `error` events.

```json
{"seq":13,"time":"2026-12-09T00:02:30.735966069Z","kind":"fault","proxy":"raw","protocol":"tcp","conn_id":4,"rule":"raw-lat","action":"latency","detail":"latency up","applied":[{"rule":"raw-lat","action":"latency"}]}
{"seq":8,"time":"2026-12-10T17:43:19.082258604Z","kind":"fault","proxy":"cache","protocol":"redis","conn_id":3,"req_id":2,"rule":"cold-cache","action":"redis_miss","method":"get","dur_ms":0.294275,"applied":[{"rule":"cold-cache","action":"redis_miss"}],"redis":{"keys":1,"key":"session:42","reply":"miss"}}
{"seq":17,"time":"2026-12-10T17:43:45.529593313Z","kind":"pass","proxy":"cache","protocol":"redis","conn_id":6,"req_id":5,"method":"ping","dur_ms":0.247447,"redis":{}}
{"seq":11,"time":"2026-12-12T08:18:09.940728789Z","kind":"fault","proxy":"mydb","protocol":"mysql","conn_id":1,"rule":"tmc","action":"mysql_error","detail":"startup","applied":[{"rule":"tmc","action":"mysql_error"}],"mysql":{"command":"startup","errno":1040}}
{"seq":35,"time":"2026-12-12T08:18:17.067249112Z","kind":"fault","proxy":"mydb","protocol":"mysql","conn_id":8,"req_id":8,"rule":"dl","action":"mysql_error","detail":"UPDATE orders SET qty = ? WHERE id = ?","sqlstate":"40001","dur_ms":0.189006,"applied":[{"rule":"dl","action":"mysql_error"}],"mysql":{"command":"query","errno":1213,"rollback":true}}
```

## WebSocket stream

`GET /v1/events?proxy=&rule=&kind=&scenario=&trace_id=` upgrades to a WebSocket. It needs the
same authentication as the rest of the API and a matching `Origin` if one
is sent. The query parameters set the initial filter: each is optional,
appears at most once and is at most 128 bytes (`scenario` 64; `trace_id`
exactly 32 lowercase hex characters, not all zero), and an empty value matches
anything. Any other parameter, or an invalid value, is answered 400 before
the upgrade. Without an upgrade the answer is 426. The server subscribes
before completing the upgrade, so no matching event published after the
handshake is missed. At most 64 streams can be open at once.

Server-to-client text frames:

| Frame | When |
|---|---|
| `{"type":"event","event":{...}}` | Each event matching the filter. |
| `{"type":"stats","stats":{...}}` | Every second (the `/v1/stats` snapshot, `captures` and `otel` included). |
| `{"type":"state","version":N,"panic":B,"panic_expires_at":T}` | At connect, and when the rule-set version, panic mode or the end of timed panic mode changes. `panic_expires_at` only while timed panic mode is on. |
| `{"type":"dropped","n":N}` | The client was too slow and N events were lost. |
| `{"type":"scenarios","scenarios":[...]}` | See [Scenarios](#scenarios). |

The client may send `{"type":"filter","proxy":"...","rule":"...","kind":"...","scenario":"...","trace_id":"..."}`
at any time to replace the filter. A message that is not a valid filter
(an unknown field, a value too long, a `trace_id` that is not 32
lowercase hex characters or is all zero) closes the stream with status 1008. The server subscribes with the new
filter before it drops the old one, so around the switch events matching
either filter can arrive, each exactly once and in `seq` order. Clients
must still filter locally. Client messages are limited to 4 KiB. The
server pings every 20 seconds and closes with 1001 ("going away") on
shutdown.

Command-line equivalent: `snag log --follow --json`. From Node.js 22
(whose built-in `WebSocket` accepts a `headers` option):

```js
const ws = new WebSocket(`${process.env.API.replace("http", "ws")}/v1/events?kind=pass`, {
  headers: { Authorization: `Bearer ${process.env.TOKEN}` },
});
ws.onmessage = (m) => {
  const f = JSON.parse(m.data);
  if (f.type === "event") console.log(f.event.kind, f.event.method, f.event.path);
};
```

From Go, `client.Events` returns the same frames (see `go doc
github.com/zuhef/snag/pkg/client Client.Events`).

## Statistics and metrics

`GET /v1/stats` returns `{time, since, seq, resets, sink_dropped,
sink_errors, proxies, rules, captures, otel}`. `since` is the start or the last reset;
`resets` counts the resets since the start. `snag run` keeps whole-run
totals across resets for its report and its expectations. Per proxy: `requests`,
`passes`, `faults`, `conn_faults` (connection-level faults), `errors`,
`requests_with_errors` (terminal request events marked `upstream_error`,
always present), `conns_opened`, `conns_closed`, `conns_active`, `bytes`,
`faults_by_action`, `latency` (`bounds_ms` 1, 5, 10, 25, 50, 100, 250, 500,
1000, 2500, 5000, 10000; cumulative `counts` with a final +Inf entry;
`sum_ms`; `count`), `rates` (`requests`, `faults`, `errors` per second:
counts of the last 60 seconds divided by 60) and `retry_after`
(`armed`, `honored`, `violations`, `refaulted`; absent while all four are
0), and for proxies with a mock block `mocked` (requests a mock route
answered), `mock_misses` (requests the `unmatched` response answered) and
`mock_routes` (`mocked` by route name), each absent while 0 or empty. Refaults also count in `faults_by_action` as `retry_after_refault` and
under the rule `_retry_after`. Per rule: `fired`,
`by_action` and `last_fired`. Each map holds at most 4096 keys; later keys
are counted under `_other`. `captures` holds the counters of the config's
captures by name, `{entries, bytes, evicted, dropped: {too_large,
budget_bodies, policy_changed}}` as in a [CaptureView](#captures)'s status
(absent when there are none; never the recorder of `snag run --har`);
`POST /v1/reset` does not reset them. `otel` is the trace exporter's
status, as in [`GET /v1/otel`](#otel), present only with an `otel` block;
`POST /v1/reset` does not reset it either.

`GET /metrics` serves the same data (without `resets` and
`requests_with_errors`) in Prometheus text format 0.0.4, with
names prefixed `snag_`: `snag_events_total`, `snag_sink_dropped_total`,
`snag_sink_errors_total`, `snag_requests_total`, `snag_passes_total`,
`snag_faults_total`, `snag_conn_faults_total`, `snag_errors_total`,
`snag_connections_opened_total`, `snag_connections_closed_total`,
`snag_connections_active`, `snag_bytes_total`,
`snag_faults_by_action_total`, the histogram `snag_request_duration_ms`,
`snag_rule_fired_total`, `snag_rule_last_fired_timestamp_seconds`, and
per proxy `snag_retry_after_armed_total`,
`snag_retry_after_honored_total`, `snag_retry_after_violations_total`,
`snag_retry_after_refaults_total` and `snag_mock_misses_total`, and per
proxy and route `snag_mock_responses_total`.
Per capture, labeled `capture` (the recorder of `snag run --har` as
`_run`), come `snag_capture_entries` and `snag_capture_bytes` (gauges),
`snag_capture_evicted_total`, `snag_capture_dropped_total` with `reason`
`too_large` or `policy_changed` (entries lost), and
`snag_capture_bodies_omitted_total` (entries kept without bodies,
`dropped.budget_bodies` in the status); a removed capture's series are
gone at the next scrape.
The trace exporter's series follow, always present (zero until a block
has been set; removing the block or `POST /v1/reset` does not reset
them): `snag_otel_spans_queued_total`,
`snag_otel_spans_exported_total`, `snag_otel_spans_rejected_total`,
`snag_otel_spans_dropped_total` with `reason` `queue_full`,
`export_failed`, `too_large`, `refused` or `shutdown`,
`snag_otel_exports_total` with `result` `ok` or `error`, and the gauge
`snag_otel_queue_spans` (the batch being sent included).
After them come the standard process gauges: `go_goroutines`,
`go_memstats_heap_inuse_bytes`, `process_start_time_seconds` and, on Linux
only, `process_open_fds` and `process_resident_memory_bytes`. They are
cheap to collect (no stop-the-world, two small `/proc` reads) and a value
that cannot be read is left out rather than reported as 0.

```
$ curl -s -H "Authorization: Bearer $TOKEN" $API/metrics | grep snag_requests_total
# HELP snag_requests_total Terminal requests (HTTP/gRPC requests, Postgres statements, Redis commands and MySQL statements), passed or faulted.
# TYPE snag_requests_total counter
snag_requests_total{proxy="web"} 5
```

`/metrics` needs the token like every other endpoint. A Prometheus scrape
job can send it with `authorization: { credentials_file: <token file> }`.

## Scenarios

A scenario is a timeline of phases that switch rules on and off (see
[CONFIG.md](CONFIG.md#scenarios)). Its runs execute in the server: a client that
goes away cannot leave a phase half applied.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/v1/scenarios` | | `[ScenarioView]` in config order, without `effective_rules` and phase `stats` |
| POST | `/v1/scenarios` | Scenario (JSON or YAML) | 201 ScenarioView (appended); 409 if the name exists; 422 |
| GET | `/v1/scenarios/{name}` | | ScenarioView with phase `stats` and, while it runs, `effective_rules` |
| PUT | `/v1/scenarios/{name}` | Scenario (JSON or YAML; `name` empty or equal) | ScenarioView, position kept; 422 when the body names another scenario (checked first), 404 unknown; 409 while it runs |
| DELETE | `/v1/scenarios/{name}` | | 204; 404 unknown; 409 while it runs |
| POST | `/v1/scenarios/{name}/start` | optional `{"ttl": "15m"}` | ScenarioView of the running run; 404; 409 when it runs already, panic mode is on, 16 runs are active or a running scenario manages one of its rules; 422 for a `ttl` that is not a duration in 10ms..168h (`"0s"` included); 400 for a malformed body, such as a `ttl` that is not a string |
| POST | `/v1/scenarios/{name}/stop` | | ScenarioView with result `stopped`, once the rules are restored; 404; 409 when it is not running |

A running scenario cannot be replaced or deleted through these endpoints;
stop it first. `PUT /v1/config` can still change or drop its definition:
the run then ends with result `replaced` or `removed` (a removed scenario
disappears from every list). The start `ttl` is not stored: it only sets
the run's `expires_at`. Start and stop do not check `Content-Type`, and
stop ignores any body. Error bodies are those of the rest of the API; a
refused start says why, for example `{"error":"scenario \"x\" manages rule
\"m\", which running scenario \"s\" manages"}`.

```jsonc
{
  "scenario": {"name": "db-brownout", "max_duration": "15m0s", "phases": [ ... ]},
  "managed": ["pg-deadlock", "pg-slow", "web-503"],
  "status": {
    "state": "running",            // idle (never run), running, ended
    "run": 3,                      // run number, counted per process over all scenarios
    // "result": "stopped",         // only once ended: completed, stopped, expired, panic, reset, replaced,
                                   // removed, shutdown, command_exited or error
    "started_at": "2026-12-09T12:00:00.000Z",
    "ends_at": "...",              // natural end of a bounded timeline
    "expires_at": "...",           // the earlier of max_duration and the start ttl
    "next_at": "...",              // next phase change or end, while running
    "ended_at": "...",
    "phase": {"name": "slow", "index": 1, "started_at": "...", "ends_at": "..."},
    "late_ms": 0,                  // largest lateness of a phase change of this run
    "phases": [{"name": "baseline", "index": 0, "started_at": "...", "ends_at": "...", "ended_at": "...",
                "stats": {"requests": 120, "passes": 120, "faults": 0, "conn_faults": 0,
                          "requests_with_errors": 0, "rules": {"pg-slow": 0}}}],
    // "stats_truncated": true      // only when stats were dropped
  },
  "effective_rules": [ /* the managed rules as they are in force now */ ]
}
```

Empty fields are left out, except `late_ms` and `managed` (`[]` for a
scenario that uses no rule). The view describes the current or last run;
`status.run` tells runs apart. Header values under the phases' `set` and in `effective_rules`
(match `headers`, `abort` `headers`, `set_headers`) read `REDACTED`, as a
phase may set credentials: a view is not a document to send back.
`GET /v1/config` and exports return the definitions as written. A
`description` holds no control or format characters (validation refuses
them), so views are plain text. Times are RFC 3339 UTC with milliseconds;
compute countdowns from `/v1/state` `now`.

`status.phases` lists the phases the run has entered, each with its
planned `ends_at` and, once over, `ended_at` and `stats` (the requests,
passes, faults, connection faults and requests with errors of the
proxies its rules name, and the fires of each rule, during that phase).
Phase stats of all scenarios together are capped at 8 MiB; past it the
oldest ended run loses them and says `"stats_truncated": true`. A view
is kept for the running or last run of each defined scenario.

```
$ curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/yaml' \
    --data-binary @brownout.yaml $API/v1/scenarios               # 201, Location: /v1/scenarios/db-brownout
$ curl -s -H "Authorization: Bearer $TOKEN" -d '{"ttl":"15m"}' $API/v1/scenarios/db-brownout/start
$ curl -s -H "Authorization: Bearer $TOKEN" -X POST $API/v1/scenarios/db-brownout/stop
$ curl -s -H "Authorization: Bearer $TOKEN" -X DELETE $API/v1/scenarios/db-brownout   # 204
```

**`/v1/state`** adds `scenarios`, one summary per defined scenario
(`{name, state, run, result, phase, phase_index, phases, ends_at,
expires_at, next_at}`, empty fields left out, so a missing `phase_index`
means the first phase), and `scenario_rules`, the
managed rules of running scenarios by rule name:
`{"pg-slow": {"scenario": "db-brownout", "scenario_phase": "slow",
"enabled": true, "overrides": ["actions"]}}`. Both are absent when empty.

**Versions and events.** Every start, phase change and end is a commit:
it increases the version and records one `config` event per run it
changed, with `scenario`, `scenario_phase` (the phase the run is in, or
ended in) and `transition` (`start`, `phase` or `end`). The `detail` names
rules and numbers only, never values, for example `scenario db-brownout
v12: phase slow (2/4) for 2m0s: enable pg-slow` or `scenario db-brownout
v15: stopped after 3m41s; 3 rules restored`. An end requested by a call
(stop, panic, reset, a config change) wins over a natural end that is
already due, and the run ends at the time of that commit. Fault events
of a rule a scenario holds carry `scenario` and `scenario_phase` on the
event and on its `applied` entries (the phase that decided the
request). The `scenario` filter of `/v1/log` and the stream matches the
event's `scenario` or that of any `applied` entry; it is at most 64 bytes.

| Event field | On | Value |
|---|---|---|
| `scenario` | `config` events of a run; decision events of a rule a scenario holds; their `applied` entries | the scenario's name (at most 64 bytes) |
| `scenario_phase` | the same | the phase's name (at most 64 bytes) |
| `transition` | `config` events of a run | `start`, `phase` or `end` |

**Panic.** Turning panic mode on ends every running scenario with result
`panic`, in one commit that increases the version once (and not at all
when nothing ran). Turning it off resumes nothing, and a start is
refused (409) while panic mode is on. If restoring the rules
fails, panic mode is turned on instead and an `error` event says so; a
later `{"on": false}` first recompiles the rules without any scenario,
which increases the version. When that fails again, panic mode stays on
and the answer is still 200, with `"panic": true`. These two are the
only cases where `/v1/panic` changes the version.

**Shutdown.** When the server stops, runs end with result `shutdown`
without an event or a new version. `snag` closes the API first, so
streams see the server close rather than that change.

**Stream.** Right after the first `state` frame, the stream sends
`{"type":"scenarios","scenarios":[...]}` with the `/v1/state` summaries,
and again whenever a run starts, changes phase or ends or a definition
changes (checked with the state frame, at most four times a second). The
filter frame and the upgrade query take `scenario` next to `proxy`,
`rule` and `kind`. Clients ignore frame types they do not know.

**Validation.** `POST /v1/validate` reports kind `scenario` for an object
with a top-level `phases` key and no `actions`. It is checked inside a
copy of the current config (replacing the scenario of the same name, else
appended), with paths relative to the scenario.

**Metric.** `snag_scenario_running{scenario="..."}` is 1 while the
scenario runs and 0 otherwise, one series per defined scenario:

```
# HELP snag_scenario_running Whether the scenario is running (1) or not (0).
# TYPE snag_scenario_running gauge
snag_scenario_running{scenario="db-brownout"} 1
snag_scenario_running{scenario="web-flap"} 0
```

From Go, `client.StartScenario`, `WaitScenario` (waits for the end of the
run active when called, following the stream with a one-second poll as
well; it returns `ErrScenarioRunLost` rather than a newer run's view) and
`MustScenario` (stops the run in `t.Cleanup`; without a `TTL` the run gets
10 minutes, or the time to the test's deadline, so a killed test binary
cannot leave it running).

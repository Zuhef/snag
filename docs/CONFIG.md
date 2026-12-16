# Configuration reference (`snag.yaml`)

This reference is written from the schema in `internal/rules/types.go`,
`internal/rules/action.go` and the checks in `internal/rules/validate.go`.
The same document is accepted as YAML (`snag up -c`, `snag import`,
`PUT /v1/config`) and as JSON (`snag import`, the REST API). Keys are
snake_case in both.

Check a file without starting anything:

```sh
snag validate -c snag.yaml
```

It prints `snag.yaml: ok (N proxies, M rules)` and exits 0, or prints every
problem as `field.path: message` and exits 1:

```
proxies[0].name: must match [a-z0-9][a-z0-9-]{0,62}
proxies[0].listen: "0.0.0.0" is not a loopback address; set allow_remote: true to listen on it
proxies[0].upstream: must be host:port
rules[0].proxy: unknown proxy "web"
rules[0].actions[0].abort.status: must be 100..599
snag: bad.yaml: 5 problem(s)
```

`POST /v1/validate` does the same over the API (see [API.md](API.md)).

- [Decoding rules](#decoding-rules)
- [Top level](#top-level)
- [api](#api)
- [log](#log)
- [proxies](#proxies)
- [mock](#mock) (routes a proxy answers itself) and the [files root](#files-root)
- [rules](#rules) ([expiry](#expiry))
- [match](#match)
- [trigger](#trigger)
- [scope](#scope)
- [actions](#actions): [connection](#connection-actions-l4), [HTTP and gRPC](#http-and-grpc-actions), [Postgres](#postgres-actions), [Redis](#redis-actions), [MySQL](#mysql-actions)
- [Presets](#presets)
- [expect](#expect) (checks of `snag run`)
- [scenarios](#scenarios) (timelines of rule phases)
- [captures](#captures) (redacted HAR recording of http proxies)
- [otel](#otel) (OpenTelemetry trace export)
- [Limits](#limits)

## Decoding rules

- Decoding is strict. Unknown keys, wrong types and malformed actions are
  errors that name the field path, for example
  `rules[2].actions[0].abort.stauts: unknown field (known fields: status, body, ...)`.
- Durations are strings in Go syntax: `500ms`, `30s`, `1m30s`.
- Timestamps (`expires_at`) are RFC 3339 strings such as
  `2026-12-10T09:00:00Z` or `2026-12-10T10:00:00+01:00`, quoted or not.
  They are stored in UTC with millisecond precision and written back as
  `"2026-12-10T09:00:00.000Z"`.
- YAML tags are only accepted when they are core tags matching the field:
  `!!str` on strings, durations and keys, `!!int` or `!!float` on numbers,
  `!!bool` on booleans, `!!null` where a value may be omitted, `!!map` on
  mappings and `!!seq` on lists. Any other tag (`!!binary`, `!!timestamp`,
  `!!set`, `!local`, `!!python/...`), a mismatched tag (`name: !!int 8`) or a
  value its tag cannot hold (`!!int n8`) is an error naming the field.
- `enabled` on proxies, rules, mock routes and captures defaults to
  `true` when omitted.
- A listen address written as a bare `:port` is rewritten to
  `127.0.0.1:port`. Any other listen address needs an explicit host.
- A document is at most 8 MiB, at most 200,000 values and 16 MiB of keys
  and values after YAML alias expansion (`document too large after alias
  expansion`), and nested at most 64 levels deep. Sent through the control
  API (`snag import`, `PUT /v1/config`) it is also limited to the 1 MiB
  request body, and its keys and values may not exceed 1 MiB once aliases
  are expanded. A YAML document with more than 200,000 values is refused
  (`document too large`) before it is parsed, so it never costs more
  memory than one at the limit (about 80 MB while it is decoded).
- Decoding errors are reported up to 1 MiB of field paths and messages, in
  document order. Any further errors are only counted, in a last entry
  without a field: `N more errors not shown (error output is limited to
  1048576 bytes)`.
- `snag export` and `GET /v1/config` write the config back with defaults
  filled in (`version`, `seed`, `api.listen`, `log.max_body_bytes`, `scope`,
  `enabled`, `pg.client_tls`, `mysql.client_tls`, `tls.client_auth` (`none` on
  a proxy that terminates client TLS), and `retry_after.statuses`, `source` and
  `max_keys` when the `retry_after` block is present, and every field of a
  present `otel` block), with `tls.cert_names` normalized (DNS names
  lower-cased, IP addresses in canonical form). The output loads again
  unchanged.

## Top level

```yaml
version: 1
seed: 42
api: { listen: 127.0.0.1:8475 }
log: { capture_bodies: false, max_body_bytes: 4096, pg_statements: false, redis_keys: false, mysql_statements: false, file: "" }
proxies: []     # see proxies below
rules: []       # see rules below
retry_after: {} # optional; see retry_after below (checks clients honour Retry-After)
expect: {}      # optional; see expect below (only snag run evaluates it)
captures: []    # optional; see captures below (records http traffic as redacted HAR)
otel: {}        # optional; present turns on trace export (see otel below)
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `version` | int | `1` | Must be `1`. |
| `seed` | uint64 | random | Global seed of all fault decisions. `0` or absent: snag picks a random non-zero seed at start and reports it (`snag up` prints it, `GET /v1/state` and `snag export` include it). `snag up --seed N` and `snag run --seed N` override the file. When a config is replaced at runtime (`snag import`, `PUT /v1/config`), a seed of 0 keeps the current seed. |
| `api` | object | | See [api](#api). |
| `log` | object | | See [log](#log). |
| `proxies` | list | `[]` | At most 256. |
| `rules` | list | `[]` | At most 1024. Evaluated in list order. |
| `retry_after` | object | absent | Checks that clients wait as long as `Retry-After` asks. See [retry_after](#retry_after). |
| `expect` | object | absent | What `snag run` checks when its command exits. See [expect](#expect). |
| `captures` | list | `[]` | At most 16. Records the traffic of http proxies as redacted HAR entries. See [captures](#captures). |
| `otel` | object | absent | Present: export trace spans over OTLP/HTTP. See [otel](#otel). |

How the seed is used: every rule has its own random generator seeded with
`fnv64a(seed || rule name)`, used for `percent` triggers. HTTP and gRPC
jitter and body corruption use a generator seeded from the seed and the
request ID, and connection shaping and `redis_delay` and `mysql_delay` jitter use one
seeded from the seed and the connection ID. With the same seed, the same traffic in the same order gets
the same decisions.

## api

| Field | Type | Default | Notes |
|---|---|---|---|
| `listen` | host:port | `127.0.0.1:8475` | Control API address. Port `0` picks a free port. `localhost` binds `127.0.0.1` only (not `::1`); the client commands connect to `127.0.0.1` for `localhost` too. A non-loopback host is refused at start unless `snag up --allow-remote-api` is given. `snag up --api` overrides it. `snag run` ignores it and uses its own `--api` (default `127.0.0.1:0`). Read once at start. |

## log

| Field | Type | Default | Notes |
|---|---|---|---|
| `capture_bodies` | bool | `false` | HTTP only: when a body action (`truncate`, `corrupt_body`, `json_mutate`) changed a response body, the event records the body before and after (`body.before`, `body.after`). Bodies are not redacted. Independent of [captures](#captures) `bodies`, which records every exchange. |
| `max_body_bytes` | int | `4096` | Cap for each captured side, in bytes. `0..67108864` (64 MiB). `0` means the default. Retained bodies are also bounded in total (see README, Limitations): with a raised cap, older events may carry `body: {"truncated": true}` with no `before`/`after`. `GET /v1/log` answers (dashboard, TUI, `snag log`) are also limited to 32 MiB of JSON, in which bodies can take up to six times their size, so there too older events may show the placeholder. |
| `pg_statements` | bool | `false` | Record Postgres statement text in the event `detail`, normalized: string and numeric literals become `?`, comments are dropped, whitespace is collapsed, at most 200 characters. |
| `redis_keys` | bool | `false` | Record the first examined key of each Redis command in the event (`redis.key`), escaped (bytes outside printable ASCII, and the backslash, become `\xNN`) and cut to at most 200 bytes. Keys are your application's data. Without it, a Redis event records only the command name (`unknown` for a command snag's table does not know) and the number of keys, never an argument or a reply. |
| `mysql_statements` | bool | `false` | Record MySQL statement text in the event `detail`, normalized: literals (LOCAL INFILE file names included) become `?`, comments (executable `/*!...*/` ones included) are dropped, whitespace is collapsed, at most 200 characters. From a quoted literal holding a backslash, or from any token holding a non-ASCII byte, the rest of the statement is one `?`. Without it, a MySQL event records no statement text. Nothing from the login (user, database, connection attributes, authentication data) and no statement parameter value is ever recorded. |
| `file` | path | `""` | Append every event as one JSON object per line to this file (created with mode 0600; an existing file is narrowed to 0600). `""` disables. On Unix snag refuses to start if the path is a symbolic link, a FIFO, socket or device (other than `/dev/null`), a file owned by another user, or a file with more than one hard link. The file must be one you trust: a config that names any of your files (for example a shell startup file) makes snag append event text to it. Read once at start: changing it at runtime has no effect until snag restarts. If the writer falls behind, events are dropped from the file only (counted in `snag_sink_dropped_total`). |

`capture_bodies`, `max_body_bytes`, `pg_statements`, `redis_keys` and
`mysql_statements` can be changed at runtime.

## proxies

```yaml
proxies:
  - name: pg-main
    protocol: pg
    listen: 127.0.0.1:15432
    upstream: 127.0.0.1:5432
    allow_remote: false
    max_conns: 0
    enabled: true
    tls:
      upstream: false
      server_name: ""
      ca_file: ""
      insecure_skip_verify: false
      client: ""        # http, grpc and redis: terminate
      cert_names: []
      client_auth: ""    # with client: terminate or pg.client_tls: terminate: none (default), optional or require
      client_ca_file: "" # with client_auth: optional or require
    pg: { client_tls: deny }
    mock: {}        # http only; see mock below
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | `[a-z0-9][a-z0-9-]{0,62}`, unique among proxies. |
| `protocol` | string | required | `tcp`, `http`, `grpc`, `pg`, `redis` or `mysql`. |
| `listen` | host:port | required | Port `0..65535` (`0` = any free port; the bound address is shown by `snag proxy ls`). A bare `:port` means `127.0.0.1:port`. `localhost` binds `127.0.0.1` without a name lookup. A host that is not `localhost` or a loopback IP needs `allow_remote: true`; without it, a listener that ends up on a non-loopback address is refused. |
| `upstream` | host:port | required | Port `1..65535`. Host names are resolved when connecting. May be empty (or left out) only on an `http` proxy with a `mock` block: such a proxy answers every request itself and never dials. |
| `allow_remote` | bool | `false` | Permit a non-loopback `listen` address. For `http` proxies it also turns off the DNS-rebinding guard: without it, requests whose `Host` is not an IP address, `localhost`, a name under `.localhost` or, over TLS, one of the proxy's DNS `tls.cert_names` get `421` and are not forwarded. Set it to reach a proxy by another host name (an `/etc/hosts` entry, `host.docker.internal`). |
| `max_conns` | int | `0` | Maximum concurrent client connections, `0..1000000`. `0` means unlimited. A connection over the limit is closed at once and produces an `error` event. |
| `enabled` | bool | `true` | `false` means no listener: connections are refused by the OS ("down"). |
| `tls.upstream` | bool | `false` | Connect to the upstream with TLS (minimum TLS 1.2). TLS from the client is terminated only with `tls.client: terminate` (`http`, `grpc` and `redis`), `pg.client_tls: terminate` and `mysql.client_tls: terminate` (which requires `tls.upstream: true`); `pg` and `mysql` passthrough relay it untouched; a `redis` proxy without `tls.client: terminate` closes a connection whose first byte starts a TLS handshake, with an `error` event. |
| `tls.server_name` | string | upstream host | Name to verify on the upstream certificate. |
| `tls.ca_file` | path | system roots | PEM file with the CA certificates to trust (at most 4 MiB, at least one certificate). Must be a regular file or a symbolic link to one; a FIFO, device or socket is refused (on Unix the file is opened without waiting on a FIFO). |
| `tls.insecure_skip_verify` | bool | `false` | Do not verify the upstream certificate. Logs a warning at start. |
| `tls.client` | string | `""` | `terminate`: snag terminates the client's TLS on an `http`, `grpc` or `redis` proxy and presents a certificate for `tls.cert_names` issued by its local CA, so rules see the decrypted requests. The CA is the one `snag cert init` creates in `$XDG_STATE_HOME/snag/ca`, read when the proxy is built (at start, when an API change adds or changes the proxy, or when it is rebuilt because its `tls.client_ca_file` changed; proxies that do not terminate never read it). snag never creates a persistent CA (with `--ephemeral-ca`, `snag up` and `snag run` use one that lives only in memory instead; see [Ephemeral CA](../README.md#ephemeral-ca)): without one, with one it cannot load, or with a name outside the CA's permitted names, the proxy does not start (`proxy api: client TLS needs a local CA; run "snag cert init" ...`), so `snag up` exits 1 and an API change is refused with 409, leaving everything as it was. A CA already loaded is reused while its files' device, inode, size and modification time are unchanged, so a `chmod` that loosens the key or the directory does not stop new proxies from starting (see [Limitations](../README.md#limitations)). Each proxy's certificate is minted in memory, valid 7 days and renewed every 3; its state is the proxy's `status.tls` in the API. TLS 1.2 or later; ALPN `http/1.1` on `http` proxies (a client that offers only `h2` fails the handshake; one that offers no ALPN gets HTTP/1.1) and `h2` on `grpc` proxies; none on `redis` proxies. A `pg` proxy terminates client TLS with `pg.client_tls: terminate` instead (`tls.client` is refused there: `use pg.client_tls: terminate on pg proxies`), with ALPN `postgresql`, after an SSLRequest or when the client starts with TLS (direct TLS); see [Postgres client TLS](#postgres-client-tls). A `mysql` proxy does so with `mysql.client_tls: terminate` (`use mysql.client_tls: terminate on mysql proxies`), with no ALPN; see [MySQL client TLS](#mysql-client-tls). A terminating `redis` proxy is TLS only, as a Redis `tls-port`: a plaintext client gets one `error` event (`not TLS`) and a close, with nothing written back. Its startup `redis_error` is sent inside TLS, after the handshake, and its 30 s handshake limit starts at the client's first byte, so a client that sends nothing stays connected, as on a plaintext `redis` proxy. Independent of `tls.upstream`, and allowed on a mock-only `http` proxy without an upstream. On an `http` proxy, `Strict-Transport-Security` and `Alt-Svc` are removed from upstream responses before rule actions run, so a browser does not pin the name to HTTPS or move to another protocol; a `set_headers` rule can still add them. A `drop` ends a TLS connection with a TCP reset and no TLS `close_notify`. A `truncate` without `fix_length` and an SSE `end: abort` deliver every byte up to the cut and then close the connection without a `close_notify`. A client that requires a `close_notify` (the `openssl s_client` tool, for example) reports a truncation; HTTP clients such as curl, Python and Go see the cut only through HTTP framing (`Content-Length`, or the missing final chunk), as on plaintext, so a close-delimited response (HTTP/1.0) reads as a clean end. A plaintext request on the TLS port whose first five bytes are `GET /`, `HEAD `, `POST `, `PUT /` or `OPTIO` gets `400 Bad Request` and one `error` event, as `net/http` decides; any other plaintext (for example `GET http://...`, `PUT http://...`, `DELETE` or `PATCH`) gets only the `error` event and a close. A connection that sends nothing and closes (a port probe, a health check), or sends nothing for 30 s while no L4 fault is active on it, produces no event. A client that sent part of a handshake and then closes gets one `error` event (`connection closed`); a handshake that does not finish within 30 s gets one (`timeout`). `max_conns`, `accept_delay` and `refuse` act at accept, before the handshake, so a client stalled in its handshake holds a `max_conns` slot for up to 30 s. `tls.client_auth` is written back as `none` unless set; client certificates are set with `tls.client_auth` and `tls.client_ca_file` (below). See [L4 actions on TLS proxies](#l4-actions-on-tls-proxies). |
| `tls.cert_names` | list of strings | required with `tls.client: terminate`, `pg.client_tls: terminate` or `mysql.client_tls: terminate` | The DNS names and IP addresses the certificate is issued for, at most 16. DNS names are lower-cased; IP addresses are written in canonical form (`0:0::1` becomes `::1`, an IPv4-mapped IPv6 address becomes IPv4). No wildcards (list each name), no trailing dot, no IP zone (`%`), no brackets, no unspecified address (`0.0.0.0`, `::`), no numeric last label (`127.1`); each name at most 253 bytes, labels of 1 to 63 letters, digits and hyphens that do not start or end with a hyphen. A name repeated after normalization is an error, never dropped. On an `http` proxy a request over TLS whose `Host` (port stripped, case ignored) equals one of the DNS names passes the DNS-rebinding guard (see `allow_remote`); the other rules of that guard are unchanged, so name such proxies with `*.localhost` or `*.test` names that you map to 127.0.0.1 yourself. |
| `tls.client_auth` | string | `none` with `tls.client: terminate`, `pg.client_tls: terminate` or `mysql.client_tls: terminate`, else `""` | `http` and `grpc` proxies with `tls.client: terminate`, and `pg` proxies with `pg.client_tls: terminate` (`redis`, `mysql` and `tcp` proxies refuse `optional` and `require`). `none`: no client certificate is asked for. `optional`: snag asks for a client certificate; a client that sends none is served, one that sends a certificate is served only if it is valid. `require`: every client must send a valid certificate. On a `pg` proxy, `optional` and `require` also refuse a client that starts its session without TLS (`FATAL 28000`; see [Postgres client TLS](#postgres-client-tls)). Valid means signed by a CA in `tls.client_ca_file`, not expired, and with the `clientAuth` extended key usage (or no extended key usage at all); Go's TLS library checks it, snag adds no checks of its own. `optional` and `require` need `tls.client_ca_file`. A refused client gets a TLS alert, and snag logs one `error` event, `client TLS handshake failed: client certificate required` (no certificate under `require`) or `client certificate not trusted` (a certificate that does not verify against `tls.client_ca_file`: signed by another CA, expired, or without the `clientAuth` usage); other refusals, such as a certificate sent without its private key or one that cannot be parsed, are `other`. The events of a connection with a verified certificate carry `tls.client_cert`, the SHA-256 (lowercase hex) of the client's certificate; it is absent when no certificate was verified. The proxy's `status.tls.client_auth` shows the mode. |
| `tls.client_ca_file` | path | `""` | PEM file of the CAs that sign client certificates (`http`, `grpc` and `pg` proxies that terminate client TLS); needs `tls.client_auth: optional` or `require`. The snag server opens the path, so a relative path is relative to the directory `snag up` runs in; give an absolute path. At most 4 MiB, at least one certificate, and at most 63 KiB of CA names (each CA's subject plus 2 bytes; the server sends them all in its certificate request, which TLS limits to 64 KiB); must be a regular file or a symbolic link to one (a FIFO, device or socket is refused, and on Unix the file is opened without waiting on a FIFO). Read when the proxy is built; a file snag cannot load stops the proxy from starting with an error that names the field and the path, never the file's contents (`proxy web: tls.client_ca_file: open <path>: no such file or directory`, `proxy web: tls.client_ca_file: <path>: not a regular file`), so `snag up` exits 1 and an API change is refused with 409, leaving everything as it was. After editing `client_ca_file`, re-apply the config (`snag import`, `PUT /v1/config`) or restart: every config write through the API or CLI (an import, or adding, changing or removing a proxy, rule, mock route, capture or scenario, or the `retry_after` block) compares the file's identity (device and inode on Unix, size and modification time) with the one read at build time and rebuilds the proxy when it differs, which closes the proxy's open connections after 2 seconds and invalidates its earlier TLS sessions. Without such a write nothing happens; `snag reset`, panic on or off (also when its time runs out), starting or stopping a scenario or moving it to its next step, `snag mock reset`, `snag mock reload`, `snag capture clear` and a rule expiring do not look at the file (they neither pick up an edit nor fail while it is missing). A rewrite that keeps the inode, the size and the modification time (a copy that preserves the source file's time, or a tool that sets fixed times) is not noticed, and neither is a change of permissions alone; writing a new file and renaming it over the old one is noticed unless the file system gives the new file the old one's inode number, size and modification time (possible after two replacements between re-applies with a tool that sets fixed times). While the file is missing, or replaced by one snag cannot load, every config write that keeps a proxy naming it enabled fails with that error (the API answers 409), a rule write included; restore the file, or disable or remove every proxy that names it in one change (`snag import` or `PUT /v1/config`), since `snag proxy disable` changes one proxy at a time and each change fails while another enabled proxy still names the file. The running proxy keeps the CAs it loaded. |
| `mock` | object | absent | `http` proxies only: routes the proxy answers itself instead of forwarding. See [mock](#mock). |
| `pg.client_tls` | string | `deny` | `pg` proxies only: `deny`, `passthrough` or `terminate`. See [Postgres client TLS](#postgres-client-tls). |
| `mysql.client_tls` | string | `deny` | `mysql` proxies only. `deny`: the server's greeting is passed on without the TLS capability, so the session is plaintext between client and snag and statements can be inspected; a client that asks for TLS anyway is refused. `passthrough`: relay the client's TLS untouched; only connection-level actions can apply. `terminate`: offer TLS in the greeting and terminate it after the client's SSLRequest with a certificate for `tls.cert_names` from the local CA, so statements can still be inspected; clients that do not ask for TLS continue in plaintext. `terminate` requires `tls.upstream: true`: a client on a TLS leg answers `caching_sha2_password` full authentication with its password in cleartext, which must not cross a plaintext leg to the server. See [MySQL client TLS](#mysql-client-tls). |

Validation:

- `tls.server_name`, `tls.ca_file` and `tls.insecure_skip_verify` need
  `tls.upstream: true`. The client fields (`tls.client`, `tls.cert_names`,
  `tls.client_auth`, `tls.client_ca_file`) do not.
- An empty `upstream` is `upstream: required` unless the proxy is `http`
  and has a `mock` block; such a proxy may not set `tls.upstream`,
  `tls.server_name`, `tls.ca_file` or `tls.insecure_skip_verify`
  (`tls: needs an upstream`), but it may terminate client TLS. `mock` on
  another protocol is `mock: only http proxies support mock`.
- `tls.client` must be `terminate` when set. A `tcp` proxy cannot
  terminate TLS (`tls.client: tcp proxies cannot terminate TLS (use
  protocol http, grpc, pg, redis or mysql)`); on `pg` and `mysql` proxies
  client TLS is set by `pg.client_tls` and `mysql.client_tls`.
- `tls.cert_names` is required with `tls.client: terminate`,
  `pg.client_tls: terminate` or `mysql.client_tls: terminate` (also when
  the proxy has no `tls` block:
  `tls.cert_names: required when snag terminates client TLS`) and only
  valid with them (`cannot be combined with pg.client_tls: passthrough` on
  a `pg` passthrough proxy, `only valid with pg.client_tls: terminate` on
  a `pg` deny proxy, likewise for `mysql`).
- `tls.client_auth` must be `none`, `optional` or `require` (`must be
  none, optional or require`). `optional` and `require` need
  `tls.client_ca_file` (`tls.client_auth: require needs client_ca_file (a
  PEM file of the CAs that sign client certificates)`), and
  `tls.client_ca_file` needs one of them (`tls.client_ca_file: needs
  client_auth: optional or require`). On a proxy that does not terminate
  client TLS both are `only valid with tls.client: terminate` (on `pg`:
  `only valid with pg.client_tls: terminate`, or `cannot be combined with
  pg.client_tls: passthrough`); on `redis`, `mysql` and `tcp` proxies,
  also ones that terminate, both are `client certificates are checked
  only on http, grpc and pg proxies`.
- `pg` is only valid on `protocol: pg`. `pg.client_tls: passthrough` cannot
  be combined with `tls.upstream: true`.
- `mysql` is only valid on `protocol: mysql`. `mysql.client_tls` must be
  `deny`, `passthrough` or `terminate` (`must be deny, passthrough or
  terminate (got ...)`). `passthrough` cannot be combined with
  `tls.upstream: true`; `terminate` requires it (`tls.upstream: must be
  true with mysql.client_tls: terminate; a TLS client would send its
  password in cleartext over the plaintext upstream`).
- On `grpc` proxies, upstream TLS negotiates HTTP/2 (ALPN `h2`). On `pg`
  proxies, snag sends SSLRequest upstream, requires the server to accept and
  never falls back to plaintext. On `redis` proxies, snag dials the
  upstream (and runs the TLS handshake) only once the client has sent its
  first byte, so an unreachable upstream shows as an `error` event on the
  first command, and a port probe never opens a server connection. On
  `mysql` proxies, snag sends the server an SSLRequest after the client's
  login response, requires the server to accept and never falls back to
  plaintext; a server without TLS, or a failed handshake, refuses the
  client with `ERROR 1043` naming the reason. The certificate must name
  the host in its Subject Alternative Names: the certificates mysqld and
  MariaDB generate for themselves name none, so give the server one that
  does (or set `insecure_skip_verify: true`). `caching_sha2_password`
  full authentication cannot pass a TLS upstream from a plaintext client
  (see [Pointing an application at
  snag](../README.md#pointing-an-application-at-snag)).

Changing a proxy at runtime restarts only that proxy's listener. Its
in-flight connections get 2 seconds to finish. Changing rules, or only a
proxy's `mock` block, never restarts a listener, except that a config
write rebuilds a proxy whose `tls.client_ca_file` changed on disk since
it was built (see `tls.client_ca_file` above). Adding or removing the
upstream of a mocked proxy is a proxy change and restarts it.

In a container (the image, or `modules/snagtc` in Go tests), a proxy
reached through a published port must listen on `0.0.0.0:PORT` with
`allow_remote: true`: the container's own loopback cannot be reached from
outside it. Paths such as `tls.ca_file` are read inside the container, so
use an absolute path there; `modules/snagtc` copies files given with
`WithAsset` to `/etc/snag/snag-files/`. See
[Testcontainers (Go)](../README.md#testcontainers-go). The image starts
`snag up -c /etc/snag/snag.yaml`, so `/etc/snag/snag-files`, when it
exists, is also the [files root](#files-root): a `body_file` can name an
asset copied there.

### Postgres client TLS

`pg.client_tls` decides what a `pg` proxy does when a client asks for TLS,
with an SSLRequest or, as PostgreSQL 17 clients do with
`sslnegotiation=direct`, by starting the connection with a TLS handshake
(direct TLS):

| Mode | Client sends SSLRequest | Client starts with TLS (direct) | Client does not ask for TLS | Statements |
|---|---|---|---|---|
| `deny` (default) | answered "no" (`N`): the client continues in plaintext, or fails if it requires TLS | refused: `FATAL 08P01 invalid startup packet length` in plaintext, then a close, so the client reports a failed TLS handshake | plaintext | inspected; every action applies |
| `passthrough` | relayed with the rest of the connection, byte for byte, so the client and the server negotiate TLS end to end | relayed byte for byte | relayed byte for byte | not inspected; only connection-level actions apply. Cannot be combined with `tls.upstream` |
| `terminate` | answered "yes" (`S`); snag runs the TLS handshake with a certificate for `tls.cert_names` from its local CA and reads the session decrypted | snag runs the TLS handshake at once, as after `S`; the client must offer ALPN `postgresql` | plaintext, as with `deny`; refused when the proxy checks client certificates | inspected; every action applies |

`terminate` needs `tls.cert_names` and a local CA (see `tls.client` above
for how the CA is read and the certificate made; the proxy's
`status.tls` shows its certificate). It does not force TLS: a client that
never asks for it gets a plaintext session on the same proxy, unless
the proxy checks client certificates (see [Client certificates on
Postgres](#client-certificates-on-postgres) below). With `terminate`:

- A GSSENCRequest is still answered "no". A second SSLRequest or a
  GSSENCRequest inside TLS gets `FATAL 08P01 encryption already
  negotiated`. A CancelRequest (with a 4 to 256 byte secret key) is
  forwarded to the server, sent in plaintext or inside TLS.
- Bytes that arrive together with the SSLRequest get `FATAL 08P01
  received unencrypted data after encryption request` and no handshake,
  as PostgreSQL does; bytes that arrive after it are taken as the start
  of the TLS handshake, which then fails (one `error` event, `not
  TLS`). Either way, plaintext sent early is never read as if it had
  arrived inside TLS.
- The handshake must finish within 30 s, and the whole startup
  (SSLRequest, handshake and StartupMessage) within the 60 s startup
  limit of every `pg` connection. TLS 1.2 or later. After an SSLRequest,
  a client that offers ALPN must offer `postgresql`, and one that offers
  none is accepted. libpq 18 (psycopg 3.3) offers `postgresql` after an
  SSLRequest; node-postgres 8.23 and pgJDBC 42.7.15 offer no ALPN there
  and are accepted.
  `max_conns`, `accept_delay` and `refuse` act at accept, before the
  SSLRequest or ClientHello, so a client stalled in its handshake holds a
  `max_conns` slot for up to 30 s. When snag stops or restarts the proxy,
  a connection still in its TLS handshake is closed at once; other
  connections get the usual 2 seconds.
- Direct TLS is recognised by its first byte (a TLS handshake record),
  only at the very start of a connection, as PostgreSQL does. It needs
  ALPN `postgresql`, as PostgreSQL requires: a client that offers none
  completes the handshake and is then closed, and one that offers only
  other protocols fails the handshake; each gets one `error` event,
  `client TLS handshake failed: no common application protocol (ALPN)`,
  and no Postgres error. Bytes that follow the ClientHello are read only
  as TLS: plaintext there fails the handshake (one `error` event) and is
  never read as a Postgres message. Like other handshakes, a client that
  sends part of a ClientHello and closes gets one `error` event
  (`connection closed`), one that stalls gets one after 30 s
  (`timeout`), and one that connects and closes without sending anything
  gets none. Everything else is as after an SSLRequest: an SSLRequest or
  GSSENCRequest inside the session is refused, a CancelRequest inside it
  is forwarded, and `event.tls.alpn` is `postgresql`. Tested with pgx
  (`sslnegotiation=direct`), psycopg 3.3 with libpq 18
  (`sslnegotiation=direct`), node-postgres 8.23 (`sslnegotiation=direct`),
  pgJDBC 42.7.15 (`sslNegotiation=direct`) and Go's TLS client; pgx,
  psycopg, node-postgres and pgJDBC each offer ALPN `postgresql` with
  direct TLS. psql 16 cannot ask for direct TLS.
- Every statement event (`pass` or `fault`), startup `fault` and `error`
  event of a TLS session carries `tls` (`version`, `alpn` when the
  client offered `postgresql`, `sni` when it sent one, `client_cert`
  for a verified client certificate); `conn_open`,
  `conn_close`, connection-level faults and the events of plaintext
  sessions have none. A failed handshake gives one `error` event,
  `client TLS handshake failed: <reason>`, and the client gets no
  Postgres error, only the TLS alert or a close. A client that sends an
  SSLRequest, gets `S` and closes without starting the handshake (a port
  check) gives none, and so does a `verify-full` client that rejects
  the name after the handshake.
- Connection actions act on the encrypted bytes, as on other terminating
  proxies (see [L4 actions on TLS proxies](#l4-actions-on-tls-proxies)).
- `tls.upstream` is independent: with it, snag also reaches the server
  over TLS.

How libpq's `sslmode` behaves against a `terminate` proxy without
client certificates (tested with psql 16; with them, see [Client
certificates on Postgres](#client-certificates-on-postgres)):

| `sslmode` | Result |
|---|---|
| `disable` | plaintext session |
| `allow` | plaintext session: libpq tries plaintext first, and snag accepts it |
| `prefer` (libpq's default) | TLS. Without `~/.postgresql/root.crt` the certificate is not checked; with a `root.crt` that does not hold snag's root, the handshake fails (one `error` event) and libpq connects again in plaintext |
| `require` | TLS. The certificate is checked only when `~/.postgresql/root.crt` exists, and then that file must hold snag's root (otherwise `SSL error: certificate verify failed`) |
| `verify-ca` | TLS, with `sslrootcert=` naming snag's root (`snag cert export -o FILE`) |
| `verify-full` | as `verify-ca`, and the host the client connects to must be one of `tls.cert_names`: `host=localhost hostaddr=127.0.0.1` checks the name `localhost` while connecting to 127.0.0.1. Any other name fails: `server certificate for "localhost" (and 1 other name) does not match host name "..."` |

Drivers tested the same way, each running statements, injected faults,
transactions and prepared statements inside TLS, with snag reaching the
server in plaintext and over TLS (`tls.upstream: true`, channel binding
off): psycopg 3.3 (libpq 18) with `sslmode=require` and with
`sslmode=verify-full sslrootcert=snag-ca.pem`; node-postgres 8.23 with
`sslmode=require&uselibpqcompat=true` and with
`sslmode=verify-full&sslrootcert=snag-ca.pem&uselibpqcompat=true`;
pgJDBC 42.7.15 with `ssl=true&sslmode=require` and with
`ssl=true&sslmode=verify-full&sslrootcert=snag-ca.pem`. node-postgres's
`sslmode=verify-full&sslrootcert=snag-ca.pem` without
`uselibpqcompat=true` was checked with a login (without it,
node-postgres reads `require` as `verify-full` and fails without
`sslrootcert`: `unable to get local issuer certificate`). With
`verify-full` and a root of another CA each refuses to connect.

Authentication is relayed untouched. SCRAM-SHA-256 channel binding ties
the client's proof to the certificate of the TLS session it sees, which
on a `terminate` proxy is snag's. Every row was tested with psql 16 and
pgx against a server that accepts only SCRAM-SHA-256 logins; psycopg 3.3
(libpq 18), pgJDBC 42.7.15 and node-postgres 8.23 were tested for the
rows where the client reaches snag over TLS, with the results below the
table:

| snag to the server | Client `channel_binding` | Result |
|---|---|---|
| plaintext, client reaches snag over TLS | `disable` | works |
| plaintext, client reaches snag over TLS | `prefer` (the default) | works: the server is not reached over TLS, so it does not offer channel binding |
| plaintext, client reaches snag over TLS | `require` | fails at the client: libpq `channel binding is required, but server did not offer an authentication method that supports channel binding`, pgx `channel binding required but server does not support SCRAM-SHA-256-PLUS` |
| plaintext, client reaches snag in plaintext | any | `disable` and `prefer` work; `require` fails at the client: libpq `channel binding required, but SSL not in use`, pgx `channel binding required but server does not support SCRAM-SHA-256-PLUS` |
| TLS (`tls.upstream: true`) | `disable` | works |
| TLS (`tls.upstream: true`) | `prefer` or `require` | fails at the server: `SCRAM channel binding check failed` (FATAL, SQLSTATE 28000): the server compares the binding with its own certificate, not snag's. With libpq's default `sslmode=prefer`, psql then tries again in plaintext and also prints `server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection` (with `channel_binding=require`: `channel binding required, but SSL not in use`). Set `channel_binding=disable` on the client, or connect snag to the server without TLS |
| TLS (`tls.upstream: true`), client reaches snag in plaintext | any | libpq fails at the client: `server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection` (with `channel_binding=require`: `channel binding required, but SSL not in use`), the same with `client_tls: deny`; pgx logs in with `channel_binding=disable` or `prefer` (with `require` it fails: `channel binding required but channel binding data is not available`). Switch the proxy to `client_tls: terminate` and connect with TLS and `channel_binding=disable`, or connect snag to the server without TLS |

The drivers, with the client reaching snag over TLS (`sslmode=require`):
psycopg 3.3 behaves as libpq in those rows, and its default behaves as
`prefer`. pgJDBC's default `channelBinding` behaves as `prefer`:
`disable`, `prefer` and the default work while snag reaches the server
in plaintext, and `require` fails at the client (`Channel Binding is
required, but server did not offer an authentication method that
supports channel binding`); with `tls.upstream: true`, only `disable`
works and the default, `prefer` and `require` fail at the server (`SCRAM
channel binding check failed`). node-postgres has no `require`: by
default it does not bind and logs in either way; with
`enableChannelBinding: true` it logs in while snag reaches the server in
plaintext and fails at the server (`SCRAM channel binding check failed`)
with `tls.upstream: true`. Each of these server-side failures gets the
explanation event below.

For each `pg` proxy with `client_tls: terminate` and `tls.upstream: true`,
snag logs at start: `proxy NAME: clients that connect with TLS cannot use
SCRAM channel binding through snag; set channel_binding=disable on the
client, or connect snag to the server without TLS`.

When a login fails this way, snag explains it with one `error` event
(carrying `tls`): `authentication failed; the server offers SCRAM-SHA-256-PLUS,
whose channel binding cannot pass TLS termination (client:
channel_binding=disable)`. The event is published only for a session
whose client reached snag over TLS, when the server offered
`SCRAM-SHA-256-PLUS` and then refused the login with SQLSTATE `28000`
before `AuthenticationOk`. A wrong password (`28P01`), a plaintext
client, `deny` and `passthrough` get no such event. The server's error
reaches the client unchanged. To tell, on such a session snag reads
the mechanism names of the server's AuthenticationSASL message (up to
1 KiB; a longer or malformed list is ignored), the code of each
authentication message from the server and, once `SCRAM-SHA-256-PLUS`
was offered, the SQLSTATE of an error before `AuthenticationOk`.
Nothing else in authentication is read: no password, and no SASL data
in either direction.

#### Client certificates on Postgres

A `pg` proxy with `client_tls: terminate` checks client certificates
with `tls.client_auth: optional` or `require` and `tls.client_ca_file`,
as an `http` or `grpc` proxy does (see `tls.client_auth` above): a
missing or untrusted certificate fails the TLS handshake with one
`error` event, `client TLS handshake failed: client certificate
required` or `client certificate not trusted`. A client that starts
with TLS (direct TLS, `sslnegotiation=direct`) gets the same check in
its handshake. Because a `terminate`
proxy otherwise also serves clients that never ask for TLS, these two
modes also refuse a StartupMessage sent without TLS: the client gets
`FATAL 28000 snag: this proxy requires TLS (it checks client certificates)`
and a close, snag logs one `error` event (`client TLS required:
plaintext startup refused`, without `tls`), and the server is never
dialed. So skipping the SSLRequest cannot skip the certificate check.
This holds for `optional` too: there a client without a certificate is
served, but only inside TLS. A GSSENCRequest is still answered "no",
and a plaintext StartupMessage after it is refused the same way. A
CancelRequest sent in plaintext is still forwarded, as PostgreSQL
does: it carries only the backend key the client learned inside its
TLS session. On a `deny` or `terminate` `pg` proxy, a packet with the
CancelRequest code whose secret key is not 4 to 256 bytes long gets
`FATAL 08P01 invalid cancel request` and nothing is forwarded (a
`passthrough` proxy relays it unchanged).

With psql (tested with psql 16), pass the certificate and its key
(keep the key file at mode 0600):

```sh
psql "host=localhost port=15432 user=app dbname=app sslmode=verify-full sslrootcert=$HOME/.local/state/snag/ca/root.pem sslcert=client.crt sslkey=client.key"
```

| Client | Result |
|---|---|
| `sslmode=disable` | `FATAL:  snag: this proxy requires TLS (it checks client certificates)` |
| `sslmode=allow` | refused once in plaintext (one `error` event), then libpq connects again with TLS |
| no `sslcert` under `require` | over TLS 1.3 (the default) `SSL error: tlsv13 alert certificate required`; over TLS 1.2 `SSL error: sslv3 alert handshake failure` |
| a certificate from another CA | `SSL error: tlsv1 alert unknown ca` |

Over TLS 1.2 a refused certificate (missing or not trusted) fails the
handshake itself, so with `sslmode=prefer` (psql's default) libpq then
retries in plaintext and also gets the `FATAL 28000` refusal (two `error`
events); over TLS 1.3 there is no retry.

Drivers tested with client certificates (ECDSA P-256 keys), with
`client_auth: require` and `optional`: psycopg 3.3.10 (libpq 18),
node-postgres 8.23.1 and pgJDBC 42.7.15 (OpenJDK 21). All three take the
certificate and key files as `sslcert` and `sslkey`, next to
`sslmode=require` or `verify-full` (pgJDBC also `ssl=true`;
node-postgres also `uselibpqcompat=true`, see above), and each logs in
with a certificate signed by a CA in `tls.client_ca_file` both after an
SSLRequest and with direct TLS. psycopg and node-postgres were tested
with a PKCS-8 PEM key (`BEGIN PRIVATE KEY`), pgJDBC with a PKCS-8 DER
key (a `.pk8` file). psycopg and pgJDBC refuse a key file that others
can read (tested at mode 0644: `private key file "..." has group or
world access`), so keep it at mode 0600; node-postgres does not check.
With `sslmode=disable` each reports the `FATAL 28000` text above, under
both modes.

| Driver | no certificate under `require` | a certificate from another CA |
|---|---|---|
| psycopg | `SSL error: tlsv13 alert certificate required` | `SSL error: tlsv1 alert unknown ca` |
| node-postgres | `... tlsv13 alert certificate required ... SSL alert number 116` | `... tlsv1 alert unknown ca ... SSL alert number 48` |
| pgJDBC | `The connection attempt failed.` (it writes its StartupMessage before it reads the alert) | sends no certificate whose issuer is not among the CAs snag asks for: refused as without one under `require` (event `client certificate required`), served without a certificate under `optional` |

### MySQL client TLS

With `mysql.client_tls: terminate` (and `tls.upstream: true`, and
`tls.cert_names`), a `mysql` proxy offers TLS in the server's greeting
(the `CLIENT_SSL` capability; the greeting is otherwise masked as with
`deny`). A client that answers with an SSLRequest gets a TLS handshake
with a certificate for `tls.cert_names` from the local CA (see
`tls.client` above for how the CA is read and the certificate made; the
proxy's `status.tls` shows its certificate), then logs in inside TLS,
and snag reads its statements decrypted. A client that does not ask for
TLS logs in and continues in plaintext on the same proxy. snag reaches
the server over TLS in both cases. With `terminate`:

- `tls.upstream: true` is required, so a password the client sends in
  cleartext inside TLS (`caching_sha2_password` full authentication) is
  sent on only inside TLS. A relay started without TLS to the server
  refuses every client with `ERROR 1043` before it connects to the
  server.
- Bytes that arrive together with the SSLRequest get `ERROR 1043 (08S01)
  snag: protocol violation: client sent data with its TLS request;
  nothing may come before TLS` and one `error` event, with no handshake,
  unless their first byte is that of a TLS handshake record. A
  ClientHello that arrives in the same write as the SSLRequest is
  accepted (MySQL has no answer to an SSLRequest, so clients send both at
  once). Other bytes that start that way, and bytes that are not TLS and
  arrive after the SSLRequest, go to the TLS handshake, which fails on
  them (one `error` event: `not TLS`, `timeout` when it waits for a
  record that never completes, `connection closed` when the client
  closes before the record completes, or `other` for a complete record
  that is not a ClientHello). Either way, plaintext sent early is never
  read as a MySQL packet. A second SSLRequest inside TLS gets `ERROR 1043`
  (`client requested TLS inside TLS`).
- The handshake must finish within 30 s, counted from the SSLRequest,
  and the client's whole login within the 60 s login limit of every
  `mysql` connection. The server's own login timeout (`connect_timeout`,
  10 s by default on mysqld and MariaDB) also runs, from accept, and
  covers the client's TLS handshake. When the server gives up during the
  handshake, snag closes the client without writing into the handshake,
  with one `error` event (`timeout`) if the client had sent part of its
  handshake and none if it sent nothing after the SSLRequest (unless an
  L4 fault is active on the connection, which gives the `timeout` event
  as on other terminating proxies); when the
  server gives up before the SSLRequest reaches snag, the connection ends
  as on a plaintext proxy, with no `error` event. TLS 1.2 or later, no
  ALPN (MySQL has none; what a client offers is ignored). snag opens the
  server connection at accept, to relay its greeting, so a client stalled
  in its handshake holds a server connection and, with `max_conns`, a
  slot until the server's `connect_timeout` or the 30 s end it,
  whichever comes first.
  `max_conns`, `accept_delay` and `refuse` act at accept. When snag stops
  or restarts the proxy, a connection still in its TLS handshake is
  closed at once; other connections get the usual 2 seconds.
- Every statement event (`pass` or `fault`) and `error` event after the
  handshake of a TLS session carries `tls` (`version`, `sni` when the
  client sent one); `conn_open`, `conn_close`, connection-level faults,
  the startup `fault` (it replaces the greeting, before any TLS) and the
  events of plaintext sessions have none. A failed handshake gives one
  `error` event, `client TLS handshake failed: <reason>`, and the client
  gets no MySQL error, only the TLS alert or a close. A client that sends
  an SSLRequest and closes before its ClientHello gives none, and so does
  a client that checks the certificate only after the handshake and then
  closes (the MariaDB client does).
- Authentication is relayed untouched, and every plugin works over TLS
  on both legs: `caching_sha2_password` full and fast authentication,
  `mysql_native_password` and MariaDB's `ed25519`. A plaintext client on
  the same proxy has the limits of `deny` with `tls.upstream`:
  `caching_sha2_password` full authentication fails (see [Pointing an
  application at snag](../README.md#pointing-an-application-at-snag)).
- Connection actions act on the encrypted bytes, as on other terminating
  proxies (see [L4 actions on TLS proxies](#l4-actions-on-tls-proxies)).
  Client certificates (`tls.client_auth: optional` or `require`,
  `tls.client_ca_file`) are refused on `mysql` proxies.

How clients behave against a `terminate` proxy whose `cert_names` hold
`localhost` (tested with the mysql 8.0 client and the MariaDB 11.4
client):

| Client setting | Result |
|---|---|
| mysql `--ssl-mode=PREFERRED` (the default) or `REQUIRED` | TLS, the certificate not checked |
| mysql `--ssl-mode=VERIFY_CA --ssl-ca=<root.pem>` | TLS; a root that is not snag's fails the handshake (`ERROR 2026`, one `error` event) |
| mysql `--ssl-mode=VERIFY_IDENTITY --ssl-ca=<root.pem>` | as `VERIFY_CA`, and the host must be one of `tls.cert_names` (`--host=localhost --protocol=TCP`); another name fails the handshake (one `error` event) |
| mysql `--ssl-mode=DISABLED` | plaintext session |
| MariaDB `--ssl --ssl-ca=<root.pem> --ssl-verify-server-cert` | TLS, the certificate checked, and the name for a host name (`--host=localhost`); on a loopback address such as `127.0.0.1` the MariaDB client does not check the name |
| MariaDB without `--ssl-ca`, host `127.0.0.1` | TLS: the MariaDB client does not check the certificate on a loopback address |
| MariaDB without `--ssl-ca`, a host name | refused by the client with `ERROR 2026 (HY000): TLS/SSL error: ...`: in front of mysqld at once (`unable to get local issuer certificate`), in front of MariaDB after the login (`Certificate verification failure: The certificate is NOT trusted.`), because MariaDB's check of an untrusted certificate through the password exchange cannot match the certificate snag presents. No `error` event. Give it the root |
| MariaDB `--skip-ssl` | plaintext session |

## mock

An `http` proxy with a `mock` block answers matching requests itself
instead of forwarding them, from responses written in the config or read
from fixture files. A proxy without an `upstream` answers every request
this way. Mocks stand in for the upstream; they are not faults, so rules
still apply on top of them (see [How mocks and rules combine](#how-mocks-and-rules-combine)).
[examples/mock-api.yaml](../examples/mock-api.yaml),
[examples/partial-mock.yaml](../examples/partial-mock.yaml) and
[examples/llm-stream-mock.yaml](../examples/llm-stream-mock.yaml) show
the three common setups.

```yaml
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18090
    upstream: ""                  # empty: every request is answered here
    mock:
      block_unmatched: false      # with an upstream: true answers unmatched requests too
      unmatched:                  # the answer to an unmatched request that is not forwarded
        status: 404
        body: "snag: no mock route matched\n"
        content_type: text/plain; charset=utf-8
      routes:                     # tried in order; the first enabled match answers
        - name: get-user
          enabled: true
          match:                  # method, path, host and headers only
            method: GET
            path: /users/*
            headers: { accept: "application/json*" }
          responses:              # served in order, each `times` times; the last repeats
            - status: 503
              times: 2
              headers: { Retry-After: "1" }
            - status: 200
              content_type: application/json
              template: true
              body: '{"path":"{{request.path}}","trace":"{{request.header.x-trace-id}}"}'
        - name: report
          match: { path: /reports/latest }
          responses:
            - content_type: application/json
              body_file: reports/latest.json   # a path under the files root
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `block_unmatched` | bool | `false` | `true`: a request no route matches gets the `unmatched` answer instead of going upstream. A proxy without an upstream always answers unmatched requests (the effective value is `true`); the stored value is kept as written, so adding an upstream later forwards them again. |
| `unmatched.status` | int | `404` | `200..599` (`0` = default). |
| `unmatched.body` | string | `snag: no mock route matched` and a newline | At most 4096 bytes, valid UTF-8. |
| `unmatched.content_type` | string | `text/plain; charset=utf-8` when the body is not empty | |
| `routes[].name` | string | required | `[a-z0-9][a-z0-9-]{0,62}`, unique within the proxy. |
| `routes[].enabled` | bool | `true` | A disabled route is skipped. |
| `routes[].match` | object | match anything | `method`, `path`, `host` and `headers`, with the meaning and glob rules of a rule's [match](#match). Any other match field is an error (`match.statement: not valid for mock routes`). |
| `routes[].responses` | list | required | `1..64` responses. |
| `responses[].status` | int | `200` | `200..599` (`0` = 200). 1xx statuses are refused. |
| `responses[].times` | int | `1` | `0..2147483647` (`0` = 1): how many hits in a row this response answers. On the last response it changes nothing: the last response repeats. |
| `responses[].headers` | map | | At most 64. `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `Proxy-Connection`, `TE` and `Trailer` are refused; values may not hold control characters other than tab. `Content-Type` here and `content_type` together are an error. |
| `responses[].content_type` | string | `text/plain; charset=utf-8` when the body is not empty | |
| `responses[].body` | string | `""` | At most 64 KiB, valid UTF-8. Binary content and larger bodies go in `body_file`. |
| `responses[].body_file` | path | | A file under the [files root](#files-root), served as it is (at most 8 MiB). Exclusive with `body`. |
| `responses[].template` | bool | `false` | Expand placeholders in `body` and in `X-*` header values (see [Templates](#templates)). |

A 204 or 304 response has no body: `body`, `body_file`, `content_type`
and `template` are errors with those statuses
(`responses[0].body: not allowed with status 204`). A `HEAD` request gets
the headers without the body.

**Sequences.** Each route counts its hits. Hit `n` (from 1) gets the first
response whose running total of `times` reaches `n`; after the end of the
list the last response repeats. A route keeps its count across commits as
long as its proxy, name, `match` and `responses` stay the same; editing
any of them, `snag mock reset` (`POST /v1/proxies/{name}/mock/reset`) or
a global reset (`snag reset`, `POST /v1/reset`) starts it over.
`snag mock ls` shows each route's hits and the response its next hit gets.
Which response a request gets depends only on the order requests arrive.

**Matching.** Routes are matched against the request as the client sent
it: request-side `set_headers` and `remove_headers` of rules do not change
what a route sees, and the trigger headers of `header` triggers are hidden
from routes and templates. A mocked request's body is never read.

### Templates

With `template: true`, `{{ NAME }}` placeholders (spaces inside the braces
are optional) are replaced once per request. `{{open}}` writes a literal
`{{`; a `}}` outside a placeholder is literal. Every other `{{` must start
a valid placeholder, and an unterminated one is an error. Substituted
values are never scanned again. There are no expressions, functions, time
or random values.

| Placeholder | Value |
|---|---|
| `request.method` | The request method. |
| `request.path` | The decoded URL path. |
| `request.host` | The request host, lower-cased, without the port. |
| `request.query.NAME` | The first value of query parameter NAME (`[A-Za-z0-9._~-]`, at most 128 characters), `""` when absent. |
| `request.header.NAME` | The header's values joined with `, `, `""` when absent. |
| `request.id` | snag's request ID. |
| `mock.route` | The route name. |
| `mock.hit` | The route's hit count for this request, from 1. |

A template cannot reflect a request header or query parameter whose
name a capture hides by default, or a header whose URLs it redacts
(see "What is always hidden" under [captures](#captures)). A header
placeholder is refused for `Authorization`, `Proxy-Authorization`,
`Cookie`, `Set-Cookie`, `Cookie2`, `Set-Cookie2`, `X-Api-Key`,
`Sec-WebSocket-Protocol`, `From`, `Forwarded`, `X-Forwarded-For`,
`X-Real-Ip`, `X-Client-Ip`, `True-Client-Ip`, `CF-Connecting-IP`, names
containing `token`, `secret`, `key`, `auth`, `password`, `session`,
`credential` or `signature`, and the headers whose URLs a capture
redacts: `Location`, `Content-Location`, `Referer`, `X-Original-Url`,
`X-Original-Uri`, `X-Rewrite-Url`, `X-Forwarded-Uri`,
`X-Envoy-Original-Path`, `X-Request-Uri`, `Destination`, `Link` and
`Refresh`. A query placeholder is refused for parameters named exactly
`code` or `sig`, or whose names contain `token`, `secret`, `key`,
`auth`, `password`, `session`, `credential` or `signature`. Either is a
load error:
`placeholder at byte 0: header "authorization" is sensitive and is never reflected`.
The check is by name only. It does not cover a credential the client
sends under another name, a capture's own `redact` names, values the
upstream echoes, or values a capture hides only because it hides the
whole URL (one over 64 KiB, or one that does not parse, such as a bad
`Host`): a capture records what a template or the upstream copies into
a response as sent (see [captures](#captures)).

Where templates are allowed:

- **Body:** an inline `body` with an explicit `content_type` of
  `application/json`, `application/*+json`, `text/plain` or
  `text/event-stream` (parameters such as `charset` are fine). Any other
  type is an error (`template: not allowed with content_type text/html`).
  A `body_file` is never templated.
- **Headers:** values of headers whose names start with `X-`, except
  `X-Content-Type-Options`, `X-Frame-Options` and `X-XSS-Protection`. A
  `{{` in any other header of a templated response is an error
  (`headers.Location: templates are only allowed in X-* headers; write {{open}} for a literal {{`).
- At most 64 placeholders per response.

Escaping. Each value is first cut to 1024 bytes (at a character boundary;
invalid UTF-8 becomes U+FFFD), then escaped so that it can never add
markup, JSON structure, an event-stream field or a header line:

- JSON bodies: the value is escaped as the inside of a JSON string, with
  `<`, `>`, `&`, `'` and `"` written as `\u` escapes. Placeholders that
  carry request data must therefore sit inside a JSON string literal
  (`"{{request.path}}"`); outside one they are an error
  (`placeholder at byte 5: must be inside a JSON string ("...")`).
  `request.id`, `mock.route` and `mock.hit` may stand outside quotes, for
  example as a number.
- `text/plain` and `text/event-stream` bodies: there is no lossless
  escape, so CR, LF, other control characters and DEL are removed and
  each of `<`, `>`, `&`, `'` and `"` becomes U+FFFD.
- `X-*` headers: control characters other than tab are removed, `<`,
  `>`, `&`, `'` and `"` become U+FFFD, and the value is cut to 8192 bytes.

A templated response always carries `X-Content-Type-Options: nosniff`, and
its `Content-Type` and `nosniff` header are restored if a rule's
`set_headers` or `remove_headers` changed them (the event notes
`mock: content-type kept on templated response`).

### How mocks and rules combine

- The `Host` check of `http` proxies runs first, for mocked requests too
  (`allow_remote: true` turns it off for mocks as well).
- Rules are evaluated before a mock answers: `delay` waits, and `abort`,
  `rate_limit` and `drop` answer the request themselves (the route's hit
  count does not move). Response actions (`truncate`, `corrupt_body`,
  `json_mutate`, `delay_body`, `set_headers`, the `sse_*` actions) apply to
  a mocked response as to an upstream one, so a mocked
  `text/event-stream` body can be cut or slowed with the event-stream
  actions, without a real provider.
- Panic mode bypasses rules, not mocks: mock routes keep answering.
- A mocked request that no rule acted on is a `pass` event; mocks never
  count as faults or upstream errors.
- A mocked 429 or 503 with `Retry-After` arms the
  [Retry-After checker](#retry_after) like an upstream response.

Editing a `mock` block never restarts the proxy's listener, so open
connections are kept (unless its `tls.client_ca_file` changed on disk;
see [Proxies](#proxies)). A `body_file` is
read when the config is loaded and again only when a commit adds a route
that names it or changes the `responses` of such a route; toggling,
rematching, moving or deleting a route, and re-sending an identical block,
read nothing, so an edited fixture is served only after
`snag mock reload` (`POST /v1/proxies/{name}/mock/reload`) or such an
edit. A fixture deleted from disk keeps being served and does not fail
commits that read nothing; adding a route that names it, changing the
`responses` of one, or `snag mock reload` fails until it is back. Reads
happen outside the engine's lock, one batch at a time, and wait at most
5 seconds: a slow or hung filesystem fails the change (API 503
`reading mock files timed out`, or `reading mock files: another read is
still in progress`) but never blocks other changes, rule expiry or panic
mode.

`snag export`, `GET /v1/config` and `snag import` carry `mock` blocks
unchanged; a `body_file` stays a path. Importing a config whose fixtures
are missing on that host fails at the first reference
(`...body_file: cannot read: ...`).

## Files root

`body_file` paths are read from one directory, the files root, chosen when
snag starts. A config, or an API client, can name a file in it but cannot
choose the directory.

- `snag up`, `snag run` and `snag validate` take `--files-root DIR`.
- Without it, the directory `snag-files` next to the `-c` file is used
  when it exists. With `-c -` (stdin), or for `snag up` and `snag run`
  without a config, there is no default; `snag validate` without `-c`
  reads `snag.yaml` and uses the `snag-files` next to it.
- Otherwise there is no files root, and a `body_file` is refused:
  `...body_file: no files root (create <config dir>/snag-files or start snag with --files-root DIR)`.
- `GET /v1/state` (`files_root`) and `snag mock ls` show the root in use.
  A directory created after the start is not picked up; restart snag.

The chosen directory is refused, and snag does not start (`snag up` and
`snag validate` exit 1, `snag run` exits 125), when it is:

| Refused | Message |
|---|---|
| a symbolic link (its parent directories may be links) | `files root DIR: must not be a symbolic link` |
| not a directory | `files root DIR: not a directory` |
| world-writable (sticky or not) | `files root DIR: must not be world-writable` |
| `/` | `files root /: must not be the filesystem root` |
| the home directory or a directory that contains it | `files root DIR: must not be the home directory or contain it` |

Its owner is not checked (in a container the mounted directory often
belongs to a host user).

A `body_file` path must be relative, at most 1024 bytes of valid UTF-8,
without NUL or backslash, and stay inside the root
(`must be a relative path inside the files root`). No path component may
be empty, start with a dot (so `.env` and `.git/...` are refused) or end
with a dot or space, or contain `~` followed by a digit (a Windows short
name). Paths ending in `.har` are refused (`HAR files are never
served`). These checks need no filesystem, so `POST /v1/validate` never
reads a fixture.

The file is opened through the root, so neither `..` nor a symbolic link
can leave it, without waiting on a FIFO, and must be a regular file
(`...body_file: cannot read: NAME: not a regular file`) of at most 8 MiB.
A config may name at most 256 distinct files and 64 MiB of them in total.

Put only fixtures in the files root: any file there can be served to
whoever reaches the proxy port, and to any web page when a mock or a rule
adds an `Access-Control-Allow-Origin` header.

## rules

```yaml
rules:
  - name: pg-deadlock
    proxy: pg-main
    enabled: true
    match: { statement: '^\s*update\b' }
    trigger: { percent: 5 }
    scope: rule
    actions:
      - pg_error: { preset: deadlock_detected }
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | `[a-z0-9][a-z0-9-]{0,62}`, unique among rules. |
| `proxy` | string | required | A proxy name, or `"*"` for every proxy whose protocol supports the rule. |
| `enabled` | bool | `true` | Disabled rules stay in the config and keep their counters. |
| `match` | object | match everything | See [match](#match). |
| `trigger` | object | always | See [trigger](#trigger). |
| `scope` | string | `rule` | See [scope](#scope). |
| `actions` | list | required | 1 to 8 actions, applied in order. See [actions](#actions). |
| `ttl` | duration | none | `10ms`..`168h`. The rule is deleted this long after the config is applied. Not stored: it becomes `expires_at`. See [Expiry](#expiry). |
| `expires_at` | timestamp | none | When the server deletes the rule. When written, at most 168h ahead. See [Expiry](#expiry). |

Phases. Every action runs in one phase: `conn` (once per client connection:
the connection-level actions), `request` (once per HTTP request or gRPC
call), `statement` (once per Postgres statement execution and once per
inspected MySQL statement execution), `command`
(once per inspected Redis command) or `startup` (once per Postgres
connection startup, before authentication completes, and once per
accepted Redis or MySQL connection, before anything is read from it, or,
on a `redis` proxy with `tls.client: terminate`, right after the TLS
handshake).
All actions of a rule must run in the same phase. Split a rule in two to
combine, say, `latency` and `abort`. Match fields and triggers that need
another phase are errors.

Protocols. Every match field, trigger and action names the protocols it
supports. On a named proxy, anything its protocol does not support is an
error (`not supported for protocol pg (proxy "pg-main"); supported: http|grpc`).
On `"*"`, at least one protocol must support the whole rule, and the rule
then applies only to proxies of those protocols.

Order. Rules are evaluated in list order. Every rule that matches and
triggers fires, and its actions are applied in rule order, then action
order. When several connection-level rules set the same parameter on a
connection, the later rule wins, except `latency` (and its jitter) and
`accept_delay`, which add up.

Counters, random generators and rate-limit buckets survive an edit of a
rule as long as its name, trigger, scope and the global seed are unchanged.
For example, moving the `delay.ms` slider does not restart "every 4th"
counting. `snag reset` (`POST /v1/reset`) disables every rule and starts
all counters from zero.

### Expiry

A rule with a `ttl` or an `expires_at` is deleted by the server when its
deadline passes, so a fault added for one test cannot outlive it.

```yaml
rules:
  - name: flaky-checkout
    proxy: web
    ttl: 10m          # deleted ten minutes after this config is applied
    actions:
      - abort: { status: 503 }
```

- `ttl` is resolved when the config is applied (at start, on import, or
  when the rule is added or changed through the API): the rule gets
  `expires_at` = now + `ttl`, rounded up to the millisecond, and the `ttl`
  itself is dropped. `snag export`, `GET /v1/config` and every rule the API
  returns show `expires_at` only.
- When a rule has both, `ttl` wins and replaces `expires_at`.
- A deadline written by a change (a `ttl`, or an `expires_at` that is new or
  differs from the running rule's) may be at most 168h ahead. A deadline
  already on a running rule is not checked again. `snag validate` warns on
  stderr about an `expires_at` more than 168h ahead.
- At the deadline the rule is deleted like `snag rule rm` would: the rule
  set version goes up by one and one `config` event records it, with the
  detail `expire vN: deleted NAME (ttl reached)` and an applied entry
  `{rule: NAME, action: expire}` per deleted rule. Disabled rules expire
  too, and panic mode does not pause expiry. Rules whose deadlines are less
  than 100 ms apart may be deleted together, in one change.
- Replacing a rule (`PUT /v1/rules/NAME`, the dashboard and TUI editors)
  without `ttl` and without `expires_at` keeps its deadline. To make a rule
  permanent again, write `expires_at: null` (`snag rule set NAME
  expires_at=null`). To give it a new deadline, write a `ttl` or an
  `expires_at` (`snag rule set NAME ttl=10m`).
- An exported config is a snapshot. Rules whose deadline has passed when it
  is applied again are dropped: `snag import` and `PUT /v1/config` list them
  as `expired`, `snag up` logs `rule expired before start; dropped` for each
  one, and `snag validate` warns about them on stderr.
- Deadlines are wall-clock times, so setting the system clock forward can
  end any rule early. Setting it back delays rules whose deadline was
  written as `expires_at` (through the API, `snag rule set
  expires_at=...`, `snag import` or the file `snag up` started with). A
  rule that this server gave a deadline from a `ttl` also counts down on
  the monotonic clock and is deleted at whichever comes first, so setting
  the clock back does not keep it alive longer. After a restart only the
  wall-clock `expires_at` counts.
- Like the [`window`](#trigger) trigger, expiry depends on time rather than
  on the traffic. With the same seed, the same traffic gets the same
  decisions as long as it is sent before or after a deadline, but the
  request that happens to arrive right at a deadline may or may not see the
  rule.

## match

All fields are optional. All set fields must match (AND).

| Field | Protocols | Semantics |
|---|---|---|
| `method` | http | HTTP method, compared case-insensitively. |
| `path` | http | Glob on the URL path (no query string). |
| `host` | http | Case-insensitive glob on the `Host` header, port removed. Unless the proxy sets `allow_remote: true`, only IP addresses, `localhost`, names under `.localhost` and, over TLS, the proxy's DNS `tls.cert_names` reach the rules (others get `421`). |
| `headers` | http, grpc | Map of header name to glob on its value. Names are case-insensitive; every listed header must be present and match. For gRPC these are the request metadata (repeated keys joined with `", "`). At most 64 entries per rule. |
| `grpc_service` | grpc | Glob on `pkg.Service` of `/pkg.Service/Method`. |
| `grpc_method` | grpc | Glob on `Method` of `/pkg.Service/Method`. |
| `redis_command` | redis | Case-insensitive glob on the command name as Redis names it: lower-case, with `\|` between a command and its subcommand (`get`, `config\|set`, `client\|kill`). A command snag's table does not know is matched by its own lower-cased name. Printable ASCII without spaces only. |
| `redis_key` | redis | Case-sensitive glob; matches when any examined key of the command matches (at most 64 keys, all within the first 64 KiB of the command). A command without keys never matches. Each byte that is not valid UTF-8 counts as one character for `?`, and a literal U+FFFD in the pattern matches any such byte. |
| `redis_category` | redis | One Redis ACL category, without `@` (`write`, `read`, `string`, ...): the command must belong to it. A command snag's table does not know belongs to none. The categories are those of Redis 7.0: `admin`, `bitmap`, `blocking`, `connection`, `dangerous`, `fast`, `geo`, `hash`, `hyperloglog`, `keyspace`, `list`, `pubsub`, `read`, `scripting`, `set`, `slow`, `sortedset`, `stream`, `string`, `transaction`, `write`. |
| `statement` | pg, mysql | Go RE2 regular expression, matched case-insensitively against the statement text (Postgres: a simple-protocol Query, or the Parse of the prepared statement being executed; MySQL: a COM_QUERY's whole text, multi-statements included, or the text the executed statement was prepared from). Unanchored: use `^` to anchor. At most 4096 bytes. Only the first 16 KiB of a statement are matched (cut back to a UTF-8 character boundary); on longer statements `$`, `\z` and `\b` see the cut point as the end of the text, and text after it never matches. The distinct statement patterns of a config share limits on length, wide character ranges and compiled size (see [Limits](#limits)). |
| `direction` | any (conn phase only) | `up` (client to upstream), `down` or `both`. Not a filter: it sets the default direction of `latency`, `bandwidth`, `limit_data` and `corrupt_bytes` actions that do not set their own, and the direction of `slicer` and `stall`. Default `both`. |

Globs: `*` matches any run of characters (including none and including
`/`), `?` matches exactly one character, everything else is literal. There
are no character classes or escapes. A glob is at most 1024 characters.
Matching is linear in the input.

Literal globs (`/health`), prefix globs (`/v1/*`), suffix globs
(`*.json`) and `*` are compared directly and match values of any length.
Every other glob (one with `?`, a `*` inside the pattern or at both ends,
and every `host` and `redis_command` glob, which are case-insensitive)
runs a small automaton
whose cost is the value length times one *word* per 64 pattern
characters. Such a glob is matched only against values of at most 64 KiB:
a longer path, host or header value does not match it. The distinct
automaton globs of a config may use at most 4096 words together, counted
once for each field they are on (`path`, `host`, `grpc_service`,
`grpc_method`, `redis_command`, `redis_key`, or a header name,
case-insensitive); identical globs on the
same field, such as a YAML alias reused by many rules, count and match
once per request. A short glob such as `/users/*/orders` is one word.

```yaml
match: { method: POST, path: "/v1/orders*" }
match: { host: "*.internal", headers: { x-tenant: "acme" } }
match: { grpc_service: "inventory.v1.*", grpc_method: "Get*" }
match: { statement: '^\s*(insert|update|delete)\b' }
match: { redis_command: get, redis_key: "session:*" }
match: { redis_category: write }
```

Protected Redis commands. The commands that set up a connection or open a
transaction, `auth`, `hello`, `select`, `reset`, `quit`, `multi`,
`client|setname` and `client|setinfo`, are matched only by a rule whose
`redis_command` is exactly that name (no `*` or `?`). A glob such as `*`,
a `redis_category` or a rule without `redis_command` never matches them
and does not count them, so a catch-all rule cannot break logins or make
a transaction's commands run one by one. Other match fields, such as
`redis_key`, still apply to them.

## trigger

At most one kind may be set. No trigger means `always`.

| Trigger | Value | Fires |
|---|---|---|
| `always: true` | must be `true` | on every matching event |
| `percent: P` | float `0..100` | with probability P/100, drawn from the rule's seeded generator |
| `every_nth: N` | int `1..2^53` | on the Nth, 2Nth, 3Nth ... matching event |
| `first_n: N` | int `1..2^53` | on the first N matching events |
| `after_n: N` | int `0..2^53` | on event N+1 and every one after it |
| `header: NAME` | header name | only on requests that carry the header (http and grpc; request phase) |
| `window: { on: D, off: D }` | durations | during the first `on` of every `on + off` period, measured from when the rule was created. `on` is `> 0` and at most `24h`; `off` is `0..24h` (`0` = always on). |

Decisions are deterministic for a given seed and arrival order.
Wall-clock features are outside this promise, like the `window` trigger:
rule `ttl`/`expires_at` and panic `ttl` (which requests see a rule before
it expires, or before timed panic mode ends); the Retry-After checker
(whether a retry is early depends on timing, and with `refault` an early
retry skips rule evaluation, so later counters and random draws shift);
`sse_disconnect` (where the time-based cut lands); and SSE pass-through
for lack of buffer budget (it depends on other concurrent streams). SSE
drop, duplicate, jitter, truncate and error placement are deterministic.
snag's span IDs and the trace IDs of the traces it starts (with an
[otel](#otel) block) are random and differ between runs; a continued
trace keeps the caller's trace ID and parent span ID. They never influence
decisions.
On Redis connections: which commands are inspected once more than 1024
await their replies on one connection (it depends on how fast replies
arrive), when a `redis_delay` ends early because panic mode turned on or
its rule went away, and decisions abandoned when the server sends a reply
snag did not expect.
On MySQL connections: startup-phase rules are decided when a connection
is accepted, so port probes and pool warm-up connections consume their
counts; whether an execute of a prepared statement is inspected at all
depends on the connection's history (statements forgotten when its table
is full, saved parameter types, long data), and a command that switches
the connection to a plain relay stops its events, so later counters
shift; whether the client sees the injected error or an error of the
server's own depends on the server; and a `mysql_delay` ends early when
panic mode turns on or its rule changes or goes away (a scenario phase
change included), at a moment that depends on timing.

Counting triggers (`every_nth`, `first_n`, `after_n`) count only events
that pass the rule's proxy, protocol, phase and match checks, in the
counter selected by [scope](#scope).

Header triggers. The header is removed from every request forwarded
upstream on the proxy, whether or not the rule fired. Its value can
override the rule's parameters, like Envoy's fault headers:
`abort=503` sets the `abort` status (HTTP, 100..599) or gRPC code (0..16),
and `delay=2000` sets `delay.ms`. Several values are separated by commas
(`abort=503, delay=100`). Unknown keys and out-of-range values are ignored.
Headers that carry protocol framing cannot be trigger headers: `host`,
`content-length`, `transfer-encoding`, `connection`, `keep-alive`,
`proxy-connection`, `te`, `trailer`, `upgrade`, `content-type`,
`content-encoding`, `expect` and every `grpc-*` name. While an
[otel](#otel) block propagates trace context, `traceparent` and
`tracestate` cannot be trigger headers either.

```yaml
trigger: { every_nth: 4 }
trigger: { percent: 2.5 }
trigger: { header: x-snag-fault }        # curl -H 'x-snag-fault: abort=503' ...
trigger: { window: { on: 30s, off: 90s } }
```

## scope

Selects the counter used by `every_nth`, `first_n`, `after_n` and the
bucket used by `rate_limit`.

| Scope | Counter |
|---|---|
| `rule` | one counter for everything the rule sees (default) |
| `route` | one counter per route: `METHOD /path` for HTTP, `/pkg.Service/Method` for gRPC, the statement fingerprint for Postgres and MySQL, the command name for Redis (`get`, `config\|set`; every command snag's table does not know shares the route `unknown`). Only for request-, statement- and command-phase rules. |
| `connection` | one counter per client connection |

Route and connection counters (and `rate_limit` buckets) are bounded: a
rule keeps at most 4096 routes and 16384 connections, and all rules of a
config together at most 16384 routes and 65536 connections. When a rule
or the config is full, the least recently used route or connection is
forgotten, and its counter starts over the next time it is seen. A
connection's entries are also dropped when it closes.

## actions

Each action is an object with exactly one key, the action kind, whose value
holds the parameters. Actions without parameters can also be written as a
bare string:

```yaml
actions:
  - delay: { ms: 3000, jitter_ms: 200, dist: normal }
  - drop          # same as "- drop: {}"
```

Times are milliseconds unless the name says otherwise. Every millisecond
value is limited to `0..3600000` (one hour).

### Connection actions (L4)

Phase `conn`, every protocol. They are decided once per client connection
(at accept, or for a rule added later, the first time the connection sees
the new rule set). After that their parameters follow every edit of the
rule, and disabling or deleting the rule or panic mode removes the effect
from open connections. That includes bytes already being delayed: when
`latency`/`jitter` change, a delayed chunk (and a FIN behind it) gets a
fresh delay under the new values, counted from when it was read, and is
released at the earlier of the old and the new time; a `slicer` pause or a
`slow_close` in progress ends early when its value is lowered or removed.
Changes are noticed within the poll interval. Raising a value never
extends a delay already under way. With `pg` or `mysql` `client_tls:
passthrough` these are the only actions allowed.

| Action | Parameters | Effect |
|---|---|---|
| `latency` | `ms` (number), `jitter_ms` (number, default 0), `dist` (`uniform` default, or `normal`), `direction` | Delays every chunk by `ms` in each selected direction (so `ms: 100` with `both` adds about 200 ms to a request/response round trip). Jitter is uniform in `[-jitter_ms, +jitter_ms]` or normal with standard deviation `jitter_ms`; the result is clamped at 0 and rounded to whole milliseconds. Order is preserved. |
| `bandwidth` | `kbps` (number, `> 0`, at most 100,000,000), `direction` | Caps throughput per selected direction; 1 Kbps = 1000 bits/s. |
| `slicer` | `avg_bytes` (`1..1048576`), `var_bytes` (`0..avg_bytes`, default 0), `delay_us` (microseconds, default 0) | Splits each chunk into writes of `avg_bytes +/- var_bytes` with `delay_us` between them. Direction from `match.direction`. |
| `stall` | `after_ms` (default 0), `close_after_ms` (default 0) | Stops forwarding `after_ms` after the connection starts (or after the rule starts applying to it) while keeping the connection open; closes it `close_after_ms` later (`0` = never). Direction from `match.direction`. |
| `reset_peer` | `after_ms` (default 0) | Resets the client connection with a TCP RST `after_ms` after the connection starts (or the rule starts applying). |
| `slow_close` | `ms` | Delays every close or half-close of the client connection by `ms`. |
| `limit_data` | `bytes` (`>= 0`; `0` = no limit), `direction` | Closes the connection after `bytes` were forwarded in a selected direction. |
| `corrupt_bytes` | `percent` (`0..100`), `direction` | Flips one random byte in `percent`% of the chunks. |
| `refuse` | none | Closes the connection right after accept. |
| `accept_delay` | `ms` | Waits `ms` after accept before handling the connection. |
| `profile` | `name` (a network preset) | Expands to `latency` of RTT/2 in both directions, plus `bandwidth` at the profile's down rate in direction `down` and at its up rate in direction `up`. See [Presets](#presets). |

`direction` is `up`, `down` or `both`. When an action does not set it,
`match.direction` applies, else `both`. `refuse` and `accept_delay` only act
at accept time. A rule that starts applying to a connection later
contributes only its shaping actions.

### L4 actions on TLS proxies

On a proxy with `tls.client: terminate` (or `pg.client_tls: terminate`,
or `mysql.client_tls: terminate`) the connection actions act on the encrypted bytes, below TLS:

- `latency`, `bandwidth`, `slicer`, `stall`, `limit_data`, `corrupt_bytes`,
  `reset_peer` and `slow_close` see ciphertext. `corrupt_bytes` therefore
  makes the TLS layer fail (a `bad_record_mac` alert) instead of delivering
  corrupted payloads; `limit_data` and the byte counts of `conn_close`
  count TLS bytes.
- The handshake runs through them too, and must finish within 30 s
  including the injected time. A TLS 1.3 handshake crosses the connection
  three times (the ClientHello in, the server's flight out, the client's
  Finished in):
  - `latency: {ms: 6000}` delays each crossing by 6 s, so the handshake
    takes about 12 to 18 s and the request still succeeds.
  - `bandwidth` is applied in whole kbps, at least 1 (125 bytes/s). The
    server's flight is the certificate chain (leaf and intermediate, about
    1 KB) plus handshake overhead, about 1.4 KB in all; a client that
    offers a post-quantum hybrid key share (Go 1.24 and later, current
    browsers) adds about 1.2 KB to its ClientHello and the server about
    1.1 KB to its answer, so the flight is about 2.5 KB. At 1 kbps in
    direction `down` that takes about 20 s (about 12 s without the hybrid
    key share), so the handshake finishes. With direction `both` (the
    default) the ClientHello (about 1.5 KB with the hybrid key share)
    takes about 12 s more, so such a client's handshake exceeds 30 s and
    fails.
  - A `stall`, or shaping that keeps the handshake past 30 s, fails it with
    one `error` event of class `timeout`, with the suffix ` (an L4 fault
    was active on this connection)` when any L4 fault acted on the
    connection. The suffix, and the event, also appear for a client that
    sent nothing when any L4 fault was counted on its connection, a stall
    in direction `down` included. When the L4 layer ends the connection
    first (a stall's `close_after_ms`, `reset_peer`, `limit_data`), its
    own report is the only event.
  - On a `redis` proxy the 30 s start when the client's first byte gets
    through the L4 layer, so a client that sends nothing, or whose first
    byte a `stall` holds, gets no `timeout` event. The connection stays
    open until the client closes it, as on a plaintext `redis` proxy; a
    `stall` holds the client's close as it holds its bytes, so then the
    connection stays until the stall ends or its `close_after_ms` closes
    it.
  - On a `mysql` proxy the 30 s start at the client's SSLRequest, after
    the greeting crossed the L4 layer; a client that never sends an
    SSLRequest stays a plaintext session. The server's `connect_timeout`
    (10 s by default) counts from accept and covers the greeting, the
    handshake and the login, so the `latency` and `bandwidth` examples
    above do not hold unless it is raised: with `latency: {ms: 6000}` the
    server gives up before the SSLRequest reaches snag, and the client
    sees a close with no `error` event.
- Handshake bytes, ciphertext and certificate serials are random, so with
  a fixed `seed` which bytes an action hits is reproducible but which TLS
  record they belong to, and so the effect, is not. Rule decisions on the
  decrypted requests are unaffected.

### HTTP and gRPC actions

Phase `request`, once per HTTP request or gRPC call, before the request is
forwarded.

| Action | Protocols | Parameters | Effect |
|---|---|---|---|
| `delay` | http, grpc | `ms`, `jitter_ms` (default 0), `dist` (`uniform` default, or `normal`) | Waits before forwarding. If the client goes away during the wait, nothing is forwarded. |
| `abort` | http, grpc | HTTP: `status` (`100..599`), `body` (at most 1 MiB), `content_type`, `headers` (map), `retry_after_s` (`0..86400`, sets `Retry-After`). gRPC: `code` (`0..16`), `message` (at most 4096 bytes, no line breaks). | Answers without contacting the upstream. gRPC answers are trailers-only: HTTP 200, `content-type: application/grpc`, `grpc-status`, `grpc-message`. `status` is required on http proxies and `code` on grpc proxies; a `"*"` rule needs at least one. |
| `rate_limit` | http | `requests` (`1..10^9`), `per` (duration, `> 0`, at most `24h`), `status` (default 429), `retry_after_s` (default: seconds until the next token, at least 1) | Token bucket with burst `requests`, refilled at `requests` per `per`. Requests over the limit are answered with `status` and `Retry-After`; requests under it pass. The bucket follows the rule's [scope](#scope). At most one per rule. |
| `delay_body` | http | `after_bytes` (`>= 0`), `ms` | Pauses the response body for `ms` once `after_bytes` bytes were sent (no pause if the body ends first). |
| `truncate` | http | exactly one of `fraction` (`>= 0` and `< 1`) or `bytes` (`>= 0`); `fix_length` (default false) | Cuts the response body. Without `fix_length` the original framing is kept and the connection is closed after the cut (the client sees an unexpected EOF). With `fix_length` the response is consistent: `Content-Length` is the cut length, or the chunked body ends cleanly. |
| `corrupt_body` | http | `percent_bytes` (`0..100`) | Flips each response body byte independently with probability `percent_bytes`/100. |
| `json_mutate` | http | `set` (map of path to any JSON value), `delete` (list of paths); at least one | Edits JSON response bodies (`application/json` or any `+json` type). Paths are dot paths: `a.b[0].c`, `[2].name`. `set` creates missing object keys; array indexes must exist. The body is re-encoded (keys sorted). Compressed or invalid JSON bodies, and documents with more than 262,144 values, pass through unmodified with an `error` event. |
| `set_headers` | http, grpc | `request` (map), `response` (map); at least one | Sets headers on the forwarded request and on the response. `request.Host` sets the `Host` (HTTP) or `:authority` (gRPC) sent upstream. For gRPC, response trailers are not edited. |
| `remove_headers` | http, grpc | `request` (list), `response` (list); at least one | Removes headers. |
| `drop` | http | none | Closes the client connection without a response (TCP reset). |
| `deadline` | grpc | `ms` (default 0) | Waits until the call's `grpc-timeout` has elapsed (or `ms` when the call has none), then answers `DEADLINE_EXCEEDED` (4) without contacting the upstream. With neither, the answer is immediate. |
| `reset_stream` | grpc | none | Resets the call's HTTP/2 stream (RST_STREAM, INTERNAL_ERROR). Clients report `INTERNAL`. Other calls on the connection are unaffected. |

Header names must be valid HTTP tokens. Values are at most 8192 bytes,
without CR, LF or NUL.

Buffered body actions (`json_mutate`, and `truncate` by `fraction` on a
body of unknown length) are limited to 8 MiB per response, and that buffer
is held until the client has read the response. A larger body is
passed through unmodified and an `error` event is emitted. `json_mutate`
also passes through, with an `error` event, documents with more than
262,144 values (opening brackets, commas and colons outside strings, plus
one), because the decoded document takes far more memory than its bytes.
One mutation can use about 65 MiB. At most 4 documents with 16,384 or more
values, or of 1 MiB or more, are decoded at once in the whole process;
other responses wait for a slot. Body actions do
not apply to responses without a body (HEAD, 1xx, 204, 304) or to 101
Switching Protocols.

```yaml
rules:
  - name: outage
    proxy: web
    trigger: { percent: 10 }
    actions:
      - abort: { status: 503, body: "simulated outage", retry_after_s: 2 }

  - name: grpc-unavailable
    proxy: inventory-grpc
    actions:
      - abort: { code: 14, message: "simulated outage" }    # UNAVAILABLE

  - name: throttle
    proxy: web
    actions:
      - rate_limit: { requests: 10, per: 1s }

  - name: break-json
    proxy: web
    match: { path: "/v1/users/*" }
    actions:
      - json_mutate:
          set: { "user.name": null, "items[0].price": -1 }
          delete: [ "meta" ]

  - name: partial-body
    proxy: web
    trigger: { every_nth: 10 }
    actions:
      - truncate: { fraction: 0.6 }
```

### Event-stream (SSE) actions

Phase `request`, protocol `http`. They change a server-sent event stream
(`text/event-stream`), such as the token stream of an LLM API, one event
at a time.

| Action | Parameters | Effect |
|---|---|---|
| `sse_truncate` | `after_events` (required, `0..1,000,000`), `end` (`clean` or `abort`, default `abort`) | Ends the stream after `after_events` data events were sent. |
| `sse_disconnect` | `after_ms` (`1..3600000`), `end` (default `abort`) | Ends the stream `after_ms` after the response headers arrived, on an event boundary: a partly received event is not sent. |
| `sse_delay` | `first_ms`, `each_ms`, `jitter_ms` (all default 0; `first_ms` or `each_ms` above 0), `dist` (`uniform` default, or `normal`) | Holds back the first data event by `first_ms` and every later one by `each_ms`, plus jitter (uniform in `[-jitter_ms, +jitter_ms]` or normal with standard deviation `jitter_ms`, clamped at 0). |
| `sse_drop` | exactly one of `percent` (`0..100`) or `every_nth` (`1..2^53`) | Leaves data events out. |
| `sse_duplicate` | exactly one of `percent` or `every_nth` | Sends data events twice in a row. |
| `sse_strip_done` | `markers` (list of `done`, `message_stop`, `response.completed`; default `[done, message_stop]`; an empty list is invalid) | Removes the end-of-stream events: `done` is `data: [DONE]` (OpenAI Chat Completions), `message_stop` and `response.completed` are events of that name (Anthropic Messages, OpenAI Responses). |
| `sse_error` | `provider` (required: `openai`, `openai-responses` or `anthropic`), `after_events` (`0..1,000,000`, default 0), `end` (default `clean`), `type`, `code`, `message` (valid UTF-8, at most 4096 bytes) | After `after_events` data events, sends the provider's error event, then ends the stream. |

`end: clean` ends the chunked body normally; `end: abort` closes the
connection without the final chunk, so the client sees an unexpected EOF:

| Action | Default `end` |
|---|---|
| `sse_truncate` | `abort` |
| `sse_disconnect` | `abort` |
| `sse_error` | `clean` |

For a client that reads the body until the connection closes (an HTTP/1.0
client, which gets no chunked encoding) both ends look the same.

When to expect it. A rule with an `sse_*` action that fires removes
`Accept-Encoding` from the forwarded request, so the upstream answers
uncompressed. The actions then apply only to a `2xx` response with a body,
a `Content-Type` of `text/event-stream` and no `Content-Encoding` other
than `identity`; a compressed stream passes through untouched (the event
records `passthrough: encoded`). Other responses are not touched. An
engaged stream loses its `Content-Length` and is sent chunked.

Events. The stream is parsed as browsers parse it: lines end in LF, CR LF
or CR, a blank line ends an event, a leading byte order mark is ignored.
An event with a `data:` line is a data event; comments (`: ping`) and
events without data pass through as they come and count for nothing.
Events are forwarded byte for byte; only whole events are left out,
repeated or held back.

Byte order mark. A client ignores a byte order mark only at the very
start of the stream. The stream's leading mark, and a mark that comes to
lead the body, are written only there. The stream's leading mark is sent
once, on its own, at the start of the body: before a first event that
`sse_delay` holds back, and also when that event is dropped or stripped.
A duplicate of the first event is sent without it. When the events
before a later event that starts with a mark are dropped or stripped,
that event comes to start the body: it is read the way a client reads it
there, without the mark (a data event if it then has a `data:` line,
counted and acted on like any other), and the mark goes out first, on
its own. If the mark is alone on the event's first line, a client reads
the mark and that line's end as a blank line (no event), so they go out first
together, and the rest is the same event it was. A mark at the start of
a later event that does not lead the body is forwarded as sent: a client
reads it as part of a field name, and snag counts it the same way. One
case is left: when an event that starts with a mark has not been read
yet and the rest of the stream passes through (see Limits and While a
stream is open) right after all the events before it were dropped or
stripped, it starts the body with its mark and a client reads it as an
event that the counts leave out, as they leave out every passed-through
event.

Combining. Only the first fired action of each kind applies. For each data
event, in order: `sse_strip_done`, then `sse_drop`, then `sse_duplicate`,
then `sse_delay`. `after_events` counts data events sent to the client: a
duplicated event counts once, dropped and stripped events do not count.
When `sse_error` and `sse_truncate` are due at the same count, the error
event is sent first and the error's `end` applies. A cut due after the
upstream already finished its stream changes nothing and does not count as
applied, except an `sse_disconnect` cut that discards an event still held
back by `sse_delay`: that cut applies with its `end`.

Body actions see what the event-stream actions produced: `corrupt_body`,
`truncate` by `bytes` and `delay_body` apply to the stream as the client
receives it, injected error events included. The event-stream cuts land
on event boundaries; to cut inside an event, use `truncate: { bytes: N }`.
An event, duplicate or injected error that `truncate` cuts off before its
first byte is not counted as sent or applied, and a `truncate` that ends
on an event boundary does not wait out the next event's `sse_delay`. Such
a `truncate` counts as applied when the upstream sent more bytes, even if
the event-stream actions would have left all of them out; the stream then
ends the way the `truncate` ends (without `fix_length`, the connection is
closed without the final chunk), even though the client received every
byte it would have received without the `truncate`.
`truncate` by `fraction` does not apply to an engaged stream
(its length is unknown); the event notes it. `json_mutate` does not apply
(the body is not JSON).

Limits. One event may use at most 1 MiB of buffer, and all streams of the
process together at most 64 MiB. A stream that needs more passes the rest
of its bytes through untouched (`passthrough: oversize` or `budget`); the
events already handled stay as they were. An event whose closing blank
line ends in a bare CR is held until the upstream sends its next byte (or
ends the stream), which tells whether an LF belongs to that line end; an
`sse_disconnect` cut that comes first discards the held event.

While a stream is open. The parameters are those of when the request
arrived. Turning panic mode on passes the rest of every stream through
from the next event: that event (one held back by a delay, too) goes out
once, as the upstream sent it, an event already partly sent is finished,
and a duplicate, error event or end that has not begun is not sent. A
delay in progress ends within about 100 ms, and a pending `sse_disconnect`
is cancelled. When a rule is disabled, deleted, expires or is changed, its
actions stop applying to open streams from the next event in the same
way; when none is left the rest passes through (`passthrough: panic` or
`rule_inactive`).

Determinism. Drop, duplicate and jitter draws come from a generator of
their own, seeded from the config's `seed` and the request ID, in the
order drop, duplicate (for a kept event), jitter. The same stream gets the
same decisions whatever other actions do. Where `sse_truncate` and
`sse_error` land is deterministic; where `sse_disconnect` lands is not.

Error events. `type`, `code` and `message` replace the provider's
defaults; `type` and `code` are 1..47 characters of `[a-z0-9_.-]`.

| `provider` | Event sent | Fields | Shape |
|---|---|---|---|
| `anthropic` | `event: error` + `data: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}` | `type` (one of `invalid_request_error`, `authentication_error`, `billing_error`, `permission_error`, `not_found_error`, `conflict_error`, `request_too_large`, `rate_limit_error`, `api_error`, `timeout_error`, `overloaded_error`), `message` | documented (Anthropic streaming error events; the type list is Anthropic's error types) |
| `openai` | `data: {"error":{"message":"…","type":"server_error","param":null,"code":null}}` | `type`, `code`, `message` | SDK-derived, not in the API reference: the official OpenAI Python SDK raises an API error for a stream chunk with an `error` key; the object matches the `openai-429` preset, the default type and message are snag's choice |
| `openai-responses` | `event: error` + `data: {"type":"error","code":"server_error","message":"…","param":null,"sequence_number":N}` | `code`, `message` | object documented (Responses API `error` stream event); the `event: error` line, the default code and message are snag's choice, and `sequence_number` is the number of upstream data events sent before it |

The default OpenAI message is `The server had an error while processing
your request (simulated by snag).` Setting a field the provider does not
use (`code` for `anthropic`, `type` for `openai-responses`) is an error.

The terminal event of the request has an `sse` field (see
[API.md](API.md)): events in and out, the dropped, duplicated and stripped
counts, the time events were held back, the injected error, why snag
ended the stream (`cut`: `events`, `time` or `error`) and how (`end`), and
why it passed through.

```yaml
rules:
  - name: llm-stream-cut
    proxy: llm
    match: { path: /v1/chat/completions }
    trigger: { percent: 20 }
    actions:
      - sse_strip_done: {}                     # no data: [DONE]
      - sse_truncate: { after_events: 5, end: clean }

  - name: llm-stream-overloaded
    proxy: llm
    trigger: { every_nth: 10 }
    actions:
      - sse_error: { provider: anthropic, after_events: 3 }   # overloaded_error

  - name: llm-stream-slow
    proxy: llm
    actions:
      - sse_delay: { first_ms: 2000, each_ms: 100, jitter_ms: 50 }
      - sse_duplicate: { every_nth: 25 }
```

### Postgres actions

Phase `statement` (once per statement execution: each simple-protocol
Query, and the first Execute of each bound portal in the extended protocol)
or `startup` (once per connection, before authentication completes).
Protocol `pg` only.

| Action | Parameters | Effect |
|---|---|---|
| `pg_error` | `sqlstate` (5 characters `[0-9A-Z]`), `message` (at most 4096 bytes, no NUL), `severity` (`ERROR` or `FATAL`), `phase` (`statement` or `startup`), `preset` (a Postgres preset name) | Sends an ErrorResponse instead of the statement's result (statement phase) or instead of completing the startup (startup phase; the connection closes and the upstream is never dialed). A statement-phase `FATAL` closes the connection after the error. |
| `pg_delay` | `ms`, `jitter_ms` (default 0) | Delays the statement before forwarding it. |
| `pg_terminate` | none | Sends `FATAL 57P01` ("terminating connection due to administrator command") and closes the connection, like the `admin_shutdown` preset. |

`pg_error` needs `sqlstate` or `preset`. A preset fills `sqlstate`,
`severity`, `phase` and `message`. Fields you set yourself win. Without a
preset: phase `statement`, severity `FATAL` in the startup phase and
`ERROR` otherwise, message `simulated error injected by snag`.

```yaml
rules:
  - name: pg-serialization
    proxy: pg-main
    match: { statement: '^\s*update\b' }
    trigger: { every_nth: 3 }
    scope: route
    actions:
      - pg_error: { preset: serialization_failure }

  - name: pg-pool-exhausted
    proxy: pg-main
    trigger: { first_n: 2 }
    actions:
      - pg_error: { preset: too_many_connections }    # startup phase

  - name: pg-custom
    proxy: pg-main
    match: { statement: '^\s*insert into audit' }
    actions:
      - pg_error: { sqlstate: "23514", message: "check constraint violated (simulated)" }
```

How errors are injected without desynchronizing the driver, and what that
means for COMMIT and the server log, is described under
[Limitations](../README.md#limitations).

### Redis actions

Phase `command` (once per inspected Redis command) or, for `redis_error`
only, `startup` (once per accepted connection, before anything is read
from it or the upstream is dialed; with `tls.client: terminate`, right
after the TLS handshake). Protocol `redis` only.

| Action | Parameters | Effect |
|---|---|---|
| `redis_error` | `code` (an upper-case error prefix: `A-Z`, `0-9`, `_`, at most 32 characters, starting with a letter; not `MOVED` or `ASK`), `message` (at most 512 bytes of UTF-8 text without control characters), `phase` (`command` or `startup`), `preset` (a Redis preset name) | The client gets `-<code> <message>` in the command's place, and the command does not run. Inside MULTI the transaction is flagged, so the client's EXEC gets the server's own `-EXECABORT`. On EXEC or DISCARD the server discards the transaction. At phase `startup` the line is written as soon as the connection is accepted and the connection closes, as Redis does with `-ERR max number of clients reached` on a plaintext port. With `tls.client: terminate` snag sends the line inside TLS, right after the handshake, so the client can read it (a Redis `tls-port` closes a client over the limit before the handshake and writes nothing). |
| `redis_delay` | `ms`, `jitter_ms` (default 0) | Holds the command, and every command pipelined after it on the connection, before forwarding it. The wait ends early when panic mode turns on or the rule is changed, disabled, deleted or expires. |
| `redis_miss` | none | The command runs against keys that cannot exist, so the client gets the server's own answer for missing keys: nil, an empty collection, `0`, `-2` for TTL, `none` for TYPE. Only for read-only commands with keys that are not scripts. XREAD only without `BLOCK` or with a `BLOCK` of at least 1 ms, after which the client gets the server's timeout reply. With client-side caching (`CLIENT TRACKING`, outside `BCAST` mode) the server tracks the renamed key, not the real one, so the client can keep the cached miss until something else invalidates it. |
| `redis_watch_abort` | none | Only on EXEC: the server discards the transaction and the client gets the null EXEC returns after a WATCHed key changed (`*-1` in RESP2, `_` in RESP3). |
| `redis_drop` | none | The command is forwarded and runs. Its reply, and every reply after it, never reaches the client, and both connections close once the reply has arrived (or after 30 s). Commands the client sends after it are not forwarded and get no event; only commands forwarded before it run. This is the lost reply: the client cannot tell whether the command ran. |
| `redis_terminate` | none | Both connections close at once. The command is not sent, and replies still on their way are lost. Commands forwarded before it still run. |

`redis_error` without a preset uses code `ERR`, message `injected fault`
and phase `command`. A preset fills `code`, `message` and `phase`; fields
you set yourself win. `redis_error` at phase `startup` cannot be combined
with `redis_*` match fields (`rules[0].match.redis_command: needs phase
command, but the rule's actions run in phase startup`).

Delays of every rule that fires add up. Of the other actions, the first
one in rule order that can apply to the command wins; later ones are
ignored and not listed in the event. An action that cannot apply is
skipped, so a later one can still win: `redis_miss` on a command that is
not read-only or has keys snag could not examine, `redis_watch_abort` on
anything but EXEC, and `redis_drop` on a command that stops inspection
(below). When `redis_command` is a literal, validation refuses the
combinations that can never apply: `rules[0].actions[0].redis_miss: set is
not a read-only command` and `redis_watch_abort applies only to exec`.

What the client sees in particular states:

- Inside MULTI: `redis_error` on a queued command answers it with the
  error, and EXEC then gets `-EXECABORT`, as after a real READONLY or OOM
  rejection. `redis_miss` answers `+QUEUED` and puts the miss value in the
  EXEC array. `redis_drop` and `redis_terminate` close the connection, so
  nothing of the transaction runs. On EXEC itself, `redis_drop` lets the
  transaction run and loses its reply.
- `redis_watch_abort` on an EXEC without MULTI is not carried out: the
  client gets the server's `-ERR EXEC without MULTI`, and the event is a
  `pass`.
- A rule that names `multi` literally and answers it with `redis_error`
  leaves the server outside a transaction, so the commands the client
  pipelined after MULTI run one by one, as when the server refuses MULTI
  with `-NOPERM`.
- Before AUTH, `redis_error` still answers with the injected error, while
  `redis_miss` gets the server's `-NOAUTH`.
- Blocking commands (BLPOP, XREAD BLOCK, WAIT): `redis_error` answers at
  once, and the event of a command that blocks appears when it returns.

Some commands get a number of replies snag cannot know from the request:
SUBSCRIBE and its relatives, MONITOR, CLIENT REPLY OFF or SKIP, REPLCONF,
SYNC and PSYNC, and every inline request (a plain text line such as
`PING` typed into telnet). Once one of them is forwarded, the rest of the
connection is relayed byte for byte: later commands produce no events and
see no rules, and RESET does not bring inspection back. Its event carries
`redis.passthrough` (`subscribe`, `monitor`, `client_reply`,
`replication`, `inline`). `redis_error` and `redis_terminate` on one of
these commands still apply (the command is then not forwarded, and after
`redis_error` inspection goes on); `redis_miss` and `redis_drop` do
not. No rule sees an inline request.

```yaml
rules:
  - name: replica-failover
    proxy: cache
    match: { redis_category: write }
    trigger: { percent: 5 }
    actions:
      - redis_error: { preset: redis_readonly }

  - name: cold-cache
    proxy: cache
    match: { redis_command: get, redis_key: "session:*" }
    trigger: { every_nth: 3 }
    actions:
      - redis_miss

  - name: slow-hgetall
    proxy: cache
    match: { redis_command: hgetall }
    actions:
      - redis_delay: { ms: 250, jitter_ms: 50 }

  - name: lost-reply
    proxy: cache
    match: { redis_command: "incr*" }
    trigger: { first_n: 1 }
    scope: connection
    actions:
      - redis_drop

  - name: cas-conflict
    proxy: cache
    match: { redis_command: exec }
    trigger: { percent: 20 }
    actions:
      - redis_watch_abort

  - name: max-clients
    proxy: cache
    trigger: { first_n: 2 }
    actions:
      - redis_error: { preset: redis_max_clients }    # startup phase
```

How errors are injected without desynchronizing the client, and what the
server records of it, is described under
[Limitations](../README.md#limitations).

### MySQL actions

Phase `statement` (once per inspected statement execution: each COM_QUERY
that arrives in one packet of less than 16 MiB, and each execute of a
prepared statement whose text snag holds) or, for `mysql_error`, `startup`
(once per accepted connection, before the upstream is dialed). Protocol
`mysql` only.

| Action | Parameters | Effect |
|---|---|---|
| `mysql_error` | `errno` (1..65534, except the client library errors 2000..2999), `sqlstate` (5 characters `[0-9A-Z]`, not class `00` or `01`; statement phase only), `message` (at most 512 bytes of UTF-8 text without control characters), `phase` (`statement` or `startup`), `rollback` and `close` (`true` or `false`; statement phase only), `preset` (a MySQL preset name) | Statement phase: the client gets an error with this errno, SQLSTATE and message in the statement's place, and the statement does not run. snag sends the server a `SIGNAL` instead of the statement, so the server itself fails at that point and its diagnostics area holds the error. `rollback: true` ends the open transaction first, as a deadlock does; `close: true` answers the statement itself, without sending anything to the server, and then closes both connections (the server then rolls back an open transaction). Startup phase: the error is sent in place of the server's greeting as soon as the connection is accepted and the connection closes; the upstream is never dialed. |
| `mysql_delay` | `ms`, `jitter_ms` (default 0) | Holds the statement, and every statement pipelined after it on the connection, before forwarding it. The wait ends early when panic mode turns on or the rule is changed, disabled, deleted or expires. |
| `mysql_terminate` | none | Both connections close at once. The statement is not sent, so the server rolls back an open transaction, and the client reports a lost connection (`ERROR 2013` from the mysql client, `2006` from PHP's mysqlnd). |

`mysql_error` needs `errno` or `preset`. A preset fills `errno`,
`sqlstate`, `message`, `phase`, `rollback` and `close`. Fields you set
yourself win, so `rollback: false` turns off the rollback of
`mysql_deadlock`. Leave `rollback` and `close` out to take the preset's
value: they are written back (`GET /v1/config`, `snag export`) only when
set. Without a preset: phase `statement`, SQLSTATE `HY000`, message
`simulated error injected by snag`, no rollback and no close. An error at
phase `startup` carries no SQLSTATE, and `rollback` and `close` are
refused there, even as `false`. `mysql_delay` and `mysql_terminate` run in
phase `statement` only, so a startup rule holds only `mysql_error`
actions and no `statement` match. Validation refuses, for example:

```
rules[0].actions[0].mysql_error.errno: 2000-2999 are client library errors that a server never sends; use mysql_terminate for a lost connection (2013)
rules[1].actions[0].mysql_error.sqlstate: an ERR sent before the handshake carries no SQLSTATE
rules[2].match.statement: needs phase statement, but the rule's actions run in phase startup
rules[3].actions[0].mysql_error.sqlstate: class 00 is success and class 01 a warning; neither is an error
```

Before the `SIGNAL`, snag sends `ROLLBACK` for a COMMIT or when
`rollback: true` is set, and `COMMIT` for a statement that commits
implicitly (DDL and the like), so the transaction ends as it would have.
A `mysql_error` is not applied, and the event's `mysql.skipped` says why,
to a statement whose effect on the transaction snag cannot tell from its
text unless `rollback: true` is set (`unclassified`), to an execute that
sent long data (`long_data`), and to one whose parameter types snag would
have to keep beyond 1 MiB per connection (`bind_budget`). The server keeps
at most 128 characters of the message in its diagnostics area; the client
gets the whole message.

```yaml
rules:
  - name: mysql-deadlock
    proxy: mysql-main
    match: { statement: '^\s*update\b' }
    trigger: { every_nth: 3 }
    scope: route
    actions:
      - mysql_error: { preset: mysql_deadlock }

  - name: mysql-lock-wait
    proxy: mysql-main
    match: { statement: '^\s*(insert|update|delete)\b' }
    trigger: { percent: 5 }
    actions:
      - mysql_error: { preset: mysql_lock_wait_timeout, rollback: true }    # as with innodb_rollback_on_timeout=ON

  - name: mysql-failover
    proxy: mysql-main
    trigger: { first_n: 1 }
    scope: connection
    actions:
      - mysql_error: { preset: mysql_server_shutdown }    # closes the connection

  - name: mysql-slow-select
    proxy: mysql-main
    match: { statement: '^\s*select\b' }
    actions:
      - mysql_delay: { ms: 250, jitter_ms: 50 }

  - name: mysql-gone
    proxy: mysql-main
    trigger: { percent: 1 }
    actions:
      - mysql_terminate

  - name: mysql-pool-exhausted
    proxy: mysql-main
    trigger: { first_n: 2 }
    actions:
      - mysql_error: { preset: mysql_too_many_connections }    # startup phase

  - name: mysql-custom
    proxy: mysql-main
    match: { statement: '^\s*insert into audit' }
    actions:
      - mysql_error: { errno: 3819, sqlstate: "HY000", message: "Check constraint 'audit_chk' is violated. (simulated)" }
```

How errors are injected without desynchronizing the driver, and what the
server records of it, is described under
[Limitations](../README.md#limitations).

## Presets

`snag preset ls` and `GET /v1/presets` list them. `snag preset apply NAME
--proxy P` adds a rule built from one (the rule is named after the preset,
with `_` replaced by `-`, unless `--name` is given).

Names: network profiles keep their usual names (`3g`, `slow-4g`), HTTP
and stream presets are hyphenated (`http-503-burst`), Postgres presets
are PostgreSQL's condition names (`deadlock_detected`), and Redis presets
are `redis_` and the lower-cased error prefix (`redis_readonly`), except
`redis_max_clients`, whose prefix is the generic `ERR`. MySQL presets are
`mysql_` and a short name for the error (`mysql_deadlock`).

Network profiles, for `profile: { name: ... }`. RTT is split in half per
direction:

| Name | RTT ms | Down Kbps | Up Kbps | Source |
|---|---|---|---|---|
| `2g` | 400 | 280 | 256 | @sitespeed.io/throttle |
| `edge` | 420 | 240 | 200 | @sitespeed.io/throttle |
| `3gslow` | 200 | 400 | 400 | @sitespeed.io/throttle |
| `3g` | 150 | 1600 | 768 | @sitespeed.io/throttle |
| `3gfast` | 75 | 1600 | 768 | @sitespeed.io/throttle |
| `slow-4g` | 150 | 1638.4 | 750 | Lighthouse mobile preset |
| `4g` | 85 | 9000 | 9000 | @sitespeed.io/throttle |
| `lte` | 35 | 12000 | 12000 | @sitespeed.io/throttle |
| `dsl` | 25 | 1500 | 384 | @sitespeed.io/throttle |
| `cable` | 14 | 5000 | 1000 | @sitespeed.io/throttle |

HTTP presets (rules with an `abort`, `delay` or `sse_*` action). Every
response a preset answers for the upstream or changes carries
`X-Snag-Simulated: true` (the stream presets set it with a `set_headers`
action first); `http-slow-response` only delays:

| Name | Trigger | Response |
|---|---|---|
| `http-500` | always | 500, JSON error body |
| `http-503-burst` | `window: { on: 10s, off: 50s }` | 503, JSON error body, `Retry-After: 5` |
| `http-429-retry-after` | always | 429, JSON error body, `Retry-After: 2` |
| `http-slow-response` | always | `delay: { ms: 3000, jitter_ms: 500 }` |
| `openai-429` | always | 429, OpenAI-style JSON error object, `Retry-After: 1` |
| `anthropic-529-overloaded` | always | 529, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}` |
| `anthropic-429-rate-limit` | always | 429, `rate_limit_error` JSON body, `Retry-After: 5` |
| `github-403-secondary-rate-limit` | always | 403, secondary rate limit JSON message, `Retry-After: 60` |
| `openai-stream-error` | always | event stream: OpenAI Chat Completions error event (`server_error`) after 3 events, clean end |
| `openai-stream-cut` | always | event stream: `data: [DONE]` removed, clean end after 5 events |
| `openai-responses-stream-error` | always | event stream: OpenAI Responses `error` event (`server_error`) after 3 events, clean end |
| `anthropic-stream-overloaded` | always | event stream: Anthropic `overloaded_error` error event after 3 events, clean end |
| `anthropic-stream-cut` | always | event stream: connection closed after 5 events, without the final chunk |
| `llm-stream-slow` | always | event stream: first event held back 5s, each later one 250ms (±100ms) |

The stream presets change only `text/event-stream` responses (see
[Event-stream actions](#event-stream-sse-actions)), but their
`set_headers` action marks every response of the proxy, streamed or not.
Restrict them with `match` (for example `path: /v1/messages`) when the
proxy also serves other responses.

Postgres presets, for `pg_error: { preset: ... }`. `session` presets are
sent at a statement boundary with severity FATAL and close the connection:

| Name | SQLSTATE | Phase | Severity |
|---|---|---|---|
| `serialization_failure` | 40001 | statement | ERROR |
| `deadlock_detected` | 40P01 | statement | ERROR |
| `query_canceled` | 57014 | statement | ERROR |
| `lock_not_available` | 55P03 | statement | ERROR |
| `read_only_sql_transaction` | 25006 | statement | ERROR |
| `unique_violation` | 23505 | statement | ERROR |
| `disk_full` | 53100 | statement | ERROR |
| `too_many_connections` | 53300 | startup | FATAL |
| `cannot_connect_now` | 57P03 | startup | FATAL |
| `admin_shutdown` | 57P01 | session | FATAL |
| `idle_in_transaction_session_timeout` | 25P03 | session | FATAL |
| `connection_failure` | 08006 | session | FATAL |

Redis presets, for `redis_error: { preset: ... }`. The message is the
server's own text (Redis 7.0). Some presets suggest a match:
`snag preset apply`, the dashboard and the terminal UI copy it into the
rule, and `snag rule add --preset` copies it when no `--match` is given.
A preset without one applies to every command except the protected ones
(see [match](#match)), so `redis_noauth` never answers AUTH itself.
`redis_oom` approximates the commands Redis refuses when out of memory
(those flagged `denyoom`) by the `write` category, and `redis_misconf`
reaches only writes, although a real server in that state also refuses
PING.

| Name | Code | Phase | Suggested match | Message |
|---|---|---|---|---|
| `redis_readonly` | READONLY | command | `redis_category: write` | You can't write against a read only replica. |
| `redis_loading` | LOADING | command | | Redis is loading the dataset in memory |
| `redis_busy` | BUSY | command | | Redis is busy running a script. You can only call SCRIPT KILL or SHUTDOWN NOSAVE. |
| `redis_oom` | OOM | command | `redis_category: write` | command not allowed when used memory > 'maxmemory'. |
| `redis_misconf` | MISCONF | command | `redis_category: write` | Redis is configured to save RDB snapshots, but it's currently unable to persist to disk. Commands that may modify the data set are disabled, ... (the full text of Redis) |
| `redis_masterdown` | MASTERDOWN | command | | Link with MASTER is down and replica-serve-stale-data is set to 'no'. |
| `redis_noreplicas` | NOREPLICAS | command | `redis_category: write` | Not enough good replicas to write. |
| `redis_noscript` | NOSCRIPT | command | `redis_command: evalsha*` | No matching script. Please use EVAL. |
| `redis_noauth` | NOAUTH | command | | Authentication required. |
| `redis_max_clients` | ERR | startup | | max number of clients reached |

MySQL presets, for `mysql_error: { preset: ... }`. The errno, SQLSTATE
and message format are those of mysqld 8.0, with `snag` in place of the
names the server would put in the message (`mysql_duplicate_entry` names
the key `'PRIMARY'` as MariaDB does; mysqld writes `'table.PRIMARY'`). MariaDB sends the same errors, except
that it answers a statement timeout with 1969 (SQLSTATE 70100) and has no
3024, and words some messages differently. No MySQL preset suggests a
match. Startup presets refuse the connection at accept, with no SQLSTATE.
A rollback preset ends the open transaction before the error (snag sends
a ROLLBACK first); a close preset closes the connection after it:

| Name | Errno | SQLSTATE | Phase | Rollback | Close | Message |
|---|---|---|---|---|---|---|
| `mysql_deadlock` | 1213 | 40001 | statement | yes | | Deadlock found when trying to get lock; try restarting transaction |
| `mysql_lock_wait_timeout` | 1205 | HY000 | statement | | | Lock wait timeout exceeded; try restarting transaction |
| `mysql_duplicate_entry` | 1062 | 23000 | statement | | | Duplicate entry 'snag' for key 'PRIMARY' |
| `mysql_table_full` | 1114 | HY000 | statement | | | The table 'snag' is full |
| `mysql_read_only` | 1290 | HY000 | statement | | | The MySQL server is running with the --read-only option so it cannot execute this statement |
| `mysql_read_only_transaction` | 1792 | 25006 | statement | | | Cannot execute statement in a READ ONLY transaction. |
| `mysql_query_interrupted` | 1317 | 70100 | statement | | | Query execution was interrupted |
| `mysql_max_execution_time` | 3024 | HY000 | statement | | | Query execution was interrupted, maximum statement execution time exceeded |
| `mysql_server_shutdown` | 1053 | 08S01 | statement | | yes | Server shutdown in progress |
| `mysql_too_many_connections` | 1040 | | startup | | | Too many connections |
| `mysql_host_not_allowed` | 1130 | | startup | | | Host 'snag' is not allowed to connect to this MySQL server |

`mysql_lock_wait_timeout` fails only the statement, as mysqld does with
its default `innodb_rollback_on_timeout=OFF`; add `rollback: true` to
model `ON`.

## retry_after

Checks that HTTP clients wait as long as a `Retry-After` header asks
before they try again. When a response the client receives has one of the
`statuses` and a valid `Retry-After`, snag arms a deadline for the route.
The next request on that route is checked against it: before the deadline
it is an early retry (a violation), at or after it the client honoured the
wait. The block's presence turns the checker on; remove it to turn it off.
The block must be a mapping: `retry_after: {}` turns the checker on with
every default. An empty value (`retry_after:` with nothing after it,
`null` or `~`) counts as absent and leaves the checker off.

```yaml
retry_after:
  proxies: []               # http proxy names; empty = every http proxy of the config
  statuses: [429, 503]      # responses that arm a deadline (add 403 for GitHub's secondary rate limit)
  source: any               # any | injected
  key_headers: []           # up to 4 request header names that are part of the route key
  key_client: false         # true: the client IP is part of the route key
  tolerance_ms: 0           # a retry before (deadline - tolerance) is early
  max_keys: 4096            # routes tracked at once, least recently used forgotten first
  refault: false            # answer an early retry again with the armed status (needs source: injected)
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `proxies` | list | every `http` proxy | Names of `http` proxies of the config, unique. gRPC, Postgres, Redis, MySQL and TCP proxies have no `Retry-After`. A proxy named here cannot be deleted or renamed while the block names it (`DELETE /v1/proxies/{name}` answers 422 with field `retry_after.proxies[i]`). |
| `statuses` | list of int | `[429, 503]` | 1..16 distinct codes, each `300..599`, kept in the order written. |
| `source` | string | `any` | `any`: every response the client receives can arm, the upstream's included. `injected`: only responses snag made up (`abort`, `rate_limit`). |
| `key_headers` | list | `[]` | At most 4 distinct request header names (case-insensitive), at most 64 bytes each. A missing header is a value of its own. `Host` is the host the client sent (with its port), so it tells virtual hosts apart. |
| `key_client` | bool | `false` | The client IP (without port) is part of the key. Useful for proxies with `allow_remote: true`. |
| `tolerance_ms` | int | `0` | `0..60000`. A retry counts as early only when it arrives more than this before the deadline. |
| `max_keys` | int | `4096` | `1..16384`. |
| `refault` | bool | `false` | `true` needs `source: injected` (`retry_after.refault: requires source: injected`), so a misbehaving upstream can never make snag inject faults. |

`GET /v1/config` shows the defaults filled in; `GET`→`PUT`→`GET` returns
the same document. Changing the block never restarts a listener (except
a proxy whose `tls.client_ca_file` changed on disk; see [Proxies](#proxies)).

**The route key.** Local clients all come from 127.0.0.1, so a client is
not told apart by its address. The key is the proxy, the HTTP method and
the URL path (without the query, first 2048 bytes), plus the values of
`key_headers` and, with `key_client`, the client IP. Header values are
hashed with a per-process random key and only the hash is kept: they never
appear in events, logs, reports or statistics. Two clients that share a
key share a deadline, so concurrent clients on one route can produce false
violations (client A is told to wait, client B's first request on the route
counts as A's early retry). Give such clients a distinguishing header in
`key_headers` (an API key or a client ID, say), or set `key_client` when
they come from different addresses.

**What arms a deadline.** The final response the client receives, after
`set_headers` and `remove_headers`, with a status in `statuses` and
exactly one `Retry-After` field (a response with several is ignored).
Spaces and tabs around the value are trimmed. Both value forms work:

- delta-seconds (`Retry-After: 2`): the deadline is now plus that many
  seconds. `0` arms a deadline of now. More than 10 digits or more than
  86400 seconds count as one day.
- an HTTP date (`Retry-After: Wed, 09 Dec 2026 10:00:00 GMT`): a date in
  the past is ignored; more than a day ahead counts as one day.

Anything else (a comma-joined list or `1.5`, say) is ignored, and the
request's event gets the note
`retry-after: unparseable value ignored` (the value itself is not shown).
`abort` and `rate_limit` responses arm with both sources, upstream
responses only with `source: any`. A response that never reaches the
client (`drop`, or a client gone before the headers) does not arm. A
retry answered with another armed status arms again.

**What a check records.** Every request on a covered proxy is checked,
whether or not a rule matches it. An early retry sets
`retry_after: {violation, early_ms, armed_req_id}` on its event and the
deadline stays, so every early retry counts. A retry at or after
`deadline - tolerance_ms` sets `{honored, waited_ms, armed_req_id}` and
the deadline is forgotten. The arming request's own event carries
`retry_after.armed_ms`. A violation alone does not make an event a
`fault`. Per-proxy totals are in `GET /v1/stats` (`retry_after`) and
`/metrics` (`snag_retry_after_*_total`), and the `snag run` check
`max_retry_after_violations` turns them into a verdict (see
[expect](#expect)).

**Refault.** With `refault: true`, an early retry is answered at once with
the status that armed the deadline, the status text as the body
(`Too Many Requests` for 429), `X-Snag-Simulated: true` and `Retry-After` set to the
remaining seconds (rounded up, at least 1). No rule is evaluated and the
upstream sees nothing. The event is a `fault` with
`{rule: "_retry_after", action: "retry_after_refault"}`, the note
`retry_after refault 429 (1.2s early)` (in milliseconds below one second,
`(14ms early)`) and `retry_after.refaulted: true`.
A refault does not move the deadline. Refaults happen only:

- while the rule whose `abort` or `rate_limit` armed the deadline still
  exists, unchanged and enabled: deleting it, disabling it, changing it in
  any way or its `ttl` running out ends the refaults (early retries are
  still counted);
- within 300 seconds of the arming response, however long the wait was;
- outside panic mode. Panic mode stops refaults but keeps counting and
  arming.

Refaults count in the proxy's `faults_by_action` (`retry_after_refault`)
and under the rule name `_retry_after` in `GET /v1/stats`. `snag run`
reports leave `_retry_after` out of their rule lists and JUnit, and
`fail_unfired` never checks it.

**Bounds.** At most `max_keys` routes are tracked (about 100 bytes each,
1.6 MiB at 16384), the least recently used is forgotten first. A deadline
more than an hour in the past is dropped the next time its route is seen.
The table survives config changes that keep the block with the same
`key_headers` and `key_client`, a lower `max_keys` trims it on the next
arm, and `snag reset` empties it.

**Determinism.** Whether a retry is early depends on timing, so the
checker is outside the seed's promise of identical decisions (see
[trigger](#trigger)). With `refault`, an early retry skips rule
evaluation, so counters and random draws of later requests shift.

## expect

The `expect` block says what a CI run must have seen. Only `snag run`
evaluates it, after its command exits (see [CLI.md](CLI.md#expectations)
for the verdict, the exit status and the report). Everywhere else it is
inert: `snag up` logs `expect block is only evaluated by snag run` once at
start, the engine ignores it, and `GET`/`PUT /v1/config`, `snag export`
and `snag import` keep it unchanged.

```yaml
expect:
  fail_unfired: false          # every rule enabled at any time during the run must fire >= 1
  inconclusive: fail           # fail | pass: policy for an INCONCLUSIVE verdict
  min_samples: 20              # default floor of the proxy rate and latency checks
  rules:
    - name: pg-deadlock        # need not exist when the run starts
      action: pg_error         # optional: count only applications of this action
      min_fired: 1             # optional (without min_fired and max_fired: min_fired 1)
      max_fired: 1000          # optional, >= min_fired
  proxies:
    - name: api
      min_requests: 1          # not subject to min_samples
      min_samples: 50          # overrides the block's min_samples for this proxy
      max_error_rate: 0.01     # http and grpc
      min_fault_rate: 0.02     # http, grpc, pg, redis and mysql
      max_fault_rate: 0.10     # http, grpc, pg, redis and mysql; >= min_fault_rate
      max_latency:             # http, grpc, redis and mysql
        - {quantile: 0.99, max_ms: 1000}
      max_retry_after_violations: 0  # http; the proxy must be covered by retry_after
      max_mock_misses: 0       # http with a mock block: requests no mock route answered
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `fail_unfired` | bool | `false` | Every rule that was enabled at any time during the run must fire at least once (one `unfired:<name>` check per rule). `snag run --fail-unfired` sets it. |
| `inconclusive` | string | `fail` | `fail`: an INCONCLUSIVE verdict makes `snag run` exit 121. `pass`: it exits 0. `snag run --inconclusive` overrides it. |
| `min_samples` | int | `20` | `1..1,000,000,000`. Fewer requests than this make an error rate, fault rate or latency check INCONCLUSIVE instead of PASS or FAIL. 20 is a heuristic floor: fewer requests cannot tell a 1% threshold from noise. |
| `rules[].name` | string | required | A rule name. It need not exist when the run starts: the command may add it. |
| `rules[].action` | string | | An action name (`abort`, `pg_error`, ...): count only that action's applications. Not `profile`: a profile applies as `latency` and `bandwidth` actions, and those are what is counted. |
| `rules[].min_fired`, `max_fired` | int | | `0..2^53`, inclusive bounds. Without both: `min_fired: 1`. |
| `proxies[].name` | string | required | A proxy name; it need not exist when the run starts. |
| `proxies[].min_requests` | int | | `0..2^53`. The proxy must see at least this many requests. Never subject to `min_samples`. |
| `proxies[].min_samples` | int | | `1..1,000,000,000`, overrides `min_samples`. |
| `proxies[].max_error_rate` | float | | `0..1`. Share of requests that failed because of the upstream (see below). |
| `proxies[].min_fault_rate`, `max_fault_rate` | float | | `0..1`, `max_fault_rate >= min_fault_rate`. Share of requests that got a fault. |
| `proxies[].max_retry_after_violations` | int | | `0..2^53`. At most this many early retries (see [retry_after](#retry_after)). The proxy must be `http` and covered by the `retry_after` block of the file. |
| `proxies[].max_mock_misses` | int | | `0..2^53`. At most this many requests no mock route matched (answered with the block's `unmatched` response, see [mock](#mock)). The proxy must be `http` and have a `mock` block in the file. |
| `proxies[].max_latency` | list | | At most 4 entries `{quantile, max_ms}`: `quantile` `0.5..0.999` with at most 3 decimals, `max_ms` one of `1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000`. Quantiles are unique per proxy. |

Optional numbers keep an explicit `0` (`min_fired: 0` round-trips); no
defaults are stored in the config. `rules` entries are unique by
`(name, action)` (at most 256), `proxies` entries by name (at most 64).

The expect block is read when `snag run` starts. A command that replaces
the running config (`PUT /v1/config` without `expect`, say) does not
change what the run is checked against.

### What each check measures

Every check reads statistics of the whole run, which a statistics reset
during the run does not clear.

| Check (`kind`) | Observed | PASS / FAIL | INCONCLUSIVE when |
|---|---|---|---|
| `rule_fired` (`rules[]`) | how often the rule fired, or applied `action` | inside / outside the bounds | rule statistics overflowed (more than 4096 rule names fired) and the rule has no entry of its own |
| `unfired` (`fail_unfired`) | how often each ever-enabled rule fired | `>= 1` / `0` | same overflow; or more than 4096 rules were enabled during the run (one `unfired:_overflow` check) |
| `min_requests` | requests | `>=` / `<` | the proxy is `tcp`; proxy statistics overflowed |
| `error_rate` (`max_error_rate`) | requests with an upstream error / requests | `<=` / `>` | requests `< min_samples`; the proxy is `pg`, `redis`, `mysql` or `tcp`; proxy statistics overflowed |
| `fault_rate` (`min_fault_rate`, `max_fault_rate`) | requests that got a fault / requests | inside / outside | requests `< min_samples`; the proxy is `tcp`; proxy statistics overflowed |
| `latency` (`max_latency`) | latency histogram (below) | see below | observations `< min_samples`; the proxy is `pg` or `tcp`; the protocol is unknown (the proxy is in neither the start nor the final config); proxy statistics overflowed |
| `retry_after_violations` (`max_retry_after_violations`) | early retries (`retry_after.violations`) | `<=` / `>` (an exact count: FAIL needs no `min_samples`) | not FAIL and no retry was ever checked (no honoured retry and no violation); the proxy is not `http`; proxy statistics overflowed |
| `mock_misses` (`max_mock_misses`) | requests the `unmatched` response answered (`mock_misses`) | `<=` / `>` (an exact count: FAIL needs no `min_samples`, and a proxy with no traffic passes) | proxy statistics overflowed; not FAIL and the proxy is not `http`, or is in neither the start nor the final config |

"Proxy statistics overflowed" means more than 4096 proxy names had
traffic during the run, so the proxy's traffic was counted under `_other`
and it has no entry of its own.

A request is an HTTP request, a gRPC call, a Postgres statement, a
Redis command or a MySQL statement that has an event. A
request has an upstream error when snag could not complete the exchange
with the upstream: dial or TLS failure, connection reset or timeout, a
failed read of the upstream body, a malformed upstream response (the
cases that answer 502 or UNAVAILABLE, or cut the response, because of the
upstream). Faults snag injects never count as upstream errors, so an
`abort: {status: 502}` rule does not raise the error rate. Nor does a
request whose own body the client sent malformed or short (snag answers
it 400, or INTERNAL for gRPC). Error events in the log are not a rate:
one request can have several.

Latency checks use the latency histogram, whose buckets end at
`1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000` ms and +Inf.
With `need = ceil(quantile × count)`, the check passes when at least
`need` requests took at most `max_ms`; `observed` is the smallest bucket
bound that holds `need` requests (`null` when only +Inf does). A run whose
true quantile is above `max_ms` therefore never passes. HTTP, gRPC and
Redis durations are end to end as seen by snag, injected delays included.
A Redis command's duration runs from its first byte to its reply, so it
also includes the wait behind commands pipelined before it and the time a
blocking command (BLPOP, XREAD BLOCK, WAIT) spent blocked: give a proxy
that carries blocking commands its own latency bound, or none. A MySQL
statement's duration runs from its first byte until its response is
handed to the client (or the connection ends), so it includes an
injected `mysql_delay`.

Which proxies support which checks: `pg` durations are only the injected
delay, `tcp` proxies have no requests, and only `http` and `grpc` proxies
tell an upstream failure apart from an answer (a Redis or MySQL error
reply is an answer). So `max_error_rate` needs an `http` or `grpc` proxy,
`max_latency` an `http`, `grpc`, `redis` or `mysql` proxy, and
`min_requests` and the fault rates `http`, `grpc`, `pg`, `redis` or
`mysql`. For proxies of the file,
`snag run` (exit 125) and `snag validate` (exit 1) report such a check as
an error:

```
expect.proxies[0].max_error_rate: only http and grpc proxies report upstream errors (proxy "cache" is redis)
expect.proxies[1].max_latency: only http, grpc, redis and mysql proxies have this check (proxy "db" is pg)
expect.proxies[2].min_requests: only http, grpc, pg, redis and mysql proxies count requests (proxy "raw" is tcp)
```

Proxies the command adds are only known at the end; there such a check
is INCONCLUSIVE (`not measured for tcp proxies (only http, grpc, pg,
redis and mysql count requests)`), never FAIL. `max_retry_after_violations` on a
proxy of the file is an error unless the proxy is `http` and covered by
`retry_after` (`proxy "api" is not covered by retry_after`), and so is
`max_mock_misses` unless the proxy is `http` with a `mock` block
(`expect.proxies[0].max_mock_misses: proxy has no mock block`).

`max_mock_misses` counts misses exactly, so counted misses over the limit
are a FAIL even for a proxy the command added and removed again. Without
misses over the limit, a proxy that is in neither the start nor the final
config (a mistyped name, for instance) is INCONCLUSIVE: `snag validate`
does not check names it cannot find in the file and prints `ok` for a
mistyped one. A proxy the command added without a mock block counts 0
misses and passes.

Retry-After violations are counted per route key, so concurrent clients
that share a key can produce false violations; see
[retry_after](#retry_after) for `key_headers` and `key_client`.

A rule counts as fired whenever any of its actions took effect, also when
only a `set_headers` or `remove_headers` action applied. For example, a
rule with `json_mutate` and `set_headers` fires on a response that is not
JSON through its `set_headers` alone. Use `action:` to require a
particular action: `{name: mutate-orders, action: json_mutate, min_fired: 1}`.
The stream presets fire on every response through their `set_headers`
action; an `sse_*` action counts only when it changed a stream. To
require that streams were actually cut, name the action:
`{name: anthropic-stream-cut, action: sse_truncate, min_fired: 1}`.

## scenarios

A scenario is a named timeline of phases. While a phase is active, the
rules it enables are on, every other rule the scenario uses is off, and
its `set` entries replace fields of rules for that phase only. When the
run ends, the rules are back exactly as `rules:` defines them. A config
never starts a scenario by itself: a run is started with
`snag scenario start`, `snag run --scenario` or
`POST /v1/scenarios/{name}/start` (see [CLI.md](CLI.md#snag-scenario) and
[API.md](API.md#scenarios)).

This is `examples/scenario.yaml` (proxies left out):

```yaml
rules:
  - { name: pg-slow,     proxy: pg-main, enabled: false, actions: [ { pg_delay: { ms: 50 } } ] }
  - { name: pg-deadlock, proxy: pg-main, enabled: false, trigger: { percent: 10 }, actions: [ { pg_error: { preset: deadlock_detected } } ] }
  - { name: web-503,     proxy: web,     enabled: false, actions: [ { abort: { status: 503, retry_after_s: 2 } } ] }

scenarios:
  - name: db-brownout
    description: Postgres slows down, then deadlocks while the web tier sheds load, then recovers
    max_duration: 30m
    phases:
      - name: baseline
        duration: 30s                 # no enable: every rule the scenario uses is off
      - name: slow
        duration: 2m
        enable: [pg-slow]
        set: { pg-slow: { actions: [ { pg_delay: { ms: 2000 } } ] } }
      - name: storm
        duration: 1m
        enable: [pg-deadlock, web-503]
        set: { web-503: { trigger: { percent: 20 } } }
      - name: recovery                # last phase, no duration: until stopped or max_duration
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | `[a-z0-9][a-z0-9-]{0,62}`, unique among scenarios. A scenario may have the name of a rule. |
| `description` | string | `""` | At most 512 bytes of valid UTF-8, without control or format characters. |
| `max_duration` | duration | none | `1s`..`168h`. A run that lasts this long ends with result `expired`. |
| `phases` | list | required | 1 to 64 phases with unique names, entered in list order. |
| `phases[].name` | string | required | `[a-z0-9][a-z0-9-]{0,62}`. |
| `phases[].duration` | duration | none | `1s`..`24h`. Required on every phase but the last. A last phase without one lasts until the run is stopped or expires; with one, the run ends with result `completed` when it is over. The durations of a scenario total at most 168h. |
| `phases[].enable` | list | none | Rules that are on during the phase, at most 256, no duplicates. |
| `phases[].set` | map | none | Rule name to override, at most 64 per phase and 1024 in the whole config. |

An override has the fields `match`, `trigger`, `scope` and `actions`, at
least one of them. Each one set replaces that whole field of the rule
for the phase (a `match` override replaces the whole match, not single
keys); the others keep the rule's value. `name`, `proxy`, `enabled`,
`ttl` and `expires_at` cannot be overridden. A rule that is in `set` but
not in the phase's `enable` is off during that phase.

A config holds at most 64 scenarios. The rules a scenario uses are the
names in every phase's `enable` and `set`, at most 256. `snag validate` counts scenarios in its ok line:
`snag.yaml: ok (2 proxies, 3 rules, 1 scenario)`.

Validation, besides the limits above:

- Every name in `enable` and `set` is a rule of `rules:`. Deleting a rule
  that a scenario uses is refused. `snag rule rm pg-slow` prints

  ```
  snag: validation failed
    scenarios[0].phases[1].enable[0]: unknown rule "pg-slow"
    scenarios[0].phases[1].set.pg-slow: unknown rule "pg-slow"
  ```

- A rule that a scenario uses has no `ttl` and no `expires_at`, as its
  expiry would delete it. Both sides are reported. Bound the run with
  `max_duration` or the start `ttl` instead.
- A rule with an override applied must pass every check a rule passes,
  in the context of the config's proxies, and keep the rule's phase and
  protocols (an override cannot turn a statement rule into a connection
  rule). The patterns of override `match` fields count towards the
  config-wide glob and statement budgets of [Limits](#limits).

```
$ snag validate -c bad.yaml
scenarios[0].phases[0].duration: required on every phase but the last
scenarios[0].phases[0].enable[0]: rule "web-503" has an expiry
rules[0].ttl: rule is used by scenario "flap"; bound the run with max_duration or the start ttl instead
scenarios[0].phases[0].enable[1]: unknown rule "web-502"
scenarios[0].phases[1].set.pg-slow.actions: must keep the rule's phase (statement)
snag: bad.yaml: 5 problem(s)
```

**The rules as written stay the rules.** A run never writes `rules:`.
`GET /v1/config`, `GET /v1/rules`, `snag export` and `snag rule get`
return the rules as written while a run is active, so an export taken
mid-run holds no phase values. What is in force is each rule as written,
with its on/off state decided by the phase and the phase's `set` fields
applied on top. `snag rule ls` marks such rules `on*` or `off*` and names
the scenario and phase; `GET /v1/state` lists them under
`scenario_rules`.

**Editing during a run.** Editing a rule that a running scenario uses
changes the rule as written, and the phase still applies on top; the
edit must keep every phase of every scenario valid. Turning such a rule
on or off (`snag rule on|off`) changes its written state, which takes
effect when the run ends. A definition cannot change while it runs:
`snag scenario replace` and `snag scenario rm` (and their API calls)
answer `409 scenario is running`. Replacing the whole config
(`PUT /v1/config`, `snag import`) is accepted: when the running
scenario's definition is unchanged (an export imported back) the run goes
on with the new rules; when the definition changed or is gone, the run
ends with result `replaced` or `removed`.

**Counters and in-flight faults.** Turning a rule on or off from one
phase to the next keeps its trigger counters, random generator and
rate-limit bucket; a rule that is off is not evaluated, so its counters
do not move. A phase that overrides `trigger` or `scope` starts that
state afresh when it begins, and again when the rule goes back to its
own trigger. Turning a rule off, and any phase change that alters a
rule's `match`, `trigger`, `scope` or `actions`, counts as a change of
the rule: its actions stop applying to open event streams
([SSE](#event-stream-sse-actions)), its [refaults](#retry_after) end and
a `redis_delay` holding a command or a `mysql_delay` holding a statement
ends early, as for any other edit.
Connection-level parameters reach open connections within the poll
interval, as for any edit.

**End of a run.** Every run ends once, with one of these results, and
its rules are back as written in the same step:

| Result | When |
|---|---|
| `completed` | The last phase had a `duration` and it is over. |
| `stopped` | `snag scenario stop`, `POST /v1/scenarios/{name}/stop`, or Ctrl-C of a foreground `snag scenario start`. |
| `expired` | `max_duration` or the start `ttl` was reached. |
| `panic` | Panic mode was turned on. Turning it off resumes nothing, and no scenario starts while it is on. |
| `reset` | `snag reset`. |
| `replaced`, `removed` | The whole config was replaced with a changed definition, or without it. |
| `command_exited` | The command of `snag run` exited while the run was active. |
| `shutdown` | snag stopped. |
| `error` | The rules of a phase could not be put in force (an internal fault); snag then restores the rules as written, or turns panic mode on if even that fails. |

An end that is asked for (stop, panic, reset, a config change) wins over
a natural end that is due at the same moment. Runs are kept in memory
only: they are not resumed after a restart.

**Several runs.** Up to 16 scenarios can run at once, and two running
scenarios cannot use the same rule: the second start is refused and
names the rule and the other scenario.

**Timing.** Phase boundaries are counted from the start of the run. Phase
changes of all scenarios together are committed at most four times a
second, so a change can be up to 250 ms late (the pacing never makes one
early); a late change goes straight to the phase that is due then (`late_ms` in the
scenario's status). A backward step of the system clock does not delay a
phase; a forward step makes the next phase change early, as it does for
a rule's `ttl`. Which request lands in which phase depends on timing, so
decisions are deterministic for a given seed within a phase only.

**`expect` and `snag run`.** For `fail_unfired` (`--fail-unfired`),
`snag run` counts a rule as enabled when it was on in the rules in force,
a phase included, at any time the command could send traffic. A rule
that only a phase enables counts once that phase has begun. A rule that
`rules:` enables but every phase of a `--scenario` run turns off counts
only if it is on again (the run ended) before the command exits.

## captures

A capture records every request and response of an http proxy, or of
every http proxy, as a redacted HAR 1.2 entry in a bounded in-memory
store. The oldest entries are evicted first when a store passes its
`max_entries` or `max_bytes`.

```yaml
captures:
  - name: api-har           # unique, [a-z0-9][a-z0-9-]{0,62}
    proxy: api              # an http proxy of the config, or "*" for every http proxy
    enabled: true           # false: stop recording and keep the entries
    max_entries: 1000       # 1..100000
    max_bytes: 16777216     # 1 MiB..128 MiB
    bodies: false           # record request and response bodies (verbatim; see below)
    max_body_bytes: 65536   # 1..8388608, per body
    redact:                 # names hidden on top of the defaults below
      headers: [x-tenant]   # header names
      params: [user_hint]   # query and form parameter names
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | Unique among captures. |
| `proxy` | string | required | An `http` proxy of the config, or `"*"`: every http proxy, including ones added later (with none it records nothing). gRPC, Postgres, MySQL, Redis and TCP proxies cannot be captured (`captures[0].proxy: only http proxies can be captured (proxy "db" is pg)`). A proxy named here cannot be deleted or renamed while a capture names it (`captures[i].proxy: unknown proxy "db"`). |
| `enabled` | bool | `true` | `false` stops recording and keeps the entries recorded so far. A request already in flight when it is turned off may still be recorded. |
| `max_entries` | int | `1000` | `1..100000`. `0` or absent means the default. |
| `max_bytes` | int | `16777216` (16 MiB) | `1048576..134217728` (1 MiB..128 MiB). The memory the entries may take, as snag estimates it (allocator rounding can add a few percent). An entry too large for the store on its own is kept without its bodies, or dropped. `0` or absent means the default. All captures together: at most 256 MiB (`captures: total max_bytes exceeds 268435456 bytes`). |
| `bodies` | bool | `false` | Record request and response bodies, each cut to `max_body_bytes`. |
| `max_body_bytes` | int | `65536` (64 KiB) | `1..8388608` (8 MiB), for each body of an entry. Checked and written back even while `bodies` is `false`. `0` or absent means the default. |
| `redact.headers` | list | `[]` | At most 64 header names (valid header field names), at most 128 bytes each. Their values are hidden on top of the defaults. |
| `redact.params` | list | `[]` | At most 64 query and form parameter names, 1..128 bytes each once lower-cased, valid UTF-8 without control or format characters. Their values are hidden on top of the defaults. |

`GET /v1/config` shows the defaults filled in, and the `redact` names
lower-cased and trimmed, without duplicates, in the order written;
`GET`→`PUT`→`GET` returns the same document. Names match
case-insensitively and exactly (`x-tenant` does not hide `X-Tenant-Id`).

**What is always hidden.** Redaction cannot be turned off; `redact` only
adds names. In every entry:

- Header values of `Authorization`, `Proxy-Authorization`, `Cookie`,
  `Set-Cookie`, `Cookie2`, `Set-Cookie2`, `X-Api-Key`,
  `Sec-WebSocket-Protocol`, the headers that name the client or its
  address (`From`, `Forwarded`, `X-Forwarded-For`, `X-Real-Ip`,
  `X-Client-Ip`, `True-Client-Ip`, `CF-Connecting-IP`), and every header
  whose name contains `token`, `secret`, `key`, `auth`, `password`,
  `session`, `credential` or `signature`, become `[redacted]`.
- Query parameter values, and form parameter values of a recorded
  `application/x-www-form-urlencoded` body, are hidden for `code`, `sig`
  and every name that contains one of the words above.
- Every cookie value is hidden; cookie names and attributes are kept.
- URLs lose their user info and fragment. URLs in `Location`,
  `Content-Location`, `Referer`, `X-Original-Url`, `X-Original-Uri`,
  `X-Rewrite-Url`, `X-Forwarded-Uri`, `X-Envoy-Original-Path`,
  `X-Request-Uri`, `Destination`, `Link` and `Refresh` are redacted as the
  request URL is. A URL over 64 KiB, or one that does not parse, is hidden
  whole.

Secrets in URL paths and in bodies are not detected; the host and the
URL path are not redacted (unless the whole URL is hidden, see above).
Redaction is by name and place: a value that a mock template or the
upstream copies into another header or into a body is recorded as sent.
A capture's own `redact` names are not refused in mock templates,
because captures change independently of mocks.

Each side of an entry keeps at most 256 headers and 64 KiB of header
names and values, and 128 cookies; what is cut is flagged in the entry.

**Bodies.** Off by default. When on, bodies are stored as the client
sent and received them, and are not redacted: only the parameters of an
uncompressed form body are redacted as a query is. A
compressed form body is not kept, and other compressed bodies are kept
compressed. Turn `bodies` on only for traffic whose bodies carry no
secrets (no login forms, tokens or personal data in JSON). Bodies being
recorded share a 64 MiB budget for the whole process; when it is full, an
entry is recorded without its bodies. `log.capture_bodies` is a different
feature: it attaches the before and after bodies of fault-changed
responses to events, and is independent of `bodies` here.

**What an entry shows.** Each request that reaches the proxy's handler
gets one entry, recorded when the exchange ends; requests net/http
rejects itself (malformed, headers too large, an unsupported `Expect`)
get none. The request is recorded as the client sent it: its headers as
received, a trigger header included (redacted by the same rules as any
other), and without the changes rules make to the request sent upstream.
`Host` is part of the URL, not of the header list, and `OPTIONS *` is
recorded with the path `/*`. net/http takes the framing headers
(`Transfer-Encoding`, `Trailer`, and the `Content-Length` of a chunked
request) out of the request before snag sees it, so they are not listed.
A request body not read to its end (a mock route answered, or the client
failed while sending it) has the declared length as `bodySize`, or `-1`
when none was declared; with `bodies` on it also sets
`_snag.request_body_truncated`. The response is recorded as the client
got it, after every fault: its status, its headers as net/http sends
them (without a `Content-Length` it refuses or a 204 or 304 cannot
carry, nor a 304's `Content-Type`) and, as `bodySize`, the exact number
of body bytes sent. Not recorded: the headers net/http adds while
writing the response (`Date`, `Transfer-Encoding`, `Connection`, a
sniffed `Content-Type`, a `Content-Length` it computes), trailers,
the replacement of a `Connection` header that a `set_headers` rule set
(the entry keeps the rule's value even when net/http, closing the
connection, sends `Connection: close` or none), and
informational (1xx) responses sent before the final one, such as an
upstream's `103 Early Hints`; an `abort` with a 1xx status is recorded
with that status. A dropped connection, a client gone before any
response, or a response cut off before any of it left snag (which can
happen when an upstream fails after its headers, before its first body
byte) is recorded with status 0 and no response headers
(`_snag.dropped`, `_snag.client_gone`, `_snag.upstream_error`). A client
gone part way through the response body also sets `_snag.client_gone`,
with the bytes it was sent as `bodySize`; net/http cancels a request
whose client closes its side of the connection, so a client that only
half-closes counts as gone. An upgraded connection (WebSocket) is
recorded with its `101` and headers, `_snag.upgraded`, no body, and a
time that covers the whole tunnel.

**Changing captures.** Adding, changing or removing captures never
restarts a listener (except a proxy whose `tls.client_ca_file` changed on
disk; see [Proxies](#proxies)). A change that hides more than before (a `redact`
name added, `bodies` turned off, `max_body_bytes` lowered while `bodies`
is on) clears that capture's entries, so nothing recorded under the
looser settings is kept. A change that hides less keeps them, and lower
limits evict the oldest entries. A capture is known by its name: renaming
one removes the old capture with its entries and adds a new, empty one.
A whole config replaced without `captures` (`snag import`,
`PUT /v1/config`) removes every capture and its entries. Panic mode,
`POST /v1/reset` and scenarios leave captures and their entries alone;
during panic mode a capture records the traffic as it passes unchanged.

**Getting the HAR.** Entries stay in snag's memory until a client
downloads them: `snag capture download NAME -o FILE [--clear]`
([CLI](CLI.md#snag-capture)) or `GET /v1/captures/{name}/har`
([API](API.md#captures)), which also says, in `X-Snag-Capture-Seq`, how
far the document goes, so that `POST /v1/captures/{name}/clear?through=SEQ`
removes exactly what was downloaded. snag never writes HAR files itself,
except the one `snag run --har FILE` writes at the end of a run. One
download runs at a time. A download in flight when snag stops, or when its
capture is removed or made to hide more, is cut off (the client sees an
incomplete document, and `--clear` removes nothing).

`snag run --har FILE` uses a recorder of its own that records every http
proxy of the run and is not part of `captures`. Its `max_bytes`
(`--har-max-bytes`, 16 MiB by default) counts against the 256 MiB total,
so under `snag run --har` a config whose captures take more than the rest
is refused (`captures: total max_bytes exceeds 268435456 bytes (16777216
reserved by snag run --har)`). `snag validate` cannot know about
`--har` and accepts such a config.

**Limits of the HAR.** What the file holds, and how tools may read it:

- Redaction works by header and parameter name and by place (see
  above). Kept as sent: secrets in URL paths, bodies other than the
  parameters of an uncompressed `application/x-www-form-urlencoded` form
  (JSON and multipart bodies included), and URLs nested in the value of
  another parameter.
- A request is recorded as received, headers that trigger rules
  included, not as a rule changed it for the upstream.
- A `Connection` header set by a `set_headers` rule keeps the rule's value
  even when net/http sends `Connection: close` or none.
- Dropped connections and clients gone before any response are entries
  with status 0. Playwright's `routeFromHAR` (checked with 1.63) replays
  such an entry as an empty `200`.
- Bodies are not decompressed. A compressed response body is written as
  base64 of the compressed bytes (`"encoding": "base64"`, with a
  `comment` naming the `Content-Encoding`), and the `Content-Encoding`
  header is kept. Playwright's `routeFromHAR` (1.63) replays those
  compressed bytes with that header and the page receives them still
  compressed. A request body that is not valid UTF-8 is written as base64
  with `"_encoding": "base64"` in `postData`, which is not part of HAR
  1.2: other tools may read it as text.
- A recorded form body is written as `params` without `text`.
  Playwright's `routeFromHAR` (1.63) matches a `POST` by its body text, so
  it does not match such an entry and treats the request as not found.
- With `snag run --har`, requests still in flight when the command exits
  get up to 2 seconds to finish; a request cut at that limit may be
  missing from the file.
- Timestamps and timings are wall-clock times, so they differ between
  runs with the same seed.

## otel

The `otel` block turns on OpenTelemetry trace export: snag sends one span
per sampled HTTP request, gRPC call, Postgres statement and MySQL
statement to an OTLP/HTTP receiver (an OpenTelemetry Collector, Jaeger,
...) as binary protobuf. Spans name the rules and actions that fired, so
a trace shows where snag injected a fault. snag also continues the
caller's W3C `traceparent` and, on http and grpc proxies, forwards one
that names its own span, so the upstream's spans hang under snag's.

The block's presence turns export on; remove it to turn export off.
There is no `enabled` field. `snag up --otel[=URL]` and `snag run
--otel[=URL]` add the block at start ([CLI](CLI.md#snag-otel)); at
runtime it changes with the rest of the config (`snag import`,
`PUT /v1/config`).

```yaml
otel:                              # presence turns trace export on
  endpoint: http://127.0.0.1:4318  # OTLP/HTTP receiver; "" or "/" path posts to /v1/traces
  sampler: parent_based            # or always_on
  propagate: true                  # forward a traceparent naming snag's span (http, grpc)
  sql_commenter: true              # continue the trace a pg/mysql sqlcommenter comment names
  service_name: snag
  batch_timeout: 1s                # 100ms..60s
  max_queue_spans: 2048            # 64..16384
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `endpoint` | URL | `http://127.0.0.1:4318` | At most 512 bytes of printable ASCII. `http://` only: `https` is refused (`otel.endpoint: only http:// endpoints are supported; export to a local collector that forwards over TLS`). No user information, query or fragment. The host is `localhost`, an IP address or a DNS name (a numeric host such as `127.1` must be a dotted quad); the port defaults to 80. An empty path or `/` posts to `/v1/traces`; any other path is used as written. See [Destinations](#otel-destinations). |
| `sampler` | string | `parent_based` | `parent_based` or `always_on`. See [Sampling](#otel-sampling). |
| `propagate` | bool | `true` | Forward a `traceparent` naming snag's span on http and grpc requests. See [Propagation](#otel-propagation). |
| `sql_commenter` | bool | `true` | Continue the trace a trailing sqlcommenter comment of a pg or mysql statement names. See [Postgres and MySQL](#otel-postgres-and-mysql). |
| `service_name` | string | `snag` | `service.name` of every span. At most 128 bytes, valid UTF-8 without control or format characters. |
| `batch_timeout` | duration | `1s` | How long a span may wait for its batch. `100ms..60s`. (The OpenTelemetry SDK default is 5 s; snag is interactive.) |
| `max_queue_spans` | int | `2048` | Spans waiting for export, the batch being sent included. `64..16384`. A span that does not fit is dropped and counted (`queue_full`). |

When the block is present, `GET /v1/config` and `snag export` show every
field with its default filled in, and the output loads again unchanged.
An absent block stays absent. `otel: {}` turns export on with the
defaults.

**Validation.** Besides the field checks above:

- While `propagate` is on, no rule and no scenario phase may use
  `traceparent` or `tracestate` as its `trigger.header`
  (`rules[0].trigger.header: traceparent is used for trace propagation
  while otel.propagate is on`): snag removes trigger headers from every
  forwarded request, which would remove the traceparent it adds.
  `match.headers` on them is allowed and sees the client's value.
- The endpoint must not be snag's own API or proxy listen address
  (`otel.endpoint: points at snag's own listener web`; `localhost` and
  `127.0.0.1` count as the same host). When a batch is sent, snag also
  refuses to connect to any address one of its proxies is bound to.

Export never produces events. Whether it works shows in `snag otel`,
`GET /v1/otel`, the `otel` member of `GET /v1/stats` and WebSocket
`stats` frames, the `snag_otel_*` metrics and snag's own log
([API](API.md#otel)).

<a id="otel-destinations"></a>
### Destinations

Spans leave the process, so where they may go is decided by the
operator who starts snag, not by the config:

- Without process flags, the endpoint's host must be `localhost` or a
  loopback address (`127.0.0.0/8`, `::1`).
- Any other destination needs `snag up` or `snag run` started with
  `--allow-remote-otel=HOST[:PORT]` naming that host and port exactly
  (port 4318 when left out, IPv6 in brackets, at most 8 flags). Without
  it the config is refused (`otel.endpoint: non-loopback endpoint
  refused; start snag with --allow-remote-otel=HOST:PORT to allow this
  destination`). A config, `PUT /v1/config` or `POST /v1/otel/test` cannot
  widen the list.
- Unspecified, `0.0.0.0/8`, link-local (`169.254.0.0/16`, `fe80::/10`),
  multicast and broadcast addresses are always refused: as literals in
  the endpoint and in `--allow-remote-otel`, and as the resolved and
  connected addresses of an allowed DNS name (IPv4-mapped IPv6 addresses
  are unmapped first).
- No redirect is followed, no proxy from the environment (`HTTP_PROXY`,
  ...) is used, and every attempt opens its own connection and sends
  `Connection: close`.

`snag validate` is offline and cannot know the process flags: it warns
on stderr about an endpoint that is not loopback and exits 0. `POST
/v1/validate` to a running snag applies the real check.

Export is plain HTTP. Remote export is meant for a trusted bridge or
container network, or for a collector on the same machine that forwards
over TLS. A receiver on `127.0.0.1:4318` may belong to another user of the
same machine; on a shared host, point snag at a collector port of your
own.

<a id="otel-sampling"></a>
### Sampling

| Incoming `traceparent` | Trace | Parent | Sampled |
|---|---|---|---|
| none | new | none | yes |
| valid | the caller's | the caller's span | `parent_based`: the caller's sampled flag; `always_on`: yes |
| invalid, or more than one value | new | none | yes |

A valid value is version `00` with exactly 55 bytes of lowercase hex and
non-zero IDs, or a later version (`01`..`fe`) whose first 55 bytes parse
that way and that ends there or continues with `-`; at most 512 bytes are read, and uppercase hex is invalid. Two
`traceparent` header values, or one with a comma, count as invalid.

Only sampled requests get IDs in their events and a span. snag still
picks a new span ID for an unsampled request, and forwards it with the
caller's sampled flag (`-00`), so propagation behaves the same either way.

With `always_on`, a caller's unsampled (`-00`) parent leaves snag as
sampled (`-01`), so downstream SDKs that sample by parent start recording
the trace too. Use `parent_based` to keep the caller's decision.

<a id="otel-propagation"></a>
### Propagation (http and grpc)

With `propagate: true`, for each request:

1. snag decides the span from the client's headers, before any rule
   edits them, so `match.headers` and header triggers see the client's
   values.
2. It sets `traceparent: 00-<trace>-<snag's span>-<01|00>` on the
   forwarded request. Only the sampled flag is forwarded. A request
   without a `traceparent` gets one.
3. `tracestate` is forwarded unchanged only when the incoming
   `traceparent` was valid. Without one, or with an invalid or repeated
   one, every `tracestate` value is removed, since it belonged to a
   parent snag did not continue.
4. Request-side `set_headers` and `remove_headers` of rules apply
   afterwards, so a rule can drop or forge `traceparent` on purpose.

With `propagate: false`, spans still continue the caller's trace, and
headers are forwarded as they came. In [panic mode](CLI.md#snag-panic)
snag also forwards them unchanged (spans are still recorded and
exported): if the rewritten `traceparent` is what breaks an upstream,
for example one checking HTTP message signatures, panic releases it.
Panic is read per request, like the rules.

Requests snag answers itself (`abort`, `rate_limit`, `deadline`, `drop`,
mock routes, the 421 `Host` guard, a Retry-After refault) get a span and
propagate nothing. A WebSocket upgrade is propagated like any request,
and its span covers the relayed session.

<a id="otel-postgres-and-mysql"></a>
### Postgres and MySQL

The Postgres and MySQL protocols carry no trace context, so with
`sql_commenter: true` snag reads it from a trailing
[sqlcommenter](https://google.github.io/sqlcommenter/) comment, as ORMs
and drivers write it:

```sql
SELECT * FROM users WHERE id = $1 /*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/
```

- The comment must end the statement (only whitespace and `;` may follow,
  at most 256 bytes) and start within its last 1024 bytes, without a
  nested `/*`. It holds at most 16 `key='value'` pairs separated by
  commas, percent-decoded, `\'` allowed, keys at most 64 bytes and values
  at most 512 bytes after decoding. Only `traceparent` is used, read as
  above. Anything else, or a malformed comment, means no parent: the
  statement starts a new trace, and nothing is reported.
- The statement is never changed: rules, `scope: route` and the logged
  text see it as sent.
- With the extended protocol (pg) and prepared statements (mysql), the
  text is the one the statement was prepared with. Clients that cache
  prepared statements send the first preparation's comment, so later
  executions may name a stale parent.
- `sql_commenter: false` starts a new trace for every statement.
- snag forwards nothing to the database: pg and mysql spans have no
  child.

A pg span starts when snag decides the statement and lasts as long as
the injected delay (`pg_delay`), not the statement. A mysql span covers
the whole statement, until its response is relayed. Startup-phase
faults and connection-level faults have no span.

<a id="otel-spans"></a>
### Spans

Every span is a SERVER span. HTTP, gRPC and MySQL spans end when the
event is published, at the end of the exchange, and start `dur_ms`
earlier; a pg span starts when its event is published. IDs and status:

| Field | Value |
|---|---|
| trace, span and parent IDs | as in the event's `trace_id`, `span_id` and `parent_span_id` |
| flags | sampled; "has is-remote", and "is remote" when the parent came from the caller |
| `trace_state` | not exported |
| name | HTTP: the method, or `HTTP` for an unknown method. gRPC: `pkg.Service/Method`, or `grpc` for another path. pg: `postgresql`. mysql: `mysql` |
| status | ERROR when `error.type` is set, else UNSET |

Attributes of every span:

| Attribute | Type | When |
|---|---|---|
| `snag.proxy`, `snag.protocol` | string | always |
| `snag.conn_id`, `snag.req_id`, `snag.event_seq` | int | always |
| `snag.fault.injected` | bool | always: `true` for a `fault` event |
| `snag.rule`, `snag.action` | string | a fault: the event's `rule` and `action` |
| `snag.fault.rules`, `snag.fault.actions` | string[] | a fault: every rule and action that took effect (at most 64), in parallel |
| `snag.fault.applied_omitted` | int | more than 64 took effect |
| `snag.detail` | string | http and grpc, when the event has a `detail` |
| `snag.bytes` | int | when non-zero |
| `snag.upstream_error` | bool | when the upstream failed |
| `snag.scenario`, `snag.scenario_phase` | string | while a [scenario](#scenarios) ran |
| `snag.mock.route` | string | answered by a mock route |
| `snag.mock.miss` | bool | no mock route matched and the `unmatched` response answered |
| `snag.retry_after.armed_ms`, `.armed_req_id` | int | [retry_after](#retry_after) armed a wait |
| `snag.retry_after.violation`, `.honored`, `.refaulted` | bool | when true |
| `snag.retry_after.early_ms`, `.waited_ms` | double | when non-zero |
| `snag.sse.events_in`, `.events_out` | int | an event stream |
| `snag.sse.dropped`, `.duplicated`, `.stripped` | int | when non-zero |
| `snag.sse.delayed_ms` | double | when non-zero |
| `snag.sse.error_injected`, `.cut`, `.end`, `.passthrough` | string | when set |

| Protocol | Attributes |
|---|---|
| http | `http.request.method` (`_OTHER` for an unknown method, with `http.request.method_original`), `url.path`, `url.scheme` (`https` on a proxy that terminates client TLS, else `http`), `http.response.status_code` (when there is one), `error.type`: the status for 5xx, `_OTHER` for a `drop` |
| grpc | `rpc.system.name` (`grpc`), `rpc.method`, `rpc.status_code` (`OK` ... `UNAUTHENTICATED`, or the number), `error.type`: the code name for UNKNOWN, DEADLINE_EXCEEDED, UNIMPLEMENTED, INTERNAL, UNAVAILABLE and DATA_LOSS |
| pg | `db.system.name` (`postgresql`), `db.response.status_code` (the SQLSTATE), `error.type` (the SQLSTATE, for classes `02` and up), `db.query.text` |
| mysql | `db.system.name` (`mysql`), `db.response.status_code` and `error.type` (the error number, for any error), `db.query.text` |

`db.query.text` is sent only with [`log.pg_statements` or
`log.mysql_statements`](#log) on, and is the normalized text of the event
`detail` (literals replaced by `?`).

Span events: one `snag.fault` per rule and action that took effect (at
most 64), with `snag.rule`, `snag.action`, and `snag.scenario` and
`snag.scenario_phase` while a scenario ran; and one
`snag.retry_after.violation` for an early retry. They carry the span's
start time, because actions are decided when the request starts; body
and stream actions take effect later.

Resource: `service.name`, `service.version` (snag's version),
`service.instance.id` (random, chosen at start) and `snag.seed` (the seed
the span was recorded with). Scope: `github.com/zuhef/snag` with snag's
version. Both schema URLs are
`https://opentelemetry.io/schemas/1.45.0`. Nothing else about the host,
process or environment is sent.

`snag.*` names are snag's own, not OpenTelemetry semantic conventions.
Where snag departs from the conventions on purpose:

- Spans are SERVER spans for pg and mysql too, since the client
  library's span is the CLIENT span; there is no `db.namespace`.
- `url.query`, headers, bodies, cookies, `client.address`,
  `user_agent.original` and `server.*` are never exported. `url.path` is,
  so do not put secrets in paths, or leave the block out.
- A 4xx stays UNSET (server-span rule), and so does an injected gRPC code
  that is not a server error, such as RESOURCE_EXHAUSTED; `snag.fault.injected`
  marks it.

Not sampled, and so without a span: unsampled requests, `conn_open`,
`conn_close`, `error` and `config` events, connection-level (L4) faults
(they lengthen the request spans they delay), pg and mysql startup
faults, `tcp` proxies, pg `client_tls: passthrough` and `redis` proxies
(RESP has no place for trace context, so every command would be a
separate trace). The paired `error` event of a request (upstream failure,
421) carries the request's IDs, so `snag log --trace` finds both.

### Export

Spans queue in memory and one background sender posts them in batches of
at most 512 spans and 4 MiB, when `batch_timeout` passes for the oldest
queued span or 512 are queued. The queue holds at most `max_queue_spans`
spans and 16 MiB. Each batch has 10 seconds for all its attempts:
connection errors, timeouts and HTTP 408, 429, 502, 503 and 504 are
retried after a random wait of up to 250 ms, doubling per attempt to at
most 5 s, or after the collector's `Retry-After` when it ends within the
budget; other answers and redirects are not retried. A failed batch is dropped and counted, and the next waits for a
cool-down (`batch_timeout` doubled per failed batch, at most 5 s, or up to
60 s when `Retry-After` asks). The collector's answer is read up to 64
KiB, and a partial success counts its rejected spans. snag logs one
warning when export starts failing, at most one a minute while it lasts,
and one line when it recovers.

When the block is removed, what is queued gets one last attempt (at most
2 s). When snag stops, queued spans are sent first (at most 5 s), so
`snag run` exits after its spans are out. Each queued batch gets one
attempt: a collector that accepts the connection but does not answer adds
up to those 5 s at exit, and a refused connection adds nothing (the spans
are dropped). The exit code does not change. `POST /v1/reset`
leaves the exporter's counters alone.

snag's span IDs, and the trace IDs of the traces it starts, are random
(not drawn from the seed) and differ between runs: two runs with one seed
would otherwise collide in the trace backend. A continued trace keeps the
caller's trace ID and parent span ID. They never influence a decision; the same
seed and traffic give the same faults with export on or off.

snag does not read `OTEL_*` environment variables, and the command of
`snag run` keeps its own environment.

## Limits

| Limit | Value |
|---|---|
| Proxies | 256 |
| Rules | 1024 |
| Actions per rule | 1..8 |
| `rate_limit` actions per rule | 1 |
| Millisecond parameters | 0..3,600,000 |
| `window.on`, `window.off`, `rate_limit.per` | at most 24h |
| `every_nth`, `first_n`, `after_n` | at most 2^53 |
| `bandwidth.kbps` | > 0, at most 100,000,000 |
| `slicer.avg_bytes` | 1..1,048,576 |
| `max_conns` | 0..1,000,000 |
| `tls.cert_names` | 16 names per proxy, 253 bytes per name |
| `tls.ca_file`, `tls.client_ca_file` | 4 MiB, regular file, at least one certificate; for `tls.client_ca_file` also 63 KiB of CA names (subjects plus 2 bytes each) |
| `abort.body` | 1 MiB |
| `abort.message`, `pg_error.message` | 4096 bytes |
| `ttl` | 10ms..168h |
| `expires_at` | when written by a change: at most 168h ahead; years 2000..9999 |
| Timed panic mode (`snag panic on --ttl`) | 10ms..24h |
| `retry_after_s` | 0..86,400 |
| Mock routes | 256 per proxy, 512 per config |
| Mock responses | 1..64 per route, 2048 per config; `times` 0..2,147,483,647 |
| Mock response headers | 64 per response, values 8192 bytes |
| Mock `body` / `unmatched.body` | 64 KiB / 4096 bytes, valid UTF-8 |
| All `mock` blocks together | 393,216 bytes (384 KiB) as compact JSON (`mock blocks exceed 393216 bytes encoded; move bodies to body_file`) |
| `body_file` | path 1024 bytes; file 8 MiB; 256 distinct files and 64 MiB per config |
| Mock template placeholders | 64 per response; a substituted value 1024 bytes before escaping |
| Captures | 16 |
| Capture `max_entries` | 1..100,000 (default 1000) |
| Capture `max_bytes` | 1 MiB..128 MiB each (default 16 MiB); 256 MiB for all captures together |
| Capture `max_body_bytes` | 1..8 MiB per body (default 64 KiB) |
| Capture `redact.headers`, `redact.params` | 64 names each, 1..128 bytes per name |
| Captured entry | 256 headers and 64 KiB of header names and values per side, 128 cookies per side (not configurable) |
| Bodies being recorded by captures | 64 MiB for the whole process (not configurable) |
| `retry_after.max_keys` | 1..16,384 (default 4096) |
| `retry_after.statuses`, `key_headers` | 16 and 4 entries |
| `retry_after.tolerance_ms` | 0..60,000 |
| `Retry-After` value armed | one value, at most one day; refault window 300s |
| `expect.rules` | 256 entries |
| `expect.proxies` | 64 entries, 4 `max_latency` entries each |
| `expect` counts (`min_fired`, `max_fired`, `min_requests`, `max_retry_after_violations`, `max_mock_misses`) | 0..2^53 |
| `expect` `min_samples` | 1..1,000,000,000 |
| Header values in actions | 8192 bytes |
| Glob patterns | 1024 characters. Globs other than literal, prefix, suffix and `*` (and every `host` and `redis_command` glob), of rules and mock routes alike: together at most 4096 words of 64 characters, counted once per distinct glob and field; matched against values of at most 64 KiB (a longer value does not match). |
| `match.headers` | 64 entries per rule or mock route |
| `match.statement` | 4096 bytes. The distinct patterns of a config together (identical patterns count once): at most 32 KiB; at most 64 `-` characters followed by `\` or a non-ASCII character (a character-class range with an escaped or non-ASCII upper end, which case folding expands code point by code point; the count is textual, so `--\s` counts too); at most 8192 RE2 instructions when compiled (counted repetitions are expanded: `[^z]{1000}` is about 1000 instructions, `.{0,200}` about 400). Matched against the first 16 KiB of each statement. |
| `json_mutate` paths | 1024 bytes, 64 elements, index at most 2^20 |
| `json_mutate` response body | 8 MiB and 262,144 values (not configurable) |
| `sse_truncate.after_events`, `sse_error.after_events` | 0..1,000,000 |
| `sse_error.message` | 4096 bytes |
| `redis_error.code`, `redis_error.message` | 32 characters, 512 bytes |
| Redis commands awaiting a reply, per connection | 1024 inspected; commands past that are forwarded without rules or events |
| Redis keys examined | 64 per command, within its first 64 KiB |
| Redis request argument | 512 MiB, as in Redis (a longer one gets Redis's protocol error and the connection closes); never buffered whole |
| `redis_drop` wait for the reply | 30 s (not configurable) |
| `mysql_error.message` | 512 bytes (the server keeps 128 characters in its diagnostics area) |
| MySQL statement inspected | one COM_QUERY packet of less than 16 MiB at a time per connection; longer queries are forwarded without rules or events |
| MySQL prepared statements tracked | 4096 and 8 MiB of their text per connection, least recently used forgotten first; executes of a forgotten statement are forwarded without rules or events |
| MySQL saved parameter types | 1 MiB per connection (an execute over it gets no `mysql_error`: `skipped: bind_budget`) |
| MySQL commands awaiting a response | 1024 per connection; past that snag stops reading the client until responses arrive |
| MySQL login | 60 s for the client's part; 30 s to dial the server, get its greeting and finish upstream TLS; greeting 64 KiB, other login packets 1 MiB |
| MySQL half-close | the server's remaining responses are still relayed for at most 30 s |
| Event-stream buffer | 1 MiB per event, 64 MiB for all streams of the process (not configurable) |
| `log.max_body_bytes` | 0..64 MiB |
| `otel.endpoint` | 512 bytes |
| `otel.service_name` | 128 bytes |
| `otel.batch_timeout` | 100ms..60s (default 1s) |
| `otel.max_queue_spans` | 64..16,384 (default 2048) |
| `--allow-remote-otel` destinations | 8 |
| Trace export (not configurable) | 16 MiB of queued spans; batches of 512 spans and 4 MiB; 10 s per batch, retries included; collector answer read up to 64 KiB; `traceparent` read up to 512 bytes; sqlcommenter comment within the last 256 + 1024 bytes, 16 pairs; flush at exit 5 s, after removing the block 2 s |
| Config document | 8 MiB, 200,000 values and 16 MiB of keys and values after alias expansion, depth 64 (through the API: 1 MiB body, 1 MiB of keys and values after alias expansion) |

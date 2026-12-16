# Security model

snag can reconfigure itself to open listeners and forward to arbitrary
hosts, so its control API is locked to the local user by default.

- **Loopback only.** The control API listens on `127.0.0.1:8475` unless
  `api.listen` or `--api` says otherwise. A non-loopback address is refused
  unless `snag up --allow-remote-api` is given, in which case a warning is
  logged. Proxy listeners must also be loopback addresses unless the proxy
  sets `allow_remote: true`; a proxy listener that still ends up on a
  non-loopback address is refused. A bare `:port` always means
  `127.0.0.1:port`. `localhost` binds `127.0.0.1` only (proxy listeners
  bind it without resolving the name, so a hosts file or DNS answer
  cannot move them to another address), and the CLI, TUI
  and Go client connect to `127.0.0.1` when the API host is `localhost`
  instead of resolving it. On dual-stack hosts `localhost` resolves to
  `::1` first, where another local user could listen on snag's port and
  collect the token.
- **Token.** `snag up` uses `SNAG_TOKEN` if it is set (that token is not
  written anywhere). Otherwise it generates 32 random bytes (43 base64url
  characters) and writes them to `$XDG_STATE_HOME/snag/token`, or
  `~/.local/state/snag/token` when `XDG_STATE_HOME` is unset. The directory
  is created with mode 0700 and the file is written atomically with mode
  0600. snag refuses a token directory that is a symlink, owned by another
  user or writable by group or others. The file is written only after the
  API port is bound. A `snag up` that fails to start (for example because
  snag already runs on that port) leaves the running instance's token file
  alone. The last instance to start owns the file. Client commands refuse a token file
  whose permissions are looser than 0600. Tokens are compared in constant time and
  never logged. The only place the token is printed is the `Dashboard:`
  line of `snag up` on stdout, and with `SNAG_PRINT_TOKEN=0` (set in the
  container image) not even there. With `--allow-remote-api`, a token from
  `SNAG_TOKEN` must be at least 32 characters.
- **Requests.** Every endpoint except `GET /auth` needs
  `Authorization: Bearer <token>` or a dashboard session cookie. The `Host`
  header must be `127.0.0.1`, `localhost` or `[::1]` with the API port,
  otherwise the response is 421. This blocks DNS rebinding. State-changing
  requests and WebSocket upgrades with an `Origin` header other than
  `http://<that host>` get 403. Request bodies are limited to 1 MiB,
  headers to 64 KiB, and every response carries a strict
  Content-Security-Policy and `X-Frame-Options: DENY`. Wrong tokens are
  rate limited (429).
- **Dashboard login.** `GET /auth?t=<token>` checks the token, sets the
  cookie `snag_session` (random 256-bit session ID; `HttpOnly`,
  `SameSite=Strict`, `Path=/`, no expiry, so it ends with the browser
  session) and answers `303` to `/`, so the token leaves the address bar.
  Browsers send cookies to every port of a host, so any other service on
  `127.0.0.1` that the browser visits receives `snag_session`. The cookie
  alone therefore only loads the dashboard page. The API (`/v1`,
  `/metrics` and the event stream) also needs a second random value, the
  session key, which `/auth` puts only in the redirect's fragment
  (`/#session_key=...`, never sent to any server). The dashboard keeps it
  in `localStorage`, which browsers scope by port, removes it from the
  address bar and sends it with every request (`X-Snag-Session-Key`, or
  the `session_key` query parameter of the WebSocket upgrade). Requests
  authenticated by cookie must also send `X-Snag-CSRF: 1` to change
  anything. The dashboard does both. `/auth` refuses requests that
  a browser marks as subresource loads (images, scripts, fetches), so other
  pages cannot use it to guess tokens or to exhaust the login rate limit.
- **Dashboard origin.** The dashboard's origin, `http://127.0.0.1:<port>`,
  also belongs to whatever listened on that port before snag, for example
  another local user's server while snag was down. Such a page could leave
  long-lived cache entries (asset names are predictable) or a service
  worker that would run inside the real dashboard. Three measures handle
  this:
  - A successful login (`/auth`) and dashboard 401s send
    `Clear-Site-Data: "cache", "storage"`, which drops the origin's cached
    responses and service workers. It does not clear cookies. 401s for
    requests the browser marks as coming from another site or another
    local port (`Sec-Fetch-Site: cross-site` or `same-site`) do not send
    it: the session cookie is never sent on those, so any web page could
    otherwise wipe the dashboard's session key and sign it out.
  - Service worker script fetches get a 404 with the same header. That
    removes a worker at its next update check, which browsers run when
    the worker handles a page load.
  - `index.html` loads its scripts and stylesheets with Subresource
    Integrity.
- **Logging and redaction.** Events never record `Authorization`,
  `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` or any header
  whose name contains `token`, `secret`, `key`, `auth` or `password`. Paths
  are logged without their query string. For Postgres, only the `user` and
  `database` startup parameters are recorded, passwords and SASL data are
  never inspected (on a session whose client TLS snag terminated, it
  reads the code of each authentication message from the server, the
  mechanism names it offers in AuthenticationSASL and the SQLSTATE of an
  error before login, to explain a channel binding failure), and
  statement text is recorded only with
  `log.pg_statements: true` (normalized: literals replaced by `?`, at most
  200 characters). For Redis, events record the command name of a command
  snag's table knows and `unknown` for anything else, so a secret sent as
  the first word never reaches the log. With `log.redis_keys: true` they
  also record the first key of each command (escaped, at most 200 bytes);
  keys are your application's data. No other argument (values, `AUTH` and
  `HELLO` passwords, `CONFIG SET` values, script bodies) and no reply is
  ever recorded. For MySQL, events record nothing from the login (no
  user, database, connection attributes, authentication data or keys),
  no LOCAL INFILE file contents and no statement parameter values, and
  statement text only with `log.mysql_statements: true` (normalized:
  literals, LOCAL INFILE file names included, replaced by `?`, at most
  200 characters).
- **Body capture is off by default.** With `log.capture_bodies: true`, HTTP
  responses changed by a body action record the body before and after the
  change, each capped at `log.max_body_bytes` (default 4096). Bodies are not
  redacted. They can contain credentials or personal data, and they go to
  the event log, the WebSocket stream and `log.file`. The JSONL file is
  created with mode 0600.
- **HAR capture.** Captures keep redacted HAR entries in memory only and
  are off until you add one. Redaction cannot be turned off:
  `Authorization`, cookies, token-like headers and query and form
  parameters, client-address headers and URL user info are always hidden,
  and a capture can only add names. It works by name: secrets in URL
  paths, in bodies, or under other names are kept, and bodies (off by
  default) are not redacted, except the parameters of an uncompressed form
  body. A change that hides more clears the capture's entries and cuts
  off a download in progress at the next entry: the entry being sent
  when the change lands still goes out, and the client gets an
  incomplete document it must discard. Downloads need the token (a
  browser also needs the session key header, not just the cookie) and
  are sent with `Cache-Control: no-store`. snag writes no HAR
  file on the server; `snag capture download -o` and `snag run --har`
  create a new file with mode 0600.
- **Event log file.** `log.file` is created with mode 0600 and an existing
  file is narrowed to 0600. On Unix snag opens it without following a
  symbolic link and without waiting on a FIFO, and refuses to start when
  the path is a symlink, a FIFO, socket or device (other than
  `/dev/null`), a file owned by another user, or a file with more than one
  hard link. This stops another local user who can write to the
  directory from redirecting, reading or blocking the event log. Symlinks
  such as `/dev/stdout` are refused too; use `snag log --follow --json` to stream
  events instead.
- **Leftover faults.** A TTL bounds how long a leftover fault lives: give
  rules added by scripts and tests a `ttl` (`--ttl`, `client.TTL`), and a
  crashed script cannot leave its fault active for more than that. A rule
  can be given a deadline at most 168h ahead. Expiry only ever deletes
  rules, which anyone holding the token can do anyway.
- **Exported configuration.** `snag export -o FILE` and the TUI's `s`
  export write the running configuration unredacted, including
  `set_headers` values such as an injected `Authorization` header. A new
  file is created with mode 0600. Replacing an existing file of yours keeps
  that file's permissions, so a file you restricted is never loosened (and
  one that was already world-readable stays so); a file another user owns
  is replaced as if it were new, so that user cannot choose the mode of
  what you export. The `snag run` reports (`--report`, `--junit`) are
  created with mode 0644 minus your umask, and also keep the permissions
  of a file of yours they replace. When the path is not a regular file
  (`/dev/stdout`, a FIFO, a symlink), `export -o`, `--report` and
  `--junit` write to it in place, but on Unix only to a device, snag's
  own stdout or stderr, or a FIFO or file you own: a FIFO or file of
  another user, for example one planted in `/tmp` to read the secrets, is
  refused. They never wait for a FIFO reader: a FIFO nobody has opened
  for reading yet is an error, so start the reader first. The TUI export
  refuses anything but a regular file. HAR files (`snag capture download
  -o`, `snag run --har`) follow the `export -o` rules, but a file behind a
  symbolic link is written only once the whole document is staged in the
  system temporary directory.
- **Mock files.** A mock response's `body_file` is read only under the
  files root: `--files-root DIR`, or else a `snag-files` directory next
  to the `-c` config. snag refuses a root that is a symbolic link, not a
  directory, writable by everyone, `/`, your home directory or a
  directory that contains it. Paths must be relative and stay inside the
  root; a path component starting with a dot (`.env`, `.git`) and `.har`
  files are refused, and only regular files are read, without waiting on
  a FIFO, at most 8 MiB each. Anyone holding the token can serve any
  other file under the root to whoever can reach the proxy, so keep only
  fixtures there. See [docs/CONFIG.md](CONFIG.md#files-root).
- **Mock templates.** Templated bodies and `X-*` headers can echo the
  request's method, path, host, query parameters and headers. When a
  route is added, a placeholder is refused for every header and
  parameter whose name a HAR capture hides by default, and for the
  headers whose URLs it redacts: the redaction list above, also
  `Cookie2`, `Set-Cookie2`, `Sec-WebSocket-Protocol`, `From`,
  `Forwarded`, the client-address headers (`X-Forwarded-For`,
  `X-Real-Ip`, `X-Client-Ip`, `True-Client-Ip`, `CF-Connecting-IP`),
  names containing `session`, `credential` or `signature`, the URL
  headers (`Location`, `Content-Location`, `Referer`, `X-Original-Url`,
  `X-Original-Uri`, `X-Rewrite-Url`, `X-Forwarded-Uri`,
  `X-Envoy-Original-Path`, `X-Request-Uri`, `Destination`, `Link`,
  `Refresh`), and parameters named `code` or `sig` or containing
  `token`, `secret`, `key`, `auth`, `password`, `session`, `credential`
  or `signature`. The check is by name, so it does not cover a credential
  sent under another name, a capture's own `redact` names, values the
  upstream echoes, or values hidden only because the whole URL is hidden
  (see [captures](CONFIG.md#captures)). Values are escaped for
  JSON; in plain text, event streams and headers, `<`, `>`, `&` and
  quotes become U+FFFD and control characters are removed, and templates
  are refused for HTML and other content types, so a templated mock does
  not inject markup.
- **Signals.** Client commands such as `snag export` cancel their request
  on SIGINT or SIGTERM, and `snag run` forwards them to its command. When
  a client command, or `snag run` after its command has exited, is still
  blocked 2 seconds after the signal (writing to a pipe or FIFO nobody
  reads, for example), snag exits with status 128+N instead of ignoring
  the signal; reports not yet written are then lost.
- **Terminal output.** Rule and proxy fields, preset text and captured
  traffic can contain terminal control characters. The CLI replaces
  control and format characters with `?` in tables and text lines, the
  TUI strips them, YAML output (`rule get`, `mock get`, `capture get`,
  `export`, `mock export`) escapes control characters, and `--json` output
  (`rule ls`, `rule get`, `mock ls`, `mock get`, `capture ls`,
  `capture get`, `proxy ls`, `preset ls`, `log`) writes DEL, the C1 controls U+0080-U+009F (8-bit CSI
  and OSC) and format characters such as bidi overrides as `\uXXXX`
  escapes, so printing it cannot send escape sequences to the terminal.
  Tools that decode the JSON, such as `jq -r`, print the decoded
  characters again, and the `snag run --report` file, which is written
  for other programs, keeps them as they are.
- **HTTP proxy Host check.** An `http` proxy answers `421 Misdirected
  Request`, and neither contacts the upstream nor answers from a mock
  route, when the request's `Host` is
  not an IP address, `localhost` or a name under `.localhost` (with any
  port). Without this check, a web page that rebinds its own DNS name to
  `127.0.0.1` could read upstream responses through the proxy: snag sends
  the upstream its own address as `Host`, which defeats Host allowlists
  such as Vite's or webpack-dev-server's, and would expose upstreams that
  only your machine can reach (VPN, TLS-only), and mock fixture files. `allow_remote: true` on a
  proxy turns the check off for that proxy. Refused requests produce an
  `error` event. On a proxy that terminates client TLS, a `Host` equal to
  one of its `tls.cert_names` is also accepted, over TLS only: the
  browser has then checked the certificate for that name, and a
  rebinding page under another name gets a certificate that does not
  match it.
- **Client TLS on http, grpc, pg, redis and mysql proxies.** Terminating TLS adds
  a few points to the ones above:
  - A proxy that terminates TLS applies the same redaction, body capture
    default (off) and `log.file` rules as a plaintext proxy, and records
    nothing more of the decrypted traffic.
  - A rebinding page that reaches an HTTPS proxy fails the handshake in
    the browser, because the proxy's certificate has no name of the
    page's; the Host check above still applies.
  - An upstream behind an HTTPS (`http`) proxy on `localhost` or `127.0.0.1`
    could set browser state for the whole host, because browsers apply
    `Strict-Transport-Security` and cookies per host, not per port. snag
    removes `Strict-Transport-Security` and `Alt-Svc` from upstream
    responses (a `set_headers` rule can still add them), so the
    dashboard, which is plain HTTP, is not forced to HTTPS. Cookies are
    not removed: an upstream behind any proxy on the dashboard's host,
    plaintext or HTTPS, can set or clear a cookie named `snag_session`
    (with HTTPS also a `Secure` one), which replaces or removes the
    dashboard's session cookie, and the dashboard is then signed out at
    its next page load. In Chromium, opening the `Dashboard:` URL again
    signs it back in, until that upstream sets the cookie again; other
    browsers were not checked. Cookies follow the host name in the
    browser's address bar, so open the dashboard under a host name the
    browser uses for no proxy, plaintext or HTTPS: for example the
    dashboard at `127.0.0.1` and every proxy the browser visits at
    `localhost` or `*.localhost` names (do not open an HTTPS proxy at
    `127.0.0.1`). Tested in Chromium 158: with the dashboard at
    `127.0.0.1` and an HTTPS proxy at `localhost` whose upstream sets a
    `Secure` `snag_session`, the dashboard stays signed in across
    reloads; with the dashboard under the same host name as the proxy
    (both `localhost`; both `127.0.0.1` with an HTTPS proxy; or both
    `127.0.0.1` with a plaintext proxy), a page load of the signed-in
    dashboard after such an upstream response is signed out (HTTP 401).
  - The handshake runs on the connection's own goroutine and must finish
    within 30 s (on `redis` proxies, counted from the client's first
    byte; on `mysql` proxies, from the SSL request, and the server's own
    login timeout can end it first), connection actions included; a pending handshake holds
    at most about 64 KiB. Nothing limits the number of pending
    handshakes except `max_conns`, when it is set.
  - Only TLS 1.2 and 1.3 are accepted, TLS 1.2 only with ECDHE-ECDSA
    suites with AES-GCM or ChaCha20-Poly1305. Each protocol offers only
    its own application protocol (ALPN), and a client that offers only
    other ones fails the handshake; `redis` and `mysql` proxies offer none
    (the ALPN a client offers is ignored). A `pg`
    client that offers no ALPN is accepted after the SSL request; with
    direct TLS it is closed after the handshake, as PostgreSQL does.
  - A `pg` proxy that terminates TLS refuses bytes that arrive together
    with a client's SSL request (`FATAL 08P01 received unencrypted data
    after encryption request`, no handshake); bytes that arrive after it
    are taken as the start of the TLS handshake, which then fails. The
    session after the handshake is read only through TLS, so plaintext
    injected ahead of the handshake is never taken as encrypted data.
    With direct TLS the bytes snag holds before the handshake are the
    client's own ClientHello, which goes to the handshake; anything that
    follows it is read only as TLS.
  - On `http`, `grpc` and `pg` proxies, client certificates
    (`tls.client_auth: optional` or `require`) are checked by Go's TLS
    library alone: `require` uses `RequireAndVerifyClientCert` and
    `optional` uses `VerifyClientCertIfGiven`, against the CAs in
    `tls.client_ca_file` only (never the system roots). Go also checks
    the `clientAuth` extended key usage and the validity period. snag
    adds no verification code of its own: no custom
    `VerifyPeerCertificate` or `VerifyConnection`. On `http` and `grpc`
    proxies every connection goes through the handshake, so no request
    reaches the rules or the upstream without the check. A `pg` proxy
    also accepts clients that never ask for TLS, so with `client_auth`
    `optional` or `require` it refuses a StartupMessage sent without TLS
    (`FATAL 28000`, before the server is dialed): skipping the SSL
    request cannot skip the check. A plaintext CancelRequest is still
    forwarded, as PostgreSQL does; it carries only the backend key the
    client learned inside its TLS session. Edits to `client_ca_file`
    take effect at the next config write through the API or CLI
    (re-importing the same config is enough) or at restart: snag compares
    the file's identity and rebuilds the proxy when it changed.
    `snag reset`, panic on or off (also when its time runs out), starting
    or stopping a scenario or moving it to its next step,
    `snag mock reset`, `snag mock reload`, `snag capture clear` and a
    rule expiring do not look at the file, so they neither pick up an
    edit nor fail while the file is missing. The rebuilt proxy has new
    session-ticket keys, so a client cannot resume a TLS session from
    before the rebuild to skip the new check. `redis`, `mysql` and `tcp`
    proxies refuse client certificates.
  - `tls.client_ca_file` is read without blocking (a FIFO is refused
    rather than waited on), must be a regular file of at most 4 MiB, and
    the names of its CAs must fit in one TLS certificate request
    (63 KiB), so a path to a pipe or a huge file cannot stall or exhaust
    a config change, and a file the proxy could not use is refused when
    the proxy is built.
  - Proxy certificates and their keys live in memory only and are valid
    for 7 days.
  - A `mysql` proxy that terminates TLS refuses bytes that arrive
    together with a client's SSL request unless their first byte is that
    of a TLS handshake record (`ERROR 1043`, no handshake); bytes that do
    start that way are read only by the TLS handshake, which fails unless
    they are a ClientHello. It reads the session
    after the handshake only through TLS, so plaintext injected ahead of
    the handshake is never taken as encrypted data. It requires TLS to the
    server (`tls.upstream: true`), so a password a TLS client sends in
    cleartext (`caching_sha2_password` full authentication) never
    crosses a plaintext leg; a relay without TLS to the server refuses
    every client before connecting to it.
- **Upstream TLS** verifies certificates by default (system roots, or
  `ca_file`). `insecure_skip_verify: true` must be set explicitly and logs a
  warning. `ca_file` must be a regular file (a symbolic link to one is
  fine); it is opened without waiting on a FIFO, so a FIFO there is
  refused instead of hanging config changes, panic mode and shutdown.
- **YAML decoding cost.** A config, rule or proxy document may hold at
  most 200,000 values. YAML is parsed with yaml.v3, which builds a node
  tree (a few hundred bytes per node) before the document can be checked,
  so snag first counts the values with a scan that builds nothing and
  refuses a larger document (`document too large`) before parsing it.
  Config files (`snag up -c`, `run`, `validate`), rule files
  (`snag rule add`) and control API bodies (so also `snag import`) are all
  checked this way. A document at the limit still costs up to about
  80 MB while it is decoded (measured), whatever its size in bytes; the
  API decodes one body at a time per request but has no limit on
  concurrent requests from token holders.
- **Statement regexp cost.** Postgres and MySQL `statement` patterns are RE2, so they
  never backtrack, but their cost is the statement length times the size
  of the compiled program, and counted repetitions such as `[^z]{1000}`
  expand into that many instructions. snag bounds both: the distinct
  statement patterns of a config may compile to at most 8192 instructions
  together (sized before anything is compiled, so a small hostile config
  cannot exhaust memory; identical patterns, such as a YAML alias reused by
  many rules, are parsed, compiled and matched once), and only the first
  16 KiB of a statement are matched. Case-insensitive parsing walks every
  code point of a character-class range, so the distinct patterns are also
  limited to 32 KiB and 64 ranges with an escaped or non-ASCII upper end,
  checked on the text before parsing. In the worst case, a config at those
  limits costs one to two seconds of CPU per statement and about a second
  to validate and compile (`POST /v1/panic` waits for an apply in progress
  to finish); ordinary patterns cost microseconds.
- **Glob cost.** Literal, prefix (`/v1/*`), suffix (`*.json`) and `*`
  globs are plain string comparisons. Other globs, and every `host` and
  `redis_command` glob, run an automaton whose cost is the value length times one word per 64
  pattern characters, and paths and header values can be up to 1 MiB. So
  that a small hostile config cannot pin a core per request, the distinct
  automaton globs of a config may use at most 4096 words together
  (counted once per field; identical globs on the same field, such as a
  YAML alias or header names that differ only in case, are matched once
  per request, and each header is looked up once), they are matched only
  against values of at most 64 KiB, and a rule or mock route may list
  at most 64 `match.headers`. Mock route globs count towards the same
  budget; a glob that a rule and a mock route share is counted once but
  matched by both, so the worst case per request can be up to twice
  that. A config at those limits costs up to about one to
  two seconds of CPU per request (measured: 0.25 to 1 s); ordinary globs
  cost microseconds. The
  `scope: route` key, which for Postgres and MySQL fingerprints the whole
  statement, is computed once per request or statement, not once per rule. The
  counters and rate-limit buckets of `scope: route` and `scope:
  connection` are bounded per config, not only per rule: a rule keeps at
  most 4096 routes and 16384 connections, and all rules of a config
  together at most 16384 routes and 65536 connections (measured: about
  4 MiB and 14 MiB), so a config with many keyed rules cannot multiply
  the per-rule limits.
- **Redis relay.** A Redis command's arguments are never held in memory
  whole: snag reads at most the first 64 KiB of a command to find its name
  and keys and streams the rest, and replies are streamed without being
  parsed into values. Per connection it keeps at most 1024 commands
  awaiting a reply. An HTTP request sent to a `redis` proxy (for example
  by a web page) ends the connection before any of its lines runs as a
  command, also when a rule would fault every command: request lines sent
  as inline requests reach the server untouched, and Redis closes the
  connection, and `POST` or `Host:` sent as a command makes snag close it
  itself, with an `error` event. Injected errors and misses are
  carried out by the real server (see [Limitations](LIMITATIONS.md#limitations)), so
  they show in its statistics. A loopback `redis` proxy gives other local
  users no access the server does not already give them, but each
  connection costs memory (measured with a test client, about 90 KiB
  per idle connection and about 520 KiB with 1024 commands awaiting
  replies), so set `max_conns` on proxies that untrusted local users can reach.
- **MySQL relay.** snag frames MySQL packets without decoding them whole:
  it looks at most at the first 64 bytes of a server packet and streams
  the rest, rows included, and its memory grows with the bytes that
  arrive, never with a length a peer claims. Per connection it reads one
  statement of up to 16 MiB at a time to inspect it, and keeps at most
  8 MiB of prepared-statement text (4096 statements), 1 MiB of saved
  parameter types and 1024 commands awaiting a response; an idle
  connection costs about 180 KiB of heap once logged in (measured). A loopback `mysql`
  proxy gives other local users no access the server does not already
  give them, but memory grows with every connection, so set `max_conns`
  on proxies that untrusted local users can reach. A server's LOCAL
  INFILE request is passed to the client unchanged, so the client's own
  `local_infile` setting decides whether a file is sent, as without snag;
  snag never opens a file, and it closes the connection when a server
  asks for one from a client that did not allow it. With `client_tls:
  deny` (the default) a client that prefers TLS continues in plaintext
  between it and snag without being told (snag logs this at start for
  each such proxy). A client that fetches the server's RSA key for
  `caching_sha2_password` gets it over that plaintext leg, so it can
  trust the key only as far as it trusts the leg to snag: fine on
  loopback; for a proxy reached from other hosts (`allow_remote: true`)
  use `client_tls: passthrough`, or `terminate` with a client that checks
  snag's certificate.
- **Event-stream cost.** The upstream decides what an event stream
  holds, so the `sse_*` actions parse it incrementally, inspecting each
  byte once however the stream is split into reads, and buffer at most
  one event of 1 MiB (plus a 32 KiB read) per stream and 64 MiB for all
  streams of the process together; a stream over either limit passes the
  rest of its bytes through untouched. Upstream JSON is never decoded:
  injected error events are encoded from validated configuration values.
  The buffer and the `sse_disconnect` timer are released when the request
  ends, however it ends.
- **Local CA.** The CA key (`ca-key.pem`) is the most valuable thing
  snag keeps: anyone who holds it can make certificates that every
  program trusting the root accepts. snag limits what such a key can do
  and who can reach it:
  - The root and the intermediate carry critical name constraints, so
    clients that enforce them accept only certificates for `localhost`,
    the loopback addresses and the names given with `--permit`
    (`--ca-permit` for an `--ephemeral-ca` CA). URI and email names are
    limited to the reserved domain `invalid`. The
    intermediate cannot sign another CA, and the root's key is thrown
    away after it signs the intermediate, so a stolen key cannot make an
    unconstrained CA.
  - By default the CA covers loopback names only; any name that real
    hosts use needs `--allow-real-names` (`--ca-allow-real-names` for an
    `--ephemeral-ca` CA) and is printed as a warning.
  - The directory is 0700 and the key 0600, created exclusively; loading
    refuses symlinks, files of another user, extra hard links, a key
    readable by others and a chain whose parts do not match, so another
    local user cannot read the key or plant a CA of their own.
    `snag cert init` refuses to replace an existing CA without `--force`.
  - The key never leaves snag: no API route creates a CA or returns key
    material, and the key is not printed, logged or exported. The key of
    an `--ephemeral-ca` CA lives only in the memory of that process and
    is never written; `snag run` writes only its root certificate to a
    temporary file, which it removes when the run ends.
  - The root certificate itself reaches clients over the plain-HTTP
    control API (`GET /v1/ca`, `snag cert export --from-api`,
    `snag cert status --from-api`). By default that API listens on
    loopback only. With `--allow-remote-api` the token itself crosses
    plain HTTP, so treat remote-API mode as untrusted as a whole: someone
    on the path can replace the root as easily as read the token, and
    pinning a fingerprint does not restore integrity there.
    `--expect-sha256` and `CertPoolExpect` guard against talking to the
    wrong instance (another `snag up` on the port), not against such an
    attacker.
  - snag never adds the root to a trust store. The CA expires after a year
    by default, `snag cert status` shows its expiry, and `snag cert rm`
    prints how to untrust it. Running instances notice a rotated or
    removed CA at each proxy's next handshake (checked at most once a
    minute).
  - Copies left in `ca.tmp-*` or `ca.prev-*` by a crash during
    `snag cert init --force` are removed by the next `init`, `ensure` or
    `rm` and reported by `status`, so `rm` does not leave a key behind.

  What stays:
  - Constraint enforcement depends on the client. Go enforces the root's
    and the intermediate's constraints when it verifies the chain itself
    (on Linux, or with an explicit root pool); on macOS and Windows a Go
    program using the system trust store hands verification to the
    system, which was not tested. The OpenSSL 3.0.13 command line
    tools, Node 22 and Python 3.13 (both on OpenSSL 3.5) and OpenJDK 21
    were checked: each accepts the CA's chain and rejects a certificate
    for `example.com` or `10.0.0.1` signed with its key. Browsers, NSS,
    Schannel, Secure Transport and rustls were not tested. A client that
    ignores name constraints is protected only by the key staying private,
    and snag cannot detect such a client.
  - A certificate without subject alternative names whose common name is
    a host name was not tested: a client that still matches host names
    against the common name might accept one for any name made with a
    stolen key. Go does not fall back to the common name.
  - The name constraints are critical and include URI and email
    constraints. A client that does not support those might reject the
    whole chain. OpenSSL, Node, Python, Java and Go accept it; untested
    clients may not.
  - Malware running as you, or root, can read the key file or snag's
    memory, as with any CA tool. snag does not disable core dumps.
  - `--allow-real-names --permit api.example.com` makes a CA that can sign
    `api.example.com` and its subdomains for you, by design.
  - `snag cert init --force` swaps the directory with two renames; between
    them there is no CA, and a running snag that checks then logs one
    warning and keeps its current certificates.
  - There is no revocation: snag publishes no CRL or OCSP. If
    `ca-key.pem` leaks, remove the root from every trust store you added
    it to (`snag cert rm` prints how) and create a new CA with
    `snag cert init --force`. A leaked proxy certificate key expires
    within 7 days.

**Trace export (outbound).** With an `otel` block, span data leaves the
process, over plain HTTP:

- Only `localhost` and loopback endpoints are accepted. Any other
  destination needs a process flag naming it, `--allow-remote-otel=HOST[:PORT]`
  on `snag up` or `snag run` (at most 8); a config, `PUT /v1/config` and
  `POST /v1/otel/test` cannot widen that list, so a hostile config can
  only choose among the destinations the operator named. Unspecified,
  link-local (cloud metadata addresses included), multicast and broadcast
  addresses are always refused: as literals, and as the resolved and
  connected addresses of an allowed name. snag never connects to one of
  its own proxy listeners, follows no redirect and uses no proxy from the
  environment.
- Exported: method, path (without the query), status, rule and action
  names, the decisions snag took, IDs, and with `log.pg_statements` or
  `log.mysql_statements` the normalized statement text (literals replaced
  by `?`). Never exported: queries, headers, bodies, cookies, client
  addresses, user agents, host names or anything about the machine. Paths
  are exported: do not put secrets in paths, or leave the block out.
- There are no credential, header or environment-sourced fields, and
  `OTEL_*` variables are not read, so there is nothing secret to send.
  Userinfo in the endpoint is refused.
- Spans travel unencrypted. Export to a remote collector only on a
  trusted bridge or container network, or to a local collector that
  forwards over TLS. A receiver on `127.0.0.1:4318` may belong to another
  local user, who then receives the span data; on a shared host, export
  to a collector port of your own.
- The collector's answer is read up to 64 KiB, each batch has 10 seconds
  for all its attempts, queued spans are bounded (16 MiB, `max_queue_spans`),
  and a collector's `Retry-After` delays export by at most 60 seconds.
  Status, metrics and logs report a failure by class only, never by the
  collector's text. Export never produces events.

**Testcontainers module.** `modules/snagtc` runs snag with
`--api 0.0.0.0:8475 --allow-remote-api` inside its container and
publishes the API and proxy ports only on the address of its host mode
(`127.0.0.1` unless gateway or remote mode is accepted with an option;
all interfaces in remote mode when the Docker host is a name, not an IP).
The token is generated per container (unless `WithToken` sets one),
never printed and scrubbed from errors. All clients that do not connect over the container's own
loopback share one failed-attempt bucket, the test's client included, so
any sibling container or local user of the Docker host, and in remote
mode anyone who can reach the published API port, can lock it out
(429). See
[Testcontainers (Go)](GUIDE.md#testcontainers-go).

**Test tooling.** `scripts/pg-test-server.sh` runs a Postgres superuser
on `127.0.0.1`, which every local user can connect to, and a superuser can
run shell commands as the server's account (`COPY ... FROM PROGRAM`). So
the script gives each data directory its own random password (32 random
bytes, hex), kept in `password` inside the data directory with mode 0600
and never passed on a command line, and prints it only in the DSN. The data
directory defaults to `$XDG_STATE_HOME/snag/pg-test`
(`~/.local/state/snag/pg-test`), or `~postgres/snag-test-pg` when run as
root, since the server then runs as `postgres`; `SNAG_PG_DIR` overrides
it. The script creates the directory with mode 0700 and refuses one that
is a symbolic link, belongs to another user or gives group or others any
access, so a directory another local user planted is never used, chowned
or chmodded. A data directory made by older versions of the script, which
used the published password `snagtest` and `/var/tmp/snag-pg`, is refused:
stop that server (`SNAG_PG_DIR=/var/tmp/snag-pg scripts/pg-test-server.sh
stop`) and delete the directory. `scripts/integration.sh` takes the DSN
from the script, not from whatever listens on the port, and stops a server
it started when the tests end. With `SNAG_PG_TLS=1` the script starts the
server with TLS, for tests of TLS between snag and the server, using a
throwaway self-signed certificate it makes with openssl in the data
directory (key mode 0600) and removes on `stop`. `scripts/integration.sh`
starts its server that way when openssl is installed; those tests skip
against a server without TLS (one already running without it is kept,
and the script prints a line saying they are `SKIPPED`).

`scripts/redis-test-server.sh` does the same for Redis: a random password
per data directory (kept in owner-only files, passed to `redis-cli` in
`REDISCLI_AUTH`, never on a command line), a directory under
`$XDG_STATE_HOME/snag/redis-test` (`SNAG_REDIS_DIR` overrides it) that
must be a real directory of yours with mode 0700, and a random port kept
in that directory. Before it prints the URL with the password, it checks
that the listener on the port is the server it started, so a port another
local user bound first never receives the password. It stops only the
server it started.

`scripts/mysql-test-server.sh` runs mysqld on `127.0.0.1` with a root
account that can do anything on the server, so it does the same: a random
root password generated with the data directory and set by an init file
before the server first listens (root never has an empty password), kept
in owner-only files and given to the mysql client in an owner-only option
file, never on a command line or in `MYSQL_PWD`; a directory under
`$XDG_STATE_HOME/snag/mysql-test` (`SNAG_MYSQL_DIR` overrides it) that
must be a real directory of yours with mode 0700; and, before it prints
the DSN, a check that the server's only TCP listener is `127.0.0.1` at
its port. `scripts/mariadb-test-server.sh` runs the `mariadb:11.4` image
pinned by digest with `--pull=never` (it never starts a Docker daemon),
publishes its port on `127.0.0.1` only, hands Docker only the hash of
its random root password (through an owner-only env file), keeps its
files under `$XDG_STATE_HOME/snag/mariadb-test` (`SNAG_MARIADB_DIR`) and
checks that the server answering on the port is its container before it
prints the DSN. Both stop only the server they started.

**`--allow-remote-api`.** This flag exposes the control API on a
non-loopback address over plain HTTP. Anyone who can reach the port and
read the token, which travels unencrypted, can add proxies that listen on
your machine and forward to any host it can reach, and can read the
decision log. The Host check still refuses DNS names, but accepts any IP
literal on the API port. Do not use the flag on networks you do not
control. To reach snag on another machine, use an SSH tunnel to its
loopback API instead.

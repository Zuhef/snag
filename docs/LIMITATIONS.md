# Limitations

**General**

- snag proxies at the application level and terminates TCP. There is no
  packet loss: dropping bytes in a userspace proxy would corrupt the stream.
  Use `stall`, `latency`, `limit_data` or `reset_peer` to approximate a bad
  link, or kernel tools (tc netem) for real loss.
- `tcp` proxies forward an abort as an abort. When the client or the
  upstream connection fails (for example with a TCP reset), snag first
  delivers the bytes it already read from that side, with the same
  shaping as before an end of stream, and then resets both connections
  (a TLS upstream gets no `close_notify` first), so the other peer sees
  `ECONNRESET` and never a clean end of a truncated stream. Bytes still in snag's own socket send buffer when it
  sends the reset can be lost, as with any reset. If a write to the other
  peer fails, or a fault such as `limit_data` fires, while those bytes are
  delivered, the connection ends at once, still with a reset; so does a
  failed write to the aborting side that snag sees before the failed read.
  The http, grpc, pg, redis and mysql proxies handle a client abort at
  their protocol level instead; a pg, redis or mysql proxy that holds a
  delayed statement or command notices it only when the delay ends (next
  item).
- A client that hangs up (with a FIN or a reset) while a `pg_delay`,
  `redis_delay` or `mysql_delay` holds its statement or command is not
  noticed until the delay is over: snag keeps the upstream connection
  open until then, and the held statement or command still reaches the
  server.
- `scope: route` and `scope: connection` counters and rate-limit buckets
  are kept for at most 4096 routes and 16384 connections per rule, and
  16384 routes and 65536 connections across all rules of a config. Past
  that, the least recently used route or connection is forgotten and its
  count (or bucket) starts over the next time it is seen.
- `corrupt_bytes` on a TLS stream only causes handshake or record errors.
  Corrupt at the HTTP level (`corrupt_body`) instead.
- Decisions are deterministic for a given seed and *arrival order*.
  Concurrent clients change the order, so `percent` decisions can land on
  different requests between runs. Wall-clock features are outside this
  promise, like the `window` trigger: rule `ttl`/`expires_at` and panic
  `ttl` (which requests see a rule before it expires, or before timed
  panic mode ends); the Retry-After checker (whether a retry is early
  depends on timing, and with `refault` an early retry skips rule
  evaluation, so later counters and random draws shift);
  `sse_disconnect` (where the time-based cut lands); and SSE pass-through
  for lack of buffer budget (it depends on other concurrent streams). SSE
  drop, duplicate, jitter, truncate and error placement are
  deterministic. On Redis connections, three things depend on timing:
  which commands are inspected once more than 1024 await their replies on
  one connection (it depends on how fast replies arrive), when a
  `redis_delay` ends early because panic mode turned on or its rule went
  away, and decisions abandoned when the server sends a reply snag did not
  expect. On MySQL connections, startup-phase rules are decided when a
  connection is accepted, so port probes and pool warm-up connections
  consume their counts; whether an execute of a prepared statement is
  inspected at all depends on the connection's history (statements
  forgotten when its table is full, saved parameter types, long data), and
  a command that switches the connection to a plain relay stops its
  events, so later counters shift; whether the client sees the injected
  error or an error of the server's own depends on the server; and a
  `mysql_delay` ends early when panic mode turns on or its rule changes
  or goes away (a scenario phase change included), at a moment that
  depends on timing.
- Event-stream actions need an uncompressed `text/event-stream` response:
  a stream the upstream compresses anyway passes through untouched. An
  event over 1 MiB, or more than 64 MiB of buffered events across all
  streams, passes the rest of that stream through untouched.
- The Retry-After checker keys deadlines by route (method and path, plus
  the `key_headers` and, with `key_client`, the client IP). Concurrent
  clients that share a key share a deadline, so one client's first
  request can count as another's early retry. It tracks at most
  `max_keys` routes (default 4096, at most 16384) and arms only on a
  single `Retry-After` value; waits longer than a day count as one day.
- Rule deadlines are wall-clock times, so setting the system clock forward
  can end a rule early, and setting it back delays rules whose deadline
  was written as `expires_at`. A rule given its deadline by a `ttl` also
  counts down on the server's monotonic clock until a restart, so setting
  the clock back does not keep it alive longer.
- Only run configs you trust. `log.file` is an output path chosen by the
  config: a config that names one of your own files, such as
  `~/.bashrc`, makes snag append JSON event lines to it (and narrow it to
  mode 0600). Event text includes values that clients and upstreams
  control (paths, upstream host names in error details), so appending to
  a shell startup file can run commands. snag cannot tell such a path
  from a log file you meant to use.
- Captured bodies are bounded in total, not only per event. The ring
  buffer keeps at most 128 MiB of captured bodies, each WebSocket
  subscriber 16 MiB (32 MiB more while a filter change is pending) and
  the `log.file` queue 64 MiB; each of these may hold one body larger than
  its budget when it holds no other. Over budget, older events keep
  `body: {"truncated": true}` without `before` and `after`. These budgets
  are never reached at the default `log.max_body_bytes` (4096). With the
  maximum cap (64 MiB per side) and 64 WebSocket clients, snag can still
  hold a few GiB of bodies, so raise the cap only as far as you need.
- An event lists at most 64 applied `{rule, action}` entries. A request
  that matches more (up to 1024 rules of 8 actions each) keeps the first
  64 in `applied` and counts the rest in `applied_omitted`; this keeps a
  config with many matching rules from filling memory with event data.
  Rule statistics and `/metrics` still count every action, but a log or
  stream filter on a rule only matches it among the kept entries (or
  `rule`, the first one). `snag log` and the TUI show the omitted count as
  `+N more`; the dashboard lists only the kept entries.
- `GET /v1/log` (the dashboard and TUI backlog, `snag log`) answers at
  most 32 MiB of JSON. JSON escaping makes some bodies up to six times
  longer (each `<`, `>`, `&` or control character becomes `\u003c` and
  the like), so a log with large captured bodies can exceed that. The
  oldest events of such an answer then show `body: {"truncated": true}`
  although the ring still holds their bodies (`snag log --follow` and
  the dashboard's live stream show each body as it arrives), and if the
  events do not fit even without bodies, the oldest ones are left out
  (with `since_seq`, the newest ones, which the next page returns).
- `log.file` and `api.listen` are read once at start. `snag import` and
  `PUT /v1/config` accept new values and store them in the running config,
  but they take effect only when snag is started again with a config that
  contains them (snag does not write its config to disk; use
  `snag export -o FILE` first).
- On every protocol, edits to the upstream `tls.ca_file` take effect only
  when the proxy's spec changes, when the proxy is rebuilt because its
  `tls.client_ca_file` changed, or at restart.
- A proxy that is not running although its spec did not change (for
  example one that could not be restarted after a failed apply) is not
  retried by later applies. Disable and enable it
  (`snag proxy disable NAME && snag proxy enable NAME`).
- The rates in `/v1/stats` (and the TUI and dashboard) are counts over the
  last 60 seconds divided by 60, also during the first minute after start
  or reset.
- A glob that needs the automaton (one with `?`, a `*` inside the
  pattern or at both ends, or any `host` or `redis_command` glob) does
  not match a path, host or header value longer than 64 KiB, even one it
  would otherwise match. Literal, prefix, suffix and `*` globs match
  values of any length.
- Seeds are unsigned 64-bit integers. Generated seeds are usually above
  2^53, which JavaScript's `JSON.parse` cannot represent exactly. The
  dashboard reads the exact value from the raw response (and marks the
  value with `≈` where it cannot); other JavaScript consumers of the API
  may see a rounded seed. Set a smaller seed if that matters.
- `snag run --ephemeral-ca` removes its temporary copy of the root when
  it exits, also on SIGINT and SIGTERM. Ended by a signal it does not
  catch (SIGKILL, SIGHUP, SIGQUIT), it leaves its `snag-run-*` directory
  in the temporary directory; the directory holds only the public root
  certificate.

**HTTP**

- Clients speak HTTP/1.x to snag, in plaintext or over TLS that snag
  terminates (`tls.client: terminate`), never HTTP/2: a client that offers
  only `h2` fails the TLS handshake. snag makes the TLS connection to the
  upstream, which it speaks HTTP/1.1 to.
- `json_mutate` re-encodes the document: object keys come out sorted and
  whitespace is lost. Bodies with a `Content-Encoding` other than identity,
  and bodies that are not valid JSON, are passed through unmodified with an
  `error` event.
- `corrupt_body` flips each byte independently with probability
  `percent_bytes/100`, so the number of changed bytes varies.
- Actions that buffer the body (`json_mutate`, and `truncate` by
  `fraction` when the length is unknown) are limited to 8 MiB. Larger
  bodies pass through unmodified with an `error` event. `json_mutate`
  also passes through, with an `error` event, documents with more than
  262,144 values (counted as opening brackets, commas and colons, so a
  key and its value count twice): decoding JSON costs far more memory than
  its size. Mutating one document can still take about 65 MiB of memory
  (its buffer, the decoded tree and the re-encoded copy). At most 4
  documents with 16,384 or more values, or of 1 MiB or more, are decoded
  at once across all proxies; others wait, and the wait counts towards the response time.
  The CPU cost of one `json_mutate` is about linear in the document and
  its number of paths (many deletes from one array do not copy the array
  each time), and a long list of paths is abandoned when the client goes
  away.
  Every buffered response holds a buffer of up to 8 MiB until its client
  has read the response (there is no write timeout, so a stalled client
  keeps it), and there is no global limit on that apart from `max_conns`. Streaming actions
  (`truncate` by `bytes` or on a known length, `corrupt_body`,
  `delay_body`) have no limit.
- Body changes keep validators such as `ETag` unchanged.
- The `Host` check of `http` proxies only stops pages that use DNS
  rebinding from reading responses. A web page can still send blind
  cross-origin requests to `http://127.0.0.1:<port>` (like any local
  service), and `grpc`, `pg`, `redis`, `mysql` and `tcp` proxies check
  nothing (a `redis` proxy closes a connection that sends an HTTP request,
  as Redis does, and a `mysql` proxy closes it before anything reaches
  the server). Proxies with
  `allow_remote: true` accept any `Host`.
- Mock routes exist for `http` proxies only (not `grpc`, `pg`, `redis`,
  `mysql` or `tcp`). They match on method, path, host and headers, never on the
  request body or query string; a mock never reads the request body.
  A fixture file is read again only when its route is added or its
  responses change, or on `snag mock reload`.
- HAR capture records `http` proxies only. A mocked request's body is
  never read, so its entry has none. Bodies are not decompressed:
  compressed ones are written as base64 of the compressed bytes. Timings
  are coarse (`send` is always 0) and a WebSocket is one entry, written
  when it closes. Dropped connections are entries with status 0, which
  replay tools may serve as an empty 200. See the limits in
  [docs/CONFIG.md](CONFIG.md#captures).
- Requests that Go's HTTP server rejects before snag's handler runs
  (malformed requests, request headers over 1 MiB) get a 400 or 431 from
  the server and produce no event.

**HTTPS and TLS from clients** (`http`, `grpc` and `redis` proxies with
`tls.client: terminate`, `pg` proxies with `pg.client_tls: terminate` and
`mysql` proxies with `mysql.client_tls: terminate`)

- Certificates cover exactly the names listed in `cert_names`, and only
  names the local CA permits: no wildcard certificates, and no
  certificate made up for whatever host a client asks for (snag is a
  reverse proxy, not an intercepting forward proxy).
- There are no TLS faults: no injected alerts, handshake failures or
  certificate problems. Connection actions act on the encrypted bytes
  only (see [CONFIG.md](CONFIG.md#l4-actions-on-tls-proxies)).
- On `http` proxies, `drop` ends a TLS connection with a TCP reset, and
  `truncate` without `fix_length` and an SSE `end: abort` close it after
  the cut, all without a TLS `close_notify`. Clients that require one (the `openssl
  s_client` tool, for example) report a truncation.
- The certificates are ECDSA only. A client that supports only RSA
  certificates fails the handshake, and so does an HTTP/2 client limited
  to TLS 1.2 that offers only `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  the suite HTTP/2 makes mandatory for TLS 1.2.
- On `http` and `grpc` proxies, snag adds no `X-Forwarded-Proto` or
  other `X-Forwarded-*` header, so the upstream does not know the client
  used HTTPS. An upstream that builds absolute URLs or redirects emits
  `http://host:PORT/...`, which then reaches the TLS port in plaintext
  and gets `400`. Add the header
  with a `set_headers.request` rule (see
  [HTTPS and TLS from clients](TLS.md#https-and-tls-from-clients)).
- The handshake must finish within 30 s, and injected connection delays
  (`latency`, `bandwidth`, `stall`) count towards that limit. A client
  stalled in its handshake holds a `max_conns` slot for up to 30 s. On
  `redis` proxies the 30 s count from the client's first byte (see
  **Redis** below); on `mysql` proxies the server's own login timeout
  can end the handshake first (see **MySQL** below).
- Which names a CA permits beyond the defaults is checked only by the
  `--allow-real-names` gate of `snag cert init` and `snag cert ensure`
  and the `--ca-allow-real-names` gate of `snag up` and `snag run` with
  `--ephemeral-ca`; there is no public suffix check.
- A running proxy looks at the local CA directory again only when a
  handshake arrives, at most once a minute, so a proxy that gets no
  handshakes notices no change; building or rebuilding a proxy looks
  too. Each look compares every file's device, inode, size and
  modification time with those of the files snag loaded: a `chmod` that
  loosens `ca-key.pem` or the directory is not noticed, and the CA
  already loaded stays in use, also by proxies built afterwards, until
  one of the files is written, replaced or removed. `snag cert status`
  and `GET /v1/ca` check the permissions each time: they report a key
  file group or others can read and a directory they can write, and
  quietly set a directory they can only read or search back to 0700, as
  loading the CA does.
- Handshake bytes, ciphertext and certificate serials are random, so a
  fixed `seed` reproduces which bytes a connection action hits but not
  which TLS record they belong to.
- Client certificates (`tls.client_auth: optional` or `require`) are
  checked on `http`, `grpc` and `pg` proxies only; `redis`, `mysql` and
  `tcp` proxies refuse them.
- Edits to `tls.client_ca_file` take effect at the next config write
  through the API or CLI (re-importing the same config with `snag
  import` or `PUT /v1/config` is enough) or at restart, never by
  themselves. `snag reset`, panic on or off (also when its time runs
  out), starting or stopping a scenario or moving it to its next step,
  `snag mock reset`, `snag mock reload`, `snag capture clear` and a rule
  expiring do not look at the file: they neither pick up an edit nor
  fail while it is missing. snag compares the file's device and inode
  (on Unix), size and modification time, so a rewrite that keeps the
  inode and the size and lands within the file system's timestamp
  granularity of the previous write, or keeps the old modification time
  (a copy that preserves the source file's time, a tool that sets fixed
  times), is not noticed, and neither is a change of permissions alone.
  Writing a new file and renaming it over the old one is noticed unless
  the file system gives the new file the old one's inode number, size
  and modification time, which can happen after two replacements between
  re-applies with a tool that sets fixed times. The rebuild that picks
  up an edit closes the proxy's open connections after 2 seconds. While
  the file is missing, or replaced by one snag cannot load, every config
  write that keeps a proxy naming it enabled fails (the API answers
  409), a rule write included; restore the file, or disable or remove
  every proxy that names it in one change (`snag import` or `PUT
  /v1/config` of a config where they are all disabled or removed): `snag
  proxy disable` changes one proxy at a time, and each change fails
  while another enabled proxy still names the file.
- The dashboard cannot set up a proxy that terminates client TLS or
  change how it does: do that in YAML (`snag import`), with `snag proxy
  add` (remove the proxy and add it again to change it) or through the
  API. Saving such a proxy from the dashboard's proxy dialog keeps
  `tls.client`, `pg.client_tls` or `mysql.client_tls`, `cert_names`,
  `client_auth` and `client_ca_file` as they were.

**gRPC**

- Clients connect with h2c or, with `tls.client: terminate`, HTTP/2 over
  TLS that snag terminates; there is no HTTP/1.1 upgrade.
- Faults apply when a call starts, before anything is forwarded. There are
  no faults between messages of a streaming call. Connection-level actions
  still shape the stream throughout.
- `reset_stream` sends RST_STREAM with INTERNAL_ERROR. grpc-go reports
  `codes.Internal`.
- `set_headers` and `remove_headers` do not edit response trailers.
- Request metadata is limited to 64 KiB and 100 fields per call
  (HTTP/2 counts name, value and 32 bytes per field, and the
  pseudo-headers such as `:path` count as fields). snag advertises the
  byte limit in its HTTP/2 settings, so most gRPC clients fail a call
  over it themselves (grpc-go reports `codes.Internal`). Otherwise, and
  for a call over the field limit, Go's HTTP/2 server answers with HTTP
  431 (grpc-go reports `codes.Unknown`), or closes the connection with
  PROTOCOL_ERROR when the block is far over the limit. Such calls never
  reach rules or the upstream and produce no event. The names declared in
  a `trailer` field and the request trailers are limited the same way,
  each on its own (oversized trailers reset the stream).
- Memory per call is bounded by HTTP/2 flow control and the metadata
  limits, not by a global limit. When a client reads slowly or not at
  all, the upstream can send at most 64 KiB ahead per call, which snag
  holds along with a 32 KiB copy buffer. Each call also holds its request
  metadata for its whole life: measured about 100 KiB per call at the
  limit, and about 300 KiB when the client also declares and sends
  request trailers at the limit. While a call's request stream is open
  (client or bidirectional streaming), Go's HTTP/2 client also holds a
  buffer of up to 512 KiB per call, sized by the upstream's advertised
  frame size; a Go net/http upstream advertises 1 MiB frames, so measured
  about 500 KiB per call. A client connection may have 1000 calls open,
  so one connection can make snag hold about 400 MiB, or about 900 MiB
  with open request streams to such an upstream. Response headers and
  trailers from the upstream may each be up to 1 MiB per call.
  `max_conns` is the only limit on the total.
- The 64 KiB per-call window also limits each call's download rate to
  about 64 KiB per round trip to the upstream (no limit worth noting on
  loopback; about 1.3 MB/s at 50 ms).

**Postgres**

- snag never fakes transaction state. To inject an error, it replaces the
  statement with a substitute that makes the real server fail at the same
  point (a Simple Query becomes a syntax error on a nonce identifier, an
  extended-protocol Execute targets a nonexistent portal, a simple COMMIT
  becomes `ROLLBACK` followed by a failing cast), then swaps that error for
  the injected one. As a result, the server log shows one error naming a
  `snag_...` nonce for each injected error.
- A COMMIT sent with the extended protocol (pgJDBC does this) is faulted
  like any statement: the client sees the error and the transaction stays
  failed (`E`) on both sides instead of ending. The client's next ROLLBACK
  ends it.
- With SQL-level `PREPARE` and `EXECUTE`, rules see the text of those
  statements (`EXECUTE p`), not the text of the prepared statement, so a
  `statement` match on the prepared SQL does not match its executions.
- `statement` patterns see only the first 16 KiB of a statement. Text after
  that never matches, and on longer statements `$`, `\z` and `\b` treat the
  cut as the end of the text. The distinct `statement` patterns of a config
  may total at most 32 KiB, contain at most 64 `-` characters followed by
  `\` or a non-ASCII character, and compile to at most 8192 RE2
  instructions together (`.{0,200}` is about 400, `[^z]{1000}` about 1000);
  write bounded repetitions sparingly. Once one limit is exceeded, later
  distinct patterns are not checked, so fix that error and validate again.
  A statement already being matched finishes matching even if panic mode
  is turned on or the rule is deleted meanwhile (bounded by these limits to
  one to two seconds of CPU in the worst case).
- Query or Parse messages over 16 MiB, statements evicted from the relay's
  bounded tracking maps, and statements sent while 1024 substitutions are
  already waiting for the server are executed without consulting the rules
  and produce no event.
- Nothing is injected in the middle of a COPY or between row-limited
  fetches of one portal.
- Statement-phase FATAL errors and `pg_terminate` are written to the
  client immediately, ahead of responses still in flight.
- `dur_ms` of a statement event is only the delay snag injected. snag does
  not time the server's answer.
- Startup faults produce one `fault` event without a request ID. Startups
  that pass produce no event.
- With `client_tls: passthrough`, only connection-level actions apply.
- With `client_tls: terminate` and `tls.upstream: true`, SCRAM channel
  binding cannot work: the client binds to snag's certificate and the
  server checks its own, so `channel_binding=prefer` (the default) and
  `require` fail with `SCRAM channel binding check failed`. Set
  `channel_binding=disable` on the client, or let snag reach the server
  without TLS. snag explains each such failure in one `error` event.
- With `tls.upstream: true` and a server that uses SCRAM, a libpq client
  that reaches snag in plaintext fails whatever its `channel_binding`
  (`server offered SCRAM-SHA-256-PLUS authentication over a non-SSL
  connection`; with `channel_binding=require`: `channel binding
  required, but SSL not in use`), with `client_tls: deny` as with `terminate`; pgx logs
  in with `channel_binding=disable` or `prefer` (with `require` it
  fails: `channel binding required but channel binding data is not
  available`). Switch the proxy to `client_tls: terminate` and connect
  with TLS and `channel_binding=disable`, or let snag reach the server
  without TLS.
- Direct TLS (PostgreSQL 17 clients with `sslnegotiation=direct`) needs
  `client_tls: terminate` (or `passthrough`, which relays it to the
  server). On a `deny` proxy snag answers the ClientHello with
  `FATAL 08P01 invalid startup packet length` and closes, so the client
  reports a failed TLS handshake. On a `terminate` proxy, a client that
  asks for direct TLS must offer ALPN `postgresql`, as PostgreSQL
  requires: one that offers none completes the handshake and is then
  closed, and one that offers only other protocols fails the handshake;
  each gets one `error` event and no Postgres error. Direct TLS was
  tested with pgx, psycopg 3.3 with libpq 18 (`sslnegotiation=direct`),
  node-postgres 8.23 (`sslnegotiation=direct`), pgJDBC 42.7.15
  (`sslNegotiation=direct`) and Go's TLS client; psql 16 cannot ask for
  it.

**Redis**

- Standalone Redis only: no Cluster or Sentinel, and `MOVED` and `ASK`
  cannot be injected. Tested with Redis 7.0; Valkey has not been tested.
- Clients speak plaintext to snag unless the proxy terminates their TLS
  (`tls.client: terminate`); without it, a client that starts a TLS
  handshake (`rediss://`) is refused with an `error` event. Either way
  snag can speak TLS to the server (`tls.upstream`).
- Throughput: a `redis` proxy inspects every command and publishes an
  event for each, and costs far more than a `tcp` proxy. Measured with
  `redis-benchmark -c 50 -t get,set,lpush,lpop,mset` on 4 cores, its
  throughput was 51-57% below the `tcp` proxy's for the single-key
  commands and 33% below for MSET with 16 commands pipelined (56-60% and
  37% with 10 rules that do not match), and 26-30% below without
  pipelining. That misses the target of at most 15% below a `tcp` proxy.
  See
  [docs/PERFORMANCE.md](PERFORMANCE.md#redis).
- snag never fakes transaction state. To inject an error it sends the
  server, in the command's place, a command the server answers at exactly
  the same position: the unknown command `snag.<nonce>` (or `DISCARD`
  for EXEC and DISCARD), and swaps only that reply. `redis_miss` sends the
  command with every key renamed to one that cannot exist (the original
  key followed by a suffix). So the server sees the substitutes:
  `snag.<nonce>` does not show in MONITOR or the command statistics, but
  counts in `errorstat_ERR` and the error totals of `INFO stats`, and
  `DISCARD` substitutes show in MONITOR and `cmdstat_discard`. Renamed
  keys start with the original key, so ACL key patterns usually still
  match; when one does not, the client gets the server's real `-NOPERM`.
- `redis_error` needs a server whose unknown-command error repeats the
  command name, as Redis does. snag checks every swapped reply, and when
  the server's answers do not line up with the commands (any other
  answer, or one that names the nonce where it should not), it closes the
  connection with an `error` event rather than let the client see a reply
  out of place.
- SUBSCRIBE and its relatives, MONITOR, CLIENT REPLY OFF or SKIP,
  REPLCONF, SYNC, PSYNC and inline requests (plain text lines) switch the
  connection to a byte-for-byte relay once forwarded, and so does a reply
  snag cannot attribute to a command: later commands on that connection
  get no rules and no events, and RESET does not switch it back.
- Module commands that send no reply or more than one are not supported:
  the client still receives the server's bytes unchanged, but replies are
  attributed to the wrong commands, and once an injected fault is
  involved the connection is closed. `SCRIPT DEBUG YES` or
  `SCRIPT DEBUG SYNC` sessions break the matching the same way.
- Commands that scripts and functions run (EVAL, FCALL) are not seen:
  rules see the EVAL or FCALL command itself.
- Commands snag's table (Redis 7.0's) does not know, such as newer or
  module commands, are logged as `unknown`, have no ACL category, share
  the route `unknown`, and are assumed to get exactly one reply.
- At most 1024 inspected commands await their reply per connection.
  Commands sent past that are forwarded without rules and get no event.
- Keys beyond the first 64 of a command, or beyond its first 64 KiB, are
  not examined: `redis_key` does not see them, and `redis_miss` does not
  apply to such a command.
- `redis_miss` applies only to read-only commands. Simulating an empty
  queue with LPOP, BLPOP or XREADGROUP is not supported (they are write
  commands), and XREAD only without `BLOCK` or with a timeout of at least 1 ms.
- With client-side caching (`CLIENT TRACKING`, outside `BCAST` mode), the
  server tracks the renamed key of a `redis_miss`, not the real one, so a client can keep
  the cached miss for the real key until something else invalidates it.
- `redis_delay` also holds every command pipelined after the delayed one.
- `redis_drop` waits at most 30 seconds for the reply it drops (not
  configurable); a drop on a blocking command can wait that long.
  Commands the client sends after the dropped one are not forwarded and
  get no event; only commands forwarded before it run.
- `redis_watch_abort` closes the connection when HELLO was sent inside
  MULTI earlier on it (the protocol version, and so the null to answer,
  is then unknown). On an EXEC whose transaction the server already
  refuses (a queued command was rejected, an injected error included),
  it returns the null of a WATCH conflict where the server would answer
  `-EXECABORT`; the transaction runs in neither case.
- When the client stops sending, snag passes the half-close on and still
  delivers the replies due (for at most 30 seconds after a `redis_drop`,
  a protocol error or the end of the client's stream). A client that
  resets the connection ends it at once, and replies still due are lost.
  When the server closes without reading the rest of the client's
  stream, the replies it sent before still reach the client for up to
  half a second.
- snag frames requests more strictly than Redis: a CR not followed by LF,
  or a payload not followed by CRLF, gets Redis's `-ERR Protocol error`
  and closes the connection. Its `expected '$'` error does not quote the
  client's byte, and a NUL inside a count or length line is refused at
  once where Redis waits for more bytes. A command answered with an
  injected error is not checked against Redis's limits for clients that
  have not authenticated: a long request before AUTH does not close the
  connection.
- Startup-phase rules (`redis_error` with phase `startup`) are evaluated
  when a connection is accepted, so they also see and count port probes
  that never send anything. With `tls.client: terminate` they are
  evaluated after the TLS handshake instead, so a probe that never
  finishes one is not counted.
- With `tls.client: terminate` the limits under **HTTPS and TLS from
  clients** above apply too, except the HTTP-only ones (`X-Forwarded-*`,
  HTTP/2 suites) and two differences: `redis_drop` and `redis_terminate`
  close the TLS session with a `close_notify` (a `redis_terminate` that
  cuts a reply still being written closes without one, as a plaintext
  terminate cuts the reply), and the 30 s handshake limit starts at the
  client's first byte, so a client that sends nothing, or whose first
  byte a `stall` holds, keeps its connection and its `max_conns` slot
  with no `timeout` event, as on a plaintext proxy.
- The event of a blocking command (BLPOP, XREAD BLOCK, WAIT) appears when
  it returns, and its `dur_ms` includes the time it was blocked.

**MySQL**

- Tested with mysqld 8.0 and MariaDB 11.4 only. Clients speak plaintext
  to snag, TLS that snag terminates (`client_tls: terminate`, which needs
  TLS to the server), or TLS that snag relays untouched
  (`client_tls: passthrough`, connection-level actions only); see
  [Pointing an application at snag](GUIDE.md#pointing-an-application-at-snag)
  for TLS and authentication.
- With `client_tls: terminate`: a startup fault replaces the server's
  greeting, before any TLS, so the client gets it in plaintext and its
  event has no `tls`; snag opens the server connection at accept, so a
  client stalled in its TLS handshake holds one until the server's
  `connect_timeout` (10 s by default) or 30 s end it, whichever comes
  first, and that server timeout also bounds the handshake, so L4
  `latency` or `bandwidth` of a few seconds can make the server end the
  login (with no `error` event when it ends before the SSL request
  reaches snag); a
  plaintext client on the same proxy cannot complete
  `caching_sha2_password` full authentication (TLS to the server is
  required); without snag's root, the MariaDB client refuses its
  certificate for a host name and MariaDB Connector/J with
  `sslMode=verify-ca` refuses it on any address, 127.0.0.1 included, as
  no fallback check of an untrusted certificate applies (mysqld) or it
  cannot match (MariaDB); PHP's mysqlnd was not
  tested over it.
- snag never fakes transaction state. To inject an error it sends the
  server, in the statement's place, `SIGNAL SQLSTATE '...' SET
  MYSQL_ERRNO = ..., MESSAGE_TEXT = ... /* snag <n> */`, so the server
  itself fails at that point; a multi-statement query is replaced whole.
  Before the SIGNAL it sends `ROLLBACK AND NO CHAIN NO RELEASE` for a
  COMMIT or when `rollback: true` is set, and `COMMIT AND NO CHAIN NO
  RELEASE` for a statement that commits implicitly (DDL, `LOCK TABLES`,
  `BEGIN` and the like), so the transaction ends as it would have. The
  server's log and statement history show these substitutes, and its
  diagnostics area (`SHOW WARNINGS`, `GET DIAGNOSTICS`) holds the injected
  error. `close: true` answers the statement itself, without sending it,
  and then closes the connection.
- Statements whose effect on the transaction snag cannot tell from their
  text get no error unless `rollback: true` is set (their event says
  `skipped: unclassified`), because snag could not end the transaction as
  the server would: a COMMIT or DDL followed by more statements in the
  same query or holding a routine body (`CREATE PROCEDURE ... BEGIN ...;
  END`), anything starting with an executable comment (`/*!...*/`), DDL
  with a backslash-escaped or non-ASCII literal, `EXECUTE` of an SQL-level
  prepared statement, and statements that commit on mysqld but not on
  MariaDB (`CACHE INDEX`, `LOAD INDEX`, `CHANGE MASTER`, `START REPLICA`,
  `STOP REPLICA` and their `SLAVE` forms). `SET autocommit = 1`, `CALL`,
  `UNLOCK TABLES` and other statements whose commit depends on the
  session's state are faulted without a ROLLBACK or COMMIT first.
- The server keeps at most 128 characters of an injected message in its
  diagnostics area, with characters outside the Basic Multilingual Plane
  shown as `?`. The client gets the whole message, always in UTF-8, so a
  client whose `character_set_results` is another (latin1, say) shows
  non-ASCII text garbled; `SHOW WARNINGS` shows it converted.
- When the server answers the SIGNAL, or a ROLLBACK or COMMIT snag sent
  before it without `rollback: true`, with an error of its own (that of an
  expired password, for example), the client gets that error and the
  event lists no `mysql_error`. When it refuses a ROLLBACK that
  `rollback: true` asked for, the client gets the injected error and the
  connection is closed, so a rollback that did not happen is never
  reported. `mysql.rollback` in an event can still be false although
  snag's ROLLBACK ran: when the connection ends after it, or when the
  server fails the SIGNAL that follows the ROLLBACK of a faulted COMMIT.
- With `session_track_transaction_info` or other session tracking on, the
  state changes reported in the OK of snag's ROLLBACK or COMMIT do not
  reach the client.
- Faults apply when a statement runs: to each COM_QUERY and to each
  execute of a prepared statement (with the prepared text; the event's
  `mysql.command` says `query` or `execute`), never to the PREPARE itself.
  An execute that sends long data (`COM_STMT_SEND_LONG_DATA`) gets no
  error (`skipped: long_data`), and neither does one whose parameter types
  snag would have to keep beyond 1 MiB per connection (`skipped:
  bind_budget`).
- Queries of 16 MiB or more (sent in several packets), executes of
  statements snag no longer tracks (more than 4096 prepared statements or
  8 MiB of their text on one connection), and executes of statement id
  -1 on MariaDB after a `COM_STMT_CLOSE` of id -1 or a failed PREPARE run
  without consulting the rules and produce no event.
- snag's own refusals reach the client as `ERROR 1043` with the text
  `snag: <reason>`: an upstream that cannot be reached or sends no
  greeting in time, a client that asks for TLS or asserts a capability
  snag did not offer and cannot clear (compression, or one that changes
  the layout of its login), a failed upstream TLS handshake.
- `mysql_terminate` closes both connections without sending the
  statement; the mysql client reports `ERROR 2013` (lost connection) and
  mysqlnd `2006` (server has gone away), and the server rolls back an
  open transaction.
- A `COM_STMT_EXECUTE` that announces a parameter count (it needs query
  attributes, which snag never offers) closes the connection with an
  `error` event; the clients tested do not send one.
- Replication and clone commands and command bytes snag does not know
  switch the connection to a plain byte relay: later statements on it get
  no rules and no events.
- snag withdraws capabilities it cannot follow from the server's greeting:
  TLS (with `client_tls: deny`), compression, optional result-set
  metadata, query attributes and MariaDB's bulk, progress and metadata
  cache extensions. Query attributes the mysql client sends (its
  `query_attributes` command) are dropped without an error, and a
  `CLIENT_MULTI_FACTOR_AUTHENTICATION` flag a client asserts without the
  server's offer (the mysql 8.0 client does so to MariaDB) is cleared, not
  refused. A client
  that insists on compression is refused (PHP's mysqlnd with its compression
  option). MariaDB Connector/J batches without its bulk protocol, so
  through snag a batch is not all-or-nothing: rows that were not faulted
  are written, where a direct bulk batch writes none.
- mysqld 8.0 answers an execute without a cursor, of a statement that
  earlier opened one, with an OK in place of its rows. When the client
  negotiated `CLIENT_DEPRECATE_EOF`, snag cannot tell that OK from a row
  and closes the connection at the next response.
- Logged statement text (`log.mysql_statements`) and `scope: route`
  fingerprints are cut where a plain scan could misread the text: from a
  quoted literal holding a backslash, or from any token holding a
  non-ASCII byte, the rest of the statement is one `?`, and executable
  comments such as `/*!40101 SET NAMES utf8 */` are left out like other
  comments. `statement` patterns see the statement as
  sent, up to its first 16 KiB, with the same limits as on Postgres.
- `corrupt_bytes` on a `mysql` proxy can end a connection with an `error`
  event when the damage breaks the protocol, but it does not have to:
  other damage shows only in what the client and server make of it.
- `mysql_delay` also holds every statement pipelined after the delayed one.
- Statements pipelined behind one that gets a ROLLBACK or COMMIT before
  its injected error run after it, outside the transaction it ended.
- A command pipelined behind a `COM_CHANGE_USER` waits for the end of its
  authentication exchange. When the server answers with an authentication
  switch, the client's answer is queued behind that command, so the
  exchange hangs until the server gives up. A client that gives up first
  ends only its own side: snag keeps the server connection open until the
  server times out.
- When the client stops sending, snag passes the half-close on and still
  delivers the responses due, for at most 30 seconds. When a session's
  `wait_timeout` runs out, mysqld sends an error before it closes the
  connection and MariaDB just closes it; either ends the connection
  normally, without an `error` event.
- Startup-phase rules (`mysql_error` with phase `startup`, or a startup
  preset) are evaluated when a connection is accepted, before the server
  is dialed, so they also see and count port probes. A startup fault
  produces one `fault` event without a request ID; startups that pass
  produce none. A startup error carries no SQLSTATE.
- `dur_ms` of a statement event runs from the statement's first byte to
  the end of its response, so `max_latency` checks of `snag run` work on
  `mysql` proxies. Errors from the server are ordinary results, not
  upstream failures, so `max_error_rate` does not apply.

**Trace export**

- Traces only, over OTLP/HTTP with binary protobuf to a plain `http://`
  endpoint. No TLS, gRPC transport, compression or authentication
  headers: run a local OpenTelemetry Collector for those.
- `OTEL_*` environment variables are not read.
- Postgres spans cover snag's decision and the injected delay only, not
  the statement. MySQL spans cover the whole statement. Neither forwards
  trace context to the database.
- Redis commands, `tcp` proxies, pg `client_tls: passthrough` and
  connection-level faults have no span. RESP has no place for trace
  context, so every Redis command would be a separate trace.
- Every export attempt opens a new connection and sends
  `Connection: close`. Under sustained load each batch leaves one local
  port in `TIME_WAIT` for about a minute.
- snag's span IDs, and the trace IDs of the traces it starts, are
  random, not drawn from the seed, so they differ between runs with the
  same seed; a continued trace keeps the caller's trace and parent IDs.
  They never change a decision.
- A sqlcommenter comment on a cached prepared statement names the parent
  of its first preparation.
- No trace views in the terminal UI or the dashboard: use `snag otel` and
  `snag log --trace`.

**Control API and dashboard**

- A service worker that another server registered on the API port before
  snag started (see *Dashboard origin* under
  [Security model](SECURITY.md#security-model)) still sees the first dashboard login
  after snag starts, including the `/auth?t=<token>` URL. That login's
  `Clear-Site-Data` (or snag's answer to the worker's update check) then
  removes the worker. That page may stay blank or show the other server's
  content; open the `Dashboard:` URL again. The token of that run must be
  considered leaked: restart snag to get a new one. Browsers without
  `Clear-Site-Data` support keep such workers and cache entries.
  Subresource Integrity still blocks poisoned assets, but not a cached
  `/` page. If you suspect this, clear the site data of
  `127.0.0.1:<port>` in the browser.
- Each successful `snag up` with a generated token replaces the token file.
  When two instances run, clients that read the file reach only the last
  one started. Use `SNAG_TOKEN`, or the token in the other instance's
  `Dashboard:` URL, for the other one.
- Browsers do not scope cookies by port. Every other service on
  `127.0.0.1` that the browser visits receives the `snag_session` cookie.
  On its own it only loads the (public) dashboard page; the API also
  needs the session key, which stays in the dashboard origin's
  `localStorage` (see *Dashboard login*). A page served from another
  local port can still overwrite the cookie, which logs the dashboard out
  (open the `Dashboard:` URL again). An upstream behind a snag proxy on
  the dashboard's host can do the same with a `Set-Cookie` for
  `snag_session`, `Secure` ones from HTTPS proxies included (see
  *Security model*). This was checked in Chromium only; Firefox and
  WebKit were not run. Two snag instances on one host share the cookie
  name, so logging in to one logs out the other.
- The session key stays in the browser's `localStorage` for
  `http://127.0.0.1:<port>` after the session ends. It is worthless then
  (sessions end when snag stops), and a later login replaces it. Another
  local user who serves that port while snag is down can read it, but
  not use it.
- Wrong Bearer tokens drain one process-wide bucket (30 attempts, refilled
  at 10 per second). A local process that sends wrong tokens can make CLI
  calls get 429 for a short time. When the API is bound to a non-loopback
  address, wrong tokens from loopback connections drain a separate bucket,
  so guessing from other machines and containers cannot lock out local
  clients, unless it reaches snag through something that forwards over
  loopback in the same network namespace (a service-mesh sidecar,
  `kubectl port-forward`, a tunnel or relay). Local processes, and such
  forwarders, can still lock out each other. Web pages cannot, because browsers do not
  send an `Authorization` header cross-origin without a CORS preflight,
  which the API never grants. The client of `modules/snagtc` reaches snag
  through Docker's port forwarding, not over loopback, so any sibling
  container or local user of the Docker host, and in remote mode anyone
  who can reach the published API port, can lock it out.
- Requests that Go's HTTP server rejects before snag's handler runs
  (malformed requests, headers over 64 KiB) get a plain 400 or 431 without
  snag's security headers.
- `PUT /v1/config` and `snag import` cannot change `api.listen` or
  `log.file` of a running snag.
- Clients do not authenticate the API server; they send the token to
  whatever listens on the API address. Another local user who holds that
  port while snag is down (the TUI keeps reconnecting, or `SNAG_API`
  points at a stopped instance) receives the token and can answer with
  anything, for example the YAML that `snag export -o` writes. A token
  generated by `snag up` is useless once that instance has exited, but a
  fixed `SNAG_TOKEN` stays valid across restarts: on shared machines,
  prefer generated tokens, or rotate `SNAG_TOKEN` if snag was down while
  clients were still using it. The token file is not removed at shutdown.
- snag's own clients connect to `127.0.0.1` for `localhost`, but other
  HTTP clients (curl, browsers, client libraries in other languages) may
  try `::1` first, where another local user can listen on the same port.
  Use `http://127.0.0.1:<port>` (as printed in the `Dashboard:` line)
  with such clients, and `[::1]` only for an API bound to `::1`. Go
  clients built with `client.WithHTTPClient` use their own dialer and do
  not get this mapping.

**Testcontainers module.** `modules/snagtc` has no tagged release and is
used from a checkout. It is tested only on Linux with Docker Engine;
Docker Desktop, Podman and rootless Docker are untested. testcontainers'
`WithDockerfile` cannot build snag's `Dockerfile` (it needs BuildKit), so
build the image with `docker build`. Stopping and starting its container
is not supported.

**Terminal UI.** Tested in tmux and in a pseudo-terminal with
`TERM=xterm-256color` only.

**Not implemented.** snag terminates client TLS only on `http`, `grpc`,
`pg`, `redis` and `mysql` proxies (no HTTPS interception of arbitrary
hosts), has no ramps that move a fault parameter step by step
within a scenario phase, no scenario views in the terminal UI or the
dashboard (use `snag scenario`), HAR capture but no HAR replay, spy or
diff modes, no capture views in the terminal UI or the dashboard (use
`snag capture`), no frame-level WebSocket faults, no per-message faults
inside gRPC streams, no Redis Cluster or Sentinel support, no
OpenTelemetry metrics or logs (traces only) and no kernel-level packet
loss.

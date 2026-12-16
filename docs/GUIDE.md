# Guide

- [Quick start (5 minutes)](#quick-start-5-minutes)
- [The three headline examples](#the-three-headline-examples)
- [Pointing an application at snag](#pointing-an-application-at-snag)
- [CI: snag run](#ci-snag-run)
- [Scenarios](#scenarios)
- [Tracing with Jaeger](#tracing-with-jaeger)
- [Go client in tests](#go-client-in-tests)
- [Testcontainers (Go)](#testcontainers-go)
- [Container](#container)
- [Instruction file for automated clients](#instruction-file-for-automated-clients)

## Quick start (5 minutes)

This walk-through uses Python's built-in web server as the upstream and
`curl` as the client. The commands are for Linux (`sha256sum`, GNU
`base64`). Put the `snag` binary on your `PATH` first.

**1. Start an upstream** that serves a file of about 400 KB:

```sh
mkdir snag-demo && cd snag-demo
head -c 300000 /dev/urandom | base64 > payload.txt
python3 -m http.server 8000 --bind 127.0.0.1 &
```

**2. Write a config** with one HTTP proxy, listening on port 18000 and
forwarding to port 8000. The fixed seed makes the random decisions
repeatable.

```sh
cat > snag.yaml <<'EOF'
version: 1
seed: 7
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:18000
    upstream: 127.0.0.1:8000
EOF
snag validate -c snag.yaml
```

```
snag.yaml: ok (1 proxies, 0 rules)
```

**3. Start snag** in a second terminal (same directory):

```sh
snag up -c snag.yaml
```

```
Dashboard: http://127.0.0.1:8475/auth?t=<token>
PROXY  PROTOCOL  LISTEN           UPSTREAM        STATUS
web    http      127.0.0.1:18000  127.0.0.1:8000  listening
Seed: 7
```

The `Dashboard:` URL contains the API token, so do not paste it anywhere
public. snag's own log lines go to stderr, including the path of the token
file the client commands read. Keep this terminal open. The remaining
commands run in the first terminal.

**4. Send a request through the proxy:**

```sh
curl -s -o /dev/null -w '%{http_code} %{time_total}s\n' http://127.0.0.1:18000/payload.txt
```

```
200 0.010600s
```

**5. Delay every 4th request by 3 seconds:**

```sh
snag rule add --name slow-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
for i in 1 2 3 4 5 6 7 8; do
  curl -s -o /dev/null -w "request $i: %{http_code} %{time_total}s\n" http://127.0.0.1:18000/payload.txt
done
```

```
added rule slow-4th on web: on, trigger every_nth=4, actions delay
request 1: 200 0.002024s
request 2: 200 0.001900s
request 3: 200 0.001830s
request 4: 200 3.001861s
request 5: 200 0.001756s
request 6: 200 0.001339s
request 7: 200 0.001218s
request 8: 200 3.002174s
```

Change the delay while traffic flows with
`snag rule set slow-4th 'actions[0].delay.ms=1500'`. Then turn the rule off:

```sh
snag rule off slow-4th
```

**6. Corrupt 5% of payloads.** The rule fires on 5% of responses, and in a
response it fires on it flips each byte with a probability of 1%:

```sh
snag rule add --name corrupt-5pct --proxy web --trigger percent=5 --action corrupt_body.percent_bytes=1
GOOD=$(sha256sum < payload.txt)
bad=0
for i in $(seq 1 100); do
  [ "$(curl -s http://127.0.0.1:18000/payload.txt | sha256sum)" = "$GOOD" ] || bad=$((bad+1))
done
echo "corrupted responses: $bad of 100"
snag log --kind fault --limit 3
```

You will see a count close to 5. Each corrupted response is one `fault`
event naming the rule, the action and the number of bytes changed;
`--limit 3` prints at most three of them:

```
corrupted responses: 4 of 100
23:59:27.841 fault      web conn=37 req=37 [corrupt-5pct/corrupt_body] GET /payload.txt status=200 dur=2.7ms bytes=405264 corrupt_body 4067 bytes
...
```

```sh
snag rule off corrupt-5pct
```

**7. Simulate a 3G connection.** The `3g` profile adds 75 ms of latency in
each direction (150 ms RTT) and caps the bandwidth at 1600 Kbps down and
768 Kbps up:

```sh
snag preset apply 3g --proxy web
curl -s -o /dev/null -w '%{http_code} %{size_download} bytes %{time_total}s\n' http://127.0.0.1:18000/payload.txt
```

```
added rule 3g on web: on, trigger always, actions profile
200 405264 bytes 2.181462s
```

Faults added by hand are easy to forget. Give a rule a time to live and
the server deletes it when it is up:

```sh
snag rule off 3g
snag rule add --name brief-outage --proxy web --action abort.status=503 --ttl 30s
snag rule ls
```

```
rule 3g off
added rule brief-outage on web: on, trigger always, actions abort, expires 2026-12-09T17:30:30.000Z
NAME          PROXY  STATE  TRIGGER      ACTIONS       FIRED  EXPIRES
slow-4th      web    off    every_nth=4  delay         2      -
corrupt-5pct  web    off    percent=5    corrupt_body  4      -
3g            web    off    always       profile       1      -
brief-outage  web    on     always       abort         0      30s
```

Thirty seconds later `brief-outage` is gone from `snag rule ls`, and
`snag log --kind config` shows `expire vN: deleted brief-outage (ttl
reached)`.

**8. Open the dashboard.** Open the `Dashboard:` URL that `snag up`
printed in a browser. It exchanges the token for a session cookie and
redirects to `/`. The dashboard shows the proxies and their rules, lets you
toggle rules, adjust their values and add rules from presets, and shows
live statistics and the decision log. It uses the same API as the CLI, so
changes made in one appear in the other.

**9. Open the terminal UI** in another terminal:

```sh
snag tui
```

It shows the proxies, the rules of the selected proxy with a slider for the
selected rule's values, live statistics and the decision log. Press `?` for
the key list. The main keys are: `space` toggles a rule, `-` and `+` move
the slider (`_` and `>` move it ten steps), `tab` selects the next value,
`P` toggles panic mode (`T` turns it on for a while), `n` adds a rule
from a preset (with an optional TTL), `e` edits the rule
as YAML in `$VISUAL` or `$EDITOR`, `s` exports the config, `/` filters the
log and `q` quits.

**10. Panic.** Bypass every rule at once, then resume:

```sh
snag panic on
curl -s -o /dev/null -w '%{http_code} %{time_total}s\n' http://127.0.0.1:18000/payload.txt
snag panic off
```

```
panic: on
200 0.001611s
panic: off
```

**11. Mock** a route that the upstream does not have, and stub a
dependency that does not run at all:

```sh
snag proxy add --name stub --protocol http --listen :18001 --mock
snag mock add --proxy stub --name hello --method GET --path /hello --body 'hello from snag'
curl -s -w ' %{http_code}\n' http://127.0.0.1:18001/hello
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18001/other
snag mock add --proxy web --name flags --path /flags --body '{"beta":true}' --content-type application/json
curl -s -w ' %{http_code}\n' http://127.0.0.1:18000/flags
```

```
added proxy stub (http) 127.0.0.1:18001 -> mock [listening]
added mock route hello on stub: on, match GET /hello, 1 response
hello from snag 200
404
added mock route flags on web: on, match /flags, 1 response
{"beta":true} 200
```

`stub` has no upstream, so a request no route matches gets a 404; on
`web` it goes to the Python server as before. `snag mock ls --proxy web`
lists the routes with their hits.

**12. Export** the running configuration, including the rules added from
the CLI, as YAML that `snag up -c` or `snag import -f` accepts:

```sh
snag export -o snag-live.yaml
```

```
exported configuration to snag-live.yaml
```

**12. Fault a Redis cache.** With an empty Redis server on port 6379, add a
`redis` proxy and make every write fail as on a read-only replica (the
preset's suggested match, `redis_category: write`, is copied into the
rule):

```sh
snag proxy add --name cache --protocol redis --listen 127.0.0.1:16379 --upstream 127.0.0.1:6379
snag preset apply redis_readonly --proxy cache
redis-cli -p 16379 set greeting hello
redis-cli -p 16379 get greeting
```

```
added proxy cache (redis) 127.0.0.1:16379 -> 127.0.0.1:6379 [listening]
added rule redis-readonly on cache: on, trigger always, actions redis_error
(error) READONLY You can't write against a read only replica.
(nil)
```

Point an application at `redis://127.0.0.1:16379` the same way. As
config:

```yaml
proxies:
  - name: cache
    protocol: redis
    listen: 127.0.0.1:16379
    upstream: 127.0.0.1:6379
rules:
  - name: redis-readonly
    proxy: cache
    match: { redis_category: write }
    actions:
      - redis_error: { preset: redis_readonly }
```

**13. Fault a MySQL database.** With a MySQL or MariaDB server on port
3306, a database `shop` with a table `orders`, and an account `app` that
can use it, add a `mysql` proxy and answer every UPDATE with a deadlock
(snag rolls the transaction back first, as the server does). On MySQL
8.0 an account with `caching_sha2_password`, the default, logs in through
snag this way only after one direct login has put it in the server's
authentication cache; until then the mysql client reports `ERROR 2061`
(see [MySQL and TLS](#pointing-an-application-at-snag)):

```sh
snag proxy add --name db --protocol mysql --listen 127.0.0.1:13306 --upstream 127.0.0.1:3306
snag rule add --name deadlock --proxy db --match 'statement=^\s*update' --action mysql_error.preset=mysql_deadlock
mysql -h 127.0.0.1 -P 13306 -u app -p shop -e "SELECT qty FROM orders WHERE id = 1"
mysql -h 127.0.0.1 -P 13306 -u app -p shop -e "UPDATE orders SET qty = 2 WHERE id = 1"
```

```
added proxy db (mysql) 127.0.0.1:13306 -> 127.0.0.1:3306 [listening]
added rule deadlock on db: on, trigger always, actions mysql_error
+------+
| qty  |
+------+
|    1 |
+------+
ERROR 1213 (40001) at line 1: Deadlock found when trying to get lock; try restarting transaction
```

(The password prompts are left out.) As config:

```yaml
proxies:
  - name: db
    protocol: mysql
    listen: 127.0.0.1:13306
    upstream: 127.0.0.1:3306
rules:
  - name: deadlock
    proxy: db
    match: { statement: '^\s*update' }
    actions:
      - mysql_error: { preset: mysql_deadlock }
```

Stop snag with Ctrl-C in its terminal, and stop the Python server with
`kill %1`.

## The three headline examples

The quick start built these from the CLI. As config, for an HTTP proxy named
`web`:

```yaml
rules:
  # Delay every 4th request by 3 seconds.
  - name: slow-every-4th
    proxy: web
    trigger: { every_nth: 4 }
    actions:
      - delay: { ms: 3000 }

  # Corrupt 5% of payloads: 5% of responses get 1% of their bytes flipped.
  - name: corrupt-5pct
    proxy: web
    trigger: { percent: 5 }
    actions:
      - corrupt_body: { percent_bytes: 1 }

  # Simulate a 3G connection.
  - name: mobile-3g
    proxy: web
    actions:
      - profile: { name: 3g }
```

The same rules from the CLI, against a running `snag up`. Rule names are
unique per configuration, so after the quick start run
`snag rule rm corrupt-5pct` first, or the second command fails with
`409 rule already exists`:

```sh
snag rule add --name slow-every-4th --proxy web --trigger every_nth=4 --action delay.ms=3000
snag rule add --name corrupt-5pct --proxy web --trigger percent=5 --action corrupt_body.percent_bytes=1
snag preset apply 3g --proxy web --name mobile-3g
```

[examples/quickstart.yaml](../examples/quickstart.yaml) holds the quick-start
proxy with these three rules (`mobile-3g` starts disabled there). Variations:

- "Every 4th" counts all requests the rule matches. Add `scope: route` to
  count each method and path separately, or `scope: connection` to count
  per client connection. Narrow the rule with `match`, for example
  `match: { method: POST, path: "/v1/orders*" }`.
- For gRPC use `delay` the same way. For Postgres use
  `pg_delay: { ms: 3000 }`, which delays every 4th statement, for
  Redis `redis_delay: { ms: 3000 }`, which delays every 4th command, and
  for MySQL `mysql_delay: { ms: 3000 }`, which delays every 4th
  statement.
- `corrupt_body` is HTTP only. On any protocol,
  `corrupt_bytes: { percent: 5 }` flips one byte in 5% of the chunks read
  from the connection. Against TLS streams that only produces handshake or
  record errors.
- `profile` works on every protocol and also slows down connections that
  are already open.

### LLM token streams

An LLM client must survive a stream that stops halfway, an error event in
the middle of an answer and a slow first token. For an HTTP proxy `llm` in
front of the provider's API (point the SDK's base URL at it):

```yaml
rules:
  # One stream in five ends after 5 events, without data: [DONE].
  - name: stream-cut
    proxy: llm
    trigger: { percent: 20 }
    actions:
      - sse_strip_done: {}
      - sse_truncate: { after_events: 5, end: clean }

  # Every 10th stream gets Anthropic's overloaded_error after 3 events.
  - name: stream-overloaded
    proxy: llm
    trigger: { every_nth: 10 }
    actions:
      - sse_error: { provider: anthropic, after_events: 3 }
```

Or apply a preset: `snag preset apply llm-stream-slow --proxy llm` holds
back the first event 5 s and every later one 250 ms. Only
`text/event-stream` responses are changed, and snag asks the upstream for
an uncompressed stream. In CI, `expect: {rules: [{name: stream-cut,
action: sse_truncate, min_fired: 1}]}` checks that streams were actually
cut. Every action is described in
[docs/CONFIG.md](CONFIG.md#event-stream-sse-actions).

## Pointing an application at snag

snag is a reverse proxy: you change the address your application uses for a
dependency to snag's `listen` address. Use `127.0.0.1` or `localhost`.
An `http` proxy answers `421` to requests whose `Host` is another name,
except, over TLS, one of the proxy's DNS `tls.cert_names` (see
[Security model](SECURITY.md#security-model)). To reach it by another name,
such as an `/etc/hosts` entry or `host.docker.internal`, set
`allow_remote: true` on that proxy. Clients that connect over a Unix socket
bypass snag.

| Protocol | What the application connects to |
|---|---|
| `http` | Base URL `http://127.0.0.1:18080`. If the real upstream is HTTPS, set `tls: { upstream: true }` and snag makes the TLS connection. The `Host` header sent upstream is the upstream address from the config. |
| `https` | Base URL `https://127.0.0.1:18443` (or `https://localhost:18443`) on an `http` proxy with `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`; the client trusts snag's root certificate (see [HTTPS and TLS from clients](TLS.md#https-and-tls-from-clients)). |
| `grpc` | Target `127.0.0.1:19090` with plaintext (insecure) transport credentials. snag speaks h2c with prior knowledge to the client. Upstream TLS is set with `tls: { upstream: true }`. |
| `grpcs` | Target `127.0.0.1:19443` with TLS transport credentials that trust snag's root certificate, on a `grpc` proxy with `tls: { client: terminate, cert_names: [127.0.0.1] }`. |
| `pg` | DSN `postgres://user:password@127.0.0.1:15432/dbname?sslmode=disable`. See below for TLS. |
| `redis` | `redis://127.0.0.1:16379` (RESP2 or RESP3, plaintext from the client to snag), or `rediss://127.0.0.1:16379` on a proxy with `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`, see below. Upstream TLS is set with `tls: { upstream: true }`. |
| `mysql` | `mysql -h 127.0.0.1 -P 13306 -u app -p shop` (not `-h localhost`, which the mysql client takes as its Unix socket); Go (go-sql-driver/mysql) `app:password@tcp(127.0.0.1:13306)/shop`; JDBC `jdbc:mysql://127.0.0.1:13306/shop` or `jdbc:mariadb://127.0.0.1:13306/shop?sslMode=disable`; PHP `new mysqli('127.0.0.1', 'app', $password, 'shop', 13306)`. See below for TLS and authentication. |
| `tcp` | `127.0.0.1:21211` (or whatever `listen` says) wherever the client takes a host and port. |

A gRPC client in Go (grpc-go):

```go
conn, err := grpc.NewClient("127.0.0.1:19090",
	grpc.WithTransportCredentials(insecure.NewCredentials()))
```

**Postgres and TLS.** With the default `pg: { client_tls: deny }`, snag
answers the client's SSL request with "no", so the session continues in
plaintext between the client and snag and every statement can be
inspected. `sslmode=disable`, `allow` and `prefer` (libpq's default) work.
`sslmode=require` and `verify-*` fail:

```
psql: error: connection to server at "127.0.0.1", port 15432 failed: server does not support SSL, but SSL was required
```

Authentication (cleartext, MD5, SCRAM-SHA-256 without channel binding) is
relayed untouched. For TLS between snag and the database, set
`tls: { upstream: true }`. snag then requires the server to accept TLS and
verifies its certificate; against a server that uses SCRAM, a libpq client
(psql) must then reach snag over TLS too, which needs
`pg: { client_tls: terminate }` (below), with `channel_binding=disable`
(see Limitations). With `pg: { client_tls: passthrough }` the client's
TLS session is relayed byte for byte to the server. Only
connection-level actions can apply then, and rules with Postgres actions on
such a proxy are rejected. `passthrough` cannot be combined with
`tls.upstream`.

**TLS from Postgres clients.** With `pg: { client_tls: terminate }` and
`tls: { cert_names: [localhost, 127.0.0.1] }`, snag answers the client's
SSL request with "yes", terminates its TLS with a certificate from the
local CA (see [Local CA](TLS.md#local-ca)) and still sees every statement, so
rules work as on a plaintext session. A client that starts with TLS
right away (direct TLS, PostgreSQL 17's `sslnegotiation=direct`) is
terminated the same way; it must offer ALPN `postgresql`, as with
PostgreSQL. Clients that do not ask for TLS
keep working in plaintext on the same proxy (but see the SCRAM note
below with `tls.upstream`), unless it checks client certificates (see
[Client certificates](TLS.md#client-certificates-mtls)). With psql, after
`snag cert export -o snag-ca.pem`:

```
psql "host=localhost hostaddr=127.0.0.1 port=15432 user=app dbname=shop sslmode=verify-full sslrootcert=snag-ca.pem"
```

`verify-full` checks the name in `host` against `cert_names`;
`verify-ca` checks only the root, and `require` and `prefer` (libpq's
default) check nothing unless `~/.postgresql/root.crt` exists. Every
statement event (`pass` or `fault`), startup `fault` and `error` event
of a TLS session carries `tls`; `conn_open` and `conn_close` do not.
SCRAM-SHA-256 works with `channel_binding=disable` and with the default
`prefer` while snag reaches the server in plaintext; with
`tls: { upstream: true }` as well, channel binding fails
(`SCRAM channel binding check failed`), so set
`channel_binding=disable` on the client (pgJDBC: `channelBinding=disable`,
whose default fails the same way as `prefer`; node-postgres binds only
with `enableChannelBinding: true`, which then fails, and by default does
not bind and logs in). snag logs a warning at start and explains each
such failure in an `error` event, and a libpq client that reaches snag
in plaintext cannot log in at all.
Client TLS was tested with psql 16 (libpq), pgx, psycopg 3.3 (libpq
18), node-postgres 8.23 and pgJDBC 42.7.15; direct TLS with pgx,
psycopg 3.3 (`sslnegotiation=direct`), node-postgres 8.23
(`sslnegotiation=direct`), pgJDBC 42.7.15 (`sslNegotiation=direct`)
and Go's TLS client (psql 16 cannot ask for it). Each driver spells
verification its own way:

| Driver | `verify-full` with snag's root |
|---|---|
| psycopg 3, libpq | `host=localhost port=15432 ... sslmode=verify-full sslrootcert=snag-ca.pem` |
| node-postgres | `postgresql://app:PASSWORD@localhost:15432/shop?sslmode=verify-full&sslrootcert=snag-ca.pem` |
| pgJDBC | `jdbc:postgresql://localhost:15432/shop?ssl=true&sslmode=verify-full&sslrootcert=snag-ca.pem` |

In a node-postgres connection string, `sslmode=require` means
`verify-full` unless the string also has `uselibpqcompat=true`, so
without `sslrootcert` it fails against snag (`unable to get local
issuer certificate`); with `uselibpqcompat=true`, `require` encrypts
without checking the certificate, as in libpq. pgJDBC's
`ssl=true&sslmode=require` encrypts without checking the certificate;
use `verify-full` with `sslrootcert` to check it. See
[Postgres client TLS](CONFIG.md#postgres-client-tls) for every
`sslmode` and the channel binding cases.

Drivers tested with the pg proxy: pgx (Go) against the snag binary, in
plaintext and with client TLS terminated; psycopg 3 (Python),
node-postgres and pgJDBC against snag's pg relay code, in plaintext and
with the client TLS config a `pg` proxy builds.
psycopg 3.3.10, node-postgres 8.23.1 and pgJDBC 42.7.15 were also tested
with client certificates, passed as `sslcert` and `sslkey`: a PKCS-8 PEM
key for psycopg and node-postgres, a PKCS-8 DER key (`.pk8`) for
pgJDBC, at mode 0600 (psycopg and pgJDBC refuse a key file at mode
0644); see
[Client certificates on Postgres](CONFIG.md#client-certificates-on-postgres).
gRPC has been tested with grpc-go clients only.

**Redis and TLS.** By default clients speak plaintext RESP2 or RESP3 to
snag (`HELLO 3` works). A client that starts a TLS handshake
(`rediss://`, `redis-cli --tls`) is closed with an `error` event:
`client sent a TLS handshake; this redis proxy relays plaintext (set
tls.client: terminate, or use protocol tcp to relay TLS untouched)`.
With `tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }`
snag terminates the client's TLS instead, and every command is still
inspected: point `rediss://` clients or
`redis-cli --tls --cacert <root.pem>` at it, with a host name or address
listed in `cert_names` (go-redis and node-redis check the URL's host
against the certificate). Such a proxy is TLS only, like a Redis
`tls-port` (a plaintext client gets an `error` event and a close),
offers no ALPN, and sends a startup fault's error line inside TLS, after
the handshake. For a server that only
accepts TLS, set `tls: { upstream: true }`. `AUTH` and `HELLO ... AUTH`
are relayed untouched, so the server's own password or ACL applies. Only
standalone Redis is supported (no Cluster or Sentinel). Clients tested
against the redis proxy: redis-cli, redis-benchmark and redis-py (RESP2
and RESP3), with Redis 7.0; client TLS was tested with `redis-cli --tls`
and Go's crypto/tls, upstream TLS against a real TLS-only redis-server.
Valkey has not been tested.

**MySQL and TLS.** With the default `mysql: { client_tls: deny }`, snag
does not offer TLS in the server's greeting, so the session continues in
plaintext between the client and snag and every statement can be
inspected. Clients that prefer TLS (the mysql client's default
`--ssl-mode=PREFERRED`, Connector/J's default) continue in plaintext, and
clients that require it fail: the mysql client with
`--ssl-mode=REQUIRED` reports `ERROR 2026 (HY000): SSL connection error:
SSL is required but the server doesn't support it`, PHP's mysqlnd with
`MYSQLI_CLIENT_SSL` or a PDO SSL option (`PDO::MYSQL_ATTR_SSL_CA`)
reports `2006 MySQL server has
gone away` without an `error` event in snag, and MariaDB Connector/J asks for TLS
by default, so give it `sslMode=disable`. With
`mysql: { client_tls: passthrough }` the client's TLS session is relayed
byte for byte to the server. Only connection-level actions can apply
then, and rules with MySQL actions on such a proxy are rejected.
`passthrough` cannot be combined with `tls.upstream`.

**TLS from MySQL clients.** With `mysql: { client_tls: terminate }`,
`tls: { upstream: true, cert_names: [...] }` and a local CA (see [HTTPS
and TLS from clients](TLS.md#https-and-tls-from-clients)), snag offers TLS in
the greeting, ends the client's TLS after its SSL request with a
certificate from the CA, and reads the statements decrypted, so every
rule applies; a client that does not ask for TLS continues in plaintext
on the same proxy. TLS to the server is required: a TLS client answers
`caching_sha2_password` full authentication with its password in
cleartext, which must not cross a plaintext leg, so `terminate` without
`tls.upstream: true` is refused (`tls.upstream: must be true with
mysql.client_tls: terminate; ...`). Statement events of a TLS session
carry `tls` (the version, and the SNI when the client sends one; the
mysql 8.0 client sends none). Point the client at the root (`snag cert
export -o snag-ca.pem`) and at a host in `cert_names`:

```sh
mysql --host=localhost --protocol=TCP --port=13306 --ssl-mode=VERIFY_IDENTITY --ssl-ca=snag-ca.pem
mariadb --host=localhost --protocol=TCP --port=13306 --ssl --ssl-ca=snag-ca.pem --ssl-verify-server-cert
```

The mysql client's default (`--ssl-mode=PREFERRED`) takes TLS without
checking the certificate. The MariaDB 11.4 client checks it by default,
except on a loopback address such as 127.0.0.1; without `--ssl-ca` it
refuses snag's certificate for a host name: at once in front of mysqld,
and after the login in front of MariaDB, whose fallback check of an
untrusted certificate (through the password exchange) proves the
server's own certificate, not snag's. MariaDB Connector/J with
`sslMode=verify-ca` and no root likewise completes the handshake and the
login and then refuses (`Self signed certificates. Either set
sslMode=trust, ...`), also on 127.0.0.1: give it
`sslMode=verify-full&serverSslCert=snag-ca.pem`. MySQL
Connector/J needs a trust store: `keytool -importcert -noprompt -alias
snag-ca -file snag-ca.pem -keystore snag-truststore.p12 -storetype PKCS12
-storepass changeit`, then `sslMode=VERIFY_IDENTITY`,
`trustCertificateKeyStoreUrl=file:/path/to/snag-truststore.p12`,
`trustCertificateKeyStoreType=PKCS12` and
`trustCertificateKeyStorePassword=changeit`. go-sql-driver/mysql takes a
`tls.Config` whose `RootCAs` hold the root (`mysql.RegisterTLSConfig`, or
`Config.TLS`). See [MySQL client
TLS](CONFIG.md#mysql-client-tls) for refusals, events and limits.

Authentication is relayed untouched: the server's own accounts and
plugins apply, and a client that asks for the server's RSA key gets the
server's key, with the same trust as the leg between the client and snag:

| Client to snag | snag to server | Authentication | Result |
|---|---|---|---|
| plaintext | plaintext | `mysql_native_password`; MariaDB's `ed25519` | works |
| plaintext | plaintext | `caching_sha2_password`, account in the server's authentication cache (fast authentication) | works |
| plaintext | plaintext | `caching_sha2_password`, cache cold (full authentication) | works only when the client asks for the server's RSA key (mysql client `--get-server-public-key`, Connector/J `allowPublicKeyRetrieval=true`); otherwise it fails with `ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.` |
| plaintext | TLS (`tls: { upstream: true }`) | `mysql_native_password`, or `caching_sha2_password` with fast authentication | works |
| plaintext | TLS | `caching_sha2_password` with full authentication | fails: the server wants the password in clear over its TLS leg, which the plaintext client never sends. A client that does not ask for the server's RSA key (the mysql client's default) gets `ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection.`, the mysql client with `--get-server-public-key` gets `ERROR 1045 (28000): Access denied`. snag logs a warning at start for every such proxy and an `error` event naming the cause. Log in once over TLS or a socket to fill the server's cache, or use `passthrough` |
| TLS | TLS, relayed untouched (`client_tls: passthrough`) | any | works end to end; connection-level actions only |
| TLS, terminated by snag (`client_tls: terminate`) | TLS (required) | any: `caching_sha2_password` full and fast authentication, `mysql_native_password`, MariaDB's `ed25519` | works; with full authentication the password crosses both legs in cleartext inside TLS |
| plaintext, on a `client_tls: terminate` proxy | TLS (required) | as the plaintext-to-TLS rows above | the same as those rows: `caching_sha2_password` full authentication fails |
| TLS, terminated by snag | plaintext | any | refused by validation: the password could cross the plaintext leg in clear |

With `tls.upstream`, snag requires the server to accept TLS and verifies
its certificate against a name in its Subject Alternative Names: the
certificates mysqld and MariaDB generate for themselves name no host, so
give the server a certificate with SANs (or set `insecure_skip_verify:
true` and accept an unauthenticated upstream leg). A failed check refuses
the client with `ERROR 1043` naming the reason.

Clients tested against the mysql proxy: the mysql 8.0 client, PHP's
mysqli and PDO (mysqlnd), go-sql-driver/mysql, MySQL Connector/J and
MariaDB Connector/J, with mysqld 8.0 and MariaDB 11.4. MariaDB's `ed25519`
was tested with go-sql-driver/mysql and, over terminated TLS, the
MariaDB 11.4 client, since the mysql client and mysqlnd lack it. Client
TLS termination was tested with the mysql 8.0 and MariaDB 11.4 clients,
go-sql-driver/mysql, MySQL Connector/J and MariaDB Connector/J; PHP was
not tested over it. PHP's compression options (`MYSQLI_CLIENT_COMPRESS`,
`PDO::MYSQL_ATTR_COMPRESS`) make mysqlnd compress although snag does not
offer compression, so snag refuses such a client with `ERROR 1043`.

## CI: snag run

`snag run` starts the proxies of a config and a private control API
(127.0.0.1, random port, token never written to disk, no dashboard). It runs
your command with `SNAG_API` and `SNAG_TOKEN` set and forwards SIGINT and
SIGTERM to it. When the command exits, snag writes the reports and exits
with the command's status. A signal that arrives after that and is not
followed by snag's exit within 2 seconds (a report path that is a FIFO
nobody reads, say) ends snag with 128+N.

```sh
snag run -c ci.yaml --report snag-report.json --junit snag-junit.xml -- go test ./...
```

Exit status of `snag run`:

| Status | Meaning |
|---|---|
| the command's status | the command ran; snag passes its exit code through |
| 128+N | the command was killed by signal N (for example 143 for SIGTERM), or snag got signal N after the command exited and had not finished writing the reports 2 seconds later |
| 125 | snag itself failed: an invalid `snag run` command line (unknown flag, no command to run, `--no-expect` with `--fail-unfired` or `--inconclusive`, `--ca-permit`/`--ca-allow-real-names` without `--ephemeral-ca` or with a refused name), invalid config, an invalid `expect` block, an `expect` check that a proxy of the config cannot measure, a listen port in use, an enabled proxy that terminates client TLS without a usable local CA, a `tls.client_ca_file` that cannot be loaded, command not found, the temporary root file of `--ephemeral-ca` or a report or `--har` file that could not be written |
| 122 | the command exited 0, but at least one expectation FAILED |
| 121 | the command exited 0, but the expectations were INCONCLUSIVE (too little traffic to decide) and the inconclusive policy (`expect.inconclusive` or `--inconclusive`) is `fail` (the default) |

The rows are checked in the order 125, the command's status, 122, 121, so
a failing command is never hidden by the expectations. A command that
itself exits with 121, 122 or 125 cannot be told apart from snag by the
status alone; the report's `command_exit_code` and `expectations` fields
say which it was.

A config can say what the run must have exercised:

```yaml
expect:
  rules:
    - {name: api-errors, min_fired: 1}              # at least one injected fault
    - {name: db-deadlock, action: pg_error, min_fired: 1}
  proxies:
    - name: api
      min_requests: 50
      max_error_rate: 0.01                          # upstream failures, not injected faults
      max_latency: [{quantile: 0.99, max_ms: 1000}]
```

The checks read statistics of the whole run (a `snag reset` by the command
does not clear them) and are evaluated after the command exits. A failure
prints one line per check on stderr:

```
snag: expectations FAILED (1 of 5 checks)
  FAIL rule:api-errors:fired: fired >= 1, observed 0; rule never fired
```

To check that the code under test honours `Retry-After`, add a
`retry_after` block and a rule that sends one, and allow no early retry:

```yaml
retry_after:
  proxies: [api]
  statuses: [429]
  source: injected        # only snag's own 429s arm a deadline
  refault: true           # an early retry gets 429 again
rules:
  - name: api-rate-limit
    proxy: api
    trigger: { every_nth: 10 }
    actions:
      - abort: { status: 429, retry_after_s: 2 }
expect:
  proxies:
    - {name: api, max_retry_after_violations: 0}
```

Routes are told apart by method and path. When several clients of the
test share a route, add a header that tells them apart to `key_headers`
(see [CONFIG.md](CONFIG.md#retry_after)).

If every TLS handshake fails (for example the client does not trust
snag's CA), no requests are recorded: a `min_requests` check fails (122)
and rate checks are inconclusive (121 unless the inconclusive policy is
`pass`). Handshake failures appear only in the proxy's `errors` and the
event log.

`--fail-unfired` adds a check for every rule that was enabled at some time
during the run, `--no-expect` skips the block. See
[CONFIG.md](CONFIG.md#expect) for every check and
[CLI.md](CLI.md#expectations) for the rules of evaluation.

The JSON report has the snag version, seed, start and finish times, the
command, `snag run`'s own exit status (`exit_code`) and the command's
(`command_exit_code`), per-proxy statistics (requests, passes, faults,
errors, connections, latency histogram, faults by action, mocked
responses and mock misses) and, for every
rule, how often it fired by action. Its `lifetime` field counts rule fires
over the whole run, also across resets, `expectations` holds the
verdict and every check, and `scenarios` the last run of every scenario
that ran (result, timing and per-phase statistics, no header values). The
JUnit report is one `testsuite` named `snag`
with a `command` test case (failed when the command exited non-zero), one
test case per rule (skipped when the rule never fired, failed when an
expectation required it to fire), one test case per scenario that ran
(never failed or skipped) and one test case per other expectation.
To replay a failing run, pass the reported seed with `--seed`.

`--har FILE` records the HTTP traffic of every `http` proxy for the whole
run as a redacted HAR file, written when the command has exited (also
when it failed), with mode 0600 for a new file; the report then has a
`har` field with its entry counts. See [CLI.md](CLI.md#snag-run).

Proxies that terminate TLS need a CA, and a CI machine has none.
`snag run --ephemeral-ca` needs no setup: it makes a CA in memory for the
run (its key is never written), writes its root certificate to a fresh
temporary file and gives the command its path in `SNAG_CA_CERT`, whatever
the config. The file is removed when the run ends, also after SIGINT or
SIGTERM:

```sh
snag run --ephemeral-ca -c ci.yaml -- go test ./...
snag run --ephemeral-ca -c ci.yaml -- sh -c 'curl --cacert "$SNAG_CA_CERT" https://127.0.0.1:18443/health'
```

Go tests can also fetch the root through the client (`CA(ctx)`, then
`CertPool()`). Without `--ephemeral-ca`, `SNAG_CA_CERT` names the
persistent `root.pem` when the config has a terminating proxy.

[examples/ci.yaml](../examples/ci.yaml) is a starting point. A GitHub Actions
job that builds snag from source and runs the tests through it:

```yaml
jobs:
  chaos:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env: { POSTGRES_PASSWORD: postgres }
        ports: ["5432:5432"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: zuhef/snag   # where your copy of snag lives
          path: snag-src
      - uses: actions/setup-go@v5
        with:
          go-version: "1.27.5"
      - name: Build snag
        run: cd snag-src && go build -o "$RUNNER_TEMP/snag" ./cmd/snag
      - name: Tests under chaos
        run: |
          "$RUNNER_TEMP/snag" run -c ci.yaml \
            --report snag-report.json --junit snag-junit.xml \
            -- go test ./...
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: snag-reports
          path: |
            snag-report.json
            snag-junit.xml
```

## Scenarios

A scenario chains rules over time: a named list of phases, each turning
some rules on (the other rules the scenario uses are off) and optionally
replacing fields of rules for that phase. The run executes in the
server, so a client that goes away cannot leave a phase half applied,
and every run ends by restoring the rules exactly as the config defines
them. `examples/scenario.yaml` holds this one:

```yaml
rules:
  - { name: pg-slow,     proxy: pg-main, enabled: false, actions: [ { pg_delay: { ms: 50 } } ] }
  - { name: pg-deadlock, proxy: pg-main, enabled: false, trigger: { percent: 10 }, actions: [ { pg_error: { preset: deadlock_detected } } ] }
  - { name: web-503,     proxy: web,     enabled: false, actions: [ { abort: { status: 503, retry_after_s: 2 } } ] }
scenarios:
  - name: db-brownout
    max_duration: 30m
    phases:
      - { name: baseline, duration: 30s }
      - { name: slow, duration: 2m, enable: [pg-slow], set: { pg-slow: { actions: [ { pg_delay: { ms: 2000 } } ] } } }
      - { name: storm, duration: 1m, enable: [pg-deadlock, web-503], set: { web-503: { trigger: { percent: 20 } } } }
      - { name: recovery }   # last phase without a duration: until stopped or max_duration
```

```
$ snag scenario start db-brownout --ttl 15m
scenario db-brownout started (run 3; 4 phases: 3m30s, then until stopped; expires in 15m)
+00:00  baseline (1/4)  30s
+00:30  slow (2/4)  2m  enable pg-slow
+02:30  storm (3/4)  1m  enable pg-deadlock, web-503
+03:30  recovery (4/4)  until stopped
^C
scenario db-brownout stopped after 3m41s; 3 rules restored
```

- CLI: `snag scenario ls|get|add|replace|rm|start|stop|status`; Ctrl-C of
  a foreground `start` stops the run, `--detach` returns at once (give it
  a `--ttl`). See [docs/CLI.md](CLI.md#snag-scenario).
- CI: `snag run -c ci.yaml --scenario db-brownout -- go test ./...` starts
  the scenario before the command; a run still active when the command
  exits ends there and its rules are restored. `--report` and `--junit`
  list how each scenario run ended, phase by phase; that never changes
  the exit status.
- Go tests: `client.MustScenario(t, c, "db-brownout")` starts a run and
  stops it in `t.Cleanup`; without a `TTL` it gets 10 minutes, or the
  time left to the test's deadline.
- API: `/v1/scenarios`, `GET /v1/state` (`scenarios`, `scenario_rules`),
  a `scenarios` frame on the event stream, `snag log --scenario NAME`
  and the `snag_scenario_running` metric. See
  [docs/API.md](API.md#scenarios).

Safety: a run is bounded by the scenario's `max_duration` and the start
`ttl`; `snag panic on` ends every run and restores its rules; `rules:` is
never written by a run, so `GET /v1/config` and `snag export` never show
a phase's values in place of the rules as written (the `scenarios:`
section, with any header values in `set`, is exported like rule actions);
a rule a scenario uses cannot have a `ttl` or
`expires_at`. Phase changes of all runs together are committed at most
four times a second, each with one rule compile (as for any rule change),
and every one bumps the version, so open connections pick up the new
parameters. Phase boundaries are wall-clock times from the start of the
run, so which request lands in which phase depends on timing: decisions
are deterministic for a given seed within a phase only.

Limits: up to 16 runs at once, and two running scenarios cannot use the
same rule; a definition cannot change while it runs; phases change rules
only, never proxies; runs are kept in memory and not resumed after a
restart; there are no parallel branches inside a scenario (run several
scenarios instead). The fields, checks and the rest of the semantics are
in [docs/CONFIG.md](CONFIG.md#scenarios).

## Tracing with Jaeger

Jaeger receives OTLP/HTTP on port 4318. Start it with that port and its UI
published on loopback only, then start snag with `--otel` (export to
`http://127.0.0.1:4318`):

```sh
docker run --rm -d --name jaeger -p 127.0.0.1:4318:4318 -p 127.0.0.1:16686:16686 jaegertracing/jaeger
snag up -c snag.yaml --otel
```

`snag up` prints `Tracing: OTLP -> 127.0.0.1:4318/v1/traces`. Send
traffic through a proxy, then open `http://127.0.0.1:16686` and pick the
service `snag`. Each request is a span named after its method (gRPC: the
method, Postgres: `postgresql`, MySQL: `mysql`); a faulted one has
`snag.fault.injected=true`, `snag.rule` and `snag.action`, and one
`snag.fault` span event per action. A request that carried a
`traceparent` appears inside the caller's trace, and the upstream's spans
appear under snag's. `snag otel` shows what was sent, and `snag otel test`
sends one test span, and `snag log --trace TRACE_ID` lists the events of
one trace:

```
$ snag otel test
ok trace=1f0e6a8c62d4f0b9a3c5e7d9b1a2c3d4 status=200 dur=1.3ms
```

Only loopback endpoints are accepted unless each destination is named
with `--allow-remote-otel=HOST[:PORT]`. In a container, `127.0.0.1` is
the container's own loopback: export to a collector container by name,
as the commented `otel-collector` service in
[examples/docker/compose.yaml](../examples/docker/compose.yaml) does. The
fields, sampling, propagation and the span attributes are in
[docs/CONFIG.md](CONFIG.md#otel).

## Go client in tests

`pkg/client` talks to the control API. `client.FromEnv` reads `SNAG_API`
(default `http://127.0.0.1:8475`) and `SNAG_TOKEN`, falling back to the
token file of `snag up`. It also reads `SNAG_API_HOST`, an optional `Host`
header override (see
[Reaching the API through a port mapping](API.md#reaching-the-api-through-a-port-mapping)). `client.WithFault` adds a rule (always enabled)
and returns a function that removes it again. `client.MustFault(t, c, rule)`
does the same and registers the removal with `t.Cleanup`.

```go
package checkout_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

func TestClientTimesOutOnSlowUpstream(t *testing.T) {
	c, err := client.FromEnv() // SNAG_API and SNAG_TOKEN, set by snag run
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	remove, err := client.WithFault(context.Background(), c, client.Rule{
		Name:    "slow-web",
		Proxy:   "web",
		Actions: []client.Action{{Delay: &client.DelayAction{MS: 2000}}},
		TTL:     client.TTL(time.Minute), // removed by the server even if the test dies
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	hc := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := hc.Get("http://127.0.0.1:18000/")
	if err == nil {
		resp.Body.Close()
		t.Fatal("request succeeded; want a client timeout")
	}
}
```

The `TTL` is a safety net: if the test binary is killed before `remove`
runs, the server still deletes the fault a minute later.

`client.Rule` and the other config types are aliases of the server's own
types, so every field in [docs/CONFIG.md](CONFIG.md) is available.
Set `Enabled: true` on `Rule` literals you pass to `AddRule` (the zero
value means disabled). `WithFault` and `MustFault` enable the rule
themselves. Run `go doc github.com/zuhef/snag/pkg/client` for the full API,
including `PatchRule`, `SetRuleTTL`, `SetPanic`, `SetPanicFor`, `Stats`,
`Log` and the `Events` stream.

## Testcontainers (Go)

`modules/snagtc` starts snag in a Docker container from a Go test, with
[testcontainers-go](https://golang.testcontainers.org/), and hands back a
ready `pkg/client` client and the host addresses of the container's
proxies. It is a separate Go module,
`github.com/zuhef/snag/modules/snagtc`, and imports only `pkg/client`.

**Use it from a checkout.** There are no tagged releases yet, so the
module cannot be fetched by version. Point your `go.mod` at a checkout of
this repository (`../snag` below is an example path) and run
`go mod tidy`. Both `replace` lines are needed:
Go ignores the module's own `replace` of the repository root when the
module is a dependency.

```
require github.com/zuhef/snag/modules/snagtc v0.0.0 // placeholder; the replace lines decide

replace (
	github.com/zuhef/snag => ../snag
	github.com/zuhef/snag/modules/snagtc => ../snag/modules/snagtc
)
```

**Build the image.** The module has no default image. Build one in the
checkout and pass its tag to `Run`:

```sh
docker build -t snag:test .
```

The build arguments of [Container](#container) apply (`GO_IMAGE` and
`BASE_IMAGE`, for example for a mirror). Build the image from the same
checkout as the module: the module validates configs with its own copy of
snag's loader, and an image of another version can accept or refuse fields
differently. testcontainers' `WithDockerfile` does not build snag's
`Dockerfile`: testcontainers uses Docker's classic builder, and the
Dockerfile needs BuildKit.

```go
package snagtc_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/modules/snagtc"
	"github.com/zuhef/snag/pkg/client"
)

// Put snag between the code under test and Postgres, both on one Docker
// network, and make every statement fail with deadlock_detected for a
// minute. In a test, register testcontainers.CleanupContainer instead of
// the deferred calls and use client.MustFault.
func ExampleRun() {
	ctx := context.Background()
	nw, err := network.New(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer nw.Remove(ctx)

	pg, err := testcontainers.Run(ctx, "postgres:17-alpine",
		testcontainers.WithEnv(map[string]string{"POSTGRES_PASSWORD": "example"}),
		network.WithNetwork([]string{"db"}, nw),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2)))
	defer testcontainers.TerminateContainer(pg)
	if err != nil {
		log.Fatal(err)
	}

	sn, err := snagtc.Run(ctx, "snag:test", // built with "docker build -t snag:test ."
		snagtc.WithConfigYAML([]byte(`
version: 1
seed: 7
proxies:
  - name: pg
    protocol: pg
    listen: 0.0.0.0:15432
    upstream: db:5432
    allow_remote: true
`)),
		network.WithNetwork([]string{"snag"}, nw),
	)
	defer testcontainers.TerminateContainer(sn)
	if err != nil {
		log.Fatal(err)
	}

	remove, err := client.WithFault(ctx, sn.Client(), client.Rule{
		Name: "deadlock", Proxy: "pg",
		TTL:     client.TTL(time.Minute),
		Actions: []client.Action{{PGError: &client.PGErrorAction{Preset: "deadlock_detected"}}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer remove()

	ep, err := sn.ProxyEndpoint("pg") // e.g. 127.0.0.1:32771
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("connect the code under test to", ep)
}
```

If a container was created but a later step failed, `Run` returns the
container with the error and does not remove it, so in a test register
`testcontainers.CleanupContainer(t, sn)` before checking the error.

**What runs.** `Run` copies the config to `/etc/snag/snag.yaml` and runs
`snag up -c /etc/snag/snag.yaml --no-ui --api 0.0.0.0:8475
--allow-remote-api` (with `--seed N` from `WithSeed`, then
`--ephemeral-ca` and one `--ca-permit NAME` per permit from
`WithClientTLS`). It publishes the API port and every proxy port on one
host address, copies the token that snag generates out of the container
through the Docker API, and waits (60 seconds by default,
`WithStartupTimeout`) until the API answers and every enabled proxy
listens. A container that exits, a proxy that fails to listen, a
rejected token (401), a refused `Host` header (421) and a lockout (429)
end the wait at once; most errors carry the end of the container's log.

**Config rules.** `WithConfigYAML`, `WithConfigFile` or `WithConfig` sets
the config, which is checked on the host with snag's own loader before
Docker is contacted. Without one, snag runs with no proxies.

- Every proxy listens on `0.0.0.0:PORT` with `allow_remote: true`. The
  module refuses a loopback `listen` (the container's own loopback cannot
  be reached through a published port) and any other address that is not
  a wildcard, and snag refuses a non-loopback `listen` without
  `allow_remote: true`. Prefer `0.0.0.0` to `[::]`, which fails to listen
  when the container has IPv6 disabled.
- The published ports come from the config: every proxy's listen port,
  disabled proxies included, plus the ports of `WithProxyPorts`. Port 0
  and the API port 8475 cannot be published, and at most 64 ports are
  (`MaxPublishedPorts`).
- Paths in the config are read inside the container. `tls.ca_file` must
  be an absolute path there: `WithAsset(hostPath, "ca.pem")` copies a file
  to `/etc/snag/snag-files/ca.pem`, and the config names that path. That
  directory is also the container's
  [files root](CONFIG.md#files-root), so a mock route's `body_file`
  names an asset by its relative path (`ca.pem`). An asset is read once, when the option is applied, and is at most 8 MiB;
  at most 256 assets and 64 MiB in total. `Run` holds the config and the
  assets in memory until they are copied, which peaks near 80 MiB with the
  largest inputs. `log.file` must be writable by the image's user, for
  example under `/var/lib/snag`.

**Accessors** of the returned `*snagtc.Container`:

- `Client()`: the ready client, which sends the token and the `Host`
  header the API expects; nil when `Run` failed before snag was ready.
  Close event streams from `Client().Events` yourself.
- `APIURL()`: the URL the client dials, for example
  `http://127.0.0.1:32770`.
- `HostMode()`: `HostLoopback`, `HostGateway` or `HostRemote` (below).
- `Seed()`: the seed snag reported when it became ready. `WithSeed`
  overrides the config's `seed`; with 0 or no seed, snag picks a random
  one, and `Seed()` returns it.
- `ProxyEndpoint(name)`: the host address of a config proxy
  (`ErrUnknownProxy` for another name). `MappedEndpoint(port)`: the host
  address of a config proxy's port or of a port given to
  `WithProxyPorts` (`APIURL()` gives the API's). (`PortEndpoint` is testcontainers' own method.)
- `TokenEnv(dir)`: writes the token to `dir/snag/token` (mode 0600, in a
  0700 directory) and returns `SNAG_API=<APIURL>`,
  `SNAG_API_HOST=127.0.0.1:8475` and `XDG_STATE_HOME=<dir>` for the snag
  CLI or TUI. The lines hold no token, so they can be logged. `dir` must
  be an absolute path to an existing directory, such as one from
  `t.TempDir()`, and an existing `dir/snag` must be a real directory owned
  by the current user, without group or other permissions. It works only
  in loopback mode (`ErrNotLoopback`) and not after `Terminate`
  (`ErrTerminated`).
- `CACertPool(ctx)`: the root of the container's local CA as an
  `*x509.CertPool`, for `tls.Config.RootCAs` (needs `WithClientTLS`;
  see Proxies that terminate client TLS below; `ErrTerminated` after
  `Terminate`). It fails when the `local CA loaded` record is not in the
  first 64 KiB of the log the Docker daemon still holds, and on a
  container created with a TTY, whose log is not framed.
- `Terminate(ctx)` removes the container and releases the client's idle
  connections; it is safe on a nil `*Container`. `*Container` is a
  `testcontainers.Container`, so `testcontainers.CleanupContainer` works.

**Host modes.** Every port is published on one address, chosen from how
testcontainers reaches the Docker daemon:

- Loopback: a loopback published host, with either a local daemon and
  the test not itself in a container, or a `DOCKER_HOST` on loopback.
  Ports are bound to `127.0.0.1`.
- Gateway: the test itself runs in a container on a local daemon. Ports
  are bound to the Docker bridge gateway address, where every container on
  that Docker host and every local user of it can reach the API and the
  proxies, and the token crosses the bridge in clear text. It needs
  `WithAllowGatewayHost()`; without it `Run` fails before any container
  is created.
- Remote: any other Docker host. Ports are bound to its address when that
  is an IP literal, otherwise to all its interfaces; they are reachable
  from the network and the token crosses it in clear text. It needs
  `WithAllowRemoteHost()`. An unspecified Docker host address (`0.0.0.0`,
  `::`) is refused: set `TESTCONTAINERS_HOST_OVERRIDE` to a concrete
  address.

The host mode is settled after the module's options and the config are
checked but before any other customizer runs and before the image is
checked, so on a gateway or remote host a missing opt-in is reported
before a missing image. A loopback
published host with a daemon that is not local (for example
`TESTCONTAINERS_HOST_OVERRIDE=localhost` with a remote daemon) is refused
too. A `DOCKER_HOST` on `127.0.0.1` or `localhost` that tunnels to
another machine looks local and cannot be detected: set
`TESTCONTAINERS_HOST_OVERRIDE` to that machine's address.

**Refused setups.** Other testcontainers customizers passed to `Run` are
applied after the module's options. The module refuses:

- `testcontainers.WithReuseByName` (a reused container would start
  without the module's checks) and `testcontainers.WithNoStart` (`Run`
  waits for snag);
- files from `testcontainers.WithFiles` that land on a path the module
  manages (`/etc/snag/snag.yaml`, `/etc/snag/snag-files`,
  `/var/lib/snag`), anything under one or one of their parents (a host
  directory lands under its own name in the parent of its target): use
  `WithConfig*` and `WithAsset`;
- mounts, tmpfs included, on `/etc/snag`, anything under it or one of its
  parents;
- a changed command or entrypoint, `SNAG_*` variables other than
  `SNAG_PRINT_TOKEN` (and the `SNAG_TOKEN` of `WithToken`), a changed or
  missing `XDG_STATE_HOME`, host or container networking,
  `PublishAllPorts` and port bindings on another address;
- with `WithToken`, an environment that lost `SNAG_TOKEN` or holds a
  different one.

These checks catch mistakes; they are not a sandbox. A volume on the
state directory `/var/lib/snag` is allowed. A token file left on it by an
earlier run is handled: snag listens before it writes its new token, so
`Run` may read the old file first, and after a 401 it reads the file once
more (not with `WithToken`).

**Runtime proxies.** Published ports are fixed when the container is
created. A proxy added at run time with `Client().AddProxy` is reachable
from the host only on a port of the config or of `WithProxyPorts`, and it
must listen on `0.0.0.0` with `allow_remote: true`; `MappedEndpoint(port)`
gives its host address.

**Proxies that terminate client TLS.** `WithClientTLS(permit ...string)`
runs snag with `--ephemeral-ca` (see [Ephemeral CA](TLS.md#ephemeral-ca)), so
proxies with `tls.client: terminate` (`pg.client_tls` or
`mysql.client_tls: terminate` on `pg` and `mysql` proxies) present
certificates signed by a CA that lives in the container's memory. Give
them `cert_names: [localhost, 127.0.0.1]`: the test dials the mapped
port on `127.0.0.1`. A config with such a proxy needs `WithClientTLS`,
unless a volume at `/var/lib/snag` holds a local CA created by the
image's own user, for example with
`docker run --rm -v VOL:/var/lib/snag <image> cert init`; `CACertPool`
does not apply then: read the root with `Client().CA(ctx)` and
`CertPoolExpect` with the fingerprint `cert init` printed. The option
does not change the returned client: the control API stays plain HTTP.
Each permit adds a `--ca-permit`; the module never passes
`--ca-allow-real-names`, so snag accepts only names under `localhost`,
`test`, `example` and `invalid` and loopback ranges, and refuses the
rest at start (`Run` fails with the container's log). A client in the
Docker network verifies snag by a network alias such as `snag.test`,
given to `network.WithNetwork`, to `WithClientTLS` and to `cert_names`
(a single label such as `snag` cannot be permitted). `CACertPool(ctx)`
fetches the root from `GET /v1/ca` and checks its fingerprint against
the `local CA loaded` record in the container's log: that catches a
client talking to the wrong snag, and is not a security boundary. In
gateway mode, and in remote mode unless the Docker host is a name under
`localhost`, `test`, `example` or `invalid` that is permitted and
listed, the address the test dials is not a certificate name, so set
`tls.Config.ServerName` to `localhost`. In gateway and remote mode the
token and the root always cross the bridge or network in clear text, so
anyone on that path can already reconfigure snag: treat the whole setup
as untrusted, whatever the certificates verify.

**Restarts.** Stopping and starting the container is not supported: snag
starts with a new token and maybe new ports. To make snag unavailable for
a while, disable a proxy or use panic mode.

**Security.**

- The token is generated by snag in each container and copied out through
  the Docker API. It is never put in the environment, the command, labels
  or logs, and it is scrubbed from errors and from the log tails they
  carry; printing a `Container` does not show it. `WithToken` puts a token
  of your choosing in the container's environment, where `docker inspect`
  shows it; prefer the generated one.
- Ports are bound only to the address of the host mode (`127.0.0.1` in
  loopback mode; all interfaces in remote mode when the Docker host is a
  name, not an IP).
- From the host, the API is reached through its mapped port, with the
  `Host: 127.0.0.1:8475` header the module's client sends (see
  [Reaching the API through a port mapping](API.md#reaching-the-api-through-a-port-mapping));
  the dashboard is off. Inside Docker, snag listens on `0.0.0.0:8475` with
  `--allow-remote-api`, so every container on its networks can connect;
  the token is still required, and the `SECURITY WARNING` snag logs at
  start is expected.
- Failed token attempts from addresses other than the container's own
  loopback share one failed-attempt bucket. The test's client reaches snag
  through Docker's port forwarding, so any sibling container or local user
  of the Docker host, and in remote mode anyone who can reach the
  published API port, can lock the test client out with wrong tokens;
  `Run` then reports HTTP 429.
- `allow_remote: true` also turns off the DNS-rebinding `Host` guard of
  `http` proxies: while the test runs, a web page in a browser on the same
  machine could reach upstream responses through a published proxy port.
  Keep upstreams in tests to test data.
- testcontainers' own helper containers are outside the module's control.
  Ryuk, its cleanup container, mounts the Docker socket and publishes its
  port on all interfaces; `testcontainers.WithHostPortAccess` starts an SSH
  sidecar, also on all interfaces. On hosts attached to untrusted networks
  set `TESTCONTAINERS_RYUK_DISABLED=true` (remove leftover containers with
  `docker rm`) and run upstreams as containers on a shared network.

**Portability.** The module is tested only on Linux with Docker Engine.
Docker Desktop on macOS and Windows, Podman and rootless Docker are
untested.

**The module's own tests:**

```sh
bash scripts/modules.sh
SNAG_TEST_IMAGE=snag:test bash scripts/integration.sh
```

`scripts/modules.sh` builds the module (like every module under
`modules/`), vets it with and without the
`integration` build tag, runs its unit tests with `-race` and runs
govulncheck at a pinned version. `scripts/integration.sh` runs the
end-to-end tests of `test/integration` first (they need Postgres and
MySQL, see [Build from source](DEVELOPMENT.md#build-from-source)), then the tests of
`modules/mysqldrivers`, then the module's Docker tests
when `docker info` answers; otherwise it prints `integration.sh: skipping
modules/snagtc (no Docker daemon)`. Without `SNAG_TEST_IMAGE` the Docker
tests skip and the script prints a line starting `integration.sh: Docker
tests SKIPPED` on stderr. The tests use these images:

- the snag image named by `SNAG_TEST_IMAGE`;
- `postgres:17-alpine` for the Postgres test, which skips when the image
  is not present locally (it is never pulled);
- testcontainers' Ryuk image, which testcontainers starts (and pulls when
  it is missing) unless `TESTCONTAINERS_RYUK_DISABLED=true`.

Its helper images (a test upstream and a fake snag) are built `FROM
scratch` from Go programs in `modules/snagtc/testdata`, compiled by the
test, and removed when the tests end.

## Container

The repository has a `Dockerfile` and a Compose example in
[examples/docker/](../examples/docker/). No image is published: build it
yourself.

```sh
docker build -t snag .
# or from exactly what is committed, without local changes:
git archive HEAD | docker build -t snag -
```

The build stage and the final image (`gcr.io/distroless/static-debian12`,
`nonroot`) are pinned by digest. The image holds one static binary, has no
shell, runs as user and group 65532, exposes no ports and declares no
volumes. Build arguments: `VERSION` (what `snag version` reports),
`GO_IMAGE` and `BASE_IMAGE` (to swap the pinned images, for example for a
mirror).

The default command is `snag up -c /etc/snag/snag.yaml --no-ui`, and the
built-in `/etc/snag/snag.yaml` has no proxies: mount your own config over
it. The state directory is `/var/lib/snag` (`XDG_STATE_HOME`, mode 0700),
so the token file is `/var/lib/snag/snag/token`. A new token is generated
each time the container starts, unless `SNAG_TOKEN` is set.

The image's `HEALTHCHECK` runs `snag health` every 10 seconds: healthy
when the control API answers and every enabled proxy is listening. If you
move the API off port 8475, set `SNAG_API` (for example
`http://127.0.0.1:9000`) in the container's environment so that the health
check and `docker exec` commands find it. The image also sets
`SNAG_PRINT_TOKEN=0`, so the `Dashboard:` line in `docker logs` shows
`<token>` instead of the token.

### Compose example

```sh
cd examples/docker
docker compose up -d
docker compose exec snag snag preset apply deadlock_detected --proxy pg --ttl 5m
docker compose exec snag snag log --follow
```

The app container reaches Postgres through snag (`snag:15432`). The proxy
listens on `0.0.0.0` inside the container with `allow_remote: true`, so
other containers on the same network can connect to it. The one published
port is bound to `127.0.0.1`.

- **Publish ports as `127.0.0.1:PORT:PORT` only.** Docker writes its own
  firewall rules for published ports, so a bare `PORT:PORT` is reachable
  from other machines even when the host firewall blocks that port.
- **Bridge networks only.** Never `network_mode: host`: it puts every
  proxy listening on `0.0.0.0` on the host's interfaces.
- **Drive snag with `docker compose exec`.** The control API stays on the
  container's own loopback interface, and the CLI inside the container
  finds the token file itself. Anything that shares the container's network
  namespace (a `docker exec`, a container with `network_mode: service:snag`,
  another container in the same Kubernetes pod) counts as loopback and can
  reach the API.
- **`init: true`** gives the container an init process that reaps child
  processes, which matters for `snag run` (it starts a command).
- **Read-only root filesystem.** Add `read_only: true` and keep the state
  directory in memory with a `tmpfs` entry
  `/var/lib/snag:uid=65532,gid=65532,mode=0700`. Both are in the example,
  commented out.
- **HAR downloads.** Download a capture to the host with
  `docker compose exec -T snag snag capture download NAME -o - > app.har`
  (`-T`: no terminal, so the bytes are not changed). snag writes no HAR
  file in the container, which suits a read-only root filesystem. The
  shell's redirect creates `app.har` with your umask, not 0600: create it
  private first (`umask 077`) when it may hold bodies.
- **Upstreams.** snag in a container reaches other containers by service
  name. A service on the host's own loopback interface is not reachable as
  `127.0.0.1` from inside the container; use `host.docker.internal`
  (Docker Desktop, or `extra_hosts: ["host.docker.internal:host-gateway"]`
  on Linux) and make that service listen on an address the container can
  reach.

### Control API from the host

The Compose example has a commented block that serves the API on
`0.0.0.0:8475` with `--allow-remote-api` and publishes it on
`127.0.0.1:8475`. Read this before you turn it on:

- The API becomes reachable from every container on the same network,
  including the application under test, not only from the host. Prefer
  `docker compose exec`, or put snag's API on a network of its own.
- The example block requires `SNAG_TOKEN`, at least 32 characters, for
  example from `openssl rand -hex 24`. Anyone who can run `docker inspect` or
  `docker compose config`, or read `/proc/1/environ` in the container, can
  read it, and every process started with `docker exec` inherits it.
- Publish the same port on both sides (`127.0.0.1:8475:8475`). The API
  checks the port in the `Host` header, so a remapping such as
  `18475:8475` is refused, unless the client sends the API's own port
  with `--api-host 127.0.0.1:8475` (`SNAG_API_HOST`, or
  `client.WithHostHeader` in Go). The dashboard needs the same port.
- Instead of `SNAG_TOKEN` (leave the `environment:` lines commented),
  you can use the generated token: create a
  private directory (`mkdir -m 700 snag-state`), mount it as
  `./snag-state:/var/lib/snag`, and run the container as your own user
  with `user: "${SNAG_UID:?}:${SNAG_GID:?}"`, started as
  `SNAG_UID=$(id -u) SNAG_GID=$(id -g) docker compose up -d`. The token is
  then in `snag-state/snag/token` on the host, and
  `XDG_STATE_HOME=$PWD/snag-state` points the host CLI at it.
- From the host: `SNAG_API=http://127.0.0.1:8475 snag rule ls` with the
  same `SNAG_TOKEN`. For the dashboard, also drop `--no-ui` from the command
  and open `http://127.0.0.1:8475/auth?t=<token>`.
- Other containers cannot use the snag CLI against `http://snag:8475`:
  the CLI only talks to loopback addresses, and the API refuses host names
  in `Host`. Drive faults from the host, with `docker compose exec`, or
  from Go with `client.WithAllowRemote()` and an IP-literal URL on the same
  port.
- Wrong tokens sent from other containers or the host cannot lock out
  clients inside the container (`docker exec`, the health check): those
  have a failed-attempt bucket of their own (see
  [Limitations](LIMITATIONS.md#limitations)). This does not hold for anything that
  forwards to snag over the container's loopback interface, such as a
  service-mesh sidecar, `kubectl port-forward` or a relay in the same
  network namespace: that traffic counts as local.

`bash scripts/docker-smoke.sh` builds the image and checks it against a
running Docker daemon (user, ports, volumes, health check, the state
directory's mode, that the token stays out of `docker logs`, and the remote
API checks). It is manual: no CI job runs it. When the default build image
cannot reach the Go module proxy, pass extra `docker build` arguments in
`SNAG_SMOKE_BUILD_ARGS`.

## Instruction file for automated clients

[internal/skill/SKILL.md](../internal/skill/SKILL.md) is a short instruction
file for tools that drive snag on a user's behalf: how to add faults that
remove themselves (`--ttl`), how to clean up, and what never to do with
the token, a shared instance or the local CA. It is built into the
binary:

```sh
snag skill print                      # print it
snag skill install --dir DIR          # write DIR/snag/SKILL.md
```

`install` refuses to replace a different existing file unless `--force`
is given. A symbolic link at `DIR/snag` or `DIR/snag/SKILL.md`, or
anything there that is not a directory or regular file, is refused even
with `--force`.

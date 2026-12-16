# HTTPS and TLS

- [HTTPS and TLS from clients](#https-and-tls-from-clients)
- [Local CA](#local-ca)
- [Trusting the local CA](#trusting-the-local-ca)

## HTTPS and TLS from clients

By default clients speak plaintext to snag. An `http`, `grpc` or `redis`
proxy with `tls: { client: terminate }` accepts TLS instead (for Redis
see **Redis and TLS** under [Pointing an application at
snag](GUIDE.md#pointing-an-application-at-snag)): snag ends the client's TLS
session, so rules see the decrypted requests, and presents a
certificate for the proxy's `cert_names` issued by a local certificate
authority. A `pg` proxy does the same with
`pg: { client_tls: terminate }` (and `tls: { cert_names: [...] }`) for
clients that send Postgres's SSL request or start with TLS right away
(PostgreSQL 17's `sslnegotiation=direct`); see [Pointing an application
at snag](GUIDE.md#pointing-an-application-at-snag). A `mysql` proxy does it with
`mysql: { client_tls: terminate }` and `tls: { upstream: true,
cert_names: [...] }` for clients that send MySQL's SSL request (see
**TLS from MySQL clients** there). You create that CA once
(see [Local CA](#local-ca)), or start snag with `--ephemeral-ca` for one
that lives only in memory (see [Ephemeral CA](#ephemeral-ca)); snag
never creates a persistent CA by itself and never installs one
anywhere. Upstream TLS (`tls.upstream`) is independent: either leg,
both or neither can use TLS, except that a `mysql` proxy that
terminates client TLS requires TLS to the server. An `http`, `grpc` or `pg` proxy that
terminates TLS can also ask clients for certificates (mTLS); see [Client
certificates](#client-certificates-mtls) below.

Quick start:

```sh
snag cert init
```

```yaml
version: 1
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18443
    upstream: 127.0.0.1:8000
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
```

```sh
snag up -c snag.yaml
curl --cacert ~/.local/state/snag/ca/root.pem https://localhost:18443/
```

The root certificate is `$XDG_STATE_HOME/snag/ca/root.pem`
(`~/.local/state/snag/ca/root.pem` without `XDG_STATE_HOME`). Give it to
the client the way the client takes extra roots (`--cacert`,
`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `RootCAs` in Go), or see
[Trusting the local CA](#trusting-the-local-ca). Under `snag run` the
command gets its path in `SNAG_CA_CERT` when the config has a proxy that
terminates TLS; with `--ephemeral-ca` it always gets the path of a
temporary copy of the in-memory root, removed when `snag run` exits.

What snag does with the CA:

- It reads the CA when a proxy that terminates TLS is built: at start,
  when such a proxy is added or changed through the API or the CLI, or
  when it is rebuilt because its `tls.client_ca_file` changed.
  Proxies that do not terminate TLS, and disabled ones, never read it.
  Without a CA, `snag up` and `snag run` do not start when an enabled
  proxy terminates TLS, and an API change is refused with 409:

  ```
  snag: start proxies: proxy api: client TLS needs a local CA; run "snag cert init" (snag never creates one by itself) or start with --ephemeral-ca
  ```

- When an enabled proxy of the startup config terminates TLS, or when
  it runs with `--ephemeral-ca`, `snag up` prints
  `Local CA: sha256 <fingerprint of the root>` before the seed, and logs
  a warning when the CA expires in less than 30 days.
- Each terminating proxy gets its own certificate for exactly its
  `cert_names`, an ECDSA P-256 leaf valid for 7 days and renewed every 3
  days, kept in memory only. snag checks the CA files at most once a
  minute while handshakes arrive: a CA created anew with `snag cert init
  --force` is used from the next check on, and a removed CA stops
  renewals while the current certificate serves until it expires.
- `snag proxy ls` shows `client` (or `client+upstream`) in its TLS
  column, and the proxy's `status.tls` in the API holds the names, the
  certificate's expiry and fingerprint, the root's fingerprint and any
  problem renewing it.

**Names.** `cert_names` lists DNS names and IP addresses, at most 16, no
wildcards. Each must lie inside the names the CA permits: by default
`localhost` and names under it, `127.0.0.0/8` and `::1`. A name outside
them stops the proxy from starting:

```
snag: start proxies: proxy api: tls.cert_names[1]: "api.example.com" is not permitted by the local CA (permitted: localhost, 127.0.0.0/8, ::1/128); re-create the CA with snag cert init --force --permit ... (names outside localhost, test, example and invalid also need --allow-real-names)
```

The `Host` check of `http` proxies (see [Security model](SECURITY.md#security-model))
also accepts, over TLS only, a `Host` that equals one of the proxy's DNS
names. Name proxies under `localhost` (`api.localhost`) or under a
domain you map to 127.0.0.1 yourself (`api.snag.test`, with `--permit
test` at `snag cert init`), not with real host names.

**Protocols.** TLS 1.2 and 1.3; for TLS 1.2 only the ECDHE-ECDSA suites
with AES-GCM or ChaCha20-Poly1305. snag offers at most one application
protocol (ALPN) per proxy:

| Proxy | ALPN | Clients |
|---|---|---|
| `http` | `http/1.1` | A client that offers `h2` and `http/1.1` (browsers, curl, Go) gets HTTP/1.1, and so does one that offers no ALPN. One that offers only `h2` fails the handshake. |
| `grpc` | `h2` | gRPC clients with TLS credentials (grpc-go `credentials.NewClientTLSFromCert`). A client that does not speak HTTP/2 is refused. |
| `pg` | `postgresql` | After the SSL request, psql 16 sends no ALPN and is accepted, and a client that offers ALPN must offer `postgresql`. A client that starts with TLS right away (PostgreSQL 17 `sslnegotiation=direct`) must offer `postgresql`; one that offers no ALPN is closed after the handshake with one `error` event. |
| `redis` | none | `rediss://` URLs and `redis-cli --tls --cacert <root.pem>`, connecting with a name listed in `cert_names`. The ALPN a client offers is ignored. |
| `mysql` | none | MySQL negotiates no ALPN; the ALPN a client offers is ignored. TLS starts after the client's SSL request. |

WebSockets (`wss://`) and event streams work over HTTPS as over plaintext.
On `http` proxies, `Strict-Transport-Security` and `Alt-Svc` are removed
from upstream responses, so a browser does not pin the name to HTTPS or
move to another protocol; a `set_headers` rule can still add them. snag
adds no `X-Forwarded-Proto`: an upstream that needs to know the client
used HTTPS gets it from a rule:

```yaml
rules:
  - name: forwarded-proto
    proxy: api
    actions:
      - set_headers: { request: { X-Forwarded-Proto: https } }
```

**Events.** Every `pass` and `fault` event of a request, Redis command,
Postgres statement or MySQL statement over TLS carries `tls` (`version`,
`alpn`, `sni`, and `client_cert` for a verified client certificate on
`http`, `grpc` and `pg` proxies). A failed handshake is one `error` event with a fixed class
instead of the TLS library's text, for example `client TLS handshake
failed: client rejected the certificate (does it trust the snag CA?)
(sni=localhost)` for a client that does not trust the root; a connection
that sends nothing and closes (a port probe, a health check) produces
none. A client that rejects the certificate and closes at once can show
up as `connection closed` instead, when its connection is gone before
snag reads why. Handshake failures count in the proxy's `errors`, never
as requests. A plain `http://` request to the TLS port gets `400 Bad
Request` (see [CONFIG.md](CONFIG.md#proxies) for the exact rule).

**Connection actions see ciphertext.** `latency`, `bandwidth`, `stall`
and the other connection actions act below TLS, and the handshake runs
through them within its 30 s limit: `latency: {ms: 6000}` still lets
requests through (about 24 s for the first one; on a `mysql` proxy the
server's `connect_timeout`, 10 s by default, ends the login first unless
it is raised), a `stall` fails the
handshake after 30 s (on a `redis` proxy only once the client's first
byte got through: a stall that holds it keeps the connection open with
no `timeout` event), and `corrupt_bytes` breaks the TLS session instead
of corrupting the payload. [CONFIG.md](CONFIG.md#l4-actions-on-tls-proxies)
has the timings, including those of `bandwidth`.

### Client certificates (mTLS)

A terminating `http`, `grpc` or `pg` proxy can also check client
certificates. Give it the CAs that sign them in `client_ca_file`, a PEM
file, and choose `client_auth`:

- `none` (the default): no client certificate is asked for.
- `optional`: a client that sends no certificate is served; one that
  sends a certificate is served only if it is valid.
- `require`: every client must send a valid certificate.

```yaml
proxies:
  - name: api
    protocol: http
    listen: 127.0.0.1:18443
    upstream: 127.0.0.1:8000
    tls:
      client: terminate
      cert_names: [localhost]
      client_auth: require
      client_ca_file: /path/to/client-ca.pem
```

```sh
curl --cacert ~/.local/state/snag/ca/root.pem \
  --cert client.crt --key client.key https://localhost:18443/
```

A valid certificate is signed by a CA in `client_ca_file`, is not
expired, and allows the `clientAuth` usage; Go's TLS library checks it,
and snag adds no checks of its own. A client with no certificate (under
`require`) or with one snag does not accept gets a TLS alert and no
response. Over TLS 1.3, curl without `--cert` reports:

```
curl: (56) OpenSSL SSL_read: OpenSSL/3.0.13: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0
```

snag logs one `error` event per refused handshake, `client TLS handshake
failed: client certificate required (sni=localhost)` or `... client
certificate not trusted (sni=localhost)` for a certificate that does not
verify; a certificate sent without its private key, or one that cannot
be parsed, is `... other`. The `pass` and `fault` events
of a connection with a verified certificate carry `tls.client_cert`, the
SHA-256 of the client's certificate, and the proxy's `status.tls` shows
`client_auth`. On the command line, `snag proxy add` takes
`--tls-client-auth` and `--tls-client-ca-file`.

On a `pg` proxy the same fields go next to `pg: { client_tls: terminate }`,
and psql sends its certificate with `sslcert` and `sslkey` (keep the
key file at mode 0600):

```yaml
proxies:
  - name: db
    protocol: pg
    listen: 127.0.0.1:15432
    upstream: 127.0.0.1:5432
    pg: { client_tls: terminate }
    tls:
      cert_names: [localhost]
      client_auth: require
      client_ca_file: /path/to/client-ca.pem
```

```sh
psql "host=localhost port=15432 sslmode=verify-full sslrootcert=$HOME/.local/state/snag/ca/root.pem sslcert=client.crt sslkey=client.key"
```

Such a proxy, under `optional` too, refuses a client that starts
without TLS, so the check cannot be skipped by not asking for TLS:
`sslmode=disable` gets `FATAL:  snag: this proxy requires TLS (it
checks client certificates)`, and snag logs one `error` event,
`client TLS required: plaintext startup refused`. A plaintext
CancelRequest is still forwarded. See
[CONFIG.md](CONFIG.md#client-certificates-on-postgres).

snag reads `client_ca_file` when the proxy is built; the snag server
opens the path, so give an absolute one. After editing it, re-apply the
config (`snag import`, `PUT /v1/config`) or restart. Every config write
through the API or CLI (an import, or adding, changing or removing a
proxy, rule, mock route, capture or scenario, or the `retry_after`
block) checks the file: when it changed, snag rebuilds that proxy (its
connections get 2 seconds to finish), which no longer accepts TLS
sessions from before. `snag reset`, panic on or off (also when its time
runs out), starting or stopping a scenario or moving it to its next
step, `snag mock reset`, `snag mock reload`, `snag capture clear` and a
rule expiring do not look at the file. The file must be a regular file
of at most 4 MiB with at least one certificate, and the names of its CAs
must fit in a TLS certificate request (63 KiB; see
[CONFIG.md](CONFIG.md#proxies)).

## Local CA

A proxy that serves TLS to its clients needs a certificate those clients
trust. snag makes those certificates with a certificate authority (CA)
that lives on your machine and that you create yourself:

```sh
snag cert init                        # create it; prints how to trust it
snag cert export -o snag-ca.pem       # a copy of the root certificate to trust
snag cert status                      # path, fingerprint, expiry, permitted names
snag cert rm                          # delete it; prints how to untrust it
```

The CA is a root certificate, which is what programs trust, and an
issuing intermediate whose key signs a certificate for each proxy. Both
are ECDSA P-256. The root's key signs the intermediate once and is then
thrown away, so it never reaches the disk. The intermediate cannot sign
another CA. Proxy certificates are valid for 7 days, renewed after 3,
and kept in memory only. Only `snag cert init` and `snag cert ensure`
create a persistent CA; `snag up` and `snag run` never do. They can
instead use a CA that lives only in memory, see [Ephemeral CA](#ephemeral-ca) below.

**Files.** The CA lives in `$XDG_STATE_HOME/snag/ca`, or
`~/.local/state/snag/ca` when `XDG_STATE_HOME` is unset or not an
absolute path:

| File | Content |
|---|---|
| `root.pem` | the root certificate: the file you trust (`snag cert export` prints it) |
| `ca.pem` | the intermediate certificate |
| `ca-key.pem` | the intermediate's private key (PKCS#8, unencrypted) |

The directory has mode 0700 and the files 0600, created exclusively. snag
refuses a state directory that is a symlink, belongs to another user or is
writable by group or others. When it loads the CA it refuses a symlink, a
file of another user, a file with more than one hard link, a file over
64 KiB, a `ca-key.pem` readable by group or others (with a `chmod 600`
hint), a chain whose parts do not belong together and a CA outside its
validity. The key never leaves snag: it is not in any API response,
event, log line, export or error.

**Permitted names.** The root and the intermediate carry critical name
constraints, so the CA can sign only certificates for:

- `localhost` and every name under it, `127.0.0.0/8` and `::1/128`,
  always;
- the names given with `--permit` when the CA is created (at most 32):
  a DNS domain, which covers its subdomains, or an IP range (an IPv4
  prefix of at least /8, an IPv6 prefix of at least /64; a bare address
  is one host). Names are compared without regard to case.

URI and email names are limited to the reserved domain `invalid`, so the
key cannot sign those either. snag also refuses to issue a proxy a
certificate for a name outside this set itself, so the limit holds even
for clients that ignore name constraints.

`test`, `example` and `invalid` (with their subdomains) and loopback
ranges are reserved names that no real host uses, and are accepted as
they are. Every other name, such as `local`, `home.arpa`, `corp.internal`,
`example.com`, `10.0.0.0/8` or `192.168.1.0/24`, is a name real hosts
use: if `ca-key.pem` leaked, it could impersonate them. It is refused
unless you pass `--allow-real-names`, and with the flag snag prints a
warning for each such name:

```
$ snag cert init --permit local
snag: --permit "local": refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root. Pass --allow-real-names to accept the risk.
$ snag cert init --permit local --allow-real-names
warning: this CA can sign certificates for local and its subdomains
...
```

A single label other than the reserved ones (and `local` or `alt`, which
need the flag) is refused even with `--allow-real-names`, because it
would cover a whole top-level domain. snag has no public-suffix list:
`--permit co.uk --allow-real-names` is accepted, with its warning.

**Lifetime.** `--valid-for` sets the CA's lifetime: 8760h (one year) by
default, 24h to 43800h. `snag cert status` shows the expiry. When the CA
expires, proxies cannot get new certificates; create a new one with
`snag cert init --force`.

**Scripts.** `snag cert ensure` creates the CA when there is none and
otherwise exits 0 only when the existing one loads, has at least
`--min-remaining` (default 720h) left and permits every `--permit`. It
never replaces a CA.

**Rotation.** `snag cert init --force` makes a new CA and replaces the old
one with two renames. It prints the old root's fingerprint, because the
old root stays trusted wherever you added it until you remove it there,
and the commands to remove it. Running snag instances switch to the new
CA at each proxy's next handshake (checked at most once a minute).
Proxies whose names the new CA does not permit keep their current
certificate (at most 7 days) and report the problem in their status.
Between the two renames there is a short moment with no CA; an instance
that checks then logs a warning, keeps its current certificates and
picks up the new CA at its next check.

**Removal.** `snag cert rm` asks for confirmation (or takes `--yes`),
deletes the three files and the directory, and prints the root's
fingerprint and the commands to untrust it. It deletes a key with loose
permissions or a broken file too, and refuses only symlinks and entries
of another user. Running snag instances stop issuing certificates at each
proxy's next handshake (checked at most once a minute); certificates
already issued stay valid for at most 7 days; restart snag to stop
serving them at once.

**Leftovers.** A crash during `snag cert init` can leave a copy of the CA,
key included, in a `ca.tmp-*` or `ca.prev-*` directory next to `ca`.
`snag cert init`, `ensure` and `rm` remove such directories of yours and
say so; `snag cert status` lists them and exits 1:

```
warning: leftover CA copy at /home/me/.local/state/snag/ca.prev-1a2b3c (contains a private key); run snag cert rm or snag cert init to remove it
```

<a id="ephemeral-ca"></a>
**Ephemeral CA.** `snag up --ephemeral-ca` and `snag run --ephemeral-ca`
make a new CA in memory for that process instead, with the same chain,
constraints and one-year lifetime. Its key is never written anywhere, the
persistent CA is neither read nor created, and every start makes a
different CA. `--ca-permit NAME` (repeatable) and `--ca-allow-real-names`
widen it with the rules of `--permit` and `--allow-real-names` above;
they need `--ephemeral-ca`. `snag up` prints its fingerprint
(`Local CA: sha256 ...`) and logs it once as `local CA loaded`. Clients
of a running instance get its root, and can pin that fingerprint, from
the control API:

```sh
snag up -c snag.yaml --ephemeral-ca
snag cert export --from-api --expect-sha256 <fingerprint> -o snag-ca.pem
snag cert status --from-api
```

`snag cert export --from-api` reads `GET /v1/ca`, which returns the root
certificate, its fingerprint, validity and permitted names, never a key,
for an ephemeral CA and for the persistent one alike; see
[docs/API.md](API.md#local-ca). In Go, the client's `CA(ctx)` and
`CertPool()` or `CertPoolExpect(fingerprint)` give the pool to trust.
`snag run --ephemeral-ca` also writes the root to a temporary file for
its command, see [CI: snag run](GUIDE.md#ci-snag-run).

See [docs/CLI.md](CLI.md#snag-cert) for every flag and exit code.

## Trusting the local CA

snag never installs or removes certificates in trust stores. Trust the
root per application where you can: it then reaches only the programs you
start that way. Every command below starts from a copy of the root:

```sh
snag cert export -o snag-ca.pem
```

For a `--ephemeral-ca` instance there are no files: use
`snag cert export --from-api -o snag-ca.pem` instead, or `$SNAG_CA_CERT`
in a command `snag run` starts.

Anyone who obtains `ca-key.pem` can impersonate the permitted names to
programs that trust this root. Do not sync or back up
`~/.local/state/snag/ca`. Untrust the root (below) when you stop using
it, and after `snag cert rm` or `snag cert init --force`.

**Per application.** Each of these was checked on Linux against a TLS
server with a certificate from a snag CA: the client accepted the server
with this setting and refused it with the root of another CA.

| Client | Trust the root | Checked with |
|---|---|---|
| curl | `curl --cacert snag-ca.pem https://localhost:8443/` | curl 8.5 (OpenSSL 3.0) |
| Node.js | `NODE_EXTRA_CA_CERTS=snag-ca.pem node app.js` (adds to Node's roots) | Node 22 |
| Python requests | `REQUESTS_CA_BUNDLE=snag-ca.pem python app.py` (replaces requests' bundle) | requests 2.34, Python 3.13 |
| OpenSSL-based tools | `SSL_CERT_FILE=snag-ca.pem ...` | `openssl s_client`, OpenSSL 3.0 |
| Go programs on Linux | `SSL_CERT_FILE=snag-ca.pem ./app` | Go 1.27 `net/http` |
| libpq (psql and drivers built on it) | `psql "host=localhost port=5433 sslmode=verify-full sslrootcert=snag-ca.pem"` | psql 16 (verify-ca and verify-full) against snag's `pg` proxy with `client_tls: terminate`; psycopg 3.3 with libpq 18 (verify-full) against snag's pg relay code with the proxy's client TLS config |
| node-postgres | `postgresql://...@localhost:5433/db?sslmode=verify-full&sslrootcert=snag-ca.pem` | node-postgres 8.23, Node 22, verify-full, against snag's pg relay code with the proxy's client TLS config |
| pgJDBC | `jdbc:postgresql://localhost:5433/db?ssl=true&sslmode=verify-full&sslrootcert=snag-ca.pem` | pgJDBC 42.7.15, OpenJDK 21, verify-full, against snag's pg relay code with the proxy's client TLS config |
| mysql and MariaDB clients | `mysql --host=localhost --protocol=TCP --port=13306 --ssl-mode=VERIFY_IDENTITY --ssl-ca=snag-ca.pem`; `mariadb --host=localhost --protocol=TCP --port=13306 --ssl --ssl-ca=snag-ca.pem --ssl-verify-server-cert` | mysql 8.0 and MariaDB 11.4 clients against snag's `mysql` proxy with `client_tls: terminate` |
| Java | `keytool -importcert -noprompt -alias snag-ca -file snag-ca.pem -keystore snag-truststore.p12 -storepass changeit`, then `java -Djavax.net.ssl.trustStore=snag-truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit ...` | OpenJDK 21 |
| grpc-go | `credentials.NewClientTLSFromFile("snag-ca.pem", "")` | grpc-go 1.85 |

`SSL_CERT_FILE` replaces the default CA bundle file of OpenSSL and Go
rather than adding to it, so roots that live only in that file are no
longer trusted; both still read the system certificate directory (Go:
`/etc/ssl/certs` and `/etc/pki/tls/certs`) unless `SSL_CERT_DIR` is set.
Java's `-Djavax.net.ssl.trustStore` likewise replaces the JDK's default
trust store for that run. On macOS and Windows, Go 1.27 also reads
`SSL_CERT_FILE` for programs whose `go.mod` says `go 1.27` or later, but
there it replaces the system trust store entirely: the program trusts
only the roots in that file, so every public HTTPS host fails.
`GODEBUG=x509sslcertoverrideplatform=0` keeps the system trust store and
ignores the variable (not checked). To untrust, delete your copies
(`snag-ca.pem`, `snag-truststore.p12`) and unset the variables that
point at them, after the system-wide removals below: the Fedora/RHEL one
reads `snag-ca.pem`.

**System-wide.** The Debian/Ubuntu and Fedora/RHEL commands make the
programs that use the system bundle (OpenSSL's default paths, curl, Go)
trust the root for every user on the machine; the macOS and Windows ones
the programs of your user that use the login keychain or your Root
store; Firefox only that Firefox profile. Programs with a store of their
own (Node by default, Python requests through certifi) still need the
per-application setting above; Firefox needs its own import (last row
below).
snag only prints them; run them yourself. Only the
Debian/Ubuntu commands were checked, as root in an Ubuntu 24.04
container: before them a certificate from the CA did not verify against
the system bundle (`/etc/ssl/certs/ca-certificates.crt`) or OpenSSL's
default paths, after adding it did, and after removing it did not again.

| System | Trust | Untrust | Checked |
|---|---|---|---|
| Debian, Ubuntu | `sudo cp snag-ca.pem /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates` (the name must end in `.crt`) | `sudo rm /usr/local/share/ca-certificates/snag-ca.crt && sudo update-ca-certificates --fresh` | yes |
| Fedora, RHEL | `sudo trust anchor snag-ca.pem` | `sudo trust anchor --remove snag-ca.pem` (needs your copy of the root) | no |
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db snag-ca.pem` | `security delete-certificate -t -c "CN" ~/Library/Keychains/login.keychain-db` | no |
| Windows | `certutil -user -addstore Root snag-ca.pem` | `certutil -user -delstore Root "CN"` | no |
| Firefox (its own store) | Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import | delete the root named CN there | no |

`CN` is the root's common name, `snag local CA` followed by 8 hex digits,
as `snag cert status` shows it under `subject`; `snag cert rm` and
`snag cert init --force` print these commands with the name filled in,
and when the name can no longer be read they say so instead.

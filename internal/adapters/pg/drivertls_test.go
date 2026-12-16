//go:build drivers

package pg

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/proxy"
	"github.com/zuhef/snag/internal/rules"
)

// startupCounter is driverInjector that also records the connection IDs
// whose StartupMessage reached the relay and counts the faults it returned.
type startupCounter struct {
	*driverInjector
	mu     sync.Mutex
	ids    []uint64
	faults atomic.Int64
}

func (s *startupCounter) Startup(id uint64, _, _ string) *Fault {
	s.mu.Lock()
	s.ids = append(s.ids, id)
	s.mu.Unlock()
	return nil
}

func (s *startupCounter) Statement(id uint64, sql string, inTx bool) *Fault {
	f := s.driverInjector.Statement(id, sql, inTx)
	if f != nil {
		s.faults.Add(1)
	}
	return f
}

// firstByteListener records the first byte each accepted connection sent:
// 0x16 starts a TLS handshake (direct TLS), 0x00 a length-prefixed
// SSLRequest or StartupMessage.
type firstByteListener struct {
	net.Listener
	mu    sync.Mutex
	first []byte
}

func (l *firstByteListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &firstByteConn{TCPConn: c.(*net.TCPConn), l: l}, nil
}

type firstByteConn struct {
	*net.TCPConn
	l    *firstByteListener
	seen bool
}

func (c *firstByteConn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	if n > 0 && !c.seen {
		c.seen = true
		c.l.mu.Lock()
		c.l.first = append(c.l.first, p[0])
		c.l.mu.Unlock()
	}
	return n, err
}

// tlsRelay is a terminating relay for one driver run. Its records are
// complete once stop returned.
type tlsRelay struct {
	addr  string
	subst *substStats
	inj   *startupCounter
	tls   *tlsStates
	ln    *firstByteListener
	logs  bytes.Buffer
	stop  func()
	// handshakes counts the client TLS handshakes the relay started.
	handshakes atomic.Int64
}

// startTLSRelay starts a relay that terminates client TLS with cfg. With
// upTLS it reaches the server over TLS (without checking its throwaway
// certificate); otherwise the server leg is plaintext and sniffed for
// injected substitutes.
func startTLSRelay(t *testing.T, upstream string, cfg *tls.Config, upTLS bool) *tlsRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &tlsRelay{addr: ln.Addr().String(), subst: &substStats{}, inj: &startupCounter{driverInjector: &driverInjector{every: map[uint64]int{}}},
		tls: &tlsStates{}, ln: &firstByteListener{Listener: ln}}
	opts := Options{ClientTLS: ClientTLSTerminate, ClientTLSConfig: cfg, OnClientTLS: r.tls.record,
		OnClientHandshake: func(uint64) { r.handshakes.Add(1) },
		Logger:            slog.New(slog.NewTextHandler(&r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if upTLS {
		opts.UpstreamTLS = &tls.Config{InsecureSkipVerify: true}
	}
	// As the engine sets it up for a proxy that checks client certificates.
	opts.RequireClientTLS = cfg.ClientAuth != tls.NoClientCert
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", upstream)
		if err != nil || upTLS {
			return c, err
		}
		return &sniffConn{Conn: c, st: r.subst}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(dial, r.inj, opts).Serve(ctx, r.ln) }()
	var once sync.Once
	r.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("relay did not stop")
			}
		})
	}
	t.Cleanup(r.stop)
	return r
}

// checkTLS stops r and checks that every session that reached the
// StartupMessage ran inside TLS 1.3 and that direct TLS sessions started
// with a ClientHello and the others with an SSLRequest. The SNI the relay
// saw must be the one d sends for host, and the ALPN postgresql with direct
// TLS and d.alpn after an SSLRequest.
func (r *tlsRelay) checkTLS(t *testing.T, d tlsDriver, host string, direct bool) {
	t.Helper()
	r.stop()
	tlsIDs := map[uint64]tls.ConnectionState{}
	for i, id := range r.tls.ids {
		tlsIDs[id] = r.tls.cs[i]
	}
	if len(r.inj.ids) == 0 {
		t.Fatal("no session reached the relay")
	}
	seen := map[string]int{}
	for _, id := range r.inj.ids {
		cs, ok := tlsIDs[id]
		if !ok {
			t.Fatalf("connection %d sent its StartupMessage in plaintext", id)
		}
		seen["version "+tls.VersionName(cs.Version)+", ALPN "+strconv.Quote(cs.NegotiatedProtocol)+", SNI "+strconv.Quote(cs.ServerName)]++
		if cs.Version != tls.VersionTLS13 {
			t.Errorf("connection %d: %s, want TLS 1.3", id, tls.VersionName(cs.Version))
		}
		alpn, sni := d.alpn, ""
		if direct {
			alpn = "postgresql"
		}
		if host == "localhost" {
			sni = d.sni
		}
		if cs.NegotiatedProtocol != alpn || cs.ServerName != sni {
			t.Errorf("connection %d: ALPN %q and SNI %q, want %q and %q", id, cs.NegotiatedProtocol, cs.ServerName, alpn, sni)
		}
	}
	t.Logf("TLS sessions seen by the relay (%d with a StartupMessage, %d handshakes): %v; first bytes %x", len(r.inj.ids), len(r.tls.ids), seen, r.ln.first)
	if len(r.ln.first) < len(r.inj.ids) {
		t.Fatalf("%d first bytes recorded for %d sessions", len(r.ln.first), len(r.inj.ids))
	}
	for _, b := range r.ln.first {
		if direct != (b == 0x16) {
			t.Fatalf("direct=%v but a connection started with byte %#x (first bytes %x)", direct, b, r.ln.first)
		}
	}
}

// bothPaths checks that the full driver check exercised the simple- and
// extended-protocol injection paths over TLS.
func (r *tlsRelay) bothPaths(t *testing.T) {
	t.Helper()
	s, x, c := r.subst.simple.Load(), r.subst.exec.Load(), r.subst.commit.Load()
	t.Logf("substitutes sent: simple Query %d, extended Execute %d, COMMIT %d", s, x, c)
	if s == 0 || x == 0 {
		t.Fatalf("driver did not exercise both injection paths (simple %d, extended %d)", s, x)
	}
}

// tryRun runs a driver program and returns its combined output and error;
// a timeout fails the test.
func tryRun(t *testing.T, env []string, dir string, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	t.Logf("%s:\n%s", filepath.Base(name), out)
	if ctx.Err() != nil {
		t.Fatalf("%s timed out (a protocol desync shows up as a hang)", name)
	}
	return string(out), err
}

// tlsDriver describes how one driver is run and how it spells each TLS
// setting.
type tlsDriver struct {
	name string
	// run runs the driver program with env.
	run func(t *testing.T, env []string) (string, error)
	// require, verifyFull and direct return the driver's parameters for
	// sslmode require, verify-full with root, and direct TLS with
	// verify-full; noDirect says why the installed version cannot ask for
	// direct TLS.
	require    url.Values
	verifyFull func(root string) url.Values
	direct     func(root string) url.Values
	noDirect   string
	// otherRoot is the driver's error when the certificate does not chain
	// to sslrootcert.
	otherRoot string
	// binding lists the driver's channel binding settings, each with the
	// parameters that select it; noBinding are the parameters that turn
	// channel binding off.
	binding   []bindingSetting
	noBinding []string
	// sni is the SNI the driver sends for host localhost (none for an IP
	// address), alpn the ALPN protocol it offers after an SSLRequest.
	sni, alpn string
	// logins are further spellings of the TLS settings, each checked with
	// one login.
	logins []loginRow
	// certRequired and certUntrusted are the driver's errors when a proxy
	// that requires a client certificate gets none or one from another CA.
	// keyMode is the driver's error for a key file that others can read,
	// "" when it logs in. pk8 says the driver reads the key as PKCS-8 DER
	// rather than PEM. skipsOtherCA says the driver sends no certificate
	// whose issuer is not among the CAs the proxy asks for.
	certRequired, certUntrusted, keyMode string
	pk8, skipsOtherCA                    bool
}

// loginRow is one login to host with params; fail is the error text the
// driver must report, "" when the login must succeed inside TLS.
type loginRow struct {
	name, host string
	params     func(root string) url.Values
	fail       string
}

type bindingSetting struct {
	name   string
	params url.Values
	// failPlain and failTLS are the error texts the driver reports when
	// snag reaches the server in plaintext or over TLS; "" means it logs in.
	failPlain, failTLS string
}

// with returns a copy of v with the pairs kv added.
func with(v url.Values, kv ...string) url.Values {
	c := url.Values{}
	for k, vs := range v {
		c[k] = slices.Clone(vs)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		c.Set(kv[i], kv[i+1])
	}
	return c
}

// The texts the clients report for the channel binding outcomes. The
// server's error reaches each client unchanged.
const (
	cbCheckFailed  = "SCRAM channel binding check failed"
	libpqCBNoPlus  = "channel binding is required, but server did not offer an authentication method that supports channel binding"
	pgjdbcCBNoPlus = "Channel Binding is required, but server did not offer an authentication method that supports channel binding"
)

// TestDriversTLS runs psycopg 3, node-postgres and pgJDBC through a relay
// that terminates client TLS with a certificate from a local CA, as a pg
// proxy with client_tls: terminate does: with sslmode require, with
// verify-full against the CA's root (and refused against another root),
// and with direct TLS where the installed driver offers it. The full
// driver checks (statements, injected faults, transactions, prepared
// statements) run inside TLS, with require and verify-full also while the
// relay reaches the server over TLS, and the relay must see every session's
// StartupMessage inside TLS with the SNI and ALPN the driver sends. The
// channel binding rows log in with each binding setting while the relay
// reaches the server in plaintext and over TLS. The client-cert rows
// (clientCertRows) log in through relays that check client certificates.
// The rows with TLS to the server need a test server with TLS
// (SNAG_PG_TLS=1 scripts/pg-test-server.sh start) and skip without one.
func TestDriversTLS(t *testing.T) {
	pc, err := pgconn.ParseConfig(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	upstream := net.JoinHostPort(pc.Host, strconv.Itoa(int(pc.Port)))
	root, err := filepath.Abs("../../../test/integration/drivers")
	if err != nil {
		t.Fatal(err)
	}
	python, jdbc, err := driverTools()
	if err != nil {
		t.Fatal(err)
	}

	// The CA as snag cert init creates it, and a second one whose root the
	// proxy's certificate does not chain to.
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, _, err := localca.Create(caDir, localca.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	otherDir := filepath.Join(tmp, "other")
	if _, _, err := localca.Create(otherDir, localca.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	rootPEM, otherRoot := filepath.Join(caDir, "root.pem"), filepath.Join(otherDir, "root.pem")
	spec := rules.ProxySpec{Name: "pg-tls", Protocol: rules.ProtocolPG, Listen: "127.0.0.1:0", Upstream: upstream,
		PG:  &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate},
		TLS: &rules.TLSSpec{CertNames: []string{"localhost", "127.0.0.1"}}}
	cfg, _, err := proxy.ClientTLSConfig(spec, localca.NewDirSource(caDir, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	upTLS := serverAcceptsTLS(t, upstream)
	t.Logf("test server accepts TLS: %v", upTLS)

	// env points a driver at r. HOME is an empty directory and no PG*
	// variable is passed on, so no ~/.postgresql/root.crt or default client
	// certificate changes what a driver sends or checks.
	home := t.TempDir()
	env := func(r *tlsRelay, host string, params url.Values, check string) []string {
		_, port, _ := net.SplitHostPort(r.addr)
		base := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "PG") })
		return append(base, "HOME="+home,
			"SNAG_PG_HOST="+host, "SNAG_PG_PORT="+port, "SNAG_PG_USER="+pc.User, "SNAG_PG_PASSWORD="+pc.Password,
			"SNAG_PG_DB="+pc.Database, "SNAG_PG_PARAMS="+params.Encode(), "SNAG_PG_CHECK="+check)
	}

	// A driver whose tools are missing or broken is reported and left
	// out; the others still run.
	var drivers []tlsDriver
	if _, err := os.Stat(python); err != nil {
		t.Errorf("psycopg: missing %s: %v", python, err)
	} else if ver, err := exec.Command(python, "-I", "-c", "import psycopg; print(psycopg.__version__, psycopg.pq.version())").Output(); err != nil {
		t.Errorf("psycopg: version probe with %s: %v\n%s", python, err, stderrOf(err))
	} else {
		f := strings.Fields(string(ver))
		libpq, _ := strconv.Atoi(f[len(f)-1])
		t.Logf("psycopg %s, libpq %d", f[0], libpq)
		d := tlsDriver{name: "psycopg",
			run: func(t *testing.T, env []string) (string, error) {
				return tryRun(t, env, root, python, "-I", filepath.Join(root, "python", "check.py"))
			},
			require:    url.Values{"sslmode": {"require"}},
			otherRoot:  "SSL error: certificate verify failed",
			verifyFull: func(r string) url.Values { return url.Values{"sslmode": {"verify-full"}, "sslrootcert": {r}} },
			direct: func(r string) url.Values {
				return url.Values{"sslmode": {"verify-full"}, "sslrootcert": {r}, "sslnegotiation": {"direct"}}
			},
			binding: []bindingSetting{
				{name: "default", params: url.Values{"sslmode": {"require"}}, failTLS: cbCheckFailed},
				{name: "disable", params: url.Values{"sslmode": {"require"}, "channel_binding": {"disable"}}},
				{name: "prefer", params: url.Values{"sslmode": {"require"}, "channel_binding": {"prefer"}}, failTLS: cbCheckFailed},
				{name: "require", params: url.Values{"sslmode": {"require"}, "channel_binding": {"require"}}, failPlain: libpqCBNoPlus, failTLS: cbCheckFailed},
			},
			noBinding:     []string{"channel_binding", "disable"},
			sni:           "localhost",
			certRequired:  "tlsv13 alert certificate required",
			certUntrusted: "alert unknown ca",
			keyMode:       "has group or world access"}
		if libpq < 170000 {
			d.noDirect = "libpq " + strconv.Itoa(libpq) + " has no sslnegotiation (added in libpq 17)"
		} else {
			d.alpn = "postgresql" // libpq 17 and later offer it after an SSLRequest too
		}
		drivers = append(drivers, d)
	}
	nodeDir := filepath.Join(root, "node")
	if node, err := exec.LookPath("node"); err != nil {
		t.Errorf("node-postgres: node not found: %v", err)
	} else if params, err := os.ReadFile(filepath.Join(nodeDir, "node_modules", "pg", "lib", "connection-parameters.js")); err != nil {
		t.Errorf("node-postgres is not installed (npm ci in %s): %v", nodeDir, err)
	} else {
		dir := nodeDir
		pkg, _ := os.ReadFile(filepath.Join(dir, "node_modules", "pg", "package.json"))
		t.Logf("node-postgres package.json: %s", firstLine(pkg, `"version"`))
		// pg-connection-string reads sslmode=require as verify-full unless
		// uselibpqcompat=true asks for libpq's meaning.
		lib := url.Values{"uselibpqcompat": {"true"}}
		d := tlsDriver{name: "node-postgres",
			run: func(t *testing.T, env []string) (string, error) {
				return tryRun(t, env, dir, node, "check.mjs")
			},
			require:    with(lib, "sslmode", "require"),
			otherRoot:  "unable to get local issuer certificate",
			verifyFull: func(r string) url.Values { return with(lib, "sslmode", "verify-full", "sslrootcert", r) },
			direct: func(r string) url.Values {
				return with(lib, "sslmode", "verify-full", "sslrootcert", r, "sslnegotiation", "direct")
			},
			// The spellings without uselibpqcompat, as connection strings
			// usually carry them.
			logins: []loginRow{
				{name: "verify-full-without-uselibpqcompat", host: "localhost",
					params: func(r string) url.Values { return url.Values{"sslmode": {"verify-full"}, "sslrootcert": {r}} }},
				{name: "verify-full-without-uselibpqcompat-other-root", host: "localhost",
					params: func(string) url.Values { return url.Values{"sslmode": {"verify-full"}, "sslrootcert": {otherRoot}} },
					fail:   "unable to get local issuer certificate"},
				{name: "require-without-uselibpqcompat", host: "127.0.0.1",
					params: func(string) url.Values { return url.Values{"sslmode": {"require"}} }, fail: "unable to get local issuer certificate"},
			},
			// node-postgres has no channel_binding=require: enableChannelBinding
			// (default false) makes it pick SCRAM-SHA-256-PLUS when the server
			// offers it.
			binding: []bindingSetting{
				{name: "default", params: with(lib, "sslmode", "require")},
				{name: "enableChannelBinding=true", params: with(lib, "sslmode", "require", "enableChannelBinding", "true"), failTLS: cbCheckFailed},
			},
			sni:           "localhost",
			certRequired:  "alert certificate required",
			certUntrusted: "alert unknown ca"}
		if !bytes.Contains(params, []byte("sslnegotiation")) {
			d.noDirect = "the installed node-postgres has no sslnegotiation setting"
		}
		drivers = append(drivers, d)
	}
	javac, errc := exec.LookPath("javac")
	java, errj := exec.LookPath("java")
	_, errJar := os.Stat(jdbc)
	props, errProps := jarEntry(jdbc, "org/postgresql/PGProperty.class")
	manifest, errManifest := jarEntry(jdbc, "META-INF/MANIFEST.MF")
	classes := t.TempDir()
	if err := errors.Join(errc, errj, errJar); err != nil {
		t.Errorf("pgjdbc: %v", err)
	} else if err := errors.Join(errProps, errManifest); err != nil {
		t.Errorf("pgjdbc: %v", err)
	} else if out, err := exec.Command(javac, "-d", classes, "-cp", jdbc, filepath.Join(root, "java", "Check.java")).CombinedOutput(); err != nil {
		t.Errorf("pgjdbc: javac: %v\n%s", err, out)
	} else {
		t.Logf("pgJDBC: %s", firstLine(manifest, "Bundle-Version"))
		ssl := url.Values{"ssl": {"true"}}
		d := tlsDriver{name: "pgjdbc",
			run: func(t *testing.T, env []string) (string, error) {
				return tryRun(t, env, root, java, "-Duser.home="+home, "-cp", classes+string(os.PathListSeparator)+jdbc, "Check")
			},
			require:    with(ssl, "sslmode", "require"),
			otherRoot:  "PKIX path building failed",
			verifyFull: func(r string) url.Values { return with(ssl, "sslmode", "verify-full", "sslrootcert", r) },
			direct: func(r string) url.Values {
				return with(ssl, "sslmode", "verify-full", "sslrootcert", r, "sslNegotiation", "direct")
			},
			binding: []bindingSetting{
				{name: "default", params: with(ssl, "sslmode", "require"), failTLS: cbCheckFailed},
				{name: "disable", params: with(ssl, "sslmode", "require", "channelBinding", "disable")},
				{name: "prefer", params: with(ssl, "sslmode", "require", "channelBinding", "prefer"), failTLS: cbCheckFailed},
				{name: "require", params: with(ssl, "sslmode", "require", "channelBinding", "require"), failPlain: pgjdbcCBNoPlus, failTLS: cbCheckFailed},
			},
			// Java reports the closed connection when it writes the
			// StartupMessage, before it reads the alert.
			certRequired: "The connection attempt failed.",
			keyMode:      "has group or world access",
			// A PEM key is read as RSA unless pemKeyAlgorithm says otherwise.
			pk8:          true,
			skipsOtherCA: true}
		if !bytes.Contains(props, []byte("sslNegotiation")) {
			d.noDirect = "the installed pgJDBC has no sslNegotiation property"
		}
		if !bytes.Contains(props, []byte("channelBinding")) {
			d.binding = nil
		} else {
			d.noBinding = []string{"channelBinding", "disable"}
		}
		drivers = append(drivers, d)
	}

	for _, d := range drivers {
		t.Run(d.name, func(t *testing.T) {
			full := []struct {
				name, host string
				params     url.Values
			}{{"require", "127.0.0.1", d.require}, {"verify-full", "localhost", d.verifyFull(rootPEM)}}
			// The faults each full check got with the sniffed plaintext
			// server leg.
			faults := map[string]int64{}
			for _, m := range full {
				t.Run(m.name, func(t *testing.T) {
					r := startTLSRelay(t, upstream, cfg, false)
					if _, err := d.run(t, env(r, m.host, m.params, "")); err != nil {
						t.Fatal(err)
					}
					r.checkTLS(t, d, m.host, false)
					r.bothPaths(t)
					faults[m.name] = r.inj.faults.Load()
				})
			}
			// Both legs on TLS, with channel binding off (it cannot pass
			// through a terminating proxy).
			for _, m := range full {
				t.Run("server-tls/"+m.name, func(t *testing.T) {
					if !upTLS {
						t.Skip("the test server does not accept TLS; start it with SNAG_PG_TLS=1")
					}
					r := startTLSRelay(t, upstream, cfg, true)
					if _, err := d.run(t, env(r, m.host, with(m.params, d.noBinding...), "")); err != nil {
						t.Fatal(err)
					}
					r.checkTLS(t, d, m.host, false)
					// Known limit: the encrypted server leg cannot be sniffed, so
					// the injection paths are shown by the script passing after as
					// many faults as on the sniffed plaintext row.
					n := r.inj.faults.Load()
					t.Logf("faults injected: %d (plaintext server leg: %d)", n, faults[m.name])
					if n == 0 || (faults[m.name] != 0 && n != faults[m.name]) {
						t.Fatalf("%d faults injected, want %d as with a plaintext server leg", n, faults[m.name])
					}
				})
			}
			t.Run("verify-full-other-root", func(t *testing.T) {
				r := startTLSRelay(t, upstream, cfg, false)
				out, err := d.run(t, env(r, "localhost", d.verifyFull(otherRoot), "login"))
				if err == nil || !strings.Contains(out, d.otherRoot) {
					t.Fatalf("want a failed login reporting %q, got %v", d.otherRoot, err)
				}
				r.stop()
				if len(r.inj.ids) != 0 {
					t.Fatalf("%d sessions reached the StartupMessage", len(r.inj.ids))
				}
			})
			t.Run("direct", func(t *testing.T) {
				if d.noDirect != "" {
					t.Skip(d.noDirect)
				}
				r := startTLSRelay(t, upstream, cfg, false)
				if _, err := d.run(t, env(r, "localhost", d.direct(rootPEM), "")); err != nil {
					t.Fatal(err)
				}
				r.checkTLS(t, d, "localhost", true)
				r.bothPaths(t)
			})
			for _, l := range d.logins {
				t.Run(l.name, func(t *testing.T) {
					r := startTLSRelay(t, upstream, cfg, false)
					out, err := d.run(t, env(r, l.host, l.params(rootPEM), "login"))
					switch {
					case l.fail == "" && err != nil:
						t.Fatalf("login failed: %v", err)
					case l.fail == "":
						r.checkTLS(t, d, l.host, false)
					case err == nil || !strings.Contains(out, l.fail):
						t.Fatalf("want a failed login reporting %q, got %v", l.fail, err)
					}
				})
			}
			t.Run("client-cert", func(t *testing.T) { clientCertRows(t, d, upstream, caDir, rootPEM, env) })
			if d.binding == nil {
				t.Run("channel-binding", func(t *testing.T) { t.Skip("the installed driver has no channel binding setting") })
			}
			for _, leg := range []bool{false, true} {
				for _, b := range d.binding {
					name := "channel-binding/server-plaintext/" + b.name
					if leg {
						name = "channel-binding/server-tls/" + b.name
					}
					t.Run(name, func(t *testing.T) {
						if leg && !upTLS {
							t.Skip("the test server does not accept TLS; start it with SNAG_PG_TLS=1")
						}
						want := b.failPlain
						if leg {
							want = b.failTLS
						}
						r := startTLSRelay(t, upstream, cfg, leg)
						out, err := d.run(t, env(r, "127.0.0.1", b.params, "login"))
						r.stop()
						switch {
						case want == "" && err != nil:
							t.Fatalf("login failed: %v", err)
						case want != "" && err == nil:
							t.Fatalf("logged in, want %q", want)
						case want != "" && !strings.Contains(out, want):
							t.Fatalf("output lacks %q", want)
						}
						if err == nil {
							r.checkTLS(t, d, "127.0.0.1", false)
						} else if len(r.tls.ids) == 0 {
							t.Fatal("the login failed before any TLS handshake")
						}
						hint := strings.Contains(r.logs.String(), errChannelBinding.Error())
						if hint != (want == cbCheckFailed) {
							t.Fatalf("relay explained a channel binding failure: %v, want %v; relay log:\n%s", hint, want == cbCheckFailed, r.logs.String())
						}
					})
				}
			}
		})
	}
}

// serverAcceptsTLS reports whether the server at addr answers an
// SSLRequest with 'S'.
func serverAcceptsTLS(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return askTLS(t, c, codeSSLRequest) == 'S'
}

// jarEntry returns the contents of one file in a jar.
func jarEntry(jar, name string) ([]byte, error) {
	z, err := zip.OpenReader(jar)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	f, err := z.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", jar, err)
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// stderrOf returns what a failed command wrote to stderr.
func stderrOf(err error) []byte {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.Stderr
	}
	return nil
}

// firstLine returns the first line of b that contains key.
func firstLine(b []byte, key string) string {
	for l := range strings.Lines(string(b)) {
		if strings.Contains(l, key) {
			return strings.TrimSpace(l)
		}
	}
	return key + " not found"
}

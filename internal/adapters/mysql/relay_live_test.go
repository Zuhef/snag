package mysql

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// These tests log in through the relay against the servers named by
// SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN, with the mysql client,
// PHP (mysqli and PDO with server-side prepares) and the scripted client.
// Each skips without its variable.

func liveTools(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("mysql"); err != nil {
		t.Fatal("the mysql client is not installed")
	}
	if out, err := liveRun(t, "", "php", "-r", `echo extension_loaded("mysqli") && extension_loaded("pdo_mysql") ? "yes" : "no";`); err != nil || out != "yes" {
		t.Fatalf("php with mysqli and pdo_mysql is not installed: %v %s", err, out)
	}
}

// liveCnf writes a 0600 option file for the mysql client: the password
// never appears on a command line.
func liveCnf(t *testing.T, addr, user, pass string, extra ...string) string {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	body := "[client]\nuser=" + user + "\npassword=\"" + pass + "\"\nhost=" + host + "\nport=" + port + "\nprotocol=TCP\n" + strings.Join(extra, "\n") + "\n"
	f := filepath.Join(t.TempDir(), "client.cnf")
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// liveResults checks that the relay's next n connections ended normally.
func liveResults(t *testing.T, res <-chan error, n int, what string) {
	t.Helper()
	for range n {
		if err := result(t, res); err != nil {
			t.Errorf("%s: HandleConn: %v", what, err)
		}
	}
}

func TestLiveRelayClients(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	probe := filepath.Join(t.TempDir(), "probe.php")
	if err := os.WriteFile(probe, []byte(phpProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			addr, res := startRelay(t, dialAddr(s.addr), nil, Options{})
			out, err := liveRun(t, "", "mysql", "--defaults-file="+liveCnf(t, addr, s.user, s.pass), "-N", "-B", "-e", "SELECT 1")
			if err != nil || out != "1" {
				t.Fatalf("mysql client: %v %s", err, out)
			}
			liveResults(t, res, 1, "mysql client")

			pw := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(addr)
			out, err = liveRun(t, "", "php", probe, "127.0.0.1", port, s.user, pw)
			if want := "mysqli plain 1\nmysqli prepared 42\npdo plain 1\npdo prepared 42"; err != nil || out != want {
				t.Fatalf("php: %v\n%s", err, out)
			}
			liveResults(t, res, 2, "php")

			for _, caps := range []uint32{mysqltest.DefaultCaps, mysqltest.DefaultCaps &^ mysqltest.CapDeprecateEOF} {
				c, err := mysqltest.Dial(addr, mysqltest.Config{User: s.user, Password: s.pass, DB: s.db, Caps: caps})
				if err != nil {
					t.Fatal(err)
				}
				if c.Caps&(mysqltest.CapQueryAttributes|mysqltest.CapSSL) != 0 {
					t.Fatalf("negotiated %#x through the relay", c.Caps)
				}
				if r := liveQuery(t, c, "SELECT 1"); len(r.Rows) != 1 {
					t.Fatalf("SELECT 1: %d rows", len(r.Rows))
				}
				c.Close()
				liveResults(t, res, 1, "scripted client")
			}
		})
	}
}

const phpCompress = `<?php
[$_, $host, $port, $user, $pf] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_OFF);
$m = mysqli_init();
if (@$m->real_connect($host, $user, $pass, "", (int)$port, null, MYSQLI_CLIENT_COMPRESS)) {
	echo "mysqli ", $m->query("SELECT 1")->fetch_row()[0], "\n";
} else {
	echo "mysqli error ", $m->connect_errno, " ", $m->connect_error, "\n";
}
try {
	$p = new PDO("mysql:host=$host;port=$port", $user, $pass, [PDO::MYSQL_ATTR_COMPRESS => true]);
	echo "pdo ", $p->query("SELECT 1")->fetchColumn(), "\n";
} catch (PDOException $e) {
	echo "pdo error ", $e->getMessage(), "\n";
}
`

// TestLiveRelayCompressRefused: mysqlnd asks for compression even when
// the greeting does not offer it, and then compresses on its own flag, so
// clearing the flag would break the connection at its first query. The
// relay refuses such a client with error 1043 naming CLIENT_COMPRESS.
func TestLiveRelayCompressRefused(t *testing.T) {
	servers := liveServers(t)
	liveTools(t)
	probe := filepath.Join(t.TempDir(), "compress.php")
	if err := os.WriteFile(probe, []byte(phpCompress), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		t.Run(s.name, func(t *testing.T) {
			pw := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(addr string) string {
				_, port, _ := net.SplitHostPort(addr)
				out, err := liveRun(t, "", "php", probe, "127.0.0.1", port, s.user, pw)
				if err != nil {
					t.Fatalf("php: %v\n%s", err, out)
				}
				return out
			}
			if out := run(s.addr); out != "mysqli 1\npdo 1" {
				t.Fatalf("direct:\n%s", out)
			}
			addr, res := startRelay(t, dialAddr(s.addr), nil, Options{})
			out := run(addr)
			const why = "snag: protocol violation: client asserted capability CLIENT_COMPRESS"
			if !strings.Contains(out, "mysqli error 1043 "+why) || !strings.Contains(out, "pdo error SQLSTATE[HY000] [1043] "+why) {
				t.Fatalf("through the relay:\n%s", out)
			}
			for range 2 {
				if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "CLIENT_COMPRESS") {
					t.Fatalf("HandleConn: %v", err)
				}
			}
		})
	}
}

// TestLiveRelayCachingSha2 logs a caching_sha2_password account in through
// the relay in plaintext: with a cold cache only a client that retrieves
// the server's RSA key gets in, after which the cache is warm and fast
// authentication works.
func TestLiveRelayCachingSha2(t *testing.T) {
	var s *liveSrv
	for _, l := range liveServers(t) {
		if l.name == "mysqld" {
			s = l
		}
	}
	if s == nil {
		t.Skip("SNAG_TEST_MYSQL_DSN not set")
	}
	liveTools(t)
	admin := s.dial(t, mysqltest.Config{DB: "-"})
	user, pass := "snag_c2_"+strings.ToLower(rand.Text()[:8]), rand.Text()
	liveQuery(t, admin, "CREATE USER '"+user+"'@'%' IDENTIFIED WITH caching_sha2_password BY '"+pass+"'")
	t.Cleanup(func() { admin.Query("DROP USER '" + user + "'@'%'") })

	addr, res := startRelay(t, dialAddr(s.addr), nil, Options{})
	out, err := liveRun(t, "", "mysql", "--defaults-file="+liveCnf(t, addr, user, pass), "-N", "-B", "-e", "SELECT 1")
	if err == nil || !strings.Contains(out, "2061") {
		t.Fatalf("cold cache without the server key: %v %s, want ERROR 2061", err, out)
	}
	liveResults(t, res, 1, "cold, no key")
	out, err = liveRun(t, "", "mysql", "--defaults-file="+liveCnf(t, addr, user, pass, "get-server-public-key"), "-N", "-B", "-e", "SELECT 1")
	if err != nil || out != "1" {
		t.Fatalf("cold cache with the server key: %v %s", err, out)
	}
	liveResults(t, res, 1, "cold, key")
	c, err := mysqltest.Dial(addr, mysqltest.Config{User: user, Password: pass})
	if err != nil || !c.FastAuth {
		t.Fatalf("warm cache: %v (fast auth %v)", err, c != nil && c.FastAuth)
	}
	liveQuery(t, c, "SELECT 1")
	c.Close()
	liveResults(t, res, 1, "warm")
	out, err = liveRun(t, "", "mysql", "--defaults-file="+liveCnf(t, addr, user, pass), "-N", "-B", "-e", "SELECT 1")
	if err != nil || out != "1" {
		t.Fatalf("warm cache, mysql client: %v %s", err, out)
	}
	liveResults(t, res, 1, "warm, mysql client")
}

// liveTLSFiles writes a throwaway CA (ca.crt) and a certificate for
// 127.0.0.1 signed by it (server.crt, server.key) to dir and returns a
// pool holding the CA.
func liveTLSFiles(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name, typ string, der []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	caKey, srvKey := key(), key()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "snag test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	write("ca.crt", "CERTIFICATE", caDER)
	write("server.crt", "CERTIFICATE", srvDER)
	write("server.key", "PRIVATE KEY", srvKeyDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool
}

// TestLiveRelayUpstreamTLS runs a private mysqld with a certificate for
// 127.0.0.1 and logs in through a relay with an upstream TLS leg: a cold
// caching_sha2_password cache fails with ErrFullAuthTLS, a warm one and
// mysql_native_password work, and the server sees TLS.
func TestLiveRelayUpstreamTLS(t *testing.T) {
	if os.Getenv("SNAG_TEST_MYSQL_DSN") == "" {
		t.Skip("SNAG_TEST_MYSQL_DSN not set; the private TLS mysqld runs only where the shared one does")
	}
	liveTools(t)
	// A short path: the server's unix socket lives in it.
	dir, err := os.MkdirTemp("", "snagmy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	pool := liveTLSFiles(t, dir)
	script, err := filepath.Abs("../../../scripts/mysql-test-server.sh")
	if err != nil {
		t.Fatal(err)
	}
	server := func(cmd string) string {
		c := exec.Command("bash", script, cmd)
		c.Env = append(os.Environ(), "SNAG_MYSQL_DIR="+filepath.Join(dir, "srv"), "SNAG_MYSQL_PORT=")
		out, err := c.Output()
		if err != nil {
			t.Fatalf("mysql-test-server.sh %s: %v", cmd, err)
		}
		return strings.TrimSpace(string(out))
	}
	u, err := url.Parse(server("start"))
	t.Cleanup(func() { server("stop") })
	if err != nil {
		t.Fatal(err)
	}
	addr, pass := u.Host, func() string { p, _ := u.User.Password(); return p }()

	admin, err := mysqltest.Dial(addr, mysqltest.Config{User: "snag_native", Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SET GLOBAL ssl_ca = '" + filepath.Join(dir, "ca.crt") + "'",
		"SET GLOBAL ssl_cert = '" + filepath.Join(dir, "server.crt") + "'",
		"SET GLOBAL ssl_key = '" + filepath.Join(dir, "server.key") + "'",
		"ALTER INSTANCE RELOAD TLS",
		"CREATE USER 'snag_cold'@'%' IDENTIFIED WITH caching_sha2_password BY '" + pass + "'",
		"CREATE DATABASE snag_tls",
	} {
		liveQuery(t, admin, q)
	}
	admin.Close()

	relay, res := startRelay(t, dialAddr(addr), nil, Options{UpstreamTLS: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}})
	viaRelay := liveCnf(t, relay, "snag_cold", pass, "get-server-public-key")
	// A new account's cache is cold: full authentication over the TLS leg
	// wants a cleartext password the client keeps to itself.
	out, err := liveRun(t, "", "mysql", "--defaults-file="+viaRelay, "-N", "-B", "-e", "SELECT 1")
	if err == nil || !strings.Contains(out, "1045") {
		t.Fatalf("cold cache: %v %s, want ERROR 1045", err, out)
	}
	if err := result(t, res); err != ErrFullAuthTLS {
		t.Fatalf("cold cache: HandleConn %v, want ErrFullAuthTLS", err)
	}
	// One direct login over verified TLS warms the cache.
	direct := liveCnf(t, addr, "snag_cold", pass, "ssl-mode=VERIFY_IDENTITY", "ssl-ca="+filepath.Join(dir, "ca.crt"))
	if out, err := liveRun(t, "", "mysql", "--defaults-file="+direct, "-N", "-B", "-e", "SELECT 1"); err != nil || out != "1" {
		t.Fatalf("direct TLS login: %v %s", err, out)
	}
	out, err = liveRun(t, "", "mysql", "--defaults-file="+viaRelay, "-N", "-B", "-e", "SHOW SESSION STATUS LIKE 'Ssl_version'")
	if err != nil || !strings.HasPrefix(out, "Ssl_version\tTLSv1.") {
		t.Fatalf("warm cache, mysql client: %v %s", err, out)
	}
	liveResults(t, res, 1, "warm, mysql client")
	for _, user := range []string{"snag_cold", "root", "snag_native"} {
		c, err := mysqltest.Dial(relay, mysqltest.Config{User: user, Password: pass})
		if err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		r := liveQuery(t, c, "SHOW SESSION STATUS LIKE 'Ssl_cipher'")
		if len(r.Rows) != 1 || strings.HasSuffix(string(r.Rows[0]), "\x00") {
			t.Fatalf("%s: no TLS cipher on the upstream leg: %q", user, r.Rows)
		}
		c.Close()
		liveResults(t, res, 1, user)
	}
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte(pass), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(t.TempDir(), "probe.php")
	if err := os.WriteFile(probe, []byte(phpProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(relay)
	out, err = liveRun(t, "", "php", probe, "127.0.0.1", port, "snag_native", pw)
	if want := "mysqli plain 1\nmysqli prepared 42\npdo plain 1\npdo prepared 42"; err != nil || out != want {
		t.Fatalf("php: %v\n%s", err, out)
	}
	liveResults(t, res, 2, "php")

	// The command phase over the TLS leg is as transparent as without.
	srv := &liveSrv{name: "mysqld", addr: addr, user: "snag_native", pass: pass, db: "snag_tls"}
	oracleSetup(t, srv)
	ends := trackerEnds(t)
	for _, de := range []bool{true, false} {
		oracleRuns(t, liveMode{srv, de}, Options{UpstreamTLS: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}, ends)
	}
}

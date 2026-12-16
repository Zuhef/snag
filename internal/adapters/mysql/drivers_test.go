//go:build drivers

package mysql

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// jdbcDriver is a JDBC driver jar pinned by SHA-256. The jar is read from
// the path in env, or else from file in snag's directory under the user
// cache directory; it is downloaded from url, never kept in the
// repository. JDBC URLs with scheme pick it, and it names itself as
// reports, which holds its version.
type jdbcDriver struct {
	name, env, file, url, sha256, scheme, reports string
}

// The pinned driver versions.
const cjVersion, mariadbJVersion = "26.10.0", "4.0.0"

var (
	connectorJ = jdbcDriver{
		name: "mysql-connector-j", env: "SNAG_MYSQL_JDBC_JAR", file: "mysql-connector-j.jar",
		url:     "https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/" + cjVersion + "/mysql-connector-j-" + cjVersion + ".jar",
		sha256:  "cef70caf532833c9ab8f41f74773ce22c08bf503fad215c9c2ee1e9db87e759e",
		scheme:  "mysql",
		reports: "MySQL Connector/J mysql-connector-j-" + cjVersion,
	}
	mariadbJ = jdbcDriver{
		name: "mariadb-java-client", env: "SNAG_MARIADB_JDBC_JAR", file: "mariadb-java-client.jar",
		url:     "https://repo1.maven.org/maven2/org/mariadb/jdbc/mariadb-java-client/" + mariadbJVersion + "/mariadb-java-client-" + mariadbJVersion + ".jar",
		sha256:  "bb1211dac59ef4c54b7a8ad4755a913d36d2e81b34ca1d4cb9ffa9d5633df01f",
		scheme:  "mariadb",
		reports: "MariaDB Connector/J " + mariadbJVersion,
	}
)

// jar returns the driver's jar path; a missing jar or another digest fails
// the test.
func (d jdbcDriver) jar(t *testing.T) string {
	t.Helper()
	p := os.Getenv(d.env)
	if p == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			t.Fatal(err)
		}
		p = filepath.Join(cache, "snag", "jdbc", d.file)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v: download %s to that path, or set %s", err, d.url, d.env)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != d.sha256 {
		t.Fatalf("%s has SHA-256 %x, want %s (%s)", p, sum, d.sha256, d.url)
	}
	return p
}

// seqInjector answers each statement with fault(st) and keeps every
// statement with its outcome, in the order asked.
type seqInjector struct {
	fault func(StatementInfo) *Fault
	mu    sync.Mutex
	recs  []stmtRec
}

type stmtRec struct {
	st   StatementInfo
	out  Outcome
	done bool
}

func (s *seqInjector) Startup(uint64) *Fault { return nil }

func (s *seqInjector) Statement(_ uint64, st StatementInfo) (*Fault, Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, stmtRec{st: st})
	return s.fault(st), len(s.recs) - 1
}

func (s *seqInjector) DelayActive(Token) time.Duration { return 0 }

func (s *seqInjector) Done(tok Token, out Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[tok.(int)].out, s.recs[tok.(int)].done = out, true
}

// with returns the records whose SQL contains sub.
func (s *seqInjector) with(sub string) []stmtRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []stmtRec
	for _, r := range s.recs {
		if strings.Contains(r.st.SQL, sub) {
			out = append(out, r)
		}
	}
	return out
}

// faultOn answers the statements containing marker with f, the first n
// times (every time when n is 0).
func faultOn(marker string, n int, f Fault) *seqInjector {
	seen := 0
	return &seqInjector{fault: func(st StatementInfo) *Fault {
		if !strings.Contains(st.SQL, marker) {
			return nil
		}
		seen++
		if n > 0 && seen > n {
			return nil
		}
		return &f
	}}
}

var cjDeadlock = ErrorSpec{Errno: 1213, SQLState: "40001", Message: "snag: injected deadlock", Rollback: true}

// TestDriversConnectorJ runs test/integration/drivers/mysql-java/ConnectorJ.java
// with MySQL Connector/J against the servers named by SNAG_TEST_MYSQL_DSN
// (required) and SNAG_TEST_MARIADB_DSN, and with MariaDB Connector/J
// against MariaDB, one relay per case. Each case checks the driver's view
// in Java and, here, the rows the server holds, the commands the driver
// sent and what the injector saw: every statement with exactly one
// outcome, in order, server-side prepares reported as executes, and no
// password anywhere.
func TestDriversConnectorJ(t *testing.T) {
	cps := map[string]string{}
	for _, d := range []jdbcDriver{connectorJ, mariadbJ} {
		cps[d.name] = d.jar(t)
	}
	javac, java := lookPath(t, "javac"), lookPath(t, "java")
	if os.Getenv("SNAG_TEST_MYSQL_DSN") == "" {
		t.Fatal("SNAG_TEST_MYSQL_DSN is not set: run scripts/mysql-test-server.sh start")
	}
	src, err := filepath.Abs("../../../test/integration/drivers/mysql-java/ConnectorJ.java")
	if err != nil {
		t.Fatal(err)
	}
	classes := t.TempDir()
	if out, err := javaCmd(javac, "-d", classes, src); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	for name, jar := range cps {
		cps[name] = classes + string(os.PathListSeparator) + jar
	}

	servers := map[string]*liveSrv{}
	for _, s := range liveServers(t) {
		servers[s.name] = s
	}
	for _, name := range []string{"mysqld", "mariadb"} {
		t.Run(name, func(t *testing.T) {
			s := servers[name]
			if s == nil {
				t.Skip("SNAG_TEST_MARIADB_DSN is not set; run scripts/mariadb-test-server.sh start")
			}
			admin := s.dial(t, mysqltest.Config{})
			liveQuery(t, admin, "CREATE TABLE snag_cj (k INT PRIMARY KEY, v VARCHAR(32)) ENGINE=InnoDB")
			// rows is the table as the server holds it.
			rows := func(t *testing.T) string {
				r := liveQuery(t, admin, "SELECT COALESCE(GROUP_CONCAT(k, '=', v ORDER BY k), '') FROM snag_cj")
				return string(r.Rows[0][1:])
			}
			drivers := []jdbcDriver{connectorJ}
			if name == "mariadb" {
				drivers = append(drivers, mariadbJ)
			}
			for _, d := range drivers {
				t.Run(d.name, func(t *testing.T) { testConnectorJ(t, d, cps[d.name], java, s, admin, rows) })
			}
		})
	}
}

// testConnectorJ runs the ConnectorJ cases with driver d (classpath cp)
// against s through a relay per case.
func testConnectorJ(t *testing.T, d jdbcDriver, cp, java string, s *liveSrv, admin *mysqltest.Client, rows func(*testing.T) string) {
	// run starts a relay with inj, runs the case as user through it and
	// checks that its conns connections ended normally, that every
	// statement got its outcome and that no password leaked. It returns
	// the program's output and what the driver sent.
	run := func(t *testing.T, c, user, pass string, inj *seqInjector, conns int, secrets ...string) (string, *sniff) {
		t.Helper()
		liveQuery(t, admin, "DELETE FROM snag_cj")
		addr, res := startRelay(t, dialAddr(s.addr), inj, Options{})
		addr, sniff := startSniff(t, addr)
		out, err := javaCmd(java, "-cp", cp, "ConnectorJ", jdbcProps(t, d.scheme, addr, user, pass, s.db), c)
		// An empty password is in every string; there is nothing to leak.
		secrets = slices.DeleteFunc(append(secrets, s.pass), func(p string) bool { return p == "" })
		for _, p := range secrets {
			if strings.Contains(out, p) {
				out = strings.ReplaceAll(out, p, "<password>")
				t.Errorf("a password appears in the driver's output")
			}
		}
		t.Logf("ConnectorJ %s:\n%s", c, out)
		if err != nil {
			t.Fatalf("ConnectorJ %s: %v", c, err)
		}
		liveResults(t, res, conns, c)
		for i, r := range inj.with("") {
			if !r.done {
				t.Errorf("statement %d %q: no outcome", i, r.st.SQL)
			}
			for _, p := range secrets {
				if strings.Contains(r.st.SQL, p) || strings.Contains(r.out.SQLState, p) {
					t.Errorf("statement %d: a password reached the injector", i)
				}
			}
		}
		cmds, ahead := sniff.commands()
		t.Logf("commands sent: %s; at most %d awaiting answers when another was sent", strings.Join(cmds, ", "), ahead)
		return out, sniff
	}
	// only checks that sub names n executes and that every other
	// statement was answered by the server.
	only := func(t *testing.T, inj *seqInjector, sub string, n int) []stmtRec {
		t.Helper()
		recs := inj.with(sub)
		if len(recs) != n {
			t.Fatalf("%d statements with %q, want %d", len(recs), sub, n)
		}
		for _, r := range recs {
			if r.st.Command != commandExecute {
				t.Errorf("%q sent as %s, want a server-side execute", r.st.SQL, r.st.Command)
			}
		}
		for _, r := range inj.with("") {
			if !strings.Contains(r.st.SQL, sub) && (r.out.Kind != OutcomeReplied || r.out.NotApplied) {
				t.Errorf("%q: outcome %+v, want replied", r.st.SQL, r.out)
			}
		}
		return recs
	}
	deadlocked := func(t *testing.T, r stmtRec) {
		t.Helper()
		if o := r.out; o.Kind != OutcomeErrored || o.NotApplied || o.Errno != 1213 || o.SQLState != "40001" {
			t.Errorf("%q: outcome %+v, want the injected 1213/40001", r.st.SQL, o)
		}
	}
	replied := func(t *testing.T, r stmtRec) {
		t.Helper()
		if o := r.out; o.Kind != OutcomeReplied || o.NotApplied {
			t.Errorf("%q: outcome %+v, want replied", r.st.SQL, o)
		}
	}

	t.Run("pass", func(t *testing.T) {
		inj := &seqInjector{fault: func(StatementInfo) *Fault { return nil }}
		out, _ := run(t, "pass", s.user, s.pass, inj, 1)
		if !strings.Contains(out, "driver "+d.reports+" ") && !strings.Contains(out, "driver "+d.reports+"\n") {
			t.Errorf("the driver does not report itself as %s", d.reports)
		}
		if got := rows(t); got != "1=v1,2=v2,3=v3" {
			t.Errorf("server holds %q", got)
		}
		only(t, inj, "INSERT INTO snag_cj", 3)
		only(t, inj, "SELECT v FROM snag_cj WHERE k = ?", 1)
	})
	t.Run("rollback", func(t *testing.T) {
		inj := faultOn("snag_inject", 0, Fault{Error: &cjDeadlock})
		run(t, "rollback", s.user, s.pass, inj, 1)
		// Row 10 was written before the fault and committed after it
		// with row 11 unless the relay rolled it back.
		if got := rows(t); got != "11=b" {
			t.Errorf("server holds %q, want only row 11", got)
		}
		deadlocked(t, only(t, inj, "snag_inject", 1)[0])
	})
	t.Run("retry", func(t *testing.T) {
		inj := faultOn("snag_retry", 2, Fault{Error: &cjDeadlock})
		run(t, "retry", s.user, s.pass, inj, 1)
		if got := rows(t); got != "20=done3" {
			t.Errorf("server holds %q, want 20=done3", got)
		}
		recs := only(t, inj, "snag_retry", 3)
		deadlocked(t, recs[0])
		deadlocked(t, recs[1])
		replied(t, recs[2])
	})
	t.Run("terminate", func(t *testing.T) {
		inj := faultOn("snag_kill", 0, Fault{Terminate: true})
		run(t, "terminate", s.user, s.pass, inj, 2)
		if got := rows(t); got != "31=after" {
			t.Errorf("server holds %q, want only row 31", got)
		}
		if o := inj.with("snag_kill"); len(o) != 1 || o[0].out.Kind != OutcomeTerminated || o[0].st.Command != commandExecute {
			t.Errorf("terminated statement: %+v", o)
		}
	})
	t.Run("batch", func(t *testing.T) {
		n := 0 // under the injector's lock
		inj := &seqInjector{fault: func(st StatementInfo) *Fault {
			if !strings.Contains(st.SQL, "snag_batch") {
				return nil
			}
			if n++; n == 2 || n == 4 {
				return &Fault{Error: &ErrorSpec{Errno: 1062, SQLState: "23000", Message: "snag: injected duplicate"}}
			}
			return nil
		}}
		_, sniff := run(t, "batch", s.user, s.pass, inj, 1)
		// The relay does not offer MariaDB's bulk capability, so the
		// driver neither bulk-executes nor sends prepare and execute
		// together (statement id -1): it pipelines plain executes. The
		// batch is therefore not all-or-nothing as a bulk batch is: the
		// rows not faulted are written although MariaDB Connector/J
		// reports every statement failed.
		cmds, ahead := sniff.commands()
		for _, c := range cmds {
			if strings.HasPrefix(c, "0xfa") || strings.Contains(c, "id=-1") {
				t.Errorf("the driver sent %s, which needs the bulk capability", c)
			}
		}
		if d.name == mariadbJ.name && ahead == 0 {
			t.Errorf("MariaDB Connector/J did not pipeline the batch")
		}
		if got := rows(t); got != "40=snag_batch,42=snag_batch,44=snag_batch,45=snag_batch,46=snag_batch" {
			t.Errorf("server holds %q", got)
		}
		// Six batched executes and one after the batch, each with its
		// own outcome in the order sent.
		for i, r := range only(t, inj, "snag_batch", 7) {
			if o := r.out; i == 1 || i == 3 {
				if o.Kind != OutcomeErrored || o.NotApplied || o.Errno != 1062 || o.SQLState != "23000" {
					t.Errorf("execute %d: outcome %+v, want the injected 1062/23000", i, o)
				}
			} else {
				replied(t, r)
			}
		}
	})
	t.Run("tls", func(t *testing.T) {
		// The relay terminates TLS; the driver checks the certificate
		// against its root, given as PEM and as a PKCS12 trust store.
		srvCfg, _ := testTLS(t)
		dir := t.TempDir()
		ca := filepath.Join(dir, "root.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvCfg.Certificates[0].Certificate[0]}), 0o600); err != nil {
			t.Fatal(err)
		}
		const storePass = "snag-trust" // guards nothing: the store holds a public certificate
		store := filepath.Join(dir, "trust.p12")
		if out, err := javaCmd(lookPath(t, "keytool"), "-importcert", "-noprompt", "-alias", "snag", "-file", ca,
			"-keystore", store, "-storetype", "PKCS12", "-storepass", storePass); err != nil {
			t.Fatalf("keytool: %v\n%s", err, out)
		}
		user, pass := s.user, s.pass
		if d.name == connectorJ.name && s.name == "mysqld" {
			// A cold cache: full authentication, the password inside TLS
			// on both legs, with no key retrieval.
			user, pass = "snag_cj_"+strings.ToLower(rand.Text()[:8]), rand.Text()
			liveQuery(t, admin, "CREATE USER '"+user+"'@'%' IDENTIFIED WITH caching_sha2_password BY '"+pass+"'")
			t.Cleanup(func() { admin.Query("DROP USER '" + user + "'@'%'") })
			liveQuery(t, admin, "GRANT SELECT ON "+s.db+".* TO '"+user+"'@'%'")
		}
		var handshakes atomic.Int32
		addr, res := startRelay(t, dialAddr(s.addr), nil, Options{
			ClientTLS: ClientTLSTerminate, ClientTLSConfig: srvCfg, UpstreamTLS: &tls.Config{InsecureSkipVerify: true},
			OnClientTLS: func(uint64, tls.ConnectionState) { handshakes.Add(1) },
		})
		props := jdbcProps(t, d.scheme, addr, user, pass, s.db)
		f, err := os.OpenFile(props, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, "ca=%s\ntruststore=%s\ntruststorepass=%s\n", ca, store, storePass)
		f.Close()
		out, err := javaCmd(java, "-cp", cp, "ConnectorJ", props, "tls")
		t.Logf("ConnectorJ tls:\n%s", strings.ReplaceAll(out, pass, "<password>"))
		if err != nil || !strings.Contains(out, "tls: "+user+"@") {
			t.Fatalf("ConnectorJ tls: %v", err)
		}
		if strings.Contains(out, pass) {
			t.Error("a password appears in the driver's output")
		}
		// The refused connection, then the TLS session. MySQL Connector/J
		// refuses inside the handshake. MariaDB Connector/J completes it,
		// logs in and then refuses the certificate: its check of an
		// unverified certificate through the password exchange cannot
		// match, as the relay presents its own.
		err = result(t, res)
		want := int32(1)
		if d.name == mariadbJ.name {
			want = 2
			if err != nil {
				t.Errorf("untrusted connection: HandleConn: %v", err)
			}
		} else if he := (*adapter.ClientHandshakeError)(nil); !errors.As(err, &he) {
			t.Errorf("untrusted connection: HandleConn: %v", err)
		}
		liveResults(t, res, 1, "tls")
		if n := handshakes.Load(); n != want {
			t.Errorf("%d client TLS handshakes completed, want %d", n, want)
		}
	})
	if d.name != connectorJ.name || s.name != "mysqld" {
		return // only mysqld has caching_sha2_password
	}
	t.Run("sha2", func(t *testing.T) {
		// The leading space and the non-ASCII letter must reach the
		// driver unchanged through the properties file.
		user, pass := "snag_cj_"+strings.ToLower(rand.Text()[:8]), " é"+rand.Text()
		// Created directly on the server, so the password never passes
		// the relay; it has never logged in, so the server's
		// authentication cache does not hold it.
		if _, err := admin.Query("CREATE USER '" + user + "'@'%' IDENTIFIED WITH caching_sha2_password BY '" + pass + "'"); err != nil {
			t.Fatalf("create user %s: %s", user, strings.ReplaceAll(err.Error(), pass, "<password>"))
		}
		t.Cleanup(func() { admin.Query("DROP USER '" + user + "'@'%'") })
		liveQuery(t, admin, "GRANT SELECT ON "+s.db+".* TO '"+user+"'@'%'")
		inj := &seqInjector{fault: func(StatementInfo) *Fault { return nil }}
		out, _ := run(t, "sha2", user, pass, inj, 3, pass)
		for _, want := range []string{"Public Key Retrieval is not allowed", "cold, key retrieval: " + user + "@%", "warm, no key retrieval: " + user + "@%"} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q", want)
			}
		}
	})
}

// sniff forwards connections from its own listener to a relay and keeps
// every command the clients sent, in order, and the most commands a
// client had awaiting their answers when it sent another: more than zero
// only for a client that pipelines.
type sniff struct {
	mu    sync.Mutex
	cmds  []string
	ahead int
}

func (s *sniff) commands() ([]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...), s.ahead
}

// startSniff listens on 127.0.0.1 and forwards each connection to addr.
func startSniff(t *testing.T, addr string) (string, *sniff) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sniff{}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", addr)
			if err != nil {
				c.Close()
				continue
			}
			// Commands sent and answers begun on this connection.
			var sent, answered atomic.Int64
			wg.Go(func() { s.copy(c, u, false, &sent, &answered); c.Close() })
			wg.Go(func() { s.copy(u, c, true, &sent, &answered); u.Close() })
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String(), s
}

// copy relays src's packets to dst. From the client a packet with
// sequence id 0 starts a command: it is kept as its command byte, and for
// statement commands the statement id; for executes also the
// new-params-bound flag, which follows a one-byte null bitmap for the 1
// to 8 parameters every statement here has. From the server a packet with
// sequence id 1 starts an answer; it is counted before it is relayed, so
// a client that waits for each answer is never seen ahead.
func (s *sniff) copy(dst io.Writer, src io.Reader, client bool, sent, answered *atomic.Int64) {
	fr := newFrameReader(bufio.NewReader(src))
	for {
		n, seq, err := fr.readHeader()
		if err != nil {
			return
		}
		hdr := fr.hdr
		b, err := fr.readBody(n)
		if err != nil {
			return
		}
		switch {
		case client && seq == 0 && n > 0:
			c := fmt.Sprintf("0x%02x", b[0])
			if b[0] >= comStmtExecute && b[0] <= comStmtReset && n >= 5 {
				c += fmt.Sprintf(" id=%d", int32(binary.LittleEndian.Uint32(b[1:5])))
			}
			if b[0] == comStmtExecute && n > 11 {
				c += fmt.Sprintf(" types=%d", b[11])
			}
			s.mu.Lock()
			s.cmds = append(s.cmds, c)
			s.ahead = max(s.ahead, int(sent.Load()-answered.Load()))
			s.mu.Unlock()
			if b[0] != comStmtClose && b[0] != comStmtSendLongData && b[0] != comQuit {
				sent.Add(1) // the others have no answer
			}
		case !client && seq == 1:
			answered.Add(1)
		}
		if _, err := dst.Write(append(hdr[:], b...)); err != nil {
			return
		}
	}
}

// jdbcProps writes the connection settings for ConnectorJ to a 0600
// properties file, so that the password is never on a command line.
func jdbcProps(t *testing.T, scheme, addr, user, pass, db string) string {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	// Every UTF-16 unit as \uXXXX: Properties.load keeps leading spaces
	// and non-ASCII letters that way, whatever the file's encoding.
	esc := func(s string) string {
		var b strings.Builder
		for _, u := range utf16.Encode([]rune(s)) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
		return b.String()
	}
	body := "scheme=" + scheme + "\nhost=" + host + "\nport=" + port + "\nuser=" + esc(user) + "\npassword=" + esc(pass) + "\ndatabase=" + db + "\n"
	f := filepath.Join(t.TempDir(), "conn.properties")
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// javaCmd runs a JDK tool without the SNAG_ variables, whose DSNs hold
// passwords; a hang (a protocol desync) ends it after two minutes with an
// error.
func javaCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "SNAG_") })
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return string(out), err
}

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s not found: %v", name, err)
	}
	return p
}

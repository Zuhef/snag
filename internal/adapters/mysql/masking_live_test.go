package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// maskRelay relays MySQL connections and changes nothing but capability
// flags: it clears greetingMask in the server's greeting and
// CLIENT_QUERY_ATTRIBUTES in the client's handshake response. It keeps the
// flags each client sent and the start of every command.
type maskRelay struct {
	ln           net.Listener
	upstream     string
	greetingMask uint32
	wg           sync.WaitGroup

	mu       sync.Mutex
	conns    []net.Conn
	caps     []uint32 // client flags, before clearing
	commands [][]byte // the first 64 bytes of each client packet with seq 0
	err      error
}

func newMaskRelay(t *testing.T, upstream string, greetingMask uint32) *maskRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &maskRelay{ln: ln, upstream: upstream, greetingMask: greetingMask}
	r.wg.Add(1)
	go r.accept()
	t.Cleanup(r.close)
	return r
}

func (r *maskRelay) port() string { return strconv.Itoa(r.ln.Addr().(*net.TCPAddr).Port) }

func (r *maskRelay) close() {
	r.ln.Close()
	r.mu.Lock()
	for _, c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *maskRelay) fail(err error) {
	r.mu.Lock()
	r.err = errors.Join(r.err, err)
	r.mu.Unlock()
}

func (r *maskRelay) accept() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.DialTimeout("tcp", r.upstream, 5*time.Second)
		if err != nil {
			r.fail(err)
			c.Close()
			continue
		}
		r.mu.Lock()
		r.conns = append(r.conns, c, u)
		r.mu.Unlock()
		r.wg.Add(1)
		go r.serve(c, u)
	}
}

func (r *maskRelay) serve(c, u net.Conn) {
	defer r.wg.Done()
	defer c.Close()
	defer u.Close()
	cr, ur := bufio.NewReader(c), bufio.NewReader(u)
	seq, g, err := mysqltest.ReadPacket(ur)
	if err != nil {
		r.fail(err)
		return
	}
	// HandshakeV10: version, NUL, conn id (4), scramble (8), filler, then
	// the lower flags; the upper flags follow charset and status.
	at := bytes.IndexByte(g, 0) + 1 + 4 + 8 + 1
	if g[0] != 10 || at < 15 || len(g) < at+7 {
		r.fail(errors.New("relay: malformed greeting"))
		return
	}
	caps := uint32(binary.LittleEndian.Uint16(g[at:])) | uint32(binary.LittleEndian.Uint16(g[at+5:]))<<16
	caps &^= r.greetingMask
	binary.LittleEndian.PutUint16(g[at:], uint16(caps))
	binary.LittleEndian.PutUint16(g[at+5:], uint16(caps>>16))
	if _, err := mysqltest.WritePacket(c, seq, g); err != nil {
		return
	}
	seq, resp, err := mysqltest.ReadPacket(cr)
	if err != nil {
		return
	}
	if len(resp) <= 32 {
		r.fail(errors.New("relay: the client sent an SSLRequest, not a handshake response"))
		return
	}
	r.mu.Lock()
	r.caps = append(r.caps, binary.LittleEndian.Uint32(resp))
	r.mu.Unlock()
	binary.LittleEndian.PutUint32(resp, binary.LittleEndian.Uint32(resp)&^mysqltest.CapQueryAttributes)
	if _, err := mysqltest.WritePacket(u, seq, resp); err != nil {
		return
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		io.Copy(c, ur)
		c.Close()
	}()
	for {
		seq, p, err := mysqltest.ReadPacket(cr)
		if err != nil {
			return
		}
		if seq == 0 && len(p) > 0 {
			r.mu.Lock()
			r.commands = append(r.commands, bytes.Clone(p[:min(len(p), 64)]))
			r.mu.Unlock()
		}
		if _, err := mysqltest.WritePacket(u, seq, p); err != nil {
			return
		}
	}
}

// seen returns the client flags and commands recorded so far, then forgets
// them.
func (r *maskRelay) seen(t *testing.T) (caps []uint32, commands [][]byte) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		t.Fatal(r.err)
	}
	caps, commands = r.caps, r.commands
	r.caps, r.commands = nil, nil
	return caps, commands
}

// liveRun runs a client program and returns its trimmed combined output.
func liveRun(t *testing.T, stdin string, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

const phpProbe = `<?php
[$_, $host, $port, $user, $pf] = $argv;
$pass = file_get_contents($pf);
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$m = new mysqli($host, $user, $pass, "", (int)$port);
echo "mysqli plain ", $m->query("SELECT 1")->fetch_row()[0], "\n";
$s = $m->prepare("SELECT ? + 1"); $v = 41; $s->bind_param("i", $v); $s->execute();
echo "mysqli prepared ", $s->get_result()->fetch_row()[0], "\n";
$p = new PDO("mysql:host=$host;port=$port", $user, $pass,
	[PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
echo "pdo plain ", $p->query("SELECT 1")->fetchColumn(), "\n";
$s = $p->prepare("SELECT ? + 1"); $s->execute([41]);
echo "pdo prepared ", $s->fetchColumn(), "\n";
`

// TestLiveQueryAttributesMasking runs the mysql client and PHP mysqlnd
// (mysqli, and PDO with server-side prepares) through a relay that hides
// CLIENT_QUERY_ATTRIBUTES. Clearing the flag only in the client's response
// is not enough: the mysql client sends it even when the greeting does not
// offer it, and it frames COM_QUERY by the greeting's flags, so mysqld
// misreads every query. Masking the greeting as well makes the client send
// plain queries and silently drop query attributes. mysqlnd never asks for
// the flag.
func TestLiveQueryAttributesMasking(t *testing.T) {
	servers := liveServers(t)
	if _, err := exec.LookPath("mysql"); err != nil {
		t.Fatal("the mysql client is not installed")
	}
	if out, err := liveRun(t, "", "php", "-r", `echo extension_loaded("mysqli") && extension_loaded("pdo_mysql") ? "yes" : "no";`); err != nil || out != "yes" {
		t.Fatalf("php with mysqli and pdo_mysql is not installed: %v %s", err, out)
	}
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.php")
	if err := os.WriteFile(probe, []byte(phpProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		// mysqld reads the attribute count and set count as SQL text.
		fails     = "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1"
		failsAttr = "ERROR 1064 (42000) at line 2: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '\x01\x01' at line 1"
	)
	for _, s := range servers {
		// The password reaches the clients only through 0600 files.
		cnf := filepath.Join(dir, s.name+".cnf")
		pw := filepath.Join(dir, s.name+".pw")
		if err := os.WriteFile(cnf, []byte("[client]\nuser="+s.user+"\npassword=\""+s.pass+"\"\nhost=127.0.0.1\nprotocol=TCP\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pw, []byte(s.pass), 0o600); err != nil {
			t.Fatal(err)
		}
		attrSQL := "SELECT 'sent'" // MariaDB has no query attributes
		if s.name == "mysqld" {
			attrSQL = "SELECT mysql_query_attribute_string('n')"
			c := s.dial(t, mysqltest.Config{})
			installed := func() bool {
				res := liveQuery(t, c, "SELECT COUNT(*) FROM mysql.component WHERE component_urn = 'file://component_query_attributes'")
				return !bytes.Equal(res.Rows[0], mysqltest.TextRow("0"))
			}
			if !installed() {
				if _, err := c.Query("INSTALL COMPONENT 'file://component_query_attributes'"); err != nil && !installed() {
					t.Fatal(err)
				}
			}
		}
		_, port, _ := net.SplitHostPort(s.addr)
		for _, v := range []struct {
			name  string
			relay bool
			mask  uint32 // cleared in the greeting; SSL as with client_tls deny
			want  [3]string
			// prefixed: the mysql client's COM_QUERY carries the
			// attribute count and the set count 1.
			prefixed bool
		}{
			{name: "direct", want: [3]string{"1", "42", map[string]string{"mysqld": "v", "mariadb": "sent"}[s.name]}},
			{name: "response cleared", relay: true, mask: mysqltest.CapSSL,
				want:     map[string][3]string{"mysqld": {fails, fails, failsAttr}, "mariadb": {"1", "42", "sent"}}[s.name],
				prefixed: s.name == "mysqld"},
			{name: "greeting and response masked", relay: true, mask: mysqltest.CapSSL | mysqltest.CapQueryAttributes,
				want: [3]string{"1", "42", map[string]string{"mysqld": "NULL", "mariadb": "sent"}[s.name]}},
		} {
			t.Run(s.name+"/"+v.name, func(t *testing.T) {
				p := port
				var r *maskRelay
				if v.relay {
					r = newMaskRelay(t, s.addr, v.mask)
					p = r.port()
				}
				for i, sql := range []string{
					"SELECT 1;",
					"PREPARE s FROM 'SELECT ? + 1'; SET @a = 41; EXECUTE s USING @a;",
					"query_attributes n v\n" + attrSQL + ";",
				} {
					out, err := liveRun(t, sql, "mysql", "--defaults-file="+cnf, "--port="+p, "-N", "-B")
					if out != v.want[i] || (err != nil) != strings.HasPrefix(out, "ERROR") {
						t.Errorf("mysql client, %q: %v %q, want %q", sql, err, out, v.want[i])
					}
				}
				if r != nil {
					caps, cmds := r.seen(t)
					for _, c := range caps {
						if c&mysqltest.CapQueryAttributes == 0 {
							t.Errorf("the mysql client sent flags %#x without CLIENT_QUERY_ATTRIBUTES", c)
						}
					}
					var queries int
					for _, c := range cmds {
						if c[0] != 0x03 {
							continue
						}
						queries++
						if got := len(c) > 2 && c[1] < 0xFB && c[2] == 1; got != v.prefixed {
							t.Errorf("COM_QUERY % x: attribute prefix %v, want %v", c, got, v.prefixed)
						}
					}
					if len(caps) != 3 || queries < 3 {
						t.Errorf("relay saw %d logins and %d queries", len(caps), queries)
					}
				}
				out, err := liveRun(t, "", "php", probe, "127.0.0.1", p, s.user, pw)
				if want := "mysqli plain 1\nmysqli prepared 42\npdo plain 1\npdo prepared 42"; err != nil || out != want {
					t.Errorf("php: %v\n%s", err, out)
				}
				if r != nil {
					caps, cmds := r.seen(t)
					for _, c := range caps {
						if c&mysqltest.CapQueryAttributes != 0 {
							t.Errorf("mysqlnd sent flags %#x with CLIENT_QUERY_ATTRIBUTES", c)
						}
					}
					// mysqli and PDO each prepare and execute in the binary protocol.
					n := map[byte]int{}
					for _, c := range cmds {
						n[c[0]]++
					}
					if len(caps) != 2 || n[0x16] < 2 || n[0x17] < 2 {
						t.Errorf("relay saw %d php logins, %d COM_STMT_PREPARE and %d COM_STMT_EXECUTE", len(caps), n[0x16], n[0x17])
					}
				}
			})
		}
	}
}

// TestLiveExecuteParamCountMasking checks COM_STMT_EXECUTE through a relay
// that hides CLIENT_QUERY_ATTRIBUTES in the greeting and the response. A
// client that follows the greeting sends flags 0x00 and no parameter count,
// and both servers execute it. A client that sends the 0x08
// PARAMETER_COUNT_AVAILABLE flag, the count and parameter names anyway is
// misread: both servers ignore the flag and take the count as the NULL
// bitmap, so one parameter silently becomes NULL, two fail with ERROR 1210,
// and the next COM_QUERY (with its attribute prefix) fails with ERROR 1064.
func TestLiveExecuteParamCountMasking(t *testing.T) {
	for _, s := range liveServers(t) {
		t.Run(s.name, func(t *testing.T) {
			r := newMaskRelay(t, s.addr, mysqltest.CapSSL|mysqltest.CapQueryAttributes)
			addr := "127.0.0.1:" + r.port()
			dial := func(cfg mysqltest.Config) *mysqltest.Client {
				t.Helper()
				cfg.User, cfg.Password = s.user, s.pass
				c, err := mysqltest.Dial(addr, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			execute := func(c *mysqltest.Client, sql string, args ...any) (*mysqltest.Result, error) {
				t.Helper()
				st, err := c.Prepare(sql)
				if err != nil {
					t.Fatalf("prepare %q: %v", sql, err)
				}
				return c.Execute(st, args...)
			}
			executes := func(flags byte) {
				t.Helper()
				_, cmds := r.seen(t)
				n := 0
				for _, c := range cmds {
					if c[0] != 0x17 {
						continue
					}
					if n++; c[5] != flags {
						t.Errorf("COM_STMT_EXECUTE % x: flags %#x, want %#x", c, c[5], flags)
					}
					// SELECT 7 has no parameters: id, flags and iteration count only,
					// or those and a zero parameter count.
					if n == 1 && len(c) != map[byte]int{0: 10, 0x08: 11}[flags] {
						t.Errorf("COM_STMT_EXECUTE without parameters is % x", c)
					}
				}
				if n != 3 {
					t.Errorf("relay saw %d COM_STMT_EXECUTE, want 3", n)
				}
			}

			c := dial(mysqltest.Config{})
			if c.Caps&mysqltest.CapQueryAttributes != 0 {
				t.Fatalf("client flags %#x include CLIENT_QUERY_ATTRIBUTES the greeting did not offer", c.Caps)
			}
			if _, err := execute(c, "SELECT 7"); err != nil {
				t.Fatal(err)
			}
			res, err := execute(c, "SELECT ? + 1", 41)
			if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], []byte{0, 0, 42, 0, 0, 0, 0, 0, 0, 0}) {
				t.Fatalf("SELECT ? + 1 with 41: %v %+v", err, res)
			}
			res, err = execute(c, "SELECT CONCAT(?, ?)", "ab", "cd")
			if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], []byte("\x00\x00\x04abcd")) {
				t.Fatalf("SELECT CONCAT(?, ?): %v %+v", err, res)
			}
			executes(0)

			// The same flags plus CLIENT_QUERY_ATTRIBUTES, sent although the
			// greeting does not offer it; the relay clears it on the way.
			f := dial(mysqltest.Config{Caps: c.Caps | mysqltest.CapQueryAttributes, Force: true})
			if _, err := execute(f, "SELECT 7"); err != nil {
				t.Fatal(err)
			}
			res, err = execute(f, "SELECT ? + 1", 41)
			if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], []byte{0, 0x04}) {
				t.Fatalf("SELECT ? + 1 with 41 and the count: %v %+v, want one NULL row", err, res)
			}
			if _, err := execute(f, "SELECT CONCAT(?, ?)", "ab", "cd"); err == nil || !strings.HasPrefix(err.Error(), "ERROR 1210 ") {
				t.Fatalf("SELECT CONCAT(?, ?) with the count: %v, want ERROR 1210", err)
			}
			if _, err := f.Query("SELECT 1"); err == nil || !strings.HasPrefix(err.Error(), "ERROR 1064 ") {
				t.Fatalf("COM_QUERY with the attribute prefix: %v, want ERROR 1064", err)
			}
			executes(0x08)
		})
	}
}

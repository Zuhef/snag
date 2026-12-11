package mysql

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// countConn counts the bytes written to it.
type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countConn) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return c.Conn.Write(p)
}

// TestLiveRelayHostile sends each server, through the relay, clients that
// are not MySQL clients or break the protocol: the relay closes them, and
// what it refuses never reaches the server.
func TestLiveRelayHostile(t *testing.T) {
	for _, s := range liveServers(t) {
		t.Run(s.name, func(t *testing.T) {
			var up atomic.Int64
			dial := func(ctx context.Context) (net.Conn, error) {
				c, err := dialAddr(s.addr)(ctx)
				if err != nil {
					return nil, err
				}
				return countConn{c, &up}, nil
			}
			relay, res := startRelay(t, dial, nil, Options{})
			refused := func(t *testing.T, want string) {
				t.Helper()
				if err := result(t, res); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), want) {
					t.Fatalf("HandleConn: %v, want %q", err, want)
				}
			}
			for _, c := range []struct {
				name, raw, want string
			}{
				{"HTTP request", "GET / HTTP/1.1\r\nHost: db\r\n\r\n", "not a MySQL client"},
				{"TLS ClientHello", string(clientHello(t, &tls.Config{ServerName: "db.example"})), "not a MySQL client"},
				{"oversized first packet", "\x01\x00\x10\x01", "1048577"},
				{"first packet at sequence id 0", string(mysqltest.Packets(0, testResponse(cliCaps, 0))), "sequence id 0"},
			} {
				t.Run(c.name, func(t *testing.T) {
					up.Store(0)
					cl := dialRelay(t, relay)
					if seq, p := readPkt(t, cl); seq != 0 || p[0] != 10 {
						t.Fatalf("greeting %d % x", seq, p)
					}
					if _, err := cl.Write([]byte(c.raw)); err != nil {
						t.Fatal(err)
					}
					expectEOF(t, cl, "client")
					refused(t, c.want)
					if n := up.Load(); n != 0 {
						t.Fatalf("the server got %d bytes", n)
					}
				})
			}
			login := func(t *testing.T, caps uint32) *mysqltest.Client {
				t.Helper()
				c := s.dialAt(t, relay, mysqltest.Config{Caps: caps})
				up.Store(0)
				return c
			}
			gone := func(t *testing.T, c *mysqltest.Client) {
				t.Helper()
				if _, p, err := c.ReadPacket(); err == nil {
					t.Fatalf("client got % x, want the connection closed", p)
				}
			}
			t.Run("command at sequence id 1", func(t *testing.T) {
				c := login(t, 0)
				if err := c.WritePacket(1, q("SELECT 1")); err != nil {
					t.Fatal(err)
				}
				gone(t, c)
				refused(t, "client command with sequence id 1")
				if n := up.Load(); n != 0 {
					t.Fatalf("the server got %d bytes", n)
				}
			})
			t.Run("execute with a parameter count", func(t *testing.T) {
				c := login(t, 0)
				id := livePrepare(t, c, "SELECT ? + 1")
				up.Store(0)
				// 0x08: a parameter count precedes the parameters, which
				// the servers would misread as the NULL bitmap.
				if err := c.WritePacket(0, liveExecute(id, paramCountAvailable, []byte{1, 0}, []byte{0x08, 0}, make([]byte, 8))); err != nil {
					t.Fatal(err)
				}
				gone(t, c)
				refused(t, "parameter count")
				if n := up.Load(); n != 0 {
					t.Fatalf("the server got %d bytes", n)
				}
			})
			t.Run("command pipelined into LOCAL INFILE", func(t *testing.T) {
				c := login(t, mysqltest.DefaultCaps|mysqltest.CapLocalFiles)
				liveQuery(t, c, "CREATE TEMPORARY TABLE li (a INT)")
				// The sleep holds the server back until all three are queued.
				for _, p := range [][]byte{q("DO SLEEP(0.3)"), q("LOAD DATA LOCAL INFILE 'f' INTO TABLE li"), {comPing}} {
					if err := c.WritePacket(0, p); err != nil {
						t.Fatal(err)
					}
				}
				if _, p, err := c.ReadPacket(); err != nil || p[0] != 0x00 {
					t.Fatalf("DO SLEEP: %v % x", err, p)
				}
				gone(t, c)
				refused(t, "pipelined")
			})
			t.Run("LOAD DATA LOCAL without LOCAL_FILES", func(t *testing.T) {
				// The server refuses; it never asks such a client for a file.
				c := login(t, 0)
				liveQuery(t, c, "CREATE TEMPORARY TABLE li (a INT)")
				got := liveExchangeRaw(t, c, q("LOAD DATA LOCAL INFILE 'f' INTO TABLE li"))
				if len(got) != 1 || errno(got[0].p) != map[string]int{"mysqld": 3948, "mariadb": 4166}[s.name] {
					t.Fatalf("got %q", got)
				}
				liveQuery(t, c, "SELECT 1")
				c.Close()
				if err := result(t, res); err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
			})
			t.Run("client silent after the greeting", func(t *testing.T) {
				// The server's connect_timeout (10 s) ends the connection
				// phase: mysqld with an error, which the client receives
				// as sent, MariaDB with a bare close.
				cl := dialRelay(t, relay)
				_ = cl.SetDeadline(time.Now().Add(30 * time.Second))
				readPkt(t, cl)
				if s.name == "mysqld" {
					if seq, p := readPkt(t, cl); seq != 1 || errno(p) != 1159 {
						t.Fatalf("client got %d %q", seq, p)
					}
				}
				expectEOF(t, cl, "client")
				if err := result(t, res); err != nil {
					t.Fatalf("HandleConn: %v", err)
				}
			})
		})
	}
}

// TestLiveRelayUpstreamDown checks that the mysql client reports snag's
// own refusals: no server, and a server that sends no greeting.
func TestLiveRelayUpstreamDown(t *testing.T) {
	liveTools(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	down := ln.Addr().String()
	ln.Close()
	silent, ups := fakeUpstream(t)
	for _, c := range []struct {
		name string
		dial DialFunc
		want string
	}{
		{"upstream down", dialAddr(down), "snag: upstream unavailable"},
		{"no greeting", silent, "snag: upstream sent no MySQL greeting"},
	} {
		t.Run(c.name, func(t *testing.T) {
			relay, res := startRelay(t, c.dial, nil, Options{ConnectTimeout: 300 * time.Millisecond})
			out, err := liveRun(t, "", "mysql", "--defaults-file="+liveCnf(t, relay, "nobody", "x"), "-e", "SELECT 1")
			if err == nil || !strings.Contains(out, "ERROR 1043") || !strings.Contains(out, c.want) {
				t.Fatalf("mysql client: %v %s", err, out)
			}
			if err := result(t, res); err == nil || !strings.Contains("snag: "+err.Error(), c.want) {
				t.Fatalf("HandleConn: %v", err)
			}
		})
	}
	select {
	case c := <-ups:
		c.Close()
	default:
		t.Fatal("the silent upstream was not dialled")
	}
}

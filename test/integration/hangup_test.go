//go:build integration

package integration

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// hangupDelay is how long the rules of TestDelayClientHangup hold a
// statement; the client leaves hangupAfter into it.
const (
	hangupDelay = 4 * time.Second
	hangupAfter = 300 * time.Millisecond
)

// closeWatch forwards every connection it accepts to addr and reports on
// the returned channel when snag stops sending on one: a close, a reset or
// a half-close. The server's answers still flow back after a half-close.
func closeWatch(t *testing.T, addr string) (*fakeUpstream, <-chan time.Time) {
	t.Helper()
	ended := make(chan time.Time, 16)
	u := startFakeUpstream(t, func(c net.Conn) {
		up, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			ended <- time.Now()
			return
		}
		defer up.Close()
		back := make(chan struct{})
		go func() { io.Copy(c, up); close(back) }()
		io.Copy(up, c)
		ended <- time.Now()
		up.(*net.TCPConn).CloseWrite()
		select {
		case <-back:
		case <-time.After(hangupDelay + 10*time.Second):
		}
	})
	return u, ended
}

// clientTap forwards one connection to addr and hands over its connection
// to addr, which the test closes to hang up on snag.
func clientTap(t testing.TB, addr string) (string, <-chan *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan *net.TCPConn, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		up, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			c.Close()
			close(ch)
			return
		}
		go func() { io.Copy(up, c); up.Close() }()
		go func() { io.Copy(c, up); c.Close() }()
		ch <- up.(*net.TCPConn)
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), ch
}

// hangupCase is one protocol of TestDelayClientHangup.
type hangupCase struct {
	proxy string // the proxy entry, given the upstream address
	rule  string // a delay rule of hangupDelay on proxy "h"
	// send logs in through addr and sends the statement the rule holds,
	// answering on the channel when the client library gives up.
	send func(t *testing.T, addr, mode string) <-chan error
	// ran reports whether the held statement of mode reached the server.
	ran func(t *testing.T, mode string) bool
}

// TestDelayClientHangup has a client leave, with a reset or with a FIN,
// while a delay rule holds its statement, on pg, redis and mysql proxies.
// It measures when snag ends its upstream connection and publishes
// conn_close: both must happen by the end of the delay, with one terminal
// event for the statement and no error event.
func TestDelayClientHangup(t *testing.T) {
	t.Run("pg", func(t *testing.T) {
		dsn := pgDSN(t)
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		direct, err := pgx.Connect(ctxFor(t, 10*time.Second), dsn)
		if err != nil {
			t.Fatal(err)
		}
		table := "snag_hang_" + strings.ToLower(rand.Text()[:8])
		if _, err := direct.Exec(ctxFor(t, 10*time.Second), "CREATE TABLE "+table+" (mode text)"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = direct.Exec(ctx, "DROP TABLE IF EXISTS "+table)
			_ = direct.Close(ctx)
		})
		runHangup(t, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), hangupCase{
			proxy: "protocol: pg",
			rule:  fmt.Sprintf("match: { statement: %s }, actions: [ { pg_delay: { ms: %d } } ]", table, hangupDelay.Milliseconds()),
			send: func(t *testing.T, addr, mode string) <-chan error {
				c := cfg.Copy()
				host, port, _ := net.SplitHostPort(addr)
				p, _ := strconv.Atoi(port)
				c.Host, c.Port, c.ConnectTimeout = host, uint16(p), 10*time.Second
				conn, err := pgx.ConnectConfig(ctxFor(t, 10*time.Second), c)
				if err != nil {
					t.Fatalf("connect through snag: %v", err)
				}
				out := make(chan error, 1)
				go func() {
					_, err := conn.Exec(context.Background(), "INSERT INTO "+table+" VALUES ($1)", mode)
					out <- err
				}()
				return out
			},
			ran: func(t *testing.T, mode string) bool {
				var n int
				if err := direct.QueryRow(ctxFor(t, 10*time.Second), "SELECT count(*) FROM "+table+" WHERE mode = $1", mode).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n > 0
			},
		})
	})
	t.Run("redis", func(t *testing.T) {
		srv := redisFromEnv(t)
		key := fmt.Sprintf("snag-hang:%d:", os.Getpid())
		direct := dialRESP(t, srv.addr)
		direct.expect("+OK\r\n", "AUTH", srv.user, srv.pass)
		direct.expect("+OK\r\n", "SELECT", redisTestDB)
		t.Cleanup(func() { _, _ = io.WriteString(direct.c, respCmd("DEL", key+"rst", key+"fin")) })
		runHangup(t, srv.addr, hangupCase{
			proxy: "protocol: redis",
			rule:  fmt.Sprintf("match: { redis_command: set }, actions: [ { redis_delay: { ms: %d } } ]", hangupDelay.Milliseconds()),
			send: func(t *testing.T, addr, mode string) <-chan error {
				c, err := net.DialTimeout("tcp", addr, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				r := bufio.NewReader(c)
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := io.WriteString(c, respCmd("AUTH", srv.user, srv.pass)+respCmd("SELECT", redisTestDB)); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 2; i++ {
					if s, err := readFrame(r); err != nil || s != "+OK\r\n" {
						t.Fatalf("login: %q, %v", s, err)
					}
				}
				_ = c.SetDeadline(time.Time{})
				out := make(chan error, 1)
				go func() {
					_, err := io.WriteString(c, respCmd("SET", key+mode, "1"))
					if err == nil {
						_, err = readFrame(r)
					}
					out <- err
				}()
				return out
			},
			ran: func(t *testing.T, mode string) bool {
				d := &respConn{t: t, c: direct.c, r: direct.r}
				return d.do("EXISTS", key+mode) == ":1\r\n"
			},
		})
	})
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		admin, err := mysqltest.Dial(srv.addr, mysqltest.Config{User: srv.user, Password: srv.pass})
		if err != nil {
			t.Fatalf("admin login: %v", err)
		}
		db := "snag_it_" + strings.ToLower(rand.Text()[:10])
		t.Cleanup(func() { admin.Query("DROP DATABASE IF EXISTS " + db); admin.Close() })
		for _, q := range []string{"CREATE DATABASE " + db, "CREATE TABLE " + db + ".snag_hang (mode VARCHAR(8))"} {
			if _, err := admin.Query(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		runHangup(t, srv.addr, hangupCase{
			proxy: "protocol: mysql",
			rule:  fmt.Sprintf("match: { statement: snag_hang }, actions: [ { mysql_delay: { ms: %d } } ]", hangupDelay.Milliseconds()),
			send: func(t *testing.T, addr, mode string) <-chan error {
				c, err := mysqltest.Dial(addr, mysqltest.Config{User: srv.user, Password: srv.pass, DB: db, Timeout: 2 * hangupDelay})
				if err != nil {
					t.Fatalf("login through snag: %v", err)
				}
				t.Cleanup(func() { c.Close() })
				out := make(chan error, 1)
				go func() {
					_, err := c.Query("INSERT INTO snag_hang VALUES ('" + mode + "')")
					out <- err
				}()
				return out
			},
			ran: func(t *testing.T, mode string) bool {
				res, err := admin.Query("SELECT COUNT(*) FROM " + db + ".snag_hang WHERE mode = '" + mode + "'")
				if err != nil {
					t.Fatal(err)
				}
				return textRow(t, res.Rows[0])[0] != "0"
			},
		})
	})
}

// runHangup starts snag with proxy "h" in front of upstream and runs the
// reset and FIN hang-ups of c.
func runHangup(t *testing.T, upstream string, c hangupCase) {
	w, ended := closeWatch(t, upstream)
	snag := startSnag(t, yamlf(`version: 1
seed: 1
proxies:
  - { name: h, %s, listen: "127.0.0.1:0", upstream: "%s" }
rules:
  - { name: hold, proxy: h, %s }
`, c.proxy, w.Addr(), c.rule))
	for _, mode := range []string{"rst", "fin"} {
		t.Run(mode, func(t *testing.T) {
			var since uint64
			if evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "h", Limit: 10000}); err != nil {
				t.Fatal(err)
			} else if len(evs) > 0 {
				since = evs[len(evs)-1].Seq
			}
			for len(ended) > 0 {
				<-ended
			}
			addr, tap := clientTap(t, snag.Addr("h"))
			res := c.send(t, addr, mode)
			conn, ok := <-tap
			if !ok {
				t.Fatal("the client never connected")
			}
			time.Sleep(hangupAfter)
			if mode == "rst" {
				_ = conn.SetLinger(0)
			}
			gone := time.Now()
			conn.Close()

			var upEnd time.Time
			select {
			case upEnd = <-ended:
			case <-time.After(hangupDelay + 10*time.Second):
				t.Fatal("snag never ended its upstream connection")
			}
			var evs []client.Event
			var closed client.Event
			waitFor(t, "conn_close", func() bool {
				var err error
				evs, err = snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: "h", SinceSeq: since, Limit: 10000})
				if err != nil {
					t.Fatal(err)
				}
				for _, ev := range evs {
					if ev.Kind == client.KindConnClose {
						closed = ev
						return true
					}
				}
				return false
			})
			left := hangupDelay - hangupAfter
			tUp, tClose := upEnd.Sub(gone), closed.Time.Sub(gone)
			// The statement reaches the server, if at all, when the delay ends.
			time.Sleep(time.Until(gone.Add(left + time.Second)))
			ran := c.ran(t, mode)
			select {
			case err := <-res:
				t.Logf("the client library returned %v", err)
			case <-time.After(5 * time.Second):
				t.Errorf("the client library still waits for its answer")
			}
			t.Logf("%s hang-up %s into a %s delay: snag ended the upstream connection after %s and published conn_close after %s; the held statement reached the server: %v",
				mode, hangupAfter, hangupDelay, tUp.Round(time.Millisecond), tClose.Round(time.Millisecond), ran)
			if tUp > left+2*time.Second || tClose > left+2*time.Second {
				t.Errorf("snag held the connection past the delay: upstream ended after %s, conn_close after %s", tUp, tClose)
			}
			held := 0
			for _, ev := range evs {
				switch ev.Kind {
				case client.KindPass, client.KindFault:
					if len(ev.Applied) > 0 && ev.Applied[0].Rule == "hold" {
						held++
					}
				case client.KindError:
					t.Errorf("error event for a client that left: %s", evJSON(ev))
				}
			}
			if held != 1 {
				t.Errorf("%d terminal events for the held statement, want 1", held)
			}
		})
	}
}

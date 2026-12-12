//go:build integration && !windows

package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/pkg/client"
)

// mysqlIdleConnBytes is what an idle MySQL connection may hold resident in
// snag: the parts of its bufio buffers in use, five goroutines and the
// tracker (about 80 KiB measured after login).
const mysqlIdleConnBytes = 112 << 10

// mysqlIdleConnHeap is the heap an idle MySQL connection may hold in snag,
// buffer pages not yet touched included: four 32 KiB bufio buffers, the
// tracker and the connection's state (about 180 KiB measured after login).
const mysqlIdleConnHeap = 204 << 10

// fakeMySQL is a scripted MySQL server with the account app (no password)
// that records the commands it reads after the script.
type fakeMySQL struct {
	*mysqltest.Server
	mu   sync.Mutex
	cmds []string
}

// startFakeMySQL starts a fakeMySQL serving script, then answering every
// command with OK.
func startFakeMySQL(t testing.TB, script ...mysqltest.Step) *fakeMySQL {
	t.Helper()
	f := &fakeMySQL{}
	f.Server = &mysqltest.Server{Users: map[string]mysqltest.User{"app": {}}, Script: script, Respond: func(cmd []byte) []byte {
		f.mu.Lock()
		f.cmds = append(f.cmds, string(cmd))
		f.mu.Unlock()
		return mysqltest.Packets(1, mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0))
	}}
	if err := f.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// commands returns the commands the server read after its script.
func (f *fakeMySQL) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

// startMySQLFakeSnag starts snag with one mysql proxy per upstream, named
// by the map's keys, and the rules given (YAML list items).
func startMySQLFakeSnag(t testing.TB, ups map[string]string, rules string) *snagProc {
	t.Helper()
	var proxies strings.Builder
	for name, addr := range ups {
		fmt.Fprintf(&proxies, "  - { name: %s, protocol: mysql, listen: \"127.0.0.1:0\", upstream: \"%s\" }\n", name, addr)
	}
	return startSnag(t, yamlf("version: 1\nseed: 3\nlog: {mysql_statements: true}\nproxies:\n%srules:\n%s", proxies.String(), rules))
}

// queryPacket is the payload of COM_QUERY sql.
func queryPacket(sql string) []byte { return append([]byte{0x03}, sql...) }

// tapLogin logs in to addr as app through a forwarder and returns the
// client and the forwarder's connection to addr, to write raw bytes on.
func tapLogin(t testing.TB, addr string) (*mysqltest.Client, *net.TCPConn) {
	t.Helper()
	a, tap := clientTap(t, addr)
	c := mysqlLogin(t, a)
	w, ok := <-tap
	if !ok {
		t.Fatal("the forwarder did not connect")
	}
	t.Cleanup(func() { w.Close() })
	return c, w
}

// mysqlLogin logs in to addr as app.
func mysqlLogin(t testing.TB, addr string) *mysqltest.Client {
	t.Helper()
	c, err := mysqltest.Dial(addr, mysqltest.Config{User: "app"})
	if err != nil {
		t.Fatalf("login through snag: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// readAll reads packets until the connection ends and returns them as
// "<seq>:<kind>" where kind is OK, ERR<errno> or the first byte in hex,
// and the error that ended the reads.
func readAll(c *mysqltest.Client) ([]string, error) {
	var out []string
	for {
		seq, p, err := c.ReadPacket()
		if err != nil {
			return out, err
		}
		kind := "empty"
		switch {
		case len(p) == 0:
		case p[0] == 0x00:
			kind = "OK"
		case p[0] == 0xFF && len(p) >= 3:
			kind = fmt.Sprintf("ERR%d", int(p[1])|int(p[2])<<8)
		default:
			kind = fmt.Sprintf("%02x", p[0])
		}
		out = append(out, fmt.Sprintf("%d:%s", seq, kind))
	}
}

// proxyConns returns the events of the connections of proxy that opened
// after since, grouped by connection, once each has closed. No command
// may have two terminal events.
func proxyConns(t testing.TB, snag *snagProc, proxy string, since uint64) map[uint64][]client.Event {
	t.Helper()
	var byConn map[uint64][]client.Event
	waitFor(t, "every connection of "+proxy+" to close", func() bool {
		evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Proxy: proxy, SinceSeq: since, Limit: 10000})
		if err != nil {
			t.Fatal(err)
		}
		byConn = map[uint64][]client.Event{}
		open := 0
		for _, ev := range evs {
			if ev.Kind == client.KindConnOpen {
				byConn[ev.ConnID] = nil
				open++
			}
			if _, ok := byConn[ev.ConnID]; !ok {
				continue // opened before since
			}
			byConn[ev.ConnID] = append(byConn[ev.ConnID], ev)
			if ev.Kind == client.KindConnClose {
				open--
			}
		}
		return open == 0
	})
	for _, evs := range byConn {
		seen := map[uint64]bool{}
		for _, ev := range evs {
			if (ev.Kind == client.KindPass || ev.Kind == client.KindFault) && ev.ReqID != 0 {
				if seen[ev.ReqID] {
					t.Errorf("two terminal events for one command: %s", evJSON(ev))
				}
				seen[ev.ReqID] = true
			}
		}
	}
	return byConn
}

// eventSeq returns the seq of snag's newest event.
func eventSeq(t testing.TB, snag *snagProc) uint64 {
	t.Helper()
	evs, err := snag.Client.Log(ctxFor(t, 10*time.Second), client.LogQuery{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		return 0
	}
	return evs[len(evs)-1].Seq
}

// errorDetails returns the details of the error events among evs.
func errorDetails(evs []client.Event) []string {
	var out []string
	for _, ev := range evs {
		if ev.Kind == client.KindError {
			out = append(out, ev.Detail)
		}
	}
	return out
}

// gaugesBack waits until snag's goroutines and fds are back near g0 and fd0.
func gaugesBack(t *testing.T, snag *snagProc, g0, fd0 float64) {
	t.Helper()
	waitActive(t, snag, 0)
	var g1, fd1 float64
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		g1, fd1, _ = snagGauges(t, snag)
		if (g1 <= g0+2 && fd1 <= fd0+2) || time.Now().After(deadline) {
			break
		}
	}
	t.Logf("goroutines %g -> %g, fds %g -> %g", g0, g1, fd0, fd1)
	if g1 > g0+2 || fd1 > fd0+2 {
		t.Errorf("goroutines %g -> %g, fds %g -> %g after every connection closed", g0, g1, fd0, fd1)
	}
}

// heapLimit checks that snag's heap and RSS grew by at most limit KiB since
// base.
func heapLimit(t *testing.T, snag *snagProc, base procSample, h0 float64, what string, limit int) {
	t.Helper()
	s := sampleProc(t, snag.PID, what)
	_, _, h1 := snagGauges(t, snag)
	dh, drss := int(h1-h0)/1024, s.RSSKiB-base.RSSKiB
	t.Logf("%s: snag's heap grew by %d KiB and its RSS by %d KiB", what, dh, drss)
	if (dh > limit || drss > limit) && !raceBuild() {
		t.Errorf("%s: snag's RSS grew by %d KiB and its heap by %d KiB, more than %d KiB", what, drss, dh, limit)
	}
}

// TestMySQLHostileClient attacks a mysql proxy as a client may: packets
// that claim far more bytes than they carry, wrong sequence ids, a login
// sent one byte at a time, garbage after a command and thousands of idle
// connections. snag must not allocate from a claimed length, must keep
// serving other clients, must report a broken connection once and must
// hold no more than the idle figure per connection.
func TestMySQLHostileClient(t *testing.T) {
	up := startFakeMySQL(t)
	snag := startMySQLFakeSnag(t, map[string]string{"db": up.Addr()}, "  []\n")
	addr := snag.Addr("db")
	g0, fd0, _ := snagGauges(t, snag)
	queryOK := func(t *testing.T) {
		t.Helper()
		start := time.Now()
		c := mysqlLogin(t, addr)
		if _, err := c.Query("SELECT 1"); err != nil {
			t.Fatalf("SELECT 1: %v", err)
		}
		c.Close()
		if d := time.Since(start); d > time.Second {
			t.Errorf("login and SELECT 1 took %v", d)
		}
	}
	// broken logs in, sends raw to snag in one write and checks that the
	// connection ends with one error event naming about and that the
	// server read no command but those in allowed. A command sent before
	// the broken packet is usually dropped with the connection: it was not
	// flushed yet.
	broken := func(t *testing.T, raw []byte, about string, allowed ...string) {
		t.Helper()
		since := eventSeq(t, snag)
		n0 := len(up.commands())
		c, w := tapLogin(t, addr)
		if _, err := w.Write(raw); err != nil {
			t.Fatal(err)
		}
		got, err := readAll(c)
		t.Logf("client read %v, then %v", got, err)
		conns := proxyConns(t, snag, "db", since)
		if len(conns) != 1 {
			t.Errorf("%d connections, want 1", len(conns))
		}
		for _, e := range conns {
			if errs := errorDetails(e); len(errs) != 1 || !strings.Contains(errs[0], about) {
				t.Errorf("error events %q, want one about %q", errs, about)
			}
		}
		for _, cmd := range up.commands()[n0:] {
			if !slices.Contains(allowed, cmd) {
				t.Errorf("the server read %q", cmd)
			}
		}
	}

	t.Run("bad sequence ids", func(t *testing.T) {
		for _, seq := range []byte{1, 3, 255} {
			broken(t, mysqltest.Packets(seq, queryPacket("SELECT 1")), "sequence id")
		}
		// After a command, in the same write.
		broken(t, append(mysqltest.Packets(0, queryPacket("SELECT 1")), mysqltest.Packets(7, queryPacket("SELECT 2"))...), "sequence id", "\x03SELECT 1")
		queryOK(t)
	})
	t.Run("pipelined garbage", func(t *testing.T) {
		junk := bytes.Repeat([]byte{0x41, 0x00, 0x00, 0x09, 0xEE}, 1000)
		broken(t, append(mysqltest.Packets(0, queryPacket("SELECT 1")), junk...), "sequence id", "\x03SELECT 1")
		queryOK(t)
	})
	t.Run("claims far beyond the bytes sent", func(t *testing.T) {
		base := sampleProc(t, snag.PID, "before")
		_, _, h0 := snagGauges(t, snag)
		claim := func(cmd byte, n int) []byte {
			return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0, cmd}, bytes.Repeat([]byte("x"), 1000)...)
		}
		// An inspected query, a prepare beyond the statement budget and a
		// query of several fragments, each declared and never sent.
		var cs []*mysqltest.Client
		for _, raw := range [][]byte{claim(0x03, 0xFFFFFE), claim(0x16, 0xFFFFFE), claim(0x03, 0xFFFFFF)} {
			for i := 0; i < 70; i++ {
				c, w := tapLogin(t, addr)
				if _, err := w.Write(raw); err != nil {
					t.Fatal(err)
				}
				cs = append(cs, c)
			}
		}
		waitActive(t, snag, float64(len(cs)))
		time.Sleep(500 * time.Millisecond)
		queryOK(t)
		heapLimit(t, snag, base, h0, "claims", len(cs)*mysqlIdleConnBytes/1024+32<<10)
		for _, c := range cs {
			c.Close()
		}
		waitActive(t, snag, 0)
	})
	t.Run("slowloris login", func(t *testing.T) {
		base := sampleProc(t, snag.PID, "before")
		_, _, h0 := snagGauges(t, snag)
		const n = 200
		slow := trickleTap(t, addr, 50*time.Millisecond)
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := mysqltest.Dial(slow, mysqltest.Config{User: "app", Timeout: 30 * time.Second})
				if err != nil {
					errs <- err
					return
				}
				c.Close()
			}()
		}
		// Other clients are served at once meanwhile.
		for i := 0; i < 20; i++ {
			queryOK(t)
			time.Sleep(50 * time.Millisecond)
		}
		heapLimit(t, snag, base, h0, "slowloris", n*mysqlIdleConnBytes/1024+32<<10)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("a slow login failed: %v", err)
		}
		waitActive(t, snag, 0)
	})
	// idle opens n connections, logged in or not, and checks what each
	// costs snag. Each holds an upstream connection from the start (the
	// server speaks first): two descriptors in snag and two in this
	// process, which runs the fake server.
	idle := func(t *testing.T, n int, login bool) {
		need := uint64(2*n + 1024)
		var lim syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			t.Fatal(err)
		}
		if lim.Cur < need {
			raised := syscall.Rlimit{Cur: need, Max: max(lim.Max, need)}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &raised); err != nil {
				t.Fatalf("RLIMIT_NOFILE is too low: %d idle connections need %d file descriptors in the test and in snag; the limit is %d (hard %d) and cannot be raised (%v); raise ulimit -n",
					n, need, lim.Cur, lim.Max, err)
			}
			t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) })
		}
		// A snag of its own, started with the limit above.
		p := startMySQLFakeSnag(t, map[string]string{"db": up.Addr()}, "  []\n")
		a := p.Addr("db")
		base := sampleProc(t, p.PID, "before")
		g0, fd0, h0 := snagGauges(t, p)
		var closers []io.Closer
		defer func() {
			for _, c := range closers {
				c.Close()
			}
		}()
		for i := 0; i < n; i++ {
			if login {
				c, err := mysqltest.Dial(a, mysqltest.Config{User: "app"})
				if err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
				closers = append(closers, c)
				continue
			}
			c, err := net.DialTimeout("tcp", a, 10*time.Second)
			if err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			closers = append(closers, c)
		}
		waitActive(t, p, float64(n))
		time.Sleep(time.Second)
		s := sampleProc(t, p.PID, "idle")
		g1, fd1, h1 := snagGauges(t, p)
		rss := (s.RSSKiB - base.RSSKiB) * 1024 / n
		heap := int(h1-h0) / n
		t.Logf("%d idle connections: snag RSS %d bytes and heap %d bytes per connection, goroutines %g -> %g, fds %g -> %g",
			n, rss, heap, g0, g1, fd0, fd1)
		if rss > mysqlIdleConnBytes && !raceBuild() {
			t.Errorf("snag holds %d bytes of RSS per idle connection, more than %d", rss, mysqlIdleConnBytes)
		}
		if heap > mysqlIdleConnHeap && !raceBuild() {
			t.Errorf("snag holds %d bytes of heap per idle connection, more than %d", heap, mysqlIdleConnHeap)
		}
		for _, c := range closers {
			c.Close()
		}
		closers = nil
		gaugesBack(t, p, g0, fd0)
	}
	// Before login a connection waits within the startup timeout (60 s).
	t.Run("5000 idle before login", func(t *testing.T) { idle(t, 5000, false) })
	t.Run("5000 idle after login", func(t *testing.T) { idle(t, 5000, true) })
	queryOK(t)
	gaugesBack(t, snag, g0, fd0)
}

// closingRace sends, on n connections per gap and per sequence id, DO 1
// and then, after the gap, a statement a close preset answers. The server
// answers DO 1 and at once sends an error it closes with, at sequence id
// 0, 1 or 2, so that it reaches snag while the faulted statement is being
// decided. Whatever the interleaving, the client gets the OK, maybe the
// server's error, then the injected error or the end of the connection;
// the faulted statement's event never carries the server's error, and no
// connection reports an error event.
func closingRace(t *testing.T, n int) {
	closing := mysqltest.Err(4031, "HY000", "The client was disconnected by the server because of inactivity.")
	ok := mysqltest.Packets(1, mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0))
	ups := map[string]string{}
	for _, seq := range []byte{0, 1, 2} {
		ups[fmt.Sprintf("race-%d", seq)] = startFakeMySQL(t, mysqltest.Step{Cmd: queryPacket("DO 1"),
			Reply: append(append([]byte(nil), ok...), mysqltest.Packets(seq, closing)...), Close: true}).Addr()
	}
	snag := startMySQLFakeSnag(t, ups, `  - {name: shut, proxy: "*", match: {statement: snag_close}, actions: [{mysql_error: {preset: mysql_server_shutdown}}]}
`)
	tally := map[string]int{}
	for _, seq := range []byte{0, 1, 2} {
		proxy := fmt.Sprintf("race-%d", seq)
		for _, gap := range []time.Duration{0, 25 * time.Microsecond, 50 * time.Microsecond, 100 * time.Microsecond, 200 * time.Microsecond, 400 * time.Microsecond} {
			since := eventSeq(t, snag)
			for i := 0; i < n; i++ {
				c := mysqlLogin(t, snag.Addr(proxy))
				if err := c.WritePacket(0, queryPacket("DO 1")); err != nil {
					t.Fatal(err)
				}
				for start := time.Now(); time.Since(start) < gap; {
				}
				_ = c.WritePacket(0, queryPacket("SELECT 'snag_close'"))
				got, err := readAll(c)
				out := strings.Join(got, " ")
				tally[fmt.Sprintf("seq %d: %s", seq, out)]++
				switch out {
				case "1:OK 1:ERR1053", fmt.Sprintf("1:OK %d:ERR4031 1:ERR1053", seq), fmt.Sprintf("1:OK %d:ERR4031", seq):
				default:
					t.Errorf("seq %d, gap %s: the client read %s, then %v", seq, gap, out, err)
				}
				c.Close()
			}
			for _, evs := range proxyConns(t, snag, proxy, since) {
				if errs := errorDetails(evs); len(errs) != 0 {
					t.Errorf("seq %d, gap %s: error events %q", seq, gap, errs)
				}
				for _, ev := range evs {
					if (ev.Kind == client.KindPass || ev.Kind == client.KindFault) && ev.Detail == "SELECT ?" {
						tally[fmt.Sprintf("seq %d: event %s %d", seq, ev.Kind, ev.MySQL.Errno)]++
						if ev.MySQL.Errno != 0 && ev.MySQL.Errno != 1053 {
							t.Errorf("seq %d, gap %s: the faulted statement's event carries errno %d", seq, gap, ev.MySQL.Errno)
						}
					}
				}
			}
		}
	}
	for k, v := range tally {
		t.Logf("%5d  %s", v, k)
	}
}

// trickleTap forwards each connection it accepts to addr, passing the
// client's bytes on one at a time, every d.
func trickleTap(t testing.TB, addr string, d time.Duration) string {
	t.Helper()
	u := startFakeUpstream(t, func(c net.Conn) {
		up, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		go func() { io.Copy(c, up); c.Close() }()
		b := make([]byte, 1)
		for {
			if _, err := c.Read(b); err != nil {
				return
			}
			time.Sleep(d)
			if _, err := up.Write(b); err != nil {
				return
			}
		}
	})
	return u.Addr()
}

// TestMySQLHostileUpstream puts snag in front of servers that misbehave
// after login: a reply of many fragments, a packet that claims bytes it
// never sends, wrong sequence ids, a reply cut short, a result set that
// ends without its terminator and a packet nobody asked for. snag must
// relay what is well-formed without buffering it, report each broken
// connection once, bound its memory and close both sides.
func TestMySQLHostileUpstream(t *testing.T) {
	ok := mysqltest.OK(0, 0, mysqltest.StatusAutocommit, 0)
	huge := bytes.Repeat([]byte("h"), 40<<20)
	row := mysqltest.AppendLenenc(nil, uint64(len(huge)))
	row = append(row, huge...)
	claim := []byte{0xFE, 0xFF, 0xFF, 1, 0xFC, 0x01}
	type upCase struct {
		reply []byte
		close bool
		about string // the error event's subject; "" for none
	}
	cases := map[string]upCase{
		"huge row":          {reply: mysqltest.Packets(1, []byte{1}, mysqltest.Column("a", mysqltest.TypeBlob), row, mysqltest.OKTerm(mysqltest.StatusAutocommit, 0))},
		"claim then close":  {reply: claim, close: true, about: "failed with a response due"},
		"claim then stall":  {reply: claim, about: ""},
		"wrong sequence id": {reply: mysqltest.Packets(5, ok), about: "sequence id"},
		"cut short":         {reply: mysqltest.Packets(1, []byte{2}, mysqltest.Column("a", mysqltest.TypeLongLong)), close: true, about: "responses due"},
		"closes mid-result": {reply: mysqltest.Packets(1, []byte{1}, mysqltest.Column("a", mysqltest.TypeLongLong), mysqltest.TextRow("1"), mysqltest.TextRow("2")), close: true, about: "responses due"},
		"unasked packet":    {reply: append(mysqltest.Packets(1, ok), mysqltest.Packets(1, ok)...), about: "no command outstanding"},
	}
	ups := map[string]string{}
	for name, c := range cases {
		key := strings.ReplaceAll(name, " ", "-")
		ups[key] = startFakeMySQL(t, mysqltest.Step{Cmd: queryPacket("SELECT 1"), Reply: c.reply, Close: c.close}).Addr()
	}
	snag := startMySQLFakeSnag(t, ups, "  []\n")
	g0, fd0, _ := snagGauges(t, snag)

	t.Run("huge row", func(t *testing.T) {
		_, _, h0 := snagGauges(t, snag)
		since := eventSeq(t, snag)
		c := mysqlLogin(t, snag.Addr("huge-row"))
		res, err := c.Query("SELECT 1")
		if err != nil || len(res.Rows) != 1 || !bytes.Equal(res.Rows[0], row) {
			t.Fatalf("the %d MiB row was not relayed intact: %v", len(huge)>>20, err)
		}
		_, _, h1 := snagGauges(t, snag)
		if d := (h1 - h0) / (1 << 20); d > 8 && !raceBuild() {
			t.Errorf("a %d MiB row grew snag's heap by %.0f MiB", len(huge)>>20, d)
		}
		c.Close()
		for _, e := range proxyConns(t, snag, "huge-row", since) {
			if errs := errorDetails(e); len(errs) != 0 {
				t.Errorf("error events %q for a well-formed reply", errs)
			}
		}
	})
	for _, name := range []string{"claim then close", "wrong sequence id", "cut short", "closes mid-result", "unasked packet"} {
		t.Run(name, func(t *testing.T) {
			proxy := strings.ReplaceAll(name, " ", "-")
			since := eventSeq(t, snag)
			c := mysqlLogin(t, snag.Addr(proxy))
			if err := c.WritePacket(0, queryPacket("SELECT 1")); err != nil {
				t.Fatal(err)
			}
			got, err := readAll(c)
			t.Logf("client read %v, then %v", got, err)
			conns := proxyConns(t, snag, proxy, since)
			if len(conns) != 1 {
				t.Errorf("%d connections, want 1", len(conns))
			}
			for _, e := range conns {
				if errs := errorDetails(e); len(errs) != 1 || !strings.Contains(errs[0], cases[name].about) {
					t.Errorf("error events %q, want one about %q", errs, cases[name].about)
				}
			}
		})
	}
	t.Run("claim then stall", func(t *testing.T) {
		base := sampleProc(t, snag.PID, "before")
		_, _, h0 := snagGauges(t, snag)
		since := eventSeq(t, snag)
		var cs []*mysqltest.Client
		for i := 0; i < 50; i++ {
			c := mysqlLogin(t, snag.Addr("claim-then-stall"))
			if err := c.WritePacket(0, queryPacket("SELECT 1")); err != nil {
				t.Fatal(err)
			}
			cs = append(cs, c)
		}
		time.Sleep(500 * time.Millisecond)
		heapLimit(t, snag, base, h0, "stalled claims", len(cs)*mysqlIdleConnBytes/1024+32<<10)
		// The client gives up: snag closes the upstream connection too.
		for _, c := range cs {
			c.Close()
		}
		for _, e := range proxyConns(t, snag, "claim-then-stall", since) {
			if errs := errorDetails(e); len(errs) > 1 {
				t.Errorf("error events %q, want at most one", errs)
			}
		}
	})
	t.Run("garbage behind a fault", func(t *testing.T) {
		// The server answers the SIGNAL that replaces a faulted statement,
		// or the ROLLBACK before it, with an OK or a result set: it ran
		// something, so the connection closes rather than guess, and the
		// client reads nothing for the statement.
		subOK := startFakeMySQL(t)
		subRows := startFakeMySQL(t, mysqltest.Step{Reply: mysqltest.Packets(1, []byte{1}, mysqltest.Column("a", mysqltest.TypeLongLong), mysqltest.TextRow("1"), mysqltest.OKTerm(mysqltest.StatusAutocommit, 0))})
		fs := map[string]*fakeMySQL{"sub-ok": subOK, "sub-rows": subRows}
		first := map[string]string{"sub-ok": "00", "sub-rows": "01"} // the reply's first byte
		p := startMySQLFakeSnag(t, map[string]string{"sub-ok": subOK.Addr(), "sub-rows": subRows.Addr()},
			`  - {name: sub, proxy: "*", match: {statement: snag_sub}, actions: [{mysql_error: {errno: 1105, message: x}}]}
  - {name: pre, proxy: "*", match: {statement: snag_pre}, actions: [{mysql_error: {errno: 1105, message: x, rollback: true}}]}
`)
		for _, proxy := range []string{"sub-ok", "sub-rows"} {
			for _, stmt := range []string{"SELECT 'snag_sub'", "SELECT 'snag_pre'"} {
				since := eventSeq(t, p)
				c := mysqlLogin(t, p.Addr(proxy))
				if err := c.WritePacket(0, queryPacket(stmt)); err != nil {
					t.Fatal(err)
				}
				if got, err := readAll(c); len(got) != 0 {
					t.Errorf("%s, %s: the client read %v, then %v; want the end of the connection", proxy, stmt, got, err)
				}
				conns := proxyConns(t, p, proxy, since)
				if len(conns) != 1 {
					t.Errorf("%s, %s: %d connections, want 1", proxy, stmt, len(conns))
				}
				for _, evs := range conns {
					want := "protocol violation: substitute was not rejected: upstream answered it with " + first[proxy]
					if errs := errorDetails(evs); len(errs) != 1 || errs[0] != want {
						t.Errorf("%s, %s: error events %q, want %q", proxy, stmt, errs, want)
					}
					n := 0
					for _, ev := range evs {
						if ev.Kind == client.KindPass || ev.Kind == client.KindFault {
							n++
							if ev.Detail != "SELECT ?" {
								t.Errorf("%s, %s: terminal event for %q", proxy, stmt, ev.Detail)
							}
						}
					}
					if n != 1 {
						t.Errorf("%s, %s: %d terminal events, want one", proxy, stmt, n)
					}
				}
				for _, cmd := range fs[proxy].commands() {
					if strings.Contains(cmd, "snag_") {
						t.Errorf("%s: the server read the faulted statement %q", proxy, cmd)
					}
				}
			}
		}
		if cmds := subOK.commands(); !slices.ContainsFunc(cmds, func(c string) bool { return strings.HasPrefix(c, "\x03SIGNAL ") }) {
			t.Errorf("the server read %q, want the SIGNAL substitute", cmds)
		}
	})
	t.Run("server closing error beside a close fault", func(t *testing.T) { closingRace(t, 100) })
	gaugesBack(t, snag, g0, fd0)
}

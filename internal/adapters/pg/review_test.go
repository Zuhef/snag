package pg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// TestPGPipelineManyFaults queues far more faulted segments than fit in
// one round trip. Every one of them must surface as the synthetic error,
// never as the substitute's own error.
func TestPGPipelineManyFaults(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	ctx := tctx(t)
	c := connect(t, e.dsn(""), pgx.QueryExecModeExec)
	const segments = 300
	p := c.PgConn().StartPipeline(ctx)
	for i := range segments {
		p.SendQueryParams("SELECT $1::int8 AS snag_inject", [][]byte{[]byte(fmt.Sprint(i))}, nil, nil, nil)
		p.SendPipelineSync()
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	syncs := 0
	for syncs < segments {
		r, err := p.GetResults()
		if err != nil {
			t.Fatal(err)
		}
		switch rr := r.(type) {
		case *pgconn.ResultReader:
			res := rr.Read()
			var pe *pgconn.PgError
			if errors.As(res.Err, &pe) {
				codes[pe.Code]++
			} else {
				codes[fmt.Sprint(res.Err)]++
			}
		case *pgconn.PipelineSync:
			syncs++
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if codes["40001"] != segments || len(codes) != 1 {
		t.Fatalf("results %v, want %d x 40001", codes, segments)
	}
	if scalar(t, ctx, c, "SELECT 3") != 3 {
		t.Fatal("after pipeline")
	}
}

// TestPGExecuteRowLimit fetches one portal in several row-limited
// Executes. The injector must be asked once per statement, not once per
// fetch, so a fault can never land in the middle of a result set.
func TestPGExecuteRowLimit(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	var calls int
	e.inj.setStatement(func(sql string, _ bool) *Fault {
		if !strings.Contains(sql, "snag_fetch") {
			return nil
		}
		calls++
		if calls > 1 {
			return serialization()
		}
		return nil
	})
	ctx := tctx(t)
	pc, err := pgconn.Connect(ctx, e.dsn(""))
	if err != nil {
		t.Fatal(err)
	}
	h, err := pc.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Conn.Close()
	_ = h.Conn.SetDeadline(time.Now().Add(10 * time.Second))
	fe := h.Frontend
	fe.Send(&pgproto3.Query{String: "BEGIN"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	expectUntilReady(t, fe, 'T')
	fe.Send(&pgproto3.Parse{Query: "SELECT g AS snag_fetch FROM generate_series(1, 5) g"})
	fe.Send(&pgproto3.Bind{DestinationPortal: "cur"})
	for range 3 {
		fe.Send(&pgproto3.Execute{Portal: "cur", MaxRows: 2})
	}
	fe.Send(&pgproto3.Sync{})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, suspended := 0, 0
	for {
		m, err := fe.Receive()
		if err != nil {
			t.Fatal(err)
		}
		switch v := m.(type) {
		case *pgproto3.DataRow:
			rows++
		case *pgproto3.PortalSuspended:
			suspended++
		case *pgproto3.ErrorResponse:
			t.Fatalf("error mid-fetch: %s %s", v.Code, v.Message)
		case *pgproto3.ReadyForQuery:
			if rows != 5 || suspended != 2 {
				t.Fatalf("rows %d suspended %d, want 5 and 2", rows, suspended)
			}
			e.inj.mu.Lock()
			n := calls
			e.inj.mu.Unlock()
			if n != 1 {
				t.Fatalf("injector asked %d times for one statement", n)
			}
			return
		}
	}
}

// expectUntilReady reads messages up to ReadyForQuery and checks its
// status.
func expectUntilReady(t *testing.T, fe *pgproto3.Frontend, status byte) {
	t.Helper()
	for {
		m, err := fe.Receive()
		if err != nil {
			t.Fatal(err)
		}
		switch v := m.(type) {
		case *pgproto3.ErrorResponse:
			t.Fatalf("unexpected error %s %s", v.Code, v.Message)
		case *pgproto3.ReadyForQuery:
			if v.TxStatus != status {
				t.Fatalf("status %c, want %c", v.TxStatus, status)
			}
			return
		}
	}
}

// TestPGCopy runs COPY in both directions through the relay with an
// active injector, then faults a COPY statement itself.
func TestPGCopy(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	ctx := tctx(t)
	table, direct := makeTable(t, e)
	c := connect(t, e.dsn(""), pgx.QueryExecModeCacheStatement)
	var in bytes.Buffer
	for i := 1; i <= 2000; i++ {
		fmt.Fprintf(&in, "%d\n", i)
	}
	tag, err := c.PgConn().CopyFrom(ctx, &in, "COPY "+table+" FROM STDIN")
	if err != nil || tag.RowsAffected() != 2000 {
		t.Fatalf("copy in: %v %v", tag, err)
	}
	var out bytes.Buffer
	if _, err := c.PgConn().CopyTo(ctx, &out, "COPY "+table+" TO STDOUT"); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 2000 {
		t.Fatalf("copy out returned %d lines", strings.Count(out.String(), "\n"))
	}
	rows, err := c.Query(ctx, "SELECT v FROM "+table+" ORDER BY v")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pgx.CollectRows(rows, pgx.RowTo[int32]); err != nil {
		t.Fatal(err)
	}
	// The COPY statement itself faulted: the client gets the error instead
	// of CopyInResponse and the connection stays usable.
	_, err = c.PgConn().CopyFrom(ctx, strings.NewReader("1\n"), "COPY "+table+" FROM STDIN /* snag_inject */")
	wantSQLState(t, err, "40001")
	if got := scalar(t, ctx, direct, "SELECT count(*) FROM "+table); got != 2000 {
		t.Fatalf("rows %d, want 2000", got)
	}
	_, err = c.Exec(ctx, "SELECT 1 AS snag_inject")
	wantSQLState(t, err, "40001")
	if scalar(t, ctx, c, "SELECT 6") != 6 {
		t.Fatal("after copy")
	}
}

// TestPGAsyncMessages checks that notifications, notices and parameter
// status messages pass through, including next to an injected error.
func TestPGAsyncMessages(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	ctx := tctx(t)
	var notices []string
	var nmu sync.Mutex
	cfg, err := pgx.ParseConfig(e.dsn(""))
	if err != nil {
		t.Fatal(err)
	}
	cfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
		nmu.Lock()
		notices = append(notices, n.Message)
		nmu.Unlock()
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	if _, err := c.Exec(ctx, "LISTEN snag_chan"); err != nil {
		t.Fatal(err)
	}
	direct := connect(t, e.directDSN(), pgx.QueryExecModeSimpleProtocol)
	if _, err := direct.Exec(ctx, "NOTIFY snag_chan, 'hello'"); err != nil {
		t.Fatal(err)
	}
	n, err := c.WaitForNotification(ctx)
	if err != nil || n.Channel != "snag_chan" || n.Payload != "hello" {
		t.Fatalf("notification %+v %v", n, err)
	}
	if _, err := c.Exec(ctx, "DO $$BEGIN RAISE NOTICE 'snag notice'; END$$"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "SELECT 1 AS snag_inject")
	wantSQLState(t, err, "40001")
	if _, err := c.Exec(ctx, "SET application_name = 'snag_app'"); err != nil {
		t.Fatal(err)
	}
	if got := c.PgConn().ParameterStatus("application_name"); got != "snag_app" {
		t.Fatalf("ParameterStatus application_name = %q", got)
	}
	nmu.Lock()
	defer nmu.Unlock()
	if len(notices) != 1 || notices[0] != "snag notice" {
		t.Fatalf("notices %q", notices)
	}
}

// captureHandler records every log record with all of its attributes.
type captureHandler struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
	h   slog.Handler
}

func newCaptureLogger() (*slog.Logger, func() string) {
	var mu sync.Mutex
	var buf bytes.Buffer
	h := &captureHandler{mu: &mu, buf: &buf}
	h.h = slog.NewTextHandler(lockedWriter{&mu, &buf}, &slog.HandlerOptions{Level: slog.LevelDebug})
	return slog.New(h), func() string { mu.Lock(); defer mu.Unlock(); return buf.String() }
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (c *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureHandler) Handle(ctx context.Context, r slog.Record) error {
	return c.h.Handle(ctx, r)
}
func (c *captureHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return &captureHandler{mu: c.mu, buf: c.buf, h: c.h.WithAttrs(a)}
}
func (c *captureHandler) WithGroup(n string) slog.Handler {
	return &captureHandler{mu: c.mu, buf: c.buf, h: c.h.WithGroup(n)}
}

// TestPGLogRedaction drives SCRAM authentication, injected faults, real
// errors and session-ending faults through a relay with a Debug logger,
// and checks that no password, SASL data or SQL text reaches the log, on
// a plaintext relay and on one that terminates client TLS.
func TestPGLogRedaction(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(tlsOn), func(t *testing.T) { testPGLogRedaction(t, tlsOn) })
	}
}

func testPGLogRedaction(t *testing.T, tlsOn bool) {
	checkGoroutines(t)
	dsn := testDSN(t)
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	logger, logged := newCaptureLogger()
	inj := &testInjector{}
	inj.setStatement(func(sql string, _ bool) *Fault {
		switch {
		case strings.Contains(sql, "snag_secret_inject"):
			return serialization()
		case strings.Contains(sql, "snag_secret_kill"):
			return &Fault{Terminate: true}
		}
		return nil
	})
	opts := Options{}
	var pool *x509.CertPool
	var sessions *tlsStates
	if tlsOn {
		opts, pool, sessions = terminateOpts(t)
	}
	opts.Logger = logger
	addr, _ := startRelay(t, net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)), inj, opts)
	e := &relayEnv{addr: addr, cfg: cfg}
	ctx := tctx(t)
	// secure makes a client config use TLS to the relay when it terminates.
	secure := func(c *pgconn.Config) {
		if pool != nil {
			c.TLSConfig, c.Fallbacks = &tls.Config{RootCAs: pool, ServerName: "localhost"}, nil
		}
	}
	pgxConnect := func(dsn string, mode pgx.QueryExecMode) (*pgx.Conn, error) {
		c, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		c.DefaultQueryExecMode = mode
		secure(&c.Config)
		return pgx.ConnectConfig(ctx, c)
	}
	for _, m := range execModes {
		c, err := pgxConnect(e.dsn(""), m.mode)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(func() { _ = c.Close(context.Background()) })
		_, err = c.Exec(ctx, "SELECT 'snag_secret_inject'")
		wantSQLState(t, err, "40001")
		_, err = c.Exec(ctx, "SELECT 'snag_secret_literal'::int")
		wantSQLState(t, err, "22P02")
		_, err = c.Exec(ctx, "SELECT 'snag_secret_kill'")
		wantSQLState(t, err, "57P01")
	}
	// A wrong password, and a framing violation after login.
	bad := strings.Replace(e.dsn(""), ":"+cfg.Password+"@", ":snag_secret_wrongpw@", 1)
	if _, err := pgxConnect(bad, pgx.QueryExecModeCacheStatement); err == nil {
		t.Fatal("wrong password accepted")
	}
	pcfg, err := pgconn.ParseConfig(e.dsn("application_name=snag_secret_app"))
	if err != nil {
		t.Fatal(err)
	}
	secure(pcfg)
	pc, err := pgconn.ConnectConfig(ctx, pcfg)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pc.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = h.Conn.Write([]byte{'Q', 0x7f, 0xff, 0xff, 0xff})
	_, _ = io.Copy(io.Discard, h.Conn)
	h.Conn.Close()
	// Let the relay finish logging the closed sessions.
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logged(), "out of bounds") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	out := logged()
	t.Logf("log:\n%s", out)
	// A client that supports channel binding but is not offered it sends
	// the "y,," header, one that does not "n,,".
	for _, secret := range []string{cfg.Password, "snag_secret", "n,,n=", "y,,n=", "c=biws", "c=eSws", "SCRAM"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log contains %q:\n%s", secret, out)
		}
	}
	if out == "" {
		t.Fatal("nothing was logged; the test would prove nothing")
	}
	// Every session ran inside TLS: one per exec mode, the wrong password
	// and the framing violation.
	if tlsOn && sessions.n() != len(execModes)+2 {
		t.Fatalf("%d TLS sessions, want %d", sessions.n(), len(execModes)+2)
	}
}

// TestUpstreamConnectTimeout bounds an upstream that accepts but never
// answers the TLS request, and a dial that never completes.
func TestUpstreamConnectTimeout(t *testing.T) {
	checkGoroutines(t)
	stuck := fakeUpstream(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	t.Run("tls-request", func(t *testing.T) {
		addr, _ := startRelay(t, stuck, nil, Options{UpstreamTLS: &tls.Config{ServerName: "localhost"}, ConnectTimeout: 300 * time.Millisecond})
		c := dialRelay(t, addr)
		start := time.Now()
		_, _ = c.Write(startupMessage("frank", "db"))
		readFatal(t, c, sqlstateConnectionFailure)
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("took %v", d)
		}
	})
	hang := func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, mode := range []ClientTLSMode{ClientTLSDeny, ClientTLSPassthrough} {
		t.Run(fmt.Sprintf("dial-mode-%d", mode), func(t *testing.T) {
			r := New(hang, nil, Options{ClientTLS: mode, ConnectTimeout: 300 * time.Millisecond})
			cs, ss := tcpPair(t)
			done := make(chan error, 1)
			go func() { done <- r.Handle(context.Background(), ss) }()
			_, _ = cs.Write(startupMessage("frank", "db"))
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Handle did not give up on a hanging dial")
			}
		})
	}
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// flakyListener fails Accept with err a few times before delegating.
type flakyListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
	err   error
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.fails > 0 {
		l.fails--
		l.mu.Unlock()
		return nil, l.err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// TestServeSurvivesFDExhaustion checks that running out of file
// descriptors pauses accepting instead of shutting the listener down.
func TestServeSurvivesFDExhaustion(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner, fails: 3,
		err: &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Server(ctx, ln, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up)
		}, nil, Options{})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Server: %v", err)
		}
	}()
	c := dialRelay(t, inner.Addr().String())
	if _, err := c.Write(startupMessage("gina", "db")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case err := <-done:
		t.Fatalf("Server gave up: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("connection not served after EMFILE")
	}
}

// TestServeListenerFailure checks that a permanently failing listener
// ends Serve promptly, together with its open sessions.
func TestServeListenerFailure(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner}
	done := make(chan error, 1)
	go func() {
		done <- Server(context.Background(), ln, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", up)
		}, nil, Options{})
	}()
	c := dialRelay(t, inner.Addr().String())
	_, _ = c.Write(startupMessage("hank", "db"))
	<-got
	ln.mu.Lock()
	ln.fails, ln.err = 1, errors.New("listener broke")
	ln.mu.Unlock()
	// Wake the blocked Accept with a second connection.
	c2 := dialRelay(t, inner.Addr().String())
	_ = c2
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "listener broke") {
			t.Fatalf("Server returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Server did not return after a listener failure with a session open")
	}
}

// TestClientStopsReading ends a session whose client half-closed and
// stopped reading while the server was still sending.
func TestClientStopsReading(t *testing.T) {
	checkGoroutines(t)
	up := fakeUpstream(t, func(c net.Conn) {
		be := pgproto3.NewBackend(c, c)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		be.Send(&pgproto3.AuthenticationOk{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := be.Flush(); err != nil {
			return
		}
		if _, err := be.Receive(); err != nil {
			return
		}
		row := &pgproto3.DataRow{Values: [][]byte{bytes.Repeat([]byte("x"), 64<<10)}}
		for {
			be.Send(row)
			if err := be.Flush(); err != nil {
				return
			}
		}
	})
	r := New(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up)
	}, nil, Options{})
	cs, ss := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- r.Handle(context.Background(), ss) }()
	fe := pgproto3.NewFrontend(cs, cs)
	_, _ = cs.Write(startupMessage("ivy", "db"))
	for range 2 {
		if _, err := fe.Receive(); err != nil {
			t.Fatal(err)
		}
	}
	fe.Send(&pgproto3.Query{String: "SELECT big"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := fe.Receive(); err != nil {
		t.Fatal(err)
	}
	// Let the socket buffers fill so the relay is blocked writing to us.
	time.Sleep(500 * time.Millisecond)
	_ = cs.(*net.TCPConn).CloseWrite()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle blocked on a client that stopped reading")
	}
}

// TestDelayEndsWithUpstream checks that a statement delay does not keep a
// session alive after the upstream went away.
func TestDelayEndsWithUpstream(t *testing.T) {
	checkGoroutines(t)
	up := fakeUpstream(t, func(c net.Conn) {
		be := pgproto3.NewBackend(c, c)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		be.Send(&pgproto3.AuthenticationOk{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		_ = be.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	inj := &testInjector{statement: func(string, bool) *Fault { return &Fault{Delay: time.Minute} }}
	r := New(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up)
	}, inj, Options{})
	cs, ss := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- r.Handle(context.Background(), ss) }()
	fe := pgproto3.NewFrontend(cs, cs)
	_, _ = cs.Write(startupMessage("jo", "db"))
	for range 2 {
		if _, err := fe.Receive(); err != nil {
			t.Fatal(err)
		}
	}
	fe.Send(&pgproto3.Query{String: "SELECT 1"})
	_ = fe.Flush()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("delay kept the session alive after the upstream closed")
	}
}

// TestSeverityNormalised checks that a lower-case severity reaches the
// client in the canonical upper-case form drivers compare against.
func TestSeverityNormalised(t *testing.T) {
	b := encodeError(ErrorSpec{Severity: "fatal", SQLState: "57P01"}, "ERROR")
	var er pgproto3.ErrorResponse
	if err := er.Decode(b[5:]); err != nil {
		t.Fatal(err)
	}
	if er.Severity != "FATAL" || er.SeverityUnlocalized != "FATAL" {
		t.Fatalf("severity %q/%q", er.Severity, er.SeverityUnlocalized)
	}
}

// TestPGSkippedSubstitutes pipelines segments in which a real error makes
// the server skip the substitute, followed by segments in which the
// substitute runs. Skipped substitutes must be forgotten, live ones must
// all surface as the synthetic error, and nothing may desynchronise.
func TestPGSkippedSubstitutes(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(matchFault(`snag_inject`))
	ctx := tctx(t)
	pc, err := pgconn.Connect(ctx, e.dsn(""))
	if err != nil {
		t.Fatal(err)
	}
	h, err := pc.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Conn.Close()
	_ = h.Conn.SetDeadline(time.Now().Add(20 * time.Second))
	fe := h.Frontend
	const skipped, live = 500, 300
	stmt := func(sql string) {
		fe.Send(&pgproto3.Parse{Query: sql})
		fe.Send(&pgproto3.Bind{})
		fe.Send(&pgproto3.Execute{})
	}
	for range skipped {
		stmt("SELECT 1/0")
		stmt("SELECT 1 AS snag_inject")
		fe.Send(&pgproto3.Sync{})
	}
	for range live {
		stmt("SELECT 1 AS snag_inject")
		fe.Send(&pgproto3.Sync{})
	}
	fe.Send(&pgproto3.Query{String: "SELECT 1 AS snag_inject"})
	fe.Send(&pgproto3.Query{String: "SELECT 42"})
	writeErr := make(chan error, 1)
	go func() { writeErr <- fe.Flush() }()
	codes := map[string]int{}
	var order []string
	ready := 0
	var last string
	for ready < skipped+live+2 {
		m, err := fe.Receive()
		if err != nil {
			t.Fatalf("after %d ReadyForQuery: %v", ready, err)
		}
		switch v := m.(type) {
		case *pgproto3.ErrorResponse:
			codes[v.Code]++
			if len(order) == 0 || order[len(order)-1] != v.Code {
				order = append(order, v.Code)
			}
		case *pgproto3.DataRow:
			last = string(v.Values[0])
		case *pgproto3.ReadyForQuery:
			ready++
			if v.TxStatus != 'I' {
				t.Fatalf("status %c after segment %d", v.TxStatus, ready)
			}
		}
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if codes["22012"] != skipped || codes["40001"] != live+1 || len(codes) != 2 {
		t.Fatalf("errors %v, want %d x 22012 and %d x 40001", codes, skipped, live+1)
	}
	if fmt.Sprint(order) != "[22012 40001]" {
		t.Fatalf("error order %v", order)
	}
	if last != "42" {
		t.Fatalf("last row %q, want 42", last)
	}
}

// TestPGTerminateEndsServerBackend checks that a Terminate fault closes
// the server side too: the backend process goes away.
func TestPGTerminateEndsServerBackend(t *testing.T) {
	checkGoroutines(t)
	e := newPGRelay(t)
	e.inj.setStatement(func(sql string, _ bool) *Fault {
		if strings.Contains(sql, "snag_kill") {
			return &Fault{Terminate: true}
		}
		return nil
	})
	ctx := tctx(t)
	c := connect(t, e.dsn(""), pgx.QueryExecModeSimpleProtocol)
	pid := scalar(t, ctx, c, "SELECT pg_backend_pid()")
	_, err := c.Exec(ctx, "SELECT 'snag_kill'")
	wantSQLState(t, err, "57P01")
	direct := connect(t, e.directDSN(), pgx.QueryExecModeSimpleProtocol)
	deadline := time.Now().Add(5 * time.Second)
	for scalar(t, ctx, direct, "SELECT count(*) FROM pg_stat_activity WHERE pid = $1", pid) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("server backend %d still alive after Terminate fault", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

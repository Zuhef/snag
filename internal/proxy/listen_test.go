package proxy

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// stubListen replaces listenTCP for the duration of the test. bind is the
// address actually bound; got receives the address Listen asked for and
// last the listener it returned.
func stubListen(t *testing.T, bind string, got *string, last *net.Listener) {
	t.Helper()
	orig := listenTCP
	t.Cleanup(func() { listenTCP = orig })
	listenTCP = func(ctx context.Context, addr string) (net.Listener, error) {
		*got = addr
		ln, err := orig(ctx, bind)
		if last != nil {
			*last = ln
		}
		return ln, err
	}
}

// TestListenLocalhostIsPinned: a "localhost" listen host is bound as
// 127.0.0.1 and never handed to the resolver, which (without a localhost
// entry in /etc/hosts, or with a hostile one) could answer 0.0.0.0.
func TestListenLocalhostIsPinned(t *testing.T) {
	for _, host := range []string{"localhost", "LocalHost"} {
		e := newEnv(t, nil)
		spec := tcpSpec("p", "127.0.0.1:1")
		spec.Listen = host + ":0"
		var got string
		stubListen(t, "127.0.0.1:0", &got, nil)
		pp, err := e.m.Prepare(spec)
		if err != nil {
			t.Fatal(err)
		}
		pp.Abort()
		if got != "127.0.0.1:0" {
			t.Fatalf("listen %s: bound %q, want 127.0.0.1:0", spec.Listen, got)
		}
	}
}

// TestListenRefusesNonLoopbackBind: whatever the listen host resolved to,
// a proxy without allow_remote never serves on a non-loopback address.
func TestListenRefusesNonLoopbackBind(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", "127.0.0.1:1")
	var got string
	var wild net.Listener
	stubListen(t, "0.0.0.0:0", &got, &wild)

	pp, err := e.m.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	err = pp.Listen()
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("Listen bound %s without allow_remote: err %v", pp.Addr(), err)
	}
	if pp.Addr() != "" {
		t.Fatalf("Addr after a refused bind = %q", pp.Addr())
	}
	if tl, ok := wild.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(time.Second)) // fail, not hang, if open
	}
	if _, err := wild.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("refused wildcard listener left open: Accept err %v", err)
	}
	pp.Abort()

	spec.AllowRemote = true
	pp, err = e.m.Prepare(spec)
	if err != nil {
		t.Fatalf("allow_remote: %v", err)
	}
	if ap, err := net.ResolveTCPAddr("tcp", pp.Addr()); err != nil || !ap.IP.IsUnspecified() {
		t.Fatalf("allow_remote bound %s (%v)", pp.Addr(), err)
	}
	pp.Abort()
}

// BoundAddrs lists a listener from its bind to its close, before Commit
// too: a bound listener can already accept connections.
func TestBoundAddrs(t *testing.T) {
	e := newEnv(t, nil)
	pp, err := e.m.Prepare(tcpSpec("p", "127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.m.BoundAddrs(); len(got) != 1 || got[0] != pp.Addr() {
		t.Fatalf("prepared: %v, want [%s]", got, pp.Addr())
	}
	pp.Abort()
	if got := e.m.BoundAddrs(); len(got) != 0 {
		t.Fatalf("aborted: %v", got)
	}
	addr := e.start(tcpSpec("q", "127.0.0.1:1"))
	if got := e.m.BoundAddrs(); len(got) != 1 || got[0] != addr {
		t.Fatalf("committed: %v, want [%s]", got, addr)
	}
	e.m.Stop("q")
	if got := e.m.BoundAddrs(); len(got) != 0 {
		t.Fatalf("stopped: %v", got)
	}
}

package otel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

func TestNewDest(t *testing.T) {
	lan := []rules.HostPort{{Host: "192.0.2.10", Port: 4318}, {Host: "collector.example", Port: 4318}, {Host: "fd00::5", Port: 4318}}
	for _, c := range []struct {
		endpoint string
		allow    []rules.HostPort
		url      string
		ips      string // "" for a resolved name
		allowed  bool
		err      string
	}{
		{"", nil, "http://127.0.0.1:4318/v1/traces", "127.0.0.1", false, ""},
		{"http://localhost:4318", nil, "http://localhost:4318/v1/traces", "127.0.0.1", false, ""},
		{"http://LocalHost:4318/", nil, "http://LocalHost:4318/v1/traces", "127.0.0.1", false, ""},
		{"http://127.0.0.2:9/custom/path", nil, "http://127.0.0.2:9/custom/path", "127.0.0.2", false, ""},
		{"http://[::1]:4318", nil, "http://[::1]:4318/v1/traces", "::1", false, ""},
		{"http://[::ffff:127.0.0.1]:4318", nil, "http://[::ffff:127.0.0.1]:4318/v1/traces", "127.0.0.1", false, ""},
		{"http://192.0.2.10:4318", nil, "", "", false, "--allow-remote-otel=192.0.2.10:4318"},
		{"http://192.0.2.10:4318", lan, "http://192.0.2.10:4318/v1/traces", "192.0.2.10", true, ""},
		{"http://[::ffff:192.0.2.10]:4318", lan, "http://[::ffff:192.0.2.10]:4318/v1/traces", "192.0.2.10", true, ""},
		{"http://192.0.2.10:4319", lan, "", "", false, "--allow-remote-otel=192.0.2.10:4319"},
		{"http://192.0.2.10", lan, "", "", false, "--allow-remote-otel=192.0.2.10:80"},
		{"http://192.168.1.10:4318", lan, "", "", false, "non-loopback endpoint refused"},
		{"http://Collector.Example:4318", lan, "http://Collector.Example:4318/v1/traces", "", true, ""},
		{"http://other.example:4318", lan, "", "", false, "--allow-remote-otel=other.example:4318"},
		{"http://[fd00::5]:4318", lan, "http://[fd00::5]:4318/v1/traces", "fd00::5", true, ""},
		{"http://[fd00::5]:4318", nil, "", "", false, "--allow-remote-otel=[fd00::5]:4318"},
		{"http://169.254.169.254:4318", []rules.HostPort{{Host: "169.254.169.254", Port: 4318}}, "", "", false, "address class"},
		{"http://[::ffff:169.254.169.254]:4318", nil, "", "", false, "address class"},
		{"http://0.0.0.0:4318", nil, "", "", false, "address class"},
		{"https://127.0.0.1:4318", nil, "", "", false, "http://"},
	} {
		d, err := newDest(c.endpoint, c.allow)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v, want %q", c.endpoint, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.endpoint, err)
			continue
		}
		ips := ""
		if len(d.ips) == 1 {
			ips = d.ips[0].String()
		}
		if d.url != c.url || ips != c.ips || d.allowed != c.allowed || len(d.ips) > 1 {
			t.Errorf("%s: %+v", c.endpoint, d)
		}
	}
}

// fakeConn is a connection with chosen addresses.
type fakeConn struct {
	net.Conn
	local, remote string
}

func (c *fakeConn) LocalAddr() net.Addr  { return addrString(c.local) }
func (c *fakeConn) RemoteAddr() net.Addr { return addrString(c.remote) }

type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

// dialHarness records what the exporter resolves and dials; dialled
// connections report peer as their remote address (by default the address
// dialled).
type dialHarness struct {
	x        *Exporter
	resolved atomic.Int32
	dialled  []string
	peer     string
	local    string
	answer   []netip.Addr
}

func newDialHarness(t *testing.T) *dialHarness {
	h := &dialHarness{x: NewExporter(ExporterOptions{}), local: "127.0.0.1:50000"}
	h.x.resolve = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		h.resolved.Add(1)
		if network != "ip" {
			t.Errorf("resolve network %q", network)
		}
		return h.answer, nil
	}
	h.x.dialer = func(_ context.Context, network, addr string) (net.Conn, error) {
		h.dialled = append(h.dialled, addr)
		a, b := net.Pipe()
		b.Close()
		peer := h.peer
		if peer == "" {
			peer = addr
		}
		return &fakeConn{Conn: a, local: h.local, remote: peer}, nil
	}
	return h
}

func (h *dialHarness) dial(t *testing.T, endpoint string, allow ...rules.HostPort) error {
	t.Helper()
	d, err := newDest(endpoint, allow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := h.x.dial(context.Background(), d)
	if c != nil {
		c.Close()
	}
	return err
}

func policyClass(err error) string {
	var pe *policyError
	if errors.As(err, &pe) {
		return pe.class
	}
	return ""
}

func TestDialLocalhostWithoutLookup(t *testing.T) {
	h := newDialHarness(t)
	if err := h.dial(t, "http://localhost:4318"); err != nil {
		t.Fatal(err)
	}
	if h.resolved.Load() != 0 || len(h.dialled) != 1 || h.dialled[0] != "127.0.0.1:4318" {
		t.Fatalf("resolved %d, dialled %v", h.resolved.Load(), h.dialled)
	}
	// A real listener on 127.0.0.1 gets the connection, whatever ::1 holds.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	x := NewExporter(ExporterOptions{})
	x.resolve = nil // a lookup would panic
	port := ln.Addr().(*net.TCPAddr).Port
	d, err := newDest("http://localhost:"+strconv.Itoa(port), nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x.dial(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != ln.Addr().String() {
		t.Fatalf("connected to %s", got)
	}
}

func TestDialLiterals(t *testing.T) {
	allow := rules.HostPort{Host: "192.0.2.10", Port: 4318}
	for _, c := range []struct {
		endpoint string
		allow    []rules.HostPort
		dialled  string
	}{
		{"http://127.0.0.2:4318", nil, "127.0.0.2:4318"},
		{"http://[::1]:4318", nil, "[::1]:4318"},
		{"http://192.0.2.10:4318", []rules.HostPort{allow}, "192.0.2.10:4318"},
		{"http://[::ffff:192.0.2.10]:4318", []rules.HostPort{allow}, "192.0.2.10:4318"},
	} {
		h := newDialHarness(t)
		if err := h.dial(t, c.endpoint, c.allow...); err != nil {
			t.Errorf("%s: %v", c.endpoint, err)
			continue
		}
		if h.resolved.Load() != 0 || len(h.dialled) != 1 || h.dialled[0] != c.dialled {
			t.Errorf("%s: resolved %d, dialled %v", c.endpoint, h.resolved.Load(), h.dialled)
		}
	}
}

// An allowed DNS name is resolved at dial time; forbidden addresses,
// mapped ones included, are dropped before dialling.
func TestDialResolved(t *testing.T) {
	allow := rules.HostPort{Host: "collector.example", Port: 4318}
	for _, c := range []struct {
		answer  []string
		dialled []string
		class   string
	}{
		{[]string{"192.0.2.20"}, []string{"192.0.2.20:4318"}, ""},
		{[]string{"::ffff:192.0.2.20"}, []string{"192.0.2.20:4318"}, ""},
		{[]string{"169.254.169.254"}, nil, "address class"},
		{[]string{"::ffff:169.254.169.254"}, nil, "address class"},
		{[]string{"::ffff:0.0.0.0"}, nil, "address class"},
		{[]string{"::ffff:0.1.2.3"}, nil, "address class"},
		{[]string{"::ffff:255.255.255.255"}, nil, "address class"},
		{[]string{"0.0.0.0", "::", "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255"}, nil, "address class"},
		{[]string{"169.254.169.254", "::ffff:0.0.0.0", "192.0.2.20"}, []string{"192.0.2.20:4318"}, ""},
		// A zoned answer is dropped even outside link-local space.
		{[]string{"fd00::5%eth0"}, nil, "address class"},
	} {
		h := newDialHarness(t)
		for _, a := range c.answer {
			h.answer = append(h.answer, netip.MustParseAddr(a))
		}
		err := h.dial(t, "http://collector.example:4318", allow)
		if got := policyClass(err); got != c.class || c.class == "" && err != nil {
			t.Errorf("%v: err %v", c.answer, err)
		}
		if h.resolved.Load() != 1 || strings.Join(h.dialled, ",") != strings.Join(c.dialled, ",") {
			t.Errorf("%v: resolved %d, dialled %v", c.answer, h.resolved.Load(), h.dialled)
		}
	}
}

// The peer of a new connection is checked again: a dialer that lands
// elsewhere is refused.
func TestDialPeerCheck(t *testing.T) {
	lit := rules.HostPort{Host: "192.0.2.10", Port: 4318}
	name := rules.HostPort{Host: "collector.example", Port: 4318}
	for _, c := range []struct {
		endpoint string
		allow    rules.HostPort
		peer     string
		ok       bool
	}{
		{"http://127.0.0.1:4318", rules.HostPort{}, "127.0.0.9:4318", true},
		{"http://127.0.0.1:4318", rules.HostPort{}, "[::ffff:127.0.0.1]:4318", true},
		{"http://127.0.0.1:4318", rules.HostPort{}, "192.0.2.10:4318", false},
		{"http://127.0.0.1:4318", rules.HostPort{}, "127.0.0.1:4319", false},
		{"http://localhost:4318", rules.HostPort{}, "[::ffff:192.0.2.1]:4318", false},
		{"http://192.0.2.10:4318", lit, "192.0.2.10:4318", true},
		{"http://192.0.2.10:4318", lit, "[::ffff:192.0.2.10]:4318", true},
		{"http://192.0.2.10:4318", lit, "192.0.2.99:4318", false},
		{"http://192.0.2.10:4318", lit, "127.0.0.1:4318", false},
		{"http://collector.example:4318", name, "192.0.2.20:4318", true},
		{"http://collector.example:4318", name, "192.0.2.21:4318", false},
		{"http://collector.example:4318", name, "[::ffff:169.254.169.254]:4318", false},
		{"http://collector.example:4318", name, "not an address", false},
	} {
		h := newDialHarness(t)
		h.answer = []netip.Addr{netip.MustParseAddr("192.0.2.20")}
		h.peer = c.peer
		var allow []rules.HostPort
		if c.allow.Host != "" {
			allow = append(allow, c.allow)
		}
		err := h.dial(t, c.endpoint, allow...)
		if c.ok != (err == nil) || !c.ok && policyClass(err) != "peer refused" {
			t.Errorf("%s via %s: err %v", c.endpoint, c.peer, err)
		}
	}
}

// snag's own proxy listeners are refused at dial time: an exact match, or
// a wildcard bind reached through loopback or this host's own address.
func TestDialOwnListener(t *testing.T) {
	lit := rules.HostPort{Host: "192.0.2.10", Port: 4318}
	for _, c := range []struct {
		endpoint string
		allow    []rules.HostPort
		local    string
		own      []string
		refused  bool
	}{
		{"http://127.0.0.1:4318", nil, "127.0.0.1:5000", []string{"127.0.0.1:4318"}, true},
		{"http://127.0.0.1:4318", nil, "127.0.0.1:5000", []string{"0.0.0.0:4318"}, true},
		{"http://127.0.0.1:4318", nil, "127.0.0.1:5000", []string{"[::]:4318"}, true},
		// Any loopback peer reaches a wildcard bind, whatever the local address.
		{"http://127.0.0.2:4318", nil, "127.0.0.1:5000", []string{"0.0.0.0:4318"}, true},
		{"http://[::1]:4318", nil, "[::1]:5000", []string{"[::]:4318"}, true},
		{"http://127.0.0.1:4318", nil, "127.0.0.1:5000", []string{"[::ffff:127.0.0.1]:4318"}, true},
		{"http://127.0.0.1:4318", nil, "127.0.0.1:5000", []string{"0.0.0.0:4319", "127.0.0.2:4318"}, false},
		{"http://192.0.2.10:4318", []rules.HostPort{lit}, "192.0.2.10:5000", []string{"0.0.0.0:4318"}, true},
		{"http://192.0.2.10:4318", []rules.HostPort{lit}, "192.0.2.77:5000", []string{"0.0.0.0:4318"}, false},
		{"http://192.0.2.10:4318", []rules.HostPort{lit}, "192.0.2.77:5000", []string{"192.0.2.10:4318"}, true},
	} {
		h := newDialHarness(t)
		h.local = c.local
		var own []netip.AddrPort
		for _, o := range c.own {
			own = append(own, netip.MustParseAddrPort(o))
		}
		h.x.ownAddrs = func() []netip.AddrPort { return own }
		err := h.dial(t, c.endpoint, c.allow...)
		if c.refused != (err != nil) || c.refused && policyClass(err) != "own listener" {
			t.Errorf("%s with %v from %s: err %v", c.endpoint, c.own, c.local, err)
		}
	}
}

package otel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/zuhef/snag/internal/rules"
)

// Failure classes of an export. They are the whole of what status, metrics
// and the log say about a failure: nothing a collector or the network
// wrote is passed on.
const (
	classRefused      = "connection refused"
	classConnFailed   = "connection failed"
	classTimeout      = "timeout"
	classRedirect     = "redirect"
	classPeerRefused  = "peer refused"
	classOwnListener  = "own listener"
	classAddressClass = "address class"
)

// policyError is a dial the destination policy stopped. It is not
// retried, and it puts the exporter in state refused.
type policyError struct{ class string }

func (e *policyError) Error() string { return "otel: export refused: " + e.class }

// dest is an export destination checked against the policy: where batches
// are posted and which addresses a connection may reach.
type dest struct {
	url  string // the endpoint with /v1/traces for an empty path
	host string // lowercase DNS name or canonical IP literal
	port uint16
	// ips are the addresses to dial: 127.0.0.1 for localhost, the literal
	// for an IP host; nil for an allowed DNS name, resolved per dial.
	ips []netip.Addr
	// allowed is set when an allowlist entry matched; without it every
	// address is loopback.
	allowed bool
}

// newDest checks endpoint, a URL rules.Validate accepted, against the
// destination policy: without an entry of allow naming its host and port,
// the host must be localhost or a loopback literal. It does no I/O.
func newDest(endpoint string, allow []rules.HostPort) (*dest, error) {
	if endpoint == "" {
		endpoint = rules.DefaultOTelEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return nil, errors.New("must be an http:// URL")
	}
	port := 80
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return nil, errors.New("port must be 1..65535")
		}
	}
	d := &dest{host: strings.ToLower(u.Hostname()), port: uint16(port)}
	a, err := netip.ParseAddr(d.host)
	literal := err == nil
	if literal {
		if a = a.Unmap(); rules.ForbiddenAddr(a) || a.Zone() != "" {
			return nil, errors.New("address class not allowed")
		}
		d.host, d.ips = a.String(), []netip.Addr{a}
	} else if d.host == "localhost" {
		d.ips = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	for _, h := range allow {
		if h.Host == d.host && h.Port == port {
			d.allowed = true
		}
	}
	if !d.allowed && (d.ips == nil || !d.ips[0].IsLoopback()) {
		return nil, errors.New("non-loopback endpoint refused; start snag with --allow-remote-otel=" +
			net.JoinHostPort(d.host, strconv.Itoa(port)) + " to allow this destination")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	}
	d.url = u.String()
	return d, nil
}

// CheckDestination reports why export to endpoint is refused under the
// allowlist, or nil. It does no I/O.
func CheckDestination(endpoint string, allow []rules.HostPort) error {
	_, err := newDest(endpoint, allow)
	return err
}

// newTransport is the transport of one destination. It never reads proxy
// settings from the environment, never follows redirects (the client
// does that), and dials only what the policy allows.
func (x *Exporter) newTransport(d *dest) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		// The addr argument is ignored: the destination was checked when
		// it was configured and is dialled as checked.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return x.dial(ctx, d) },
		// Every request dials, so every connection gets the checks of dial:
		// a pooled one would skip them for later batches.
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
		DisableCompression:     true,
		MaxResponseHeaderBytes: MaxResponseBytes,
	}
}

// attemptKey carries an attempt's context to dial: net/http detaches a dial
// from the request's cancellation, so dial ends it with the attempt.
type attemptKey struct{}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// dial connects to d. An allowed DNS name is resolved here; addresses in a
// forbidden class are dropped. The connection is then checked: its peer
// must be one of the addresses dialled (loopback without an allowlist
// entry), never forbidden, and never one of snag's own proxy listeners.
func (x *Exporter) dial(ctx context.Context, d *dest) (net.Conn, error) {
	if actx, ok := ctx.Value(attemptKey{}).(context.Context); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(actx, cancel)()
	}
	ips := d.ips
	if ips == nil {
		found, err := x.resolve(ctx, "ip", d.host)
		if err != nil {
			return nil, err
		}
		for _, a := range found {
			if a = a.Unmap(); !rules.ForbiddenAddr(a) && a.Zone() == "" {
				ips = append(ips, a)
			}
		}
		if len(ips) == 0 {
			return nil, &policyError{classAddressClass}
		}
	}
	var last error
	for _, a := range ips {
		c, err := x.dialer(ctx, "tcp", netip.AddrPortFrom(a, d.port).String())
		if err != nil {
			last = err
			continue
		}
		if err := x.checkConn(c, d, ips); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
	return nil, last
}

// checkConn checks a new connection's peer (see dial).
func (x *Exporter) checkConn(c net.Conn, d *dest, ips []netip.Addr) error {
	peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return &policyError{classPeerRefused}
	}
	pa := peer.Addr().Unmap()
	switch {
	case rules.ForbiddenAddr(pa), peer.Port() != d.port,
		!d.allowed && !pa.IsLoopback(),
		d.allowed && !slices.Contains(ips, pa):
		return &policyError{classPeerRefused}
	}
	if x.ownAddrs == nil {
		return nil
	}
	var local netip.Addr
	if l, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil {
		local = l.Addr().Unmap()
	}
	for _, b := range x.ownAddrs() {
		ba := b.Addr().Unmap()
		if b.Port() == peer.Port() && (ba == pa || ba.IsUnspecified() && (pa.IsLoopback() || pa == local)) {
			return &policyError{classOwnListener}
		}
	}
	return nil
}

package adapter

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/l4"
	"github.com/zuhef/snag/internal/localca"
)

// ClientHandshakeLimit bounds a client TLS handshake. It equals the time a
// plaintext HTTP client gets to send its request header.
const ClientHandshakeLimit = 30 * time.Second

// HelloConn is the conn ServerHandshake gives tls.Server. HelloHook marks
// it when a complete ClientHello arrived and records the cleaned SNI, and
// it counts the bytes read, so a failed handshake can be told apart from
// a port probe.
type HelloConn struct {
	net.Conn
	read      atomic.Int64
	helloSeen atomic.Bool
	sni       atomic.Pointer[string]
	// tail holds the last bytes read (tailN of them). The TLS library
	// serializes reads, and the classifier runs after the handshake in the
	// goroutine that read them.
	tail  [7]byte
	tailN int
}

// Read counts the bytes it returns and keeps the last of them.
func (hc *HelloConn) Read(p []byte) (int, error) {
	n, err := hc.Conn.Read(p)
	hc.read.Add(int64(n))
	b := p[:n]
	if len(b) >= len(hc.tail) {
		hc.tailN = copy(hc.tail[:], b[len(b)-len(hc.tail):])
	} else if len(b) > 0 {
		keep := min(hc.tailN, len(hc.tail)-len(b))
		copy(hc.tail[:], hc.tail[hc.tailN-keep:hc.tailN])
		hc.tailN = keep + copy(hc.tail[keep:], b)
	}
	return n, err
}

// plainAlert returns the alert of the last record read when it is a fatal
// alert sent unencrypted (7 bytes: type 21, version 3.x, length 2, level
// 2, description). OpenSSL clients send their alert that way when they
// reject the certificate in a TLS 1.3 handshake, where the server already
// expects encrypted records and reports only a bad record MAC.
func (hc *HelloConn) plainAlert() (tls.AlertError, bool) {
	t := hc.tail
	if hc.tailN != len(t) || t[0] != 21 || t[1] != 3 || t[3] != 0 || t[4] != 2 || t[5] != 2 {
		return 0, false
	}
	return tls.AlertError(t[6]), true
}

// SNI is the cleaned server_name of the ClientHello, "" before one
// arrived or when it had none.
func (hc *HelloConn) SNI() string {
	if p := hc.sni.Load(); p != nil {
		return *p
	}
	return ""
}

// HelloHook is the GetConfigForClient of every client TLS config snag
// serves. It runs before version and ALPN negotiation, so those failures
// still know the ClientHello and its SNI. It changes no setting.
func HelloHook(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if hc, ok := hello.Conn.(*HelloConn); ok {
		sni := cleanSNI(hello.ServerName)
		hc.sni.Store(&sni)
		hc.helloSeen.Store(true)
	}
	return nil, nil
}

// ServerHandshake runs the server side of a client TLS handshake on raw,
// bounded by ClientHandshakeLimit through a context derived from parent;
// it sets no conn deadline itself (the pg and mysql relays keep their
// startup read deadline armed, which also bounds it). When the context ends, the TLS library closes
// raw; on any other failure raw stays open, so the caller can still answer
// a plaintext client. When parent is done the error is parent.Err(), which
// tells a shutdown apart from a slow client.
func ServerHandshake(parent context.Context, raw net.Conn, cfg *tls.Config) (*tls.Conn, *HelloConn, error) {
	hc := &HelloConn{Conn: raw}
	tc := tls.Server(hc, cfg)
	ctx, cancel := context.WithTimeout(parent, ClientHandshakeLimit)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		if perr := parent.Err(); perr != nil {
			return nil, hc, perr
		}
		return nil, hc, err
	}
	return tc, hc, nil
}

// TLSInfoFrom builds the per-connection TLSInfo of a completed handshake.
// It is never written afterwards, so concurrent requests of the connection
// may share it.
func TLSInfoFrom(cs tls.ConnectionState) *events.TLSInfo {
	ti := &events.TLSInfo{
		Version: strings.TrimPrefix(tls.VersionName(cs.Version), "TLS "),
		ALPN:    cs.NegotiatedProtocol,
		SNI:     cleanSNI(cs.ServerName),
		Resumed: cs.DidResume,
	}
	if len(cs.VerifiedChains) > 0 && len(cs.PeerCertificates) > 0 {
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		ti.ClientCert = hex.EncodeToString(sum[:])
	}
	return ti
}

// cleanSNI keeps the characters of an ASCII host name (letters, digits,
// '.', '-' and '_'), replaces every other character and each byte of
// invalid UTF-8 in a client's server_name with '?', so a peer cannot make
// it read as more Detail text, and cuts it to events.MaxSNIBytes. RFC 6066
// sends internationalized names as A-labels, so a real name is unchanged.
func cleanSNI(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !hostChar(r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > events.MaxSNIBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hostChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
}

// Classes of a failed client handshake, as published in the Detail.
const (
	classTimeout       = "timeout"
	classNotTLS        = "not TLS"
	classRejected      = "client rejected the certificate (does it trust the snag CA?)"
	classALPN          = "no common application protocol (ALPN)"
	classVersion       = "no common TLS version or cipher suite"
	classCertRequired  = "client certificate required"
	classCertUntrusted = "client certificate not trusted"
	classCAExpired     = "local CA expired"
	classCAUnavailable = "local CA unavailable"
	classClosed        = "connection closed"
	classOther         = "other"

	l4ActiveSuffix = " (an L4 fault was active on this connection)"
)

// remoteAlertClass maps the text of an alert the client sent to a class.
var remoteAlertClass = map[string]string{
	tls.AlertError(42).Error():  classRejected, // bad_certificate
	tls.AlertError(46).Error():  classRejected, // certificate_unknown
	tls.AlertError(48).Error():  classRejected, // unknown_ca
	tls.AlertError(120).Error(): classALPN,     // no_application_protocol
	tls.AlertError(70).Error():  classVersion,  // protocol_version
	tls.AlertError(71).Error():  classVersion,  // insufficient_security
	tls.AlertError(40).Error():  classVersion,  // handshake_failure
}

// localFailures maps the errors crypto/tls returns, untyped, when the
// server refuses a ClientHello or a client certificate.
var localFailures = []struct{ prefix, class string }{
	{"tls: client requested unsupported application protocols", classALPN},
	{"tls: client offered only unsupported versions", classVersion},
	{"tls: no cipher suite supported by both client and server", classVersion},
	{"tls: no key exchanges supported by both client and server", classVersion},
	{"tls: client didn't provide a certificate", classCertRequired},
}

// ClassifyClientHandshake returns the class of a failed client handshake
// (err from ServerHandshake on raw), or "" when no event must be
// published: an L4 fault ended the conn (the manager reported it), the
// handshake was cancelled, or the client sent nothing and hung up, or
// stayed silent with no L4 fault active (a port probe or a pool closing a
// fresh conn).
func ClassifyClientHandshake(err error, raw net.Conn, hc *HelloConn) string {
	if err == nil || L4FaultEnded(raw) || errors.Is(err, context.Canceled) {
		return ""
	}
	seen := hc.helloSeen.Load()
	timeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
	sc, ok := raw.(interface{ Stats() l4.Stats })
	shaped := ok && sc.Stats().Faults != (l4.FaultCounts{})
	// Bytes held by an L4 fault are not read yet, so a silent client under
	// one still gets its timeout event.
	if !seen && hc.read.Load() == 0 && (ClientHangup(err) || timeout && !shaped) {
		return ""
	}
	// The leaf has expired and the CA cannot renew it (GetCertificate).
	switch {
	case errors.Is(err, localca.ErrCAExpired):
		return classCAExpired
	case errors.Is(err, localca.ErrCAUnavailable):
		return classCAUnavailable
	}
	if timeout {
		if shaped {
			return classTimeout + l4ActiveSuffix
		}
		return classTimeout
	}
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		switch {
		case rhe.Msg == "unsupported SSLv2 handshake received":
			return classVersion
		case !seen:
			return classNotTLS
		}
		return classOther
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil {
		if c, ok := remoteAlertClass[oe.Err.Error()]; ok {
			return c
		}
		return classOther
	}
	if errors.As(err, &oe) && oe.Op == "local error" && oe.Err != nil && oe.Err.Error() == tls.AlertError(20).Error() {
		if a, ok := hc.plainAlert(); ok {
			if c, ok := remoteAlertClass[a.Error()]; ok {
				return c
			}
		}
	}
	var cve *tls.CertificateVerificationError
	if errors.As(err, &cve) {
		return classCertUntrusted
	}
	if ClientHangup(err) {
		return classClosed
	}
	msg := err.Error()
	for _, f := range localFailures {
		if strings.HasPrefix(msg, f.prefix) {
			return f.class
		}
	}
	return classOther
}

// ClientHandshakeError reports a failed client TLS handshake by its class
// only, never with the TLS library's text. An empty Class means no event
// must be published.
type ClientHandshakeError struct{ Class, SNI string }

// Error is the Detail of the handshake's error event.
func (e *ClientHandshakeError) Error() string {
	d := "client TLS handshake failed: " + e.Class
	if e.SNI != "" {
		d += " (sni=" + e.SNI + ")"
	}
	return d
}

package grpcx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// gRPC status codes used by the adapter.
const (
	codeCanceled         = 1
	codeUnknown          = 2
	codeDeadlineExceeded = 4
	codeUnimplemented    = 12
	codeInternal         = 13
	codeUnavailable      = 14
	codeUnauthenticated  = 16
	codePermissionDenied = 7
)

// splitMethod splits a gRPC request path "/pkg.Service/Method" into its
// service and method. ok is false when the path does not have that shape.
func splitMethod(path string) (service, method string, ok bool) {
	if len(path) < 4 || path[0] != '/' {
		return "", "", false
	}
	rest := path[1:]
	i := strings.LastIndexByte(rest, '/')
	if i <= 0 || i == len(rest)-1 {
		return "", "", false
	}
	return rest[:i], rest[i+1:], true
}

// isGRPCContentType reports whether ct is application/grpc or
// application/grpc+<subtype> / application/grpc;<params>.
func isGRPCContentType(ct string) bool {
	const base = "application/grpc"
	if len(ct) < len(base) || !strings.EqualFold(ct[:len(base)], base) {
		return false
	}
	if len(ct) == len(base) {
		return true
	}
	switch ct[len(base)] {
	case '+', ';':
		return true
	}
	return false
}

// maxTimeout bounds a parsed grpc-timeout so that adding it to a time
// cannot overflow.
const maxTimeout = time.Duration(math.MaxInt64 / 4)

// parseTimeout parses a grpc-timeout header value: 1 to 8 ASCII digits
// followed by a unit (H, M, S, m, u, n). Values that would overflow are
// clamped to maxTimeout.
func parseTimeout(v string) (time.Duration, bool) {
	if len(v) < 2 || len(v) > 9 {
		return 0, false
	}
	var unit time.Duration
	switch v[len(v)-1] {
	case 'H':
		unit = time.Hour
	case 'M':
		unit = time.Minute
	case 'S':
		unit = time.Second
	case 'm':
		unit = time.Millisecond
	case 'u':
		unit = time.Microsecond
	case 'n':
		unit = time.Nanosecond
	default:
		return 0, false
	}
	var n int64
	for i := 0; i < len(v)-1; i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	if n > int64(maxTimeout/unit) {
		return maxTimeout, true
	}
	return time.Duration(n) * unit, true
}

// encodeMessage percent-encodes a grpc-message value as the gRPC HTTP/2
// spec requires: bytes outside printable ASCII (0x20..0x7E) and '%' are
// written as %XX.
func encodeMessage(s string) string {
	const hex = "0123456789ABCDEF"
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7E || c == '%' {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xF])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// parseStatus parses a grpc-status value. ok is false when it is absent
// or not a non-negative integer.
func parseStatus(v string) (int, bool) {
	if v == "" || len(v) > 9 {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// codeFromHTTP maps the HTTP status of a response without grpc-status to
// the code a gRPC client reports, as specified in gRPC's
// http-grpc-status-mapping.
func codeFromHTTP(status int) int {
	switch status {
	case http.StatusBadRequest:
		return codeInternal
	case http.StatusUnauthorized:
		return codeUnauthenticated
	case http.StatusForbidden:
		return codePermissionDenied
	case http.StatusNotFound:
		return codeUnimplemented
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return codeUnavailable
	}
	return codeUnknown
}

// hopHeaders are connection-specific headers that are never forwarded
// in either direction (HTTP/2 forbids them).
var hopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Connection",
	"Transfer-Encoding",
	"Upgrade",
	"Trailer",
	"Content-Length",
}

// isHopHeader reports whether name (any case) is a hop-by-hop header or
// one the adapter manages itself.
func isHopHeader(name string) bool {
	for _, h := range hopHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return strings.EqualFold(name, "Te")
}

// copyHeader copies src into dst, leaving out hop-by-hop headers and the
// headers listed in a Connection header.
func copyHeader(dst, src http.Header) {
	var conn []string
	for _, v := range src.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				conn = append(conn, f)
			}
		}
	}
	for k, vv := range src {
		if isHopHeader(k) {
			continue
		}
		skip := false
		for _, c := range conn {
			if strings.EqualFold(c, k) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		dst[k] = append([]string(nil), vv...)
	}
}

// upstreamClass describes an upstream error by class. It never includes
// the error text, which can quote addresses or bytes of the upstream's
// response.
func upstreamClass(err error) string {
	var (
		hostErr  x509.HostnameError
		authErr  x509.UnknownAuthorityError
		certErr  x509.CertificateInvalidError
		verErr   *tls.CertificateVerificationError
		recErr   tls.RecordHeaderError
		alertErr tls.AlertError
		dnsErr   *net.DNSError
		netErr   net.Error
	)
	switch {
	case errors.As(err, &hostErr):
		return "TLS certificate does not match the server name"
	case errors.As(err, &authErr):
		return "TLS certificate signed by an unknown authority"
	case errors.As(err, &certErr), errors.As(err, &verErr):
		return "TLS certificate verification failed"
	case errors.As(err, &recErr):
		return "TLS handshake failed (upstream did not answer with TLS)"
	case errors.As(err, &alertErr):
		return "TLS handshake failed (alert)"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EPIPE):
		return "broken pipe"
	case errors.As(err, &dnsErr):
		return "name resolution failed"
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "connection closed unexpectedly"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "stream error"):
		return "stream reset"
	case strings.Contains(err.Error(), "GOAWAY"), strings.Contains(err.Error(), "goaway"):
		return "connection going away"
	}
	return "request failed"
}

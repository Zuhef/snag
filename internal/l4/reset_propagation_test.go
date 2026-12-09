package l4

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"
)

// readUntilErr reads c until an error and returns the bytes read and the
// error that ended the read (nil for a clean EOF).
// A read timeout is returned as is.
func readUntilErr(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	return io.ReadAll(c)
}

// TestPipePropagatesUpstreamReset checks that an upstream that aborts the
// connection with a reset is seen by the client as a reset, after the
// bytes the upstream sent before it, and not as a clean end of stream.
// With latency the queued bytes are delivered first, as before a FIN.
func TestPipePropagatesUpstreamReset(t *testing.T) {
	const size = 50000
	payload := bytes.Repeat([]byte("snag"), size/4)
	for _, tc := range []struct {
		name string
		src  Static
	}{
		{"plain", Static{}},
		{"latency", Static{Down: DirParams{LatencyMS: 200}}},
		{"bandwidth", Static{Down: DirParams{BandwidthKbps: 4000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, tc.src, Options{}, func(c net.Conn) {
				if _, err := c.Write(payload); err != nil {
					return
				}
				time.Sleep(50 * time.Millisecond)
				_ = c.(*net.TCPConn).SetLinger(0)
			})
			c := h.dial()
			got, err := readUntilErr(c)
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("client read %d bytes, err %v; want the %d bytes and ECONNRESET", len(got), err, size)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("client read %d bytes before the reset, want the %d bytes sent before it", len(got), size)
			}
			r := h.result()
			if r.stats.End != EndError || !errors.Is(r.err, syscall.ECONNRESET) {
				t.Fatalf("relay ended with %q, err %v; want %q with ECONNRESET", r.stats.End, r.err, EndError)
			}
		})
	}
}

// TestPipePropagatesClientReset is the mirror case: a client reset is seen
// by the upstream as a reset, after the bytes the client sent before it.
func TestPipePropagatesClientReset(t *testing.T) {
	const size = 1000
	payload := bytes.Repeat([]byte("x"), size)
	for _, tc := range []struct {
		name string
		src  Static
	}{
		{"plain", Static{}},
		{"latency", Static{Up: DirParams{LatencyMS: 200}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type res struct {
				got []byte
				err error
			}
			seen := make(chan res, 1)
			h := newHarness(t, tc.src, Options{}, func(c net.Conn) {
				got, err := readUntilErr(c)
				seen <- res{got, err}
			})
			c := h.dial()
			if _, err := c.Write(payload); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			_ = c.SetLinger(0)
			_ = c.Close()
			var r res
			select {
			case r = <-seen:
			case <-time.After(10 * time.Second):
				t.Fatal("upstream did not see the end of the connection")
			}
			if !errors.Is(r.err, syscall.ECONNRESET) {
				t.Fatalf("upstream read %d bytes, err %v; want the %d bytes and ECONNRESET", len(r.got), r.err, size)
			}
			if !bytes.Equal(r.got, payload) {
				t.Fatalf("upstream read %d bytes before the reset, want the %d bytes sent before it", len(r.got), size)
			}
			pr := h.result()
			if pr.stats.End != EndError || !errors.Is(pr.err, syscall.ECONNRESET) {
				t.Fatalf("relay ended with %q, err %v; want %q with ECONNRESET", pr.stats.End, pr.err, EndError)
			}
		})
	}
}

// TestPipeUpstreamResetWithQueuedUpload checks that client bytes still
// queued for an upstream that reset do not cut the forwarding of the
// abort short: their failed write leaves the bytes the upstream sent
// before its reset on their way to the client, which then sees the reset.
func TestPipeUpstreamResetWithQueuedUpload(t *testing.T) {
	src := Static{Up: DirParams{LatencyMS: 100}, Down: DirParams{LatencyMS: 200}}
	h := newHarness(t, src, Options{}, func(c net.Conn) {
		go func() { _, _ = io.Copy(io.Discard, c) }()
		_, _ = c.Write([]byte("hello"))
		time.Sleep(50 * time.Millisecond)
		_ = c.(*net.TCPConn).SetLinger(0)
	})
	c := h.dial()
	// The upload reaches the upstream about 50ms after its reset.
	for range 4 {
		if _, err := c.Write(make([]byte, 1024)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, err := readUntilErr(c)
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client read %q, err %v; want hello and ECONNRESET", got, err)
	}
	if string(got) != "hello" {
		t.Fatalf("client read %q before the reset, want hello", got)
	}
	r := h.result()
	if r.stats.End != EndError || !errors.Is(r.err, syscall.ECONNRESET) {
		t.Fatalf("relay ended with %q, err %v; want %q with ECONNRESET", r.stats.End, r.err, EndError)
	}
}

// tlsServerConfig returns a TLS server config with a fresh self-signed
// certificate for 127.0.0.1.
func tlsServerConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "l4 test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// TestPipePropagatesClientResetToTLSUpstream checks that a client reset is
// forwarded to a TLS upstream as a reset too: closing the *tls.Conn must
// not send a close_notify first, which the upstream reads as a clean end.
func TestPipePropagatesClientResetToTLSUpstream(t *testing.T) {
	const size = 1000
	payload := bytes.Repeat([]byte("x"), size)
	upLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsServerConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	type res struct {
		got []byte
		err error
	}
	seen := make(chan res, 1)
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			seen <- res{err: err}
			return
		}
		defer c.Close()
		got, err := readUntilErr(c)
		seen <- res{got, err}
	}()
	proxyLn := listen(t)
	defer proxyLn.Close()
	piped := make(chan pipeResult, 1)
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			piped <- pipeResult{err: err}
			return
		}
		raw, err := net.Dial("tcp", upLn.Addr().String())
		if err != nil {
			c.Close()
			piped <- pipeResult{err: err}
			return
		}
		up := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
		if err := up.Handshake(); err != nil {
			c.Close()
			up.Close()
			piped <- pipeResult{err: err}
			return
		}
		st, err := Pipe(context.Background(), c, up, Static{}, Options{})
		piped <- pipeResult{stats: st, err: err}
	}()
	c, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()
	var r res
	select {
	case r = <-seen:
	case <-time.After(10 * time.Second):
		t.Fatal("upstream did not see the end of the connection")
	}
	if r.err == nil || errors.Is(r.err, io.EOF) {
		t.Fatalf("TLS upstream read %d bytes, err %v; want the %d bytes and a reset", len(r.got), r.err, size)
	}
	if !errors.Is(r.err, syscall.ECONNRESET) {
		t.Fatalf("TLS upstream read err %v; want ECONNRESET", r.err)
	}
	if !bytes.Equal(r.got, payload) {
		t.Fatalf("TLS upstream read %d bytes before the reset, want %d", len(r.got), size)
	}
	select {
	case pr := <-piped:
		if pr.stats.End != EndError || !errors.Is(pr.err, syscall.ECONNRESET) {
			t.Fatalf("relay ended with %q, err %v; want %q with ECONNRESET", pr.stats.End, pr.err, EndError)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Pipe to return")
	}
}

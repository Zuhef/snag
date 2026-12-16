package pg

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/zuhef/snag/internal/adapter"
)

// clientCertPair returns a pool holding a new client CA and a client
// certificate it signed.
func clientCertPair(t testing.TB) (*x509.CertPool, tls.Certificate) {
	ca, der, key := newClientCert(t, "client")
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newClientCert returns a new client CA named name+" CA" and the DER and
// key of a client certificate for name it signed.
func newClientCert(t testing.TB, name string) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return ca, der, key
}

// mtlsOpts returns terminate options that check client certificates with
// auth against clientCAs and refuse plaintext startups.
func mtlsOpts(t testing.TB, auth tls.ClientAuthType, clientCAs *x509.CertPool) (Options, *x509.CertPool) {
	opts, pool, _ := terminateOpts(t)
	opts.ClientTLSConfig.ClientAuth, opts.ClientTLSConfig.ClientCAs = auth, clientCAs
	opts.RequireClientTLS = true
	return opts, pool
}

// fatal28000 is the exact ErrorResponse a plaintext startup gets on a
// proxy that checks client certificates.
func fatal28000() []byte {
	return fatalResponse("28000", "snag: this proxy requires TLS (it checks client certificates)")
}

// fatalResponse is the exact ErrorResponse FATAL with code and msg.
func fatalResponse(code, msg string) []byte {
	var body []byte
	for _, f := range []struct {
		typ byte
		val string
	}{{'S', "FATAL"}, {'V', "FATAL"}, {'C', code}, {'M', msg}} {
		body = append(append(append(body, f.typ), f.val...), 0)
	}
	body = append(body, 0)
	b := []byte{'E', 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(4+len(body)))
	return append(b, body...)
}

// runRelay runs HandleConn on the server end of a loopback pair with a
// counting dialer while client drives the other end, and returns
// HandleConn's error and the number of upstream dials.
func runRelay(t *testing.T, upstream string, inj Injector, opts Options, client func(c net.Conn)) (error, int64) {
	t.Helper()
	cl, srv := tcpPair(t)
	defer cl.Close()
	var dials atomic.Int64
	r := New(func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream)
	}, inj, opts)
	done := make(chan error, 1)
	go func() { done <- r.HandleConn(t.Context(), srv, 1) }()
	_ = cl.SetDeadline(time.Now().Add(10 * time.Second))
	client(cl)
	select {
	case err := <-done:
		return err, dials.Load()
	case <-time.After(10 * time.Second):
		t.Fatal("HandleConn did not return")
		return nil, 0
	}
}

// TestRequireClientTLSRefusesPlaintextStartup: with RequireClientTLS a
// plaintext StartupMessage, also after GSSENCRequest and 'N', gets FATAL
// 28000 and a close, the relay returns ErrClientTLSRequired, never
// consults the Injector and dials nothing. Under optional and require.
func TestRequireClientTLSRefusesPlaintextStartup(t *testing.T) {
	checkGoroutines(t)
	clientCAs, _ := clientCertPair(t)
	for _, auth := range []tls.ClientAuthType{tls.VerifyClientCertIfGiven, tls.RequireAndVerifyClientCert} {
		for _, gss := range []bool{false, true} {
			opts, _ := mtlsOpts(t, auth, clientCAs)
			inj := &testInjector{}
			var got []byte
			err, dials := runRelay(t, "127.0.0.1:1", inj, opts, func(c net.Conn) {
				if gss && askTLS(t, c, codeGSSENCRequest) != 'N' {
					t.Fatal("GSSENCRequest not answered N")
				}
				if _, err := c.Write(startupMessage("mallory", "shop")); err != nil {
					t.Fatal(err)
				}
				got, _ = io.ReadAll(c)
			})
			if !errors.Is(err, ErrClientTLSRequired) {
				t.Errorf("%v gss %v: err %v", auth, gss, err)
			}
			if !bytes.Equal(got, fatal28000()) {
				t.Errorf("%v gss %v: client got %q, want %q", auth, gss, got, fatal28000())
			}
			if dials != 0 || len(inj.ids) != 0 {
				t.Errorf("%v gss %v: %d dials, injector called for %v", auth, gss, dials, inj.ids)
			}
		}
	}
}

// TestRequireClientTLSOff: without RequireClientTLS a plaintext startup
// reaches the upstream, as on a server with ssl=on.
func TestRequireClientTLSOff(t *testing.T) {
	checkGoroutines(t)
	got := make(chan pgproto3.FrontendMessage, 16)
	up := fakeUpstream(t, echoBackend(t, got))
	clientCAs, _ := clientCertPair(t)
	opts, _ := mtlsOpts(t, tls.NoClientCert, clientCAs)
	opts.RequireClientTLS = false
	_, dials := runRelay(t, up, nil, opts, func(c net.Conn) {
		defer c.Close()
		if _, err := c.Write(startupMessage("bob", "shop")); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-got:
			if sm := m.(*pgproto3.StartupMessage); sm.Parameters["user"] != "bob" {
				t.Errorf("startup %v", sm.Parameters)
			}
		case <-time.After(5 * time.Second):
			t.Error("startup never reached the upstream")
		}
	})
	if dials != 1 {
		t.Fatalf("%d dials", dials)
	}
}

// TestRequireClientTLSCancel: a plaintext CancelRequest is still forwarded,
// as by a PostgreSQL server: it carries only the backend key.
func TestRequireClientTLSCancel(t *testing.T) {
	checkGoroutines(t)
	fwd := make(chan []byte, 1)
	up := fakeUpstream(t, func(c net.Conn) {
		b, _ := io.ReadAll(io.LimitReader(c, 1<<10))
		fwd <- b
	})
	clientCAs, _ := clientCertPair(t)
	opts, _ := mtlsOpts(t, tls.RequireAndVerifyClientCert, clientCAs)
	rest := make([]byte, 8)
	binary.BigEndian.PutUint32(rest, 77)
	binary.BigEndian.PutUint32(rest[4:], 0xdeadbeef)
	pkt := startupPacket(codeCancelRequest, rest)
	err, _ := runRelay(t, up, nil, opts, func(c net.Conn) {
		if _, err := c.Write(pkt); err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(c); len(b) != 0 {
			t.Errorf("client got %q", b)
		}
	})
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	select {
	case b := <-fwd:
		if !bytes.Equal(b, pkt) {
			t.Fatalf("upstream got %x, want %x", b, pkt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel request not forwarded")
	}
}

// TestRequireClientTLSOverTLS: inside TLS, negotiated after an SSLRequest
// or directly, nothing changes, the handshake checked the certificate: a
// valid certificate gets its startup to the Injector and the upstream
// under optional and require, no certificate is served under optional and
// fails the handshake under require, with no plaintext FATAL and no dial.
func TestRequireClientTLSOverTLS(t *testing.T) {
	checkGoroutines(t)
	clientCAs, cert := clientCertPair(t)
	for _, direct := range []bool{false, true} {
		for _, c := range []struct {
			name  string
			auth  tls.ClientAuthType
			certs []tls.Certificate
			class string
		}{
			{"require with certificate", tls.RequireAndVerifyClientCert, []tls.Certificate{cert}, ""},
			{"optional with certificate", tls.VerifyClientCertIfGiven, []tls.Certificate{cert}, ""},
			{"optional without certificate", tls.VerifyClientCertIfGiven, nil, ""},
			{"require without certificate", tls.RequireAndVerifyClientCert, nil, "client certificate required"},
		} {
			name := fmt.Sprintf("%s, direct %v", c.name, direct)
			got := make(chan pgproto3.FrontendMessage, 16)
			up := fakeUpstream(t, echoBackend(t, got))
			opts, pool := mtlsOpts(t, c.auth, clientCAs)
			var verified atomic.Int64
			opts.OnClientTLS = func(_ uint64, cs tls.ConnectionState) { verified.Store(int64(len(cs.VerifiedChains))) }
			inj := &testInjector{}
			var rc *recordConn
			err, dials := runRelay(t, up, inj, opts, func(cl net.Conn) {
				rc = &recordConn{Conn: cl}
				if !direct && askTLS(t, cl, codeSSLRequest) != 'S' {
					t.Fatal("no S")
				}
				tc := tls.Client(rc, &tls.Config{RootCAs: pool, ServerName: "localhost", Certificates: c.certs, NextProtos: []string{"postgresql"}})
				if err := tc.Handshake(); err != nil {
					return
				}
				if _, err := tc.Write(startupMessage("alice", "shop")); err != nil {
					return
				}
				if c.class != "" {
					_, _ = io.ReadAll(tc)
					return
				}
				select {
				case m := <-got:
					if sm := m.(*pgproto3.StartupMessage); sm.Parameters["user"] != "alice" {
						t.Errorf("%s: startup %v", name, sm.Parameters)
					}
				case <-time.After(5 * time.Second):
					t.Errorf("%s: startup never reached the upstream", name)
					return
				}
				fe := pgproto3.NewFrontend(tc, tc)
				fe.Send(&pgproto3.Terminate{})
				_ = fe.Flush()
				_, _ = io.ReadAll(tc)
			})
			if bytes.Contains(rc.read, fatal28000()) {
				t.Errorf("%s: plaintext FATAL 28000 sent", name)
			}
			var he *adapter.ClientHandshakeError
			switch {
			case c.class != "":
				if !errors.As(err, &he) || he.Class != c.class || dials != 0 || len(inj.ids) != 0 {
					t.Errorf("%s: err %v, %d dials, injector %v, want class %q", name, err, dials, inj.ids, c.class)
				}
			case errors.Is(err, ErrClientTLSRequired) || dials != 1 || len(inj.ids) != 1:
				t.Errorf("%s: err %v, %d dials, injector %v", name, err, dials, inj.ids)
			case (c.certs != nil) != (verified.Load() > 0):
				t.Errorf("%s: %d verified chains", name, verified.Load())
			}
		}
	}
}

// TestRequireClientTLSDirectCancel: under RequireClientTLS a CancelRequest
// sent inside a direct TLS session with a valid certificate is forwarded
// with a 4 byte secret key, and with a 3 byte one gets FATAL 08P01 inside
// TLS and nothing is dialed.
func TestRequireClientTLSDirectCancel(t *testing.T) {
	checkGoroutines(t)
	clientCAs, cert := clientCertPair(t)
	for _, keyLen := range []int{4, 3} {
		fwd := make(chan []byte, 1)
		up := fakeUpstream(t, func(c net.Conn) {
			b, _ := io.ReadAll(io.LimitReader(c, 1<<10))
			fwd <- b
		})
		opts, pool := mtlsOpts(t, tls.RequireAndVerifyClientCert, clientCAs)
		rest := make([]byte, 4+keyLen)
		binary.BigEndian.PutUint32(rest, 77)
		pkt := startupPacket(codeCancelRequest, rest)
		var reply pgproto3.BackendMessage
		err, dials := runRelay(t, up, nil, opts, func(c net.Conn) {
			tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{cert}, NextProtos: []string{"postgresql"}})
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			if _, err := tc.Write(pkt); err != nil {
				t.Fatal(err)
			}
			reply, _ = pgproto3.NewFrontend(tc, io.Discard).Receive()
		})
		if keyLen == 3 {
			er, ok := reply.(*pgproto3.ErrorResponse)
			if !ok || er.Severity != "FATAL" || er.Code != "08P01" || er.Message != "invalid cancel request" || err == nil || dials != 0 {
				t.Fatalf("3 byte key: reply %#v, err %v, %d dials", reply, err, dials)
			}
			continue
		}
		if err != nil || reply != nil || dials != 1 {
			t.Fatalf("4 byte key: reply %#v, err %v, %d dials", reply, err, dials)
		}
		select {
		case b := <-fwd:
			if !bytes.Equal(b, pkt) {
				t.Fatalf("upstream got %x, want %x", b, pkt)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancel request not forwarded")
		}
	}
}

// TestCancelRequestLength: on a deny or terminate proxy a packet with the
// CancelRequest code is forwarded only with a 4 to 256 byte secret key; any
// other length gets FATAL 08P01 and nothing is dialed, so a plaintext client
// on a proxy that checks client certificates cannot deliver other bytes to
// the server.
func TestCancelRequestLength(t *testing.T) {
	checkGoroutines(t)
	clientCAs, _ := clientCertPair(t)
	for i, rest := range [][]byte{
		make([]byte, 4+3),
		make([]byte, 4+257),
		make([]byte, 4+3),
	} {
		opts, _ := mtlsOpts(t, tls.RequireAndVerifyClientCert, clientCAs)
		if i == 2 {
			opts = Options{ClientTLS: ClientTLSDeny}
		}
		var got []byte
		err, dials := runRelay(t, "127.0.0.1:1", nil, opts, func(c net.Conn) {
			if _, err := c.Write(startupPacket(codeCancelRequest, rest)); err != nil {
				t.Fatal(err)
			}
			got, _ = io.ReadAll(c)
		})
		if want := fatalResponse("08P01", "invalid cancel request"); !bytes.Equal(got, want) {
			t.Errorf("%d byte body: client got %q, want %q", len(rest), got, want)
		}
		if err == nil || dials != 0 {
			t.Errorf("%d byte body: err %v, %d dials", len(rest), err, dials)
		}
	}
}

package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// clientCAPEM returns the PEM of a fresh self-signed CA named cn.
func clientCAPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// mtls is a terminating http proxy spec checking client certificates.
func mtls(auth, file string) rules.ProxySpec {
	s := terminating(rules.ProtocolHTTP, "localhost")
	s.TLS.ClientAuth, s.TLS.ClientCAFile = auth, file
	return s
}

// TestClientTLSConfigClientAuth: each client_auth mode maps to Go's own
// certificate check with the CAs of client_ca_file, and nothing replaces
// Go's verification.
func TestClientTLSConfigClientAuth(t *testing.T) {
	src := ephemeralCA(t)
	file := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := os.WriteFile(file, clientCAPEM(t, "client CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		auth, file string
		want       tls.ClientAuthType
	}{
		{"", "", tls.NoClientCert},
		{rules.ClientAuthNone, "", tls.NoClientCert},
		{rules.ClientAuthOptional, file, tls.VerifyClientCertIfGiven},
		{rules.ClientAuthRequire, file, tls.RequireAndVerifyClientCert},
	} {
		for _, proto := range []rules.Protocol{rules.ProtocolHTTP, rules.ProtocolGRPC, rules.ProtocolPG} {
			s := mtls(c.auth, c.file)
			s.Protocol = proto
			if proto == rules.ProtocolPG {
				s.TLS.Client, s.PG = "", &rules.PGOptions{ClientTLS: rules.ClientTLSTerminate}
			}
			cfg, _, err := ClientTLSConfig(s, src, nil)
			if err != nil {
				t.Fatalf("%s %s: %v", proto, c.auth, err)
			}
			if cfg.ClientAuth != c.want || (cfg.ClientCAs != nil) != (c.file != "") {
				t.Errorf("%s %s: ClientAuth %v, ClientCAs %v", proto, c.auth, cfg.ClientAuth, cfg.ClientCAs)
			}
			if cfg.VerifyPeerCertificate != nil || cfg.VerifyConnection != nil || cfg.InsecureSkipVerify {
				t.Errorf("%s %s: custom verification set", proto, c.auth)
			}
		}
	}
	// A spec that skipped validation fails closed: no system roots for an
	// empty client_ca_file, no silent "none" for an unknown mode.
	for _, c := range []struct{ auth, file, want string }{
		{rules.ClientAuthOptional, "", "tls.client_auth: optional needs tls.client_ca_file"},
		{rules.ClientAuthRequire, "", "tls.client_auth: require needs tls.client_ca_file"},
		{"Require", file, `tls.client_auth: must be none, optional or require (got "Require")`},
	} {
		cfg, _, err := ClientTLSConfig(mtls(c.auth, c.file), src, nil)
		if cfg != nil || err == nil || err.Error() != "proxy api: "+c.want {
			t.Errorf("%q %q: cfg %v, err %v", c.auth, c.file, cfg != nil, err)
		}
	}
}

// TestClientCANamesFitCertificateRequest: the server sends the subject of
// every client CA in its certificate request, a message of at most 64 KiB.
// A client_ca_file whose names fit works over TLS 1.2 and 1.3; one whose
// names do not is refused when the proxy is built, naming the field.
func TestClientCANamesFitCertificateRequest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// CA certificates with long names until their total size passes the
	// limit; under holds all but the last.
	var under, over []byte
	for i, total := 0, 0; total <= maxClientCANames; i++ {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)),
			Subject:   pkix.Name{CommonName: fmt.Sprintf("%04d %s", i, strings.Repeat("x", 900))},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		under = over
		over = append(slices.Clip(over), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		total += 2 + len(c.RawSubject)
	}
	dir := t.TempDir()
	src := ephemeralCA(t)
	for name, b := range map[string][]byte{"under": under, "over": over} {
		file := filepath.Join(dir, name+".pem")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := ClientTLSConfig(mtls(rules.ClientAuthOptional, file), src, nil)
		if name == "over" {
			if err == nil || !strings.HasPrefix(err.Error(), "proxy api: tls.client_ca_file: "+file+": ") || !strings.Contains(err.Error(), "too long for a TLS certificate request") {
				t.Fatalf("over: err %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				sc, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				defer sc.Close()
				_ = sc.SetDeadline(time.Now().Add(10 * time.Second))
				done <- tls.Server(sc, cfg).Handshake()
			}()
			cc, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
			// The client checks only the message size here, not the leaf.
			err = tls.Client(cc, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, MinVersion: v, MaxVersion: v}).Handshake()
			cc.Close()
			serr := <-done
			ln.Close()
			if err != nil || serr != nil {
				t.Fatalf("%x: client %v, server %v", v, err, serr)
			}
		}
	}
}

// TestClientCAFileRefused: a client_ca_file that is not a regular file of
// at most 4 MiB with a certificate fails at once, naming the field and
// never echoing the file's contents. The FIFO case is in tls_unix_test.go.
func TestClientCAFileRefused(t *testing.T) {
	src := ephemeralCA(t)
	dir := t.TempDir()
	const secret = "c2VjcmV0LWJ5dGVzLW5vdC1hLWNlcnQ"
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	huge := append(clientCAPEM(t, "big"), bytes.Repeat([]byte("# "+secret+"\n"), (4<<20)/len(secret))...)
	cases := map[string]struct{ path, want string }{
		"missing":   {filepath.Join(dir, "none.pem"), "none.pem"}, // the OS wording differs
		"directory": {dir, "not a regular file"},
		"too large": {write("big.pem", huge), "larger than 4194304 bytes"},
		"no cert":   {write("text.pem", []byte("-----BEGIN NOTHING-----\n"+secret+"\n-----END NOTHING-----\n")), "no PEM certificate found"},
		"key only":  {write("key.pem", keyPEM), "no PEM certificate found"},
	}
	for name, c := range cases {
		_, _, err := ClientTLSConfig(mtls(rules.ClientAuthRequire, c.path), src, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "proxy api: tls.client_ca_file: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want tls.client_ca_file: ...%s", name, err, c.want)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, secret) || strings.Contains(msg, "PRIVATE KEY") || strings.Contains(msg, string(keyPEM[28:60])) {
			t.Errorf("%s: error echoes the file: %q", name, msg)
		}
	}
}

// TestClientCAFileIdentity: the manager remembers the file a running
// proxy loaded its client CAs from and reports a rename over it, an
// in-place rewrite and a removal as a change; an untouched file, a proxy
// without client_ca_file and an unknown proxy report none.
func TestClientCAFileIdentity(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "client-ca.pem")
	if err := os.WriteFile(file, clientCAPEM(t, "first"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(Options{RuleSet: func() *rules.RuleSet { return nil }, Emit: func(events.Event) {}, CA: ephemeralCA(t),
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := mtls(rules.ClientAuthRequire, file)
	plain := terminating(rules.ProtocolHTTP, "localhost")
	plain.Name = "plain"
	for _, sp := range []rules.ProxySpec{s, plain} {
		if err := m.Start(sp); err != nil {
			t.Fatal(err)
		}
	}
	restart := func() {
		t.Helper()
		m.Stop(s.Name)
		if err := m.Start(s); err != nil {
			t.Fatal(err)
		}
		if m.ClientCAChanged(s.Name) {
			t.Fatal("changed right after a rebuild")
		}
	}
	if m.ClientCAChanged(s.Name) || m.ClientCAChanged("plain") || m.ClientCAChanged("nope") {
		t.Fatal("change reported for an untouched file")
	}
	// A rename over the file (how editors and secret mounts replace it).
	tmp := filepath.Join(dir, "new.pem")
	if err := os.WriteFile(tmp, clientCAPEM(t, "second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, file); err != nil {
		t.Fatal(err)
	}
	if !m.ClientCAChanged(s.Name) {
		t.Fatal("rename over the file not seen")
	}
	restart()
	// An in-place rewrite of the same size: the modification time differs.
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(clientCAPEM(t, "second")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Chtimes(file, time.Time{}, st.ModTime().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !m.ClientCAChanged(s.Name) {
		t.Fatal("in-place rewrite not seen")
	}
	restart()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if !m.ClientCAChanged(s.Name) {
		t.Fatal("removed file not seen")
	}
}

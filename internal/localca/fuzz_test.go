package localca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func FuzzPermit(f *testing.F) {
	for _, s := range []string{"localhost", "app.localhost", "x.test", "LOCALHOST", "localhost.", "*.localhost", "local", "dev",
		"api.example.com", "10.0.0.0/8", "10.1.2.3", "10.1.0.0/16", "127.0.0.1", "::1", "::2", "fd00::/64", "fd00::1",
		"::ffff:127.0.0.1", "::ffff:10.1.0.1", "0.0.0.0/8", "::1%lo", "a..test", "1.2.3", "home.arpa", "printer.home.arpa"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	fixed, err := NewEphemeral(CreateOptions{Permit: []string{"test", "home.arpa", "10.1.0.0/16", "fd00::/64"}, AllowRealNames: true})
	if err != nil {
		f.Fatal(err)
	}
	iss, _ := fixed.Issuer()
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(iss.root)
	inters.AddCert(iss.cert)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()

	f.Fuzz(func(t *testing.T, s string, allow bool) {
		if len(s) > 300 {
			return
		}
		if norm, _, err := CheckPermits([]string{s}, allow); err == nil {
			n, _, err := normalizePermit(s, allow)
			if err != nil {
				t.Fatalf("CheckPermits accepted %q but normalizePermit refused: %v", s, err)
			}
			if n2, _, err := normalizePermit(n, allow); err != nil || n2 != n {
				t.Fatalf("normalize(%q) = %q, again %q %v", s, n, n2, err)
			}
			src, err := NewEphemeral(CreateOptions{Permit: []string{s}, AllowRealNames: allow, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatalf("permit %q accepted but the CA failed: %v", s, err)
			}
			ci, _ := src.Issuer()
			name := n
			if pfx, err := netip.ParsePrefix(n); err == nil {
				name = pfx.Addr().String()
			}
			if !ci.Permits(name) {
				t.Fatalf("a CA permitting %q does not permit %q", n, name)
			}
			if len(norm) != 1 || norm[0] != n || !ci.Covers(s) {
				t.Fatalf("CheckPermits(%q) = %q, Covers = %v", s, norm, ci.Covers(s))
			}
		}

		// Permits must agree with x509.Verify for every name it can judge.
		got := iss.Permits(s)
		tmpl := leafTemplate()
		tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(1), now.Add(-time.Hour), now.Add(time.Hour)
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Zone() != "" {
				if got {
					t.Fatalf("Permits(%q) with a zone", s)
				}
				return
			}
			tmpl.IPAddresses = []net.IP{a.AsSlice()}
		} else {
			if !validName(s) {
				if got {
					t.Fatalf("Permits(%q) accepted a malformed name", s)
				}
				return
			}
			tmpl.DNSNames = []string{s}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, iss.cert, &leafKey.PublicKey, iss.key)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: now})
		if got != (verr == nil) {
			t.Fatalf("Permits(%q) = %v but Verify: %v", s, got, verr)
		}
	})
}

func FuzzLoadCA(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "snag", "ca")
	if _, _, err := Create(dir, CreateOptions{Permit: []string{"test"}}); err != nil {
		f.Fatal(err)
	}
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	root, ca, key := read("root.pem"), read("ca.pem"), read("ca-key.pem")
	f.Add(root, ca, key)
	f.Add(key, root, ca)
	f.Add(root, root, key)
	f.Add(root[:len(root)/2], ca, key)
	f.Add(root, ca, key[:len(key)-30])
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(root, ca, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	unterminated := []byte(strings.Replace(string(key), "-----END PRIVATE KEY-----", "", 1))
	f.Add(append(unterminated, root...), ca, key)
	f.Add(root, ca, append([]byte(strings.Replace(string(key), "-----END PRIVATE KEY-----", "-----END CERTIFICATE-----", 1)), key...))
	f.Add(append([]byte("-----BEGIN FOO-----\nthis is not pem\n"), root...), ca, key)
	f.Add(root, append([]byte("-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n"), ca...), key)

	d := filepath.Join(f.TempDir(), "load") // reused: inputs run one at a time per process
	if err := os.Mkdir(d, 0o700); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, root, ca, key []byte) {
		const max = 70 << 10
		if len(root) > max || len(ca) > max || len(key) > max {
			return
		}
		for n, b := range map[string][]byte{"root.pem": root, "ca.pem": ca, "ca-key.pem": key} {
			if err := os.WriteFile(filepath.Join(d, n), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		iss, err := Load(d)
		if err == nil {
			if !iss.Permits("localhost") || !iss.Permits("127.0.0.1") || !iss.Permits("::1") {
				t.Fatal("a loaded CA lacks the default names")
			}
			return
		}
		msg := err.Error()
		if len(msg) > 1024 {
			t.Fatalf("error of %d bytes", len(msg))
		}
		secrets := []string{string(key)}
		if blk, _ := pem.Decode(key); blk != nil {
			secrets = append(secrets, string(blk.Bytes), hex.EncodeToString(blk.Bytes), base64.StdEncoding.EncodeToString(blk.Bytes))
			if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
				if ek, ok := k.(*ecdsa.PrivateKey); ok {
					if b, err := ek.Bytes(); err == nil {
						secrets = append(secrets, hex.EncodeToString(b))
					}
				}
			}
		}
		for _, s := range secrets {
			for i := 0; i+24 <= len(s); i += 8 {
				if w := s[i : i+24]; strings.Contains(msg, w) && !strings.Contains(string(root)+string(ca), w) {
					t.Fatalf("error echoes key material %q: %s", w, msg)
				}
			}
		}
	})
}

package localca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/fsutil"
)

// newCA creates a CA under a fresh state dir and returns the ca dir.
func newCA(t testing.TB, opts CreateOptions) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "snag", "ca")
	if _, _, err := Create(dir, opts); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	p := filepath.Join(dir, name)
	_ = os.Remove(p)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readPEM(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	return blk.Bytes
}

func readCert(t testing.TB, path string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(readPEM(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readKey(t testing.TB, dir string) *ecdsa.PrivateKey {
	t.Helper()
	k, err := x509.ParsePKCS8PrivateKey(readPEM(t, filepath.Join(dir, "ca-key.pem")))
	if err != nil {
		t.Fatal(err)
	}
	return k.(*ecdsa.PrivateKey)
}

// signWith mints a certificate from tmpl with the given parent and key,
// bypassing every check snag makes.
func signWith(t testing.TB, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	if parent == nil {
		parent, parentKey = tmpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func leafTemplate() *x509.Certificate {
	return &x509.Certificate{
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
}

func verify(leaf, inter, root *x509.Certificate, extra ...*x509.Certificate) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	for _, c := range extra {
		inters.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: time.Now()})
	return err
}

func TestCreateThenLoad(t *testing.T) {
	dir := newCA(t, CreateOptions{Permit: []string{"test"}})
	iss, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	root := readCert(t, filepath.Join(dir, "root.pem"))
	if want := hex.EncodeToString(sha256Sum(root.Raw)); iss.rootFP != want {
		t.Errorf("fingerprint %s, want %s", iss.rootFP, want)
	}
	if !iss.Permits("a.test") || !iss.Permits("localhost") || iss.Permits("example.com") {
		t.Error("permitted set not loaded")
	}
	for _, name := range []string{"root.pem", "ca.pem", "ca-key.pem"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fsutil.PermsEnforced && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi.Mode(), err)
		}
	}
	if fi, err := os.Stat(dir); err != nil || fsutil.PermsEnforced && fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v %v", fi.Mode(), err)
	}
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func TestChainProperties(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dir := newCA(t, CreateOptions{Permit: []string{"example"}, Now: func() time.Time { return now }, ValidFor: 48 * time.Hour})
	root := readCert(t, filepath.Join(dir, "root.pem"))
	inter := readCert(t, filepath.Join(dir, "ca.pem"))

	if !root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen != 1 {
		t.Errorf("root basic constraints: ca=%v pathlen=%d", root.IsCA, root.MaxPathLen)
	}
	if !inter.IsCA || !inter.BasicConstraintsValid || inter.MaxPathLen != 0 || !inter.MaxPathLenZero {
		t.Errorf("intermediate basic constraints: ca=%v pathlen=%d zero=%v", inter.IsCA, inter.MaxPathLen, inter.MaxPathLenZero)
	}
	for _, c := range []*x509.Certificate{root, inter} {
		if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
			t.Errorf("%s: key usage %v", c.Subject, c.KeyUsage)
		}
		if !c.PermittedDNSDomainsCritical {
			t.Errorf("%s: name constraints not critical", c.Subject)
		}
		if !slices.Equal(c.PermittedDNSDomains, []string{"localhost", "example"}) {
			t.Errorf("%s: dns %v", c.Subject, c.PermittedDNSDomains)
		}
		var ips []string
		for _, n := range c.PermittedIPRanges {
			ips = append(ips, n.String())
		}
		if !slices.Equal(ips, []string{"127.0.0.0/8", "::1/128"}) {
			t.Errorf("%s: ip %v", c.Subject, ips)
		}
		if !slices.Equal(c.PermittedURIDomains, []string{"invalid"}) || !slices.Equal(c.PermittedEmailAddresses, []string{"invalid"}) {
			t.Errorf("%s: uri %v email %v", c.Subject, c.PermittedURIDomains, c.PermittedEmailAddresses)
		}
		pub, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() || c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			t.Errorf("%s: key %T sig %v", c.Subject, c.PublicKey, c.SignatureAlgorithm)
		}
		if !c.NotBefore.Equal(now.Add(-time.Hour)) || !c.NotAfter.Equal(now.Add(48*time.Hour)) {
			t.Errorf("%s: validity %v..%v", c.Subject, c.NotBefore, c.NotAfter)
		}
		if c.SerialNumber.BitLen() > 128 || c.SerialNumber.Sign() <= 0 {
			t.Errorf("%s: serial %v", c.Subject, c.SerialNumber)
		}
		if len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "snag local development CA" {
			t.Errorf("%s: organization %v", c.Subject, c.Subject.Organization)
		}
	}
	if len(root.ExtKeyUsage) != 0 || !slices.Equal(inter.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Errorf("EKU root %v intermediate %v", root.ExtKeyUsage, inter.ExtKeyUsage)
	}
	id := strings.TrimPrefix(root.Subject.CommonName, "snag local CA ")
	if len(id) != 8 || inter.Subject.CommonName != "snag local issuing CA "+id {
		t.Errorf("CNs %q %q", root.Subject.CommonName, inter.Subject.CommonName)
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		t.Error(err)
	}
	for _, v := range []time.Duration{23 * time.Hour, 43801 * time.Hour} {
		if _, _, err := Create(filepath.Join(t.TempDir(), "ca"), CreateOptions{ValidFor: v}); !errors.Is(err, ErrValidFor) {
			t.Errorf("valid_for %v: %v", v, err)
		}
	}
}

func TestRootKeyIsNeverWritten(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	n := 0
	err := filepath.WalkDir(filepath.Dir(dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		n += bytes.Count(b, []byte("PRIVATE KEY-----")) / 2
		return err
	})
	if err != nil || n != 1 {
		t.Fatalf("%d private keys under the state dir (%v)", n, err)
	}
	inter := readCert(t, filepath.Join(dir, "ca.pem"))
	if !readKey(t, dir).PublicKey.Equal(inter.PublicKey) {
		t.Error("the stored key is not the intermediate's")
	}
}

func TestStolenKeyCannotSignOutsidePermittedNames(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	root := readCert(t, filepath.Join(dir, "root.pem"))
	inter := readCert(t, filepath.Join(dir, "ca.pem"))
	key := readKey(t, dir)

	ok := leafTemplate()
	ok.DNSNames, ok.IPAddresses = []string{"localhost", "a.localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	c, _ := signWith(t, ok, inter, key)
	if err := verify(c, inter, root); err != nil {
		t.Fatalf("control leaf: %v", err)
	}

	spiffe, _ := url.Parse("spiffe://example.org/x")
	for name, edit := range map[string]func(*x509.Certificate){
		"dns example.com": func(c *x509.Certificate) { c.DNSNames = []string{"example.com"} },
		"ip 10.0.0.1":     func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.0.0.1")} },
		"uri spiffe":      func(c *x509.Certificate) { c.URIs = []*url.URL{spiffe} },
		"email":           func(c *x509.Certificate) { c.EmailAddresses = []string{"a@b.example"} },
	} {
		tmpl := leafTemplate()
		edit(tmpl)
		leaf, _ := signWith(t, tmpl, inter, key)
		var ce x509.CertificateInvalidError
		if err := verify(leaf, inter, root); !errors.As(err, &ce) || ce.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("%s: %v", name, err)
		}
	}

	sub := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "sub"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	subCert, subKey := signWith(t, sub, inter, key)
	tmpl := leafTemplate()
	tmpl.DNSNames = []string{"localhost"}
	leaf, _ := signWith(t, tmpl, subCert, subKey)
	var ce x509.CertificateInvalidError
	if err := verify(leaf, inter, root, subCert); !errors.As(err, &ce) || ce.Reason != x509.TooManyIntermediates {
		t.Errorf("sub-intermediate: %v", err)
	}
}

func TestLeafCommonName(t *testing.T) {
	src, err := NewEphemeral(CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	iss, _ := src.Issuer()
	long := strings.Repeat(strings.Repeat("a", 60)+".", 3) + "b.localhost" // 194 bytes
	long = strings.Repeat("c", 200-len(long)-1) + "." + long
	if len(long) != 200 {
		t.Fatalf("len %d", len(long))
	}
	n64 := strings.Repeat("d", 54) + ".localhost"
	for _, tc := range []struct {
		names []string
		cn    string
	}{
		{[]string{long, "localhost"}, ""},
		{[]string{n64}, n64},
		{[]string{"127.0.0.1", "localhost"}, "localhost"},
		{[]string{"::1"}, ""},
	} {
		c, err := iss.mint(tc.names, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		leaf := c.Leaf
		if leaf.Subject.CommonName != tc.cn {
			t.Errorf("%v: CN %q, want %q", tc.names, leaf.Subject.CommonName, tc.cn)
		}
		if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("leaf flags ca=%v ku=%v eku=%v", leaf.IsCA, leaf.KeyUsage, leaf.ExtKeyUsage)
		}
		if len(c.Certificate) != 2 || !bytes.Equal(c.Certificate[1], iss.cert.Raw) {
			t.Error("chain is not leaf plus intermediate")
		}
		if err := verify(leaf, iss.cert, iss.root); err != nil {
			t.Error(err)
		}
	}
	if _, err := iss.mint([]string{"example.com"}, time.Now()); err == nil {
		t.Error("minted a name outside the permitted set")
	}
}

func TestEphemeralSource(t *testing.T) {
	src, err := NewEphemeral(CreateOptions{Permit: []string{"test"}})
	if err != nil {
		t.Fatal(err)
	}
	info, ok := src.Info()
	if !ok || info.Source != "ephemeral" || info.Path != "" || !strings.HasPrefix(info.RootPEM, "-----BEGIN CERTIFICATE-----") || len(info.SHA256) != 64 ||
		!slices.Equal(info.Permitted, []string{"localhost", "test", "127.0.0.0/8", "::1/128"}) || len(info.IssuerSHA256) != 64 ||
		!strings.Contains(info.Subject, "snag local CA ") || info.NotAfter.Sub(info.NotBefore) != 8761*time.Hour {
		t.Errorf("info %+v", info)
	}
	if _, err := NewEphemeral(CreateOptions{Permit: []string{"dev"}}); err == nil {
		t.Error("bad permit accepted")
	}
}

func TestDirSourceInfo(t *testing.T) {
	state := t.TempDir()
	src := NewDirSource(filepath.Join(state, "ca"), nil)
	if info, ok := src.Info(); ok || info.Source != "none" {
		t.Errorf("no CA: %+v %v", info, ok)
	}
	if _, err := src.Issuer(); !errors.Is(err, ErrNoCA) {
		t.Errorf("no CA: %v", err)
	}
	dir := filepath.Join(state, "ca")
	created, _, err := Create(dir, CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	info, ok := src.Info()
	if !ok || info.Source != "file" || info.Path != filepath.Join(dir, "root.pem") || info.Error != "" || info.SHA256 != created.SHA256 {
		t.Errorf("info %+v", info)
	}
	created.Source, created.Path = "file", info.Path
	if !equalInfo(info, created) {
		t.Errorf("Create returned %+v, Info %+v", created, info)
	}
	if err := os.Chmod(filepath.Join(dir, "ca-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, _ = src.Info()
	if fsutil.PermsEnforced && !strings.Contains(info.Error, "ca-key.pem: permissions 0644") || info.SHA256 == "" {
		t.Errorf("key-file problem: %+v", info)
	}
	b, _ := json.Marshal(info)
	if bytes.Contains(b, []byte("PRIVATE")) {
		t.Error("Info carries key material")
	}
}

func TestDirSourceInfoHoldsNoKeyText(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	key, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Split(string(key), "\n")[1]
	for _, front := range []string{
		strings.Replace(string(key), "-----END PRIVATE KEY-----", "", 1),
		strings.Replace(string(key), "-----END PRIVATE KEY-----", "-----END CERTIFICATE-----", 1),
	} {
		put(t, dir, "root.pem", append([]byte(front), root...))
		put(t, dir, "ca.pem", []byte("garbage"))
		info, ok := NewDirSource(dir, nil).Info()
		j, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if !ok || info.Error == "" || strings.Contains(string(j), "PRIVATE KEY") || strings.Contains(string(j), body) {
			t.Errorf("info %s", j)
		}
	}
}

func equalInfo(a, b Info) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func TestIssuerRedaction(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	iss, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(iss.key)
	if err != nil {
		t.Fatal(err)
	}
	scalar, _ := iss.key.Bytes()
	secrets := []string{hex.EncodeToString(scalar), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), string(der), iss.key.D.String(), fmt.Sprintf("%x", iss.key.D)}
	secrets = append(secrets, strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))), "\n")[1])

	var logs bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&logs, nil))
	lg.Info("x", "issuer", iss, "deref", *iss)
	slog.New(slog.NewTextHandler(&logs, nil)).Info("x", "issuer", iss, "deref", *iss)
	j1, _ := json.Marshal(iss)
	j2, _ := json.Marshal(*iss)
	j3, _ := json.Marshal(struct{ I *Issuer }{iss})
	y1, _ := yaml.Marshal(iss)
	y2, _ := yaml.Marshal(*iss)
	outs := []string{
		fmt.Sprintf("%v", iss), fmt.Sprintf("%+v", iss), fmt.Sprintf("%#v", iss), fmt.Sprintf("%s", iss),
		fmt.Sprintf("%v", *iss), fmt.Sprintf("%+v", *iss), fmt.Sprintf("%#v", *iss), fmt.Sprintf("%x", *iss),
		fmt.Sprintf("%+v", []any{iss}), fmt.Sprintf("%+v", map[string]Issuer{"a": *iss}),
		string(j1), string(j2), string(j3), string(y1), string(y2), logs.String(),
	}
	want := "localca.Issuer{sha256:" + iss.rootFP + "}"
	for i, out := range outs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("output %d contains key material: %.200s", i, out)
			}
		}
		if !strings.Contains(out, want) {
			t.Errorf("output %d lacks the placeholder: %.200s", i, out)
		}
	}
}

func TestDirSourceInfoReportsABadKeyAfterALoad(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	read := func(dir string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := read(dir)
	put(t, dir, "ca-key.pem", read(newCA(t, CreateOptions{})))
	src := NewDirSource(dir, nil)
	if _, err := src.Issuer(); err == nil {
		t.Fatal("Issuer accepted another CA's key")
	}
	if info, ok := src.Info(); !ok || !strings.Contains(info.Error, "ca-key.pem: does not match ca.pem") || info.SHA256 == "" {
		t.Errorf("info %+v", info)
	}
	put(t, dir, "ca-key.pem", good)
	if info, _ := src.Info(); info.Error != "" {
		t.Errorf("stale error after the key was fixed: %q", info.Error)
	}
}

func TestCADirWithoutCAFilesIsNoCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrNoCA) {
		t.Errorf("Load: %v", err)
	}
	src := NewDirSource(dir, nil)
	if _, err := src.Issuer(); !errors.Is(err, ErrNoCA) {
		t.Errorf("Issuer: %v", err)
	}
	if info, ok := src.Info(); ok || info.Source != "none" {
		t.Errorf("Info: %+v %v", info, ok)
	}
	if _, err := Remove(dir); !errors.Is(err, ErrNoCA) {
		t.Errorf("Remove of an empty dir: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "notes.txt", []byte("x"))
	if _, err := Load(dir); !errors.Is(err, ErrNoCA) {
		t.Errorf("Load with a stray file: %v", err)
	}
	if _, err := Remove(dir); !errors.Is(err, ErrNoCA) {
		t.Errorf("Remove with a stray file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Errorf("Remove touched a stray file: %v", err)
	}
	if _, _, err := Create(dir, CreateOptions{}); err == nil || errors.Is(err, ErrExists) || !strings.Contains(err.Error(), dir) {
		t.Errorf("Create over a stray file: %v", err)
	}
	put(t, dir, "ca-key.pem", []byte("x"))
	if _, err := Load(dir); err == nil || errors.Is(err, ErrNoCA) {
		t.Errorf("Load with only a key: %v", err)
	}
	if info, ok := src.Info(); !ok || info.Error == "" {
		t.Errorf("Info with only a key: %+v %v", info, ok)
	}
}

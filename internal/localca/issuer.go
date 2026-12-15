package localca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"time"
)

const (
	leafValidity = 168 * time.Hour
	maxCNLen     = 64 // ub-common-name
	org          = "snag local development CA"
)

// createCertificate signs certificates; tests replace it to count calls.
var createCertificate = x509.CreateCertificate

// Issuer is a loaded CA: the issuing intermediate with its key, the root
// it chains to and the permitted name set. It never prints, marshals or
// logs anything but the root fingerprint.
type Issuer struct {
	root   *x509.Certificate
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	perm   permitted
	rootFP string
}

// Permits reports whether a leaf for name (a lower-case DNS name or an IP
// literal) may be minted: name lies inside the CA's permitted set.
func (i *Issuer) Permits(name string) bool { return i.perm.permits(name) }

func (i Issuer) placeholder() string { return "localca.Issuer{sha256:" + i.rootFP + "}" }

// Format prints only the root fingerprint, whatever the verb.
func (i Issuer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(i.placeholder())) }

// MarshalJSON encodes only the root fingerprint.
func (i Issuer) MarshalJSON() ([]byte, error) { return json.Marshal(i.placeholder()) }

// MarshalYAML encodes only the root fingerprint.
func (i Issuer) MarshalYAML() (any, error) { return i.placeholder(), nil }

// LogValue logs only the root fingerprint.
func (i Issuer) LogValue() slog.Value { return slog.StringValue(i.placeholder()) }

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// generate builds a new chain in memory and returns the PEM files: the
// root, the intermediate and the intermediate's key. The root key is
// discarded when this returns.
func generate(p permitted, now time.Time, validFor time.Duration) (rootPEM, caPEM, keyPEM []byte, err error) {
	idb := make([]byte, 4)
	if _, err := rand.Read(idb); err != nil {
		return nil, nil, nil, err
	}
	id := hex.EncodeToString(idb)
	tmpl := func(cn string) (*x509.Certificate, error) {
		sn, err := serial()
		return &x509.Certificate{
			SerialNumber:                sn,
			Subject:                     pkix.Name{CommonName: cn, Organization: []string{org}},
			NotBefore:                   now.Add(-time.Hour),
			NotAfter:                    now.Add(validFor),
			IsCA:                        true,
			BasicConstraintsValid:       true,
			KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         p.dns,
			PermittedIPRanges:           p.ipNets(),
			PermittedURIDomains:         []string{"invalid"},
			PermittedEmailAddresses:     []string{"invalid"},
		}, err
	}
	rt, err := tmpl("snag local CA " + id)
	if err != nil {
		return nil, nil, nil, err
	}
	rt.MaxPathLen = 1
	it, err := tmpl("snag local issuing CA " + id)
	if err != nil {
		return nil, nil, nil, err
	}
	it.MaxPathLenZero = true
	it.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	rootDER, err := createCertificate(rand.Reader, rt, rt, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	parent, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, nil, nil, err
	}
	caDER, err := createCertificate(rand.Reader, it, parent, &key.PublicKey, rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// decodeOne returns the only PEM block in b, which must be of type typ
// with nothing but whitespace around it. Errors never echo b.
func decodeOne(b []byte, name, typ string) ([]byte, error) {
	bad := fmt.Errorf("%s: expected exactly one %s PEM block", name, typ)
	trimmed := bytes.TrimSpace(b)
	// pem.Decode skips a malformed block, so count the BEGIN lines first.
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || bytes.Count(trimmed, []byte("-----BEGIN")) != 1 {
		return nil, bad
	}
	blk, rest := pem.Decode(trimmed)
	if blk == nil || blk.Type != typ || len(blk.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, bad
	}
	return blk.Bytes, nil
}

func parseCert(b []byte, name string) (*x509.Certificate, error) {
	der, err := decodeOne(b, name, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%s: not a valid X.509 certificate", name)
	}
	return c, nil
}

// checkCerts checks the public part of a CA: flags, algorithms, name
// constraints, signatures and validity at now. It returns the permitted
// set both certificates carry.
func checkCerts(root, inter *x509.Certificate, now time.Time) (permitted, error) {
	for _, c := range []struct {
		name string
		c    *x509.Certificate
	}{{"root.pem", root}, {"ca.pem", inter}} {
		pub, ok := c.c.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() || c.c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			return permitted{}, fmt.Errorf("%s: not an ECDSA P-256 certificate signed with SHA-256", c.name)
		}
		if now.Before(c.c.NotBefore) {
			return permitted{}, fmt.Errorf("%s: not valid before %s", c.name, c.c.NotBefore.UTC().Format(time.RFC3339))
		}
		if now.After(c.c.NotAfter) {
			return permitted{}, fmt.Errorf("%w: %s expired at %s", ErrCAExpired, c.name, c.c.NotAfter.UTC().Format(time.RFC3339))
		}
		if c.c.RequireExplicitPolicy != 0 || c.c.RequireExplicitPolicyZero || c.c.InhibitPolicyMapping != 0 || c.c.InhibitPolicyMappingZero ||
			c.c.InhibitAnyPolicy != 0 || c.c.InhibitAnyPolicyZero || len(c.c.PolicyMappings) != 0 {
			return permitted{}, fmt.Errorf("%s: has policy constraints or mappings, which snag never writes", c.name)
		}
	}
	if !root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen != 1 || root.KeyUsage&x509.KeyUsageCertSign == 0 ||
		len(root.ExtKeyUsage)+len(root.UnknownExtKeyUsage) != 0 || root.CheckSignatureFrom(root) != nil {
		return permitted{}, errors.New("root.pem: not a root CA (self-signed, CA, path length 1, certificate signing, no extended key usage)")
	}
	if !inter.IsCA || !inter.BasicConstraintsValid || inter.MaxPathLen != 0 || !inter.MaxPathLenZero || inter.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!slices.Equal(inter.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || len(inter.UnknownExtKeyUsage) != 0 {
		return permitted{}, errors.New("ca.pem: not an issuing CA (CA, path length 0, certificate signing, server authentication only)")
	}
	if inter.CheckSignatureFrom(root) != nil {
		return permitted{}, errors.New("ca.pem: not signed by root.pem")
	}
	rp, err := constraintsOf(root, "root.pem")
	if err != nil {
		return permitted{}, err
	}
	ip, err := constraintsOf(inter, "ca.pem")
	if err != nil {
		return permitted{}, err
	}
	if !slices.Equal(slices.Sorted(slices.Values(rp.strings())), slices.Sorted(slices.Values(ip.strings()))) {
		return permitted{}, errors.New("ca.pem: name constraints permit different names from root.pem")
	}
	// Catches unknown critical extensions on either certificate, which the
	// flag checks cannot see: leaves would fail verification.
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := inter.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return permitted{}, fmt.Errorf("ca.pem, root.pem: chain not valid for TLS servers: %s", clean(err.Error()))
	}
	return ip, nil
}

// constraintsOf reads c's name constraints: critical, permitting DNS and
// IP subtrees that are valid permits and include the defaults, with URI
// and email forms limited to "invalid" and nothing excluded.
func constraintsOf(c *x509.Certificate, name string) (permitted, error) {
	bad := fmt.Errorf("%s: name constraints must be critical, permit localhost, 127.0.0.0/8 and ::1/128 plus valid names only, limit URIs and email addresses to \"invalid\" and exclude nothing", name)
	if !c.PermittedDNSDomainsCritical || !slices.Equal(c.PermittedURIDomains, []string{"invalid"}) || !slices.Equal(c.PermittedEmailAddresses, []string{"invalid"}) ||
		len(c.ExcludedDNSDomains)+len(c.ExcludedIPRanges)+len(c.ExcludedURIDomains)+len(c.ExcludedEmailAddresses) != 0 ||
		len(c.PermittedDNSDomains)+len(c.PermittedIPRanges) > maxPermits+len(defaultPermits) {
		return permitted{}, bad
	}
	var p permitted
	for _, d := range c.PermittedDNSDomains {
		if n, _, err := normalizePermit(d, true); err != nil || n != d || !validName(d) {
			return permitted{}, bad
		}
		p.add(d)
	}
	for _, n := range c.PermittedIPRanges {
		a, ok := netip.AddrFromSlice(n.IP)
		ones, bits := n.Mask.Size()
		if !ok || bits != a.BitLen() {
			return permitted{}, bad
		}
		pfx := netip.PrefixFrom(a, ones)
		if s, _, err := normalizePermit(pfx.String(), true); err != nil || s != pfx.String() {
			return permitted{}, bad
		}
		p.add(pfx.String())
	}
	for _, d := range defaultPermits {
		if !slices.Contains(p.strings(), d) {
			return permitted{}, bad
		}
	}
	return p, nil
}

// parseIssuer checks the three PEM files of a CA for consistency at now
// and returns the issuer. Errors name the file and never include key
// bytes.
func parseIssuer(rootPEM, caPEM, keyPEM []byte, now time.Time) (*Issuer, error) {
	root, err := parseCert(rootPEM, "root.pem")
	if err != nil {
		return nil, err
	}
	inter, err := parseCert(caPEM, "ca.pem")
	if err != nil {
		return nil, err
	}
	p, err := checkCerts(root, inter, now)
	if err != nil {
		return nil, err
	}
	der, err := decodeOne(keyPEM, "ca-key.pem", "PRIVATE KEY")
	if err != nil {
		return nil, keyError{err}
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, keyError{errors.New("ca-key.pem: not a PKCS#8 ECDSA P-256 private key")}
	}
	if !key.PublicKey.Equal(inter.PublicKey) {
		return nil, keyError{errors.New("ca-key.pem: does not match ca.pem")}
	}
	return &Issuer{root: root, cert: inter, key: key, perm: p, rootFP: fingerprint(root.Raw)}, nil
}

// keyError marks a problem with the key's contents, which Info cannot
// see because it never reads the key.
type keyError struct{ error }

// certInfo describes a CA from its public certificates.
func certInfo(root, inter *x509.Certificate) Info {
	return Info{
		RootPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})),
		SHA256:    fingerprint(root.Raw),
		Subject:   clean(root.Subject.String()),
		NotBefore: root.NotBefore,
		NotAfter:  root.NotAfter,
		Permitted: func() []string {
			p, err := constraintsOf(root, "root.pem")
			if err != nil {
				return nil
			}
			return p.strings()
		}(),
		IssuerSHA256: fingerprint(inter.Raw),
	}
}

func (i *Issuer) info(source, path string) Info {
	info := certInfo(i.root, i.cert)
	info.Source, info.Path = source, path
	return info
}

// mint signs a leaf for names valid from now, for at most 7 days and
// never past the intermediate's expiry. The chain is leaf plus
// intermediate.
func (i *Issuer) mint(names []string, now time.Time) (*tls.Certificate, error) {
	notAfter := now.Add(leafValidity)
	if end := i.cert.NotAfter.Add(-time.Minute); end.Before(notAfter) {
		notAfter = end
	}
	if !notAfter.After(now) {
		return nil, ErrCAExpired
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if !i.Permits(n) {
			return nil, fmt.Errorf("%q is not permitted by the local CA", n)
		}
		if a, err := netip.ParseAddr(n); err == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(a.Unmap().AsSlice()))
			continue
		}
		if len(tmpl.DNSNames) == 0 && len(n) <= maxCNLen {
			tmpl.Subject.CommonName = n
		}
		tmpl.DNSNames = append(tmpl.DNSNames, n)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := createCertificate(rand.Reader, tmpl, i.cert, &key.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, i.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

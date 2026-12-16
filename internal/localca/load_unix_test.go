//go:build unix

package localca

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeChain writes a CA dir from templates edited by edit, signed the way
// snag signs them unless edit changes that.
func writeChain(t *testing.T, edit func(root, inter *x509.Certificate)) string {
	t.Helper()
	_, lo, _ := net.ParseCIDR("127.0.0.0/8")
	_, v6, _ := net.ParseCIDR("::1/128")
	tmpl := func(cn string, pathlen int) *x509.Certificate {
		return &x509.Certificate{
			Subject:                     pkix.Name{CommonName: cn},
			NotBefore:                   time.Now().Add(-time.Hour),
			NotAfter:                    time.Now().Add(time.Hour),
			IsCA:                        true,
			BasicConstraintsValid:       true,
			MaxPathLen:                  pathlen,
			MaxPathLenZero:              pathlen == 0,
			KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         []string{"localhost"},
			PermittedIPRanges:           []*net.IPNet{lo, v6},
			PermittedURIDomains:         []string{"invalid"},
			PermittedEmailAddresses:     []string{"invalid"},
		}
	}
	rt, it := tmpl("root", 1), tmpl("inter", 0)
	it.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	edit(rt, it)
	root, rootKey := signWith(t, rt, nil, nil)
	inter, key := signWith(t, it, root, rootKey)
	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
	put(t, dir, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw}))
	put(t, dir, "ca-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return dir
}

func TestLoadAcceptsAHandBuiltChain(t *testing.T) {
	if _, err := Load(writeChain(t, func(_, _ *x509.Certificate) {})); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusesUnsafeFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string) string // returns the dir to load
		want  string
	}{
		{"key mode 0644", func(t *testing.T, dir string) string {
			chmod(t, filepath.Join(dir, "ca-key.pem"), 0o644)
			return dir
		}, "ca-key.pem: permissions 0644 allow group or others to read; fix with chmod 600"},
		{"key mode 0640", func(t *testing.T, dir string) string {
			chmod(t, filepath.Join(dir, "ca-key.pem"), 0o640)
			return dir
		}, "ca-key.pem: permissions 0640"},
		{"key mode 0000", func(t *testing.T, dir string) string {
			chmod(t, filepath.Join(dir, "ca-key.pem"), 0)
			return dir
		}, "ca-key.pem: not readable by its owner; fix with chmod 600"},
		{"key mode 0200", func(t *testing.T, dir string) string {
			chmod(t, filepath.Join(dir, "ca-key.pem"), 0o200)
			return dir
		}, "ca-key.pem: not readable by its owner; fix with chmod 600"},
		{"symlinked file", func(t *testing.T, dir string) string {
			moved := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.Rename(filepath.Join(dir, "ca.pem"), moved); err != nil {
				t.Fatal(err)
			}
			symlink(t, moved, filepath.Join(dir, "ca.pem"))
			return dir
		}, "ca.pem: is a symlink; refusing to use it"},
		{"symlinked dir", func(t *testing.T, dir string) string {
			link := filepath.Join(t.TempDir(), "ca")
			symlink(t, dir, link)
			return link
		}, "is a symlink"},
		{"fifo", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "root.pem")
			_ = os.Remove(p)
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			return dir
		}, "root.pem: not a regular file"},
		{"two hard links", func(t *testing.T, dir string) string {
			if err := os.Link(filepath.Join(dir, "ca-key.pem"), filepath.Join(t.TempDir(), "k")); err != nil {
				t.Fatal(err)
			}
			return dir
		}, "ca-key.pem: has 2 hard links"},
		{"larger than 64 KiB", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
			put(t, dir, "ca.pem", append(b, make([]byte, 64<<10)...))
			return dir
		}, "ca.pem: larger than 65536 bytes"},
		{"two PEM blocks", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "root.pem"))
			put(t, dir, "root.pem", append(b, b...))
			return dir
		}, "root.pem: expected exactly one CERTIFICATE PEM block"},
		{"trailing text", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "root.pem"))
			put(t, dir, "root.pem", append(b, "junk"...))
			return dir
		}, "root.pem: expected exactly one CERTIFICATE PEM block"},
		{"leading text", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "root.pem"))
			put(t, dir, "root.pem", append([]byte("junk\n"), b...))
			return dir
		}, "root.pem: expected exactly one CERTIFICATE PEM block"},
		{"unterminated block in front", func(t *testing.T, dir string) string {
			k, _ := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
			b, _ := os.ReadFile(filepath.Join(dir, "root.pem"))
			put(t, dir, "root.pem", append([]byte(strings.Replace(string(k), "-----END PRIVATE KEY-----", "", 1)), b...))
			return dir
		}, "root.pem: expected exactly one CERTIFICATE PEM block"},
		{"mismatched END in front", func(t *testing.T, dir string) string {
			k, _ := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
			put(t, dir, "ca-key.pem", append([]byte(strings.Replace(string(k), "-----END PRIVATE KEY-----", "-----END CERTIFICATE-----", 1)), k...))
			return dir
		}, "ca-key.pem: expected exactly one PRIVATE KEY PEM block"},
		{"junk BEGIN line in front", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "root.pem"))
			put(t, dir, "root.pem", append([]byte("-----BEGIN FOO-----\nthis is not pem\n"), b...))
			return dir
		}, "root.pem: expected exactly one CERTIFICATE PEM block"},
		{"broken block in front", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
			put(t, dir, "ca.pem", append([]byte("-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n"), b...))
			return dir
		}, "ca.pem: expected exactly one CERTIFICATE PEM block"},
		{"wrong block type", func(t *testing.T, dir string) string {
			b, _ := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
			put(t, dir, "ca-key.pem", []byte(strings.ReplaceAll(string(b), "PRIVATE KEY", "EC PRIVATE KEY")))
			return dir
		}, "ca-key.pem: expected exactly one PRIVATE KEY PEM block"},
		{"mismatched key", func(t *testing.T, dir string) string {
			other := newCA(t, CreateOptions{})
			b, _ := os.ReadFile(filepath.Join(other, "ca-key.pem"))
			put(t, dir, "ca-key.pem", b)
			return dir
		}, "ca-key.pem: does not match ca.pem"},
		{"intermediate from another root", func(t *testing.T, dir string) string {
			other := newCA(t, CreateOptions{})
			b, _ := os.ReadFile(filepath.Join(other, "root.pem"))
			put(t, dir, "root.pem", b)
			return dir
		}, "ca.pem: not signed by root.pem"},
		{"missing dir", func(t *testing.T, dir string) string { return filepath.Join(dir, "nope") }, "no local CA"},
		{"missing file", func(t *testing.T, dir string) string {
			_ = os.Remove(filepath.Join(dir, "ca.pem"))
			return dir
		}, "ca.pem: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.setup(t, newCA(t, CreateOptions{}))
			done := make(chan error, 1)
			go func() { _, err := Load(dir); done <- err }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want %q", err, tc.want)
				}
				if err != nil && strings.Contains(err.Error(), dir+"/") {
					t.Errorf("error repeats the dir path: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Load blocked")
			}
		})
	}
}

func TestLoadRefusesBadChains(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(root, inter *x509.Certificate)
		want string
	}{
		{"expired", func(r, i *x509.Certificate) {
			r.NotAfter, i.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
		}, "expired"},
		{"not yet valid", func(r, i *x509.Certificate) { i.NotBefore = time.Now().Add(time.Minute) }, "ca.pem: not valid before"},
		{"no constraints", func(r, i *x509.Certificate) {
			for _, c := range []*x509.Certificate{r, i} {
				c.PermittedDNSDomainsCritical, c.PermittedDNSDomains, c.PermittedIPRanges, c.PermittedURIDomains, c.PermittedEmailAddresses = false, nil, nil, nil, nil
			}
		}, "root.pem: name constraints"},
		{"constraints not critical", func(r, i *x509.Certificate) { i.PermittedDNSDomainsCritical = false }, "ca.pem: name constraints"},
		{"no IP constraints", func(r, i *x509.Certificate) { i.PermittedIPRanges = nil }, "ca.pem: name constraints"},
		{"sets differ", func(r, i *x509.Certificate) { r.PermittedDNSDomains = []string{"localhost", "test"} }, "different names"},
		{"uri open", func(r, i *x509.Certificate) { i.PermittedURIDomains = nil }, "ca.pem: name constraints"},
		{"excluded", func(r, i *x509.Certificate) { i.ExcludedDNSDomains = []string{"a.localhost"} }, "ca.pem: name constraints"},
		{"empty dns", func(r, i *x509.Certificate) {
			r.PermittedDNSDomains = []string{"localhost", ""}
			i.PermittedDNSDomains = []string{"localhost", ""}
		}, "name constraints"},
		{"IP text as DNS constraints", func(r, i *x509.Certificate) {
			for _, c := range []*x509.Certificate{r, i} {
				c.PermittedDNSDomains, c.PermittedIPRanges = []string{"localhost", "127.0.0.0/8", "::1/128"}, nil
			}
		}, "root.pem: name constraints"},
		{"IP range as a DNS constraint", func(r, i *x509.Certificate) {
			r.PermittedDNSDomains = []string{"localhost", "10.0.0.0/8"}
			i.PermittedDNSDomains = []string{"localhost", "10.0.0.0/8"}
		}, "root.pem: name constraints"},
		{"intermediate pathlen 1", func(r, i *x509.Certificate) { i.MaxPathLen, i.MaxPathLenZero = 1, false }, "ca.pem: not an issuing CA"},
		{"root pathlen unlimited", func(r, i *x509.Certificate) { r.MaxPathLen = -1 }, "root.pem: not a root CA"},
		{"intermediate without EKU", func(r, i *x509.Certificate) { i.ExtKeyUsage = nil }, "ca.pem: not an issuing CA"},
		{"no cert sign", func(r, i *x509.Certificate) { i.KeyUsage = x509.KeyUsageDigitalSignature }, "ca.pem"},
		{"root EKU without server auth", func(r, i *x509.Certificate) {
			r.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}, "root.pem: not a root CA"},
		{"unknown critical extension on ca.pem", func(r, i *x509.Certificate) {
			i.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
		}, "not valid for TLS servers"},
		{"unknown critical extension on root.pem", func(r, i *x509.Certificate) {
			r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
		}, "not valid for TLS servers"},
		{"explicit policy required below ca.pem", func(r, i *x509.Certificate) {
			i.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true, Value: []byte{0x30, 0x03, 0x80, 0x01, 0x01}}}
		}, "ca.pem: has policy constraints or mappings"},
		{"any policy inhibited on root.pem", func(r, i *x509.Certificate) {
			r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 54}, Critical: true, Value: []byte{0x02, 0x01, 0x00}}}
		}, "root.pem: has policy constraints or mappings"},
		{"long name outside the constraints on ca.pem", func(r, i *x509.Certificate) {
			i.DNSNames = []string{strings.Repeat("a", 2000) + ".example"}
		}, "not valid for TLS servers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeChain(t, tc.edit))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if err != nil && len(err.Error()) > 1024 {
				t.Errorf("error of %d bytes", len(err.Error()))
			}
		})
	}
}

func TestLoadRefusesFilesOfAnotherUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to chown")
	}
	for _, name := range []string{"root.pem", "ca.pem", "ca-key.pem", ""} {
		dir := newCA(t, CreateOptions{})
		if err := os.Chown(filepath.Join(dir, name), 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "not the current user") {
			t.Errorf("%q owned by another user: %v", name, err)
		}
	}
	dir := newCA(t, CreateOptions{})
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err == nil || !strings.Contains(err.Error(), "not the current user") {
		t.Errorf("Remove of another user's dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca-key.pem")); err != nil {
		t.Error("files were removed")
	}
	dir = newCA(t, CreateOptions{})
	if err := os.Chown(filepath.Join(dir, "ca-key.pem"), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err == nil || !strings.Contains(err.Error(), "not the current user") {
		t.Errorf("Remove of another user's file: %v", err)
	}
	state := t.TempDir()
	other := filepath.Join(state, "ca.tmp-x")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(other, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if len(Leftovers(state)) != 0 {
		t.Error("another user's dir listed as ours")
	}
	if _, _, err := Create(filepath.Join(state, "ca"), CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("another user's dir was swept")
	}
}

func TestDirSourceInfoErrorIsPrintable(t *testing.T) {
	state := filepath.Join(t.TempDir(), "st\x1b[31mate\nX")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	symlink(t, newCA(t, CreateOptions{}), filepath.Join(state, "ca"))
	info, _ := NewDirSource(filepath.Join(state, "ca"), nil).Info()
	if !strings.Contains(info.Error, "is a symlink") || strings.ContainsAny(info.Error, "\x1b\n") {
		t.Errorf("error %q", info.Error)
	}
}

func TestDirSourceInfoDropsAFixedLoadError(t *testing.T) {
	for _, tc := range []struct {
		name        string
		break_, fix func(t *testing.T, dir string, src *dirSource)
	}{
		{"key mode", func(t *testing.T, dir string, _ *dirSource) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0o644) },
			func(t *testing.T, dir string, _ *dirSource) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0o600) }},
		{"key unreadable", func(t *testing.T, dir string, _ *dirSource) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0) },
			func(t *testing.T, dir string, _ *dirSource) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0o600) }},
		{"dir mode", func(t *testing.T, dir string, _ *dirSource) { chmod(t, dir, 0o777) },
			func(t *testing.T, dir string, _ *dirSource) { chmod(t, dir, 0o700) }},
		{"key hard link", func(t *testing.T, dir string, _ *dirSource) {
			if err := os.Link(filepath.Join(dir, "ca-key.pem"), filepath.Join(filepath.Dir(dir), "other")); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, dir string, _ *dirSource) {
			if err := os.Remove(filepath.Join(filepath.Dir(dir), "other")); err != nil {
				t.Fatal(err)
			}
		}},
		{"clock", func(t *testing.T, _ string, src *dirSource) {
			src.now = func() time.Time { return time.Now().Add(-2 * time.Hour) }
		},
			func(t *testing.T, _ string, src *dirSource) { src.now = time.Now }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newCA(t, CreateOptions{})
			src := NewDirSource(dir, nil).(*dirSource)
			tc.break_(t, dir, src)
			if _, err := src.Issuer(); err == nil {
				t.Fatal("Issuer accepted the broken CA")
			}
			tc.fix(t, dir, src)
			if _, err := Load(dir); err != nil {
				t.Fatal(err)
			}
			if info, ok := src.Info(); !ok || info.Error != "" {
				t.Errorf("stale error after the fix: %+v", info)
			}
		})
	}
}

func chmod(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestDirSourceInfoSubjectIsPrintable(t *testing.T) {
	dir := writeChain(t, func(r, _ *x509.Certificate) { r.Subject.CommonName = "evil\x1b[31mred\nline" })
	src := NewDirSource(dir, nil)
	if info, _ := src.Info(); info.Error != "" || !strings.HasPrefix(info.Subject, "CN=evil") || strings.ContainsAny(info.Subject, "\x1b\n") {
		t.Errorf("info %+v", info)
	}
	put(t, dir, "ca.pem", []byte("broken"))
	if info, _ := src.Info(); info.Error == "" || !strings.HasPrefix(info.Subject, "CN=evil") || strings.ContainsAny(info.Subject, "\x1b\n") {
		t.Errorf("root only: %+v", info)
	}
}

// Load, Issuer and Info state a file problem the same way, whatever the
// uid: root can open a file of mode 0000.
func TestFileProblemsAgree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  string
	}{
		{"symlinked ca.pem", func(t *testing.T, dir string) { moveAndLink(t, dir, "ca.pem") }, "ca.pem: is a symlink; refusing to use it"},
		{"symlinked ca-key.pem", func(t *testing.T, dir string) { moveAndLink(t, dir, "ca-key.pem") }, "ca-key.pem: is a symlink; refusing to use it"},
		{"key mode 0000", func(t *testing.T, dir string) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0) }, "ca-key.pem: not readable by its owner; fix with chmod 600"},
		{"key mode 0200", func(t *testing.T, dir string) { chmod(t, filepath.Join(dir, "ca-key.pem"), 0o200) }, "ca-key.pem: not readable by its owner; fix with chmod 600"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := newCA(t, CreateOptions{})
			tc.setup(t, dir)
			if _, err := Load(dir); err == nil || err.Error() != tc.want {
				t.Errorf("Load: %v", err)
			}
			src := NewDirSource(dir, nil)
			if _, err := src.Issuer(); err == nil || err.Error() != tc.want {
				t.Errorf("Issuer: %v", err)
			}
			if info, ok := src.Info(); !ok || info.Error != tc.want {
				t.Errorf("Info: %q", info.Error)
			}
		})
	}
}

func moveAndLink(t *testing.T, dir, name string) {
	t.Helper()
	moved := filepath.Join(t.TempDir(), name)
	if err := os.Rename(filepath.Join(dir, name), moved); err != nil {
		t.Fatal(err)
	}
	symlink(t, moved, filepath.Join(dir, name))
}

// TestDirSourceKeepsALoadedCAAcrossAChmod: once loaded, the CA is reused
// while no file's device, inode, size or modification time changed, so
// loosening the key's permissions alone does not stop it, while Info and
// a fresh load report the problem; touching the key makes the next Issuer
// call load again and refuse. Info quietly sets a directory group or
// others can only read or search back to 0700 and reports one they can
// write.
func TestDirSourceKeepsALoadedCAAcrossAChmod(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	src := NewDirSource(dir, nil)
	iss, err := src.Issuer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	for _, m := range []os.FileMode{0o755, 0o750} {
		chmod(t, dir, m)
		if info, _ := src.Info(); info.Error != "" {
			t.Errorf("Info with the directory at %04o: %q, want no problem", m, info.Error)
		}
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("directory at %04o after Info: %04o, want 0700", m, fi.Mode().Perm())
		}
	}
	chmod(t, dir, 0o777)
	if info, _ := src.Info(); !strings.Contains(info.Error, "CA dir") || !strings.Contains(info.Error, "allow group or others to write") {
		t.Errorf("Info with the directory at 0777: %q", info.Error)
	}
	if again, err := src.Issuer(); err != nil || again != iss {
		t.Fatalf("Issuer with the directory at 0777: %v (same issuer: %v)", err, again == iss)
	}
	chmod(t, dir, 0o700)
	key := filepath.Join(dir, "ca-key.pem")
	chmod(t, key, 0o644)
	if again, err := src.Issuer(); err != nil || again != iss {
		t.Fatalf("Issuer after chmod: %v (same issuer: %v)", err, again == iss)
	}
	if info, _ := src.Info(); !strings.Contains(info.Error, "ca-key.pem") {
		t.Errorf("Info with only the key loosened: %q", info.Error)
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load accepted the loosened CA")
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(key, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Issuer(); err == nil {
		t.Fatal("Issuer accepted the loosened CA after the key file changed")
	}
}

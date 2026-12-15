//go:build unix

package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// TestCAFileFIFODoesNotBlock: a FIFO at tls.ca_file or
// tls.client_ca_file (or a symlink to one) is refused at once. Opening it
// for reading without O_NONBLOCK would wait for a writer forever, while
// the engine holds its lock.
func TestCAFileFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "ca.pem")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	src := ephemeralCA(t)
	for _, path := range []string{fifo, link} {
		spec := rules.ProxySpec{Name: "p", Upstream: "db:5432",
			TLS: &rules.TLSSpec{Upstream: true, CAFile: path}}
		done := make(chan error, 2)
		go func() {
			_, err := UpstreamTLSConfig(spec, nil)
			done <- err
			// The same for tls.client_ca_file.
			_, _, err = ClientTLSConfig(mtls(rules.ClientAuthRequire, path), src, nil)
			if err != nil && !strings.HasPrefix(err.Error(), "proxy api: tls.client_ca_file: ") {
				err = errors.New("client_ca_file error does not name the field")
			}
			done <- err
		}()
		for range 2 {
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("%s: err = %v", path, err)
				}
			case <-time.After(3 * time.Second):
				// Release the blocked open so the test binary can finish.
				if w, err := os.OpenFile(fifo, os.O_WRONLY, 0); err == nil {
					w.Close()
				}
				<-done
				t.Fatalf("%s: opening a FIFO ca_file or client_ca_file blocked", path)
			}
		}
	}
}

// TestCAFileSymlinkToPEM: a symlinked CA bundle (common for system and
// mounted-secret bundles) is still accepted.
func TestCAFileSymlinkToPEM(t *testing.T) {
	_, caPath := testCert(t)
	link := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.Symlink(caPath, link); err != nil {
		t.Fatal(err)
	}
	spec := rules.ProxySpec{Name: "p", Upstream: "db:5432",
		TLS: &rules.TLSSpec{Upstream: true, CAFile: link}}
	cfg, err := UpstreamTLSConfig(spec, nil)
	if err != nil || cfg.RootCAs == nil {
		t.Fatalf("symlinked ca_file: %+v %v", cfg, err)
	}
}

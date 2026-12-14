//go:build unix

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestRunHARSignalledCommand checks that the HAR file is written when the
// command is killed by a signal snag run forwarded to it.
func TestRunHARSignalledCommand(t *testing.T) {
	isolateHome(t)
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "snag.yaml")
	writeFile(t, cfg, "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: "+srv.Listener.Addr().String()+"}\n")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, filepath.Join(dir, "child.txt"))
	t.Setenv(envChildExit, "0")
	t.Setenv(envChildHTTP, "web:1:/x")
	t.Setenv(envChildSleep, "30s")
	send := fakeSignals(t)
	file := filepath.Join(dir, "run.har")
	done := make(chan result, 1)
	go func() { done <- runCLI(t, "run", "-c", cfg, "--har", file, "--", self, "-test.run=^$") }()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the command sent no request")
	}
	send(syscall.SIGTERM)
	r := <-done
	if r.code != 128+int(syscall.SIGTERM) {
		t.Fatalf("exit %d, want %d\n%s", r.code, 128+int(syscall.SIGTERM), r.stderr)
	}
	if n := len(harEntries(t, file)); n != 1 {
		t.Fatalf("%d entries, want 1", n)
	}
}

// TestRunHARSharedDevice checks that --har may share a device with a
// report: writes to it do not replace each other.
func TestRunHARSharedDevice(t *testing.T) {
	isolateHome(t)
	r := runWithExpect(t, "", harRunCfg, []string{"--har", os.DevNull, "--junit", os.DevNull}, nil)
	if r.code != 0 {
		t.Fatalf("exit %d %q", r.code, r.stderr)
	}
}

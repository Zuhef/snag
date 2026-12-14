//go:build unix

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// bigConfig returns a config whose export and run report are several
// times larger than a pipe buffer.
func bigConfig() string {
	proxy := strings.Repeat("p", 63)
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\nseed: 5\nproxies:\n  - {name: %s, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}\nrules:\n", proxy)
	for i := range 1000 {
		fmt.Fprintf(&b, "  - {name: r%04d-%s, proxy: %s, actions: [{delay: {ms: 1}}]}\n", i, strings.Repeat("x", 57), proxy)
	}
	return b.String()
}

// signalWhileBlocked starts cmd with its stdout on a pipe that the test
// stops reading after the first byte, so that the command blocks writing
// output a context cannot interrupt. It then sends one SIGTERM and checks
// that the signal ends the command.
func signalWhileBlocked(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd.Stdout = w
	var errb syncBuffer
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		w.Close()
		t.Fatal(err)
	}
	w.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Process.Kill()
			<-exited
		}
	}()

	// The first byte of output means the command is past everything a
	// signal used to interrupt; the rest does not fit in the pipe.
	if _, err := r.Read(make([]byte, 1)); err != nil {
		t.Fatalf("no output: %v; stderr:\n%s", err, errb.String())
	}
	time.Sleep(200 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		reaped = true
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
		}
		if code != 128+int(syscall.SIGTERM) {
			t.Errorf("exit %d after SIGTERM, want %d; stderr:\n%s", code, 128+int(syscall.SIGTERM), errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("SIGTERM did not end %v while it was blocked writing output; stderr:\n%s", cmd.Args, errb.String())
	}
}

// TestE2EExportSignalWhileWriting checks that SIGTERM ends a client
// command that is blocked writing its output, here "snag export" to a
// stdout nobody reads. A cancelled context cannot interrupt the write, so
// the signal must not just be swallowed.
func TestE2EExportSignalWhileWriting(t *testing.T) {
	bin := snagBinary(t)
	isolateHome(t)
	startInstance(t, bigConfig())
	cmd := exec.Command(bin, "export")
	cmd.Env = testEnv(t.TempDir(), client.EnvAPI+"="+os.Getenv(client.EnvAPI), client.EnvToken+"="+os.Getenv(client.EnvToken))
	signalWhileBlocked(t, cmd)
}

// TestE2ERunSignalWhileWritingReport checks that SIGTERM ends "snag run"
// after the child has exited, while it is blocked writing a report (here
// to a stdout nobody reads). Nothing forwards signals to the child any
// more, so they must not be swallowed either.
func TestE2ERunSignalWhileWritingReport(t *testing.T) {
	bin := snagBinary(t)
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true command")
	}
	cfg := filepath.Join(t.TempDir(), "big.yaml")
	if err := os.WriteFile(cfg, []byte(bigConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfg, "--report", "/dev/stdout", "--", truePath)
	cmd.Env = testEnv(t.TempDir())
	signalWhileBlocked(t, cmd)
}

// TestE2ERunSignalWhileWritingHAR checks that SIGTERM ends "snag run"
// while it is blocked writing the --har file (here to a stdout nobody
// reads) after the child has exited.
func TestE2ERunSignalWhileWritingHAR(t *testing.T) {
	bin := snagBinary(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "har.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(harRunCfg, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", cfg, "--har", "/dev/stdout", "--", self, "-test.run=^$")
	// 200 entries with a 1000-byte query do not fit in a pipe.
	cmd.Env = testEnv(dir, envChild+"=env", envChildOut+"="+filepath.Join(dir, "child.txt"), envChildExit+"=0",
		envChildHTTP+"=api:200:/a?q="+strings.Repeat("x", 1000))
	signalWhileBlocked(t, cmd)
}

// TestE2ECaptureDownloadSignalWhileWriting checks that SIGTERM ends
// "snag capture download -o -" blocked writing to a stdout nobody reads.
func TestE2ECaptureDownloadSignalWhileWriting(t *testing.T) {
	bin := snagBinary(t)
	isolateHome(t)
	in, _ := startMockInstance(t, captureCfg, nil)
	for range 200 {
		proxyGet(t, in, "api", "/a?q="+strings.Repeat("x", 1000))
	}
	cmd := exec.Command(bin, "capture", "download", "all", "-o", "-")
	cmd.Env = testEnv(t.TempDir(), client.EnvAPI+"="+os.Getenv(client.EnvAPI), client.EnvToken+"="+os.Getenv(client.EnvToken))
	signalWhileBlocked(t, cmd)
}

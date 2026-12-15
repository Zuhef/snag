//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRunEphemeralCABeforeReports: the temporary root is removed as soon
// as the command has exited, before snag run writes its reports, which
// can block (a FIFO whose reader does not read) until a signal ends snag
// without its deferred cleanup.
func TestRunEphemeralCABeforeReports(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	childOut, fifo := filepath.Join(dir, "child.txt"), filepath.Join(dir, "report.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// A reader that does not read, and a pipe already full, so that
	// writing the report blocks.
	rfd, err := syscall.Open(fifo, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(rfd)
	wfd, err := syscall.Open(fifo, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for chunk := make([]byte, 4096); ; {
		if _, err := syscall.Write(wfd, chunk); err != nil {
			break // EAGAIN: full
		}
	}
	syscall.Close(wfd)
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), []string{"run", "--ephemeral-ca", "--no-expect", "--report", fifo, "--", self, "-test.run=^$"}, strings.NewReader(""), &out, &errb)
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(childOut)
		if strings.Contains(string(b), "ca_cert="+tmp) && len(runCATemps(t, tmp)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("root still there while the report blocks: %v\nchild: %s\n%s", runCATemps(t, tmp), b, errb.String())
		}
	}
	select {
	case code := <-done:
		t.Fatalf("snag run ended (%d) before its report was read\n%s", code, errb.String())
	default:
	}
	buf := make([]byte, 65536)
	for {
		n, err := syscall.Read(rfd, buf)
		if n == 0 && err == nil {
			break // EOF: snag closed its end
		}
		if err == syscall.EAGAIN {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if code := <-done; code != 0 {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
}

// TestRunEphemeralCASignals: the temporary root is there while the
// command runs and gone after a SIGINT or SIGTERM ended the run.
func TestRunEphemeralCASignals(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		t.Setenv(envChild, "env")
		t.Setenv(envChildOut, "")
		t.Setenv(envChildSleep, "30s")
		send := fakeSignals(t)
		var out, errb syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- execute(context.Background(), []string{"run", "--ephemeral-ca", "--no-expect", "--", self, "-test.run=^$"}, strings.NewReader(""), &out, &errb)
		}()
		deadline := time.Now().Add(10 * time.Second)
		for {
			if m, _ := filepath.Glob(filepath.Join(tmp, "snag-run-*", "ca.pem")); len(m) == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%v: no temporary root appeared\n%s", sig, errb.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		noPrivateKey(t, home, tmp)
		send(sig)
		select {
		case code := <-done:
			if code != 128+int(sig) {
				t.Fatalf("%v: exit %d\n%s", sig, code, errb.String())
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%v: snag run did not end", sig)
		}
		if left := runCATemps(t, tmp); len(left) != 0 {
			t.Fatalf("%v: left behind: %v", sig, left)
		}
	}
}

// TestRunEphemeralCARelativeTMPDIR: with a relative TMPDIR, SNAG_CA_CERT
// is still absolute, so a command that changes directory finds the root.
func TestRunEphemeralCARelativeTMPDIR(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	t.Chdir(base)
	for _, d := range []string{"reltmp", "sub"} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", "reltmp")
	childOut := filepath.Join(base, "child.txt")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	t.Setenv(envChildChdir, "sub")
	if r := runCLI(t, "run", "--ephemeral-ca", "--no-expect", "--", self, "-test.run=^$"); r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	b, err := os.ReadFile(childOut)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "ca_cert="+filepath.Join(base, "reltmp", "snag-run-")) || !strings.Contains(s, "blocks=1 sha256=") || strings.Contains(s, "error") {
		t.Fatalf("child in sub/ saw\n%s", s)
	}
	if left := runCATemps(t, filepath.Join(base, "reltmp")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// upOnce runs snag up in-process with args until it has printed its
// header, then stops it with SIGTERM and returns everything it wrote to
// stdout and stderr (the logs) by then.
func upOnce(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	send := fakeSignals(t)
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- execute(context.Background(), append([]string{"up"}, args...), strings.NewReader(""), &out, &errb)
	}()
	waitFor(t, &out, "Seed: ")
	send(syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("snag up: exit %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("snag up did not stop")
	}
	return out.String(), errb.String()
}

// dashboardLines returns the "Dashboard: " line of out and the line after
// it.
func dashboardLines(t *testing.T, out string) (dash, next string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "Dashboard: ") {
			if i+1 < len(lines) {
				next = lines[i+1]
			}
			return l, next
		}
	}
	t.Fatalf("no dashboard line:\n%s", out)
	return "", ""
}

// assertNoToken fails if tok, raw or query-escaped, appears in any of
// outs.
func assertNoToken(t *testing.T, tok string, outs ...string) {
	t.Helper()
	for _, s := range outs {
		if strings.Contains(s, tok) || strings.Contains(s, url.QueryEscape(tok)) {
			t.Fatalf("token printed:\n%s", s)
		}
	}
}

// SNAG_PRINT_TOKEN=0 with a generated token: the dashboard line carries a
// placeholder and the next line names the token file; the token is in
// neither stdout nor the logs.
func TestUpPrintTokenOffGenerated(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	t.Setenv(envPrintToken, "0")
	out, logs := upOnce(t, "--api", "127.0.0.1:0", "--log-level", "debug")
	tokFile := filepath.Join(home, "snag", "token")
	tok, err := client.ReadToken(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	assertNoToken(t, tok, out, logs)
	dash, next := dashboardLines(t, out)
	base, ok := strings.CutSuffix(dash, "/auth?t=<token>")
	if !ok || !strings.HasPrefix(base, "Dashboard: http://127.0.0.1:") {
		t.Fatalf("dashboard line %q", dash)
	}
	if want := "(token not printed: use $SNAG_TOKEN or the token file " + tokFile + ")"; next != want {
		t.Fatalf("line after the dashboard line %q, want %q", next, want)
	}
	if !strings.HasPrefix(out, dash+"\n"+next+"\n") {
		t.Fatalf("output does not start with the dashboard lines:\n%s", out)
	}
}

// SNAG_PRINT_TOKEN=0 with a token from SNAG_TOKEN: no token file exists,
// so only $SNAG_TOKEN is named.
func TestUpPrintTokenOffFromEnv(t *testing.T) {
	home := isolateHome(t)
	checkGoroutines(t)
	tok := "abc+def&ghi%41#jkl=mno-0123456789"
	t.Setenv(client.EnvToken, tok)
	t.Setenv(envPrintToken, "0")
	out, logs := upOnce(t, "--api", "127.0.0.1:0", "--log-level", "debug")
	assertNoToken(t, tok, out, logs)
	dash, next := dashboardLines(t, out)
	if !strings.HasSuffix(dash, "/auth?t=<token>") {
		t.Fatalf("dashboard line %q", dash)
	}
	if want := "(token not printed: use $SNAG_TOKEN)"; next != want {
		t.Fatalf("line after the dashboard line %q, want %q", next, want)
	}
	if _, err := os.Stat(filepath.Join(home, "snag", "token")); !os.IsNotExist(err) {
		t.Fatalf("token file written for a SNAG_TOKEN token: %v", err)
	}

	// --no-ui never printed the token: its output is unchanged.
	out, logs = upOnce(t, "--api", "127.0.0.1:0", "--no-ui", "--log-level", "debug")
	assertNoToken(t, tok, out, logs)
	if !strings.HasPrefix(out, "API: http://127.0.0.1:") || strings.Contains(out, "token not printed") || strings.Contains(out, "Dashboard") {
		t.Fatalf("--no-ui output:\n%s", out)
	}
}

// Unset, or any value but exactly "0": the dashboard line carries the
// token as before and nothing follows it.
func TestUpPrintTokenOtherValues(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	tok := "abc+def&ghi%41#jkl=mno-0123456789"
	t.Setenv(client.EnvToken, tok)
	for _, v := range []string{"unset", "", "1", "false", "no", " 0", "00"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv(envPrintToken, v)
			if v == "unset" {
				os.Unsetenv(envPrintToken)
			}
			out, _ := upOnce(t, "--api", "127.0.0.1:0")
			dash, next := dashboardLines(t, out)
			s, _ := strings.CutPrefix(dash, "Dashboard: ")
			u, err := url.Parse(s)
			if err != nil || u.Path != "/auth" || u.Query().Get("t") != tok {
				t.Fatalf("dashboard line %q: %v", dash, err)
			}
			if want := "Dashboard: http://" + u.Host + "/auth?t=" + url.QueryEscape(tok); dash != want {
				t.Fatalf("dashboard line %q, want %q", dash, want)
			}
			if strings.Contains(out, "token not printed") || !strings.HasPrefix(out, dash+"\n") {
				t.Fatalf("output:\n%s", out)
			}
			if strings.HasPrefix(next, "(") {
				t.Fatalf("unexpected line after the dashboard line: %q", next)
			}
		})
	}
}

// snag up --help mentions SNAG_PRINT_TOKEN=0.
func TestUpHelpPrintToken(t *testing.T) {
	out := mustCLI(t, "up", "--help")
	if !strings.Contains(out, "SNAG_PRINT_TOKEN=0") {
		t.Fatalf("up --help does not mention SNAG_PRINT_TOKEN=0:\n%s", out)
	}
}

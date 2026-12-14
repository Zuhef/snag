//go:build unix

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/pkg/client"
)

// TestCaptureDownloadFileMode checks that a downloaded HAR is readable by
// its owner only from the moment its temporary file exists, even under
// umask 0, and that replacing a file of the user's keeps its mode.
func TestCaptureDownloadFileMode(t *testing.T) {
	isolateHome(t)
	setUmask(t, 0)
	dir := t.TempDir()
	file := filepath.Join(dir, "c.har")

	tok, err := api.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	half, rest := stubHAR[:20], stubHAR[20:]
	var tmpMode chan string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Snag-Capture-Seq", "1")
		_, _ = w.Write([]byte(half))
		http.NewResponseController(w).Flush()
		// The client is writing the temporary file now.
		tmps, _ := filepath.Glob(filepath.Join(dir, ".c.har.tmp-*"))
		if len(tmps) != 1 {
			tmpMode <- "no temporary file"
		} else {
			fi, err := os.Stat(tmps[0])
			if err != nil {
				tmpMode <- err.Error()
			} else {
				tmpMode <- fi.Mode().Perm().String()
			}
		}
		_, _ = w.Write([]byte(rest))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, tok)

	for _, step := range []struct {
		existing  bool
		want, tmp string
	}{
		{false, "-rw-------", "-rw-------"},
		{true, "-rw-r--r--", "-rw-r--r--"}, // own file: its mode is kept
	} {
		if step.existing {
			writeFile(t, file, "old")
			if err := os.Chmod(file, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		tmpMode = make(chan string, 1)
		if r := runCLI(t, "capture", "download", "c", "-o", file); r.code != 0 {
			t.Fatalf("download: %+v", r)
		}
		if m := <-tmpMode; m != step.tmp {
			t.Errorf("existing %v: temporary file mode %s, want %s", step.existing, m, step.tmp)
		}
		if m := fileMode(t, file).String(); m != step.want {
			t.Errorf("existing %v: file mode %s, want %s", step.existing, m, step.want)
		}
	}
}

// TestCaptureDownloadThroughLink checks that -o naming a symbolic link to
// a file of the user's writes that file in place, and only once the whole
// document arrived: a refused, failed or cut download leaves it as it was.
func TestCaptureDownloadThroughLink(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	target, link := filepath.Join(dir, "yesterday.har"), filepath.Join(dir, "latest.har")
	writeFile(t, target, "OLD")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	unchanged := func(what string) {
		t.Helper()
		if b, err := os.ReadFile(target); err != nil || string(b) != "OLD" {
			t.Fatalf("%s: target now %q, %v", what, b, err)
		}
	}
	s := &harStub{}
	startHARStub(t, "9", stubHAR, s)
	if r := runCLI(t, "capture", "download", "nope", "-o", link, "--clear"); r.code != 1 || !strings.Contains(r.stderr, "404") {
		t.Fatalf("unknown capture: %+v", r)
	}
	unchanged("404")
	if r := runCLI(t, "capture", "download", "_run", "-o", link, "--clear"); r.code != 1 {
		t.Fatalf("invalid name: %+v", r)
	}
	unchanged("invalid name")
	startHARStub(t, "9", stubHAR[:20], s)
	if r := runCLI(t, "capture", "download", "c", "-o", link, "--clear"); r.code != 1 || !strings.Contains(r.stderr, "incomplete") {
		t.Fatalf("cut download: %+v", r)
	}
	unchanged("cut download")
	if len(s.clears) != 0 {
		t.Fatalf("clears after failures: %q", s.clears)
	}

	startHARStub(t, "9", stubHAR, s)
	mustCLI(t, "capture", "download", "c", "-o", link, "--clear")
	if b, err := os.ReadFile(target); err != nil || string(b) != stubHAR {
		t.Fatalf("target after download: %q, %v", b, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link replaced: %v", err)
	}
	if strings.Join(s.clears, ";") != "through=9" {
		t.Fatalf("clears: %q", s.clears)
	}

	// Not synced to disk: an error, and nothing more is cleared.
	orig := syncFile
	syncFile = func(*os.File) error { return errors.New("sync failed") }
	t.Cleanup(func() { syncFile = orig })
	if r := runCLI(t, "capture", "download", "c", "-o", link, "--clear"); r.code != 1 || !strings.Contains(r.stderr, "sync failed") {
		t.Fatalf("unsynced download: %+v", r)
	}
	if len(s.clears) != 1 {
		t.Fatalf("clears after an unsynced download: %q", s.clears)
	}
}

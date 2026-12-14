package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/pkg/client"
)

// captureCfg is mockCfg (proxy api answers /a itself) plus a capture of
// every http proxy.
const captureCfg = mockCfg + `captures:
  - {name: all, proxy: "*"}
`

// captureView reads one capture through "capture get --json".
func captureView(t *testing.T, name string) client.CaptureView {
	t.Helper()
	var v client.CaptureView
	if err := json.Unmarshal([]byte(mustCLI(t, "capture", "get", name, "--json")), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// noFiles fails the test when dir holds anything.
func noFiles(t *testing.T, dir string) {
	t.Helper()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files left in %s: %v", dir, entries)
	}
}

// TestCaptureCommands drives every capture command against a running snag:
// add from flags and files, ls/get/set/on/off/clear/rm with their aliases,
// download to a file, to stdout and with --clear, and every command line
// problem exits 2 without a request.
func TestCaptureCommands(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in, _ := startMockInstance(t, captureCfg, nil)
	dir := t.TempDir()

	out := mustCLI(t, "capture", "add", "--name", "h", "--proxy", "api", "--redact-header", "X-Tenant", "--redact-param", "sid",
		"--max-entries", "50", "--max-bytes", "2097152", "--max-body-bytes", "1024", "--bodies")
	if out != "added capture h: proxy api, on, bodies on\n" {
		t.Fatalf("add: %q", out)
	}
	got := in.eng.Config().Captures[1]
	if got.Name != "h" || got.Proxy != "api" || !got.Enabled || !got.Bodies || got.MaxEntries != 50 || got.MaxBytes != 2097152 ||
		got.MaxBodyBytes != 1024 || strings.Join(got.Redact.Headers, ",") != "x-tenant" || strings.Join(got.Redact.Params, ",") != "sid" {
		t.Fatalf("added capture: %+v", got)
	}
	if out := mustCLI(t, "capture", "add", "--name", "off", "--proxy", "web", "--disabled"); out != "added capture off: proxy web, off, bodies off\n" {
		t.Fatalf("add --disabled: %q", out)
	} else if in.eng.Config().Captures[2].Enabled {
		t.Fatal("add --disabled: capture enabled")
	}
	if r := runCLI(t, "capture", "add", "--name", "h", "--proxy", "api"); r.code != 1 || !strings.Contains(r.stderr, "already exists") {
		t.Fatalf("duplicate add: %+v", r)
	}
	// YAML from stdin, JSON from a file.
	if r := runCLIInput(t, "name: y\nproxy: api\n", "capture", "add", "-f", "-"); r.code != 0 || r.stdout != "added capture y: proxy api, on, bodies off\n" {
		t.Fatalf("add -f -: %+v", r)
	}
	jf := filepath.Join(dir, "j.json")
	writeFile(t, jf, `{"name":"j","proxy":"web","enabled":false}`)
	if out := mustCLI(t, "capture", "add", "-f", jf); out != "added capture j: proxy web, off, bodies off\n" {
		t.Fatalf("add -f json: %q", out)
	}

	for _, args := range [][]string{
		{"capture", "add"},
		{"capture", "add", "--name", "x"},
		{"capture", "add", "--proxy", "api"},
		{"capture", "add", "-f", jf, "--bodies"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-entries", "0"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-entries", "100001"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-bytes", "1048575"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-bytes", "134217729"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-body-bytes", "0"},
		{"capture", "add", "--name", "x", "--proxy", "api", "--max-body-bytes", "8388609"},
		{"capture", "set", "h", "name=z"},
		{"capture", "set", "h", "bogus=1"},
		{"capture", "download", "h"},
		{"capture", "clear"},
		{"capture", "rm"},
	} {
		if r := runCLI(t, args...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2\n%s", args, r.code, r.stderr)
		}
	}
	if n := len(in.eng.Config().Captures); n != 5 {
		t.Fatalf("usage errors changed the captures: %d", n)
	}
	// The bounds are the config's: the limits themselves are accepted.
	mustCLI(t, "capture", "add", "--name", "lim", "--proxy", "api", "--max-entries", "100000", "--max-bytes", "1048576", "--max-body-bytes", "8388608")
	mustCLI(t, "capture", "rm", "lim", "y", "j")

	for range 2 {
		if code, _ := proxyGet(t, in, "api", "/a"); code != 503 && code != 200 {
			t.Fatalf("traffic: %d", code)
		}
	}
	waitSeq(t, in, "all", 2)
	waitSeq(t, in, "h", 2)
	out = mustCLI(t, "capture", "ls")
	if !regexp.MustCompile(`(?m)^NAME +PROXY +STATE +ENTRIES +BYTES +DROPPED\nall +\* +on +2 +[1-9][0-9]* +0\nh +api +on +2 +[1-9][0-9]* +0\noff +web +off +0 +0 +0\n$`).MatchString(out) {
		t.Fatalf("ls:\n%s", out)
	}
	var list []client.CaptureView
	if err := json.Unmarshal([]byte(mustCLI(t, "capture", "list", "--json")), &list); err != nil || len(list) != 3 || list[1].Status.Entries != 2 {
		t.Fatalf("ls --json: %v %+v", err, list)
	}

	// get prints YAML that add -f takes back.
	y := mustCLI(t, "capture", "get", "h")
	if strings.Contains(y, "status") || !strings.Contains(y, "name: h") || !strings.Contains(y, "- x-tenant") {
		t.Fatalf("get:\n%s", y)
	}
	mustCLI(t, "capture", "rm", "h")
	if r := runCLIInput(t, y, "capture", "add", "-f", "-"); r.code != 0 {
		t.Fatalf("add -f of get output: %+v", r)
	}
	if again := mustCLI(t, "capture", "get", "h"); again != y {
		t.Fatalf("get after round trip:\n%s\nwant\n%s", again, y)
	}

	if out := mustCLI(t, "capture", "set", "h", "max_entries=7", `redact.params=["a","b"]`); out != "updated capture h: proxy api, on, bodies on\n" {
		t.Fatalf("set: %q", out)
	}
	if c := in.eng.Config().Captures[2]; c.MaxEntries != 7 || strings.Join(c.Redact.Params, ",") != "a,b" || c.MaxBodyBytes != 1024 {
		t.Fatalf("set result: %+v", c)
	}

	for _, step := range []struct {
		args []string
		out  string
		on   bool
	}{
		{[]string{"off", "h"}, "capture h off\n", false},
		{[]string{"on", "h"}, "capture h on\n", true},
		{[]string{"stop", "h"}, "capture h off\n", false},
		{[]string{"start", "h"}, "capture h on\n", true},
		{[]string{"disable", "h"}, "capture h off\n", false},
		{[]string{"enable", "h"}, "capture h on\n", true},
	} {
		if out := mustCLI(t, append([]string{"capture"}, step.args...)...); out != step.out {
			t.Fatalf("%v: %q", step.args, out)
		}
		if v := captureView(t, "h"); v.Enabled != step.on || v.Status.Active != step.on {
			t.Fatalf("%v: %+v", step.args, v)
		}
	}

	// download writes a valid HAR; --clear removes what was downloaded.
	for range 2 {
		proxyGet(t, in, "api", "/a")
	}
	waitSeq(t, in, "all", 4)
	waitSeq(t, in, "h", 4) // a re-added capture's seq goes on from the removed one
	file := filepath.Join(dir, "all.har")
	r := runCLI(t, "capture", "download", "all", "-o", file)
	if r.code != 0 || r.stdout != "" || r.stderr != "downloaded capture all to "+file+"\n" {
		t.Fatalf("download: %+v", r)
	}
	doc := readHAR(t, file, 4)
	if r := runCLI(t, "capture", "download", "all", "-o", "-"); r.code != 0 || r.stdout != doc || r.stderr != "downloaded capture all to stdout\n" {
		t.Fatalf("download -o -: %+v", r)
	}
	r = runCLI(t, "capture", "download", "all", "-o", file, "--clear")
	if r.code != 0 || r.stderr != "downloaded capture all to "+file+", cleared through entry 4\n" {
		t.Fatalf("download --clear: %+v", r)
	}
	readHAR(t, file, 4)
	if v := captureView(t, "all"); v.Status.Entries != 0 || v.Status.LastSeq != 4 {
		t.Fatalf("after --clear: %+v", v.Status)
	}
	if v := captureView(t, "h"); v.Status.Entries != 2 {
		t.Fatalf("--clear touched another capture: %+v", v.Status)
	}
	if out := mustCLI(t, "capture", "clear", "h"); out != "capture h cleared\n" {
		t.Fatalf("clear: %q", out)
	}
	if v := captureView(t, "h"); v.Status.Entries != 0 {
		t.Fatalf("after clear: %+v", v.Status)
	}

	// Unknown and reserved names fail without leaving a file.
	empty := t.TempDir()
	for _, name := range []string{"nope", "_run"} {
		target := filepath.Join(empty, name+".har")
		if r := runCLI(t, "capture", "download", name, "-o", target); r.code != 1 {
			t.Fatalf("download %s: %+v", name, r)
		}
		noFiles(t, empty)
		if r := runCLI(t, "capture", "clear", name); r.code != 1 {
			t.Fatalf("clear %s: %+v", name, r)
		}
	}
	if r := runCLI(t, "capture", "rm", "h", "nope", "off"); r.code != 1 || r.stdout != "removed capture h\n" || !strings.Contains(r.stderr, "capture nope:") {
		t.Fatalf("rm: %+v", r)
	}
	if n := len(in.eng.Config().Captures); n != 2 {
		t.Fatalf("rm stopped at the first failure? %d captures", n)
	}
}

// waitSeq waits until capture name has recorded n entries: a proxy
// records an exchange after its client has the whole response.
func waitSeq(t *testing.T, in *instance, name string, n uint64) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if st, _ := in.eng.Captures().Status(name); st.LastSeq >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("capture %s never reached entry %d", name, n)
		}
	}
}

// readHAR reads a downloaded HAR file, checks it is valid with entries
// entries, and returns it.
func readHAR(t *testing.T, path string, entries int) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(b); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var doc struct {
		Log struct {
			Entries []json.RawMessage `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Log.Entries) != entries {
		t.Fatalf("%s: %v, %d entries, want %d", path, err, len(doc.Log.Entries), entries)
	}
	return string(b)
}

// TestCaptureProxyRemove pins what removing a captured proxy says: the
// capture blocks it with the field and the proxy named, and a capture of
// every proxy blocks nothing.
func TestCaptureProxyRemove(t *testing.T) {
	isolateHome(t)
	startMockInstance(t, captureCfg+"  - {name: one, proxy: web}\n", nil)
	r := runCLI(t, "proxy", "rm", "web")
	if r.code != 1 || r.stderr != "snag: validation failed\n  captures[1].proxy: unknown proxy \"web\"\n" {
		t.Fatalf("rm captured proxy: %+v", r)
	}
	mustCLI(t, "capture", "rm", "one")
	mustCLI(t, "proxy", "rm", "web")
}

// harStub is a fake control API that serves one HAR download of capture
// "c" with the given seq and body, and records the clears it gets.
type harStub struct {
	mu     sync.Mutex
	clears []string
	// onClear runs before a clear is answered.
	onClear func()
	// clearStatus answers a clear when not 0.
	clearStatus int
}

func startHARStub(t *testing.T, seq, body string, s *harStub) {
	t.Helper()
	tok, err := api.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/captures/c/har":
			w.Header().Set("X-Snag-Capture-Seq", seq)
			_, _ = w.Write([]byte(body))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/captures/c/clear":
			if s.onClear != nil {
				s.onClear()
			}
			s.mu.Lock()
			s.clears = append(s.clears, r.URL.RawQuery)
			s.mu.Unlock()
			if s.clearStatus != 0 {
				w.WriteHeader(s.clearStatus)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			_, _ = w.Write([]byte(`{"name":"c","proxy":"*","enabled":true,"status":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unexpected request"}`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, tok)
}

const stubHAR = `{"log":{"version":"1.2","creator":{"name":"snag","version":"x"},"entries":[]}}` + "\n"

// TestCaptureDownloadClearOrder pins when --clear clears: only through the
// downloaded seq, only once the file is in place, never for seq 0 (that
// would clear entries recorded after the download) and never after an
// incomplete document; a failed clear keeps the file and says so.
func TestCaptureDownloadClearOrder(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "c.har")

	s := &harStub{}
	s.onClear = func() {
		if b, err := os.ReadFile(file); err != nil || string(b) != stubHAR {
			t.Errorf("clear before the file was in place: %v %q", err, b)
		}
	}
	startHARStub(t, "9", stubHAR, s)
	if r := runCLI(t, "capture", "download", "c", "-o", file, "--clear"); r.code != 0 {
		t.Fatalf("download --clear: %+v", r)
	}
	if strings.Join(s.clears, ";") != "through=9" {
		t.Fatalf("clears: %q", s.clears)
	}

	// Without --clear nothing is cleared.
	s = &harStub{}
	startHARStub(t, "9", stubHAR, s)
	mustCLI(t, "capture", "download", "c", "-o", file)
	if len(s.clears) != 0 {
		t.Fatalf("clears without --clear: %q", s.clears)
	}

	// seq 0: nothing was downloaded, so nothing is cleared.
	s = &harStub{}
	startHARStub(t, "0", stubHAR, s)
	if r := runCLI(t, "capture", "download", "c", "-o", "-", "--clear"); r.code != 0 || r.stdout != stubHAR || r.stderr != "downloaded capture c to stdout\n" {
		t.Fatalf("download seq 0: %+v", r)
	}
	if len(s.clears) != 0 {
		t.Fatalf("clears for seq 0: %q", s.clears)
	}

	// An incomplete document: an error, no file, no clear.
	s = &harStub{}
	startHARStub(t, "9", stubHAR[:len(stubHAR)-3], s)
	cut := filepath.Join(t.TempDir(), "cut.har")
	if r := runCLI(t, "capture", "download", "c", "-o", cut, "--clear"); r.code != 1 || !strings.Contains(r.stderr, "incomplete") {
		t.Fatalf("incomplete download: %+v", r)
	}
	noFiles(t, filepath.Dir(cut))
	if len(s.clears) != 0 {
		t.Fatalf("clears after an incomplete document: %q", s.clears)
	}

	// A failed clear: the file is there and the error says the entries
	// were kept.
	s = &harStub{clearStatus: http.StatusInternalServerError}
	startHARStub(t, "9", stubHAR, s)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "capture", "download", "c", "-o", file, "--clear")
	if r.code != 1 || !strings.Contains(r.stderr, "downloaded capture c to "+file+", but clearing it failed (its entries are kept)") {
		t.Fatalf("failed clear: %+v", r)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != stubHAR {
		t.Fatalf("file after a failed clear: %v %q", err, b)
	}
}

// TestCaptureDropped pins what the DROPPED column counts: entries lost,
// not entries kept without their bodies.
func TestCaptureDropped(t *testing.T) {
	if n := captureDropped(client.CaptureDropped{TooLarge: 1, BudgetBodies: 2, PolicyChanged: 4}); n != 5 {
		t.Fatalf("dropped %d, want 5", n)
	}
}

// TestWriteFileAtomicFromFailure checks that a failing writer leaves an
// existing target untouched and no temporary file behind.
func TestWriteFileAtomicFromFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	writeFile(t, path, "old")
	boom := errors.New("boom")
	err := writeFileAtomicFrom(path, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("target changed: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
}

// TestCaptureDownloadSyncFailure checks that the file is synced before it
// replaces the old one: when the sync fails, the old file stays and
// nothing is cleared.
func TestCaptureDownloadSyncFailure(t *testing.T) {
	isolateHome(t)
	file := filepath.Join(t.TempDir(), "c.har")
	writeFile(t, file, "old")
	boom := errors.New("sync failed")
	orig := syncFile
	syncFile = func(*os.File) error { return boom }
	t.Cleanup(func() { syncFile = orig })
	s := &harStub{}
	startHARStub(t, "9", stubHAR, s)
	if r := runCLI(t, "capture", "download", "c", "-o", file, "--clear"); r.code != 1 || !strings.Contains(r.stderr, "sync failed") {
		t.Fatalf("download: %+v", r)
	}
	if b, _ := os.ReadFile(file); string(b) != "old" || len(s.clears) != 0 {
		t.Fatalf("file %q, clears %q", b, s.clears)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
}

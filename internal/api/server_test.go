package api

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func newBareEngine(t *testing.T) *engine.Engine {
	t.Helper()
	cfg, err := rules.Load([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(cfg, engine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	return eng
}

func TestListenRefusesRemote(t *testing.T) {
	checkGoroutines(t)
	eng := newBareEngine(t)
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:0", "example.com:0"} {
		if _, err := New(eng, Options{Listen: addr, Token: testToken}); err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"nope", "127.0.0.1:99999"} {
		if _, err := New(eng, Options{Listen: addr, Token: testToken}); err == nil {
			t.Errorf("%s accepted", addr)
		}
	}
	if _, err := New(eng, Options{ServeUI: true, Token: testToken}); err == nil {
		t.Error("ServeUI without UI accepted")
	}
	if _, err := New(nil, Options{Token: testToken}); err == nil {
		t.Error("nil engine accepted")
	}
	for _, tok := range []string{"short", strings.Repeat("a", 20) + " b", strings.Repeat("a", 20) + ";", strings.Repeat("a", MaxTokenLen+1)} {
		if _, err := New(eng, Options{Token: tok}); err == nil {
			t.Errorf("token %q accepted", tok)
		}
	}

	// With AllowRemote it starts and warns loudly; IP-literal Hosts work.
	logs := &syncBuffer{}
	srv, err := New(eng, Options{Listen: "0.0.0.0:0", AllowRemote: true, Token: testToken,
		Logger: slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "SECURITY WARNING") {
		t.Errorf("no warning logged: %s", logs.String())
	}
	if strings.Contains(logs.String(), testToken) {
		t.Error("token logged")
	}
	_, port, _ := strings.Cut(addr, "]:")
	if port == "" {
		_, port, _ = strings.Cut(addr, ":")
	}
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	get := func(host string) int {
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/v1/state", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+testToken)
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if s := get("192.0.2.7:" + port); s != http.StatusOK {
		t.Errorf("IP literal host: %d", s)
	}
	if s := get("rebind.example:" + port); s != http.StatusMisdirectedRequest {
		t.Errorf("DNS host: %d", s)
	}
	// Close the client's idle (and speculatively dialed, never used)
	// connections first: the server waits for those like any idle peer.
	tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal("second shutdown:", err)
	}
	if _, err := srv.Start(ctx); err == nil {
		t.Error("start after shutdown succeeded")
	}
}

func TestStartTwiceAndBindFailure(t *testing.T) {
	checkGoroutines(t)
	eng := newBareEngine(t)
	srv, err := New(eng, Options{Listen: "127.0.0.1:0", Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if srv.Addr() != addr {
		t.Errorf("Addr %q vs %q", srv.Addr(), addr)
	}
	srv.mu.Lock()
	hs := srv.srv
	srv.mu.Unlock()
	if hs.ReadHeaderTimeout != 5*time.Second || hs.ReadTimeout != 30*time.Second || hs.WriteTimeout != 30*time.Second ||
		hs.IdleTimeout != 120*time.Second || hs.MaxHeaderBytes != 64<<10 {
		t.Errorf("server limits: %+v", hs)
	}
	if _, err := srv.Start(t.Context()); err == nil {
		t.Error("second start succeeded")
	}
	other, err := New(eng, Options{Listen: addr, Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Start(t.Context()); err == nil {
		t.Error("bind on a used port succeeded")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := other.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestGeneratedTokenFile(t *testing.T) {
	checkGoroutines(t)
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("HOME", t.TempDir())
	eng := newBareEngine(t)
	srv, err := New(eng, Options{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := srv.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(ctx)
	want := filepath.Join(state, "snag", "token")
	if srv.TokenFile() != want {
		t.Fatalf("token file %q, want %q", srv.TokenFile(), want)
	}
	if len(srv.Token()) != 43 {
		t.Errorf("token length %d", len(srv.Token()))
	}
	fi, err := os.Stat(want)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %o", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(want))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %o", di.Mode().Perm())
	}
	p, err := client.DefaultTokenPath()
	if err != nil || p != want {
		t.Fatalf("DefaultTokenPath %q %v", p, err)
	}
	tok, err := client.ReadToken(p)
	if err != nil || tok != srv.Token() {
		t.Fatalf("ReadToken %q %v", tok, err)
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(filepath.Dir(want))
	if len(entries) != 1 {
		t.Errorf("dir entries %v", entries)
	}
	// A second server that starts replaces the token atomically (the
	// last instance to start owns the file).
	srv2, err := New(eng, Options{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if srv2.Token() == srv.Token() {
		t.Error("token reused")
	}
	if tok, _ := client.ReadToken(p); tok != srv.Token() {
		t.Error("token file replaced before Start")
	}
	if _, err := srv2.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer srv2.Shutdown(ctx)
	if tok, _ := client.ReadToken(p); tok != srv2.Token() {
		t.Error("token file not replaced")
	}
	// A provided token is not written.
	srv3, err := New(eng, Options{Token: testToken, TokenFile: filepath.Join(state, "other", "token")})
	if err != nil {
		t.Fatal(err)
	}
	if srv3.TokenFile() != "" {
		t.Error("provided token reported a file")
	}
	if _, err := os.Stat(filepath.Join(state, "other")); !os.IsNotExist(err) {
		t.Error("provided token was written")
	}

	// World-readable token file is rejected by the client.
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadToken(p); err == nil || !strings.Contains(err.Error(), "too open") {
		t.Errorf("0644 token accepted: %v", err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadToken(p); err == nil {
		t.Error("0640 token accepted")
	}
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadToken(p); err != nil {
		t.Errorf("0400 token rejected: %v", err)
	}
}

func TestTokenDirChecks(t *testing.T) {
	root := t.TempDir()

	// A loose (group/other readable) dir owned by us is tightened.
	loose := filepath.Join(root, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteTokenFile(filepath.Join(loose, "token"), "abc"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o700 {
		t.Errorf("loose dir mode %o", fi.Mode().Perm())
	}

	// A group/world-writable dir is refused.
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WriteTokenFile(filepath.Join(open, "token"), "abc"); err == nil || !strings.Contains(err.Error(), "write") {
		t.Errorf("world-writable dir accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(open, "token")); !os.IsNotExist(err) {
		t.Error("token written into a world-writable dir")
	}

	// A symlinked token dir is refused.
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteTokenFile(filepath.Join(link, "token"), "abc"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked dir accepted: %v", err)
	}

	// A token path that is a directory is refused.
	dirTok := filepath.Join(real, "token")
	if err := os.Mkdir(dirTok, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteTokenFile(dirTok, "abc"); err == nil {
		t.Error("directory token path accepted")
	}
	if _, err := client.ReadToken(dirTok); err == nil {
		t.Error("ReadToken accepted a directory")
	}

	// Start surfaces the error.
	if err := os.Mkdir(filepath.Join(open, "snag"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(open, "snag"), 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", open)
	t.Setenv("HOME", t.TempDir())
	srv, err := New(newBareEngine(t), Options{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(t.Context()); err == nil {
		t.Error("Start accepted a world-writable token dir")
	}
	_ = srv.Shutdown(t.Context())
}

func TestDefaultTokenPathFallbacks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	p, err := client.DefaultTokenPath()
	if err != nil || p != filepath.Join(home, ".local", "state", "snag", "token") {
		t.Errorf("%q %v", p, err)
	}
	// A relative XDG_STATE_HOME is ignored, as the XDG spec requires.
	t.Setenv("XDG_STATE_HOME", "relative/dir")
	p, err = client.DefaultTokenPath()
	if err != nil || p != filepath.Join(home, ".local", "state", "snag", "token") {
		t.Errorf("%q %v", p, err)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadToken(empty); err == nil {
		t.Error("empty token accepted")
	}
	if _, err := client.ReadToken(filepath.Join(home, "missing")); err == nil {
		t.Error("missing token accepted")
	}
	huge := filepath.Join(t.TempDir(), "huge")
	if err := os.WriteFile(huge, []byte(strings.Repeat("a", client.MaxTokenFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadToken(huge); err == nil {
		t.Error("huge token accepted")
	}
}

// A server whose Start fails (here: the API port is taken by a running
// snag) must not replace the token file of the instance already running,
// and New alone writes nothing.
func TestFailedStartKeepsTokenFile(t *testing.T) {
	checkGoroutines(t)
	state := t.TempDir()
	tokFile := filepath.Join(state, "snag", "token")
	eng := newBareEngine(t)
	running, err := New(eng, Options{Listen: "127.0.0.1:0", TokenFile: tokFile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tokFile); !os.IsNotExist(err) {
		t.Fatalf("New wrote the token file before Start: %v", err)
	}
	addr, err := running.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer running.Shutdown(ctx)
	if tok, err := client.ReadToken(tokFile); err != nil || tok != running.Token() {
		t.Fatalf("token file after Start: %q %v", tok, err)
	}

	second, err := New(eng, Options{Listen: addr, TokenFile: tokFile})
	if err != nil {
		t.Fatal(err)
	}
	if second.TokenFile() != tokFile {
		t.Errorf("TokenFile before Start %q", second.TokenFile())
	}
	if _, err := second.Start(t.Context()); err == nil {
		t.Fatal("second Start on a used port succeeded")
	}
	if tok, err := client.ReadToken(tokFile); err != nil || tok != running.Token() {
		t.Errorf("failed Start replaced the token file of the running server (err %v)", err)
	}
	if err := second.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	// No temp files left behind.
	if entries, _ := os.ReadDir(filepath.Dir(tokFile)); len(entries) != 1 {
		t.Errorf("dir entries %v", entries)
	}
}

// A token file that cannot be written makes Start fail and releases the
// port it bound.
func TestStartTokenFileError(t *testing.T) {
	checkGoroutines(t)
	root := t.TempDir()
	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	eng := newBareEngine(t)
	srv, err := New(eng, Options{Listen: "127.0.0.1:0", TokenFile: filepath.Join(open, "token")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "write") {
		t.Fatalf("Start with an unsafe token dir: %v", err)
	}
	if srv.Addr() != "" {
		t.Errorf("Addr %q after failed Start", srv.Addr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

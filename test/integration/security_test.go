//go:build integration

package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// apiRequest sends a raw request to the control API of p, letting the test
// set any header (including Host), and returns status and body.
func apiRequest(t *testing.T, p *snagProc, method, path string, hdr map[string]string, body string) (int, http.Header, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, p.API+path, r)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	hc := &http.Client{
		Transport:     &http.Transport{Proxy: nil},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, string(b)
}

func TestSecuritySmoke(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, httpProxyConfig(1, up.Addr(), "  []\n"))
	bearer := map[string]string{"Authorization": "Bearer " + snag.Token}
	host := strings.TrimPrefix(snag.API, "http://")

	t.Run("token file permissions", func(t *testing.T) {
		dir := filepath.Join(snag.State, "snag")
		di, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if m := di.Mode().Perm(); m != 0o700 {
			t.Errorf("token dir mode %o, want 700", m)
		}
		fi, err := os.Stat(filepath.Join(dir, "token"))
		if err != nil {
			t.Fatal(err)
		}
		if m := fi.Mode().Perm(); m != 0o600 {
			t.Errorf("token file mode %o, want 600", m)
		}
		if strings.Contains(snag.Stderr(), snag.Token) {
			t.Errorf("token appears in snag's log output")
		}
	})
	t.Run("authentication", func(t *testing.T) {
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", bearer, ""); st != 200 {
			t.Errorf("right token: %d", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", map[string]string{"Authorization": "Bearer wrong-token"}, ""); st != 401 {
			t.Errorf("wrong token: %d, want 401", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", nil, ""); st != 401 {
			t.Errorf("no token: %d, want 401", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", map[string]string{"Authorization": "Basic " + snag.Token}, ""); st != 401 {
			t.Errorf("token with Basic scheme: %d, want 401", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/metrics", nil, ""); st != 401 {
			t.Errorf("/metrics without auth: %d, want 401", st)
		}
		st, h, body := apiRequest(t, snag, "GET", "/metrics", bearer, "")
		if st != 200 || !strings.Contains(body, "snag_requests_total") {
			t.Errorf("/metrics with auth: %d %q", st, body[:min(len(body), 200)])
		}
		if ct := h.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
			t.Errorf("/metrics Content-Type %q", ct)
		}
	})
	t.Run("host and origin", func(t *testing.T) {
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", map[string]string{"Authorization": bearer["Authorization"], "Host": "evil.example:" + portOf(host)}, ""); st != 421 {
			t.Errorf("bad Host: %d, want 421", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", map[string]string{"Authorization": bearer["Authorization"], "Host": "localhost:" + portOf(host)}, ""); st != 200 {
			t.Errorf("localhost Host: %d, want 200", st)
		}
		hdr := map[string]string{"Authorization": bearer["Authorization"], "Origin": "http://evil.example", "Content-Type": "application/json"}
		if st, _, _ := apiRequest(t, snag, "POST", "/v1/panic", hdr, `{"on":true}`); st != 403 {
			t.Errorf("bad Origin on mutation: %d, want 403", st)
		}
		hdr["Origin"] = "http://" + host
		if st, _, _ := apiRequest(t, snag, "POST", "/v1/panic", hdr, `{"on":false}`); st != 200 {
			t.Errorf("same Origin on mutation: %d, want 200", st)
		}
	})
	t.Run("cookie session and CSRF", func(t *testing.T) {
		st, h, _ := apiRequest(t, snag, "GET", "/auth?t="+url.QueryEscape(snag.Token),
			map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}, "")
		key, ok := strings.CutPrefix(h.Get("Location"), "/#session_key=")
		if st != http.StatusSeeOther || !ok || len(key) != 43 {
			t.Fatalf("/auth: %d Location %q, want 303 /#session_key=<key>", st, h.Get("Location"))
		}
		var cookie *http.Cookie
		for _, c := range (&http.Response{Header: h}).Cookies() {
			if c.Name == "snag_session" {
				cookie = c
			}
		}
		if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
			t.Fatalf("session cookie %+v, want HttpOnly SameSite=Strict Path=/", cookie)
		}
		ck := "snag_session=" + cookie.Value
		// Any service on another loopback port the browser visits
		// receives the cookie; replayed alone, it reaches only the
		// (public) dashboard page, not the API.
		stolen := map[string]string{"Cookie": ck, "X-Snag-CSRF": "1", "Content-Type": "application/json"}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/config", stolen, ""); st != 401 {
			t.Errorf("cookie alone reads the config: %d, want 401", st)
		}
		if st, _, _ := apiRequest(t, snag, "POST", "/v1/proxies", stolen,
			`{"name":"exfil","protocol":"tcp","listen":"127.0.0.1:0","upstream":"10.0.0.1:22"}`); st != 401 {
			t.Errorf("cookie alone adds a proxy: %d, want 401", st)
		}
		// (This snag may run without the dashboard: 404 then, but not 401.)
		if st, _, _ := apiRequest(t, snag, "GET", "/", map[string]string{"Cookie": ck}, ""); st == 401 {
			t.Errorf("cookie alone on a dashboard page: %d, want it authenticated", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/v1/state", map[string]string{"Cookie": ck, "X-Snag-Session-Key": key}, ""); st != 200 {
			t.Errorf("cookie read with the session key: %d, want 200", st)
		}
		hdr := map[string]string{"Cookie": ck, "X-Snag-Session-Key": key, "Content-Type": "application/json", "Origin": "http://" + host}
		if st, _, _ := apiRequest(t, snag, "POST", "/v1/panic", hdr, `{"on":true}`); st != 403 {
			t.Errorf("cookie mutation without X-Snag-CSRF: %d, want 403", st)
		}
		hdr["X-Snag-CSRF"] = "1"
		if st, _, _ := apiRequest(t, snag, "POST", "/v1/panic", hdr, `{"on":false}`); st != 200 {
			t.Errorf("cookie mutation with X-Snag-CSRF: %d, want 200", st)
		}
		if st, _, _ := apiRequest(t, snag, "GET", "/auth?t=x", map[string]string{"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors"}, ""); st != 403 {
			t.Errorf("/auth as a subresource: %d, want 403", st)
		}
	})
	t.Run("security headers", func(t *testing.T) {
		_, h, _ := apiRequest(t, snag, "GET", "/v1/state", bearer, "")
		for k, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"Cache-Control":          "no-store",
		} {
			if got := h.Get(k); got != want {
				t.Errorf("%s = %q, want %q", k, got, want)
			}
		}
		if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("CSP = %q", h.Get("Content-Security-Policy"))
		}
	})
	t.Run("http proxy refuses a rebinding Host", func(t *testing.T) {
		addr := snag.Addr("web")
		send := func(host string) int {
			t.Helper()
			req, err := http.NewRequest("GET", "http://"+addr+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			req.Header.Set("Origin", "http://"+host)
			hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
			defer hc.CloseIdleConnections()
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatalf("GET via proxy with Host %q: %v", host, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode
		}
		before := up.hits.Load()
		if st := send("rebind.attacker.test:" + portOf(addr)); st != http.StatusMisdirectedRequest {
			t.Errorf("foreign Host via proxy: %d, want 421", st)
		}
		if n := up.hits.Load() - before; n != 0 {
			t.Errorf("upstream saw %d requests with a foreign Host", n)
		}
		if st := send("localhost:" + portOf(addr)); st != http.StatusOK {
			t.Errorf("localhost Host via proxy: %d, want 200", st)
		}
	})
	t.Run("proxy on a non-loopback address via the API", func(t *testing.T) {
		hdr := map[string]string{"Authorization": bearer["Authorization"], "Content-Type": "application/json"}
		st, _, body := apiRequest(t, snag, "POST", "/v1/proxies", hdr,
			`{"name":"wide","protocol":"tcp","listen":"0.0.0.0:0","upstream":"`+up.Addr()+`"}`)
		if st != 422 || !strings.Contains(body, "allow_remote") {
			t.Errorf("POST non-loopback proxy: %d %s, want 422 naming allow_remote", st, body)
		}
	})
}

func portOf(hostport string) string {
	i := strings.LastIndexByte(hostport, ':')
	return hostport[i+1:]
}

func TestSecurityRefusesNonLoopback(t *testing.T) {
	dir := t.TempDir()
	env := baseEnv(dir)
	wide := filepath.Join(dir, "wide.yaml")
	if err := os.WriteFile(wide, []byte(`version: 1
proxies:
  - name: wide
    protocol: tcp
    listen: 0.0.0.0:0
    upstream: 127.0.0.1:9
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("validate", func(t *testing.T) {
		code, out := runSnagOnce(t, 30*time.Second, env, "validate", "-c", wide)
		if code == 0 || !strings.Contains(out, "allow_remote") {
			t.Errorf("snag validate: exit %d, output %q; want failure naming allow_remote", code, out)
		}
	})
	t.Run("up with a non-loopback proxy", func(t *testing.T) {
		code, out := runSnagOnce(t, 30*time.Second, env, "up", "-c", wide, "--api", "127.0.0.1:0", "--no-ui")
		if code == 0 || !strings.Contains(out, "not a loopback address") || !strings.Contains(out, "allow_remote") {
			t.Errorf("snag up: exit %d, output %q; want failure naming allow_remote", code, out)
		}
	})
	t.Run("up with a non-loopback API", func(t *testing.T) {
		// A valid loopback-only config, so the API address is the only
		// reason to refuse.
		ok := filepath.Join(dir, "ok.yaml")
		if err := os.WriteFile(ok, []byte("version: 1\nproxies: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runSnagOnce(t, 30*time.Second, env, "up", "-c", ok, "--api", "0.0.0.0:0", "--no-ui")
		if code == 0 || !strings.Contains(out, "non-loopback") || !strings.Contains(out, "--allow-remote-api") {
			t.Errorf("snag up --api 0.0.0.0:0: exit %d, output %q; want a non-loopback refusal naming --allow-remote-api", code, out)
		}
		// The same config starts on a loopback API, so the refusal above
		// is about the address and nothing else.
		p := startSnag(t, "version: 1\nproxies: []\n")
		if _, err := p.Client.State(ctxFor(t, 10*time.Second)); err != nil {
			t.Errorf("loopback API with the same config: %v", err)
		}
	})
}

// ---- Redis ----

// fakeUpstream is a loopback server standing in for Redis, run by handle
// for each connection. Close ends every connection and waits for them.
type fakeUpstream struct {
	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]bool
	wg    sync.WaitGroup
}

func startFakeUpstream(t testing.TB, handle func(c net.Conn)) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpstream{ln: ln, conns: map[net.Conn]bool{}}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.mu.Lock()
			u.conns[c] = true
			u.mu.Unlock()
			u.wg.Add(1)
			go func() {
				defer u.wg.Done()
				defer func() {
					u.mu.Lock()
					delete(u.conns, c)
					u.mu.Unlock()
					c.Close()
				}()
				handle(c)
			}()
		}
	}()
	t.Cleanup(u.Close)
	return u
}

func (u *fakeUpstream) Addr() string { return u.ln.Addr().String() }

// Open returns the number of connections the upstream holds.
func (u *fakeUpstream) Open() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.conns)
}

func (u *fakeUpstream) Close() {
	u.ln.Close()
	u.mu.Lock()
	for c := range u.conns {
		c.Close()
	}
	u.mu.Unlock()
	u.wg.Wait()
}

// readUpstreamCommand reads one multibulk request, discarding arguments
// longer than 64 bytes, and returns its upper-cased name.
func readUpstreamCommand(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(line, "*"), "\r\n"))
	if err != nil || line[0] != '*' {
		return "", fmt.Errorf("fake upstream: bad request line %q", line)
	}
	name := ""
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		l, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(hdr, "$"), "\r\n"), 10, 64)
		if err != nil {
			return "", fmt.Errorf("fake upstream: bad bulk header %q", hdr)
		}
		if i == 0 && l <= 64 {
			b := make([]byte, l+2)
			if _, err := io.ReadFull(r, b); err != nil {
				return "", err
			}
			name = strings.ToUpper(string(b[:l]))
			continue
		}
		if _, err := io.CopyN(io.Discard, r, l+2); err != nil {
			return "", err
		}
	}
	return name, nil
}

// pongUpstream answers every request with +PONG.
func pongUpstream(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		if _, err := readUpstreamCommand(r); err != nil {
			return
		}
		if _, err := io.WriteString(c, "+PONG\r\n"); err != nil {
			return
		}
	}
}

// snagGauges reads goroutines, open fds and heap from snag's /metrics.
func snagGauges(t testing.TB, p *snagProc) (goroutines, fds, heap float64) {
	t.Helper()
	b, err := p.Client.Metrics(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return sumMetric(b, "go_goroutines"), sumMetric(b, "process_open_fds"), sumMetric(b, "go_memstats_heap_inuse_bytes")
}

// waitActive waits until snag reports n open client connections.
func waitActive(t testing.TB, p *snagProc, n float64) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		a := activeConns(t, p)
		if a == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("snag reports %g open connections, want %g", a, n)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// startRedisFakeSnag starts snag with one redis proxy, cache, in front of
// upstream, with the rules given (YAML list items).
func startRedisFakeSnag(t testing.TB, upstream, rules string) (*snagProc, string) {
	t.Helper()
	p := startSnag(t, yamlf(`version: 1
seed: 3
proxies:
  - { name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: "%s" }
rules:
%s`, upstream, rules))
	return p, p.Addr("cache")
}

// raceBuild reports whether the snag binary was built with -race, which
// multiplies its memory use, so memory bounds are only logged.
func raceBuild() bool { return os.Getenv("SNAG_INTEG_BUILD_RACE") == "1" }

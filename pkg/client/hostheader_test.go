package client_test

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

func TestHostHeaderValues(t *testing.T) {
	for _, v := range []string{"127.0.0.1:8475", "localhost:1", "[::1]:65535", "LOCALHOST:8475"} {
		c, err := client.New("http://127.0.0.1:8475", testToken, client.WithHostHeader(v))
		if err != nil {
			t.Errorf("%q refused: %v", v, err)
			continue
		}
		c.Close()
	}
	for _, v := range []string{
		"", "127.0.0.1", ":8475", "127.0.0.1:0", "127.0.0.1:65536", "[127.0.0.1]:1", "[localhost]:1", "::1:1",
		"example.com:1", "10.0.0.1:1", "127.0.0.2:1", "127.0.0.1:1x", "127.0.0.1:+1", "127.0.0.1:08475",
		"[::1%25eth0]:1", "[::1%eth0]:1", " 127.0.0.1:1", "127.0.0.1:1 ", "127.0.0.1:1\r\n", "127.0.0.1\n:1",
		"localhost.:1", "[::1]", "0:0:0:0:0:0:0:1:1",
	} {
		if _, err := client.New("http://127.0.0.1:8475", testToken, client.WithHostHeader(v)); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

// The Host header goes on REST calls while the connection goes to the
// base URL, with the client's own transport and with WithHTTPClient.
func TestHostHeaderREST(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	ctx := testCtx(t)
	for _, opts := range [][]client.Option{
		{client.WithHostHeader("127.0.0.1:8475")},
		{client.WithHostHeader("127.0.0.1:8475"), client.WithHTTPClient(srv.Client())},
	} {
		c, err := client.New(srv.URL, testToken, opts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.State(ctx); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	c, err := client.New(srv.URL, testToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.State(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"127.0.0.1:8475", "127.0.0.1:8475", strings.TrimPrefix(srv.URL, "http://")}
	if strings.Join(hosts, ",") != strings.Join(want, ",") {
		t.Fatalf("Host headers %q, want %q", hosts, want)
	}
}

// forward relays every connection accepted on a new loopback port to
// target, like a published container port does.
func forward(t *testing.T, target string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	track := func(c net.Conn) {
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
	}
	wg.Go(func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				in.Close()
				continue
			}
			track(in)
			track(out)
			wg.Go(func() { _, _ = io.Copy(out, in); out.Close() })
			wg.Go(func() { _, _ = io.Copy(in, out); in.Close() })
		}
	})
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

// Through a port mapping the API refuses the mapped Host with 421, on REST
// calls and the event-stream upgrade; WithHostHeader naming the API's own
// port gets through.
func TestHostHeaderThroughPortMapping(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	mapped := "http://" + forward(t, h.addr)

	plain, err := client.New(mapped, testToken)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	var ae *client.APIError
	if _, err := plain.State(ctx); !errors.As(err, &ae) || ae.Status != http.StatusMisdirectedRequest {
		t.Fatalf("REST without the option: %v, want 421", err)
	}
	if _, err := plain.Events(ctx, client.Filter{}); !errors.As(err, &ae) || ae.Status != http.StatusMisdirectedRequest {
		t.Fatalf("events without the option: %v, want 421", err)
	}

	c, err := client.New(mapped, testToken, client.WithHostHeader(h.addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.State(ctx); err != nil {
		t.Fatalf("REST with the option: %v", err)
	}
	s, err := c.Events(ctx, client.Filter{})
	if err != nil {
		t.Fatalf("events with the option: %v", err)
	}
	s.Close()
}

func TestFromEnvAPIHost(t *testing.T) {
	var mu sync.Mutex
	host := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		host = r.Host
		mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, testToken)
	ctx := testCtx(t)
	got := func(opts ...client.Option) string {
		t.Helper()
		c, err := client.FromEnv(opts...)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.State(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return host
	}

	t.Setenv(client.EnvAPIHost, "")
	if h := got(); h != strings.TrimPrefix(srv.URL, "http://") {
		t.Fatalf("unset: Host %q", h)
	}
	t.Setenv(client.EnvAPIHost, " localhost:8475 ")
	if h := got(); h != "localhost:8475" {
		t.Fatalf("set: Host %q", h)
	}
	// An explicit option wins, even over an invalid value.
	if h := got(client.WithHostHeader("[::1]:9")); h != "[::1]:9" {
		t.Fatalf("option over env: Host %q", h)
	}
	t.Setenv(client.EnvAPIHost, "evil.example:1")
	if h := got(client.WithHostHeader("[::1]:9")); h != "[::1]:9" {
		t.Fatalf("option over invalid env: Host %q", h)
	}

	// Invalid: the error names the variable and echoes a short clean
	// excerpt only.
	for _, v := range []string{
		"evil.example:1",
		"127.0.0.1:1\x1b[31m" + strings.Repeat("x", 500),
		strings.Repeat("\xff", 200),
		strings.Repeat("é", 200),
		"\u202e127.0.0.1:1",
		strings.Repeat(`\"`, 100),
	} {
		t.Setenv(client.EnvAPIHost, v)
		_, err := client.FromEnv()
		if err == nil || !strings.Contains(err.Error(), client.EnvAPIHost) {
			t.Fatalf("%q: %v", v, err)
		}
		msg := err.Error()
		i := strings.Index(msg, "(got ")
		if i < 0 {
			t.Fatalf("no excerpt: %s", msg)
		}
		excerpt := msg[i:]
		if strings.ContainsAny(excerpt, "\x1b\u202e") || !utf8.ValidString(msg) {
			t.Fatalf("unclean excerpt: %q", excerpt)
		}
		// The quoted excerpt: "(got " + quotes + ")" around at most 64 bytes.
		if n := len(excerpt) - len(`(got "")`); n > 64 {
			t.Fatalf("excerpt of %d bytes: %q", n, excerpt)
		}
	}
}

func TestCheckRemoteToken(t *testing.T) {
	for _, tok := range []string{strings.Repeat("a", client.MinRemoteTokenBytes), strings.Repeat("a", client.MaxServerTokenBytes), strings.Repeat("Z9-_.~!", 10)} {
		if err := client.CheckRemoteToken(tok); err != nil {
			t.Errorf("len %d refused: %v", len(tok), err)
		}
	}
	for _, tok := range []string{
		"", strings.Repeat("a", client.MinRemoteTokenBytes-1), strings.Repeat("a", client.MaxServerTokenBytes+1),
		strings.Repeat("a", 31) + `"`, strings.Repeat("a", 31) + `\`, strings.Repeat("a", 31) + ";", strings.Repeat("a", 31) + ",",
		strings.Repeat("a", 31) + " ", strings.Repeat("a", 31) + "\x7f", strings.Repeat("a", 31) + "é",
	} {
		err := client.CheckRemoteToken(tok)
		if err == nil {
			t.Errorf("%q accepted", tok)
		} else if tok != "" && strings.Contains(err.Error(), tok) {
			t.Errorf("error echoes the token: %v", err)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	if client.MaxConfigBytes != rules.MaxConfigBytes {
		t.Fatal("MaxConfigBytes differs from the server's")
	}
	doc := []byte("version: 1\nseed: 3\nproxies:\n  - name: db\n    protocol: tcp\n    listen: 127.0.0.1:0\n    upstream: 127.0.0.1:5432\n")
	got, err := client.LoadConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	want, err := rules.Load(doc)
	if err != nil {
		t.Fatal(err)
	}
	gy, err1 := got.MarshalYAML()
	wy, err2 := want.MarshalYAML()
	if err1 != nil || err2 != nil || got.Seed != 3 || len(got.Proxies) != 1 || string(gy) != string(wy) {
		t.Fatalf("LoadConfig %+v differs from rules.Load %+v", got, want)
	}
	_, err = client.LoadConfig([]byte("version: 1\nbogus: 1\n"))
	var ve client.ValidationErrors
	if !errors.As(err, &ve) || len(ve) == 0 {
		t.Fatalf("invalid config: %v, want ValidationErrors", err)
	}
}

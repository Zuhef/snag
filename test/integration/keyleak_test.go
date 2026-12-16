//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// debugHandshake is the debug log record of a port probe on a TLS proxy.
const debugHandshake = `level=DEBUG msg="client TLS handshake ended"`

// keyMarkers betray a private key in any PEM form.
var keyMarkers = []string{"PRIVATE KEY", "-----BEGIN EC", "-----BEGIN PRIVATE"}

// needle is one form of a private key an output could carry.
type needle struct {
	name string
	b    []byte
	fold bool // compare case-insensitively (hex)
}

// leakCheck searches outputs for needles and counts what it searched.
type leakCheck struct {
	needles []needle
	checked int
}

func newLeakCheck() *leakCheck {
	c := &leakCheck{}
	for _, m := range keyMarkers {
		c.needles = append(c.needles, needle{name: "marker " + m, b: []byte(m)})
	}
	for _, m := range []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----"} {
		for i, f := range base64Forms([]byte(m)) {
			c.needles = append(c.needles, needle{name: fmt.Sprintf("marker %s base64 form %d", m, i), b: f})
		}
	}
	return c
}

// base64Forms returns the parts of the base64 of b (standard and URL
// alphabets) that stay the same wherever b sits inside a larger encoded
// blob: b is encoded after 0, 1 and 2 filler bytes, and the first and last
// groups, which depend on the neighbouring bytes, are dropped.
func base64Forms(b []byte) [][]byte {
	var forms [][]byte
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for i := range 3 {
			s := enc.EncodeToString(append(make([]byte, i), b...))
			forms = append(forms, []byte(s[4:len(s)-4]))
		}
	}
	return forms
}

// addKey adds every form of the PKCS#8 ECDSA key in keyPEM: the PEM body,
// each of its base64 lines, the DER, the private scalar raw, in hex and in
// decimal, and the base64 forms (see base64Forms) of the key file, the DER
// and the scalar.
func (c *leakCheck) addKey(t *testing.T, what string, keyPEM []byte) {
	t.Helper()
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		t.Fatalf("%s: no PEM block", what)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("%s: %T, want ECDSA", what, k)
	}
	d, err := ek.Bytes()
	if err != nil || len(d) != 32 {
		t.Fatalf("%s: scalar %d bytes, %v", what, len(d), err)
	}
	lines := strings.Split(strings.TrimSpace(string(keyPEM)), "\n")
	body := lines[1 : len(lines)-1]
	add := func(name string, b []byte, fold bool) {
		c.needles = append(c.needles, needle{name: what + " " + name, b: b, fold: fold})
	}
	add("PEM body", []byte(strings.Join(body, "\n")), false)
	for i, l := range body {
		// A short last line could match by chance; the full forms cover it.
		if len(l) >= 16 {
			add(fmt.Sprintf("PEM line %d", i+1), []byte(l), false)
		}
	}
	for name, b := range map[string][]byte{"key file": keyPEM, "DER": blk.Bytes, "scalar": d} {
		for i, f := range base64Forms(b) {
			add(fmt.Sprintf("%s base64 form %d", name, i), f, false)
		}
	}
	add("DER", blk.Bytes, false)
	add("scalar", d, false)
	add("scalar hex", []byte(hex.EncodeToString(d)), true)
	if s := new(big.Int).SetBytes(d).Text(16); len(s) != 64 {
		add("scalar hex unpadded", []byte(s), true)
	}
	add("scalar decimal", []byte(new(big.Int).SetBytes(d).String()), false)
}

// find returns the names of the needles out holds.
func (c *leakCheck) find(out []byte) []string {
	var found []string
	low := bytes.ToLower(out)
	for _, n := range c.needles {
		hay := out
		if n.fold {
			hay = low
		}
		if bytes.Contains(hay, n.b) {
			found = append(found, n.name)
		}
	}
	return found
}

// check reports a LEAK on t when out holds any needle.
func (c *leakCheck) check(t *testing.T, surface string, out []byte) {
	t.Helper()
	c.checked++
	for _, name := range c.find(out) {
		t.Errorf("LEAK: %s: holds the %s", surface, name)
	}
}

// keyLeakConfig is a config with a terminating http proxy "web" that has a
// mock route, a rule, a capture and a scenario, an event log file and
// trace export to otelURL.
func keyLeakConfig(upstream, logFile, otelURL, extraProxy string) string {
	return yamlf(`version: 1
seed: 7
log: { file: %q }
otel: { endpoint: %q, batch_timeout: 100ms }
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate, cert_names: [localhost, 127.0.0.1] }
    mock:
      block_unmatched: false
      routes:
        - name: canned
          match: { path: /mocked }
          responses:
            - { status: 200, body: ok }
%srules:
  - name: boom
    proxy: web
    match: { path: "/boom" }
    actions:
      - abort: { status: 503 }
  - name: sc-rule
    proxy: web
    enabled: false
    match: { path: "/sc" }
    actions:
      - abort: { status: 502 }
captures:
  - { name: har, proxy: web }
scenarios:
  - name: sc
    phases:
      - { name: p1, enable: [sc-rule] }
`, logFile, otelURL, upstream, extraProxy)
}

// terminatingProxy is a proxy list item "web2" that terminates client TLS
// with the given extra tls fields.
func terminatingProxy(upstream, tlsExtra string) string {
	return yamlf(`  - name: web2
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
    tls: { client: terminate%s }
`, upstream, tlsExtra)
}

// rawAPI sends one request to snag's API and returns its status and the
// whole response (status line, headers and body) as received.
func rawAPI(t *testing.T, p *snagProc, method, path, ctype string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctxFor(t, 30*time.Second), method, p.API+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	dump, err := httputil.DumpResponse(resp, true)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, dump
}

// apiRoutes returns the patterns of the API router, read from routeTable
// in the source, so a route added later is covered too.
func apiRoutes(t *testing.T) []string {
	t.Helper()
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, "internal", "api", "server.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var pats []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "routeTable" {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if cl, ok := n.(*ast.CompositeLit); ok && len(cl.Elts) == 2 {
				if bl, ok := cl.Elts[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					s, err := strconv.Unquote(bl.Value)
					if err != nil {
						t.Fatal(err)
					}
					pats = append(pats, s)
				}
			}
			return true
		})
	}
	if len(pats) < 30 {
		t.Fatalf("found only %d routes in routeTable: %v", len(pats), pats)
	}
	return pats
}

// fillRoute puts the names of the resources of keyLeakConfig into the
// wildcards of pattern.
func fillRoute(t *testing.T, pattern string) string {
	t.Helper()
	segs := strings.Split(pattern, "/")
	for i, s := range segs {
		if !strings.HasPrefix(s, "{") {
			continue
		}
		v := map[string]string{
			"{name}/proxies": "web", "{name}/rules": "boom", "{name}/captures": "har", "{name}/scenarios": "sc",
			"{route}/routes": "canned", "{verb}/sc": "start",
		}[s+"/"+segs[i-1]]
		if v == "" {
			t.Fatalf("route %s: no value for %s; add the resource to keyLeakConfig", pattern, s)
		}
		segs[i] = v
	}
	return strings.Join(segs, "/")
}

// sweepAPI GETs every route of the router and checks each whole response.
// It returns the responses by pattern.
func sweepAPI(t *testing.T, p *snagProc, c *leakCheck) map[string][]byte {
	t.Helper()
	got := map[string][]byte{}
	for _, pat := range append(apiRoutes(t), "/auth") {
		code, dump := rawAPI(t, p, http.MethodGet, fillRoute(t, pat), "", nil)
		c.check(t, "GET "+pat, dump)
		got[pat] = dump
		catchAll := pat == "/v1" || strings.HasSuffix(pat, "/")
		switch {
		case code == http.StatusOK, code == http.StatusMethodNotAllowed:
		case code == http.StatusNotFound && catchAll:
		case pat == "/v1/events" || pat == "/auth": // a WebSocket upgrade and the dashboard login
		default:
			t.Errorf("GET %s: status %d, so the leak check did not see the resource:\n%s", pat, code, dump)
		}
	}
	return got
}

// rawStream records every frame of the event stream until stop is called.
func rawStream(t *testing.T, p *snagProc) (frames *syncBuffer, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := websocket.Dial(ctxFor(t, 10*time.Second), "ws"+strings.TrimPrefix(p.API, "http")+"/v1/events", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: &http.Transport{Proxy: nil}},
		HTTPHeader: http.Header{"Authorization": {"Bearer " + p.Token}},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	conn.SetReadLimit(64 << 20)
	frames = &syncBuffer{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, b, err := conn.Read(ctx)
			if err != nil {
				return
			}
			_, _ = frames.Write(append(b, '\n'))
		}
	}()
	stop = func() {
		cancel()
		_ = conn.CloseNow()
		<-done
	}
	t.Cleanup(stop)
	return frames, stop
}

// rawOTLP is a trace receiver on loopback that keeps every request body.
func rawOTLP(t *testing.T) (*httptest.Server, *syncBuffer) {
	bodies := &syncBuffer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = bodies.Write(b)
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(srv.Close)
	return srv, bodies
}

// tlsTraffic sends good requests (a pass, a fault and a mock answer) and
// two failed handshakes (a client that does not trust the root, and
// plaintext on the TLS port) and a port probe through proxy web, and waits
// for the handshake events.
func tlsTraffic(t *testing.T, p *snagProc, pool *x509.CertPool) {
	t.Helper()
	addr := p.Addr("web")
	hc := httpsClient(t, pool, "localhost", 30*time.Second)
	for path, want := range map[string]int{"/": 200, "/boom": 503, "/mocked": 200} {
		resp, err := hc.Get("https://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
	before := len(handshakeErrors(t, p, "web"))
	if _, err := httpsClient(t, x509.NewCertPool(), "localhost", 10*time.Second).Get("https://" + addr + "/untrusted"); err == nil {
		t.Fatal("a client trusting no root got through")
	}
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	_, _ = io.Copy(io.Discard, conn)
	conn.Close()
	// A port probe gets no event, only a debug log record.
	if probe, err := net.DialTimeout("tcp", addr, 10*time.Second); err == nil {
		probe.Close()
	}
	for deadline := time.Now().Add(10 * time.Second); len(handshakeErrors(t, p, "web")) < before+2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("handshake errors %v, want %d more", handshakeErrors(t, p, "web"), 2)
		}
	}
}

// probeApply sends a change the API must refuse and checks the whole
// refusal; the body must name want, which shows the change failed for the
// intended reason.
func probeApply(t *testing.T, p *snagProc, c *leakCheck, surface, method, path, ctype, body, want string) {
	t.Helper()
	code, dump := rawAPI(t, p, method, path, ctype, []byte(body))
	c.check(t, surface, dump)
	if code < 400 || !bytes.Contains(dump, []byte(want)) {
		t.Errorf("%s: status %d, want a refusal naming %q:\n%s", surface, code, want, dump)
	}
}

// probeCLI runs a client command that must fail and checks its output.
func probeCLI(t *testing.T, p *snagProc, c *leakCheck, want string, args ...string) {
	t.Helper()
	out, errOut, err := p.TryCLI(append(args, "--log-level", "debug")...)
	c.check(t, "snag "+strings.Join(args, " "), []byte(out+errOut))
	if err == nil || !strings.Contains(out+errOut, want) {
		t.Errorf("snag %s: %v, want a failure naming %q:\n%s%s", strings.Join(args, " "), err, want, out, errOut)
	}
}

// applyProbes tries to add a proxy "web2" with tlsExtra through POST
// /v1/proxies, PUT /v1/config, snag import and snag proxy add, each of
// which must be refused naming want.
func applyProbes(t *testing.T, p *snagProc, c *leakCheck, what, upstream, logFile, otelURL, tlsExtra, want string, cliArgs ...string) {
	t.Helper()
	item := terminatingProxy(upstream, tlsExtra)
	probeApply(t, p, c, what+": POST /v1/proxies", http.MethodPost, "/v1/proxies", "application/yaml",
		strings.ReplaceAll(strings.TrimPrefix(item, "  - "), "\n    ", "\n"), want)
	cfg := keyLeakConfig(upstream, logFile, otelURL, item)
	probeApply(t, p, c, what+": PUT /v1/config", http.MethodPut, "/v1/config", "application/yaml", cfg, want)
	file := filepath.Join(t.TempDir(), "import.yaml")
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	probeCLI(t, p, c, want, "import", "-f", file)
	probeCLI(t, p, c, want, append([]string{"proxy", "add", "--name", "web2", "--protocol", "http", "--listen", "127.0.0.1:0", "--upstream", upstream, "--tls-client", "terminate"}, cliArgs...)...)
}

// mustContain fails the test when out lacks want: a surface that never
// saw the TLS activity would make its leak check meaningless.
func mustContain(t *testing.T, surface string, out []byte, want ...string) {
	t.Helper()
	for _, w := range want {
		if !bytes.Contains(out, []byte(w)) {
			t.Errorf("%s lacks %q, so it did not see the TLS traffic:\n%.2000s", surface, w, out)
		}
	}
}

// checkRootOnly fails unless file holds exactly the root in wantPEM.
func checkRootOnly(t *testing.T, file string, wantPEM []byte) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := rootOnly(b, wantPEM); err != nil {
		t.Fatalf("SNAG_CA_CERT: %v:\n%s", err, b)
	}
}

// rootOnly returns an error unless b is, byte for byte apart from
// surrounding white space, one PEM CERTIFICATE block without headers: a
// self-signed CA certificate equal to the one in wantPEM.
func rootOnly(b, wantPEM []byte) error {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(pem.EncodeToMemory(blk))) {
		return fmt.Errorf("holds more or other than one certificate")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !c.IsCA || c.CheckSignatureFrom(c) != nil {
		return fmt.Errorf("not a self-signed root: %v", err)
	}
	if w, _ := pem.Decode(wantPEM); w == nil || !bytes.Equal(w.Bytes, blk.Bytes) {
		return fmt.Errorf("not the CA's root")
	}
	return nil
}

// runCopyingRoot runs snag run with args (the config and CA flags) at
// debug level, with a command that copies $SNAG_CA_CERT to dir/root-copy.pem,
// writes the root from GET /v1/ca to dir/root-api.pem, sends two trusted
// HTTPS requests through proxy web and then, unless live is "", copies
// $TMPDIR and $XDG_STATE_HOME into live while the run still runs. It checks every output of the run and
// returns the copied root's path.
func runCopyingRoot(t *testing.T, c *leakCheck, dir, live string, env []string, args ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	report, har := filepath.Join(dir, "run-report.json"), filepath.Join(dir, "run.har")
	copyTo, apiTo := filepath.Join(dir, "root-copy.pem"), filepath.Join(dir, "root-api.pem")
	script := `cp "$SNAG_CA_CERT" "$1" && "$2" cert export --from-api -o - --log-level debug > "$3" &&
"$4" -test.run=^$ && { [ -z "$5" ] || cp -R "$TMPDIR" "$XDG_STATE_HOME" "$5"; }`
	env = append(env, childEnv+"=https-traffic", "SNAG_INTEG_REQUESTS=2", "SNAG_INTEG_TRUST=1")
	full := append([]string{"run", "--log-level", "debug", "--report", report, "--har", har}, args...)
	full = append(full, "--", "sh", "-c", script, "sh", copyTo, snagBin, apiTo, self, live)
	code, out := runSnagOnce(t, 60*time.Second, env, full...)
	if code != 0 || !strings.Contains(out, "child https: ok=2 failed=0") {
		t.Fatalf("snag run: exit %d:\n%s", code, out)
	}
	c.check(t, "snag run output", []byte(out))
	for _, f := range []string{report, har, apiTo, copyTo} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		c.check(t, "snag run file "+filepath.Base(f), b)
	}
	if b, _ := os.ReadFile(har); !bytes.Contains(b, []byte("https://")) {
		t.Errorf("run HAR holds no HTTPS entry:\n%s", b)
	}
	api, _ := os.ReadFile(apiTo)
	checkRootOnly(t, copyTo, api)
	return copyTo
}

// checkRunExports checks what snag run wrote to its event log file and
// sent to the trace receiver; spans holds the receiver's bodies, of which
// the first sent came before the run.
func checkRunExports(t *testing.T, c *leakCheck, logFile string, spans *syncBuffer, sent int) {
	t.Helper()
	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "snag run event log file", b, `"tls":`)
	c.check(t, "snag run event log file", b)
	for deadline := time.Now().Add(15 * time.Second); !strings.Contains(spans.String()[sent:], "https"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no span of an HTTPS request of snag run reached the receiver")
		}
	}
	c.check(t, "trace export of snag run", []byte(spans.String()[sent:]))
}

// noKeyFileUnder fails for every regular file under dirs that holds a PEM
// private key marker, also base64-encoded, or is a DER private key.
func noKeyFileUnder(t *testing.T, dirs ...string) {
	t.Helper()
	g := newLeakCheck()
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil // removed meanwhile by the running process
			}
			if found := g.find(b); len(found) != 0 {
				t.Errorf("%s holds a private key: %v", p, found)
			}
			if _, err := x509.ParsePKCS8PrivateKey(b); err == nil {
				t.Errorf("%s is a PKCS#8 private key", p)
			}
			if _, err := x509.ParseECPrivateKey(b); err == nil {
				t.Errorf("%s is an EC private key", p)
			}
			return nil
		})
	}
}

// TestKeyLeakPersistentCA: the intermediate key of a CA made by snag cert
// init appears, in none of the forms addKey lists, in any output snag
// produces: API responses of every GET route, the event stream, metrics,
// the event log file, the exported config, HAR captures, exported traces,
// refusals of changes while the CA cannot be loaded or a name is not
// permitted, the proxy status after the CA broke, the debug log of snag up
// and the stdout and stderr of the client commands, the cert commands,
// snag run with its report, HAR, event log file, traces and SNAG_CA_CERT,
// and a start that fails on the CA. snag run's SNAG_CA_CERT is the root
// alone.
func TestKeyLeakPersistentCA(t *testing.T) {
	dir := t.TempDir()
	env := baseEnv(dir)
	c := newLeakCheck()
	var certOut []string
	for _, args := range [][]string{{"cert", "init"}, {"cert", "ensure"}, {"cert", "status"}, {"cert", "status", "--json"}, {"cert", "export"}} {
		code, out := runSnagOnce(t, time.Minute, env, append(args, "--log-level", "debug")...)
		if code != 0 {
			t.Fatalf("snag %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
		certOut = append(certOut, "snag "+strings.Join(args, " "), out)
	}
	caDir := filepath.Join(dir, "state", "snag", "ca")
	keyFile := filepath.Join(caDir, "ca-key.pem")
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(caDir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	c.addKey(t, "CA key", keyPEM)
	// A valid key that does not match the CA, put in its place below.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER})
	c.addKey(t, "wrong key", otherPEM)
	for i := 0; i < len(certOut); i += 2 {
		c.check(t, certOut[i], []byte(certOut[i+1]))
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("root.pem holds no certificate")
	}

	up := startHTTPUpstream(t)
	otel, otelBodies := rawOTLP(t)
	logFile := filepath.Join(dir, "events.jsonl")
	snag := startSnagIn(t, dir, keyLeakConfig(up.Addr(), logFile, otel.URL, ""), "--log-level", "debug")
	minted := time.Now() // the proxy's certificate was minted before the API answered
	frames, stopStream := rawStream(t, snag)
	tlsTraffic(t, snag, pool)

	upAddr := up.Addr()
	t.Run("key readable by others", func(t *testing.T) {
		// A new modification time makes snag re-read the files.
		touch := func(mode os.FileMode) {
			if err := os.Chmod(keyFile, mode); err != nil {
				t.Fatal(err)
			}
			if now := time.Now().Add(time.Second); os.Chtimes(keyFile, now, now) != nil {
				t.Fatal("chtimes")
			}
		}
		touch(0o644)
		defer touch(0o600)
		applyProbes(t, snag, c, "loose key mode", upAddr, logFile, otel.URL, ", cert_names: [127.0.0.1]", "ca-key.pem", "--tls-cert-name", "127.0.0.1")
	})
	if err := os.WriteFile(keyFile, otherPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	applyProbes(t, snag, c, "wrong key", upAddr, logFile, otel.URL, ", cert_names: [127.0.0.1]", "does not match", "--tls-cert-name", "127.0.0.1")

	// The running proxy notices the broken CA at the first handshake a
	// minute after its certificate was minted, and says so in its status.
	time.Sleep(time.Until(minted.Add(61 * time.Second)))
	resp, err := httpsClient(t, pool, "localhost", 30*time.Second).Get("https://" + snag.Addr("web") + "/after")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, st := rawAPI(t, snag, http.MethodGet, "/v1/state", "", nil)
		if bytes.Contains(st, []byte(`"problem":`)) {
			c.check(t, "GET /v1/state with a CA problem", st)
			mustContain(t, "/v1/state", st, "local CA unavailable", "does not match")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no tls.problem in /v1/state:\n%s", st)
		}
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	applyProbes(t, snag, c, "name not permitted", upAddr, logFile, otel.URL, ", cert_names: [www.example.com]", "not permitted", "--tls-cert-name", "www.example.com")
	applyProbes(t, snag, c, "client CA file is the CA key", upAddr, logFile, otel.URL,
		fmt.Sprintf(", cert_names: [127.0.0.1], client_auth: require, client_ca_file: %q", keyFile), "no PEM certificate found",
		"--tls-cert-name", "127.0.0.1", "--tls-client-auth", "require", "--tls-client-ca-file", keyFile)
	applyProbes(t, snag, c, "client CA file missing", upAddr, logFile, otel.URL,
		fmt.Sprintf(", cert_names: [127.0.0.1], client_auth: require, client_ca_file: %q", filepath.Join(dir, "none.pem")), "none.pem",
		"--tls-cert-name", "127.0.0.1", "--tls-client-auth", "require", "--tls-client-ca-file", filepath.Join(dir, "none.pem"))

	for deadline := time.Now().Add(15 * time.Second); !bytes.Contains([]byte(otelBodies.String()), []byte("https")); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no span of an HTTPS request reached the receiver")
		}
	}
	api := sweepAPI(t, snag, c)
	mustContain(t, "GET /v1/log", api["/v1/log"], handshakeFailed, `"tls":`)
	mustContain(t, "GET /v1/captures/{name}/har", api["/v1/captures/{name}/har"], "https://")
	mustContain(t, "GET /v1/ca", api["/v1/ca"], "BEGIN CERTIFICATE")
	mustContain(t, "GET /metrics", api["/metrics"], "snag_")
	harFile := filepath.Join(dir, "cli.har")
	for _, args := range [][]string{
		{"export"}, {"log", "--json", "--limit", "1000"}, {"proxy", "ls"}, {"health"}, {"otel", "status"},
		{"cert", "status", "--from-api"}, {"cert", "export", "--from-api"}, {"capture", "download", "har", "-o", harFile},
	} {
		out, errOut, err := snag.TryCLI(append(args, "--log-level", "debug")...)
		if err != nil {
			t.Fatalf("snag %s: %v\n%s%s", strings.Join(args, " "), err, out, errOut)
		}
		c.check(t, "snag "+strings.Join(args, " "), []byte(out+errOut))
	}
	harBytes, err := os.ReadFile(harFile)
	if err != nil {
		t.Fatal(err)
	}
	c.check(t, "snag capture download", harBytes)
	time.Sleep(200 * time.Millisecond) // the last frames
	stopStream()
	mustContain(t, "event stream", []byte(frames.String()), handshakeFailed, `"tls":`)
	c.check(t, "event stream", []byte(frames.String()))
	c.check(t, "trace export", []byte(otelBodies.String()))
	snag.Stop()
	c.check(t, "snag up stdout", []byte(snag.stdout.String()))
	c.check(t, "snag up stderr", []byte(snag.Stderr()))
	mustContain(t, "snag up stderr", []byte(snag.Stderr()), "local CA loaded", debugHandshake, "local CA problem")
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "event log file", logBytes, handshakeFailed, `"tls":`)
	c.check(t, "event log file", logBytes)

	t.Run("snag run", func(t *testing.T) {
		cfg := filepath.Join(dir, "run.yaml")
		if err := os.WriteFile(cfg, []byte(keyLeakConfig(upAddr, filepath.Join(dir, "run-events.jsonl"), otel.URL, "")), 0o600); err != nil {
			t.Fatal(err)
		}
		sent := len(otelBodies.String())
		copied := runCopyingRoot(t, c, dir, "", env, "-c", cfg)
		checkRootOnly(t, copied, rootPEM)
		checkRunExports(t, c, filepath.Join(dir, "run-events.jsonl"), otelBodies, sent)
	})

	t.Run("start fails on the CA", func(t *testing.T) {
		if err := os.WriteFile(keyFile, otherPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(dir, "fatal.yaml")
		if err := os.WriteFile(cfg, []byte(yamlf("version: 1\nproxies:\n%s", terminatingProxy(upAddr, ", cert_names: [127.0.0.1]"))), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"up", "-c", cfg, "--api", "127.0.0.1:0", "--no-ui"},
			{"run", "-c", cfg, "--", "true"},
			{"cert", "status"},
			{"cert", "export"},
		} {
			code, out := runSnagOnce(t, 30*time.Second, env, append(args, "--log-level", "debug")...)
			c.check(t, "snag "+args[0]+" with a broken CA", []byte(out))
			if code == 0 || !strings.Contains(out, "does not match") {
				t.Errorf("snag %s: exit %d, want a failure naming the key:\n%s", strings.Join(args, " "), code, out)
			}
		}
	})
	if c.checked < 60 {
		t.Errorf("only %d outputs checked", c.checked)
	}
}

// TestKeyLeakEphemeralCA: with --ephemeral-ca the key exists only in
// memory, so it cannot be searched for itself: no output of snag up, the
// API, the event stream, the log file, trace export, refusals, snag run
// and its files holds a private key marker, no file under the state and
// temporary directories holds a private key while snag up and snag run
// run or after they exit, and SNAG_CA_CERT is the root alone.
func TestKeyLeakEphemeralCA(t *testing.T) {
	dir, tmp := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", tmp) // baseEnv passes it to snag up and the client commands
	c := newLeakCheck()
	// A key file outside the checked directories, named as a client CA file.
	stray := filepath.Join(t.TempDir(), "stray-key.pem")
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	strayPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(stray, strayPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c.addKey(t, "client CA file key", strayPEM)

	up := startHTTPUpstream(t)
	otel, otelBodies := rawOTLP(t)
	logFile := filepath.Join(dir, "events.jsonl")
	snag := startSnagIn(t, dir, keyLeakConfig(up.Addr(), logFile, otel.URL, ""), "--ephemeral-ca", "--log-level", "debug")
	frames, stopStream := rawStream(t, snag)
	info, err := snag.Client.CA(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(info.RootPEM)) {
		t.Fatalf("/v1/ca root:\n%s", info.RootPEM)
	}
	tlsTraffic(t, snag, pool)
	upAddr := up.Addr()
	applyProbes(t, snag, c, "name not permitted", upAddr, logFile, otel.URL, ", cert_names: [www.example.com]", "not permitted", "--tls-cert-name", "www.example.com")
	applyProbes(t, snag, c, "client CA file is a key", upAddr, logFile, otel.URL,
		fmt.Sprintf(", cert_names: [127.0.0.1], client_auth: require, client_ca_file: %q", stray), "no PEM certificate found",
		"--tls-cert-name", "127.0.0.1", "--tls-client-auth", "require", "--tls-client-ca-file", stray)
	for deadline := time.Now().Add(15 * time.Second); !bytes.Contains([]byte(otelBodies.String()), []byte("https")); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no span of an HTTPS request reached the receiver")
		}
	}
	api := sweepAPI(t, snag, c)
	mustContain(t, "GET /v1/log", api["/v1/log"], handshakeFailed, `"tls":`)
	mustContain(t, "GET /v1/captures/{name}/har", api["/v1/captures/{name}/har"], "https://")
	mustContain(t, "GET /v1/ca", api["/v1/ca"], `"source":"ephemeral"`)
	for _, args := range [][]string{
		{"export"}, {"log", "--json", "--limit", "1000"}, {"proxy", "ls"},
		{"cert", "status", "--from-api"}, {"cert", "export", "--from-api"},
	} {
		out, errOut, err := snag.TryCLI(append(args, "--log-level", "debug")...)
		if err != nil {
			t.Fatalf("snag %s: %v\n%s%s", strings.Join(args, " "), err, out, errOut)
		}
		c.check(t, "snag "+strings.Join(args, " "), []byte(out+errOut))
	}
	time.Sleep(200 * time.Millisecond) // the last frames
	stopStream()
	mustContain(t, "event stream", []byte(frames.String()), handshakeFailed, `"tls":`)
	c.check(t, "event stream", []byte(frames.String()))
	c.check(t, "trace export", []byte(otelBodies.String()))
	noKeyFileUnder(t, dir, tmp) // while snag up runs
	snag.Stop()
	c.check(t, "snag up stdout", []byte(snag.stdout.String()))
	c.check(t, "snag up stderr", []byte(snag.Stderr()))
	mustContain(t, "snag up stdout", []byte(snag.stdout.String()), "Local CA: sha256 "+info.SHA256)
	mustContain(t, "snag up stderr", []byte(snag.Stderr()), "local CA loaded", debugHandshake)
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "event log file", logBytes, handshakeFailed)
	c.check(t, "event log file", logBytes)

	cfg := filepath.Join(dir, "run.yaml")
	if err := os.WriteFile(cfg, []byte(keyLeakConfig(upAddr, filepath.Join(dir, "run-events.jsonl"), otel.URL, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir() // the run's own files, outside the checked directories
	live := filepath.Join(out, "live")
	if err := os.Mkdir(live, 0o700); err != nil {
		t.Fatal(err)
	}
	sent := len(otelBodies.String())
	runCopyingRoot(t, c, out, live, baseEnv(dir), "--ephemeral-ca", "-c", cfg)
	checkRunExports(t, c, filepath.Join(dir, "run-events.jsonl"), otelBodies, sent)
	// The copies of the temporary and state directories made while the run
	// ran hold the run's own directory with its root.
	if m, _ := filepath.Glob(filepath.Join(live, filepath.Base(tmp), "snag-run-*", "ca.pem")); len(m) != 1 {
		t.Errorf("the copy made during snag run holds %d snag-run-*/ca.pem files", len(m))
	}
	noKeyFileUnder(t, live)

	// A name outside the permitted set stops snag up and snag run.
	bad := filepath.Join(dir, "fatal.yaml")
	if err := os.WriteFile(bad, []byte(yamlf("version: 1\nproxies:\n%s", terminatingProxy(upAddr, ", cert_names: [www.example.com]"))), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"up", "--ephemeral-ca", "-c", bad, "--api", "127.0.0.1:0", "--no-ui"},
		{"run", "--ephemeral-ca", "-c", bad, "--", "true"},
	} {
		code, out := runSnagOnce(t, 30*time.Second, baseEnv(dir), append(args, "--log-level", "debug")...)
		c.check(t, "snag "+args[0]+" with a name the CA does not permit", []byte(out))
		if code == 0 || !strings.Contains(out, "not permitted") {
			t.Errorf("snag %s: exit %d:\n%s", strings.Join(args, " "), code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "snag", "ca")); err == nil {
		t.Error("a CA directory appeared")
	}
	noKeyFileUnder(t, dir, tmp)
	if c.checked < 40 {
		t.Errorf("only %d outputs checked", c.checked)
	}
}

// The checker finds every form of a key, so a clean result means something.
func TestKeyLeakCheckerFindsKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	d, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Split(strings.TrimSpace(string(keyPEM)), "\n")
	c := &leakCheck{}
	c.addKey(t, "k", keyPEM)
	for _, tc := range []struct {
		name string
		out  []byte
	}{
		{"pem", keyPEM},
		{"json escaped pem", []byte(strings.ReplaceAll(string(keyPEM), "\n", `\n`))},
		{"one line", []byte("x " + body[2] + " y")},
		{"der", append([]byte{1, 2}, der...)},
		{"der base64", []byte(base64.StdEncoding.EncodeToString(der))},
		{"scalar upper hex", []byte(strings.ToUpper(hex.EncodeToString(d)))},
		{"scalar decimal", []byte(`{"D":` + new(big.Int).SetBytes(d).String() + `}`)},
		{"scalar base64", []byte(`"` + base64.StdEncoding.EncodeToString(d) + `"`)},
		{"scalar", d},
		{"json []byte of the PEM file", jsonBytes(t, keyPEM)},
		{"der base64 at offset 1", []byte(base64.StdEncoding.EncodeToString(append([]byte{0x30}, der...)))},
		{"der base64url at offset 2", []byte(base64.RawURLEncoding.EncodeToString(append([]byte{0x30, 0x31}, der...)))},
		{"pem base64 at offset 2", []byte(base64.StdEncoding.EncodeToString(append([]byte("ab"), keyPEM...)))},
	} {
		if len(c.find(tc.out)) == 0 {
			t.Errorf("%s: not found", tc.name)
		}
	}
	// Only the generic markers: a base64 PEM key of unknown bytes.
	g := newLeakCheck()
	for i := range 3 {
		if len(g.find([]byte(base64.StdEncoding.EncodeToString(append(make([]byte, i), keyPEM...))))) == 0 {
			t.Errorf("base64 PEM at offset %d: generic markers not found", i)
		}
	}
	// A real root certificate, as a file, as GET /v1/ca JSON and in base64,
	// matches neither the generic markers nor the forms of another key.
	all := newLeakCheck()
	all.addKey(t, "k", keyPEM)
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	caJSON, err := json.Marshal(map[string]string{"source": "file", "root_pem": string(cert)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		out := slices.Concat(cert, caJSON, []byte(base64.StdEncoding.EncodeToString(append(make([]byte, i), cert...))))
		if found := all.find(out); len(found) != 0 {
			t.Errorf("a certificate counted as a leak: %v", found)
		}
	}
}

// jsonBytes is what encoding/json writes for a []byte field holding b.
func jsonBytes(t *testing.T, b []byte) []byte {
	out, err := json.Marshal(struct{ KeyPEM []byte }{b})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Only a file that is exactly one root certificate passes as SNAG_CA_CERT.
func TestKeyLeakRootOnly(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := rootOnly(root, root); err != nil {
		t.Fatalf("the root itself: %v", err)
	}
	if err := rootOnly(append(root, '\n'), root); err != nil {
		t.Fatalf("the root with a trailing newline: %v", err)
	}
	for name, b := range map[string][]byte{
		"text before":  append([]byte("zz PRIVATE KEY 0123abcd\n"), root...),
		"text after":   append(slices.Clone(root), "zz\n"...),
		"two blocks":   append(slices.Clone(root), root...),
		"PEM headers":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"X": "y"}, Bytes: der}),
		"another type": pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: der}),
	} {
		if rootOnly(b, root) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

const cliTraceID = "0af7651916cd43dd8448eb211c80319c"

// collector is a fake OTLP/HTTP receiver that keeps every request body.
type collector struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	status int
}

func newCollector(t *testing.T, status int) *collector {
	t.Helper()
	c := &collector{status: status}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, b)
		c.mu.Unlock()
		w.WriteHeader(c.status)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// count returns how often s occurs in every body received.
func (c *collector) count(s string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, b := range c.bodies {
		n += bytes.Count(b, []byte(s))
	}
	return n
}

func TestOTelFlagsApply(t *testing.T) {
	parse := func(cfg *rules.Config, args ...string) ([]rules.HostPort, error) {
		var o otelFlags
		f := pflag.NewFlagSet("t", pflag.ContinueOnError)
		o.register(f)
		if err := f.Parse(args); err != nil {
			return nil, err
		}
		return o.apply(f, cfg, slog.New(slog.DiscardHandler))
	}
	for _, c := range []struct {
		args []string
		want []rules.HostPort
	}{
		{nil, nil},
		{[]string{"--allow-remote-otel=Collector.Example"}, []rules.HostPort{{Host: "collector.example", Port: 4318}}},
		{[]string{"--allow-remote-otel=10.0.0.5:9000", "--allow-remote-otel", "[fd00::5]"},
			[]rules.HostPort{{Host: "10.0.0.5", Port: 9000}, {Host: "fd00::5", Port: 4318}}},
		{[]string{"--allow-remote-otel=[::ffff:10.0.0.5]:4318"}, []rules.HostPort{{Host: "10.0.0.5", Port: 4318}}},
		{[]string{"--allow-remote-otel=[FD00::5]:1"}, []rules.HostPort{{Host: "fd00::5", Port: 1}}},
	} {
		got, err := parse(&rules.Config{}, c.args...)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %v %v", c.args, got, err)
		}
	}
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = fmt.Sprintf("--allow-remote-otel=h%d", i)
	}
	for _, bad := range [][]string{
		nine,
		{"--allow-remote-otel=169.254.169.254"}, {"--allow-remote-otel=[::ffff:169.254.169.254]:80"}, {"--allow-remote-otel=0.0.0.0:4318"},
		{"--allow-remote-otel=[fe80::1]"}, {"--allow-remote-otel=224.0.0.1"}, {"--allow-remote-otel=255.255.255.255"},
		{"--allow-remote-otel=fd00::5"}, {"--allow-remote-otel=h:0"}, {"--allow-remote-otel=h:x"}, {"--allow-remote-otel=a_b"},
		{"--allow-remote-otel=2852039166"},
	} {
		if got, err := parse(&rules.Config{}, bad...); err == nil {
			t.Errorf("%q accepted: %v", bad, got)
		}
	}
	// --otel alone adds the block with its defaults, or keeps the
	// config's; --otel=URL sets the endpoint.
	cfg := &rules.Config{}
	if _, err := parse(cfg); err != nil || cfg.OTel != nil {
		t.Fatalf("no flag: %+v %v", cfg.OTel, err)
	}
	if _, err := parse(cfg, "--otel"); err != nil || cfg.OTel == nil || cfg.OTel.Endpoint != rules.DefaultOTelEndpoint || cfg.OTel.MaxQueueSpans != 2048 {
		t.Fatalf("--otel: %+v %v", cfg.OTel, err)
	}
	cfg.OTel = &rules.OTelConfig{Endpoint: "http://localhost:9999/x", Sampler: rules.OTelSamplerAlwaysOn}
	if _, err := parse(cfg, "--otel"); err != nil || cfg.OTel.Endpoint != "http://localhost:9999/x" || cfg.OTel.Sampler != rules.OTelSamplerAlwaysOn {
		t.Fatalf("--otel kept: %+v %v", cfg.OTel, err)
	}
	if _, err := parse(cfg, "--otel=http://127.0.0.1:1234"); err != nil || cfg.OTel.Endpoint != "http://127.0.0.1:1234" || cfg.OTel.Sampler != rules.OTelSamplerAlwaysOn {
		t.Fatalf("--otel=URL: %+v %v", cfg.OTel, err)
	}
}

// A bad --allow-remote-otel is a usage error of snag up (exit 2) and a
// snag failure of snag run (125); either way nothing starts.
func TestAllowRemoteOTelExitCodes(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"169.254.169.254", "[::]:4318", "fe80::1"} {
		if r := runCLI(t, "up", "--api", "127.0.0.1:0", "--no-ui", "--allow-remote-otel="+v); r.code != codeUsage || !strings.Contains(r.stderr, "--allow-remote-otel") {
			t.Errorf("up %s: exit %d %q", v, r.code, r.stderr)
		}
		if r := runCLI(t, "run", "--allow-remote-otel="+v, "--", self, "-test.run=^$"); r.code != codeRunFailure || !strings.Contains(r.stderr, "--allow-remote-otel") {
			t.Errorf("run %s: exit %d %q", v, r.code, r.stderr)
		}
	}
	args := []string{"up", "--api", "127.0.0.1:0", "--no-ui"}
	for i := range 9 {
		args = append(args, fmt.Sprintf("--allow-remote-otel=h%d", i))
	}
	if r := runCLI(t, args...); r.code != codeUsage || !strings.Contains(r.stderr, "at most 8") {
		t.Errorf("9 entries: exit %d %q", r.code, r.stderr)
	}
	// A non-loopback endpoint without its entry does not start; the error
	// names the flag to add.
	if r := runCLI(t, "up", "--api", "127.0.0.1:0", "--no-ui", "--otel=http://192.0.2.10:4318"); r.code != codeFailure ||
		!strings.Contains(r.stderr, "--allow-remote-otel=192.0.2.10:4318") {
		t.Errorf("remote endpoint: exit %d %q", r.code, r.stderr)
	}
	// --otel URL (with a space) leaves URL as an argument.
	if r := runCLI(t, "up", "--api", "127.0.0.1:0", "--no-ui", "--otel", "http://127.0.0.1:4318"); r.code != codeUsage {
		t.Errorf("--otel URL: exit %d %q", r.code, r.stderr)
	}
	if r := runCLI(t, "run", "--otel", "http://127.0.0.1:4318", "--", self); r.code != codeRunFailure || !strings.Contains(r.stderr, "command not found") {
		t.Errorf("run --otel URL: exit %d %q", r.code, r.stderr)
	}
}

// snag up prints where spans go; --otel alone keeps the config's endpoint
// and --otel=URL replaces it.
func TestUpOTel(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	cfg := filepath.Join(t.TempDir(), "snag.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\notel: {endpoint: 'http://localhost:9/x'}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-c", cfg, "--otel"}, "Tracing: OTLP -> localhost:9/x\n"},
		{[]string{"-c", cfg, "--otel=http://127.0.0.1:4318"}, "Tracing: OTLP -> 127.0.0.1:4318/v1/traces\n"},
		{[]string{"--otel", "--allow-remote-otel=collector.example"}, "Tracing: OTLP -> 127.0.0.1:4318/v1/traces\n"},
		{nil, ""},
	} {
		send := fakeSignals(t)
		var out, errb syncBuffer
		done := make(chan int, 1)
		args := append([]string{"up", "--api", "127.0.0.1:0", "--no-ui"}, c.args...)
		go func() { done <- execute(context.Background(), args, strings.NewReader(""), &out, &errb) }()
		waitFor(t, &out, "Seed: ")
		if got := out.String(); c.want != "" && !strings.Contains(got, c.want) || c.want == "" && strings.Contains(got, "Tracing") {
			t.Errorf("%q: output\n%s", c.args, got)
		}
		send(syscall.SIGTERM)
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("%q: exit %d\n%s", c.args, code, errb.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("snag up did not stop")
		}
		if strings.Contains(strings.Join(c.args, " "), "allow-remote") && !strings.Contains(errb.String(), "otel: export to collector.example:4318 allowed (--allow-remote-otel)") {
			t.Errorf("no allowlist warning:\n%s", errb.String())
		}
	}
}

func TestOTelCommands(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	col := newCollector(t, http.StatusOK)
	startInstance(t, "version: 1\notel: {endpoint: '"+col.srv.URL+"'}\n")
	for _, args := range [][]string{{"otel"}, {"otel", "status"}} {
		out := mustCLI(t, args...)
		if !strings.HasPrefix(out, "otel: idle -> "+col.srv.URL+"/v1/traces\nqueue: 0/2048\n") ||
			!strings.Contains(out, "dropped: queue_full=0 export_failed=0 too_large=0 refused=0 shutdown=0\n") {
			t.Fatalf("%q:\n%s", args, out)
		}
	}
	out := mustCLI(t, "otel", "status", "--json")
	if !strings.Contains(out, `"config": {`) || !strings.Contains(out, `"state": "idle"`) {
		t.Fatalf("--json:\n%s", out)
	}
	if out := mustCLI(t, "otel", "--json"); !strings.Contains(out, `"state": "idle"`) {
		t.Fatalf("otel --json:\n%s", out)
	}
	out = mustCLI(t, "otel", "test")
	if !strings.HasPrefix(out, "ok trace=") || !strings.Contains(out, " status=200 ") || col.count("snag.test") != 2 { // the name and the attribute
		t.Fatalf("test: %q, %d", out, col.count("snag.test"))
	}
	col.mu.Lock()
	col.status = http.StatusServiceUnavailable
	col.mu.Unlock()
	if r := runCLI(t, "otel", "test"); r.code != codeFailure || !strings.HasPrefix(r.stdout, "failed trace=") ||
		!strings.Contains(r.stderr, "otel test: http 503") {
		t.Fatalf("failed test: exit %d %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestOTelCommandsWithoutBlock(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	startInstance(t, "version: 1\n")
	if out := mustCLI(t, "otel", "status"); out != "otel: off (the config has no otel block)\n" {
		t.Fatalf("status %q", out)
	}
	if r := runCLI(t, "otel", "test"); r.code != codeFailure || !strings.Contains(r.stderr, "no otel block") {
		t.Fatalf("test: exit %d %q", r.code, r.stderr)
	}
}

func TestLogTrace(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, "version: 1\n")
	bus := in.eng.Bus()
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", TraceID: cliTraceID, SpanID: "b7ad6b7169203331", Detail: "traced"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", Detail: "untraced"})
	out := mustCLI(t, "log", "--trace", cliTraceID)
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, " trace=0af76519 traced\n") {
		t.Fatalf("log --trace:\n%s", out)
	}
	if out := mustCLI(t, "log", "--kind", "pass"); !strings.Contains(out, "web untraced\n") || !strings.Contains(out, "trace=0af76519") {
		t.Fatalf("log:\n%s", out)
	}
	for _, bad := range []string{strings.ToUpper(cliTraceID), "abc"} {
		if r := runCLI(t, "log", "--trace", bad); r.code != codeUsage {
			t.Fatalf("--trace %s: exit %d %q", bad, r.code, r.stderr)
		}
	}

	// --follow streams only the events of the trace.
	var out2, errb syncBuffer
	done := make(chan int, 1)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		done <- execute(ctx, []string{"log", "--follow", "--limit", "0", "--trace", cliTraceID}, strings.NewReader(""), &out2, &errb)
	}()
	// Until the follower is subscribed, then once more with a last marker:
	// the untraced event before it is on the same stream.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out2.String(), " live\n"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("log --follow --trace printed nothing; stderr %q", errb.String())
		}
		bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", Detail: "live-untraced"})
		bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", TraceID: cliTraceID, SpanID: "b7ad6b7169203331", Detail: "live"})
	}
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", Detail: "live-untraced"})
	bus.Publish(events.Event{Kind: events.KindPass, Proxy: "web", TraceID: cliTraceID, SpanID: "b7ad6b7169203331", Detail: "last"})
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out2.String(), " last\n"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("log --follow --trace missed the last event:\n%s", out2.String())
		}
	}
	stop()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("log --follow: exit %d stderr %q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("log --follow did not stop on cancel")
	}
	if strings.Contains(out2.String(), "untraced") {
		t.Fatalf("log --follow --trace printed other events:\n%s", out2.String())
	}
}

func TestValidateOTelWarning(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		endpoint string
		warn     bool
	}{{"http://192.0.2.10:4318", true}, {"http://collector.example:4318", true}, {"http://localhost:4318", false}, {"http://[::1]:4318", false}} {
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte("version: 1\notel: {endpoint: '"+c.endpoint+"'}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := runCLI(t, "validate", "-c", path)
		const w = "warning: otel.endpoint is not loopback; snag up refuses it unless started with --allow-remote-otel=HOST:PORT\n"
		if r.code != 0 || strings.Contains(r.stderr, w) != c.warn || strings.Contains(r.stdout, "warning") {
			t.Errorf("%s: exit %d stdout %q stderr %q", c.endpoint, r.code, r.stdout, r.stderr)
		}
	}
}

// snag run sends the spans still queued when the command exits before it
// exits itself, with the command's exit code.
func TestRunOTelFlush(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	col := newCollector(t, http.StatusOK)
	up := startHTTPUpstream(t)
	cfg := filepath.Join(t.TempDir(), "ci.yaml")
	// A batch timeout far beyond the run: only the flush at exit sends.
	doc := fmt.Sprintf(expectProxies+"otel: {endpoint: %q, batch_timeout: 60s}\n", up, col.srv.URL)
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childOut := filepath.Join(t.TempDir(), "child.txt")
	t.Setenv(envChild, "env")
	t.Setenv(envChildOut, childOut)
	t.Setenv(envChildHTTP, "api:3")
	t.Setenv(envChildExit, "7")
	r := runCLI(t, "run", "-c", cfg, "--otel", "--", self, "-test.run=^$")
	if r.code != 7 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	if b, _ := os.ReadFile(childOut); !strings.Contains(string(b), "http=map[200:3]") {
		t.Fatalf("child: %s", b)
	}
	if n := col.count("snag.req_id"); n != 3 {
		t.Fatalf("the collector got %d spans before snag run exited, want 3", n)
	}
}

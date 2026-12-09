package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// ruleNames lists the names of the running rules.
func ruleNames(in *instance) string {
	var names []string
	for _, r := range in.eng.Config().Rules {
		names = append(names, r.Name)
	}
	return strings.Join(names, ",")
}

// TestRuleAddFileAllOrNothing checks that "rule add -f" with a list adds
// either every rule or none.
func TestRuleAddFileAllOrNothing(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	dir := t.TempDir()
	write := func(name, doc string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	v0 := in.eng.Version()

	for _, tc := range []struct {
		name, doc string
		want      []string
	}{
		{"invalid second rule",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, actions: [{abort: {status: 999}}]}\n",
			[]string{"rule f2", "actions[0].abort.status"}},
		{"second rule names a missing proxy",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: nope, actions: [drop]}\n",
			[]string{"rule f2", "proxy"}},
		{"name already in use",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: slow, proxy: web, actions: [drop]}\n",
			[]string{"rule slow", "already exists"}},
		{"duplicate within the file",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: f1, proxy: web, actions: [drop]}\n",
			[]string{"rule f1", "more than once"}},
		{"second rule's expires_at is past",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, expires_at: \"2020-01-01T00:00:00Z\", actions: [drop]}\n",
			[]string{"no rule added", "rule f2 (#2): expires_at: is in the past"}},
		{"second rule's expires_at is too far ahead",
			"- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, expires_at: \"" +
				time.Now().Add(200*time.Hour).UTC().Format(time.RFC3339) + "\", actions: [drop]}\n",
			[]string{"no rule added", "rule f2 (#2): expires_at: more than 168h ahead"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runCLI(t, "rule", "add", "-f", write(strings.ReplaceAll(tc.name, " ", "-")+".yaml", tc.doc))
			if r.code != 1 {
				t.Fatalf("exit %d, want 1 (stdout %q stderr %q)", r.code, r.stdout, r.stderr)
			}
			for _, w := range tc.want {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("stderr %q lacks %q", r.stderr, w)
				}
			}
			if strings.Contains(r.stdout, "added") {
				t.Errorf("stdout %q reports an added rule", r.stdout)
			}
			if got := ruleNames(in); got != "slow" {
				t.Fatalf("rules after a failed add: %s", got)
			}
			if v := in.eng.Version(); v != v0 {
				t.Fatalf("config version moved from %d to %d", v0, v)
			}
		})
	}

	// A valid list adds every rule, in order.
	out := mustCLI(t, "rule", "add", "-f", write("ok.yaml",
		"- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, enabled: false, actions: [{abort: {status: 502}}]}\n"))
	if !strings.Contains(out, "added rule f1") || !strings.Contains(out, "added rule f2") {
		t.Fatalf("rule add: %q", out)
	}
	if got := ruleNames(in); got != "slow,f1,f2" {
		t.Fatalf("rules: %s", got)
	}
	// A single invalid rule from flags is still refused with its path.
	r := runCLI(t, "rule", "add", "--name", "x", "--proxy", "web", "--action", "abort.status=999")
	if r.code != 1 || !strings.Contains(r.stderr, "actions[0].abort.status") {
		t.Fatalf("invalid flag rule: exit %d %q", r.code, r.stderr)
	}
	if got := ruleNames(in); got != "slow,f1,f2" {
		t.Fatalf("rules: %s", got)
	}
}

// TestRuleAddTypedValuesLive runs the commands from the bug report against
// a running snag with a Postgres proxy.
func TestRuleAddTypedValuesLive(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig+`  - name: hdr
    proxy: web
    match: {headers: {x-a: "1"}}
    actions: [drop]
`)
	if _, err := in.eng.Apply(func(c *rules.Config) error {
		c.Proxies = append(c.Proxies, rules.ProxySpec{Name: "pg", Protocol: rules.ProtocolPG,
			Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	out := mustCLI(t, "rule", "add", "--name", "pgfail", "--proxy", "pg", "--action", "pg_error.sqlstate=40001")
	if !strings.Contains(out, "added rule pgfail on pg") {
		t.Fatalf("rule add: %q", out)
	}
	mustCLI(t, "rule", "add", "--name", "num", "--proxy", "web", "--action", "abort.status=503",
		"--action", "abort.body=true", "--match", "path=123", "--match", "headers.x-id=42")
	mustCLI(t, "rule", "set", "pgfail", "actions[0].pg_error.sqlstate=40P01", "actions[0].pg_error.message=null")
	mustCLI(t, "rule", "set", "hdr", "match.headers.x-id=42", "match.path=007")
	byName := map[string]rules.Rule{}
	for _, r := range in.eng.Config().Rules {
		byName[r.Name] = r
	}
	if p := byName["pgfail"].Actions[0].PGError; p == nil || p.SQLState != "40P01" || p.Message != "null" {
		t.Fatalf("pgfail: %+v", p)
	}
	num := byName["num"]
	if num.Actions[0].Abort.Body != "true" || num.Match.Path != "123" || num.Match.Headers["x-id"] != "42" {
		t.Fatalf("num: %+v", num)
	}
	hdr := byName["hdr"]
	if hdr.Match.Headers["x-id"] != "42" || hdr.Match.Headers["x-a"] != "1" || hdr.Match.Path != "007" {
		t.Fatalf("hdr: %+v", hdr.Match)
	}
	r := runCLI(t, "rule", "set", "pgfail", "actions[0].pg_error.bogus=1")
	if r.code != codeUsage || !strings.Contains(r.stderr, "valid: message, phase, preset, severity, sqlstate") {
		t.Fatalf("unknown field: exit %d %q", r.code, r.stderr)
	}
	r = runCLI(t, "rule", "add", "--name", "bad", "--proxy", "web", "--action", "delay.ms=fast")
	if r.code != codeUsage || !strings.Contains(r.stderr, "delay.ms must be an integer") {
		t.Fatalf("bad number: exit %d %q", r.code, r.stderr)
	}
}

// TestRuleAddRollsBack covers the race left by the API: the batch passes
// the check, then another client adds a rule with the same name as the
// second one before it is added. The first rule is removed again.
func TestRuleAddRollsBack(t *testing.T) {
	var (
		mu      sync.Mutex
		deleted []string
		posts   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/config":
			io.WriteString(w, `{"version":1,"proxies":[],"rules":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/validate":
			io.WriteString(w, `{"ok":true,"kind":"config","errors":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/rules":
			posts++
			if posts == 2 {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"rule already exists","field":"name"}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			w.Write(body)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/rules/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/v1/rules/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"error":"unexpected"}`, http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, strings.Repeat("t", 43))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rs, err := decodeRules([]byte("- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, actions: [drop]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = addRules(t.Context(), &out, c, rs)
	if err == nil || !strings.Contains(err.Error(), "add rule f2") || !strings.Contains(err.Error(), "nothing was kept") {
		t.Fatalf("error %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(deleted, ",") != "f1" {
		t.Fatalf("deleted %v, want f1", deleted)
	}
	if !strings.Contains(out.String(), "added rule f1") || !strings.Contains(out.String(), "removed rule f1 again") {
		t.Fatalf("output %q", out.String())
	}
}

// TestRuleAddProblemsOnePerLine checks that the problems of a refused
// batch are printed one per line, not joined into one line with the line
// breaks replaced by '?'.
func TestRuleAddProblemsOnePerLine(t *testing.T) {
	isolateHome(t)
	checkGoroutines(t)
	in := startInstance(t, baseConfig)
	p := filepath.Join(t.TempDir(), "bad.yaml")
	doc := "- {name: f1, proxy: web, actions: [drop]}\n" +
		"- {name: f2, proxy: web, actions: [{abort: {status: 999}}]}\n" +
		"- {name: f3, proxy: nope, actions: [drop]}\n"
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "rule", "add", "-f", p)
	if r.code != 1 {
		t.Fatalf("exit %d, want 1 (stderr %q)", r.code, r.stderr)
	}
	if strings.Contains(r.stderr, "?") {
		t.Errorf("stderr has '?' in place of line breaks: %q", r.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(r.stderr, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("stderr has %d line(s), want 3: %q", len(lines), r.stderr)
	}
	if lines[0] != "snag: no rule added, 2 problem(s):" {
		t.Errorf("line 1 %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "  rule f2 (#2): actions[0].abort.status: ") {
		t.Errorf("line 2 %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "  rule f3 (#3): proxy: ") {
		t.Errorf("line 3 %q", lines[2])
	}
	if got := ruleNames(in); got != "slow" {
		t.Fatalf("rules after a failed add: %s", got)
	}
}

// TestRuleAddRollbackPrinted checks that when an add fails mid-batch with
// a validation error, the printed error keeps both the field problems of
// the failed add and what happened to the rules added before it.
func TestRuleAddRollbackPrinted(t *testing.T) {
	var posts int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/config":
			io.WriteString(w, `{"version":1,"proxies":[],"rules":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/validate":
			io.WriteString(w, `{"ok":true,"kind":"config","errors":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/rules":
			posts++
			if posts == 2 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				io.WriteString(w, `{"error":"validation failed","field":"proxy","errors":[{"field":"proxy","error":"unknown proxy \"web\""}]}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			w.Write(body)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/rules/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"error":"unexpected"}`, http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, strings.Repeat("t", 43))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rs, err := decodeRules([]byte("- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, actions: [drop]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	err = addRules(t.Context(), &out, c, rs)
	if err == nil {
		t.Fatal("addRules succeeded")
	}
	printError(&errb, err)
	got := errb.String()
	for _, want := range []string{"add rule f2", "proxy: unknown proxy", "nothing was kept"} {
		if !strings.Contains(got, want) {
			t.Errorf("printed error lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "?") {
		t.Errorf("printed error has '?' in place of line breaks:\n%s", got)
	}
}

// TestRuleAddRollbackAfterCancel checks that the rules a batch added are
// removed again even when the add failed because the command's context
// was cancelled (Ctrl-C mid-batch).
func TestRuleAddRollbackAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var (
		mu      sync.Mutex
		posts   int
		deleted []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/config":
			io.WriteString(w, `{"version":1,"proxies":[],"rules":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/validate":
			io.WriteString(w, `{"ok":true,"kind":"config","errors":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/rules":
			posts++
			if posts == 2 {
				cancel()
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, `{"error":"gone"}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			w.Write(body)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/rules/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/v1/rules/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"error":"unexpected"}`, http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, strings.Repeat("t", 43))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rs, err := decodeRules([]byte("- {name: f1, proxy: web, actions: [drop]}\n- {name: f2, proxy: web, actions: [drop]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := addRules(ctx, &out, c, rs); err == nil {
		t.Fatal("addRules succeeded")
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(deleted, ",") != "f1" {
		t.Fatalf("deleted %v, want f1 (output %q)", deleted, out.String())
	}
}

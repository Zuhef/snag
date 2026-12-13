package engine_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/rules"
)

// checkDoc has an http proxy whose route answers from %s, then inline.
const checkDoc = `version: 1
proxies:
  - name: web
    protocol: http
    listen: '127.0.0.1:0'
    mock:
      routes:
        - {name: a, match: {path: /a}, responses: [{body: inline}, {body_file: %s}]}
`

// TestCheckMockFiles: the offline check reads through the root with the
// engine's per-file cap and errors, and refuses a reference without a
// root; a config without body_file needs no root.
func TestCheckMockFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "big.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(rules.MaxMockFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	load := func(file string) *rules.Config {
		t.Helper()
		c, err := rules.Load([]byte(strings.Replace(checkDoc, "%s", file, 1)))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const field = "proxies[0].mock.routes[0].responses[1].body_file"
	if err := engine.CheckMockFiles(load("a.json"), root); err != nil {
		t.Fatalf("present: %v", err)
	}
	for _, tc := range []struct {
		root *os.Root
		file string
		want string
	}{
		{root, "missing.json", "cannot read: "},
		{root, "big.json", "cannot read: big.json: larger than 8388608 bytes"},
		{nil, "a.json", "no files root (create <config dir>/snag-files or start snag with --files-root DIR)"},
	} {
		var ve rules.ValidationErrors
		err := engine.CheckMockFiles(load(tc.file), tc.root)
		if !errors.As(err, &ve) || len(ve) != 1 || ve[0].Field != field || !strings.HasPrefix(ve[0].Message, tc.want) {
			t.Errorf("%s: %v, want %s: %s", tc.file, err, field, tc.want)
		}
	}
	// The same message as a start without a root.
	_, err = engine.New(load("a.json"), engine.Options{})
	if err == nil || !strings.Contains(err.Error(), field+": no files root (create <config dir>/snag-files or start snag with --files-root DIR)") {
		t.Fatalf("New without a root: %v", err)
	}
	c := load("a.json")
	c.Proxies[0].Mock.Routes[0].Responses = c.Proxies[0].Mock.Routes[0].Responses[:1]
	if err := engine.CheckMockFiles(c, nil); err != nil {
		t.Fatalf("no body_file, no root: %v", err)
	}
}

// TestAPIValidateReadsNoFiles: POST /v1/validate checks a body_file path
// syntactically only; a file missing from the root is still valid (the
// read happens on apply).
func TestAPIValidateReadsNoFiles(t *testing.T) {
	h := newAPIHarness(t)
	for _, file := range []string{"missing.json", "a.txt"} {
		code, body := h.do("POST", "/v1/validate", "application/yaml", strings.Replace(checkDoc, "%s", file, 1))
		var v struct {
			OK     bool `json:"ok"`
			Errors []rules.FieldError
		}
		if err := json.Unmarshal([]byte(body), &v); err != nil || code != 200 || !v.OK {
			t.Fatalf("%s: %d %s", file, code, body)
		}
	}
	code, body := h.do("POST", "/v1/validate", "application/yaml", strings.Replace(checkDoc, "%s", "../a.txt", 1))
	if code != 200 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "body_file") {
		t.Fatalf("escaping path: %d %s", code, body)
	}
}

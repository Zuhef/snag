package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

func TestExamplesValidate(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 2 {
		t.Fatalf("expected the example configs, found %v", files)
	}
	root := filepath.Join("..", "..", "examples", "snag-files")
	for _, want := range []string{"mock-api.yaml", "partial-mock.yaml", "llm-stream-mock.yaml"} {
		if _, err := os.Stat(filepath.Join("..", "..", "examples", want)); err != nil {
			t.Errorf("example %s: %v", want, err)
		}
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := rules.Load(data)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if _, err := rules.Compile(cfg, 1); err != nil {
				t.Fatalf("compile: %v", err)
			}
			r := runCLI(t, "validate", "-c", f, "--files-root", root)
			if r.code != 0 || !strings.Contains(r.stdout, ": ok (") {
				t.Fatalf("snag validate: exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
			// The fixtures must really be read: an empty root fails.
			if len(rules.MockFileRefs(cfg)) > 0 {
				r := runCLI(t, "validate", "-c", f, "--files-root", t.TempDir())
				if r.code != 1 || !strings.Contains(r.stdout, "body_file: cannot read") {
					t.Fatalf("snag validate with an empty files root: exit %d\n%s%s", r.code, r.stdout, r.stderr)
				}
			}
		})
	}
}

func TestExampleSnagYAMLCoversProtocols(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "snag.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := rules.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[rules.Protocol]bool{}
	for _, p := range cfg.Proxies {
		seen[p.Protocol] = true
	}
	for _, p := range rules.Protocols {
		if !seen[p] {
			t.Errorf("examples/snag.yaml has no %s proxy", p)
		}
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/rules"
)

// readRepoFile reads a file relative to the repository root.
func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// dockerInstructions splits a Dockerfile into instructions (keyword, rest),
// joining continuation lines and skipping comments and blank lines.
func dockerInstructions(src string) [][2]string {
	var out [][2]string
	var cur strings.Builder
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur.WriteString(strings.TrimSuffix(trimmed, "\\"))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		kw, rest, _ := strings.Cut(cur.String(), " ")
		out = append(out, [2]string{strings.ToUpper(kw), strings.TrimSpace(rest)})
		cur.Reset()
	}
	return out
}

func TestDockerfile(t *testing.T) {
	src := readRepoFile(t, "Dockerfile")
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(line, " ", "")), "#syntax=") {
			t.Errorf("Dockerfile has a parser directive %q; the default frontend is used", line)
		}
	}
	ins := dockerInstructions(src)
	args := map[string]string{}
	var froms []string
	var user, cmd, healthcheck string
	var env []string
	for _, in := range ins {
		switch in[0] {
		case "ARG":
			if k, v, ok := strings.Cut(in[1], "="); ok {
				args[k] = v
			}
		case "FROM":
			froms = append(froms, in[1])
		case "USER":
			user = in[1]
		case "CMD":
			cmd = in[1]
		case "HEALTHCHECK":
			healthcheck = in[1]
		case "ENV":
			env = append(env, strings.Fields(in[1])...)
		case "VOLUME", "EXPOSE":
			t.Errorf("Dockerfile has %s %s", in[0], in[1])
		}
	}
	if len(froms) == 0 || froms[len(froms)-1] != "${BASE_IMAGE}" {
		t.Errorf("final stage is FROM %v, want FROM ${BASE_IMAGE}", froms)
	}
	if !strings.HasPrefix(args["BASE_IMAGE"], "gcr.io/distroless/static-debian12:nonroot") {
		t.Errorf("BASE_IMAGE default is %q, want distroless static nonroot", args["BASE_IMAGE"])
	}
	if user != "65532:65532" {
		t.Errorf("USER is %q, want 65532:65532", user)
	}
	if !slices.Contains(env, "SNAG_PRINT_TOKEN=0") {
		t.Errorf("ENV does not set SNAG_PRINT_TOKEN=0: %v", env)
	}
	if !strings.Contains(healthcheck, `"/usr/local/bin/snag", "health"`) {
		t.Errorf("HEALTHCHECK %q does not run snag health", healthcheck)
	}
	var argv []string
	if err := json.Unmarshal([]byte(cmd), &argv); err != nil {
		t.Fatalf("CMD %q is not an exec-form JSON array: %v", cmd, err)
	}
	if !slices.Contains(argv, "--no-ui") {
		t.Errorf("CMD %v lacks --no-ui", argv)
	}
	for _, a := range argv {
		if a == "--allow-remote-api" || strings.Contains(a, "0.0.0.0") {
			t.Errorf("CMD %v exposes the API (%q)", argv, a)
		}
	}
}

func TestDockerignoreIsAllowlist(t *testing.T) {
	got := strings.Split(strings.TrimRight(readRepoFile(t, ".dockerignore"), "\n"), "\n")
	want := []string{"*", "!go.mod", "!go.sum", "!cmd", "!internal", "!pkg", "!docker", "**/*_test.go"}
	if !slices.Equal(got, want) {
		t.Errorf(".dockerignore = %q, want %q", got, want)
	}
}

func TestComposeExampleBindsLoopback(t *testing.T) {
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	src := readRepoFile(t, filepath.Join("examples", "docker", "compose.yaml"))
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Services) == 0 {
		t.Fatal("no services")
	}
	for name, svc := range doc.Services {
		if _, ok := svc["network_mode"]; ok {
			t.Errorf("service %s sets network_mode", name)
		}
		ports, _ := svc["ports"].([]any)
		for _, p := range ports {
			s, ok := p.(string)
			if !ok || !strings.HasPrefix(s, "127.0.0.1:") {
				t.Errorf("service %s publishes %v; only 127.0.0.1:HOST:CONTAINER is allowed", name, p)
			}
		}
	}
	// The commented-out blocks carry the warnings the container guide relies on.
	for _, s := range []string{"network_mode: host", "0.0.0.0", "--allow-remote-api", "read_only: true", "tmpfs:"} {
		if !strings.Contains(src, s) {
			t.Errorf("compose.yaml comments do not mention %q", s)
		}
	}
}

func TestContainerConfigsValidate(t *testing.T) {
	for _, f := range []string{filepath.Join("docker", "snag.yaml"), filepath.Join("examples", "docker", "snag.yaml")} {
		t.Run(f, func(t *testing.T) {
			cfg, err := rules.Load([]byte(readRepoFile(t, f)))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if _, err := rules.Compile(cfg, 1); err != nil {
				t.Fatalf("compile: %v", err)
			}
			path := filepath.Join("..", "..", f)
			r := runCLI(t, "validate", "-c", path)
			if r.code != 0 || !strings.Contains(r.stdout, ": ok (") {
				t.Fatalf("snag validate: exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
		})
	}
}

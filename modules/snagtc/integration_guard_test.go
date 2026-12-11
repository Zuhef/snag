//go:build integration

package snagtc

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/testcontainers/testcontainers-go"
)

// createGuarded creates a container through the module's checks with a
// proxy, an extra proxy port, a user-exposed port and extra.
func createGuarded(t *testing.T, extra ...testcontainers.ContainerCustomizer) (*Container, *setup, error) {
	t.Helper()
	s, err := newSetup(append([]testcontainers.ContainerCustomizer{
		WithConfigYAML(proxyYAML("0.0.0.0:15432")),
		WithProxyPorts(19000),
		testcontainers.WithExposedPorts("9999/tcp"),
	}, extra...))
	if err != nil {
		t.Fatal(err)
	}
	ctr, err := docker.create(context.Background(), testImage(t), s)
	testcontainers.CleanupContainer(t, ctr)
	return ctr, s, err
}

// inspectGuarded checks that every binding is on 127.0.0.1 and returns the
// container state and the config found at ConfigPath.
func inspectGuarded(t *testing.T, ctr *Container) (string, []byte) {
	t.Helper()
	ctx := context.Background()
	info, err := ctr.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ports := 0
	for p, bs := range info.HostConfig.PortBindings {
		for _, b := range bs {
			ports++
			if b.HostIP.String() != "127.0.0.1" {
				t.Errorf("%s bound to %v", p, b.HostIP)
			}
		}
	}
	if ports != 4 {
		t.Errorf("%d bindings, want 4: %v", ports, info.HostConfig.PortBindings)
	}
	rc, err := ctr.CopyFileFromContainer(ctx, ConfigPath)
	if err != nil {
		return string(info.State.Status), nil // the image need not ship a config
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, MaxConfigBytes))
	if err != nil {
		t.Fatal(err)
	}
	return string(info.State.Status), b
}

func TestPostCreateCheckStopsARealContainerBeforeStart(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	const value = "http://value-that-must-not-leak:1"
	ctr, s, err := createGuarded(t, testcontainers.WithEnv(map[string]string{"SNAG_API": value}))
	if ctr == nil || err == nil {
		t.Fatalf("container %v, error %v", ctr, err)
	}
	if !strings.Contains(err.Error(), "the created container differs from the module's request: Env has SNAG_API (remove it; the module manages the API address)") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), value) {
		t.Fatal("the error prints the value")
	}
	state, cfg := inspectGuarded(t, ctr)
	if state != "created" {
		t.Fatalf("state %q, want created", state)
	}
	if bytes.Equal(cfg, s.o.config) {
		t.Error("the config was copied into a container that failed the check")
	}

	// A host directory lands under its own name next to the target: one
	// named snag copied to /etc/x would land on /etc/snag.
	root := t.TempDir()
	for _, d := range []string{"snag", "landing"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, d, "f"), []byte(d), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctr, _, err = createGuarded(t, testcontainers.WithFiles(testcontainers.ContainerFile{HostFilePath: filepath.Join(root, "snag"), ContainerFilePath: "/etc/x", FileMode: 0o755}))
	if ctr != nil || err == nil || err.Error() != "snagtc: testcontainers.WithFiles targets /etc/snag, which the module manages; use WithConfig*/WithAsset" {
		t.Fatalf("directory copy onto /etc/snag: container %v, error %v", ctr, err)
	}

	// The same request without the stray variable passes the check, and
	// the module's config is in place. The directory copy shows where
	// testcontainers puts a directory.
	ctr, s, err = createGuarded(t, testcontainers.WithFiles(testcontainers.ContainerFile{HostFilePath: filepath.Join(root, "landing"), ContainerFilePath: "/etc/x", FileMode: 0o755}))
	if ctr == nil || err != nil {
		t.Fatalf("container %v, error %v", ctr, err)
	}
	state, cfg = inspectGuarded(t, ctr)
	t.Logf("passing container state: %s", state)
	if !bytes.Equal(cfg, s.o.config) {
		t.Errorf("config in the container = %q", cfg)
	}
	rc, err := ctr.CopyFileFromContainer(context.Background(), "/etc/landing/f")
	if err != nil {
		t.Fatalf("the directory did not land at /etc/landing: %v", err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || string(b) != "landing" {
		t.Fatalf("/etc/landing/f = %q, %v", b, err)
	}
}

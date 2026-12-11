package snagtc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// readyContainer is a Container as Run returns it after readiness, holding
// a real token and client.
func readyContainer(t *testing.T, mode HostMode) (*Container, *fakeTarget) {
	t.Helper()
	cl, err := client.New("http://127.0.0.1:32770", genToken, client.WithHostHeader(APIHostHeader))
	if err != nil {
		t.Fatal(err)
	}
	ft := &fakeTarget{id: "0123456789abcdef0123"}
	return &Container{
		Container: ft,
		plan:      hostPlan{mode: mode, dial: "127.0.0.1"},
		cl:        cl,
		token:     func() string { return genToken },
		apiURL:    "http://127.0.0.1:32770",
		proxies:   map[string]Endpoint{"pg": {Host: "127.0.0.1", Port: 32771}},
		ports:     map[int]Endpoint{15432: {Host: "127.0.0.1", Port: 32771}},
		seed:      7,
	}, ft
}

func TestTokenEnvWritesAFileTheCLIReads(t *testing.T) {
	c, _ := readyContainer(t, HostLoopback)
	dir := t.TempDir()
	for range 2 { // the second call replaces the file
		env, err := c.TokenEnv(dir)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"SNAG_API=http://127.0.0.1:32770", "SNAG_API_HOST=127.0.0.1:8475", "XDG_STATE_HOME=" + dir}
		if !slices.Equal(env, want) {
			t.Fatalf("env = %q", env)
		}
	}
	t.Setenv("XDG_STATE_HOME", dir)
	p, err := client.DefaultTokenPath()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := client.ReadToken(p)
	if err != nil || tok != genToken {
		t.Fatalf("read back the token: %v, %v", tok == genToken, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "snag"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("snag dir holds %v, %v", entries, err)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{"snag": 0o700, "snag/token": 0o600} {
			if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s: %v, %v", name, fi.Mode(), err)
			}
		}
	}
}

func TestTokenEnvRefusesUnsafeDirectories(t *testing.T) {
	c, _ := readyContainer(t, HostLoopback)

	dir, elsewhere := t.TempDir(), t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(dir, "snag")); err != nil {
		t.Skip("no symlinks:", err)
	}
	if _, err := c.TokenEnv(dir); err == nil || !strings.Contains(err.Error(), "must be a directory (not a symlink)") {
		t.Errorf("symlink: %v", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("wrote %v through the symlink", entries)
	}

	if runtime.GOOS != "windows" {
		dir = t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "snag"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, "snag"), 0o770); err != nil {
			t.Fatal(err)
		}
		_, err := c.TokenEnv(dir)
		wantErr(t, err, "snagtc: TokenEnv: "+filepath.Join(dir, "snag")+" must be a directory (not a symlink) without group or other permissions")
	}

	_, err := c.TokenEnv("relative/dir")
	wantErr(t, err, `snagtc: TokenEnv: "relative/dir" is not an absolute path`)
	if _, err := c.TokenEnv(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory was accepted")
	}

	// A failed rename leaves no temporary file behind.
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "snag", "token", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.TokenEnv(dir); err == nil {
		t.Fatal("renamed over a directory")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "snag")); len(entries) != 1 || entries[0].Name() != "token" {
		t.Fatalf("left %v", entries)
	}
}

func TestTokenEnvNeedsALoopbackReadyLiveContainer(t *testing.T) {
	for _, m := range []HostMode{HostGateway, HostRemote} {
		c, _ := readyContainer(t, m)
		if _, err := c.TokenEnv(t.TempDir()); !errors.Is(err, ErrNotLoopback) {
			t.Errorf("%v: %v", m, err)
		}
	}
	c, ft := readyContainer(t, HostLoopback)
	if err := c.Terminate(context.Background()); err != nil || ft.terminated != 1 {
		t.Fatalf("terminate: %v, %d calls", err, ft.terminated)
	}
	if _, err := c.TokenEnv(t.TempDir()); !errors.Is(err, ErrTerminated) {
		t.Errorf("after Terminate: %v", err)
	}
	if _, err := (&Container{plan: loopPlan}).TokenEnv(t.TempDir()); err == nil || err.Error() != "snagtc: TokenEnv: the container never became ready" {
		t.Errorf("not ready: %v", err)
	}
	if _, err := (*Container)(nil).TokenEnv(t.TempDir()); !errors.Is(err, ErrTerminated) {
		t.Errorf("nil: %v", err)
	}
}

func TestPrintingAContainerNeverShowsTheToken(t *testing.T) {
	c, _ := readyContainer(t, HostLoopback)
	const want = "snag container 0123456789ab api http://127.0.0.1:32770 (loopback)"
	if c.String() != want || c.GoString() != want {
		t.Fatalf("String %q, GoString %q", c.String(), c.GoString())
	}
	value := reflect.ValueOf(c).Elem().Interface() // a copy, as fmt sees *c
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		for _, v := range []any{c, value} {
			if s := fmt.Sprintf(f, v); strings.Contains(s, genToken) {
				t.Errorf("%s of %T shows the token", f, v)
			}
		}
	}
}

func TestContainerMethodsAreSafeWithoutAReadyContainer(t *testing.T) {
	for _, c := range []*Container{nil, {}} {
		if err := c.Terminate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if c.Client() != nil || c.APIURL() != "" || c.Seed() != 0 || c.HostMode() != 0 {
			t.Errorf("%v: accessors answer", c)
		}
		if _, err := c.ProxyEndpoint("pg"); !errors.Is(err, ErrUnknownProxy) {
			t.Error(err)
		}
		if _, err := c.MappedEndpoint(1); err == nil {
			t.Error("port endpoint without a container")
		}
	}
	if s := (*Container)(nil).String(); s != "snag container <nil>" {
		t.Errorf("nil: %q", s)
	}
	if s := (&Container{}).String(); s != "snag container <none> api <not ready> (unknown)" {
		t.Errorf("empty: %q", s)
	}
	if s := (&Container{Container: &fakeTarget{id: "abc"}, plan: loopPlan}).String(); s != "snag container abc api <not ready> (loopback)" {
		t.Errorf("short id: %q", s)
	}
}

func TestTokenEnvRefusesADirectoryOfAnotherUser(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root on a Unix system to hand a directory to another user")
	}
	c, _ := readyContainer(t, HostLoopback)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "snag"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(dir, "snag"), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	_, err := c.TokenEnv(dir)
	wantErr(t, err, "snagtc: TokenEnv: "+filepath.Join(dir, "snag")+" is owned by uid 65534, not the current user")
	if entries, _ := os.ReadDir(filepath.Join(dir, "snag")); len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
}

func TestTokenEnvRemovesItsTemporaryFileWhenTheWriteFails(t *testing.T) {
	c, _ := readyContainer(t, HostLoopback)
	orig := writeToken
	t.Cleanup(func() { writeToken = orig })
	writeToken = func(root *os.Root, name, data string) error {
		if err := orig(root, name, data); err != nil {
			return err
		}
		return errors.New("disk full")
	}
	dir := t.TempDir()
	_, err := c.TokenEnv(dir)
	wantErr(t, err, "snagtc: TokenEnv: disk full")
	if entries, err := os.ReadDir(filepath.Join(dir, "snag")); err != nil || len(entries) != 0 {
		t.Fatalf("left %v, %v", entries, err)
	}
}

func TestTokenEnvReportsADirectoryItCannotCreate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses /proc, where no directory can be made")
	}
	c, _ := readyContainer(t, HostLoopback)
	if _, err := c.TokenEnv("/proc"); err == nil || !strings.HasPrefix(err.Error(), "snagtc: TokenEnv: mkdirat snag: ") {
		t.Fatalf("error %v", err)
	}
}

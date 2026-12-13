//go:build unix

package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mkRoot(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return dir, root
}

func TestReadConfined(t *testing.T) {
	dir, root := mkRoot(t)
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("symlink: %v", err)
		}
	}
	link("a.json", "rel.json")
	link("../a.json", "sub/up.json")
	link(filepath.Join(dir, "a.json"), "abs-inside.json")
	link(outside, "abs-outside")
	link("../"+filepath.Base(filepath.Dir(outside))+"/secret", "rel-escape")
	link("/dev/null", "null")

	for _, ok := range []string{"a.json", "rel.json", "sub/up.json"} {
		b, id, err := ReadConfined(root, ok, 100)
		if err != nil || string(b) != `{"a":1}` || id.Size != 7 || id.MtimeNs == 0 {
			t.Errorf("%s: %q %+v %v", ok, b, id, err)
		}
	}
	for _, bad := range []string{"../a.json", "/etc/passwd", outside, "abs-inside.json", "abs-outside", "rel-escape", "null", "sub", "missing"} {
		if b, _, err := ReadConfined(root, bad, 100); err == nil {
			t.Errorf("%s: read %q, want an error", bad, b)
		}
	}
	if _, _, err := ReadConfined(root, "a.json", 6); err == nil || !strings.Contains(err.Error(), "larger than 6 bytes") {
		t.Errorf("over cap: %v", err)
	}
	if _, _, err := ReadConfined(root, "a.json", 7); err != nil {
		t.Errorf("at cap: %v", err)
	}
}

func TestReadConfinedFIFO(t *testing.T) {
	dir, root := mkRoot(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := ReadConfined(root, "fifo", 100)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("fifo: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

// A file whose content outgrows its stat size (procfs reports size 0) is
// cut at max+1 bytes and refused.
func TestReadConfinedGrowing(t *testing.T) {
	root, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Skip("no /proc")
	}
	defer root.Close()
	if fi, err := root.Stat("status"); err != nil || fi.Size() != 0 {
		t.Skip("/proc/self/status has a size")
	}
	if _, _, err := ReadConfined(root, "status", 16); err == nil || !strings.Contains(err.Error(), "larger than 16 bytes") {
		t.Fatalf("growing file: %v", err)
	}
}

// A read that fails after the open names the file relative to the root.
func TestReadConfinedErrorPath(t *testing.T) {
	root, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Skip("no /proc")
	}
	defer root.Close()
	_, _, err = ReadConfined(root, "mem", 16)
	if err == nil || !strings.HasPrefix(err.Error(), "read ") && !strings.Contains(err.Error(), "/proc") {
		t.Skipf("/proc/self/mem does not fail on read: %v", err)
	}
	if strings.Contains(err.Error(), "/proc") || !strings.Contains(err.Error(), "read mem: ") {
		t.Fatalf("error %q", err)
	}
}

func TestResolveRoot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home", "me")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	mk := func(rel string, perm os.FileMode) string {
		t.Helper()
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := mk("proj/fixtures", 0o755)
	cfg := filepath.Join(base, "proj", "snag.yaml")

	root, path, err := ResolveRoot(good, cfg)
	if err != nil || root == nil {
		t.Fatalf("explicit: %v", err)
	}
	root.Close()
	if want, _ := filepath.EvalSymlinks(good); path != want {
		t.Errorf("path = %q, want %q", path, want)
	}

	// Implicit root: absent gives none; present is used.
	if root, path, err := ResolveRoot("", cfg); root != nil || path != "" || err != nil {
		t.Fatalf("implicit absent: %v %q %v", root, path, err)
	}
	for _, c := range []string{"", "-"} {
		if root, _, err := ResolveRoot("", c); root != nil || err != nil {
			t.Fatalf("config %q: %v %v", c, root, err)
		}
	}
	implicit := mk("proj/snag-files", 0o750)
	root, path, err = ResolveRoot("", cfg)
	if err != nil || root == nil {
		t.Fatalf("implicit present: %v", err)
	}
	root.Close()
	if want, _ := filepath.EvalSymlinks(implicit); path != want {
		t.Errorf("implicit path = %q, want %q", path, want)
	}

	// A symlinked parent component hides home and its ancestors lexically.
	top := filepath.Join(base, "top")
	if err := os.Symlink(base, top); err != nil {
		t.Skipf("symlink: %v", err)
	}
	linked := filepath.Join(base, "linked")
	if err := os.Symlink(good, linked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	bad := []struct{ name, dir, want string }{
		{"symlinked final component", linked, "symbolic link"},
		{"world-writable", mk("ww", 0o777), "world-writable"},
		{"sticky world-writable", mk("tmp", os.ModeSticky|0o777), "world-writable"},
		{"filesystem root", "/", "filesystem root"},
		{"home", home, "home directory"},
		{"ancestor of home", filepath.Join(base, "home"), "home directory"},
		{"ancestor through a link", filepath.Join(top, "home"), "home directory"},
		{"home through a link", filepath.Join(top, "home", "me"), "home directory"},
		{"missing", filepath.Join(base, "nope"), "no such file"},
		{"a file", cfg, "not a directory"},
	}
	for _, c := range bad {
		root, _, err := ResolveRoot(c.dir, cfg)
		if err == nil {
			root.Close()
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s (%s): %v, want %q", c.name, c.dir, err, c.want)
		}
	}
	// A root inside home is fine, explicit or next to the config.
	inHome := filepath.Join(home, "proj", "snag-files")
	if err := os.MkdirAll(inHome, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, explicit := range []string{"", inHome} {
		root, path, err := ResolveRoot(explicit, filepath.Join(home, "proj", "snag.yaml"))
		if err != nil || path != inHome {
			t.Errorf("root inside home (explicit %q): %q %v", explicit, path, err)
		} else {
			root.Close()
		}
	}
	// The opened directory is checked, not only the path: a handle on home
	// (or anything but the directory at dir) is refused.
	for _, c := range []struct{ open, dir, want string }{
		{home, good, "changed while it was opened"},
		{home, home, "home directory"},
		{filepath.Join(base, "home"), filepath.Join(top, "home"), "home directory"},
		{good, good, ""},
	} {
		r, err := os.OpenRoot(c.open)
		if err != nil {
			t.Fatal(err)
		}
		err = checkRoot(r, c.dir)
		r.Close()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("checkRoot(%s, %s) = %v, want %q", c.open, c.dir, err, c.want)
		}
	}
	// A home reached through a symlink protects its real ancestors, not
	// only the ones on the path HOME spells.
	mk("r1/r2/me", 0o755)
	if err := os.Symlink(filepath.Join(base, "r1", "r2"), filepath.Join(base, "via")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(base, "via", "me"))
	r1, err := os.OpenRoot(filepath.Join(base, "r1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(r1, filepath.Join(base, "r1")); err == nil || !strings.Contains(err.Error(), "home directory") {
		t.Errorf("checkRoot on a real ancestor of a linked home: %v", err)
	}
	r1.Close()
	// A missing home directory still protects its existing ancestors.
	t.Setenv("HOME", filepath.Join(base, "home", "gone", "me"))
	if _, _, err := ResolveRoot(mk("home/gone", 0o755), cfg); err == nil || !strings.Contains(err.Error(), "home directory") {
		t.Errorf("ancestor of a missing home: %v", err)
	}
	// The implicit root gets the same checks.
	if err := os.Chmod(implicit, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveRoot("", cfg); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("world-writable implicit root: %v", err)
	}
}

// A relative $HOME is taken from the working directory, so its absolute
// ancestors are protected too.
func TestResolveRootRelativeHome(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cwd := filepath.Join(base, "cwd")
	if err := os.MkdirAll(filepath.Join(cwd, "rel"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	t.Setenv("HOME", "rel")
	for _, dir := range []string{base, cwd, filepath.Join(cwd, "rel")} {
		if root, _, err := ResolveRoot(dir, ""); err == nil || !strings.Contains(err.Error(), "home directory") {
			if err == nil {
				root.Close()
			}
			t.Errorf("ResolveRoot(%s): %v", dir, err)
		}
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRoot(r, dir); err == nil || !strings.Contains(err.Error(), "home directory") {
			t.Errorf("checkRoot(%s): %v", dir, err)
		}
		r.Close()
	}
}

// ResolveRoot checks the directory it opened, not only the path: a path
// that turns into another directory, or becomes world-writable, between
// the path checks and the open is refused.
func TestResolveRootChecksHandle(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	good := filepath.Join(base, "good")
	ww := filepath.Join(base, "ww")
	for _, d := range []string{home, good, ww} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(ww, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	defer func(f func(string) (*os.Root, error)) { openRoot = f }(openRoot)
	for _, c := range []struct {
		name string
		open func(string) (*os.Root, error)
		want string
	}{
		{"home", func(string) (*os.Root, error) { return os.OpenRoot(home) }, "changed while it was opened"},
		{"filesystem root", func(string) (*os.Root, error) { return os.OpenRoot("/") }, "changed while it was opened"},
		{"world-writable", func(string) (*os.Root, error) { return os.OpenRoot(ww) }, "changed while it was opened"},
		{"made world-writable", func(p string) (*os.Root, error) {
			if err := os.Chmod(p, 0o777); err != nil {
				return nil, err
			}
			return os.OpenRoot(p)
		}, "not world-writable"},
	} {
		openRoot = c.open
		root, _, err := ResolveRoot(good, "")
		if err == nil {
			root.Close()
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// A final component swapped for a symlink after the symlink check and
// before the path is resolved is refused, not followed to its target.
func TestResolveRootSymlinkSwap(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(base, "home"))
	dir, outside := filepath.Join(base, "fixtures"), filepath.Join(base, "outside")
	for _, d := range []string{dir, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	defer func(f func(string) (string, error)) { evalSymlinks = f }(evalSymlinks)
	evalSymlinks = func(p string) (string, error) {
		if err := os.Rename(dir, dir+".old"); err != nil {
			return "", err
		}
		if err := os.Symlink(outside, dir); err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	root, got, err := ResolveRoot(dir, "")
	if err == nil {
		root.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "changed while it was opened") {
		t.Fatalf("ResolveRoot = %q, %v; want a refusal", got, err)
	}
}

// Without a home directory the filesystem root is still refused by
// identity.
func TestCheckRootNoHome(t *testing.T) {
	t.Setenv("HOME", "")
	if _, err := os.UserHomeDir(); err == nil {
		t.Skip("home directory still known")
	}
	r, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := checkRoot(r, "/"); err == nil || !strings.Contains(err.Error(), "filesystem root") {
		t.Fatalf("checkRoot(/) without HOME: %v", err)
	}
	good, root := mkRoot(t)
	if err := checkRoot(root, good); err != nil {
		t.Fatalf("checkRoot(%s) without HOME: %v", good, err)
	}
}

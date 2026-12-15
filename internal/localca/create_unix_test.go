//go:build unix

package localca

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// keyFiles lists every file under root that holds a private key.
func keyFiles(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err // directories, and FIFOs a read would block on
		}
		b, err := os.ReadFile(p)
		if bytes.Contains(b, []byte("PRIVATE KEY")) {
			found = append(found, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestCreateExistingWithoutForce(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	before := readPEM(t, filepath.Join(dir, "ca-key.pem"))
	if _, _, err := Create(dir, CreateOptions{}); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v", err)
	}
	if !bytes.Equal(before, readPEM(t, filepath.Join(dir, "ca-key.pem"))) {
		t.Error("the existing key changed")
	}
	if got := keyFiles(t, filepath.Dir(dir)); len(got) != 1 {
		t.Errorf("key files %v", got)
	}

	empty := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Create(empty, CreateOptions{}); err != nil {
		t.Errorf("empty ca dir: %v", err)
	}
}

func TestCreateForceReplaces(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	old, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, warn, err := Create(dir, CreateOptions{Force: true, Permit: []string{"local"}, AllowRealNames: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(warn, []string{"warning: this CA can sign certificates for local and its subdomains"}) {
		t.Errorf("warnings %q", warn)
	}
	iss, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if iss.rootFP == old.rootFP || info.SHA256 != iss.rootFP || !iss.Permits("printer.local") {
		t.Error("the CA was not replaced")
	}
	entries, _ := os.ReadDir(filepath.Dir(dir))
	if len(entries) != 1 || entries[0].Name() != "ca" {
		t.Errorf("state dir holds %v", entries)
	}
}

func TestCreateRefusesUnsafeStateDir(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Create(filepath.Join(state, "ca"), CreateOptions{}); err == nil || !strings.Contains(err.Error(), "allow group or others to write") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "ca")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a CA was written")
	}
}

func TestCreateCrashLeavesNoKeyAfterCleanup(t *testing.T) {
	for _, step := range []string{"temp written", "ca moved aside", "temp renamed"} {
		for _, cleanup := range []string{"remove", "create"} {
			t.Run(step+"/"+cleanup, func(t *testing.T) {
				dir := newCA(t, CreateOptions{})
				state := filepath.Dir(dir)
				crashAfter = func(s string) bool { return s == step }
				_, _, err := Create(dir, CreateOptions{Force: true})
				crashAfter = nil
				if err == nil {
					t.Fatal("no crash")
				}
				left := Leftovers(state)
				if len(left) == 0 {
					t.Fatal("no leftovers reported")
				}
				for _, p := range left {
					if !strings.HasPrefix(filepath.Base(p), "ca.tmp-") && !strings.HasPrefix(filepath.Base(p), "ca.prev-") {
						t.Errorf("leftover %s", p)
					}
				}
				switch cleanup {
				case "remove":
					if _, err := Remove(dir); err != nil && !errors.Is(err, ErrNoCA) {
						t.Fatal(err)
					}
					if got := keyFiles(t, state); len(got) != 0 {
						t.Errorf("keys left: %v", got)
					}
				case "create":
					if _, _, err := Create(dir, CreateOptions{Force: true}); err != nil {
						t.Fatal(err)
					}
					if got := keyFiles(t, state); len(got) != 1 || got[0] != filepath.Join(dir, "ca-key.pem") {
						t.Errorf("keys: %v", got)
					}
				}
				if left := Leftovers(state); len(left) != 0 {
					t.Errorf("leftovers after cleanup: %v", left)
				}
			})
		}
	}
}

func TestCreateRemovesItsTempDirWhenACAAppears(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	crashAfter = func(s string) bool {
		if s == "temp written" {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Error(err)
			}
		}
		return false
	}
	_, _, err := Create(dir, CreateOptions{})
	crashAfter = nil
	if !errors.Is(err, ErrExists) {
		t.Fatalf("got %v", err)
	}
	if got := keyFiles(t, filepath.Dir(dir)); len(got) != 0 {
		t.Errorf("keys left: %v", got)
	}
}

func TestCreateWithoutForceSweepsEvenWhenTheCAExists(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	state := filepath.Dir(dir)
	crashAfter = func(s string) bool { return s == "temp written" }
	_, _, _ = Create(dir, CreateOptions{Force: true})
	crashAfter = nil
	if _, _, err := Create(dir, CreateOptions{}); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if left := Leftovers(state); len(left) != 0 {
		t.Errorf("leftovers %v", left)
	}
}

func TestRemove(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	if err := os.Chmod(filepath.Join(dir, "ca-key.pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("dir still there: %v", err)
	}
	if _, err := Remove(dir); !errors.Is(err, ErrNoCA) {
		t.Errorf("second Remove: %v", err)
	}

	dir = newCA(t, CreateOptions{})
	link := filepath.Join(t.TempDir(), "other-link")
	if err := os.Link(filepath.Join(dir, "ca-key.pem"), link); err != nil {
		t.Fatal(err)
	}
	warn, err := Remove(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "ca-key.pem") || !strings.Contains(warn[0], "1 other hard link") {
		t.Errorf("warnings %q", warn)
	}
}

func TestRemoveSweepsWhenTheDirStays(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	state := filepath.Dir(dir)
	crashAfter = func(s string) bool { return s == "temp written" }
	_, _, _ = Create(dir, CreateOptions{Force: true})
	crashAfter = nil
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err == nil || !strings.Contains(err.Error(), "not the directory") {
		t.Fatalf("got %v", err)
	}
	if got := keyFiles(t, state); len(got) != 0 {
		t.Errorf("keys left: %v", got)
	}
	if left := Leftovers(state); len(left) != 0 {
		t.Errorf("leftovers %v", left)
	}
}

func TestCreateForceSucceedsWhenTheOldCopyStays(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	state := filepath.Dir(dir)
	old := readPEM(t, filepath.Join(dir, "root.pem"))
	removeAll = func(p string) error {
		if strings.HasPrefix(filepath.Base(p), "ca.prev-") {
			return errors.New("injected")
		}
		return os.RemoveAll(p)
	}
	info, warn, err := Create(dir, CreateOptions{Force: true})
	removeAll = os.RemoveAll
	if err != nil {
		t.Fatal(err)
	}
	if iss, err := Load(dir); err != nil || iss.rootFP != info.SHA256 || bytes.Equal(old, readPEM(t, filepath.Join(dir, "root.pem"))) {
		t.Fatalf("not replaced: %v", err)
	}
	left := Leftovers(state)
	if len(left) != 1 || len(warn) != 1 || !strings.Contains(warn[0], left[0]) || !strings.Contains(warn[0], "injected") {
		t.Errorf("leftovers %v, warnings %q", left, warn)
	}
}

func TestRemoveRefusesSymlinks(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	state := t.TempDir()
	link := filepath.Join(state, "ca")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca-key.pem")); err != nil {
		t.Error("the target was touched")
	}

	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca-key.pem")); err != nil {
		t.Error("a refused Remove deleted files")
	}
}

func TestLeftoversIgnoresOtherEntries(t *testing.T) {
	state := t.TempDir()
	for _, d := range []string{"ca.tmp-1", "ca.prev-2", "ca.other", "cache"} {
		if err := os.Mkdir(filepath.Join(state, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(state, "ca.tmp-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(state, "ca.prev-link")); err != nil {
		t.Fatal(err)
	}
	got := Leftovers(state)
	want := []string{filepath.Join(state, "ca.prev-2"), filepath.Join(state, "ca.tmp-1")}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	_, warn, err := Create(filepath.Join(state, "ca"), CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(Leftovers(state)) != 0 {
		t.Error("not swept")
	}
	if _, err := os.Lstat(filepath.Join(state, "ca.prev-link")); err != nil {
		t.Error("a symlink was removed")
	}
	if len(warn) != 2 || !strings.Contains(warn[0], "ca.prev-link") || !strings.Contains(warn[1], "ca.tmp-file") {
		t.Errorf("warnings %q", warn)
	}
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/x/state")
	if d, err := DefaultDir(); err != nil || d != filepath.FromSlash("/x/state/snag/ca") {
		t.Errorf("%q %v", d, err)
	}
}

func TestRemoveEntriesThatAreNotFiles(t *testing.T) {
	for _, name := range fileNames {
		for kind, mk := range map[string]func(p string) error{
			"directory": func(p string) error {
				if err := os.Mkdir(p, 0o700); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(p, "inside"), []byte("x"), 0o600)
			},
			"fifo": func(p string) error { return syscall.Mkfifo(p, 0o600) },
		} {
			dir := newCA(t, CreateOptions{})
			p := filepath.Join(dir, name)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := mk(p); err != nil {
				t.Fatal(err)
			}
			warn, err := Remove(dir)
			if err == nil || err.Error() != p+": not a regular file; refusing to remove it" || len(warn) != 0 {
				t.Errorf("%s at %s: warnings %q, err %v", kind, name, warn, err)
			}
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("%s at %s: the entry was removed: %v", kind, name, err)
			}
			for _, n := range fileNames {
				_, err := os.Lstat(filepath.Join(dir, n))
				switch {
				case n == name:
				case name == "ca-key.pem" && err != nil:
					// Nothing is deleted when the key itself is not a file.
					t.Errorf("%s at %s: %s was removed", kind, name, n)
				case name != "ca-key.pem" && err == nil:
					// A stray entry at a public name must not keep the key.
					t.Errorf("%s at %s: %s was kept", kind, name, n)
				}
			}
			if name != "ca-key.pem" {
				if got := keyFiles(t, filepath.Dir(dir)); len(got) != 0 {
					t.Errorf("%s at %s: keys left: %v", kind, name, got)
				}
			}
		}
	}
}

func TestRemoveDeletesTheKeyWhateverElseFails(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	removeFile = func(p string) error {
		if filepath.Base(p) != "ca-key.pem" {
			return errors.New("injected")
		}
		return os.Remove(p)
	}
	_, err := Remove(dir)
	removeFile = os.Remove
	if err == nil || err.Error() != "ca.pem: injected\nroot.pem: injected" {
		t.Errorf("got %v", err)
	}
	if got := keyFiles(t, filepath.Dir(dir)); len(got) != 0 {
		t.Errorf("keys left: %v", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "root.pem")); err != nil {
		t.Errorf("root.pem: %v", err)
	}
}

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fallback := filepath.Join(home, ".local", "state", "snag")
	abs := t.TempDir()
	for _, tc := range []struct{ xdg, want string }{
		{abs, filepath.Join(abs, "snag")},
		{"relative/dir", fallback}, // a relative XDG_STATE_HOME is ignored, as the XDG spec requires
		{"", fallback},
	} {
		t.Setenv("XDG_STATE_HOME", tc.xdg)
		if got, err := StateDir(); err != nil || got != tc.want {
			t.Errorf("XDG_STATE_HOME=%q: %q %v, want %q", tc.xdg, got, err, tc.want)
		}
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "")
	if got, err := StateDir(); err == nil {
		t.Errorf("no home: %q, want an error", got)
	}
}

func TestOpenNoFollowRegularReads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := OpenNoFollowRegular(p, 4, true); err != nil || string(b) != "abcd" {
		t.Errorf("at the cap: %q %v", b, err)
	}
	if _, err := OpenNoFollowRegular(p, 3, false); err == nil {
		t.Error("file over the cap accepted")
	}
	if _, err := OpenNoFollowRegular(filepath.Join(t.TempDir(), "missing"), 4, false); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := OpenNoFollowRegular(t.TempDir(), 1<<20, false); err == nil {
		t.Error("directory accepted")
	}
}

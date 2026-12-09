package tui

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/pkg/client"
)

// maxEditBytes bounds what is read back from the editor's file.
const maxEditBytes = 1 << 20

// editorArgv returns the editor command line from $VISUAL or $EDITOR
// (split on spaces, never run through a shell), defaulting to vi.
func editorArgv(getenv func(string) string) []string {
	for _, k := range []string{"VISUAL", "EDITOR"} {
		if f := strings.Fields(getenv(k)); len(f) > 0 {
			return f
		}
	}
	return []string{"vi"}
}

// ruleYAML renders r as the YAML document the editor shows.
func ruleYAML(r client.Rule) ([]byte, error) {
	body, err := yaml.Marshal(r)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# snag rule %q. Save and quit to apply it; quit without saving to cancel.\n", clean(r.Name))
	b.WriteString("# The name cannot be changed here.\n")
	b.WriteString("# ttl: 10m sets a new deadline; expires_at: null removes it.\n")
	b.Write(body)
	return b.Bytes(), nil
}

// decodeRuleYAML parses an edited rule strictly (unknown fields and
// wrong types are errors with their field paths).
func decodeRuleYAML(data []byte) (client.Rule, error) {
	var r client.Rule
	if len(bytes.TrimSpace(data)) == 0 {
		return r, errors.New("the file is empty")
	}
	if err := yaml.Unmarshal(data, &r); err != nil {
		return client.Rule{}, err
	}
	return r, nil
}

// editSession is a temporary directory (0700) holding the file (0600) the
// editor works on.
type editSession struct {
	dir  string
	file string
}

// newEditSession writes data to a fresh private file.
func newEditSession(data []byte) (*editSession, error) {
	dir, err := os.MkdirTemp("", "snag-edit-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	file := filepath.Join(dir, "rule.yaml")
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &editSession{dir: dir, file: file}, nil
}

// read returns the edited file, bounded by maxEditBytes. It refuses
// anything but a regular file (the editor may have replaced it).
func (s *editSession) read() ([]byte, error) {
	fi, err := os.Lstat(s.file)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("the edited file is no longer a regular file")
	}
	f, err := os.Open(s.file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEditBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEditBytes {
		return nil, fmt.Errorf("the edited file is larger than %d bytes", maxEditBytes)
	}
	return data, nil
}

// remove deletes the session's directory.
func (s *editSession) remove() {
	if s != nil {
		_ = os.RemoveAll(s.dir)
	}
}

// startEdit opens rule name in the editor with data and returns the
// command that runs it. The temporary directory is removed when the
// editor exits (or fails to start); Run removes it too if the program
// ends before the editor ran.
func (m *model) startEdit(name string, data []byte) tea.Cmd {
	sess, err := newEditSession(data)
	if err != nil {
		m.setErr("cannot create the edit file: " + err.Error())
		return nil
	}
	m.editing = sess
	argv := editorArgv(m.getenv)
	cmd := exec.Command(argv[0], append(argv[1:], sess.file)...)
	orig := append([]byte(nil), data...)
	return tea.ExecProcess(cmd, func(runErr error) tea.Msg {
		defer sess.remove()
		if runErr != nil {
			return editorDoneMsg{rule: name, orig: orig, err: fmt.Errorf("editor %q: %w", argv[0], runErr)}
		}
		edited, err := sess.read()
		return editorDoneMsg{rule: name, data: edited, orig: orig, err: err}
	})
}

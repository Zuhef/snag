package engine

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// Errors of a commit that had to read body_file fixtures and could not.
var (
	ErrFilesBusy    = errors.New("engine: reading mock files: another read is still in progress")
	ErrFilesTimeout = errors.New("engine: reading mock files timed out")
	ErrFilesChanged = errors.New("engine: config changed while reading mock files; retry")
)

const (
	// filesWait bounds the wait for one batch of body_file reads: for the
	// loader slot and the read together.
	filesWait = 5 * time.Second
	// maxFileLoads is how many batches one ApplyReport reads before it
	// gives up on a config that keeps changing under it.
	// Known limit: each batch has its own filesWait, so an apply can wait up to
	// maxFileLoads of them; share one deadline if clients time out first.
	maxFileLoads = 3
)

// fileEntry is one body_file as read through the files root, by the
// batch numbered seq.
type fileEntry struct {
	data []byte
	seq  uint64
}

// errNeedFiles is applyLocked's answer, without committing, to a commit
// that references body_file paths not read yet. It never leaves the engine.
type errNeedFiles struct{ refs []rules.FileRef }

func (e *errNeedFiles) Error() string {
	return fmt.Sprintf("engine: %d body_file paths need reading", len(e.refs))
}

// mockStale maps the body_file paths of the mock routes of next that are
// new or whose responses differ from cur (an edited route picks up an
// edited fixture) to their field in the first such route. Toggling,
// rematching, moving or deleting a route reads nothing.
func mockStale(cur, next *rules.Config) map[string]string {
	old := make(map[string]*rules.MockSpec, len(cur.Proxies))
	for i := range cur.Proxies {
		old[cur.Proxies[i].Name] = cur.Proxies[i].Mock
	}
	stale := map[string]string{}
	for i, p := range next.Proxies {
		if p.Mock == nil {
			continue
		}
		for j, rt := range p.Mock.Routes {
			if o := old[p.Name]; o != nil {
				k := slices.IndexFunc(o.Routes, func(x rules.MockRoute) bool { return x.Name == rt.Name })
				if k >= 0 && reflect.DeepEqual(rt.Responses, o.Routes[k].Responses) {
					continue
				}
			}
			for k, resp := range rt.Responses {
				if _, ok := stale[resp.BodyFile]; resp.BodyFile != "" && !ok {
					stale[resp.BodyFile] = fmt.Sprintf("proxies[%d].mock.routes[%d].responses[%d].body_file", i, j, k)
				}
			}
		}
	}
	return stale
}

// mockFilesLocked returns the body_file contents next references, or
// *errNeedFiles naming those to read first: paths not in e.files, and the
// paths mockStale finds, each naming its field in such a route. A path comes from staged when staged holds a later read than
// e.files, else from e.files. It refuses a reference when there is no files root
// and contents over rules.MaxMockFileBytesTotal for the whole config. The
// caller holds e.mu.
func (e *Engine) mockFilesLocked(cur, next *rules.Config, staged map[string]fileEntry) (map[string]fileEntry, error) {
	refs := rules.MockFileRefs(next)
	if len(refs) == 0 {
		return nil, nil
	}
	if e.filesRoot == nil {
		return nil, noRootErr(refs[0].Field)
	}
	stale := mockStale(cur, next)
	files := make(map[string]fileEntry, len(refs))
	var need, kept, read []rules.FileRef
	for _, r := range refs {
		f, cached := e.files[r.Path]
		field, edited := stale[r.Path]
		if edited {
			r.Field = field
		}
		s, ok := staged[r.Path]
		switch {
		case ok && (!cached || s.seq > f.seq):
			// Also when unedited: a reload stages the paths it forces.
			if cached && bytes.Equal(s.data, f.data) {
				s.data = f.data // one copy for e.files and every table
			}
			files[r.Path] = s
			read = append(read, r)
		case !ok && (edited || !cached):
			need = append(need, r)
		default:
			files[r.Path] = f
			kept = append(kept, r)
		}
	}
	if len(need) > 0 {
		return nil, &errNeedFiles{refs: need}
	}
	// What was kept fit before, so the reference that crosses the cap is
	// one read for this commit.
	var total int64
	for _, r := range append(kept, read...) {
		if total += int64(len(files[r.Path].data)); total > rules.MaxMockFileBytesTotal {
			return nil, totalErr(r.Field)
		}
	}
	return files, nil
}

func noRootErr(field string) rules.ValidationErrors {
	return rules.ValidationErrors{{Field: field, Message: "no files root (create <config dir>/snag-files or start snag with --files-root DIR)"}}
}

func totalErr(field string) rules.ValidationErrors {
	return rules.ValidationErrors{{Field: field, Message: fmt.Sprintf("body_file contents exceed %d bytes in total", rules.MaxMockFileBytesTotal)}}
}

// loadFiles reads refs through the files root, outside e.mu. One batch
// reads at a time; a batch waits for its turn and its read together at
// most e.filesWait. A read that outlives the wait keeps the slot until it
// returns, so hung reads never pile up.
func (e *Engine) loadFiles(refs []rules.FileRef) (map[string]fileEntry, error) {
	t := time.NewTimer(e.filesWait)
	defer t.Stop()
	select {
	case e.loadSlot <- struct{}{}:
	case <-t.C:
		return nil, ErrFilesBusy
	}
	type result struct {
		files map[string]fileEntry
		err   error
	}
	done := make(chan result, 1)
	root, read, seq := e.filesRoot, e.readFile, e.loadSeq.Add(1)
	go func() {
		files, err := readFiles(root, read, refs, seq)
		<-e.loadSlot // before the send, so the next batch need not wait
		done <- result{files, err}
	}()
	select {
	case r := <-done:
		return r.files, r.err
	case <-t.C:
		return nil, ErrFilesTimeout
	}
}

// readFiles reads refs with the per-file and total caps; an error names
// the field of the first reference that failed.
func readFiles(root *os.Root, read func(*os.Root, string, int64) ([]byte, safefile.FileID, error), refs []rules.FileRef, seq uint64) (map[string]fileEntry, error) {
	files := make(map[string]fileEntry, len(refs))
	var total int64
	for _, r := range refs {
		b, _, err := read(root, r.Path, rules.MaxMockFileBytes)
		if err != nil {
			return nil, rules.ValidationErrors{{Field: r.Field, Message: "cannot read: " + err.Error()}}
		}
		if total += int64(len(b)); total > rules.MaxMockFileBytesTotal {
			return nil, totalErr(r.Field)
		}
		files[r.Path] = fileEntry{data: b, seq: seq}
	}
	return files, nil
}

// attachMocks returns rs with the mock tables of cfg compiled from files,
// carrying route hit counts over from prev.
func attachMocks(rs *rules.RuleSet, cfg *rules.Config, files map[string]fileEntry, prev *rules.MockTables) (*rules.RuleSet, error) {
	b := make(map[string][]byte, len(files))
	for p, f := range files {
		b[p] = f.data
	}
	mt, err := rules.CompileMocks(cfg, b, prev)
	if err != nil {
		return nil, err
	}
	return rs.WithMocks(mt), nil
}

// CheckMockFiles reads every body_file of cfg, a validated config, through
// root and compiles its mock tables, with the caps, errors and field paths
// of New, without an engine. A reference with a nil root is refused as in
// New.
// Known limit: reads run inline with no filesWait bound, as a one-off CLI
// check may; use loadFiles' timeout if a long-lived caller needs it.
func CheckMockFiles(cfg *rules.Config, root *os.Root) error {
	refs := rules.MockFileRefs(cfg)
	if len(refs) == 0 {
		return nil
	}
	if root == nil {
		return noRootErr(refs[0].Field)
	}
	files, err := readFiles(root, safefile.ReadConfined, refs, 0)
	if err != nil {
		return err
	}
	_, err = attachMocks(nil, cfg, files, nil)
	return err
}

// Errors of ResetMock and ReloadMock.
var (
	ErrProxyNotFound = errors.New("engine: proxy not found")
	ErrNoMock        = errors.New("engine: no mock block")
)

// FilesRootPath returns the resolved path of the files root, "" when
// there is none.
func (e *Engine) FilesRootPath() string { return e.filesRootPath }

// mockIndex returns the index of proxy in c, which must have a mock block.
func mockIndex(c *rules.Config, proxy string) (int, error) {
	for i := range c.Proxies {
		if c.Proxies[i].Name == proxy {
			if c.Proxies[i].Mock == nil {
				return 0, ErrNoMock
			}
			return i, nil
		}
	}
	return 0, ErrProxyNotFound
}

// ResetMock restarts the response sequence of every route of proxy's mock
// block. It changes no config, so the version stays; it publishes one
// config event and returns the version.
func (e *Engine) ResetMock(proxy string) (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("engine: closed")
	}
	if _, err := mockIndex(e.cfg.Load(), proxy); err != nil {
		return 0, err
	}
	rs := e.rs.Load()
	rs.Mock(proxy).ResetHits()
	e.emitConfig("mock reset "+proxy, nil)
	return rs.Version(), nil
}

// ReloadMock reads every body_file of proxy's mock block again, as a
// commit that edits each of its routes would, and commits the config with
// the contents read, so edited fixtures are served. Errors are those of
// ApplyReport, ErrProxyNotFound and ErrNoMock.
func (e *Engine) ReloadMock(proxy string) (uint64, error) {
	cur := e.cfg.Load()
	i, err := mockIndex(cur, proxy)
	if err != nil {
		return 0, err
	}
	refs := rules.MockFileRefs(&rules.Config{Proxies: cur.Proxies[i : i+1]})
	for j := range refs {
		refs[j].Field = fmt.Sprintf("proxies[%d]", i) + strings.TrimPrefix(refs[j].Field, "proxies[0]")
	}
	var staged map[string]fileEntry
	if len(refs) > 0 {
		// The committed config references them, so there is a files root.
		if staged, err = e.loadFiles(refs); err != nil {
			return 0, err
		}
	}
	res, err := e.applyFiles(func(c *rules.Config) error {
		_, err := mockIndex(c, proxy)
		return err
	}, fmt.Sprintf("%s%s, %d files", commitReload, proxy, len(refs)), staged)
	return res.Version, err
}

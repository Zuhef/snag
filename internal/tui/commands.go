package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

// requestTimeout bounds every REST call the UI makes, on top of the
// client's own timeout, so a cancelled UI never waits for long.
const requestTimeout = 15 * time.Second

// Messages produced by commands.
type (
	stateMsg struct {
		st  *client.State
		err error
	}
	logMsg struct {
		events []client.Event
		err    error
		// replace swaps the whole log (after a filter change) instead of
		// appending.
		replace bool
		filter  client.Filter
	}
	statsMsg struct {
		s   *client.Snapshot
		err error
	}
	sliderTickMsg struct {
		rule string
		gen  uint64
	}
	patchMsg struct {
		rule string
		gen  uint64
		r    *client.Rule
		err  error
	}
	toggleMsg struct {
		rule string
		want bool
		r    *client.Rule
		err  error
	}
	panicMsg struct {
		want bool
		st   *client.PanicState
		err  error
	}
	presetsMsg struct {
		cat *client.PresetCatalog
		err error
	}
	addRuleMsg struct {
		r   *client.Rule
		err error
	}
	deleteMsg struct {
		rule string
		err  error
	}
	resetMsg struct {
		version uint64
		err     error
	}
	exportMsg struct {
		path string
		err  error
	}
	filterMsg struct {
		err error
	}
	editorDoneMsg struct {
		rule string
		data []byte
		orig []byte
		err  error
	}
	putRuleMsg struct {
		rule string
		data []byte
		r    *client.Rule
		err  error
	}
)

// call runs fn with a context bounded by requestTimeout and cancelled
// when the UI exits.
func (m *model) call(fn func(ctx context.Context) tea.Msg) tea.Cmd {
	parent := m.ctx
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, requestTimeout)
		defer cancel()
		return fn(ctx)
	}
}

// after returns a command that delivers msg once d has passed, or
// nothing as soon as ctx ends. Unlike tea.Tick it does not keep running
// after the UI exits: Bubble Tea does not wait for commands, so a sleeping
// timer would outlive Run.
func after(ctx context.Context, d time.Duration, msg tea.Msg) tea.Cmd {
	return func() tea.Msg {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			return msg
		}
	}
}

func (m *model) fetchState() tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		st, err := c.State(ctx)
		return stateMsg{st: st, err: err}
	})
}

func (m *model) fetchStats() tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		s, err := c.Stats(ctx)
		return statsMsg{s: s, err: err}
	})
}

// fetchLog backfills events newer than since (all recent events when 0)
// matching f. replace swaps the log instead of appending.
func (m *model) fetchLog(f client.Filter, since uint64, replace bool) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		ev, err := c.Log(ctx, client.LogQuery{Limit: logCapacity, Proxy: f.Proxy, Rule: f.Rule, Kind: f.Kind, SinceSeq: since})
		return logMsg{events: ev, err: err, replace: replace, filter: f}
	})
}

func (m *model) sendPatch(rule string, gen uint64, patch map[string]any) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		r, err := c.PatchRule(ctx, rule, patch)
		return patchMsg{rule: rule, gen: gen, r: r, err: err}
	})
}

func (m *model) sendToggle(rule string, on bool) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		var r *client.Rule
		var err error
		if on {
			r, err = c.EnableRule(ctx, rule)
		} else {
			r, err = c.DisableRule(ctx, rule)
		}
		return toggleMsg{rule: rule, want: on, r: r, err: err}
	})
}

func (m *model) sendPanic(on bool) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		st, err := c.SetPanic(ctx, on)
		return panicMsg{want: on, st: st, err: err}
	})
}

// sendPanicFor turns panic mode on until ttl has passed.
func (m *model) sendPanicFor(ttl time.Duration) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		st, err := c.SetPanicFor(ctx, ttl)
		return panicMsg{want: true, st: st, err: err}
	})
}

func (m *model) fetchPresets() tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		cat, err := c.Presets(ctx)
		return presetsMsg{cat: cat, err: err}
	})
}

func (m *model) sendAddRule(r client.Rule) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		out, err := c.AddRule(ctx, r)
		return addRuleMsg{r: out, err: err}
	})
}

func (m *model) sendDelete(rule string) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		return deleteMsg{rule: rule, err: c.DeleteRule(ctx, rule)}
	})
}

func (m *model) sendReset() tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		v, err := c.Reset(ctx)
		return resetMsg{version: v, err: err}
	})
}

func (m *model) sendExport(path string) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		doc, err := c.ConfigYAML(ctx)
		if err != nil {
			return exportMsg{path: path, err: err}
		}
		return exportMsg{path: path, err: writeExport(path, doc)}
	})
}

func (m *model) sendFilter(f client.Filter) tea.Cmd {
	p := m.pump
	parent := m.ctx
	return func() tea.Msg {
		if p == nil {
			return filterMsg{}
		}
		return filterMsg{err: p.setFilter(parent, f)}
	}
}

func (m *model) sendPutRule(name string, data []byte) tea.Cmd {
	c := m.c
	return m.call(func(ctx context.Context) tea.Msg {
		// The edited document is sent as written, so that an
		// "expires_at: null" the user typed reaches the server (a
		// decoded rule cannot tell it from a missing key, which keeps
		// the deadline).
		out, err := c.PutRuleYAML(ctx, name, data)
		return putRuleMsg{rule: name, data: data, r: out, err: err}
	})
}

// errText renders an error for the status line: API errors as status,
// message and field, validation failures as every field path with its
// problem. The text is untrusted and is cleaned when drawn.
func errText(err error) string {
	if err == nil {
		return ""
	}
	var ae *client.APIError
	if errors.As(err, &ae) {
		if len(ae.Errors) > 0 {
			parts := make([]string, 0, len(ae.Errors))
			for _, fe := range ae.Errors {
				parts = append(parts, fieldErr(fe.Field, fe.Message))
			}
			return "invalid: " + strings.Join(parts, "; ")
		}
		s := fmt.Sprintf("%d %s", ae.Status, ae.Message)
		if ae.Field != "" {
			s += " (" + ae.Field + ")"
		}
		return s
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	return err.Error()
}

// fieldErr formats one validation problem.
func fieldErr(field, msg string) string {
	if field == "" {
		return msg
	}
	return field + ": " + msg
}

// validationLines lists every problem of a validation error, one per
// line, or nil when err is not one.
func validationLines(err error) []string {
	var ae *client.APIError
	if !errors.As(err, &ae) || len(ae.Errors) == 0 {
		return nil
	}
	out := make([]string, 0, len(ae.Errors))
	for _, fe := range ae.Errors {
		out = append(out, fieldErr(fe.Field, fe.Message))
	}
	return out
}

// copyActions deep-copies actions through their JSON form, which is also
// exactly what a merge patch sends.
func copyActions(as []client.Action) ([]client.Action, error) {
	b, err := json.Marshal(as)
	if err != nil {
		return nil, err
	}
	var out []client.Action
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

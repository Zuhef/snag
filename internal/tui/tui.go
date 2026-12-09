// Package tui is snag's live terminal UI ("snag tui"), built on Bubble
// Tea. It talks to a running snag only through pkg/client: the REST API
// for state and changes, and the /v1/events WebSocket for live events,
// statistics and state-version notifications.
//
// Layout: a header (proxy count, seed, rule set version, event stream
// status, panic state), a PROXIES list, the RULES of the selected proxy
// (rules on "*" appear under every proxy) with an inline slider for the
// selected rule's adjustable values, a statistics bar (req/s, p50/p99
// estimated from the latency histogram over the last minute, injected
// share, errors, open connections and a 60 s req/s sparkline) and the
// live decision log.
//
// Everything that comes from the server or from proxied traffic is
// untrusted: it is stripped of escape sequences, control and format
// characters (including bidi overrides) and truncated to its cell width
// before it is drawn. Memory is bounded: the log keeps the newest
// logCapacity events and the statistics window is fixed.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/zuhef/snag/pkg/client"
)

// preflightTimeout bounds the initial reachability check.
const preflightTimeout = 10 * time.Second

// Run runs the terminal UI against the control API behind c until the
// user quits (nil), ctx is cancelled (ctx.Err()) or the terminal fails.
// It returns an error without touching the terminal when the API cannot
// be reached at start.
func Run(ctx context.Context, c *client.Client) error {
	return run(ctx, c, runOptions{})
}

// runOptions lets tests run the program headless.
type runOptions struct {
	input      io.Reader
	output     io.Writer
	env        []string
	width      int
	height     int
	noSignals  bool
	getenv     func(string) string
	backoffMin time.Duration
	backoffMax time.Duration
	// filter, when set, sees every message before the model (tests).
	filter func(tea.Model, tea.Msg) tea.Msg
}

func run(ctx context.Context, c *client.Client, o runOptions) error {
	if c == nil {
		return errors.New("snag tui: no API client")
	}
	if o.getenv == nil {
		o.getenv = os.Getenv
	}
	pctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	st, err := c.State(pctx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ae *client.APIError
		if errors.As(err, &ae) {
			return fmt.Errorf("snag tui: the control API at %s refused the request: %w", c.BaseURL(), err)
		}
		return fmt.Errorf("snag tui: cannot reach the control API at %s: %w", c.BaseURL(), err)
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()

	m := newModel(runCtx, c, modelOptions{color: o.getenv("NO_COLOR") == "", getenv: o.getenv})
	m.applyState(st)

	opts := []tea.ProgramOption{tea.WithContext(ctx)}
	if o.input != nil {
		opts = append(opts, tea.WithInput(o.input))
	}
	if o.output != nil {
		opts = append(opts, tea.WithOutput(o.output))
	}
	if o.env != nil {
		opts = append(opts, tea.WithEnvironment(o.env))
	}
	if o.width > 0 && o.height > 0 {
		opts = append(opts, tea.WithWindowSize(o.width, o.height))
	}
	if o.noSignals {
		opts = append(opts, tea.WithoutSignalHandler())
	}
	if o.filter != nil {
		opts = append(opts, tea.WithFilter(o.filter))
	}
	prog := tea.NewProgram(m, opts...)

	p := newPump(c, prog.Send)
	if o.backoffMin > 0 {
		p.backoffMin = o.backoffMin
	}
	if o.backoffMax > 0 {
		p.backoffMax = o.backoffMax
	}
	m.pump = p
	var wg sync.WaitGroup
	wg.Go(func() { p.run(runCtx) })

	final, err := prog.Run()
	stop()
	wg.Wait()
	if fm, ok := final.(*model); ok {
		// The editor never ran (the program ended first): drop its file.
		fm.editing.remove()
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, tea.ErrInterrupted) {
		// SIGINT delivered to the process (ctrl+c typed in the UI is a key
		// press and quits normally): report it like a cancelled context.
		return context.Canceled
	}
	if err != nil {
		return fmt.Errorf("snag tui: %w", err)
	}
	return nil
}

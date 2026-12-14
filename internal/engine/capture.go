package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// Captures returns the manager of the config's captures and of the run
// recorder. It stays readable after Close.
func (e *Engine) Captures() *har.Manager { return e.har }

// ErrCaptureNotFound is returned by ClearCapture for a name the config has
// no capture of.
var ErrCaptureNotFound = errors.New("engine: capture not found")

// ClearCapture removes the entries of the config's capture called name
// with seq <= through, or all of them when through is 0, and returns how
// many it removed. It changes no config, so the version stays; it
// publishes one config event. The run recorder is not a config capture.
func (e *Engine) ClearCapture(name string, through uint64) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, errors.New("engine: closed")
	}
	if !slices.ContainsFunc(e.cfg.Load().Captures, func(s rules.CaptureSpec) bool { return s.Name == name }) {
		return 0, ErrCaptureNotFound
	}
	n, _ := e.har.Clear(name, through) // reconciled with the config under e.mu
	detail := fmt.Sprintf("capture %s cleared (%d entries)", name, n)
	if through != 0 {
		detail = fmt.Sprintf("capture %s cleared through %d (%d entries)", name, through, n)
	}
	e.emitConfig(detail, nil)
	return n, nil
}

// reconcileCaptures applies c's captures to e.har and returns the names
// whose entries were cleared because their redaction was tightened.
func (e *Engine) reconcileCaptures(c *rules.Config) []string {
	caps := make([]har.CaptureConfig, len(c.Captures))
	for i, s := range c.Captures {
		caps[i] = har.CaptureConfig{
			Name: s.Name, Proxy: s.Proxy, Enabled: s.Enabled, MaxEntries: s.MaxEntries, MaxBytes: s.MaxBytes,
			Policy: har.NewPolicy(s.Bodies, s.MaxBodyBytes, s.Redact.Headers, s.Redact.Params),
		}
	}
	return e.har.Reconcile(caps, httpProxyNames(c))
}

// httpProxyNames returns the names of c's http proxies, the ones "*"
// captures.
func httpProxyNames(c *rules.Config) []string {
	var names []string
	for _, p := range c.Proxies {
		if p.Protocol == rules.ProtocolHTTP {
			names = append(names, p.Name)
		}
	}
	return names
}

// checkRunReserve refuses a validated c whose captures leave no room for
// the run recorder's max_bytes within rules.MaxCaptureBytesTotal.
func (e *Engine) checkRunReserve(c *rules.Config) error {
	total := e.runReserve
	for _, s := range c.Captures {
		total += s.MaxBytes // Validate bounded each one, so this cannot overflow
	}
	if total > rules.MaxCaptureBytesTotal {
		return rules.ValidationErrors{{Field: "captures", Message: fmt.Sprintf(
			"total max_bytes exceeds %d bytes (%d reserved by snag run --har)", rules.MaxCaptureBytesTotal, e.runReserve)}}
	}
	return nil
}

// withCleared appends the captures whose entries a commit cleared, count
// first: callers put it before longer lists, as the event bus cuts the
// detail at events.MaxDetailBytes.
func withCleared(detail string, cleared []string) string {
	if len(cleared) == 0 {
		return detail
	}
	return fmt.Sprintf("%s; redaction tightened, %d capture(s) cleared: %s", detail, len(cleared), strings.Join(cleared, ","))
}

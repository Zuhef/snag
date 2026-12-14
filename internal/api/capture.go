package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// ValidateKindCapture is the kind of one capture document for POST
// /v1/validate.
const ValidateKindCapture = "capture"

// CaptureView is a capture in API responses: its CaptureSpec plus its
// runtime status under "status". Sent back as a CaptureSpec, "status" is
// an unknown field.
type CaptureView struct {
	rules.CaptureSpec
	Status har.Status `json:"status"`
}

func errNoCapture() *apiError { return errStatus(http.StatusNotFound, "", "capture not found") }

// captureView returns the view of a capture. A capture removed since its
// config was read has a zero status.
func (s *Server) captureView(spec rules.CaptureSpec) CaptureView {
	st, _ := s.eng.Captures().Status(spec.Name)
	return CaptureView{CaptureSpec: spec, Status: st}
}

// captureViews returns the views of cfg's captures in config order.
func (s *Server) captureViews(cfg *rules.Config) []CaptureView {
	out := make([]CaptureView, 0, len(cfg.Captures))
	for _, c := range cfg.Captures {
		out = append(out, s.captureView(c))
	}
	return out
}

// captureAt returns the index of the capture called name in c, or a 404.
func captureAt(c *rules.Config, name string) (int, error) {
	i := slices.IndexFunc(c.Captures, func(x rules.CaptureSpec) bool { return x.Name == name })
	if i < 0 {
		return 0, errNoCapture()
	}
	return i, nil
}

// readCaptureBody reads a capture document into v. A document that is
// not an object (null included) is refused: decoded, it would be an
// empty capture.
func readCaptureBody(w http.ResponseWriter, r *http.Request, v *rules.CaptureSpec) error {
	data, isYAML, err := readSchemaBody(w, r, v)
	if err != nil {
		return err
	}
	if _, _, err := rules.TopLevelKey(data, isYAML, "name"); err != nil {
		return decodeError(err)
	}
	return nil
}

// writeCapture writes the view of the capture called name in cfg.
func (s *Server) writeCapture(w http.ResponseWriter, r *http.Request, status int, cfg *rules.Config, name string) {
	i, err := captureAt(cfg, name)
	if err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	writeJSON(w, status, s.captureView(cfg.Captures[i]))
}

func (s *Server) handleCaptures(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, s.captureViews(s.eng.Config()))
	case http.MethodPost:
		var c rules.CaptureSpec
		if err := readCaptureBody(w, r, &c); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		var prefix string
		res, ok := s.applyReport(w, r, &prefix, func(cfg *rules.Config) error {
			if _, err := captureAt(cfg, c.Name); err == nil {
				return errStatus(http.StatusConflict, "name", "capture already exists")
			}
			cfg.Captures = append(cfg.Captures, c.DeepCopy())
			prefix = fmt.Sprintf("captures[%d]", len(cfg.Captures)-1)
			return nil
		})
		if !ok {
			return
		}
		w.Header().Set("Location", "/v1/captures/"+c.Name)
		s.writeCapture(w, r, http.StatusCreated, res.Config, c.Name)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPost)
	}
}

// replaceCapture swaps the capture called name for the result of edit,
// which receives the current capture, inside one Apply, and writes the
// committed capture (200).
func (s *Server) replaceCapture(w http.ResponseWriter, r *http.Request, name string, edit func(cur rules.CaptureSpec) (rules.CaptureSpec, error)) {
	var prefix string
	res, ok := s.applyReport(w, r, &prefix, func(c *rules.Config) error {
		i, err := captureAt(c, name)
		if err != nil {
			return err
		}
		nc, err := edit(c.Captures[i].DeepCopy())
		if err != nil {
			return err
		}
		c.Captures[i] = nc
		prefix = fmt.Sprintf("captures[%d]", i)
		return nil
	})
	if ok {
		s.writeCapture(w, r, http.StatusOK, res.Config, name)
	}
}

func (s *Server) handleCapture(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete)
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoCapture(), "")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.writeCapture(w, r, http.StatusOK, s.eng.Config(), name)
	case http.MethodPut:
		var c rules.CaptureSpec
		if err := readCaptureBody(w, r, &c); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		if c.Name == "" {
			c.Name = name
		}
		if c.Name != name {
			writeValidation(w, []rules.FieldError{{Field: "name", Message: "must match the capture name in the URL"}})
			return
		}
		s.replaceCapture(w, r, name, func(rules.CaptureSpec) (rules.CaptureSpec, error) { return c.DeepCopy(), nil })
	case http.MethodPatch:
		data, err := readJSONBody(w, r)
		if err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		s.replaceCapture(w, r, name, func(cur rules.CaptureSpec) (rules.CaptureSpec, error) {
			return patchCapture(cur, data)
		})
	case http.MethodDelete:
		if _, ok := s.apply(w, r, nil, func(c *rules.Config) error {
			i, err := captureAt(c, name)
			if err == nil {
				c.Captures = slices.Delete(c.Captures, i, i+1)
			}
			return err
		}); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// patchCapture applies an RFC 7396 merge patch to the JSON form of cur
// and strictly decodes the result. The name cannot be changed.
func patchCapture(cur rules.CaptureSpec, patch []byte) (rules.CaptureSpec, error) {
	doc, err := json.Marshal(cur)
	if err != nil {
		return rules.CaptureSpec{}, err
	}
	merged, err := MergePatch(doc, patch)
	if err != nil {
		return rules.CaptureSpec{}, errStatus(http.StatusBadRequest, "", "invalid merge patch: %s", strings.TrimPrefix(err.Error(), "patch: "))
	}
	var nc rules.CaptureSpec
	if err := rules.DecodeJSON(merged, &nc); err != nil {
		return rules.CaptureSpec{}, decodeError(err)
	}
	if nc.Name != cur.Name {
		return rules.CaptureSpec{}, errStatus(http.StatusUnprocessableEntity, "name", "cannot be changed")
	}
	return nc, nil
}

func (s *Server) handleCaptureToggle(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowPost(w, r) {
			return
		}
		name, valid := pathName(r)
		if !valid {
			s.writeErr(w, r, errNoCapture(), "")
			return
		}
		if _, err := readBody(w, r); err != nil {
			s.writeErr(w, r, err, "")
			return
		}
		s.replaceCapture(w, r, name, func(cur rules.CaptureSpec) (rules.CaptureSpec, error) {
			cur.Enabled = on
			return cur, nil
		})
	}
}

// handleCaptureClear serves POST /v1/captures/{name}/clear[?through=SEQ]:
// the entries with seq <= SEQ, or all of them, are removed; the version
// does not change. The answer is the capture after the clear.
func (s *Server) handleCaptureClear(w http.ResponseWriter, r *http.Request) {
	if !allowPost(w, r) {
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoCapture(), "")
		return
	}
	// A clear without through removes everything, so a query that does
	// not parse, or names anything else, is refused rather than ignored.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || (len(q) == 1 && q["through"] == nil) {
		writeError(w, http.StatusBadRequest, "through", "the only query parameter is through=SEQ")
		return
	}
	var through uint64
	if v, ok := q["through"]; ok {
		// 0 would mean everything: say that by leaving through out.
		n, err := strconv.ParseUint(v[0], 10, 64)
		if len(v) != 1 || err != nil || n == 0 {
			writeError(w, http.StatusBadRequest, "through", "must be one positive integer")
			return
		}
		through = n
	}
	if _, err := readBody(w, r); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	if _, err := s.eng.ClearCapture(name, through); err != nil {
		if errors.Is(err, engine.ErrCaptureNotFound) {
			err = errNoCapture()
		}
		s.applyErr(w, r, nil, err)
		return
	}
	s.writeCapture(w, r, http.StatusOK, s.eng.Config(), name)
}

// setHARHeaders sets the headers of a HAR download of the capture called
// name, which is a valid name ([a-z0-9-]), so it needs no quoting.
func setHARHeaders(w http.ResponseWriter, name string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.har"`)
}

// handleCaptureHAR serves GET /v1/captures/{name}/har: the capture's
// entries as one HAR document, streamed. Only config captures can be
// downloaded, so the run recorder never is. One download at a time holds
// the snapshot slot; another waits up to harWait, then gets a 503. A
// download whose capture is removed or tightened, or whose request is
// canceled, is cut off mid-stream.
func (s *Server) handleCaptureHAR(w http.ResponseWriter, r *http.Request) {
	if !allowRead(w, r) {
		return
	}
	name, valid := pathName(r)
	if !valid {
		s.writeErr(w, r, errNoCapture(), "")
		return
	}
	if _, err := captureAt(s.eng.Config(), name); err != nil {
		s.writeErr(w, r, err, "")
		return
	}
	if r.Method == http.MethodHead {
		setHARHeaders(w, name)
		w.WriteHeader(http.StatusOK)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.harWait)
	release, err := s.eng.Captures().Acquire(ctx)
	cancel()
	if err != nil {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "", "another capture download is in progress; retry later")
		return
	}
	defer release()
	snap, ok := s.eng.Captures().Snapshot(name)
	if !ok {
		s.writeErr(w, r, errNoCapture(), "")
		return
	}
	setHARHeaders(w, name)
	w.Header().Set("X-Snag-Capture-Seq", strconv.FormatUint(snap.LastSeq, 10))
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(HARWriteTimeout))
	w.WriteHeader(http.StatusOK)
	// Sent now, so a stream broken later cannot pass for a connection
	// lost before the answer, which clients retry.
	_ = rc.Flush()
	stillValid := func() bool {
		if s.encodeHook != nil {
			s.encodeHook(r.Context())
		}
		return r.Context().Err() == nil && snap.Valid()
	}
	if err := har.Encode(w, s.opts.Version, snap, stillValid); err != nil {
		// Break the stream: a clean end would read as a whole document.
		panic(http.ErrAbortHandler)
	}
}

// captureStats returns the counters of the config's captures.
func (s *Server) captureStats() map[string]events.CaptureStats {
	list := s.eng.Captures().List()
	out := make(map[string]events.CaptureStats, len(list))
	for name, st := range list {
		out[name] = events.CaptureStats{Entries: st.Entries, Bytes: st.Bytes, Evicted: st.Evicted, Dropped: st.Dropped}
	}
	return out
}

// stats returns the bus statistics with the captures' counters and the
// trace exporter's status.
func (s *Server) stats() events.Snapshot {
	st := s.eng.Bus().Stats()
	st.Captures = s.captureStats()
	st.OTel = s.otelStats()
	return st
}

// writeCaptureMetrics appends the captures' series, the run recorder's
// included, so a removed capture's series are gone at the next scrape.
// Capture names are [a-z0-9-] or the run recorder's, so they need no
// escaping.
func writeCaptureMetrics(b *bytes.Buffer, m *har.Manager) {
	list := m.List()
	if st, ok := m.Status(har.RunRecorderName); ok {
		list[har.RunRecorderName] = st
	}
	if len(list) == 0 {
		return
	}
	names := slices.Sorted(maps.Keys(list))
	block := func(metric, typ, help string, samples func(name string, st har.Status)) {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", metric, help, metric, typ)
		for _, n := range names {
			samples(n, list[n])
		}
	}
	one := func(metric string, v func(har.Status) uint64) func(string, har.Status) {
		return func(n string, st har.Status) { fmt.Fprintf(b, "%s{capture=%q} %d\n", metric, n, v(st)) }
	}
	block("snag_capture_entries", "gauge", "Entries the capture holds.",
		one("snag_capture_entries", func(st har.Status) uint64 { return uint64(st.Entries) }))
	block("snag_capture_bytes", "gauge", "Estimated bytes the capture holds.",
		one("snag_capture_bytes", func(st har.Status) uint64 { return uint64(st.Bytes) }))
	block("snag_capture_evicted_total", "counter", "Entries the capture evicted to stay within its limits.",
		one("snag_capture_evicted_total", func(st har.Status) uint64 { return st.Evicted }))
	block("snag_capture_dropped_total", "counter", "Entries the capture lost, by reason (too_large, policy_changed).",
		func(n string, st har.Status) {
			fmt.Fprintf(b, "snag_capture_dropped_total{capture=%q,reason=\"too_large\"} %d\n", n, st.Dropped.TooLarge)
			fmt.Fprintf(b, "snag_capture_dropped_total{capture=%q,reason=\"policy_changed\"} %d\n", n, st.Dropped.PolicyChanged)
		})
	block("snag_capture_bodies_omitted_total", "counter", "Entries the capture kept without bodies because the in-flight body budget was full.",
		one("snag_capture_bodies_omitted_total", func(st har.Status) uint64 { return st.Dropped.BudgetBodies }))
}

// placeCapture replaces the capture with c's name in cfg, or appends c,
// and returns its field path prefix.
func placeCapture(cfg *rules.Config, c rules.CaptureSpec) string {
	if i, err := captureAt(cfg, c.Name); err == nil {
		cfg.Captures[i] = c
		return fmt.Sprintf("captures[%d]", i)
	}
	cfg.Captures = append(cfg.Captures, c)
	return fmt.Sprintf("captures[%d]", len(cfg.Captures)-1)
}

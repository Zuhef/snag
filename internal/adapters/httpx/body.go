package httpx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// modifyResponse is the ReverseProxy ModifyResponse hook. It returns an
// error only when the upstream body could not be read; that becomes a 502.
func (h *handler) modifyResponse(resp *http.Response) error {
	st := stateFrom(resp.Request.Context())
	if st == nil {
		return nil
	}
	if err := h.shapeResponse(st, resp); err != nil {
		return err
	}
	// Only now is this the response the client gets: the set_headers and
	// remove_headers ops are applied and no error turns it into a 502.
	if resp.StatusCode != http.StatusSwitchingProtocols {
		st.noteRetryAfter(resp.Header.Values("Retry-After"), resp.StatusCode, false, "")
	}
	return nil
}

// shapeResponse applies the response actions of st to resp.
func (h *handler) shapeResponse(st *reqState, resp *http.Response) error {
	st.status = resp.StatusCode
	if h.env.ClientTLS != nil && st.mockReply == nil {
		// Over snag's TLS these would pin browsers to HTTPS or to another
		// endpoint for the whole host, every port of it included.
		resp.Header.Del("Strict-Transport-Security")
		resp.Header.Del("Alt-Svc")
	}
	applyRespHeaderOps(st, resp.Header)
	if rep := st.mockReply; rep != nil && rep.Templated() {
		// Reflected values are escaped for the reply's own media type: no
		// rule may relabel it or let the client sniff another.
		ct := rep.Header.Get("Content-Type")
		if resp.Header.Get("Content-Type") != ct || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			if ct != "" {
				resp.Header.Set("Content-Type", ct)
			} else {
				resp.Header.Del("Content-Type")
			}
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			st.notes = append(st.notes, "mock: content-type kept on templated response")
		}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if hs := st.har; hs != nil {
			// What the client gets if the hijack works; else a 502 is recorded.
			hs.rawStatus, hs.rawHeader, hs.upgrade = resp.StatusCode, resp.Header, true
		}
		return nil
	}
	if !hasBody(resp) {
		resp.Body = &countingBody{ReadCloser: resp.Body, st: st}
		return nil
	}
	resp.Body = &upstreamBody{ReadCloser: resp.Body, h: h, st: st}
	var r io.Reader
	orig := resp.Body
	src := io.Reader(orig)
	if sr := h.startSSE(st, resp, src); sr != nil {
		src = sr
	}
	if len(st.bodyOps) > 0 {
		var err error
		if r, err = h.mutateBodyFrom(st, resp, src); err != nil {
			return err
		}
	} else {
		r = src
	}
	if st.sseEngaged() && st.after != nil {
		r = io.TeeReader(r, st.after)
	}
	for _, s := range st.delayBodyOps {
		r = &delayBodyReader{r: r, st: st, s: s, after: s.act.DelayBody.AfterBytes, d: time.Duration(s.act.DelayBody.MS) * time.Millisecond}
	}
	resp.Body = &countingBody{ReadCloser: readCloser{Reader: r, Closer: orig}, st: st}
	return nil
}

// hasBody reports whether a response carries a body that actions may
// touch.
func hasBody(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return false
	}
	switch {
	case resp.StatusCode < 200, resp.StatusCode == http.StatusNoContent, resp.StatusCode == http.StatusNotModified:
		return false
	}
	return resp.Body != nil && resp.Body != http.NoBody
}

// mutateBody is mutateBodyFrom on resp.Body.
func (h *handler) mutateBody(st *reqState, resp *http.Response) (io.Reader, error) {
	return h.mutateBodyFrom(st, resp, resp.Body)
}

// mutateBodyFrom sets up truncate, corrupt_body and json_mutate for resp,
// reading the body from src, and returns the reader of the body to send.
func (h *handler) mutateBodyFrom(st *reqState, resp *http.Response, src io.Reader) (io.Reader, error) {
	orig := src
	// json_mutate only applies to identity-encoded JSON.
	ops := make([]*step, 0, len(st.bodyOps))
	needBuffer := false
	length := resp.ContentLength
	for _, s := range st.bodyOps {
		switch s.kind {
		case rules.KindJSONMutate:
			if !isJSON(resp.Header.Get("Content-Type")) {
				continue
			}
			if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(strings.TrimSpace(ce), "identity") {
				h.emitError(st, "json_mutate: encoded body not mutated (Content-Encoding "+truncToken(ce)+")")
				continue
			}
			needBuffer = true
		case rules.KindTruncate:
			if t := s.act.Truncate; t.Bytes != nil {
				if length >= 0 {
					length = min(length, *t.Bytes)
				}
			} else if length < 0 {
				if st.sseEngaged() {
					// An event stream is never buffered.
					st.notes = append(st.notes, "truncate: fraction needs a known length on an event stream; not applied")
					continue
				}
				needBuffer = true
			}
		}
		ops = append(ops, s)
	}
	if len(ops) == 0 {
		return orig, nil
	}
	if st.capture > 0 && st.before == nil {
		st.before = &capture{max: st.capture}
		st.after = &capture{max: st.capture}
	}
	if needBuffer {
		return h.bufferedBody(st, resp, ops)
	}
	return h.streamedBody(st, resp, ops, src), nil
}

// bufferedBody reads the whole body (up to MaxMutateBytes) and applies
// ops in order.
func (h *handler) bufferedBody(st *reqState, resp *http.Response, ops []*step) (io.Reader, error) {
	orig := resp.Body
	if resp.ContentLength > MaxMutateBytes {
		h.emitError(st, "response body larger than "+strconv.Itoa(MaxMutateBytes)+" bytes; not mutated")
		st.before, st.after = nil, nil
		return orig, nil
	}
	body, err := readCapped(orig, resp.ContentLength, MaxMutateBytes+1)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxMutateBytes {
		h.emitError(st, "response body larger than "+strconv.Itoa(MaxMutateBytes)+" bytes; not mutated")
		st.before, st.after = nil, nil
		return io.MultiReader(bytes.NewReader(body), orig), nil
	}
	if st.before != nil {
		st.before.Write(body)
	}
	declared := int64(len(body))
	lengthKnown := resp.ContentLength >= 0
	cut := false
	for _, s := range ops {
		switch s.kind {
		case rules.KindJSONMutate:
			nb, changed, err := mutateJSON(st.ctx, body, s.act.JSONMutate)
			if err != nil {
				if cerr := st.ctx.Err(); cerr != nil && errors.Is(err, cerr) {
					return nil, err // the client went away while waiting
				}
				if errors.Is(err, errTooManyJSONValues) {
					h.emitError(st, "json_mutate: too many JSON values (over "+strconv.Itoa(maxJSONMutateValues)+"); not mutated")
				} else {
					h.emitError(st, "json_mutate: body is not valid JSON; not mutated")
				}
				continue
			}
			if changed {
				s.effective = true
				s.note = "json_mutate"
				body = nb
				declared = int64(len(body))
				lengthKnown = true
				cut = false
			}
		case rules.KindCorruptBody:
			if flips := corrupt(st, s.act.CorruptBody.PercentBytes, body); flips > 0 {
				s.effective = true
				s.note = "corrupt_body " + strconv.Itoa(flips) + " bytes"
			}
		case rules.KindTruncate:
			t := s.act.Truncate
			n := truncLen(t, int64(len(body)))
			if n >= int64(len(body)) {
				continue
			}
			s.effective = true
			s.note = "truncate " + strconv.FormatInt(n, 10) + "/" + strconv.Itoa(len(body)) + " bytes"
			body = body[:n]
			if t.FixLength {
				declared = n
				lengthKnown = true
				cut = false
			} else {
				cut = true
			}
		}
	}
	if st.after != nil {
		st.after.Write(body)
	}
	if !cut {
		declared = int64(len(body))
		lengthKnown = true
	}
	setLength(resp, declared, lengthKnown)
	if cut {
		st.abortAfter = true
	}
	return bytes.NewReader(body), nil
}

// readCapped reads r until io.EOF or until it has limit bytes, into a
// slice whose capacity never exceeds limit. hint is the expected length
// (the declared Content-Length), or negative when unknown. Unlike
// bytes.Buffer, which doubles its array when fewer than 512 bytes are
// free before each Read, the buffer of a body near limit (or over it)
// stays about limit bytes: the result is held until the client has read
// it, for as long as the client takes.
func readCapped(r io.Reader, hint int64, limit int) ([]byte, error) {
	size := 512
	if hint >= 0 {
		size = int(min(hint+1, int64(limit))) // +1: room to see io.EOF
	}
	buf := make([]byte, 0, min(size, limit))
	for len(buf) < limit {
		if len(buf) == cap(buf) {
			nb := make([]byte, len(buf), min(max(2*cap(buf), 512), limit))
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// streamedBody chains streaming readers for corrupt_body and truncate.
// Callers guarantee that every fraction truncate sees a known length.
func (h *handler) streamedBody(st *reqState, resp *http.Response, ops []*step, src io.Reader) io.Reader {
	r := src
	length := resp.ContentLength // -1 when unknown
	var onCut func()
	// On an event stream the Before capture sits under the event stage
	// and nothing is read ahead after a cut.
	if st.before != nil && !st.sseEngaged() {
		src := &beforeReader{r: r, c: st.before}
		r = src
		origLen := length
		onCut = func() { readAhead(st, src, origLen) }
	}
	declared := length
	for _, s := range ops {
		switch s.kind {
		case rules.KindCorruptBody:
			r = &corruptReader{r: r, st: st, s: s, pct: s.act.CorruptBody.PercentBytes}
		case rules.KindTruncate:
			t := s.act.Truncate
			n := truncLen(t, length)
			if length >= 0 && n >= length {
				continue // not effective
			}
			r = &truncReader{r: r, probe: probeSource(r), st: st, n: n, limit: n, cut: !t.FixLength, known: length >= 0, s: s, onCut: onCut}
			if t.FixLength {
				if length >= 0 {
					length = n
					declared = n
				} else {
					declared = -1
				}
			} else if length >= 0 {
				// Bytes past the cut never arrive: keep the original
				// framing; later truncates see the shorter body.
				length = n
			}
		}
	}
	setLength(resp, declared, declared >= 0)
	if st.after != nil && !st.sseEngaged() {
		r = io.TeeReader(r, st.after)
	}
	return r
}

// probeSource is the reader a truncate over r probes past its cut: r
// without the corrupt_body readers directly beneath it. The probed byte
// never reaches the client, so it must not be corrupted or counted as a
// flip; any other reader (an inner truncate) still applies.
func probeSource(r io.Reader) io.Reader {
	for {
		c, ok := r.(*corruptReader)
		if !ok {
			return r
		}
		r = c.r
	}
}

// captureReadAhead bounds how long the Before capture waits for upstream
// bytes past a truncate cut. The client already has the truncated bytes;
// only the end of the response (connection close or final chunk) waits.
const captureReadAhead = 250 * time.Millisecond

// beforeReader is the bottom of a streamed body chain when bodies are
// captured: it records the original upstream bytes in c and counts them.
type beforeReader struct {
	r      io.Reader
	c      *capture
	n      int64
	filled bool // readAhead ran
}

func (b *beforeReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		b.c.Write(p[:n])
		b.n += int64(n)
	}
	return n, err
}

// readAhead fills the Before capture after a truncate cut, so that Before
// shows the original body rather than stopping at the cut. It reads the
// raw upstream body (below corruption and the After capture, so neither
// the client nor the event's byte count sees these bytes), at most until
// the capture is full (one byte more when the length is unknown, to learn
// whether the capture is complete) and at most captureReadAhead long:
// then the upstream request is canceled. A capture that ends early, by
// timeout or upstream failure, is flagged truncated. Failures here are
// not reported as upstream errors: the client never asked for these
// bytes.
func readAhead(st *reqState, src *beforeReader, length int64) {
	if src.filled {
		return
	}
	src.filled = true
	c := src.c
	room := int64(max(c.max-len(c.buf), 0))
	want := room + 1
	if length >= 0 {
		rem := length - src.n
		if rem <= 0 {
			return
		}
		if rem > room {
			c.truncated = true
		}
		want = min(room, rem)
	}
	if want <= 0 || st.ctx.Err() != nil {
		return
	}
	st.readingAhead = true
	defer func() { st.readingAhead = false }()
	if st.upCancel != nil {
		t := time.AfterFunc(captureReadAhead, st.upCancel)
		defer t.Stop()
	}
	if _, err := io.CopyN(io.Discard, src, want); err != nil && !errors.Is(err, io.EOF) {
		c.truncated = true
	} else if err != nil && length >= 0 {
		// EOF before the declared length.
		c.truncated = true
	}
}

// truncLen is the length a truncate action cuts a body of length l to.
// l < 0 (unknown) is only valid with the bytes form.
func truncLen(t *rules.TruncateAction, l int64) int64 {
	if t.Bytes != nil {
		n := max(*t.Bytes, 0)
		if l >= 0 {
			n = min(n, l)
		}
		return n
	}
	f := 0.0
	if t.Fraction != nil {
		f = *t.Fraction
	}
	if math.IsNaN(f) || f < 0 {
		f = 0
	}
	if f > 1 {
		f = 1
	}
	return int64(math.Floor(float64(max(l, 0)) * f))
}

// setLength sets the declared Content-Length, or removes it (chunked).
func setLength(resp *http.Response, n int64, known bool) {
	if known && n >= 0 {
		resp.ContentLength = n
		resp.Header.Set("Content-Length", strconv.FormatInt(n, 10))
		return
	}
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
}

// isJSON reports whether ct is application/json or a +json type.
func isJSON(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// truncToken bounds a header token for an event detail.
func truncToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

// corrupt flips each byte of b with probability pct/100 and returns the
// number of bytes flipped.
func corrupt(st *reqState, pct float64, b []byte) int {
	if pct <= 0 || len(b) == 0 {
		return 0
	}
	rng := st.random()
	flips := 0
	for i := range b {
		if pct >= 100 || rng.Float64()*100 < pct {
			b[i] ^= byte(rng.IntN(255) + 1)
			flips++
		}
	}
	return flips
}

// readCloser pairs a reader with the closer of the original body.
type readCloser struct {
	io.Reader
	io.Closer
}

// upstreamBody is the upstream response body as read by the proxy. A read
// error while the request is still live is an upstream failure (for
// example the upstream closed before the declared length): it gets an
// error event, whichever reader above it sees the error.
type upstreamBody struct {
	io.ReadCloser
	h  *handler
	st *reqState
}

func (u *upstreamBody) Read(p []byte) (int, error) {
	n, err := u.ReadCloser.Read(p)
	if err != nil && err != io.EOF && u.st.ctx.Err() == nil && !u.st.readingAhead && !u.st.sseCut.Load() {
		u.h.upstreamFailed(u.st, err)
	}
	return n, err
}

// countingBody counts the response body bytes handed to the client.
type countingBody struct {
	io.ReadCloser
	st *reqState
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.st.bytes += int64(n)
	return n, err
}

// truncReader passes the first n bytes of r and then ends with io.EOF.
// Without fix_length (cut), when r had more bytes it also marks the
// request so that ServeHTTP aborts the connection after the response.
// When the body length is known (and longer than n, as streamedBody
// guarantees) the cut takes effect at n bytes without waiting for the
// upstream to send more; otherwise one more byte is read to learn whether
// the body continues.
type truncReader struct {
	r io.Reader
	// probe is r without the corrupt_body readers beneath it, read for
	// the one-byte probe past the cut (see probeSource).
	probe io.Reader
	st    *reqState
	n     int64 // bytes still to pass
	limit int64
	cut   bool
	known bool
	s     *step
	done  bool
	// onCut, when set, runs once when the cut takes effect, before the
	// reader ends (it fills the Before capture).
	onCut func()
}

func (t *truncReader) Read(p []byte) (int, error) {
	if t.done {
		return 0, io.EOF
	}
	if t.n <= 0 {
		if !t.known {
			// Probe whether the body continues past the cut.
			src := t.probe
			if src == nil {
				src = t.r
			}
			k, err := probeMore(src)
			if k == 0 {
				if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
					err = io.EOF
				}
				return 0, err
			}
		}
		t.done = true
		if t.cut {
			t.st.abortAfter = true
		}
		t.s.effective = true
		t.s.note = "truncate at " + strconv.FormatInt(t.limit, 10) + " bytes"
		if t.onCut != nil {
			t.onCut()
		}
		return 0, io.EOF
	}
	if int64(len(p)) > t.n {
		p = p[:t.n]
	}
	k, err := t.r.Read(p)
	t.n -= int64(k)
	return k, err
}

// moreReader is a body reader that can tell whether bytes follow without
// handing out a byte: the event-stream stage, which would otherwise
// decide (and delay, count or inject) the next event for a probe whose
// byte never reaches the client, and a truncate over it.
type moreReader interface {
	more() (bool, error)
}

// probeMore learns whether src has a byte left: it returns 1 when it has.
// A moreReader is asked; any other reader gives up one byte.
func probeMore(src io.Reader) (int, error) {
	if m, ok := src.(moreReader); ok {
		more, err := m.more()
		if more {
			return 1, nil
		}
		return 0, err
	}
	var one [1]byte
	return io.ReadAtLeast(src, one[:], 1)
}

// more lets an outer truncate probe through t: at its own cut t ends the
// way a read would; before it, on an event stream, the reader beneath is
// probed. On any other body one byte is read through t, corrupt_body
// readers beneath included, as a probe always did there.
func (t *truncReader) more() (bool, error) {
	if t.done {
		return false, io.EOF
	}
	if t.n <= 0 {
		_, err := t.Read(nil)
		return false, err
	}
	if m, ok := probeSource(t.r).(moreReader); ok && t.st.sseEngaged() {
		return m.more()
	}
	var one [1]byte
	k, err := io.ReadAtLeast(t, one[:], 1)
	return k > 0, err
}

// corruptReader flips bytes as they stream by.
type corruptReader struct {
	r     io.Reader
	st    *reqState
	s     *step
	pct   float64
	flips int
}

func (c *corruptReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if f := corrupt(c.st, c.pct, p[:n]); f > 0 {
		c.flips += f
		c.s.effective = true
		c.s.note = "corrupt_body " + strconv.Itoa(c.flips) + " bytes"
	}
	return n, err
}

// delayBodyReader pauses once, after `after` bytes were delivered and
// before the next byte.
type delayBodyReader struct {
	r     io.Reader
	st    *reqState
	s     *step
	after int64
	d     time.Duration
	n     int64
	done  bool
}

func (b *delayBodyReader) Read(p []byte) (int, error) {
	if b.done || len(p) == 0 {
		return b.r.Read(p)
	}
	if b.n < b.after {
		if rem := b.after - b.n; int64(len(p)) > rem {
			p = p[:rem]
		}
		k, err := b.r.Read(p)
		b.n += int64(k)
		return k, err
	}
	k, err := b.r.Read(p)
	if k == 0 {
		return k, err
	}
	b.done = true
	b.s.effective = true
	b.s.note = "delay_body " + fmtMS(b.d) + " after " + strconv.FormatInt(b.after, 10) + " bytes"
	// No flush here: ReverseProxy (FlushInterval -1) already flushed the
	// headers and every earlier write, under its own lock.
	if !sleepCtx(b.st.ctx, b.d) {
		b.st.clientGone = true
		return 0, b.st.ctx.Err()
	}
	return k, err
}

// capture keeps the first max bytes written to it.
type capture struct {
	max       int
	buf       []byte
	truncated bool
}

// Write implements io.Writer; it never fails.
func (c *capture) Write(p []byte) (int, error) {
	if room := c.max - len(c.buf); room > 0 {
		take := min(room, len(p))
		c.buf = append(c.buf, p[:take]...)
		if take < len(p) {
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// makeBodyDiff renders captures as a BodyDiff: UTF-8 text when both sides
// are valid UTF-8, base64 otherwise.
func makeBodyDiff(before, after *capture) *events.BodyDiff {
	d := &events.BodyDiff{Truncated: before.truncated || after.truncated}
	if utf8.Valid(before.buf) && utf8.Valid(after.buf) {
		d.Before, d.After = string(before.buf), string(after.buf)
		return d
	}
	d.Encoding = "base64"
	d.Before = base64.StdEncoding.EncodeToString(before.buf)
	d.After = base64.StdEncoding.EncodeToString(after.buf)
	return d
}

// Memory limits of json_mutate. Decoding into a generic tree costs far
// more heap than the body's bytes: measured on go1.27, up to about 170
// bytes per value at peak (arrays of one-key objects), so an 8 MiB body
// of small values could cost 500 MiB. The value budget bounds one
// document to about 55 MiB of heap on top of its buffered body (measured
// worst case: 87,000 one-key objects plus one string filling the rest of
// 8 MiB), and the gate bounds how many large documents are decoded at
// once.
const (
	// maxJSONMutateValues caps the values of a document json_mutate
	// decodes, as counted by countJSONValues.
	maxJSONMutateValues = 1 << 18
	// jsonGateValues and jsonGateBytes are the count and size from which
	// a document is decoded under jsonGate. Smaller documents cost at
	// most about 8 MiB and never wait.
	jsonGateValues = 1 << 14
	jsonGateBytes  = 1 << 20
	// jsonGateSlots is how many large documents the whole process
	// decodes at once.
	jsonGateSlots = 4
)

// errTooManyJSONValues is returned by mutateJSON for a document over
// maxJSONMutateValues.
var errTooManyJSONValues = errors.New("too many JSON values")

// jsonGate is shared by every HTTP proxy of the process. A slot is held
// only while a buffered document is decoded, mutated and re-encoded, never
// while reading from the upstream or writing to the client.
var jsonGate = make(chan struct{}, jsonGateSlots)

// countJSONValues returns an upper bound of the values and object keys in
// the JSON text b: one plus the opening brackets, commas and colons outside
// strings. It stops and reports false as soon as the count exceeds limit.
// It allocates nothing.
func countJSONValues(b []byte, limit int) (int, bool) {
	n := 1
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[', '{', ',', ':':
			n++
			if n > limit {
				return n, false
			}
		}
	}
	return n, true
}

// mutateJSON applies a json_mutate action to a JSON document. It returns
// the re-encoded document and whether anything changed. The error is
// errTooManyJSONValues for a document over maxJSONMutateValues, ctx's error
// when ctx ends while waiting for jsonGate or while applying a long list of
// paths, and otherwise means body is not a single valid JSON value.
//
// The cost is linear in the document and the paths: array elements are
// deleted by jsonDeleter, not by copying the array for each delete, as a
// config may list hundreds of thousands of deletes.
func mutateJSON(ctx context.Context, body []byte, a *rules.JSONMutateAction) ([]byte, bool, error) {
	n, ok := countJSONValues(body, maxJSONMutateValues)
	if !ok {
		return nil, false, errTooManyJSONValues
	}
	if n >= jsonGateValues || len(body) >= jsonGateBytes {
		select {
		case jsonGate <- struct{}{}:
			defer func() { <-jsonGate }()
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, false, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("trailing data after JSON value")
	}
	changed := false
	keys := make([]string, 0, len(a.Set))
	for k := range a.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if err := checkCtxEvery(ctx, i); err != nil {
			return nil, false, err
		}
		path, err := rules.ParseJSONPath(k)
		if err != nil {
			continue
		}
		val, err := cloneJSON(a.Set[k])
		if err != nil {
			continue
		}
		if nd, ok := setPath(doc, path, val); ok {
			doc = nd
			changed = true
		}
	}
	var del jsonDeleter
	for i, k := range a.Delete {
		if err := checkCtxEvery(ctx, i); err != nil {
			return nil, false, err
		}
		path, err := rules.ParseJSONPath(k)
		if err != nil {
			continue
		}
		if nd, ok := del.deletePath(doc, path); ok {
			doc = nd
			changed = true
		}
	}
	doc = del.compact(doc)
	if !changed {
		return body, false, nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, false, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true, nil
}

// cloneJSON returns a private copy of a configured value in the decoded
// JSON representation, so that later paths cannot modify the rule's data.
func cloneJSON(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	err = dec.Decode(&out)
	return out, err
}

// setPath sets path in cur to val, creating missing object keys. Array
// indexes must exist. It returns the new value of cur.
func setPath(cur any, path []rules.PathElem, val any) (any, bool) {
	if len(path) == 0 {
		return val, true
	}
	e := path[0]
	if e.IsIndex {
		arr, ok := cur.([]any)
		if !ok || e.Index >= len(arr) {
			return cur, false
		}
		nv, ok := setPath(arr[e.Index], path[1:], val)
		if !ok {
			return cur, false
		}
		arr[e.Index] = nv
		return arr, true
	}
	m, ok := cur.(map[string]any)
	if !ok {
		if cur != nil {
			return cur, false
		}
		m = map[string]any{}
	}
	child, exists := m[e.Key]
	if !exists && len(path) > 1 && path[1].IsIndex {
		return cur, false
	}
	nv, ok := setPath(child, path[1:], val)
	if !ok {
		return cur, false
	}
	m[e.Key] = nv
	return m, true
}

// checkCtxEvery returns ctx's error on every 1024th step i of a loop.
func checkCtxEvery(ctx context.Context, i int) error {
	if i&1023 == 1023 {
		return ctx.Err()
	}
	return nil
}

// jsonDeleter deletes paths from a decoded document, one after the other,
// each seeing the array indexes left by the previous ones. Deleting an
// array element only marks it with a tombstone and updates a Fenwick tree
// of the array's remaining elements, so a delete costs O(log n) rather
// than a copy of the array. compact removes the tombstones once all paths
// are deleted. The document must not share arrays between its values,
// which holds for a decoded document and cloneJSON's values.
type jsonDeleter struct {
	// live indexes the arrays that have tombstones by their first
	// element, which never moves until compact.
	live map[*any]*liveIndex
}

// jsonTombstone marks a deleted array element until compact.
type jsonTombstone struct{}

// liveIndex is a Fenwick tree over an array's elements, counting 1 for
// each element not deleted.
type liveIndex struct {
	tree []int32 // 1-based
	n    int     // elements not deleted
	top  int     // highest power of two <= len(tree)-1
}

func newLiveIndex(n int) *liveIndex {
	l := &liveIndex{tree: make([]int32, n+1), n: n, top: 1}
	for i := 1; i <= n; i++ {
		l.tree[i] = int32(i & -i)
	}
	for l.top*2 <= n {
		l.top *= 2
	}
	return l
}

// find returns the position in the array of the element at index i among
// those not deleted. i must be less than l.n.
func (l *liveIndex) find(i int) int {
	pos, rem := 0, int32(i+1)
	for step := l.top; step > 0; step >>= 1 {
		if next := pos + step; next < len(l.tree) && l.tree[next] < rem {
			pos = next
			rem -= l.tree[next]
		}
	}
	return pos
}

// remove records that the element at position p is deleted.
func (l *liveIndex) remove(p int) {
	for j := p + 1; j < len(l.tree); j += j & -j {
		l.tree[j]--
	}
	l.n--
}

// at returns the position in arr of the element at index i, skipping
// deleted elements, whether there is one, and arr's liveIndex if it has
// deleted elements.
func (d *jsonDeleter) at(arr []any, i int) (int, *liveIndex, bool) {
	var l *liveIndex
	if len(arr) > 0 {
		l = d.live[&arr[0]]
	}
	if l == nil {
		return i, nil, i < len(arr)
	}
	if i >= l.n {
		return 0, l, false
	}
	return l.find(i), l, true
}

// deletePath removes the value at path from cur. It returns the new value
// of cur and whether something was removed.
func (d *jsonDeleter) deletePath(cur any, path []rules.PathElem) (any, bool) {
	if len(path) == 0 {
		return cur, false
	}
	e := path[0]
	last := len(path) == 1
	if e.IsIndex {
		arr, ok := cur.([]any)
		if !ok {
			return cur, false
		}
		p, l, ok := d.at(arr, e.Index)
		if !ok {
			return cur, false
		}
		if last {
			if l == nil {
				l = newLiveIndex(len(arr))
				if d.live == nil {
					d.live = map[*any]*liveIndex{}
				}
				d.live[&arr[0]] = l
			}
			l.remove(p)
			arr[p] = jsonTombstone{}
			return arr, true
		}
		nv, ok := d.deletePath(arr[p], path[1:])
		if !ok {
			return cur, false
		}
		arr[p] = nv
		return arr, true
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return cur, false
	}
	child, exists := m[e.Key]
	if !exists {
		return cur, false
	}
	if last {
		delete(m, e.Key)
		return m, true
	}
	nv, ok := d.deletePath(child, path[1:])
	if !ok {
		return cur, false
	}
	m[e.Key] = nv
	return m, true
}

// compact removes the tombstones from the arrays of v and returns the new
// value of v. It walks v only if an array element was deleted.
func (d *jsonDeleter) compact(v any) any {
	if len(d.live) == 0 {
		return v
	}
	switch x := v.(type) {
	case []any:
		if len(x) > 0 && d.live[&x[0]] != nil {
			w := 0
			for _, e := range x {
				if _, dead := e.(jsonTombstone); !dead {
					x[w] = e
					w++
				}
			}
			clear(x[w:])
			x = x[:w]
		}
		for i, e := range x {
			x[i] = d.compact(e)
		}
		return x
	case map[string]any:
		for k, e := range x {
			x[k] = d.compact(e)
		}
		return x
	}
	return v
}

// sortedKeys returns the keys of m in sorted order.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

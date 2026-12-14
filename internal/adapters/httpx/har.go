package httpx

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// harState is what a request records into its captures; it is nil when
// the proxy has none. Only the atomics and reqTee are used off the
// handler goroutine (by the transport, reading the request body).
type harState struct {
	groups [][]*har.Recorder // the request's recorders, by policy
	w      *harWriter
	req    har.Request // as received; body fields are set when recording

	// The request body: whether there is one, its declared length (-1
	// unknown), the bytes the transport read and whether it read to EOF.
	reqHasBody bool
	reqLen     int64
	reqRead    atomic.Int64
	reqEOF     atomic.Bool
	reqTee     *har.Tee // nil when no policy records bodies

	// The response written on a hijacked connection: a raw informational
	// abort, or an upgrade (the 101 and its headers as shapeResponse left
	// them).
	rawStatus int
	rawHeader http.Header
	upgrade   bool

	returned bool // the handler returned, so net/http sends what was written
}

// newHARState starts recording r into recs, which must not be empty.
func newHARState(w http.ResponseWriter, r *http.Request, recs []*har.Recorder) *harState {
	hs := &harState{
		groups:     har.GroupByPolicy(recs),
		w:          &harWriter{ResponseWriter: w, head: r.Method == http.MethodHead},
		req:        har.Request{Method: r.Method, URL: requestURL(r), Proto: r.Proto, Header: r.Header},
		reqHasBody: r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0,
		reqLen:     r.ContentLength,
	}
	teeMax := -1
	for _, g := range hs.groups {
		if p := g[0].Policy(); p.Bodies() {
			teeMax = max(teeMax, p.MaxBodyBytes())
		}
	}
	if teeMax >= 0 {
		// Build cuts each group's bodies to its own cap.
		b := recs[0].Budget()
		hs.reqTee, hs.w.tee = har.NewTee(teeMax, b), har.NewTee(teeMax, b)
	}
	return hs
}

// requestURL is r's absolute URL, before redaction.
func requestURL(r *http.Request) string {
	if r.URL.IsAbs() {
		return r.URL.String()
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	uri := r.URL.RequestURI()
	if uri == "*" {
		uri = "/*" // OPTIONS *: an authority followed by "*" is no URL
	}
	return scheme + "://" + r.Host + uri
}

// readBody accounts for one read of the request body.
func (hs *harState) readBody(p []byte, err error) {
	hs.reqRead.Add(int64(len(p)))
	if hs.reqTee != nil {
		hs.reqTee.Write(p)
	}
	if err == io.EOF {
		hs.reqEOF.Store(true)
	}
}

// harWriter records the response the client is sent. Its fields but
// flushed belong to the handler goroutine: a 1xx WriteHeader (the
// transport's readLoop) and Flush (a flush timer) never touch them.
type harWriter struct {
	http.ResponseWriter
	head     bool // net/http sends no body byte for a HEAD request
	status   int  // the first final status written, 0 for none
	header   http.Header
	headerAt time.Time
	bytes    int64 // body bytes the client was sent
	tee      *har.Tee
	// flushed is set by any goroutine whose flush succeeded: an aborted
	// handler's response reaches the client only as far as it was flushed.
	flushed    atomic.Bool
	clientGone bool // a body write failed
	hijacked   bool
}

func (w *harWriter) WriteHeader(code int) {
	// After a hijack the client keeps what was written on the connection:
	// a later status, such as the error handler's 502, never reaches it.
	if code >= http.StatusOK && w.status == 0 && !w.hijacked {
		// A copy: ReverseProxy adds announced trailers to the same map.
		w.status, w.header, w.headerAt = code, sentHeader(code, w.Header()), time.Now()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *harWriter) Write(p []byte) (int, error) {
	if w.status == 0 && !w.hijacked {
		w.status, w.header, w.headerAt = http.StatusOK, sentHeader(http.StatusOK, w.Header()), time.Now()
	}
	n, err := w.ResponseWriter.Write(p)
	if !w.head {
		w.bytes += int64(n)
		if w.tee != nil {
			w.tee.Write(p[:n])
		}
	}
	// These errors are the writer refusing the bytes, not the client gone.
	if err != nil && !errors.Is(err, http.ErrBodyNotAllowed) && !errors.Is(err, http.ErrContentLength) && !errors.Is(err, http.ErrHijacked) {
		w.clientGone = true
	}
	return n, err
}

func (w *harWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil {
		w.flushed.Store(true)
	}
	return err
}

func (w *harWriter) Flush() { _ = w.FlushError() }

func (w *harWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *harWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	w.hijacked = w.hijacked || err == nil
	return c, brw, err
}

// sentHeader is a copy of h as net/http sends it with a final status
// code: without Transfer-Encoding (net/http frames the body itself), the
// Content-Length it refuses or a status without a body rules out, and a
// 304's Content-Type.
func sentHeader(code int, h http.Header) http.Header {
	h = h.Clone()
	te := h.Get("Transfer-Encoding")
	h.Del("Transfer-Encoding")
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err != nil || n < 0 || (te != "" && te != "identity") {
			h.Del("Content-Length")
		}
	}
	if code == http.StatusNoContent || code == http.StatusNotModified {
		h.Del("Content-Length")
	}
	if code == http.StatusNotModified {
		h.Del("Content-Type")
	}
	return h
}

// finish freezes t and returns its bytes, whether its cap cut them and
// whether the budget had no room; a nil t has none.
func finish(t *har.Tee) ([]byte, bool, bool) {
	if t == nil {
		return nil, false, false
	}
	b, cut, omitted, _ := t.Finish()
	return b, cut, omitted
}

// recordHAR records the finished request, whose terminal event is ev, as
// one entry per policy group into every recorder of the group.
func (h *handler) recordHAR(st *reqState, ev *events.Event) {
	hs, w := st.har, st.har.w
	defer func() {
		if hs.reqTee != nil { // both tees or neither
			hs.reqTee.Release()
			w.tee.Release()
		}
	}()
	// A recording fault must not fail the request; the tees are released.
	defer func() { _ = recover() }()
	end := time.Now()

	req, reqTrunc := hs.req, false
	switch {
	case !hs.reqHasBody:
	case hs.reqEOF.Load():
		req.BodySize = hs.reqRead.Load()
	default: // unread to the end: answered early, mocked or failed
		req.BodySize, reqTrunc = hs.reqLen, true
	}
	resp := har.Response{Status: w.status, Proto: hs.req.Proto, Header: w.header, BodySize: w.bytes}
	// An aborted handler's response that was never flushed never left
	// net/http's buffer: the client got no response at all.
	lost := !hs.returned && !w.flushed.Load()
	if lost {
		resp.Status, resp.Header, resp.BodySize = 0, nil, 0
	}
	meta := har.Meta{
		Proxy: h.env.Spec.Name, ConnID: st.connID, ReqID: st.reqID, Start: st.start,
		Applied: ev.Applied, Mock: ev.Mock, MockMiss: ev.MockMiss, Notes: ev.Detail,
		RetryAfter: ev.RetryAfter, SSE: ev.SSE, UpstreamError: ev.UpstreamError,
		TraceID: ev.TraceID, SpanID: ev.SpanID,
		// A client gone mid-response ends the copy through a canceled
		// upstream read and an abort, not a failed write.
		ClientGone: st.clientGone || w.clientGone || (!hs.returned && st.ctx.Err() != nil),
		Dropped:    slices.ContainsFunc(st.steps, func(s *step) bool { return s.effective && s.kind == rules.KindDrop }),
		Wait:       end.Sub(st.start), // no response headers: all of it
	}
	switch {
	case resp.Status != 0:
		meta.Wait, meta.Receive = w.headerAt.Sub(st.start), end.Sub(w.headerAt)
	case w.hijacked && hs.rawHeader != nil:
		// Written by snag or the upstream as HTTP/1.1, whatever the request's version.
		resp.Status, resp.Header, resp.Proto, meta.Upgraded = hs.rawStatus, hs.rawHeader, "HTTP/1.1", hs.upgrade
	}
	reqBody, reqCut, reqOmitted := finish(hs.reqTee)
	respBody, respCut, respOmitted := finish(w.tee)
	if lost {
		respBody, respCut = nil, false
	}
	for _, g := range hs.groups {
		p, q, s, m := g[0].Policy(), req, resp, meta
		if p.Bodies() {
			q.Body, q.BodyTruncated = reqBody, reqTrunc || reqCut
			s.Body, s.BodyTruncated = respBody, respCut
			if reqOmitted || respOmitted {
				m.BodyOmitted = "budget"
			}
		}
		e := har.Build(p, q, s, m)
		for _, r := range g {
			r.Record(e)
		}
	}
}

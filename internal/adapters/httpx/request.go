package httpx

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// step is one fired action and whether it took effect.
type step struct {
	rule      string
	kind      rules.ActionKind
	act       rules.Action
	effective bool
	note      string // short, redaction-safe description for Detail
}

// reqState is the per-request state shared by ServeHTTP, the
// ReverseProxy hooks and the body readers. All of them run on the
// request's handler goroutine, so it needs no locking (harState says
// which of its fields the transport uses).
type reqState struct {
	ctx    context.Context
	rs     *rules.RuleSet
	reqID  uint64
	connID uint64
	method string
	path   string
	start  time.Time

	rng *rand.Rand

	// span is the request's span (zero without an otel block); spanIn is
	// what the client's traceparent held.
	span   otel.Decision
	spanIn otel.Result

	steps []*step
	// Indexes into steps, in order, by where they act.
	reqHeaderOps  []*step
	respHeaderOps []*step
	bodyOps       []*step // truncate, corrupt_body, json_mutate
	delayBodyOps  []*step

	status      int
	bytes       int64
	clientGone  bool
	upstreamErr bool
	// clientBodyErr: reading the client's request body failed (a
	// malformed or short body). The transport reads the body on its own
	// goroutine, hence the atomic.
	clientBodyErr atomic.Bool
	// errReported: the upstream failure already has its error event.
	errReported bool
	// abortAfter: a truncate without fix_length cut the body, so the
	// connection must be closed after the truncated bytes instead of
	// finishing the response.
	abortAfter bool

	capture int // max body capture bytes, 0 = off
	before  *capture
	after   *capture
	// upCancel cancels the upstream request. Only the Before capture's
	// read-ahead past a truncate cut uses it, to bound how long it waits
	// for the upstream.
	upCancel context.CancelFunc
	// readingAhead: the upstream body is being read past a truncate cut
	// for the Before capture only; failures there are not upstream errors
	// the client saw.
	readingAhead bool

	// Retry-After checker state; ra is nil when the proxy is not covered.
	ra    *rules.RetryTracker
	raKey uint64
	// raInfo is the terminal event's retry_after field (nil: none).
	raInfo *events.RetryAfterInfo
	// raArmedMS is the wait the response sent to the client armed, in
	// milliseconds (0: it armed nothing).
	raArmedMS int64
	// raNote is a Detail note about the response's Retry-After.
	raNote string
	// refaulting: the request is answered by a refault, which never arms.
	refaulting bool
	// abortRule is the rule whose abort or rate_limit answers the request.
	abortRule string

	// sse is the event-stream stage's state (nil: no sse_* action fired).
	sse *sseState
	// sseCut: snag ended the event stream (or its disconnect timer did),
	// so a failed upstream read is not an upstream failure. It is the one
	// field the disconnect timer writes from another goroutine.
	sseCut atomic.Bool
	// notes are Detail notes about steps that did not take effect.
	notes []string

	// The mock stage (mock.go): req is the client's request and host its
	// Facts host; mockReply answered the request (nil: not mocked) from
	// route mockRoute, or as Unmatched when mockMiss is set.
	req       *http.Request
	host      string
	mockReply *rules.MockReply
	mockRoute string
	mockMiss  bool

	// har records the request into its captures (nil: none).
	har *harState

	// conn is the client connection (nil only outside a server).
	conn *trackedConn
}

type stateKey struct{}

func stateFrom(ctx context.Context) *reqState {
	st, _ := ctx.Value(stateKey{}).(*reqState)
	return st
}

// random returns the request's deterministic generator, creating it on
// first use from fnv64a(bigEndian(seed) || bigEndian(reqID)).
func (st *reqState) random() *rand.Rand {
	if st.rng == nil {
		f := fnv.New64a()
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], st.rs.Seed())
		binary.BigEndian.PutUint64(b[8:], st.reqID)
		f.Write(b[:])
		s := f.Sum64()
		st.rng = rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))
	}
	return st.rng
}

// ServeHTTP implements http.Handler: it evaluates the request-phase rules,
// applies pre-forward actions and forwards the request.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tc, _ := r.Context().Value(connKey{}).(*trackedConn)
	if tc != nil && tc.info != nil {
		// net/http sees snag's conn, not the TLS conn, so it leaves r.TLS
		// nil; HAR and the scheme checks read it.
		cs := tc.state
		r.TLS = &cs
	}
	if tc != nil {
		// A hijacked connection is no longer the server's: once this
		// handler is done with it, close it and release ServeConn.
		defer func() {
			if tc.hijacked.Load() {
				tc.Close()
				tc.finish()
			}
		}()
	}
	st := &reqState{
		ctx:    r.Context(),
		rs:     h.ruleSet(),
		reqID:  h.env.NextReqID(),
		method: r.Method,
		path:   events.StripQuery(r.URL.Path),
		start:  time.Now(),
		conn:   tc,
	}
	if tc != nil {
		st.connID = tc.id
	}
	if ts := st.rs.Trace(); ts != nil {
		// The client's header, before any rule edits it.
		in, res := otel.ParseTraceparent(r.Header.Values("Traceparent"))
		st.span, st.spanIn = otel.Start(ts, in, res), res
	}
	if lc := h.logConfig(); lc.CaptureBodies {
		st.capture = lc.MaxBodyBytes
		if st.capture <= 0 {
			st.capture = rules.DefaultMaxBodyBytes
		}
		st.capture = min(st.capture, maxCaptureBytes)
	}
	if f := h.env.Captures; f != nil {
		if recs := f(); len(recs) > 0 {
			st.har = newHARState(w, r, recs)
			w = st.har.w
		}
	}
	// The terminal event is emitted after the response, also when
	// ReverseProxy aborts the response with http.ErrAbortHandler.
	defer h.emitTerminal(st)
	defer st.sseCleanup()
	h.serve(st, w, r)
	if st.har != nil {
		st.har.returned = true // an abort panic skips this
	}
}

// serve answers r, after ServeHTTP has set up st and the terminal event.
func (h *handler) serve(st *reqState, w http.ResponseWriter, r *http.Request) {
	if !h.env.Spec.AllowRemote && !hostAllowed(r.Host) && !h.certNameHost(st, r.Host) {
		h.emitError(st, "Host "+strconv.Quote(truncToken(r.Host))+" refused (DNS rebinding guard): not localhost or an IP literal; set allow_remote: true on the proxy to accept other host names")
		const msg = "snag: unexpected Host header; use localhost or an IP address, or set allow_remote: true on this proxy\n"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusMisdirectedRequest)
		n, _ := io.WriteString(w, msg)
		st.status = http.StatusMisdirectedRequest
		st.bytes = int64(n)
		return
	}

	if tr := st.rs.RetryAfter(h.env.Spec.Name); tr != nil && h.checkRetry(st, tr, w, r) {
		return
	}

	facts := rules.Facts{
		Proxy:    h.env.Spec.Name,
		Protocol: rules.ProtocolHTTP,
		Phase:    rules.PhaseRequest,
		ConnID:   st.connID,
		Method:   r.Method,
		Host:     factsHost(r.Host),
		Path:     r.URL.Path,
		Header:   headerAccessor(r),
		Now:      st.start,
	}
	st.req, st.host = r, facts.Host
	for _, f := range st.rs.Evaluate(&facts) {
		for _, a := range f.Actions {
			s := &step{rule: f.Rule.Name, kind: a.Kind(), act: a}
			st.steps = append(st.steps, s)
		}
	}

	for _, s := range st.steps {
		switch s.kind {
		case rules.KindDelay:
			d := sampleDelay(st, s.act.Delay.MS, s.act.Delay.JitterMS, s.act.Delay.Dist)
			s.effective = true
			s.note = "delay " + fmtMS(d)
			if !sleepCtx(st.ctx, d) {
				// Returning normally would make net/http send an
				// implicit empty 200; abort the connection instead.
				st.clientGone = true
				panic(http.ErrAbortHandler)
			}
		case rules.KindAbort:
			a := s.act.Abort
			if a.Status < 100 || a.Status > 599 {
				continue // a gRPC-only abort (validation keeps it off http)
			}
			s.effective = true
			s.note = "abort " + strconv.Itoa(a.Status)
			st.abortRule = s.rule
			h.writeAbort(st, w, a.Status, a.Body, a.ContentType, a.Headers, a.RetryAfterS)
			return
		case rules.KindRateLimit:
			a := s.act.RateLimit
			status := a.Status
			if status == 0 {
				status = rules.DefaultRateLimitStatus
			}
			s.effective = true
			s.note = fmt.Sprintf("rate_limit %d retry_after=%ds", status, a.RetryAfterS)
			body := http.StatusText(status)
			if body != "" {
				body += "\n"
			}
			st.abortRule = s.rule
			h.writeAbort(st, w, status, body, "", nil, a.RetryAfterS)
			return
		case rules.KindDrop:
			s.effective = true
			s.note = "drop"
			dropConn(w, st.conn)
			return
		case rules.KindSetHeaders:
			if len(s.act.SetHeaders.Request) > 0 {
				st.reqHeaderOps = append(st.reqHeaderOps, s)
			}
			if len(s.act.SetHeaders.Response) > 0 {
				st.respHeaderOps = append(st.respHeaderOps, s)
			}
		case rules.KindRemoveHeaders:
			if len(s.act.RemoveHeaders.Request) > 0 {
				st.reqHeaderOps = append(st.reqHeaderOps, s)
			}
			if len(s.act.RemoveHeaders.Response) > 0 {
				st.respHeaderOps = append(st.respHeaderOps, s)
			}
		case rules.KindTruncate, rules.KindCorruptBody, rules.KindJSONMutate:
			st.bodyOps = append(st.bodyOps, s)
		case rules.KindDelayBody:
			st.delayBodyOps = append(st.delayBodyOps, s)
		default:
			if s.kind.IsSSE() {
				st.addSSEStep(s)
			}
		}
	}

	pctx, pcancel := context.WithCancel(context.WithValue(r.Context(), stateKey{}, st))
	defer pcancel()
	st.upCancel = pcancel
	pr := r.WithContext(pctx)
	if r.Body != nil && r.Body != http.NoBody {
		pr.Body = &clientBody{ReadCloser: r.Body, failed: &st.clientBodyErr, har: st.har}
	}
	if h.env.ClientTLS != nil {
		w = noPinWriter{w}
	}
	h.proxy.ServeHTTP(w, pr)
	if st.abortAfter {
		// The truncated bytes were written; push them out, then close the
		// connection without finishing the response (no terminating
		// chunk, fewer bytes than Content-Length).
		_ = http.NewResponseController(w).Flush()
		if st.conn != nil {
			st.conn.cut.Store(true)
		}
		panic(http.ErrAbortHandler)
	}
}

// noPinWriter removes Strict-Transport-Security and Alt-Svc from the
// informational responses ReverseProxy forwards without the response hook.
type noPinWriter struct{ http.ResponseWriter }

func (w noPinWriter) WriteHeader(code int) {
	if code < http.StatusOK && code != http.StatusSwitchingProtocols {
		w.Header().Del("Strict-Transport-Security")
		w.Header().Del("Alt-Svc")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w noPinWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// unforwarded marks the request-side header edits as not applied: rewrite
// made them on a request that is answered without being sent.
func (st *reqState) unforwarded() {
	for _, s := range st.reqHeaderOps {
		s.effective = false
	}
}

// rewrite is the ReverseProxy Rewrite hook. It adds no header of its own
// except traceparent, which names snag's span while an otel block
// propagates and panic mode is off.
func (h *handler) rewrite(pr *httputil.ProxyRequest) {
	out := pr.Out
	out.URL.Scheme = h.scheme
	out.URL.Host = h.upstream
	out.Host = h.host
	// Transparent: keep the query exactly as sent and the client's own
	// forwarding headers, and add none.
	out.URL.RawQuery = pr.In.URL.RawQuery
	// Request.Clone copied the declared trailers before the body was read,
	// so their values would never arrive. Share the incoming map: the
	// server fills it at the end of the body, which the transport reads to
	// the end before writing the trailers.
	if pr.In.Trailer != nil {
		out.Trailer = pr.In.Trailer
	}
	connTokens := pr.In.Header.Values("Connection")
	for _, k := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v, ok := pr.In.Header[k]; ok && !listedIn(connTokens, k) {
			out.Header[k] = append([]string(nil), v...)
		}
	}

	st := stateFrom(pr.In.Context())
	rs := h.ruleSet()
	if st != nil {
		rs = st.rs
		// Before the rules' header edits, so a rule can drop or forge it.
		if ts := rs.Trace(); ts != nil && ts.Propagate && !rs.Panic() {
			st.span.Inject(out.Header, st.spanIn)
		}
		for _, s := range st.reqHeaderOps {
			s.effective = true
			if sh := s.act.SetHeaders; sh != nil {
				for _, k := range sortedKeys(sh.Request) {
					v := sh.Request[k]
					if strings.EqualFold(k, "host") {
						out.Host = v
						continue
					}
					out.Header.Set(k, v)
				}
			}
			if rh := s.act.RemoveHeaders; rh != nil {
				for _, k := range rh.Request {
					out.Header.Del(k)
				}
			}
		}
		if st.hasSSE() {
			// Ask for an identity body so that events can be seen; the
			// transport adds no Accept-Encoding of its own.
			out.Header.Del("Accept-Encoding")
		}
	}
	for _, k := range rs.TriggerHeaders(h.env.Spec.Name) {
		out.Header.Del(k)
	}
}

// listedIn reports whether name is one of the comma-separated tokens.
func listedIn(values []string, name string) bool {
	for _, v := range values {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(textproto.TrimString(tok), name) {
				return true
			}
		}
	}
	return false
}

// applyRespHeaderOps applies the response side of set/remove_headers.
func applyRespHeaderOps(st *reqState, hdr http.Header) {
	for _, s := range st.respHeaderOps {
		s.effective = true
		if sh := s.act.SetHeaders; sh != nil {
			for _, k := range sortedKeys(sh.Response) {
				hdr.Set(k, sh.Response[k])
			}
		}
		if rh := s.act.RemoveHeaders; rh != nil {
			for _, k := range rh.Response {
				hdr.Del(k)
			}
		}
	}
}

// writeAbort answers the request without contacting the upstream.
func (h *handler) writeAbort(st *reqState, w http.ResponseWriter, status int, body, contentType string, headers map[string]string, retryAfter int) {
	st.status = status
	hdr := http.Header{}
	applyRespHeaderOps(st, hdr)
	for _, k := range sortedKeys(headers) {
		hdr.Set(k, headers[k])
	}
	noBody := status == http.StatusNoContent || status == http.StatusNotModified || status < 200
	if noBody {
		body = ""
	}
	if body != "" {
		if contentType == "" {
			contentType = "text/plain; charset=utf-8"
		}
	}
	if contentType != "" && !noBody {
		hdr.Set("Content-Type", contentType)
	}
	if retryAfter > 0 {
		hdr.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	if !noBody {
		hdr.Set("Content-Length", strconv.Itoa(len(body)))
	}
	if !st.refaulting {
		st.noteRetryAfter(hdr.Values("Retry-After"), status, true, st.abortRule)
	}
	if status < 200 {
		if hs := st.har; hs != nil {
			hs.rawStatus, hs.rawHeader = status, hdr // writeRawAbort adds Connection: close
		}
		writeRawAbort(w, status, hdr)
		return
	}
	dst := w.Header()
	for k, vs := range hdr {
		dst[k] = vs
	}
	w.WriteHeader(status)
	if body != "" {
		n, _ := w.Write([]byte(body))
		st.bytes += int64(n)
	}
}

// writeRawAbort writes an informational status as a complete response on
// the hijacked connection and closes it: net/http cannot end a request
// with a 1xx status.
func writeRawAbort(w http.ResponseWriter, status int, hdr http.Header) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	defer conn.Close()
	bw := brw.Writer
	if bw == nil {
		bw = bufio.NewWriter(conn)
	}
	fmt.Fprintf(bw, "HTTP/1.1 %03d %s\r\n", status, http.StatusText(status))
	hdr.Set("Connection", "close")
	_ = hdr.Write(bw)
	_, _ = bw.WriteString("\r\n")
	_ = bw.Flush()
}

// dropConn closes the client connection without a response, resetting it
// when the underlying connection is TCP; a TLS connection gets no
// close_notify.
func dropConn(w http.ResponseWriter, tc *trackedConn) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		// The server closes the connection after an aborted handler.
		panic(http.ErrAbortHandler)
	}
	if tc != nil {
		tc.closeRaw(true)
		return
	}
	if tcp := tcpOf(conn); tcp != nil {
		_ = tcp.SetLinger(0)
	}
	conn.Close()
}

// errorHandler is the ReverseProxy ErrorHandler: the upstream failed or a
// response could not be processed.
func (h *handler) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	st := stateFrom(r.Context())
	if r.Context().Err() != nil {
		// The client went away (or the connection is being shut down):
		// nobody to answer.
		if st != nil {
			st.clientGone = true
		}
		// Close the connection without writing: returning normally
		// would make net/http send an implicit empty 200.
		panic(http.ErrAbortHandler)
	}
	status, body := http.StatusBadGateway, "Bad Gateway\n"
	if st != nil && st.clientBodyErr.Load() {
		// The client's request body could not be read, so the forward
		// failed because of the client, not the upstream. The rest of
		// the connection cannot be trusted: close it after the answer.
		status, body = http.StatusBadRequest, "Bad Request\n"
		w.Header().Set("Connection", "close")
	}
	switch {
	case st == nil:
	case h.upstream == "":
		// Nothing was dialed: ReverseProxy refused the request before the
		// transport (CONNECT, or an Upgrade token that is not printable
		// ASCII), so the client gets the blame, not an upstream.
		status, body = http.StatusBadRequest, "Bad Request\n"
		note := "request refused: invalid Upgrade"
		if r.Method == http.MethodConnect {
			status, body = http.StatusMethodNotAllowed, "Method Not Allowed\n"
			note = "request refused: CONNECT not supported"
		}
		st.status = status
		st.unforwarded()
		st.notes = append(st.notes, note)
	default:
		st.status = status
		h.upstreamFailed(st, err)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	n, _ := w.Write([]byte(body))
	if st != nil {
		st.bytes += int64(n)
	}
}

// upstreamFailed records an upstream failure for the request and emits
// its error event, once per request. A failure that follows a failed read
// of the client's request body is the client's: the transport gives up on
// the upstream exchange because of it, so it is not recorded.
func (h *handler) upstreamFailed(st *reqState, err error) {
	if st.clientBodyErr.Load() {
		return
	}
	st.upstreamErr = true
	if st.errReported {
		return
	}
	st.errReported = true
	h.emitError(st, upstreamDetail(err))
}

// upstreamDetail describes an upstream error by class. It never includes
// the error text: that can quote the request URL (with its query) or
// bytes of a malformed upstream response, such as a Set-Cookie line.
func upstreamDetail(err error) string {
	return "upstream: " + upstreamClass(err)
}

func upstreamClass(err error) string {
	var (
		hostErr  x509.HostnameError
		authErr  x509.UnknownAuthorityError
		certErr  x509.CertificateInvalidError
		verErr   *tls.CertificateVerificationError
		recErr   tls.RecordHeaderError
		alertErr tls.AlertError
		dnsErr   *net.DNSError
		opErr    *net.OpError
		netErr   net.Error
	)
	switch {
	case errors.As(err, &hostErr):
		return "TLS certificate does not match the server name"
	case errors.As(err, &authErr):
		return "TLS certificate signed by an unknown authority"
	case errors.As(err, &certErr):
		return "TLS certificate is invalid (expired, not yet valid or not usable)"
	case errors.As(err, &verErr):
		return "TLS certificate verification failed"
	case errors.As(err, &recErr):
		return "TLS handshake failed: upstream does not speak TLS"
	case errors.As(err, &alertErr):
		return "TLS handshake failed: alert from upstream"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EPIPE):
		return "broken pipe"
	case errors.As(err, &dnsErr):
		return "DNS lookup failed"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed in the middle of the response"
	case errors.Is(err, io.EOF):
		return "connection closed without a response"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "dial failed"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "malformed"), strings.Contains(msg, "chunk"):
		return "malformed response"
	case strings.Contains(msg, "switch protocol"):
		return "invalid protocol switch"
	}
	return "request failed"
}

// emitError publishes an error event for the request.
func (h *handler) emitError(st *reqState, detail string) {
	ev := events.Event{
		Kind:   events.KindError,
		ConnID: st.connID,
		ReqID:  st.reqID,
		Method: st.method,
		Path:   st.path,
		Detail: events.TruncateDetail(detail),
	}
	if st.conn != nil {
		ev.TLS = st.conn.info
	}
	st.span.SetIDs(&ev)
	h.env.Emit(ev)
}

// emitTerminal publishes the request's single terminal event.
func (h *handler) emitTerminal(st *reqState) {
	ev := events.Event{
		Kind:   events.KindPass,
		ConnID: st.connID,
		ReqID:  st.reqID,
		Method: st.method,
		Path:   st.path,
		Status: st.status,
		DurMS:  float64(time.Since(st.start)) / float64(time.Millisecond),
		Bytes:  st.bytes,
		// Set only by upstreamFailed: the client was not the cause and
		// snag's own decisions never get here.
		UpstreamError: st.upstreamErr,
		Mock:          st.mockRoute,
		MockMiss:      st.mockMiss,
	}
	if st.conn != nil {
		ev.TLS = st.conn.info
	}
	// The event-stream stage writes its step notes first.
	sseInfo, sseNotes := st.finishSSE()
	var notes []string
	switch {
	case st.mockMiss:
		notes = append(notes, "mock: no route matched")
	case st.mockReply != nil:
		notes = append(notes, "mock "+st.mockRoute+" #"+strconv.Itoa(st.mockReply.Index))
	}
	for _, s := range st.steps {
		if !s.effective {
			continue
		}
		sc, ph := st.rs.Owner(s.rule)
		ev.Applied = append(ev.Applied, events.Applied{Rule: s.rule, Action: string(s.kind), Scenario: sc, ScenarioPhase: ph})
		n := s.note
		if n == "" {
			n = string(s.kind)
		}
		notes = append(notes, n)
	}
	if len(ev.Applied) > 0 {
		ev.Kind = events.KindFault
		ev.Rule = ev.Applied[0].Rule
		ev.Action = ev.Applied[0].Action
		ev.Scenario, ev.ScenarioPhase = ev.Applied[0].Scenario, ev.Applied[0].ScenarioPhase
	}
	if st.raArmedMS > 0 {
		st.retryInfo().ArmedMS = st.raArmedMS
	}
	ev.RetryAfter = st.raInfo
	if st.raNote != "" {
		notes = append(notes, st.raNote)
	}
	ev.SSE = sseInfo
	notes = append(notes, sseNotes...)
	notes = append(notes, st.notes...)
	switch {
	case st.clientGone:
		notes = append(notes, "client gone")
	case st.clientBodyErr.Load():
		notes = append(notes, "client body error")
	case st.upstreamErr:
		notes = append(notes, "upstream error")
	}
	if len(notes) > 0 {
		// Detail is exported in spans (snag.detail): only fixed text,
		// numbers and config names go into it.
		ev.Detail = events.TruncateDetail(strings.Join(notes, "; "))
	}
	st.span.SetIDs(&ev)
	if st.capture > 0 && st.before != nil && st.after != nil && bodyChanged(st) {
		ev.Body = makeBodyDiff(st.before, st.after)
	}
	h.env.Emit(ev)
	if st.har != nil {
		h.recordHAR(st, &ev)
	}
}

// bodyChanged reports whether a body action took effect.
func bodyChanged(st *reqState) bool {
	for _, s := range st.bodyOps {
		if s.effective {
			return true
		}
	}
	return st.sseEngaged() && st.sse.r.changed()
}

// hostAllowed is the DNS-rebinding guard of proxies without
// allow_remote. It accepts a Host a rebinding page cannot produce: none
// (HTTP/1.0), an IP literal, or localhost and names under .localhost
// (RFC 6761), with or without a port and a trailing dot. A rebinding page
// always sends its own DNS name. Ports are not compared, so port
// forwarding keeps working.
func hostAllowed(hostport string) bool {
	if hostport == "" {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// certNameHost reports whether the request came over client TLS with a
// Host (port stripped, lower-cased) that is one of the proxy's cert names,
// the user's own names for it. A rebinding page sends its own name, which
// the certificate does not cover.
func (h *handler) certNameHost(st *reqState, host string) bool {
	return st.conn != nil && st.conn.info != nil && h.env.Spec.TLS != nil &&
		slices.Contains(h.env.Spec.TLS.CertNames, factsHost(host))
}

// factsHost lower-cases the Host header and strips the port.
func factsHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.ToLower(h)
}

// headerAccessor is the case-insensitive Facts.Header of r. Multiple
// values are joined with ", ". "Host" reads r.Host.
func headerAccessor(r *http.Request) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if strings.EqualFold(name, "host") {
			return r.Host, r.Host != ""
		}
		vs := r.Header.Values(name)
		switch len(vs) {
		case 0:
			return "", false
		case 1:
			return vs[0], true
		}
		return strings.Join(vs, ", "), true
	}
}

// sampleDelay draws ms plus jitter, clamped at 0.
func sampleDelay(st *reqState, ms, jitter int, dist rules.Distribution) time.Duration {
	d := float64(ms)
	if jitter > 0 {
		j := float64(jitter)
		if dist == rules.DistNormal {
			d += st.random().NormFloat64() * j
		} else {
			d += (st.random().Float64()*2 - 1) * j
		}
	}
	if d < 0 {
		d = 0
	}
	return time.Duration(d * float64(time.Millisecond))
}

// sleepCtx waits d; it reports false when ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func fmtMS(d time.Duration) string {
	ms := math.Round(float64(d)/float64(time.Millisecond)*10) / 10
	return strconv.FormatFloat(ms, 'f', -1, 64) + "ms"
}

// clientBody is the client's request body as the transport reads it. It
// records a read error other than io.EOF: the client sent a malformed or
// short body.
type clientBody struct {
	io.ReadCloser
	failed *atomic.Bool
	closed atomic.Bool
	har    *harState // nil when not recording
}

func (b *clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.har != nil {
		b.har.readBody(p[:n], err)
	}
	// After Close (the transport giving up on the body because of some
	// other failure, such as the upstream going away) a read error is
	// not the client's.
	if err != nil && err != io.EOF && !b.closed.Load() {
		b.failed.Store(true)
	}
	return n, err
}

func (b *clientBody) Close() error {
	b.closed.Store(true)
	return b.ReadCloser.Close()
}

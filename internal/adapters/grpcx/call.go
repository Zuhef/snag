package grpcx

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/otel"
	"github.com/zuhef/snag/internal/rules"
)

// eventMethod is Event.Method for every RPC.
const eventMethod = "grpc"

var bufPool = sync.Pool{New: func() any { b := make([]byte, copyBufferBytes); return &b }}

// step is one fired action that took effect.
type step struct {
	rule string
	kind rules.ActionKind
	note string
}

// headerEdit is one set_headers / remove_headers action on the response
// header block.
type headerEdit struct {
	set    map[string]string
	remove []string
}

// call is the state of one RPC.
type call struct {
	rs      *rules.RuleSet
	connID  uint64
	tls     *events.TLSInfo // the connection's TLS session; nil without TLS
	reqID   uint64
	start   time.Time
	path    string
	timeout time.Duration // from grpc-timeout; 0 when absent
	hasTO   bool

	steps     []step
	status    int
	bytes     int64
	rng       *rand.Rand
	span      otel.Decision // zero without an otel block
	upstreamE string        // error detail already emitted
	// upstreamErr: the exchange with the upstream failed (dial, TLS, or
	// the stream broke); see upstreamFailed.
	upstreamErr bool
	// clientBodyErr: reading the client's request stream failed (for
	// example its DATA fell short of a declared content-length). The
	// transport reads the body on its own goroutine, hence the atomic.
	clientBodyErr atomic.Bool
}

// random returns the call's PRNG, seeded on first use from
// fnv64a(bigEndian(seed) || bigEndian(reqID)).
func (c *call) random() *rand.Rand {
	if c.rng == nil {
		f := fnv.New64a()
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], c.rs.Seed())
		binary.BigEndian.PutUint64(b[8:], c.reqID)
		f.Write(b[:])
		s := f.Sum64()
		c.rng = rand.New(rand.NewPCG(s, s^0x9e3779b97f4a7c15))
	}
	return c.rng
}

func (c *call) add(rule string, kind rules.ActionKind, note string) {
	c.steps = append(c.steps, step{rule: rule, kind: kind, note: note})
}

// goneStatus is the code the client most likely reports when it went
// away before snag answered: DEADLINE_EXCEEDED when its grpc-timeout
// (minus a margin for the time the request took to reach snag) has
// elapsed, otherwise CANCELLED.
func (c *call) goneStatus() int {
	if c.hasTO {
		margin := c.timeout / 10
		if margin < 5*time.Millisecond {
			margin = 5 * time.Millisecond
		}
		if time.Since(c.start)+margin >= c.timeout {
			return codeDeadlineExceeded
		}
	}
	return codeCanceled
}

// ServeHTTP implements http.Handler: it handles one RPC.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.enterCall()
	defer h.leaveCall()

	rs := h.ruleSet()
	c := &call{
		rs:    rs,
		reqID: h.env.NextReqID(),
		start: time.Now(),
		path:  r.URL.Path,
	}
	if tc := connOf(r.Context()); tc != nil {
		c.connID, c.tls = tc.id, tc.info
		if tc.info != nil {
			// net/http sees snag's conn, not the TLS conn, so it leaves
			// r.TLS nil.
			cs := tc.state
			r.TLS = &cs
		}
	}
	c.timeout, c.hasTO = parseTimeout(r.Header.Get("Grpc-Timeout"))
	// The terminal event is emitted on every exit path, including the
	// http.ErrAbortHandler panic of reset_stream, which must propagate.
	defer h.emitTerminal(c)

	ctx := r.Context()
	// Only well-formed gRPC requests carry service and method facts;
	// anything else is forwarded as it is and matches no grpc_service or
	// grpc_method glob.
	var service, method string
	if r.Method == http.MethodPost && isGRPCContentType(r.Header.Get("Content-Type")) {
		service, method, _ = splitMethod(r.URL.Path)
	}
	facts := rules.Facts{
		Proxy:       h.env.Spec.Name,
		Protocol:    rules.ProtocolGRPC,
		Phase:       rules.PhaseRequest,
		ConnID:      c.connID,
		Path:        r.URL.Path,
		Header:      headerAccessor(r.Header),
		GRPCService: service,
		GRPCMethod:  method,
		Now:         c.start,
	}

	out := make(http.Header, len(r.Header)+1)
	copyHeader(out, r.Header)
	if teTrailers(r.Header) {
		out.Set("Te", "trailers")
	}
	if ts := rs.Trace(); ts != nil {
		in, res := otel.ParseTraceparent(r.Header.Values("Traceparent"))
		c.span = otel.Start(ts, in, res)
		// Before the rules' header edits, so a rule can drop or forge it.
		if ts.Propagate && !rs.Panic() {
			c.span.Inject(out, res)
		}
	}
	host := h.host
	var respEdits []headerEdit

	for _, fr := range rs.Evaluate(&facts) {
		name := fr.Rule.Name
		for _, a := range fr.Actions {
			switch {
			case a.Delay != nil:
				d := c.sampleDelay(a.Delay)
				c.add(name, rules.KindDelay, "delay "+fmtDur(d))
				if !sleep(ctx, d) {
					c.status = c.goneStatus()
					return
				}
			case a.Abort != nil:
				code := codeUnknown
				if a.Abort.Code != nil {
					code = *a.Abort.Code
				}
				c.add(name, rules.KindAbort, "abort code "+strconv.Itoa(code))
				writeTrailersOnly(w, respEdits, code, a.Abort.Message)
				c.status = code
				return
			case a.Deadline != nil:
				d := c.timeout
				src := "grpc-timeout"
				if !c.hasTO {
					d = time.Duration(a.Deadline.MS) * time.Millisecond
					src = "ms"
				}
				c.add(name, rules.KindDeadline, "deadline after "+fmtDur(d)+" ("+src+")")
				if wait := time.Until(c.start.Add(d)); wait > 0 && !sleep(ctx, wait) {
					c.status = c.goneStatus()
					return
				}
				writeTrailersOnly(w, respEdits, codeDeadlineExceeded, "deadline exceeded")
				c.status = codeDeadlineExceeded
				return
			case a.ResetStream != nil:
				c.add(name, rules.KindResetStream, "RST_STREAM")
				// The HTTP/2 server answers a handler that panics with
				// http.ErrAbortHandler with RST_STREAM (INTERNAL_ERROR),
				// which gRPC clients report as INTERNAL.
				c.status = codeInternal
				panic(http.ErrAbortHandler)
			case a.SetHeaders != nil:
				for _, k := range sortedKeys(a.SetHeaders.Request) {
					v := a.SetHeaders.Request[k]
					switch {
					case strings.EqualFold(k, "Host"):
						host = v
					case isHopHeader(k):
					default:
						out.Set(k, v)
					}
				}
				if len(a.SetHeaders.Response) > 0 {
					respEdits = append(respEdits, headerEdit{set: a.SetHeaders.Response})
				}
				c.add(name, rules.KindSetHeaders, "")
			case a.RemoveHeaders != nil:
				for _, k := range a.RemoveHeaders.Request {
					if !strings.EqualFold(k, "Host") && !isHopHeader(k) {
						out.Del(k)
					}
				}
				if len(a.RemoveHeaders.Response) > 0 {
					respEdits = append(respEdits, headerEdit{remove: a.RemoveHeaders.Response})
				}
				c.add(name, rules.KindRemoveHeaders, "")
			}
		}
	}
	for _, n := range rs.TriggerHeaders(h.env.Spec.Name) {
		out.Del(n)
	}
	// The transport adds its own default user-agent when the key is
	// absent; an explicit empty value makes it send none, so a missing
	// (or removed) user-agent stays missing upstream.
	if _, ok := out["User-Agent"]; !ok {
		out["User-Agent"] = []string{""}
	}
	h.forward(ctx, w, r, c, out, host, respEdits)
}

// forward relays the RPC to the upstream and streams the response back.
func (h *handler) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, c *call, out http.Header, host string, respEdits []headerEdit) {
	u := &url.URL{Scheme: h.scheme, Host: h.host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	var body io.ReadCloser = http.NoBody
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		body = &clientBody{ReadCloser: r.Body, failed: &c.clientBodyErr}
	}
	outReq := (&http.Request{
		Method:        r.Method,
		URL:           u,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		Header:        out,
		Body:          body,
		ContentLength: r.ContentLength,
		Host:          host,
		Trailer:       r.Trailer,
	}).WithContext(ctx)
	if body == http.NoBody {
		outReq.ContentLength = 0
	}

	res, err := h.transport.RoundTrip(outReq)
	if err != nil {
		if ctx.Err() != nil {
			c.status = c.goneStatus()
			return
		}
		if c.clientBodyErr.Load() {
			// The transport gave up because the client's request
			// stream broke: the client is the cause.
			writeTrailersOnly(w, respEdits, codeInternal, clientStreamFailed)
			c.status = codeInternal
			return
		}
		class := upstreamClass(err)
		h.upstreamFailed(c, class)
		writeTrailersOnly(w, respEdits, codeUnavailable, "snag: upstream unavailable: "+class)
		c.status = codeUnavailable
		return
	}
	defer res.Body.Close()

	hdr := w.Header()
	copyHeader(hdr, res.Header)
	applyEdits(hdr, respEdits)
	if res.Body == http.NoBody {
		// Trailers-only (or an empty response): one header block that
		// ends the stream, as the upstream sent it.
		w.WriteHeader(res.StatusCode)
		c.status = statusOf(res.StatusCode, hdr, nil)
		return
	}
	w.WriteHeader(res.StatusCode)
	rc := http.NewResponseController(w)
	// Send the response headers now: a streaming upstream may hold back
	// its first message, and clients wait for the headers.
	if err := rc.Flush(); err != nil {
		c.status = c.goneStatus()
		return
	}

	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				c.status = c.goneStatus()
				return
			}
			c.bytes += int64(n)
			if ferr := rc.Flush(); ferr != nil {
				c.status = c.goneStatus()
				return
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if ctx.Err() != nil {
				c.status = c.goneStatus()
				return
			}
			if c.clientBodyErr.Load() {
				hdr.Set(http.TrailerPrefix+"Grpc-Status", strconv.Itoa(codeInternal))
				hdr.Set(http.TrailerPrefix+"Grpc-Message", encodeMessage(clientStreamFailed))
				c.status = codeInternal
				return
			}
			// The upstream stream broke after the headers: end the
			// client's stream with UNAVAILABLE, as a client talking to
			// the upstream directly would see.
			class := upstreamClass(rerr)
			h.upstreamFailed(c, class)
			hdr.Set(http.TrailerPrefix+"Grpc-Status", strconv.Itoa(codeUnavailable))
			hdr.Set(http.TrailerPrefix+"Grpc-Message", encodeMessage("snag: upstream stream failed: "+class))
			c.status = codeUnavailable
			return
		}
	}
	for k, vv := range res.Trailer {
		if isHopHeader(k) {
			continue
		}
		hdr[http.TrailerPrefix+k] = append([]string(nil), vv...)
	}
	c.status = statusOf(res.StatusCode, hdr, res.Trailer)
}

// statusOf is the gRPC code a client reports for a response with HTTP
// status httpStatus, response headers hdr and trailers tr.
func statusOf(httpStatus int, hdr, tr http.Header) int {
	if tr != nil {
		if n, ok := parseStatus(tr.Get("Grpc-Status")); ok {
			return n
		}
	}
	if httpStatus != http.StatusOK {
		return codeFromHTTP(httpStatus)
	}
	if n, ok := parseStatus(hdr.Get("Grpc-Status")); ok {
		return n
	}
	// A 200 response that ends without grpc-status.
	return codeInternal
}

// writeTrailersOnly answers the RPC with a single header block that ends
// the stream: HTTP 200, content-type application/grpc, grpc-status and
// grpc-message. Response header edits that preceded the fault apply,
// but cannot change the gRPC status fields.
func writeTrailersOnly(w http.ResponseWriter, edits []headerEdit, code int, msg string) {
	hdr := w.Header()
	applyEdits(hdr, edits)
	hdr.Set("Content-Type", "application/grpc")
	hdr.Set("Grpc-Status", strconv.Itoa(code))
	if msg != "" {
		hdr.Set("Grpc-Message", encodeMessage(msg))
	} else {
		hdr.Del("Grpc-Message")
	}
	w.WriteHeader(http.StatusOK)
}

// applyEdits applies response header edits in order.
func applyEdits(hdr http.Header, edits []headerEdit) {
	for _, e := range edits {
		for _, k := range sortedKeys(e.set) {
			if isHopHeader(k) {
				continue
			}
			hdr.Set(k, e.set[k])
		}
		for _, k := range e.remove {
			hdr.Del(k)
		}
	}
}

// sampleDelay returns ms plus jitter: uniform in [-jitter, +jitter] or
// normal with standard deviation jitter, clamped at 0.
func (c *call) sampleDelay(d *rules.DelayAction) time.Duration {
	ms := float64(d.MS)
	if d.JitterMS > 0 {
		j := float64(d.JitterMS)
		if d.Dist == rules.DistNormal {
			ms += c.random().NormFloat64() * j
		} else {
			ms += (c.random().Float64()*2 - 1) * j
		}
	}
	if ms < 0 {
		ms = 0
	}
	return time.Duration(ms * float64(time.Millisecond))
}

// sleep waits d or until ctx is done. It reports whether the full
// duration elapsed.
func sleep(ctx context.Context, d time.Duration) bool {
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

// headerAccessor is the case-insensitive Facts.Header of a request's
// metadata. Repeated keys are joined with ", ".
func headerAccessor(h http.Header) func(string) (string, bool) {
	return func(name string) (string, bool) {
		vs := h.Values(name)
		switch len(vs) {
		case 0:
			return "", false
		case 1:
			return vs[0], true
		}
		return strings.Join(vs, ", "), true
	}
}

// teTrailers reports whether the request's TE header asks for trailers.
func teTrailers(h http.Header) bool {
	for _, v := range h.Values("Te") {
		for _, f := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(f), "trailers") {
				return true
			}
		}
	}
	return false
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// fmtDur formats d in milliseconds for event details.
func fmtDur(d time.Duration) string {
	return fmt.Sprintf("%gms", float64(d.Round(time.Microsecond))/float64(time.Millisecond))
}

// upstreamFailed records that the exchange with the upstream failed and
// emits the error event describing the failure class.
func (h *handler) upstreamFailed(c *call, class string) {
	c.upstreamErr = true
	h.emitError(c, "upstream: "+class)
}

// emitError publishes an error event for the call.
func (h *handler) emitError(c *call, detail string) {
	c.upstreamE = detail
	ev := events.Event{
		Kind:   events.KindError,
		ConnID: c.connID,
		ReqID:  c.reqID,
		Method: eventMethod,
		Path:   events.StripQuery(c.path),
		Detail: events.TruncateDetail(detail),
		TLS:    c.tls,
	}
	c.span.SetIDs(&ev)
	h.env.Emit(ev)
}

// emitTerminal publishes the call's single terminal event.
func (h *handler) emitTerminal(c *call) {
	ev := events.Event{
		Kind:   events.KindPass,
		ConnID: c.connID,
		ReqID:  c.reqID,
		Method: eventMethod,
		Path:   events.StripQuery(c.path),
		Status: c.status,
		DurMS:  float64(time.Since(c.start)) / float64(time.Millisecond),
		Bytes:  c.bytes,

		UpstreamError: c.upstreamErr,
		TLS:           c.tls,
	}
	var notes []string
	for _, s := range c.steps {
		sc, ph := c.rs.Owner(s.rule)
		ev.Applied = append(ev.Applied, events.Applied{Rule: s.rule, Action: string(s.kind), Scenario: sc, ScenarioPhase: ph})
		n := s.note
		if n == "" {
			n = string(s.kind)
		}
		notes = append(notes, s.rule+": "+n)
	}
	if c.upstreamE != "" {
		notes = append(notes, c.upstreamE)
	}
	if c.clientBodyErr.Load() && !c.upstreamErr {
		notes = append(notes, "client request stream failed")
	}
	if len(ev.Applied) > 0 {
		ev.Kind = events.KindFault
		ev.Rule = ev.Applied[0].Rule
		ev.Action = ev.Applied[0].Action
		ev.Scenario, ev.ScenarioPhase = ev.Applied[0].Scenario, ev.Applied[0].ScenarioPhase
	}
	// Detail is exported in spans (snag.detail): only fixed text,
	// numbers, rule names and upstream failure classes go into it.
	ev.Detail = events.TruncateDetail(strings.Join(notes, "; "))
	c.span.SetIDs(&ev)
	h.env.Emit(ev)
}

// clientStreamFailed is the grpc-message of a call whose request stream
// could not be read from the client.
const clientStreamFailed = "snag: client request stream failed"

// clientBody is the client's request stream as the transport reads it.
// It records a read error other than io.EOF: the client broke its own
// stream.
type clientBody struct {
	io.ReadCloser
	failed *atomic.Bool
	closed atomic.Bool
}

func (b *clientBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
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

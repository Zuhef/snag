package har

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/redact"
)

// Runtime caps. Configuration ranges and defaults are validated by the
// caller.
const (
	// MaxInflightCaptureBytes bounds the body bytes all tees hold at once,
	// process-wide.
	MaxInflightCaptureBytes = 64 << 20
	// MaxHeaderPairs and MaxHeaderBytes (names plus values) bound the
	// headers an entry keeps per side; the rest are omitted and flagged.
	MaxHeaderPairs = 256
	MaxHeaderBytes = 64 << 10
	// MaxCookies bounds the cookies an entry keeps per side.
	MaxCookies = 128
	// MaxURLBytes bounds a recorded URL; a longer one is replaced whole.
	MaxURLBytes = redact.MaxURLBytes
)

// Request is a snapshot of a request as received: Header is not modified,
// URL is absolute and not yet redacted, and Body is the teed prefix.
type Request struct {
	Method        string
	URL           string
	Proto         string
	Header        http.Header
	Body          []byte
	BodySize      int64 // bytes in the whole body, -1 when unknown
	BodyTruncated bool  // Body is only a prefix
}

// Response is a snapshot of the response as sent to the client.
type Response struct {
	Status        int
	Proto         string
	Header        http.Header
	Body          []byte
	BodySize      int64 // bytes sent, -1 when unknown
	BodyTruncated bool
}

// Meta is what snag did with the exchange. Applied, RetryAfter and SSE are
// copied as the terminal event carries them; Notes is the event detail.
type Meta struct {
	Proxy         string
	ConnID, ReqID uint64
	Start         time.Time
	Wait, Receive time.Duration // until the first response byte; after it

	Applied    []events.Applied
	Mock       string
	MockMiss   bool
	Notes      string
	RetryAfter *events.RetryAfterInfo
	SSE        *events.SSEInfo

	Dropped, ClientGone, UpstreamError, Upgraded bool
	// TraceID and SpanID name snag's span of the exchange, as the
	// terminal event carries them (empty when not sampled).
	TraceID, SpanID string
	// BodyOmitted says why bodies are missing: "budget" when the in-flight
	// budget had no room for them.
	BodyOmitted string
}

// Entry is one exchange, redacted for one Policy and immutable once
// built. It may sit in several stores of the same policy.
type Entry struct {
	har harEntry // as written, without bodies and _snag.seq
	// Raw body bytes, base64-encoded at encode time when the flag is set.
	reqBody, respBody     []byte
	reqBase64, respBase64 bool
	size                  int64
}

// Size estimates the bytes the entry holds; allocator rounding of large
// strings and bodies can add a few percent more.
func (e *Entry) Size() int64 { return e.size }

// The HAR 1.2 objects, fields in the order written.
type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
	Connection      string      `json:"connection"`
	Snag            snagInfo    `json:"_snag"`
}

type harRequest struct {
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	HTTPVersion string        `json:"httpVersion"`
	Cookies     []harCookie   `json:"cookies"`
	Headers     []redact.Pair `json:"headers"`
	QueryString []redact.Pair `json:"queryString"`
	PostData    *harPostData  `json:"postData,omitempty"`
	HeadersSize int           `json:"headersSize"`
	BodySize    int64         `json:"bodySize"`
}

type harPostData struct {
	MimeType string        `json:"mimeType"`
	Params   []redact.Pair `json:"params,omitempty"`
	Text     string        `json:"text,omitempty"`
	Comment  string        `json:"comment,omitempty"`
	Encoding string        `json:"_encoding,omitempty"`
}

type harResponse struct {
	Status      int           `json:"status"`
	StatusText  string        `json:"statusText"`
	HTTPVersion string        `json:"httpVersion"`
	Cookies     []harCookie   `json:"cookies"`
	Headers     []redact.Pair `json:"headers"`
	Content     harContent    `json:"content"`
	RedirectURL string        `json:"redirectURL"`
	HeadersSize int           `json:"headersSize"`
	BodySize    int64         `json:"bodySize"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// harCookie.Value is always RedactedValue.
type harCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
}

type harTimings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	SSL     float64 `json:"ssl"`
}

type snagInfo struct {
	Proxy      string                 `json:"proxy"`
	ConnID     uint64                 `json:"conn_id"`
	ReqID      uint64                 `json:"req_id"`
	Rules      []events.Applied       `json:"rules,omitempty"`
	Mock       string                 `json:"mock,omitempty"`
	MockMiss   bool                   `json:"mock_miss,omitempty"`
	Notes      string                 `json:"notes,omitempty"`
	RetryAfter *events.RetryAfterInfo `json:"retry_after,omitempty"`
	SSE        *events.SSEInfo        `json:"sse,omitempty"`

	Dropped                  bool   `json:"dropped,omitempty"`
	ClientGone               bool   `json:"client_gone,omitempty"`
	UpstreamError            bool   `json:"upstream_error,omitempty"`
	Upgraded                 bool   `json:"upgraded,omitempty"`
	RequestBodyTruncated     bool   `json:"request_body_truncated,omitempty"`
	ResponseBodyTruncated    bool   `json:"response_body_truncated,omitempty"`
	RequestHeadersTruncated  bool   `json:"request_headers_truncated,omitempty"`
	ResponseHeadersTruncated bool   `json:"response_headers_truncated,omitempty"`
	BodyOmitted              string `json:"body_omitted,omitempty"`
	TraceID                  string `json:"trace_id,omitempty"`
	SpanID                   string `json:"span_id,omitempty"`

	// Seq stays last: an entry then ends in a digit and "}}\n", never in
	// "]}}\n" as a whole document does, so a document cut between entries
	// never passes for a whole one.
	Seq uint64 `json:"seq"`
}

// Build returns the entry for one exchange, redacted for p. It copies
// what it keeps, so the caller may reuse or release req, resp and meta
// afterwards. With p.Bodies() off no body byte is kept.
func Build(p *Policy, req Request, resp Response, meta Meta) *Entry {
	e := &Entry{}
	h := &e.har
	h.StartedDateTime = meta.Start.UTC().Format("2006-01-02T15:04:05.000Z07:00")
	wait, receive := ms(meta.Wait), ms(meta.Receive)
	h.Timings = harTimings{Blocked: -1, DNS: -1, Connect: -1, Wait: wait, Receive: receive, SSL: -1}
	h.Time = h.Timings.Send + wait + receive // the same floats the timings hold
	h.Connection = strconv.FormatUint(meta.ConnID, 10)

	rq := &h.Request
	// Clones, because net/http cuts them from the whole request line.
	rq.Method, rq.HTTPVersion = strings.Clone(req.Method), strings.Clone(req.Proto)
	rq.URL = redact.RedactURL(req.URL, p.SensitiveParam)
	rq.QueryString = []redact.Pair{}
	if u, err := url.Parse(req.URL); err == nil && rq.URL != redact.RedactedValue {
		rq.QueryString = orEmpty(redact.RedactQuery(u.RawQuery, p.SensitiveParam))
	}
	rq.Headers, h.Snag.RequestHeadersTruncated = buildHeaders(p, req.Header)
	rq.Cookies = requestCookies(req.Header)
	rq.HeadersSize, rq.BodySize = -1, max(req.BodySize, -1)

	rs := &h.Response
	rs.HTTPVersion = strings.Clone(resp.Proto)
	if !meta.Dropped {
		rs.Status, rs.StatusText = resp.Status, http.StatusText(resp.Status)
	}
	rs.Headers, h.Snag.ResponseHeadersTruncated = buildHeaders(p, resp.Header)
	rs.Cookies = responseCookies(resp.Header)
	if loc := resp.Header.Get("Location"); loc != "" {
		rs.RedirectURL = headerValue(p, "Location", loc)
	}
	rs.HeadersSize, rs.BodySize = -1, max(resp.BodySize, -1)
	rs.Content.Size = resp.BodySize
	if rs.Content.Size < 0 {
		rs.Content.Size = int64(len(resp.Body))
	}
	rs.Content.MimeType = headerValue(p, "Content-Type", resp.Header.Get("Content-Type"))

	h.Snag.RequestBodyTruncated = req.BodyTruncated
	h.Snag.ResponseBodyTruncated = resp.BodyTruncated
	// A body the budget had no room for may be partial: record neither.
	if p.bodies && meta.BodyOmitted == "" {
		var cut bool
		ct := req.Header.Get("Content-Type")
		if body := capBody(req.Body, p.maxBodyBytes, &cut); len(body) > 0 {
			rq.PostData = &harPostData{MimeType: headerValue(p, "Content-Type", ct)}
			// Detected on the raw type: a hidden Content-Type must not turn a form into text.
			// Any Content-Type line counts, as servers differ in which one they read.
			form := slices.ContainsFunc(req.Header.Values("Content-Type"), isForm)
			switch {
			case form && identity(req.Header):
				form, more := firstPairs(string(body), maxFormParams)
				rq.PostData.Params = redact.RedactQuery(form, p.SensitiveParam)
				cut = cut || more
			case form:
				// An encoded form cannot be redacted pair by pair, so none of it is kept.
				rq.PostData.Comment = encodingNote(p, req.Header)
			default:
				// Known limit: a body cut inside a UTF-8 sequence turns to base64, trim the cut rune if users ask for text
				e.reqBody, e.reqBase64 = body, !utf8.Valid(body)
				if e.reqBase64 {
					rq.PostData.Encoding = "base64"
				}
			}
		}
		h.Snag.RequestBodyTruncated = h.Snag.RequestBodyTruncated || cut
		cut = false
		e.respBody = capBody(resp.Body, p.maxBodyBytes, &cut)
		h.Snag.ResponseBodyTruncated = h.Snag.ResponseBodyTruncated || cut
		e.respBase64 = !identity(resp.Header) || !utf8.Valid(e.respBody)
		if e.respBase64 && len(e.respBody) > 0 {
			rs.Content.Encoding = "base64"
			if !identity(resp.Header) {
				rs.Content.Comment = encodingNote(p, resp.Header)
			}
		}
	}

	s := &h.Snag
	s.Proxy, s.ConnID, s.ReqID = meta.Proxy, meta.ConnID, meta.ReqID
	s.Rules = slices.Clone(meta.Applied[:min(len(meta.Applied), events.MaxApplied)])
	s.Mock, s.MockMiss, s.Notes = meta.Mock, meta.MockMiss, events.TruncateDetail(meta.Notes)
	if meta.RetryAfter != nil {
		ra := *meta.RetryAfter
		s.RetryAfter = &ra
	}
	if meta.SSE != nil {
		sse := *meta.SSE
		s.SSE = &sse
	}
	s.Dropped, s.ClientGone, s.UpstreamError, s.Upgraded = meta.Dropped, meta.ClientGone, meta.UpstreamError, meta.Upgraded
	s.BodyOmitted = meta.BodyOmitted
	s.TraceID, s.SpanID = meta.TraceID, meta.SpanID
	e.size = e.computeSize()
	return e
}

// maxFormParams bounds the pairs parsed from a form body, so a body of many
// tiny pairs cannot cost many times its size while it is parsed.
const maxFormParams = 4096

// firstPairs returns the first n '&'-separated pairs of s and whether any
// followed.
func firstPairs(s string, n int) (string, bool) {
	at := 0
	for range n {
		i := strings.IndexByte(s[at:], '&')
		if i < 0 {
			return s, false
		}
		at += i + 1
	}
	return s[:at-1], true
}

// maxCommentValue bounds the Content-Encoding value quoted in a comment.
const maxCommentValue = 128

// encodingNote says a body was not decoded, quoting its Content-Encoding.
func encodingNote(p *Policy, hdr http.Header) string {
	ce := headerValue(p, "Content-Encoding", hdr.Get("Content-Encoding"))
	ce = strings.ToValidUTF8(ce[:min(len(ce), maxCommentValue)], "")
	return "body not decoded (Content-Encoding: " + ce + ")"
}

func ms(d time.Duration) float64 { return float64(max(d, 0)) / float64(time.Millisecond) }

// capBody returns a copy of at most max bytes of b, so an entry never pins
// a larger caller buffer, and sets *cut when bytes were dropped.
func capBody(b []byte, max int, cut *bool) []byte {
	if len(b) > max {
		b, *cut = b[:max], true
	}
	return append(make([]byte, 0, len(b)), b...)
}

// isForm compares only the media type, before any parameter or a second
// comma-joined type, so malformed parameters (which make
// mime.ParseMediaType return no type) never turn a form into raw text.
func isForm(contentType string) bool {
	mt, _, _ := strings.Cut(contentType, ";")
	mt, _, _ = strings.Cut(mt, ",")
	return strings.EqualFold(strings.TrimSpace(mt), "application/x-www-form-urlencoded")
}

// identity reports whether every Content-Encoding line is empty or identity.
func identity(h http.Header) bool {
	for _, ce := range h.Values("Content-Encoding") {
		if ce = strings.TrimSpace(ce); ce != "" && !strings.EqualFold(ce, "identity") {
			return false
		}
	}
	return true
}

// headerValue returns the value recorded for one header: RedactedValue
// when the name is sensitive, the value with its URLs redacted for the
// headers that carry some, else a copy of the value.
func headerValue(p *Policy, name, v string) string {
	// Besides sensitive names, only redact's URL headers are rewritten, so
	// every name an entry hides or rewrites by default is one mock
	// templates refuse.
	switch canon := http.CanonicalHeaderKey(strings.TrimSpace(name)); {
	case p.SensitiveHeader(name):
		return redact.RedactedValue
	case !redact.IsURLHeader(name):
		return strings.Clone(v)
	case canon == "Link": // net/http keeps a response key such as "Link " as sent
		return redactLink(v, p.SensitiveParam)
	case canon == "Refresh":
		return redactRefresh(v, p.SensitiveParam)
	}
	return redact.RedactURL(v, p.SensitiveParam) // the others hold one URL
}

// redactLink redacts every <URL> of a Link value; a value without '<', or
// with a '<' without its '>', is hidden whole.
// Known limit: text outside <URL> (parameters such as anchor) is kept, parse it if APIs put secrets there
func redactLink(v string, sensitive func(string) bool) string {
	if !strings.Contains(v, "<") {
		return redact.RedactedValue
	}
	var b strings.Builder
	for {
		i := strings.IndexByte(v, '<')
		if i < 0 {
			b.WriteString(v)
			return b.String()
		}
		j := strings.IndexByte(v[i:], '>')
		if j < 0 {
			return redact.RedactedValue
		}
		b.WriteString(v[:i+1])
		b.WriteString(redact.RedactURL(v[i+1:i+j], sensitive))
		b.WriteByte('>')
		v = v[i+j+1:]
	}
}

// redactRefresh redacts the URL of a Refresh value ("5; url=..."), parsed
// as browsers do: after the delay and a ';' or ',', an optional "url=" and
// an optionally quoted URL. A delay that is not a number hides the value.
func redactRefresh(v string, sensitive func(string) bool) string {
	i := strings.IndexAny(v, ";,")
	if i < 0 {
		i = len(v)
	}
	if strings.Trim(v[:i], "0123456789. \t") != "" {
		return redact.RedactedValue
	}
	if i == len(v) {
		return strings.Clone(v)
	}
	head, target := v[:i+1], strings.TrimLeft(v[i+1:], " \t")
	if len(target) >= 3 && strings.EqualFold(target[:3], "url") {
		if rest := strings.TrimLeft(target[3:], " \t"); strings.HasPrefix(rest, "=") {
			target = strings.TrimLeft(rest[1:], " \t")
		}
	}
	if len(target) > 0 && (target[0] == '\'' || target[0] == '"') {
		target, _, _ = strings.Cut(target[1:], target[:1])
	}
	return head + " url=" + redact.RedactURL(target, sensitive)
}

// buildHeaders returns the redacted headers sorted by canonical name, each
// name's values in order, and whether the caps cut some.
func buildHeaders(p *Policy, hdr http.Header) ([]redact.Pair, bool) {
	type key struct{ canon, raw string }
	keys := make([]key, 0, len(hdr))
	for k := range hdr {
		keys = append(keys, key{http.CanonicalHeaderKey(k), k})
	}
	slices.SortFunc(keys, func(a, b key) int { return cmp.Or(cmp.Compare(a.canon, b.canon), cmp.Compare(a.raw, b.raw)) })
	out := []redact.Pair{}
	size := 0
	for _, k := range keys {
		for _, v := range hdr[k.raw] {
			v = headerValue(p, k.canon, v)
			size += len(k.canon) + len(v)
			if len(out) == MaxHeaderPairs || size > MaxHeaderBytes {
				return out, true
			}
			out = append(out, redact.Pair{Name: strings.Clone(k.canon), Value: v})
		}
	}
	return out, false
}

// requestCookies parses every Cookie header line; a line that does not
// parse is skipped whole.
func requestCookies(hdr http.Header) []harCookie {
	out := []harCookie{}
	for _, line := range hdr.Values("Cookie") {
		cs, err := http.ParseCookie(line)
		if err != nil {
			continue
		}
		for _, c := range cs {
			if len(out) == MaxCookies {
				return out
			}
			// Clones, so an entry never pins the whole raw line and its values.
			out = append(out, harCookie{Name: strings.Clone(c.Name), Value: redact.RedactedValue})
		}
	}
	return out
}

// responseCookies parses each Set-Cookie line, skipping those that do not
// parse; names and attributes are kept, values hidden.
func responseCookies(hdr http.Header) []harCookie {
	out := []harCookie{}
	for _, line := range hdr.Values("Set-Cookie") {
		if len(out) == MaxCookies {
			break
		}
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		hc := harCookie{
			Name: strings.Clone(c.Name), Value: redact.RedactedValue, Path: strings.Clone(c.Path), Domain: strings.Clone(c.Domain),
			HTTPOnly: c.HttpOnly, Secure: c.Secure,
		}
		if !c.Expires.IsZero() {
			hc.Expires = c.Expires.UTC().Format(time.RFC3339)
		}
		out = append(out, hc)
	}
	return out
}

func orEmpty(p []redact.Pair) []redact.Pair {
	if p == nil {
		return []redact.Pair{}
	}
	return p
}

// Charges for what computeSize cannot see by string lengths: the structs
// that hold the strings, and allocator rounding.
const (
	pairCost    = 64   // a redact.Pair is 32 B
	cookieCost  = 192  // a harCookie is 88 B; append can leave as much again spare
	appliedCost = 128  // an events.Applied is 64 B
	entryCost   = 1056 // the Entry (672 B) and the info structs it points to
)

// computeSize over-estimates the bytes e holds: every string and body
// byte plus a fixed charge per struct.
func (e *Entry) computeSize() int64 {
	h := &e.har
	n := int64(entryCost + len(e.reqBody) + len(e.respBody))
	str := func(ss ...string) {
		for _, s := range ss {
			n += int64(len(s))
		}
	}
	pairs := func(ps []redact.Pair) {
		for _, p := range ps {
			n += pairCost
			str(p.Name, p.Value)
		}
	}
	cookies := func(cs []harCookie) {
		for _, c := range cs {
			n += cookieCost
			str(c.Name, c.Value, c.Path, c.Domain, c.Expires)
		}
	}
	str(h.StartedDateTime, h.Connection, h.Request.Method, h.Request.URL, h.Request.HTTPVersion)
	str(h.Response.StatusText, h.Response.HTTPVersion, h.Response.RedirectURL)
	str(h.Response.Content.MimeType, h.Response.Content.Encoding, h.Response.Content.Comment)
	pairs(h.Request.Headers)
	pairs(h.Request.QueryString)
	pairs(h.Response.Headers)
	cookies(h.Request.Cookies)
	cookies(h.Response.Cookies)
	if pd := h.Request.PostData; pd != nil {
		str(pd.MimeType, pd.Text, pd.Comment, pd.Encoding)
		pairs(pd.Params)
	}
	s := &h.Snag
	str(s.Proxy, s.Mock, s.Notes, s.BodyOmitted, s.TraceID, s.SpanID)
	for _, a := range s.Rules {
		n += appliedCost
		str(a.Rule, a.Action, a.Scenario, a.ScenarioPhase)
	}
	if s.SSE != nil {
		str(s.SSE.ErrorInjected, s.SSE.Cut, s.SSE.End, s.SSE.Passthrough)
	}
	return n
}

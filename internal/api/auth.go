package api

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SessionCookie is the name of the dashboard session cookie.
const SessionCookie = "snag_session"

// The session key. Browsers send cookies to every port of a host, so any
// service on another 127.0.0.1 port that the browser visits receives the
// snag_session cookie, and a process can replay it from outside the
// browser (where X-Snag-CSRF and a missing Origin cost nothing). The
// cookie alone therefore only loads the dashboard page (which is public);
// /v1, /metrics and the event stream also need the session's key, a
// second random value that GET /auth hands to the page in the redirect's
// fragment (never sent to any server) and that the dashboard keeps in its
// origin's storage, which browsers do scope by port. The dashboard sends
// it in SessionKeyHeader, and on the WebSocket upgrade (browsers cannot
// set headers there) in the SessionKeyParam query parameter, which is
// removed before the request reaches the handler.
const (
	SessionKeyHeader = "X-Snag-Session-Key"
	SessionKeyParam  = "session_key"
)

// MaxSessions bounds the number of live dashboard sessions. When full,
// the oldest session is evicted.
const MaxSessions = 1024

// Failed-auth rate limiting. Token guesses drain a token bucket; while
// it is empty, tokens on that channel are not checked at all (429), so
// guessing is capped at the refill rate and a 429 reveals nothing. There
// is one bucket per channel a token can be presented on, and the Bearer
// channel is split in two when the API is bound to a non-loopback address:
//
//   - GET /auth?t=: reachable by any web page the user visits (an image
//     tag needs no CORS). Browsers mark such subresource requests with
//     Sec-Fetch-Dest/Sec-Fetch-Mode, and those are refused before the
//     token is checked, so they do not charge this bucket; only page
//     loads and programs do. A hostile page can therefore not keep new
//     dashboard logins blocked (in browsers without Sec-Fetch headers it
//     still can, which only delays new logins).
//   - Authorization: Bearer: browsers cannot send it cross-origin without
//     a CORS preflight, which the API never grants, so only programs can
//     drain it. A page therefore cannot lock out the CLI. With a loopback
//     bind this is one bucket. With a non-loopback bind (AllowRemote and
//     a bound listener that is not loopback), programs elsewhere on the
//     network can drain it too, so failures whose connection source (the
//     RemoteAddr IP, IPv4-mapped IPv6 unmapped; never a header such as
//     X-Forwarded-For) is loopback charge a bucket of their own, apart
//     from every other source: guessing from non-loopback sources cannot
//     lock out local clients (snag commands run in a container, its
//     HEALTHCHECK, "snag panic on"), and local failures are still
//     limited. Anything that reaches the API over a loopback connection
//     counts as local and shares that bucket: a sidecar, port-forward,
//     tunnel or relay in the same network namespace can still lock out
//     local clients. A client that can reach the API both directly and
//     over loopback draws on both Bearer buckets (twice the rate);
//     MinRemoteTokenLen keeps that irrelevant.
//
// The /auth?t= bucket is not split: the clients protected above use
// Bearer, and a dashboard user of a remote API connects from a
// non-loopback address anyway.
//
// Session cookies are not rate limited: a session id is 256 random bits
// issued by the server, so it cannot be guessed, and a stale cookie (after
// a restart, or from another snag on the same host, since cookies are not
// port-scoped) must not throttle anyone.
const (
	authFailBurst  = 30
	authFailPerSec = 10
)

// authMethod records how a request authenticated.
type authMethod int

const (
	authNone authMethod = iota
	authBearer
	authCookie
)

// sessions is a bounded set of session ids and their session keys. Both
// are kept as SHA-256 hashes, so the set holds no usable secret.
type sessions struct {
	mu    sync.Mutex
	max   int
	byKey map[[32]byte]*list.Element // by id hash; values are *session
	order *list.List                 // front = oldest
}

// session is one live session: the hashes of its id and its key.
type session struct {
	id, key [32]byte
}

func newSessions(max int) *sessions {
	return &sessions{max: max, byKey: map[[32]byte]*list.Element{}, order: list.New()}
}

// issue creates a new session and returns its random id and key.
func (s *sessions) issue() (sid, key string, err error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	sid = base64.RawURLEncoding.EncodeToString(b[:32])
	key = base64.RawURLEncoding.EncodeToString(b[32:])
	e := &session{id: sha256.Sum256([]byte(sid)), key: sha256.Sum256([]byte(key))}
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.order.Len() >= s.max {
		front := s.order.Front()
		delete(s.byKey, front.Value.(*session).id)
		s.order.Remove(front)
	}
	s.byKey[e.id] = s.order.PushBack(e)
	return sid, key, nil
}

// valid reports whether sid is a live session and, when needKey is set,
// whether key is that session's key.
func (s *sessions) valid(sid, key string, needKey bool) bool {
	if sid == "" || len(sid) > 256 {
		return false
	}
	id := sha256.Sum256([]byte(sid))
	kh := sha256.Sum256([]byte(key))
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.byKey[id]
	if !ok {
		return false
	}
	return !needKey || subtle.ConstantTimeCompare(kh[:], el.Value.(*session).key[:]) == 1
}

// len returns the number of live sessions.
func (s *sessions) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.order.Len()
}

// failLimiter is a token bucket over failed authentication attempts.
type failLimiter struct {
	mu     sync.Mutex
	tokens float64
	burst  float64
	rate   float64
	last   time.Time
	now    func() time.Time
}

func newFailLimiter(burst, perSec float64) *failLimiter {
	return &failLimiter{tokens: burst, burst: burst, rate: perSec, now: time.Now}
}

func (l *failLimiter) refill() {
	now := l.now()
	if !l.last.IsZero() {
		l.tokens = math.Min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	}
	l.last = now
}

// attempt checks a credential with check while holding the limiter, so
// that concurrent attempts cannot get more credentials checked than the
// bucket holds. When the bucket is empty, check is not called and attempt
// returns limited with the time until a check is allowed again. Otherwise
// it returns check's verdict and, for a failure that counts (charge), takes
// one token. check must be quick: every attempt on this limiter waits for
// it.
func (l *failLimiter) attempt(check func() (ok, charge bool)) (ok, limited bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refill()
	if l.tokens < 1 {
		return false, true, time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
	}
	ok, charge := check()
	if !ok && charge {
		l.tokens = math.Max(0, l.tokens-1)
	}
	return ok, false, 0
}

// tokenMatches compares a presented token with the server token in
// constant time (over their SHA-256 digests, so the length is not leaked
// either).
func (s *Server) tokenMatches(presented string) bool {
	h := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(h[:], s.tokenHash[:]) == 1
}

// bearerToken extracts the token of an "Authorization: Bearer" header. ok
// is false when there is no Authorization header or it uses another
// scheme: browsers attach some schemes on their own (cached Basic
// credentials, for example), so those are not token guesses and must
// neither drain the Bearer limiter nor shadow a session cookie.
func bearerToken(r *http.Request) (tok string, ok bool) {
	v := r.Header.Get("Authorization")
	scheme, tok, _ := strings.Cut(v, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimSpace(tok), true
}

// validSessionCookie reports whether any snag_session cookie of r is a
// live session and, outside the dashboard pages, whether r carries that
// session's key (see SessionKeyHeader). Every cookie is checked, not just
// the first: cookies are not port-scoped, so a page served from another
// port of the same host can plant decoys with a longer Path, which
// browsers send first. The number of cookies is bounded by MaxHeaderBytes.
func (s *Server) validSessionCookie(r *http.Request, key string) bool {
	needKey := !isDashboardPath(r.URL.Path)
	for _, c := range r.CookiesNamed(SessionCookie) {
		if s.sessions.valid(c.Value, key, needKey) {
			return true
		}
	}
	return false
}

// takeSessionKey returns the session key r presents and r without it: the
// SessionKeyHeader value or, on an upgrade request (browsers cannot set
// headers on a WebSocket), the SessionKeyParam query parameter, which is
// removed from the returned request's URL so handlers never see it. A
// parameter given more than once yields no key.
func takeSessionKey(r *http.Request) (string, *http.Request) {
	if k := r.Header.Get(SessionKeyHeader); k != "" || !isUpgrade(r) {
		return k, r
	}
	raw := r.URL.RawQuery
	if !strings.Contains(raw, SessionKeyParam) {
		return "", r
	}
	var key string
	n := 0
	kept := make([]string, 0, strings.Count(raw, "&")+1)
	for part := range strings.SplitSeq(raw, "&") {
		name, val, _ := strings.Cut(part, "=")
		if name == SessionKeyParam {
			n++
			key = val
			continue
		}
		kept = append(kept, part)
	}
	if n == 0 {
		return "", r
	}
	u := *r.URL
	u.RawQuery = strings.Join(kept, "&")
	r2 := r.WithContext(r.Context())
	r2.URL = &u
	r2.RequestURI = u.RequestURI()
	if n > 1 {
		return "", r2
	}
	// The key is base64url, which needs no escaping; anything else is no
	// key of ours and fails the comparison as it is.
	return key, r2
}

// authenticate checks the request's credentials. It writes the error
// response itself and returns authNone when the request must stop. A
// Bearer token takes precedence over session cookies; key is the session
// key the request presents (see takeSessionKey).
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, key string) authMethod {
	tok, hasBearer := bearerToken(r)
	if !hasBearer {
		if s.validSessionCookie(r, key) {
			return authCookie
		}
		s.unauthorized(w, r)
		return authNone
	}
	ok, limited, wait := s.bearerLimiterFor(r).attempt(func() (bool, bool) {
		return tok != "" && s.tokenMatches(tok), true
	})
	switch {
	case limited:
		tooManyAttempts(w, wait)
		return authNone
	case ok:
		return authBearer
	}
	s.unauthorized(w, r)
	return authNone
}

// bearerLimiterFor returns the bucket a failed Bearer attempt of r
// charges: loopbackBearerLimiter when the API is bound to a non-loopback
// address and r's connection comes from a loopback address, else
// bearerLimiter. Only the connection's source address counts, never a
// header (X-Forwarded-For and the like are set by the client).
func (s *Server) bearerLimiterFor(r *http.Request) *failLimiter {
	if s.splitLoopback.Load() && loopbackSource(r) {
		return s.loopbackBearerLimiter
	}
	return s.bearerLimiter
}

// loopbackSource reports whether r's connection comes from a loopback IP
// (an IPv4-mapped IPv6 address counts as its IPv4 address). An address
// that does not parse is not loopback.
func loopbackSource(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// unauthorized writes a 401. On dashboard pages it also clears the origin
// (see clearSiteData), so a stale tab or bookmark opened after something
// else served the port drops what that left behind. Not for requests a
// browser marks as coming from another site or another port (Sec-Fetch-Site
// cross-site or same-site; pages cannot forge it): the SameSite=Strict
// cookie is never sent on those, so any page could otherwise wipe the
// dashboard's storage, and with it the session key, signing out every
// open dashboard. /auth still clears the origin on every login.
func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request) {
	if s.opts.ServeUI && isDashboardPath(r.URL.Path) && !fromOtherSite(r) {
		w.Header().Set("Clear-Site-Data", clearSiteData)
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="snag"`)
	writeError(w, http.StatusUnauthorized, "", "unauthorized: send Authorization: Bearer <token> or open the dashboard URL printed by snag up")
}

// fromOtherSite reports whether a browser marked r as sent by a page of
// another origin (Sec-Fetch-Site other than same-origin or none). Requests
// without the header (programs, old browsers) are not.
func fromOtherSite(r *http.Request) bool {
	v := strings.ToLower(r.Header.Get("Sec-Fetch-Site"))
	return v != "" && v != "same-origin" && v != "none"
}

func tooManyAttempts(w http.ResponseWriter, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, "", "too many failed authentication attempts")
}

// isPageNavigation reports whether r may be a top-level page load. Browsers
// send Sec-Fetch-Dest and Sec-Fetch-Mode on every request, and pages
// cannot set them; a request without them comes from a program (or an old
// browser) and counts as a page load.
func isPageNavigation(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" && d != "document" {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" && m != "navigate" {
		return false
	}
	return true
}

// handleAuth exchanges ?t=<token> for a session cookie and session key and
// redirects to "/#session_key=<key>" so the token leaves the address bar
// and history entry.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, http.MethodGet, http.MethodHead)
		return
	}
	if !isPageNavigation(r) {
		// An image, script, fetch or frame some page fired at /auth: the
		// token is not checked and the limiter is not charged, so pages
		// cannot keep the dashboard login blocked.
		writeError(w, http.StatusForbidden, "", "open the dashboard link as a page")
		return
	}
	tok := r.URL.Query().Get("t")
	// A missing token is no guess and does not charge the limiter.
	ok, limited, wait := s.authLimiter.attempt(func() (bool, bool) {
		return tok != "" && s.tokenMatches(tok), tok != ""
	})
	if limited {
		tooManyAttempts(w, wait)
		return
	}
	if !ok {
		writeError(w, http.StatusUnauthorized, "", "invalid or missing token")
		return
	}
	sid, key, err := s.sessions.issue()
	if err != nil {
		s.logger.Error("api: session id generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	// Wipe service workers and cached responses that whatever served this
	// port before snag may have left; browsers do so before following
	// the redirect.
	w.Header().Set("Clear-Site-Data", clearSiteData)
	// The session key goes in the fragment, which the browser keeps to
	// itself: the dashboard moves it to its origin's storage and removes
	// it from the address bar.
	w.Header().Set("Location", "/#"+SessionKeyParam+"="+key)
	w.WriteHeader(http.StatusSeeOther)
}

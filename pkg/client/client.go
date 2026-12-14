package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// Defaults and environment variables used by New and FromEnv.
const (
	// DefaultBaseURL is the control API address snag up uses by default.
	DefaultBaseURL = "http://" + rules.DefaultAPIListen
	// EnvAPI names the environment variable holding the API base URL.
	EnvAPI = "SNAG_API"
	// EnvToken names the environment variable holding the API token.
	EnvToken = "SNAG_TOKEN"
	// EnvAPIHost names the environment variable holding a Host header
	// override (see WithHostHeader).
	EnvAPIHost = "SNAG_API_HOST"
	// DefaultTimeout bounds a whole REST call (connect, request and
	// response body) unless WithTimeout says otherwise.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxResponseBytes bounds a REST response body unless
	// WithMaxResponseBytes says otherwise. It fits the largest GET
	// /v1/log answer (the server caps it at 32 MiB of JSON) and the
	// largest config the server accepts.
	DefaultMaxResponseBytes = 64 << 20
	// MaxTokenBytes is the longest token New accepts.
	MaxTokenBytes = MaxTokenFileBytes
	// DefaultMaxHARBytes bounds a HAR document DownloadHAR reads unless
	// WithMaxHARBytes says otherwise.
	DefaultMaxHARBytes = 1 << 30
)

// Transport timeouts of the default HTTP client.
const (
	dialTimeout           = 5 * time.Second
	responseHeaderTimeout = 30 * time.Second
	idleConnTimeout       = 90 * time.Second
	maxResponseHeaderSize = 64 << 10
)

// Client talks to a snag control API. It is safe for concurrent use.
// Call Close when done with it to release idle connections.
type Client struct {
	base       *url.URL      // scheme://host, no path
	token      func() string // a func, so no fmt verb on a Client value can print the token
	hc         *http.Client  // REST calls (Timeout set)
	wsc        *http.Client  // WebSocket dials (no Timeout; contexts bound them)
	ownsTr     bool
	maxRespLen int64
	maxHAR     int64
	timeout    time.Duration
	host       string // Host header override; "" sends the base URL's host
}

// options collects what Option functions set.
type options struct {
	allowRemote bool
	hc          *http.Client
	timeout     time.Duration
	maxResp     int64
	maxHAR      int64
	host        string
	hostSet     bool
}

// Option configures a Client.
type Option func(*options)

// WithAllowRemote permits a base URL whose host is not a loopback address
// and the https scheme (for an API behind a TLS-terminating proxy). The
// token is then sent over the network: use it only over trusted links.
func WithAllowRemote() Option {
	return func(o *options) { o.allowRemote = true }
}

// WithHTTPClient makes the Client use hc's Transport, Jar and Timeout.
// The Client works on a copy of hc whose CheckRedirect never follows
// redirects (so the token is never sent elsewhere); hc itself is not
// modified. Close does not close hc's idle connections. When hc has no
// Timeout, the WithTimeout (or default) timeout is used. hc's Transport is
// used as is: its proxy settings and dialer apply, and the default
// transport's loopback-only dial check and its mapping of "localhost" to
// 127.0.0.1 do not.
func WithHTTPClient(hc *http.Client) Option {
	return func(o *options) { o.hc = hc }
}

// WithHostHeader makes the client send hostport as the HTTP Host header
// (REST calls and the event-stream WebSocket upgrade) instead of the host
// of the base URL. Use it when the API is reached through a port mapping,
// such as a published container port: the API accepts only a Host that
// names it by a loopback address and its own port. hostport must be
// "127.0.0.1:PORT", "localhost:PORT" or "[::1]:PORT" with PORT 1..65535
// (the port the API listens on); anything else makes New fail. It does
// not change where the client connects.
func WithHostHeader(hostport string) Option {
	return func(o *options) { o.host, o.hostSet = hostport, true }
}

// WithTimeout bounds every REST call, from dialing to reading the whole
// response body. Zero or negative means DefaultTimeout. Event streams are
// bounded by their context instead.
func WithTimeout(d time.Duration) Option {
	return func(o *options) { o.timeout = d }
}

// WithMaxResponseBytes bounds REST response bodies; a larger response is
// an error, never silently truncated. Zero or negative means
// DefaultMaxResponseBytes.
func WithMaxResponseBytes(n int64) Option {
	return func(o *options) { o.maxResp = n }
}

// WithMaxHARBytes bounds the HAR documents DownloadHAR reads; a larger
// document is an error. Zero or negative means DefaultMaxHARBytes.
func WithMaxHARBytes(n int64) Option {
	return func(o *options) { o.maxHAR = n }
}

// New returns a Client for the control API at baseURL authenticating with
// token. baseURL is "http://host:port" (a bare "host:port" is accepted and
// means http). Unless WithAllowRemote is given, the scheme must be http and
// the host a loopback address (127.0.0.0/8, ::1 or localhost), and the
// client's own transport refuses to connect to any non-loopback IP. The
// URL may not carry credentials, a path other than "/", a query or a
// fragment.
//
// The client's own transport connects to 127.0.0.1 when the host is
// "localhost" (with or without WithAllowRemote), without resolving the
// name: snag binds "localhost" to 127.0.0.1 only, and on dual-stack hosts
// the name resolves to ::1 first, where another local user could listen
// on the same port and receive the token. The Host header still says
// localhost. To reach an API bound to ::1, use "http://[::1]:port".
//
// The token must be printable ASCII without spaces, at most MaxTokenBytes
// long. The Client never logs it and never prints it in its String form
// or errors.
func New(baseURL string, token string, opts ...Option) (*Client, error) {
	var o options
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	base, err := parseBaseURL(baseURL, o.allowRemote)
	if err != nil {
		return nil, err
	}
	if err := checkToken(token); err != nil {
		return nil, err
	}
	if o.hostSet && !validHostHeader(o.host) {
		return nil, errors.New("snag client: the Host header must be 127.0.0.1:PORT, localhost:PORT or [::1]:PORT")
	}
	if o.timeout <= 0 {
		o.timeout = DefaultTimeout
	}
	if o.maxResp <= 0 {
		o.maxResp = DefaultMaxResponseBytes
	}
	if o.maxHAR <= 0 {
		o.maxHAR = DefaultMaxHARBytes
	}
	o.maxHAR = min(o.maxHAR, math.MaxInt64-1) // DownloadHAR reads maxHAR+1
	c := &Client{base: base, token: func() string { return token }, maxRespLen: o.maxResp, maxHAR: o.maxHAR, timeout: o.timeout, host: o.host}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.hc != nil {
		hc := *o.hc
		hc.CheckRedirect = noRedirect
		if hc.Timeout <= 0 {
			hc.Timeout = o.timeout
		}
		ws := hc
		ws.Timeout = 0
		c.hc, c.wsc = &hc, &ws
	} else {
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
		if !o.allowRemote {
			// Refuse any non-loopback address before the token is
			// sent ("localhost" itself is dialled as 127.0.0.1 by
			// dialPinned).
			d.Control = loopbackOnly
		}
		tr := &http.Transport{
			Proxy:                  nil, // the API is on loopback; never route the token via a proxy
			DialContext:            dialPinned(d),
			ForceAttemptHTTP2:      false,
			MaxIdleConns:           8,
			MaxIdleConnsPerHost:    8,
			IdleConnTimeout:        idleConnTimeout,
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  responseHeaderTimeout,
			ExpectContinueTimeout:  time.Second,
			MaxResponseHeaderBytes: maxResponseHeaderSize,
		}
		c.hc = &http.Client{Transport: tr, Timeout: o.timeout, CheckRedirect: noRedirect}
		c.wsc = &http.Client{Transport: tr, CheckRedirect: noRedirect}
		c.ownsTr = true
	}
	return c, nil
}

// FromEnv returns a Client configured from the environment: the base URL
// from SNAG_API (default DefaultBaseURL), the token from TokenFromEnv and,
// when SNAG_API_HOST is set and opts carry no WithHostHeader, the Host
// header from SNAG_API_HOST (an invalid value is an error).
func FromEnv(opts ...Option) (*Client, error) {
	base := strings.TrimSpace(os.Getenv(EnvAPI))
	if base == "" {
		base = DefaultBaseURL
	}
	var o options
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	if h := strings.TrimSpace(os.Getenv(EnvAPIHost)); h != "" && !o.hostSet {
		if !validHostHeader(h) {
			// cleanText may add a rune and "..." past its max: 57 keeps the echo within 64 bytes.
			return nil, fmt.Errorf("snag client: %s must be 127.0.0.1:PORT, localhost:PORT or [::1]:PORT (got \"%s\")", EnvAPIHost, cleanText(h, 57))
		}
		opts = append([]Option{WithHostHeader(h)}, opts...)
	}
	tok, err := TokenFromEnv()
	if err != nil {
		return nil, err
	}
	return New(base, tok, opts...)
}

// TokenFromEnv returns the API token from SNAG_TOKEN, or, when that is
// unset or blank, from the token file at DefaultTokenPath (see ReadToken).
func TokenFromEnv() (string, error) {
	if tok := strings.TrimSpace(os.Getenv(EnvToken)); tok != "" {
		return tok, nil
	}
	path, err := DefaultTokenPath()
	if err != nil {
		return "", fmt.Errorf("snag client: %s is not set and %w", EnvToken, err)
	}
	tok, err := ReadToken(path)
	if err != nil {
		return "", fmt.Errorf("snag client: %s is not set and %w", EnvToken, err)
	}
	return tok, nil
}

// parseBaseURL validates and normalizes a base URL to scheme://host.
func parseBaseURL(raw string, allowRemote bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("snag client: empty API base URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("snag client: invalid API base URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "http":
	case scheme == "https" && allowRemote:
	default:
		return nil, fmt.Errorf("snag client: API base URL scheme must be http (got %q)", u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, errors.New("snag client: API base URL has no host")
	}
	if u.User != nil {
		return nil, errors.New("snag client: API base URL must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("snag client: API base URL must not contain a query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("snag client: API base URL must not have a path (got %q)", u.Path)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("snag client: API base URL has no host")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("snag client: API base URL has an invalid port %q", p)
		}
	}
	if !allowRemote && !rules.IsLoopbackHost(host) {
		return nil, fmt.Errorf("snag client: refusing non-loopback API host %q (use WithAllowRemote to permit it)", host)
	}
	return &url.URL{Scheme: scheme, Host: u.Host}, nil
}

// dialPinned dials with d, connecting to 127.0.0.1 when the host is
// "localhost". snag binds "localhost" to 127.0.0.1 only (net.Listen uses
// the first IPv4 address of a name), while resolving the name on a
// dual-stack host yields ::1 first: another local user listening on
// [::1] at the API's port would otherwise receive the bearer token. The
// URL, and so the Host header, keeps "localhost".
func dialPinned(d *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, port, err := net.SplitHostPort(address); err == nil && strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
			address = net.JoinHostPort("127.0.0.1", port)
		}
		return d.DialContext(ctx, network, address)
	}
}

// loopbackOnly is a net.Dialer Control function that refuses to connect
// to anything but a loopback IP address.
func loopbackOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("snag client: refusing to dial %q: %w", address, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("snag client: refusing to dial non-loopback address %s (use WithAllowRemote to permit it)", host)
	}
	return nil
}

// validHostHeader reports whether hostport is a Host value the API accepts
// on its own port without --allow-remote-api, as the server's DNS-rebinding
// guard checks it: 127.0.0.1, localhost or [::1] (brackets exactly around
// the IPv6 literal) and a decimal port in 1..65535 without sign or leading
// zero.
func validHostHeader(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || strings.HasPrefix(hostport, "[") != strings.Contains(host, ":") {
		return false
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return false
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// checkToken validates a token without ever including it in the error.
func checkToken(tok string) error {
	if tok == "" {
		return errors.New("snag client: empty API token")
	}
	if len(tok) > MaxTokenBytes {
		return fmt.Errorf("snag client: API token longer than %d bytes", MaxTokenBytes)
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; c <= ' ' || c > '~' {
			return errors.New("snag client: API token must be printable ASCII without spaces")
		}
	}
	return nil
}

// BaseURL returns the normalized base URL, for example
// "http://127.0.0.1:8475".
func (c *Client) BaseURL() string { return c.base.String() }

// String describes the client without its token.
func (c *Client) String() string { return "snag client for " + c.base.String() }

// GoString describes the client without its token (for %#v).
func (c *Client) GoString() string {
	return "&client.Client{base: " + strconv.Quote(c.base.String()) + "}"
}

// Close releases idle connections of the client's own transport. A
// transport supplied with WithHTTPClient is left alone. The Client remains
// usable; Close only frees resources.
func (c *Client) Close() error {
	if c.ownsTr {
		c.hc.CloseIdleConnections()
	}
	return nil
}

// request is one REST call.
type request struct {
	method      string
	path        string
	query       url.Values
	body        []byte
	contentType string
	accept      string
	// stream sends the call without the REST timeout; ctx bounds it.
	stream bool
}

// send performs req and returns the response when its status is 2xx; any
// other status is returned as an *APIError (the body is consumed).
func (c *Client) send(ctx context.Context, req request) (*http.Response, error) {
	if ctx == nil {
		return nil, errors.New("snag client: nil context")
	}
	u := *c.base
	u.Path = req.path
	if len(req.query) > 0 {
		u.RawQuery = req.query.Encode()
	}
	var body io.Reader
	if req.body != nil {
		body = bytes.NewReader(req.body)
	}
	hr, err := http.NewRequestWithContext(ctx, req.method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("snag client: %w", err)
	}
	if c.host != "" {
		hr.Host = c.host
	}
	hr.Header.Set("Authorization", "Bearer "+c.token())
	hr.Header.Set("User-Agent", "snag-client")
	if req.contentType != "" {
		hr.Header.Set("Content-Type", req.contentType)
	}
	accept := req.accept
	if accept == "" {
		accept = "application/json"
	}
	hr.Header.Set("Accept", accept)
	hc := c.hc
	if req.stream {
		hc = c.wsc
	}
	resp, err := hc.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("snag client: %s %s: %w", req.method, req.path, redactURLError(err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer drainClose(resp.Body)
		return nil, newAPIError(resp)
	}
	return resp, nil
}

// redactURLError unwraps a *url.Error so the message does not repeat the
// full URL (the path is already in the caller's message).
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// drainClose discards a bounded remainder of body (so the connection can
// be reused) and closes it.
func drainClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxErrorBodyBytes))
	_ = body.Close()
}

// readAll reads a whole response body, failing when it exceeds the
// client's limit.
func (c *Client) readAll(resp *http.Response) ([]byte, error) {
	defer drainClose(resp.Body)
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxRespLen+1))
	if err != nil {
		return nil, fmt.Errorf("snag client: reading response: %w", err)
	}
	if int64(len(data)) > c.maxRespLen {
		return nil, fmt.Errorf("snag client: response body exceeds %d bytes", c.maxRespLen)
	}
	return data, nil
}

// doRaw performs req and returns the whole 2xx response body.
func (c *Client) doRaw(ctx context.Context, req request) ([]byte, error) {
	resp, err := c.send(ctx, req)
	if err != nil {
		return nil, err
	}
	return c.readAll(resp)
}

// doJSON performs a call with an optional JSON body (in) and decodes the
// 2xx response into out when out is non-nil. Raw bodies ([]byte,
// json.RawMessage) are sent as they are.
func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, in, out any) error {
	req := request{method: method, path: path, query: query}
	if in != nil {
		data, err := encodeBody(in)
		if err != nil {
			return err
		}
		req.body, req.contentType = data, "application/json"
	}
	resp, err := c.send(ctx, req)
	if err != nil {
		return err
	}
	if out == nil {
		drainClose(resp.Body)
		return nil
	}
	data, err := c.readAll(resp)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("snag client: decoding %s %s response: %w", method, path, err)
	}
	return nil
}

// encodeBody returns raw bodies as they are and JSON-encodes anything
// else.
func encodeBody(v any) ([]byte, error) {
	switch b := v.(type) {
	case []byte:
		return b, nil
	case json.RawMessage:
		return b, nil
	case string:
		return []byte(b), nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("snag client: encoding request: %w", err)
	}
	return data, nil
}

// namePath returns prefix + "/" + name after checking that name is a valid
// proxy or rule name, so it never needs escaping and cannot alter the
// path.
func namePath(prefix, kind, name string) (string, error) {
	if !rules.ValidName(name) {
		return "", fmt.Errorf("snag client: %s name %q: %w", kind, name, ErrInvalidName)
	}
	return prefix + "/" + name, nil
}

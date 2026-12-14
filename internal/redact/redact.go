// Package redact decides which header and query parameter names carry
// credentials and strips their values from URLs and query strings, so snag
// never records or reflects them. It imports nothing from snag, so every
// package can use it.
package redact

import (
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// sensitiveExact are header names that are never recorded.
var sensitiveExact = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
}

// sensitiveParts: a header whose lower-cased name contains any of these is
// never recorded.
var sensitiveParts = []string{"token", "secret", "key", "auth", "password"}

// paramParts: a query parameter whose lower-cased name contains any of
// these is sensitive.
var paramParts = []string{"token", "secret", "key", "auth", "password", "session", "credential", "signature"}

// IsSensitiveHeader reports whether a header (HTTP or gRPC metadata) must
// never be recorded. Matching is case-insensitive.
func IsSensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if _, ok := sensitiveExact[n]; ok {
		return true
	}
	return containsAny(n, sensitiveParts)
}

// IsSensitiveParam reports whether a URL query parameter must never be
// recorded or reflected. Matching is case-insensitive.
func IsSensitiveParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return n == "code" || n == "sig" || containsAny(n, paramParts)
}

func containsAny(s string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// RedactedValue replaces every value snag must not record.
const RedactedValue = "[redacted]"

// MaxURLBytes bounds the URL RedactURL accepts; a longer one is replaced
// whole by RedactedValue.
const MaxURLBytes = 64 << 10

// redactedEscaped is RedactedValue as it appears in a query string.
const redactedEscaped = "%5Bredacted%5D"

// harHeaders are the headers a HAR file hides on top of IsSensitiveHeader:
// they name the user or their address, or carry cookies or tokens under
// names IsSensitiveHeader does not cover.
var harHeaders = map[string]struct{}{
	"from":             {},
	"forwarded":        {},
	"x-forwarded-for":  {},
	"x-real-ip":        {},
	"x-client-ip":      {},
	"true-client-ip":   {},
	"cf-connecting-ip": {},
	"cookie2":          {},
	"set-cookie2":      {},
	// Some clients send a bearer token as a WebSocket subprotocol.
	"sec-websocket-protocol": {},
}

// IsSensitiveHARHeader reports whether a header's value must never reach a
// HAR file: IsSensitiveHeader, a header naming the client or its address,
// or one that can carry cookies or tokens. Matching is case-insensitive.
func IsSensitiveHARHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	_, ok := harHeaders[n]
	return ok || IsSensitiveHeader(n) || containsAny(n, harParts)
}

// harParts: a header whose lower-cased name contains any of these is hidden
// in a HAR file (X-Session-Id, X-Hub-Signature, X-Amz-Credential).
var harParts = []string{"session", "credential", "signature"}

// urlHeaders are the headers whose value a HAR file records with the URLs
// in it redacted: one URL, or for link and refresh URLs among other text.
var urlHeaders = map[string]struct{}{
	"location": {}, "content-location": {}, "referer": {}, "x-original-url": {},
	"x-original-uri": {}, "x-rewrite-url": {}, "x-forwarded-uri": {},
	"x-envoy-original-path": {}, "x-request-uri": {}, "destination": {},
	"link": {}, "refresh": {},
}

// IsURLHeader reports whether a header's value carries URLs that a HAR file
// records redacted (RedactURL). Matching is case-insensitive.
func IsURLHeader(name string) bool {
	_, ok := urlHeaders[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// HARHeaderNames returns every header name IsSensitiveHARHeader and
// IsURLHeader match exactly, then one name around each word they match
// inside names, so a guard that must follow them can be tested against
// their current sets.
func HARHeaderNames() (exact, parts []string) {
	for _, m := range []map[string]struct{}{sensitiveExact, harHeaders, urlHeaders} {
		for n := range m {
			exact = append(exact, n)
		}
	}
	for _, p := range slices.Concat(sensitiveParts, harParts) {
		parts = append(parts, "x-"+p+"-z")
	}
	return exact, parts
}

// Pair is one decoded name and value of a query string or form body.
type Pair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RedactURL returns raw without its userinfo and fragment, and with the
// value of every sensitive query parameter (IsSensitiveParam, or extra
// when it is not nil) replaced by RedactedValue. The query is split on
// '&'; a pair whose name does not decode is replaced whole, and so is a
// pair holding several ';'-separated parameters (some servers split on
// ';' too) when any of their names is sensitive or does not decode. A URL
// over MaxURLBytes, that does not parse or is not valid UTF-8 becomes
// RedactedValue. Secrets in the path are not detected.
func RedactURL(raw string, extra func(string) bool) string {
	if len(raw) > MaxURLBytes || !utf8.ValidString(raw) {
		return RedactedValue
	}
	u, err := url.Parse(raw)
	if err != nil {
		return RedactedValue
	}
	if u.Host == "" && browserUserinfo(raw, u.Scheme) {
		return RedactedValue
	}
	u.User = nil
	u.Fragment, u.RawFragment = "", ""
	u.RawQuery = redactRawQuery(u.RawQuery, extra)
	return u.String()
}

// RedactQuery returns the decoded pairs of a raw query string or
// application/x-www-form-urlencoded body, empty pairs skipped, redacted
// exactly as RedactURL redacts a query: a sensitive value is
// RedactedValue, and a pair replaced whole has the name RedactedValue and
// an empty value. A value that does not decode is kept as written.
func RedactQuery(raw string, extra func(string) bool) []Pair {
	var out []Pair
	for p := range strings.SplitSeq(redactRawQuery(raw, extra), "&") {
		if p == "" {
			continue
		}
		name, value, _ := strings.Cut(p, "=")
		name, _ = url.QueryUnescape(name) // redactRawQuery replaced every name that does not decode
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		// Clones, so a pair does not pin the whole query or form it came from.
		out = append(out, Pair{Name: strings.Clone(name), Value: strings.Clone(value)})
	}
	return out
}

// redactRawQuery rewrites a raw query pair by pair, keeping their order and
// encoding (precedent: the session key removal in internal/api).
func redactRawQuery(raw string, extra func(string) bool) string {
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		parts[i] = redactPair(p, extra)
	}
	return strings.Join(parts, "&")
}

func redactPair(p string, extra func(string) bool) string {
	segs := strings.Split(p, ";")
	for _, s := range segs {
		name, _, _ := strings.Cut(s, "=")
		n, err := url.QueryUnescape(name)
		switch {
		case err != nil, len(segs) > 1 && sensitiveParam(n, extra):
			return redactedEscaped
		case sensitiveParam(n, extra):
			return name + "=" + redactedEscaped
		}
	}
	return p
}

func sensitiveParam(name string, extra func(string) bool) bool {
	return IsSensitiveParam(name) || extra != nil && extra(name)
}

// specialSchemes are the schemes whose URLs browsers parse with an
// authority even without "//".
var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true}

// browserUserinfo reports whether raw, which url.Parse read without a host,
// holds userinfo a browser would read: browsers treat '\' as '/' and need
// no "//" after a special scheme, so "http:user:pw@h", "http:\\user:pw@h"
// and "/\\user:pw@h" carry credentials. Fails closed: any '@' before the
// path counts.
func browserUserinfo(raw, scheme string) bool {
	rest := raw
	switch {
	case specialSchemes[scheme]:
		rest = raw[len(scheme)+1:] // url.Parse took the scheme from raw's prefix
	case scheme == "" && len(raw)-len(strings.TrimLeft(raw, `/\`)) >= 2:
	default:
		return false
	}
	rest = strings.TrimLeft(rest, `/\`)
	if i := strings.IndexAny(rest, `/\?#`); i >= 0 {
		rest = rest[:i]
	}
	return strings.Contains(rest, "@")
}

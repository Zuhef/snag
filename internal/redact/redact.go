// Package redact decides which header and query parameter names carry
// credentials, so snag never records or reflects their values. It imports
// nothing from snag, so every package can use it.
package redact

import "strings"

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

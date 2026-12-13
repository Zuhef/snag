package redact

import "testing"

func TestIsSensitiveHeader(t *testing.T) {
	for _, h := range []string{
		"Authorization", "proxy-authorization", "Cookie", "Set-Cookie", "X-API-KEY",
		"X-Auth-Token", "x-csrf-token", "x-xsrf-token", "x-session-token", "WWW-Authenticate",
		"Proxy-Authenticate", "X-Client-Secret", "X-Password", "  authorization  ", "grpc-auth-bin",
	} {
		if !IsSensitiveHeader(h) {
			t.Errorf("IsSensitiveHeader(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"Content-Type", "Accept", "X-Request-Id", "Host", "te", ""} {
		if IsSensitiveHeader(h) {
			t.Errorf("IsSensitiveHeader(%q) = true, want false", h)
		}
	}
}

func TestIsSensitiveParam(t *testing.T) {
	for _, p := range []string{
		"access_token", "api_key", "api-key", "apikey", "auth", "client_secret", "code",
		"id_token", "key", "password", "refresh_token", "secret", "sig", "signature", "token",
		"x-amz-credential", "x-amz-security-token", "x-amz-signature", "x-goog-credential",
		"x-goog-signature", "SESSION_ID", "Code", " sig ",
	} {
		if !IsSensitiveParam(p) {
			t.Errorf("IsSensitiveParam(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"page", "q", "id", "sort", "codec", "sight", "zipcode", ""} {
		if IsSensitiveParam(p) {
			t.Errorf("IsSensitiveParam(%q) = true, want false", p)
		}
	}
}

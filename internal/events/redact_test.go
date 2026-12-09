package events

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIsSensitiveHeader(t *testing.T) {
	sensitive := []string{
		"Authorization", "authorization", "AUTHORIZATION",
		"Proxy-Authorization", "proxy-authorization",
		"Cookie", "COOKIE", "Set-Cookie", "set-cookie",
		"X-Api-Key", "x-api-key", "X-API-KEY",
		// substring rules
		"X-Auth-Token", "x-csrf-token", "TOKEN", "Refresh-Token",
		"X-Client-Secret", "SECRET", "My-Secret-Thing",
		"X-Key", "Api-Key-Id", "keyring", "MONKEY",
		"X-Auth", "WWW-Authenticate", "oauth-state",
		"X-Password", "db-PASSWORD-hint",
		"  authorization  ",
		"grpc-auth-bin",
	}
	for _, h := range sensitive {
		if !IsSensitiveHeader(h) {
			t.Errorf("IsSensitiveHeader(%q) = false, want true", h)
		}
	}
	safe := []string{"Content-Type", "Accept", "User-Agent", "X-Request-Id", "Host", "grpc-timeout", "te", ""}
	for _, h := range safe {
		if IsSensitiveHeader(h) {
			t.Errorf("IsSensitiveHeader(%q) = true, want false", h)
		}
	}
}

func TestRedactHeadersDoesNotMutate(t *testing.T) {
	in := http.Header{
		"Authorization": {"Bearer abc"},
		"Cookie":        {"a=1", "b=2"},
		"X-Api-Key":     {"k"},
		"X-Auth-Token":  {"t"},
		"Content-Type":  {"application/json"},
		"Accept":        {"a", "b"},
	}
	orig := http.Header{}
	for k, v := range in {
		orig[k] = append([]string(nil), v...)
	}
	out := RedactHeaders(in)
	if !reflect.DeepEqual(in, orig) {
		t.Fatalf("input mutated: %v", in)
	}
	for _, k := range []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token"} {
		if got := out[k]; len(got) != 1 || got[0] != RedactedValue {
			t.Errorf("%s = %v, want redacted", k, got)
		}
	}
	if out.Get("Content-Type") != "application/json" || len(out["Accept"]) != 2 {
		t.Errorf("non-sensitive headers changed: %v", out)
	}
	// The copy's slices must not alias the input.
	out["Accept"][0] = "changed"
	if in["Accept"][0] != "a" {
		t.Fatal("output aliases input slices")
	}
	if got := RedactHeaders(nil); got == nil || len(got) != 0 {
		t.Fatalf("RedactHeaders(nil) = %v", got)
	}
}

func TestFormatHeaders(t *testing.T) {
	h := http.Header{
		"X-B":           {"2"},
		"Authorization": {"Bearer secret-value"},
		"X-A":           {"1", "1b"},
		"Set-Cookie":    {"sid=xyz"},
	}
	got := FormatHeaders(h)
	want := "Authorization: [redacted]; Set-Cookie: [redacted]; X-A: 1, 1b; X-B: 2"
	if got != want {
		t.Fatalf("FormatHeaders = %q, want %q", got, want)
	}
	if strings.Contains(got, "secret-value") || strings.Contains(got, "xyz") {
		t.Fatal("secret leaked")
	}
	if FormatHeaders(nil) != "" {
		t.Fatal("empty header should format as empty string")
	}
}

func TestStripQuery(t *testing.T) {
	cases := map[string]string{
		"/a/b?x=1":       "/a/b",
		"/a/b#frag":      "/a/b",
		"/a?x=1#f":       "/a",
		"/a#f?x":         "/a",
		"/plain":         "/plain",
		"":               "",
		"?token=secret":  "",
		"/p?":            "/p",
		"/ünï?q=ç":       "/ünï",
		"/a/b;c=d?e=f&g": "/a/b;c=d",
	}
	for in, want := range cases {
		if got := StripQuery(in); got != want {
			t.Errorf("StripQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncateDetail(t *testing.T) {
	t.Run("short unchanged", func(t *testing.T) {
		for _, s := range []string{"", "hello", "tab\tkept", "héllo wörld ✓"} {
			if got := TruncateDetail(s); got != s {
				t.Errorf("TruncateDetail(%q) = %q", s, got)
			}
		}
	})
	t.Run("exact limit", func(t *testing.T) {
		s := strings.Repeat("a", MaxDetailBytes)
		if got := TruncateDetail(s); got != s {
			t.Fatalf("exactly %d bytes must be unchanged, got len %d", MaxDetailBytes, len(got))
		}
		s += "b"
		got := TruncateDetail(s)
		if len(got) > MaxDetailBytes || !strings.HasSuffix(got, "…") {
			t.Fatalf("over limit: len %d, suffix %q", len(got), got[len(got)-4:])
		}
		if want := strings.Repeat("a", MaxDetailBytes-len("…")) + "…"; got != want {
			t.Fatalf("got len %d, want len %d", len(got), len(want))
		}
	})
	t.Run("utf8 boundaries", func(t *testing.T) {
		for _, unit := range []string{"é", "✓", "😀"} { // 2, 3, 4 bytes
			for pad := 0; pad < 4; pad++ {
				s := strings.Repeat("x", pad) + strings.Repeat(unit, MaxDetailBytes)
				got := TruncateDetail(s)
				if !utf8.ValidString(got) {
					t.Fatalf("unit %q pad %d: invalid UTF-8", unit, pad)
				}
				if len(got) > MaxDetailBytes {
					t.Fatalf("unit %q pad %d: len %d", unit, pad, len(got))
				}
				if !strings.HasSuffix(got, "…") {
					t.Fatalf("unit %q pad %d: no ellipsis", unit, pad)
				}
				body := strings.TrimSuffix(got, "…")
				if strings.Trim(body[pad:], unit) != "" {
					t.Fatalf("unit %q pad %d: split rune in %q", unit, pad, body)
				}
			}
		}
	})
	t.Run("control chars", func(t *testing.T) {
		got := TruncateDetail("a\nb\rc\x00d\x1be\x7ff\tg\u0085h\u009bi")
		want := "a b c d e f\tg h i"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("invalid utf8", func(t *testing.T) {
		got := TruncateDetail("ok\xff\xfeend")
		if got != "ok��end" {
			t.Fatalf("got %q", got)
		}
		// Expansion of invalid bytes must still respect the limit.
		got = TruncateDetail(strings.Repeat("\xff", MaxDetailBytes))
		if len(got) > MaxDetailBytes || !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
			t.Fatalf("len %d valid %v", len(got), utf8.ValidString(got))
		}
	})
	t.Run("tiny limits", func(t *testing.T) {
		for max := 0; max < 6; max++ {
			got := truncateClean("abcdefgh", max)
			if len(got) > max {
				t.Fatalf("max %d: %q", max, got)
			}
		}
	})
}

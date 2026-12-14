package redact

import (
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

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

func TestIsSensitiveHARHeader(t *testing.T) {
	for _, h := range []string{
		// The headers Dev Proxy hides in its HAR files.
		"authorization", "cookie", "from", "proxy-authenticate", "proxy-authorization",
		"set-cookie", "www-authenticate", "x-api-key", "x-auth-token", "x-csrf-token",
		"x-forwarded-for", "x-real-ip", "x-session-token", "x-xsrf-token",
		// Client addresses.
		"Forwarded", "X-Client-IP", "True-Client-IP", "CF-Connecting-IP", " From ",
		// Cookies and tokens under other names.
		"Set-Cookie2", "Cookie2", "Sec-WebSocket-Protocol",
		// Names IsSensitiveParam already hides as parameters.
		"X-Session-Id", "X-Hub-Signature-256", "X-Amz-Signature", "X-Amz-Credential",
	} {
		if !IsSensitiveHARHeader(h) {
			t.Errorf("IsSensitiveHARHeader(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"Content-Type", "Accept", "Host", "X-Forwarded-Proto", ""} {
		if IsSensitiveHARHeader(h) {
			t.Errorf("IsSensitiveHARHeader(%q) = true, want false", h)
		}
	}
	// Events and mock templates keep their narrower list.
	if IsSensitiveHeader("x-forwarded-for") || IsSensitiveHeader("from") || IsSensitiveHeader("set-cookie2") || IsSensitiveHeader("sec-websocket-protocol") || IsSensitiveHeader("x-session-id") {
		t.Error("IsSensitiveHeader widened")
	}
}

func TestRedactURL(t *testing.T) {
	long := "http://h/?" + strings.Repeat("a", MaxURLBytes)
	for _, tc := range []struct{ in, want string }{
		{"http://h/p?q=1&token=abc", "http://h/p?q=1&token=%5Bredacted%5D"},
		{"http://user:pw@h/p?q=1#frag", "http://h/p?q=1"},
		{"http://h/p?token=a&token=b&Token=c", "http://h/p?token=%5Bredacted%5D&token=%5Bredacted%5D&Token=%5Bredacted%5D"},
		{"http://h/p?tok%65n=abc&q=%zz", "http://h/p?tok%65n=%5Bredacted%5D&q=%zz"},
		{"http://h/p?%zz=abc&q=1", "http://h/p?%5Bredacted%5D&q=1"},
		{"http://h/p?token=&key", "http://h/p?token=%5Bredacted%5D&key=%5Bredacted%5D"},
		{"http://h/p?a=1&&b", "http://h/p?a=1&&b"},
		{"http://h/p?a=1;token=s&b=2", "http://h/p?%5Bredacted%5D&b=2"},
		{"http://h/p?a=1;%zz=s", "http://h/p?%5Bredacted%5D"},
		{"http://h/p?a=1;b=2", "http://h/p?a=1;b=2"},
		{"http://h/p?q", "http://h/p?q"},
		{"mailto:someone@example.com?api_key=s", "mailto:someone@example.com?api_key=%5Bredacted%5D"},
		{"/rel/path?sig=s", "/rel/path?sig=%5Bredacted%5D"},
		{"http://h/token/abc", "http://h/token/abc"},
		{"http://h/%zz", RedactedValue},
		{"http://h/p?a=\xff", RedactedValue},
		{long, RedactedValue},
		{"", ""},
		// Userinfo browsers read where url.Parse finds no host.
		{"http:user:pw5ecret@host/x?q=1", RedactedValue},
		{"https:user:pw5ecret@host", RedactedValue},
		{"http:/user:pw5ecret@host/x", RedactedValue},
		{`http:\\user:pw5ecret@host/x`, RedactedValue},
		{`/\user:pw5ecret@host/x`, RedactedValue},
		{`\\user:pw5ecret@host/x`, RedactedValue},
		{"http://user:pw@/x", RedactedValue},
		{"/users/@me?x=a@b", "/users/@me?x=a@b"},
		{"http://h/@me", "http://h/@me"},
		{"http:/p/a@b", "http:/p/a@b"},
	} {
		if got := RedactURL(tc.in, nil); got != tc.want {
			t.Errorf("RedactURL(%.60q) = %.80q, want %q", tc.in, got, tc.want)
		}
	}
	if got := RedactURL("http://h/?a="+strings.Repeat("b", MaxURLBytes-len("http://h/?a=")), nil); got == RedactedValue {
		t.Error("a URL of exactly MaxURLBytes was refused")
	}
	extra := func(n string) bool { return n == "user" }
	if got := RedactURL("http://h/p?user=bob&q=1", extra); got != "http://h/p?user=%5Bredacted%5D&q=1" {
		t.Errorf("extra name kept: %q", got)
	}
}

func TestRedactQuery(t *testing.T) {
	got := RedactQuery("q=a+b%21&token=s&&%zz=x&a=1;key=2&v=%zz&empty", nil)
	want := []Pair{
		{"q", "a b!"}, {"token", RedactedValue}, {RedactedValue, ""},
		{RedactedValue, ""}, {"v", "%zz"}, {"empty", ""},
	}
	if !slices.Equal(got, want) {
		t.Errorf("RedactQuery = %q, want %q", got, want)
	}
	if got := RedactQuery("user=bob", func(n string) bool { return n == "user" }); !slices.Equal(got, []Pair{{"user", RedactedValue}}) {
		t.Errorf("extra name kept: %q", got)
	}
	if got := RedactQuery("", nil); got != nil {
		t.Errorf("RedactQuery(\"\") = %q", got)
	}
}

// TestRedactQueryDetached: pairs do not pin the query they were cut from.
func TestRedactQueryDetached(t *testing.T) {
	raw := "a=b&c=" + strings.Repeat("%41", 1<<20)
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	var kept []Pair
	for range 8 {
		kept = append(kept, RedactQuery(raw, nil)[0])
	}
	if grew := heap() - before; grew > 1<<20 {
		t.Errorf("%d one-byte pairs hold %d bytes", len(kept), grew)
	}
	runtime.KeepAlive(kept)
}

// FuzzRedactURL checks that RedactURL never panics, always returns valid
// UTF-8 and never keeps the value of a sensitive parameter, whether the
// query is split on '&' or ';'.
func FuzzRedactURL(f *testing.F) {
	for _, s := range []string{
		"http://u:p@h/p?q=1&token=secret#frag", "http://h/?a=1;token=secret", "http://h/?%zz=secret",
		"http://h/?tok%65n=secret", "mailto:x?key=secret", "?code=secret&code=other", "http://h/p?a&&b=",
		"http://h/%zz", "http://h/?a=\xff", "http://h/?api_key=s%3Bcret;x=1",
		"http:u:secret@h/x", `http:\\u:secret@h`, `/\u:secret@h`, "http:/u:secret@h",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		out := RedactURL(raw, nil)
		if !utf8.ValidString(out) {
			t.Fatalf("RedactURL(%q) = %q: invalid UTF-8", raw, out)
		}
		u, err := url.Parse(raw)
		if err != nil || out == RedactedValue {
			return
		}
		if o, err := url.Parse(out); err == nil && o.User != nil {
			t.Fatalf("RedactURL(%q) = %q keeps userinfo", raw, out)
		}
		// What the result may legitimately contain: everything but the query,
		// the marker, and every parameter whose name is not sensitive.
		p := *u
		p.User, p.RawQuery, p.Fragment, p.RawFragment = nil, "", "", ""
		kept := []string{p.String(), redactedEscaped}
		var secrets []string
		for pair := range strings.SplitSeq(u.RawQuery, "&") {
			for seg := range strings.SplitSeq(pair, ";") {
				name, value, _ := strings.Cut(seg, "=")
				if n, err := url.QueryUnescape(name); err != nil || !IsSensitiveParam(n) {
					kept = append(kept, seg)
					continue
				}
				kept = append(kept, name+"="+redactedEscaped)
				secrets = append(secrets, value)
			}
		}
		for _, s := range secrets {
			// A value holding '?' could match across the start of the query.
			if len(s) < 4 || strings.Contains(s, "?") || slices.ContainsFunc(kept, func(k string) bool { return strings.Contains(k, s) }) {
				continue
			}
			if strings.Contains(out, s) {
				t.Fatalf("RedactURL(%q) = %q keeps %q", raw, out, s)
			}
		}
	})
}

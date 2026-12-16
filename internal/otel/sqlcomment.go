package otel

import "strings"

// Bounds on the work TraceparentFromSQL does, whatever the statement size.
const (
	sqlTrimMax   = 256  // trailing whitespace and ';' skipped
	sqlWindowMax = 1024 // the comment must start within this many bytes of the end
	sqlPairsMax  = 16
	sqlKeyMax    = 64 // decoded
	sqlValueMax  = 512
)

// TraceparentFromSQL returns the traceparent of a sqlcommenter comment
// (/*key='value',...*/) that ends sql, ignoring trailing whitespace and
// ';'. Keys and values are percent-decoded and values may hold \'. Any
// grammar error, a comment nested in an unclosed one, two traceparent
// keys or an invalid traceparent means no match. It reads at most the
// last sqlTrimMax+sqlWindowMax bytes and never changes the statement.
func TraceparentFromSQL(sql string) (SpanContext, bool) {
	end := len(sql)
	for end > 0 && len(sql)-end < sqlTrimMax && isSQLTrail(sql[end-1]) {
		end--
	}
	if end > 0 && isSQLTrail(sql[end-1]) {
		return SpanContext{}, false
	}
	s := sql[max(0, end-sqlWindowMax):end]
	if !strings.HasSuffix(s, "*/") {
		return SpanContext{}, false
	}
	start := strings.LastIndex(s[:len(s)-2], "/*")
	if start < 0 {
		return SpanContext{}, false
	}
	// An earlier comment still open at start (in the window) nests this
	// one. The closer is looked for after the opener, so "/*/" stays open.
	// Known limit: an unclosed /* before the window goes unseen (such a
	// statement is a syntax error in Postgres and one comment in MySQL),
	// and a /* inside a string literal or a -- comment in the window is
	// taken for an opener, so that statement starts a new trace; scan and
	// lex the statement only if a client is found relying on either.
	if o := strings.LastIndex(s[:start], "/*"); o >= 0 && !strings.Contains(s[o+2:start], "*/") {
		return SpanContext{}, false
	}
	body := s[start+2 : len(s)-2]
	if strings.Contains(body, "*/") {
		return SpanContext{}, false
	}
	var keyBuf [sqlKeyMax]byte
	var valBuf [sqlValueMax]byte
	var sc SpanContext
	found := false
	for pairs := 1; ; pairs++ {
		eq := strings.IndexByte(body, '=')
		if pairs > sqlPairsMax || eq <= 0 || eq+1 >= len(body) || body[eq+1] != '\'' {
			return SpanContext{}, false
		}
		key, ok := sqlDecode(keyBuf[:0], body[:eq])
		if !ok {
			return SpanContext{}, false
		}
		body = body[eq+2:]
		i := 0
		for ; i < len(body) && body[i] != '\''; i++ {
			if body[i] == '\\' && i+1 < len(body) && body[i+1] == '\'' {
				i++
			}
		}
		if i == len(body) {
			return SpanContext{}, false
		}
		val, ok := sqlDecode(valBuf[:0], body[:i])
		if !ok {
			return SpanContext{}, false
		}
		if string(key) == "traceparent" {
			var res Result
			if sc, res = parseTraceparent(val); found || res != Valid {
				return SpanContext{}, false
			}
			found = true
		}
		body = body[i+1:]
		if body == "" {
			return sc, found
		}
		if body[0] != ',' {
			return SpanContext{}, false
		}
		body = body[1:]
	}
}

func isSQLTrail(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' || c == ';'
}

// sqlDecode appends s to dst with \' unescaped and %XX decoded. It fails
// on a malformed escape or when the result outgrows cap(dst).
func sqlDecode(dst []byte, s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && s[i+1] == '\'':
			i++
			c = '\''
		case c == '%':
			if i+2 >= len(s) {
				return nil, false
			}
			h, ok1 := unhexAny(s[i+1])
			l, ok2 := unhexAny(s[i+2])
			if !ok1 || !ok2 {
				return nil, false
			}
			i += 2
			c = h<<4 | l
		}
		if len(dst) == cap(dst) {
			return nil, false
		}
		dst = append(dst, c)
	}
	return dst, true
}

// unhexAny decodes a hex digit of either case, as percent-encoding allows.
func unhexAny(c byte) (byte, bool) {
	if 'A' <= c && c <= 'F' {
		c += 'a' - 'A'
	}
	return unhex(c)
}

// Package mysql lexes MySQL and MariaDB statement text into a literal-free
// form for logs (Normalize) and route keys (Fingerprint), and classifies a
// statement by its transaction effect (Classify). One lexer serves all
// three.
//
// The lexer fails closed: wherever the server could read a literal that a
// plain scan would show, everything from that point to the end of the
// statement becomes a single ?. That covers:
//
//   - a backslash inside a quoted literal (its end depends on
//     NO_BACKSLASH_ESCAPES), from the literal's opening quote;
//   - any byte >= 0x80, from the start of the token or comment holding it:
//     in gbk, big5, sjis, cp932 and gb18030 a trail byte can be a backtick
//     or a backslash, and the client's character set is not visible here;
//   - "--" followed by a byte >= 0x80, or by ';' and then only ';',
//     whitespace and bytes >= 0x80 to the end, from the "--": some client
//     charsets read that byte as a space or control character, and the
//     server strips trailing ';' and charset whitespace before lexing, so
//     it may see a line comment;
//   - an executable comment (/*! */, MariaDB /*M! */) or optimizer hint
//     (/*+ */) whose text before the first */ holds a quote, backtick,
//     backslash, [, #, -- or /*, or ends in / (which forms a /* with the
//     terminator's *), or holds anything that fails closed when lexed as
//     code (below): the server may lex its body as code (so a */ inside a
//     literal or identifier does not end it) or skip it with one level of
//     nesting, and either reading can put a literal where a plain scan
//     resumes;
//   - a number with a '.' then e or E and no exponent digits: mysqld reads
//     the e, a sign and the next byte (even a - of --, or the * of */) as
//     one token;
//   - a [ outside a literal, identifier or comment: under MariaDB's
//     sql_mode=MSSQL [...] is an identifier, so a quote inside it opens no
//     literal (elsewhere a syntax error, or an identifier letter under swe7);
//   - one of @[\]^`{|}~ right after the word after an @: under SET NAMES
//     swe7 they are letters, the server reads them as part of the variable
//     or host name and a backtick among them opens no identifier;
//   - an unterminated literal or backtick identifier.
//
// Like mysqld's digest, the word after @ (a user variable or an unquoted
// host) becomes ?.
//
// Output is printable ASCII, apart from the closing … of a cut Normalize
// result: control bytes and DEL act as whitespace, and inside a backtick
// identifier they become spaces.
package mysql

import "strings"

// Statement classes returned by Classify.
const (
	Commit       = "commit"       // COMMIT
	Implicit     = "implicit"     // a statement that commits implicitly
	Other        = "other"        // anything else
	Unclassified = "unclassified" // empty, not lexable, hidden behind an executable comment, run by a wrapper, or not one statement
)

// maxFingerprint bounds the length of a Fingerprint.
const maxFingerprint = 256

type kind uint8

const (
	tEOF   kind = iota
	tWord       // unquoted identifier or keyword
	tIdent      // backtick identifier, backticks included
	tLit        // string or number literal
	tPunct      // any other single byte
	tExec       // executable comment, dropped whole
	tRest       // fail closed: the rest of the statement
)

type lexer struct {
	s     string
	i     int
	space bool // whitespace or a comment came before the token
	fold  bool // read 0X and 0B like 0x and 0b, so a lowercased result lexes the same
}

func (l *lexer) at(i int) byte {
	if i < len(l.s) {
		return l.s[i]
	}
	return 0
}

func isSpace(c byte) bool { return c <= ' ' || c == 0x7f }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHex(c byte) bool   { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// isWord reports the bytes the server reads as part of an identifier.
func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '_' || c == '$' || c >= 0x80
}

// isHost reports the bytes every character set reads as part of the word
// after @.
func isHost(c byte) bool { return isWord(c) && c < 0x80 || c == '.' }

func hasHigh(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// trailing reports whether s holds only ';', whitespace and bytes >= 0x80,
// all of which the server may strip from the end of a statement.
func trailing(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ';' && !isSpace(c) && c < 0x80 {
			return false
		}
	}
	return true
}

// next returns the next token and its text. After tRest and tEOF it keeps
// returning tEOF.
func (l *lexer) next() (kind, string) {
	s := l.s
	for l.i < len(s) {
		c := s[l.i]
		switch {
		case isSpace(c):
			l.space = true
			l.i++
		case c == '-' && l.at(l.i+1) == '-' && (l.at(l.i+2) >= 0x80 || l.at(l.i+2) == ';' && trailing(s[l.i+2:])):
			// The server drops trailing ';' and charset whitespace (which can
			// include bytes >= 0x80) before lexing, and in some client charsets
			// a byte >= 0x80 is a space or control character: either can make
			// "--" a comment.
			return l.rest()
		case c == '#', c == '-' && l.at(l.i+1) == '-' && isSpace(l.at(l.i+2)):
			// Line comments end at \n only; \r does not end them.
			end := strings.IndexByte(s[l.i:], '\n')
			if end < 0 {
				end = len(s) - l.i
			}
			if hasHigh(s[l.i : l.i+end]) {
				return l.rest()
			}
			l.i += end
			l.space = true
		case c == '/' && l.at(l.i+1) == '*':
			switch l.comment() {
			case tRest:
				return tRest, "?"
			case tExec:
				return tExec, ""
			}
		default:
			return l.token()
		}
	}
	return tEOF, ""
}

func (l *lexer) rest() (kind, string) {
	l.i = len(l.s)
	return tRest, "?"
}

// failsClosed reports whether s, lexed as code, fails closed.
func failsClosed(s string) bool {
	l := lexer{s: s}
	for {
		switch k, _ := l.next(); k {
		case tRest:
			return true
		case tEOF:
			return false
		}
	}
}

// comment skips the block comment at l.i and returns tExec for an
// executable comment, tRest when it must fail closed, and tEOF otherwise.
func (l *lexer) comment() kind {
	s := l.s
	body := l.i + 2
	exec := l.at(body) == '!' || l.at(body) == 'M' && l.at(body+1) == '!'
	hint := l.at(body) == '+'
	text := s[body:]
	l.i = len(s)
	if end := strings.Index(text, "*/"); end >= 0 {
		text = text[:end]
		l.i = body + end + 2
	}
	l.space = true
	switch {
	case hasHigh(text) || (exec || hint) && (strings.ContainsAny(text, "'\"`\\#[") ||
		strings.Contains(text, "--") || strings.Contains(text, "/*") || strings.HasSuffix(text, "/") || failsClosed(text)):
		l.i = len(s)
		return tRest
	case exec:
		return tExec
	}
	return tEOF
}

func (l *lexer) token() (kind, string) {
	s, i := l.s, l.i
	c := s[i]
	switch {
	case c >= 0x80, c == '[':
		return l.rest()
	case c == '\'' || c == '"':
		return l.str(i)
	case c == '`':
		return l.backtick()
	case c == '@':
		return l.user(i)
	case isDigit(c), c == '.' && isDigit(l.at(i+1)):
		return l.number()
	case isWord(c):
		return l.word(i)
	}
	l.i++
	return tPunct, s[i : i+1]
}

// user lexes the @ at i and the word after it.
func (l *lexer) user(i int) (kind, string) {
	s := l.s
	switch l.at(i + 1) {
	case '@':
		l.i = i + 2
		return tPunct, "@@"
	case '\'', '"', '`':
		l.i = i + 1
		return tPunct, "@"
	}
	j := i + 1
	for j < len(s) && isHost(s[j]) {
		j++
	}
	if strings.IndexByte("@[\\]^`{|}~", l.at(j)) >= 0 {
		return l.rest()
	}
	l.i = j
	if j == i+1 {
		return tPunct, "@"
	}
	return tLit, "@?"
}

// str lexes the quoted literal whose opening quote is at q.
func (l *lexer) str(q int) (kind, string) {
	s := l.s
	quote := s[q]
	for j := q + 1; j < len(s); j++ {
		switch c := s[j]; {
		case c == '\\' || c >= 0x80:
			return l.rest()
		case c == quote && l.at(j+1) == quote:
			j++
		case c == quote:
			l.i = j + 1
			return tLit, "?"
		}
	}
	return l.rest()
}

// backtick lexes a backtick identifier, keeping doubled backticks; the
// writer turns its control bytes into spaces.
func (l *lexer) backtick() (kind, string) {
	s := l.s
	start := l.i
	for j := start + 1; j < len(s); j++ {
		switch c := s[j]; {
		case c >= 0x80:
			return l.rest()
		case c == '`' && l.at(j+1) == '`':
			j++
		case c == '`':
			l.i = j + 1
			return tIdent, s[start:l.i]
		}
	}
	return l.rest()
}

// number lexes a numeric literal the way the server does, or hands an
// identifier that starts with digits (1abc, 0x4g) to word.
func (l *lexer) number() (kind, string) {
	s, i := l.s, l.i
	digits := func(j int, ok func(byte) bool) int {
		for j < len(s) && ok(s[j]) {
			j++
		}
		return j
	}
	exponent := func(j int) int {
		if c := l.at(j); c == 'e' || c == 'E' {
			if isDigit(l.at(j + 1)) {
				return digits(j+1, isDigit)
			}
			if c := l.at(j + 1); (c == '+' || c == '-') && isDigit(l.at(j+2)) {
				return digits(j+2, isDigit)
			}
		}
		return j
	}
	lit := func(j int) (kind, string) { l.i = j; return tLit, "?" }
	if c := l.at(i + 1); s[i] == '0' && (c == 'x' || c == 'b' || l.fold && (c == 'X' || c == 'B')) {
		ok := isHex
		if c == 'b' || c == 'B' {
			ok = func(c byte) bool { return c == '0' || c == '1' }
		}
		if j := digits(i+2, ok); j > i+2 && !isWord(l.at(j)) {
			return lit(j)
		}
	}
	j := digits(i, isDigit)
	if !isWord(l.at(j)) {
		if l.at(j) == '.' {
			j = digits(j+1, isDigit)
			if c := l.at(j); (c == 'e' || c == 'E') && exponent(j) == j {
				return l.rest() // mysqld reads e, a sign and the next byte as one token
			}
		}
		return lit(exponent(j))
	}
	if e := exponent(j); e != j {
		return lit(e)
	}
	return l.word(i)
}

// word lexes an unquoted identifier or keyword starting at i, and a
// string with an introducer (_charset, N, X, B).
func (l *lexer) word(i int) (kind, string) {
	s := l.s
	j := i
	for j < len(s) && isWord(s[j]) {
		if s[j] >= 0x80 {
			return l.rest()
		}
		j++
	}
	w := s[i:j]
	if q := l.at(j); (q == '\'' || q == '"') && (w[0] == '_' || len(w) == 1 && strings.ContainsRune("nNxXbB", rune(w[0]))) {
		return l.str(j)
	}
	l.i = j
	return tWord, w
}

// writer collects tokens. With whole set it leaves out a token that does
// not fit in max bytes; otherwise it stops once the output exceeds max
// (max <= 0: no limit).
type writer struct {
	b     []byte
	max   int
	whole bool
	lower bool
	full  bool
}

func (w *writer) add(space bool, tok string) {
	// Two adjacent minus signs would read back as a comment.
	sep := space && len(w.b) > 0 || tok[0] == '-' && len(w.b) > 0 && w.b[len(w.b)-1] == '-'
	n := len(tok)
	if sep {
		n++
	}
	if w.whole && len(w.b)+n > w.max {
		w.full = true
		return
	}
	if sep {
		w.b = append(w.b, ' ')
	}
	// Copy at most one byte past max, so a huge token costs O(max).
	if room := max(w.max+1-len(w.b), 0); w.max > 0 && len(tok) > room {
		tok = tok[:room]
	}
	for k := 0; k < len(tok); k++ {
		c := tok[k]
		switch {
		case c < ' ' || c == 0x7f: // only a backtick identifier holds these
			c = ' '
		case w.lower && c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		w.b = append(w.b, c)
	}
	w.full = w.max > 0 && len(w.b) > w.max
}

func (w *writer) run(sql string) {
	l := lexer{s: sql, fold: w.lower}
	for !w.full {
		k, tok := l.next()
		switch k {
		case tEOF:
			return
		case tExec:
			continue
		}
		w.add(l.space, tok)
		l.space = false
	}
}

// Normalize returns sql with literals replaced by ?, comments removed and
// whitespace collapsed. When max > 0 the result is at most max runes; a cut
// result ends in "…". It never panics, stops at the token that reaches the
// limit (still read to its end to know how it ends) and copies at most
// max+1 bytes.
func Normalize(sql string, max int) string {
	w := writer{max: max}
	w.run(sql)
	if !w.full {
		return string(w.b)
	}
	return strings.TrimRight(string(w.b[:max-1]), " ") + "…"
}

// Fingerprint returns the lowercase normalized form of sql, at most 256
// bytes of whole tokens, for use as a route key. Unlike Normalize it also
// reads the 0X and 0B prefixes as hex and bit literals, so that a
// lowercased result fingerprints the same: Fingerprint of a fingerprint is
// the same fingerprint.
func Fingerprint(sql string) string {
	w := writer{max: maxFingerprint, whole: true, lower: true}
	w.run(sql)
	return string(w.b)
}

// Classify returns the transaction class of the first statement in sql,
// read from its first keywords after whitespace and ordinary comments:
// Commit, Implicit (a statement that commits implicitly whatever the
// session state, on every server that accepts it), Other (a statement that
// commits nothing before it runs, on every server that accepts it; a
// commit inside what it runs, as in CALL, does not count) or Unclassified.
// A statement that commits up front on one server and not on another is
// Unclassified.
// An executable comment before the class is known, an empty first
// statement, text that fails closed before the class is known or a wrapper
// that runs another statement (EXECUTE, EXECUTE IMMEDIATE, MariaDB SET
// STATEMENT ... FOR) gives Unclassified, since any of them can hide what
// the server runs. Commit and Implicit need more: the whole text must lex
// as one statement, with no executable comment and nothing that fails
// closed anywhere, and only whitespace and ordinary comments after its
// first ';'; otherwise the result is Unclassified.
func Classify(sql string) string {
	c := classify(sql)
	if (c == Commit || c == Implicit) && !oneStatement(sql) {
		return Unclassified
	}
	return c
}

// oneStatement reports whether sql lexes as one statement with nothing
// hidden: no executable comment, nothing that fails closed and no token
// after the first ';'.
func oneStatement(sql string) bool {
	l := lexer{s: sql}
	end := false
	for {
		switch k, w := l.next(); {
		case k == tEOF:
			return true
		case k == tExec, k == tRest, end:
			return false
		case w == ";":
			end = true
		}
	}
}

func classify(sql string) string {
	l := lexer{s: sql}
	hidden := false
	// key returns the next keyword upper-cased, ";" at the end of the
	// statement and "" once something hides the rest.
	key := func() string {
		if hidden {
			return ""
		}
		switch k, w := l.next(); k {
		case tExec, tRest:
			hidden = true
			return ""
		case tWord:
			// No keyword is this long, so a huge word is not copied whole.
			return strings.ToUpper(w[:min(len(w), 32)])
		case tEOF:
			return ";"
		default:
			return w
		}
	}
	class := func(c string) string {
		if hidden {
			return Unclassified
		}
		return c
	}
	switch key() {
	case "", ";":
		return Unclassified
	case "COMMIT":
		return Commit
	case "EXECUTE": // the statement it runs is not in the text
		return Unclassified
	case "ALTER", "RENAME", "TRUNCATE", "GRANT", "REVOKE", "INSTALL", "UNINSTALL",
		"OPTIMIZE", "REPAIR", "CHECK", "FLUSH", "IMPORT", "BACKUP":
		return Implicit
	case "CHANGE":
		// Only mysqld has CHANGE REPLICATION. CHANGE MASTER commits on mysqld, not on MariaDB.
		if key() == "REPLICATION" {
			return Implicit
		}
		return Unclassified
	case "CACHE": // CACHE INDEX: commits on mysqld, not on MariaDB
		return Unclassified
	case "LOAD":
		if key() == "INDEX" { // commits on mysqld, not on MariaDB
			return Unclassified
		}
		return class(Other)
	case "STOP":
		switch key() {
		case "REPLICA", "SLAVE": // commits on mysqld, not on MariaDB
			return Unclassified
		}
		return class(Other)
	case "CLONE":
		// Only the forms probed to commit; anything else stays Other.
		switch key() {
		case "LOCAL", "INSTANCE":
			return Implicit
		}
		return class(Other)
	case "LOCK":
		// Not LOCK INSTANCE FOR BACKUP, which commits nothing.
		switch key() {
		case "TABLE", "TABLES":
			return Implicit
		}
		return class(Other)
	case "SET":
		switch w := key(); {
		case w == "PASSWORD", w == "DEFAULT" && key() == "ROLE":
			return Implicit
		case w == "STATEMENT": // MariaDB: SET STATEMENT ... FOR <any statement>
			return Unclassified
		}
		return class(Other)
	case "CREATE":
		w := key()
		if w == "OR" && key() == "REPLACE" { // MariaDB: CREATE OR REPLACE [TEMPORARY]
			w = key()
		}
		if w == "TEMPORARY" {
			if key() == "SEQUENCE" { // MariaDB commits before it; mysqld has no sequences
				return Implicit
			}
			return class(Other)
		}
		return Implicit
	case "DROP":
		switch key() {
		case "TEMPORARY", "PREPARE":
			return class(Other)
		}
		return Implicit
	case "RESET":
		if key() == "PERSIST" {
			return class(Other)
		}
		return Implicit
	case "ANALYZE":
		// MariaDB's ANALYZE <statement> runs the statement and commits nothing.
		switch key() {
		case "TABLE", "TABLES", "NO_WRITE_TO_BINLOG", "LOCAL":
			return Implicit
		}
		return class(Other)
	case "START":
		switch key() {
		case "TRANSACTION":
			return Implicit
		case "REPLICA", "SLAVE": // commits on mysqld, not on MariaDB
			return Unclassified
		}
		return class(Other)
	case "BEGIN":
		w := key()
		if w == "WORK" {
			w = key()
		}
		if w == ";" {
			return Implicit
		}
		return class(Other)
	}
	return Other
}

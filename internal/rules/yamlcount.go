package rules

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// CheckYAMLSize rejects, without building it, a YAML document that holds
// more values than DecodeYAML accepts (maxTreeNodes). yaml.v3 builds the
// whole node tree (about 200 bytes per node) before DecodeYAML can count
// it, so without this an 8 MiB document such as "[1,1,1,...]" would cost
// hundreds of megabytes before being refused. Callers that run yaml.v3 on
// untrusted input themselves should call it first; DecodeYAML does. The
// error is a ValidationErrors.
func CheckYAMLSize(data []byte) error {
	if len(data) > MaxConfigBytes {
		return fieldErr("", fmt.Sprintf("document exceeds %d bytes", MaxConfigBytes))
	}
	if yamlValueCount(data, maxTreeNodes) > maxTreeNodes {
		return fieldErr("", fmt.Sprintf("document too large (more than %d values after alias expansion)", maxTreeNodes))
	}
	return nil
}

// yamlValueCount returns a lower bound on the number of values
// treeBuilder.fromYAML counts for a document that DecodeYAML accepts,
// stopping once it exceeds limit. It runs yaml.v3's scanner rules (see
// scannerc.go) without building tokens: flow levels, the block indentation
// stack, simple keys, and the extent of plain, quoted and block scalars,
// comments, anchors and tags. Each mapping entry and sequence item counts
// one, which is one per value treeBuilder counts (it does not count
// mapping keys; it also counts the document and its root) for every
// document it accepts. yaml.v3
// builds at most about three nodes per value counted here (a flow
// sequence item "a: b" is a mapping, a key and a value), and stops
// building at its first error, after which this scan may count more than
// was built; documents with such errors are rejected anyway.
func yamlValueCount(data []byte, limit int) int {
	s := yamlScanner{buf: yamlUTF8(data), indent: -1, keyAllowed: true, limit: limit}
	s.keys = []yamlSimpleKey{{}}
	s.run()
	return s.count
}

// yamlUTF8 returns data as UTF-8 without a leading byte order mark,
// decoding UTF-16 marked by its byte order mark as yaml.v3 does.
func yamlUTF8(data []byte) []byte {
	if len(data) >= 2 && (data[0] == 0xFF && data[1] == 0xFE || data[0] == 0xFE && data[1] == 0xFF) {
		var order binary.ByteOrder = binary.LittleEndian
		if data[0] == 0xFE {
			order = binary.BigEndian
		}
		u := make([]uint16, 0, len(data)/2)
		for i := 2; i+1 < len(data); i += 2 {
			u = append(u, order.Uint16(data[i:]))
		}
		out := make([]byte, 0, len(u))
		for _, r := range utf16.Decode(u) {
			out = utf8.AppendRune(out, r)
		}
		return out
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	return data
}

type yamlSimpleKey struct {
	possible    bool
	line, index int
	col         int
}

type yamlFlowLevel struct {
	seq     bool // [ ] rather than { }
	started bool // the current item or entry has begun
	pair    bool // the current sequence item is a single-pair mapping
}

type yamlScanner struct {
	buf  []byte
	pos  int
	line int
	col  int // in characters, as yaml.v3 counts
	idx  int // characters since the start, as yaml.v3 counts

	indent     int
	indents    []int
	flows      []yamlFlowLevel
	keys       []yamlSimpleKey // one per flow level, plus the block context
	keyAllowed bool
	pendingKey bool // a block "?" entry still waiting for its ":"

	count, limit int
}

func (s *yamlScanner) at(off int) byte {
	if s.pos+off < len(s.buf) {
		return s.buf[s.pos+off]
	}
	return 0
}

func (s *yamlScanner) eof() bool { return s.pos >= len(s.buf) }

// width is the length of the UTF-8 sequence starting with b (1 for
// invalid bytes, where yaml.v3 stops with an error anyway).
func yamlWidth(b byte) int {
	switch {
	case b&0x80 == 0:
		return 1
	case b&0xE0 == 0xC0:
		return 2
	case b&0xF0 == 0xE0:
		return 3
	case b&0xF8 == 0xF0:
		return 4
	}
	return 1
}

// isBreak reports a line break at off: CR, LF, NEL, LS or PS.
func (s *yamlScanner) isBreak(off int) bool {
	switch s.at(off) {
	case '\r', '\n':
		return true
	case 0xC2:
		return s.at(off+1) == 0x85
	case 0xE2:
		return s.at(off+1) == 0x80 && (s.at(off+2) == 0xA8 || s.at(off+2) == 0xA9)
	}
	return false
}

func (s *yamlScanner) isZ(off int) bool { return s.pos+off >= len(s.buf) || s.buf[s.pos+off] == 0 }

func (s *yamlScanner) isBlank(off int) bool { c := s.at(off); return c == ' ' || c == '\t' }

func (s *yamlScanner) isBreakZ(off int) bool { return s.isBreak(off) || s.isZ(off) }

func (s *yamlScanner) isBlankZ(off int) bool { return s.isBlank(off) || s.isBreakZ(off) }

func isYAMLAlpha(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-'
}

// skip advances one character on the current line.
func (s *yamlScanner) skip() {
	if s.eof() {
		return
	}
	s.pos += yamlWidth(s.buf[s.pos])
	s.col++
	s.idx++
}

// skipLine advances over one line break.
func (s *yamlScanner) skipLine() {
	switch {
	case s.at(0) == '\r' && s.at(1) == '\n':
		s.pos += 2
		s.idx += 2
	case s.isBreak(0):
		s.pos += yamlWidth(s.buf[s.pos])
		s.idx++
	default:
		return
	}
	s.col = 0
	s.line++
}

func (s *yamlScanner) skipToBreakZ() {
	for !s.isBreakZ(0) {
		s.skip()
	}
}

func (s *yamlScanner) add() { s.count++ }

// node notes a token that starts or belongs to a node at the current flow
// level: the first one of a flow item or entry counts it.
func (s *yamlScanner) node() {
	if n := len(s.flows); n > 0 && !s.flows[n-1].started {
		s.flows[n-1].started = true
		s.add()
	}
}

// pairIndicator notes "?" or ":" at the current flow level: in a flow
// sequence it makes the item a single-pair mapping, whose value counts.
func (s *yamlScanner) pairIndicator() {
	s.node()
	if n := len(s.flows); n > 0 && s.flows[n-1].seq && !s.flows[n-1].pair {
		s.flows[n-1].pair = true
		s.add()
	}
}

func (s *yamlScanner) saveKey() {
	if s.keyAllowed {
		s.keys[len(s.keys)-1] = yamlSimpleKey{possible: true, line: s.line, index: s.idx, col: s.col}
	}
}

func (s *yamlScanner) removeKey() { s.keys[len(s.keys)-1].possible = false }

func (s *yamlScanner) rollIndent(col int) {
	if len(s.flows) == 0 && s.indent < col {
		s.indents = append(s.indents, s.indent)
		s.indent = col
	}
}

func (s *yamlScanner) unrollIndent(col int) {
	if len(s.flows) > 0 {
		return
	}
	for s.indent > col {
		s.indent = s.indents[len(s.indents)-1]
		s.indents = s.indents[:len(s.indents)-1]
	}
}

// docIndicator reports "---" or "..." at column 0 followed by a blank.
func (s *yamlScanner) docIndicator() bool {
	if s.col != 0 {
		return false
	}
	c := s.at(0)
	return (c == '-' || c == '.') && s.at(1) == c && s.at(2) == c && s.isBlankZ(3)
}

// toNextToken skips blanks, comments and line breaks
// (yaml_parser_scan_to_next_token).
func (s *yamlScanner) toNextToken() {
	for {
		if s.col == 0 && s.at(0) == 0xEF && s.at(1) == 0xBB && s.at(2) == 0xBF {
			s.skip()
		}
		for s.at(0) == ' ' || (len(s.flows) > 0 || !s.keyAllowed) && s.at(0) == '\t' {
			s.skip()
		}
		if s.at(0) == '#' {
			s.skipToBreakZ()
		}
		if !s.isBreak(0) {
			return
		}
		s.skipLine()
		if len(s.flows) == 0 {
			s.keyAllowed = true
		}
	}
}

func (s *yamlScanner) run() {
	for s.count <= s.limit {
		s.toNextToken()
		s.unrollIndent(s.col)
		if s.eof() {
			return
		}
		start := s.pos
		s.token()
		if s.pos == start {
			s.skip() // yaml.v3 fails here; keep counting what follows
		}
	}
}

// token scans one token (yaml_parser_fetch_next_token).
func (s *yamlScanner) token() {
	c := s.at(0)
	switch {
	case s.col == 0 && c == '%':
		s.unrollIndent(-1)
		s.removeKey()
		s.keyAllowed = false
		s.skipToBreakZ()
	case s.docIndicator():
		s.unrollIndent(-1)
		s.removeKey()
		s.keyAllowed = false
		s.skip()
		s.skip()
		s.skip()
	case c == '[' || c == '{':
		s.saveKey()
		s.node()
		s.flows = append(s.flows, yamlFlowLevel{seq: c == '['})
		s.keys = append(s.keys, yamlSimpleKey{})
		s.keyAllowed = true
		s.skip()
	case c == ']' || c == '}':
		s.removeKey()
		if len(s.flows) > 0 {
			s.flows = s.flows[:len(s.flows)-1]
			s.keys = s.keys[:len(s.keys)-1]
		}
		s.keyAllowed = false
		s.skip()
	case c == ',':
		s.removeKey()
		s.keyAllowed = true
		if n := len(s.flows); n > 0 {
			s.flows[n-1].started, s.flows[n-1].pair = false, false
		}
		s.skip()
	case c == '-' && s.isBlankZ(1):
		if len(s.flows) == 0 {
			s.rollIndent(s.col)
			s.add()
		}
		s.removeKey()
		s.keyAllowed = true
		s.skip()
	case c == '?' && (len(s.flows) > 0 || s.isBlankZ(1)):
		if len(s.flows) == 0 {
			s.rollIndent(s.col)
			s.add()
			s.pendingKey = true
		} else {
			s.pairIndicator()
		}
		s.removeKey()
		s.keyAllowed = len(s.flows) == 0
		s.skip()
	case c == ':' && (len(s.flows) > 0 || s.isBlankZ(1)):
		s.value()
	case c == '*' || c == '&':
		s.saveKey()
		s.keyAllowed = false
		s.node()
		s.skip()
		for isYAMLAlpha(s.at(0)) {
			s.skip()
		}
	case c == '!':
		s.saveKey()
		s.keyAllowed = false
		s.node()
		for !s.isBlankZ(0) {
			s.skip()
		}
	case (c == '|' || c == '>') && len(s.flows) == 0:
		s.removeKey()
		s.keyAllowed = true
		s.blockScalar()
	case c == '\'' || c == '"':
		s.saveKey()
		s.keyAllowed = false
		s.node()
		s.quotedScalar(c == '\'')
	case s.plainStart(c):
		s.saveKey()
		s.keyAllowed = false
		s.node()
		s.plainScalar()
	}
}

// value handles ":" (yaml_parser_fetch_value).
func (s *yamlScanner) value() {
	k := &s.keys[len(s.keys)-1]
	simple := k.possible && k.line == s.line && k.index+1024 >= s.idx
	k.possible = false
	if simple {
		s.rollIndent(k.col)
		s.keyAllowed = false
	} else {
		s.rollIndent(s.col)
		s.keyAllowed = len(s.flows) == 0
	}
	if len(s.flows) == 0 {
		// A ":" after "?" completes that entry, unless it follows a
		// simple key, which starts an entry of its own.
		if simple || !s.pendingKey {
			s.add()
		}
		s.pendingKey = false
	} else {
		s.pairIndicator()
	}
	s.skip()
}

// plainStart reports whether c starts a plain scalar.
func (s *yamlScanner) plainStart(c byte) bool {
	switch c {
	case '-':
		return !s.isBlank(1)
	case '?', ':':
		return len(s.flows) == 0 && !s.isBlankZ(1)
	case ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`':
		return false
	}
	return !s.isBlankZ(0)
}

// plainScalar skips a plain scalar (yaml_parser_scan_plain_scalar).
func (s *yamlScanner) plainScalar() {
	indent := s.indent + 1
	leadingBlanks := false
	for {
		if s.docIndicator() || s.at(0) == '#' {
			break
		}
		for !s.isBlankZ(0) {
			c := s.at(0)
			if c == ':' && s.isBlankZ(1) {
				break
			}
			if len(s.flows) > 0 && (c == ',' || c == '?' || c == '[' || c == ']' || c == '{' || c == '}') {
				break
			}
			s.skip()
		}
		if !s.isBlank(0) && !s.isBreak(0) {
			break
		}
		for s.isBlank(0) || s.isBreak(0) {
			if s.isBlank(0) {
				s.skip()
			} else {
				s.skipLine()
				leadingBlanks = true
			}
		}
		if len(s.flows) == 0 && s.col < indent {
			break
		}
	}
	if leadingBlanks {
		s.keyAllowed = true
	}
}

// quotedScalar skips a single- or double-quoted scalar
// (yaml_parser_scan_flow_scalar).
func (s *yamlScanner) quotedScalar(single bool) {
	s.skip()
	for !s.isZ(0) {
		if s.docIndicator() {
			return // yaml.v3 fails here
		}
		c := s.at(0)
		switch {
		case single && c == '\'' && s.at(1) == '\'':
			s.skip()
			s.skip()
		case single && c == '\'' || !single && c == '"':
			s.skip()
			return
		case !single && c == '\\':
			s.skip()
			if s.isBreak(0) {
				s.skipLine()
			} else {
				s.skip()
			}
		case s.isBreak(0):
			s.skipLine()
		default:
			s.skip()
		}
	}
}

// blockScalar skips a literal or folded scalar
// (yaml_parser_scan_block_scalar).
func (s *yamlScanner) blockScalar() {
	s.skip()
	increment := 0
	digit := func() bool {
		if c := s.at(0); c >= '1' && c <= '9' {
			increment = int(c - '0')
			s.skip()
			return true
		}
		return false
	}
	if c := s.at(0); c == '+' || c == '-' {
		s.skip()
		digit()
	} else if digit() {
		if c := s.at(0); c == '+' || c == '-' {
			s.skip()
		}
	}
	for s.isBlank(0) {
		s.skip()
	}
	if s.at(0) == '#' {
		s.skipToBreakZ()
	}
	if !s.isBreakZ(0) {
		return // yaml.v3 fails here
	}
	s.skipLine()
	indent := 0
	if increment > 0 {
		indent = increment
		if s.indent >= 0 {
			indent = s.indent + increment
		}
	}
	if !s.blockBreaks(&indent) {
		return
	}
	for s.col == indent && !s.isZ(0) {
		s.skipToBreakZ()
		s.skipLine()
		if !s.blockBreaks(&indent) {
			return
		}
	}
}

// blockBreaks skips the indentation and empty lines of a block scalar,
// settling its indentation (yaml_parser_scan_block_scalar_breaks). It
// returns false where yaml.v3 fails.
func (s *yamlScanner) blockBreaks(indent *int) bool {
	maxIndent := 0
	for {
		for (*indent == 0 || s.col < *indent) && s.at(0) == ' ' {
			s.skip()
		}
		maxIndent = max(maxIndent, s.col)
		if (*indent == 0 || s.col < *indent) && s.at(0) == '\t' {
			return false
		}
		if !s.isBreak(0) {
			break
		}
		s.skipLine()
	}
	if *indent == 0 {
		*indent = max(maxIndent, s.indent+1, 1)
	}
	return true
}

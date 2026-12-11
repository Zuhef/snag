package rules

import (
	"regexp/syntax"
	"unicode/utf8"
)

// Limits on Postgres and MySQL statement regexps (match.statement). RE2
// matching is linear in the input, but its cost per input byte grows with
// the size of the compiled program, and counted repetitions such as
// [^z]{1000} expand into that many instructions. Parsing with case folding
// costs time in proportion to the width of every character-class range.
// Bounding the pattern bytes, the wide ranges, the total program size and
// the bytes handed to the matcher bounds the memory a config can pin, the
// time a Validate or Compile takes (the engine holds its lock, which panic
// mode also needs, while compiling) and the CPU one statement can cost (an
// Evaluate in progress cannot be interrupted by panic mode or a rule
// change). Identical patterns (for example a YAML alias reused by many
// rules) count, parse and compile once.
const (
	// MaxStatementProgram caps the total compiled program size, in RE2
	// instructions, of the distinct statement patterns of one config.
	MaxStatementProgram = 8192
	// MaxStatementPatternBytes caps the total length of the distinct
	// statement patterns of one config.
	MaxStatementPatternBytes = 32 << 10
	// MaxStatementWideRanges caps the number of possibly wide
	// character-class ranges in the distinct statement patterns of one
	// config: a '-' followed by a backslash or a non-ASCII byte (an upper
	// end above U+007F). Case folding sweeps such a range code point by
	// code point when the pattern is parsed.
	MaxStatementWideRanges = 64
	// MaxStatementMatchBytes is how much of a statement's text the
	// statement regexps see: longer statements are matched on their first
	// MaxStatementMatchBytes bytes (cut back to a UTF-8 boundary).
	MaxStatementMatchBytes = 16 << 10
)

// progSizeGuard bounds the program a size check compiles: a pattern whose
// estimate is above it is rejected without being compiled.
const progSizeGuard = 4 * MaxStatementProgram

// stmtMemo memoizes statement regexp results within one Evaluate call, so
// rules sharing a pattern (and so a compiled regexp) match the statement
// once: the budget counts identical patterns once, and so must the cost of
// matching. A nil *stmtMemo matches without memoizing.
type stmtMemo struct {
	n   int     // distinct statement regexps of the RuleSet
	res []uint8 // by stmtIdx: 0 not matched yet, 1 match, 2 no match
}

func (m *stmtMemo) match(cr *compiledRule, stmt string) bool {
	if m == nil || cr.stmtIdx >= m.n {
		return cr.stmt.MatchString(statementMatchText(stmt))
	}
	if m.res == nil {
		m.res = make([]uint8, m.n)
	}
	if r := m.res[cr.stmtIdx]; r != 0 {
		return r == 1
	}
	ok := cr.stmt.MatchString(statementMatchText(stmt))
	m.res[cr.stmtIdx] = 2
	if ok {
		m.res[cr.stmtIdx] = 1
	}
	return ok
}

// statementMatchText is the part of a statement the statement regexps are
// matched against. The cut backs up to a UTF-8 rune start; in a MySQL
// statement sent in another character set it may cut inside a character,
// which only changes what the last bytes match.
func statementMatchText(s string) string {
	if len(s) <= MaxStatementMatchBytes {
		return s
	}
	n := MaxStatementMatchBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// progSizeOf returns the number of instructions regexp.Compile builds for
// the parsed pattern re, and exact=true. A pattern whose estimated size is
// above progSizeGuard is not compiled: the estimate is returned with
// exact=false.
func progSizeOf(re *syntax.Regexp) (n int, exact bool) {
	if est := progSizeEstimate(re); est > progSizeGuard {
		return est, false
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return progSizeGuard + 1, false
	}
	return len(prog.Inst), true
}

// wideRanges counts the possibly wide character-class ranges of a
// pattern (see MaxStatementWideRanges). It works on the text, before any
// parsing, and may count a '-' that is not a range.
func wideRanges(p string) int {
	n := 0
	for i := 0; i+1 < len(p); i++ {
		if p[i] == '-' && (p[i+1] == '\\' || p[i+1] >= utf8.RuneSelf) {
			n++
		}
	}
	return n
}

// validateStatements checks the syntax and cost of the statement patterns
// of rules, once per distinct pattern and in rule order: the cheap text
// limits (MaxStatementPatternBytes, MaxStatementWideRanges) before parsing,
// then MaxStatementProgram before compiling. A syntax error is reported on
// every rule using the pattern. It stops checking new patterns at the
// first one over a limit, so a hostile config costs at most the limits
// plus one pattern.
func validateStatements(rules []Rule, errs *ValidationErrors) {
	syntaxErr := map[string]string{} // distinct pattern -> "" or its error
	used, size, wide := 0, 0, 0
	for i := range rules {
		p := rules[i].Match.Statement
		if p == "" || len(p) > MaxStatementLen {
			continue // the length is reported by validateMatch
		}
		path := joinIndex("rules", i) + ".match.statement"
		if msg, seen := syntaxErr[p]; seen {
			if msg != "" {
				errs.add(path, msg)
			}
			continue
		}
		syntaxErr[p] = ""
		size += len(p)
		wide += wideRanges(p)
		if size > MaxStatementPatternBytes {
			errs.addf(path, "statement patterns too long: the distinct statement patterns of a config may total at most %d bytes", MaxStatementPatternBytes)
			return
		}
		if wide > MaxStatementWideRanges {
			errs.addf(path, "too many wide character ranges: the distinct statement patterns of a config may contain at most %d ranges whose upper end is an escape or a non-ASCII character (case folding expands each one)", MaxStatementWideRanges)
			return
		}
		re, err := syntax.Parse("(?i)"+p, syntax.Perl)
		if err != nil {
			syntaxErr[p] = "invalid RE2 regexp: " + err.Error()
			errs.add(path, syntaxErr[p])
			continue
		}
		n, exact := progSizeOf(re)
		if used+n <= MaxStatementProgram {
			used += n
			continue
		}
		bound := "up to"
		if exact {
			bound = "exactly"
		}
		errs.addf(path,
			"regexp too large: it compiles to %s %d instructions (counted repetitions such as {n,m} are expanded), and the distinct statement patterns of a config may use at most %d together (%d used by earlier rules)",
			bound, n, MaxStatementProgram, used)
		return
	}
}

// progSizeEstimate is an upper bound on the number of instructions
// syntax.Compile(re.Simplify()) produces, computed on the unsimplified
// tree without expanding repetitions. It saturates instead of
// overflowing.
func progSizeEstimate(re *syntax.Regexp) int {
	n := progSize(re) + 2 // InstFail and InstMatch
	if n > progSizeCap {
		return progSizeCap
	}
	return int(n)
}

const progSizeCap = 1 << 30

func progSize(re *syntax.Regexp) int64 {
	sat := func(n int64) int64 {
		if n > progSizeCap {
			return progSizeCap
		}
		return n
	}
	sub := func() int64 { return progSize(re.Sub[0]) }
	switch re.Op {
	case syntax.OpLiteral:
		return max(1, int64(len(re.Rune)))
	case syntax.OpCapture:
		return sat(sub() + 2)
	case syntax.OpStar:
		return sat(sub() + 2) // (x+)? when x can match empty
	case syntax.OpPlus, syntax.OpQuest:
		return sat(sub() + 1)
	case syntax.OpConcat:
		var n int64
		for _, s := range re.Sub {
			n = sat(n + progSize(s))
		}
		return max(1, n)
	case syntax.OpAlternate:
		var n int64
		for _, s := range re.Sub {
			n = sat(n + progSize(s) + 1) // +1 covers the InstAlt per branch
		}
		return n
	case syntax.OpRepeat:
		s := sub()
		switch {
		case re.Max == -1 && re.Min == 0:
			return sat(s + 2)
		case re.Max == -1:
			return sat(int64(re.Min)*s + 2)
		case re.Max == 0:
			return 1
		default:
			return sat(int64(re.Max)*s + int64(re.Max-re.Min) + 1)
		}
	default:
		return 1 // empty match, no match, character classes, assertions
	}
}

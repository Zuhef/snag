package rules

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxGlobLen is the longest glob pattern (in runes) validation accepts.
const MaxGlobLen = 1024

// Glob is a compiled glob pattern. '*' matches any run of characters
// (including none and including '/'), '?' matches exactly one character
// (rune), everything else is literal; there are no escapes or classes.
// Invalid UTF-8 bytes are treated as U+FFFD in both pattern and input.
//
// Matching simulates an NFA with bit sets: time is O(len(s) * ceil(m/64))
// where m is the pattern length, with no backtracking, so it is linear in
// the input for any accepted pattern. Literal, prefix, suffix and
// match-all patterns (without case folding) skip the NFA and cost at most
// the length of their literal text. Evaluate bounds the total: see
// MaxGlobWords and MaxGlobMatchBytes. A Glob is safe for concurrent use.
type Glob struct {
	pattern string
	fold    bool

	// Fast paths (fold == false only).
	kind   globKind
	lit    string // literal / prefix / suffix text
	nstate int    // number of tokens; accepting state index

	// NFA tables. Bit i of a mask refers to state i (tokens matched so far).
	words    int
	starMask []uint64
	anyMask  []uint64
	ascii    [128]int16 // index into litMasks, -1 if none
	other    map[rune]int
	litMasks [][]uint64
}

type globKind uint8

const (
	globNFA globKind = iota
	globAll
	globExact
	globPrefix
	globSuffix
)

type globTok struct {
	star, any bool
	r         rune
}

// CompileGlob compiles pattern. With fold set, matching is case-insensitive
// (simple lowercase mapping of each rune).
func CompileGlob(pattern string, fold bool) (*Glob, error) {
	if n := utf8.RuneCountInString(pattern); n > MaxGlobLen {
		return nil, fmt.Errorf("glob longer than %d characters", MaxGlobLen)
	}
	g := &Glob{pattern: pattern, fold: fold}
	var toks []globTok
	for _, r := range pattern {
		switch r {
		case '*':
			if len(toks) > 0 && toks[len(toks)-1].star {
				continue
			}
			toks = append(toks, globTok{star: true})
		case '?':
			toks = append(toks, globTok{any: true})
		default:
			if fold {
				r = unicode.ToLower(r)
			}
			toks = append(toks, globTok{r: r})
		}
	}
	g.nstate = len(toks)
	if g.kind, g.lit = globFastKind(pattern, fold); g.kind != globNFA {
		return g, nil
	}
	g.words = (len(toks) + 1 + 63) / 64
	g.starMask = make([]uint64, g.words)
	g.anyMask = make([]uint64, g.words)
	for i := range g.ascii {
		g.ascii[i] = -1
	}
	for i, t := range toks {
		w, b := i/64, uint(i%64)
		switch {
		case t.star:
			g.starMask[w] |= 1 << b
		case t.any:
			g.anyMask[w] |= 1 << b
		default:
			idx := g.litIndex(t.r)
			if idx < 0 {
				idx = len(g.litMasks)
				g.litMasks = append(g.litMasks, make([]uint64, g.words))
				if t.r >= 0 && t.r < 128 {
					g.ascii[t.r] = int16(idx)
				} else {
					if g.other == nil {
						g.other = map[rune]int{}
					}
					g.other[t.r] = idx
				}
			}
			g.litMasks[idx][w] |= 1 << b
		}
	}
	return g, nil
}

// globFastKind returns the fast-path kind of pattern and its literal
// text, or globNFA when the pattern needs the NFA (any '?', any invalid
// UTF-8, case folding, or stars other than at one end).
func globFastKind(pattern string, fold bool) (globKind, string) {
	if fold || strings.ContainsRune(pattern, '?') || strings.ContainsRune(pattern, utf8.RuneError) {
		return globNFA, ""
	}
	stars := strings.Count(pattern, "*")
	trimmed := strings.Trim(pattern, "*")
	switch {
	case stars == 0:
		return globExact, pattern
	case trimmed == "":
		return globAll, ""
	case !strings.Contains(trimmed, "*") && strings.HasSuffix(pattern, "*") && !strings.HasPrefix(pattern, "*"):
		return globPrefix, trimmed
	case !strings.Contains(trimmed, "*") && strings.HasPrefix(pattern, "*") && !strings.HasSuffix(pattern, "*"):
		return globSuffix, trimmed
	}
	return globNFA, ""
}

// globNFAWords returns the number of 64-bit words of NFA state the glob
// pattern compiles to (its cost per input character), or 0 for a
// pattern matched by a fast path (literal, prefix, suffix, match-all) or
// an empty pattern. It does not compile the pattern.
func globNFAWords(pattern string, fold bool) int {
	if pattern == "" {
		return 0
	}
	if k, _ := globFastKind(pattern, fold); k != globNFA {
		return 0
	}
	n, star := 0, false
	for _, r := range pattern {
		if r == '*' && star {
			continue
		}
		star = r == '*'
		n++
	}
	return (n + 1 + 63) / 64
}

// MustCompileGlob is CompileGlob that panics on error; for static patterns.
func MustCompileGlob(pattern string, fold bool) *Glob {
	g, err := CompileGlob(pattern, fold)
	if err != nil {
		panic(err)
	}
	return g
}

// String returns the source pattern.
func (g *Glob) String() string { return g.pattern }

func (g *Glob) litIndex(r rune) int {
	if r >= 0 && r < 128 {
		return int(g.ascii[r])
	}
	if i, ok := g.other[r]; ok {
		return i
	}
	return -1
}

// Match reports whether s matches the whole pattern.
func (g *Glob) Match(s string) bool {
	switch g.kind {
	case globAll:
		return true
	case globExact:
		return s == g.lit
	case globPrefix:
		return strings.HasPrefix(s, g.lit)
	case globSuffix:
		return strings.HasSuffix(s, g.lit)
	}
	if g.words == 1 {
		return g.match1(s)
	}
	return g.matchN(s)
}

func (g *Glob) mask1(r rune) uint64 {
	if g.fold {
		r = unicode.ToLower(r)
	}
	m := g.anyMask[0]
	if i := g.litIndex(r); i >= 0 {
		m |= g.litMasks[i][0]
	}
	return m
}

func (g *Glob) match1(s string) bool {
	star := g.starMask[0]
	d := uint64(1)
	d |= (d & star) << 1
	for _, r := range s {
		d = (d&g.mask1(r))<<1 | d&star
		d |= (d & star) << 1
		if d == 0 {
			return false
		}
	}
	return d&(1<<uint(g.nstate)) != 0
}

func (g *Glob) matchN(s string) bool {
	n := g.words
	buf := make([]uint64, 3*n)
	d, next, m := buf[:n], buf[n:2*n], buf[2*n:]
	d[0] = 1
	closure(d, g.starMask)
	for _, r := range s {
		if g.fold {
			r = unicode.ToLower(r)
		}
		copy(m, g.anyMask)
		if i := g.litIndex(r); i >= 0 {
			for w := range m {
				m[w] |= g.litMasks[i][w]
			}
		}
		var carry uint64
		alive := false
		for w := 0; w < n; w++ {
			x := d[w] & m[w]
			next[w] = x<<1 | carry | d[w]&g.starMask[w]
			carry = x >> 63
		}
		closure(next, g.starMask)
		for w := range next {
			if next[w] != 0 {
				alive = true
			}
		}
		if !alive {
			return false
		}
		d, next = next, d
	}
	return d[g.nstate/64]&(1<<uint(g.nstate%64)) != 0
}

// closure adds state i+1 for every active star state i. Stars are
// collapsed at compile time, so one pass suffices.
func closure(d, star []uint64) {
	var carry uint64
	for w := range d {
		x := d[w] & star[w]
		d[w] |= x<<1 | carry
		carry = x >> 63
	}
}

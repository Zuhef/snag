package rules

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Limits on glob matching (match.path, host, headers, grpc_service,
// grpc_method, redis_command and redis_key). One NFA glob costs time in
// proportion to the input length times its NFA words (one per 64 pattern
// characters), and a request's path and header values can reach the
// adapters' 1 MiB header limit; redis_key is matched against every
// examined key of a command.
// Bounding the NFA words of a config's distinct globs, and the input
// they see, bounds the CPU one Evaluate can cost (an Evaluate in progress
// cannot be interrupted by panic mode or a rule change). Literal, prefix,
// suffix and match-all globs do not use the NFA, cost at most their
// literal text and are not limited; host and redis_command globs fold
// case, so they always use it. Identical globs on the same field (for
// example a YAML alias reused by many rules, or header names differing
// only in case) count and match once.
const (
	// MaxGlobWords caps the total NFA words of the distinct (field, glob)
	// pairs of one config. A field is path, host, grpc_service,
	// grpc_method, redis_command, redis_key or one header name
	// (case-insensitive).
	MaxGlobWords = 4096
	// MaxGlobMatchBytes is the longest value an NFA glob is matched
	// against: a longer value does not match it.
	MaxGlobMatchBytes = 64 << 10
	// MaxMatchHeaders caps the match.headers entries of one rule.
	MaxMatchHeaders = 64
)

// globRef is a compiled glob of a rule and the index of its (field,
// pattern) pair among the RuleSet's distinct pairs (see globMemo).
type globRef struct {
	g   *Glob
	idx int
}

// globTab assigns glob pair and header name indices while compiling a
// RuleSet; identical patterns share one compiled Glob.
type globTab struct {
	pairs map[[2]string]int
	globs map[string]*Glob // "0"/"1" (fold) + pattern
	hdrs  map[string]int   // lowercase header name
}

func newGlobTab() *globTab {
	return &globTab{pairs: map[[2]string]int{}, globs: map[string]*Glob{}, hdrs: map[string]int{}}
}

// ref returns the glob for pattern p on field (zero for an empty p).
func (t *globTab) ref(field, p string, fold bool) globRef {
	if p == "" {
		return globRef{}
	}
	gk := "0" + p
	if fold {
		gk = "1" + p
	}
	g := t.globs[gk]
	if g == nil {
		g = MustCompileGlob(p, fold)
		t.globs[gk] = g
	}
	k := [2]string{field, p}
	idx, ok := t.pairs[k]
	if !ok {
		idx = len(t.pairs)
		t.pairs[k] = idx
	}
	return globRef{g: g, idx: idx}
}

// header returns the index of a lowercase header name.
func (t *globTab) header(lname string) int {
	idx, ok := t.hdrs[lname]
	if !ok {
		idx = len(t.hdrs)
		t.hdrs[lname] = idx
	}
	return idx
}

// globMemo memoizes glob results and header values within one Evaluate
// call, so rules sharing a (field, glob) pair match it once and a header
// is looked up once. With nG and nH zero it matches without memoizing.
type globMemo struct {
	nG, nH int
	res    []uint8  // by globRef.idx: 0 not matched yet, 1 match, 2 no match
	hv     []string // by header index
	hs     []uint8  // by header index: 0 not looked up, 1 present, 2 absent
}

// match matches s against ref, applying MaxGlobMatchBytes to NFA globs.
func (m *globMemo) match(ref globRef, s string) bool {
	if ref.g == nil { // a header glob "" gets no Glob and no memo slot of its own; the glob "" matches only ""
		return s == ""
	}
	if ref.idx >= m.nG {
		return globMatch(ref.g, s)
	}
	if m.res == nil {
		m.res = make([]uint8, m.nG)
	}
	if r := m.res[ref.idx]; r != 0 {
		return r == 1
	}
	ok := globMatch(ref.g, s)
	m.res[ref.idx] = 2
	if ok {
		m.res[ref.idx] = 1
	}
	return ok
}

// matchAny reports whether any of keys matches ref, applying
// MaxGlobMatchBytes to NFA globs. The memo holds the answer for the
// whole list, never one key's.
func (m *globMemo) matchAny(ref globRef, keys []string) bool {
	memo := ref.idx < m.nG
	if memo {
		if m.res == nil {
			m.res = make([]uint8, m.nG)
		}
		if r := m.res[ref.idx]; r != 0 {
			return r == 1
		}
	}
	ok := slices.ContainsFunc(keys, func(k string) bool { return globMatch(ref.g, k) })
	if memo {
		m.res[ref.idx] = 2
		if ok {
			m.res[ref.idx] = 1
		}
	}
	return ok
}

func globMatch(g *Glob, s string) bool {
	if g.kind == globNFA && len(s) > MaxGlobMatchBytes {
		return false
	}
	return g.Match(s)
}

// header looks up h in f (f.Header is not nil).
func (m *globMemo) header(f *Facts, h *headerGlob) (string, bool) {
	if h.hidx >= m.nH {
		return f.Header(h.name)
	}
	if m.hs == nil {
		m.hs = make([]uint8, m.nH)
		m.hv = make([]string, m.nH)
	}
	switch m.hs[h.hidx] {
	case 1:
		return m.hv[h.hidx], true
	case 2:
		return "", false
	}
	v, ok := f.Header(h.name)
	m.hs[h.hidx] = 2
	if ok {
		m.hs[h.hidx], m.hv[h.hidx] = 1, v
	}
	return v, ok
}

// validateGlobs checks the NFA cost of the globs of rules against
// MaxGlobWords, once per distinct (field, pattern) pair and in rule order.
// It stops at the first glob over the budget. Globs that are too long are
// reported by validateMatch and skipped here.
func validateGlobs(rules []Rule, errs *ValidationErrors) {
	seen := map[[2]string]bool{}
	used := 0
	for i := range rules {
		m := &rules[i].Match
		path := joinIndex("rules", i) + ".match"
		check := func(field, fpath, p string, fold bool) bool {
			if p == "" || utf8.RuneCountInString(p) > MaxGlobLen {
				return true
			}
			k := [2]string{field, p}
			if seen[k] {
				return true
			}
			seen[k] = true
			n := globNFAWords(p, fold)
			if used+n <= MaxGlobWords {
				used += n
				return true
			}
			errs.addf(fpath,
				"globs too costly: this glob needs %d NFA words (one per 64 characters), and the distinct globs of a config may use at most %d together, counted once per field (%d used by earlier globs); literal, prefix (abc*), suffix (*abc) and match-all (*) globs other than host and redis_command cost nothing",
				n, MaxGlobWords, used)
			return false
		}
		if !check("p", path+".path", m.Path, false) ||
			!check("h", path+".host", m.Host, true) ||
			!check("s", path+".grpc_service", m.GRPCService, false) ||
			!check("m", path+".grpc_method", m.GRPCMethod, false) ||
			!check("rc", path+".redis_command", m.RedisCommand, true) ||
			!check("rk", path+".redis_key", m.RedisKey, false) {
			return
		}
		for _, name := range sortedKeys(m.Headers) {
			if !check("H:"+strings.ToLower(name), joinKey(path+".headers", name), m.Headers[name], false) {
				return
			}
		}
	}
}

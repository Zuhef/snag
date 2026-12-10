package resp

import (
	"bytes"
	"slices"
)

// MaxKeys bounds the keys examined per command.
const MaxKeys = 64

// Argv is a command's argument vector as far as it can be inspected.
type Argv interface {
	// Argc returns the declared number of arguments, the name included.
	Argc() int
	// Arg returns argument i (0 <= i < Argc), or false when it lies past
	// the inspect window. The window is a prefix of the arguments: when
	// argument i cannot be inspected, no later one can.
	Arg(i int) ([]byte, bool)
}

// Keys returns the positions of the key arguments of a command of table
// entry c (nil for a command the table does not know), sorted and without
// duplicates, at most MaxKeys and all inside the window. all reports
// whether every key the key specifications yield was examined.
//
// Specifications flagged not_key name no keys. Those of unknown type or
// flagged incomplete are skipped with all false: their keys cannot be
// found from the argument positions, and a search could cross an argument
// that is not a key (MIGRATE's AUTH password before KEYS). A specification
// that runs past the declared arguments yields nothing, as the server then
// refuses the command.
func Keys(c *Command, a Argv) (pos []int, all bool) {
	if c == nil {
		return nil, true
	}
	all = true
	for _, ks := range c.KeySpecs {
		if ks.Flags&KeyNotKey != 0 {
			continue
		}
		var ok bool
		if pos, ok = specKeys(ks, a, pos); !ok {
			all = false
		}
	}
	slices.Sort(pos)
	return pos, all
}

// specKeys appends the positions one key spec yields that pos does not
// hold yet, up to MaxKeys in all. ok is false when the spec could not be
// followed to its end.
func specKeys(ks KeySpec, a Argv, pos []int) ([]int, bool) {
	if ks.Flags&KeyIncomplete != 0 || ks.Begin.Kind != SearchIndex && ks.Begin.Kind != SearchKeyword ||
		ks.Find.Kind != FindRange && ks.Find.Kind != FindKeynum {
		return pos, false
	}
	first, ok := beginSearch(ks.Begin, a)
	if !ok || first < 0 {
		return pos, ok
	}
	start, last, step, ok := findKeys(ks.Find, a, first)
	if !ok || last < 0 || last >= a.Argc() {
		return pos, ok
	}
	for i := start; ; i += step {
		if !slices.Contains(pos, i) {
			if len(pos) == MaxKeys {
				return pos, false
			}
			if _, in := a.Arg(i); !in {
				return pos, false
			}
			pos = append(pos, i)
		}
		if step > last-i {
			return pos, true
		}
	}
}

// beginSearch returns the position of the first key, -1 when the spec
// yields no key, or false when that cannot be told from the window or the
// spec is malformed.
func beginSearch(b BeginSearch, a Argv) (int, bool) {
	argc := a.Argc()
	switch b.Kind {
	case SearchIndex:
		switch {
		case b.Index < 1:
			return 0, false
		case b.Index >= argc:
			return -1, true
		}
		return b.Index, true
	case SearchKeyword:
		if b.Keyword == "" || b.StartFrom == 0 {
			return 0, false
		}
		if b.StartFrom > 0 {
			// Forward: the first match from StartFrom on.
			for i := b.StartFrom; i < argc; i++ {
				arg, in := a.Arg(i)
				if !in {
					return 0, false
				}
				if foldEqual(arg, b.Keyword) {
					return keyAfter(i, argc), true
				}
			}
			return -1, true
		}
		// Backward from argc+StartFrom (-1 is the last argument) to the
		// first argument after the name.
		start := argc + b.StartFrom
		if start < 1 {
			return -1, true
		}
		if _, in := a.Arg(start); !in {
			return 0, false
		}
		for i := start; i >= 1; i-- {
			if arg, _ := a.Arg(i); foldEqual(arg, b.Keyword) {
				return keyAfter(i, argc), true
			}
		}
		return -1, true
	}
	return 0, false
}

// keyAfter returns the position after keyword position i, or -1 when the
// keyword is the last argument.
func keyAfter(i, argc int) int {
	if i+1 >= argc {
		return -1
	}
	return i + 1
}

// findKeys returns the positions of the first and last key and the step
// between keys for a spec whose search began at first (< argc), last -1
// when the spec yields no key, or false when that cannot be told from the
// window or the spec is malformed. A last position past the arguments is
// returned as argc.
func findKeys(f FindKeys, a Argv, first int) (start, last, step int, ok bool) {
	argc := a.Argc()
	if f.KeyStep < 1 {
		return 0, 0, 0, false
	}
	switch f.Kind {
	case FindRange:
		switch {
		case f.LastKey >= 0:
			if f.LastKey >= argc-first {
				return first, argc, f.KeyStep, true
			}
			last = first + f.LastKey
		case f.Limit < 0, f.Limit > 1 && f.LastKey != -1:
			return 0, 0, 0, false
		case f.Limit > 1:
			// 1/Limit of the arguments from the first key on.
			last = first + (argc-first)/f.Limit - 1
		default:
			last = argc + f.LastKey
		}
		if last < first {
			return 0, -1, 0, true
		}
		return first, last, f.KeyStep, true
	case FindKeynum:
		if f.KeyNumIdx < 0 || f.FirstKey < 1 {
			return 0, 0, 0, false
		}
		if f.KeyNumIdx >= argc-first {
			return 0, -1, 0, true
		}
		arg, in := a.Arg(first + f.KeyNumIdx)
		if !in {
			return 0, 0, 0, false
		}
		n, valid := ParseInt(arg)
		if !valid || n < 1 {
			return 0, -1, 0, true
		}
		if f.FirstKey >= argc-first {
			return first, argc, f.KeyStep, true
		}
		start = first + f.FirstKey
		// n keys, KeyStep apart, must end before argc.
		if n-1 > int64((argc-1-start)/f.KeyStep) {
			return first, argc, f.KeyStep, true
		}
		return start, start + int(n-1)*f.KeyStep, f.KeyStep, true
	}
	return 0, 0, 0, false
}

// foldEqual reports whether b, up to its first NUL, equals the ASCII string
// s, ignoring ASCII case only, as Redis compares keywords.
func foldEqual(b []byte, s string) bool {
	b = cword(b)
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if lower(b[i]) != lower(s[i]) {
			return false
		}
	}
	return true
}

// cword returns b up to its first NUL: Redis compares option words as C
// strings.
func cword(b []byte) []byte {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return b[:i]
	}
	return b
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

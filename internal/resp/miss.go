package resp

// MissAllowed reports whether a command of table entry c may be answered
// with the server's own miss reply by renaming its keys: it is flagged
// read-only, whatever its key specs' access flags (PFCOUNT's RW key only
// caches a count in a key that exists, and renamed keys never do), it is
// outside @scripting (scripts reach keys they do not declare), has keys
// that its key specs all find, and is not a passthrough trigger. A
// blocking read qualifies only through a timeout locator that finds a
// timeout of at least 1, since a miss would otherwise block forever.
//
// With a nil a, MissAllowed answers for every argument vector at once:
// false when no arguments can make the command qualify.
func MissAllowed(c *Command, a Argv) bool {
	if c == nil || c.Flags&FlagReadonly == 0 || c.Flags&FlagWrite != 0 || c.Categories&(CatScripting|CatWrite) != 0 {
		return false
	}
	keys := false
	for _, ks := range c.KeySpecs {
		if ks.Flags&KeyNotKey != 0 {
			continue
		}
		if ks.Flags&KeyIncomplete != 0 || ks.Begin.Kind == SearchUnknown || ks.Find.Kind == FindUnknown {
			return false
		}
		keys = true
	}
	if !keys || a != nil && passthrough(a) != "" {
		return false
	}
	if c.Flags&FlagBlocking == 0 {
		return true
	}
	locate := timeoutLocators[c.Name]
	return locate != nil && (a == nil || locate(a))
}

// timeoutLocators hold, for each read-only blocking command with keys, a
// check that its arguments set a timeout of at least 1.
var timeoutLocators = map[string]func(Argv) bool{
	"xread": xreadTimeout,
}

// xreadTimeout walks XREAD's options before STREAMS. It allows no BLOCK,
// or BLOCK values that are all at least 1: the server takes the last one,
// and 0 blocks forever. Anything it cannot read or does not know refuses.
func xreadTimeout(a Argv) bool {
	for i := 1; i+1 < a.Argc(); i += 2 {
		opt, in := a.Arg(i)
		if !in {
			return false
		}
		switch {
		case foldEqual(opt, "STREAMS"):
			return true
		case foldEqual(opt, "COUNT"):
		case foldEqual(opt, "BLOCK"):
			v, in := a.Arg(i + 1)
			if n, ok := ParseInt(v); !in || !ok || n < 1 {
				return false
			}
		default:
			return false
		}
	}
	return false
}

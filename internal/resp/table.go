package resp

// The command table (commands_gen.go) describes every command and
// subcommand of the server it was generated from, as that server's COMMAND
// reply reports it: metadata only, no documentation text.

// Flags is a set of command flags (FlagWrite, FlagReadonly, ...).
type Flags uint32

// CategorySet is a set of ACL categories (CatRead, CatWrite, ...).
type CategorySet uint32

// KeyFlags is a set of key specification flags (KeyRO, KeyIncomplete, ...).
type KeyFlags uint32

// SearchKind is how a key specification finds the first key argument.
type SearchKind uint8

const (
	// SearchUnknown: the key arguments cannot be found from the argument
	// positions alone; the specification yields no keys.
	SearchUnknown SearchKind = iota
	// SearchIndex: the search starts at argument BeginSearch.Index.
	SearchIndex
	// SearchKeyword: the search starts after the first argument equal to
	// BeginSearch.Keyword (ASCII case-insensitive), looked for from
	// BeginSearch.StartFrom (negative: counted from the end, searching
	// backwards).
	SearchKeyword
)

// FindKind is how a key specification finds the keys after the first.
type FindKind uint8

const (
	// FindUnknown: the specification yields no keys.
	FindUnknown FindKind = iota
	// FindRange: keys run from the first to LastKey (negative: counted from
	// the end), every KeyStep arguments; with LastKey -1, Limit 2 or more
	// stops at 1/Limit of the remaining arguments.
	FindRange
	// FindKeynum: the argument KeyNumIdx after the first holds the number of
	// keys, which start FirstKey arguments after the first, every KeyStep.
	FindKeynum
)

// BeginSearch is the begin_search part of a key specification.
type BeginSearch struct {
	Kind      SearchKind
	Index     int
	Keyword   string
	StartFrom int
}

// FindKeys is the find_keys part of a key specification.
type FindKeys struct {
	Kind      FindKind
	LastKey   int
	KeyStep   int
	Limit     int
	KeyNumIdx int
	FirstKey  int
}

// KeySpec is one key specification of a command.
type KeySpec struct {
	Flags KeyFlags
	Begin BeginSearch
	Find  FindKeys
}

// Command is one entry of the command table.
type Command struct {
	// Name is lower-case; a subcommand's is "container|sub".
	Name string
	// Arity counts the arguments including the name (and the subcommand
	// name); a negative arity means at least -Arity.
	Arity      int
	Flags      Flags
	Categories CategorySet
	KeySpecs   []KeySpec
	// Subcommands are keyed by the lower-case subcommand name alone.
	Subcommands map[string]*Command
}

// maxName is the longest name Lookup and Sub look up; Redis names are far
// shorter, and longer argv[0] values are invalid names anyway.
const maxName = 64

func lookupIn(m map[string]*Command, name []byte) *Command {
	var buf [maxName]byte
	if len(name) > len(buf) {
		return nil
	}
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return m[string(buf[:len(name)])]
}

// Lookup returns the table entry of a command name, compared ASCII
// case-insensitively, or nil. A name containing '|' never names a
// subcommand: Redis treats it as an unknown command.
func Lookup(name []byte) *Command { return lookupIn(commands, name) }

// Sub returns the subcommand of c named by name (ASCII case-insensitive),
// or nil.
func (c *Command) Sub(name []byte) *Command { return lookupIn(c.Subcommands, name) }

// Categories returns the ACL category names of the table, without '@'.
func Categories() []string { return append([]string(nil), categoryNames[:]...) }

// CategoryByName returns the bit of an ACL category name (without '@').
func CategoryByName(name string) (CategorySet, bool) {
	for i, n := range categoryNames {
		if n == name {
			return 1 << i, true
		}
	}
	return 0, false
}

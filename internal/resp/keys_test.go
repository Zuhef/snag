package resp

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// testArgv is an argument vector whose first len(args) arguments are inside
// the inspect window; argc may declare more.
type testArgv struct {
	t     testing.TB
	argc  int
	args  []string
	calls int
}

func (a *testArgv) Argc() int { return a.argc }

func (a *testArgv) Arg(i int) ([]byte, bool) {
	a.calls++
	if i < 0 || i >= a.argc {
		a.t.Fatalf("Arg(%d) with argc %d", i, a.argc)
	}
	if i >= len(a.args) {
		return nil, false
	}
	return []byte(a.args[i]), true
}

func fullArgv(t testing.TB, args ...string) *testArgv {
	return &testArgv{t: t, argc: len(args), args: args}
}

// entryFor resolves argv the way Classify does: the container's
// subcommand when argv[1] names one.
func entryFor(t *testing.T, args []string) *Command {
	t.Helper()
	c := mustLookup(t, args[0])
	if len(args) > 1 {
		if sub := c.Sub([]byte(args[1])); sub != nil {
			return sub
		}
	}
	return c
}

func seq(prefix string, n int) []string {
	s := make([]string, n)
	for i := range s {
		s[i] = prefix + strconv.Itoa(i)
	}
	return s
}

func TestKeys(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []int
		all  bool
	}{
		{[]string{"GET", "k"}, []int{1}, true},
		{[]string{"get"}, nil, true}, // argc too small: no key, nothing missed
		{[]string{"MSET", "a", "1", "b", "2"}, []int{1, 3}, true},
		{[]string{"MSET", "a", "1", "b"}, []int{1, 3}, true},
		{[]string{"ZUNION", "2", "a", "b", "WEIGHTS", "1", "2"}, []int{2, 3}, true},
		{[]string{"ZUNION", "0"}, nil, true},
		{[]string{"ZUNION", "x", "a"}, nil, true},
		{[]string{"ZUNION", "-1", "a"}, nil, true},
		{[]string{"ZUNION", "01", "a"}, nil, true},
		{[]string{"ZUNION", "5", "a", "b"}, nil, true}, // more keys than arguments
		{[]string{"ZUNION"}, nil, true},
		{[]string{"ZUNIONSTORE", "d", "2", "a", "b"}, []int{1, 3, 4}, true},
		{[]string{"XREAD", "COUNT", "1", "STREAMS", "a", "b", "0", "0"}, []int{4, 5}, true},
		{[]string{"xread", "streams", "a", "b", "c", "0", "0"}, []int{2, 3}, true}, // limit 2: half of the 5 remaining
		{[]string{"XREAD", "COUNT", "1"}, nil, true},
		{[]string{"XREAD", "STREAMS"}, nil, true},
		// Redis compares keywords up to their first NUL.
		{[]string{"XREAD", "STREAMS\x00", "k1", "0"}, []int{2}, true},
		{[]string{"XREAD", "COUNT\x00x", "1", "streams\x00x", "a", "0"}, []int{4}, true},
		{[]string{"XREAD", "\x00STREAMS", "k1", "0"}, nil, true},
		{[]string{"EVAL", "return 1", "2", "a", "b", "c"}, []int{3, 4}, true},
		{[]string{"EVAL", "return 1", "0", "x"}, nil, true},
		{[]string{"BLPOP", "a", "b", "5"}, []int{1, 2}, true},
		{[]string{"BLPOP", "a"}, nil, true},
		{[]string{"LMOVE", "a", "a", "LEFT", "RIGHT"}, []int{1, 2}, true},
		{[]string{"OBJECT", "ENCODING", "k"}, []int{2}, true},
		{[]string{"MEMORY", "USAGE", "k", "SAMPLES", "5"}, []int{2}, true},
		{[]string{"GEORADIUS", "k", "0", "0", "1", "m", "STORE", "d"}, []int{1, 7}, true},
		{[]string{"GEORADIUS", "k", "0", "0", "1", "m", "storedist", "d"}, []int{1, 7}, true},
		{[]string{"GEORADIUS", "k", "0", "0", "1", "m", "STORE"}, []int{1}, true},
		{[]string{"GEORADIUS", "k", "0", "0", "1", "m", "STORE\x00x", "d"}, []int{1, 7}, true},
		{[]string{"SPUBLISH", "ch", "m"}, nil, true}, // not_key
		{[]string{"PING"}, nil, true},
		{[]string{"CONFIG", "SET", "requirepass", "x"}, nil, true},
		{[]string{"AUTH", "user", "pw"}, nil, true},
		// MIGRATE: only argv[3]; the KEYS form is incomplete, so the AUTH
		// password before it is never read as a key.
		{[]string{"MIGRATE", "h", "1", "k", "0", "5", "AUTH", "KEYS"}, []int{3}, false},
		{[]string{"MIGRATE", "h", "1", "", "0", "5", "AUTH", "pw", "KEYS", "a", "b"}, []int{3}, false},
		{[]string{"SORT", "k", "BY", "w*", "STORE", "d"}, []int{1}, false},
		{[]string{"SORT_RO", "k"}, []int{1}, false},
	} {
		a := fullArgv(t, tc.args...)
		got, all := Keys(entryFor(t, tc.args), a)
		if !slices.Equal(got, tc.want) || all != tc.all {
			t.Errorf("Keys(%q) = %v, %v; want %v, %v", tc.args, got, all, tc.want, tc.all)
		}
	}
}

func TestKeysNilCommand(t *testing.T) {
	if got, all := Keys(nil, fullArgv(t, "FOO", "k")); got != nil || !all {
		t.Fatalf("Keys(nil) = %v, %v", got, all)
	}
}

func TestKeysWindow(t *testing.T) {
	mget := mustLookup(t, "mget")
	keyPos := func(n int) []int {
		p := make([]int, n)
		for i := range p {
			p[i] = i + 1
		}
		return p
	}
	// Exactly MaxKeys keys are all examined; one more is not.
	args := append([]string{"MGET"}, seq("k", MaxKeys)...)
	if got, all := Keys(mget, fullArgv(t, args...)); !slices.Equal(got, keyPos(MaxKeys)) || !all {
		t.Fatalf("64 keys: %v, %v", got, all)
	}
	args = append(args, "k64")
	if got, all := Keys(mget, fullArgv(t, args...)); !slices.Equal(got, keyPos(MaxKeys)) || all {
		t.Fatalf("65 keys: %v, %v", got, all)
	}
	// Keys past the window are not examined.
	a := &testArgv{t: t, argc: 20, args: append([]string{"MGET"}, seq("k", 9)...)}
	if got, all := Keys(mget, a); !slices.Equal(got, keyPos(9)) || all {
		t.Fatalf("window of 10: %v, %v", got, all)
	}
	// A huge declared count with a tiny window stops at the window.
	a = &testArgv{t: t, argc: math.MaxInt32, args: []string{"MGET", "a", "b"}}
	if got, all := Keys(mget, a); !slices.Equal(got, []int{1, 2}) || all || a.calls > 10 {
		t.Fatalf("huge argc: %v, %v after %d reads", got, all, a.calls)
	}
	mset := mustLookup(t, "mset")
	a = &testArgv{t: t, argc: math.MaxInt32, args: []string{"MSET", "a", "1", "b"}}
	if got, all := Keys(mset, a); !slices.Equal(got, []int{1, 3}) || all || a.calls > 10 {
		t.Fatalf("huge mset: %v, %v after %d reads", got, all, a.calls)
	}
	// The keyword lies past the window: nothing after it is examined.
	xread := mustLookup(t, "xread")
	a = &testArgv{t: t, argc: 8, args: []string{"XREAD", "COUNT", "1"}}
	if got, all := Keys(xread, a); got != nil || all {
		t.Fatalf("keyword past window: %v, %v", got, all)
	}
	// The numkeys argument lies past the window.
	zunion := mustLookup(t, "zunionstore")
	a = &testArgv{t: t, argc: 5, args: []string{"ZUNIONSTORE", "d"}}
	if got, all := Keys(zunion, a); !slices.Equal(got, []int{1}) || all {
		t.Fatalf("numkeys past window: %v, %v", got, all)
	}
	// A huge numkeys is checked against the arguments before any use.
	a = &testArgv{t: t, argc: math.MaxInt32, args: []string{"ZUNIONSTORE", "d", "9223372036854775807", "a"}}
	if got, all := Keys(zunion, a); !slices.Equal(got, []int{1}) || !all || a.calls > 10 {
		t.Fatalf("huge numkeys: %v, %v after %d reads", got, all, a.calls)
	}
	a = &testArgv{t: t, argc: math.MaxInt32, args: []string{"ZUNIONSTORE", "d", "100", "a"}}
	if got, all := Keys(zunion, a); !slices.Equal(got, []int{1, 3}) || all {
		t.Fatalf("numkeys keys past window: %v, %v", got, all)
	}
}

func TestKeysDedupe(t *testing.T) {
	spec := KeySpec{Flags: KeyRO, Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 1}}
	c := &Command{Name: "x", Arity: -2, KeySpecs: []KeySpec{spec, spec}}
	args := append([]string{"X"}, seq("k", MaxKeys)...)
	if got, all := Keys(c, fullArgv(t, args...)); len(got) != MaxKeys || !all {
		t.Fatalf("overlapping specs: %d keys, %v", len(got), all)
	}
	// The later spec's lower positions come out sorted.
	c.KeySpecs = []KeySpec{
		{Begin: BeginSearch{Kind: SearchIndex, Index: 3}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 2}},
	}
	if got, all := Keys(c, fullArgv(t, "X", "a", "b", "c", "d", "e")); !slices.Equal(got, []int{1, 3, 5}) || !all {
		t.Fatalf("sorted: %v, %v", got, all)
	}
}

// TestKeysMalformedSpecs checks that specs no table should contain yield no
// keys, report that keys may be missed, and never loop or read outside the
// arguments.
func TestKeysMalformedSpecs(t *testing.T) {
	ok := KeySpec{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, KeyStep: 1}}
	for i, ks := range []KeySpec{
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 0}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: -1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 0}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: -3}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchKeyword, Keyword: "K", StartFrom: 0}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchKeyword, Keyword: "", StartFrom: 1}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 1, Limit: -2}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -2, KeyStep: 1, Limit: 2}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: -1, FirstKey: 1, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: 0, FirstKey: 0, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: 0, FirstKey: 1, KeyStep: 0}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: 0, FirstKey: 1, KeyStep: 1}, Flags: KeyIncomplete},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}},
		{Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: 9, Index: 1}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: 9, KeyStep: 1}},
	} {
		c := &Command{Name: "x", Arity: -1, KeySpecs: []KeySpec{ok, ks}}
		a := fullArgv(t, "X", "1", "K", "b", "c")
		if got, all := Keys(c, a); !slices.Equal(got, []int{1}) || all || a.calls > 50 {
			t.Errorf("spec %d %+v: %v, %v after %d reads", i, ks, got, all, a.calls)
		}
	}
	// Extreme values never overflow into a position.
	for _, v := range []int{math.MaxInt, math.MinInt, math.MaxInt32, math.MinInt32} {
		for i, ks := range []KeySpec{
			{Begin: BeginSearch{Kind: SearchIndex, Index: v}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
			{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: v, KeyStep: 1}},
			{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: v, Limit: v}},
			{Begin: BeginSearch{Kind: SearchKeyword, Keyword: "K", StartFrom: v}, Find: FindKeys{Kind: FindRange, LastKey: v, KeyStep: 1}},
			{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: v, FirstKey: v, KeyStep: v}},
			{Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: 0, FirstKey: 1, KeyStep: v}},
		} {
			c := &Command{Name: "x", Arity: -1, KeySpecs: []KeySpec{ks}}
			a := &testArgv{t: t, argc: math.MaxInt32, args: []string{"X", "2", "K", "b", "c"}}
			got, _ := Keys(c, a)
			if len(got) > MaxKeys || a.calls > 200 {
				t.Errorf("value %d spec %d: %v after %d reads", v, i, got, a.calls)
			}
			for _, p := range got {
				if p < 1 || p >= len(a.args) {
					t.Errorf("value %d spec %d: position %d", v, i, p)
				}
			}
		}
	}
}

func TestKeysReverseKeyword(t *testing.T) {
	c := &Command{Name: "x", Arity: -1, KeySpecs: []KeySpec{
		{Begin: BeginSearch{Kind: SearchKeyword, Keyword: "KEYS", StartFrom: -2}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 1}},
	}}
	for _, tc := range []struct {
		args []string
		want []int
	}{
		// The search runs backwards from the penultimate argument, so the
		// last KEYS before it wins.
		{[]string{"X", "KEYS", "a", "keys", "b", "c"}, []int{4, 5}},
		{[]string{"X", "a", "KEYS", "b"}, []int{3}},
		{[]string{"X", "a", "b", "KEYS"}, nil}, // the last argument is not searched
		{[]string{"X", "KEYS"}, nil},
		{[]string{"X"}, nil},
	} {
		if got, all := Keys(c, fullArgv(t, tc.args...)); !slices.Equal(got, tc.want) || !all {
			t.Errorf("%q: %v, %v; want %v", tc.args, got, all, tc.want)
		}
	}
	// The start of a reverse search past the window cannot be read.
	a := &testArgv{t: t, argc: 10, args: []string{"X", "KEYS", "a"}}
	if got, all := Keys(c, a); got != nil || all {
		t.Fatalf("reverse search past window: %v, %v", got, all)
	}
}

// TestKeysTableArgcTooSmall runs every table entry on argument vectors
// shorter than its arity: no panic and no position outside the arguments.
func TestKeysTableArgcTooSmall(t *testing.T) {
	each(func(c *Command) {
		parts := len(nameParts(c.Name))
		for argc := 1; argc <= parts+2; argc++ {
			args := append(nameParts(c.Name), seq("a", 4)...)[:argc]
			got, _ := Keys(c, fullArgv(t, args...))
			for _, p := range got {
				if p < parts || p >= argc {
					t.Errorf("%s argc %d: position %d", c.Name, argc, p)
				}
			}
		}
	})
}

// each calls f for every command and subcommand of the table.
func each(f func(*Command)) {
	for _, name := range sortedKeys(commands) {
		c := commands[name]
		f(c)
		for _, sub := range sortedKeys(c.Subcommands) {
			f(c.Subcommands[sub])
		}
	}
}

// nameParts returns the argv prefix that names c: "object|encoding" is
// OBJECT ENCODING.
func nameParts(name string) []string { return strings.Split(name, "|") }

package resp

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func mustLookup(t *testing.T, name string) *Command {
	t.Helper()
	c := Lookup([]byte(name))
	if c == nil {
		t.Fatalf("Lookup(%q) = nil", name)
	}
	return c
}

// TestCommandTableKeySpecs checks entries whose shape the key interpreter
// and the miss list rely on, as COMMAND INFO reports them on Redis 7.0.
func TestCommandTableKeySpecs(t *testing.T) {
	ro := KeyRO | KeyAccess
	for _, tc := range []struct {
		name  string
		arity int
		flags Flags
		specs []KeySpec
	}{
		{"get", 2, FlagReadonly | FlagFast, []KeySpec{
			{Flags: ro, Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, KeyStep: 1}},
		}},
		{"mset", -3, FlagWrite | FlagDenyoom, []KeySpec{
			{Flags: KeyOW | KeyUpdate, Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 2}},
		}},
		{"zunion", -3, FlagReadonly | FlagMovablekeys, []KeySpec{
			{Flags: ro, Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindKeynum, FirstKey: 1, KeyStep: 1}},
		}},
		{"xread", -4, FlagReadonly | FlagBlocking | FlagMovablekeys, []KeySpec{
			{Flags: ro, Begin: BeginSearch{Kind: SearchKeyword, Keyword: "STREAMS", StartFrom: 1}, Find: FindKeys{Kind: FindRange, LastKey: -1, KeyStep: 1, Limit: 2}},
		}},
		{"eval", -3, FlagNoscript | FlagStale | FlagSkipMonitor | FlagNoMandatoryKeys | FlagMovablekeys, []KeySpec{
			{Flags: KeyRW | KeyAccess | KeyUpdate, Begin: BeginSearch{Kind: SearchIndex, Index: 2}, Find: FindKeys{Kind: FindKeynum, FirstKey: 1, KeyStep: 1}},
		}},
	} {
		c := mustLookup(t, tc.name)
		got := Command{Name: c.Name, Arity: c.Arity, Flags: c.Flags, KeySpecs: c.KeySpecs}
		want := Command{Name: tc.name, Arity: tc.arity, Flags: tc.flags, KeySpecs: tc.specs}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, want)
		}
	}

	m := mustLookup(t, "migrate")
	if len(m.KeySpecs) != 2 ||
		m.KeySpecs[0].Begin != (BeginSearch{Kind: SearchIndex, Index: 3}) || m.KeySpecs[0].Flags&KeyIncomplete != 0 ||
		m.KeySpecs[1].Begin != (BeginSearch{Kind: SearchKeyword, Keyword: "KEYS", StartFrom: -2}) || m.KeySpecs[1].Flags&KeyIncomplete == 0 {
		t.Errorf("migrate key specs: %+v", m.KeySpecs)
	}
	s := mustLookup(t, "sort")
	if len(s.KeySpecs) < 2 || s.KeySpecs[1].Begin.Kind != SearchUnknown || s.KeySpecs[1].Find.Kind != FindUnknown {
		t.Errorf("sort key specs: %+v", s.KeySpecs)
	}
	if b := mustLookup(t, "blpop"); b.Flags&(FlagWrite|FlagBlocking) != FlagWrite|FlagBlocking {
		t.Errorf("blpop flags %b: want write and blocking", b.Flags)
	}
	if c := mustLookup(t, "get"); c.Categories != CatRead|CatString|CatFast {
		t.Errorf("get categories %b", c.Categories)
	}
}

func TestLookup(t *testing.T) {
	for _, name := range []string{"GET", "Get", "get"} {
		if c := Lookup([]byte(name)); c == nil || c.Name != "get" {
			t.Errorf("Lookup(%q) = %+v", name, c)
		}
	}
	// A '|' in argv[0] is an unknown command, never a subcommand; names
	// Redis 7.0 does not know have no entry.
	for _, name := range []string{"config|get", "CONFIG|GET", "", "post", "host:", "snag.0011223344556677", strings.Repeat("a", 65), "get\x00"} {
		if c := Lookup([]byte(name)); c != nil {
			t.Errorf("Lookup(%q) = %s, want nil", name, c.Name)
		}
	}
	cfg := mustLookup(t, "config")
	if sub := cfg.Sub([]byte("GET")); sub == nil || sub.Name != "config|get" || sub.Arity != -3 {
		t.Errorf("config GET = %+v", sub)
	}
	if sub := mustLookup(t, "client").Sub([]byte("setinfo")); sub != nil {
		t.Errorf("client setinfo is not a Redis 7.0 subcommand, got %+v", sub)
	}
	if sub := mustLookup(t, "client").Sub([]byte("SetName")); sub == nil || sub.Name != "client|setname" {
		t.Errorf("client SetName = %+v", sub)
	}
	if sub := mustLookup(t, "get").Sub([]byte("x")); sub != nil {
		t.Errorf("get has no subcommands, got %+v", sub)
	}
	if sub := cfg.Sub([]byte(strings.Repeat("g", 200))); sub != nil {
		t.Errorf("long subcommand name = %+v", sub)
	}
	argv := []byte("ZUNIONSTORE")
	if n := testing.AllocsPerRun(100, func() { _ = Lookup(argv); _ = cfg.Sub(argv) }); n != 0 {
		t.Errorf("Lookup allocates %v times", n)
	}
}

func TestCategories(t *testing.T) {
	want := strings.Fields("keyspace read write set sortedset list hash string bitmap hyperloglog geo stream pubsub admin fast slow blocking dangerous connection transaction scripting")
	got := Categories()
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("Categories() = %v\nwant (any order) %v", got, want)
	}
	got[0] = "changed"
	if Categories()[0] == "changed" {
		t.Fatal("Categories returns the table's own slice")
	}
	for i, name := range want {
		c, ok := CategoryByName(name)
		if !ok || c == 0 || c&(c-1) != 0 {
			t.Fatalf("CategoryByName(%q) = %b, %v", name, c, ok)
		}
		for _, other := range want[:i] {
			if o, _ := CategoryByName(other); o == c {
				t.Fatalf("%s and %s share a bit", name, other)
			}
		}
	}
	if c, _ := CategoryByName("string"); c != CatString {
		t.Fatalf("CategoryByName(string) = %b, want CatString", c)
	}
	for _, bad := range []string{"", "@read", "READ", "nosuch"} {
		if c, ok := CategoryByName(bad); ok || c != 0 {
			t.Errorf("CategoryByName(%q) = %b, %v", bad, c, ok)
		}
	}
}

// TestCommandTableWellFormed checks every entry: names as Lookup expects
// them, only defined flag bits, and key specs the interpreter can read.
func TestCommandTableWellFormed(t *testing.T) {
	allFlags := Flags(1)<<len(flagNames) - 1
	allCats := CategorySet(1)<<len(categoryNames) - 1
	allKey := KeyFlags(1)<<len(keyFlagNames) - 1
	check := func(key string, c *Command, container string) {
		want := key
		if container != "" {
			want = container + "|" + key
		}
		if c.Name != want || !validTableName(key) {
			t.Errorf("entry %q has name %q", key, c.Name)
		}
		if c.Arity == 0 || c.Flags&^allFlags != 0 || c.Categories&^allCats != 0 {
			t.Errorf("%s: arity %d flags %b categories %b", c.Name, c.Arity, c.Flags, c.Categories)
		}
		for i, ks := range c.KeySpecs {
			ok := ks.Flags&^allKey == 0
			switch ks.Begin.Kind {
			case SearchIndex:
				ok = ok && ks.Begin.Index > 0 && ks.Begin.Keyword == ""
			case SearchKeyword:
				ok = ok && ks.Begin.Keyword != "" && ks.Begin.StartFrom != 0 && ks.Begin.Index == 0
			case SearchUnknown:
				ok = ok && ks.Begin == BeginSearch{}
			default:
				ok = false
			}
			switch ks.Find.Kind {
			case FindRange:
				ok = ok && ks.Find.KeyStep > 0 && ks.Find.KeyNumIdx == 0 && ks.Find.FirstKey == 0
			case FindKeynum:
				ok = ok && ks.Find.KeyStep > 0 && ks.Find.FirstKey > 0 && ks.Find.LastKey == 0 && ks.Find.Limit == 0
			case FindUnknown:
				ok = ok && ks.Find == FindKeys{}
			default:
				ok = false
			}
			if !ok {
				t.Errorf("%s key spec %d: %+v", c.Name, i, ks)
			}
		}
	}
	if len(commands) < 200 {
		t.Fatalf("table has %d commands", len(commands))
	}
	for name, c := range commands {
		if strings.Contains(name, "|") {
			t.Errorf("subcommand %q at the top level", name)
		}
		check(name, c, "")
		for sub, sc := range c.Subcommands {
			check(sub, sc, name)
			if len(sc.Subcommands) != 0 {
				t.Errorf("%s has nested subcommands", sc.Name)
			}
		}
	}
}

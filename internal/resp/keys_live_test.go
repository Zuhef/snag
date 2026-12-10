package resp

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file need the server at SNAG_TEST_REDIS_URL (see
// scripts/redis-test-server.sh) and skip without it.

// argvCandidates generates argument vectors for c: distinct filler
// arguments "_<i>" for every argument count the arity allows (up to six
// more than the minimum), with each keyword of a keyword spec placed at
// every searchable position and small key counts in numkeys arguments.
func argvCandidates(c *Command) [][]string {
	parts := nameParts(c.Name)
	counts := []int{c.Arity}
	if c.Arity < 0 {
		counts = nil
		for n := -c.Arity; n <= -c.Arity+6; n++ {
			counts = append(counts, n)
		}
	}
	var out [][]string
	for _, argc := range counts {
		if argc < len(parts) {
			continue
		}
		base := append(slices.Clone(parts), make([]string, argc-len(parts))...)
		for i := len(parts); i < argc; i++ {
			base[i] = "_" + strconv.Itoa(i)
		}
		variants := [][]string{base}
		for _, ks := range c.KeySpecs {
			var next [][]string
			for _, v := range variants {
				next = append(next, v)
				switch {
				case ks.Begin.Kind == SearchKeyword && ks.Begin.StartFrom > 0:
					for p := ks.Begin.StartFrom; p < argc; p++ {
						// Keep the arguments around a keyword fillers, so
						// that every key maps back to one position.
						if !filler(v[p]) || p > len(parts) && !filler(v[p-1]) || p+1 < argc && !filler(v[p+1]) {
							continue
						}
						w := slices.Clone(v)
						w[p] = ks.Begin.Keyword
						next = append(next, w)
					}
				case ks.Begin.Kind == SearchIndex && ks.Find.Kind == FindKeynum:
					p := ks.Begin.Index + ks.Find.KeyNumIdx
					for n := 0; n <= 3 && p < argc && filler(v[p]); n++ {
						w := slices.Clone(v)
						w[p] = strconv.Itoa(n)
						next = append(next, w)
					}
				}
			}
			variants = next
		}
		out = append(out, variants...)
	}
	return out
}

// filler reports whether s is one of argvCandidates' filler arguments.
func filler(s string) bool { return strings.HasPrefix(s, "_") }

// TestKeysAgainstGetkeys compares Keys with COMMAND GETKEYS for every
// command and subcommand of the table on generated argument vectors. Only
// COMMAND GETKEYS is sent; no command of the table is run. On the
// generated vectors (whose arguments are never empty, so MIGRATE's KEYS
// form with an empty argv[3] is not among them) Keys never names an
// argument the server does not; it names exactly the server's keys
// whenever it reports every key examined, and it does so for every
// command whose key specs are all complete.
func TestKeysAgainstGetkeys(t *testing.T) {
	c := dialLive(t, testRedisURL(t))
	compared, keyless, commandsWithKeys := 0, 0, 0
	each(func(cmd *Command) {
		hasKeys := slices.ContainsFunc(cmd.KeySpecs, func(ks KeySpec) bool { return ks.Flags&KeyNotKey == 0 })
		if hasKeys {
			commandsWithKeys++
		}
		complete := !slices.ContainsFunc(cmd.KeySpecs, func(ks KeySpec) bool {
			return ks.Flags&KeyNotKey == 0 && (ks.Flags&KeyIncomplete != 0 || ks.Begin.Kind == SearchUnknown || ks.Find.Kind == FindUnknown)
		})
		matched := false
		for _, argv := range argvCandidates(cmd) {
			got, all := Keys(cmd, fullArgv(t, argv...))
			if complete && !all {
				t.Errorf("%s %q: complete key specs, but not every key examined", cmd.Name, argv)
			}
			v, err := c.do(append([]string{"COMMAND", "GETKEYS"}, argv...)...)
			if err != nil {
				if v.typ != '-' {
					t.Fatalf("COMMAND GETKEYS %q: %v", argv, err)
				}
				if v.str == "ERR The command has no key arguments" {
					keyless++
					if len(got) != 0 || !all {
						t.Errorf("%s %q: Keys = %v, %v; the server finds no key", cmd.Name, argv, got, all)
					}
				}
				// Otherwise the server refuses the arguments as a syntax
				// error; there is nothing to compare.
				continue
			}
			var want []int
			for _, e := range v.elems {
				i := slices.Index(argv, e.str)
				if i < 0 || !filler(e.str) {
					t.Fatalf("COMMAND GETKEYS %q returned %q, not a filler argument", argv, e.str)
				}
				want = append(want, i)
			}
			slices.Sort(want)
			compared++
			matched = matched || len(want) > 0
			for _, p := range got {
				if !slices.Contains(want, p) {
					t.Errorf("%s %q: Keys returned position %d, the server %v", cmd.Name, argv, p, want)
				}
			}
			if all && !slices.Equal(got, want) {
				t.Errorf("%s %q: Keys = %v (all examined), the server %v", cmd.Name, argv, got, want)
			}
		}
		if hasKeys && !matched {
			t.Errorf("%s: no generated argument vector had keys the server would extract", cmd.Name)
		}
	})
	t.Logf("compared %d argument vectors of %d commands with keys, and %d vectors without keys", compared, commandsWithKeys, keyless)
	if commandsWithKeys < 150 || keyless < 100 {
		t.Fatalf("only %d commands with keys, %d vectors without", commandsWithKeys, keyless)
	}
}

// TestMissKeysNeverCreated runs every command on the miss list, with its
// keys renamed the way redis_miss renames them, in a database of its own,
// and checks that each answers with a missing-key reply and that no renamed
// key comes into existence.
func TestMissKeysNeverCreated(t *testing.T) {
	c := dialLive(t, testRedisURL(t))
	const db = "15"
	if _, err := c.do("SELECT", db); err != nil {
		t.Fatalf("SELECT %s: %v", db, err)
	}
	before, err := c.do("DBSIZE")
	if err != nil {
		t.Fatal(err)
	}
	var nonce Nonce
	copy(nonce[:], fmt.Sprintf("%08d", os.Getpid()))
	suffix := nonce.MissSuffix()
	// Arguments after the key for commands no filler value satisfies.
	missArgs := map[string][]string{
		"georadius_ro": {"0", "0", "1", "m"},
		"geosearch":    {"FROMLONLAT", "0", "0", "BYRADIUS", "1", "m"},
	}
	// The commands whose answer for a missing key is an error.
	missErrors := map[string]string{
		"xinfo|consumers": "ERR no such key",
		"xinfo|groups":    "ERR no such key",
		"xinfo|stream":    "ERR no such key",
		"xpending":        "NOGROUP No such key '_1' or consumer group",
	}
	ran := 0
	each(func(cmd *Command) {
		if !MissAllowed(cmd, nil) {
			return
		}
		candidates := argvCandidates(cmd)
		if tail, ok := missArgs[cmd.Name]; ok {
			candidates = [][]string{append([]string{cmd.Name, "_1"}, tail...)}
		}
		for _, argv := range candidates {
			a := fullArgv(t, argv...)
			keys, all := Keys(cmd, a)
			if !all || len(keys) == 0 || !MissAllowed(cmd, a) {
				continue
			}
			for _, p := range keys {
				argv[p] += suffix
			}
			// Fill the other arguments with values the command parses.
			var replyErr error
			for _, fill := range []string{"0", "1", "-"} {
				w := slices.Clone(argv)
				for i, s := range w {
					if filler(s) && !slices.Contains(keys, i) {
						w[i] = fill
					}
				}
				v, err := c.do(w...)
				if err != nil && v.typ != '-' {
					t.Fatalf("%q: %v", w, err)
				}
				if replyErr = err; err == nil {
					if !missValue(v) {
						t.Errorf("%q answered %+v, not a missing-key reply", w, v)
					}
					break
				}
			}
			ran++
			want, wantErr := missErrors[cmd.Name]
			switch {
			case replyErr == nil && wantErr:
				t.Errorf("%s answered a missing key without the error %q", cmd.Name, want)
			case replyErr != nil && (!wantErr || !strings.HasPrefix(replyErr.Error(), want)):
				t.Errorf("%s: %v", cmd.Name, replyErr)
			}
			return
		}
		t.Errorf("%s: no argument vector the miss list allows", cmd.Name)
	})
	t.Logf("ran %d commands", ran)
	if ran < 50 {
		t.Fatalf("ran only %d commands", ran)
	}
	after, err := c.do("DBSIZE")
	if err != nil {
		t.Fatal(err)
	}
	if after.num != before.num {
		t.Errorf("DBSIZE of db %s went from %d to %d", db, before.num, after.num)
	}
	cursor := "0"
	for {
		v, err := c.do("SCAN", cursor, "MATCH", "*snag-miss*", "COUNT", "1000")
		if err != nil || len(v.elems) != 2 {
			t.Fatalf("SCAN: %v", err)
		}
		for _, k := range v.elems[1].elems {
			t.Errorf("key %q exists", k.str)
		}
		if cursor = v.elems[0].str; cursor == "0" {
			break
		}
	}
}

// missValue reports whether v is a reply a command gives for keys that do
// not exist: a null, 0 or -2, an empty string, the string 0 (the final
// cursor of the SCAN family), the status none, or an array of such replies.
func missValue(v value) bool {
	switch v.typ {
	case ':':
		return v.num == 0 || v.num == -2
	case '$':
		return v.null || v.str == "" || v.str == "0"
	case '+':
		return v.str == "none"
	case '*':
		for _, e := range v.elems {
			if !missValue(e) {
				return false
			}
		}
		return true
	}
	return false
}

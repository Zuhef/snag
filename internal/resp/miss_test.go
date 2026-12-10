package resp

import (
	"testing"
)

func TestMissAllowed(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"GET", "k"}, true},
		{[]string{"MGET", "a", "b"}, true},
		{[]string{"HGETALL", "h"}, true},
		{[]string{"TTL", "k"}, true},
		{[]string{"TYPE", "k"}, true},
		{[]string{"OBJECT", "ENCODING", "k"}, true},
		{[]string{"XRANGE", "s", "-", "+"}, true},
		{[]string{"SET", "k", "v"}, false},
		{[]string{"DEL", "k"}, false},
		{[]string{"GETDEL", "k"}, false},
		{[]string{"BLPOP", "k", "1"}, false}, // a write: no empty-queue simulation
		{[]string{"EVAL_RO", "return 1", "1", "k"}, false},
		{[]string{"FCALL_RO", "f", "1", "k"}, false},
		{[]string{"SORT_RO", "k"}, false}, // its BY/GET keys cannot be found
		{[]string{"PING"}, false},
		{[]string{"KEYS", "*"}, false},
		{[]string{"OBJECT"}, false},
		{[]string{"SUBSCRIBE", "c"}, false},
		// XREAD blocks only with BLOCK; a miss must time out.
		{[]string{"XREAD", "STREAMS", "s", "0"}, true},
		{[]string{"XREAD", "COUNT", "5", "STREAMS", "s", "0"}, true},
		{[]string{"XREAD", "BLOCK", "200", "STREAMS", "s", "0"}, true},
		{[]string{"xread", "count", "1", "block", "1", "streams", "s", "0"}, true},
		{[]string{"XREAD", "BLOCK", "0", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "-1", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "01", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "+5", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "x", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "1.5", "STREAMS", "s", "0"}, false},
		// The server takes the last BLOCK.
		{[]string{"XREAD", "BLOCK", "200", "BLOCK", "0", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "0", "BLOCK", "200", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK", "200", "BLOCK", "300", "STREAMS", "s", "0"}, true},
		{[]string{"XREAD", "NOACK", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "BLOCK"}, false},
		{[]string{"XREAD", "COUNT", "1"}, false},
		// Redis compares option words up to their first NUL.
		{[]string{"XREAD", "BLOCK\x00", "0", "STREAMS", "s", "0"}, false},
		{[]string{"XREAD", "block\x00x", "200", "STREAMS\x00", "s", "0"}, true},
		{[]string{"XREAD", "\x00BLOCK", "200", "STREAMS", "s", "0"}, false},
		// Read-only; its key spec is RW only because a read may cache the
		// count in an existing key, and a renamed key never exists.
		{[]string{"PFCOUNT", "k"}, true},
		{[]string{"PFCOUNT", "a", "b"}, true},
	} {
		c := entryFor(t, tc.args)
		if got := MissAllowed(c, fullArgv(t, tc.args...)); got != tc.want {
			t.Errorf("MissAllowed(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
	if MissAllowed(nil, fullArgv(t, "FOO", "k")) || MissAllowed(nil, nil) {
		t.Error("a command missing from the table is allowed")
	}
	// The options before STREAMS lie past the window.
	xread := mustLookup(t, "xread")
	if MissAllowed(xread, &testArgv{t: t, argc: 6, args: []string{"XREAD", "BLOCK"}}) {
		t.Error("BLOCK value past the window is allowed")
	}
	if MissAllowed(xread, &testArgv{t: t, argc: 6, args: []string{"XREAD", "BLOCK", "5", "STREAMS"}}) != true {
		t.Error("STREAMS inside the window is refused")
	}
	if MissAllowed(xread, &testArgv{t: t, argc: 6, args: []string{"XREAD", "BLOCK", "5"}}) {
		t.Error("STREAMS past the window is allowed")
	}
}

// TestMissAllowedStatic checks the argument-independent answer that
// validation uses: a nil Argv.
func TestMissAllowedStatic(t *testing.T) {
	for name, want := range map[string]bool{"get": true, "xread": true, "set": false, "sort_ro": false, "eval_ro": false, "blpop": false, "ping": false, "pfcount": true} {
		if got := MissAllowed(mustLookup(t, name), nil); got != want {
			t.Errorf("MissAllowed(%s, nil) = %v, want %v", name, got, want)
		}
	}
	if !MissAllowed(mustLookup(t, "object").Sub([]byte("encoding")), nil) {
		t.Error("object|encoding is refused")
	}
}

// TestMissListTable checks every entry of the table: only read-only
// commands with keys outside @scripting are on the list, and every
// read-only blocking command with keys has a timeout locator.
func TestMissListTable(t *testing.T) {
	n := 0
	each(func(c *Command) {
		hasKeys := false
		for _, ks := range c.KeySpecs {
			hasKeys = hasKeys || ks.Flags&KeyNotKey == 0
		}
		if c.Flags&(FlagReadonly|FlagBlocking) == FlagReadonly|FlagBlocking && hasKeys && timeoutLocators[c.Name] == nil {
			t.Errorf("%s is read-only and blocking but has no timeout locator", c.Name)
		}
		if !MissAllowed(c, nil) {
			return
		}
		n++
		if c.Flags&FlagReadonly == 0 || c.Flags&FlagWrite != 0 || c.Categories&(CatScripting|CatWrite) != 0 || !hasKeys {
			t.Errorf("%s is on the miss list: flags %b categories %b", c.Name, c.Flags, c.Categories)
		}
		for _, ks := range c.KeySpecs {
			if ks.Flags&KeyNotKey == 0 && (ks.Flags&KeyIncomplete != 0 || ks.Begin.Kind == SearchUnknown || ks.Find.Kind == FindUnknown) {
				t.Errorf("%s is on the miss list with an incomplete key spec", c.Name)
			}
		}
	})
	if n < 50 {
		t.Fatalf("only %d commands on the miss list", n)
	}
	for name := range timeoutLocators {
		if c := Lookup([]byte(name)); c == nil || c.Flags&FlagBlocking == 0 {
			t.Errorf("timeout locator for %s, which is not a blocking command of the table", name)
		}
	}
}

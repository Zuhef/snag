package resp

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// inspect frames the first request of in, classifies and examines it, and
// returns the info and the reader positioned before WriteRest.
func inspect(t *testing.T, in string) (*CommandInfo, *CommandReader) {
	t.Helper()
	r := NewCommandReader(strings.NewReader(in))
	if k, err := r.Next(); k != Multibulk || err != nil {
		t.Fatalf("Next(%q) = %v, %v", in, k, err)
	}
	info, err := Classify(r)
	if err != nil {
		t.Fatalf("Classify(%q): %v", in, err)
	}
	if !info.Guard {
		if err := info.Examine(r); err != nil {
			t.Fatalf("Examine(%q): %v", in, err)
		}
	}
	return info, r
}

func TestClassifyGuard(t *testing.T) {
	big := strings.Repeat("a", 70<<10)
	for _, in := range []string{
		cmd("post"), cmd("POST"), cmd("Post", "/", "HTTP/1.1"), cmd("host:"), cmd("Host:", "x"), cmd("HOST:", "x", "y"),
		// Redis compares the name up to its first NUL.
		cmd("POST\x00x"), cmd("host:\x00"), cmd("Host:\x00", "x"),
		cmd("post\x00" + strings.Repeat("a", 60)),
		cmd("post\x00" + big), // past the window
	} {
		r := NewCommandReader(strings.NewReader(in))
		if _, err := r.Next(); err != nil {
			t.Fatal(err)
		}
		info, err := Classify(r)
		if err != nil || !info.Guard || info.Name != "" || info.Known || info.Method() != "unknown" || r.NArgs() > 1 {
			t.Errorf("%.40q: %+v, %v, %d args read", in, info, err, r.NArgs())
		}
	}
	for _, in := range []string{cmd("posts"), cmd("host"), cmd("GET", "post"), cmd("hos:"), cmd("\x00post"), cmd("pos\x00t"), cmd("posts\x00")} {
		if info, _ := inspect(t, in); info.Guard {
			t.Errorf("%q: guard", in)
		}
	}
}

func TestClassifyNames(t *testing.T) {
	for _, tc := range []struct {
		in     string
		name   string
		known  bool
		method string
	}{
		{cmd("GET", "k"), "get", true, "get"},
		{cmd("gEt", "k"), "get", true, "get"},
		{cmd("CONFIG", "SET", "requirepass", "x"), "config|set", true, "config|set"},
		{cmd("config", "nosuch"), "config", true, "config"},
		{cmd("CONFIG"), "config", true, "config"},
		{cmd("OBJECT", "Encoding", "k"), "object|encoding", true, "object|encoding"},
		{cmd("CLIENT", "SETINFO", "lib-name", "x"), "client", true, "client"},
		{cmd("FOO", "bar"), "foo", false, "unknown"},
		{cmd("Snag.0a1b2c_7"), "snag.0a1b2c_7", false, "unknown"},
		{cmd("hunter2"), "hunter2", false, "unknown"},
		// Invalid names match no redis_command rule.
		{cmd("config|set", "save", "x"), "", false, "unknown"},
		{cmd("CONFIG|GET"), "", false, "unknown"},
		{cmd(""), "", false, "unknown"},
		{cmd(strings.Repeat("a", 65)), "", false, "unknown"},
		// A NUL makes a name invalid and a subcommand unknown: the server
		// looks both up by their whole length.
		{cmd("get\x00"), "", false, "unknown"},
		{cmd("GET\x00x", "k"), "", false, "unknown"},
		{cmd("get\x00" + strings.Repeat("a", 70<<10)), "", false, "unknown"}, // past the window
		{cmd("OBJECT", "ENCODING\x00x", "k"), "object", true, "object"},
		{cmd("CONFIG", "GET\x00", "x"), "config", true, "config"},
		{cmd("\x00get"), "", false, "unknown"},
		{cmd(strings.Repeat("a", 65) + "\x00"), "", false, "unknown"},
		{cmd("foo\x00\xff"), "", false, "unknown"},
		{cmd("g et"), "", false, "unknown"},
		{cmd("g\x7fet"), "", false, "unknown"},
		{cmd("g\xc3\xa9t"), "", false, "unknown"},
		{cmd("\x01get"), "", false, "unknown"},
		{cmd(strings.Repeat("a", 70<<10)), "", false, "unknown"}, // past the window
	} {
		info, _ := inspect(t, tc.in)
		if info.Name != tc.name || info.Known != tc.known || info.Method() != tc.method || info.Guard {
			t.Errorf("%.40q: name %q known %v method %q; want %q %v %q", tc.in, info.Name, info.Known, info.Method(), tc.name, tc.known, tc.method)
		}
		if (info.Entry != nil) != tc.known || (info.Entry != nil && info.Entry.Name != tc.name) {
			t.Errorf("%.40q: entry %+v", tc.in, info.Entry)
		}
		if !tc.known && (info.Categories != 0 || len(info.Keys) != 0 || info.MissAllowed) {
			t.Errorf("%.40q: unknown command with categories %b keys %v miss %v", tc.in, info.Categories, info.Keys, info.MissAllowed)
		}
	}
	if info, _ := inspect(t, cmd("GET", "k")); info.Categories != CatRead|CatString|CatFast {
		t.Errorf("get categories %b", info.Categories)
	}
	// "65 bytes" is the first invalid length.
	if info, _ := inspect(t, cmd(strings.Repeat("a", 64))); info.Name != strings.Repeat("a", 64) {
		t.Errorf("64-byte name: %q", info.Name)
	}
}

func TestClassifyProtected(t *testing.T) {
	for _, tc := range []struct {
		in        string
		protected string
	}{
		{cmd("AUTH", "pw"), "auth"},
		{cmd("auth", "user", "pw"), "auth"},
		{cmd("HELLO", "3", "AUTH", "u", "p"), "hello"},
		{cmd("Select", "1"), "select"},
		{cmd("RESET"), "reset"},
		{cmd("QUIT"), "quit"},
		{cmd("MULTI"), "multi"},
		{cmd("multi"), "multi"},
		{cmd("CLIENT", "SETNAME", "x"), "client|setname"},
		{cmd("client", "setname"), "client|setname"},
		// Unknown to a 7.0 table, still protected.
		{cmd("CLIENT", "SETINFO", "lib-name", "x"), "client|setinfo"},
		{cmd("CLIENT", "LIST"), ""},
		{cmd("CLIENT"), ""},
		{cmd("GET", "auth"), ""},
		{cmd("EXEC"), ""},
		{cmd("authx"), ""},
		// A name with a NUL runs as the command before the NUL when its
		// hash collides with that command's.
		{cmd("multi\x00x"), "multi"},
		{cmd("multi\x00" + strings.Repeat("a", 60)), "multi"},
		{cmd("AUTH\x00", "pw"), "auth"},
		{cmd("CLIENT", "SETNAME\x00x", "nm"), "client|setname"},
		{cmd("client\x00x", "setinfo\x00", "lib-name", "x"), "client|setinfo"},
		{cmd("CLIENT", "SETNAME\x00"+strings.Repeat("a", 70<<10), "nm"), "client|setname"}, // past the window
		{cmd("\x00multi"), ""},
	} {
		info, _ := inspect(t, tc.in)
		if info.Protected != tc.protected {
			t.Errorf("%q: protected %q, want %q", tc.in, info.Protected, tc.protected)
		}
		if tc.protected != "" && info.Categories != 0 {
			t.Errorf("%q: protected command with categories %b", tc.in, info.Categories)
		}
	}
}

// TestClassifyProtectedWithoutTable checks that protected names do not
// depend on the table: CLIENT SETINFO is protected although the table
// lacks the subcommand, and a table without CLIENT changes nothing.
func TestClassifyProtectedWithoutTable(t *testing.T) {
	saved := commands
	t.Cleanup(func() { commands = saved })
	commands = map[string]*Command{}
	for in, want := range map[string]string{
		cmd("CLIENT", "SETINFO", "lib-ver", "1"): "client|setinfo",
		cmd("CLIENT", "SETNAME", "x"):            "client|setname",
		cmd("MULTI"):                             "multi",
		cmd("HELLO", "3"):                        "hello",
	} {
		info, _ := inspect(t, in)
		if info.Protected != want || info.Known {
			t.Errorf("%q: %+v", in, info)
		}
	}
	if info, _ := inspect(t, cmd("EXEC")); info.Class != ClassExec {
		t.Errorf("exec without a table: class %v", info.Class)
	}
	if info, _ := inspect(t, cmd("SSUBSCRIBE", "c")); info.Passthrough != PassSubscribe {
		t.Errorf("ssubscribe without a table: %q", info.Passthrough)
	}
}

func TestClassifyClassAndPassthrough(t *testing.T) {
	for _, tc := range []struct {
		in    string
		class Class
		pass  string
	}{
		{cmd("EXEC"), ClassExec, ""},
		{cmd("exec"), ClassExec, ""},
		{cmd("DISCARD"), ClassDiscard, ""},
		{cmd("HELLO", "3"), ClassHello, ""},
		{cmd("hello"), ClassHello, ""},
		{cmd("RESET"), ClassReset, ""},
		{cmd("GET", "k"), ClassNone, ""},
		{cmd("SUBSCRIBE", "c"), ClassNone, PassSubscribe},
		{cmd("psubscribe", "c*"), ClassNone, PassSubscribe},
		{cmd("SSUBSCRIBE", "c"), ClassNone, PassSubscribe},
		{cmd("UNSUBSCRIBE"), ClassNone, PassSubscribe},
		{cmd("PUNSUBSCRIBE"), ClassNone, PassSubscribe},
		{cmd("SUNSUBSCRIBE"), ClassNone, PassSubscribe},
		{cmd("PUBLISH", "c", "m"), ClassNone, ""},
		{cmd("SPUBLISH", "c", "m"), ClassNone, ""},
		{cmd("PUBSUB", "CHANNELS"), ClassNone, ""},
		{cmd("MONITOR"), ClassNone, PassMonitor},
		{cmd("CLIENT", "REPLY", "OFF"), ClassNone, PassClientReply},
		{cmd("client", "reply", "skip"), ClassNone, PassClientReply},
		{cmd("CLIENT", "REPLY", "ON"), ClassNone, ""},
		{cmd("CLIENT", "REPLY"), ClassNone, ""},
		{cmd("CLIENT", "KILL", "OFF"), ClassNone, ""},
		{cmd("REPLCONF", "ACK", "1"), ClassNone, PassReplication},
		{cmd("REPLCONF", "GETACK", "*"), ClassNone, PassReplication},
		{cmd("replconf", "capa", "eof"), ClassNone, PassReplication},
		{cmd("SYNC"), ClassNone, PassReplication},
		{cmd("PSYNC", "?", "-1"), ClassNone, PassReplication},
		// A name with a NUL runs as the command before the NUL when its
		// hash collides with that command's, so HELLO, RESET and the
		// passthrough names are read up to the first NUL. EXEC and DISCARD
		// follow the whole name: the server usually rejects exec\x00x as
		// unknown and keeps the transaction open. Option words are C
		// strings to Redis.
		{cmd("exec\x00x"), ClassNone, ""},
		{cmd("DISCARD\x00"), ClassNone, ""},
		{cmd("hello\x00x", "3"), ClassHello, ""},
		{cmd("reset\x00" + strings.Repeat("a", 60)), ClassReset, ""},
		{cmd("subscribe\x00x", "c"), ClassNone, PassSubscribe},
		{cmd("Monitor\x00x"), ClassNone, PassMonitor},
		{cmd("replconf\x00", "ACK", "1"), ClassNone, PassReplication},
		{cmd("CLIENT", "REPLY", "OFF\x00x"), ClassNone, PassClientReply},
		{cmd("client", "reply", "skip\x00"), ClassNone, PassClientReply},
		{cmd("CLIENT\x00x", "REPLY\x00y", "Off\x00z"), ClassNone, PassClientReply},
		{cmd("CLIENT", "REPLY", "ON\x00x"), ClassNone, ""},
		{cmd("CLIENT", "REPLY", "\x00off"), ClassNone, ""},
		// Words past the window: the head of the next argument is read; a
		// later one cannot be, and CLIENT may then be CLIENT REPLY OFF.
		{cmd("subscribe\x00" + strings.Repeat("a", 70<<10)), ClassNone, PassSubscribe},
		{cmd("CLIENT", "REPLY", "OFF\x00"+strings.Repeat("a", 70<<10)), ClassNone, PassClientReply},
		{cmd("CLIENT", "REPLY", "ON"+strings.Repeat("a", 70<<10)), ClassNone, ""},
		{cmd("CLIENT", "REPLY\x00"+strings.Repeat("a", 70<<10), "OFF"), ClassNone, PassClientReply},
		{cmd("CLIENT\x00"+strings.Repeat("a", 70<<10), "REPLY", "OFF"), ClassNone, PassClientReply},
		{cmd("CLIENT", strings.Repeat("a", 70<<10), "OFF"), ClassNone, ""},
		{cmd("CLIENT", "REPLY\x00"+strings.Repeat("a", 65500), "OFF"), ClassNone, PassClientReply},
		{cmd("CLIENT", "REPLY\x00"+strings.Repeat("a", 65500), "ON"), ClassNone, ""},
	} {
		info, _ := inspect(t, tc.in)
		if info.Class != tc.class || info.Passthrough != tc.pass {
			t.Errorf("%.60q: class %v passthrough %q; want %v %q", tc.in, info.Class, info.Passthrough, tc.class, tc.pass)
		}
		if tc.pass != "" && info.MissAllowed {
			t.Errorf("%q: passthrough trigger on the miss list", tc.in)
		}
	}
}

// TestPassReasons pins the redis.passthrough values.
func TestPassReasons(t *testing.T) {
	got := []string{PassSubscribe, PassMonitor, PassClientReply, PassReplication, PassInline}
	if want := []string{"subscribe", "monitor", "client_reply", "replication", "inline"}; !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
}

// TestInspectWindow checks that classification and key extraction read
// exactly the arguments they need into the window, and that the request
// still relays byte for byte afterwards.
func TestInspectWindow(t *testing.T) {
	mget := append([]string{"MGET"}, seq("k", 100)...)
	for _, tc := range []struct {
		args     []string
		classify int // arguments in the window after Classify
		examine  int // and after Examine
	}{
		{[]string{"AUTH", "pw"}, 1, 1},
		{[]string{"AUTH", "user", "pw"}, 1, 1},
		{[]string{"HELLO", "3", "AUTH", "u", "p"}, 1, 1},
		{[]string{"SET", "k", "v"}, 1, 2},
		{[]string{"GET", "k"}, 1, 2},
		{[]string{"CONFIG", "SET", "requirepass", "x"}, 2, 2},
		{[]string{"ACL", "SETUSER", "u", "on", ">pw"}, 2, 2},
		{[]string{"CLIENT", "REPLY", "OFF"}, 3, 3},
		{[]string{"CLIENT", "SETNAME", "x"}, 2, 2},
		{[]string{"CLIENT", "KILL", "x"}, 2, 2},
		{[]string{"MIGRATE", "h", "1", "k", "0", "5", "AUTH", "pw"}, 1, 4},
		{[]string{"BLPOP", "k", "5"}, 1, 2},
		{[]string{"EVAL", "script", "1", "k", "argv"}, 1, 4},
		{[]string{"FOO", "secret"}, 1, 1},
		{[]string{"PING", "x"}, 1, 1},
		{[]string{"XREAD", "COUNT", "1", "STREAMS", "a", "b", "0", "0"}, 1, 6},
		{mget, 1, MaxKeys + 1},
		// An argument past the window is classified from its head, which
		// stays unread.
		{[]string{"CLIENT", "REPLY", "OFF\x00" + strings.Repeat("a", 70<<10)}, 2, 2},
		{[]string{"post\x00" + strings.Repeat("a", 70<<10)}, 0, 0},
		{[]string{"GET", strings.Repeat("k", 70<<10)}, 1, 1},
		// OFF is shorter than the head read but no longer fits.
		{[]string{"CLIENT", "REPLY\x00" + strings.Repeat("a", 65500), "OFF"}, 2, 2},
	} {
		in := cmd(tc.args...)
		r := NewCommandReader(strings.NewReader(in))
		if _, err := r.Next(); err != nil {
			t.Fatal(err)
		}
		info, err := Classify(r)
		if err != nil || r.NArgs() != tc.classify {
			t.Errorf("%.40q: Classify read %d arguments (%v), want %d", tc.args, r.NArgs(), err, tc.classify)
			continue
		}
		if err := info.Examine(r); err != nil || r.NArgs() != tc.examine {
			t.Errorf("%.40q: Examine read %d arguments (%v), want %d", tc.args, r.NArgs(), err, tc.examine)
		}
		var out bytes.Buffer
		out.Write(r.Window())
		if err := r.WriteRest(&out); err != nil || out.String() != in {
			t.Errorf("%.40q: relayed %q, %v", tc.args, out.String(), err)
		}
	}
}

func TestExamineKeys(t *testing.T) {
	for _, tc := range []struct {
		args []string
		keys []int
		all  bool
		miss bool
	}{
		{[]string{"GET", "k"}, []int{1}, true, true},
		{[]string{"GET"}, nil, true, false}, // nothing to rename
		{[]string{"SET", "k", "v"}, []int{1}, true, false},
		{[]string{"XREAD", "BLOCK", "0", "STREAMS", "s", "0"}, []int{4}, true, false},
		{[]string{"XREAD", "BLOCK", "200", "STREAMS", "s", "0"}, []int{4}, true, true},
		{[]string{"SORT_RO", "k"}, []int{1}, false, false},
		{[]string{"FOO", "k"}, nil, true, false},
		{[]string{"GET\x00x", "k"}, nil, true, false},
		{[]string{"OBJECT", "ENCODING\x00x", "k"}, nil, true, false},
		{[]string{"AUTH", "pw"}, nil, true, false},
		{append([]string{"MGET"}, seq("k", 65)...), func() []int {
			p := make([]int, MaxKeys)
			for i := range p {
				p[i] = i + 1
			}
			return p
		}(), false, false},
	} {
		info, _ := inspect(t, cmd(tc.args...))
		if !slices.Equal(info.Keys, tc.keys) || info.AllKeysExamined != tc.all || info.MissAllowed != tc.miss {
			t.Errorf("%.40q: keys %v all %v miss %v; want %v %v %v", tc.args, info.Keys, info.AllKeysExamined, info.MissAllowed, tc.keys, tc.all, tc.miss)
		}
	}
	// A key exactly at the end of the window is examined; one byte more
	// is past it.
	for _, extra := range []int{0, 1} {
		head := "*2\r\n$3\r\nGET\r\n"
		n := MaxWindow - len(head) - len("$65517\r\n") - 2 + extra
		in := cmd("GET", strings.Repeat("k", n))
		info, r := inspect(t, in)
		if want := extra == 0; info.AllKeysExamined != want || (len(info.Keys) == 1) != want {
			t.Errorf("key of %d bytes: keys %v all %v (window %d)", n, info.Keys, info.AllKeysExamined, len(r.Window()))
		}
	}
}

func TestInspectErrors(t *testing.T) {
	// A protocol error in a key argument comes back from Examine.
	r := NewCommandReader(strings.NewReader("*2\r\n$3\r\nGET\r\n$x\r\n"))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	info, err := Classify(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := info.Examine(r); err != ErrBulkLength {
		t.Fatalf("Examine = %v, want ErrBulkLength", err)
	}
	// The stream ends inside the key.
	r = NewCommandReader(strings.NewReader("*2\r\n$3\r\nGET\r\n$5\r\nab"))
	_, _ = r.Next()
	info, _ = Classify(r)
	if err := info.Examine(r); err != io.ErrUnexpectedEOF {
		t.Fatalf("Examine = %v, want io.ErrUnexpectedEOF", err)
	}
	// An error in argv[0] or argv[1] comes back from Classify.
	for in, want := range map[string]error{
		"*1\r\n+GET\r\n":                    ErrExpectedDollar,
		"*1\r\n$3\r\nGETxx":                 ErrExpectedCRLF,
		"*2\r\n$6\r\nCONFIG\r\n$-1\r\n":     ErrBulkLength,
		"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY": io.ErrUnexpectedEOF,
		// The stream ends inside the head of an argument past the window.
		"*1\r\n$70000\r\npost": io.ErrUnexpectedEOF,
	} {
		r := NewCommandReader(strings.NewReader(in))
		_, _ = r.Next()
		if _, err := Classify(r); err != want {
			t.Errorf("Classify(%q) = %v, want %v", in, err, want)
		}
	}
}

func TestClassifyAllocations(t *testing.T) {
	in := []byte(cmd("GET", "k"))
	r := NewCommandReader(bytes.NewReader(nil))
	n := testing.AllocsPerRun(100, func() {
		r.br.Reset(bytes.NewReader(in))
		_, _ = r.Next()
		info, _ := Classify(r)
		_ = info.Examine(r)
		_ = r.WriteRest(io.Discard)
	})
	// The CommandInfo, the two window views and the key positions.
	if n > 5 {
		t.Fatalf("%v allocations per command", n)
	}
}

// TestClassifyNULLive checks against the server how names and option
// words with a NUL are read, and that Classify, Keys and MissAllowed read
// them the same way. Where the outcome depends on the server's hash seed,
// it tries several names and checks those the server rejects.
func TestClassifyNULLive(t *testing.T) {
	u := testRedisURL(t)
	send := func(c *liveConn, reqs ...string) {
		t.Helper()
		if err := c.conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.conn.Write([]byte(strings.Join(reqs, ""))); err != nil {
			t.Fatal(err)
		}
	}
	reply := func(c *liveConn) (value, error) {
		t.Helper()
		if _, err := c.rr.Next(); err != nil {
			return value{}, err
		}
		var buf bytes.Buffer
		if err := c.rr.Copy(&buf); err != nil {
			t.Fatal(err)
		}
		v, _, err := decodeValue(buf.Bytes(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return v, nil
	}

	// The cross-protocol guard closes the connection.
	for _, name := range []string{"POST\x00x", "host:\x00"} {
		if info, _ := inspect(t, cmd(name)); !info.Guard {
			t.Errorf("%q: no guard", name)
		}
		c := dialLive(t, u)
		send(c, cmd(name), cmd("PING"))
		if v, err := reply(c); err == nil {
			t.Errorf("%q: the server answered %+v", name, v)
		}
	}

	// CLIENT REPLY SKIP drops the reply to PING a.
	skip := cmd("CLIENT", "REPLY", "skip\x00")
	if info, _ := inspect(t, skip); info.Passthrough != PassClientReply {
		t.Errorf("%q: passthrough %q", skip, info.Passthrough)
	}
	c := dialLive(t, u)
	send(c, skip, cmd("PING", "a"), cmd("PING", "b"))
	if v, err := reply(c); err != nil || v.str != "b" {
		t.Errorf("after %q: %+v, %v", skip, v, err)
	}
	// CLIENT REPLY OFF silences PING a; only ON answers.
	off := cmd("CLIENT", "REPLY", "OFF\x00x")
	if info, _ := inspect(t, off); info.Passthrough != PassClientReply {
		t.Errorf("%q: passthrough %q", off, info.Passthrough)
	}
	send(c, off, cmd("PING", "a"), cmd("CLIENT", "REPLY", "ON"))
	if v, err := reply(c); err != nil || v.typ != '+' || v.str != "OK" {
		t.Errorf("after %q: %+v, %v", off, v, err)
	}

	// Keywords.
	for _, args := range [][]string{
		{"XREAD", "STREAMS\x00", "k1", "0"},
		{"GEORADIUS", "k", "0", "0", "1", "m", "STORE\x00x", "d"},
	} {
		keys, all := Keys(entryFor(t, args), fullArgv(t, args...))
		var want []string
		for _, p := range keys {
			want = append(want, args[p])
		}
		v, err := c.do(append([]string{"COMMAND", "GETKEYS"}, args...)...)
		if err != nil || !all {
			t.Fatalf("GETKEYS %q: %v (all %v)", args, err, all)
		}
		var got []string
		for _, e := range v.elems {
			got = append(got, e.str)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: server keys %q, Keys %q", args, got, want)
		}
	}
	// BLOCK\x00 sets the timeout: the read times out with a null.
	block := []string{"XREAD", "BLOCK\x00", "100", "STREAMS", "snag-nul-live", "0"}
	if !MissAllowed(mustLookup(t, "xread"), fullArgv(t, block...)) {
		t.Errorf("%q refused", block)
	}
	if v, err := c.do(block...); err != nil || !v.null {
		t.Errorf("%q: %+v, %v", block, v, err)
	}

	// The server looks command and subcommand names up by their whole
	// length: one with a NUL is unknown unless its hash collides with the
	// name before the NUL, which depends on the hash seed.
	if _, err := c.do("SET", "snag-nul-k", "v"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		at     int
		method string
	}{
		{[]string{"GET\x00", "snag-nul-k"}, 0, "unknown"},
		{[]string{"exists\x00", "snag-nul-k"}, 0, "unknown"},
		{[]string{"OBJECT", "ENCODING\x00", "snag-nul-k"}, 1, "object"},
	} {
		rejected := 0
		for ch := 'a'; ch <= 'z'; ch++ {
			args := slices.Clone(tc.args)
			args[tc.at] += string(ch)
			if v, err := c.do(args...); v.typ != '-' {
				t.Logf("%q runs (its hash collides): %+v, %v", args, v, err)
				continue
			}
			rejected++
			info, _ := inspect(t, cmd(args...))
			if info.Method() != tc.method || len(info.Keys) != 0 || info.MissAllowed {
				t.Errorf("%q, rejected by the server: method %q keys %v miss %v", args, info.Method(), info.Keys, info.MissAllowed)
			}
		}
		if rejected == 0 {
			t.Errorf("%q: the server ran every variant", tc.args)
		}
	}
	// A rejected exec\x00x leaves the transaction open and flagged, so
	// EXEC aborts it; DISCARD in its place would have closed it.
	rejected := 0
	for ch := 'a'; ch <= 'z'; ch++ {
		name := "exec\x00" + string(ch)
		if info, _ := inspect(t, cmd(name)); info.Class != ClassNone || info.Known {
			t.Errorf("%q: class %d known %v", name, info.Class, info.Known)
		}
		if _, err := c.do("MULTI"); err != nil {
			t.Fatal(err)
		}
		if v, err := c.do(name); v.typ != '-' {
			t.Logf("%q runs (its hash collides): %+v, %v", name, v, err)
			continue
		}
		rejected++
		if v, _ := c.do("EXEC"); v.typ != '-' || !strings.HasPrefix(v.str, "EXECABORT") {
			t.Errorf("EXEC after %q: %+v", name, v)
		}
	}
	if rejected == 0 {
		t.Error("the server ran every exec variant")
	}
}

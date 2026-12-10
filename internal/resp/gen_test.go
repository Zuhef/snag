package resp

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The command table in commands_gen.go is generated from the COMMAND reply
// of a live server:
//
//	SNAG_TEST_REDIS_URL=$(scripts/redis-test-server.sh start) \
//	  go test ./internal/resp -run TestGenerateCommandTable -update
//
// Without -update, TestGenerateCommandTable checks the committed table
// against the server instead. Only COMMAND is read (names, arity, flags, ACL
// categories, key specs, subcommands), never COMMAND DOCS; the prose notes
// of key specs are dropped. HELLO supplies the server name and version for
// the header comment; only a BSD-3-licensed server, Valkey or Redis 7.0 to
// 7.2, is accepted.

var update = flag.Bool("update", false, "rewrite commands_gen.go from the COMMAND reply of the server at SNAG_TEST_REDIS_URL")

const genFile = "commands_gen.go"

// value is a decoded RESP2 reply.
type value struct {
	typ   byte // '+', '-', ':', '$', '*'
	str   string
	num   int64
	null  bool
	elems []value
}

// decodeValue decodes one RESP2 reply from b. The test reads only replies
// of the test server, but still bounds nesting and counts by the input.
func decodeValue(b []byte, depth int) (value, []byte, error) {
	if depth > 16 {
		return value{}, nil, errors.New("reply nested too deeply")
	}
	i := bytes.Index(b, []byte("\r\n"))
	if i < 1 {
		return value{}, nil, errors.New("truncated reply")
	}
	typ, line, rest := b[0], string(b[1:i]), b[i+2:]
	v := value{typ: typ}
	switch typ {
	case '+', '-':
		v.str = line
		return v, rest, nil
	case ':':
		n, ok := ParseInt([]byte(line))
		if !ok {
			return v, nil, fmt.Errorf("bad integer %q", line)
		}
		v.num = n
		return v, rest, nil
	case '$':
		n, ok := ParseInt([]byte(line))
		switch {
		case ok && n == -1:
			v.null = true
			return v, rest, nil
		case !ok || n < 0 || n > int64(len(rest))-2 || string(rest[n:n+2]) != "\r\n":
			return v, nil, fmt.Errorf("bad bulk string of length %q", line)
		}
		v.str = string(rest[:n])
		return v, rest[n+2:], nil
	case '*':
		n, ok := ParseInt([]byte(line))
		switch {
		case ok && n == -1:
			v.null = true
			return v, rest, nil
		case !ok || n < 0 || n > int64(len(rest))/3:
			return v, nil, fmt.Errorf("bad array of length %q", line)
		}
		v.elems = make([]value, 0, n)
		for range n {
			var e value
			var err error
			if e, rest, err = decodeValue(rest, depth+1); err != nil {
				return v, nil, err
			}
			v.elems = append(v.elems, e)
		}
		return v, rest, nil
	}
	return v, nil, fmt.Errorf("unexpected reply type %q", typ)
}

// liveConn is a RESP2 connection to the server named by SNAG_TEST_REDIS_URL.
type liveConn struct {
	conn net.Conn
	rr   *ReplyReader
	// server and version come from the HELLO reply.
	server, version string
}

func testRedisURL(t testing.TB) string {
	t.Helper()
	u := os.Getenv("SNAG_TEST_REDIS_URL")
	if u == "" {
		t.Skip("SNAG_TEST_REDIS_URL not set; run scripts/redis-test-server.sh start")
	}
	return u
}

func dialLive(t testing.TB, rawURL string) *liveConn {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "redis" || u.Host == "" {
		t.Fatalf("SNAG_TEST_REDIS_URL must be redis://[user]:password@host:port/db")
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &liveConn{conn: conn, rr: NewReplyReader(conn)}
	hello := []string{"HELLO", "2"}
	if pw, ok := u.User.Password(); ok {
		user := u.User.Username()
		if user == "" {
			user = "default"
		}
		hello = append(hello, "AUTH", user, pw)
	}
	v, err := c.do(hello...)
	if err != nil {
		t.Fatalf("HELLO: %v", err)
	}
	m, err := pairs(v)
	if err != nil {
		t.Fatalf("HELLO reply: %v", err)
	}
	c.server, c.version = m["server"].str, m["version"].str
	if c.server == "" || c.version == "" {
		t.Fatalf("HELLO reply lacks server or version")
	}
	return c
}

// limitWriter fails once more than n bytes were written.
type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errors.New("reply too large")
	}
	l.n -= len(p)
	return l.w.Write(p)
}

func (c *liveConn) do(args ...string) (value, error) {
	req := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		req = AppendBulkHeader(req, len(a))
		req = append(append(req, a...), "\r\n"...)
	}
	if err := c.conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return value{}, err
	}
	if _, err := c.conn.Write(req); err != nil {
		return value{}, err
	}
	if _, err := c.rr.Next(); err != nil {
		return value{}, err
	}
	var buf bytes.Buffer
	if err := c.rr.Copy(&limitWriter{w: &buf, n: 16 << 20}); err != nil {
		return value{}, err
	}
	v, rest, err := decodeValue(buf.Bytes(), 0)
	if err == nil && len(rest) != 0 {
		err = errors.New("trailing bytes after the reply")
	}
	if err == nil && v.typ == '-' {
		err = errors.New(v.str)
	}
	return v, err
}

// pairs reads a RESP2 map: an array of alternating keys and values.
func pairs(v value) (map[string]value, error) {
	if v.typ != '*' || len(v.elems)%2 != 0 {
		return nil, errors.New("not a map")
	}
	m := make(map[string]value, len(v.elems)/2)
	for i := 0; i < len(v.elems); i += 2 {
		k := v.elems[i]
		if k.typ != '+' && k.typ != '$' {
			return nil, errors.New("map key is not a string")
		}
		if _, dup := m[k.str]; dup {
			return nil, fmt.Errorf("duplicate map key %q", k.str)
		}
		m[k.str] = v.elems[i+1]
	}
	return m, nil
}

// validTableName reports whether s can name a command or subcommand in the
// table: printable ASCII without upper-case letters or '|', at most maxName
// bytes.
func validTableName(s string) bool {
	if s == "" || len(s) > maxName {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '|' || ('A' <= c && c <= 'Z') {
			return false
		}
	}
	return true
}

// rawCommand is a COMMAND entry with its flag and category names not yet
// turned into bits.
type rawCommand struct {
	name     string
	arity    int
	flags    []string
	cats     []string
	specs    []rawKeySpec
	subs     []rawCommand
	keyFlags []string // union over specs, for collectNames
}

type rawKeySpec struct {
	flags []string
	begin BeginSearch
	find  FindKeys
}

func strs(v value, what string) ([]string, error) {
	if v.typ != '*' {
		return nil, fmt.Errorf("%s is not an array", what)
	}
	out := make([]string, 0, len(v.elems))
	for _, e := range v.elems {
		if e.typ != '+' && e.typ != '$' {
			return nil, fmt.Errorf("%s holds a non-string", what)
		}
		out = append(out, e.str)
	}
	return out, nil
}

func intOf(v value, what string) (int, error) {
	if v.typ != ':' || v.num < -1<<31 || v.num > 1<<31-1 {
		return 0, fmt.Errorf("%s is not a small integer", what)
	}
	return int(v.num), nil
}

// specFields reads the "spec" map of a begin_search or find_keys entry,
// which must hold exactly the named integer fields (and keyword, a string).
func specFields(v value, what string, names ...string) (map[string]value, error) {
	m, err := pairs(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", what, err)
	}
	if len(m) != len(names) {
		return nil, fmt.Errorf("%s: want fields %v, got %d fields", what, names, len(m))
	}
	for _, n := range names {
		f, ok := m[n]
		if !ok {
			return nil, fmt.Errorf("%s: missing field %q", what, n)
		}
		if n == "keyword" {
			if (f.typ != '+' && f.typ != '$') || f.str == "" {
				return nil, fmt.Errorf("%s: keyword is not a string", what)
			}
		} else if f.typ != ':' {
			return nil, fmt.Errorf("%s: %s is not an integer", what, n)
		}
	}
	return m, nil
}

func parseKeySpec(v value, what string) (rawKeySpec, error) {
	var ks rawKeySpec
	m, err := pairs(v)
	if err != nil {
		return ks, fmt.Errorf("%s: %v", what, err)
	}
	for k := range m {
		switch k {
		case "flags", "begin_search", "find_keys", "notes": // notes are prose and dropped
		default:
			return ks, fmt.Errorf("%s: unknown field %q", what, k)
		}
	}
	if ks.flags, err = strs(m["flags"], what+" flags"); err != nil {
		return ks, err
	}
	small := func(f map[string]value, n string) (int, error) { return intOf(f[n], what+" "+n) }

	bs, err := pairs(m["begin_search"])
	if err != nil {
		return ks, fmt.Errorf("%s begin_search: %v", what, err)
	}
	switch typ := bs["type"].str; typ {
	case "index":
		f, err := specFields(bs["spec"], what+" begin_search", "index")
		if err != nil {
			return ks, err
		}
		ks.begin.Kind = SearchIndex
		if ks.begin.Index, err = small(f, "index"); err != nil {
			return ks, err
		}
	case "keyword":
		f, err := specFields(bs["spec"], what+" begin_search", "keyword", "startfrom")
		if err != nil {
			return ks, err
		}
		ks.begin.Kind, ks.begin.Keyword = SearchKeyword, f["keyword"].str
		if ks.begin.StartFrom, err = small(f, "startfrom"); err != nil {
			return ks, err
		}
	case "unknown":
		if _, err := specFields(bs["spec"], what+" begin_search"); err != nil {
			return ks, err
		}
	default:
		return ks, fmt.Errorf("%s: unknown begin_search type %q", what, typ)
	}
	if len(bs) != 2 {
		return ks, fmt.Errorf("%s: begin_search has %d fields, want type and spec", what, len(bs))
	}

	fk, err := pairs(m["find_keys"])
	if err != nil {
		return ks, fmt.Errorf("%s find_keys: %v", what, err)
	}
	switch typ := fk["type"].str; typ {
	case "range":
		f, err := specFields(fk["spec"], what+" find_keys", "lastkey", "keystep", "limit")
		if err != nil {
			return ks, err
		}
		ks.find.Kind = FindRange
		for n, p := range map[string]*int{"lastkey": &ks.find.LastKey, "keystep": &ks.find.KeyStep, "limit": &ks.find.Limit} {
			if *p, err = small(f, n); err != nil {
				return ks, err
			}
		}
	case "keynum":
		f, err := specFields(fk["spec"], what+" find_keys", "keynumidx", "firstkey", "keystep")
		if err != nil {
			return ks, err
		}
		ks.find.Kind = FindKeynum
		for n, p := range map[string]*int{"keynumidx": &ks.find.KeyNumIdx, "firstkey": &ks.find.FirstKey, "keystep": &ks.find.KeyStep} {
			if *p, err = small(f, n); err != nil {
				return ks, err
			}
		}
	case "unknown":
		if _, err := specFields(fk["spec"], what+" find_keys"); err != nil {
			return ks, err
		}
	default:
		return ks, fmt.Errorf("%s: unknown find_keys type %q", what, typ)
	}
	if len(fk) != 2 {
		return ks, fmt.Errorf("%s: find_keys has %d fields, want type and spec", what, len(fk))
	}
	return ks, nil
}

// parseCommand reads one COMMAND entry: name, arity, flags, first key,
// last key, step, ACL categories, tips, key specs, subcommands. The legacy
// key positions and the tips are not kept.
func parseCommand(v value, container string) (rawCommand, error) {
	var c rawCommand
	if v.typ != '*' || len(v.elems) < 10 {
		return c, errors.New("COMMAND entry is not an array of at least 10 elements")
	}
	e := v.elems
	if e[0].typ != '+' && e[0].typ != '$' {
		return c, errors.New("COMMAND entry has no name")
	}
	c.name = e[0].str
	key, ok := strings.CutPrefix(c.name, container+"|")
	if container == "" {
		key, ok = c.name, !strings.Contains(c.name, "|")
	}
	if !ok || !validTableName(key) {
		return c, fmt.Errorf("command name %q is not a lower-case name of printable characters (container %q)", c.name, container)
	}
	var err error
	if c.arity, err = intOf(e[1], c.name+" arity"); err != nil {
		return c, err
	}
	if c.arity == 0 {
		return c, fmt.Errorf("%s: arity 0", c.name)
	}
	if c.flags, err = strs(e[2], c.name+" flags"); err != nil {
		return c, err
	}
	cats, err := strs(e[6], c.name+" categories")
	if err != nil {
		return c, err
	}
	for _, s := range cats {
		name, ok := strings.CutPrefix(s, "@")
		if !ok {
			return c, fmt.Errorf("%s: category %q lacks '@'", c.name, s)
		}
		c.cats = append(c.cats, name)
	}
	if e[8].typ != '*' {
		return c, fmt.Errorf("%s: key specs are not an array", c.name)
	}
	for i, s := range e[8].elems {
		ks, err := parseKeySpec(s, fmt.Sprintf("%s key spec %d", c.name, i))
		if err != nil {
			return c, err
		}
		c.specs = append(c.specs, ks)
		c.keyFlags = append(c.keyFlags, ks.flags...)
	}
	if e[9].typ != '*' {
		return c, fmt.Errorf("%s: subcommands are not an array", c.name)
	}
	if container != "" && len(e[9].elems) != 0 {
		return c, fmt.Errorf("%s: nested subcommands", c.name)
	}
	seen := map[string]bool{}
	for _, s := range e[9].elems {
		sc, err := parseCommand(s, c.name)
		if err != nil {
			return c, err
		}
		if seen[sc.name] {
			return c, fmt.Errorf("duplicate subcommand %s", sc.name)
		}
		seen[sc.name] = true
		c.subs = append(c.subs, sc)
	}
	return c, nil
}

func parseCommandReply(v value) ([]rawCommand, error) {
	if v.typ != '*' {
		return nil, errors.New("COMMAND reply is not an array")
	}
	var out []rawCommand
	seen := map[string]bool{}
	for _, e := range v.elems {
		c, err := parseCommand(e, "")
		if err != nil {
			return nil, err
		}
		if seen[c.name] {
			return nil, fmt.Errorf("duplicate command %s", c.name)
		}
		seen[c.name] = true
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b rawCommand) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// nameTables are the flag, category and key-spec flag names in bit order.
type nameTables struct {
	flags, cats, keyFlags []string
}

func committedNames() nameTables {
	return nameTables{flags: flagNames[:], cats: categoryNames[:], keyFlags: keyFlagNames[:]}
}

var identRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// collectNames returns the sorted names the reply uses. Each becomes a bit
// of a uint32 and a Go constant, so there may be at most 32 of a kind and
// each must make an identifier.
func collectNames(cmds []rawCommand) (nameTables, error) {
	sets := [3]map[string]bool{{}, {}, {}}
	var walk func([]rawCommand)
	walk = func(cs []rawCommand) {
		for _, c := range cs {
			for i, names := range [3][]string{c.flags, c.cats, c.keyFlags} {
				for _, n := range names {
					sets[i][n] = true
				}
			}
			walk(c.subs)
		}
	}
	walk(cmds)
	var out [3][]string
	for i, set := range sets {
		out[i] = slices.Sorted(maps.Keys(set))
		if len(out[i]) > 32 {
			return nameTables{}, fmt.Errorf("%d names %v do not fit a 32-bit set", len(out[i]), out[i])
		}
		idents := map[string]bool{}
		for _, n := range out[i] {
			id := camel(n)
			if !identRE.MatchString(n) || idents[id] {
				return nameTables{}, fmt.Errorf("name %q does not make a distinct Go identifier", n)
			}
			idents[id] = true
		}
	}
	return nameTables{flags: out[0], cats: out[1], keyFlags: out[2]}, nil
}

// camel turns a server name such as "no_async_loading" into "NoAsyncLoading"
// and "RO" into "RO".
func camel(s string) string {
	var b strings.Builder
	for _, part := range strings.Split(s, "_") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

func bitsOf(names, table []string, what string) (uint32, error) {
	var bits uint32
	for _, n := range names {
		i := slices.Index(table, n)
		if i < 0 {
			return 0, fmt.Errorf("unknown %s %q", what, n)
		}
		bits |= 1 << i
	}
	return bits, nil
}

// resolve turns a raw entry into a Command with the bits of tabs.
func resolve(rc rawCommand, tabs nameTables) (*Command, error) {
	c := &Command{Name: rc.name, Arity: rc.arity}
	f, err := bitsOf(rc.flags, tabs.flags, "flag")
	if err != nil {
		return nil, fmt.Errorf("%s: %v", rc.name, err)
	}
	cats, err := bitsOf(rc.cats, tabs.cats, "category")
	if err != nil {
		return nil, fmt.Errorf("%s: %v", rc.name, err)
	}
	c.Flags, c.Categories = Flags(f), CategorySet(cats)
	for _, rs := range rc.specs {
		kf, err := bitsOf(rs.flags, tabs.keyFlags, "key spec flag")
		if err != nil {
			return nil, fmt.Errorf("%s: %v", rc.name, err)
		}
		c.KeySpecs = append(c.KeySpecs, KeySpec{Flags: KeyFlags(kf), Begin: rs.begin, Find: rs.find})
	}
	for _, rs := range rc.subs {
		sc, err := resolve(rs, tabs)
		if err != nil {
			return nil, err
		}
		if c.Subcommands == nil {
			c.Subcommands = map[string]*Command{}
		}
		c.Subcommands[strings.TrimPrefix(sc.Name, c.Name+"|")] = sc
	}
	return c, nil
}

func sortedKeys(m map[string]*Command) []string { return slices.Sorted(maps.Keys(m)) }

// bsdRedis matches the Redis versions released under BSD-3.
var bsdRedis = regexp.MustCompile(`^7\.[0-2]\.(0|[1-9][0-9]*)$`)

// renderTable writes the gofmt'ed source of commands_gen.go.
func renderTable(server, version string, tabs nameTables, cmds map[string]*Command) ([]byte, error) {
	for _, s := range []string{server, version} {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			return nil, fmt.Errorf("server name or version %q is not printable ASCII", s)
		}
	}
	if server != "valkey" && (server != "redis" || !bsdRedis.MatchString(version)) {
		return nil, fmt.Errorf("%s %s: the table is generated only from a BSD-3-licensed server, Valkey or Redis 7.0 to 7.2; later Redis releases are under other licences", server, version)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by TestGenerateCommandTable from the COMMAND reply of %s %s. DO NOT EDIT.\n\n", server, version)
	b.WriteString("package resp\n\n")
	consts := func(doc, prefix, typ, arr string, names []string) {
		fmt.Fprintf(&b, "// %s\nconst (\n", doc)
		for i, n := range names {
			if i == 0 {
				fmt.Fprintf(&b, "%s%s %s = 1 << iota\n", prefix, camel(n), typ)
			} else {
				fmt.Fprintf(&b, "%s%s\n", prefix, camel(n))
			}
		}
		fmt.Fprintf(&b, ")\n\nvar %s = [...]string{", arr)
		for _, n := range names {
			fmt.Fprintf(&b, "%q, ", n)
		}
		b.WriteString("}\n\n")
	}
	consts("Command flags.", "Flag", "Flags", "flagNames", tabs.flags)
	consts("ACL categories.", "Cat", "CategorySet", "categoryNames", tabs.cats)
	consts("Key specification flags.", "Key", "KeyFlags", "keyFlagNames", tabs.keyFlags)

	bits := func(v uint32, prefix string, names []string) string {
		var parts []string
		for i, n := range names {
			if v&(1<<i) != 0 {
				parts = append(parts, prefix+camel(n))
			}
		}
		return strings.Join(parts, " | ")
	}
	var entry func(c *Command)
	entry = func(c *Command) {
		fmt.Fprintf(&b, "{Name: %q, Arity: %d", c.Name, c.Arity)
		if c.Flags != 0 {
			fmt.Fprintf(&b, ", Flags: %s", bits(uint32(c.Flags), "Flag", tabs.flags))
		}
		if c.Categories != 0 {
			fmt.Fprintf(&b, ", Categories: %s", bits(uint32(c.Categories), "Cat", tabs.cats))
		}
		if len(c.KeySpecs) != 0 {
			b.WriteString(",\nKeySpecs: []KeySpec{\n")
			for _, ks := range c.KeySpecs {
				b.WriteString("{")
				if ks.Flags != 0 {
					fmt.Fprintf(&b, "Flags: %s, ", bits(uint32(ks.Flags), "Key", tabs.keyFlags))
				}
				switch ks.Begin.Kind {
				case SearchIndex:
					fmt.Fprintf(&b, "Begin: BeginSearch{Kind: SearchIndex, Index: %d}, ", ks.Begin.Index)
				case SearchKeyword:
					fmt.Fprintf(&b, "Begin: BeginSearch{Kind: SearchKeyword, Keyword: %q, StartFrom: %d}, ", ks.Begin.Keyword, ks.Begin.StartFrom)
				}
				switch ks.Find.Kind {
				case FindRange:
					fmt.Fprintf(&b, "Find: FindKeys{Kind: FindRange, LastKey: %d, KeyStep: %d, Limit: %d}", ks.Find.LastKey, ks.Find.KeyStep, ks.Find.Limit)
				case FindKeynum:
					fmt.Fprintf(&b, "Find: FindKeys{Kind: FindKeynum, KeyNumIdx: %d, FirstKey: %d, KeyStep: %d}", ks.Find.KeyNumIdx, ks.Find.FirstKey, ks.Find.KeyStep)
				}
				b.WriteString("},\n")
			}
			b.WriteString("}")
		}
		if len(c.Subcommands) != 0 {
			b.WriteString(",\nSubcommands: map[string]*Command{\n")
			for _, k := range sortedKeys(c.Subcommands) {
				fmt.Fprintf(&b, "%q: ", k)
				entry(c.Subcommands[k])
				b.WriteString(",\n")
			}
			b.WriteString("}")
		}
		b.WriteString("}")
	}
	b.WriteString("var commands = map[string]*Command{\n")
	for _, k := range sortedKeys(cmds) {
		fmt.Fprintf(&b, "%q: ", k)
		entry(cmds[k])
		b.WriteString(",\n")
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}

// generate builds the source of commands_gen.go from a COMMAND reply.
func generate(server, version string, reply value) ([]byte, error) {
	raw, err := parseCommandReply(reply)
	if err != nil {
		return nil, err
	}
	tabs, err := collectNames(raw)
	if err != nil {
		return nil, err
	}
	cmds := make(map[string]*Command, len(raw))
	for _, rc := range raw {
		if cmds[rc.name], err = resolve(rc, tabs); err != nil {
			return nil, err
		}
	}
	return renderTable(server, version, tabs, cmds)
}

func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// describe renders an entry with flag and category names.
func describe(c *Command) string {
	names := func(v uint32, table []string) []string {
		var out []string
		for i, n := range table {
			if v&(1<<i) != 0 {
				out = append(out, n)
			}
		}
		return out
	}
	s := fmt.Sprintf("arity %d flags %v categories %v", c.Arity, names(uint32(c.Flags), flagNames[:]), names(uint32(c.Categories), categoryNames[:]))
	for _, ks := range c.KeySpecs {
		s += fmt.Sprintf(" spec{%v %+v %+v}", names(uint32(ks.Flags), keyFlagNames[:]), ks.Begin, ks.Find)
	}
	return s
}

// diffCommand reports how the committed entry c differs from the server's.
func diffCommand(t *testing.T, server, c *Command) {
	t.Helper()
	a, b := *server, *c
	a.Subcommands, b.Subcommands = nil, nil
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s differs from the server:\n table  %s\n server %s", c.Name, describe(&b), describe(&a))
	}
	for _, k := range sortedKeys(server.Subcommands) {
		if sc := c.Subcommands[k]; sc != nil {
			diffCommand(t, server.Subcommands[k], sc)
		} else {
			t.Logf("%s|%s: only the server knows it", c.Name, k)
		}
	}
	for _, k := range sortedKeys(c.Subcommands) {
		if server.Subcommands[k] == nil {
			t.Logf("%s|%s: the server does not know it", c.Name, k)
		}
	}
}

// TestGenerateCommandTable rewrites commands_gen.go with -update. Without
// it, it checks that every command both the table and the server know is
// described alike; commands only one side knows are logged.
func TestGenerateCommandTable(t *testing.T) {
	if !*update {
		testRedisURL(t)
	} else if os.Getenv("SNAG_TEST_REDIS_URL") == "" {
		t.Fatal("-update needs SNAG_TEST_REDIS_URL; run scripts/redis-test-server.sh start")
	}
	c := dialLive(t, os.Getenv("SNAG_TEST_REDIS_URL"))
	reply, err := c.do("COMMAND")
	if err != nil {
		t.Fatalf("COMMAND: %v", err)
	}
	if *update {
		src, err := generate(c.server, c.version, reply)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAtomic(genFile, src); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s from %s %s", genFile, c.server, c.version)
		return
	}
	raw, err := parseCommandReply(reply)
	if err != nil {
		t.Fatal(err)
	}
	tabs := committedNames()
	known := 0
	for _, rc := range raw {
		committed := commands[rc.name]
		if committed == nil {
			t.Logf("%s: only the server (%s %s) knows it", rc.name, c.server, c.version)
			continue
		}
		known++
		sc, err := resolve(rc, tabs)
		if err != nil {
			t.Errorf("%v", err)
			continue
		}
		diffCommand(t, sc, committed)
	}
	for _, name := range sortedKeys(commands) {
		if !slices.ContainsFunc(raw, func(rc rawCommand) bool { return rc.name == name }) {
			t.Logf("%s: the server (%s %s) does not know it", name, c.server, c.version)
		}
	}
	if known == 0 {
		t.Fatal("the server and the table share no command")
	}
}

// TestCommandTableIsGenerated checks that commands_gen.go is in exactly the
// form the generator writes for the table it holds, with the header naming
// the source server and version.
func TestCommandTableIsGenerated(t *testing.T) {
	src, err := os.ReadFile(genFile)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^// Code generated by TestGenerateCommandTable from the COMMAND reply of (\S+) (\S+)\. DO NOT EDIT\.\n`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("%s lacks the generated-code header naming the server and version", genFile)
	}
	got, err := renderTable(string(m[1]), string(m[2]), committedNames(), commands)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("%s differs from the generator's output for the same table", genFile)
	}
}

// encodeTestValue appends v as RESP2: string as a bulk string, status as a
// simple string, int as an integer and []any as an array.
func encodeTestValue(b *bytes.Buffer, v any) {
	switch v := v.(type) {
	case string:
		fmt.Fprintf(b, "$%d\r\n%s\r\n", len(v), v)
	case status:
		fmt.Fprintf(b, "+%s\r\n", string(v))
	case int:
		fmt.Fprintf(b, ":%d\r\n", v)
	case []any:
		fmt.Fprintf(b, "*%d\r\n", len(v))
		for _, e := range v {
			encodeTestValue(b, e)
		}
	default:
		panic(fmt.Sprintf("unexpected %T", v))
	}
}

type status string

func testEntry(name string, arity int, flags, cats []any, specs, subs []any) []any {
	return []any{name, arity, flags, 0, 0, 0, cats, []any{"nondeterministic_output"}, specs, subs}
}

func decodeTest(t *testing.T, v any) value {
	t.Helper()
	var b bytes.Buffer
	encodeTestValue(&b, v)
	out, rest, err := decodeValue(b.Bytes(), 0)
	if err != nil || len(rest) != 0 {
		t.Fatalf("decode: %v (%d bytes left)", err, len(rest))
	}
	return out
}

func sampleReply() []any {
	getSpec := []any{"notes", "prose that must be dropped", "flags", []any{status("RO"), status("access")},
		"begin_search", []any{"type", "index", "spec", []any{"index", 1}},
		"find_keys", []any{"type", "range", "spec", []any{"lastkey", 0, "keystep", 1, "limit", 0}}}
	kwSpec := []any{"flags", []any{status("RO"), status("not_key")},
		"begin_search", []any{"type", "keyword", "spec", []any{"keyword", "STREAMS", "startfrom", -2}},
		"find_keys", []any{"type", "keynum", "spec", []any{"keynumidx", 0, "firstkey", 1, "keystep", 2}}}
	unkSpec := []any{"flags", []any{status("RW")},
		"begin_search", []any{"type", "unknown", "spec", []any{}},
		"find_keys", []any{"type", "unknown", "spec", []any{}}}
	return []any{
		testEntry("get", 2, []any{status("readonly"), status("fast")}, []any{status("@read"), status("@fast")}, []any{getSpec}, []any{}),
		testEntry("config", -2, []any{}, []any{status("@slow")}, []any{}, []any{
			testEntry("config|set", -4, []any{status("admin"), status("no_async_loading")}, []any{status("@admin"), status("@slow")}, []any{}, []any{}),
			testEntry("config|get", -3, []any{status("admin")}, []any{status("@admin"), status("@slow")}, []any{kwSpec, unkSpec}, []any{}),
		}),
	}
}

// TestGenerateFromReply runs the generator on a canned COMMAND reply.
func TestGenerateFromReply(t *testing.T) {
	src, err := generate("redis", "7.0.15", decodeTest(t, sampleReply()))
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := generate("redis", "7.0.15", decodeTest(t, sampleReply())); !bytes.Equal(src, again) {
		t.Fatal("generator output is not deterministic")
	}
	if fmtd, err := format.Source(src); err != nil || !bytes.Equal(fmtd, src) {
		t.Fatalf("output is not gofmt'ed: %v", err)
	}
	s := string(src)
	for _, want := range []string{
		"// Code generated by TestGenerateCommandTable from the COMMAND reply of redis 7.0.15. DO NOT EDIT.\n",
		"FlagAdmin Flags = 1 << iota\n\tFlagFast\n\tFlagNoAsyncLoading\n\tFlagReadonly\n",
		`var flagNames = [...]string{"admin", "fast", "no_async_loading", "readonly"}`,
		`var categoryNames = [...]string{"admin", "fast", "read", "slow"}`,
		`var keyFlagNames = [...]string{"RO", "RW", "access", "not_key"}`,
		`"get": {Name: "get", Arity: 2, Flags: FlagFast | FlagReadonly, Categories: CatFast | CatRead,`,
		`{Flags: KeyRO | KeyAccess, Begin: BeginSearch{Kind: SearchIndex, Index: 1}, Find: FindKeys{Kind: FindRange, LastKey: 0, KeyStep: 1, Limit: 0}},`,
		`{Flags: KeyRO | KeyNotKey, Begin: BeginSearch{Kind: SearchKeyword, Keyword: "STREAMS", StartFrom: -2}, Find: FindKeys{Kind: FindKeynum, KeyNumIdx: 0, FirstKey: 1, KeyStep: 2}},`,
		"{Flags: KeyRW},",
		`"get": {Name: "config|get", Arity: -3`,
		`"set": {Name: "config|set", Arity: -4, Flags: FlagAdmin | FlagNoAsyncLoading,`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "prose") || strings.Contains(s, "nondeterministic") {
		t.Errorf("output carries key-spec notes or tips:\n%s", s)
	}
	if strings.Index(s, `"config": {`) > strings.Index(s, `"get": {Name: "get"`) {
		t.Error("commands are not sorted by name")
	}
}

func TestGenerateRejects(t *testing.T) {
	spec := func(begin, find []any) []any {
		return []any{"flags", []any{status("RO")}, "begin_search", begin, "find_keys", find}
	}
	idx := []any{"type", "index", "spec", []any{"index", 1}}
	rng := []any{"type", "range", "spec", []any{"lastkey", 0, "keystep", 1, "limit", 0}}
	one := func(e []any) []any { return []any{e} }
	var many []any
	for i := range 33 {
		many = append(many, status(fmt.Sprintf("f%d", i)))
	}
	for name, reply := range map[string]any{
		"not an array":          status("OK"),
		"short entry":           []any{[]any{"get", 2, []any{}}},
		"upper-case name":       one(testEntry("GET", 2, []any{}, []any{}, []any{}, []any{})),
		"pipe in name":          one(testEntry("config|get", 2, []any{}, []any{}, []any{}, []any{})),
		"empty name":            one(testEntry("", 2, []any{}, []any{}, []any{}, []any{})),
		"long name":             one(testEntry(strings.Repeat("a", 65), 2, []any{}, []any{}, []any{}, []any{})),
		"arity 0":               one(testEntry("get", 0, []any{}, []any{}, []any{}, []any{})),
		"category without @":    one(testEntry("get", 2, []any{}, []any{status("read")}, []any{}, []any{})),
		"too many flags":        one(testEntry("get", 2, many, []any{}, []any{}, []any{})),
		"flag not an ident":     one(testEntry("get", 2, []any{status("no-auth")}, []any{}, []any{}, []any{})),
		"duplicate command":     []any{testEntry("get", 2, []any{}, []any{}, []any{}, []any{}), testEntry("get", 2, []any{}, []any{}, []any{}, []any{})},
		"subcommand of another": one(testEntry("config", -2, []any{}, []any{}, []any{}, []any{testEntry("client|get", -3, []any{}, []any{}, []any{}, []any{})})),
		"nested subcommands": one(testEntry("config", -2, []any{}, []any{}, []any{}, []any{
			testEntry("config|get", -3, []any{}, []any{}, []any{}, []any{testEntry("config|get|x", 2, []any{}, []any{}, []any{}, []any{})})})),
		"unknown begin type": one(testEntry("get", 2, []any{}, []any{}, []any{spec([]any{"type", "pattern", "spec", []any{}}, rng)}, []any{})),
		"unknown find type":  one(testEntry("get", 2, []any{}, []any{}, []any{spec(idx, []any{"type", "all", "spec", []any{}})}, []any{})),
		"missing spec field": one(testEntry("get", 2, []any{}, []any{}, []any{spec(idx, []any{"type", "range", "spec", []any{"lastkey", 0, "keystep", 1}})}, []any{})),
		"extra spec field":   one(testEntry("get", 2, []any{}, []any{}, []any{spec([]any{"type", "index", "spec", []any{"index", 1, "extra", 2}}, rng)}, []any{})),
		"string index":       one(testEntry("get", 2, []any{}, []any{}, []any{spec([]any{"type", "index", "spec", []any{"index", "1"}}, rng)}, []any{})),
		"empty keyword":      one(testEntry("get", 2, []any{}, []any{}, []any{spec([]any{"type", "keyword", "spec", []any{"keyword", "", "startfrom", 1}}, rng)}, []any{})),
		"unknown key field":  one(testEntry("get", 2, []any{}, []any{}, []any{append(spec(idx, rng), "hint", "x")}, []any{})),
		"odd key spec map":   one(testEntry("get", 2, []any{}, []any{}, []any{[]any{"flags"}}, []any{})),
		"extra begin field":  one(testEntry("get", 2, []any{}, []any{}, []any{spec(append(idx, "x", 1), rng)}, []any{})),
	} {
		if _, err := generate("redis", "7.0.15", decodeTest(t, reply)); err == nil {
			t.Errorf("%s: generated without error", name)
		}
	}
	// Only BSD-3 servers: Valkey, or Redis 7.0 to 7.2.
	for _, bad := range [][2]string{
		{"", "7.0.15"}, {"redis", ""}, {"redis\n", "1"},
		{"redis", "7.4.0"}, {"redis", "8.0.0"}, {"redis", "7.20.0"}, {"redis", "6.2.14"}, {"redis", "7.2"},
		{"redis", "7.2.x"}, {"redis", "07.2.4"}, {"redis", "7.2.4-rc1"}, {"keydb", "6.3.4"}, {"Redis", "7.0.15"},
	} {
		if _, err := generate(bad[0], bad[1], decodeTest(t, []any{})); err == nil {
			t.Errorf("server %q version %q accepted", bad[0], bad[1])
		}
	}
	for _, good := range [][2]string{{"redis", "7.0.0"}, {"redis", "7.0.15"}, {"redis", "7.2.4"}, {"valkey", "8.0.1"}, {"valkey", "7.2.5"}} {
		if _, err := generate(good[0], good[1], decodeTest(t, []any{})); err != nil {
			t.Errorf("server %q version %q refused: %v", good[0], good[1], err)
		}
	}
}

func TestDecodeValueBounds(t *testing.T) {
	for _, in := range []string{"", "*", "*2\r\n:1\r\n", "*1000000\r\n", "$5\r\nab\r\n", "$2\r\nabcd", "$-2\r\n", ":x\r\n", "%1\r\n", strings.Repeat("*1\r\n", 20) + ":1\r\n"} {
		if _, _, err := decodeValue([]byte(in), 0); err == nil {
			t.Errorf("decodeValue(%q) accepted", in)
		}
	}
}

package resp

// Class marks the commands the relay treats specially.
type Class uint8

const (
	ClassNone Class = iota
	ClassExec
	ClassDiscard
	ClassHello
	ClassReset
)

// Passthrough reasons: once such a command is forwarded, the number of
// replies on the connection can no longer be predicted from its requests.
const (
	PassSubscribe   = "subscribe"
	PassMonitor     = "monitor"
	PassClientReply = "client_reply"
	PassReplication = "replication"
	// PassInline is the reason for an Inline request, which is never
	// classified.
	PassInline = "inline"
)

// CommandInfo is what the rules may know of a multibulk request. Option
// words are read up to their first NUL, as Redis compares them. A command
// or subcommand name with a NUL is invalid or unknown, as the server
// usually finds it. The guard reads the name up to the NUL, as the server
// does; so do Protected, Class HELLO and RESET and Passthrough, because the
// server runs such a name as that command when their hashes collide.
type CommandInfo struct {
	// Guard is set for a request named POST or Host: (any case), which
	// Redis answers by closing the connection: an HTTP request sent to
	// the port. Nothing else is set.
	Guard bool
	// Entry is the table entry: the subcommand's when argv[1] names one
	// of a container, nil for a command the table does not know.
	Entry *Command
	// Name is the entry's name; for a command the table does not know,
	// its lower-cased name, used only for matching; "" for an invalid
	// name (empty, over 64 bytes, a byte outside 0x21-0x7E, or '|').
	Name  string
	Known bool
	// Protected is the protected name of a command that sets up the
	// connection or opens a transaction (auth, hello, select, reset,
	// quit, multi, client|setname, client|setinfo), from the raw
	// arguments whatever the table holds; "" otherwise. An argv[0] of
	// client, a NUL and more bytes than the window holds leaves argv[1]
	// unread, so Protected stays "".
	Protected string
	// Categories are the entry's ACL categories; none for a protected
	// command.
	Categories  CategorySet
	Class       Class
	Passthrough string // a Pass* reason, or ""

	// Set by Examine.
	Keys            []int // key argument positions, inside the window
	AllKeysExamined bool
	// MissAllowed: the command is on the miss list for these arguments
	// and has at least one examined key to rename.
	MissAllowed bool
}

// Method returns the command name events record: the table's name, or
// "unknown" for any other name, so client words never reach the log.
func (c *CommandInfo) Method() string {
	if c.Known {
		return c.Name
	}
	return "unknown"
}

// Classify reads into r's window the arguments that name the current
// multibulk request (argv[0]; argv[1] of a container or CLIENT; argv[2] of
// CLIENT REPLY) and classifies it. One that does not fit in the window is
// compared from its head, left unread. Errors are r's framing errors.
func Classify(r *CommandReader) (*CommandInfo, error) {
	w := &window{r: r}
	info := classify(w)
	return info, w.err
}

// Examine reads into r's window the arguments the key specs and the miss
// list need, up to MaxKeys keys inside MaxWindow bytes, and sets Keys,
// AllKeysExamined and MissAllowed. It reads nothing for an unknown
// command. Errors are r's framing errors.
func (c *CommandInfo) Examine(r *CommandReader) error {
	w := &window{r: r}
	c.examine(w)
	return w.err
}

func (c *CommandInfo) examine(a Argv) {
	c.Keys, c.AllKeysExamined = Keys(c.Entry, a)
	c.MissAllowed = len(c.Keys) > 0 && c.AllKeysExamined && MissAllowed(c.Entry, a)
}

func classify(a Argv) *CommandInfo {
	info := &CommandInfo{}
	full, _ := word(a, 0)
	name := cword(full)
	var buf [maxName]byte
	if len(name) > len(buf) {
		return info
	}
	low := buf[:len(name)]
	for i, b := range name {
		low[i] = lower(b)
	}
	// The server's guard reads a C string. Protected names, HELLO, RESET
	// and the passthrough names also end at the first NUL: the server runs
	// such a name as the command before the NUL when their hashes collide.
	switch string(low) {
	case "post", "host:":
		info.Guard = true
		return info
	case "auth", "hello", "select", "reset", "quit", "multi":
		info.Protected = string(low)
	case "client":
		if sub, _ := word(a, 1); foldEqual(sub, "setname") {
			info.Protected = "client|setname"
		} else if foldEqual(sub, "setinfo") {
			info.Protected = "client|setinfo"
		}
	}
	switch string(low) {
	case "hello":
		info.Class = ClassHello
	case "reset":
		info.Class = ClassReset
	}
	info.Passthrough = passthrough(a)
	// Otherwise the whole name counts: the server looks command names up
	// by their full length, so one with a NUL is usually unknown to it.
	if len(name) != len(full) || !validName(low) {
		return info
	}
	switch string(low) {
	case "exec":
		info.Class = ClassExec
	case "discard":
		info.Class = ClassDiscard
	}
	if info.Entry = Lookup(low); info.Entry == nil {
		info.Name = string(low)
		return info
	}
	if info.Entry.Subcommands != nil {
		if sub, _ := word(a, 1); sub != nil {
			if s := info.Entry.Sub(sub); s != nil {
				info.Entry = s
			}
		}
	}
	info.Name, info.Known = info.Entry.Name, true
	if info.Protected == "" {
		info.Categories = info.Entry.Categories
	}
	return info
}

// passthrough returns the reason a command makes the reply count
// unpredictable, from the raw arguments.
func passthrough(a Argv) string {
	name, _ := word(a, 0)
	switch {
	case foldEqual(name, "subscribe"), foldEqual(name, "psubscribe"), foldEqual(name, "ssubscribe"),
		foldEqual(name, "unsubscribe"), foldEqual(name, "punsubscribe"), foldEqual(name, "sunsubscribe"):
		return PassSubscribe
	case foldEqual(name, "monitor"):
		return PassMonitor
	case foldEqual(name, "replconf"), foldEqual(name, "sync"), foldEqual(name, "psync"):
		return PassReplication
	case foldEqual(name, "client"):
		// CLIENT REPLY OFF sends no replies, SKIP drops the next one. A
		// word that cannot be read may be either.
		sub, ok := word(a, 1)
		if !ok {
			return PassClientReply
		}
		if foldEqual(sub, "reply") {
			if mode, ok := word(a, 2); !ok || foldEqual(mode, "off") || foldEqual(mode, "skip") {
				return PassClientReply
			}
		}
	}
	return ""
}

// word returns argument i for comparison as a name or option word: nil
// when the command has none, the head of the argument when it is the next
// one and did not fit in the window, which is enough to compare it. ok is
// false when argument i cannot be read.
func word(a Argv, i int) (b []byte, ok bool) {
	if i >= a.Argc() {
		return nil, true
	}
	if b, ok = a.Arg(i); !ok {
		if w, isWindow := a.(*window); isWindow {
			b, ok = w.peek(i)
		}
	}
	return b, ok
}

// validName reports whether a lower-cased argv[0] can name a command: 1 to
// 64 printable ASCII bytes without '|', which Redis never splits into a
// subcommand.
func validName(name []byte) bool {
	if len(name) == 0 || len(name) > maxName {
		return false
	}
	for _, b := range name {
		if b < 0x21 || b > 0x7e || b == '|' {
			return false
		}
	}
	return true
}

// window is the Argv of a CommandReader's current request: arguments are
// read into the window when first asked for, in order. The first framing
// error stops reading and is kept for the caller.
type window struct {
	r   *CommandReader
	err error
}

func (w *window) Argc() int { return w.r.Argc() }

// peek returns the first maxName+1 bytes of argument i when it is the next
// one and did not fit in the window, reading nothing from the request.
func (w *window) peek(i int) ([]byte, bool) {
	if w.err != nil || i != w.r.NArgs() {
		return nil, false
	}
	b, ok, err := w.r.peekArg(maxName + 1)
	w.err = err
	return b, ok
}

func (w *window) Arg(i int) ([]byte, bool) {
	for w.err == nil && i >= w.r.NArgs() {
		ok, err := w.r.ReadArg()
		if err != nil {
			w.err = err
		}
		if !ok {
			break
		}
	}
	if i < w.r.NArgs() {
		return w.r.Arg(i), true
	}
	return nil, false
}

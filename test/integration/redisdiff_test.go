//go:build integration && !windows

package integration

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The differential framing test sends the same client byte stream once to
// the server directly and once through snag, and compares what comes back.
// Both connections log in as a test ACL user that may only run PING, ECHO
// and GET (and HELLO, for the RESP3 preamble) on fz:* keys, so a mutated
// command can never change the server's data.

// diffCases is the number of generated streams each mode runs.
const diffCases = 20000

// diffSeed seeds the generator, so a failing case number reproduces.
const diffSeed = 20261209

// diffInjected is the reply line of the catch-all rule in the faulted mode.
const diffInjected = "-ERR snag differential\r\n"

// snag's protocol errors the comparison treats specially, and the start
// of the server's wording of a missing '$', which echoes the client's byte.
const (
	errCRLF        = "-ERR Protocol error: expected CRLF\r\n"
	errCount       = "-ERR Protocol error: invalid multibulk length\r\n"
	errLength      = "-ERR Protocol error: invalid bulk length\r\n"
	errDollar      = "-ERR Protocol error: expected '$'\r\n"
	redisErrDollar = "-ERR Protocol error: expected '$', got '"
)

// diffEnv is the server, a snag in front of it and the ACL user both log in
// as.
type diffEnv struct {
	e          *redisEnv
	user, pass string
	values     map[string]string // fz:* keys and the values they must keep
}

// startDiffEnv creates the ACL user and the fz:* keys, and starts snag with
// rules (YAML list items, or "" for none).
func startDiffEnv(t testing.TB, rules string) *diffEnv {
	t.Helper()
	srv := redisFromEnv(t)
	p := startSnag(t, yamlf(`version: 1
seed: 5
proxies:
  - { name: cache, protocol: redis, listen: "127.0.0.1:0", upstream: "%s" }
rules:
%s`, srv.addr, rules))
	e := &redisEnv{srv: srv, snag: p, addr: p.Addr("cache")}
	pw := make([]byte, 16)
	if _, err := rand.Read(pw); err != nil {
		t.Fatal(err)
	}
	d := &diffEnv{e: e, user: fmt.Sprintf("snagfuzz-%d-%d", os.Getpid(), keySeq.Add(1)), pass: hex.EncodeToString(pw),
		values: map[string]string{"fz:a": "alpha", "fz:b": strings.Repeat("b", 300)}}
	admin := e.directDB(t, 2, "0")
	admin.expect("+OK\r\n", "ACL", "SETUSER", d.user, "reset", "on", ">"+d.pass, "+ping", "+echo", "+get", "+hello", "+quit", "~fz:*")
	for k, v := range d.values {
		admin.expect("+OK\r\n", "SET", k, v)
	}
	// The user really is confined before any stream runs.
	u := dialRESP(t, srv.addr)
	u.expect("+OK\r\n", "AUTH", d.user, d.pass)
	u.expect("-NOPERM this user has no permissions to run the 'set' command\r\n", "SET", "fz:a", "x")
	u.c.Close()
	// The fz:* keys stay: other test processes may be reading them, and
	// setting them again to the same values is harmless.
	t.Cleanup(func() { admin.do("ACL", "DELUSER", d.user) })
	return d
}

// checkValues fails when a fz:* key lost its value.
func (d *diffEnv) checkValues(t testing.TB) {
	t.Helper()
	admin := d.e.directDB(t, 2, "0")
	for k, v := range d.values {
		admin.expect("$"+strconv.Itoa(len(v))+"\r\n"+v+"\r\n", "GET", k)
	}
	admin.expect(":"+strconv.Itoa(len(d.values))+"\r\n", "EXISTS", "fz:a", "fz:b")
}

// diffResult is what a client saw after sending a stream and its FIN.
type diffResult struct {
	frames  []string
	partial string // bytes after the last whole frame
	reset   bool   // the connection ended in a reset, not a clean EOF
}

// runStream logs in at addr (RESP3 when proto is 3), writes data in the
// pieces split gives (with a pause between them) followed by QUIT, and
// reads until the connection ends. When the server is still waiting for
// bytes (the QUIT went into an unfinished request), it half-closes after
// a moment of silence. Ending with QUIT, the server closes first, so most
// streams leave neither this client nor snag's upstream connection in
// TIME_WAIT, which would hold back other tests binding chosen ports.
func (d *diffEnv) runStream(addr string, proto int, data []byte, split []int) (diffResult, error) {
	var res diffResult
	c, err := diffDialer.Dial("tcp", addr)
	if err != nil {
		return res, err
	}
	tc := c.(*net.TCPConn)
	defer func() {
		_ = tc.SetLinger(0)
		tc.Close()
	}()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	pre := respCmd("AUTH", d.user, d.pass)
	if proto == 3 {
		pre += respCmd("HELLO", "3")
	}
	if _, err := io.WriteString(c, pre); err != nil {
		return res, err
	}
	if s, err := readFrame(r); err != nil || s != "+OK\r\n" {
		return res, fmt.Errorf("login failed (%v)", err)
	}
	if proto == 3 {
		if s, err := readFrame(r); err != nil || !strings.HasPrefix(s, "%") {
			return res, fmt.Errorf("HELLO 3 failed (%v)", err)
		}
	}
	at := 0
	for _, n := range split {
		if _, err := c.Write(data[at:n]); err != nil {
			break
		}
		at = n
		time.Sleep(time.Millisecond)
	}
	_, _ = c.Write(append(data[at:len(data):len(data)], respCmd("QUIT")...))
	halfClosed := false
	for {
		// Wait for the next reply, or half-close after 50 ms of silence.
		var s string
		var err error
		if !halfClosed {
			_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if _, err = r.Peek(1); err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					_ = tc.CloseWrite()
					halfClosed = true
					err = nil
				}
			}
			_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		}
		if err == nil {
			// The end of the connection is taken from Peek when it saw
			// it: bufio hands an error out once.
			if s, err = readFrame(r); err == nil {
				res.frames = append(res.frames, s)
				continue
			}
		}
		res.partial = s
		switch {
		case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		case isReset(err):
			res.reset = true
		default:
			return res, err
		}
		return res, nil
	}
}

// diffDialer marks its sockets SO_REUSEADDR. A stream the client ends
// leaves the client's side in TIME_WAIT; marked, those entries do not stop
// other tests' listeners binding the same port.
var diffDialer = net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}}

func isReset(err error) bool {
	var ne *net.OpError
	return errors.As(err, &ne) && !ne.Timeout()
}

// compareDiff returns why the proxied result p is not what the direct
// result d allows, or "" and which rule allowed it: "exact", "stricter",
// "earlier" or "lossy". With faulted set, every reply snag gives may also
// be the catch-all rule's line instead of the server's reply.
func compareDiff(data []byte, d, p diffResult, faulted bool) (how, why string) {
	// snag never echoes the client's byte in its protocol errors.
	norm := func(f string) string {
		if strings.HasPrefix(f, redisErrDollar) {
			return errDollar
		}
		return f
	}
	df := d.frames
	same := func(i int) bool {
		return norm(p.frames[i]) == norm(df[i]) || (faulted && p.frames[i] == diffInjected)
	}
	prefix := func(n int) bool { // p.frames[:n] matches df[:n]
		if n > len(df) || n > len(p.frames) {
			return false
		}
		for i := 0; i < n; i++ {
			if !same(i) {
				return false
			}
		}
		return true
	}
	// QUIT is never faulted, and its +OK is the last reply of a connection
	// that stayed in step to the end.
	quit := func(r diffResult) bool { return len(r.frames) > 0 && r.frames[len(r.frames)-1] == "+OK\r\n" }
	n := len(p.frames)
	refusal, before, post, total := walkStream(append(data[:len(data):len(data)], respCmd("QUIT")...))
	// No side may answer more commands than the server reads, plus the
	// protocol error that ends a connection.
	bounded := func(r diffResult) bool {
		k := len(r.frames)
		return total < 0 || k <= total || (k == total+1 && strings.HasPrefix(r.frames[k-1], "-ERR Protocol error"))
	}
	// A POST or Host: command the server reaches closes the connection on
	// both paths, and a reset by the server discards replies it had not yet
	// sent: then neither side gets to QUIT, and one side's replies need only
	// be a prefix of the other's.
	lossy := (post || d.reset) && !quit(d) && !quit(p) && bounded(d) && bounded(p)
	// snag is stricter than the server on a CR not followed by LF after a
	// count, length or payload: it closes with its own error where the
	// server goes on, so only the replies before it are compared.
	clean := p.partial == "" && !p.reset // snag ends after its own error with a FIN
	if n > 0 && p.frames[n-1] == errCRLF {
		if clean && refusal == errCRLF && n-1 == before && (prefix(n-1) || (lossy && prefix(min(n-1, len(df))))) {
			return "stricter", ""
		}
		return "", "snag's 'expected CRLF' is not explained by the stream, or the replies before it differ"
	}
	// The server scans a count or length line up to its CR as a C string,
	// so a NUL before the CR hides the line's end: the server waits for
	// more and closes silently at the FIN, while snag refuses the line at
	// once as a bad count, bad length or missing '$'. Every reply but
	// snag's error must match.
	if clean && n > 0 && p.frames[n-1] == refusal && refusal != errCRLF && n-1 == before &&
		n-1 == len(df) && prefix(n-1) && !d.reset && d.partial == "" {
		return "earlier", ""
	}
	if (p.partial != "" || d.partial != "") && !d.reset && !p.reset {
		return "", "a reply was cut short"
	}
	if n == len(df) && prefix(n) && quit(p) == quit(d) && !d.reset && !p.reset {
		return "exact", ""
	}
	if lossy && prefix(min(n, len(df))) {
		return "lossy", ""
	}
	return "", "replies differ"
}

// walkStream follows the server through the bytes a client sent. It
// returns the error snag answers at the first framing the server tolerates
// but snag refuses (or "" when there is none before an inline request,
// after which snag relays bytes unread), the number of commands complete
// before it, whether a POST or Host: command is reached, and the number of
// commands the server reads before it stops (-1 when not followed).
func walkStream(data []byte) (refusal string, before int, post bool, total int) {
	inline := false
	odd := func(e string) {
		if refusal == "" && !inline {
			refusal, before = e, total
		}
	}
	// find returns the index of the first c at or after from, or -1 when a
	// NUL or the end comes first: the server scans lines as C strings.
	find := func(from int, c byte) int {
		for i := from; i < len(data); i++ {
			switch data[i] {
			case c:
				return i
			case 0:
				return -1
			}
		}
		return -1
	}
	// header reads a count line (lead '*') or a bulk length line (lead
	// '$') at pos and returns its value and the position after it; ok is
	// false where the server stops.
	header := func(pos int, lead byte) (v int64, next int, ok bool) {
		cr := find(pos, '\r')
		if cr < 0 {
			if bytes.IndexByte(data[pos:], 0) >= 0 {
				switch {
				case lead == '*':
					odd(errCount)
				case data[pos] == '$':
					odd(errLength)
				default:
					odd(errDollar)
				}
			}
			return 0, 0, false
		}
		if cr+1 >= len(data) || data[pos] != lead {
			return 0, 0, false
		}
		v, ok = redisInt(data[pos+1 : cr])
		if !ok {
			return 0, 0, false
		}
		if data[cr+1] != '\n' {
			// The server skips the byte after the CR unchecked; snag checks
			// it before the value's range.
			odd(errCRLF)
		}
		if (lead == '*' && v > 1<<31-1) || (lead == '$' && (v < 0 || v > 512<<20)) {
			return 0, 0, false
		}
		return v, cr + 2, true
	}
	for pos := 0; pos < len(data); {
		if data[pos] != '*' {
			nl := find(pos, '\n')
			if nl < 0 || nl-pos > 64<<10 {
				return
			}
			line := data[pos:nl]
			if len(line) >= 1<<10 || len(bytes.Trim(line, " \t\r")) > 0 {
				inline = true // snag takes only short lines of spaces, tabs and CRs as blank
			}
			if bytes.ContainsAny(line, "\"'") {
				return refusal, before, false, -1 // the server unquotes arguments: not followed further
			}
			if f := bytes.Fields(line); len(f) > 0 {
				if name := strings.ToLower(string(f[0])); name == "post" || name == "host:" {
					return refusal, before, true, total
				} else if name == "quit" {
					return
				}
				total++
			}
			pos = nl + 1
			continue
		}
		argc, next, ok := header(pos, '*')
		if !ok {
			return
		}
		pos = next
		var name string
		for i := int64(0); i < argc; i++ {
			n, next, ok := header(pos, '$')
			if !ok {
				return
			}
			end := next + int(n)
			if end+2 > len(data) {
				return
			}
			if string(data[end:end+2]) != "\r\n" {
				odd(errCRLF) // the server skips the two bytes after a payload unchecked
			}
			pos = end + 2
			if i == 0 {
				name = strings.ToLower(string(data[next:end]))
				// snag closes as soon as it has the name, the server once the
				// command is read or refused.
				if name == "post" || name == "host:" {
					return refusal, before, true, total
				}
			}
		}
		if name == "quit" {
			return
		}
		if argc > 0 {
			total++ // a count <= 0 gets no reply
		}
	}
	return
}

// redisInt parses a count or length with the server's grammar: 0, or an
// optional '-' and digits not starting with 0, within int64.
func redisInt(b []byte) (int64, bool) {
	s := string(b)
	if s == "0" {
		return 0, true
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || digits[0] < '1' || digits[0] > '9' || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

// diffReport renders a mismatch: the stream and both results, never the
// login.
func diffReport(i int, proto int, data []byte, d, p diffResult, why string) string {
	q := func(s []byte) string {
		if len(s) > 600 {
			return strconv.Quote(string(s[:600])) + fmt.Sprintf("...(%d bytes)", len(s))
		}
		return strconv.Quote(string(s))
	}
	return fmt.Sprintf("case %d (RESP%d): %s\n stream: %s\n direct: %q partial %q reset %v\n snag:   %q partial %q reset %v",
		i, proto, why, q(data), d.frames, d.partial, d.reset, p.frames, p.partial, p.reset)
}

// diffOne runs one stream both ways and returns which rule of
// compareDiff allowed the result, or a report on a mismatch.
func (d *diffEnv) diffOne(i, proto int, data []byte, split []int, faulted bool) (how, report string) {
	var dr, pr diffResult
	var derr, perr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); dr, derr = d.runStream(d.e.srv.addr, proto, data, split) }()
	go func() { defer wg.Done(); pr, perr = d.runStream(d.e.addr, proto, data, split) }()
	wg.Wait()
	if derr != nil || perr != nil {
		return "", diffReport(i, proto, data, dr, pr, fmt.Sprintf("direct error %v, snag error %v", derr, perr))
	}
	how, why := compareDiff(data, dr, pr, faulted)
	if why != "" {
		return "", diffReport(i, proto, data, dr, pr, why)
	}
	return how, ""
}

// ---- generator ----

// diffInts are the integers the generator puts in count and length lines:
// edge cases of the integer grammar and of the server's limits. Bulk
// lengths the server would reserve memory for stay small.
var diffInts = []string{"0", "1", "-1", "-5", "01", "+1", "-0", "-", "", " 1", "1 ", "0x1", "2147483647", "2147483648",
	"9223372036854775807", "9223372036854775808", "12345678901234567890", "123456789012345678901",
	"536870913", "1073741824", "99999999999999999999999999999999999"}

// diffArgs are the commands the generator frames. Those the ACL user may
// not run get the server's NOPERM error, unknown names its unknown-command
// error.
var diffArgs = [][]string{
	{"PING"}, {"ping", "hi"}, {"ECHO", "x"}, {"ECHO", ""}, {"ECHO", "a\r\nb"}, {"ECHO", "*1\r\n$4\r\nPING\r\n"},
	{"GET", "fz:a"}, {"GET", "fz:b"}, {"GET", "fz:none"}, {"get", ""}, {"ECHO", "$-1"},
	{"SET", "fz:a", "changed"}, {"DEL", "fz:b"}, {"DBSIZE"}, {"nosuchcmd", "arg"}, {""}, {"PING", "a", "b"},
}

// genArgv returns a command for the generator, sometimes with a long
// argument that crosses snag's 64 KiB inspect window.
func genArgv(r *mrand.Rand) []string {
	a := diffArgs[r.IntN(len(diffArgs))]
	if r.IntN(200) == 0 {
		return []string{"ECHO", strings.Repeat("w", 60000+r.IntN(10000))}
	}
	return a
}

// genCommand frames argv as a multibulk request, then mutates its framing.
func genCommand(r *mrand.Rand, argv []string) []byte {
	// Lines, each "header" or "payload" with its CRLF kept apart, so the
	// mutations hit the framing.
	type part struct {
		lead byte   // '*' or '$', 0 for a payload
		body string // count, length or payload
		end  string // "\r\n"
	}
	parts := []part{{'*', strconv.Itoa(len(argv)), "\r\n"}}
	for _, a := range argv {
		parts = append(parts, part{'$', strconv.Itoa(len(a)), "\r\n"}, part{0, a, "\r\n"})
	}
	for m := r.IntN(3); m > 0; m-- {
		i := r.IntN(len(parts))
		p := &parts[i]
		switch r.IntN(9) {
		case 0, 1: // count or length
			if p.lead != 0 {
				if r.IntN(2) == 0 {
					p.body = diffInts[r.IntN(len(diffInts))]
				} else if v, err := strconv.Atoi(p.body); err == nil {
					p.body = strconv.Itoa(v + r.IntN(5) - 2)
				}
			}
		case 2: // CR/LF placement
			p.end = []string{"\r", "\n", "\rx", "x\n", "\r\r\n", "\n\r", "", "\r\n\r\n"}[r.IntN(8)]
		case 3: // the type byte
			if p.lead != 0 {
				p.lead = "*$+:x \r\n"[r.IntN(8)]
			}
		case 4: // drop the part
			parts = append(parts[:i], parts[i+1:]...)
			if len(parts) == 0 {
				return nil
			}
		case 5: // duplicate the part
			parts = append(parts[:i+1], parts[i:]...)
		case 6: // empty argument
			if p.lead == 0 {
				p.body = ""
			}
		case 7: // POST or Host: as the command name
			if i == 2 {
				p.body = []string{"POST", "post", "Host:", "host:"}[r.IntN(4)]
			}
		case 8: // flip a byte of the payload
			if p.lead == 0 && p.body != "" {
				b := []byte(p.body)
				b[r.IntN(len(b))] = "*$\r\n0 -:\x00"[r.IntN(9)]
				p.body = string(b)
			}
		}
	}
	var b []byte
	for _, p := range parts {
		if p.lead != 0 {
			b = append(b, p.lead)
		}
		b = append(b, p.body...)
		b = append(b, p.end...)
	}
	return b
}

// genStream returns a client byte stream of a few requests and the write
// boundaries to send it with.
func genStream(r *mrand.Rand) ([]byte, []int) {
	var b []byte
	for n := 1 + r.IntN(5); n > 0; n-- {
		switch k := r.IntN(100); {
		case k < 72:
			b = append(b, genCommand(r, genArgv(r))...)
		case k < 80: // blank lines, which get no reply
			b = append(b, []string{"\r\n", "\n", " \t \r\n", "\r\r\n", "  \n", strings.Repeat(" ", 1000) + "\n"}[r.IntN(6)]...)
		case k < 84: // empty multibulk requests
			b = append(b, []string{"*0\r\n", "*-1\r\n", "*-5\r\n"}[r.IntN(3)]...)
		case k < 88: // inline requests, after which snag relays bytes unread
			b = append(b, []string{"PING\r\n", "ECHO a b\r\n", "\v\r\n", strings.Repeat(" ", 1100) + "PING\r\n", "GET fz:a\n"}[r.IntN(5)]...)
		case k < 92: // what a browser sends
			b = append(b, []string{"POST / HTTP/1.1\r\n", "Host: 127.0.0.1\r\n", respCmd("POST", "/"), respCmd("Host:"), respCmd("host:", "x")}[r.IntN(5)]...)
		default: // framing bytes at random
			for m := 1 + r.IntN(12); m > 0; m-- {
				b = append(b, "*$\r\n0123456789-+ :PINGECHOab\x00"[r.IntN(29)])
			}
		}
	}
	if r.IntN(6) == 0 { // cut mid-request
		b = b[:r.IntN(len(b)+1)]
	}
	// Every stream ends with an ECHO, so that a stream left in step shows
	// it with one more reply.
	b = append(b, respCmd("ECHO", "end")...)
	var split []int
	if r.IntN(10) == 0 {
		for m := 1 + r.IntN(3); m > 0; m-- {
			split = append(split, r.IntN(len(b)+1))
		}
		slices.Sort(split)
	}
	return b, split
}

// diffEdgeCases are hand-picked streams, run before the generated ones and
// used as fuzz seeds.
var diffEdgeCases = []string{
	"*1\r\n$4\r\nPING\r\n",
	"*01\r\n$4\r\nPING\r\n", "*+1\r\n$4\r\nPING\r\n", "*-0\r\n", "*0\r\n", "*-1\r\n", "*-5\r\n", "*\r\n",
	"*2147483648\r\n", "*2147483647\r\n$4\r\nPING\r\n", "*" + strings.Repeat("1", 40) + "\r\n", "*1" + strings.Repeat(" ", 40) + "\r\n",
	"*1\r\n$04\r\nPING\r\n", "*1\r\n$-1\r\n", "*1\r\n$536870913\r\n", "*1\r\n$1073741824\r\nab",
	"*1\r\n$4\r\nPING\rx", "*1\r\n$4\r\nPINGxx", "*1\rx$4\r\nPING\r\n", "*1\r\nx\r\n", "*1\r\nxyz", "*1\r\n:4\r\nPING\r\n",
	"*2\r\n$4\r\nECHO\r\n$0\r\n\r\n", "*1\r\n$0\r\n\r\n",
	"\r\n", "\n", " \t \r\n", "\v\r\n", "\f\r\n", strings.Repeat(" ", 1024) + "\n", strings.Repeat(" ", 1025) + "PING\r\n",
	"PING\r\n", "POST / HTTP/1.1\r\nHost: x\r\n\r\n*3\r\n$3\r\nSET\r\n$6\r\npwned\r\n$1\r\n1\r\n",
	"*1\r\n$4\r\nPOST\r\n", "*2\r\n$5\r\nHost:\r\n$1\r\nx\r\n", "*1\r\n$4\r\npost\r\n*1\r\n$4\r\nPING\r\n",
	"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nPOST\r\n",
	"*3\r\n$3\r\nSET\r\n$4\r\nfz:a\r\n$1\r\nx\r\n", "*1\r\n$6\r\nDBSIZE\r\n",
	"*2\r\n$4\r\nECHO\r\n$70000\r\n" + strings.Repeat("w", 70000) + "\r\n",
	"*1\r\n$4\r\nPI", "*1\r\n$4\r", "*1\r\n$", "*", "*1\r\n$22\r\n",
	"*\x00", "*1\x00\r\n$4\r\nPING\r\n", "*1\r\n$4\x00\r\nPING\r\n", "*1\r\n$4\r\nPI\x00G\r\n", "PI\x00NG\r\n",
}

// runDiff runs the edge cases and diffCases generated streams with workers
// in parallel and fails on the first few mismatches.
func runDiff(t *testing.T, d *diffEnv, faulted bool) int {
	t.Helper()
	type job struct {
		i, proto int
		data     []byte
		split    []int
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var fails []string
	hows := map[string]int{}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				how, rep := d.diffOne(j.i, j.proto, j.data, j.split, faulted)
				mu.Lock()
				if rep != "" {
					fails = append(fails, rep)
				}
				hows[how]++
				mu.Unlock()
			}
		}()
	}
	r := mrand.New(mrand.NewPCG(diffSeed, 1))
	for i, c := range diffEdgeCases {
		jobs <- job{i: -1 - i, proto: 2, data: append([]byte(c), respCmd("ECHO", "end")...)}
	}
	sent := 0
	for ; sent < diffCases; sent++ {
		mu.Lock()
		stop := len(fails) >= 5
		mu.Unlock()
		if stop {
			break
		}
		data, split := genStream(r)
		proto := 2
		if r.IntN(3) == 0 {
			proto = 3
		}
		jobs <- job{i: sent, proto: proto, data: data, split: split}
	}
	close(jobs)
	wg.Wait()
	for _, f := range fails {
		t.Error(f)
	}
	t.Logf("compared exactly %d, up to snag's stricter close %d, up to snag's earlier close %d, as a prefix after a server reset or POST/Host: %d",
		hows["exact"], hows["stricter"], hows["earlier"], hows["lossy"])
	// Most streams must compare exactly, or the allowances hide too much.
	if hows["exact"] < sent/2 {
		t.Errorf("only %d of %d streams compared exactly", hows["exact"], sent)
	}
	return sent
}

// TestFramingDifferential sends generated and edge-case client streams
// (valid, malformed, cut, oversized counts, inline, empty requests, blank
// lines, POST and Host: lines, split across writes) once to the server and
// once through snag. With no rule, snag's replies must equal the server's
// byte for byte; under a rule that faults every command, each reply is the
// server's or the injected one, and their number is the same. The allowed
// differences are checked explicitly against the stream: snag closes with
// "expected CRLF" where the server skips a byte, it does not echo the byte
// in "expected '$'", it refuses at once a count or length line with a NUL
// before its CR where the server waits for more, and replies are lost when
// a POST or Host: command or a reset by the server ends the connection
// before QUIT.
func TestFramingDifferential(t *testing.T) {
	srv := redisFromEnv(t)
	t.Cleanup(func() { awaitTimeWait(t, srv.addr) })
	t.Run("pass", func(t *testing.T) {
		d := startDiffEnv(t, "  []\n")
		start := time.Now()
		n := runDiff(t, d, false)
		t.Logf("%d edge cases and %d generated streams in %v", len(diffEdgeCases), n, time.Since(start).Round(time.Millisecond))
		d.checkValues(t)
	})
	t.Run("faulted", func(t *testing.T) {
		d := startDiffEnv(t, "  - {name: catch-all, proxy: cache, actions: [{redis_error: {code: ERR, message: snag differential}}]}\n")
		// The rule is live.
		c := d.e.dial(t, 2)
		c.expect(diffInjected, "PING")
		start := time.Now()
		n := runDiff(t, d, true)
		t.Logf("%d edge cases and %d generated streams in %v", len(diffEdgeCases), n, time.Since(start).Round(time.Millisecond))
		d.checkValues(t)
	})
}

// timeWaitTo counts the local TCP sockets in TIME_WAIT whose peer is addr
// (127.0.0.1:port), or -1 when /proc cannot tell.
func timeWaitTo(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return -1
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return -1
	}
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return -1
	}
	want := fmt.Sprintf("0100007F:%04X", port)
	n := 0
	for _, line := range strings.Split(string(b), "\n")[1:] {
		if f := strings.Fields(line); len(f) > 3 && f[2] == want && f[3] == "06" {
			n++
		}
	}
	return n
}

// awaitTimeWait waits, up to a little over the kernel's 60 s, until the
// connections to addr that this test's side closed first have left
// TIME_WAIT. snag's upstream connections close first after a protocol
// error or the client's end, and those entries hold their ports against
// later binds of randomly chosen ports by other tests.
func awaitTimeWait(t *testing.T, addr string) {
	start := time.Now()
	n := timeWaitTo(addr)
	for n > 100 && time.Since(start) < 65*time.Second {
		time.Sleep(time.Second)
		n = timeWaitTo(addr)
	}
	t.Logf("%d connections to the server left in TIME_WAIT after %v", n, time.Since(start).Round(time.Second))
}

// bulkLen finds the bulk lengths a stream declares.
var bulkLen = regexp.MustCompile(`\$([0-9]+)`)

// FuzzFramingDifferential is the open-ended form of TestFramingDifferential
// for -fuzz runs: each input is a client stream, compared with no rule or,
// when bit 0 of mode is set, under the rule that faults every command. Bit
// 1 selects RESP3; a nonzero at splits the stream into two writes there.
func FuzzFramingDifferential(f *testing.F) {
	for i, c := range diffEdgeCases {
		f.Add([]byte(c), byte(0), uint16(0))
		f.Add([]byte(c), byte(3), uint16(i))
	}
	// A fuzz worker holds its pipes to the coordinator (fds 3 and 4) and its
	// shared memory (fd 5) without close-on-exec: snag must not inherit the
	// pipes, or a failing run never ends.
	for fd := 3; fd <= 5; fd++ {
		syscall.CloseOnExec(fd)
	}
	envs := [2]*diffEnv{startDiffEnv(f, "  []\n"),
		startDiffEnv(f, "  - {name: catch-all, proxy: cache, actions: [{redis_error: {code: ERR, message: snag differential}}]}\n")}
	// The rule is live.
	envs[1].e.dial(f, 2).expect(diffInjected, "PING")
	f.Fuzz(func(t *testing.T, data []byte, mode byte, at uint16) {
		if len(data) > 1<<16 {
			return
		}
		// Declared bulk lengths the server would reserve memory for are
		// kept out of the shared server.
		for _, m := range bulkLen.FindAllSubmatch(data, -1) {
			if n, err := strconv.ParseInt(string(m[1]), 10, 64); err == nil && n > 1<<20 && n <= 512<<20 {
				return
			}
		}
		data = append(data, respCmd("ECHO", "end")...)
		faulted, proto := mode&1 != 0, 2
		if mode&2 != 0 {
			proto = 3
		}
		var split []int
		if at != 0 {
			split = []int{int(at) % (len(data) + 1)}
		}
		if _, rep := envs[mode&1].diffOne(0, proto, data, split, faulted); rep != "" {
			t.Fatal(rep)
		}
	})
}

// TestCompareDiff checks compareDiff's allowances on fabricated results:
// each one applies only when the stream holds what justifies it.
func TestCompareDiff(t *testing.T) {
	end := respCmd("ECHO", "end")
	ping := respCmd("PING")
	const pong, endReply, quit, inj = "+PONG\r\n", "$3\r\nend\r\n", "+OK\r\n", diffInjected
	res := func(frames ...string) diffResult { return diffResult{frames: frames} }
	reset := func(frames ...string) diffResult { return diffResult{frames: frames, reset: true} }
	for _, c := range []struct {
		name    string
		data    string
		d, p    diffResult
		faulted bool
		how     string // "" when the result must be refused
	}{
		{"exact", ping + end, res(pong, endReply, quit), res(pong, endReply, quit), false, "exact"},
		{"exact faulted", ping + end, res(pong, endReply, quit), res(inj, inj, quit), true, "exact"},
		{"missing reply", ping + end, res(pong, endReply, quit), res(pong, quit), false, ""},
		{"QUIT faulted", ping + end, res(pong, endReply, quit), res(inj, inj, inj), true, ""},

		{"stricter after a payload", "*1\r\n$4\r\nPING\rx" + end, res("-ERR unknown command 'PING\rx*2'\r\n"), res(errCRLF), false, "stricter"},
		{"stricter after a count", ping + "*1\rx$4\r\nPING\r\n" + end, res(pong, "-ERR x\r\n"), res(pong, errCRLF), false, "stricter"},
		{"stricter before a length's range", "*2\r\n$9223372036854775807\rxping\r\n" + end, res(errLength), res(errCRLF), false, "stricter"},
		{"stricter on a payload ending in QUIT's bytes", "*1\r\n$22\r\n" + end,
			res("-ERR unknown command '*2  $4  ECHO  $3  end ', with args beginning with: \r\n", "-ERR unknown command '1', with args beginning with: \r\n"), res(errCRLF), false, "stricter"},
		{"stricter after an empty request", "*0\r\n*1\r\n$4\r\nPING\rx" + end, res("+PONG\r\n"), res(errCRLF), false, "stricter"},
		{"stricter with a reply lost", ping + "*1\rx$4\r\nPING\r\n" + end, res(pong, "-ERR x\r\n"), res(errCRLF), false, ""},
		{"stricter on a valid stream", ping + end, res(pong, endReply, quit), res(pong, errCRLF), false, ""},
		{"stricter on a count line holding no integer", "*x\rx" + end, res(errCount), res(errCRLF), false, ""},
		{"stricter with bytes after it", "*1\r\n$4\r\nPING\rx" + end, res("-ERR unknown command 'PING\rx*2'\r\n"),
			diffResult{frames: []string{errCRLF}, partial: "+PO"}, false, ""},
		{"stricter then a reset", "*1\r\n$4\r\nPING\rx" + end, res("-ERR unknown command 'PING\rx*2'\r\n"), reset(errCRLF), false, ""},

		{"earlier: NUL in a count line", "*1\x00\r\n$4\r\nPING\r\n" + end, res(), res(errCount), false, "earlier"},
		{"earlier: NUL past the LF of a count line", "*1\n\x00\r\n" + end, res(), res(errCount), false, "earlier"},
		{"earlier: NUL in a length line", ping + "*1\r\n$4\x00\r\nPING\r\n" + end, res(pong), res(pong, errLength), false, "earlier"},
		{"earlier: NUL where '$' was expected", "*1\r\nx\x00" + end, res(), res(errDollar), false, "earlier"},
		{"earlier then a reset", "*1\x00\r\n$4\r\nPING\r\n" + end, res(), reset(errCount), false, ""},
		{"earlier with a reply lost", ping + "*1\r\n$4\x00\r\nPING\r\n" + end, res(), res(errLength), false, ""},
		{"earlier: NUL in an answered payload", "*2\r\n$4\r\nECHO\r\n$3\r\na\x00b\r\n*1\r\n$4\r\nPI" + end,
			res("$3\r\na\x00b\r\n"), res("$3\r\na\x00b\r\n", errLength), false, ""},
		{"earlier: NUL in a line of another kind", "*0\r\n*1\r\n$4\x00\r\nPING\r\n" + end, res(), res(errCount), false, ""},
		{"earlier: NUL after an inline request", "PING\r\n*1\x00\r\n" + end, res(pong), res(pong, errCount), false, ""},

		{"POST closes both", ping + respCmd("POST", "/") + end, res(), res(pong), false, "lossy"},
		{"POST closes both, snag lost more", ping + respCmd("POST", "/") + end, res(pong), res(), false, "lossy"},
		{"POST with a bad argument after it", respCmd("GET", "fz:a") + "*2\r\n$4\r\npost\r\n 2\r\n" + end,
			res("$5\r\nalpha\r\n", "-ERR Protocol error: expected '$', got ' '\r\n"), res(), false, "lossy"},
		{"POST faulted and kept open", respCmd("POST", "/") + end, res(), res(inj, inj, quit), true, ""},
		{"POST faulted, QUIT swallowed", respCmd("POST", "/") + "*1\r\n$100\r\n" + end, res(), res(inj), true, ""},
		{"POST faulted, more answered", respCmd("POST", "/") + ping + ping + "*1\r\n$100\r\n" + end, res(), res(inj, inj, inj), true, ""},
		{"post as an argument", respCmd("ECHO", "post") + end, res("$4\r\npost\r\n", endReply, quit), res("$4\r\npost\r\n"), false, ""},

		{"server reset", "*x\r\n" + end, reset(), res(errCount), false, "lossy"},
		{"snag reset alone", ping + end, res(pong, endReply, quit), reset(pong), false, ""},
		{"snag goes on after its protocol error", "*x\r\n" + ping + "*1\r\n$100\r\n" + end, reset(errCount), res(errCount, pong), false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			how, why := compareDiff([]byte(c.data), c.d, c.p, c.faulted)
			if c.how == "" && why == "" {
				t.Errorf("accepted as %q, want a mismatch", how)
			}
			if c.how != "" && (why != "" || how != c.how) {
				t.Errorf("got %q (%s), want %q", how, why, c.how)
			}
		})
	}
}

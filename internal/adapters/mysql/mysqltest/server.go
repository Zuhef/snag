package mysqltest

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

const (
	nativePlugin = "mysql_native_password"
	sha2Plugin   = "caching_sha2_password"
	// maxAuthPacket bounds the connection-phase packets the fakes read.
	maxAuthPacket = 1 << 20
	comQuit       = 0x01
)

// User is an account of the fake Server.
type User struct {
	Password string
	Plugin   string // "" means the Server's Plugin
}

// Step is one scripted exchange of the command phase.
type Step struct {
	Cmd         []byte // the command payload expected; nil accepts any command
	Reply       []byte // wire bytes written after the command (see Packets)
	Unsolicited bool   // write Reply without reading a command first
	Close       bool   // close the connection after Reply
}

// Server is a fake MySQL server on 127.0.0.1. It authenticates with
// mysql_native_password or caching_sha2_password, switching plugins when
// an account's differs from the greeting's. Every caching_sha2_password
// account is in its cache: a right password takes fast authentication
// (fast_auth_success, then OK; an empty password gets the OK alone, as on
// mysqld), a wrong one gets the full-authentication request and then ERR 1045,
// whatever the client sends. After authentication it serves Script on every
// connection, then answers with Respond. COM_QUIT ends a connection at any
// point. A command other than a step's Cmd, or beyond the script without
// Respond, is recorded (see Err) and closes the connection.
type Server struct {
	Version string // greeting version; "" means "8.0.46-mysqltest"
	Caps    uint32 // greeting flags; 0 means ServerCaps
	ExtCaps uint32 // MariaDB extended flags, sent when Caps lacks CapLongPassword
	Plugin  string // greeting auth plugin; "" means mysql_native_password
	Users   map[string]User
	Script  []Step
	// Respond, when set, answers every command after the Script with the
	// wire bytes it returns.
	Respond func(cmd []byte) []byte
	// TLS, when set, lets a client switch to TLS with an SSLRequest.
	TLS *tls.Config

	ln     net.Listener
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	errs   []error
	closed bool
	nextID uint32
}

// Start listens on a free port of 127.0.0.1 and serves in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.ln, s.conns = ln, map[net.Conn]struct{}{}
	s.wg.Add(1)
	go s.accept()
	return nil
}

// Addr returns the listening address.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops listening, closes every connection and waits for them.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.ln.Close()
	s.wg.Wait()
	return nil
}

// Err returns every script or protocol error the server met.
func (s *Server) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.errs...)
}

func (s *Server) fail(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.errs = append(s.errs, fmt.Errorf("mysqltest server: "+format, args...))
	}
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.nextID++
		id := s.nextID
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serve(c, id)
			c.Close()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

// newNonce returns a 20-byte scramble without NUL bytes, as servers send.
func newNonce() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	for i := range b {
		b[i] = 0x21 + b[i]%0x5e
	}
	return b
}

func (s *Server) serve(c net.Conn, id uint32) {
	br, bw := bufio.NewReader(c), bufio.NewWriter(c)
	send := func(seq byte, payloads ...[]byte) bool {
		bw.Write(Packets(seq, payloads...))
		return bw.Flush() == nil
	}
	caps, plugin, version := s.Caps, s.Plugin, s.Version
	if caps == 0 {
		caps = ServerCaps
	}
	if plugin == "" {
		plugin = nativePlugin
	}
	if version == "" {
		version = "8.0.46-mysqltest"
	}
	nonce := newNonce()
	g := append([]byte{10}, version...)
	g = binary.LittleEndian.AppendUint32(append(g, 0), id)
	g = append(append(g, nonce[:8]...), 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = binary.LittleEndian.AppendUint16(append(g, 255), StatusAutocommit)
	g = append(binary.LittleEndian.AppendUint16(g, uint16(caps>>16)), 21, 0, 0, 0, 0, 0, 0)
	if caps&CapLongPassword == 0 {
		g = binary.LittleEndian.AppendUint32(g, s.ExtCaps)
	} else {
		g = append(g, 0, 0, 0, 0)
	}
	g = append(append(append(g, nonce[8:]...), 0), plugin+"\x00"...)
	if !send(0, g) {
		return
	}

	seq, p, err := readPacket(br, maxAuthPacket)
	if err != nil {
		return
	}
	// shift is 1 after an SSLRequest, which takes sequence id 1.
	shift := byte(0)
	if s.TLS != nil && seq == 1 && len(p) == 32 && binary.LittleEndian.Uint32(p)&CapSSL != 0 {
		// The ClientHello may already sit in br.
		tc := tls.Server(bufConn{br, c}, s.TLS)
		if tc.Handshake() != nil {
			return
		}
		br, bw, shift = bufio.NewReader(tc), bufio.NewWriter(tc), 1
		if seq, p, err = readPacket(br, maxAuthPacket); err != nil {
			return
		}
	}
	r, ok := parseResponse(p)
	switch {
	case seq != 1+shift:
		s.fail("connection %d: handshake response seq %d, want %d", id, seq, 1+shift)
		return
	case !ok:
		s.fail("connection %d: malformed handshake response % x", id, p)
		return
	case r.caps&CapSSL != 0 && shift == 0:
		s.fail("connection %d: SSLRequest, but the fake server has no TLS", id)
		return
	}
	u, known := s.Users[r.user]
	want := u.Plugin
	if want == "" {
		want = plugin
	}
	if r.plugin == "" {
		r.plugin = plugin
	}
	next := 2 + shift
	if r.plugin != want {
		nonce = newNonce()
		if !send(next, append(append(append([]byte{0xFE}, want+"\x00"...), nonce...), 0)) {
			return
		}
		if seq, r.auth, err = readPacket(br, maxAuthPacket); err != nil {
			return
		}
		if seq != 3+shift {
			s.fail("connection %d: auth switch reply seq %d, want %d", id, seq, 3+shift)
			return
		}
		next = 4 + shift
	}
	expect, ok := scramble(want, u.Password, nonce)
	if !ok {
		s.fail("connection %d: user %q has unsupported plugin %q", id, r.user, want)
		return
	}
	if !known || !bytes.Equal(r.auth, expect) {
		using := "NO"
		if len(r.auth) > 0 {
			using = "YES"
		}
		if known && want == sha2Plugin && len(r.auth) > 0 {
			// Like mysqld, a fast-auth mismatch asks for full
			// authentication; the fake refuses whatever comes next.
			if !send(next, []byte{0x01, 0x04}) {
				return
			}
			if _, _, err := readPacket(br, maxAuthPacket); err != nil {
				return
			}
			next += 2
		}
		send(next, Err(1045, "28000", fmt.Sprintf("Access denied for user '%s'@'localhost' (using password: %s)", r.user, using)))
		return
	}
	final := [][]byte{OK(0, 0, StatusAutocommit, 0)}
	if want == sha2Plugin && u.Password != "" {
		final = append([][]byte{{0x01, 0x03}}, final...) // fast_auth_success
	}
	if !send(next, final...) {
		return
	}

	for i, st := range s.Script {
		if !st.Unsolicited {
			seq, cmd, err := ReadPacket(br)
			if err != nil || len(cmd) == 1 && cmd[0] == comQuit {
				return
			}
			if seq != 0 {
				s.fail("connection %d step %d: command seq %d, want 0", id, i, seq)
				return
			}
			if st.Cmd != nil && !bytes.Equal(cmd, st.Cmd) {
				s.fail("connection %d step %d: got command %q, want %q", id, i, cmd, st.Cmd)
				return
			}
		}
		bw.Write(st.Reply)
		if bw.Flush() != nil || st.Close {
			return
		}
	}
	for {
		_, cmd, err := ReadPacket(br)
		switch {
		case err != nil || len(cmd) == 1 && cmd[0] == comQuit:
			return
		case s.Respond == nil:
			s.fail("connection %d: unscripted command %q", id, cmd)
			return
		}
		bw.Write(s.Respond(cmd))
		if bw.Flush() != nil {
			return
		}
	}
}

// bufConn is a connection read through a bufio.Reader that may hold
// bytes of it already.
type bufConn struct {
	r *bufio.Reader
	net.Conn
}

func (c bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// response is the part of a HandshakeResponse41 the fake server needs.
type response struct {
	caps         uint32
	user, plugin string
	auth         []byte
}

func parseResponse(p []byte) (r response, ok bool) {
	if len(p) < 32 {
		return r, false
	}
	r.caps = binary.LittleEndian.Uint32(p)
	if len(p) == 32 {
		return r, true // SSLRequest
	}
	rest := p[32:]
	if r.user, rest, ok = cstring(rest); !ok {
		return r, false
	}
	switch {
	case r.caps&CapPluginAuthLenenc != 0:
		r.auth, rest, ok = lenencString(rest)
	case r.caps&CapSecureConnection != 0:
		if ok = len(rest) > 0 && int(rest[0]) < len(rest); ok {
			r.auth, rest = rest[1:1+int(rest[0])], rest[1+int(rest[0]):]
		}
	default:
		var a string
		a, rest, ok = cstring(rest)
		r.auth = []byte(a)
	}
	if ok && r.caps&CapConnectWithDB != 0 {
		_, rest, ok = cstring(rest)
	}
	if ok && r.caps&CapPluginAuth != 0 {
		if r.plugin, _, ok = cstring(rest); !ok {
			r.plugin, ok = string(rest), true
		}
	}
	return r, ok
}

// scramble computes the auth response of plugin for password and nonce.
// ok is false for a plugin the fakes do not implement.
func scramble(plugin, password string, nonce []byte) (b []byte, ok bool) {
	var key, mix []byte
	switch plugin {
	case nativePlugin:
		// SHA1(password) XOR SHA1(nonce + SHA1(SHA1(password)))
		h1 := sha1.Sum([]byte(password))
		h2 := sha1.Sum(h1[:])
		h3 := sha1.Sum(append(bytes.Clone(nonce), h2[:]...))
		key, mix = h1[:], h3[:]
	case sha2Plugin:
		// SHA256(password) XOR SHA256(SHA256(SHA256(password)) + nonce)
		m1 := sha256.Sum256([]byte(password))
		m2 := sha256.Sum256(m1[:])
		m3 := sha256.Sum256(append(m2[:], nonce...))
		key, mix = m1[:], m3[:]
	default:
		return nil, false
	}
	if password == "" {
		return nil, true
	}
	for i := range key {
		key[i] ^= mix[i]
	}
	return key, true
}

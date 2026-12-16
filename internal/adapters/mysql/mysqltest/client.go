package mysqltest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"time"
)

const (
	comQuery       = 0x03
	comStmtPrepare = 0x16
	comStmtExecute = 0x17
	// parameterCountAvailable is the COM_STMT_EXECUTE flag that announces
	// a parameter count (sent with CLIENT_QUERY_ATTRIBUTES).
	parameterCountAvailable = 0x08
)

// ErrFullAuth reports that the server asked for caching_sha2_password full
// authentication, which the Client performs only over TLS. A login over
// TLS or a socket (for example with the mysql client) fills the server's
// cache.
var ErrFullAuth = errors.New("mysqltest: caching_sha2_password full authentication required; warm the server's auth cache first")

// Config configures a Client.
type Config struct {
	User, Password, DB string
	// Caps are the flags to ask for; 0 means DefaultCaps. Only flags the
	// greeting offers are sent, like real drivers do, unless Force is set.
	Caps  uint32
	Force bool
	// ExtCaps are MariaDB extended flags, written to bytes 28-31 of the
	// response when the greeting lacks CapLongPassword.
	ExtCaps uint32
	// Timeout bounds the dial and each call; 0 means 10 s.
	Timeout time.Duration
	// TLS, when set, makes the client send an SSLRequest and log in over
	// TLS; caching_sha2_password full authentication then sends the
	// password in cleartext, as real clients do on a secure connection.
	TLS *tls.Config
}

// Greeting is the server's initial handshake packet.
type Greeting struct {
	Version       string
	ConnID        uint32
	Caps, ExtCaps uint32
	Charset       byte
	Status        uint16
	Plugin        string
	Nonce         []byte
}

// Attr is a query attribute.
type Attr struct{ Name, Value string }

// Result is the response to a query or execute. A response with several
// results (SERVER_MORE_RESULTS_EXISTS) continues in Next.
type Result struct {
	Columns            []string
	Types              []byte   // column types, for decoding binary rows
	Rows               [][]byte // row payloads, text or binary protocol
	Affected, InsertID uint64
	Status, Warnings   uint16
	Next               *Result
}

// Stmt is a prepared statement.
type Stmt struct {
	ID              uint32
	Params, Columns uint16
	types           []byte // parameter types last sent to the server
}

// Client is a scripted MySQL client: native and caching_sha2_password
// (fast) authentication, COM_QUERY with query attributes, and prepared
// statements that rebind parameter types only when they change.
type Client struct {
	Greeting Greeting
	Caps     uint32 // flags sent in the handshake response
	ExtCaps  uint32 // MariaDB extended flags sent
	Plugin   string // the plugin that authenticated
	FastAuth bool   // caching_sha2_password answered with fast_auth_success
	Status   uint16 // status flags of the last OK or EOF

	conn    net.Conn
	br      *bufio.Reader
	timeout time.Duration
	seq     byte // the next sequence id expected from the server
}

// Dial connects to addr and authenticates.
func Dial(addr string, cfg Config) (*Client, error) {
	c := &Client{timeout: cfg.Timeout}
	if c.timeout == 0 {
		c.timeout = 10 * time.Second
	}
	conn, err := net.DialTimeout("tcp", addr, c.timeout)
	if err != nil {
		return nil, err
	}
	c.conn, c.br = conn, bufio.NewReader(conn)
	if err := c.handshake(cfg); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) handshake(cfg Config) error {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	p, err := c.next()
	if err != nil {
		return err
	}
	if p[0] == 0xFF {
		return parseErr(p)
	}
	g, err := parseGreeting(p)
	if err != nil {
		return err
	}
	c.Greeting = g
	c.Caps = cfg.Caps
	if c.Caps == 0 {
		c.Caps = DefaultCaps
	}
	if cfg.DB != "" {
		c.Caps |= CapConnectWithDB
	}
	if !cfg.Force {
		c.Caps &= g.Caps
	}
	if cfg.TLS != nil {
		if g.Caps&CapSSL == 0 && !cfg.Force {
			return errors.New("mysqltest: the server does not offer TLS")
		}
		c.Caps |= CapSSL
	}
	c.Plugin = g.Plugin
	auth, ok := scramble(c.Plugin, cfg.Password, g.Nonce)
	if !ok {
		c.Plugin = nativePlugin // the client's default; the server switches if needed
		auth, _ = scramble(c.Plugin, cfg.Password, g.Nonce)
	}
	b := binary.LittleEndian.AppendUint32(nil, c.Caps)
	b = append(binary.LittleEndian.AppendUint32(b, 1<<24), 45)
	b = append(b, make([]byte, 19)...)
	if g.Caps&CapLongPassword == 0 {
		c.ExtCaps = cfg.ExtCaps
		if !cfg.Force {
			c.ExtCaps &= g.ExtCaps
		}
	}
	b = append(binary.LittleEndian.AppendUint32(b, c.ExtCaps), cfg.User+"\x00"...)
	switch {
	case c.Caps&CapPluginAuthLenenc != 0:
		b = append(AppendLenenc(b, uint64(len(auth))), auth...)
	case c.Caps&CapSecureConnection != 0:
		b = append(append(b, byte(len(auth))), auth...)
	default:
		b = append(append(b, auth...), 0)
	}
	if c.Caps&CapConnectWithDB != 0 {
		b = append(b, cfg.DB+"\x00"...)
	}
	if c.Caps&CapPluginAuth != 0 {
		b = append(b, c.Plugin+"\x00"...)
	}
	if c.Caps&CapConnectAttrs != 0 {
		b = append(b, 0) // no connection attributes
	}
	if cfg.TLS != nil {
		if err := c.write(b[:32]); err != nil {
			return err
		}
		tc := tls.Client(c.conn, cfg.TLS)
		if err := tc.Handshake(); err != nil {
			return err
		}
		c.conn, c.br = tc, bufio.NewReader(tc)
	}
	if err := c.write(b); err != nil {
		return err
	}
	for {
		p, err := c.next()
		if err != nil {
			return err
		}
		switch {
		case p[0] == 0x00:
			_, err := c.parseOK(p, &Result{})
			return err
		case p[0] == 0xFF:
			return parseErr(p)
		case p[0] == 0xFE: // AuthSwitchRequest
			name, nonce, ok := cstring(p[1:])
			if !ok {
				return fmt.Errorf("mysqltest: malformed auth switch % x", p)
			}
			if auth, ok = scramble(name, cfg.Password, bytes.TrimSuffix(nonce, []byte{0})); !ok {
				return fmt.Errorf("mysqltest: server switched to unsupported plugin %q", name)
			}
			c.Plugin = name
			if err := c.write(auth); err != nil {
				return err
			}
		case p[0] == 0x01 && c.Plugin == sha2Plugin && len(p) == 2 && p[1] == 3:
			c.FastAuth = true
		case p[0] == 0x01 && c.Plugin == sha2Plugin && len(p) == 2 && p[1] == 4 && cfg.TLS != nil:
			if err := c.write([]byte(cfg.Password + "\x00")); err != nil {
				return err
			}
		case p[0] == 0x01 && c.Plugin == sha2Plugin && len(p) == 2 && p[1] == 4:
			return ErrFullAuth
		default:
			return fmt.Errorf("mysqltest: unexpected auth packet % x", p)
		}
	}
}

func parseGreeting(p []byte) (g Greeting, err error) {
	bad := fmt.Errorf("mysqltest: malformed greeting % x", p)
	if p[0] != 10 {
		return g, fmt.Errorf("mysqltest: protocol version %d, want 10", p[0])
	}
	v, rest, ok := cstring(p[1:])
	if !ok || len(rest) < 15 {
		return g, bad
	}
	g.Version, g.ConnID = v, binary.LittleEndian.Uint32(rest)
	g.Nonce = append(g.Nonce, rest[4:12]...)
	g.Caps = uint32(binary.LittleEndian.Uint16(rest[13:]))
	if rest = rest[15:]; len(rest) == 0 {
		return g, nil
	}
	if len(rest) < 16 {
		return g, bad
	}
	g.Charset, g.Status = rest[0], binary.LittleEndian.Uint16(rest[1:])
	g.Caps |= uint32(binary.LittleEndian.Uint16(rest[3:])) << 16
	authLen := int(rest[5])
	if g.Caps&CapLongPassword == 0 {
		g.ExtCaps = binary.LittleEndian.Uint32(rest[12:])
	}
	rest = rest[16:]
	if g.Caps&CapSecureConnection != 0 {
		n := max(13, authLen-8)
		if len(rest) < n {
			return g, bad
		}
		g.Nonce = append(g.Nonce, bytes.TrimSuffix(rest[:n], []byte{0})...)
		rest = rest[n:]
	}
	if g.Caps&CapPluginAuth != 0 {
		if g.Plugin, _, ok = cstring(rest); !ok {
			g.Plugin = string(rest)
		}
	}
	return g, nil
}

// WritePacket writes payload as a packet with sequence id seq.
func (c *Client) WritePacket(seq byte, payload []byte) error {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	_, err := WritePacket(c.conn, seq, payload)
	return err
}

// ReadPacket reads the next packet from the server.
func (c *Client) ReadPacket() (seq byte, payload []byte, err error) {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	return ReadPacket(c.br)
}

// Close sends COM_QUIT and closes the connection.
func (c *Client) Close() error {
	c.WritePacket(0, []byte{comQuit})
	return c.conn.Close()
}

// CloseWrite half-closes the connection: the server reads EOF after what
// was sent and may still answer it.
func (c *Client) CloseWrite() error {
	return c.conn.(interface{ CloseWrite() error }).CloseWrite()
}

// write sends p with the next sequence id of the exchange.
func (c *Client) write(p []byte) error {
	seq, err := WritePacket(c.conn, c.seq, p)
	c.seq = seq
	return err
}

// command starts a new command: sequence ids restart at 0.
func (c *Client) command(p []byte) error {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	c.seq = 0
	return c.write(p)
}

// next reads the next packet of the exchange and checks its sequence id.
func (c *Client) next() ([]byte, error) {
	seq, p, err := ReadPacket(c.br)
	if err != nil {
		return nil, err
	}
	if seq != c.seq {
		return nil, fmt.Errorf("mysqltest: packet seq %d, want %d", seq, c.seq)
	}
	c.seq += byte(1 + len(p)/maxFragment)
	if len(p) == 0 {
		return nil, errors.New("mysqltest: empty packet from the server")
	}
	return p, nil
}

// Query runs sql with COM_QUERY. Attributes need CLIENT_QUERY_ATTRIBUTES;
// once it is negotiated every query carries the attribute count.
func (c *Client) Query(sql string, attrs ...Attr) (*Result, error) {
	p := []byte{comQuery}
	if c.Caps&CapQueryAttributes != 0 {
		p = AppendLenenc(AppendLenenc(p, uint64(len(attrs))), 1)
		if len(attrs) > 0 {
			p = append(append(p, make([]byte, (len(attrs)+7)/8)...), 1)
			for _, a := range attrs {
				p = appendLenencString(append(p, TypeVarString, 0), a.Name)
			}
			for _, a := range attrs {
				p = appendLenencString(p, a.Value)
			}
		}
	} else if len(attrs) > 0 {
		return nil, errors.New("mysqltest: query attributes need CLIENT_QUERY_ATTRIBUTES, which was not negotiated")
	}
	if err := c.command(append(p, sql...)); err != nil {
		return nil, err
	}
	return c.readResult()
}

// Prepare prepares sql with COM_STMT_PREPARE.
func (c *Client) Prepare(sql string) (*Stmt, error) {
	if err := c.command(append([]byte{comStmtPrepare}, sql...)); err != nil {
		return nil, err
	}
	p, err := c.next()
	if err != nil {
		return nil, err
	}
	if p[0] == 0xFF {
		return nil, parseErr(p)
	}
	if p[0] != 0 || len(p) < 12 {
		return nil, fmt.Errorf("mysqltest: malformed PREPARE_OK % x", p)
	}
	st := &Stmt{ID: binary.LittleEndian.Uint32(p[1:]), Columns: binary.LittleEndian.Uint16(p[5:]), Params: binary.LittleEndian.Uint16(p[7:])}
	for _, n := range []uint16{st.Params, st.Columns} {
		for range n {
			if _, err := c.next(); err != nil {
				return nil, err
			}
		}
		if n > 0 && c.Caps&CapDeprecateEOF == 0 {
			if p, err := c.next(); err != nil || !isEOF(p) {
				return nil, fmt.Errorf("mysqltest: missing EOF after definitions: % x %v", p, err)
			}
		}
	}
	return st, nil
}

// Execute runs st with COM_STMT_EXECUTE. Arguments may be nil, int,
// int64, uint64, float64, string or []byte. Parameter types are sent only
// when they differ from the previous execute's (new_params_bind_flag 0
// otherwise), as libmysqlclient and mysqlnd do.
func (c *Client) Execute(st *Stmt, args ...any) (*Result, error) {
	if len(args) != int(st.Params) {
		return nil, fmt.Errorf("mysqltest: %d arguments for %d parameters", len(args), st.Params)
	}
	qa := c.Caps&CapQueryAttributes != 0
	var flags byte
	if qa {
		flags = parameterCountAvailable
	}
	p := binary.LittleEndian.AppendUint32([]byte{comStmtExecute}, st.ID)
	p = binary.LittleEndian.AppendUint32(append(p, flags), 1)
	if qa {
		p = AppendLenenc(p, uint64(len(args)))
	}
	if len(args) > 0 {
		null := make([]byte, (len(args)+7)/8)
		var types, vals []byte
		for i, a := range args {
			typ, unsigned, v, err := encodeParam(a)
			if err != nil {
				return nil, err
			}
			if a == nil {
				null[i/8] |= 1 << (i % 8)
			}
			types, vals = append(types, typ, unsigned), append(vals, v...)
		}
		p = append(p, null...)
		if bytes.Equal(types, st.types) {
			p = append(p, 0)
		} else {
			p = append(p, 1)
			for i := 0; i < len(types); i += 2 {
				p = append(p, types[i], types[i+1])
				if qa {
					p = append(p, 0) // empty parameter name
				}
			}
			st.types = types
		}
		p = append(p, vals...)
	}
	if err := c.command(p); err != nil {
		return nil, err
	}
	return c.readResult()
}

func encodeParam(a any) (typ, unsigned byte, v []byte, err error) {
	switch a := a.(type) {
	case nil:
		return TypeNull, 0, nil, nil
	case int:
		return TypeLongLong, 0, binary.LittleEndian.AppendUint64(nil, uint64(a)), nil
	case int64:
		return TypeLongLong, 0, binary.LittleEndian.AppendUint64(nil, uint64(a)), nil
	case uint64:
		return TypeLongLong, 0x80, binary.LittleEndian.AppendUint64(nil, a), nil
	case float64:
		return TypeDouble, 0, binary.LittleEndian.AppendUint64(nil, math.Float64bits(a)), nil
	case string:
		return TypeVarString, 0, appendLenencString(nil, a), nil
	case []byte:
		return TypeBlob, 0, appendLenencString(nil, string(a)), nil
	}
	return 0, 0, nil, fmt.Errorf("mysqltest: unsupported parameter type %T", a)
}

func isEOF(p []byte) bool { return p[0] == 0xFE && len(p) < 9 }

// readResult reads an OK, an ERR or result sets, following
// SERVER_MORE_RESULTS_EXISTS. Rows kept are bounded by MaxPacket in total.
func (c *Client) readResult() (*Result, error) {
	res := &Result{}
	cur, kept := res, 0
	for {
		p, err := c.next()
		if err != nil {
			return nil, err
		}
		switch p[0] {
		case 0x00:
			if more, err := c.parseOK(p, cur); err != nil || !more {
				return res, err
			}
			cur.Next = &Result{}
			cur = cur.Next
			continue
		case 0xFF:
			return nil, parseErr(p)
		case 0xFB:
			return nil, errors.New("mysqltest: LOCAL INFILE request, which the client does not serve")
		}
		n, _, ok := lenenc(p)
		if !ok || n == 0 || n > math.MaxUint16 {
			return nil, fmt.Errorf("mysqltest: bad column count % x", p)
		}
		for range n {
			if p, err = c.next(); err != nil {
				return nil, err
			}
			name, typ, ok := parseColumn(p)
			if !ok {
				return nil, fmt.Errorf("mysqltest: malformed column definition % x", p)
			}
			cur.Columns, cur.Types = append(cur.Columns, name), append(cur.Types, typ)
		}
		de := c.Caps&CapDeprecateEOF != 0
		if !de {
			if p, err = c.next(); err != nil || !isEOF(p) {
				return nil, fmt.Errorf("mysqltest: missing EOF after columns: % x %v", p, err)
			}
		}
		for {
			if p, err = c.next(); err != nil {
				return nil, err
			}
			if p[0] == 0xFF {
				return nil, parseErr(p)
			}
			if p[0] == 0xFE && (len(p) < 9 || de && len(p) < maxFragment) {
				break
			}
			if kept += len(p); kept > MaxPacket {
				return nil, errors.New("mysqltest: result larger than MaxPacket")
			}
			cur.Rows = append(cur.Rows, p)
		}
		var more bool
		if de {
			more, err = c.parseOK(p, cur)
		} else if len(p) < 5 {
			return nil, fmt.Errorf("mysqltest: malformed EOF % x", p)
		} else {
			cur.Warnings, cur.Status = binary.LittleEndian.Uint16(p[1:]), binary.LittleEndian.Uint16(p[3:])
			c.Status, more = cur.Status, cur.Status&StatusMoreResults != 0
		}
		if err != nil || !more {
			return res, err
		}
		cur.Next = &Result{}
		cur = cur.Next
	}
}

// parseOK fills r from an OK packet (header 0x00 or 0xFE) and reports
// whether more results follow.
func (c *Client) parseOK(p []byte, r *Result) (more bool, err error) {
	var ok bool
	rest := p[1:]
	if r.Affected, rest, ok = lenenc(rest); ok {
		r.InsertID, rest, ok = lenenc(rest)
	}
	if !ok || len(rest) < 4 {
		return false, fmt.Errorf("mysqltest: malformed OK % x", p)
	}
	r.Status, r.Warnings = binary.LittleEndian.Uint16(rest), binary.LittleEndian.Uint16(rest[2:])
	c.Status = r.Status
	return r.Status&StatusMoreResults != 0, nil
}

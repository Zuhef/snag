package mysql

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// Capability flags (mysql_com.h).
const (
	capLongPassword     uint32 = 1 << 0 // CLIENT_MYSQL in MariaDB greetings
	capFoundRows        uint32 = 1 << 1
	capLongFlag         uint32 = 1 << 2
	capConnectWithDB    uint32 = 1 << 3
	capNoSchema         uint32 = 1 << 4
	capCompress         uint32 = 1 << 5
	capODBC             uint32 = 1 << 6
	capLocalFiles       uint32 = 1 << 7
	capIgnoreSpace      uint32 = 1 << 8
	capProtocol41       uint32 = 1 << 9
	capInteractive      uint32 = 1 << 10
	capSSL              uint32 = 1 << 11
	capIgnoreSigpipe    uint32 = 1 << 12
	capTransactions     uint32 = 1 << 13
	capSecureConnection uint32 = 1 << 15
	capMultiStatements  uint32 = 1 << 16
	capMultiResults     uint32 = 1 << 17
	capPSMultiResults   uint32 = 1 << 18
	capPluginAuth       uint32 = 1 << 19
	capConnectAttrs     uint32 = 1 << 20
	capPluginAuthLenenc uint32 = 1 << 21
	capExpiredPasswords uint32 = 1 << 22
	capSessionTrack     uint32 = 1 << 23
	capDeprecateEOF     uint32 = 1 << 24
	capZstd             uint32 = 1 << 26
	capMFA              uint32 = 1 << 28
	capSSLVerify        uint32 = 1 << 30
	capRememberOptions  uint32 = 1 << 31

	// MariaDB's extended flags, the third part of its capabilities.
	extProgress         uint32 = 1 << 0
	extStmtBulk         uint32 = 1 << 2
	extExtendedMetadata uint32 = 1 << 3
	extCacheMetadata    uint32 = 1 << 4
	extBulkUnitResults  uint32 = 1 << 5
)

// capAllow is what the relay lets the server offer. Everything else is
// masked: SSL (the relay must see every packet), compression, optional
// result-set metadata, query attributes, the capability extension,
// CLIENT_RESERVED (bit 14) and unknown bits, because the relay follows
// responses by their layout.
const capAllow = capLongPassword | capFoundRows | capLongFlag | capConnectWithDB | capNoSchema | capODBC |
	capLocalFiles | capIgnoreSpace | capProtocol41 | capInteractive | capIgnoreSigpipe | capTransactions |
	capSecureConnection | capMultiStatements | capMultiResults | capPSMultiResults | capPluginAuth |
	capConnectAttrs | capPluginAuthLenenc | capExpiredPasswords | capSessionTrack | capDeprecateEOF |
	capMFA | capSSLVerify | capRememberOptions

// extAllow keeps only extended metadata: the relay counts column
// definitions and never decodes them.
const extAllow = extExtendedMetadata

// A client that asserts one of these flags without the offer is refused:
// the layout flags decide which fields of its handshake response follow,
// so clearing one would make the server misread the rest, and the framing
// flags switch the client to a framing the server would not use. Every
// other unoffered flag is cleared silently; both sides then follow the
// effective flags. CLIENT_MULTI_FACTOR_AUTHENTICATION adds no field to the
// response, and the mysql 8.0 client asserts it to MariaDB, which never
// offers it, so it is cleared too.
const (
	capRefuse = capConnectWithDB | capSecureConnection | capPluginAuth | capConnectAttrs |
		capPluginAuthLenenc | capCompress | capZstd
	extRefuse = extProgress | extStmtBulk | extCacheMetadata | extBulkUnitResults
)

var capNames = map[uint32]string{
	capConnectWithDB: "CLIENT_CONNECT_WITH_DB", capSecureConnection: "CLIENT_SECURE_CONNECTION",
	capPluginAuth: "CLIENT_PLUGIN_AUTH", capConnectAttrs: "CLIENT_CONNECT_ATTRS",
	capPluginAuthLenenc: "CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA", capCompress: "CLIENT_COMPRESS",
	capZstd: "CLIENT_ZSTD_COMPRESSION_ALGORITHM",
}

var extNames = map[uint32]string{
	extProgress: "MARIADB_CLIENT_PROGRESS", extStmtBulk: "MARIADB_CLIENT_STMT_BULK_OPERATIONS",
	extCacheMetadata: "MARIADB_CLIENT_CACHE_METADATA", extBulkUnitResults: "MARIADB_CLIENT_BULK_UNIT_RESULTS",
}

// Connection-phase bounds.
const (
	maxGreeting   = 64 << 10
	maxAuthPacket = 1 << 20
	bufSize       = 32 << 10
)

// greeting is what the relay keeps of the server's HandshakeV10.
type greeting struct {
	caps, ext       uint32 // as the server sent them
	offered, extOff uint32 // as forwarded to the client
	// mariadb is set when the greeting lacks CLIENT_MYSQL: bytes 28-31 of
	// the client's response then carry MariaDB's extended flags.
	mariadb bool
}

var errPre41 = fmt.Errorf("%w: upstream speaks a pre-4.1 protocol; use protocol tcp", ErrProtocol)

// maskGreeting checks a HandshakeV10 payload and masks its capability
// fields in place to what the relay allows. No other byte changes.
func maskGreeting(p []byte) (g greeting, err error) {
	if len(p) == 0 || p[0] != 10 {
		return g, errPre41
	}
	// Version NUL, then connection id (4), scramble part 1 (8) and a
	// filler before the lower flags; charset (1) and status (2) sit
	// between them and the upper flags, then the scramble length (1) and
	// 10 reserved bytes, of which MariaDB uses the last 4.
	at := 0
	for i, b := range p[1:] {
		if b == 0 {
			at = 1 + i + 1 + 4 + 8 + 1
			break
		}
	}
	if at == 0 || len(p) < at+2 {
		return g, fmt.Errorf("%w: malformed upstream greeting", ErrProtocol)
	}
	if binary.LittleEndian.Uint16(p[at:])&uint16(capProtocol41) == 0 {
		return g, errPre41
	}
	if len(p) < at+18 {
		return g, fmt.Errorf("%w: malformed upstream greeting", ErrProtocol)
	}
	g.caps = uint32(binary.LittleEndian.Uint16(p[at:])) | uint32(binary.LittleEndian.Uint16(p[at+5:]))<<16
	g.offered = g.caps & capAllow
	binary.LittleEndian.PutUint16(p[at:], uint16(g.offered))
	binary.LittleEndian.PutUint16(p[at+5:], uint16(g.offered>>16))
	if g.mariadb = g.caps&capLongPassword == 0; g.mariadb {
		g.ext = binary.LittleEndian.Uint32(p[at+14:])
		g.extOff = g.ext & extAllow
		binary.LittleEndian.PutUint32(p[at+14:], g.extOff)
	}
	return g, nil
}

var errClientTLS = fmt.Errorf("%w: client requested TLS; this mysql proxy has client_tls: deny (use client_tls: passthrough to relay TLS end to end)", ErrProtocol)

// refusal is a client error answered with an ERR packet before closing.
type refusal struct{ error }

// checkResponse checks the first 32 bytes of a client's HandshakeResponse41
// against the greeting and rewrites its flags in place to the effective
// ones, eff = client & offered: bytes 0-3, and bytes 28-31 for MariaDB's
// extended flags. The scramble response does not cover them.
func checkResponse(p []byte, g greeting) (eff, ext uint32, err error) {
	if len(p) < 32 {
		return 0, 0, fmt.Errorf("%w: client handshake response of %d bytes", ErrProtocol, len(p))
	}
	client := binary.LittleEndian.Uint32(p)
	if client&capProtocol41 == 0 {
		return 0, 0, fmt.Errorf("%w: client does not speak protocol 4.1", ErrProtocol)
	}
	if client&capSSL != 0 {
		return 0, 0, refusal{errClientTLS}
	}
	if bad := client &^ g.offered & capRefuse; bad != 0 {
		return 0, 0, refusal{fmt.Errorf("%w: client asserted capability %s that the server's greeting did not offer", ErrProtocol, capNames[bad&-bad])}
	}
	cext := binary.LittleEndian.Uint32(p[28:])
	switch {
	case !g.mariadb && cext != 0:
		return 0, 0, refusal{fmt.Errorf("%w: client sent MariaDB extended capabilities to a server that has none", ErrProtocol)}
	case g.mariadb && client&capLongPassword == 0:
		if bad := cext &^ g.extOff & extRefuse; bad != 0 {
			return 0, 0, refusal{fmt.Errorf("%w: client asserted capability %s that the server's greeting did not offer", ErrProtocol, extNames[bad&-bad])}
		}
		ext = cext & g.extOff
	}
	// A client that sets CLIENT_MYSQL against MariaDB wrote filler in
	// bytes 28-31; with the flag cleared the server reads them as flags.
	eff = client & g.offered
	binary.LittleEndian.PutUint32(p, eff)
	if g.mariadb {
		binary.LittleEndian.PutUint32(p[28:], ext)
	}
	return eff, ext, nil
}

// connect runs the connection phase up to the client's handshake
// response: it dials, reads and masks the greeting, reads and checks the
// response and, with UpstreamTLS, starts TLS. The returned session
// relays the rest. A nil session means the connection is over and err is
// what HandleConn returns.
func (r *Relay) connect(ctx context.Context, client net.Conn) (s *session, err error) {
	deadline := time.Now().Add(r.opts.StartupTimeout)
	_ = client.SetReadDeadline(deadline)
	refuse := func(err error) (*session, error) {
		_, _ = client.Write(firstErr(errHandshake, "snag: "+err.Error()))
		lingerClose(client)
		return nil, err
	}

	dctx, cancel := context.WithTimeout(ctx, r.opts.ConnectTimeout)
	upstream, err := r.dial(dctx)
	cancel()
	if err != nil {
		return refuse(fmt.Errorf("upstream unavailable: %w", err))
	}
	stopU := context.AfterFunc(ctx, func() { upstream.Close() })
	defer func() {
		if s == nil {
			stopU()
			upstream.Close()
		}
	}()

	_ = upstream.SetReadDeadline(time.Now().Add(r.opts.ConnectTimeout))
	ubr := bufio.NewReaderSize(upstream, bufSize)
	ur := newFrameReader(ubr)
	n, seq, err := ur.readHeader()
	var p []byte
	if err == nil && n <= maxGreeting {
		p, err = ur.readBody(n)
	}
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return refuse(errors.New("upstream sent no MySQL greeting"))
	case err != nil:
		return refuse(fmt.Errorf("upstream closed before its greeting: %w", err))
	case n > maxGreeting:
		return refuse(fmt.Errorf("%w: upstream greeting of %d bytes", ErrProtocol, n))
	case n > 0 && p[0] == 0xFF:
		// The server refused the connection (too many connections, host
		// blocked): the client gets its error unchanged.
		r.opts.Logger.Debug("mysql: upstream refused the connection", "errno", errno(p))
		_, _ = writePacket(client, seq, p)
		lingerClose(client)
		return nil, nil
	case seq != 0:
		return refuse(fmt.Errorf("%w: upstream greeting with sequence id %d", ErrProtocol, seq))
	}
	g, err := maskGreeting(p)
	if err != nil {
		return refuse(err)
	}
	if r.opts.UpstreamTLS != nil && g.caps&capSSL == 0 {
		return refuse(errors.New("upstream server does not offer TLS"))
	}
	if _, err := writePacket(client, 0, p); err != nil {
		client.Close()
		return nil, nil
	}

	// The client's response, while watching the upstream: the server
	// gives up on a silent client (connect_timeout) with an error packet.
	_ = upstream.SetReadDeadline(deadline)
	cfr := &flushReader{r: client}
	cbr := bufio.NewReaderSize(cfr, bufSize)
	var stopped, fired atomic.Bool
	var watchErr error
	wdone := make(chan struct{})
	go func() {
		defer close(wdone)
		_, watchErr = ubr.Peek(1)
		if !stopped.Load() {
			fired.Store(true)
			_ = client.SetReadDeadline(time.Unix(1, 0))
		}
	}()
	resp, eff, ext, cerr := readResponse(newFrameReader(cbr), g)
	stopped.Store(true)
	_ = upstream.SetReadDeadline(time.Unix(1, 0))
	<-wdone
	_ = upstream.SetReadDeadline(deadline)
	switch {
	case ubr.Buffered() > 0:
		return nil, r.upstreamFirst(client, ur)
	case watchErr != nil && !errors.Is(watchErr, os.ErrDeadlineExceeded):
		// The server closed while waiting for the client.
		client.Close()
		return nil, nil
	case fired.Load() || cerr != nil && benign(cerr):
		client.Close()
		return nil, nil
	case cerr != nil:
		var rf refusal
		if errors.As(cerr, &rf) {
			_, _ = writePacket(client, 2, errPacket(errHandshake, "08S01", "snag: "+rf.Error()))
			lingerClose(client)
			return nil, rf.error
		}
		client.Close()
		return nil, cerr
	}

	var shift byte
	if r.opts.UpstreamTLS != nil {
		tc, err := r.startTLS(ctx, upstream, resp, eff, ext, g)
		if err != nil {
			_, _ = writePacket(client, 2, errPacket(errHandshake, "08S01", "snag: "+err.Error()))
			lingerClose(client)
			return nil, err
		}
		upstream, shift = tc, 1
		binary.LittleEndian.PutUint32(resp, eff|capSSL)
	}
	s = newSession(ctx, r, client, cbr, cfr, upstream, stopU, shift, eff, g.mariadb, deadline)
	if _, err := writePacket(s.uw, 1+shift, resp); err != nil || s.uw.Flush() != nil {
		client.Close()
		return nil, nil
	}
	return s, nil
}

// readResponse reads the client's first packet. A packet that cannot be a
// handshake response (an HTTP request, a TLS ClientHello) is refused from
// its header or its first 32 bytes, before anything else is read.
func readResponse(cr *frameReader, g greeting) (p []byte, eff, ext uint32, err error) {
	n, seq, err := cr.readHeader()
	if err != nil {
		return nil, 0, 0, err
	}
	if seq != 1 || n > maxAuthPacket || n < 32 {
		return nil, 0, 0, fmt.Errorf("%w: client's first packet has sequence id %d and %d bytes; not a MySQL client", ErrProtocol, seq, n)
	}
	if p, err = cr.readBody(32); err != nil {
		return nil, 0, 0, err
	}
	if eff, ext, err = checkResponse(p, g); err != nil {
		return nil, 0, 0, err
	}
	rest, err := cr.readBody(n - 32)
	return append(p, rest...), eff, ext, err
}

// upstreamFirst handles a server packet that arrived before the client's
// handshake response: an error packet (the server's connect_timeout) is
// passed on unchanged and ends the connection normally.
func (r *Relay) upstreamFirst(client net.Conn, ur *frameReader) error {
	n, seq, err := ur.readHeader()
	var p []byte
	if err == nil && n <= maxAuthPacket {
		p, err = ur.readBody(n)
	}
	if err != nil || n > maxAuthPacket || n == 0 || p[0] != 0xFF {
		client.Close()
		if err != nil {
			return nil
		}
		return fmt.Errorf("%w: upstream sent a packet before the client's handshake response", ErrProtocol)
	}
	r.opts.Logger.Debug("mysql: upstream ended the connection phase", "errno", errno(p))
	_, _ = writePacket(client, seq, p)
	lingerClose(client)
	return nil
}

// startTLS sends the upstream an SSLRequest built from the client's
// response and runs the TLS handshake, within ConnectTimeout.
func (r *Relay) startTLS(ctx context.Context, c net.Conn, resp []byte, eff, ext uint32, g greeting) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opts.ConnectTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	req := make([]byte, 32)
	binary.LittleEndian.PutUint32(req, eff|capSSL)
	copy(req[4:9], resp[4:9]) // max packet size and character set
	if g.mariadb {
		binary.LittleEndian.PutUint32(req[28:], ext)
	}
	if _, err := writePacket(c, 1, req); err != nil {
		return nil, fmt.Errorf("upstream TLS request: %w", err)
	}
	tc := tls.Client(c, r.opts.UpstreamTLS.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("upstream TLS handshake: %w", err)
	}
	if !stop() {
		// The timeout fired after the handshake and may have left an
		// expired deadline on the connection: it is not usable.
		return nil, fmt.Errorf("upstream TLS: %w", context.Cause(ctx))
	}
	return tc, nil
}

// authenticate relays the authentication exchange from the server side;
// the client side is the up goroutine in auth mode. Server packets are
// looked at by their first byte only: OK ends the phase, ERR ends the
// connection, anything else (AuthMoreData, AuthSwitchRequest,
// AuthNextFactor) continues it. It reports whether the connection is
// over, with the error HandleConn returns.
func (s *session) authenticate() (over bool, err error) {
	defer close(s.authDone)
	var fullAuth bool
	for {
		n, seq, err := s.ur.readHeader()
		if err != nil {
			return true, nil
		}
		if n > maxAuthPacket || n == 0 {
			return true, fmt.Errorf("%w: upstream authentication packet of %d bytes", ErrProtocol, n)
		}
		p, err := s.ur.readBody(n)
		if err != nil {
			return true, nil
		}
		if p[0] == 0x00 {
			// Publish before forward: the client's next packet is a
			// command, which it can only send once it has read the OK.
			s.mu.Lock()
			s.t.mode = modeCommand
			s.mu.Unlock()
			_ = s.client.SetReadDeadline(time.Time{})
			_ = s.upstream.SetReadDeadline(time.Time{})
		}
		if _, err := writePacket(s.cw, seq-s.shift, p); err != nil || s.cw.Flush() != nil {
			return true, nil
		}
		switch {
		case p[0] == 0x00:
			return false, nil
		case p[0] == 0xFF:
			s.r.opts.Logger.Debug("mysql: upstream refused the login", "errno", errno(p))
			if fullAuth {
				return true, ErrFullAuthTLS
			}
			return true, nil
		}
		// perform_full_authentication: over TLS the server wants the
		// password in cleartext, which the plaintext client will not send.
		fullAuth = fullAuth || s.shift == 1 && n == 2 && p[0] == 0x01 && p[1] == 0x04
	}
}

// errPacket is an ERR packet payload with a SQLSTATE.
func errPacket(code uint16, state, msg string) []byte {
	return append([]byte{0xFF, byte(code), byte(code >> 8), '#'}, state+errText(msg)...)
}

// errno is the error number of an ERR packet payload.
func errno(p []byte) int {
	if len(p) < 3 {
		return 0
	}
	return int(binary.LittleEndian.Uint16(p[1:]))
}

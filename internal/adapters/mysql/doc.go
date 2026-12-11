// Package mysql is snag's MySQL and MariaDB wire-protocol relay. It sits
// between a client and a real server and relays every packet.
//
// # Connection setup
//
// The server speaks first, so the Injector's Startup hook is consulted at
// accept, before any client byte is read and before the upstream is
// dialed; it can refuse the connection with an error packet in place of
// the greeting. Otherwise the relay dials the upstream (Options.
// ConnectTimeout bounds the dial, the wait for the greeting and the TLS
// handshake) and forwards the greeting with its capability flags masked:
// TLS (with ClientTLSDeny), compression, optional result-set metadata,
// query attributes, the capability extension, reserved and unknown flags,
// and every MariaDB extended flag but extended metadata are withdrawn, so
// that every packet stays readable. The client's handshake response is
// checked against that offer: a flag that changes the response's layout
// or the client's framing and was not offered closes the connection with
// an error; any other unoffered flag (the mysql client always asserts
// query attributes) is cleared, and the server gets the effective flags,
// client & offered. A client that forces compression without the offer
// is refused: PHP's mysqlnd does so with its compression option set. A
// client that asks for TLS anyway is refused too, and anything that is not
// a MySQL client (an HTTP request, a TLS ClientHello) is closed without an
// answer, from its first bytes and before anything is forwarded.
//
// With Options.UpstreamTLS the relay sends the server its own SSLRequest
// and runs a verified TLS handshake after the client's response; it never
// falls back to plaintext. That SSLRequest takes a sequence id, so for the
// rest of the connection phase the relay renumbers packets by one in each
// direction. Authentication is relayed untouched: server packets are
// looked at by their first byte only (OK ends the phase, ERR ends the
// connection), and no authentication byte is logged. caching_sha2_password
// full authentication cannot pass a TLS upstream from a plaintext client:
// the server then wants the password in cleartext. HandleConn reports
// that case as ErrFullAuthTLS. With ClientTLSPassthrough the connection is
// relayed byte for byte, greeting included (L4 faults only).
//
// snag's own refusals before the greeting (upstream unreachable, no
// greeting in time, an upstream without TLS) reach the client as an error
// packet in the format servers use for "Too many connections": sequence id
// 0, error 1043, no SQLSTATE, text "snag: <reason>". Its refusals after
// the greeting (a client TLS request, an unoffered capability the response
// depends on, a failed upstream TLS handshake) go out at sequence id 2 as
// error 1043 with SQLSTATE 08S01 and the same text. Errors the server
// sends while the client logs in, including the one it sends a client too
// slow to answer the greeting, are passed on unchanged.
//
// # Framing
//
// Packets are framed by the relay, not decoded wholesale. A packet is a
// 3-byte little-endian length, a 1-byte sequence id and the payload; a
// payload of 0xFFFFFF bytes or more is split into fragments of exactly
// 0xFFFFFF bytes, ended by the first shorter fragment (possibly empty).
// Inside such a chain each sequence id must follow the previous one,
// modulo 256; anything else is a protocol violation. Memory grows with
// the bytes that actually arrive, never with a claimed length. The
// greeting is limited to 64 KiB and every other connection-phase packet
// to 1 MiB.
//
// # Command phase
//
// After the login the relay follows the conversation with the capability
// flags both sides agreed on. Each command is queued before any byte of
// it is forwarded, and each server packet is placed in the response to
// the oldest queued command by its first bytes (at most 64 are looked at;
// the rest streams through): OK, error, column count and definitions,
// rows, EOF or the OK that ends a result set, the LOCAL INFILE request,
// PREPARE_OK, and the authentication exchange of COM_CHANGE_USER.
// COM_QUIT, COM_STMT_CLOSE and COM_STMT_SEND_LONG_DATA get no response and
// are not queued. At Options.MaxOutstanding queued commands the relay stops
// reading the client until responses arrive. Whatever changes how the
// client's next bytes are read (LOCAL INFILE data, an authentication
// exchange) takes effect before the server packet that allows them is
// passed on, and a command sent behind COM_CHANGE_USER waits for the end
// of its exchange.
//
// A command the relay does not model (replication, clone, and any unknown
// command byte) switches the connection to an uninspected byte relay once
// the responses before it are through; nothing is reported. A server that
// closes the connection with an error nobody asked for (an idle timeout,
// a shutdown), or closes with nothing outstanding, ends it normally, and
// so does a client that half-closes: the server's remaining responses are
// still relayed, for up to 30 seconds. Anything else the model rules out
// is a protocol violation that closes both sides: a wrong sequence id, an
// impossible packet, a column count above 65535, a progress report, a
// LOCAL INFILE request the client was not offered or that a pipelined
// command would run into, a COM_STMT_EXECUTE that announces a parameter
// count (it needs query attributes, which are never offered), or a server
// that closes with responses due. mysqld 8.0 answers a COM_STMT_EXECUTE
// without a cursor, of a statement that earlier opened one, with an OK in
// place of its rows and their terminator. Without CLIENT_DEPRECATE_EOF
// that OK ends the response; with it, the OK cannot be told from a binary
// row, so it is relayed as one and the connection closes at the next
// response or end, still due.
package mysql

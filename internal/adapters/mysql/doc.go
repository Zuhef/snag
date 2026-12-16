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
// With ClientTLSTerminate (which requires UpstreamTLS and ClientTLSConfig;
// without them every connection is refused before dialing) the greeting
// also offers TLS. A client's SSLRequest (sequence id 1, 32 bytes) is
// followed by a server TLS handshake with Options.ClientTLSConfig, bounded
// by adapter.ClientHandshakeLimit and by Options.StartupTimeout, and cut
// short when the server gives up on the client (connect_timeout) or
// closes; the handshake response is then read
// inside TLS at sequence id 2; snag's own SSLRequest to the server takes
// the same sequence id, so the two legs are not renumbered and
// caching_sha2_password full authentication works, the password crossing
// both legs inside TLS. Bytes sent with the SSLRequest that do not start a
// TLS handshake record, a longer SSLRequest and a second SSLRequest inside
// TLS are refused; a failed handshake ends the connection with an
// *adapter.ClientHandshakeError and nothing is sent to the server after
// its greeting. A client that does not ask for TLS continues in plaintext,
// as with ClientTLSDeny and UpstreamTLS.
//
// snag's own refusals before the greeting (upstream unreachable, no
// greeting in time, an upstream without TLS) reach the client as an error
// packet in the format servers use for "Too many connections": sequence id
// 0, error 1043, no SQLSTATE, text "snag: <reason>". Its refusals after
// the greeting (a client TLS request, an unoffered capability the response
// depends on, a failed upstream TLS handshake) go out at sequence id 2 as
// error 1043 with SQLSTATE 08S01 and the same text, in plaintext, also for
// data sent with an SSLRequest; once the client's TLS handshake has
// completed they go out at sequence id 3, inside TLS. Errors the server
// sends while the client logs in, including the one it sends a client too
// slow to answer the greeting, are passed on unchanged, except during a
// client's TLS handshake, which is closed instead.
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
// response or end, still due. Nothing the relay knows about the statement
// predicts that OK: mysqld sends it after a first execute with a cursor,
// but rows when a plain execute came first or once it re-prepared the
// statement.
//
// # Statements
//
// The Injector's Statement hook is consulted once per execution, before
// any byte of it is relayed: for every COM_QUERY that arrives as one
// fragment of at most Options.MaxInspectBytes, with its whole text
// (multi-statements included), and for every COM_STMT_EXECUTE of a
// prepared statement whose text the relay holds. Longer queries, queries
// of 16 MiB or more, and executes of statements the relay does not hold
// are relayed uninspected and never reported. StatementInfo carries the
// statement's transaction class from the MySQL lexer and whether the last
// OK or EOF showed a transaction open.
//
// The relay remembers each connection's prepared statements: a
// COM_STMT_PREPARE's text is read (within MaxInspectBytes) and the
// statement is entered when the server's PREPARE_OK passes, before the
// client can see the new id. At Options.MaxStatements statements the least
// recently used one is forgotten. Statement text is bounded by
// Options.MaxStatementBytes per connection, PREPAREs awaiting their answer
// included: a PREPARE that does not fit, after forgetting statements, is
// entered without its text, so its executes are not inspected.
// COM_STMT_CLOSE forgets a statement; COM_CHANGE_USER and
// COM_RESET_CONNECTION forget them all, as the server does. A statement
// for which the client sent COM_STMT_SEND_LONG_DATA is exempt from
// eviction until its next execute (or COM_STMT_RESET) consumes the data:
// that execute's StatementInfo.Skip says "long_data", and an Error is not
// applied to it. A statement holding saved parameter types (below) is
// exempt the same way. Exempt statements are never forgotten: when they
// fill the table, a new statement is not entered and its executes are not
// inspected. Saved types never take the table's last free slot (Skip
// "bind_budget"). A statement command sent behind a COM_RESET_CONNECTION
// waits for its answer. On MariaDB statement id 0xFFFFFFFF names the
// statement prepared last: a command carrying it waits until every
// PREPARE before it is answered, then stands for that statement, or for
// none when that PREPARE failed. mysqld knows no such id.
//
// A Fault's Delay holds the statement, and everything the client sends
// after it, before it is relayed; it ends early when the Injector's
// DelayActive drops, the context is cancelled or the connection ends.
// Terminate then closes both connections without writing anything to the
// client, so the statement never reaches the server, which rolls back an
// open transaction; clients report the lost connection (2013 or 2006).
//
// An Error replaces the statement with SIGNAL SQLSTATE ... SET
// MYSQL_ERRNO, MESSAGE_TEXT (cut to 128 characters, invalid UTF-8
// replaced) sent as a COM_QUERY, so the server itself rejects it and its
// diagnostics area (SHOW WARNINGS, GET DIAGNOSTICS) holds the injected
// error, with characters beyond the Basic Multilingual Plane as '?' (it
// stores utf8mb3); a multi-statement query is replaced whole. The client
// gets an error packet with the configured errno, SQLSTATE and message,
// numbered after the last fragment of its own command. Before the SIGNAL
// the relay sends ROLLBACK AND NO CHAIN NO RELEASE for a COMMIT-class
// statement or when Rollback is set, and COMMIT AND NO CHAIN NO RELEASE
// for a statement that commits implicitly (DDL and the like), so the
// transaction ends as it would have; the prelude's OK is swallowed and its
// status updates InTx. An unclassified statement gets no Error unless
// Rollback is set. The relay refuses an Error whose SQLSTATE is not 5
// characters of [0-9A-Z], whose class is 00 or 01 (the server answers
// those with a different error or with OK), or whose errno is 0 or 65535;
// such a statement is relayed unchanged and reported NotApplied. When the
// server answers the SIGNAL with an error of its own (an expired-password
// sandbox, say), that error reaches the client unchanged and the outcome
// is NotApplied. When it refuses the rollback prelude, the client gets the
// injected error, the connection is closed and HandleConn returns
// ErrRollbackRefused, so a rollback that did not happen is never reported.
// Any answer other than an error is a protocol violation.
//
// An execute that sends its parameter types and is replaced keeps them:
// the client sends them only once, so the relay adds them to the next
// execute of that statement that has none, re-fragmenting it and
// renumbering the answer's packets. Saved types are bounded by
// Options.MaxSavedTypeBytes per connection; an execute whose types do not
// fit says "bind_budget" in StatementInfo.Skip and gets no Error.
//
// Close answers the statement with the error packet itself, without
// sending it to the server, after the answers due before it, then closes
// both connections; a client that resets the connection first ends the
// wait for those answers. A command the relay does not model, sent while an
// Error is in flight or parameter types are saved, ends the connection
// instead of being relayed blind. SESSION_TRACK data in the prelude's OK
// does not reach the client. The relay writes the error's message in
// UTF-8 even when the session's character_set_results is another; SHOW
// WARNINGS and GET DIAGNOSTICS show it converted, as the server raised it.
//
// Done reports what became of each statement: answered, errored (with the
// errno and SQLSTATE sent), ended with the connection, or terminated.
package mysql

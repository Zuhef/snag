// Package pg is snag's PostgreSQL wire-protocol relay. It sits between a
// client and a real server, relays every message, and can replace the
// result of chosen statements with a synthetic ErrorResponse, delay them,
// or end the session, without desynchronising the client driver or the
// server.
//
// # Connection setup
//
// The relay reads the startup packets itself. With ClientTLSDeny it answers
// SSLRequest and GSSENCRequest with 'N' so the session continues in
// plaintext and every message is visible; with ClientTLSPassthrough the
// connection is relayed byte for byte (L4 faults only). With
// ClientTLSTerminate it answers SSLRequest with 'S', runs the server TLS
// handshake with Options.ClientTLSConfig on the raw connection (bounded
// by 30 seconds and by Options.StartupTimeout) and reads the rest of the
// session through TLS with a new reader and writer; GSSENCRequest still
// gets 'N', a client that never asks for TLS stays plaintext (with
// Options.RequireClientTLS its StartupMessage gets FATAL 28000), and an
// encryption request inside TLS is refused with FATAL 08P01. A connection
// whose first byte starts a TLS handshake record (direct TLS, without an
// SSLRequest) gets the same handshake at once: the bytes already buffered
// are the client's own ClientHello and are handed to the handshake ahead
// of the raw connection, and the client must negotiate ALPN "postgresql"
// (one that offers none is closed after the handshake). With
// ClientTLSDeny and ClientTLSTerminate, bytes that arrive together with an
// encryption request are refused with FATAL 08P01, as PostgreSQL does;
// on a terminating relay, bytes that arrive after it are taken as the
// start of the TLS handshake, which then fails. Either way, plaintext a
// client (or an attacker in the path) sent early is never read as if it
// had arrived inside TLS. A failed handshake is returned as an
// *adapter.ClientHandshakeError and the client gets no FATAL; after the
// handshake, errors of the client's TLS layer are reported without the
// TLS library's text. A CancelRequest, plaintext or inside TLS, is
// forwarded verbatim on a fresh upstream connection, which works because
// the client holds the server's own BackendKeyData; one whose secret key
// is not 4 to 256 bytes long gets FATAL 08P01 instead. The Injector's
// Startup hook can reject the connection with a FATAL error before the
// upstream is dialed. With Options.UpstreamTLS the relay sends
// SSLRequest upstream, requires 'S' and runs a verified TLS handshake;
// it never falls back to plaintext. Opening the upstream connection, TLS
// included, is bounded by Options.ConnectTimeout. Authentication
// (cleartext, MD5, SCRAM-SHA-256) is relayed untouched, so SCRAM without
// channel binding works end to end. SCRAM channel binding cannot pass a
// terminated connection when the upstream leg is TLS too: the client
// binds to the relay's certificate and the server checks its own. On a
// TLS client leg the relay therefore reads the code of each server
// authentication message, the mechanism names of AuthenticationSASL (up
// to 1 KiB) and the SQLSTATE of an error before AuthenticationOk: when
// the server offered SCRAM-SHA-256-PLUS and then refused the login with
// 28000, HandleConn returns an error that explains the cause. The
// ErrorResponse reaches the client unchanged. Passwords and SASL data are
// never inspected or logged.
//
// # Framing
//
// Messages are framed by the relay, not decoded wholesale. A length field
// below 4 or above 1 GiB is a protocol violation: the client gets FATAL
// 08P01 and the connection closes. Startup packets are limited to 10000
// bytes. Memory grows with the bytes that actually arrive, never with a
// claimed length. Only Query, Parse, Bind, Execute and Close are inspected
// on the way up and only ReadyForQuery, ErrorResponse and CommandComplete
// (and, before login on a TLS client leg, authentication messages as
// above) on the way down; everything else, including the COPY sub-protocol,
// notifications, notices and parameter status, streams through unchanged.
//
// # Where faults are decided
//
// The Injector is consulted once per statement execution: at each
// simple-protocol Query, and at the first extended-protocol Execute of each
// bound portal. Further row-limited Executes of the same portal continue
// the same execution and are not consulted, so a fault never lands in the
// middle of a result set being fetched in chunks. For Execute the SQL text
// comes from the Parse that created the prepared statement the portal was
// bound to; bounded per-connection maps track statement and portal names. Deciding at Execute (not Parse) means
// statements a driver prepares once and executes many times (pgx's
// statement cache, pgJDBC past prepareThreshold, psycopg prepared
// statements, node-postgres named queries) are faulted on every execution
// and counted once per execution. Nothing is ever injected in the middle
// of COPY: the client sends no Query or Execute while a COPY is running.
//
// # Injecting an error: substitution
//
// A synthetic error must leave the server in the state the client now
// believes it is in. If the relay simply answered the client itself, a
// statement inside a transaction would look failed to the client ('E')
// while the server's transaction carried on ('T'): the client's ROLLBACK
// would work, but a COMMIT would commit work the client saw fail, and in
// an extended-protocol batch the statements before the "failed" one would
// stay committed although a real failure rolls back the whole implicit
// transaction.
//
// So the relay never fakes the transaction state. It replaces the faulted
// message with a substitute that makes the real server raise a real error
// at exactly the same position, and then swaps only that ErrorResponse for
// the synthetic one. Every other message, including the ReadyForQuery that
// carries the transaction status, comes from the server. The substitute's
// error names a per-connection random nonce, which is how the relay finds
// it among the server's responses. Finding it costs one scan of the error
// message for the nonce prefix, whatever the number of substitutes
// outstanding:
//
//   - Simple protocol: the Query is replaced by a Query whose whole text is
//     the nonce, a lone identifier. The server rejects it with a syntax
//     error before executing anything, in every transaction state: an idle
//     session stays idle, an open transaction becomes failed ('E'), and a
//     failed one stays failed.
//   - Extended protocol: the Execute is replaced by an Execute of a portal
//     named by the nonce, which does not exist. The server raises the error
//     at that point in the pipeline, aborts the implicit or explicit
//     transaction (so earlier statements of the same Sync segment roll
//     back, as they would after a real failure), and skips to Sync. The
//     relay drops the client's remaining messages up to Sync, so none of
//     them run, and forwards the Sync; the server's ReadyForQuery follows.
//
// If an earlier real error in the same segment makes the server skip the
// substitute, the client gets that real error, exactly as without the
// relay, and the injected one never surfaces. Substitutes are matched in
// the order the server answers them; the relay counts the ReadyForQuery
// messages each forwarded Query, Sync and FunctionCall will produce, so a
// skipped substitute is forgotten at the ReadyForQuery that closes its
// segment while those of later segments in a deep pipeline stay live.
//
// A failed COMMIT ends the transaction, so a session is idle afterwards.
// For a simple-protocol COMMIT (or END) the substitute is
// "ROLLBACK; SELECT '<nonce>'::pg_catalog.int4": the transaction is really
// rolled back, the cast error is swapped for the synthetic error, and the
// ROLLBACK's CommandComplete is held back and dropped. The client sees the
// error followed by ReadyForQuery 'I', as after a commit-time serialization
// failure.
//
// # Limitations
//
//   - A COMMIT sent with the extended protocol (pgJDBC does this) is
//     substituted like any other statement: the client sees the error and
//     the transaction is left failed ('E') on both sides rather than ended.
//     The client's next ROLLBACK ends it.
//   - Substitutes reach the server, so its log shows a syntax error, a
//     missing portal or a failed cast naming a "snag_..." nonce for each
//     injected error.
//   - Statements prepared with SQL PREPARE, evicted from the bounded maps,
//     or larger than Options.MaxInspectBytes are executed without
//     consulting the Injector. So are statements sent while 1024
//     substitutions are already awaiting the server's answer, which only a
//     pipeline that deep can cause.
//   - Statement-phase errors with severity FATAL, and Terminate faults, are
//     written to the client immediately, ahead of any responses still in
//     flight, as an administrator's pg_terminate_backend would be.
package pg

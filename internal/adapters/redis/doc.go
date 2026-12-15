// Package redis is snag's Redis (RESP2 and RESP3) relay. It sits between a
// client and a real server, relays every command and reply, and can
// replace the reply of chosen commands with an injected error, make read
// commands miss, abort EXEC as after a WATCH conflict, delay commands,
// lose a reply or end the connection, without desynchronising the client
// or faking server state.
//
// # Connection setup
//
// The Injector's Startup hook may refuse a connection with an error line
// before anything is read (after the TLS handshake with Options.ClientTLS).
// The upstream is dialed only after the client's first byte, so port
// probes and idle connections hold no server connection; without
// Options.ClientTLS a first byte of 0x16 (a TLS ClientHello) is refused,
// as the relay then speaks plaintext to clients. With Options.UpstreamTLS
// the relay runs a TLS handshake with the upstream, verified as that
// config says, bounded by Options.ConnectTimeout.
//
// With Options.ClientTLS the relay terminates the client's TLS instead,
// and the connection is TLS only, as on a Redis tls-port. It waits for the
// client's first byte, then runs the handshake on a connection that
// replays the peeked bytes, bounded by adapter.ClientHandshakeLimit. On a
// failed handshake the relay writes nothing itself (the TLS library may
// send its alert; a plaintext client gets nothing back) and returns an
// *adapter.ClientHandshakeError, or only logs it at debug level when it
// gets no event (adapter.ClassifyClientHandshake). Startup runs after the
// handshake, so its error line travels inside TLS, and the upstream is
// dialed after the first decrypted byte. A decrypted first byte of 0x16 is
// not refused. A TLS failure on the client stream after the handshake ends
// the connection with one fixed error text.
//
// # Positional matching
//
// Requests are framed with internal/resp. Two goroutines run per
// connection: the frontend reads requests, consults the Injector and is
// the only writer to the server; the backend reads replies and is the only
// writer to the client. They share a FIFO of the replies the server owes,
// in the order it will send them. The frontend queues a command's entry
// before it writes any byte of it, so a reply never arrives before its
// entry. Top-level push and attribute frames answer no command and take no
// position.
//
// A faulted command is never answered by the relay out of turn. Once the
// command has arrived whole, it sends the server a substitute that the
// server answers at exactly the same position, and swaps only that reply:
// the unknown command snag.<nonce> for an injected error (inside MULTI it
// flags the transaction, so the client's EXEC gets the server's own
// EXECABORT), DISCARD for an error on
// EXEC or DISCARD and for redis_watch_abort, and the command with every
// key renamed to one that cannot exist for redis_miss. Each swapped reply
// is checked first: the error for snag.<nonce> must name the connection's
// nonce, and DISCARD must answer +OK or an error showing that no MULTI is
// open (DISCARD without MULTI, NOAUTH); on the client's own DISCARD any
// error will do. When DISCARD shows no MULTI was open, redis_watch_abort
// is not carried out and the client gets what the server answers EXEC
// then: -ERR EXEC without MULTI, or before AUTH an -EXECABORT quoting the
// NOAUTH error. Any other answer, or an error naming the nonce where a
// forwarded command's reply was expected or anywhere in bytes relayed
// uninspected, means the stream is out of step and the connection is
// closed, so the client never receives the nonce and is never told a
// transaction ended while it is still open. The relay keeps no MULTI
// state of its own: the server's replies decide.
//
// The protocol version (for the null an aborted EXEC returns) follows the
// replies to HELLO and RESET. A HELLO queued inside MULTI makes it unknown
// until the next HELLO or RESET reply; redis_watch_abort then closes the
// connection instead of guessing.
//
// # Uninspected relay
//
// Commands whose number of replies cannot be known from the request
// (SUBSCRIBE and its relatives, MONITOR, CLIENT REPLY OFF or SKIP,
// REPLCONF, SYNC, PSYNC) and inline requests switch the connection to a
// raw byte relay once forwarded; RESET does not switch it back. A reply
// with no command outstanding, or one the reply reader cannot frame, also
// switches it when no swapped reply, drop or close is pending, and closes
// it otherwise. Every other command, including names the command table
// does not know, is assumed to produce exactly one reply.
//
// At most 1024 inspected commands await their reply per connection. Past
// that, commands are forwarded without consulting the Injector, so they
// get no event and no fault, rather than blocking a client that writes a
// long pipeline before reading. Which commands fall over the cap depends
// on how fast replies arrive.
//
// # Protocol errors and closing
//
// A request the server would refuse (bad counts or lengths, a missing
// '$') and the cases where the relay is stricter than the server (a CR
// not followed by LF, a payload not followed by CRLF) are answered with
// the server's "-ERR Protocol error: ..." after the replies already due,
// then both connections close. A multibulk POST or Host: command closes
// both connections at once, as the server does; commands forwarded before
// it, like those before a redis_terminate, still reach the server and run.
// After the client stops sending, also after a bad request, a redis_drop
// or in the middle of a request, the half-close is passed to the server
// and the replies still due are delivered, up to the error line, the drop
// or the unfinished request, which gets no reply. A client that resets
// the connection ends it at once, so replies still due are lost where the
// server would deliver them. The waits for replies after a redis_drop, a
// protocol error or the client's end are bounded by Options.ReplyWait, so
// a client that hangs up during the first two waits closes at once only
// when the server answers the half-close by closing, as Redis does.
// Replies the server sent before it closed without reading the rest of the
// client's stream still reach the client, for up to half a second.
//
// The Injector's Done is called exactly once for every token it returned,
// whatever ends the connection, before HandleConn returns. A connection
// reports at most one proxy error, through Injector.Error or HandleConn.
//
// # Limitations
//
//   - Substitutes reach the server. The unknown command snag.<nonce> is
//     not shown by MONITOR and gets no commandstats entry, but it counts in
//     errorstat_ERR and the error totals of INFO stats; DISCARD substitutes
//     are real commands and show in MONITOR and cmdstat_discard.
//   - Module commands that send no reply or more than one are not
//     supported: the client still receives the server's stream unchanged,
//     but replies are attributed to the wrong commands, and once a swapped
//     reply is involved the connection is closed.
//   - SCRIPT DEBUG YES or SYNC sessions break reply matching the same
//     way: the debugger answers its own commands and the final continue
//     gets two replies, so the connection goes uninspected with an error
//     report, and a fault on a debugger command closes the connection.
//   - RESET does not return an uninspected connection to inspection.
//   - Keys renamed for redis_miss keep the original key as a prefix, so ACL
//     key patterns usually still match; when one does not, the client gets
//     the server's real -NOPERM.
//   - redis_watch_abort on an EXEC whose transaction the server already
//     refuses (a queued command was rejected, an injected error included)
//     returns the null of a WATCH conflict where the server would answer
//     -EXECABORT. The transaction runs in neither case.
package redis

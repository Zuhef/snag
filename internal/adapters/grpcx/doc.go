// Package grpcx is snag's gRPC proxy. It implements adapter.Factory: New
// builds a Handler that serves the client connections the proxy manager
// hands it and forwards every RPC to the proxy's upstream, applying the
// request-phase rules of the current RuleSet. The runtime uses only the
// standard library's HTTP/2 implementation; it does not link grpc-go.
//
// # Serving
//
// Each Handler runs one http.Server fed by an in-memory listener. The
// server speaks only HTTP/2 with prior knowledge: h2c, which is what gRPC
// clients use for plaintext targets, or HTTP/2 inside TLS that snag
// terminates; there is no HTTP/1.1 upgrade path. When Env.ClientTLS is set
// (tls.client: terminate), ServeConn first runs the client TLS handshake
// (ALPN h2, at most adapter.ClientHandshakeLimit) and the server reads the
// decrypted stream; New refuses tls.client: terminate without
// Env.ClientTLS. A failed handshake publishes at most one error event
// (ConnID set, ReqID 0), classified by adapter.ClassifyClientHandshake.
// ServeConn pushes the (already L4-shaped) client connection into the
// server and blocks until the server is done with it, then closes it. A
// client connection may carry MaxConcurrentStreams concurrent RPCs; request
// metadata is bounded by MaxHeaderBytes (64 KiB, which the server
// advertises in SETTINGS_MAX_HEADER_LIST_SIZE) and MaxHeaderFields (100,
// pseudo-headers included; not advertised). A larger header block is
// answered with HTTP 431 (or a connection error when it is far over the
// limit) before the handler runs, so it reaches neither the rules nor the
// upstream and emits no event. The names declared in a "trailer" field and
// the request trailers block are limited the same way, each on its own
// (oversized trailers reset the stream). Header blocks are not
// flow-controlled and an RPC's metadata stays in memory for its whole life,
// so these limits size most of what an idle RPC costs (measured at up to
// about 300 KiB). Response metadata from the upstream is bounded by
// MaxResponseHeaderBytes (1 MiB) per header block. Idle connections are
// closed after 120s. There is no read or write timeout: streams may
// legitimately live for hours.
//
// # Forwarding
//
// RPCs are forwarded by a streaming relay over an http.Transport that
// always dials the configured upstream through Env.Dial and speaks h2c
// with prior knowledge, or HTTP/2 over TLS with a clone of Env.UpstreamTLS
// (ALPN "h2" only; there is never a fallback to HTTP/1.1). Upstream
// connections are pooled and shared by all client connections of the
// proxy.
//
// The relay is full duplex: request messages stream to the upstream as
// the client sends them while response messages stream back as the
// upstream sends them, each flushed immediately, so client streaming,
// server streaming and bidirectional RPCs work with any interleaving.
// Response headers are flushed as soon as the upstream sends them, before
// the first message. Buffering follows HTTP/2 flow control and is bounded
// per RPC: when a client reads slowly or not at all, the upstream can send
// at most upstreamStreamWindow (64 KiB) ahead per RPC, plus the relay's
// 32 KiB copy buffer; the per-connection upstream window keeps Go's
// default so that one stalled RPC cannot block others sharing the
// upstream connection. While a request stream is open, the transport also
// holds a scratch buffer of min(upstream SETTINGS_MAX_FRAME_SIZE, 512 KiB)
// per RPC (about 512 KiB against a Go net/http upstream, which advertises
// 1 MiB frames); nothing in the standard library bounds that. Request
// metadata (see Serving) comes on top. With MaxConcurrentStreams RPCs per
// connection, max_conns is the only bound on the total. Request trailers declared by the client
// and all response trailers (grpc-status, grpc-message, custom metadata)
// are forwarded; an upstream trailers-only response stays trailers-only.
// The path, query and metadata are forwarded unchanged except that
// hop-by-hop headers are dropped, te: trailers is kept, :authority is the
// upstream address from the proxy spec, user-agent is never invented (a
// request without one, or with it removed, reaches the upstream without
// one), and the header names used by
// header triggers (RuleSet.TriggerHeaders) are removed from every RPC,
// whether or not a rule fired. Client cancellation (RST_STREAM) and
// deadlines propagate: the upstream stream is canceled, and grpc-timeout
// is forwarded as sent.
//
// Requests that are not gRPC calls (not POST, or without an
// application/grpc content type) are forwarded the same way; their
// service and method facts are empty.
//
// # Faults
//
// For each RPC the Handler loads the RuleSet once and evaluates it with
// phase request and facts grpc_service and grpc_method (from
// "/pkg.Service/Method") and the request metadata (case-insensitive
// names; repeated keys joined with ", "). It applies the fired actions in
// rule order, then action order. Faults apply when the stream starts,
// before anything is forwarded: there are no per-message faults in the
// middle of a stream (L4 actions on the connection still apply
// throughout).
//
//   - delay waits ms plus jitter (uniform in [-jitter_ms, +jitter_ms], or
//     normal with standard deviation jitter_ms; clamped at 0) before
//     forwarding. Randomness comes from a generator seeded with
//     fnv64a(bigEndian(seed) || bigEndian(reqID)). When the client goes
//     away during the wait the RPC ends without contacting the upstream.
//   - abort answers with a trailers-only response, without contacting the
//     upstream: one HEADERS frame that ends the stream, carrying HTTP
//     status 200, content-type application/grpc, grpc-status code and
//     grpc-message (percent-encoded as the gRPC spec requires: bytes
//     outside 0x20..0x7E and '%' become %XX).
//   - deadline waits until the RPC's grpc-timeout (H, M, S, m, u, n units;
//     measured from when snag received the RPC) has elapsed, or ms when the
//     RPC has no valid grpc-timeout, and then answers trailers-only with
//     DEADLINE_EXCEEDED (4), without contacting the upstream. A client
//     usually gives up first on its own timer, which is equivalent for it.
//     With neither a timeout nor ms the answer is immediate.
//   - reset_stream resets the RPC's stream with RST_STREAM
//     (INTERNAL_ERROR, the code the HTTP/2 server uses for aborted
//     handlers); gRPC clients report INTERNAL. Other RPCs on the same
//     connection are unaffected.
//   - set_headers and remove_headers edit the forwarded request metadata
//     (request) and the response header block (response). For a
//     trailers-only response, including one produced by abort or deadline,
//     that block is the only one, but the gRPC status fields of a fault
//     always win. A request entry for "host" sets the :authority sent
//     upstream; hop-by-hop names are ignored. Response trailers are not
//     edited.
//
// # Events
//
// Every RPC emits exactly one terminal event when it ends: kind fault when
// at least one action took effect, otherwise pass, with ReqID, ConnID,
// Method "grpc", Path (the full method, "/pkg.Service/Method"), Status
// (the gRPC code the client sees), DurMS (stream lifetime as seen by
// snag), Bytes (response message bytes relayed), Applied and, over client
// TLS, TLS describing the session. Status is
// read from the response trailers (or the single header block of a
// trailers-only response) when relayed; without grpc-status it follows
// gRPC's HTTP-to-code mapping (INTERNAL for a 200 without status). When
// the client goes away first Status is CANCELLED (1), or
// DEADLINE_EXCEEDED (4) if the RPC's grpc-timeout had (nearly) elapsed.
// A reset_stream records INTERNAL (13).
//
// Upstream failures emit one error event besides the terminal event. A
// failure before the response headers (refused, TLS verification, reset,
// ...) answers trailers-only UNAVAILABLE (14) with a message naming the
// class of failure; a failure after the headers ends the client's stream
// with grpc-status UNAVAILABLE in its trailers. The error Detail names
// only the class of failure, never the error text or metadata values.
// A forward that fails because the client's request stream could not be
// read (for example DATA short of a declared content-length) is not an
// upstream failure: it ends with INTERNAL (13), emits no error event, and
// the terminal event notes "client request stream failed" without
// upstream_error.
//
// # Shutdown
//
// Shutdown stops accepting connections, ends at once the connections still
// in their TLS handshake, sends GOAWAY on every client connection and lets
// in-flight RPCs finish until its context is done. It
// then closes every remaining connection (canceling their RPCs and the
// corresponding upstream streams), waits for every ServeConn call, server
// goroutine and RPC handler to return, and closes every upstream
// connection (no new upstream connection is opened afterwards).
package grpcx

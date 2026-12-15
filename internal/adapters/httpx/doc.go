// Package httpx is snag's HTTP/1.1 reverse proxy. It implements
// adapter.Factory: New builds a Handler that serves the client connections
// the proxy manager hands it and forwards every request to the proxy's
// upstream (or answers it from the proxy's mock block, see Mocks),
// applying the request-phase rules of the current RuleSet.
//
// # Serving
//
// Each Handler runs one http.Server fed by an in-memory listener:
// ServeConn pushes the (already L4-shaped) client connection into it and
// blocks until the server is done with that connection, which it then
// closes. Clients speak HTTP/1.x (no h2c), in plaintext unless the proxy
// spec has tls.client: terminate. The server uses ReadHeaderTimeout 30s,
// IdleTimeout 120s and MaxHeaderBytes 1 MiB, and deliberately has no
// ReadTimeout or WriteTimeout: faults delay responses and bodies, and
// long-lived streams (SSE, WebSocket) must work.
//
// With tls.client: terminate, New refuses to build a Handler without
// Env.ClientTLS, so the proxy never serves plaintext. ServeConn runs the
// TLS handshake (ALPN http/1.1) itself, within adapter.ClientHandshakeLimit,
// before the server sees the connection; r.TLS is set on every request. A
// failed handshake publishes at most one error event (ConnID set, ReqID
// 0), classified by adapter.ClassifyClientHandshake; a plaintext request
// whose first bytes net/http takes for an HTTP method also gets
// net/http's 400 reply. Strict-Transport-Security and Alt-Svc are removed
// from upstream responses (1xx included) before the response header
// actions run, so the client never pins the name to snag's TLS.
//
// # Forwarding
//
// Requests are forwarded with httputil.ReverseProxy over an http.Transport
// that always dials the configured upstream through Env.Dial (the address
// asked for is ignored), wraps it in TLS with a clone of Env.UpstreamTLS
// when upstream TLS is configured, never consults proxy environment
// variables, speaks HTTP/1.1 only and never adds or strips compression
// (DisableCompression), so bodies reach the client byte for byte. There is
// no response-header timeout: chaos may legitimately delay the upstream.
//
// The proxy is transparent: the URL path and raw query are forwarded
// unchanged, no X-Forwarded-* or Forwarded headers are added, and any the
// client sent are forwarded as they were. Like nginx's $proxy_host, the
// Host header sent upstream is the upstream address from the proxy spec
// (without a default port), so virtual-hosted upstreams answer as if called
// directly; a set_headers request entry for Host overrides it. Hop-by-hop
// headers are handled as by any HTTP/1.1 proxy; Upgrade requests (such as
// WebSocket) are passed through and relayed in both directions after the
// upstream answers 101. Request and response trailers are forwarded. Every response is flushed to the client as soon as
// it is written (FlushInterval -1), so server-sent events stream without
// buffering and partial bodies produced by faults are observable.
//
// Header names used by header triggers (RuleSet.TriggerHeaders) are removed
// from every forwarded request, whether or not a rule fired.
//
// # Host check
//
// Because the upstream always sees its own address in Host, a page that
// rebinds its DNS name to 127.0.0.1 could otherwise read upstream responses
// same-origin through the loopback listener, defeating the upstream's own
// Host allowlist or exposing an upstream only this machine can reach.
// Unless the proxy spec sets allow_remote, a request is answered with 421
// Misdirected Request, without evaluating rules or contacting the upstream,
// when its Host is not empty (HTTP/1.0), an IP literal, localhost or a name
// under .localhost (with or without a port and a trailing dot), or, on a
// TLS connection, one of the DNS names of tls.cert_names (port stripped,
// case ignored). Such a request still emits an error event and a pass
// event with status 421.
//
// # Retry-After checker
//
// When the config has a retry_after block covering the proxy, every
// request is checked before rules are evaluated, keyed by a hash of the
// proxy, method, URL path (no query) and the configured key headers and
// client IP. A request that comes before the deadline an earlier response
// armed (minus tolerance_ms) is a violation; one that comes later is
// honoured and clears the deadline. Both are recorded in the terminal
// event's retry_after field. With refault, a violation whose deadline was
// armed by a rule that is still enabled and unchanged, less than 300s ago
// and outside panic mode, is answered at once with the same status, a
// Retry-After of the time left and X-Snag-Simulated: true; the step is
// recorded as rule _retry_after, action retry_after_refault.
//
// The response the client finally receives arms a deadline when its
// status is tracked and its single Retry-After value is delta-seconds or
// an HTTP-date (clamped to 24h): responses from abort and rate_limit
// always, upstream responses only with source any. It arms just before
// the headers are written, not when the body ends, so a retry sent while
// the body still streams is checked. An unreadable value adds a Detail
// note without echoing it. Responses that never reach the client (drop, a
// 502 after an upstream failure) do not arm.
//
// # Faults
//
// For each request the Handler loads the RuleSet once, evaluates it with
// phase request and applies the fired actions in rule order, then action
// order:
//
//   - delay waits ms plus jitter (uniform in [-jitter_ms, +jitter_ms], or
//     normal with standard deviation jitter_ms; clamped at 0) before
//     forwarding. When the client goes away (or the connection is shut
//     down) during the wait, the connection is closed without a response.
//   - abort answers with status, body, content_type, headers and a
//     Retry-After header when retry_after_s is set, without contacting the
//     upstream. A status below 200 is written as a raw response on the
//     hijacked connection, which is then closed. No body is sent for 204
//     and 304.
//   - rate_limit (returned by the RuleSet only when over its limit) answers
//     like abort with its status and Retry-After.
//   - drop closes the client connection without a response. When the
//     underlying connection is TCP it is reset (SO_LINGER 0); a TLS
//     connection gets no close_notify.
//   - set_headers and remove_headers edit the forwarded request and the
//     response returned to the client. Response edits that precede an
//     abort also apply to the abort response.
//   - delay_body pauses the response body for ms once after_bytes bytes
//     were delivered (the bytes before the pause are flushed first). No
//     pause happens when the body ends at or before after_bytes.
//   - truncate cuts the response body to bytes, or to fraction of its
//     length. A cut at a known length takes effect as soon as the bytes
//     before it were sent, without waiting for the upstream to produce
//     more. With fix_length the response is consistent: Content-Length
//     is the truncated length (or the body is chunked and ends cleanly when
//     the length was unknown). Without fix_length the original framing is
//     kept (Content-Length or chunked) and the connection is closed right
//     after the truncated bytes, so a client reading Content-Length or
//     chunked framing sees an unexpected EOF; a TLS connection is closed
//     below TLS, without a close_notify (a client that does not require
//     one sees the cut only through that framing).
//     With log.capture_bodies on, the end of a cut response (the close, or
//     the final chunk) can lag by up to 250ms while the Before capture is
//     filled (see Events); the truncated bytes themselves are not delayed.
//   - corrupt_body flips each body byte independently with probability
//     percent_bytes/100, XOR-ing it with a random non-zero value.
//   - json_mutate sets and deletes values at dot paths in JSON responses
//     (Content-Type application/json or any +json type). Set creates
//     missing object keys; array indexes must exist. The document is
//     re-encoded, so object keys come out sorted and insignificant
//     whitespace is lost. Bodies with a Content-Encoding other than identity
//     are passed through unmodified and an error event is emitted, as are
//     bodies that are not valid JSON.
//
// Randomness for jitter and corruption comes from a generator seeded with
// fnv64a(bigEndian(seed) || bigEndian(reqID)), so results are deterministic
// for a given seed and request ID.
//
// json_mutate buffers the body, as does truncate by fraction when the body
// length is unknown; truncate by bytes, truncate of a body with known
// length, corrupt_body and delay_body stream. A buffered body is capped at
// MaxMutateBytes: a larger body is passed through unmodified (delay_body
// still applies) and an error event is emitted. The buffer, at most about
// MaxMutateBytes whatever the upstream's framing, is held until the client
// has read the response. Decoding JSON into a
// generic tree costs far more memory than the body's bytes, so json_mutate
// also leaves a document with more than 262,144 values (counted as
// opening brackets, commas and colons outside strings, plus one) unmodified
// with an error event; one document then costs at most about 55 MiB of
// heap on top of its buffer. Documents with 16,384 values or more, or of
// 1 MiB or more, are decoded under a process-wide gate of 4 slots, held only while the
// buffered document is decoded, changed and re-encoded; a request waiting
// for a slot is released when its client goes away. A buffered, mutated body is
// sent with an explicit Content-Length of its new size (unless truncate
// without fix_length cut it). Validators such as ETag are left as they
// are. Body actions do not apply to responses without a body (HEAD, 1xx,
// 204, 304) or to 101 Switching Protocols.
//
// # Mocks
//
// A proxy with a mock block answers matching requests itself, in the
// transport: after the Host check, the Retry-After check and the
// request-phase rules, so abort, rate_limit and drop answer first and the
// route's hit count does not move. The table comes from the RuleSet the
// request's rules were evaluated against. The first enabled route whose
// method, path, host and headers match (trigger headers hidden) answers
// with its next response. Static bodies are shared, never copied;
// templated ones are rendered per request, and their Content-Type and
// X-Content-Type-Options: nosniff are restored after the rules' header
// edits, with the note "mock: content-type kept on templated response"
// when an edit changed them. Matching and templates read the request as
// the client sent it: request-side set_headers and remove_headers edit
// only a forwarded request, so a mocked request does not count them as
// applied. Every response action then applies as to an upstream response,
// and a mocked response arms the Retry-After checker as an upstream one
// does. An unmatched request goes upstream unless the block sets
// block_unmatched or the proxy has no upstream: then the block's
// unmatched response answers it. A proxy without an upstream never dials.
// The terminal event names the route in mock, with the note
// "mock <route> #<k>" (k the response's position in the route), or sets
// mock_miss with the note "mock: no route matched"; neither is an
// upstream error. A proxy without an upstream answers a request
// ReverseProxy refuses before the transport with 405 (CONNECT) or 400 (an
// Upgrade token that is not printable ASCII), not as an upstream error.
// Panic mode turns rules off, not mocks.
//
// snag does not read the body of a mocked request; net/http reads up to
// 256 KiB of it before it writes the answer, with no time limit (there is
// no ReadTimeout), so the answer to a request whose small body has not
// arrived waits for it; a larger declared body, or one the client holds
// back for 100 Continue, gets the answer and Connection: close.
//
// # Event streams
//
// The sse_* actions work on server-sent event streams, event by event.
// When any of them fired, Accept-Encoding is removed from the forwarded
// request (after the set_headers and remove_headers edits) so the stream
// comes back uncompressed. The stage engages only for a 2xx response with
// a body whose media type is text/event-stream and whose every
// Content-Encoding value is identity; an encoded stream passes through
// untouched and the terminal event records passthrough "encoded". An
// engaged stream loses its Content-Length and is sent chunked.
//
// The stream is split into blocks as the WHATWG event-stream parser does:
// lines end in LF, CR LF or CR (a CR at the end of a read is held until
// the next byte, so a block whose blank line ends in a bare CR waits for
// the upstream's next byte or end, and a disconnect cut meanwhile discards
// it), a leading byte order mark is skipped for parsing, and a blank line
// ends a block. Each byte is inspected once. A block with a data line is a
// data event; comments and blocks without data are passed on as they come
// and count for nothing. Blocks are forwarded as the bytes the upstream
// sent; only whole blocks are dropped, repeated or held back. A client
// skips a byte order mark only at offset 0 of the body. The stream's
// leading mark, and the mark of a later block that comes to lead the body
// (its predecessors were all left out), are written only there: the mark
// is queued on its own and the block is read without it (sse.Parse), so a
// duplicate never repeats the mark and the stage counts what a client
// parses. When the mark is alone on the first line of a later block that
// comes to lead the body, a client reads it with its line end as a blank
// line (an empty block, no event), which is queued with it, and the rest
// as the same event. A mark at the start of a later block
// that does not lead is forwarded as sent; a client reads it as part of a
// field name, the same way the stage counts it.
// One event may use at most sse.MaxEventBytes (1 MiB) of buffer, and all
// streams of the process together at most 64 MiB; a stream that needs
// more passes the rest of its bytes through untouched (passthrough
// "oversize" or "budget"). The buffer starts at 4 KiB and is released on
// every exit path.
//
// For each kind only the first fired action applies. Per data event, in
// order: sse_strip_done removes the end markers it names, sse_drop leaves
// the event out, sse_duplicate sends it twice, and sse_delay holds it back
// first_ms (first event sent) or each_ms (later ones) plus jitter.
// Randomness comes from its own generator, seeded with
// fnv64a(bigEndian(seed) || bigEndian(reqID) || "sse"), drawn in the order
// drop, duplicate (only for a kept event), jitter, so a stream's decisions
// do not depend on the other body actions. sse_truncate and sse_error act
// once after_events data events were sent (a duplicate counts once); when
// both are due at the same count the error is sent first and its end
// applies. sse_disconnect ends the stream after_ms after the response
// headers arrived, on an event boundary: a partly read event is not sent.
// An end of "clean" finishes the chunked body; "abort" closes the
// connection without the final chunk (over TLS without a close_notify). A
// cut that comes after the upstream already ended its stream changes
// nothing and is not counted, except a disconnect cut that discards an
// event still held back by a delay: that cut applies with its end.
//
// Parameters are fixed when the request arrives. After everything the
// stage waits on (the upstream, a delay slice, the caller's write) and
// before its next effect, it checks the current RuleSet: in panic mode
// the rest of the stream passes through from the next event, which goes
// out once as it came (a delay in progress ends within about 100 ms, a
// pending disconnect is canceled, and a duplicate, error event or end not
// yet begun is not sent); an action whose rule was disabled, deleted,
// expired or changed stops in the same way, and when none is left the
// rest passes through (passthrough "panic" or "rule_inactive").
//
// Body actions see the stream after the event-stream stage, so
// corrupt_body, truncate by bytes and delay_body apply to what the client
// receives. A truncate by bytes that ends on an event boundary learns
// whether the stream goes on without deciding the next event: it waits
// for no delay, and only for the upstream's next bytes when nothing is
// queued, so bytes that sse_strip_done or sse_drop would leave out still
// count as more. Only on an engaged stream is a probe handed down to the
// stage through inner truncates; on any other body the probe reads one
// byte through them. truncate by fraction does not apply to an engaged stream (its
// length is unknown) and adds a note. With log.capture_bodies, Before is
// the upstream stream and After what the client received.
//
// The terminal event carries an sse field: events in and out, dropped,
// duplicated and stripped counts, the time events were held back, the
// injected error, why and how snag ended the stream, and why it passed
// through. An event, duplicate or injected error counts as sent once its
// first byte went out, so one a byte action cut off entirely is not
// counted. A cut does not emit an error event.
//
// # Events
//
// Every request emits exactly one terminal event, after the response was
// sent: kind fault when at least one action took effect, otherwise pass,
// with ReqID, ConnID, Method, Path (without query), Status (0 when no
// response was sent), DurMS, Bytes (response body bytes sent), Applied
// listing every (rule, action) that took effect and, over client TLS, TLS
// describing the session. When log.capture_bodies
// is on and a body action changed the body, Body holds the body before and
// after, each capped at log.max_body_bytes: Before is the original
// upstream body (encoded bytes when it has a Content-Encoding) and After is
// what the client received; Truncated reports that either side was longer
// than the cap. When a streamed truncate cuts the body, snag keeps reading
// the upstream past the cut, only to fill Before (never more than the cap
// plus one byte), for at most 250ms; if the upstream does not deliver in
// time the upstream request is canceled and Before is flagged Truncated.
// With capture off nothing is read past the cut (beyond the one-byte probe
// of a body of unknown length).
// Upstream failures emit one error event besides the terminal event: a
// failure before the response headers answers 502, one while relaying the
// body (such as the upstream closing before its declared length) aborts the
// client connection and the terminal event keeps the upstream status. The
// error Detail names only the class of failure (refused, reset, timeout,
// TLS verification, malformed response, ...), never the error text, which
// can quote the URL or bytes of the upstream response. Header values,
// query strings and bodies are never put into Detail.
//
// A forward that fails because the client's request body could not be
// read (a malformed chunk, a body short of its Content-Length while the
// connection stays open) is not an upstream failure: it answers 400 with
// Connection: close, emits no error event, and the terminal event notes
// "client body error" without upstream_error.
//
// # Shutdown
//
// Shutdown stops accepting connections, ends at once the connections still
// in their TLS handshake, lets in-flight requests (and hijacked
// connections such as WebSockets) finish until its context is done, then
// closes every remaining connection, waits for every ServeConn call and
// server goroutine to return and closes idle upstream connections.
package httpx

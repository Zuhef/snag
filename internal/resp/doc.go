// Package resp frames the Redis serialization protocol (RESP2 and RESP3)
// for snag's redis relay. It has no dependencies outside the standard
// library.
//
// CommandReader frames client requests. It accepts multibulk requests with
// Redis 7.0's integer grammar and is stricter than Redis where Redis is lax
// (a CR must be followed by LF, a bulk payload must end in CRLF), so it never
// accepts a request Redis would reject. Empty requests and blank lines are
// consumed without producing a command; any other line is an inline request,
// which the caller relays uninspected. Arguments are read into an inspect
// window of at most MaxWindow bytes that never grows from a declared length;
// arguments past the window are streamed or discarded with WriteRest.
//
// ReplyReader frames server replies one top-level frame at a time with a
// single counter of elements still to read, so nesting costs no memory.
// Nothing of a reply is buffered except header lines and, for top-level
// simple strings and errors, the first MaxErrorText bytes of the text,
// which the caller may inspect before deciding whether to relay the reply.
//
// The writer helpers render the fixed lines and substitute commands the
// relay sends in place of a faulted command.
//
// The command table (Lookup) holds each command's arity, flags, ACL
// categories, key specifications and subcommands. It is generated from the
// COMMAND reply of a BSD-3-licensed server (Valkey, or Redis 7.0 to 7.2)
// and holds no documentation text.
//
// Classify names a framed request from its first arguments: the
// cross-protocol guard (POST, Host:), the table name ("config|set") or the
// lower-cased unknown name, the protected name, and the classes the relay
// treats specially. Examine then finds the key arguments with an
// interpreter of the table's key specifications (Keys) and decides whether
// the miss list (MissAllowed) applies. Both read arguments into the inspect
// window only as far as they need them.
package resp

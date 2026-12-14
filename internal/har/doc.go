// Package har records HTTP exchanges as redacted HAR 1.2 entries.
//
// # Redaction
//
// A Policy says what an entry may keep: whether bodies are recorded and
// up to how many bytes, and which header and query parameter names are
// hidden on top of the defaults (redact.IsSensitiveHARHeader and
// redact.IsSensitiveParam). Build turns plain snapshots of a request, its
// response and what snag did to it into an immutable Entry, redacted for
// one policy: sensitive header values, query values and form parameters
// become "[redacted]", userinfo and fragments are dropped from URLs, and
// every cookie value is hidden while names and attributes are kept.
// URLs in headers that carry them (Location, Referer, Link, Refresh and
// the like) are redacted as the request URL is. Secrets in URL paths and
// in bodies are not detected; bodies are off unless the policy turns them
// on, and are then stored verbatim, except a content-encoded form, which
// cannot be redacted and is not kept. An entry is never shared between
// different policies.
//
// # Bounds
//
// Each side of an entry keeps at most MaxHeaderPairs headers and
// MaxHeaderBytes of header names and values, MaxCookies cookies and the
// policy's MaxBodyBytes of body; what is cut is flagged in the entry.
// Entry.Size over-estimates the memory an entry holds, so a store can
// account for it. Bodies are teed while they stream through a bounded,
// goroutine-safe Tee that reserves every copied byte from a shared Budget
// (MaxInflightCaptureBytes process-wide) and stops copying, without
// blocking or failing the stream, when its cap or the budget is reached.
//
// # Captures
//
// A Manager keeps one bounded store per capture, evicting the oldest
// entries past the capture's entry and byte limits; an entry too large
// for its store on its own is kept without bodies, or dropped. Reconcile
// applies a new list of captures: when a capture's policy is tightened
// its entries are cleared and its epoch increments, so entries built and
// snapshots taken under the old policy are refused. A capture removed and
// added again never repeats a sequence number or an epoch. Recorders
// hands out immutable Recorders that carry the policy and epoch current
// at the start of a request. The run recorder lives outside the list and
// survives every Reconcile. One snapshot is encoded at a time (Acquire).
//
// # Encoding
//
// Encode streams a Snapshot of entries as one HAR 1.2 document, one entry
// at a time, with HTML escaping on so the file is safe to open in a
// browser-based viewer. Bodies that are not valid UTF-8 text, or that are
// content-encoded, are written as base64 and never decompressed. snag's
// own data sits in each entry's "_snag" object; its seq is the entry's
// sequence number in the snapshot. Encode stops with ErrPolicyChanged
// when the caller reports that the policy the entries were recorded under
// was tightened mid-stream, leaving the document incomplete.
package har

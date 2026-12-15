// Package localca is snag's local certificate authority for terminating
// client TLS.
//
// A CA is a root and one issuing intermediate, both ECDSA P-256 with
// critical name constraints that permit DNS names under localhost, the
// loopback ranges 127.0.0.0/8 and ::1/128 and any extra names given at
// creation, and limit URI and email names to the reserved domain
// "invalid" (RFC 6761), which no real host uses.
// The root key signs the intermediate and is then discarded, so a stolen
// intermediate key cannot mint an unconstrained CA; the intermediate has
// path length 0. Extra names other than the reserved localhost, test,
// example and invalid, and non-loopback addresses, need AllowRealNames.
//
// A persistent CA lives in $XDG_STATE_HOME/snag/ca (root.pem, ca.pem,
// ca-key.pem; directory 0700, files 0600) and is created only by Create.
// Load refuses symlinks, files of another user, extra hard links, a key
// readable by group or others, oversized files and any inconsistency in
// the chain. An ephemeral CA lives in memory for one process.
//
// A LeafSource mints one leaf per proxy for exactly its names, valid for
// 7 days and renewed after 3, never written to disk. Handshakes re-check
// the CA at most once a minute: a rotated CA is followed at once, a
// removed or broken one stops all minting while the current leaf serves
// until it expires.
//
// Key material never leaves the package: an Issuer prints, marshals and
// logs as its root fingerprint only, and errors never quote key bytes.
//
// Errors and warnings name no command-line flags, because several commands
// take permits under different flags: a refused permit is a *PermitError,
// a lifetime out of range is ErrValidFor and a certificate name outside the
// CA wraps ErrNotPermitted; each command states these with its own flag
// names. The one exception is LeafInfo.Problem after a rotation, which only
// a CA directory can reach and which names the --permit of snag cert.
package localca

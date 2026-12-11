// Package rules defines snag's configuration schema (snag.yaml), its
// strict YAML/JSON decoding and validation, and the compiled RuleSet that
// every protocol adapter queries for fault decisions.
//
// # Decoding
//
// Load and LoadJSON decode, apply defaults and validate. Decoding is strict:
// unknown fields, wrong types and malformed actions are reported with field
// paths such as "rules[2].actions[0].abort.status". YAML and JSON accept the
// same documents (snake_case keys, durations as strings like "30s"). All
// errors are ValidationErrors.
//
// Enabled (on proxies and rules) defaults to true when decoded; Go literals
// must set it. A bare ":port" listen address is normalized to
// "127.0.0.1:port" on decode and by ApplyDefaults; Validate rejects listen
// addresses without a host, and non-loopback listen addresses unless
// allow_remote is set.
//
// # Phases
//
// Every action runs in one phase: conn (L4, any protocol), request (HTTP and
// gRPC), statement (Postgres and MySQL), command (Redis) or startup
// (Postgres, Redis and MySQL). All actions of a rule must share one phase,
// which is the rule's phase; match fields and triggers that need another
// phase are validation errors. Postgres presets of kind "session" (FATAL
// mid-session) run in the statement phase. Match.Direction only sets the
// default direction of directional conn-phase actions.
//
// Redis commands that set up the connection or open a transaction (auth,
// hello, select, reset, quit, multi, client|setname, client|setinfo) are
// protected: only a rule whose match.redis_command is that literal name
// matches them, never a glob, a category or a rule without either.
//
// # Evaluation
//
// Compile produces an immutable *RuleSet. Adapters call Evaluate once per
// connection (PhaseConn), request (PhaseRequest), Postgres or MySQL
// statement (PhaseStatement), Redis command (PhaseCommand) or startup
// (PhaseStartup) and apply the returned actions in order. Counter state,
// per-rule PRNGs (seeded with fnv64a(bigEndian(seed) || name)) and
// rate-limit buckets carry over to a RuleSet compiled with the previous one
// as prev, for rules whose name, trigger, scope and seed did not change.
// Adapters call ForgetConn when a connection closes and strip
// TriggerHeaders from forwarded requests.
//
// Panic mode is a flag on the RuleSet: WithPanic returns a copy with the
// flag set, and Evaluate returns nil while it is on.
//
// Statement regexps (Match.Statement) are bounded on both factors of RE2's
// cost: Validate sizes every distinct pattern before compiling it and
// rejects a config whose patterns compile to more than MaxStatementProgram
// instructions together, and Evaluate matches only the first
// MaxStatementMatchBytes of Facts.Statement. Before parsing, the distinct
// patterns are held to MaxStatementPatternBytes and MaxStatementWideRanges,
// which bound the cost of case folding. Identical patterns are parsed once
// per Validate, share one compiled regexp and are matched once per
// Evaluate.
//
// Globs are bounded the same way: the distinct (field, glob) pairs of a
// config may use at most MaxGlobWords NFA words together, NFA globs see
// values of at most MaxGlobMatchBytes (a longer value does not match), a
// rule has at most MaxMatchHeaders match.headers, and within one Evaluate
// each pair is matched, and each header looked up, once; a redis_key glob
// is matched against a command's examined keys once for all of them. The
// scope: route key is computed at most once per Evaluate.
//
// Route and connection state (scope: route and scope: connection counters
// and buckets) is bounded per rule (MaxRouteStates, MaxConnStates) and per
// config (MaxRouteStatesTotal, MaxConnStatesTotal, shared by every rule of
// a RuleSet and the RuleSets compiled from it as prev), evicting the least
// recently used key.
package rules

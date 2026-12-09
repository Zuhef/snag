// Package proxy runs snag's listeners.
//
// A Manager runs one listener per enabled rules.ProxySpec. For every
// accepted connection it allocates a process-wide connection ID (NextConnID),
// enforces max_conns, evaluates connection-phase rules (accept_delay sleeps,
// refuse closes, the L4 shaping actions configure an l4.ParamsSource), emits
// conn_open/conn_close events and calls RuleSet.ForgetConn when the
// connection ends. tcp proxies are relayed with l4.Pipe; every other
// protocol wraps the client connection with l4.WrapConn and hands it to the
// protocol's adapter.Handler, built by an adapter.Factory.
//
// # Listeners
//
// A "localhost" listen host is bound as 127.0.0.1 without a name lookup.
// Unless the spec sets allow_remote, a listener whose bound address is not
// a loopback IP is closed and the proxy fails to start, whatever the listen
// host resolved to.
//
// # Live connection-phase rules
//
// Whether a connection-phase rule applies to a connection is decided once
// per (connection, rule): at accept for the rules present and enabled then,
// and otherwise the first time the connection sees a new RuleSet in which
// the rule is enabled (a rule added or re-keyed by an edit of its proxy,
// match, trigger or scope; see rules.RuleSet.DecisionKey). The decision
// counts the rule's trigger exactly once. After that the rule's parameters
// are re-read from every new RuleSet, so a slider move changes the shaping
// of open connections, and disabling or deleting the rule, or panic mode,
// removes its effect at once. A disabled rule, or any rule while panic mode
// is on, stays undecided until it can apply. accept_delay and refuse only
// act at accept; a rule decided later contributes only its shaping actions.
//
// The l4.ParamsSource of a connection is an atomic snapshot keyed by the
// identity of the RuleSet it was computed from; it is recomputed only when
// the RuleSet pointer changes (Apply, SetPanic, Reset).
//
// When several applied rules set the same parameter, the later rule (in
// rule order) wins; latency and jitter add up. slicer and stall act on the
// directions given by the rule's match.direction (default both).
// accept_delay values of several rules add up and run before refuse.
//
// # Events
//
// conn_open is emitted once a connection passed max_conns, accept_delay and
// refuse, and is always paired with exactly one conn_close carrying the
// bytes relayed in both directions and the connection's duration. A
// connection over max_conns gets an error event and nothing else; a refused
// one gets a fault event (action refuse) and nothing else. Every fault the
// l4 engine reports becomes a fault event naming the rule(s) that set the
// parameter that caused it.
package proxy

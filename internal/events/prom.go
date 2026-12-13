package events

import (
	"bufio"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// WritePrometheus writes the current statistics in the Prometheus text
// exposition format, version 0.0.4. Every metric name starts with "snag_",
// counters end in "_total", and label values are escaped (backslash,
// double quote, newline). The latency histogram is
// snag_request_duration_ms with millisecond "le" bounds, matching Stats.
// Counters restart from zero after ResetStats, which Prometheus treats as
// a counter reset.
func (b *Bus) WritePrometheus(w io.Writer) error {
	s := b.Stats()
	bw := bufio.NewWriter(w)
	p := &promWriter{w: bw}

	proxies := sortedKeys(s.Proxies)
	rules := sortedKeys(s.Rules)

	p.family("snag_events_total", "counter", "Events published since start.")
	p.sample("snag_events_total", nil, strconv.FormatUint(s.Seq, 10))

	p.family("snag_sink_dropped_total", "counter", "Events the JSONL file sink dropped because its queue was full.")
	p.sample("snag_sink_dropped_total", nil, strconv.FormatUint(s.SinkDropped, 10))

	p.family("snag_sink_errors_total", "counter", "Failed writes to the JSONL file sink.")
	p.sample("snag_sink_errors_total", nil, strconv.FormatUint(s.SinkErrors, 10))

	perProxy := []struct {
		name, typ, help string
		val             func(ProxyStats) string
	}{
		{"snag_requests_total", "counter", "Terminal requests (HTTP/gRPC requests, Postgres statements, Redis commands and MySQL statements), passed or faulted.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.Requests, 10) }},
		{"snag_passes_total", "counter", "Requests forwarded without any fault.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.Passes, 10) }},
		{"snag_faults_total", "counter", "Fault events, request-level and connection-level.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.Faults, 10) }},
		{"snag_conn_faults_total", "counter", "Connection-level (L4) fault events.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.ConnFaults, 10) }},
		{"snag_errors_total", "counter", "Proxy errors.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.Errors, 10) }},
		{"snag_connections_opened_total", "counter", "Client connections accepted.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.ConnsOpened, 10) }},
		{"snag_connections_closed_total", "counter", "Client connections closed.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.ConnsClosed, 10) }},
		{"snag_connections_active", "gauge", "Client connections currently open.",
			func(ps ProxyStats) string { return strconv.FormatInt(ps.ConnsActive, 10) }},
		{"snag_bytes_total", "counter", "Bytes relayed by closed connections.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.Bytes, 10) }},
		{"snag_retry_after_armed_total", "counter", "Responses whose Retry-After armed a deadline for the route.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.RetryAfter.Armed, 10) }},
		{"snag_retry_after_honored_total", "counter", "Retries that waited at least as long as Retry-After asked.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.RetryAfter.Honored, 10) }},
		{"snag_retry_after_violations_total", "counter", "Retries that came earlier than Retry-After allowed.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.RetryAfter.Violations, 10) }},
		{"snag_retry_after_refaults_total", "counter", "Early retries answered again with the status that armed the deadline.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.RetryAfter.Refaulted, 10) }},
		{"snag_mock_misses_total", "counter", "Requests no mock route matched that the unmatched response answered.",
			func(ps ProxyStats) string { return strconv.FormatUint(ps.MockMisses, 10) }},
	}
	for _, m := range perProxy {
		p.family(m.name, m.typ, m.help)
		for _, name := range proxies {
			p.sample(m.name, []string{"proxy", name}, m.val(s.Proxies[name]))
		}
	}

	p.family("snag_mock_responses_total", "counter", "Requests a mock route answered, by proxy and route.")
	for _, name := range proxies {
		ps := s.Proxies[name]
		for _, r := range sortedKeys(ps.MockRoutes) {
			p.sample("snag_mock_responses_total", []string{"proxy", name, "route", r},
				strconv.FormatUint(ps.MockRoutes[r], 10))
		}
	}

	p.family("snag_faults_by_action_total", "counter", "Applied fault actions by proxy and action.")
	for _, name := range proxies {
		ps := s.Proxies[name]
		for _, a := range sortedKeys(ps.FaultsByAction) {
			p.sample("snag_faults_by_action_total", []string{"proxy", name, "action", a},
				strconv.FormatUint(ps.FaultsByAction[a], 10))
		}
	}

	p.family("snag_request_duration_ms", "histogram", "End-to-end request duration as seen by snag, in milliseconds.")
	for _, name := range proxies {
		h := s.Proxies[name].Latency
		for i, c := range h.Counts {
			le := "+Inf"
			if i < len(h.BoundsMS) {
				le = formatFloat(h.BoundsMS[i])
			}
			p.sample("snag_request_duration_ms_bucket", []string{"proxy", name, "le", le}, strconv.FormatUint(c, 10))
		}
		p.sample("snag_request_duration_ms_sum", []string{"proxy", name}, formatFloat(h.SumMS))
		p.sample("snag_request_duration_ms_count", []string{"proxy", name}, strconv.FormatUint(h.Count, 10))
	}

	p.family("snag_rule_fired_total", "counter", "Rule actions that took effect, by rule and action.")
	for _, name := range rules {
		rs := s.Rules[name]
		for _, a := range sortedKeys(rs.ByAction) {
			p.sample("snag_rule_fired_total", []string{"rule", name, "action", a},
				strconv.FormatUint(rs.ByAction[a], 10))
		}
	}

	p.family("snag_rule_last_fired_timestamp_seconds", "gauge", "Unix time a rule last took effect.")
	for _, name := range rules {
		rs := s.Rules[name]
		if rs.LastFired.IsZero() {
			continue
		}
		ts := float64(rs.LastFired.UnixNano()) / 1e9
		p.sample("snag_rule_last_fired_timestamp_seconds", []string{"rule", name}, formatFloat(ts))
	}

	if p.err != nil {
		return p.err
	}
	return bw.Flush()
}

type promWriter struct {
	w   *bufio.Writer
	err error
}

func (p *promWriter) write(parts ...string) {
	if p.err != nil {
		return
	}
	for _, s := range parts {
		if _, err := p.w.WriteString(s); err != nil {
			p.err = err
			return
		}
	}
}

func (p *promWriter) family(name, typ, help string) {
	p.write("# HELP ", name, " ", escapeHelp(help), "\n# TYPE ", name, " ", typ, "\n")
}

// sample writes one line. labels alternates name, value.
func (p *promWriter) sample(name string, labels []string, value string) {
	p.write(name)
	if len(labels) > 0 {
		p.write("{")
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				p.write(",")
			}
			p.write(labels[i], `="`, escapeLabelValue(labels[i+1]), `"`)
		}
		p.write("}")
	}
	p.write(" ", value, "\n")
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

// escapeLabelValue escapes a label value for the text format: backslash,
// double quote and line feed.
func escapeLabelValue(v string) string { return labelEscaper.Replace(v) }

func escapeHelp(v string) string { return helpEscaper.Replace(v) }

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

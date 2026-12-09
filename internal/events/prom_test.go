package events

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	promNameRe  = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	promLabelRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

type promSample struct {
	name   string
	labels map[string]string
	value  float64
}

// parsePrometheus is a strict line-by-line validator for the subset of the
// text format 0.0.4 that snag emits.
func parsePrometheus(text string) (map[string]string, []promSample, error) {
	if text != "" && !strings.HasSuffix(text, "\n") {
		return nil, nil, errors.New("output does not end in a newline")
	}
	types := map[string]string{}
	helped := map[string]bool{}
	var samples []promSample
	for n, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		ln := n + 1
		switch {
		case line == "":
			return nil, nil, fmt.Errorf("line %d: empty", ln)
		case strings.HasPrefix(line, "# HELP "):
			rest := strings.TrimPrefix(line, "# HELP ")
			name, help, ok := strings.Cut(rest, " ")
			if !ok || !promNameRe.MatchString(name) {
				return nil, nil, fmt.Errorf("line %d: bad HELP %q", ln, line)
			}
			if helped[name] {
				return nil, nil, fmt.Errorf("line %d: duplicate HELP for %s", ln, name)
			}
			helped[name] = true
			for i := 0; i < len(help); i++ {
				if help[i] == '\\' {
					if i+1 >= len(help) || (help[i+1] != '\\' && help[i+1] != 'n') {
						return nil, nil, fmt.Errorf("line %d: bad escape in HELP", ln)
					}
					i++
				}
			}
		case strings.HasPrefix(line, "# TYPE "):
			f := strings.Fields(strings.TrimPrefix(line, "# TYPE "))
			if len(f) != 2 || !promNameRe.MatchString(f[0]) {
				return nil, nil, fmt.Errorf("line %d: bad TYPE %q", ln, line)
			}
			switch f[1] {
			case "counter", "gauge", "histogram", "summary", "untyped":
			default:
				return nil, nil, fmt.Errorf("line %d: unknown type %q", ln, f[1])
			}
			if _, dup := types[f[0]]; dup {
				return nil, nil, fmt.Errorf("line %d: duplicate TYPE for %s", ln, f[0])
			}
			types[f[0]] = f[1]
		case strings.HasPrefix(line, "#"):
			return nil, nil, fmt.Errorf("line %d: unexpected comment %q", ln, line)
		default:
			s, err := parsePromSample(line)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %v: %q", ln, err, line)
			}
			family := s.name
			if _, ok := types[family]; !ok {
				for _, suf := range []string{"_bucket", "_sum", "_count"} {
					if base, ok := strings.CutSuffix(s.name, suf); ok && types[base] == "histogram" {
						family = base
					}
				}
			}
			if _, ok := types[family]; !ok {
				return nil, nil, fmt.Errorf("line %d: sample %s before its TYPE", ln, s.name)
			}
			if types[family] == "histogram" && strings.HasSuffix(s.name, "_bucket") {
				if _, ok := s.labels["le"]; !ok {
					return nil, nil, fmt.Errorf("line %d: bucket without le", ln)
				}
			}
			samples = append(samples, s)
		}
	}
	return types, samples, nil
}

func parsePromSample(line string) (promSample, error) {
	s := promSample{labels: map[string]string{}}
	i := strings.IndexAny(line, "{ ")
	if i < 0 {
		return s, errors.New("no value")
	}
	s.name = line[:i]
	if !promNameRe.MatchString(s.name) {
		return s, errors.New("bad metric name")
	}
	rest := line[i:]
	if rest[0] == '{' {
		rest = rest[1:]
		for {
			if strings.HasPrefix(rest, "}") {
				rest = rest[1:]
				break
			}
			eq := strings.Index(rest, `="`)
			if eq < 0 {
				return s, errors.New("bad label")
			}
			lname := rest[:eq]
			if !promLabelRe.MatchString(lname) {
				return s, fmt.Errorf("bad label name %q", lname)
			}
			rest = rest[eq+2:]
			var val strings.Builder
			closed := false
			for j := 0; j < len(rest); j++ {
				c := rest[j]
				if c == '\\' {
					if j+1 >= len(rest) {
						return s, errors.New("dangling escape")
					}
					switch rest[j+1] {
					case '\\':
						val.WriteByte('\\')
					case '"':
						val.WriteByte('"')
					case 'n':
						val.WriteByte('\n')
					default:
						return s, fmt.Errorf("bad escape \\%c", rest[j+1])
					}
					j++
					continue
				}
				if c == '\n' {
					return s, errors.New("raw newline in label")
				}
				if c == '"' {
					rest = rest[j+1:]
					closed = true
					break
				}
				val.WriteByte(c)
			}
			if !closed {
				return s, errors.New("unterminated label value")
			}
			if _, dup := s.labels[lname]; dup {
				return s, fmt.Errorf("duplicate label %q", lname)
			}
			s.labels[lname] = val.String()
			if strings.HasPrefix(rest, ",") {
				rest = rest[1:]
			} else if !strings.HasPrefix(rest, "}") {
				return s, errors.New("expected , or }")
			}
		}
	}
	if !strings.HasPrefix(rest, " ") {
		return s, errors.New("missing space before value")
	}
	f := strings.Split(rest[1:], " ")
	if len(f) < 1 || len(f) > 2 {
		return s, errors.New("bad value/timestamp")
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return s, fmt.Errorf("bad value: %v", err)
	}
	s.value = v
	return s, nil
}

func findSample(samples []promSample, name string, labels map[string]string) (float64, bool) {
	for _, s := range samples {
		if s.name != name || len(s.labels) != len(labels) {
			continue
		}
		match := true
		for k, v := range labels {
			if s.labels[k] != v {
				match = false
			}
		}
		if match {
			return s.value, true
		}
	}
	return 0, false
}

func TestWritePrometheus(t *testing.T) {
	clk := newFakeClock()
	b := newTestBus(t, Options{Now: clk.Now})
	weird := "we\\ird\"pro\nxy"
	for _, proxy := range []string{"api", weird} {
		b.Publish(Event{Kind: KindConnOpen, Proxy: proxy})
		b.Publish(Event{Kind: KindPass, Proxy: proxy, ReqID: 1, DurMS: 1})
		b.Publish(Event{Kind: KindPass, Proxy: proxy, ReqID: 2, DurMS: 30})
		b.Publish(Event{Kind: KindFault, Proxy: proxy, ReqID: 3, DurMS: 20000, Rule: "r\"1", Action: "abort"})
		b.Publish(Event{Kind: KindFault, Proxy: proxy, Rule: "l4", Action: "latency"})
		b.Publish(Event{Kind: KindError, Proxy: proxy})
		b.Publish(Event{Kind: KindConnClose, Proxy: proxy, Bytes: 42})
	}
	var buf bytes.Buffer
	if err := b.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	types, samples, err := parsePrometheus(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	for name, typ := range types {
		if !strings.HasPrefix(name, "snag_") {
			t.Errorf("metric %s lacks snag_ prefix", name)
		}
		if typ == "counter" && !strings.HasSuffix(name, "_total") {
			t.Errorf("counter %s lacks _total", name)
		}
	}
	if !strings.Contains(text, `proxy="we\\ird\"pro\nxy"`) {
		t.Fatalf("label not escaped:\n%s", text)
	}

	for _, proxy := range []string{"api", weird} {
		pl := map[string]string{"proxy": proxy}
		for name, want := range map[string]float64{
			"snag_requests_total": 3, "snag_passes_total": 2, "snag_faults_total": 2,
			"snag_conn_faults_total": 1, "snag_errors_total": 1, "snag_connections_opened_total": 1,
			"snag_connections_closed_total": 1, "snag_connections_active": 0, "snag_bytes_total": 42,
			"snag_request_duration_ms_count": 3, "snag_request_duration_ms_sum": 20031,
		} {
			if got, ok := findSample(samples, name, pl); !ok || got != want {
				t.Errorf("%s{proxy=%q} = %v (found %v), want %v", name, proxy, got, ok, want)
			}
		}
		buckets := map[string]float64{"1": 1, "5": 1, "25": 1, "50": 2, "10000": 2, "+Inf": 3}
		for le, want := range buckets {
			got, ok := findSample(samples, "snag_request_duration_ms_bucket", map[string]string{"proxy": proxy, "le": le})
			if !ok || got != want {
				t.Errorf("bucket proxy=%q le=%s = %v (%v), want %v", proxy, le, got, ok, want)
			}
		}
		if got, _ := findSample(samples, "snag_faults_by_action_total", map[string]string{"proxy": proxy, "action": "latency"}); got != 1 {
			t.Errorf("faults_by_action latency = %v", got)
		}
	}
	if got, _ := findSample(samples, "snag_rule_fired_total", map[string]string{"rule": "r\"1", "action": "abort"}); got != 2 {
		t.Errorf("rule fired = %v", got)
	}
	if got, _ := findSample(samples, "snag_rule_last_fired_timestamp_seconds", map[string]string{"rule": "l4"}); got != float64(clk.Now().Unix()) {
		t.Errorf("last fired = %v", got)
	}
	if got, _ := findSample(samples, "snag_events_total", map[string]string{}); got != 14 {
		t.Errorf("events_total = %v", got)
	}

	// Buckets are cumulative and ordered.
	var prev float64 = -1
	for _, s := range samples {
		if s.name == "snag_request_duration_ms_bucket" && s.labels["proxy"] == "api" {
			if s.value < prev {
				t.Fatalf("bucket counts decrease at le=%s", s.labels["le"])
			}
			prev = s.value
		}
	}
}

func TestWritePrometheusEmptyAndAfterReset(t *testing.T) {
	b := newTestBus(t, Options{})
	var buf bytes.Buffer
	if err := b.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parsePrometheus(buf.String()); err != nil {
		t.Fatalf("empty: %v\n%s", err, buf.String())
	}
	b.Publish(Event{Kind: KindConnOpen, Proxy: "p"})
	b.ResetStats()
	buf.Reset()
	if err := b.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	_, samples, err := parsePrometheus(buf.String())
	if err != nil {
		t.Fatalf("after reset: %v", err)
	}
	if got, ok := findSample(samples, "snag_connections_active", map[string]string{"proxy": "p"}); !ok || got != 1 {
		t.Fatalf("active after reset %v %v", got, ok)
	}
}

type failWriter struct{ n int }

func (w *failWriter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("boom")
	}
	w.n--
	return len(p), nil
}

func TestWritePrometheusWriteError(t *testing.T) {
	b := newTestBus(t, Options{})
	for i := 0; i < 2000; i++ { // enough output to overflow the bufio buffer
		b.Publish(Event{Kind: KindFault, Proxy: fmt.Sprintf("proxy-%d", i), ReqID: 1, Rule: "r", Action: "abort"})
	}
	if err := b.WritePrometheus(&failWriter{n: 1}); err == nil {
		t.Fatal("expected write error")
	}
	if err := b.WritePrometheus(&failWriter{}); err == nil {
		t.Fatal("expected write error on flush")
	}
}

func TestEscapeLabelValue(t *testing.T) {
	cases := map[string]string{
		`plain`:    `plain`,
		`a\b`:      `a\\b`,
		`say "hi"`: `say \"hi\"`,
		"l1\nl2":   `l1\nl2`,
		"\\\"\n":   `\\\"\n`,
	}
	for in, want := range cases {
		if got := escapeLabelValue(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
}

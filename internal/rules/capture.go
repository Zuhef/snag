package rules

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Bounds and defaults of the captures list.
const (
	// MaxCaptures bounds Config.Captures.
	MaxCaptures = 16
	// MaxCaptureBytesTotal bounds the sum of max_bytes of all captures,
	// the reserve of a recorder started by snag run included.
	MaxCaptureBytesTotal = 256 << 20

	// DefaultCaptureMaxEntries is max_entries when a capture leaves it out.
	DefaultCaptureMaxEntries = 1000
	// MaxCaptureMaxEntries is the largest max_entries.
	MaxCaptureMaxEntries = 100_000

	// DefaultCaptureMaxBytes is max_bytes when a capture leaves it out.
	DefaultCaptureMaxBytes = 16 << 20
	// MinCaptureMaxBytes and MaxCaptureMaxBytes bound max_bytes.
	MinCaptureMaxBytes = 1 << 20
	MaxCaptureMaxBytes = 128 << 20

	// DefaultCaptureMaxBodyBytes is max_body_bytes when a capture leaves
	// it out.
	DefaultCaptureMaxBodyBytes = 64 << 10
	// MaxCaptureMaxBodyBytes is the largest max_body_bytes.
	MaxCaptureMaxBodyBytes = 8 << 20

	// MaxCaptureRedactNames bounds each of redact.headers and
	// redact.params.
	MaxCaptureRedactNames = 64
	// MaxCaptureRedactNameBytes bounds the length of a redact name.
	MaxCaptureRedactNameBytes = 128

	// RunCaptureDefaultMaxEntries and RunCaptureDefaultMaxBytes are the
	// limits of the recorder snag run starts; its max_bytes may be set
	// within MinCaptureMaxBytes..MaxCaptureMaxBytes.
	RunCaptureDefaultMaxEntries = 100_000
	RunCaptureDefaultMaxBytes   = 16 << 20
)

// CaptureSpec records the HTTP exchanges of one proxy, or of every http
// proxy ("*"), as redacted HAR entries in a bounded store.
//
// Enabled defaults to true when decoded from YAML or JSON; a CaptureSpec
// built as a Go literal must set it explicitly.
type CaptureSpec struct {
	Name  string `yaml:"name" json:"name"`
	Proxy string `yaml:"proxy" json:"proxy"`
	// Enabled false stops recording and keeps the entries.
	Enabled    bool  `yaml:"enabled" json:"enabled"`
	MaxEntries int   `yaml:"max_entries,omitempty" json:"max_entries,omitempty"`
	MaxBytes   int64 `yaml:"max_bytes,omitempty" json:"max_bytes,omitempty"`
	// Bodies records request and response bodies, each cut to
	// MaxBodyBytes.
	Bodies       bool          `yaml:"bodies,omitempty" json:"bodies,omitempty"`
	MaxBodyBytes int           `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	Redact       CaptureRedact `yaml:"redact,omitempty" json:"redact,omitzero"`
}

// CaptureRedact names headers and query or form parameters whose values
// are hidden on top of the ones that always are. ApplyDefaults lower-cases
// and de-duplicates them, keeping the order written; the length bound
// applies to the lower-cased name.
type CaptureRedact struct {
	Headers []string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Params  []string `yaml:"params,omitempty" json:"params,omitempty"`
}

// UnmarshalJSON decodes a CaptureSpec strictly. Enabled defaults to true.
func (s *CaptureSpec) UnmarshalJSON(b []byte) error {
	type plain CaptureSpec
	v := plain{Enabled: true}
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	if len(v.Redact.Headers) == 0 {
		v.Redact.Headers = nil
	}
	if len(v.Redact.Params) == 0 {
		v.Redact.Params = nil
	}
	*s = CaptureSpec(v)
	return nil
}

// UnmarshalYAML decodes a CaptureSpec with the same strictness as Load.
func (s *CaptureSpec) UnmarshalYAML(n *yaml.Node) error { return decodeYAMLInto(n, s) }

// DeepCopy returns a copy of the capture that shares no memory with s.
func (s CaptureSpec) DeepCopy() CaptureSpec {
	out := s
	out.Redact.Headers = slices.Clone(s.Redact.Headers)
	out.Redact.Params = slices.Clone(s.Redact.Params)
	return out
}

// ApplyDefaults fills max_entries, max_bytes and max_body_bytes and
// normalizes the redact names, so a capture reads back the way it is
// written back.
func (s *CaptureSpec) ApplyDefaults() {
	if s.MaxEntries == 0 {
		s.MaxEntries = DefaultCaptureMaxEntries
	}
	if s.MaxBytes == 0 {
		s.MaxBytes = DefaultCaptureMaxBytes
	}
	if s.MaxBodyBytes == 0 {
		s.MaxBodyBytes = DefaultCaptureMaxBodyBytes
	}
	s.Redact.Headers = normalizeRedactNames(s.Redact.Headers, lowerASCII, isToken)
	s.Redact.Params = normalizeRedactNames(s.Redact.Params, lowerParam, plainText)
}

// normalizeRedactNames trims names and lower-cases them with lower; nil
// when none are left. When every name is valid it also drops duplicates,
// keeping the first; otherwise it drops none, so Validate reports each
// bad name at the index it was written at.
func normalizeRedactNames(in []string, lower func(string) string, ok func(string) bool) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	valid := true
	for i, n := range in {
		out[i] = lower(strings.TrimSpace(n))
		valid = valid && redactNameProblem(out[i], ok, "bad") == ""
	}
	if !valid {
		return out
	}
	seen := make(map[string]bool, len(out)) // a set: lists are not bounded before Validate
	return slices.DeleteFunc(out, func(n string) bool {
		dup := seen[n]
		seen[n] = true
		return dup
	})
}

// lowerASCII lower-cases A-Z only: a header name is ASCII, and a
// non-ASCII one must stay as written for Validate to refuse it.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// lowerParam lower-cases a parameter name; one that is not valid UTF-8
// stays as written for Validate to refuse it (strings.ToLower would
// replace the bad bytes).
func lowerParam(s string) string {
	if !utf8.ValidString(s) {
		return s
	}
	return strings.ToLower(s)
}

func deepCopyCaptures(in []CaptureSpec) []CaptureSpec {
	if in == nil {
		return nil
	}
	out := make([]CaptureSpec, len(in))
	for i := range in {
		out[i] = in[i].DeepCopy()
	}
	return out
}

// validateCaptures checks c.Captures. proxies maps the config's proxy
// names to their specs.
func validateCaptures(c *Config, proxies map[string]*ProxySpec, errs *ValidationErrors) {
	if len(c.Captures) > MaxCaptures {
		errs.addf("captures", "at most %d captures are allowed", MaxCaptures)
	}
	names := make(map[string]bool, len(c.Captures))
	var total int64
	for i := range c.Captures {
		s := &c.Captures[i]
		path := joinIndex("captures", i)
		if !ValidName(s.Name) {
			errs.add(path+".name", "must match [a-z0-9][a-z0-9-]{0,62}")
		} else if names[s.Name] {
			errs.addf(path+".name", "duplicate capture name %q", s.Name)
		}
		names[s.Name] = true
		switch p, ok := proxies[s.Proxy]; {
		case s.Proxy == "":
			errs.add(path+".proxy", `required (a proxy name or "*")`)
		case s.Proxy == "*":
		case !ok:
			errs.addf(path+".proxy", "unknown proxy %q", truncateQuoted(s.Proxy))
		case p.Protocol != ProtocolHTTP:
			errs.addf(path+".proxy", "only http proxies can be captured (proxy %q is %s)", s.Proxy, p.Protocol)
		}
		if s.MaxEntries < 1 || s.MaxEntries > MaxCaptureMaxEntries {
			errs.addf(path+".max_entries", "must be 1..%d", MaxCaptureMaxEntries)
		}
		if s.MaxBytes < MinCaptureMaxBytes || s.MaxBytes > MaxCaptureMaxBytes {
			errs.addf(path+".max_bytes", "must be %d..%d", MinCaptureMaxBytes, MaxCaptureMaxBytes)
		} else {
			total += s.MaxBytes // only in-range values, so the sum cannot overflow
		}
		// Checked with bodies off too: it is always written back.
		if s.MaxBodyBytes < 1 || s.MaxBodyBytes > MaxCaptureMaxBodyBytes {
			errs.addf(path+".max_body_bytes", "must be 1..%d", MaxCaptureMaxBodyBytes)
		}
		validateRedactNames(path+".redact.headers", s.Redact.Headers, isToken, "invalid header name", errs)
		validateRedactNames(path+".redact.params", s.Redact.Params, plainText, "must be valid UTF-8 without control or format characters", errs)
	}
	if total > MaxCaptureBytesTotal {
		errs.addf("captures", "total max_bytes exceeds %d bytes", MaxCaptureBytesTotal)
	}
}

// validateRedactNames checks one redact list; ok tells a valid name.
func validateRedactNames(path string, names []string, ok func(string) bool, bad string, errs *ValidationErrors) {
	if len(names) > MaxCaptureRedactNames {
		// Distinct names: a list with a bad name keeps its duplicates.
		seen := make(map[string]bool, len(names))
		for _, n := range names {
			seen[n] = true
		}
		if len(seen) > MaxCaptureRedactNames {
			errs.addf(path, "at most %d entries are allowed", MaxCaptureRedactNames)
		}
	}
	for j, n := range names {
		if msg := redactNameProblem(n, ok, bad); msg != "" {
			errs.add(joinIndex(path, j), msg)
		}
	}
}

// redactNameProblem returns what is wrong with a redact name, "" when
// nothing is; bad is the message for a name ok refuses.
func redactNameProblem(n string, ok func(string) bool, bad string) string {
	switch {
	case n == "" || len(n) > MaxCaptureRedactNameBytes:
		return fmt.Sprintf("must be 1..%d bytes", MaxCaptureRedactNameBytes)
	case !ok(n):
		return bad
	}
	return ""
}

package har

import (
	"encoding/binary"
	"hash/fnv"
	"maps"
	"slices"
	"strings"

	"github.com/zuhef/snag/internal/redact"
)

// Policy is what a capture records and hides. Build one with NewPolicy;
// it is immutable. A zero value is safe to use (it records no body and
// hides only the defaults) but has no key, so it never groups with an
// equal built policy.
type Policy struct {
	// bodies turns on recording request and response bodies, each cut to
	// maxBodyBytes (0 when bodies is off).
	bodies       bool
	maxBodyBytes int
	// redactHeaders and redactParams are extra header and query parameter
	// names whose values are hidden: lower-cased, without duplicates, in
	// the order written.
	redactHeaders []string
	redactParams  []string
	// key is a hash of the fields above: two equal policies have the same
	// key, but policies with the same key are only the same when Equal.
	key uint64

	headers, params map[string]struct{}
}

// NewPolicy returns the normalized policy for the given settings; a
// negative maxBodyBytes is 0.
func NewPolicy(bodies bool, maxBodyBytes int, redactHeaders, redactParams []string) *Policy {
	p := &Policy{bodies: bodies}
	if bodies {
		p.maxBodyBytes = max(maxBodyBytes, 0)
	}
	p.redactHeaders, p.headers = normalizeNames(redactHeaders)
	p.redactParams, p.params = normalizeNames(redactParams)
	h := fnv.New64a()
	var b []byte
	b = binary.AppendUvarint(b, uint64(p.maxBodyBytes))
	if bodies {
		b = append(b, 1)
	}
	for _, set := range []map[string]struct{}{p.headers, p.params} {
		names := slices.Sorted(maps.Keys(set))
		b = binary.AppendUvarint(b, uint64(len(names)))
		for _, n := range names {
			// Length-prefixed, so no two different lists hash the same bytes.
			b = binary.AppendUvarint(b, uint64(len(n)))
			b = append(b, n...)
		}
	}
	h.Write(b)
	p.key = h.Sum64()
	return p
}

// Bodies reports whether bodies are recorded.
func (p *Policy) Bodies() bool { return p.bodies }

// MaxBodyBytes returns how many bytes of each body are recorded (0 when
// bodies are off).
func (p *Policy) MaxBodyBytes() int { return p.maxBodyBytes }

func normalizeNames(in []string) ([]string, map[string]struct{}) {
	set := make(map[string]struct{}, len(in))
	var out []string
	for _, n := range in {
		n = strings.ToLower(strings.TrimSpace(n))
		if _, dup := set[n]; dup {
			continue
		}
		set[n] = struct{}{}
		out = append(out, n)
	}
	return out, set
}

// Equal reports whether p and o record and hide exactly the same things;
// the order of the extra names does not matter.
func (p *Policy) Equal(o *Policy) bool {
	return p.bodies == o.bodies && p.maxBodyBytes == o.maxBodyBytes &&
		maps.Equal(p.headers, o.headers) && maps.Equal(p.params, o.params)
}

// Tightened reports whether new hides something old recorded: an extra
// name was added, bodies were turned off, or their cap was lowered. Entries
// recorded under old must then be discarded.
func Tightened(old, new *Policy) bool {
	added := func(o, n map[string]struct{}) bool {
		for k := range n {
			if _, ok := o[k]; !ok {
				return true
			}
		}
		return false
	}
	return added(old.headers, new.headers) || added(old.params, new.params) ||
		old.bodies && (!new.bodies || new.maxBodyBytes < old.maxBodyBytes)
}

// SensitiveHeader reports whether the value of the named header is hidden.
func (p *Policy) SensitiveHeader(name string) bool {
	return redact.IsSensitiveHARHeader(name) || has(p.headers, name)
}

// SensitiveParam reports whether the value of the named query or form
// parameter is hidden.
func (p *Policy) SensitiveParam(name string) bool {
	return redact.IsSensitiveParam(name) || has(p.params, name)
}

func has(set map[string]struct{}, name string) bool {
	_, ok := set[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

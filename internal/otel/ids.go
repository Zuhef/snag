package otel

import (
	"encoding/binary"
	"math/rand/v2"
)

// IDs come from math/rand/v2's top-level functions: a runtime-seeded
// ChaCha8 source that nothing in snag can seed. So IDs differ between
// runs with the same seed, and drawing them never shifts the seeded
// sources that drive fault decisions.

// NewTraceID returns a random trace ID that is never all zero.
func NewTraceID() (id [16]byte) {
	for {
		hi, lo := rand.Uint64(), rand.Uint64()
		if hi|lo != 0 {
			binary.BigEndian.PutUint64(id[:8], hi)
			binary.BigEndian.PutUint64(id[8:], lo)
			return id
		}
	}
}

// NewSpanID returns a random span ID that is never all zero.
func NewSpanID() (id [8]byte) {
	for {
		if x := rand.Uint64(); x != 0 {
			binary.BigEndian.PutUint64(id[:], x)
			return id
		}
	}
}

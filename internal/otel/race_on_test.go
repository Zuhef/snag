//go:build race

package otel

// raceEnabled reports whether the race detector is on. It allocates, so
// the zero-allocation tests run only in normal builds.
const raceEnabled = true

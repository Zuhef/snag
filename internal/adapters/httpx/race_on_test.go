//go:build race

package httpx

// raceEnabled reports whether the race detector is on. Its allocations
// make heap measurements meaningless, so memory bounds are checked only
// in normal builds.
const raceEnabled = true

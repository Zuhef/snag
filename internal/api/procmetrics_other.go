//go:build !linux

package api

// openFDs is only implemented on Linux; elsewhere process_open_fds is
// omitted.
func openFDs() (int, bool) { return 0, false }

// residentMemoryBytes is only implemented on Linux; elsewhere
// process_resident_memory_bytes is omitted.
func residentMemoryBytes() (uint64, bool) { return 0, false }

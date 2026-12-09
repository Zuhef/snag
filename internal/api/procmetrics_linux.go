package api

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
)

// openFDs counts the entries of /proc/self/fd, not counting the
// descriptor used to read the directory itself.
func openFDs() (int, bool) {
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	defer d.Close()
	n := 0
	for {
		names, err := d.Readdirnames(512)
		n += len(names)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, false
		}
	}
	if n > 0 {
		n--
	}
	return n, true
}

// residentMemoryBytes reads the resident set size (pages) from
// /proc/self/statm.
func residentMemoryBytes() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	f := bytes.Fields(b)
	if len(f) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(string(f[1]), 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}

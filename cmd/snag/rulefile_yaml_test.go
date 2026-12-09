package main

import (
	"runtime"
	"strings"
	"testing"
)

// A rule file with more values than the decoder accepts is refused before
// yaml.v3 builds its node tree (about 200 bytes per node). Not parallel:
// it measures the process's allocations.
func TestDecodeRulesYAMLNodeTreeBounded(t *testing.T) {
	doc := "name: big\nproxy: \"*\"\nactions: [" + strings.Repeat("1,", 1<<20) + "1]\n"
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := decodeRules([]byte(doc))
	runtime.ReadMemStats(&m1)
	if err == nil || !strings.Contains(err.Error(), "document too large") {
		t.Fatalf("err = %v, want document too large", err)
	}
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 16<<20 {
		t.Fatalf("a %d-byte rule file allocated %d MiB before being refused", len(doc), alloc>>20)
	}
}

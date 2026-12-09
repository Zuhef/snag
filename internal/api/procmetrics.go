package api

import (
	"io"
	"runtime"
	"runtime/metrics"
	"strconv"
	"time"
)

// processStart is when this process initialised; it is served as
// process_start_time_seconds and never changes between scrapes.
var processStart = time.Now()

// heapMetricNames are the runtime/metrics samples whose sum is the heap
// in use (runtime.MemStats.HeapInuse): spans holding objects, live or
// not yet swept, plus their unused space.
var heapMetricNames = [...]string{
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/heap/unused:bytes",
}

// writeProcessMetrics appends the standard Go and process metrics to a
// /metrics response, in Prometheus text format 0.0.4. Their names never
// start with snag_, so they cannot collide with the bus statistics. It is
// cheap enough for frequent scrapes: no stop-the-world (runtime/metrics
// rather than ReadMemStats) and, on Linux, two small /proc reads. A value
// that cannot be read on this platform is omitted, not reported as zero.
func writeProcessMetrics(w io.Writer) {
	var b []byte
	b = promGauge(b, "go_goroutines", "Number of goroutines that currently exist.",
		strconv.Itoa(runtime.NumGoroutine()))
	if v, ok := heapInuseBytes(); ok {
		b = promGauge(b, "go_memstats_heap_inuse_bytes", "Number of heap bytes that are in use.",
			strconv.FormatUint(v, 10))
	}
	if v, ok := openFDs(); ok {
		b = promGauge(b, "process_open_fds", "Number of open file descriptors.", strconv.Itoa(v))
	}
	if v, ok := residentMemoryBytes(); ok {
		b = promGauge(b, "process_resident_memory_bytes", "Resident memory size in bytes.",
			strconv.FormatUint(v, 10))
	}
	b = promGauge(b, "process_start_time_seconds", "Start time of the process since unix epoch in seconds.",
		strconv.FormatFloat(float64(processStart.UnixMicro())/1e6, 'f', -1, 64))
	_, _ = w.Write(b)
}

// promGauge appends one gauge family with a single unlabelled sample.
func promGauge(b []byte, name, help, value string) []byte {
	b = append(b, "# HELP "...)
	b = append(b, name...)
	b = append(b, ' ')
	b = append(b, help...)
	b = append(b, "\n# TYPE "...)
	b = append(b, name...)
	b = append(b, " gauge\n"...)
	b = append(b, name...)
	b = append(b, ' ')
	b = append(b, value...)
	return append(b, '\n')
}

func heapInuseBytes() (uint64, bool) {
	var s [len(heapMetricNames)]metrics.Sample
	for i, n := range heapMetricNames {
		s[i].Name = n
	}
	metrics.Read(s[:])
	var total uint64
	for _, x := range s {
		if x.Value.Kind() != metrics.KindUint64 {
			return 0, false
		}
		total += x.Value.Uint64()
	}
	return total, true
}

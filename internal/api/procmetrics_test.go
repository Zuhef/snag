package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// promFamily is one parsed metric family of Prometheus text output.
type promFamily struct {
	help, typ string
	samples   map[string]float64 // sample name with labels -> value
}

// parseProm parses Prometheus text format 0.0.4 strictly enough to catch
// malformed output: every family has exactly one HELP and one TYPE line,
// before its samples, and no family name appears twice.
func parseProm(t *testing.T, text string) map[string]*promFamily {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Fatal("output does not end with a newline")
	}
	fams := map[string]*promFamily{}
	var cur string
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			f := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
			if len(f) != 2 || f[1] == "" {
				t.Fatalf("line %d: bad HELP %q", i+1, line)
			}
			if seen[f[0]] {
				t.Fatalf("line %d: family %s appears twice", i+1, f[0])
			}
			seen[f[0]] = true
			cur = f[0]
			fams[cur] = &promFamily{help: f[1], samples: map[string]float64{}}
		case strings.HasPrefix(line, "# TYPE "):
			f := strings.Fields(strings.TrimPrefix(line, "# TYPE "))
			if len(f) != 2 || f[0] != cur || fams[cur].typ != "" {
				t.Fatalf("line %d: TYPE %q does not follow its HELP (family %q)", i+1, line, cur)
			}
			switch f[1] {
			case "counter", "gauge", "histogram", "summary", "untyped":
			default:
				t.Fatalf("line %d: bad type %q", i+1, f[1])
			}
			fams[cur].typ = f[1]
		case line == "" || strings.HasPrefix(line, "#"):
			t.Fatalf("line %d: unexpected %q", i+1, line)
		default:
			sp := strings.LastIndexByte(line, ' ')
			if sp <= 0 {
				t.Fatalf("line %d: bad sample %q", i+1, line)
			}
			name, val := line[:sp], line[sp+1:]
			base := name
			if j := strings.IndexByte(base, '{'); j >= 0 {
				base = base[:j]
			}
			fam := fams[cur]
			if fam == nil || fam.typ == "" || !(base == cur || strings.HasPrefix(base, cur+"_")) {
				t.Fatalf("line %d: sample %q outside its family %q", i+1, line, cur)
			}
			v, err := strconv.ParseFloat(val, 64)
			if err != nil {
				t.Fatalf("line %d: bad value %q", i+1, val)
			}
			if _, dup := fam.samples[name]; dup {
				t.Fatalf("line %d: duplicate sample %q", i+1, name)
			}
			fam.samples[name] = v
		}
	}
	return fams
}

func TestMetricsProcess(t *testing.T) {
	h := newHarness(t)
	scrape := func() map[string]*promFamily {
		r := h.do(http.MethodGet, "/metrics", nil)
		expect(t, r, http.StatusOK)
		return parseProm(t, string(r.body))
	}
	fams := scrape()

	gauge := func(name string) float64 {
		t.Helper()
		f := fams[name]
		if f == nil {
			t.Fatalf("%s missing", name)
		}
		if f.typ != "gauge" {
			t.Errorf("%s type %q, want gauge", name, f.typ)
		}
		v, ok := f.samples[name]
		if !ok || len(f.samples) != 1 {
			t.Fatalf("%s samples %v", name, f.samples)
		}
		return v
	}
	if v := gauge("go_goroutines"); v < 1 {
		t.Errorf("go_goroutines = %v", v)
	}
	if v := gauge("go_memstats_heap_inuse_bytes"); v <= 0 {
		t.Errorf("go_memstats_heap_inuse_bytes = %v", v)
	}
	start := gauge("process_start_time_seconds")
	now := float64(time.Now().UnixNano()) / 1e9
	if start <= 0 || start > now || start < now-24*3600 {
		t.Errorf("process_start_time_seconds = %v (now %v)", start, now)
	}
	if runtime.GOOS == "linux" {
		if v := gauge("process_open_fds"); v < 3 || v != float64(int64(v)) {
			t.Errorf("process_open_fds = %v", v)
		}
		if v := gauge("process_resident_memory_bytes"); v < 1<<20 {
			t.Errorf("process_resident_memory_bytes = %v", v)
		}
	} else {
		for _, n := range []string{"process_open_fds", "process_resident_memory_bytes"} {
			if fams[n] != nil {
				t.Errorf("%s served on %s", n, runtime.GOOS)
			}
		}
	}
	// The snag statistics are still there, before the process metrics.
	if fams["snag_requests_total"] == nil || fams["snag_events_total"] == nil {
		t.Error("snag_* metrics missing")
	}

	// The start time does not move between scrapes.
	fams = scrape()
	if v := gauge("process_start_time_seconds"); v != start {
		t.Errorf("process_start_time_seconds moved from %v to %v", start, v)
	}
}

// The process metrics alone are well-formed and never collide with the
// snag_ families.
func TestWriteProcessMetrics(t *testing.T) {
	var b strings.Builder
	writeProcessMetrics(&b)
	fams := parseProm(t, b.String())
	for name := range fams {
		if strings.HasPrefix(name, "snag_") {
			t.Errorf("process metric %s uses the snag_ prefix", name)
		}
	}
	if len(fams) < 3 {
		t.Errorf("only %d families: %s", len(fams), b.String())
	}
}

func BenchmarkWriteProcessMetrics(b *testing.B) {
	var sb strings.Builder
	for b.Loop() {
		sb.Reset()
		writeProcessMetrics(&sb)
	}
}

// BenchmarkHandleMetrics measures a whole /metrics response (bus
// statistics for 8 proxies and 16 rules, plus the process metrics), with
// the process holding only its own descriptors and with 4096 more open,
// since process_open_fds reads /proc/self/fd.
func BenchmarkHandleMetrics(b *testing.B) {
	cfg, err := rules.Load([]byte("version: 1\nseed: 7\n"))
	if err != nil {
		b.Fatal(err)
	}
	eng, err := engine.New(cfg, engine.Options{})
	if err != nil {
		b.Fatal(err)
	}
	defer eng.Close()
	srv, err := New(eng, Options{Listen: "127.0.0.1:0", Token: testToken})
	if err != nil {
		b.Fatal(err)
	}
	actions := []string{"latency", "abort", "delay", "drop"}
	for i := range 2000 {
		eng.Bus().Publish(events.Event{
			Kind: events.KindFault, Proxy: "p" + strconv.Itoa(i%8), Rule: "r" + strconv.Itoa(i%16),
			Action: actions[i%4], ReqID: uint64(i + 1), DurMS: float64(i % 300),
			Applied: []events.Applied{{Rule: "r" + strconv.Itoa(i%16), Action: actions[i%4]}},
		})
	}
	run := func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		b.ReportAllocs()
		for b.Loop() {
			w := httptest.NewRecorder()
			srv.handleMetrics(w, req)
			if w.Code != http.StatusOK {
				b.Fatalf("status %d", w.Code)
			}
		}
	}
	b.Run("fds=own", run)
	b.Run("fds=+4096", func(b *testing.B) {
		var files []*os.File
		defer func() {
			for _, f := range files {
				f.Close()
			}
		}()
		for range 4096 {
			f, err := os.Open(os.DevNull)
			if err != nil {
				b.Skipf("open: %v (descriptor limit?)", err)
			}
			files = append(files, f)
		}
		run(b)
	})
}

package api

import (
	"net/http"
	"runtime"
	"strings"
	"testing"
)

// A YAML body with more values than the decoder accepts is refused before
// any YAML parse builds its node tree: yaml.v3 keeps about 200 bytes per
// node, and the handlers parse a body up to three times, so a 1 MiB body
// of "1," items would otherwise cost hundreds of megabytes per request.
// Not parallel: it measures the process's allocations.
func TestYAMLNodeTreeBoundedBeforeParse(t *testing.T) {
	h := newHarness(t)
	yml := withHeader("Content-Type", "application/yaml")
	body := "rules: [" + strings.Repeat("1,", MaxBodyBytes/2-10) + "1]"
	rule := "name: big\nproxy: \"*\"\nactions: [" + strings.Repeat("1,", MaxBodyBytes/2-40) + "1]"
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/validate", body},
		{http.MethodPost, "/v1/validate", rule},
		{http.MethodPut, "/v1/config", body},
		{http.MethodPost, "/v1/rules", rule},
	} {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		r := h.do(c.method, c.path, c.body, yml)
		runtime.ReadMemStats(&m1)
		if !strings.Contains(string(r.body), "document too large") {
			b := r.body
			if len(b) > 200 {
				b = b[:200]
			}
			t.Errorf("%s %s: status %d, body %s; want a document too large error", c.method, c.path, r.status, b)
		}
		if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 32<<20 {
			t.Errorf("%s %s: a %d-byte body allocated %d MiB", c.method, c.path, len(c.body), alloc>>20)
		}
	}
}

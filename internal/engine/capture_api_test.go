package engine_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zuhef/snag/internal/engine"
)

// TestAPICaptureMutationsRunTwice runs every capture mutation on two
// engines, one of which must read its fixture again first, so the
// mutation runs twice there; the answers (but for their status times) and
// the committed configs must be the same.
func TestAPICaptureMutationsRunTwice(t *testing.T) {
	steps := []struct{ method, path, ct, body string }{
		{"POST", "/v1/captures", js, `{"name":"c","proxy":"web"}`},
		{"POST", "/v1/captures", yml, "name: d\nproxy: '*'\nredact: {params: [Code]}\n"},
		{"PUT", "/v1/captures/c", js, `{"proxy":"*","bodies":true}`},
		{"PATCH", "/v1/captures/c", js, `{"redact":{"headers":["X-A"]},"max_entries":7}`},
		{"POST", "/v1/captures/c/disable", "", ""},
		{"POST", "/v1/captures/c/enable", "", ""},
		{"DELETE", "/v1/captures/d", "", ""},
	}
	specOf := func(body string) map[string]any {
		var m map[string]any
		if body != "" {
			if err := json.Unmarshal([]byte(body), &m); err != nil {
				t.Fatalf("%s: %v", body, err)
			}
			delete(m, "status")
		}
		return m
	}
	plain, forced := newAPIHarness(t), newAPIHarness(t)
	forcedReads := engine.CountFileReads(forced.eng)
	for _, s := range steps {
		engine.ForgetFiles(forced.eng)
		before := forcedReads.Load()
		code, body := plain.do(s.method, s.path, s.ct, s.body)
		fcode, fbody := forced.do(s.method, s.path, s.ct, s.body)
		if code >= 300 || code != fcode || !reflect.DeepEqual(specOf(body), specOf(fbody)) {
			t.Fatalf("%s %s: %d %s; run twice: %d %s", s.method, s.path, code, body, fcode, fbody)
		}
		if forcedReads.Load() == before {
			t.Fatalf("%s %s: no read on the forced engine", s.method, s.path)
		}
		_, cfg := plain.do("GET", "/v1/config", "", "")
		if _, fcfg := forced.do("GET", "/v1/config", "", ""); cfg != fcfg {
			t.Fatalf("%s %s: committed\n%s\nrun twice\n%s", s.method, s.path, cfg, fcfg)
		}
	}
}

package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
)

// jsonArray returns {"a":[0,0,...]} with n elements.
func jsonArray(n int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"a":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('0')
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

func jsonUpstream(t *testing.T, body []byte) string {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	t.Cleanup(up.Close)
	return up.Listener.Addr().String()
}

// TestJSONMutateValueBudget: decoding JSON into a generic tree costs tens
// of bytes of heap per value, so a body under the 8 MiB byte cap can still
// cost hundreds of MiB. A body with more values than the budget passes
// through unmodified with an error event, and the actions after
// json_mutate still apply.
func TestJSONMutateValueBudget(t *testing.T) {
	big := jsonArray(300_000)
	hs := newHarness(t, jsonUpstream(t, big), `
  - {name: mut, proxy: web, actions: [{json_mutate: {set: {A: 1}}}, {truncate: {bytes: 10, fix_length: true}}]}
`)
	_, b := mustGet(t, hs, "/")
	if !bytes.Equal(b, big[:10]) {
		t.Fatalf("body %q, want the unmodified body truncated to 10 bytes", b[:min(len(b), 40)])
	}
	errs := hs.rec.errors()
	if len(errs) != 1 || !strings.Contains(errs[0].Detail, "too many JSON values") || !strings.Contains(errs[0].Detail, "not mutated") {
		t.Fatalf("errors %+v", errs)
	}
	e := hs.rec.waitTerminals(t, 1)[0]
	if e.Kind != events.KindFault || e.Action != "truncate" {
		t.Fatalf("terminal %+v", e)
	}
}

// fillJSONGate takes every slot of jsonGate and returns a func releasing
// them.
func fillJSONGate(t *testing.T) func() {
	t.Helper()
	for range cap(jsonGate) {
		jsonGate <- struct{}{}
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			for range cap(jsonGate) {
				<-jsonGate
			}
		})
	}
	t.Cleanup(release)
	return release
}

// TestJSONMutateGate: large documents are decoded under a process-wide
// gate, so concurrent responses cannot multiply the decoding cost without
// bound. A waiting request is released when its client goes away, and
// small documents never wait.
func TestJSONMutateGate(t *testing.T) {
	large := jsonArray(jsonGateValues)
	small := jsonArray(100)
	// Few values, but a large decoded string and re-encoded copy.
	bigString := []byte(`{"s":"` + strings.Repeat("x", jsonGateBytes) + `"}`)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/small":
			w.Write(small)
			return
		case "/string":
			w.Write(bigString)
			return
		}
		w.Write(large)
	}))
	t.Cleanup(up.Close)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: mut, proxy: web, actions: [{json_mutate: {set: {A: 1}}}]}
`)
	release := fillJSONGate(t)

	// Small documents bypass the gate.
	_, b := mustGet(t, hs, "/small")
	if !bytes.HasPrefix(b, []byte(`{"A":1,`)) {
		t.Fatalf("small body not mutated while the gate is full: %q", b[:min(len(b), 40)])
	}

	// Large documents (by values or by size) wait; their client giving up
	// releases the handler.
	for i, p := range []string{"/large", "/string"} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, "GET", hs.url(p), nil)
		resp, err := hs.client.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: mutation answered (%d) while the gate was full", p, resp.StatusCode)
		}
		evs := hs.rec.waitTerminals(t, i+2)
		if e := evs[i+1]; e.Detail != "client gone" || e.Bytes != 0 || e.Kind == events.KindFault {
			t.Fatalf("%s: abandoned request: %+v", p, e)
		}
	}

	// Once a slot is free, the next large document is mutated.
	release()
	_, b = mustGet(t, hs, "/large")
	if !bytes.HasPrefix(b, []byte(`{"A":1,`)) {
		t.Fatalf("large body not mutated: %q", b[:min(len(b), 40)])
	}
	if len(jsonGate) != 0 {
		t.Fatalf("gate holds %d slots after the requests finished", len(jsonGate))
	}
}

// TestCountJSONValuesUpperBound: the pre-scan count is never lower than
// the number of values and object keys the decoder allocates.
func TestCountJSONValuesUpperBound(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var gen func(depth int) any
	gen = func(depth int) any {
		switch k := rng.IntN(7); {
		case k == 0 && depth < 5:
			arr := make([]any, rng.IntN(5))
			for i := range arr {
				arr[i] = gen(depth + 1)
			}
			return arr
		case k == 1 && depth < 5:
			m := map[string]any{}
			for range rng.IntN(5) {
				m[`k"\,:[{`+strconv.Itoa(rng.IntN(100))] = gen(depth + 1)
			}
			return m
		case k == 2:
			return `s,:[{"\` + strconv.Itoa(rng.IntN(10))
		case k == 3:
			return rng.Float64()
		case k == 4:
			return nil
		default:
			return rng.IntN(2) == 0
		}
	}
	var nodes func(v any) int
	nodes = func(v any) int {
		n := 1
		switch v := v.(type) {
		case []any:
			for _, e := range v {
				n += nodes(e)
			}
		case map[string]any:
			for _, e := range v {
				n += 1 + nodes(e) // key and value
			}
		}
		return n
	}
	for i := range 2000 {
		doc := gen(0)
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var back any
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		want := nodes(back)
		if _, isMap := back.(map[string]any); !isMap {
			if _, isArr := back.([]any); !isArr {
				want = 1
			}
		}
		got, ok := countJSONValues(b, 1<<30)
		if !ok || got < want {
			t.Fatalf("doc %d %s: count %d < %d nodes", i, b, got, want)
		}
	}
	if _, ok := countJSONValues(jsonArray(10), 5); ok {
		t.Fatal("count over the limit reported ok")
	}
	if n, ok := countJSONValues([]byte(`"a,b:[{\"\\"`), 5); !ok || n != 1 {
		t.Fatalf("string with escapes: %d %v", n, ok)
	}
}

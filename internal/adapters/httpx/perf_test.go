package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// TestResponseCopyBufferReused checks that proxying a response does not
// allocate a fresh copy buffer per request. Without a BufferPool,
// httputil.ReverseProxy allocates 32 KiB for every response body, which
// dominated the allocation profile of the no-rule path. The bound is per
// request and covers the client, the upstream and the proxy, all in this
// process; it leaves room for sync.Pool dropping buffers under -race.
func TestResponseCopyBufferReused(t *testing.T) {
	body := strings.Repeat("x", 585)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), "", harnessOpts{wrapL4: true})
	get := func() {
		resp, err := hs.client.Get(hs.url("/bench"))
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != int64(len(body)) || resp.StatusCode != 200 {
			t.Fatalf("status %d, %d bytes, err %v", resp.StatusCode, n, err)
		}
	}
	for range 200 {
		get()
	}
	const reqs = 2000
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range reqs {
		get()
	}
	runtime.ReadMemStats(&after)
	perReq := (after.TotalAlloc - before.TotalAlloc) / reqs
	t.Logf("%d bytes allocated per request (client, upstream and proxy)", perReq)
	if perReq >= 40<<10 {
		t.Errorf("%d bytes allocated per proxied request; the response copy buffer is not reused", perReq)
	}
}

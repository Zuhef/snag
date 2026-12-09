package grpcx

import (
	"bytes"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// TestStalledClientBoundsUpstreamBuffering opens several server-streaming
// calls from a client that never grants the proxy any flow-control window
// and checks how much the upstream manages to send: everything it sends is
// held in snag's memory, so it must stay near upstreamStreamWindow per
// call (it used to be the transport default of 4 MiB per call).
func TestStalledClientBoundsUpstreamBuffering(t *testing.T) {
	const streams = 8
	var sent atomic.Int64
	chunk := bytes.Repeat([]byte{'x'}, 64<<10)
	addr := stdUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		if r.URL.Path == "/test.Echo/Quick" {
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			_, _ = w.Write(chunk)
			return
		}
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
			sent.Add(int64(len(chunk)))
		}
	}))
	hs := newHarness(t, addr, "")

	// A client that advertises a 1-byte stream window and never reads the
	// bodies, so it never sends WINDOW_UPDATE.
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &p, HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: 1}}
	defer tr.CloseIdleConnections()
	ctx := testCtx(t)
	for i := 0; i < streams; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+hs.addr+"/test.Echo/Stream", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		defer res.Body.Close()
	}

	// Wait until the upstream cannot send any more.
	last, stable := int64(-1), 0
	for deadline := time.Now().Add(15 * time.Second); stable < 4 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		if n := sent.Load(); n == last {
			stable++
		} else {
			last, stable = n, 0
		}
	}
	// Per call: the upstream stream window, the relay's copy buffer, one
	// chunk the upstream may have finished writing, plus slack for the
	// HTTP/2 server's own write buffers.
	limit := int64(streams * (upstreamStreamWindow + copyBufferBytes + len(chunk) + 64<<10))
	n := sent.Load()
	t.Logf("upstream sent %d KiB over %d stalled calls", n>>10, streams)
	if n < streams*int64(len(chunk)) {
		t.Fatalf("upstream sent only %d KiB over %d calls: the calls did not stream", n>>10, streams)
	}
	if n > limit {
		t.Fatalf("upstream sent %d KiB to a stalled client over %d calls, want <= %d KiB", n>>10, streams, limit>>10)
	}

	// The stalled calls share the upstream connection with everyone else;
	// another client's call must still complete.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+hs.addr+"/test.Echo/Quick", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	res, err := h2cClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || len(b) != len(chunk) || res.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("other client: %d bytes, err %v, grpc-status %q", len(b), err, res.Trailer.Get("Grpc-Status"))
	}
}

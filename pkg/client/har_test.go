package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wholeHAR = `{"log":{"version":"1.2","creator":{"name":"snag","version":"x"},"entries":[]}}` + "\n"

// harStub serves GET /v1/captures/api/har with write and counts every
// other request.
func harStub(t *testing.T, write func(w http.ResponseWriter)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var others atomic.Int32
	srv := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/captures/api/har" {
			others.Add(1)
			return
		}
		write(w)
	})
	return srv, &others
}

func download(t *testing.T, url string, opts ...Option) (uint64, string, error) {
	t.Helper()
	c, err := New(url, unitToken, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var buf bytes.Buffer
	seq, err := c.DownloadHAR(context.Background(), "api", &buf)
	return seq, buf.String(), err
}

// TestDownloadHARChecks: DownloadHAR returns the seq header of a whole
// document only; a document cut off, without its end, over the limit or
// without a seq header is an error with seq 0, and nothing else is
// requested (no clear).
func TestDownloadHARChecks(t *testing.T) {
	whole := func(seq string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			if seq != "" {
				w.Header().Set("X-Snag-Capture-Seq", seq)
			}
			_, _ = w.Write([]byte(wholeHAR))
		}
	}
	srv, others := harStub(t, whole("7"))
	if seq, got, err := download(t, srv.URL); err != nil || seq != 7 || got != wholeHAR {
		t.Fatalf("whole: %d %q %v", seq, got, err)
	}
	if seq, _, err := download(t, srv.URL, WithMaxHARBytes(int64(len(wholeHAR)))); err != nil || seq != 7 {
		t.Fatalf("at the limit: %d %v", seq, err)
	}
	if seq, _, err := download(t, srv.URL, WithMaxHARBytes(int64(len(wholeHAR)-1))); err == nil || seq != 0 || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("over the limit: %d %v", seq, err)
	}
	if seq, got, err := download(t, srv.URL, WithMaxHARBytes(math.MaxInt64)); err != nil || seq != 7 || got != wholeHAR {
		t.Fatalf("no practical limit: %d %q %v", seq, got, err)
	}
	// A server that keeps sending is not read past the limit.
	stopped := make(chan bool, 1)
	endless := stubServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Snag-Capture-Seq", "7")
		_, _ = w.Write([]byte(wholeHAR))
		http.NewResponseController(w).Flush()
		select {
		case <-r.Context().Done():
			stopped <- true
		case <-time.After(3 * time.Second):
			stopped <- false
		}
	})
	if _, _, err := download(t, endless.URL, WithMaxHARBytes(int64(len(wholeHAR)-1))); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("endless: %v", err)
	}
	if !<-stopped {
		t.Fatal("the client read on past the limit")
	}
	for name, write := range map[string]func(http.ResponseWriter){
		"no seq":  whole(""),
		"bad seq": whole("x"),
		"no end": func(w http.ResponseWriter) {
			w.Header().Set("X-Snag-Capture-Seq", "7")
			_, _ = w.Write([]byte(`{"log":{"version":"1.2","entries":[`))
		},
		"cut off": func(w http.ResponseWriter) {
			w.Header().Set("X-Snag-Capture-Seq", "7")
			_, _ = w.Write([]byte(strings.TrimSuffix(wholeHAR, "]}}\n")))
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		},
	} {
		srv, _ := harStub(t, write)
		if seq, _, err := download(t, srv.URL); err == nil || seq != 0 {
			t.Errorf("%s: %d %v", name, seq, err)
		}
	}
	if others.Load() != 0 {
		t.Fatalf("%d other requests", others.Load())
	}
}

// TestDownloadHARNoRESTTimeout: a download is bounded by its context, not
// by the REST timeout; a busy server's 503 carries its Retry-After.
func TestDownloadHARNoRESTTimeout(t *testing.T) {
	srv, _ := harStub(t, func(w http.ResponseWriter) {
		w.Header().Set("X-Snag-Capture-Seq", "1")
		_, _ = w.Write([]byte(wholeHAR[:10]))
		http.NewResponseController(w).Flush()
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(wholeHAR[10:]))
	})
	if seq, _, err := download(t, srv.URL, WithTimeout(50*time.Millisecond)); err != nil || seq != 1 {
		t.Fatalf("slow download: %d %v", seq, err)
	}
	c, err := New(srv.URL, unitToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.DownloadHAR(ctx, "api", &bytes.Buffer{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("context deadline: %v", err)
	}

	busy, _ := harStub(t, func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"another capture download is in progress; retry later"}`))
	})
	var ae *APIError
	if _, _, err := download(t, busy.URL); !errors.As(err, &ae) || ae.Status != http.StatusServiceUnavailable || ae.RetryAfter != 5*time.Second {
		t.Fatalf("busy: %v", err)
	}
}

// TestDecodeStrictness: State and Snapshot ignore members they do not
// know, so clients built before a member was added keep decoding them;
// Config does not.
func TestDecodeStrictness(t *testing.T) {
	doc := []byte(`{"version":1,"later":[]}`)
	if err := json.Unmarshal(doc, &State{}); err != nil {
		t.Fatalf("State: %v", err)
	}
	if err := json.Unmarshal(doc, &Snapshot{}); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if err := json.Unmarshal(doc, &Config{}); err == nil || !strings.Contains(err.Error(), "later") {
		t.Fatalf("Config: %v", err)
	}
}

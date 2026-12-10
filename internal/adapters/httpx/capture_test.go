package httpx

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// captureText is a 414-byte ASCII body, the size seen in the original
// report (truncate fraction 0.5 cuts it to 207 bytes).
var captureText = func() []byte {
	b := make([]byte, 0, 414)
	for i := 0; len(b) < 414; i++ {
		b = append(b, "abcdefghijklmnopqrstuvwxyz0123456789"[i%36])
	}
	return b
}()

// captureUTF8 is 414 bytes of a 3-byte rune: a cut at 100 bytes or a
// capture cap of 64 splits a rune, so that side is not valid UTF-8 and the
// BodyDiff falls back to base64 for both sides.
var captureUTF8 = bytes.Repeat([]byte("\u20ac"), 138)

const captureJSON = `{"msg":"hello world","n":1,"list":[1,2,3],"pad":"` +
	"ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp" + `"}`

func gzipBytes(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	// Stored (uncompressed) blocks keep the encoded body longer than the
	// cuts used below.
	zw, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

// captureUpstream serves fixed bodies:
//
//	/cl/...      captureText with Content-Length
//	/chunked/... captureText in two flushed parts (chunked)
//	/json/...    captureJSON with Content-Length
//	/jsonch/...  captureJSON chunked
//	/gz/...      gzip(captureText) with Content-Length and Content-Encoding
//	/gzjson/...  gzip(captureJSON), JSON content type
//	/utf8/...    captureUTF8 with Content-Length
//	/huge/...    MaxMutateBytes+1 MiB of text, Content-Length
func captureUpstream(t *testing.T, gz, gzJSON, huge []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[0]
		switch first {
		case "cl":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(captureText)))
			w.Write(captureText)
		case "utf8":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", strconv.Itoa(len(captureUTF8)))
			w.Write(captureUTF8)
		case "chunked":
			w.Header().Set("Content-Type", "text/plain")
			half := len(captureText) / 2
			w.Write(captureText[:half])
			http.NewResponseController(w).Flush()
			w.Write(captureText[half:])
		case "json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(captureJSON)))
			io.WriteString(w, captureJSON)
		case "jsonch":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, captureJSON[:10])
			http.NewResponseController(w).Flush()
			io.WriteString(w, captureJSON[10:])
		case "gz":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(len(gz)))
			w.Write(gz)
		case "gzjson":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(len(gzJSON)))
			w.Write(gzJSON)
		case "huge":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(huge)))
			w.Write(huge)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// decodeSide returns the bytes of one BodyDiff side.
func decodeSide(t *testing.T, d *events.BodyDiff, s string) []byte {
	t.Helper()
	if d.Encoding == "base64" {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("bad base64 %q: %v", s, err)
		}
		return b
	}
	if d.Encoding != "" {
		t.Fatalf("unknown encoding %q", d.Encoding)
	}
	return []byte(s)
}

func capped(b []byte, n int) []byte { return b[:min(len(b), n)] }

// TestCaptureBeforeAfterAllBodyActions checks, for every body-mutating
// HTTP action (truncate, corrupt_body, json_mutate) on every relay path
// (streamed, buffered, chunked, Content-Length, gzip), that Before is the
// original upstream body and After is exactly what the client received,
// each capped at log.max_body_bytes, with Truncated set iff a side hit
// the cap.
func TestCaptureBeforeAfterAllBodyActions(t *testing.T) {
	gz := gzipBytes(t, captureText)
	gzJSON := gzipBytes(t, []byte(captureJSON))
	huge := bytes.Repeat([]byte("h"), MaxMutateBytes+1<<20)
	up := captureUpstream(t, gz, gzJSON, huge)
	rulesYAML := `
  - {name: frac, proxy: web, match: {path: /*/frac}, actions: [{truncate: {fraction: 0.5}}]}
  - {name: fracfix, proxy: web, match: {path: /*/fracfix}, actions: [{truncate: {fraction: 0.5, fix_length: true}}]}
  - {name: bytes, proxy: web, match: {path: /*/bytes}, actions: [{truncate: {bytes: 100}}]}
  - {name: bytesfix, proxy: web, match: {path: /*/bytesfix}, actions: [{truncate: {bytes: 100, fix_length: true}}]}
  - {name: zero, proxy: web, match: {path: /*/zero}, actions: [{truncate: {bytes: 0}}]}
  - {name: noop, proxy: web, match: {path: /*/noop}, actions: [{truncate: {bytes: 5000}}]}
  - {name: corrupt, proxy: web, match: {path: /*/corrupt}, actions: [{corrupt_body: {percent_bytes: 100}}]}
  - {name: ctrunc, proxy: web, match: {path: /*/ctrunc}, actions: [{corrupt_body: {percent_bytes: 100}}, {truncate: {bytes: 100}}]}
  - {name: truncc, proxy: web, match: {path: /*/truncc}, actions: [{truncate: {bytes: 100}}, {corrupt_body: {percent_bytes: 100}}]}
  - {name: twotrunc, proxy: web, match: {path: /*/twotrunc}, actions: [{truncate: {bytes: 300}}, {truncate: {bytes: 100}}]}
  - {name: mutate, proxy: web, match: {path: /*/mutate}, actions: [{json_mutate: {set: {n: 2}, delete: [list]}}]}
  - {name: mtrunc, proxy: web, match: {path: /*/mtrunc}, actions: [{json_mutate: {set: {n: 2}}}, {truncate: {bytes: 20}}]}
  - {name: mfrac, proxy: web, match: {path: /*/mfrac}, actions: [{json_mutate: {set: {n: 2}}}, {truncate: {fraction: 0.5}}]}
  - {name: mcorrupt, proxy: web, match: {path: /*/mcorrupt}, actions: [{json_mutate: {set: {n: 2}}}, {corrupt_body: {percent_bytes: 100}}]}
`
	type tc struct {
		path    string
		orig    []byte // upstream wire body
		changed bool   // a body action took effect (BodyDiff expected)
		cut     bool   // client sees an unexpected EOF
		errEv   bool   // an error event is expected
	}
	cases := []tc{
		// Streamed: Content-Length known.
		{path: "/cl/frac", orig: captureText, changed: true, cut: true},
		{path: "/cl/fracfix", orig: captureText, changed: true},
		{path: "/cl/bytes", orig: captureText, changed: true, cut: true},
		{path: "/cl/bytesfix", orig: captureText, changed: true},
		{path: "/cl/zero", orig: captureText, changed: true, cut: true},
		{path: "/cl/noop", orig: captureText},
		{path: "/cl/corrupt", orig: captureText, changed: true},
		{path: "/cl/ctrunc", orig: captureText, changed: true, cut: true},
		{path: "/cl/truncc", orig: captureText, changed: true, cut: true},
		{path: "/cl/twotrunc", orig: captureText, changed: true, cut: true},
		// Chunked: bytes truncate streams (with a probe), fraction buffers.
		{path: "/chunked/frac", orig: captureText, changed: true, cut: true},
		{path: "/chunked/fracfix", orig: captureText, changed: true},
		{path: "/chunked/bytes", orig: captureText, changed: true, cut: true},
		{path: "/chunked/bytesfix", orig: captureText, changed: true},
		{path: "/chunked/zero", orig: captureText, changed: true, cut: true},
		{path: "/chunked/noop", orig: captureText},
		{path: "/chunked/corrupt", orig: captureText, changed: true},
		{path: "/chunked/ctrunc", orig: captureText, changed: true, cut: true},
		{path: "/chunked/truncc", orig: captureText, changed: true, cut: true},
		{path: "/chunked/twotrunc", orig: captureText, changed: true, cut: true},
		// Multibyte text split by the cut (and by the 64-byte cap).
		{path: "/utf8/bytes", orig: captureUTF8, changed: true, cut: true},
		{path: "/utf8/frac", orig: captureUTF8, changed: true, cut: true},
		// Buffered JSON.
		{path: "/json/mutate", orig: []byte(captureJSON), changed: true},
		{path: "/json/mtrunc", orig: []byte(captureJSON), changed: true, cut: true},
		{path: "/json/mfrac", orig: []byte(captureJSON), changed: true, cut: true},
		{path: "/json/mcorrupt", orig: []byte(captureJSON), changed: true},
		{path: "/jsonch/mutate", orig: []byte(captureJSON), changed: true},
		{path: "/jsonch/mtrunc", orig: []byte(captureJSON), changed: true, cut: true},
		// Encoded bodies: truncate and corrupt act on the wire bytes;
		// json_mutate is refused with an error event.
		{path: "/gz/bytes", orig: gz, changed: true, cut: true},
		{path: "/gz/bytesfix", orig: gz, changed: true},
		{path: "/gz/frac", orig: gz, changed: true, cut: true},
		{path: "/gz/corrupt", orig: gz, changed: true},
		{path: "/gzjson/mutate", orig: gzJSON, errEv: true},
	}
	for _, maxBytes := range []int{4096, 300, 64} {
		t.Run("cap"+strconv.Itoa(maxBytes), func(t *testing.T) {
			hs := newHarness(t, up.Listener.Addr().String(), rulesYAML, harnessOpts{log: rulesLog(true, maxBytes)})
			for i, c := range cases {
				t.Run(strings.ReplaceAll(strings.TrimPrefix(c.path, "/"), "/", "_"), func(t *testing.T) {
					resp, got, err := get(t, hs, c.path)
					if c.cut {
						if !errors.Is(err, io.ErrUnexpectedEOF) {
							t.Fatalf("err = %v, want unexpected EOF", err)
						}
					} else if err != nil {
						t.Fatalf("GET: %v", err)
					}
					if resp.StatusCode != 200 {
						t.Fatalf("status %d", resp.StatusCode)
					}
					e := hs.rec.waitTerminals(t, i+1)[i]
					if e.Path != c.path {
						t.Fatalf("event for %s, want %s", e.Path, c.path)
					}
					if e.Bytes != int64(len(got)) {
						t.Fatalf("event Bytes %d, client got %d", e.Bytes, len(got))
					}
					if !c.changed {
						if e.Body != nil || e.Kind != events.KindPass {
							t.Fatalf("unchanged body: kind %s body %+v", e.Kind, e.Body)
						}
						if !bytes.Equal(got, c.orig) {
							t.Fatalf("unchanged body differs: %d bytes", len(got))
						}
						return
					}
					if e.Kind != events.KindFault || e.Body == nil {
						t.Fatalf("event %+v", e)
					}
					if bytes.Equal(got, c.orig) {
						t.Fatal("client got the original body")
					}
					d := e.Body
					before, after := decodeSide(t, d, d.Before), decodeSide(t, d, d.After)
					wantBefore, wantAfter := capped(c.orig, maxBytes), capped(got, maxBytes)
					if !bytes.Equal(before, wantBefore) {
						t.Errorf("Before: %d bytes %q\nwant %d bytes (original body %d bytes, client got %d)",
							len(before), capped(before, 80), len(wantBefore), len(c.orig), len(got))
					}
					if !bytes.Equal(after, wantAfter) {
						t.Errorf("After: %d bytes, want %d (client bytes)", len(after), len(wantAfter))
					}
					if wantTrunc := len(c.orig) > maxBytes || len(got) > maxBytes; d.Truncated != wantTrunc {
						t.Errorf("Truncated = %v, want %v (orig %d, got %d, cap %d)", d.Truncated, wantTrunc, len(c.orig), len(got), maxBytes)
					}
					wantText := utf8.Valid(wantBefore) && utf8.Valid(wantAfter)
					if (d.Encoding == "") != wantText {
						t.Errorf("Encoding %q, want text=%v", d.Encoding, wantText)
					}
				})
			}
			errs := hs.rec.errors()
			if len(errs) != 1 || errs[0].Path != "/gzjson/mutate" || !strings.Contains(errs[0].Detail, "encoded body not mutated") {
				t.Fatalf("error events %+v", errs)
			}
		})
	}

	// Over the mutation cap: a buffering action passes the body through
	// unmodified with an error event and no capture; a streaming truncate
	// still applies and its capture stays bounded.
	t.Run("over_mutation_cap", func(t *testing.T) {
		hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: cut, proxy: web, match: {path: /huge/bytes}, actions: [{truncate: {bytes: 100}}]}
`, harnessOpts{log: rulesLog(true, 64)})
		_, got, err := get(t, hs, "/huge/bytes")
		if !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got, huge[:100]) {
			t.Fatalf("got %d bytes, err %v", len(got), err)
		}
		e := hs.rec.waitTerminals(t, 1)[0]
		if e.Body == nil || e.Body.Before != string(huge[:64]) || e.Body.After != string(huge[:64]) || !e.Body.Truncated {
			t.Fatalf("capture %+v", e.Body)
		}
		if errs := hs.rec.errors(); len(errs) != 0 {
			t.Fatalf("error events %+v", errs)
		}
	})
}

// TestCaptureOverMutationCapJSON: a buffered json_mutate over the 8 MiB
// cap passes the body through, emits an error event and records no
// BodyDiff, with capture on.
func TestCaptureOverMutationCapJSON(t *testing.T) {
	big := append(append([]byte(`{"pad":"`), bytes.Repeat([]byte("p"), MaxMutateBytes)...), []byte(`"}`)...)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/cl" {
			w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		}
		w.Write(big[:100])
		http.NewResponseController(w).Flush()
		w.Write(big[100:])
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: mut, proxy: web, actions: [{json_mutate: {set: {pad: x}}}, {corrupt_body: {percent_bytes: 0}}]}
`, harnessOpts{log: rulesLog(true, 64)})
	for i, p := range []string{"/cl", "/chunked"} {
		_, b := mustGet(t, hs, p)
		if !bytes.Equal(b, big) {
			t.Fatalf("%s: over-cap body changed", p)
		}
		e := hs.rec.waitTerminals(t, i+1)[i]
		if e.Kind != events.KindPass || e.Body != nil || e.Bytes != int64(len(big)) {
			t.Fatalf("%s: event %+v", p, e)
		}
	}
	if errs := hs.rec.errors(); len(errs) != 2 || !strings.Contains(errs[1].Detail, "not mutated") {
		t.Fatalf("errors %+v", errs)
	}
}

// TestCaptureStalledUpstreamAfterCut: filling the Before capture past a
// truncate cut must not hold the client hostage to an upstream that
// stalls, and an upstream that stalls or dies past the cut is not an
// upstream error the client saw. The client still sees the cut promptly,
// Before holds what the upstream did send (flagged Truncated) and no
// error event is emitted.
func TestCaptureStalledUpstreamAfterCut(t *testing.T) {
	sent := bytes.Repeat([]byte("s"), 300)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path != "/chunked" {
			w.Header().Set("Content-Length", "1000")
		}
		w.Write(sent)
		http.NewResponseController(w).Flush()
		if r.URL.Path == "/die" {
			// The upstream dies before its declared length, while snag
			// reads ahead for the capture only.
			if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
				c.Close()
			}
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	defer close(release)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: cut, proxy: web, actions: [{truncate: {bytes: 100}}]}
`, harnessOpts{log: rulesLog(true, 4096)})
	for i, p := range []string{"/cl", "/chunked", "/die"} {
		t0 := time.Now()
		_, got, err := get(t, hs, p)
		if el := time.Since(t0); el > 3*time.Second {
			t.Fatalf("%s: client waited %v for the cut", p, el)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got, sent[:100]) {
			t.Fatalf("%s: got %d bytes, err %v", p, len(got), err)
		}
		e := hs.rec.waitTerminals(t, i+1)[i]
		if e.Kind != events.KindFault || e.Body == nil {
			t.Fatalf("%s: event %+v", p, e)
		}
		if e.Body.Before != string(sent) || e.Body.After != string(sent[:100]) || !e.Body.Truncated {
			t.Fatalf("%s: capture before %d after %d truncated %v", p, len(e.Body.Before), len(e.Body.After), e.Body.Truncated)
		}
		if strings.Contains(e.Detail, "upstream error") {
			t.Fatalf("%s: detail %q", p, e.Detail)
		}
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// srcCounter counts the bytes read from a fake upstream body.
type srcCounter struct {
	r io.Reader
	n int64
}

func (c *srcCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *srcCounter) Close() error { return nil }

// TestStreamedTruncateUpstreamReads pins how much of the upstream body a
// streamed truncate consumes: with capture off nothing past the cut (plus
// the one-byte probe when the length is unknown); with capture on only
// enough to fill the Before capture (one byte more when the length is
// unknown, to learn whether the capture is complete).
func TestStreamedTruncateUpstreamReads(t *testing.T) {
	body := bytes.Repeat([]byte("u"), 10_000)
	for _, c := range []struct {
		name     string
		capture  int
		length   int64
		wantRead int64
	}{
		{"off_known", 0, 10_000, 100},
		{"off_unknown", 0, -1, 101},
		{"on_known", 500, 10_000, 500},
		{"on_unknown", 500, -1, 501},
		{"on_cap_below_cut", 50, 10_000, 100},
		{"on_known_short", 20_000, 10_000, 10_000},
		{"on_unknown_short", 20_000, -1, 10_000},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := &srcCounter{r: bytes.NewReader(body)}
			h, err := New(testEnv("127.0.0.1:1"))
			if err != nil {
				t.Fatal(err)
			}
			defer h.Shutdown(t.Context())
			hh := h.(*handler)
			st := &reqState{ctx: t.Context(), capture: c.capture}
			n := int64(100)
			s := &step{kind: "truncate"}
			s.act.Truncate = &rules.TruncateAction{Bytes: &n}
			resp := &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: c.length, Body: src}
			st.bodyOps = []*step{s}
			r, err := hh.mutateBody(st, resp)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || len(got) != 100 {
				t.Fatalf("read %d bytes, err %v", len(got), err)
			}
			if src.n != c.wantRead {
				t.Fatalf("upstream bytes read %d, want %d", src.n, c.wantRead)
			}
			if c.capture > 0 {
				wantBefore := min(c.capture, len(body))
				if len(st.before.buf) != wantBefore || st.before.truncated != (len(body) > c.capture) {
					t.Fatalf("before %d bytes truncated %v", len(st.before.buf), st.before.truncated)
				}
				if len(st.after.buf) != min(c.capture, 100) || st.after.truncated != (100 > c.capture) {
					t.Fatalf("after %d bytes truncated %v", len(st.after.buf), st.after.truncated)
				}
			}
		})
	}
}

// TestStreamedTruncateProbeNotCorrupted: on a body of unknown length a
// streamed truncate reads one byte past the cut to learn whether the body
// continues. That byte never reaches the client, so corrupt_body below the
// truncate must not count (or flip) it: the note reports exactly the
// flips the client received, and Applied lists corrupt_body only when one
// of them was delivered.
func TestStreamedTruncateProbeNotCorrupted(t *testing.T) {
	up := captureUpstream(t, nil, nil, nil)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: ct, proxy: web, match: {path: /chunked/ct}, actions: [{corrupt_body: {percent_bytes: 100}}, {truncate: {bytes: 100}}]}
  - {name: ct0, proxy: web, match: {path: /chunked/ct0}, actions: [{corrupt_body: {percent_bytes: 100}}, {truncate: {bytes: 0}}]}
  - {name: ctt, proxy: web, match: {path: /chunked/ctt}, actions: [{truncate: {bytes: 300}}, {corrupt_body: {percent_bytes: 100}}, {truncate: {bytes: 100}}]}
`, harnessOpts{log: rulesLog(true, 4096)})
	for i, c := range []struct {
		path    string
		n       int
		applied string
		note    string
	}{
		{"/chunked/ct", 100, "corrupt_body,truncate", "corrupt_body 100 bytes; truncate at 100 bytes"},
		{"/chunked/ct0", 0, "truncate", "truncate at 0 bytes"},
		{"/chunked/ctt", 100, "corrupt_body,truncate", "corrupt_body 100 bytes; truncate at 100 bytes"},
	} {
		_, got, err := get(t, hs, c.path)
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != c.n {
			t.Fatalf("%s: got %d bytes, err %v", c.path, len(got), err)
		}
		e := hs.rec.waitTerminals(t, i+1)[i]
		if a := strings.Join(appliedKinds(e), ","); a != c.applied || e.Detail != c.note {
			t.Errorf("%s: applied %q detail %q, want %q %q", c.path, a, e.Detail, c.applied, c.note)
		}
		if e.Body == nil || e.Body.Encoding != "base64" && c.n > 0 {
			t.Fatalf("%s: body %+v", c.path, e.Body)
		}
		if b := decodeSide(t, e.Body, e.Body.Before); !bytes.Equal(b, captureText) {
			t.Errorf("%s: Before %d bytes, want the original %d", c.path, len(b), len(captureText))
		}
		if a := decodeSide(t, e.Body, e.Body.After); !bytes.Equal(a, got) {
			t.Errorf("%s: After differs from the client bytes", c.path)
		}
	}
}

// TestCaptureReadAheadKeepAlive: after a fix_length cut the response is
// complete, so the connection stays reusable even when the Before
// read-ahead times out on a stalled upstream (and cancels that upstream
// request); every request on it gets its own correct capture.
func TestCaptureReadAheadKeepAlive(t *testing.T) {
	sent := bytes.Repeat([]byte("k"), 300)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "1000")
		w.Write(sent)
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	defer close(release)
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: fix, proxy: web, actions: [{truncate: {bytes: 100, fix_length: true}}]}
`, harnessOpts{log: rulesLog(true, 4096)})
	const n = 3
	for i := range n {
		t0 := time.Now()
		resp, b := mustGet(t, hs, "/ka")
		if el := time.Since(t0); el > 3*time.Second {
			t.Fatalf("request %d took %v", i, el)
		}
		if !bytes.Equal(b, sent[:100]) || resp.ContentLength != 100 {
			t.Fatalf("request %d: %d bytes, Content-Length %d", i, len(b), resp.ContentLength)
		}
	}
	for i, e := range hs.rec.waitTerminals(t, n) {
		if e.Kind != events.KindFault || e.Body == nil || e.Body.Before != string(sent) || e.Body.After != string(sent[:100]) || !e.Body.Truncated {
			t.Fatalf("event %d: %+v", i, e)
		}
		if e.Detail != "truncate at 100 bytes" {
			t.Fatalf("event %d detail %q", i, e.Detail)
		}
	}
	if c := hs.conns.Load(); c != 1 {
		t.Fatalf("client connections %d, want 1 (keep-alive)", c)
	}
	if errs := hs.rec.errors(); len(errs) != 0 {
		t.Fatalf("error events %+v", errs)
	}
}

// TestCaptureConcurrentStreamed runs captured streamed mutations in
// parallel (run with -race): each request's Before is the original body
// and After what its client received.
func TestCaptureConcurrentStreamed(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 100)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cl") {
			w.Header().Set("Content-Length", "1000")
		}
		w.Write(body[:500])
		http.NewResponseController(w).Flush()
		w.Write(body[500:])
	}))
	defer up.Close()
	hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: c, proxy: web, actions: [{corrupt_body: {percent_bytes: 5}}, {truncate: {bytes: 700}}]}
`, harnessOpts{log: rulesLog(true, 800)})
	const n = 40
	var mu sync.Mutex
	var got [][]byte
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := "/x/cl"
			if i%2 == 0 {
				p = "/x/chunked"
			}
			_, b, err := get(t, hs, p)
			if !errors.Is(err, io.ErrUnexpectedEOF) || len(b) != 700 {
				t.Errorf("%s: %d bytes, err %v", p, len(b), err)
				return
			}
			mu.Lock()
			got = append(got, b)
			mu.Unlock()
		}()
	}
	wg.Wait()
	clientBodies := map[string]int{}
	for _, b := range got {
		clientBodies[string(b)]++
	}
	for _, e := range hs.rec.waitTerminals(t, n) {
		if e.Body == nil {
			t.Fatalf("no capture: %+v", e)
		}
		before, after := decodeSide(t, e.Body, e.Body.Before), decodeSide(t, e.Body, e.Body.After)
		if !bytes.Equal(before, body[:800]) || !e.Body.Truncated {
			t.Fatalf("Before %d bytes truncated %v", len(before), e.Body.Truncated)
		}
		if clientBodies[string(after)] == 0 {
			t.Fatalf("After (%d bytes) matches no client body", len(after))
		}
		clientBodies[string(after)]--
	}
}

// TestNestedTruncateProbeThroughCorrupt: on a body of unknown length with
// three nested truncates and a corrupt_body between the outer two, the
// outer truncate's probe reads one byte through the inner truncates and
// the corrupt_body beneath them, which counts it as a flip (only on an
// event stream is the probe handed down without a byte).
func TestNestedTruncateProbeThroughCorrupt(t *testing.T) {
	up := captureUpstream(t, nil, nil, nil)
	for _, capture := range []bool{false, true} {
		var opts []harnessOpts
		if capture {
			opts = append(opts, harnessOpts{log: rulesLog(true, 4096)})
		}
		hs := newHarness(t, up.Listener.Addr().String(), `
  - {name: n100, proxy: web, match: {path: /chunked/n100}, actions: [{truncate: {bytes: 40}}, {corrupt_body: {percent_bytes: 100}}, {truncate: {bytes: 30}}, {truncate: {bytes: 10}}]}
  - {name: n30, proxy: web, match: {path: /chunked/n30}, actions: [{truncate: {bytes: 40}}, {corrupt_body: {percent_bytes: 30}}, {truncate: {bytes: 30}}, {truncate: {bytes: 10}}]}
`, opts...)
		for i, c := range []struct {
			path, body, applied, detail string
		}{
			{"/chunked/n100", "\x98\xc0\x8cc\xb0\x894^\x81\b", "corrupt_body,truncate", "corrupt_body 11 bytes; truncate at 10 bytes"},
			// Two flips reach the client; the third is of the probed byte.
			{"/chunked/n30", "ab\xd4defghqj", "corrupt_body,truncate", "corrupt_body 3 bytes; truncate at 10 bytes"},
		} {
			_, got, err := get(t, hs, c.path)
			e := hs.rec.waitTerminals(t, i+1)[i]
			if !errors.Is(err, io.ErrUnexpectedEOF) || string(got) != c.body ||
				strings.Join(appliedKinds(e), ",") != c.applied || e.Detail != c.detail {
				t.Errorf("capture %v %s: body %q err %v applied %s detail %q", capture, c.path, got, err, strings.Join(appliedKinds(e), ","), e.Detail)
			}
		}
	}
}

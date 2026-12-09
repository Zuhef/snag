package httpx

import (
	"io"
	"net/http"
	"runtime"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// genBody is a fake upstream body that produces size bytes of the JSON
// document {"pad":"ppp...p"} on the fly, so that the test's own source
// holds no copy of the body. Each Read returns at most piece bytes, and
// io.EOF comes alone, after the last data, as for a chunked response (or
// for a Content-Length response whose last bytes arrive late).
type genBody struct {
	size, off int64
	piece     int
}

func (g *genBody) Read(p []byte) (int, error) {
	if g.off >= g.size {
		return 0, io.EOF
	}
	n := min(int64(len(p)), int64(g.piece), g.size-g.off)
	for i := range p[:n] {
		pos := g.off + int64(i)
		switch {
		case pos < 8:
			p[i] = `{"pad":"`[pos]
		case pos == g.size-2:
			p[i] = '"'
		case pos == g.size-1:
			p[i] = '}'
		default:
			p[i] = 'p'
		}
	}
	g.off += n
	return int(n), nil
}

func (g *genBody) Close() error { return nil }

func heapAfterGC() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestBufferedBodyMemory pins that a buffered body action holds at most
// about MaxMutateBytes of memory per response until the client has read
// it, however the upstream frames the body. Reading through a
// bytes.Buffer used to double its backing array to 16 MiB for a body
// near the cap when io.EOF came in a separate Read, and for every body
// over the cap.
func TestBufferedBodyMemory(t *testing.T) {
	const piece = 32 << 10
	h, err := New(testEnv("127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Shutdown(t.Context())
	hh := h.(*handler)
	for _, c := range []struct {
		name   string
		size   int64
		length int64 // declared Content-Length, -1 for chunked
		piece  int
	}{
		{"chunked_near_cap", MaxMutateBytes - 100, -1, piece},
		{"chunked_at_cap", MaxMutateBytes, -1, piece},
		{"chunked_over_cap", MaxMutateBytes + 1<<20, -1, piece},
		// The last 100 bytes arrive in a Read of their own.
		{"length_late_tail", MaxMutateBytes - 100, MaxMutateBytes - 100, MaxMutateBytes - 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &step{kind: rules.KindJSONMutate}
			s.act.JSONMutate = &rules.JSONMutateAction{Delete: []string{"nope"}}
			st := &reqState{ctx: t.Context()}
			st.bodyOps = []*step{s}
			resp := &http.Response{
				StatusCode:    200,
				Header:        http.Header{"Content-Type": {"application/json"}},
				ContentLength: c.length,
				Body:          &genBody{size: c.size, piece: c.piece},
			}
			before := heapAfterGC()
			r, err := hh.mutateBody(st, resp)
			if err != nil {
				t.Fatal(err)
			}
			held := int64(heapAfterGC()) - int64(before)
			runtime.KeepAlive(r)
			const slack = 1 << 20
			if held > MaxMutateBytes+slack {
				t.Fatalf("response holds %.1f MiB until read, want at most %.1f MiB",
					float64(held)/(1<<20), float64(MaxMutateBytes+slack)/(1<<20))
			}
			n, err := io.Copy(io.Discard, r)
			if err != nil || n != c.size {
				t.Fatalf("read %d bytes, err %v; want %d", n, err, c.size)
			}
		})
	}
}

package har

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/internal/redact"
)

func TestRedactedValueAlias(t *testing.T) {
	if events.RedactedValue != redact.RedactedValue {
		t.Errorf("events.RedactedValue = %q, redact.RedactedValue = %q", events.RedactedValue, redact.RedactedValue)
	}
}

func mixedEntries() []*Entry {
	bodies := NewPolicy(true, 64, nil, nil)
	form := plainReq()
	form.Method, form.Body = "POST", []byte("a=1&token=x")
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bin := plainResp()
	bin.Body = []byte{0, 1, 0xfe}
	bin.Header.Set("Content-Encoding", "br")
	dropped := plainMeta()
	dropped.Dropped = true
	return []*Entry{
		Build(NewPolicy(false, 0, nil, nil), plainReq(), plainResp(), plainMeta()),
		Build(bodies, form, bin, plainMeta()),
		Build(bodies, plainReq(), Response{}, dropped),
		Build(bodies, Request{}, Response{}, Meta{}),
	}
}

func TestEncode(t *testing.T) {
	es := mixedEntries()
	snap := Snapshot{Slots: []Slot{{Seq: 3, Entry: es[0]}, {Seq: 9, Entry: es[1]}, {Seq: 10, Entry: es[2]}, {Seq: 11, Entry: es[3]}}}
	var b bytes.Buffer
	calls := 0
	if err := Encode(&b, `1.0 "<x>"`, snap, func() bool { calls++; return true }); err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(b.Bytes()); err != nil {
		t.Fatalf("harcheck: %v\n%s", err, b.Bytes())
	}
	if calls != 5 { // before each entry and before the end
		t.Errorf("valid called %d times, want 5", calls)
	}
	var doc struct {
		Log struct {
			Creator struct{ Name, Version string }
			Entries []struct {
				Snag struct{ Seq uint64 } `json:"_snag"`
			}
		}
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Log.Creator.Name != "snag" || doc.Log.Creator.Version != `1.0 "<x>"` {
		t.Errorf("creator = %+v", doc.Log.Creator)
	}
	for i, want := range []uint64{3, 9, 10, 11} {
		if got := doc.Log.Entries[i].Snag.Seq; got != want {
			t.Errorf("entry %d: seq %d, want %d", i, got, want)
		}
	}
	if es[0].har.Snag.Seq != 0 {
		t.Error("Encode modified a stored entry")
	}
	if !strings.HasPrefix(b.String(), `{"log":{"version":"1.2","creator":{"name":"snag","version":"1.0 \"\u003cx\u003e\""},"entries":[{"startedDateTime":`) {
		t.Errorf("document head: %.160s", b.String())
	}

	// An empty snapshot is a valid document, and a nil valid is always true.
	b.Reset()
	if err := Encode(&b, "v", Snapshot{}, nil); err != nil || harcheck.Check(b.Bytes()) != nil {
		t.Errorf("empty snapshot: %v %s", err, b.Bytes())
	}
}

func TestEncodeEscapesHTML(t *testing.T) {
	req := plainReq()
	req.Header.Set("X-Custom", "<script>&")
	doc := encode(t, Build(NewPolicy(false, 0, nil, nil), req, plainResp(), plainMeta()))
	if bytes.Contains(doc, []byte("<script>")) || !bytes.Contains(doc, []byte(`\u003cscript\u003e\u0026`)) {
		t.Errorf("HTML not escaped: %s", doc)
	}
}

func TestEncodePolicyChanged(t *testing.T) {
	es := mixedEntries()
	snap := Snapshot{Slots: []Slot{{1, es[0]}, {2, es[1]}, {3, es[2]}}}
	var b bytes.Buffer
	calls := 0
	err := Encode(&b, "v", snap, func() bool { calls++; return calls < 2 })
	if !errors.Is(err, ErrPolicyChanged) || calls != 2 {
		t.Fatalf("err = %v after %d calls", err, calls)
	}
	if bytes.Count(b.Bytes(), []byte(`"_snag"`)) != 1 || harcheck.Check(b.Bytes()) == nil {
		t.Errorf("an aborted document looks complete: %s", b.Bytes())
	}

	// Turning false while the last entry is written still aborts.
	b.Reset()
	calls = 0
	err = Encode(&b, "v", snap, func() bool { calls++; return calls <= len(snap.Slots) })
	if !errors.Is(err, ErrPolicyChanged) || bytes.Count(b.Bytes(), []byte(`"_snag"`)) != 3 || harcheck.Check(b.Bytes()) == nil {
		t.Errorf("err = %v, document %s", err, b.Bytes())
	}

	// Cut after an entry whose last set field is a list (the rules): it
	// still does not end as a whole document does.
	meta := plainMeta()
	meta.Applied = []events.Applied{{Rule: "slow", Action: "latency"}}
	ruled := Build(NewPolicy(false, 0, nil, nil), plainReq(), plainResp(), meta)
	b.Reset()
	calls = 0
	_ = Encode(&b, "v", Snapshot{Slots: []Slot{{1, ruled}, {2, ruled}}}, func() bool { calls++; return calls < 2 })
	if bytes.HasSuffix(b.Bytes(), []byte("]}}\n")) {
		t.Errorf("a cut document ends like a whole one: %s", b.Bytes())
	}

	// With every optional _snag field set, seq is still the entry's last
	// field: the entry ends in a digit and "}}\n".
	meta.TraceID, meta.SpanID = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
	meta.BodyOmitted, meta.Upgraded = "budget", true
	traced := Build(NewPolicy(false, 0, nil, nil), plainReq(), plainResp(), meta)
	b.Reset()
	calls = 0
	_ = Encode(&b, "v", Snapshot{Slots: []Slot{{7, traced}, {8, traced}}}, func() bool { calls++; return calls < 2 })
	if !bytes.HasSuffix(b.Bytes(), []byte(`"trace_id":"0af7651916cd43dd8448eb211c80319c","span_id":"b7ad6b7169203331","seq":7}}`+"\n")) {
		t.Errorf("entry end: %s", b.Bytes()[max(0, b.Len()-120):])
	}
}

// failWriter fails only its write number fail (from 0).
type failWriter struct{ n, fail int }

func (w *failWriter) Write(p []byte) (int, error) {
	w.n++
	if w.n-1 == w.fail {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestEncodeErrors(t *testing.T) {
	snap := Snapshot{Slots: []Slot{{1, mixedEntries()[0]}}}
	for n := range 3 { // the head, the entry, the tail
		if err := Encode(&failWriter{fail: n}, "v", snap, nil); err == nil || err.Error() != "disk full" {
			t.Errorf("failing write %d: err = %v", n, err)
		}
	}
	meta := plainMeta()
	meta.RetryAfter = &events.RetryAfterInfo{EarlyMS: math.NaN()}
	snap.Slots[0].Entry = Build(NewPolicy(false, 0, nil, nil), plainReq(), plainResp(), meta)
	if err := Encode(&failWriter{fail: -1}, "v", snap, nil); err == nil {
		t.Error("an entry that does not marshal was written")
	}
}

// TestEncodeBodiesAtEncodeTime: stored entries hold raw bytes, so Size
// counts them once, and base64 is only made while writing.
func TestEncodeBodiesAtEncodeTime(t *testing.T) {
	resp := plainResp()
	resp.Body = []byte{0xff, 0xfe}
	resp.Header = http.Header{"Content-Type": {"application/octet-stream"}}
	req := plainReq()
	req.Body = []byte("abc")
	e := Build(NewPolicy(true, 10, nil, nil), req, resp, plainMeta())
	encode(t, e)
	if e.har.Response.Content.Text != "" || e.har.Request.PostData.Text != "" || string(e.respBody) != "\xff\xfe" {
		t.Errorf("stored text %q, body %q", e.har.Response.Content.Text, e.respBody)
	}
	if m := decoded(t, e); get(m, "response", "content", "text") != "//4=" {
		t.Errorf("written text %v", get(m, "response", "content", "text"))
	}
}

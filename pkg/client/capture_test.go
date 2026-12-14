package client_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/pkg/client"
)

// TestCaptureClientMethods drives every capture method against the real
// API: views and their status, YAML defaults, PUT and PATCH, toggles,
// clear, delete, the 404s, 409 and 422s the server maps, the capture
// kind of ValidateKind, state and stats, and names refused before any
// request.
func TestCaptureClientMethods(t *testing.T) {
	h, _ := newMockHarness(t)
	ctx, c := testCtx(t), h.c
	v, err := c.AddCapture(ctx, client.CaptureSpec{Name: "api", Proxy: "web", Enabled: true, Bodies: true})
	if err != nil || v.Name != "api" || !v.Bodies || v.MaxEntries != 1000 || !v.Status.Active {
		t.Fatalf("add: %+v %v", v, err)
	}
	if _, err := c.AddCapture(ctx, client.CaptureSpec{Name: "api", Proxy: "web"}); !client.IsConflict(err) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := c.AddCapture(ctx, client.CaptureSpec{Name: "x", Proxy: "db"}); err == nil {
		t.Fatal("tcp proxy accepted")
	} else {
		wantValidation(t, err, "proxy")
	}
	if v, err := c.AddCaptureYAML(ctx, []byte("name: all\nproxy: '*'\n")); err != nil || !v.Enabled || v.Proxy != "*" {
		t.Fatalf("add YAML: %+v %v", v, err)
	}
	list, err := c.Captures(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "api" || list[1].Name != "all" {
		t.Fatalf("list: %+v %v", list, err)
	}
	for _, name := range []string{"_run", "Bad", ""} {
		if _, err := c.Capture(ctx, name); !errors.Is(err, client.ErrInvalidName) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := c.Capture(ctx, "nope"); !client.IsNotFound(err) {
		t.Fatalf("unknown: %v", err)
	}

	h.hit("web", "/a")
	h.hit("web", "/a")
	h.waitSeq("api", 2)
	h.waitSeq("all", 2)
	if v, err := c.Capture(ctx, "api"); err != nil || v.Status.Entries != 2 || v.Status.LastSeq != 2 {
		t.Fatalf("after traffic: %+v %v", v, err)
	}
	st, err := c.State(ctx)
	if err != nil || len(st.Captures) != 2 || st.Captures[0].Status.Entries != 2 {
		t.Fatalf("state: %+v %v", st.Captures, err)
	}
	stats, err := c.Stats(ctx)
	if err != nil || stats.Captures["api"].Entries != 2 || stats.Captures["all"].Entries != 2 {
		t.Fatalf("stats: %+v %v", stats.Captures, err)
	}

	if v, err := c.PutCapture(ctx, "all", client.CaptureSpec{Proxy: "web", Enabled: true, MaxEntries: 5}); err != nil || v.Proxy != "web" || v.MaxEntries != 5 {
		t.Fatalf("put: %+v %v", v, err)
	}
	if _, err := c.PutCapture(ctx, "all", client.CaptureSpec{Name: "other", Proxy: "web"}); err == nil {
		t.Fatal("put renamed")
	} else {
		wantValidation(t, err, "name")
	}
	if v, err := c.PatchCapture(ctx, "all", map[string]any{"enabled": false}); err != nil || v.Enabled || v.Status.Active {
		t.Fatalf("patch: %+v %v", v, err)
	}
	if _, err := c.PatchCapture(ctx, "all", nil); err == nil {
		t.Fatal("nil patch")
	}
	if v, err := c.EnableCapture(ctx, "all"); err != nil || !v.Status.Active {
		t.Fatalf("enable: %+v %v", v, err)
	}
	if v, err := c.DisableCapture(ctx, "all"); err != nil || v.Enabled {
		t.Fatalf("disable: %+v %v", v, err)
	}

	res, err := c.ValidateKind(ctx, client.ValidateKindCapture, client.CaptureSpec{Name: "z", Proxy: "web", Enabled: true})
	if err != nil || !res.OK || res.Kind != client.ValidateKindCapture {
		t.Fatalf("validate: %+v %v", res, err)
	}
	res, err = c.ValidateKind(ctx, client.ValidateKindCapture, `{"name":"z","proxy":"nope"}`)
	if err != nil || res.OK || len(res.Errors) != 1 || res.Errors[0].Field != "proxy" {
		t.Fatalf("validate unknown proxy: %+v %v", res, err)
	}

	ver := h.version()
	if v, err := c.ClearCapture(ctx, "api", 1); err != nil || v.Status.Entries != 1 || v.Status.FirstSeq != 2 {
		t.Fatalf("clear through 1: %+v %v", v, err)
	}
	if v, err := c.ClearCapture(ctx, "api", 0); err != nil || v.Status.Entries != 0 {
		t.Fatalf("clear: %+v %v", v, err)
	}
	if h.version() != ver {
		t.Fatal("clear changed the version")
	}
	if _, err := c.ClearCapture(ctx, "nope", 0); !client.IsNotFound(err) {
		t.Fatalf("clear unknown: %v", err)
	}
	if err := c.DeleteCapture(ctx, "all"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteCapture(ctx, "all"); !client.IsNotFound(err) {
		t.Fatalf("delete again: %v", err)
	}
	if _, err := c.DownloadHAR(ctx, "_run", &bytes.Buffer{}); !errors.Is(err, client.ErrInvalidName) {
		t.Fatalf("download _run: %v", err)
	}
}

// waitSeq waits until capture name has recorded n entries: a proxy
// records an exchange after its client has the whole response.
func (h *harness) waitSeq(name string, n uint64) {
	h.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if st, _ := h.eng.Captures().Status(name); st.LastSeq >= n {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("capture %s never reached entry %d", name, n)
		}
	}
}

// TestDownloadHARThenClear: a download is the encoder's document of the
// capture, a valid HAR; clearing through its seq removes what it holds
// and keeps the entries recorded since.
func TestDownloadHARThenClear(t *testing.T) {
	h, _ := newMockHarness(t)
	ctx, c := testCtx(t), h.c
	if _, err := c.AddCapture(ctx, client.CaptureSpec{Name: "api", Proxy: "web", Enabled: true, Bodies: true}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		h.hit("web", "/a")
	}
	h.waitSeq("api", 3)
	var got bytes.Buffer
	seq, err := c.DownloadHAR(ctx, "api", &got)
	if err != nil || seq != 3 {
		t.Fatalf("download: %d %v", seq, err)
	}
	snap, _ := h.eng.Captures().Snapshot("api")
	var want bytes.Buffer
	if err := har.Encode(&want, "", snap, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("download\n%s\nencoder\n%s", got.Bytes(), want.Bytes())
	}
	if err := harcheck.Check(got.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got.Bytes(), []byte(`"text":"a1"`)) {
		t.Fatalf("no body: %s", got.Bytes())
	}
	h.hit("web", "/a")
	h.waitSeq("api", 4)
	v, err := c.ClearCapture(ctx, "api", seq)
	if err != nil || v.Status.Entries != 1 || v.Status.FirstSeq != 4 {
		t.Fatalf("clear through %d: %+v %v", seq, v, err)
	}
	if list, _ := c.Captures(ctx); !slices.ContainsFunc(list, func(v client.CaptureView) bool { return v.Name == "api" }) {
		t.Fatal("capture gone")
	}
}

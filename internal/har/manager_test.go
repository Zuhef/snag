package har

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/har/harcheck"
)

func capCfg(name, proxy string, p *Policy) CaptureConfig {
	return CaptureConfig{Name: name, Proxy: proxy, Enabled: true, MaxEntries: 100, MaxBytes: math.MaxInt64, Policy: p}
}

func names(recs []*Recorder) string {
	var out []string
	for _, r := range recs {
		out = append(out, r.Name())
	}
	return strings.Join(out, ",")
}

// recordN records n entries through the recorder of name on proxy.
func recordN(t *testing.T, m *Manager, proxy, name string, n int) {
	t.Helper()
	i := slices.IndexFunc(m.Recorders(proxy), func(r *Recorder) bool { return r.Name() == name })
	if i < 0 {
		t.Fatalf("no recorder %s on %s", name, proxy)
	}
	r := m.Recorders(proxy)[i]
	for range n {
		r.Record(Build(r.Policy(), plainReq(), plainResp(), plainMeta()))
	}
}

func status(t *testing.T, m *Manager, name string) Status {
	t.Helper()
	s, ok := m.Status(name)
	if !ok {
		t.Fatalf("no capture %s", name)
	}
	return s
}

func TestManagerReconcile(t *testing.T) {
	base := NewPolicy(false, 0, []string{"x-a"}, nil)
	m := NewManager()
	if m.Recorders("p1") != nil || len(m.List()) != 0 {
		t.Fatal("a new manager records")
	}

	// New captures, "*" expanded to every http proxy, in config order.
	a, b := capCfg("a", "p1", base), capCfg("b", "*", NewPolicy(true, 10, nil, nil))
	if cl := m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"}); cl != nil {
		t.Errorf("new captures cleared %v", cl)
	}
	if got := names(m.Recorders("p1")) + "|" + names(m.Recorders("p2")); got != "a,b|b" {
		t.Errorf("active = %s", got)
	}
	if m.Recorders("p3") != nil {
		t.Error("an uncaptured proxy has recorders")
	}
	first := status(t, m, "a")
	if s := first; !s.Active || s.Epoch != 1 || s.StartedAt.IsZero() || !s.StoppedAt.IsZero() {
		t.Errorf("new status %+v", s)
	}
	recordN(t, m, "p1", "a", 3)
	oldRec := m.Recorders("p1")[0]
	snap, _ := m.Snapshot("a")

	// Same policy (another pointer) and a loosened one keep the entries.
	for _, p := range []*Policy{NewPolicy(false, 0, []string{"X-A"}, nil), NewPolicy(true, 5, nil, nil)} {
		a.Policy = p
		if cl := m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"}); cl != nil {
			t.Errorf("kept policy cleared %v", cl)
		}
		if s := status(t, m, "a"); s.Entries != 3 || s.Epoch != 1 || s.StartedAt != first.StartedAt || m.Recorders("p1")[0].Policy() != p {
			t.Errorf("kept: %+v, policy %p want %p", s, m.Recorders("p1")[0].Policy(), p)
		}
	}
	if !snap.Valid() {
		t.Error("a loosened policy invalidated a snapshot")
	}

	// Tightened: cleared, new epoch, recorders and snapshots of the old
	// epoch refused.
	a.Policy = NewPolicy(true, 4, nil, nil)
	if cl := m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"}); !slices.Equal(cl, []string{"a"}) {
		t.Errorf("cleared = %v", cl)
	}
	oldRec.Record(Build(base, plainReq(), plainResp(), plainMeta()))
	if s := status(t, m, "a"); s.Entries != 0 || s.Epoch != 2 || s.Dropped.PolicyChanged != 1 || snap.Valid() {
		t.Errorf("tightened: %+v, snapshot valid %v", s, snap.Valid())
	}
	if r := m.Recorders("p1")[0]; r.Epoch() != 2 || r.Policy() != a.Policy {
		t.Errorf("recorder epoch %d", r.Epoch())
	}

	// Smaller limits evict the oldest.
	recordN(t, m, "p1", "a", 5)
	a.MaxEntries = 2
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"})
	if s := status(t, m, "a"); s.Entries != 2 || s.Evicted != 3 || s.FirstSeq != 7 || s.LastSeq != 8 { // seqs go on across a clear
		t.Errorf("trimmed: %+v", s)
	}
	a.MaxEntries, a.MaxBytes = 100, status(t, m, "a").Bytes/2
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"})
	if s := status(t, m, "a"); s.Entries != 1 || s.Evicted != 4 {
		t.Errorf("byte trim: %+v", s)
	}

	// Disabled: not recording, entries kept; enabled again: a new start.
	started := status(t, m, "a").StartedAt
	inFlight := m.Recorders("p1")[0]
	a.Enabled = false
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"})
	inFlight.Record(Build(inFlight.Policy(), plainReq(), plainResp(), plainMeta())) // started while enabled
	if s := status(t, m, "a"); s.Active || s.Entries != 1 || s.LastSeq != 9 || s.StoppedAt.IsZero() || names(m.Recorders("p1")) != "b" {
		t.Errorf("disabled: %+v, active %s", s, names(m.Recorders("p1")))
	}
	stopped := status(t, m, "a").StoppedAt
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"})
	if s := status(t, m, "a"); s.StoppedAt != stopped || s.StartedAt != started {
		t.Errorf("still disabled: %+v", s)
	}
	a.Enabled = true
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2"})
	if s := status(t, m, "a"); !s.Active || !s.StoppedAt.IsZero() || s.StartedAt.Before(stopped) || names(m.Recorders("p1")) != "a,b" {
		t.Errorf("enabled again: %+v", s)
	}

	// "*" follows proxies added later.
	m.Reconcile([]CaptureConfig{a, b}, []string{"p1", "p2", "p3"})
	if names(m.Recorders("p3")) != "b" {
		t.Errorf("p3 = %s", names(m.Recorders("p3")))
	}

	// Removed: gone, its downloads and late records refused; the same name
	// added again starts empty, its seq and epoch going on.
	snap, _ = m.Snapshot("a")
	aRec := m.Recorders("p1")[0]
	if cl := m.Reconcile([]CaptureConfig{b}, []string{"p1"}); cl != nil {
		t.Errorf("removal cleared %v", cl)
	}
	if _, ok := m.Status("a"); ok || snap.Valid() || names(m.Recorders("p1")) != "b" || m.Recorders("p2") != nil {
		t.Errorf("removed capture still there, snapshot valid %v", snap.Valid())
	}
	aRec.Record(Build(aRec.Policy(), plainReq(), plainResp(), plainMeta()))
	if aRec.ring.dropped.PolicyChanged != 2 { // one from the tightening above
		t.Errorf("record into a removed capture: %+v", aRec.ring.dropped)
	}
	m.Reconcile([]CaptureConfig{b, a}, []string{"p1"})
	if s := status(t, m, "a"); s.Entries != 0 || s.Epoch != 4 || s.LastSeq != 9 || names(m.Recorders("p1")) != "b,a" { // seq and epoch go on
		t.Errorf("re-added: %+v", s)
	}
	if got := m.List(); len(got) != 2 || got["a"].Epoch != 4 || !got["b"].Active {
		t.Errorf("List = %+v", got)
	}
}

// TestManagerReaddedCaptureContinues: a capture removed and added again
// under the same name never repeats a seq or an epoch, even when another
// capture with lower ones is removed after it, so clearing through a seq
// downloaded before the removal keeps what was recorded since, and its
// status shows the change.
func TestManagerReaddedCaptureContinues(t *testing.T) {
	m := NewManager()
	a, b := capCfg("a", "p", NewPolicy(false, 0, nil, nil)), capCfg("b", "p", NewPolicy(false, 0, nil, nil))
	m.Reconcile([]CaptureConfig{a, b}, []string{"p"})
	a.Policy = NewPolicy(false, 0, []string{"x-new"}, nil)
	m.Reconcile([]CaptureConfig{a, b}, []string{"p"}) // a at epoch 2
	recordN(t, m, "p", "a", 5)
	old, _ := m.Snapshot("a")
	for round := range 2 {
		m.Reconcile([]CaptureConfig{b}, []string{"p"})
		gone := m.gone
		m.Reconcile(nil, []string{"p"})
		if m.gone != gone {
			t.Fatalf("round %d: removing b lowered %v to %v", round, gone, m.gone)
		}
		m.Reconcile([]CaptureConfig{a, b}, []string{"p"})
		recordN(t, m, "p", "a", 3)
		s := status(t, m, "a")
		if s.Epoch <= old.Epoch || s.FirstSeq <= old.LastSeq || s.LastSeq != s.FirstSeq+2 {
			t.Errorf("round %d: old epoch %d last %d, now %+v", round, old.Epoch, old.LastSeq, s)
		}
		if n, _ := m.Clear("a", old.LastSeq); n != 0 || status(t, m, "a").Entries != 3 {
			t.Errorf("round %d: clearing through an old seq removed %d new entries", round, n)
		}
		old, _ = m.Snapshot("a")
	}
}

func TestManagerReconcileInfallible(t *testing.T) {
	m := NewManager()
	first := capCfg("a", "p", NewPolicy(true, 10, nil, nil))
	dup := capCfg("a", "q", nil)
	m.Reconcile([]CaptureConfig{first, dup}, []string{"p", "q"})
	if names(m.Recorders("p")) != "a" || m.Recorders("q") != nil {
		t.Errorf("duplicate name: p=%s q=%s", names(m.Recorders("p")), names(m.Recorders("q")))
	}
	// A nil policy records like the strictest one and is never a panic.
	m.Reconcile([]CaptureConfig{dup}, []string{"p", "q"})
	r := m.Recorders("q")[0]
	if p := r.Policy(); p == nil || p.Bodies() || !p.Equal(NewPolicy(false, 0, nil, nil)) {
		t.Errorf("nil policy became %+v", p)
	}
	m.Reconcile([]CaptureConfig{capCfg("a", "q", nil)}, []string{"q"})
	if s := status(t, m, "a"); s.Epoch != 2 {
		t.Errorf("bodies off after on did not tighten: %+v", s)
	}
}

func TestManagerRunRecorder(t *testing.T) {
	m := NewManager()
	run := CaptureConfig{Name: "ignored", Proxy: "ignored", Enabled: true, MaxEntries: 10, MaxBytes: math.MaxInt64, Policy: NewPolicy(true, 10, nil, nil)}
	m.SetRunRecorder(run)
	if m.Recorders("p") != nil {
		t.Error("run recorder active before any proxy is known")
	}
	a := capCfg("a", "p", NewPolicy(false, 0, nil, nil))
	proxies := []string{"p", "q"}
	m.Reconcile([]CaptureConfig{a}, proxies)
	proxies[1] = "changed by the caller"
	m.SetRunRecorder(run)
	if got := names(m.Recorders("p")) + "|" + names(m.Recorders("q")); got != "a,_run|_run" {
		t.Errorf("active = %s", got)
	}
	recordN(t, m, "q", RunRecorderName, 2)
	for _, caps := range [][]CaptureConfig{nil, {a}, {capCfg(RunRecorderName, "p", nil)}} {
		m.Reconcile(caps, []string{"q", "r"})
		if s := status(t, m, RunRecorderName); s.Entries != 2 || names(m.Recorders("r")) != "_run" {
			t.Errorf("run recorder after %v: %+v, r=%s", caps, s, names(m.Recorders("r")))
		}
		if _, listed := m.List()[RunRecorderName]; listed {
			t.Error("run recorder listed")
		}
	}
	if n, ok := m.Clear(RunRecorderName, 1); !ok || n != 1 {
		t.Errorf("clear run: %d %v", n, ok)
	}
	if snap, ok := m.Snapshot(RunRecorderName); !ok || len(snap.Slots) != 1 || snap.LastSeq != 2 {
		t.Errorf("snapshot run: %+v", snap)
	}

	run.Policy = NewPolicy(false, 0, nil, nil)
	m.SetRunRecorder(run)
	if s := status(t, m, RunRecorderName); s.Entries != 0 || s.Epoch != 2 {
		t.Errorf("tightened run recorder: %+v", s)
	}
	run.Enabled = false
	m.SetRunRecorder(run)
	if m.Recorders("q") != nil || status(t, m, RunRecorderName).Active {
		t.Error("disabled run recorder still active")
	}
}

func TestManagerUnknownCapture(t *testing.T) {
	m := NewManager()
	if _, ok := m.Status(RunRecorderName); ok {
		t.Error("status of an unset run recorder")
	}
	if _, ok := m.Clear("x", 0); ok {
		t.Error("clear of an unknown capture")
	}
	if _, ok := m.Snapshot("x"); ok {
		t.Error("snapshot of an unknown capture")
	}
}

// Every recorder a manager hands out shares the manager's one budget.
func TestRecorderBudget(t *testing.T) {
	m := NewManager()
	m.SetRunRecorder(CaptureConfig{Enabled: true, MaxEntries: 1, MaxBytes: 1})
	m.Reconcile([]CaptureConfig{capCfg("a", "p", nil), capCfg("all", "*", nil)}, []string{"p"})
	recs := m.Recorders("p")
	if names(recs) != "a,all,_run" {
		t.Fatalf("recorders %s", names(recs))
	}
	m.Reconcile([]CaptureConfig{capCfg("a", "p", NewPolicy(true, 9, nil, nil)), capCfg("all", "*", nil)}, []string{"p"})
	for _, r := range append(recs, m.Recorders("p")...) {
		if r.Budget() == nil || r.Budget() != m.Budget() {
			t.Errorf("recorder %s: budget %p, manager's %p", r.Name(), r.Budget(), m.Budget())
		}
	}
}

func TestGroupByPolicy(t *testing.T) {
	p1 := NewPolicy(false, 0, []string{"a", "b"}, nil)
	p1b := NewPolicy(false, 0, []string{"B", "a"}, nil)
	p2 := NewPolicy(true, 10, nil, nil)
	clash := *NewPolicy(false, 0, []string{"c"}, nil)
	clash.key = p1.key
	rec := func(name string, p *Policy) *Recorder { return &Recorder{name: name, policy: p} }
	recs := []*Recorder{rec("1", p1), rec("2", p2), rec("3", p1), rec("4", &clash), rec("5", p1b)}
	var got []string
	for _, g := range GroupByPolicy(recs) {
		got = append(got, names(g))
	}
	if want := []string{"1,3,5", "2", "4"}; !slices.Equal(got, want) {
		t.Errorf("groups %v, want %v", got, want)
	}
	if GroupByPolicy(nil) != nil {
		t.Error("groups of no recorders")
	}
}

func TestRecordersNoAllocs(t *testing.T) {
	empty := NewManager()
	other := NewManager()
	other.Reconcile([]CaptureConfig{capCfg("a", "p", nil)}, []string{"p", "q"})
	for name, f := range map[string]func(){
		"no capture":  func() { _ = empty.Recorders("q") },
		"other proxy": func() { _ = other.Recorders("q") },
		"captured":    func() { _ = other.Recorders("p") },
	} {
		if n := testing.AllocsPerRun(100, f); n != 0 {
			t.Errorf("%s: %v allocs", name, n)
		}
	}
	other.Reconcile(nil, []string{"p"})
	if other.active.Load() != nil {
		t.Error("an empty active set is not nil")
	}
}

func TestAcquire(t *testing.T) {
	m := NewManager()
	release, err := m.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := m.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("second holder: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		r, err := m.Acquire(context.Background())
		if err == nil {
			r()
		}
		got <- err
	}()
	release()
	release() // idempotent: must not free a slot someone else holds
	if err := <-got; err != nil {
		t.Errorf("waiting holder: %v", err)
	}
	canceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	for range 50 {
		if _, err := m.Acquire(canceled); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled context: %v", err)
		}
	}
	r, err := m.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r()
}

// tighteningWriter tightens capture a when the first entry is written.
type tighteningWriter struct {
	bytes.Buffer
	writes int
	then   func()
}

func (w *tighteningWriter) Write(p []byte) (int, error) {
	if w.writes++; w.writes == 2 {
		w.then()
	}
	return w.Buffer.Write(p)
}

func TestEncodeTightenMidDownload(t *testing.T) {
	for _, n := range []int{3, 1} { // the first of several entries, the last one
		encodeTightenMidDownload(t, n)
	}
}

func encodeTightenMidDownload(t *testing.T, n int) {
	m := NewManager()
	a := capCfg("a", "p", NewPolicy(false, 0, nil, nil))
	m.Reconcile([]CaptureConfig{a}, []string{"p"})
	recordN(t, m, "p", "a", n)
	release, err := m.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	snap, _ := m.Snapshot("a")
	w := &tighteningWriter{then: func() {
		a.Policy = NewPolicy(false, 0, []string{"x-new"}, nil)
		// Reconcile does not wait for the snapshot holder.
		if cl := m.Reconcile([]CaptureConfig{a}, []string{"p"}); len(cl) != 1 {
			t.Errorf("cleared %v", cl)
		}
	}}
	if err := Encode(w, "v", snap, snap.Valid); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("%d entries: err = %v", n, err)
	}
	if n := bytes.Count(w.Bytes(), []byte(`"_snag"`)); n != 1 {
		t.Errorf("%d entries written after the tightening", n)
	}
}

// TestRecordConcurrentTighten races requests recording against a capture
// that is tightened and loosened: right after a tightening, the capture
// never holds an entry built under the looser policy.
func TestRecordConcurrentTighten(t *testing.T) {
	m := NewManager()
	strict := capCfg("a", "p", NewPolicy(false, 0, []string{"x-tenant"}, nil))
	loose := capCfg("a", "p", NewPolicy(false, 0, nil, nil))
	m.Reconcile([]CaptureConfig{loose}, []string{"p"})
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				recs := m.Recorders("p")
				req := plainReq()
				req.Header.Set("X-Tenant", "tenant-secret")
				for _, g := range GroupByPolicy(recs) {
					e := Build(g[0].Policy(), req, plainResp(), plainMeta())
					for _, r := range g {
						r.Record(e)
					}
				}
			}
		})
	}
	for range 300 {
		m.Reconcile([]CaptureConfig{loose}, []string{"p"})
		time.Sleep(10 * time.Microsecond)
		m.Reconcile([]CaptureConfig{strict}, []string{"p"})
		snap, _ := m.Snapshot("a")
		for _, s := range snap.Slots {
			for _, h := range s.Entry.har.Request.Headers {
				if h.Value == "tenant-secret" {
					t.Fatalf("seq %d holds the secret after a tightening", s.Seq)
				}
			}
		}
	}
	stop.Store(true)
	wg.Wait()
	if s := status(t, m, "a"); s.Epoch != 301 {
		t.Errorf("epoch %d after 300 tightenings", s.Epoch)
	}
}

// TestEncodeWhileRecording encodes snapshots while entries are recorded
// and evicted.
func TestEncodeWhileRecording(t *testing.T) {
	m := NewManager()
	m.Reconcile([]CaptureConfig{{Name: "a", Proxy: "p", Enabled: true, MaxEntries: 20, MaxBytes: math.MaxInt64, Policy: bodyPolicy}}, []string{"p"})
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; !stop.Load(); i++ {
			resp := plainResp()
			resp.Body = bytes.Repeat([]byte{byte(i)}, i%300)
			resp.Header = http.Header{"Content-Type": {"application/octet-stream"}}
			r := m.Recorders("p")[0]
			r.Record(Build(r.Policy(), plainReq(), resp, plainMeta()))
		}
	})
	for range 100 {
		snap, _ := m.Snapshot("a")
		var b bytes.Buffer
		if err := Encode(&b, "v", snap, snap.Valid); err != nil {
			t.Fatal(err)
		}
		if err := harcheck.Check(b.Bytes()); err != nil {
			t.Fatal(err)
		}
		m.Clear("a", snap.LastSeq/2)
	}
	stop.Store(true)
	wg.Wait()
}

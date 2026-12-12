package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/pkg/client"
)

// scenarioHarness adds the disabled rules m and n and the scenario s,
// whose one phase enables m.
func scenarioHarness(t *testing.T) (*harness, context.Context) {
	t.Helper()
	h := newHarness(t)
	ctx := testCtx(t)
	for _, n := range []string{"m", "n"} {
		r := latencyRule(n, "db", 1)
		r.Enabled = false
		if _, err := h.c.AddRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.c.AddScenario(ctx, client.Scenario{Name: "s", Phases: []client.ScenarioPhase{{Name: "on", Enable: []string{"m"}}}}); err != nil {
		t.Fatal(err)
	}
	return h, ctx
}

func TestScenarioMethods(t *testing.T) {
	h, ctx := scenarioHarness(t)
	c := h.c
	st, err := c.Events(ctx, client.Filter{Scenario: "y"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	y, err := c.AddScenarioYAML(ctx, []byte("name: y\nphases: [{name: a, enable: [n], set: {n: {actions: [{latency: {ms: 9}}]}}}]\n"))
	if err != nil || y.Scenario.Name != "y" || y.Status.State != "idle" {
		t.Fatalf("AddScenarioYAML %+v %v", y, err)
	}
	if _, err := c.AddScenario(ctx, client.Scenario{Name: "y", Phases: []client.ScenarioPhase{{Name: "a"}}}); !client.IsConflict(err) {
		t.Fatalf("duplicate: %v", err)
	}
	v, err := c.StartScenario(ctx, "y", client.StartScenarioOptions{TTL: time.Hour})
	if err != nil || v.Status.State != "running" || v.Status.ExpiresAt == nil || len(v.EffectiveRules) != 1 || v.EffectiveRules[0].Actions[0].Latency.MS != 9 {
		t.Fatalf("StartScenario %+v %v", v, err)
	}
	if _, err := c.StartScenario(ctx, "y", client.StartScenarioOptions{}); !client.IsConflict(err) {
		t.Fatalf("second start: %v", err)
	}
	state, err := c.State(ctx)
	if err != nil || len(state.Scenarios) != 2 || state.ScenarioRules["n"].Scenario != "y" || !state.ScenarioRules["n"].Enabled ||
		strings.Join(state.ScenarioRules["n"].Overrides, ",") != "actions" {
		t.Fatalf("State %+v %v", state, err)
	}
	// The stream filtered on y delivers y's start event and the scenarios
	// frame.
	var sawEvent, sawFrame bool
	for !sawEvent || !sawFrame {
		select {
		case f := <-st.Frames():
			switch f.Type {
			case client.FrameEvent:
				if f.Event.Scenario != "y" || f.Event.Transition != "start" {
					t.Fatalf("event %+v", f.Event)
				}
				sawEvent = true
			case client.FrameScenarios:
				sawFrame = sawFrame || (len(f.Scenarios) == 2 && f.Scenarios[1].State == "running")
			}
		case <-ctx.Done():
			t.Fatal("no start event or scenarios frame")
		}
	}
	if evs, err := c.Log(ctx, client.LogQuery{Scenario: "y"}); err != nil || len(evs) != 1 || evs[0].Transition != "start" {
		t.Fatalf("Log %+v %v", evs, err)
	}
	if _, err := c.PutScenario(ctx, "y", client.Scenario{Phases: []client.ScenarioPhase{{Name: "b"}}}); !client.IsConflict(err) {
		t.Fatalf("put while running: %v", err)
	}
	v, err = c.StopScenario(ctx, "y")
	if err != nil || v.Status.Result != "stopped" {
		t.Fatalf("StopScenario %+v %v", v, err)
	}
	if v, err = c.PutScenario(ctx, "y", client.Scenario{Description: "b", Phases: []client.ScenarioPhase{{Name: "b"}}}); err != nil || v.Scenario.Description != "b" {
		t.Fatalf("PutScenario %+v %v", v, err)
	}
	if v, err = c.PutScenarioYAML(ctx, "y", []byte("phases: [{name: c}]\n")); err != nil || v.Scenario.Phases[0].Name != "c" {
		t.Fatalf("PutScenarioYAML %+v %v", v, err)
	}
	list, err := c.Scenarios(ctx)
	if err != nil || len(list) != 2 || list[0].Scenario.Name != "s" || list[1].Scenario.Name != "y" {
		t.Fatalf("Scenarios %+v %v", list, err)
	}
	if err := c.DeleteScenario(ctx, "y"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Scenario(ctx, "y"); !client.IsNotFound(err) {
		t.Fatalf("after delete: %v", err)
	}
	if _, err := c.Scenario(ctx, "Bad Name"); !errors.Is(err, client.ErrInvalidName) {
		t.Fatalf("invalid name: %v", err)
	}
	if res, err := c.Validate(ctx, client.Scenario{Name: "q", Phases: []client.ScenarioPhase{{Name: "a", Enable: []string{"m"}}}}); err != nil || !res.OK || res.Kind != client.ValidateKindScenario {
		t.Fatalf("Validate %+v %v", res, err)
	}
	if _, err := c.Events(ctx, client.Filter{Scenario: strings.Repeat("s", 65)}); err == nil {
		t.Fatal("long scenario filter accepted")
	}
	if _, err := c.WaitScenario(ctx, "Bad Name"); !errors.Is(err, client.ErrInvalidName) {
		t.Fatalf("WaitScenario invalid name: %v", err)
	}
	// The scenario filter also matches an event whose applied entry alone
	// names the scenario.
	only, err := c.Events(ctx, client.Filter{Scenario: "z"})
	if err != nil {
		t.Fatal(err)
	}
	defer only.Close()
	h.eng.Bus().Publish(events.Event{Kind: events.KindFault, Rule: "m", Action: "latency"})
	h.eng.Bus().Publish(events.Event{Kind: events.KindFault, Rule: "m", Action: "latency", Applied: []events.Applied{{Rule: "m", Action: "latency", Scenario: "z"}}})
	for f := range only.Frames() {
		if f.Type == client.FrameEvent {
			if len(f.Event.Applied) != 1 || f.Event.Applied[0].Scenario != "z" {
				t.Fatalf("event %+v", f.Event)
			}
			break
		}
	}
}

// gate serves the API through a handler that can refuse the event stream
// and hold scenario reads after the first.
type gate struct {
	h       http.Handler
	noWS    bool
	reads   atomic.Int32
	release chan struct{}
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/events" && g.noWS:
		http.Error(w, `{"error":"no streams"}`, http.StatusServiceUnavailable)
		return
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/scenarios/"):
		if g.reads.Add(1) > 1 && g.release != nil {
			<-g.release
		}
	}
	g.h.ServeHTTP(w, r)
}

func gatedClient(t *testing.T, h *harness, g *gate) *client.Client {
	t.Helper()
	g.h = h.srv.Handler()
	ts := httptest.NewServer(g)
	t.Cleanup(ts.Close)
	c, err := client.New(ts.URL, h.srv.Token(), client.WithHostHeader(h.addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestWaitScenario(t *testing.T) {
	h, ctx := scenarioHarness(t)
	c := h.c
	// Not running: returned at once.
	if v, err := c.WaitScenario(ctx, "s"); err != nil || v.Status.State != "idle" {
		t.Fatalf("idle %+v %v", v, err)
	}
	// The stream reports the end long before the first poll.
	if _, err := c.StartScenario(ctx, "s", client.StartScenarioOptions{TTL: 100 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	v, err := c.WaitScenario(ctx, "s")
	if err != nil || v.Status.Result != "expired" || v.Status.Run != 1 {
		t.Fatalf("wait %+v %v", v, err)
	}
	if d := time.Since(t0); d > 900*time.Millisecond {
		t.Fatalf("took %v: the stream was not used", d)
	}
	// Without a stream it polls.
	polled := gatedClient(t, h, &gate{noWS: true})
	if _, err := c.StartScenario(ctx, "s", client.StartScenarioOptions{TTL: 100 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if v, err := polled.WaitScenario(ctx, "s"); err != nil || v.Status.Result != "expired" || v.Status.Run != 2 {
		t.Fatalf("polled wait %+v %v", v, err)
	}
	// ctx ends the wait.
	if _, err := c.StartScenario(ctx, "s", client.StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := c.WaitScenario(short, "s"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx: %v", err)
	}
	if _, err := c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
}

// TestWaitScenarioNewerRun: a run replaced and restarted while
// WaitScenario waits is never reported as the run it waited for.
func TestWaitScenarioNewerRun(t *testing.T) {
	h, ctx := scenarioHarness(t)
	g := &gate{release: make(chan struct{})}
	gc := gatedClient(t, h, g)
	if _, err := h.c.StartScenario(ctx, "s", client.StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	type result struct {
		v   *client.ScenarioView
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := gc.WaitScenario(ctx, "s")
		done <- result{v, err}
	}()
	for g.reads.Load() == 0 { // the waiter has pinned run 1
		time.Sleep(5 * time.Millisecond)
	}
	cfg, err := h.c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Scenarios[0].Description = "replaced"
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.StartScenario(ctx, "s", client.StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	close(g.release)
	r := <-done
	if !errors.Is(r.err, client.ErrScenarioRunLost) {
		t.Fatalf("wait %+v %v", r.v, r.err)
	}
	// The scenario deleted while waiting: a not-found error.
	if _, err := h.c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.StartScenario(ctx, "s", client.StartScenarioOptions{}); err != nil {
		t.Fatal(err)
	}
	go func() {
		v, err := h.c.WaitScenario(ctx, "s")
		done <- result{v, err}
	}()
	time.Sleep(50 * time.Millisecond)
	cfg.Scenarios = nil
	if _, err := h.c.PutConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if r := <-done; !client.IsNotFound(r.err) {
		t.Fatalf("removed: %+v %v", r.v, r.err)
	}
}

// deadlineTB is a fakeTB with a test deadline.
type deadlineTB struct {
	fakeTB
	deadline time.Time
}

func (d *deadlineTB) Deadline() (time.Time, bool) { return d.deadline, true }

func TestMustScenario(t *testing.T) {
	h, ctx := scenarioHarness(t)
	ttl := func(v *client.ScenarioView) time.Duration {
		return v.Status.ExpiresAt.Time().Sub(v.Status.StartedAt.Time())
	}
	tb := &fakeTB{}
	v := client.MustScenario(tb, h.c, "s")
	if len(tb.fatals) != 0 || len(tb.cleanups) != 1 || ttl(v) != 10*time.Minute {
		t.Fatalf("MustScenario %+v %+v", v, tb)
	}
	tb.cleanups[0]()
	if got, err := h.c.Scenario(ctx, "s"); err != nil || got.Status.Result != "stopped" || len(tb.errors) != 0 {
		t.Fatalf("after cleanup %+v %v %v", got, err, tb.errors)
	}
	// The deadline bounds the default ttl; a run that already ended is
	// stopped as far as the cleanup is concerned.
	dtb := &deadlineTB{deadline: time.Now().Add(time.Minute)}
	if v := client.MustScenario(dtb, h.c, "s"); ttl(v) > time.Minute || ttl(v) < 50*time.Second {
		t.Fatalf("ttl %v", ttl(v))
	}
	if _, err := h.c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	dtb.cleanups[0]()
	if len(dtb.errors) != 0 {
		t.Fatalf("cleanup of an ended run: %v", dtb.errors)
	}
	past := &deadlineTB{deadline: time.Now().Add(-time.Hour)}
	if v := client.MustScenario(past, h.c, "s", client.StartScenarioOptions{}); ttl(v) != time.Second {
		t.Fatalf("past deadline ttl %v", ttl(v))
	}
	past.cleanups[0]()
	if v := client.MustScenario(&fakeTB{}, h.c, "s", client.StartScenarioOptions{TTL: time.Hour}); ttl(v) != time.Hour {
		t.Fatalf("explicit ttl %v", ttl(v))
	}
	// The cleanup leaves alone a newer run that another client started.
	if _, err := h.c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	mine := &fakeTB{}
	client.MustScenario(mine, h.c, "s")
	if _, err := h.c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.StartScenario(ctx, "s", client.StartScenarioOptions{TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	mine.cleanups[0]()
	if got, err := h.c.Scenario(ctx, "s"); err != nil || got.Status.State != "running" || len(mine.errors) != 0 {
		t.Fatalf("the cleanup stopped a newer run: %+v %v %v", got, err, mine.errors)
	}
	bad := &fakeTB{}
	client.MustScenario(bad, h.c, "nope")
	if len(bad.fatals) != 1 || len(bad.cleanups) != 0 {
		t.Fatalf("MustScenario failure %+v", bad)
	}
	if _, err := h.c.StopScenario(ctx, "s"); err != nil {
		t.Fatal(err)
	}
}

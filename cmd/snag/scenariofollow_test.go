package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/scenario"
	"github.com/zuhef/snag/pkg/client"
)

// fakeFollow is a server for a foreground "snag scenario start s" whose
// event stream is refused (too many streams), so the command polls. Its
// start answers run 5 of a two-phase scenario; each GET of the scenario
// answers what get returns; stops are counted.
type fakeFollow struct {
	mu      sync.Mutex
	get     func(w http.ResponseWriter)
	stops   int
	release chan struct{} // when set, the start says so on arrived and waits for it
	arrived chan struct{}
}

// followView is run 5 of s, in state st with result res, defined by def.
func followView(def rules.Scenario, managed []string, run uint64, st scenario.State, res scenario.Result) scenario.View {
	start := rules.NewTimestamp(time.Now().Add(-time.Second))
	v := scenario.View{Scenario: def, Managed: managed, Status: scenario.Status{State: st, Run: run, Result: res, StartedAt: &start,
		Phases: []scenario.PhaseStatus{{Name: def.Phases[0].Name, StartedAt: start}}}}
	if res != "" {
		end := rules.NewTimestamp(start.Time().Add(time.Second))
		v.Status.EndedAt = &end
	}
	return v
}

var followDef = rules.Scenario{Name: "s", Phases: []rules.ScenarioPhase{{Name: "a", Duration: rules.Duration(time.Hour), Enable: []string{"x"}}, {Name: "b"}}}

func startFakeFollow(t *testing.T, f *fakeFollow) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		release, get := f.release, f.get
		f.mu.Unlock()
		switch r.URL.Path {
		case "/v1/events":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"too many event streams"}`))
		case "/v1/scenarios/s/start":
			if release != nil {
				f.arrived <- struct{}{}
				<-release
			}
			_ = json.NewEncoder(w).Encode(followView(followDef, []string{"x", "y"}, 5, scenario.StateRunning, ""))
		case "/v1/scenarios/s/stop":
			f.mu.Lock()
			f.stops++
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(followView(followDef, []string{"x", "y"}, 5, scenario.StateEnded, scenario.ResultStopped))
		case "/v1/scenarios/s":
			get(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv(client.EnvAPI, srv.URL)
	t.Setenv(client.EnvToken, strings.Repeat("t", 43))
}

// answer makes a get function that writes v.
func answer(v scenario.View) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(v) }
}

// TestScenarioFollowPolling covers the ends of a foreground run the
// command learns by polling, the event stream being refused.
func TestScenarioFollowPolling(t *testing.T) {
	isolateHome(t)
	other := rules.Scenario{Name: "s", Phases: []rules.ScenarioPhase{{Name: "z"}}}
	for _, tc := range []struct {
		name     string
		get      func(http.ResponseWriter)
		out, err string
	}{
		{"removed", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"scenario not found"}`))
		}, "scenario s ended (removed)\n", ""},
		{"newer run", answer(followView(followDef, nil, 6, scenario.StateRunning, "")), "", "run 5 ended and run 6 started"},
		// The lines of a replaced run keep the definition it ran.
		{"replaced", answer(followView(other, nil, 5, scenario.StateEnded, scenario.ResultReplaced)), "scenario s ended (replaced) after 1s; 2 rules restored\n", ""},
		{"connection lost", func(w http.ResponseWriter) {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
		}, "", "lost the connection to snag; the scenario keeps running until it ends or expires"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startFakeFollow(t, &fakeFollow{get: tc.get})
			out, errb, done := startForeground(t, "s")
			if code := exitCode(t, done, errb); code != 1 {
				t.Fatalf("exit %d\n%s%s", code, out, errb)
			}
			head := "scenario s started (run 5; 2 phases: 1h, then until stopped)\n+00:00  a (1/2)  1h  enable x\n"
			if out.String() != head+tc.out || !strings.Contains(errb.String(), tc.err) {
				t.Fatalf("stdout %q\nstderr %q", out, errb)
			}
		})
	}
}

// TestScenarioFollowSignals: signals reach a foreground start before its
// follow loop, and a signal stops only the run the command started.
func TestScenarioFollowSignals(t *testing.T) {
	isolateHome(t)
	running := answer(followView(followDef, []string{"x", "y"}, 5, scenario.StateRunning, ""))

	t.Run("during the start", func(t *testing.T) {
		send := fakeSignals(t)
		forced := make(chan int, 2)
		prevExit, prevGrace := forceExit, signalGrace
		forceExit = func(code int) { forced <- code }
		signalGrace = 50 * time.Millisecond
		t.Cleanup(func() { forceExit, signalGrace = prevExit, prevGrace })
		f := &fakeFollow{get: running, release: make(chan struct{}), arrived: make(chan struct{}, 1)}
		startFakeFollow(t, f)
		var once sync.Once
		releaseStart := func() { once.Do(func() { close(f.release) }) }
		t.Cleanup(releaseStart) // before the server closes
		out, errb, done := startForeground(t, "s")
		select {
		case <-f.arrived:
		case <-time.After(5 * time.Second):
			t.Fatalf("the start never reached the server; stderr %q", errb)
		}
		send(syscall.SIGINT)
		send(syscall.SIGTERM)
		select {
		case code := <-forced:
			if code != 128+int(syscall.SIGTERM) {
				t.Fatalf("forced exit %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a second signal did not end a blocked start")
		}
		releaseStart()
		// The start that went through is stopped.
		if code := exitCode(t, done, errb); code != 130 || !strings.Contains(out.String(), "scenario s stopped after 1s") {
			t.Fatalf("exit %d\n%s%s", code, out, errb)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.stops != 1 {
			t.Fatalf("%d stops", f.stops)
		}
	})

	for _, tc := range []struct {
		name     string
		get      func(http.ResponseWriter)
		out, err string
	}{
		{"run already ended", answer(followView(followDef, []string{"x", "y"}, 5, scenario.StateEnded, scenario.ResultCompleted)),
			"scenario s completed after 1s; 2 rules restored\n", ""},
		{"newer run", answer(followView(followDef, nil, 6, scenario.StateRunning, "")), "", "run 5 ended and run 6 started"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send := fakeSignals(t)
			f := &fakeFollow{get: running}
			startFakeFollow(t, f)
			out, errb, done := startForeground(t, "s")
			waitFor(t, out, "enable x\n")
			f.mu.Lock()
			f.get = tc.get
			f.mu.Unlock()
			send(syscall.SIGINT)
			if code := exitCode(t, done, errb); code != 130 || !strings.HasSuffix(out.String(), "enable x\n"+tc.out) || !strings.Contains(errb.String(), tc.err) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errb)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.stops != 0 {
				t.Fatalf("stopped a run it did not start")
			}
		})
	}
}

// TestScenarioFollowStreamEnd: a view read that fails before the event
// stream ends waits for the stream (draining frames that still arrive) to
// tell a snag shutdown from a lost connection, and a signal during that
// wait still stops the run.
func TestScenarioFollowStreamEnd(t *testing.T) {
	isolateHome(t)
	const lost = "lost the connection to snag; the scenario keeps running until it ends or expires"
	for _, tc := range []struct {
		name   string
		end    func(c *websocket.Conn) // nil leaves the stream open
		signal bool                    // send SIGINT during the wait
		code   int
		err    string
	}{
		{"shutdown", func(c *websocket.Conn) { _ = c.Close(websocket.StatusGoingAway, "server shutting down") }, false, 1, "snag is shutting down; the run ends with it"},
		{"lost", func(c *websocket.Conn) { _ = c.CloseNow() }, false, 1, lost},
		{"silent stream", nil, false, 1, lost},
		{"signal", nil, true, 130, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var send func(os.Signal)
			if tc.signal {
				send = fakeSignals(t)
			}
			started, readFailed, signaled, done := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			var mu sync.Mutex
			stops := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/events":
					c, err := websocket.Accept(w, r, nil)
					if err != nil {
						return
					}
					frame := func(b string) { _ = c.Write(r.Context(), websocket.MessageText, []byte(b)) }
					frame(`{"type":"state"}`)
					<-started
					frame(`{"type":"scenarios","scenarios":[]}`)
					<-readFailed
					// A frame arrives during the wait, before the end.
					frame(`{"type":"stats","stats":{}}`)
					time.Sleep(200 * time.Millisecond)
					if tc.end != nil {
						tc.end(c)
						return
					}
					cctx := c.CloseRead(r.Context())
					select {
					case <-done:
					case <-cctx.Done():
					}
				case "/v1/scenarios/s/start":
					close(started)
					_ = json.NewEncoder(w).Encode(followView(followDef, []string{"x"}, 5, scenario.StateRunning, ""))
				case "/v1/scenarios/s/stop":
					mu.Lock()
					stops++
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(followView(followDef, []string{"x"}, 5, scenario.StateEnded, scenario.ResultStopped))
				case "/v1/scenarios/s":
					select {
					case <-signaled:
						_ = json.NewEncoder(w).Encode(followView(followDef, []string{"x"}, 5, scenario.StateRunning, ""))
						return
					default:
					}
					// The read fails first, as when snag stops its API.
					if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
						_ = c.Close()
					}
					once.Do(func() { close(readFailed) })
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(done) })
			t.Setenv(client.EnvAPI, srv.URL)
			t.Setenv(client.EnvToken, strings.Repeat("t", 43))
			out, errb, exited := startForeground(t, "s")
			var sent time.Time
			if tc.signal {
				select {
				case <-readFailed:
				case <-time.After(15 * time.Second):
					t.Fatalf("no read failure; stderr %q", errb.String())
				}
				time.Sleep(300 * time.Millisecond) // inside the wait
				close(signaled)
				sent = time.Now()
				send(syscall.SIGINT)
			}
			if code := exitCode(t, exited, errb); code != tc.code || !strings.Contains(errb.String(), tc.err) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errb)
			}
			if d := time.Since(sent); tc.signal && d > time.Second {
				t.Fatalf("exited %v after the signal; the wait must not delay it", d)
			}
			mu.Lock()
			defer mu.Unlock()
			if want := map[bool]int{true: 1}[tc.signal]; stops != want {
				t.Fatalf("%d stops, want %d", stops, want)
			}
		})
	}
}

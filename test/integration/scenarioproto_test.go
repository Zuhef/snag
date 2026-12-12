//go:build integration

package integration

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// waitPhase waits until the run of scenario name is in phase.
func waitPhase(t testing.TB, c *client.Client, name, phase string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		v, err := c.Scenario(ctxFor(t, 10*time.Second), name)
		if err != nil {
			t.Fatal(err)
		}
		if v.Status.Phase != nil && v.Status.Phase.Name == phase {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("scenario %s never reached phase %s: %+v", name, phase, v.Status)
		}
	}
}

// wantOwned checks that ev is a fault of rule's action decided in phase of
// scenario s, or, with rule "", a pass that no rule or scenario touched.
func wantOwned(t testing.TB, ev client.Event, rule, action, s, phase string) {
	t.Helper()
	if rule == "" {
		if ev.Kind != client.KindPass || ev.Rule != "" || ev.Scenario != "" || ev.ScenarioPhase != "" || len(ev.Applied) != 0 {
			t.Errorf("want a pass without an owner: %s", evJSON(ev))
		}
		return
	}
	want := []client.Applied{{Rule: rule, Action: action, Scenario: s, ScenarioPhase: phase}}
	if ev.Kind != client.KindFault || ev.Rule != rule || ev.Action != action || ev.Scenario != s || ev.ScenarioPhase != phase ||
		fmt.Sprint(ev.Applied) != fmt.Sprint(want) {
		t.Errorf("want a %s fault of %s in %s/%s: %s", action, rule, s, phase, evJSON(ev))
	}
}

// wantRun checks the config events of scenario name: one run that started
// in the first of phases, entered each of the others in turn and ended in
// the last; and that view, the run as it ended, counted fires[i] of rule in
// phase i.
func wantRun(t testing.TB, c *client.Client, view *client.ScenarioView, name, rule string, phases []string, fires []uint64) {
	t.Helper()
	evs, err := c.Log(ctxFor(t, 10*time.Second), client.LogQuery{Kind: client.KindConfig, Scenario: name, Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range evs {
		got = append(got, ev.Transition+" "+ev.Scenario+"/"+ev.ScenarioPhase)
	}
	want := []string{"start " + name + "/" + phases[0]}
	for _, p := range phases[1:] {
		want = append(want, "phase "+name+"/"+p)
	}
	want = append(want, "end "+name+"/"+phases[len(phases)-1])
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("transitions:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if view.Status.Result != "stopped" || len(view.Status.Phases) != len(phases) {
		t.Fatalf("run %+v", view.Status)
	}
	for i, p := range view.Status.Phases {
		if p.Name != phases[i] || p.Stats == nil || p.Stats.Rules[rule] != fires[i] {
			t.Errorf("phase %d: %+v stats %+v, want %d fires of %s", i, p, p.Stats, fires[i], rule)
		}
	}
}

// TestScenarioRedis runs a scenario over a redis proxy: the client gets
// the error of each phase, the server never sees the refused SET, and the
// events name the phase that decided them; once the run is stopped the
// SET goes through.
func TestScenarioRedis(t *testing.T) {
	e := startRedisSnag(t, "", `rules:
  - {name: ro, proxy: cache, enabled: false, match: {redis_command: set}, actions: [{redis_error: {preset: redis_readonly}}]}
scenarios:
  - name: flap
    phases:
      - {name: readonly, duration: 3s, enable: [ro]}
      - {name: loading, enable: [ro], set: {ro: {actions: [{redis_error: {preset: redis_loading}}]}}}
`)
	c, d := e.dial(t, 2), e.direct(t, 2)
	k := e.key(t, "k")
	api := e.snag.Client

	since := e.lastSeq(t)
	if _, err := api.StartScenario(ctxFor(t, 10*time.Second), "flap", client.StartScenarioOptions{TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	c.expect("-READONLY You can't write against a read only replica.\r\n", "SET", k, "v")
	wantOwned(t, e.terminal(t, since, "set"), "ro", "redis_error", "flap", "readonly")
	wantExists(t, d, k, 0)

	waitPhase(t, api, "flap", "loading")
	since = e.lastSeq(t)
	c.expect("-LOADING Redis is loading the dataset in memory\r\n", "SET", k, "v")
	wantOwned(t, e.terminal(t, since, "set"), "ro", "redis_error", "flap", "loading")
	wantExists(t, d, k, 0)

	view, err := api.StopScenario(ctxFor(t, 10*time.Second), "flap")
	if err != nil {
		t.Fatal(err)
	}
	since = e.lastSeq(t)
	c.expect("+OK\r\n", "SET", k, "v")
	wantOwned(t, e.terminal(t, since, "set"), "", "", "", "")
	wantExists(t, d, k, 1)
	d.do("DEL", k)
	wantRun(t, api, view, "flap", "ro", []string{"readonly", "loading"}, []uint64{1, 1})
}

// TestScenarioMySQL runs a scenario, started with snag scenario start, over
// a mysql proxy on mysqld and MariaDB: the client gets the error of each
// phase, the server never runs the refused UPDATE, and the events name the
// phase that decided them; once the run is stopped the UPDATE runs.
func TestScenarioMySQL(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", `rules:
  - {name: dl, proxy: db, enabled: false, match: {statement: "^update sc "}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
scenarios:
  - name: flap
    phases:
      - {name: deadlock, duration: 3s, enable: [dl]}
      - {name: lockwait, enable: [dl], set: {dl: {actions: [{mysql_error: {preset: mysql_lock_wait_timeout}}]}}}
`)
		e.exec(t, "CREATE TABLE sc (id INT PRIMARY KEY, v INT NOT NULL)")
		e.exec(t, "INSERT INTO sc VALUES (1, 0)")
		c := e.dial(t, e.acct, 0)
		const upd = "UPDATE sc SET v = v + 1 WHERE id = 1"
		// step sends upd and returns its event.
		step := func(wantErr func()) client.Event {
			t.Helper()
			since := e.mark()
			wantErr()
			var out client.Event
			waitFor(t, "the event of "+upd, func() bool {
				e.mu.Lock()
				defer e.mu.Unlock()
				for _, ev := range e.evs[since:] {
					if (ev.Kind == client.KindPass || ev.Kind == client.KindFault) && strings.HasPrefix(ev.Detail, "UPDATE sc ") {
						out = ev
						return true
					}
				}
				return false
			})
			return out
		}

		e.snag.CLI("scenario", "start", "flap", "--ttl", "1m", "--detach")
		ev := step(func() { wantServerErr(t, c, upd, 1213, "40001", deadlockMsg) })
		wantOwned(t, ev, "dl", "mysql_error", "flap", "deadlock")
		if got := e.scalar(t, "SELECT v FROM sc WHERE id = 1"); got != "0" {
			t.Errorf("v = %s after the refused UPDATE", got)
		}

		waitPhase(t, e.snag.Client, "flap", "lockwait")
		ev = step(func() { wantServerErr(t, c, upd, 1205, "HY000", lockWaitMsg) })
		wantOwned(t, ev, "dl", "mysql_error", "flap", "lockwait")
		if got := e.scalar(t, "SELECT v FROM sc WHERE id = 1"); got != "0" {
			t.Errorf("v = %s after the refused UPDATE", got)
		}

		view, err := e.snag.Client.StopScenario(ctxFor(t, 10*time.Second), "flap")
		if err != nil {
			t.Fatal(err)
		}
		ev = step(func() { query(t, c, upd) })
		wantOwned(t, ev, "", "", "", "")
		if got := e.scalar(t, "SELECT v FROM sc WHERE id = 1"); got != "1" {
			t.Errorf("v = %s after the UPDATE once the run ended", got)
		}
		wantRun(t, e.snag.Client, view, "flap", "dl", []string{"deadlock", "lockwait"}, []uint64{1, 1})
	})
}

package engine

import (
	"reflect"
	"sync"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// TestExpectBlockIsCarried: the engine does not act on the expect block
// but keeps it through every commit and hands copies to OnCommit.
func TestExpectBlockIsCarried(t *testing.T) {
	doc := "version: 1\nrules:\n  - {name: r, proxy: '*', actions: [{delay: {ms: 1}}]}\nexpect:\n  fail_unfired: true\n  rules: [{name: r, min_fired: 0}]\n"
	var mu sync.Mutex
	var seen []*rules.Config
	e := newEngine(t, doc, Options{OnCommit: func(c *rules.Config) {
		mu.Lock()
		seen = append(seen, c)
		mu.Unlock()
	}})
	want := e.Config().Expect
	if want == nil || !want.FailUnfired || *want.Rules[0].MinFired != 0 {
		t.Fatalf("expect %+v", want)
	}
	// Copies only.
	e.Config().Expect.Rules[0].Name = "changed"
	if _, err := e.Apply(func(c *rules.Config) error {
		c.Rules[0].Enabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := e.Config().Expect; !reflect.DeepEqual(got, want) {
		t.Fatalf("expect after commits %+v, want %+v", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		t.Fatalf("%d commits seen", len(seen))
	}
	for _, c := range seen {
		if !reflect.DeepEqual(c.Expect, want) {
			t.Fatalf("OnCommit expect %+v", c.Expect)
		}
	}
	seen[0].Expect.FailUnfired = false
	if !e.Config().Expect.FailUnfired {
		t.Fatal("OnCommit copy aliases the engine's config")
	}
}

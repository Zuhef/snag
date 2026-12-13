package proxy

import (
	"errors"
	"testing"
)

// TestDialNoUpstream: an upstream-less proxy (an http proxy answering from
// its mock block only) never dials.
func TestDialNoUpstream(t *testing.T) {
	p := &proxy{m: &Manager{}}
	if c, err := p.dial(t.Context()); c != nil || !errors.Is(err, errNoUpstream) {
		t.Fatalf("dial: %v, %v", c, err)
	}
}

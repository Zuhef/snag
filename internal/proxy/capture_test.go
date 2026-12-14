package proxy

import (
	"sync"
	"testing"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/har"
	"github.com/zuhef/snag/internal/rules"
)

// buildEnv builds spec's handler with captures and returns its Env.
func buildEnv(t *testing.T, captures func(string) []*har.Recorder, spec rules.ProxySpec) *adapter.Env {
	t.Helper()
	var hs []*echoHandler
	var mu sync.Mutex
	m, err := NewManager(Options{
		RuleSet:   func() *rules.RuleSet { return nil },
		Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: fakeFactory(&hs, &mu)},
		Captures:  captures,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	pp, err := m.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	pp.Abort()
	return hs[0].env
}

func TestEnvCapturesLive(t *testing.T) {
	spec := rules.ProxySpec{Name: "web", Protocol: rules.ProtocolHTTP, Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", Enabled: true}
	if got := buildEnv(t, nil, spec).Captures(); got != nil {
		t.Fatalf("no Captures option: %v", got)
	}
	hm := har.NewManager()
	env := buildEnv(t, hm.Recorders, spec)
	if got := env.Captures(); got != nil {
		t.Fatalf("before any capture: %v", got)
	}
	// Captures reconciled after the Env was built are seen through it.
	hm.Reconcile([]har.CaptureConfig{
		{Name: "mine", Proxy: "web", Enabled: true, MaxEntries: 1, MaxBytes: 1 << 20},
		{Name: "theirs", Proxy: "api", Enabled: true, MaxEntries: 1, MaxBytes: 1 << 20},
	}, []string{"web", "api"})
	if got := env.Captures(); len(got) != 1 || got[0].Name() != "mine" {
		t.Fatalf("after reconcile: %v", got)
	}
}

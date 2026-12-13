package main

import (
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

func TestUpstreamLabel(t *testing.T) {
	for _, c := range []struct {
		p      rules.ProxySpec
		mocked bool
		want   string
	}{
		{rules.ProxySpec{Upstream: "a:1"}, false, "a:1"},
		{rules.ProxySpec{Upstream: "a:1", TLS: &rules.TLSSpec{Upstream: true}}, false, "a:1 (tls)"},
		{rules.ProxySpec{TLS: &rules.TLSSpec{}}, false, "-"},
		{rules.ProxySpec{TLS: &rules.TLSSpec{}}, true, "mock"},
		{rules.ProxySpec{Upstream: "a:1"}, true, "a:1 +mock"},
		{rules.ProxySpec{Upstream: "a:1", TLS: &rules.TLSSpec{Upstream: true}}, true, "a:1 (tls) +mock"},
	} {
		if got := upstreamLabel(c.p, c.mocked); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}

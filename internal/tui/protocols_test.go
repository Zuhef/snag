package tui

import (
	"slices"
	"testing"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// actionProtocols starts from every protocol a proxy can speak, so a
// preset of connection-phase actions fits a proxy of any protocol.
func TestActionProtocolsCoverEveryProtocol(t *testing.T) {
	l4 := []client.Action{{Latency: &client.LatencyAction{MS: 1}}, {Refuse: &client.Empty{}}}
	if ps := actionProtocols(l4); ps != nil {
		t.Fatalf("connection-phase actions limited to %v", ps)
	}
	p := presetItem{protocols: actionProtocols(l4)}
	for _, proto := range rules.Protocols {
		if !p.compatible(proto) {
			t.Errorf("connection-phase preset not compatible with %s", proto)
		}
	}
	if ps := actionProtocols([]client.Action{{Delay: &client.DelayAction{MS: 1}}}); !slices.Equal(ps, []client.Protocol{client.ProtocolHTTP, client.ProtocolGRPC}) {
		t.Fatalf("delay protocols %v", ps)
	}
	if ps := actionProtocols([]client.Action{{RedisDelay: &rules.RedisDelayAction{MS: 1}}}); !slices.Equal(ps, []client.Protocol{rules.ProtocolRedis}) {
		t.Fatalf("redis_delay protocols %v", ps)
	}
	if ps := actionProtocols([]client.Action{{MySQLDelay: &rules.MySQLDelayAction{MS: 1}}}); !slices.Equal(ps, []client.Protocol{rules.ProtocolMySQL}) {
		t.Fatalf("mysql_delay protocols %v", ps)
	}
}

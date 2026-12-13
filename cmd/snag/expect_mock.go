package main

import (
	"fmt"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// checkMockMisses is the kind of the max_mock_misses check.
const checkMockMisses = "mock_misses"

// mockMissesCheck bounds the requests of a proxy no mock route answered.
// The count is exact, so it needs no sample floor, and a known proxy that
// saw no request passes; an unknown one (a mistyped name) with no more
// misses than the limit is INCONCLUSIVE.
func mockMissesCheck(pe *rules.ProxyExpect, ps events.ProxyStats, unknownStats bool, proto rules.Protocol, protoKnown bool) expectCheck {
	limit := *pe.MaxMockMisses
	c := expectCheck{
		ID: "proxy:" + pe.Name + ":max_mock_misses", Kind: checkMockMisses, Target: pe.Name,
		Limit: limit, Threshold: fmt.Sprintf("mock misses <= %d", limit),
	}
	switch {
	case unknownStats:
		c.Verdict = verdictInconclusive
		c.Detail = "proxy statistics overflowed: the traffic of this proxy was counted under _other"
	case ps.MockMisses > limit:
		// Counted misses are proof even for a proxy the command added
		// and removed again.
		c.Observed, c.Verdict = ps.MockMisses, verdictFail
		c.Detail = fmt.Sprintf("%d mock misses (requests no route matched), more than %d", ps.MockMisses, limit)
	case !protoKnown:
		c.Verdict = verdictInconclusive
		c.Detail = "protocol unknown: the proxy is in neither the start nor the final config"
	case proto != rules.ProtocolHTTP:
		c.Verdict = verdictInconclusive
		c.Detail = fmt.Sprintf("not measured for %s proxies (only http)", proto)
	default:
		c.Observed, c.Verdict = ps.MockMisses, verdictPass
	}
	return c
}

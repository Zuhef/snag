package tui

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

func TestEventLineRetryAfterBadge(t *testing.T) {
	for _, tc := range []struct {
		info *client.RetryAfterInfo
		want []string
	}{
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 1234, ArmedReqID: 3}, []string{"early retry 1.2s (armed by #3)"}},
		{&client.RetryAfterInfo{Violation: true, EarlyMS: 60, ArmedReqID: 3, Refaulted: true}, []string{"early retry 60ms (armed by #3), refaulted"}},
		{&client.RetryAfterInfo{Honored: true, WaitedMS: 2100, ArmedReqID: 9}, []string{"retry ok after 2.1s"}},
		{&client.RetryAfterInfo{ArmedMS: 30000}, []string{"retry-after 30s"}},
		{&client.RetryAfterInfo{ArmedMS: 1000, Honored: true, WaitedMS: 5}, []string{"retry ok after 5ms", "retry-after 1s"}},
	} {
		line := eventLine(&client.Event{Kind: client.KindPass, Proxy: "web", ReqID: 4, Status: 429, RetryAfter: tc.info, Detail: "tail"})
		for _, w := range tc.want {
			if !strings.Contains(line, w) {
				t.Errorf("eventLine(%+v) = %q, want %q", tc.info, line, w)
			}
		}
		if !strings.HasSuffix(line, "  tail") {
			t.Errorf("detail must stay last: %q", line)
		}
	}
	if line := eventLine(&client.Event{Kind: client.KindPass, Proxy: "web", ReqID: 4}); strings.Contains(line, "retry") {
		t.Fatalf("no field: %q", line)
	}
	// An action label without a schema entry renders as text.
	line := eventLine(&client.Event{Kind: client.KindFault, Proxy: "web", ReqID: 5,
		Applied: []client.Applied{{Rule: "_retry_after", Action: "retry_after_refault"}}})
	if !strings.Contains(line, "_retry_after:retry_after_refault") {
		t.Fatalf("refault line %q", line)
	}
}

package main

import (
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// TestFormatEventMock: a mocked request shows mock=<route> and a miss
// mock_miss, after the scenario attribution and before the request line.
func TestFormatEventMock(t *testing.T) {
	for _, tc := range []struct {
		e    client.Event
		want string
	}{
		{client.Event{Mock: "a"}, " [r/truncate] scenario=s/one mock=a GET /a status=200"},
		{client.Event{MockMiss: true}, " [r/truncate] scenario=s/one mock_miss GET /a status=200"},
		{client.Event{}, " [r/truncate] scenario=s/one GET /a status=200"},
	} {
		e := tc.e
		e.Kind, e.Proxy, e.ReqID, e.Rule, e.Action = "fault", "web", 2, "r", "truncate"
		e.Scenario, e.ScenarioPhase, e.Method, e.Path, e.Status = "s", "one", "GET", "/a", 200
		if got := formatEvent(&e); !strings.HasSuffix(got, "fault      web req=2"+tc.want) {
			t.Errorf("formatEvent = %q, want suffix %q", got, tc.want)
		}
	}
}

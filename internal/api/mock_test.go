package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/rules"
)

// TestMockViewWithoutTable: a route the rule set in force has no table
// for (a commit in between) shows no hits and its first response next.
func TestMockViewWithoutTable(t *testing.T) {
	h := newHarness(t)
	v := h.srv.mockView(&rules.ProxySpec{Name: "ghost", Mock: &rules.MockSpec{Routes: []rules.MockRoute{{Name: "r"}}}})
	if got := v.Status; len(got.Routes) != 1 || got.Routes[0] != (MockRouteStatus{Name: "r", NextResponse: 1}) || !got.UpstreamLess || !got.BlockUnmatchedEffective {
		t.Fatalf("status %+v", got)
	}
}

// TestStateNoFilesRoot: without a files root the state says so with "".
func TestStateNoFilesRoot(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/v1/state", nil); r.status != 200 || !strings.Contains(string(r.body), `"files_root":""`) {
		t.Fatalf("state: %d %s", r.status, r.body)
	}
}

// TestRespondProxyFallback: the view written for a proxy a concurrent
// request removed omits the mock block too.
func TestRespondProxyFallback(t *testing.T) {
	h := newHarness(t)
	rec := httptest.NewRecorder()
	h.srv.respondProxy(rec, 200, rules.ProxySpec{Name: "gone", Mock: &rules.MockSpec{BlockUnmatched: true}})
	if body := rec.Body.String(); !strings.Contains(body, `"name":"gone"`) || strings.Contains(body, "block_unmatched") {
		t.Fatalf("view %s", body)
	}
}

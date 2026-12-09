//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// decisionRun starts snag with seed, sends identical sequential traffic and
// returns the per-request decision sequence read back with
// "snag log --json" (kind and rules, in seq order) and the statuses the
// client saw.
func decisionRun(t *testing.T, up *httpUpstream, seed int) (decisions []string, statuses []int) {
	t.Helper()
	snag := startSnag(t, httpProxyConfig(seed, up.Addr(), `
  - name: flaky-a
    proxy: web
    match: { path: "/a*" }
    trigger: { percent: 40 }
    actions:
      - abort: { status: 503 }
  - name: jitter-any
    proxy: web
    trigger: { percent: 25 }
    actions:
      - set_headers: { response: { x-snag-touched: "1" } }
`))
	defer snag.Stop()
	hc := httpClient(t)
	base := "http://" + snag.Addr("web")
	const n = 120
	for i := 0; i < n; i++ {
		path := "/a"
		if i%3 == 2 {
			path = "/b"
		}
		st, _, _, err := get(t, hc, fmt.Sprintf("%s%s?i=%d", base, path, i), nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		statuses = append(statuses, st)
	}
	out := snag.CLI("log", "--json", "--limit", "10000", "--proxy", "web")
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var lastSeq uint64
	for sc.Scan() {
		var e client.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("snag log --json line is not an event: %v: %s", err, sc.Text())
		}
		if e.Seq <= lastSeq {
			t.Fatalf("snag log --json not in seq order: %d after %d", e.Seq, lastSeq)
		}
		lastSeq = e.Seq
		if e.Kind != client.KindFault && e.Kind != client.KindPass {
			continue
		}
		var rs []string
		for _, a := range e.Applied {
			rs = append(rs, a.Rule+"/"+a.Action)
		}
		decisions = append(decisions, e.Kind+"("+strings.Join(rs, ",")+")@"+e.Path)
	}
	if len(decisions) != n {
		t.Fatalf("got %d decisions from snag log, want %d", len(decisions), n)
	}
	return decisions, statuses
}

func TestDeterminism(t *testing.T) {
	up := startHTTPUpstream(t)
	d1, s1 := decisionRun(t, up, 42)
	d2, s2 := decisionRun(t, up, 42)
	d3, s3 := decisionRun(t, up, 43)

	faults := 0
	for i := range d1 {
		if d1[i] != d2[i] {
			t.Errorf("same seed, request %d: %s vs %s", i, d1[i], d2[i])
		}
		if strings.HasPrefix(d1[i], "fault") {
			faults++
		}
	}
	if fmt.Sprint(s1) != fmt.Sprint(s2) {
		t.Errorf("same seed, different client-visible statuses")
	}
	if faults == 0 || faults == len(d1) {
		t.Fatalf("degenerate decision sequence (%d faults of %d)", faults, len(d1))
	}
	diff := 0
	for i := range d1 {
		if d1[i] != d3[i] {
			diff++
		}
	}
	if diff == 0 || fmt.Sprint(s1) == fmt.Sprint(s3) {
		t.Errorf("seeds 42 and 43 produced identical decisions")
	}
	t.Logf("seed 42: %d faults of %d requests; seed 43 differs in %d decisions", faults, len(d1), diff)
}

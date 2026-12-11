package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// raDoc is a config with one proxy of each protocol (plus a second http
// proxy) and the given retry_after block (YAML lines indented by two
// spaces under "retry_after:").
func raDoc(block string) string {
	return "version: 1\n" + evalProxies +
		"  - {name: r1, proxy: web, actions: [{abort: {status: 429, retry_after_s: 2}}]}\n" +
		"retry_after:\n" + block
}

const raProxy2 = "  - {name: web2, protocol: http, listen: \"127.0.0.1:5\", upstream: \"a:1\"}\n"

func raLoad(t testing.TB, block string) *Config {
	t.Helper()
	c, err := Load([]byte(raDoc(block)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func raCompile(t testing.TB, c *Config, prev ...*RuleSet) *RuleSet {
	t.Helper()
	rs, err := Compile(c, 1, prev...)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return rs
}

func TestRetryAfterDefaultsAndRoundTrip(t *testing.T) {
	c := raLoad(t, "  {}\n")
	ra := c.RetryAfter
	if ra == nil {
		t.Fatal("block lost")
	}
	if !reflect.DeepEqual(ra.Statuses, []int{429, 503}) || ra.Source != RetryAfterSourceAny || ra.MaxKeys != DefaultRetryAfterMaxKeys {
		t.Fatalf("defaults = %+v", ra)
	}
	if ra.Proxies != nil || ra.KeyHeaders != nil {
		t.Fatalf("empty lists must be nil: %+v", ra)
	}

	full := `  proxies: [web]
  statuses: [503, 429, 403]
  source: injected
  key_headers: [Authorization, X-Tenant]
  key_client: true
  tolerance_ms: 250
  max_keys: 10
  refault: true
`
	c = raLoad(t, full)
	ra = c.RetryAfter
	if !reflect.DeepEqual(ra.Statuses, []int{503, 429, 403}) || ra.Source != "injected" || !ra.KeyClient ||
		ra.ToleranceMS != 250 || ra.MaxKeys != 10 || !ra.Refault || !reflect.DeepEqual(ra.Proxies, []string{"web"}) ||
		!reflect.DeepEqual(ra.KeyHeaders, []string{"Authorization", "X-Tenant"}) {
		t.Fatalf("full = %+v", ra)
	}
	out, err := c.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(out)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, c2) {
		t.Fatalf("YAML round trip mismatch:\n%s", out)
	}
	j1, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := LoadJSON(j1)
	if err != nil {
		t.Fatalf("LoadJSON: %v\n%s", err, j1)
	}
	if !reflect.DeepEqual(c, c3) {
		t.Fatalf("JSON round trip mismatch:\n%s", j1)
	}
	if j2, _ := json.Marshal(c3); string(j1) != string(j2) {
		t.Fatalf("JSON not stable:\n%s\n%s", j1, j2)
	}
	var c4 Config
	if err := json.Unmarshal(j1, &c4); err != nil {
		t.Fatal(err)
	}
	c4.ApplyDefaults()
	if !reflect.DeepEqual(c.RetryAfter, c4.RetryAfter) {
		t.Fatalf("json.Unmarshal retry_after = %+v", c4.RetryAfter)
	}

	// Absent block stays absent; explicit empty lists canonicalise.
	c5, err := Load([]byte("version: 1\n" + evalProxies))
	if err != nil {
		t.Fatal(err)
	}
	if c5.RetryAfter != nil {
		t.Fatal("absent block appeared")
	}
	c6 := raLoad(t, "  {proxies: [], key_headers: []}\n")
	if c6.RetryAfter.Proxies != nil || c6.RetryAfter.KeyHeaders != nil {
		t.Fatalf("empty lists = %+v", c6.RetryAfter)
	}
}

func TestRetryAfterDeepCopy(t *testing.T) {
	c := raLoad(t, "  {proxies: [web], statuses: [429], key_headers: [A]}\n")
	d := c.DeepCopy()
	if !reflect.DeepEqual(c, d) {
		t.Fatal("copy differs")
	}
	d.RetryAfter.Proxies[0] = "x"
	d.RetryAfter.Statuses[0] = 500
	d.RetryAfter.KeyHeaders[0] = "B"
	d.RetryAfter.MaxKeys = 1
	if c.RetryAfter.Proxies[0] != "web" || c.RetryAfter.Statuses[0] != 429 || c.RetryAfter.KeyHeaders[0] != "A" || c.RetryAfter.MaxKeys == 1 {
		t.Fatalf("copy aliases the original: %+v", c.RetryAfter)
	}
}

func TestRetryAfterValidation(t *testing.T) {
	cases := []struct {
		block string
		want  []string // "field: substring"
	}{
		{"  {proxies: [web, web2]}\n", nil},
		{"  {proxies: [nope]}\n", []string{"retry_after.proxies[0]: unknown proxy"}},
		{"  {proxies: [rpc]}\n", []string{"retry_after.proxies[0]: only http proxies"}},
		{"  {proxies: [db]}\n", []string{"retry_after.proxies[0]: only http proxies"}},
		{"  {proxies: [web, web]}\n", []string{"retry_after.proxies[1]: duplicate"}},
		{"  {statuses: [299]}\n", []string{"retry_after.statuses[0]: must be 300..599"}},
		{"  {statuses: [600]}\n", []string{"retry_after.statuses[0]: must be 300..599"}},
		{"  {statuses: [429, 429]}\n", []string{"retry_after.statuses[1]: duplicate"}},
		{"  {statuses: [300,301,302,303,304,305,306,307,308,309,310,311,312,313,314,315,316]}\n", []string{"retry_after.statuses: at most 16"}},
		{"  {source: upstream}\n", []string{"retry_after.source: must be any or injected"}},
		{"  {key_headers: [A, B, C, D, E]}\n", []string{"retry_after.key_headers: at most 4"}},
		{"  {key_headers: ['bad name']}\n", []string{"retry_after.key_headers[0]: invalid header name"}},
		{"  {key_headers: [" + strings.Repeat("a", 65) + "]}\n", []string{"retry_after.key_headers[0]: at most 64 bytes"}},
		{"  {key_headers: [X-A, x-a]}\n", []string{"retry_after.key_headers[1]: duplicate"}},
		{"  {tolerance_ms: -1}\n", []string{"retry_after.tolerance_ms: must be 0..60000"}},
		{"  {tolerance_ms: 60001}\n", []string{"retry_after.tolerance_ms: must be 0..60000"}},
		{"  {max_keys: 16385}\n", []string{"retry_after.max_keys: must be 1..16384"}},
		{"  {max_keys: -3}\n", []string{"retry_after.max_keys: must be 1..16384"}},
		{"  {refault: true}\n", []string{"retry_after.refault: requires source: injected"}},
		{"  {refault: true, source: any}\n", []string{"retry_after.refault: requires source: injected"}},
		{"  {refault: true, source: injected, tolerance_ms: 60000, max_keys: 16384}\n", nil},
	}
	for _, tc := range cases {
		doc := strings.Replace(raDoc(tc.block), "rules:\n", raProxy2+"rules:\n", 1)
		_, err := Load([]byte(doc))
		var got []string
		if ve, ok := err.(ValidationErrors); ok {
			for _, fe := range ve {
				got = append(got, fe.Field+": "+fe.Message)
			}
		} else if err != nil {
			t.Fatalf("%q: %T %v", tc.block, err, err)
		}
		if len(got) != len(tc.want) {
			t.Errorf("%q: got %q, want %q", tc.block, got, tc.want)
			continue
		}
		for i := range got {
			if !strings.HasPrefix(got[i], tc.want[i]) {
				t.Errorf("%q: got %q, want prefix %q", tc.block, got[i], tc.want[i])
			}
		}
	}
	// Removing a named proxy is a dangling reference.
	c := raLoad(t, "  {proxies: [web]}\n")
	c.Rules = nil
	c.Proxies = c.Proxies[1:]
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "retry_after.proxies[0]") {
		t.Fatalf("dangling proxy: %v", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cases := []struct {
		in   []string
		ok   bool
		want time.Duration
	}{
		{[]string{"2"}, true, 2 * time.Second},
		{[]string{" 2 "}, true, 2 * time.Second},
		{[]string{"\t7\t"}, true, 7 * time.Second},
		{[]string{"0"}, true, 0},
		{[]string{"00"}, true, 0},
		{[]string{"86400"}, true, day},
		{[]string{"86401"}, true, day},
		{[]string{"9999999999"}, true, day},
		{[]string{"12345678901234567890"}, true, day},
		{[]string{"-1"}, false, 0},
		{[]string{"1.5"}, false, 0},
		{[]string{"+5"}, false, 0},
		{[]string{"2", "3"}, false, 0},
		{[]string{"2, 3"}, false, 0},
		{[]string{}, false, 0},
		{nil, false, 0},
		{[]string{""}, false, 0},
		{[]string{"soon"}, false, 0},
		{[]string{"Wed, 09 Dec 2026 12:00:30 GMT"}, true, 30 * time.Second},
		{[]string{"Wednesday, 09-Dec-26 12:01:00 GMT"}, true, time.Minute},
		{[]string{"Wed Dec  9 12:00:05 2026"}, true, 5 * time.Second},
		{[]string{"Wed, 09 Dec 2026 12:00:00 GMT"}, false, 0},
		{[]string{"Tue, 08 Dec 2026 12:00:00 GMT"}, false, 0},
		{[]string{"Fri, 11 Dec 2026 12:00:00 GMT"}, true, day},
	}
	for _, tc := range cases {
		got, ok := ParseRetryAfter(tc.in, now)
		if ok != tc.ok {
			t.Errorf("%q: ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if ok && !got.Equal(now.Add(tc.want)) {
			t.Errorf("%q: deadline = %v, want now+%v", tc.in, got, tc.want)
		}
	}
	// Only a single value that is neither form is reported as unparseable.
	for in, want := range map[string]bool{"soon": true, "-1": true, "1.5": true, "": true, "2": false,
		"Tue, 08 Dec 2026 12:00:00 GMT": false} {
		if got := RetryAfterUnparseable([]string{in}); got != want {
			t.Errorf("RetryAfterUnparseable(%q) = %v, want %v", in, got, want)
		}
	}
	if RetryAfterUnparseable([]string{"x", "y"}) || RetryAfterUnparseable(nil) {
		t.Error("several or no values are ignored, not unparseable")
	}
}

func FuzzParseRetryAfter(f *testing.F) {
	for _, s := range []string{"2", " 2 ", "00", "12345678901234567890", "-1", "1.5", "",
		"Wed, 09 Dec 2026 12:00:30 GMT", "Wednesday, 09-Dec-26 12:01:00 GMT", "Wed Dec  9 12:00:05 2026",
		"Fri, 11 Dec 2099 12:00:00 GMT", "Mon, 01 Jan 0001 00:00:00 GMT"} {
		f.Add(s, s, false)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, a, b string, two bool) {
		vals := []string{a}
		if two {
			vals = append(vals, b)
		}
		d, ok := ParseRetryAfter(vals, now)
		_ = RetryAfterUnparseable(vals)
		if !ok {
			return
		}
		if two {
			t.Fatalf("two values armed: %q", vals)
		}
		if d.Before(now) || d.After(now.Add(24*time.Hour)) {
			t.Fatalf("%q: deadline %v outside [now, now+24h]", vals, d)
		}
	})
}

// raHeaders returns a header lookup over m (names case-insensitive).
func raHeaders(m map[string]string) func(string) []string {
	return func(name string) []string {
		for k, v := range m {
			if strings.EqualFold(k, name) {
				return []string{v}
			}
		}
		return nil
	}
}

func TestRetryTrackerCoverage(t *testing.T) {
	doc := strings.Replace(raDoc("  {}\n"), "rules:\n", raProxy2+"rules:\n", 1)
	c, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs := raCompile(t, c)
	if rs.RetryAfter("web") == nil || rs.RetryAfter("web2") == nil {
		t.Fatal("every http proxy is covered by default")
	}
	if rs.RetryAfter("web") != rs.RetryAfter("web2") {
		t.Fatal("one tracker per config")
	}
	for _, p := range []string{"rpc", "db", "raw", "nope", ""} {
		if rs.RetryAfter(p) != nil {
			t.Fatalf("%s covered", p)
		}
	}
	c.RetryAfter.Proxies = []string{"web2"}
	rs = raCompile(t, c)
	if rs.RetryAfter("web") != nil || rs.RetryAfter("web2") == nil {
		t.Fatal("proxies list ignored")
	}
	c.RetryAfter = nil
	rs = raCompile(t, c)
	if rs.RetryAfter("web") != nil || rs.RetryAfter("web2") != nil {
		t.Fatal("no block must mean no tracker")
	}
	var nilRS *RuleSet
	if nilRS.RetryAfter("web") != nil {
		t.Fatal("nil RuleSet")
	}
}

func TestRetryTrackerKey(t *testing.T) {
	c := raLoad(t, "  {key_headers: [Authorization], key_client: true}\n")
	tr := raCompile(t, c).RetryAfter("web")
	base := tr.Key("web", "GET", "/a", raHeaders(map[string]string{"Authorization": "t1"}), "127.0.0.1")
	same := tr.Key("web", "GET", "/a", raHeaders(map[string]string{"authorization": "t1"}), "127.0.0.1")
	if base != same {
		t.Fatal("same request, different key")
	}
	for name, k := range map[string]uint64{
		"proxy":  tr.Key("web2", "GET", "/a", raHeaders(map[string]string{"Authorization": "t1"}), "127.0.0.1"),
		"method": tr.Key("web", "POST", "/a", raHeaders(map[string]string{"Authorization": "t1"}), "127.0.0.1"),
		"path":   tr.Key("web", "GET", "/b", raHeaders(map[string]string{"Authorization": "t1"}), "127.0.0.1"),
		"token":  tr.Key("web", "GET", "/a", raHeaders(map[string]string{"Authorization": "t2"}), "127.0.0.1"),
		"absent": tr.Key("web", "GET", "/a", raHeaders(nil), "127.0.0.1"),
		"empty":  tr.Key("web", "GET", "/a", raHeaders(map[string]string{"Authorization": ""}), "127.0.0.1"),
		"client": tr.Key("web", "GET", "/a", raHeaders(map[string]string{"Authorization": "t1"}), "127.0.0.2"),
	} {
		if k == base {
			t.Errorf("%s does not change the key", name)
		}
	}
	// Length prefixes keep field boundaries apart.
	if tr.Key("web", "GE", "T/a", raHeaders(nil), "") == tr.Key("web", "GET", "/a", raHeaders(nil), "") {
		t.Error("field boundaries are ambiguous")
	}
	// Only the first 2048 bytes of the path count.
	long := "/" + strings.Repeat("x", 3000)
	if tr.Key("web", "GET", long, raHeaders(nil), "") != tr.Key("web", "GET", long[:2048]+"different", raHeaders(nil), "") {
		t.Error("path beyond 2048 bytes changes the key")
	}
	// Without key_client the client IP is not part of the key.
	tr2 := raCompile(t, raLoad(t, "  {}\n")).RetryAfter("web")
	if tr2.Key("web", "GET", "/a", raHeaders(nil), "127.0.0.1") != tr2.Key("web", "GET", "/a", raHeaders(nil), "127.0.0.2") {
		t.Error("client IP used without key_client")
	}
	if tr2.Key("web", "GET", "/a", raHeaders(map[string]string{"Authorization": "x"}), "") != tr2.Key("web", "GET", "/a", raHeaders(nil), "") {
		t.Error("header used without key_headers")
	}
}

func TestRetryTrackerCheckAndArm(t *testing.T) {
	c := raLoad(t, "  {tolerance_ms: 100}\n")
	tr := raCompile(t, c).RetryAfter("web")
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	const k = uint64(42)
	if got := tr.Check(k, t0); got.Violation || got.Honored {
		t.Fatalf("unarmed key: %+v", got)
	}
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(2 * time.Second), Status: 429, ReqID: 7, Rule: "r1", RuleGen: 3})
	if tr.Len() != 1 {
		t.Fatalf("len %d", tr.Len())
	}
	// Early: deadline - tolerance - now = 2000 - 100 - 500 = 1400ms.
	got := tr.Check(k, t0.Add(500*time.Millisecond))
	if !got.Violation || got.Honored || got.EarlyMS != 1400 || got.ArmedReqID != 7 || got.Status != 429 ||
		got.Rule != "r1" || got.RuleGen != 3 || !got.ArmedAt.Equal(t0) || !got.Deadline.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("early retry: %+v", got)
	}
	// Every early retry counts: the entry stays.
	if got := tr.Check(k, t0.Add(time.Second)); !got.Violation || tr.Len() != 1 {
		t.Fatalf("second early retry: %+v len %d", got, tr.Len())
	}
	// Within the tolerance: honoured, entry deleted.
	got = tr.Check(k, t0.Add(1900*time.Millisecond))
	if got.Violation || !got.Honored || got.WaitedMS != 1900 || got.ArmedReqID != 7 {
		t.Fatalf("honoured retry: %+v", got)
	}
	if tr.Len() != 0 {
		t.Fatal("honoured entry kept")
	}
	if got := tr.Check(k, t0.Add(2*time.Second)); got.Violation || got.Honored {
		t.Fatalf("deleted entry checked again: %+v", got)
	}
	// Re-arming replaces the entry.
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Second), Status: 503, ReqID: 8})
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(5 * time.Second), Status: 429, ReqID: 9})
	if got := tr.Check(k, t0.Add(2*time.Second)); !got.Violation || got.ArmedReqID != 9 || tr.Len() != 1 {
		t.Fatalf("re-armed: %+v", got)
	}
	// Lazy expiry: an entry an hour past its deadline is dropped unseen.
	if got := tr.Check(k, t0.Add(5*time.Second+time.Hour)); got.Violation || got.Honored || tr.Len() != 0 {
		t.Fatalf("stale entry: %+v len %d", got, tr.Len())
	}
	// Retry-After: 0 arms with deadline now: any retry is honoured.
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0, Status: 429, ReqID: 10})
	if got := tr.Check(k, t0); !got.Honored {
		t.Fatalf("zero delay: %+v", got)
	}
}

func TestRetryTrackerLRUBound(t *testing.T) {
	c := raLoad(t, "  {max_keys: 3}\n")
	rs := raCompile(t, c)
	tr := rs.RetryAfter("web")
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	arm := func(k uint64) {
		tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Minute), Status: 429, ReqID: k})
	}
	for k := uint64(1); k <= 3; k++ {
		arm(k)
	}
	tr.Check(1, t0) // 1 becomes most recently used
	arm(4)          // evicts 2, the least recently used
	if tr.Len() != 3 {
		t.Fatalf("len %d", tr.Len())
	}
	if got := tr.Check(2, t0); got.Violation {
		t.Fatal("LRU entry not evicted")
	}
	for _, k := range []uint64{1, 3, 4} {
		if got := tr.Check(k, t0); !got.Violation {
			t.Fatalf("entry %d evicted", k)
		}
	}
	for k := uint64(100); k < 1100; k++ {
		arm(k)
	}
	if tr.Len() != 3 {
		t.Fatalf("len %d after many arms", tr.Len())
	}

	// A smaller max_keys carries the table over and applies on the next
	// arm; compiling alone changes nothing (a failed apply must leave no
	// trace).
	c.RetryAfter.MaxKeys = 1
	rs2 := raCompile(t, c, rs)
	tr2 := rs2.RetryAfter("web")
	if tr2.Len() != 3 {
		t.Fatalf("compile evicted: len %d", tr2.Len())
	}
	arm2 := func(k uint64) {
		tr2.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Minute), Status: 429, ReqID: k})
	}
	arm2(5000)
	if tr2.Len() != 1 {
		t.Fatalf("smaller max_keys not enforced: len %d", tr2.Len())
	}
}

func TestRetryTrackerCarryOver(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	c := raLoad(t, "  {key_headers: [X-A]}\n")
	rs := raCompile(t, c)
	tr := rs.RetryAfter("web")
	k := tr.Key("web", "GET", "/", raHeaders(nil), "")
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Minute), Status: 429, ReqID: 1})

	// Other settings change: kept, and the key is still the same.
	c.RetryAfter.ToleranceMS = 5
	c.RetryAfter.Statuses = []int{503}
	c.Rules = nil
	rs2 := raCompile(t, c, rs)
	tr2 := rs2.RetryAfter("web")
	if tr2.Len() != 1 || tr2.Key("web", "GET", "/", raHeaders(nil), "") != k || !tr2.Check(k, t0).Violation {
		t.Fatal("entries not carried over")
	}
	// Panic copies share the table.
	if rs2.WithPanic(true).RetryAfter("web").Len() != 1 {
		t.Fatal("panic copy lost the table")
	}
	// key_headers or key_client change: start empty.
	c.RetryAfter.KeyHeaders = []string{"X-B"}
	if raCompile(t, c, rs2).RetryAfter("web").Len() != 0 {
		t.Fatal("kept across a key_headers change")
	}
	c.RetryAfter.KeyHeaders = []string{"x-a"} // header names are case-insensitive
	rs3 := raCompile(t, c, rs2)
	if rs3.RetryAfter("web").Len() != 1 {
		t.Fatal("key_headers case change dropped the table")
	}
	c.RetryAfter.KeyClient = true
	if raCompile(t, c, rs3).RetryAfter("web").Len() != 0 {
		t.Fatal("kept across a key_client change")
	}
	// Block removed and added back: start empty.
	c.RetryAfter.KeyClient = false
	c2 := c.DeepCopy()
	c2.RetryAfter = nil
	rsNone := raCompile(t, c2, rs3)
	if raCompile(t, c, rsNone).RetryAfter("web").Len() != 0 {
		t.Fatal("kept across removal of the block")
	}
	// No prev (engine reset): start empty.
	if raCompile(t, c).RetryAfter("web").Len() != 0 {
		t.Fatal("fresh compile kept entries")
	}
}

func TestRetryTrackerRace(t *testing.T) {
	c := raLoad(t, "  {max_keys: 64}\n")
	tr := raCompile(t, c).RetryAfter("web")
	t0 := time.Now()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				k := tr.Key("web", "GET", fmt.Sprintf("/%d", (g*7+i)%100), raHeaders(nil), "")
				if i%3 == 0 {
					tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Duration(i%5) * time.Millisecond), Status: 429, ReqID: uint64(i)})
				} else {
					tr.Check(k, t0.Add(time.Duration(i%7)*time.Millisecond))
				}
			}
		}()
	}
	wg.Wait()
	if n := tr.Len(); n > 64 {
		t.Fatalf("len %d over max_keys", n)
	}
}

func TestRuleGenerations(t *testing.T) {
	c, err := Load([]byte(evalProxies + "  - {name: a, proxy: web, actions: [{abort: {status: 429}}]}\n  - {name: b, proxy: web, actions: [{abort: {status: 503}}]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	rs := raCompile(t, c)
	ga, gb := rs.RuleGen("a"), rs.RuleGen("b")
	if ga == 0 || gb == 0 || ga == gb {
		t.Fatalf("generations %d %d", ga, gb)
	}
	if !rs.RuleActive("a", ga) || rs.RuleActive("a", gb) || rs.RuleActive("nope", ga) || rs.RuleGen("nope") != 0 {
		t.Fatal("RuleActive")
	}
	// Unchanged rules keep their generation across a recompile, also
	// when other rules change.
	c.Rules[1].Actions[0].Abort.Status = 500
	rs2 := raCompile(t, c, rs)
	if !rs2.RuleActive("a", ga) || rs2.RuleActive("b", gb) {
		t.Fatal("generation carry-over")
	}
	if !rs2.WithPanic(true).RuleActive("a", ga) {
		t.Fatal("panic copy changed generations")
	}
	// Disabling ends the generation; enabling again starts a new one.
	c.Rules[0].Enabled = false
	rs3 := raCompile(t, c, rs2)
	if rs3.RuleActive("a", ga) || rs3.RuleActive("a", rs3.RuleGen("a")) {
		t.Fatal("disabled rule active")
	}
	c.Rules[0].Enabled = true
	rs4 := raCompile(t, c, rs3)
	if rs4.RuleActive("a", ga) || !rs4.RuleActive("a", rs4.RuleGen("a")) {
		t.Fatal("re-enabled rule resumed the old generation")
	}
	// Delete and re-add under the same name: a new generation.
	ga4 := rs4.RuleGen("a")
	c2 := c.DeepCopy()
	c2.Rules = c2.Rules[1:]
	rs5 := raCompile(t, c2, rs4)
	if rs5.RuleActive("a", ga4) {
		t.Fatal("deleted rule active")
	}
	rs6 := raCompile(t, c, rs5)
	if rs6.RuleActive("a", ga4) {
		t.Fatal("re-added rule resumed the old generation")
	}
	// A changed deadline is a change.
	ga6 := rs6.RuleGen("a")
	ts := NewTimestamp(time.Now().Add(time.Hour))
	c.Rules[0].ExpiresAt = &ts
	if raCompile(t, c, rs6).RuleActive("a", ga6) {
		t.Fatal("changed rule kept its generation")
	}
	// No prev: every generation is new.
	if raCompile(t, c).RuleActive("b", rs6.RuleGen("b")) {
		t.Fatal("fresh compile kept a generation")
	}
}

func TestRetryRefaultGate(t *testing.T) {
	doc := "version: 1\n" + evalProxies +
		"  - {name: r1, proxy: web, actions: [{abort: {status: 429, retry_after_s: 2}}]}\n" +
		"retry_after: {source: injected, refault: true}\n"
	c, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	rs := raCompile(t, c)
	tr := rs.RetryAfter("web")
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	const k = 1
	tr.Arm(k, RetryArm{ArmedAt: t0, Deadline: t0.Add(24 * time.Hour), Status: 429, ReqID: 1, Rule: "r1", RuleGen: rs.RuleGen("r1")})
	at := func(rs *RuleSet, d time.Duration) bool {
		now := t0.Add(d)
		return rs.RetryRefault(rs.RetryAfter("web"), rs.RetryAfter("web").Check(k, now), now)
	}
	if !at(rs, time.Second) {
		t.Fatal("early retry within the window not refaulted")
	}
	if !at(rs, RetryRefaultWindow-time.Millisecond) {
		t.Fatal("refault ended before the window")
	}
	if at(rs, RetryRefaultWindow) {
		t.Fatal("refault after 300s")
	}
	if !rs.RetryAfter("web").Check(k, t0.Add(RetryRefaultWindow)).Violation {
		t.Fatal("detection must continue after the window")
	}
	if at(rs.WithPanic(true), time.Second) {
		t.Fatal("refault in panic mode")
	}
	// Disabled arming rule.
	c.Rules[0].Enabled = false
	if at(raCompile(t, c, rs), time.Second) {
		t.Fatal("refault after the rule was disabled")
	}
	// An upstream-armed entry never refaults.
	tr.Arm(2, RetryArm{ArmedAt: t0, Deadline: t0.Add(time.Hour), Status: 503, ReqID: 2})
	if rs.RetryRefault(tr, tr.Check(2, t0.Add(time.Second)), t0.Add(time.Second)) {
		t.Fatal("upstream-armed entry refaulted")
	}
	// Without refault: no refault.
	c.Rules[0].Enabled = true
	c.RetryAfter.Refault = false
	rs2 := raCompile(t, c, rs)
	if rs2.RetryRefault(rs2.RetryAfter("web"), RetryCheck{Violation: true, Rule: "r1", RuleGen: rs2.RuleGen("r1"), ArmedAt: t0}, t0) {
		t.Fatal("refault without refault: true")
	}
	if rs.RetryRefault(nil, RetryCheck{Violation: true}, t0) {
		t.Fatal("nil tracker")
	}
}

func TestRetryTrackerArmEligible(t *testing.T) {
	tr := raCompile(t, raLoad(t, "  {statuses: [503, 403]}\n")).RetryAfter("web")
	for _, tc := range []struct {
		status   int
		injected bool
		want     bool
	}{{503, false, true}, {503, true, true}, {403, false, true}, {429, true, false}, {200, false, false}} {
		if got := tr.Eligible(tc.status, tc.injected); got != tc.want {
			t.Errorf("source any, %d injected=%v: %v", tc.status, tc.injected, got)
		}
	}
	tr = raCompile(t, raLoad(t, "  {source: injected}\n")).RetryAfter("web")
	if tr.Eligible(429, false) || !tr.Eligible(429, true) || !tr.Eligible(503, true) {
		t.Error("source injected")
	}
	if tr.Tolerance() != 0 {
		t.Error("tolerance")
	}
}

func TestExpectRetryAfterViolations(t *testing.T) {
	c, err := Load([]byte(expectDoc("  proxies: [{name: web, max_retry_after_violations: 0}]\n")))
	if err != nil {
		t.Fatal(err)
	}
	if v := c.Expect.Proxies[0].MaxRetryAfterViolations; v == nil || *v != 0 {
		t.Fatalf("max_retry_after_violations = %v", v)
	}
	out, _ := c.MarshalYAML()
	if !strings.Contains(string(out), "max_retry_after_violations: 0") {
		t.Fatalf("zero lost:\n%s", out)
	}
	j, _ := json.Marshal(c)
	if !strings.Contains(string(j), `"max_retry_after_violations":0`) {
		t.Fatalf("zero lost: %s", j)
	}
	d := c.DeepCopy()
	*d.Expect.Proxies[0].MaxRetryAfterViolations = 9
	if *c.Expect.Proxies[0].MaxRetryAfterViolations != 0 {
		t.Fatal("DeepCopy aliases max_retry_after_violations")
	}
	if _, err := Load([]byte(expectDoc("  proxies: [{name: web, max_retry_after_violations: 9007199254740993}]\n"))); err == nil ||
		!strings.Contains(err.Error(), "expect.proxies[0].max_retry_after_violations") {
		t.Fatalf("range: %v", err)
	}

	refs := func(doc string) []string {
		t.Helper()
		c, err := Load([]byte(doc))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		var got []string
		for _, fe := range CheckExpectRefs(c) {
			got = append(got, fe.Field+": "+fe.Message)
		}
		return got
	}
	const check = "expect:\n  proxies: [{name: %s, max_retry_after_violations: 0}]\n"
	base := "version: 1\n" + strings.Replace(evalProxies, "rules:\n", raProxy2+"rules:\n", 1)
	for _, tc := range []struct {
		doc  string
		want string // "" = no error
	}{
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "web"), ""},
		{base + "retry_after: {proxies: [web]}\n" + fmt.Sprintf(check, "web"), ""},
		{base + "retry_after: {proxies: [web]}\n" + fmt.Sprintf(check, "web2"), "expect.proxies[0].max_retry_after_violations: proxy \"web2\" is not covered by retry_after"},
		{base + fmt.Sprintf(check, "web"), "expect.proxies[0].max_retry_after_violations: proxy \"web\" is not covered by retry_after"},
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "rpc"), "expect.proxies[0].max_retry_after_violations: only http proxies"},
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "db"), "expect.proxies[0].max_retry_after_violations: only http proxies"},
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "cache"), `expect.proxies[0].max_retry_after_violations: only http proxies have Retry-After (proxy "cache" is redis)`},
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "sql"), `expect.proxies[0].max_retry_after_violations: only http proxies have Retry-After (proxy "sql" is mysql)`},
		{base + "retry_after: {}\n" + fmt.Sprintf(check, "later"), ""},
	} {
		got := refs(tc.doc)
		switch {
		case tc.want == "" && len(got) != 0:
			t.Errorf("%s: unexpected %q", tc.doc, got)
		case tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.want)):
			t.Errorf("%s: got %q, want %q", tc.doc, got, tc.want)
		}
	}
}

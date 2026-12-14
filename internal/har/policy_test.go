package har

import (
	"math"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestNewPolicy(t *testing.T) {
	hdrs := []string{"X-Secret", " x-secret ", "A"}
	p := NewPolicy(true, 100, hdrs, []string{"User", "user", "Zip"})
	if !slices.Equal(p.redactHeaders, []string{"x-secret", "a"}) || !slices.Equal(p.redactParams, []string{"user", "zip"}) {
		t.Errorf("names = %q %q", p.redactHeaders, p.redactParams)
	}
	if !p.Bodies() || p.MaxBodyBytes() != 100 {
		t.Errorf("bodies = %v %d", p.Bodies(), p.MaxBodyBytes())
	}
	hdrs[2] = "changed"
	if p.redactHeaders[1] != "a" || !p.SensitiveHeader("A") {
		t.Error("policy aliases its input")
	}
	if q := NewPolicy(false, 100, nil, nil); q.MaxBodyBytes() != 0 {
		t.Errorf("bodies off kept MaxBodyBytes %d", q.MaxBodyBytes())
	}
	if q := NewPolicy(true, -1, nil, nil); q.MaxBodyBytes() != 0 {
		t.Errorf("negative MaxBodyBytes kept: %d", q.MaxBodyBytes())
	}
}

func TestPolicyKeyAndEqual(t *testing.T) {
	base := NewPolicy(true, 10, []string{"a", "b"}, []string{"c"})
	same := NewPolicy(true, 10, []string{"B", "a", "b"}, []string{"C"})
	if base.key != same.key || !base.Equal(same) {
		t.Error("equal policies differ")
	}
	names := []string{"n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8"}
	want := NewPolicy(false, 0, names, names).key
	for range 50 {
		rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		if k := NewPolicy(false, 0, names, names).key; k != want {
			t.Fatalf("key depends on name order: %q", names)
		}
	}
	for name, o := range map[string]*Policy{
		"bodies off":      NewPolicy(false, 10, []string{"a", "b"}, []string{"c"}),
		"max":             NewPolicy(true, 11, []string{"a", "b"}, []string{"c"}),
		"header added":    NewPolicy(true, 10, []string{"a", "b", "d"}, []string{"c"}),
		"header dropped":  NewPolicy(true, 10, []string{"a"}, []string{"c"}),
		"param":           NewPolicy(true, 10, []string{"a", "b"}, []string{"d"}),
		"no params":       NewPolicy(true, 10, []string{"a", "b"}, nil),
		"moved to params": NewPolicy(true, 10, []string{"a"}, []string{"b", "c"}),
		"joined name":     NewPolicy(true, 10, []string{"ab"}, []string{"c"}),
	} {
		if o.key == base.key || base.Equal(o) || o.Equal(base) {
			t.Errorf("%s: same as base (key %x)", name, o.key)
		}
	}
	for _, pair := range [][2]*Policy{
		{NewPolicy(true, 0, nil, nil), NewPolicy(false, 0, nil, nil)},
		{NewPolicy(false, 0, []string{"ab", "c"}, nil), NewPolicy(false, 0, []string{"a", "bc"}, nil)},
	} {
		if pair[0].key == pair[1].key || pair[0].Equal(pair[1]) {
			t.Errorf("%+v and %+v are the same", pair[0], pair[1])
		}
	}
	// The key is a fast path only: a colliding key never makes policies equal.
	other := NewPolicy(false, 0, nil, []string{"x"})
	other.key = base.key
	if base.Equal(other) {
		t.Error("Equal trusted the key")
	}
}

func TestTightened(t *testing.T) {
	p := func(bodies bool, max int, h, q []string) *Policy { return NewPolicy(bodies, max, h, q) }
	for _, tc := range []struct {
		name     string
		old, new *Policy
		want     bool
	}{
		{"same", p(true, 10, []string{"a"}, []string{"b"}), p(true, 10, []string{"A"}, []string{"b"}), false},
		{"header added", p(false, 0, []string{"a"}, nil), p(false, 0, []string{"a", "c"}, nil), true},
		{"param added", p(false, 0, nil, []string{"b"}), p(false, 0, nil, []string{"b", "c"}), true},
		{"name moved to params", p(false, 0, []string{"a"}, nil), p(false, 0, nil, []string{"a"}), true},
		{"names removed", p(false, 0, []string{"a"}, []string{"b"}), p(false, 0, nil, nil), false},
		{"bodies off", p(true, 10, nil, nil), p(false, 10, nil, nil), true},
		{"bodies on", p(false, 10, nil, nil), p(true, 10, nil, nil), false},
		{"cap lowered", p(true, 10, nil, nil), p(true, 9, nil, nil), true},
		{"cap raised", p(true, 10, nil, nil), p(true, 11, nil, nil), false},
	} {
		if got := Tightened(tc.old, tc.new); got != tc.want {
			t.Errorf("%s: Tightened = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPolicySensitive(t *testing.T) {
	p := NewPolicy(false, 0, []string{"X-Tenant"}, []string{"User"})
	for _, h := range []string{"x-tenant", " X-TENANT ", "Authorization", "X-Forwarded-For"} {
		if !p.SensitiveHeader(h) {
			t.Errorf("SensitiveHeader(%q) = false", h)
		}
	}
	for _, h := range []string{"x-tenant-id", "Accept", "user"} {
		if p.SensitiveHeader(h) {
			t.Errorf("SensitiveHeader(%q) = true", h)
		}
	}
	for _, q := range []string{"user", "USER", "token"} {
		if !p.SensitiveParam(q) {
			t.Errorf("SensitiveParam(%q) = false", q)
		}
	}
	for _, q := range []string{"username", "page", "x-tenant"} {
		if p.SensitiveParam(q) {
			t.Errorf("SensitiveParam(%q) = true", q)
		}
	}
}

// TestBuildAnyPolicy: whatever NewPolicy is given, and for the zero
// Policy, Build never panics and keeps at most MaxBodyBytes of a body.
func TestBuildAnyPolicy(t *testing.T) {
	ps := []*Policy{{}}
	for _, n := range []int{math.MinInt, -1, 0, 1, 4, math.MaxInt} {
		for _, names := range [][]string{nil, {"", " ", "\xff", "Authorization", "a=b&c"}} {
			ps = append(ps, NewPolicy(true, n, names, names), NewPolicy(false, n, names, names))
		}
	}
	for _, p := range ps {
		req := plainReq()
		req.Method = "POST"
		req.Body, req.BodySize = []byte("a=1&password=x"), 14
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		e := Build(p, req, plainResp(), plainMeta())
		encode(t, e)
		if n := max(len(e.reqBody), len(e.respBody)); n > p.MaxBodyBytes() || !p.Bodies() && n > 0 {
			t.Errorf("policy %+v kept %d body bytes", p, n)
		}
	}
}

package rules

import (
	"encoding/json"
	"strings"
	"testing"
)

// mockExpectProxies declares an upstream-less mocked http proxy, a plain
// http proxy and a grpc proxy.
const mockExpectProxies = `version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    mock: {routes: [{name: a, match: {path: /a}, responses: [{body: ok}]}]}
  - {name: plain, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
  - {name: rpc, protocol: grpc, listen: 127.0.0.1:0, upstream: 127.0.0.1:1}
expect:
`

// TestExpectMaxMockMisses: the field keeps an explicit 0 through YAML,
// JSON and DeepCopy, and is bounded like the other counts.
func TestExpectMaxMockMisses(t *testing.T) {
	c, err := Load([]byte(mockExpectProxies + "  proxies: [{name: web, max_mock_misses: 0}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v := c.Expect.Proxies[0].MaxMockMisses; v == nil || *v != 0 {
		t.Fatalf("max_mock_misses = %v", v)
	}
	out, _ := c.MarshalYAML()
	if !strings.Contains(string(out), "max_mock_misses: 0") {
		t.Fatalf("zero lost:\n%s", out)
	}
	j, _ := json.Marshal(c)
	if !strings.Contains(string(j), `"max_mock_misses":0`) {
		t.Fatalf("zero lost: %s", j)
	}
	d := c.DeepCopy()
	*d.Expect.Proxies[0].MaxMockMisses = 9
	if *c.Expect.Proxies[0].MaxMockMisses != 0 {
		t.Fatal("DeepCopy aliases max_mock_misses")
	}
	if _, err := Load([]byte(mockExpectProxies + "  proxies: [{name: web, max_mock_misses: 9007199254740992}]\n")); err != nil {
		t.Fatalf("2^53: %v", err)
	}
	if _, err := Load([]byte(mockExpectProxies + "  proxies: [{name: web, max_mock_misses: 9007199254740993}]\n")); err == nil ||
		!strings.Contains(err.Error(), "expect.proxies[0].max_mock_misses: must be 0..9007199254740992") {
		t.Fatalf("range: %v", err)
	}
}

// TestCheckMockExpectRefs: max_mock_misses needs an http proxy with a mock
// block when the proxy is in the file, and is not checked otherwise.
func TestCheckMockExpectRefs(t *testing.T) {
	for _, tc := range []struct {
		block string
		want  string // "" = nil
	}{
		{"  proxies: [{name: web, max_mock_misses: 0}]\n", ""},
		{"  proxies: [{name: plain, max_mock_misses: 0}]\n", "expect.proxies[0].max_mock_misses: proxy has no mock block"},
		{"  proxies: [{name: rpc, max_mock_misses: 3}]\n", "expect.proxies[0].max_mock_misses: proxy has no mock block"},
		{"  proxies: [{name: web, max_mock_misses: 0}, {name: plain, max_mock_misses: 1}]\n", "expect.proxies[1].max_mock_misses: proxy has no mock block"},
		// The command may add the proxy, with a mock block.
		{"  proxies: [{name: later, max_mock_misses: 0}]\n", ""},
		// Other checks on a proxy without a mock block are not its business.
		{"  proxies: [{name: plain, min_requests: 1}]\n", ""},
		{"  fail_unfired: true\n", ""},
	} {
		c, err := Load([]byte(mockExpectProxies + tc.block))
		if err != nil {
			t.Fatalf("%s: %v", tc.block, err)
		}
		ve := CheckMockExpectRefs(c)
		if tc.want == "" {
			if ve != nil {
				t.Errorf("%s: got %v, want nil", tc.block, ve)
			}
			continue
		}
		if len(ve) != 1 || ve[0].Field+": "+ve[0].Message != tc.want {
			t.Errorf("%s: got %v, want %q", tc.block, ve, tc.want)
		}
	}
	if CheckMockExpectRefs(nil) != nil || CheckMockExpectRefs(&Config{}) != nil {
		t.Fatal("no expect block")
	}
	// Validation refuses a mock block on a non-http proxy; this check
	// does not rely on it.
	c := &Config{
		Proxies: []ProxySpec{{Name: "rpc", Protocol: ProtocolGRPC, Mock: &MockSpec{}}},
		Expect:  &Expect{Proxies: []ProxyExpect{{Name: "rpc", MaxMockMisses: new(uint64)}}},
	}
	if ve := CheckMockExpectRefs(c); len(ve) != 1 || ve[0].Message != "proxy has no mock block" {
		t.Fatalf("grpc with a mock block: %v", ve)
	}
}

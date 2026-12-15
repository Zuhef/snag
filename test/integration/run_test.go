//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/pkg/client"
)

// runChild is the helper process "snag run" starts in these tests (the test
// binary re-executed with SNAG_INTEG_CHILD set). It returns the exit code.
//
// Mode "http-traffic" finds proxy "web" through SNAG_API/SNAG_TOKEN, sends
// SNAG_INTEG_REQUESTS GET requests through it, prints the status counts and
// exits with SNAG_INTEG_EXIT. Modes "redis-server" and "redis-cli" are the
// fakes the test server script tests put on PATH (redisfake_test.go), and
// so are "mysqld", "mysql", "docker" and "mariadb-container"
// (mysqlfake_test.go). Mode "http-har" is in capture_test.go, mode
// "https-traffic" in https_test.go and mode "https-get" in
// trust_commands_test.go.
func runChild(mode string) int {
	switch mode {
	case "http-traffic":
		return childHTTPTraffic()
	case "http-har":
		return childHARTraffic()
	case "https-traffic":
		return childHTTPSTraffic()
	case "redis-server":
		return fakeRedisServer(os.Args[1:])
	case "redis-cli":
		return fakeRedisCLI(os.Args[1:])
	case "mysqld":
		return fakeMySQLD(os.Args[1:])
	case "mysql":
		return fakeMySQLClient(os.Args[1:])
	case "docker":
		return fakeDocker(os.Args[1:])
	case "mariadb-container":
		return fakeMariaDBContainer()
	case "https-get":
		return childHTTPSGet(os.Args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown %s mode %q\n", childEnv, mode)
		return 2
	}
}

func childHTTPTraffic() int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := client.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: client:", err)
		return 3
	}
	defer c.Close()
	v, err := c.Proxy(ctx, "web")
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: proxy:", err)
		return 3
	}
	n, _ := strconv.Atoi(os.Getenv("SNAG_INTEG_REQUESTS"))
	counts := map[int]int{}
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	for i := 0; i < n; i++ {
		resp, err := hc.Get("http://" + v.Status.Addr + "/child")
		if err != nil {
			fmt.Fprintln(os.Stderr, "child: get:", err)
			return 3
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		counts[resp.StatusCode]++
	}
	fmt.Printf("child statuses: 200=%d 503=%d\n", counts[200], counts[503])
	code, _ := strconv.Atoi(os.Getenv("SNAG_INTEG_EXIT"))
	return code
}

// runReport is the subset of snag run's JSON report these tests read.
type runReport struct {
	Seed     uint64   `json:"seed"`
	Command  []string `json:"command"`
	ExitCode int      `json:"exit_code"`
	Proxies  map[string]struct {
		Requests uint64 `json:"requests"`
		Faults   uint64 `json:"faults"`
		Passes   uint64 `json:"passes"`
	} `json:"proxies"`
	Rules []struct {
		Name     string            `json:"name"`
		Proxy    string            `json:"proxy"`
		Fired    uint64            `json:"fired"`
		ByAction map[string]uint64 `json:"by_action"`
	} `json:"rules"`
}

// junitSuite is the subset of the JUnit report these tests read.
type junitSuite struct {
	XMLName  xml.Name `xml:"testsuite"`
	Tests    int      `xml:"tests,attr"`
	Failures int      `xml:"failures,attr"`
	Skipped  int      `xml:"skipped,attr"`
	Props    []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"properties>property"`
	Cases []struct {
		Name      string    `xml:"name,attr"`
		Classname string    `xml:"classname,attr"`
		Failure   *struct{} `xml:"failure"`
		Skipped   *struct{} `xml:"skipped"`
		SystemOut string    `xml:"system-out"`
	} `xml:"testcase"`
}

func TestRunCIMode(t *testing.T) {
	up := startHTTPUpstream(t)
	cfg := yamlf(`version: 1
seed: 99
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
rules:
  - name: every-other-503
    proxy: web
    trigger: { every_nth: 2 }
    actions:
      - abort: { status: 503 }
  - name: never-fires
    proxy: web
    match: { path: "/nothing-goes-here" }
    actions:
      - delay: { ms: 1 }
`, up.Addr())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ci.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		exit int
	}{{"child succeeds", 0}, {"child fails", 7}} {
		t.Run(tc.name, func(t *testing.T) {
			report := filepath.Join(dir, tc.name+".json")
			junit := filepath.Join(dir, tc.name+".xml")
			env := append(baseEnv(dir), childEnv+"=http-traffic", "SNAG_INTEG_REQUESTS=10", "SNAG_INTEG_EXIT="+strconv.Itoa(tc.exit))
			code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", cfgPath, "--report", report, "--junit", junit, "--", self, "-test.run=^$")
			if code != tc.exit {
				t.Fatalf("snag run exit code %d, want %d; output:\n%s", code, tc.exit, out)
			}
			if !strings.Contains(out, "child statuses: 200=5 503=5") {
				t.Errorf("child output missing or wrong:\n%s", out)
			}

			var rep runReport
			b, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &rep); err != nil {
				t.Fatalf("report is not JSON: %v\n%s", err, b)
			}
			if rep.ExitCode != tc.exit || rep.Seed != 99 {
				t.Errorf("report exit_code %d seed %d, want %d and 99", rep.ExitCode, rep.Seed, tc.exit)
			}
			if len(rep.Command) == 0 || rep.Command[0] != self {
				t.Errorf("report command = %v", rep.Command)
			}
			if p := rep.Proxies["web"]; p.Requests != 10 || p.Faults != 5 || p.Passes != 5 {
				t.Errorf("report proxy web = %+v, want 10 requests, 5 faults, 5 passes", p)
			}
			fired := map[string]uint64{}
			for _, r := range rep.Rules {
				fired[r.Name] = r.Fired
				if r.Name == "every-other-503" && (r.ByAction["abort"] != 5 || r.Proxy != "web") {
					t.Errorf("report rule %s = %+v, want abort=5 on web", r.Name, r)
				}
			}
			if fired["every-other-503"] != 5 || fired["never-fires"] != 0 || len(fired) != 2 {
				t.Errorf("report rules fired = %v", fired)
			}

			var ju junitSuite
			b, err = os.ReadFile(junit)
			if err != nil {
				t.Fatal(err)
			}
			if err := xml.Unmarshal(b, &ju); err != nil {
				t.Fatalf("JUnit report is not XML: %v\n%s", err, b)
			}
			wantFail := 0
			if tc.exit != 0 {
				wantFail = 1
			}
			if ju.Tests != 3 || ju.Failures != wantFail || ju.Skipped != 1 {
				t.Errorf("JUnit tests=%d failures=%d skipped=%d, want 3/%d/1\n%s", ju.Tests, ju.Failures, ju.Skipped, wantFail, b)
			}
			cases := map[string]bool{}
			for _, c := range ju.Cases {
				cases[c.Name] = true
				switch c.Name {
				case "command":
					if (c.Failure != nil) != (tc.exit != 0) {
						t.Errorf("JUnit command case failure=%v for exit %d", c.Failure != nil, tc.exit)
					}
				case "every-other-503":
					if c.Skipped != nil || !strings.Contains(c.SystemOut, "fired 5") || !strings.Contains(c.SystemOut, "abort=5") {
						t.Errorf("JUnit case %s: skipped=%v out=%q", c.Name, c.Skipped != nil, c.SystemOut)
					}
				case "never-fires":
					if c.Skipped == nil {
						t.Errorf("JUnit case never-fires is not skipped")
					}
				}
			}
			if !cases["command"] || !cases["every-other-503"] || !cases["never-fires"] {
				t.Errorf("JUnit cases = %v", cases)
			}
			seedProp := ""
			for _, p := range ju.Props {
				if p.Name == "seed" {
					seedProp = p.Value
				}
			}
			if seedProp != "99" {
				t.Errorf("JUnit seed property = %q, want 99", seedProp)
			}
		})
	}

	t.Run("snag failure is 125", func(t *testing.T) {
		code, out := runSnagOnce(t, 30*time.Second, baseEnv(dir), "run", "-c", cfgPath, "--", "/nonexistent/command-for-snag-test")
		if code != 125 {
			t.Errorf("exit code %d, want 125; output:\n%s", code, out)
		}
		bad := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(bad, []byte("version: 1\nproxies:\n  - name: BAD NAME\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out = runSnagOnce(t, 30*time.Second, baseEnv(dir), "run", "-c", bad, "--", "true")
		if code != 125 {
			t.Errorf("invalid config: exit code %d, want 125; output:\n%s", code, out)
		}
	})
}

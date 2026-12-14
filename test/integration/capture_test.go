//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/har/harcheck"
	"github.com/zuhef/snag/pkg/client"
)

// Secrets the HAR tests send; none may reach a HAR file.
const (
	harBearer = "bearer-s3cr3t-value"
	harCookie = "cookie-s3cr3t-value"
	harQuery  = "query-s3cr3t-value"
	harTenant = "tenant-s3cr3t-value"
)

// harGet sends GET /child through addr with every kind of secret.
func harGet(hc *http.Client, addr string) (int, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/child?token="+harQuery+"&page=2", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+harBearer)
	req.Header.Set("Cookie", "sid="+harCookie)
	req.Header.Set("X-Tenant", harTenant)
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// checkHARFile checks that path is a valid HAR file readable by its owner
// only, with entries entries and none of secrets, and returns it.
func checkHARFile(t *testing.T, path string, entries int, secrets ...string) string {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("%s has mode %v, want 0600", path, m)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := harcheck.Check(b); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Errorf("%s holds the secret %q", path, s)
		}
	}
	var doc struct {
		Log struct {
			Entries []json.RawMessage `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Log.Entries) != entries {
		t.Fatalf("%s: %v, %d entries, want %d", path, err, len(doc.Log.Entries), entries)
	}
	return string(b)
}

// TestCaptureEndToEnd adds a capture with the built CLI, sends traffic
// carrying secrets, and downloads it with --clear: the file is a valid
// HAR readable by its owner only without any secret, the downloaded
// entries are gone and later ones are recorded.
func TestCaptureEndToEnd(t *testing.T) {
	up := startHTTPUpstream(t)
	snag := startSnag(t, yamlf(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 127.0.0.1:0
    upstream: %s
`, up.srv.Listener.Addr()))
	if out := snag.CLI("capture", "add", "--name", "web-har", "--proxy", "web", "--redact-header", "x-tenant"); out != "added capture web-har: proxy web, on, bodies off\n" {
		t.Fatalf("add: %q", out)
	}
	addr := snag.Addr("web")
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	defer hc.CloseIdleConnections()
	for range 3 {
		if code, err := harGet(hc, addr); err != nil || code != 200 {
			t.Fatalf("request: %d %v", code, err)
		}
	}
	waitHARSeq(t, snag, "web-har", 3)
	if out := snag.CLI("capture", "ls"); !regexp.MustCompile(`(?m)^web-har +web +on +3 +[1-9][0-9]* +0$`).MatchString(out) {
		t.Fatalf("ls:\n%s", out)
	}
	file := filepath.Join(t.TempDir(), "web.har")
	_, errOut, err := snag.TryCLI("capture", "download", "web-har", "-o", file, "--clear")
	if err != nil || errOut != "downloaded capture web-har to "+file+", cleared through entry 3\n" {
		t.Fatalf("download: %v %q", err, errOut)
	}
	checkHARFile(t, file, 3, harBearer, harCookie, harQuery, harTenant)
	if _, err := harGet(hc, addr); err != nil {
		t.Fatal(err)
	}
	waitHARSeq(t, snag, "web-har", 4)
	v, err := snag.Client.Capture(ctxFor(t, 10*time.Second), "web-har")
	if err != nil || v.Status.Entries != 1 || v.Status.FirstSeq != 4 {
		t.Fatalf("after --clear: %v %+v", err, v)
	}
	snag.CLI("capture", "rm", "web-har")
}

// childHARTraffic finds proxy "web", sends SNAG_INTEG_REQUESTS requests
// carrying secrets, replaces the config with one without captures and a
// new proxy "web2" (same upstream), and sends as many again through each.
func childHARTraffic() int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := client.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: client:", err)
		return 3
	}
	defer c.Close()
	hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	defer hc.CloseIdleConnections()
	var n int
	fmt.Sscan(os.Getenv("SNAG_INTEG_REQUESTS"), &n)
	send := func(proxy string) error {
		v, err := c.Proxy(ctx, proxy)
		if err != nil {
			return err
		}
		for range n {
			if _, err := harGet(hc, v.Status.Addr); err != nil {
				return err
			}
		}
		return nil
	}
	if err := send("web"); err != nil {
		fmt.Fprintln(os.Stderr, "child:", err)
		return 3
	}
	cfg, err := c.Config(ctx)
	if err == nil {
		web2 := cfg.Proxies[0]
		web2.Name, web2.Listen = "web2", "127.0.0.1:0"
		cfg.Proxies = append(cfg.Proxies, web2)
		cfg.Captures = nil
		_, err = c.PutConfig(ctx, cfg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "child: put config:", err)
		return 3
	}
	for _, p := range []string{"web", "web2"} {
		if err := send(p); err != nil {
			fmt.Fprintln(os.Stderr, "child:", err)
			return 3
		}
	}
	return 0
}

// TestCaptureRunHAR runs snag run --har with a child that sends secrets,
// then replaces the config halfway (dropping its capture, adding a proxy)
// and sends more: the file covers the whole run on both proxies, is
// valid, readable by its owner only and holds no secret, and the report
// describes it; the dropped config capture is not in the report.
func TestCaptureRunHAR(t *testing.T) {
	up := startHTTPUpstream(t)
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "snag.yaml")
	writeFixtures(t, dir, map[string]string{"snag.yaml": yamlf(`version: 1
proxies:
  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: %s}
captures:
  - {name: c, proxy: web}
`, up.srv.Listener.Addr())})
	file, report := filepath.Join(dir, "run.har"), filepath.Join(dir, "report.json")
	env := append(baseEnv(dir), childEnv+"=http-har", "SNAG_INTEG_REQUESTS=2")
	code, out := runSnagOnce(t, 60*time.Second, env, "run", "-c", cfgPath, "--report", report, "--har", file, "--", self, "-test.run=^$")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// X-Tenant is hidden only by the capture that names it.
	if doc := checkHARFile(t, file, 6, harBearer, harCookie, harQuery); !strings.Contains(doc, harTenant) {
		t.Error("the run recorder hid a header nobody asked it to")
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		HAR *struct {
			File    string         `json:"file"`
			Entries int            `json:"entries"`
			Evicted uint64         `json:"evicted"`
			Dropped map[string]int `json:"dropped"`
		} `json:"har"`
		Captures map[string]any `json:"captures"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.HAR == nil || rep.HAR.File != file || rep.HAR.Entries != 6 || rep.HAR.Evicted != 0 ||
		rep.HAR.Dropped["too_large"] != 0 || rep.HAR.Dropped["policy_changed"] != 0 || rep.Captures != nil {
		t.Fatalf("report: %s", b)
	}
}

// waitHARSeq waits until capture name has recorded n entries: a proxy
// records an exchange after its client has the whole response.
func waitHARSeq(t *testing.T, p *snagProc, name string, n uint64) {
	t.Helper()
	waitFor(t, fmt.Sprintf("capture %s entry %d", name, n), func() bool {
		v, err := p.Client.Capture(ctxFor(t, 10*time.Second), name)
		return err == nil && v.Status.LastSeq >= n
	})
}

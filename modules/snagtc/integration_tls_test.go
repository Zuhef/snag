//go:build integration

package snagtc

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	mobyclient "github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/zuhef/snag/pkg/client"
)

// tlsWebYAML has three http proxies to the upstream container that
// terminate the client's TLS: "web" for both names a test dials, "named"
// for localhost only, as a proxy dialled at an address it does not list,
// and "alias" for a permitted network alias.
var tlsWebYAML = []byte(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 0.0.0.0:18443
    upstream: up:8080
    allow_remote: true
    tls:
      client: terminate
      cert_names: [localhost, 127.0.0.1]
  - name: named
    protocol: http
    listen: 0.0.0.0:18444
    upstream: up:8080
    allow_remote: true
    tls:
      client: terminate
      cert_names: [localhost]
  - name: alias
    protocol: http
    listen: 0.0.0.0:18445
    upstream: up:8080
    allow_remote: true
    tls:
      client: terminate
      cert_names: [snag.test]
`)

// httpsGet fetches url trusting only pool, verifying serverName when it is
// set.
func httpsGet(url string, pool *x509.CertPool, serverName string) (*http.Response, string, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: serverName}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(url)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, string(b), err
}

func TestClientTLSRootVerifiesTheProxy(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	nw := newNetwork(t)
	startUpstream(t, nw)

	c := runSnag(t, img, WithConfigYAML(tlsWebYAML), WithClientTLS("snag.test"), network.WithNetwork([]string{"snag.test"}, nw),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("18443/tcp").SkipInternalCheck().WithStartupTimeout(30*time.Second)))
	ctx := ctxFor(t, time.Minute)
	pool, err := c.CACertPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.Client().CA(ctx)
	if err != nil || info.Source != "ephemeral" {
		t.Fatalf("GET /v1/ca: %+v, %v", info, err)
	}

	ep, err := c.ProxyEndpoint("web")
	if err != nil {
		t.Fatal(err)
	}
	// A port probe (as listening-port wait strategies make) sends nothing
	// and closes; it must not be reported as a failed handshake.
	for range 3 {
		conn, err := net.Dial("tcp", ep.String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}

	port := strconv.Itoa(ep.Port)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		resp, body, err := httpsGet("https://"+net.JoinHostPort(host, port)+"/", pool, "")
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if resp.StatusCode != 200 || body != upstreamBody || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s: %d %q, %d verified chains", host, resp.StatusCode, body, len(resp.TLS.VerifiedChains))
		}
	}

	// Events are published asynchronously: wait for both requests, then
	// expect no error event from the probes or the wait strategy.
	deadline := time.Now().Add(10 * time.Second)
	for {
		evs, err := c.Client().Log(ctx, client.LogQuery{Proxy: "web", Kind: client.KindPass})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d pass events after 10s, want 2", len(evs))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if evs, err := c.Client().Log(ctx, client.LogQuery{Kind: client.KindError}); err != nil || len(evs) != 0 {
		t.Fatalf("error events %+v, %v", evs, err)
	}

	other, _ := testRoot(t)
	otherPool := x509.NewCertPool()
	otherPool.AppendCertsFromPEM([]byte(other))
	for name, p := range map[string]*x509.CertPool{"empty pool": x509.NewCertPool(), "other root": otherPool} {
		_, _, err := httpsGet("https://127.0.0.1:"+port+"/", p, "")
		var ua x509.UnknownAuthorityError
		if !errors.As(err, &ua) {
			t.Errorf("%s: %v, want an unknown authority error", name, err)
		}
	}

	// The documented fix for gateway and remote modes, where the dialled
	// address is not a certificate name: verify against a listed name.
	named, err := c.ProxyEndpoint("named")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = httpsGet("https://"+named.String()+"/", pool, "")
	var he x509.HostnameError
	if !errors.As(err, &he) {
		t.Errorf("an unlisted address: %v, want a host name error", err)
	}
	if resp, body, err := httpsGet("https://"+named.String()+"/", pool, "localhost"); err != nil || resp.StatusCode != 200 || body != upstreamBody {
		t.Errorf("with ServerName localhost: %v %q", err, body)
	}

	// A permitted alias is a certificate name like any other.
	alias, err := c.ProxyEndpoint("alias")
	if err != nil {
		t.Fatal(err)
	}
	if resp, body, err := httpsGet("https://"+alias.String()+"/", pool, "snag.test"); err != nil || resp.StatusCode != 200 || body != upstreamBody {
		t.Errorf("with ServerName snag.test: %v %q", err, body)
	}

	// The real log reader passes the tail on: the CA record is in the
	// whole log but not in its last line.
	for tail, want := range map[string]bool{"all": true, "1": false} {
		rc, err := containerLogs(ctx, c.GetContainerID(), tail)
		if err != nil {
			t.Fatal(err)
		}
		text, err := readLog(rc)
		rc.Close()
		if _, found := caFingerprint(text); err != nil || found != want || tail == "1" && strings.Count(strings.TrimSuffix(text, "\n"), "\n") != 0 {
			t.Errorf("tail %s: record found %v, error %v, log %q", tail, found, err, text)
		}
	}
}

func TestTerminatingConfigWithoutClientTLSNamesTheOption(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c, err := Run(context.Background(), img, WithConfigYAML(tlsWebYAML))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.Contains(err.Error(), "; a proxy of the config terminates client TLS, which needs WithClientTLS") ||
		!strings.Contains(err.Error(), "client TLS needs a local CA") {
		t.Fatalf("container %v, error %v", c, err)
	}
}

func TestClientTLSPermitRefusedBySnagFailsRun(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	c, err := Run(context.Background(), img, WithClientTLS("example.com"))
	testcontainers.CleanupContainer(t, c)
	if c == nil || err == nil || !strings.HasPrefix(err.Error(), "snagtc: container exited with code ") ||
		!strings.Contains(err.Error(), `--ca-permit "example.com": refusing a name that real hosts use`) {
		t.Fatalf("container %v, error %v", c, err)
	}
}

// certInitSHA256 matches the fingerprint line snag cert init prints.
var certInitSHA256 = regexp.MustCompile(`(?m)^  sha256: +([0-9a-f]{64})$`)

// TestPersistentCAOnAStateVolumeServesWithoutClientTLS creates a local CA
// with snag cert init on a named state volume, as the image's own user,
// then runs snag on that volume without WithClientTLS: the terminating
// proxy starts with that CA, CACertPool refuses, and the root from
// GET /v1/ca, checked against the fingerprint cert init printed, verifies
// the proxy.
func TestPersistentCAOnAStateVolumeServesWithoutClientTLS(t *testing.T) {
	testcontainers.SkipIfProviderIsNotHealthy(t)
	img := testImage(t)
	t.Parallel()
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := ctxFor(t, 2*time.Minute)
	vol := "snagtc-ca-" + strings.ToLower(rand.Text())
	t.Cleanup(func() { // registered first, so it runs after the containers are gone
		if _, err := p.Client().VolumeRemove(context.Background(), vol, mobyclient.VolumeRemoveOptions{Force: true}); err != nil {
			t.Errorf("removing the volume: %v", err)
		}
	})
	mount := testcontainers.WithMounts(testcontainers.VolumeMount(vol, StateDir))

	initCtr, err := testcontainers.Run(ctx, img, testcontainers.WithCmd("cert", "init"), mount,
		testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(time.Minute)))
	testcontainers.CleanupContainer(t, initCtr)
	if err != nil {
		t.Fatal(err)
	}
	st, err := initCtr.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := containerLogs(ctx, initCtr.GetContainerID(), "all")
	if err != nil {
		t.Fatal(err)
	}
	out, err := readLog(rc)
	rc.Close()
	m := certInitSHA256.FindStringSubmatch(out)
	if err != nil || st.ExitCode != 0 || m == nil {
		t.Fatalf("cert init: exit %d, %v, output %q", st.ExitCode, err, out)
	}
	fp := m[1]

	nw := newNetwork(t)
	startUpstream(t, nw)
	c := runSnag(t, img, mount, network.WithNetwork(nil, nw), WithConfigYAML([]byte(`version: 1
proxies:
  - name: web
    protocol: http
    listen: 0.0.0.0:18443
    upstream: up:8080
    allow_remote: true
    tls:
      client: terminate
      cert_names: [localhost, 127.0.0.1]
`)))
	if _, err := c.CACertPool(ctx); err == nil || !strings.Contains(err.Error(), "started without WithClientTLS") {
		t.Errorf("CACertPool: %v, want a refusal", err)
	}
	info, err := c.Client().CA(ctx)
	if err != nil || info.Source != "file" || info.SHA256 != fp {
		t.Fatalf("GET /v1/ca: %+v, %v; want source file and sha256 %s", info, err, fp)
	}
	pool, err := info.CertPoolExpect(fp)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := c.ProxyEndpoint("web")
	if err != nil {
		t.Fatal(err)
	}
	resp, body, err := httpsGet("https://"+ep.String()+"/", pool, "")
	if err != nil || resp.StatusCode != 200 || body != upstreamBody || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatalf("through the proxy: %v %q", err, body)
	}
}

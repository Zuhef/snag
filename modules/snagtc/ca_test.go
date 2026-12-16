package snagtc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/zuhef/snag/pkg/client"
)

var baseCmd = []string{"up", "-c", ConfigPath, "--no-ui", "--api", "0.0.0.0:8475", "--allow-remote-api"}

func TestClientTLSFlagsFollowTheOtherFlagsInAFixedOrder(t *testing.T) {
	gateway := hostInputs{daemonURL: "unix:///var/run/docker.sock", dockerHost: "172.17.0.1", inContainer: true}
	withSeed := append(slices.Clone(baseCmd), "--seed", "7")
	cases := []struct {
		name string
		in   hostInputs
		opts []testcontainers.ContainerCustomizer
		want []string
	}{
		{"no permits", localDaemon, []testcontainers.ContainerCustomizer{WithClientTLS()},
			append(slices.Clone(baseCmd), "--ephemeral-ca")},
		{"after the seed", localDaemon, []testcontainers.ContainerCustomizer{WithSeed(7), WithClientTLS("app.test", "127.0.0.2/32")},
			append(slices.Clone(withSeed), "--ephemeral-ca", "--ca-permit", "app.test", "--ca-permit", "127.0.0.2/32")},
		{"given before the seed", localDaemon, []testcontainers.ContainerCustomizer{WithClientTLS("app.test", "127.0.0.2/32"), WithSeed(7)},
			append(slices.Clone(withSeed), "--ephemeral-ca", "--ca-permit", "app.test", "--ca-permit", "127.0.0.2/32")},
		{"repeated calls add permits in call order", localDaemon, []testcontainers.ContainerCustomizer{WithClientTLS("b.test"), WithToken(goodToken), WithClientTLS(), WithClientTLS("a.test")},
			append(slices.Clone(baseCmd), "--ephemeral-ca", "--ca-permit", "b.test", "--ca-permit", "a.test")},
		{"gateway mode adds no permit", gateway, []testcontainers.ContainerCustomizer{WithAllowGatewayHost(), WithClientTLS()},
			append(slices.Clone(baseCmd), "--ephemeral-ca")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeDocker{in: c.in}
			if _, err := f.start(t, "snag:test", append([]testcontainers.ContainerCustomizer{WithConfigYAML(proxyYAML("0.0.0.0:18443"))}, c.opts...)...); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.req.Cmd, c.want) {
				t.Fatalf("Cmd = %q\nwant  %q", f.req.Cmd, c.want)
			}
			if slices.Contains(f.req.Cmd, "--ca-allow-real-names") {
				t.Fatal("the command accepts real names")
			}
			// The post-create check compares the whole command, TLS flags included.
			lost := slices.DeleteFunc(slices.Clone(c.want), func(s string) bool { return s == "--ephemeral-ca" })
			if err := checkCreated(expectation{cmd: c.want, bindIP: loopIP}, goodInfo(lost)); err == nil {
				t.Fatal("a container without --ephemeral-ca passed the post-create check")
			}
		})
	}

	f := &fakeDocker{in: localDaemon}
	if _, err := f.start(t, "snag:test", WithSeed(7)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.req.Cmd, withSeed) {
		t.Fatalf("without WithClientTLS: Cmd = %q", f.req.Cmd)
	}
}

func TestClientTLSPermitsAreCheckedBeforeDocker(t *testing.T) {
	many := make([]string, 33)
	for i := range many {
		many[i] = "a.test"
	}
	cases := []struct {
		opts []testcontainers.ContainerCustomizer
		err  string
	}{
		{[]testcontainers.ContainerCustomizer{WithClientTLS("")}, `snagtc: WithClientTLS: permit "" is empty`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS("a.test", "")}, `snagtc: WithClientTLS: permit "" is empty`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS("*.test")}, `snagtc: WithClientTLS: permit "*.test" may only contain letters, digits, '.', '-', ':' and '/'`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS("a .test")}, `snagtc: WithClientTLS: permit "a .test" may only contain letters, digits, '.', '-', ':' and '/'`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS("a\x1b[31m.test")}, `snagtc: WithClientTLS: permit "a?[31m.test" may only contain letters, digits, '.', '-', ':' and '/'`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS("-x.test")}, `snagtc: WithClientTLS: permit "-x.test" starts with '-'`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS(strings.Repeat("a", 254))}, `snagtc: WithClientTLS: permit "` + strings.Repeat("a", 64) + `..." is longer than 253 bytes`},
		{[]testcontainers.ContainerCustomizer{WithClientTLS(many...)}, "snagtc: WithClientTLS: at most 32 permits"},
		{[]testcontainers.ContainerCustomizer{WithClientTLS(many[:20]...), WithClientTLS(many[:13]...)}, "snagtc: WithClientTLS: at most 32 permits"},
	}
	for i, c := range cases {
		f := &fakeDocker{in: localDaemon}
		ctr, err := f.start(t, "snag:test", c.opts...)
		wantErr(t, err, c.err)
		if ctr != nil || f.probes != 0 || f.creates != 0 {
			t.Errorf("case %d: container %v, %d probes, %d creates", i, ctr, f.probes, f.creates)
		}
	}
	// What snag decides (real names, ranges, label syntax) is left to snag.
	for _, ok := range [][]string{many[:32], {strings.Repeat("a", 253)}, {"::1/128", "127.0.0.0/8", "Svc.Example", "localhost"}, {"example.com"}} {
		if _, err := setupOf(t, WithClientTLS(ok...)); err != nil {
			t.Error(err)
		}
	}
}

// testRoot returns a self-signed CA certificate in PEM and its fingerprint.
func testRoot(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "snagtc test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:])
}

// allocated returns the bytes allocated while f runs.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// caRecordLine is the record snag logs when it creates its CA.
func caRecordLine(fp string) string {
	return `time=2026-12-16T10:00:00.000Z level=INFO msg="local CA loaded" sha256=` + fp + "\n"
}

// caCase is a ready container whose API answers GET /v1/ca with info and
// whose log is logs.
type caCase struct {
	info    client.CAInfo
	apiErr  string // answer GET /v1/ca with 401 and this error text
	logs    []byte
	logsErr error // of the logs call
	readErr error // of the log stream, after logs
	noTLS   bool
}

func (cc caCase) container(t *testing.T) (*Container, *[]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ca" || r.Header.Get("Authorization") != "Bearer "+genToken {
			http.Error(w, "unexpected request", http.StatusTeapot)
			return
		}
		if cc.apiErr != "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, cc.apiErr) // raw, so control characters reach the client
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cc.info)
	}))
	t.Cleanup(srv.Close)
	cl, err := client.New(srv.URL, genToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	var tails []string
	c := &Container{
		Container: &fakeTarget{id: "0123456789abcdef0123"},
		plan:      loopPlan,
		cl:        cl,
		token:     func() string { return genToken },
		clientTLS: !cc.noTLS,
		logs: func(_ context.Context, id, tail string) (io.ReadCloser, error) {
			tails = append(tails, id+" "+tail)
			if cc.logsErr != nil {
				return nil, cc.logsErr
			}
			var r io.Reader = bytes.NewReader(cc.logs)
			if cc.readErr != nil {
				r = io.MultiReader(r, iotest.ErrReader(cc.readErr))
			}
			return io.NopCloser(r), nil
		},
	}
	return c, &tails
}

func TestCACertPoolChecksTheRootAgainstTheLogRecord(t *testing.T) {
	rootPEM, fp := testRoot(t)
	otherPEM, otherFP := testRoot(t)
	info := client.CAInfo{Source: "ephemeral", RootPEM: rootPEM, SHA256: fp}
	head := frames(2, "time=2026-12-16T10:00:00.000Z level=WARN msg=\"SECURITY WARNING\"\n")

	t.Run("match", func(t *testing.T) {
		// A later record, and an attribute that echoes one, do not count.
		logs := slices.Concat(head, frames(2, caRecordLine(fp)), frames(1, "Local CA: sha256 "+otherFP+"\n"),
			frames(2, caRecordLine(otherFP)),
			frames(2, `time=x level=INFO msg="request" path="x msg=\"local CA loaded\" sha256=`+otherFP+`"`+"\n"))
		c, tails := caCase{info: info, logs: logs}.container(t)
		pool, err := c.CACertPool(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want := x509.NewCertPool()
		want.AppendCertsFromPEM([]byte(rootPEM))
		if !pool.Equal(want) {
			t.Fatal("the pool does not hold exactly the root")
		}
		if !slices.Equal(*tails, []string{"0123456789abcdef0123 all"}) {
			t.Fatalf("log reads %q, want the whole log from its start", *tails)
		}
	})

	t.Run("a stream error after the record", func(t *testing.T) {
		c, _ := caCase{info: info, logs: frames(2, caRecordLine(fp)), readErr: errors.New("cut")}.container(t)
		if _, err := c.CACertPool(context.Background()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a frame larger than the read limit allocates nothing for it", func(t *testing.T) {
		h := []byte{2, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(h[4:], 64<<20)
		c, _ := caCase{info: info, logs: append(h, "abc"...)}.container(t)
		grew := allocated(func() {
			_, err := c.CACertPool(context.Background())
			wantErr(t, err, noCARecord)
		})
		if grew > 4<<20 {
			t.Fatalf("allocated %d bytes for a 64 MiB frame header", grew)
		}
	})

	t.Run("an echoed record alone does not count", func(t *testing.T) {
		logs := slices.Concat(head, frames(2, `time=x level=INFO msg="request" path="x msg=\"local CA loaded\" sha256=`+fp+`"`+"\n"))
		c, _ := caCase{info: info, logs: logs}.container(t)
		_, err := c.CACertPool(context.Background())
		wantErr(t, err, noCARecord)
	})

	cases := []struct {
		name string
		cc   caCase
		msg  string
	}{
		{"other root", caCase{info: client.CAInfo{Source: "ephemeral", RootPEM: otherPEM, SHA256: otherFP}, logs: frames(2, caRecordLine(fp))},
			"snagtc: CACertPool: checking the root from the API against the container log: snag client: the local CA's root fingerprint is " + otherFP + ", not the expected " + fp},
		{"no record", caCase{info: info, logs: head}, noCARecord},
		{"record without a fingerprint", caCase{info: info, logs: frames(2, `time=x level=INFO msg="local CA loaded"`+"\n")}, noCARecord},
		{"record with a short fingerprint", caCase{info: info, logs: frames(2, caRecordLine(fp[:63]))}, noCARecord},
		{"record with a long fingerprint", caCase{info: info, logs: frames(2, strings.TrimSuffix(caRecordLine(fp), "\n")+"0\n")}, noCARecord},
		{"record at another level", caCase{info: info, logs: frames(2, strings.Replace(caRecordLine(fp), "level=INFO", "level=WARN", 1))}, noCARecord},
		{"unstructured line", caCase{info: info, logs: frames(1, `x msg="local CA loaded" sha256=`+fp+"\n")}, noCARecord},
		{"record past the read limit", caCase{info: info, logs: slices.Concat(frames(2, strings.Repeat("x", logTailRead)+"\n"), frames(2, caRecordLine(fp)))}, noCARecord},
		{"log error", caCase{info: info, logsErr: errors.New("daemon \x1b[31mgone")}, "snagtc: CACertPool: reading the container log: daemon ?[31mgone"},
		{"log stream error", caCase{info: info, logs: head, readErr: errors.New("context deadline \x1b[31mexceeded")}, "snagtc: CACertPool: reading the container log: context deadline ?[31mexceeded"},
		{"daemon error in the log", caCase{info: info, logs: slices.Concat(head, frames(3, "no such \x1b[31mcontainer"))}, "snagtc: CACertPool: reading the container log: error from the daemon in the log: no such ?[31mcontainer"},
		{"unframed log", caCase{info: info, logs: []byte(caRecordLine(fp))}, "snagtc: CACertPool: reading the container log: unrecognized stream 116 in the log header (a container created with a TTY has an unframed log)"},
		{"no CA", caCase{info: client.CAInfo{Source: "none", Error: "no \x1b[31mlocal CA \u202e" + genToken}, logs: frames(2, caRecordLine(fp))},
			"snagtc: CACertPool: checking the root from the API against the container log: snag client: snag has no local CA: no ?[31mlocal CA ?[token]"},
		{"API error", caCase{apiErr: "bad \x1b[31mtoken " + genToken, logs: frames(2, caRecordLine(fp))},
			"snagtc: CACertPool: snag api: 401 bad [31mtoken [token]"},
		{"without WithClientTLS", caCase{info: info, logs: frames(2, caRecordLine(fp)), noTLS: true},
			"snagtc: CACertPool: the container was started without WithClientTLS; CACertPool checks only the in-memory CA that WithClientTLS creates"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctr, _ := c.cc.container(t)
			_, err := ctr.CACertPool(context.Background())
			wantErr(t, err, c.msg)
		})
	}
}

func TestCACertPoolNeedsAReadyLiveContainer(t *testing.T) {
	var nilC *Container
	if _, err := nilC.CACertPool(context.Background()); !errors.Is(err, ErrTerminated) {
		t.Fatalf("nil container: %v", err)
	}
	_, err := (&Container{clientTLS: true}).CACertPool(context.Background())
	wantErr(t, err, "snagtc: CACertPool: the container never became ready")

	rootPEM, fp := testRoot(t)
	c, tails := caCase{info: client.CAInfo{Source: "ephemeral", RootPEM: rootPEM, SHA256: fp}, logs: frames(2, caRecordLine(fp))}.container(t)
	c.Container = nil // Terminate on a fake must not reach Docker
	if err := c.Terminate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CACertPool(context.Background()); !errors.Is(err, ErrTerminated) {
		t.Fatalf("after Terminate: %v", err)
	}
	if len(*tails) != 0 {
		t.Fatalf("log read after Terminate: %q", *tails)
	}
}

func TestCreateRecordsClientTLS(t *testing.T) {
	for _, on := range []bool{false, true} {
		opts := []testcontainers.ContainerCustomizer{}
		if on {
			opts = append(opts, WithClientTLS())
		}
		f := &fakeDocker{in: localDaemon}
		c, err := f.start(t, "snag:test", opts...)
		if err != nil {
			t.Fatal(err)
		}
		if c.clientTLS != on || c.logs == nil {
			t.Fatalf("WithClientTLS %v: clientTLS %v, logs set %v", on, c.clientTLS, c.logs != nil)
		}
	}
}

package localca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/clock"
)

// countMints swaps the certificate-signing hook for one that counts calls
// for the duration of the test. With a gate, each call first sends on it
// and then waits to receive from it.
func countMints(t *testing.T, gate chan struct{}) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	orig := createCertificate
	createCertificate = func(r io.Reader, tmpl, parent *x509.Certificate, pub, priv any) ([]byte, error) {
		n.Add(1)
		if gate != nil {
			gate <- struct{}{}
			<-gate
		}
		return orig(r, tmpl, parent, pub, priv)
	}
	t.Cleanup(func() { createCertificate = orig })
	return &n
}

func get(t *testing.T, l *LeafSource) *tls.Certificate {
	t.Helper()
	c, err := l.GetCertificate(&tls.ClientHelloInfo{ServerName: "whatever.example"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLeafSourceMintsAndRenews(t *testing.T) {
	src, err := NewEphemeral(CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	mints := countMints(t, nil)
	l, err := NewLeafSource(src, []string{"localhost", "127.0.0.1"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := get(t, l)
	if !first.Leaf.NotAfter.Equal(clk.Now().Add(168*time.Hour)) || !first.Leaf.NotBefore.Equal(clk.Now().Add(-time.Hour)) {
		t.Errorf("validity %v..%v", first.Leaf.NotBefore, first.Leaf.NotAfter)
	}
	info := l.Info()
	iss, _ := src.Issuer()
	if info.CASHA256 != iss.rootFP || len(info.SHA256) != 64 || info.Problem != "" || !info.NotAfter.Equal(first.Leaf.NotAfter) || strings.Join(info.Names, ",") != "localhost,127.0.0.1" {
		t.Errorf("info %+v", info)
	}

	clk.Advance(71 * time.Hour)
	if c := get(t, l); c != first {
		t.Error("renewed before 72h")
	}
	clk.Advance(time.Hour)
	second := get(t, l)
	if second.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Error("no new serial at 72h")
	}
	if mints.Load() != 2 {
		t.Errorf("%d mints", mints.Load())
	}
	for range 100 {
		get(t, l)
	}
	if mints.Load() != 2 {
		t.Errorf("%d mints after repeated handshakes", mints.Load())
	}

	// The age trigger renews even when the source was checked moments ago.
	clk.Advance(72*time.Hour - 30*time.Second)
	if get(t, l) != second {
		t.Error("renewed before 72h")
	}
	clk.Advance(30 * time.Second)
	if third := get(t, l); third == second {
		t.Error("not renewed at 72h when the last check was 30 s ago")
	}
}

func TestLeafSourceServesDuringRenewal(t *testing.T) {
	src, _ := NewEphemeral(CreateOptions{})
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := get(t, l)
	gate := make(chan struct{})
	countMints(t, gate)
	clk.Advance(72 * time.Hour)
	renewed := make(chan *tls.Certificate)
	go func() {
		c, _ := l.GetCertificate(&tls.ClientHelloInfo{})
		renewed <- c
	}()
	<-gate // the renewing handshake is minting, with the lock held
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			c, err := l.GetCertificate(&tls.ClientHelloInfo{})
			if err != nil || c != first {
				t.Errorf("concurrent handshake: %v", err)
			}
		})
	}
	wg.Wait()
	gate <- struct{}{}
	if c := <-renewed; c == first || c == nil {
		t.Error("renewal did not swap the leaf")
	}
}

func TestLeafSourceNeverServesAnExpiredLeaf(t *testing.T) {
	src, _ := NewEphemeral(CreateOptions{})
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	countMints(t, gate)
	clk.Advance(leafValidity)
	first := make(chan *tls.Certificate)
	go func() {
		c, _ := l.GetCertificate(&tls.ClientHelloInfo{})
		first <- c
	}()
	<-gate // the first handshake is minting, with the lock held
	second := make(chan *tls.Certificate)
	go func() {
		c, _ := l.GetCertificate(&tls.ClientHelloInfo{})
		second <- c
	}()
	select {
	case c := <-second:
		t.Fatalf("a handshake did not wait for the renewal: leaf valid until %v", c.Leaf.NotAfter)
	case <-time.After(50 * time.Millisecond):
	}
	gate <- struct{}{}
	for _, ch := range []chan *tls.Certificate{first, second} {
		if c := <-ch; c == nil || !clk.Now().Before(c.Leaf.NotAfter) {
			t.Error("served an expired leaf")
		}
	}
}

func TestLeafSourceExpiredIssuer(t *testing.T) {
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	src, err := NewEphemeral(CreateOptions{ValidFor: 24 * time.Hour, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	iss, _ := src.Issuer()
	if c := get(t, l); !c.Leaf.NotAfter.Equal(iss.cert.NotAfter.Add(-time.Minute)) {
		t.Errorf("leaf outlives the CA: %v vs %v", c.Leaf.NotAfter, iss.cert.NotAfter)
	}
	clk.Advance(24 * time.Hour)
	_, err = l.GetCertificate(&tls.ClientHelloInfo{})
	if !errors.Is(err, ErrCAExpired) {
		t.Errorf("got %v", err)
	}
	if p := l.Info().Problem; p != "local CA expired" {
		t.Errorf("problem %q", p)
	}
	if _, err := NewLeafSource(src, []string{"localhost"}, clk, nil); !errors.Is(err, ErrCAExpired) {
		t.Errorf("new leaf source on an expired CA: %v", err)
	}
}

func TestNewLeafSourceRefusesNamesOutsideTheCA(t *testing.T) {
	src, _ := NewEphemeral(CreateOptions{})
	_, err := NewLeafSource(src, []string{"localhost", "api.example.com"}, clock.Real, nil)
	want := `tls.cert_names[1]: "api.example.com" is not permitted by the local CA (permitted: localhost, 127.0.0.0/8, ::1/128)`
	if err == nil || err.Error() != want || !errors.Is(err, ErrNotPermitted) {
		t.Errorf("got %v", err)
	}
	_, err = NewLeafSource(src, []string{strings.Repeat("a", 4000)}, clock.Real, nil)
	if err == nil || len(err.Error()) > 1024 || !errors.Is(err, ErrNotPermitted) {
		t.Errorf("long name: %d bytes", len(err.Error()))
	}
	if _, err := NewLeafSource(src, nil, clock.Real, nil); err == nil {
		t.Error("no names accepted")
	}
	if _, err := NewLeafSource(NewDirSource(filepath.Join(t.TempDir(), "ca"), nil), []string{"localhost"}, clock.Real, nil); !errors.Is(err, ErrNoCA) {
		t.Errorf("no CA: %v", err)
	}
}

func TestLeafSourceFollowsRotation(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	var logs bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&logs, nil))
	src := NewDirSource(dir, lg)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	l, err := NewLeafSource(src, []string{"localhost", "app.test"}, clk, lg)
	if err == nil {
		t.Fatal("app.test accepted by a CA that does not permit test")
	}
	if _, _, err := Create(dir, CreateOptions{Force: true, Permit: []string{"test"}}); err != nil {
		t.Fatal(err)
	}
	l, err = NewLeafSource(src, []string{"localhost", "app.test"}, clk, lg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "local CA loaded") {
		t.Errorf("no load record: %s", logs.String())
	}
	first := get(t, l)

	if _, _, err := Create(dir, CreateOptions{Force: true, Permit: []string{"test"}}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(59 * time.Second)
	if get(t, l) != first {
		t.Error("checked the CA before 60 s")
	}
	clk.Advance(time.Second)
	c := get(t, l)
	newRoot := readCert(t, filepath.Join(dir, "root.pem"))
	if c == first || verify(c.Leaf, readCert(t, filepath.Join(dir, "ca.pem")), newRoot) != nil {
		t.Fatal("the leaf does not chain to the new root")
	}
	if !strings.Contains(logs.String(), `level=INFO msg="local CA changed; serving a new certificate" old_sha256=`) {
		t.Errorf("no change record: %s", logs.String())
	}

	// A new CA that no longer permits app.test: keep the leaf, mint nothing.
	if _, _, err := Create(dir, CreateOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	mints := countMints(t, nil)
	clk.Advance(time.Minute)
	if get(t, l) != c {
		t.Error("the leaf changed")
	}
	want := `the local CA changed and no longer permits cert_names[1] "app.test"; re-create it with --permit or change cert_names`
	if p := l.Info().Problem; p != want {
		t.Errorf("problem %q", p)
	}
	clk.Advance(time.Minute)
	get(t, l)
	if mints.Load() != 0 {
		t.Errorf("%d mints", mints.Load())
	}
	if n := strings.Count(logs.String(), `level=WARN msg="local CA problem; no new certificate is issued" problem="the local CA changed and no longer permits`); n != 1 {
		t.Errorf("warned %d times", n)
	}
}

func TestLeafSourceAfterRemoval(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	src := NewDirSource(dir, nil)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	var logs bytes.Buffer
	l, err := NewLeafSource(src, []string{"localhost"}, clk, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	first := get(t, l)
	if _, err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	mints := countMints(t, nil)
	clk.Advance(time.Minute)
	if get(t, l) != first {
		t.Error("leaf changed after removal")
	}
	if src.(*dirSource).iss != nil || l.issuer != nil {
		t.Error("an issuer reference survives removal")
	}
	if p := l.Info().Problem; p != "local CA unavailable: no local CA" {
		t.Errorf("problem %q", p)
	}
	clk.Advance(72 * time.Hour)
	if get(t, l) != first {
		t.Error("leaf changed")
	}
	clk.Advance(96*time.Hour + time.Second)
	_, err = l.GetCertificate(&tls.ClientHelloInfo{})
	if !errors.Is(err, ErrCAUnavailable) {
		t.Errorf("after NotAfter: %v", err)
	}
	if mints.Load() != 0 {
		t.Errorf("%d mints after removal", mints.Load())
	}
	if n := strings.Count(logs.String(), `level=WARN msg="local CA problem; no new certificate is issued" problem="local CA unavailable: no local CA"`); n != 1 {
		t.Errorf("warned %d times across three checks, want once:\n%s", n, logs.String())
	}

	// The failure surfaces from a real TLS server handshake.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- tls.Server(a, &tls.Config{GetCertificate: l.GetCertificate}).Handshake()
	}()
	go func() { _ = tls.Client(b, &tls.Config{InsecureSkipVerify: true}).Handshake() }()
	if err := <-srvErr; !errors.Is(err, ErrCAUnavailable) {
		t.Errorf("server handshake: %v", err)
	}
}

func TestLeafSourceChecksABrokenCAOncePerMinute(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	src := &countingSource{Source: NewDirSource(dir, nil)}
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	clk.Advance(leafValidity)
	for range 50 {
		if _, err := l.GetCertificate(&tls.ClientHelloInfo{}); !errors.Is(err, ErrCAUnavailable) {
			t.Fatalf("got %v", err)
		}
	}
	if n := src.n.Load(); n != 2 { // NewLeafSource and the first expired handshake
		t.Errorf("%d source checks", n)
	}
	clk.Advance(time.Minute)
	_, _ = l.GetCertificate(&tls.ClientHelloInfo{})
	if n := src.n.Load(); n != 3 {
		t.Errorf("%d source checks after a minute", n)
	}
}

type countingSource struct {
	Source
	n atomic.Int64
}

func (c *countingSource) Issuer() (*Issuer, error) {
	c.n.Add(1)
	return c.Source.Issuer()
}

func TestLeafSourceRecoversAfterTransientError(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	src := NewDirSource(dir, nil)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "ca-key.pem")
	good, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "ca-key.pem", []byte("broken"))
	clk.Advance(time.Minute)
	get(t, l)
	if p := l.Info().Problem; p != "local CA unavailable: ca-key.pem: expected exactly one PRIVATE KEY PEM block" || l.issuer != nil {
		t.Errorf("problem %q", p)
	}
	put(t, dir, "ca-key.pem", good)
	clk.Advance(time.Minute)
	get(t, l)
	if p := l.Info().Problem; p != "" || l.issuer == nil {
		t.Errorf("problem %q after the fix", p)
	}
}

func TestNewLeafSourceNilClockIsReal(t *testing.T) {
	l, err := NewLeafSource(NewDirSource(newCA(t, CreateOptions{}), nil), []string{"localhost"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := get(t, l); time.Until(c.Leaf.NotAfter) < leafValidity-time.Minute {
		t.Errorf("leaf ends %v", c.Leaf.NotAfter)
	}
}

// A wall clock stepped back must not postpone the next source check.
func TestLeafSourceChecksAfterTheClockStepsBack(t *testing.T) {
	dir := newCA(t, CreateOptions{})
	src := &countingSource{Source: NewDirSource(dir, nil)}
	start := time.Now().Truncate(time.Second)
	clk := clock.NewFake(start)
	l, err := NewLeafSource(src, []string{"localhost"}, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	clk.Set(start.Add(-time.Hour))
	get(t, l)
	if n := src.n.Load(); n != 2 {
		t.Errorf("%d source checks", n)
	}
	if l.Info().Problem == "" || l.issuer != nil {
		t.Error("the removal went unnoticed")
	}
	get(t, l)
	if n := src.n.Load(); n != 2 {
		t.Errorf("%d source checks within the minute", n)
	}
}

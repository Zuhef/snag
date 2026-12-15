package api

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/localca"
)

// TestCAEndpoint: GET /v1/ca returns the public facts of the engine's CA
// with the usual auth and headers, always 200; HEAD works; any other
// method is a 405 that names GET and HEAD.
func TestCAEndpoint(t *testing.T) {
	h := newHarness(t)
	r := h.do(http.MethodGet, "/v1/ca", nil)
	expect(t, r, http.StatusOK)
	if got := strings.TrimSpace(string(r.body)); got != `{"source":"none"}` {
		t.Fatalf("no CA: %s", got)
	}
	state := h.do(http.MethodGet, "/v1/state", nil)
	for _, k := range []string{"Content-Type", "Cache-Control", "Content-Security-Policy", "X-Content-Type-Options",
		"Referrer-Policy", "X-Frame-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"} {
		if r.header.Get(k) == "" || r.header.Get(k) != state.header.Get(k) {
			t.Errorf("header %s: %q, /v1/state has %q", k, r.header.Get(k), state.header.Get(k))
		}
	}
	expect(t, h.do(http.MethodGet, "/v1/ca", nil, noAuth()), http.StatusUnauthorized)
	expect(t, h.do(http.MethodGet, "/v1/ca", nil, withCookie(h.cookieLogin())), http.StatusOK)
	head := h.do(http.MethodHead, "/v1/ca", nil)
	expect(t, head, http.StatusOK)
	if len(head.body) != 0 {
		t.Fatalf("HEAD body %q", head.body)
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		r := h.do(m, "/v1/ca", `{}`)
		expect(t, r, http.StatusMethodNotAllowed)
		if a := r.header.Get("Allow"); a != "GET, HEAD" {
			t.Errorf("%s: Allow %q", m, a)
		}
	}
}

// TestCAEndpointEphemeral: an in-memory CA is returned whole, and nothing
// the endpoint returns carries its key.
func TestCAEndpointEphemeral(t *testing.T) {
	src, err := localca.NewEphemeral(localca.CreateOptions{Permit: []string{"test"}})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := src.Info()
	h := newHarnessEngine(t, engine.Options{CA: src})
	r := h.do(http.MethodGet, "/v1/ca", nil)
	expect(t, r, http.StatusOK)
	var got localca.Info
	r.json(t, &got)
	if got.Source != "ephemeral" || got.SHA256 != want.SHA256 || got.RootPEM != want.RootPEM || len(got.SHA256) != 64 ||
		got.IssuerSHA256 != want.IssuerSHA256 || !slices.Equal(got.Permitted, want.Permitted) || !got.NotAfter.Equal(want.NotAfter) ||
		got.Path != "" || got.Error != "" {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if strings.Contains(string(r.body), "PRIVATE KEY") {
		t.Fatalf("key material in %s", r.body)
	}
}

// TestCAEndpointFileSource: a persistent CA is described from its public
// certificates: unreadable key contents are not noticed because the key
// is never loaded for this endpoint, while a key file with a loose mode is
// reported in error. Neither response carries the key.
func TestCAEndpointFileSource(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	info, _, err := localca.Create(dir, localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "ca-key.pem")
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// The secret scalar in every encoding a leak could take, and the whole key.
	d, err := key.(*ecdsa.PrivateKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{"PRIVATE KEY", string(keyPEM), base64.StdEncoding.EncodeToString(b.Bytes),
		hex.EncodeToString(d), strings.ToUpper(hex.EncodeToString(d)), base64.StdEncoding.EncodeToString(d),
		base64.RawStdEncoding.EncodeToString(d), base64.RawURLEncoding.EncodeToString(d), string(d)}
	// Load the key first, as a terminating proxy would: it is then held
	// in memory while the responses are searched.
	src := localca.NewDirSource(dir, nil)
	if _, err := src.Issuer(); err != nil {
		t.Fatal(err)
	}
	h := newHarnessEngine(t, engine.Options{CA: src})
	get := func() localca.Info {
		t.Helper()
		r := h.do(http.MethodGet, "/v1/ca", nil)
		expect(t, r, http.StatusOK)
		for _, s := range secrets {
			if strings.Contains(string(r.body), s) {
				t.Fatalf("key material in %s", r.body)
			}
		}
		var got localca.Info
		r.json(t, &got)
		return got
	}
	if got := get(); got.Source != "file" || got.SHA256 != info.SHA256 || got.Path != filepath.Join(dir, "root.pem") || got.Error != "" {
		t.Fatalf("file CA: %+v", got)
	}
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.SHA256 != info.SHA256 || got.Error != "" {
		t.Fatalf("the key was read: %+v", got)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.SHA256 != info.SHA256 || got.Error == "" {
		t.Fatalf("loose key mode not reported: %+v", got)
	}
}

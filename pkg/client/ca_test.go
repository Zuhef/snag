package client_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// TestCAInfoMirror: CAInfo has exactly the fields of the server's CA
// description, under the same JSON names.
func TestCAInfoMirror(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	in := localca.Info{Source: "file", Path: "/p/root.pem", RootPEM: "pem", SHA256: "aa", Subject: "CN=x",
		NotBefore: now, NotAfter: now.Add(time.Hour), Permitted: []string{"localhost"}, IssuerSHA256: "bb", Error: "e"}
	doc, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var got client.CAInfo
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	back, _ := json.Marshal(got)
	if string(back) != string(doc) {
		t.Fatalf("round trip:\n%s\n%s", doc, back)
	}
	_ = localca.Info(got) // stops compiling when the field lists differ
}

// TestClientCA: CA reads GET /v1/ca; CertPool trusts exactly the root, so
// an http.Client built from it reaches a terminating proxy; CertPoolExpect
// accepts the root's fingerprint in any of its usual spellings and refuses
// any other.
func TestClientCA(t *testing.T) {
	checkGoroutines(t)
	ctx := testCtx(t)
	none := newHarness(t)
	info, err := none.c.CA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "none" || info.RootPEM != "" {
		t.Fatalf("no CA: %+v", info)
	}
	if _, err := info.CertPool(); err == nil || !strings.Contains(err.Error(), "no local CA") {
		t.Fatalf("CertPool without a CA: %v", err)
	}

	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := src.Info()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") }))
	t.Cleanup(upstream.Close)
	h := startHarness(t, "", "version: 1\n", engine.Options{CA: src, Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	info, err = h.c.CA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "ephemeral" || info.SHA256 != want.SHA256 || info.RootPEM != want.RootPEM {
		t.Fatalf("CA: %+v, want %+v", info, want)
	}
	p, err := h.c.AddProxy(ctx, client.ProxySpec{Name: "api", Protocol: client.ProtocolHTTP, Listen: "127.0.0.1:0",
		Upstream: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true,
		TLS: &client.TLSSpec{Client: client.ClientTLSTerminate, CertNames: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	roots, err := info.CertPool()
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(tr.CloseIdleConnections)
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://" + p.Status.Addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Fatalf("HTTPS through the proxy: %d %q", resp.StatusCode, body)
	}

	colons := strings.ToUpper(want.SHA256[:2])
	for i := 2; i < 64; i += 2 {
		colons += ":" + strings.ToUpper(want.SHA256[i:i+2])
	}
	for _, fp := range []string{want.SHA256, strings.ToUpper(want.SHA256), colons} {
		if _, err := info.CertPoolExpect(fp); err != nil {
			t.Errorf("CertPoolExpect(%s): %v", fp, err)
		}
	}
	wrong := strings.Repeat("0", 64)
	if _, err := info.CertPoolExpect(wrong); err == nil || !strings.Contains(err.Error(), want.SHA256) {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	for _, bad := range []string{"", "abc", want.SHA256 + "00", strings.Repeat("g", 64)} {
		if _, err := info.CertPoolExpect(bad); err == nil {
			t.Errorf("CertPoolExpect(%q) accepted", bad)
		}
	}
}

// TestCertPoolStrict: anything in root_pem but one certificate, or a
// certificate whose fingerprint differs from sha256, is refused, so a
// pinned pool never holds a second root.
func TestCertPoolStrict(t *testing.T) {
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ok, _ := src.Info()
	other, _ := localca.NewEphemeral(localca.CreateOptions{})
	oi, _ := other.Info()
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))
	withHeader := strings.Replace(ok.RootPEM, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1)
	for name, i := range map[string]client.CAInfo{
		"two roots":         {Source: "file", RootPEM: ok.RootPEM + oi.RootPEM},
		"trailing junk":     {Source: "file", RootPEM: ok.RootPEM + "junk"},
		"leading junk":      {Source: "file", RootPEM: "junk\n" + ok.RootPEM},
		"bad first block":   {Source: "file", RootPEM: "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n" + ok.RootPEM},
		"text after END":    {Source: "file", RootPEM: strings.Replace(ok.RootPEM, "-----END CERTIFICATE-----", "-----END CERTIFICATE-----x", 1) + ok.RootPEM},
		"re-wrapped":        {Source: "file", RootPEM: strings.Replace(ok.RootPEM, "\n", "\n\n", 3)},
		"key block":         {Source: "file", RootPEM: keyPEM},
		"pem headers":       {Source: "file", RootPEM: withHeader},
		"not DER":           {Source: "file", RootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}))},
		"empty":             {Source: "file"},
		"sha256 mismatch":   {Source: "file", RootPEM: ok.RootPEM, SHA256: oi.SHA256},
		"source none":       {Source: "none", RootPEM: ok.RootPEM},
		"ephemeral, no pem": {Source: "ephemeral", SHA256: ok.SHA256},
	} {
		if _, err := i.CertPool(); err == nil {
			t.Errorf("%s: CertPool accepted", name)
		}
		if _, err := i.CertPoolExpect(ok.SHA256); err == nil {
			t.Errorf("%s: CertPoolExpect accepted", name)
		}
	}
	good := client.CAInfo{Source: "file", RootPEM: "\n" + ok.RootPEM + "\n\n", SHA256: ok.SHA256}
	if _, err := good.CertPool(); err != nil {
		t.Fatalf("surrounding blank lines: %v", err)
	}
	var nilInfo *client.CAInfo
	if _, err := nilInfo.CertPool(); err == nil {
		t.Fatal("nil CAInfo accepted")
	}
}

// FuzzCertPool: arbitrary root_pem and sha256 values never panic, and a
// pinned pool is only returned for one certificate with that fingerprint.
func FuzzCertPool(f *testing.F) {
	src, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		f.Fatal(err)
	}
	ok, _ := src.Info()
	f.Add(ok.RootPEM, ok.SHA256, ok.SHA256)
	f.Add(ok.RootPEM+ok.RootPEM, "", ok.SHA256)
	f.Add("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", "", "")
	f.Fuzz(func(t *testing.T, rootPEM, sha, expect string) {
		if len(rootPEM) > 64<<10 {
			return
		}
		i := client.CAInfo{Source: "file", RootPEM: rootPEM, SHA256: sha}
		_, _ = i.CertPool()
		if _, err := i.CertPoolExpect(expect); err != nil {
			return
		}
		b, _ := pem.Decode([]byte(rootPEM))
		if b == nil || !bytes.Equal(bytes.TrimSpace(pem.EncodeToMemory(b)), bytes.TrimSpace([]byte(rootPEM))) {
			t.Fatalf("accepted %q", rootPEM)
		}
		sum := sha256.Sum256(b.Bytes)
		if got := hex.EncodeToString(sum[:]); got != strings.ToLower(strings.ReplaceAll(expect, ":", "")) {
			t.Fatalf("accepted fingerprint %q for %s", expect, got)
		}
	})
}

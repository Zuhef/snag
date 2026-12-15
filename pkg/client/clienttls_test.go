package client_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/adapters/httpx"
	"github.com/zuhef/snag/internal/engine"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/pkg/client"
)

// TestTLSEventDecode: the client types decode an event's tls field.
func TestTLSEventDecode(t *testing.T) {
	var e client.Event
	if err := json.Unmarshal([]byte(`{"seq":1,"kind":"pass","proxy":"web","protocol":"http",`+
		`"tls":{"version":"1.3","alpn":"http/1.1","sni":"api.test","resumed":true}}`), &e); err != nil {
		t.Fatal(err)
	}
	want := client.TLSInfo{Version: "1.3", ALPN: "http/1.1", SNI: "api.test", Resumed: true}
	if e.TLS == nil || *e.TLS != want {
		t.Fatalf("event %+v %+v", e, e.TLS)
	}
}

// TestTLSProxyRoundTrip: a proxy read with Proxy and written back whole
// with PutProxy keeps its certificate when nothing changed, and keeps its
// client TLS fields when another field changed.
func TestTLSProxyRoundTrip(t *testing.T) {
	ca, err := localca.NewEphemeral(localca.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checkGoroutines(t)
	h := startHarness(t, "", "version: 1\nproxies:\n  - {name: web, protocol: http, listen: 127.0.0.1:0, upstream: 127.0.0.1:1,"+
		" tls: {client: terminate, cert_names: [localhost, 127.0.0.1]}}\n", engine.Options{CA: ca, Factories: map[rules.Protocol]adapter.Factory{rules.ProtocolHTTP: httpx.New}})
	ctx := testCtx(t)
	v, err := h.c.Proxy(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	want := client.TLSSpec{Client: client.ClientTLSTerminate, CertNames: []string{"localhost", "127.0.0.1"}, ClientAuth: client.ClientAuthNone}
	if v.TLS == nil || !reflect.DeepEqual(*v.TLS, want) || v.Status.TLS == nil || v.Status.TLS.LeafSHA256 == "" {
		t.Fatalf("view %+v tls %+v status %+v", v, v.TLS, v.Status.TLS)
	}
	spec := v.ProxySpec
	same, err := h.c.PutProxy(ctx, "web", spec)
	if err != nil {
		t.Fatal(err)
	}
	if same.Status.TLS == nil || same.Status.TLS.LeafSHA256 != v.Status.TLS.LeafSHA256 {
		t.Fatalf("unchanged PutProxy: status.tls %+v, was %+v", same.Status.TLS, v.Status.TLS)
	}
	spec.MaxConns = 3
	got, err := h.c.PutProxy(ctx, "web", spec)
	if err != nil {
		t.Fatal(err)
	}
	if got.TLS == nil || !reflect.DeepEqual(*got.TLS, want) || got.MaxConns != 3 {
		t.Fatalf("after PutProxy: %+v tls %+v", got, got.TLS)
	}
	if got.Status.TLS == nil || got.Status.TLS.CASHA256 != v.Status.TLS.CASHA256 || !reflect.DeepEqual(got.Status.TLS.CertNames, want.CertNames) {
		t.Fatalf("status.tls %+v, was %+v", got.Status.TLS, v.Status.TLS)
	}
}

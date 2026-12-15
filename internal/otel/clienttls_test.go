package otel

import (
	"reflect"
	"testing"

	"github.com/zuhef/snag/internal/events"
)

// TestSpanURLSchemeTLS: an http span says https when the request came over
// client TLS that snag terminated, http otherwise; other protocols carry
// no url.scheme either way.
func TestSpanURLSchemeTLS(t *testing.T) {
	e := baseEvent("http", "pass")
	e.Method, e.Path, e.Status = "GET", "/", 200
	if got := attrMap(t, toSpan(&e).Attributes)["url.scheme"]; !reflect.DeepEqual(got, str("http")) {
		t.Fatalf("plaintext: url.scheme %+v", got)
	}
	e.TLS = &events.TLSInfo{Version: "1.3", ALPN: "http/1.1"}
	if got := attrMap(t, toSpan(&e).Attributes)["url.scheme"]; !reflect.DeepEqual(got, str("https")) {
		t.Fatalf("TLS: url.scheme %+v", got)
	}
	for _, proto := range []string{"grpc", "pg"} {
		e := baseEvent(proto, "pass")
		e.TLS = &events.TLSInfo{Version: "1.3"}
		if v, ok := attrMap(t, toSpan(&e).Attributes)["url.scheme"]; ok {
			t.Errorf("%s: url.scheme %+v", proto, v)
		}
	}
}

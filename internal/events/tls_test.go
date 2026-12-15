package events

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPublishCopiesTLS(t *testing.T) {
	in := &TLSInfo{
		Version:    "1.3\x1b" + strings.Repeat("v", 1<<12),
		ALPN:       strings.Repeat("a", MaxFieldBytes+1),
		SNI:        "api.\x00" + strings.Repeat("s", MaxSNIBytes),
		ClientCert: strings.Repeat("c", MaxFieldBytes+1),
		Resumed:    true,
	}
	orig := *in
	exact := &TLSInfo{Version: "1.2", ALPN: strings.Repeat("h", MaxFieldBytes), SNI: strings.Repeat("s", MaxSNIBytes),
		ClientCert: strings.Repeat("f", 64)}
	exactOrig := *exact

	ring, sub, file := publishAndCollect(t,
		Event{Kind: KindFault, Proxy: "web", Protocol: "http", ReqID: 1, TLS: in},
		Event{Kind: KindPass, Proxy: "web", Protocol: "http", ReqID: 2, TLS: exact},
		Event{Kind: KindPass, Proxy: "web", Protocol: "http", ReqID: 3},
	)
	if *in != orig || *exact != exactOrig {
		t.Fatalf("caller's TLSInfo changed: %+v", *in)
	}
	for where, got := range map[string][]Event{"ring": ring, "subscriber": sub, "file": file} {
		ti := got[0].TLS
		if ti == nil {
			t.Fatalf("%s: TLS dropped", where)
		}
		if ti == in {
			t.Fatalf("%s: TLS not copied", where)
		}
		for name, c := range map[string]struct {
			v   string
			max int
		}{"version": {ti.Version, MaxFieldBytes}, "alpn": {ti.ALPN, MaxFieldBytes}, "sni": {ti.SNI, MaxSNIBytes}, "client_cert": {ti.ClientCert, MaxFieldBytes}} {
			if len(c.v) > c.max || !strings.HasSuffix(c.v, "…") {
				t.Errorf("%s: %s not capped: %d bytes", where, name, len(c.v))
			}
		}
		if strings.ContainsAny(ti.Version+ti.SNI, "\x1b\x00") {
			t.Errorf("%s: not cleaned: %q %q", where, ti.Version[:8], ti.SNI[:8])
		}
		if !ti.Resumed {
			t.Errorf("%s: resumed lost", where)
		}
		if *got[1].TLS != exactOrig {
			t.Errorf("%s: values at the cap changed: %+v", where, *got[1].TLS)
		}
		if got[2].TLS != nil {
			t.Errorf("%s: nil TLS became %+v", where, got[2].TLS)
		}
	}
	// Changing the caller's struct afterwards does not reach the ring.
	b := newTestBus(t, Options{})
	info := &TLSInfo{Version: "1.3", ALPN: "h2", SNI: "api.test"}
	b.Publish(Event{Kind: KindPass, Proxy: "web", ReqID: 1, TLS: info})
	info.Version, info.SNI, info.Resumed = "1.2", "other.test", true
	if got := b.Recent(Query{})[0].TLS; got == info || *got != (TLSInfo{Version: "1.3", ALPN: "h2", SNI: "api.test"}) {
		t.Fatalf("ring event follows the caller's struct: %+v", *got)
	}
}

func TestTLSEventJSON(t *testing.T) {
	js, _ := json.Marshal(Event{Kind: KindPass, Protocol: "http"})
	if strings.Contains(string(js), `"tls":`) {
		t.Fatalf("nil field present: %s", js)
	}
	js, _ = json.Marshal(Event{Kind: KindPass, TLS: &TLSInfo{Version: "1.3"}})
	if !strings.HasSuffix(string(js), `"tls":{"version":"1.3"}}`) {
		t.Fatalf("minimal info: %s", js)
	}
	full := Event{Kind: KindPass, Proxy: "web", Protocol: "http", ConnID: 3, ReqID: 7,
		TLS: &TLSInfo{Version: "1.2", ALPN: "http/1.1", SNI: "api.test", ClientCert: strings.Repeat("ab", 32), Resumed: true}}
	js, _ = json.Marshal(full)
	want := `"tls":{"version":"1.2","alpn":"http/1.1","sni":"api.test","client_cert":"` + strings.Repeat("ab", 32) + `","resumed":true}`
	if !strings.Contains(string(js), want) {
		t.Fatalf("event JSON: %s\nwant %s", js, want)
	}
	var back Event
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, full) {
		t.Fatalf("round trip: %+v", back)
	}
}

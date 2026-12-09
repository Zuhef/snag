package client_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

func TestRuleYAML(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	ru, err := c.AddRuleYAML(ctx, []byte("name: ylat\nproxy: db\ntrigger: { every_nth: 2 }\nactions:\n  - latency: { ms: 7 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ru.Name != "ylat" || !ru.Enabled || ru.Trigger.EveryNth == nil || *ru.Trigger.EveryNth != 2 || ru.Actions[0].Latency.MS != 7 {
		t.Fatalf("AddRuleYAML %+v", ru)
	}
	ru, err = c.PutRuleYAML(ctx, "ylat", []byte("proxy: db\nenabled: false\nactions: [ { latency: { ms: 9 } } ]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ru.Name != "ylat" || ru.Enabled || ru.Trigger.EveryNth != nil || ru.Actions[0].Latency.MS != 9 {
		t.Fatalf("PutRuleYAML %+v", ru)
	}
	got, err := c.Rule(ctx, "ylat")
	if err != nil || got.Actions[0].Latency.MS != 9 {
		t.Fatalf("stored %+v %v", got, err)
	}

	// Unknown field: 400 with the path relative to the rule.
	_, err = c.AddRuleYAML(ctx, []byte("name: u\nproxy: db\nactions: [ { latency: { ms: 1, nope: 1 } } ]\n"))
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "actions[0].latency.nope" {
		t.Fatalf("unknown field: %#v", err)
	}
	// Validation: 422.
	_, err = c.PutRuleYAML(ctx, "ylat", []byte("proxy: missing\nactions: [ { latency: { ms: 1 } } ]\n"))
	if !client.IsValidation(err) || !errors.As(err, &ae) || ae.Field != "proxy" {
		t.Fatalf("invalid rule: %#v", err)
	}
	// Duplicate, unknown and invalid names.
	if _, err := c.AddRuleYAML(ctx, []byte("name: slow\nproxy: db\nactions: [ { latency: { ms: 1 } } ]\n")); !client.IsConflict(err) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := c.PutRuleYAML(ctx, "absent", []byte("proxy: db\nactions: [ { latency: { ms: 1 } } ]\n")); !client.IsNotFound(err) {
		t.Fatalf("absent: %v", err)
	}
	if _, err := c.PutRuleYAML(ctx, "../x", []byte("proxy: db\n")); !errors.Is(err, client.ErrInvalidName) {
		t.Fatalf("bad name: %v", err)
	}
	// An empty document is a 400, not a panic.
	if _, err := c.AddRuleYAML(ctx, nil); !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		t.Fatalf("empty: %#v", err)
	}
}

func TestProxyYAML(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	pv, err := c.AddProxyYAML(ctx, []byte("name: yp\nprotocol: tcp\nlisten: \":0\"\nupstream: "+h.upstream+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if pv.Name != "yp" || !pv.Enabled || pv.Listen != "127.0.0.1:0" || !pv.Status.Listening {
		t.Fatalf("AddProxyYAML %+v", pv)
	}
	pv, err = c.PutProxyYAML(ctx, "yp", []byte("protocol: tcp\nlisten: 127.0.0.1:0\nupstream: "+h.upstream+"\nmax_conns: 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	if pv.Name != "yp" || pv.MaxConns != 4 {
		t.Fatalf("PutProxyYAML %+v", pv)
	}
	var ae *client.APIError
	_, err = c.AddProxyYAML(ctx, []byte("name: z\nprotocol: tcp\nlisten: 127.0.0.1:0\nupstream: a:1\ntls: { what: 1 }\n"))
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "tls.what" {
		t.Fatalf("unknown field: %#v", err)
	}
	_, err = c.PutProxyYAML(ctx, "yp", []byte("protocol: tcp\nlisten: 0.0.0.0:0\nupstream: a:1\n"))
	if !client.IsValidation(err) || !errors.As(err, &ae) || ae.Field != "listen" {
		t.Fatalf("invalid proxy: %#v", err)
	}
	if _, err := c.PutProxyYAML(ctx, "-bad", []byte("protocol: tcp\n")); !errors.Is(err, client.ErrInvalidName) {
		t.Fatalf("bad name: %v", err)
	}
}

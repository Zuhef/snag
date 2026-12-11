package client_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zuhef/snag/internal/api"
	"github.com/zuhef/snag/pkg/client"
)

func TestStateProxiesRules(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	st, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != h.eng.Version() || st.Seed != 7 || st.Panic {
		t.Fatalf("state %+v", st)
	}
	if len(st.Proxies) != 1 || st.Proxies[0].Name != "db" || !st.Proxies[0].Status.Listening || st.Proxies[0].Status.Addr == "" {
		t.Fatalf("proxies %+v", st.Proxies)
	}
	if len(st.Rules) != 1 || st.Rules[0].Name != "slow" || st.Rules[0].Actions[0].Latency.MS != 1 {
		t.Fatalf("rules %+v", st.Rules)
	}

	// Proxies.
	pvs, err := c.Proxies(ctx)
	if err != nil || len(pvs) != 1 || pvs[0].Protocol != client.ProtocolTCP {
		t.Fatalf("proxies %+v %v", pvs, err)
	}
	pv, err := c.Proxy(ctx, "db")
	if err != nil || pv.Upstream != h.upstream || !pv.Enabled {
		t.Fatalf("proxy %+v %v", pv, err)
	}
	added, err := c.AddProxy(ctx, h.tcpProxy("cache"))
	if err != nil {
		t.Fatal(err)
	}
	if added.Name != "cache" || !added.Status.Listening || added.Status.Addr == "" {
		t.Fatalf("added %+v", added)
	}
	spec := h.tcpProxy("")
	spec.MaxConns = 3
	put, err := c.PutProxy(ctx, "cache", spec)
	if err != nil {
		t.Fatal(err)
	}
	if put.Name != "cache" || put.MaxConns != 3 {
		t.Fatalf("put %+v", put)
	}
	if err := c.DeleteProxy(ctx, "cache"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Proxy(ctx, "cache"); !client.IsNotFound(err) {
		t.Fatalf("deleted proxy: %v", err)
	}

	// Rules.
	list, err := c.Rules(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("rules %+v %v", list, err)
	}
	ru, err := c.AddRule(ctx, latencyRule("lag", "db", 5))
	if err != nil {
		t.Fatal(err)
	}
	if ru.Name != "lag" || !ru.Enabled {
		t.Fatalf("added rule %+v", ru)
	}
	got, err := c.Rule(ctx, "lag")
	if err != nil || got.Actions[0].Latency.MS != 5 {
		t.Fatalf("rule %+v %v", got, err)
	}
	upd := latencyRule("", "db", 9)
	ru, err = c.PutRule(ctx, "lag", upd)
	if err != nil || ru.Name != "lag" || ru.Actions[0].Latency.MS != 9 {
		t.Fatalf("put rule %+v %v", ru, err)
	}
	ru, err = c.PatchRule(ctx, "lag", map[string]any{"actions": []any{map[string]any{"latency": map[string]any{"ms": 42}}}})
	if err != nil || ru.Actions[0].Latency.MS != 42 {
		t.Fatalf("patch map %+v %v", ru, err)
	}
	ru, err = c.PatchRule(ctx, "lag", json.RawMessage(`{"trigger":{"percent":50}}`))
	if err != nil || ru.Trigger.Percent == nil || *ru.Trigger.Percent != 50 {
		t.Fatalf("patch raw %+v %v", ru, err)
	}
	ru, err = c.PatchRule(ctx, "lag", `{"trigger":{"percent":null,"every_nth":3}}`)
	if err != nil || ru.Trigger.EveryNth == nil || *ru.Trigger.EveryNth != 3 || ru.Trigger.Percent != nil {
		t.Fatalf("patch string %+v %v", ru, err)
	}
	ru, err = c.DisableRule(ctx, "lag")
	if err != nil || ru.Enabled {
		t.Fatalf("disable %+v %v", ru, err)
	}
	ru, err = c.EnableRule(ctx, "lag")
	if err != nil || !ru.Enabled {
		t.Fatalf("enable %+v %v", ru, err)
	}
	if err := c.DeleteRule(ctx, "lag"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Rule(ctx, "lag"); !client.IsNotFound(err) {
		t.Fatalf("deleted rule: %v", err)
	}
}

func TestPanicResetConfig(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	ps, err := c.SetPanic(ctx, true)
	if err != nil || !ps.Panic || !h.eng.Panic() {
		t.Fatalf("panic on %+v %v", ps, err)
	}
	ps, err = c.SetPanic(ctx, false)
	if err != nil || ps.Panic || h.eng.Panic() {
		t.Fatalf("panic off %+v %v", ps, err)
	}

	v0 := h.eng.Version()
	v, err := c.Reset(ctx)
	if err != nil || v <= v0 {
		t.Fatalf("reset %d (before %d) %v", v, v0, err)
	}
	ru, err := c.Rule(ctx, "slow")
	if err != nil || ru.Enabled {
		t.Fatalf("after reset %+v %v", ru, err)
	}

	cfg, err := c.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Seed != 7 || len(cfg.Proxies) != 1 || len(cfg.Rules) != 1 {
		t.Fatalf("config %+v", cfg)
	}
	y, err := c.ConfigYAML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(y, []byte("name: slow")) || !bytes.Contains(y, []byte("proxies:")) {
		t.Fatalf("yaml:\n%s", y)
	}

	// PUT the config back with a new rule, as Go value, YAML and JSON.
	cfg.Rules = append(cfg.Rules, latencyRule("extra", "db", 3))
	v1, err := c.PutConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Rule(ctx, "extra"); err != nil {
		t.Fatalf("rule from PutConfig: %v", err)
	}
	v2, err := c.PutConfigYAML(ctx, y)
	if err != nil || v2 <= v1 {
		t.Fatalf("PutConfigYAML %d %v", v2, err)
	}
	if _, err := c.Rule(ctx, "extra"); !client.IsNotFound(err) {
		t.Fatalf("PutConfigYAML did not replace the config: %v", err)
	}
	js, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v3, err := c.PutConfigJSON(ctx, js)
	if err != nil || v3 <= v2 {
		t.Fatalf("PutConfigJSON %d %v", v3, err)
	}
	if _, err := c.Rule(ctx, "extra"); err != nil {
		t.Fatalf("rule from PutConfigJSON: %v", err)
	}

	// Invalid configs.
	_, err = c.PutConfigYAML(ctx, []byte("version: 1\nrules:\n  - name: x\n    proxy: nope\n    actions: [{latency: {ms: 1}}]\n"))
	var ae *client.APIError
	if !errors.As(err, &ae) || !client.IsValidation(err) || ae.Field != "rules[0].proxy" || len(ae.Errors) == 0 {
		t.Fatalf("invalid config: %#v", err)
	}
	_, err = c.PutConfigJSON(ctx, []byte(`{"version":1,"bogus":true}`))
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "bogus" {
		t.Fatalf("unknown field: %#v", err)
	}
	if _, err := c.PutConfig(ctx, nil); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestValidatePresetsStatsLogMetrics(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	res, err := c.Validate(ctx, latencyRule("x", "db", 1))
	if err != nil || !res.OK || res.Kind != client.ValidateKindRule || len(res.Errors) != 0 {
		t.Fatalf("valid rule %+v %v", res, err)
	}
	res, err = c.Validate(ctx, latencyRule("x", "missing", -1))
	if err != nil || res.OK || res.Kind != client.ValidateKindRule || len(res.Errors) == 0 {
		t.Fatalf("invalid rule %+v %v", res, err)
	}
	for _, fe := range res.Errors {
		if strings.HasPrefix(fe.Field, "rules[") {
			t.Fatalf("rule error path not relative: %+v", fe)
		}
	}
	res, err = c.Validate(ctx, h.tcpProxy("p2"))
	if err != nil || !res.OK || res.Kind != client.ValidateKindProxy {
		t.Fatalf("proxy %+v %v", res, err)
	}
	res, err = c.Validate(ctx, []byte("version: 1\nproxies: []\n"))
	if err != nil || !res.OK || res.Kind != client.ValidateKindConfig {
		t.Fatalf("yaml config %+v %v", res, err)
	}
	res, err = c.Validate(ctx, `{"version": 1, "rules": [{"name": "a", "proxy": "zz", "actions": [{"latency": {"ms": 1}}]}]}`)
	if err != nil || res.OK || res.Errors[0].Field != "rules[0].proxy" {
		t.Fatalf("json config %+v %v", res, err)
	}

	cat, err := c.Presets(ctx)
	if err != nil || len(cat.Network) == 0 || len(cat.HTTP) == 0 || len(cat.PG) == 0 || len(cat.Redis) == 0 || len(cat.MySQL) == 0 {
		t.Fatalf("presets %+v %v", cat, err)
	}

	h.dialProxy("db")
	if _, err := c.SetPanic(ctx, true); err != nil {
		t.Fatal(err)
	}
	snap, err := c.Stats(ctx)
	if err != nil || snap.Seq == 0 || snap.Proxies == nil {
		t.Fatalf("stats %+v %v", snap, err)
	}
	evs, err := c.Log(ctx, client.LogQuery{})
	if err != nil || len(evs) == 0 {
		t.Fatalf("log %v %v", evs, err)
	}
	cfgEvs, err := c.Log(ctx, client.LogQuery{Kind: client.KindConfig, Limit: 1})
	if err != nil || len(cfgEvs) != 1 || cfgEvs[0].Kind != client.KindConfig {
		t.Fatalf("log kind=config %+v %v", cfgEvs, err)
	}
	last := evs[len(evs)-1].Seq
	since, err := c.Log(ctx, client.LogQuery{SinceSeq: last})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range since {
		if e.Seq <= last {
			t.Fatalf("log since %d returned seq %d", last, e.Seq)
		}
	}
	if len(evs) >= 2 {
		older, err := c.Log(ctx, client.LogQuery{SinceSeq: evs[0].Seq})
		if err != nil || len(older) == 0 || older[0].Seq <= evs[0].Seq {
			t.Fatalf("log since first %+v %v", older, err)
		}
	}
	none, err := c.Log(ctx, client.LogQuery{Proxy: "nope", Rule: "nope"})
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("log filtered %+v %v", none, err)
	}
	_, err = c.Log(ctx, client.LogQuery{Proxy: strings.Repeat("a", 200)})
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "proxy" {
		t.Fatalf("long filter: %v", err)
	}

	m, err := c.Metrics(ctx)
	if err != nil || !bytes.Contains(m, []byte("snag_")) {
		t.Fatalf("metrics %q %v", m, err)
	}
}

func TestErrorTyping(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c := h.c

	_, err := c.Rule(ctx, "absent")
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound || !client.IsNotFound(err) || client.IsConflict(err) {
		t.Fatalf("not found: %#v", err)
	}
	if ae.Message == "" || !strings.Contains(err.Error(), "404") {
		t.Fatalf("message: %q", err.Error())
	}

	_, err = c.AddRule(ctx, latencyRule("slow", "db", 1))
	if !client.IsConflict(err) || !errors.As(err, &ae) || ae.Field != "name" {
		t.Fatalf("conflict: %#v", err)
	}
	_, err = c.AddProxy(ctx, h.tcpProxy("db"))
	if !client.IsConflict(err) {
		t.Fatalf("proxy conflict: %v", err)
	}

	_, err = c.AddRule(ctx, latencyRule("bad", "db", -1))
	if !client.IsValidation(err) || !errors.As(err, &ae) {
		t.Fatalf("validation: %#v", err)
	}
	if ae.Field != "actions[0].latency.ms" || len(ae.Errors) == 0 || ae.Errors[0].Field != ae.Field || ae.Errors[0].Message == "" {
		t.Fatalf("validation detail: %+v", ae)
	}
	if !strings.Contains(err.Error(), "actions[0].latency.ms") {
		t.Fatalf("validation message: %q", err.Error())
	}

	_, err = c.PatchRule(ctx, "slow", `{"name":"other"}`)
	if !client.IsValidation(err) || !errors.As(err, &ae) || ae.Field != "name" {
		t.Fatalf("rename: %#v", err)
	}
	_, err = c.PatchRule(ctx, "slow", `{not json`)
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		t.Fatalf("bad patch: %#v", err)
	}
	_, err = c.PatchRule(ctx, "slow", `{"actions":[{"latency":{"bogus":1}}]}`)
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Field != "actions[0].latency.bogus" {
		t.Fatalf("unknown field: %#v", err)
	}
	if _, err := c.PatchRule(ctx, "slow", nil); err == nil {
		t.Fatal("nil patch accepted")
	}

	// A proxy still referenced by a rule cannot be deleted.
	err = c.DeleteProxy(ctx, "db")
	if !client.IsValidation(err) {
		t.Fatalf("delete referenced proxy: %v", err)
	}
	// PUT with a different name in the body.
	_, err = c.PutProxy(ctx, "db", h.tcpProxy("other"))
	if !client.IsValidation(err) || !errors.As(err, &ae) || ae.Field != "name" {
		t.Fatalf("put rename: %#v", err)
	}

	// Invalid names are refused locally.
	for _, name := range []string{"", "..", "a/b", "UPPER", "x?y=1", strings.Repeat("a", 64)} {
		if _, err := c.Rule(ctx, name); !errors.Is(err, client.ErrInvalidName) {
			t.Fatalf("Rule(%q): %v", name, err)
		}
		if err := c.DeleteProxy(ctx, name); !errors.Is(err, client.ErrInvalidName) {
			t.Fatalf("DeleteProxy(%q): %v", name, err)
		}
	}

	// Wrong token: 401.
	bad, err := client.New(h.base, "wrong-token-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	_, err = bad.State(ctx)
	if !client.IsUnauthorized(err) {
		t.Fatalf("wrong token: %v", err)
	}
	if strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("error leaks the token: %v", err)
	}
}

func TestResponseLimit(t *testing.T) {
	h := newHarness(t)
	ctx := testCtx(t)
	c, err := client.New(h.base, testToken, client.WithMaxResponseBytes(16))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.State(ctx); err == nil || !strings.Contains(err.Error(), "exceeds 16 bytes") {
		t.Fatalf("oversized response: %v", err)
	}
	if _, err := c.ConfigYAML(ctx); err == nil {
		t.Fatal("oversized raw response accepted")
	}
}

func TestFromEnvTokenFile(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(client.EnvToken, "")
	t.Setenv(client.EnvAPIHost, "")

	// No server token file yet.
	t.Setenv(client.EnvAPI, "")
	if _, err := client.FromEnv(); err == nil || !strings.Contains(err.Error(), client.EnvToken) {
		t.Fatalf("FromEnv without token: %v", err)
	}

	// The server generates a token and writes it to the default path.
	h := newHarness(t, func(o *api.Options) { o.Token = "" })
	want := filepath.Join(state, "snag", "token")
	if h.srv.TokenFile() != want {
		t.Fatalf("token file %q, want %q", h.srv.TokenFile(), want)
	}
	t.Setenv(client.EnvAPI, h.base)
	c, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.BaseURL() != h.base {
		t.Fatalf("base %q", c.BaseURL())
	}
	ctx := testCtx(t)
	if _, err := c.State(ctx); err != nil {
		t.Fatal(err)
	}

	// A bare host:port works too.
	t.Setenv(client.EnvAPI, h.addr)
	c2, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.State(ctx); err != nil {
		t.Fatal(err)
	}

	// SNAG_TOKEN wins over the file.
	t.Setenv(client.EnvToken, "env-token-that-is-wrong-0123456789")
	c3, err := client.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if _, err := c3.State(ctx); !client.IsUnauthorized(err) {
		t.Fatalf("env token: %v", err)
	}
	tok, err := client.TokenFromEnv()
	if err != nil || tok != "env-token-that-is-wrong-0123456789" {
		t.Fatalf("TokenFromEnv %q %v", tok, err)
	}

	// A token file readable by others is refused.
	t.Setenv(client.EnvToken, "")
	if err := os.Chmod(want, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FromEnv(); err == nil || !strings.Contains(err.Error(), "too open") {
		t.Fatalf("loose token file: %v", err)
	}

	// A non-loopback SNAG_API is refused.
	t.Setenv(client.EnvToken, testToken)
	t.Setenv(client.EnvAPI, "http://192.0.2.1:8475")
	if _, err := client.FromEnv(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("remote SNAG_API: %v", err)
	}
}

func TestStringHidesToken(t *testing.T) {
	c, err := client.New("http://127.0.0.1:8475", testToken)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %#v %s", c, c, c, c)} {
		if strings.Contains(s, testToken) {
			t.Fatalf("token printed: %s", s)
		}
	}
}

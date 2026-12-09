package rules

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// ampDoc returns a ~106 KB document whose single 100 KiB anchored scalar
// is aliased 2000 times inside a free-form json_mutate value: it stays
// well under the node limit but expands to ~200 MB of scalars.
func ampDoc() string {
	big := strings.Repeat("x", 100<<10)
	aliases := "[" + strings.TrimSuffix(strings.Repeat("*a,", 2000), ",") + "]"
	return "proxies: [{name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1'}]\n" +
		"rules:\n  - name: amp\n    proxy: web\n    actions: [ { json_mutate: { set: { x: &a \"" + big + "\", y: " + aliases + " } } } ]\n"
}

func ampRuleDoc() string {
	big := strings.Repeat("x", 100<<10)
	aliases := "[" + strings.TrimSuffix(strings.Repeat("*a,", 2000), ",") + "]"
	return "name: amp\nproxy: web\nactions: [ { json_mutate: { set: { x: &a \"" + big + "\", y: " + aliases + " } } } ]\n"
}

func wantExpansionErr(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", what)
	}
	var ve ValidationErrors
	if !errors.As(err, &ve) {
		t.Fatalf("%s: error is %T, not ValidationErrors: %v", what, err, err)
	}
	if !strings.Contains(err.Error(), "document too large after alias expansion") {
		t.Fatalf("%s: error %q, want the alias expansion size error", what, err)
	}
}

// Every YAML entry point refuses alias byte amplification quickly and
// without materialising the expanded document.
func TestYAMLExpandedByteBudget(t *testing.T) {
	doc, ruleDoc := ampDoc(), ampRuleDoc()
	if len(doc) > 120<<10 {
		t.Fatalf("test document is %d bytes", len(doc))
	}
	run := func(what string, f func() error) {
		t.Helper()
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		t0 := time.Now()
		err := f()
		d := time.Since(t0)
		runtime.ReadMemStats(&m1)
		wantExpansionErr(t, what, err)
		if d > time.Second {
			t.Errorf("%s took %v", what, d)
		}
		if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 64<<20 {
			t.Errorf("%s allocated %d bytes", what, alloc)
		}
	}
	run("Load", func() error { _, err := Load([]byte(doc)); return err })
	run("Parse", func() error { _, err := Parse([]byte(doc)); return err })
	run("DecodeYAML Config", func() error { return DecodeYAML([]byte(doc), &Config{}) })
	run("DecodeYAML Rule", func() error { return DecodeYAML([]byte(ruleDoc), &Rule{}) })
	run("DecodeYAML []Rule", func() error { return DecodeYAML([]byte("- "+strings.ReplaceAll(ruleDoc, "\n", "\n  ")), &[]Rule{}) })
	run("yaml.Unmarshal Config", func() error { var c Config; return yaml.Unmarshal([]byte(doc), &c) })
	run("yaml.Unmarshal Rule", func() error { var r Rule; return yaml.Unmarshal([]byte(ruleDoc), &r) })

	// Keys count too: a long key in an aliased mapping.
	keyDoc := "rules:\n  - name: k\n    proxy: web\n    actions: [ { json_mutate: { set: { x: &a { ? \"" +
		strings.Repeat("k", 100<<10) + "\" : 1 }, y: [" + strings.TrimSuffix(strings.Repeat("*a,", 2000), ",") + "] } } } ]\n"
	run("Load keys", func() error { _, err := Load([]byte(keyDoc)); return err })
}

// Documents that stay under the budget decode as before: small aliases,
// and one long scalar used once or aliased a few times.
func TestYAMLExpandedByteBudgetAllowsNormal(t *testing.T) {
	big := strings.Repeat("y", 1<<20)
	for name, doc := range map[string]string{
		"small aliases": "proxies: [{name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1'}]\n" +
			"rules: [{name: r, proxy: web, actions: [{json_mutate: {set: {a: &v {n: 1, s: hi}, b: [*v, *v, *v]}}}]}]\n",
		"long scalar aliased": "proxies: [{name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1'}]\n" +
			"rules: [{name: r, proxy: web, actions: [{json_mutate: {set: {a: &v \"" + big + "\", b: [*v, *v, *v]}}}]}]\n",
		"full": fullYAML,
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An alias-free document at the size cap, with escapes that decode to
	// more bytes than their source, is not refused by the budget.
	esc := strings.Repeat(`\L`, (MaxConfigBytes-200)/2)
	doc := "rules: [{name: r, proxy: web, actions: [{abort: {body: \"" + esc + "\"}}]}]\n"
	if len(doc) > MaxConfigBytes {
		t.Fatalf("doc is %d bytes", len(doc))
	}
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatalf("escape-heavy document: %v", err)
	}
}

// Explicit YAML tags are honoured only when they are core tags matching
// the target type; any other tag is an error naming the field.
func TestYAMLTags(t *testing.T) {
	const pre = "proxies: [{name: web, protocol: http, listen: '127.0.0.1:1', upstream: 'a:1'}]\n"
	rule := func(body string) string { return pre + "rules:\n  - " + body + "\n" }
	bad := []struct {
		name, doc, field string
	}{
		{"python object on string", rule("{name: !!python/object:os.system x, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"python apply on string", rule("{name: !!python/object/apply:os.system [id], proxy: web, actions: [drop]}"), "rules[0].name"},
		{"int tag on string, bad value", rule("{name: !!int n8, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"int tag on string", rule("{name: !!int 8, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"bool tag on string", rule("{name: r, proxy: web, actions: [{abort: {status: 500, body: !!bool true}}]}"), "rules[0].actions[0].abort.body"},
		{"float tag on header value", rule("{name: r, proxy: web, actions: [{abort: {headers: {X-A: !!float 1.5}}}]}"), "rules[0].actions[0].abort.headers"},
		{"binary", rule("{name: !!binary aGk=, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"timestamp", rule("{name: !!timestamp 2001-01-01, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"local tag scalar", rule("{name: !foo x, proxy: web, actions: [drop]}"), "rules[0].name"},
		{"local tag map", pre + "rules: [!evil {name: r, proxy: web, actions: [drop]}]\n", "rules[0]"},
		{"local tag root", "!evil\nversion: 1\n", ""},
		{"set tag", rule("{name: r, proxy: web, match: {headers: !!set {a}}, actions: [drop]}"), "rules[0].match.headers"},
		{"omap tag", pre + "rules: !!omap [{a: 1}]\n", "rules"},
		{"str tag on int", rule("{name: r, proxy: web, actions: [{delay: {ms: !!str 5}}]}"), "rules[0].actions[0].delay.ms"},
		{"bool tag on int", rule("{name: r, proxy: web, actions: [{delay: {ms: !!bool true}}]}"), "rules[0].actions[0].delay.ms"},
		{"int tag bad value", rule("{name: r, proxy: web, actions: [{delay: {ms: !!int fast}}]}"), "rules[0].actions[0].delay.ms"},
		{"str tag on bool", rule("{name: r, proxy: web, enabled: !!str true, actions: [drop]}"), "rules[0].enabled"},
		{"bool tag bad value", rule("{name: r, proxy: web, enabled: !!bool yes, actions: [drop]}"), "rules[0].enabled"},
		{"null tag with value", rule("{name: r, proxy: web, scope: !!null route, actions: [drop]}"), "rules[0].scope"},
		{"null tag in list", rule("{name: r, proxy: web, actions: [!!null ~]}"), "rules[0].actions[0]"},
		{"int tag on duration", rule("{name: r, proxy: web, trigger: {window: {on: !!int 30, off: 1s}}, actions: [drop]}"), "rules[0].trigger.window.on"},
		{"int tag on action name", rule("{name: r, proxy: web, actions: [!!int 5]}"), "rules[0].actions[0]"},
		{"int tag on key", rule("{name: r, proxy: web, actions: [{abort: {headers: {!!int 5: x}}}]}"), "rules[0].actions[0].abort.headers"},
		{"unknown tag on key", rule("{!foo name: r, proxy: web, actions: [drop]}"), "rules[0]"},
		{"unknown tag in free-form", rule("{name: r, proxy: web, actions: [{json_mutate: {set: {a: !x 1}}}]}"), "rules[0].actions[0].json_mutate.set.a"},
		{"bad int in free-form", rule("{name: r, proxy: web, actions: [{json_mutate: {set: {a: !!int x}}}]}"), "rules[0].actions[0].json_mutate.set.a"},
	}
	for _, c := range bad {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		var ve ValidationErrors
		if !errors.As(err, &ve) || len(ve) == 0 {
			t.Errorf("%s: error %T %v", c.name, err, err)
			continue
		}
		if c.field != "" && !strings.HasPrefix(ve[0].Field, c.field) {
			t.Errorf("%s: field %q, want %q (%v)", c.name, ve[0].Field, c.field, err)
		}
		if c.field == "" && ve[0].Field != "" {
			t.Errorf("%s: field %q, want the document root (%v)", c.name, ve[0].Field, err)
		}
		if !strings.Contains(ve[0].Message, "tag") && !strings.Contains(ve[0].Message, "must") {
			t.Errorf("%s: message %q does not explain the tag", c.name, ve[0].Message)
		}
	}

	// Matching core tags are accepted and change nothing.
	c, err := Parse([]byte(pre + `rules:
  - name: !!str r
    proxy: !<tag:yaml.org,2002:str> web
    enabled: !!bool false
    scope: !!null
    trigger: !!map {percent: !!float 50, window: !!null ~}
    actions: !!seq
      - !!str drop
      - delay: {ms: !!int 7, jitter_ms: !!float 3}
      - latency: {ms: !!int 2}
      - abort: {status: !!int 503, body: !!str 123, headers: {!!str X-A: !!str "1"}}
      - json_mutate: {set: {a: !!int 1, b: !!float 2.5, c: !!bool true, d: !!null ~, e: !!str "x"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Rules[0]
	if r.Name != "r" || r.Proxy != "web" || r.Enabled || r.Trigger.Percent == nil || *r.Trigger.Percent != 50 {
		t.Fatalf("rule = %+v", r)
	}
	if r.Actions[1].Delay.MS != 7 || r.Actions[1].Delay.JitterMS != 3 || r.Actions[3].Abort.Body != "123" || r.Actions[3].Abort.Headers["X-A"] != "1" {
		t.Fatalf("actions = %+v %+v", r.Actions[1].Delay, r.Actions[3].Abort)
	}

	// Untagged scalars keep resolving as before (dates and numbers are
	// accepted for string fields).
	c, err = Parse([]byte(pre + "rules: [{name: r, proxy: web, actions: [{abort: {body: 2001-01-01, headers: {X-N: 8, X-B: yes}}}]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ab := c.Rules[0].Actions[0].Abort; ab.Body != "2001-01-01" || ab.Headers["X-N"] != "8" || ab.Headers["X-B"] != "yes" {
		t.Fatalf("abort = %+v", ab)
	}
}

// Field paths are built only for errors: a long key above many values
// does not cost a copy of the key per value (YAML and JSON).
func TestLongKeyPathCost(t *testing.T) {
	key := strings.Repeat("k", 100<<10)
	ones := strings.TrimSuffix(strings.Repeat("1,", 50000), ",")
	yml := "rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: { ? \"" + key + "\" : [" + ones + "] }}}]}]\n"
	jsn := `{"rules": [{"name": "r", "proxy": "*", "actions": [{"json_mutate": {"set": {"` + key + `": [` + ones + `]}}}]}]}`
	for name, f := range map[string]func() error{
		"yaml": func() error { _, err := Parse([]byte(yml)); return err },
		"json": func() error { _, err := ParseJSON([]byte(jsn)); return err },
	} {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		t0 := time.Now()
		err := f()
		d := time.Since(t0)
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		t.Logf("%s: %v, %d MiB allocated", name, d, (m1.TotalAlloc-m0.TotalAlloc)>>20)
		// 50,000 values take ~0.1s (~0.8s under -race); copying the key
		// per value took several seconds and ~10 GB.
		if d > 2*time.Second {
			t.Errorf("%s took %v", name, d)
		}
		if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 128<<20 {
			t.Errorf("%s allocated %d MiB for a %d KiB document", name, alloc>>20, len(yml)>>10)
		}
	}

	// Errors still name the full path.
	_, err := Parse([]byte("rules: [{name: r, proxy: '*', actions: [{abort: {headers: {X-A: [1]}}}, {json_mutate: {set: {\"a.b\": [1, .inf]}}}]}]\n"))
	var ve ValidationErrors
	if !errors.As(err, &ve) || len(ve) != 2 || ve[0].Field != "rules[0].actions[0].abort.headers.X-A" || ve[1].Field != `rules[0].actions[1].json_mutate.set["a.b"][1]` {
		t.Fatalf("errors = %#v", err)
	}
}

// Many errors under one long key are cheap, and the errors reported keep
// their exact field paths. Each path repeats the 100 KiB key, so only the
// first ones fit the error byte bound; a last entry counts the rest, and
// together they account for all 1000.
func TestLongKeyManyErrors(t *testing.T) {
	key := strings.Repeat("k", 100<<10)
	doc := "rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: { ? \"" + key + "\" : [" +
		strings.TrimSuffix(strings.Repeat(".inf,", 1000), ",") + "] }}}]}]\n"
	t0 := time.Now()
	_, err := Parse([]byte(doc))
	if d := time.Since(t0); d > time.Second {
		t.Errorf("took %v", d)
	}
	var ve ValidationErrors
	if !errors.As(err, &ve) || len(ve) < 2 {
		t.Fatalf("err = %T, %d errors", err, len(ve))
	}
	kept := ve[:len(ve)-1]
	for i, e := range kept {
		if want := `rules[0].actions[0].json_mutate.set.` + key + `[` + strconv.Itoa(i) + `]`; e.Field != want || e.Message != "must be a finite number" {
			t.Fatalf("error %d %q: %q", i, e.Field[len(e.Field)-20:], e.Message)
		}
	}
	if want := strconv.Itoa(1000-len(kept)) + " more errors not shown"; !strings.HasPrefix(ve[len(ve)-1].Message, want) {
		t.Fatalf("last entry %+v, want %q", ve[len(ve)-1], want)
	}
}

// errorBytes is the size of the field paths and messages err retains.
func errorBytes(err error) (n int, ve ValidationErrors) {
	errors.As(err, &ve)
	for _, e := range ve {
		n += len(e.Field) + len(e.Message)
	}
	return n, ve
}

// The decode errors collected for one document are bounded in bytes, so a
// long key above many bad values cannot multiply into gigabytes of field
// paths (a 1 MiB API body with a 512 KiB key over 100,000 ".inf" values
// held about 50 GB). The errors that are kept are exact, in document
// order, and a last entry says how many were left out.
func TestDecodeErrorBytesBounded(t *testing.T) {
	key := strings.Repeat("k", 256<<10)
	doc := "rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: { ? \"" + key + "\" : [" +
		strings.TrimSuffix(strings.Repeat(".inf,", 4000), ",") + "] }}}]}]\n"
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	t0 := time.Now()
	_, err := Parse([]byte(doc))
	d := time.Since(t0)
	runtime.ReadMemStats(&m1)
	n, ve := errorBytes(err)
	if len(ve) < 2 {
		t.Fatalf("err = %v", err)
	}
	if n > 2*maxDecodeErrorBytes {
		t.Errorf("errors retain %d MiB for a %d KiB document", n>>20, len(doc)>>10)
	}
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 64<<20 {
		t.Errorf("allocated %d MiB", alloc>>20)
	}
	if d > time.Second {
		t.Errorf("took %v", d)
	}
	prefix := "rules[0].actions[0].json_mutate.set." + key
	for i, e := range ve[:len(ve)-1] {
		if want := prefix + "[" + strconv.Itoa(i) + "]"; e.Field != want || e.Message != "must be a finite number" {
			t.Fatalf("error %d: %q: %q", i, e.Field[len(e.Field)-10:], e.Message)
		}
	}
	last := ve[len(ve)-1]
	want := strconv.Itoa(4000-(len(ve)-1)) + " more errors not shown"
	if last.Field != "" || !strings.HasPrefix(last.Message, want) {
		t.Fatalf("last entry %q: %q, want message starting %q", last.Field, last.Message, want)
	}

	// Below the bound every error is reported, with no summary entry.
	ok := "rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: {a: [" +
		strings.TrimSuffix(strings.Repeat(".inf,", 5000), ",") + "]}}}]}]\n"
	_, err = Parse([]byte(ok))
	if _, ve := errorBytes(err); len(ve) != 5000 || ve[4999].Field != "rules[0].actions[0].json_mutate.set.a[4999]" {
		t.Fatalf("%d errors, last %+v", len(ve), ve[len(ve)-1])
	}
}

// Rendering the path of an error below many nested long keys costs about
// one copy of the path, not one per ancestor.
func TestNestedLongKeysPathCost(t *testing.T) {
	var b strings.Builder
	b.WriteString("rules: [{name: r, proxy: '*', actions: [{json_mutate: {set: {")
	for i := 0; i < 32; i++ {
		b.WriteString("? \"" + strings.Repeat(string(rune('a'+i%26)), 128<<10) + "\" : {")
	}
	b.WriteString("z: [.inf]" + strings.Repeat("}", 32) + "}}}]}]\n")
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := Parse([]byte(b.String()))
	runtime.ReadMemStats(&m1)
	_, ve := errorBytes(err)
	if len(ve) != 1 || !strings.HasSuffix(ve[0].Field, ".z[0]") || len(ve[0].Field) < 32*128<<10 {
		t.Fatalf("errors = %d", len(ve))
	}
	t.Logf("%d KiB document: %d MiB allocated", b.Len()>>10, (m1.TotalAlloc-m0.TotalAlloc)>>20)
	// The document is 4 MiB; rendering each ancestor's path separately
	// allocated about 100 MiB.
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 64<<20 {
		t.Errorf("allocated %d MiB for a %d KiB document", alloc>>20, b.Len()>>10)
	}
}

package harcheck

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const minimal = `{"log":{"version":"1.2","creator":{"name":"snag","version":"dev"},"entries":[{
"startedDateTime":"2026-01-02T03:04:05.678Z","time":3.5,
"request":{"method":"GET","url":"http://127.0.0.1:8080/a?b=c","httpVersion":"HTTP/1.1",
 "cookies":[],"headers":[{"name":"Accept","value":"*/*"}],"queryString":[{"name":"b","value":"c"}],
 "headersSize":-1,"bodySize":0},
"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","cookies":[],"headers":[],
 "content":{"size":2,"mimeType":"text/plain","text":"hi"},"redirectURL":"","headersSize":-1,"bodySize":2},
"cache":{},
"timings":{"send":0.5,"wait":2,"receive":1}}]}}`

func parse(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(minimal), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func obj(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		if p == "0" {
			m = m["entries"].([]any)[0].(map[string]any)
			continue
		}
		m = m[p].(map[string]any)
	}
	return m
}

func entry(m map[string]any) map[string]any { return obj(m, "log", "0") }

func check(t *testing.T, m map[string]any) error {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return Check(b)
}

func TestCheckMinimal(t *testing.T) {
	if err := Check([]byte(minimal)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckEmptyEntries(t *testing.T) {
	if err := Check([]byte(`{"log":{"version":"1.2","creator":{"name":"x","version":""},"entries":[]}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestCheckAcceptsOptional covers every optional standard field and the
// shapes snag itself writes: unknown sizes, status 0, base64 content,
// form params without text, and opaque custom objects.
func TestCheckAcceptsOptional(t *testing.T) {
	m := parse(t)
	log := obj(m, "log")
	log["comment"] = "c"
	log["browser"] = map[string]any{"name": "b", "version": "1", "comment": "c"}
	log["pages"] = []any{map[string]any{"startedDateTime": "2026-01-02T03:04:05+01:00", "id": "p1", "title": "t",
		"pageTimings": map[string]any{"onContentLoad": -1, "onLoad": 12.5, "comment": "c"}, "comment": "c"}}
	e := entry(m)
	e["pageref"] = "p1"
	e["connection"] = "42"
	e["serverIPAddress"] = "127.0.0.1"
	e["comment"] = "c"
	e["_snag"] = map[string]any{"proxy": "api", "conn_id": 1, "rules": []any{map[string]any{"rule": "r"}}}
	e["cache"] = map[string]any{"comment": "c",
		"beforeRequest": map[string]any{"expires": "2026-01-02T03:04:05Z", "lastAccess": "2026-01-02T03:04:05Z", "eTag": "", "hitCount": 0, "comment": "c"},
		"afterRequest":  map[string]any{"lastAccess": "2026-01-02T03:04:05Z", "eTag": "x", "hitCount": 3}}
	e["timings"] = map[string]any{"blocked": -1, "dns": -1, "connect": 0.25, "ssl": 0.25, "send": 0.5, "wait": 1.5, "receive": 1, "comment": "c", "_queued": 99}
	req := obj(m, "log", "0", "request")
	req["headersSize"] = -1
	req["bodySize"] = -1
	req["comment"] = "c"
	req["cookies"] = []any{map[string]any{"name": "a", "value": "b", "path": "/", "domain": "127.0.0.1",
		"expires": "2027-01-01T00:00:00.000Z", "httpOnly": true, "secure": false, "comment": "c"}}
	req["postData"] = map[string]any{"mimeType": "application/x-www-form-urlencoded", "comment": "c", "_encoding": "base64",
		"params": []any{map[string]any{"name": "f"}, map[string]any{"name": "g", "value": "v", "fileName": "x.txt", "contentType": "text/plain", "comment": "c"}}}
	resp := obj(m, "log", "0", "response")
	resp["status"] = 0
	resp["comment"] = "c"
	resp["content"] = map[string]any{"size": 0, "compression": -20, "mimeType": "", "text": "aGk=", "encoding": "base64",
		"comment": "body not decoded (Content-Encoding: gzip)"}
	if err := check(t, m); err != nil {
		t.Fatal(err)
	}
}

func TestCheckPlaywright(t *testing.T) {
	b, err := os.ReadFile("testdata/playwright.har")
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(b); err != nil {
		t.Fatal(err)
	}
}

func TestCheckTimeTolerance(t *testing.T) {
	m := parse(t)
	entry(m)["time"] = 3.5 + TimeTolerance/2
	if err := check(t, m); err != nil {
		t.Fatal(err)
	}
}

// TestCheckSSLInConnect accepts the form where ssl is part of connect and
// not added again (the additive form is in TestCheckAcceptsOptional and
// the Playwright fixture).
func TestCheckSSLInConnect(t *testing.T) {
	m := parse(t)
	timings := obj(m, "log", "0", "timings")
	timings["connect"] = 1.0
	timings["ssl"] = 0.75
	entry(m)["time"] = 4.5
	if err := check(t, m); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRejects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"missing log", func(m map[string]any) { delete(m, "log") }, "log: required field missing"},
		{"log not object", func(m map[string]any) { m["log"] = []any{} }, "log: want object"},
		{"version", func(m map[string]any) { obj(m, "log")["version"] = "1.1" }, `log.version: want "1.2"`},
		{"missing creator name", func(m map[string]any) { delete(obj(m, "log", "creator"), "name") }, "log.creator.name: required field missing"},
		{"entries not array", func(m map[string]any) { obj(m, "log")["entries"] = map[string]any{} }, "log.entries: want array"},
		{"entry not object", func(m map[string]any) { obj(m, "log")["entries"] = []any{nil} }, "log.entries[0]: want object"},
		{"missing headersSize", func(m map[string]any) { delete(obj(m, "log", "0", "request"), "headersSize") }, "log.entries[0].request.headersSize: required field missing"},
		{"missing cache", func(m map[string]any) { delete(entry(m), "cache") }, "log.entries[0].cache: required field missing"},
		{"status string", func(m map[string]any) { obj(m, "log", "0", "response")["status"] = "200" }, "log.entries[0].response.status: want number"},
		{"status fraction", func(m map[string]any) { obj(m, "log", "0", "response")["status"] = 200.5 }, "log.entries[0].response.status: want integer"},
		{"bodySize -2", func(m map[string]any) { obj(m, "log", "0", "response")["bodySize"] = -2 }, "log.entries[0].response.bodySize: must be >= 0 or -1"},
		{"content size -1", func(m map[string]any) { obj(m, "log", "0", "response", "content")["size"] = -1 }, "log.entries[0].response.content.size: must be >= 0"},
		{"missing mimeType", func(m map[string]any) { delete(obj(m, "log", "0", "response", "content"), "mimeType") }, "log.entries[0].response.content.mimeType: required field missing"},
		{"encoding not string", func(m map[string]any) { obj(m, "log", "0", "response", "content")["encoding"] = 1 }, "log.entries[0].response.content.encoding: want string"},
		{"header missing value", func(m map[string]any) {
			delete(obj(m, "log", "0", "request")["headers"].([]any)[0].(map[string]any), "value")
		}, "log.entries[0].request.headers[0].value: required field missing"},
		{"cookie missing value", func(m map[string]any) {
			obj(m, "log", "0", "response")["cookies"] = []any{map[string]any{"name": "a"}}
		}, "log.entries[0].response.cookies[0].value: required field missing"},
		{"cookie httpOnly string", func(m map[string]any) {
			obj(m, "log", "0", "response")["cookies"] = []any{map[string]any{"name": "a", "value": "b", "httpOnly": "true"}}
		}, "log.entries[0].response.cookies[0].httpOnly: want boolean"},
		{"cookie bad expires", func(m map[string]any) {
			obj(m, "log", "0", "response")["cookies"] = []any{map[string]any{"name": "a", "value": "b", "expires": "Thu, 01 Jan 2027 00:00:00 GMT"}}
		}, "log.entries[0].response.cookies[0].expires: not an ISO 8601"},
		{"bad date", func(m map[string]any) { entry(m)["startedDateTime"] = "2026-01-02 03:04:05" }, "log.entries[0].startedDateTime: not an ISO 8601"},
		{"date without zone", func(m map[string]any) { entry(m)["startedDateTime"] = "2026-01-02T03:04:05" }, "log.entries[0].startedDateTime: not an ISO 8601"},
		{"time not sum", func(m map[string]any) { entry(m)["time"] = 3.6 }, "log.entries[0].time: 3.6 is not the sum"},
		{"time beyond tolerance", func(m map[string]any) { entry(m)["time"] = 3.5 + 2*TimeTolerance }, "log.entries[0].time: 3.502 is not the sum"},
		{"time counts -1 as value", func(m map[string]any) {
			entry(m)["time"] = 2.5
			obj(m, "log", "0", "timings")["dns"] = -1
		}, "log.entries[0].time: 2.5 is not the sum"},
		{"negative send", func(m map[string]any) {
			obj(m, "log", "0", "timings")["send"] = -1
			entry(m)["time"] = 3
		}, "log.entries[0].timings.send: must be >= 0"},
		{"missing wait", func(m map[string]any) { delete(obj(m, "log", "0", "timings"), "wait") }, "log.entries[0].timings.wait: required field missing"},
		{"dns -2", func(m map[string]any) { obj(m, "log", "0", "timings")["dns"] = -2 }, "log.entries[0].timings.dns: must be >= 0 or -1"},
		{"unknown field", func(m map[string]any) { obj(m, "log", "0", "response", "content")["encodng"] = "base64" }, `log.entries[0].response.content.encodng: unknown field`},
		{"unknown root field", func(m map[string]any) { m["extra"] = 1 }, `extra: unknown field`},
		{"postData missing mimeType", func(m map[string]any) {
			obj(m, "log", "0", "request")["postData"] = map[string]any{"text": "x"}
		}, "log.entries[0].request.postData.mimeType: required field missing"},
		{"text and params", func(m map[string]any) {
			obj(m, "log", "0", "request")["postData"] = map[string]any{"mimeType": "a/b", "text": "a=b",
				"params": []any{map[string]any{"name": "a", "value": "b"}}}
		}, "log.entries[0].request.postData: text and params are mutually exclusive"},
		{"param missing name", func(m map[string]any) {
			obj(m, "log", "0", "request")["postData"] = map[string]any{"mimeType": "a/b", "params": []any{map[string]any{"value": "b"}}}
		}, "log.entries[0].request.postData.params[0].name: required field missing"},
		{"cache entry missing lastAccess", func(m map[string]any) {
			entry(m)["cache"] = map[string]any{"beforeRequest": map[string]any{"eTag": "", "hitCount": 0}}
		}, "log.entries[0].cache.beforeRequest.lastAccess: required field missing"},
		{"page missing pageTimings", func(m map[string]any) {
			obj(m, "log")["pages"] = []any{map[string]any{"startedDateTime": "2026-01-02T03:04:05Z", "id": "p", "title": ""}}
		}, "log.pages[0].pageTimings: required field missing"},
		{"pageref not string", func(m map[string]any) { entry(m)["pageref"] = 1 }, "log.entries[0].pageref: want string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := parse(t)
			tc.mutate(m)
			err := check(t, m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCheckRejectsNonHAR(t *testing.T) {
	for doc, want := range map[string]string{
		`{"log":`:       "invalid JSON",
		`{"log":{}} x`:  "invalid JSON",
		`null`:          "$: want object",
		`[]`:            "$: want object",
		`{"log":null}`:  "log: want object",
		`{"log":[]}`:    "log: want object",
		`{"log":"1.2"}`: "log: want object",
		"\xff":          "invalid JSON",
		// Strict decoders reject both, though encoding/json accepts them:
		// JSON text must be UTF-8, and object keys should be unique.
		strings.Replace(minimal, `"name":"snag"`, "\"name\":\"sn\xffag\"", 1):                     "invalid JSON: not valid UTF-8",
		strings.Replace(minimal, `"version":"1.2"`, `"version":"1.2","version":"1.2"`, 1):         `invalid JSON: repeated key "version"`,
		strings.Replace(minimal, `"method":"GET"`, `"method":"GET","method":"PUT"`, 1):            `invalid JSON: repeated key "method"`,
		`{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"time":"1"}]}}`: "log.entries[0].startedDateTime: required field missing",
	} {
		err := Check([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want %q", doc, err, want)
		}
	}
}

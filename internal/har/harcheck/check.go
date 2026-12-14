// Package harcheck validates HAR 1.2 documents strictly, so tests can
// prove that what snag writes opens in any HAR consumer. It is imported
// by tests only.
package harcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// TimeTolerance is the absolute difference, in milliseconds, allowed
// between an entry's time and the sum of its timings (float rounding).
const TimeTolerance = 0.001

type kind int

const (
	kString kind = iota
	kNumber
	kInt     // integer, any sign
	kCount   // integer >= 0
	kSize    // integer >= 0, or -1 when unknown
	kNonNeg  // number >= 0
	kTiming  // number >= 0, or -1 when it does not apply
	kBool    // true or false
	kDate    // ISO 8601 date-time string
	kObject  // object checked against schemas[sub]
	kArray   // array of objects checked against schemas[sub]
	kVersion // the string "1.2"
)

type field struct {
	name     string
	k        kind
	required bool
	sub      string
}

func req(name string, k kind) field { return field{name: name, k: k, required: true} }
func opt(name string, k kind) field { return field{name: name, k: k} }
func reqSub(name string, k kind, sub string) field {
	return field{name: name, k: k, required: true, sub: sub}
}
func optSub(name string, k kind, sub string) field { return field{name: name, k: k, sub: sub} }

var comment = opt("comment", kString)

// schemas lists every standard field of every HAR 1.2 object, optional
// ones included; any other field must start with "_".
var schemas = map[string][]field{
	"root": {reqSub("log", kObject, "log")},
	"log": {req("version", kVersion), reqSub("creator", kObject, "creator"),
		optSub("browser", kObject, "creator"), optSub("pages", kArray, "page"),
		reqSub("entries", kArray, "entry"), comment},
	"creator": {req("name", kString), req("version", kString), comment},
	"page": {req("startedDateTime", kDate), req("id", kString), req("title", kString),
		reqSub("pageTimings", kObject, "pageTimings"), comment},
	"pageTimings": {opt("onContentLoad", kTiming), opt("onLoad", kTiming), comment},
	"entry": {opt("pageref", kString), req("startedDateTime", kDate), req("time", kNonNeg),
		reqSub("request", kObject, "request"), reqSub("response", kObject, "response"),
		reqSub("cache", kObject, "cache"), reqSub("timings", kObject, "timings"),
		opt("serverIPAddress", kString), opt("connection", kString), comment},
	"request": {req("method", kString), req("url", kString), req("httpVersion", kString),
		reqSub("cookies", kArray, "cookie"), reqSub("headers", kArray, "pair"),
		reqSub("queryString", kArray, "pair"), optSub("postData", kObject, "postData"),
		req("headersSize", kSize), req("bodySize", kSize), comment},
	"response": {req("status", kInt), req("statusText", kString), req("httpVersion", kString),
		reqSub("cookies", kArray, "cookie"), reqSub("headers", kArray, "pair"),
		reqSub("content", kObject, "content"), req("redirectURL", kString),
		req("headersSize", kSize), req("bodySize", kSize), comment},
	"cookie": {req("name", kString), req("value", kString), opt("path", kString),
		opt("domain", kString), opt("expires", kDate), opt("httpOnly", kBool),
		opt("secure", kBool), comment},
	"pair": {req("name", kString), req("value", kString), comment},
	"postData": {req("mimeType", kString), optSub("params", kArray, "param"),
		opt("text", kString), comment},
	"param": {req("name", kString), opt("value", kString), opt("fileName", kString),
		opt("contentType", kString), comment},
	"content": {req("size", kCount), opt("compression", kNumber), req("mimeType", kString),
		opt("text", kString), opt("encoding", kString), comment},
	"cache": {optSub("beforeRequest", kObject, "cacheEntry"),
		optSub("afterRequest", kObject, "cacheEntry"), comment},
	"cacheEntry": {opt("expires", kDate), req("lastAccess", kDate), req("eTag", kString),
		req("hitCount", kCount), comment},
	"timings": {opt("blocked", kTiming), opt("dns", kTiming), opt("connect", kTiming),
		req("send", kNonNeg), req("wait", kNonNeg), req("receive", kNonNeg),
		opt("ssl", kTiming), comment},
}

// Check reports the first way doc is not a valid HAR 1.2 document, naming
// the JSON path of the offending value, or nil when it is valid. Beyond
// types and required fields it enforces: log.version "1.2"; ISO 8601
// date-times; send, wait and receive >= 0 and the other timings >= 0 or
// -1; an entry's time equal to the sum of its timings that are not -1
// (within TimeTolerance, with ssl counted or not); postData text and params not both non-empty;
// and every non-standard field starting with "_" (their content is not
// checked). The JSON itself must be valid UTF-8 without repeated object
// keys, which encoding/json would accept but strict decoders reject.
func Check(doc []byte) error {
	if !utf8.Valid(doc) {
		return fmt.Errorf("invalid JSON: not valid UTF-8")
	}
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := uniqueKeys(json.NewDecoder(bytes.NewReader(doc))); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return checkObject("$", v, "root")
}

// uniqueKeys reads one value from dec, which holds valid JSON, and fails
// on the first object key repeated within its object.
func uniqueKeys(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			k := t.(string)
			if seen[k] {
				return fmt.Errorf("repeated key %q", k)
			}
			seen[k] = true
		}
		if err := uniqueKeys(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

func checkObject(path string, v any, schema string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: want object", path)
	}
	fields := schemas[schema]
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !strings.HasPrefix(k, "_") && !slices.ContainsFunc(fields, func(f field) bool { return f.name == k }) {
			return fmt.Errorf("%s: unknown field (custom fields must start with \"_\")", join(path, k))
		}
	}
	for _, f := range fields {
		fv, ok := m[f.name]
		if !ok {
			if f.required {
				return fmt.Errorf("%s: required field missing", join(path, f.name))
			}
			continue
		}
		if err := checkValue(join(path, f.name), fv, f); err != nil {
			return err
		}
	}
	switch schema {
	case "entry":
		return checkTime(path, m)
	case "postData":
		text, _ := m["text"].(string)
		params, _ := m["params"].([]any)
		if text != "" && len(params) > 0 {
			return fmt.Errorf("%s: text and params are mutually exclusive", path)
		}
	}
	return nil
}

func checkValue(path string, v any, f field) error {
	switch f.k {
	case kString, kDate, kVersion:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: want string", path)
		}
		if f.k == kVersion && s != "1.2" {
			return fmt.Errorf("%s: want \"1.2\", got %q", path, s)
		}
		if f.k == kDate {
			if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
				return fmt.Errorf("%s: not an ISO 8601 date-time: %q", path, s)
			}
		}
	case kBool:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: want boolean", path)
		}
	case kObject:
		return checkObject(path, v, f.sub)
	case kArray:
		a, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: want array", path)
		}
		for i, e := range a {
			if err := checkObject(fmt.Sprintf("%s[%d]", path, i), e, f.sub); err != nil {
				return err
			}
		}
	default:
		return checkNumber(path, v, f.k)
	}
	return nil
}

func checkNumber(path string, v any, k kind) error {
	n, ok := v.(float64)
	if !ok {
		return fmt.Errorf("%s: want number", path)
	}
	if (k == kInt || k == kCount || k == kSize) && n != math.Trunc(n) {
		return fmt.Errorf("%s: want integer, got %v", path, n)
	}
	switch {
	case (k == kCount || k == kNonNeg) && n < 0:
		return fmt.Errorf("%s: must be >= 0, got %v", path, n)
	case (k == kSize || k == kTiming) && n < 0 && n != -1:
		return fmt.Errorf("%s: must be >= 0 or -1, got %v", path, n)
	}
	return nil
}

// checkTime runs after the entry's fields passed, so time and the
// timings are known to be well-formed numbers. The HAR 1.2 format says
// ssl is also included in connect, yet browsers (Playwright's recorder
// among them) add it separately, so either sum is accepted.
func checkTime(path string, entry map[string]any) error {
	total := entry["time"].(float64)
	var sum, ssl float64
	timings := entry["timings"].(map[string]any)
	for _, f := range schemas["timings"] {
		n, ok := timings[f.name].(float64)
		switch {
		case !ok || n == -1:
		case f.name == "ssl":
			ssl = n
		default:
			sum += n
		}
	}
	if math.Abs(total-sum) > TimeTolerance && math.Abs(total-sum-ssl) > TimeTolerance {
		return fmt.Errorf("%s: %v is not the sum of the timings that are not -1 (%v, or %v with ssl)", join(path, "time"), total, sum, sum+ssl)
	}
	return nil
}

func join(path, name string) string {
	if path == "$" {
		return name
	}
	return path + "." + name
}

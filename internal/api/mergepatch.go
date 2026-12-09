package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxMergePatchDepth bounds the nesting depth of the documents MergePatch
// accepts (target and patch). Snag's schema is far shallower.
const MaxMergePatchDepth = 64

// MergePatch applies an RFC 7396 JSON merge patch to target and returns
// the resulting document. A patch that is not an object replaces the
// target; inside objects, null deletes a member and any other value
// replaces or recursively merges it. Arrays are replaced as a whole.
// Numbers keep their exact text. Both documents must be a single valid
// JSON value no deeper than MaxMergePatchDepth.
func MergePatch(target, patch []byte) ([]byte, error) {
	t, err := decodeBounded(target)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	p, err := decodeBounded(patch)
	if err != nil {
		return nil, fmt.Errorf("patch: %w", err)
	}
	out, err := json.Marshal(mergeValue(t, p))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// mergeValue implements the MergePatch function of RFC 7396 section 2.
// It does not modify target or patch.
func mergeValue(target, patch any) any {
	pm, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	tm, ok := target.(map[string]any)
	out := make(map[string]any, len(tm)+len(pm))
	if ok {
		for k, v := range tm {
			out[k] = v
		}
	}
	for k, v := range pm {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = mergeValue(out[k], v)
	}
	return out
}

// decodeBounded decodes one JSON value with json.Number numbers and
// rejects trailing data and nesting deeper than MaxMergePatchDepth.
func decodeBounded(data []byte) (any, error) {
	if err := checkDepth(data, MaxMergePatchDepth); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty document")
		}
		return nil, errors.New("invalid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON value")
	}
	return v, nil
}

// checkDepth scans data and fails if brackets nest deeper than max. It
// skips string contents so brackets inside strings do not count. It does
// not validate the document; the decoder does.
func checkDepth(data []byte, max int) error {
	depth := 0
	inStr, esc := false, false
	for _, c := range data {
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > max {
				return fmt.Errorf("nesting deeper than %d levels", max)
			}
		case '}', ']':
			depth--
		}
	}
	return nil
}

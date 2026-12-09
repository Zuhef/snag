package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// TopLevelKey reports whether the top-level mapping of a JSON or YAML
// document has key, and whether its value is null. A decoded struct cannot
// tell an absent pointer field from an explicit null, which matters where
// the two mean different things (an absent expires_at keeps a rule's
// deadline, a null one clears it).
//
// JSON is read as an object of raw members. YAML goes through the same
// size check (CheckYAMLSize) and decode tree as DecodeYAML, so a document
// that decoding refuses is refused here too, before yaml.v3 builds its
// node tree. A document that is not a mapping is an error.
func TopLevelKey(data []byte, isYAML bool, key string) (present, null bool, err error) {
	if !isYAML {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(data, &m); err != nil {
			return false, false, fieldErr("", "document must be a JSON object")
		}
		if m == nil {
			return false, false, fieldErr("", "document must be a JSON object")
		}
		raw, ok := m[key]
		if !ok {
			return false, false, nil
		}
		return true, bytes.Equal(bytes.TrimSpace(raw), []byte("null")), nil
	}
	tree, err := yamlTree(data)
	if err != nil {
		return false, false, err
	}
	o, ok := tree.(*tObj)
	if !ok {
		return false, false, fieldErr("", "document must be a YAML mapping")
	}
	v, ok := o.m[key]
	if !ok {
		return false, false, nil
	}
	return true, isNull(v), nil
}

// yamlTree builds the decode tree of a single-document YAML text, with the
// limits of DecodeYAML.
func yamlTree(data []byte) (tree any, err error) {
	if err := CheckYAMLSize(data); err != nil {
		return nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			tree, err = nil, fieldErr("", fmt.Sprintf("yaml: malformed document (%v)", r))
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fieldErr("", err.Error())
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fieldErr("", "multiple YAML documents are not supported")
	}
	b := &treeBuilder{}
	return b.fromYAML(&doc, nil, 0)
}

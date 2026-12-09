package api

import (
	"bytes"
	"net/http"

	"gopkg.in/yaml.v3"

	"github.com/zuhef/snag/internal/rules"
)

// maxYAMLExpandedBytes bounds the scalar bytes (keys and values) of a YAML
// request body once its aliases are expanded. A document without aliases
// never holds more scalar bytes than its own length, so any body within
// MaxBodyBytes passes; only alias amplification can exceed it. The bound
// also keeps everything the API stores small enough to come back through
// it: GET /v1/config output must fit a PUT /v1/config body.
const maxYAMLExpandedBytes = MaxBodyBytes

// checkYAMLExpansion refuses (400) a YAML body whose scalars, with every
// alias expanded, exceed maxYAMLExpandedBytes. rules.DecodeYAML has its
// own expansion budget, but it is sized for config files (16 MiB), so
// without this check a small aliased body could still expand to many
// times MaxBodyBytes, be stored, and be served by every state read.
//
// The node graph is walked once with each node's expanded size memoized,
// so the check is linear in the document. Syntax errors, alias cycles
// and multiple documents are left for rules.DecodeYAML to report.
//
// It first runs rules.CheckYAMLSize, which refuses a document with more
// values than the decoder accepts without building its node tree, so
// neither this walk nor the later parses of the body (topLevelKeys,
// rules.DecodeYAML) build a tree larger than the decoder's value limit.
func checkYAMLExpansion(data []byte) (err error) {
	if err := rules.CheckYAMLSize(data); err != nil {
		return decodeError(err)
	}
	defer func() {
		if recover() != nil {
			err = nil // DecodeYAML recovers and reports the same input.
		}
	}()
	var doc yaml.Node
	if yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc) != nil {
		return nil
	}
	sz := yamlSizer{memo: map[*yaml.Node]int64{}}
	if sz.size(&doc, 0) > maxYAMLExpandedBytes {
		return errStatus(http.StatusBadRequest, "", "document too large (more than %d bytes after alias expansion)", maxYAMLExpandedBytes)
	}
	return nil
}

// yamlSizerMaxDepth stops the walk well past rules' own nesting limit;
// deeper documents are refused by the decoder.
const yamlSizerMaxDepth = 1000

type yamlSizer struct {
	memo map[*yaml.Node]int64
}

// inProgress marks a node whose size is being computed, so an alias
// cycle counts as zero here (the decoder rejects it by depth).
const inProgress = -1

func (s *yamlSizer) size(n *yaml.Node, depth int) int64 {
	if n == nil || depth > yamlSizerMaxDepth {
		return 0
	}
	if v, ok := s.memo[n]; ok {
		if v == inProgress {
			return 0
		}
		return v
	}
	s.memo[n] = inProgress
	var total int64
	switch n.Kind {
	case yaml.ScalarNode:
		total = int64(len(n.Value))
	case yaml.AliasNode:
		total = s.size(n.Alias, depth+1)
	default:
		for _, c := range n.Content {
			total += s.size(c, depth+1)
			if total > maxYAMLExpandedBytes {
				break
			}
		}
	}
	if total > maxYAMLExpandedBytes {
		total = maxYAMLExpandedBytes + 1
	}
	s.memo[n] = total
	return total
}

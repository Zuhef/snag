package rules

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// hostileYAMLShapes returns documents with n repetitions of shapes that
// pack as many yaml.v3 nodes per byte as the syntax allows.
func hostileYAMLShapes(n int) map[string]string {
	rep := func(unit string) string { return strings.Repeat(unit, n) }
	return map[string]string{
		"flow sequence":     "rules: [" + rep("1,") + "1]",
		"flow mapping":      "rules: {" + rep("a,") + "a}",
		"flow pairs":        "rules: [" + rep("a: ,") + "a: ]",
		"nested flow":       "rules: [" + rep("[],") + "[]]",
		"flow single pairs": "rules: [" + rep("{a},") + "{a}]",
		"aliases":           "x: &a 1\nrules: [" + rep("*a,") + "*a]",
		"block entries":     "rules:\n" + rep("-\n"),
		"compact entries":   "rules:\n" + rep("- - - - - - - -\n"),
		"explicit keys":     "rules:\n" + rep("?\n"),
		"block keys":        "rules:\n" + rep("a:\n"),
		"tagged":            "rules: [" + rep("!!str ,") + "1]",
		"comments between":  "rules: [" + rep("1, #\n") + "1]",
		"second document":   "a: 1\n---\n[" + rep("1,") + "1]",
	}
}

// TestYAMLNodeTreeBoundedBeforeParse checks that a document over the value
// limit is refused before yaml.v3 builds its node tree, which costs about
// 200 bytes per node: hundreds of megabytes for a document of a few MiB.
// Not parallel: it measures the process's allocations.
func TestYAMLNodeTreeBoundedBeforeParse(t *testing.T) {
	for name, doc := range hostileYAMLShapes(maxTreeNodes + 10) {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		_, err := Parse([]byte(doc))
		runtime.ReadMemStats(&m1)
		if err == nil || !strings.Contains(err.Error(), "document too large") {
			t.Errorf("%s: err = %v, want document too large", name, err)
		}
		if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 16<<20 {
			t.Errorf("%s: parsing a %d-byte document allocated %d MiB before refusing it", name, len(doc), alloc>>20)
		}
	}
}

// TestCheckYAMLSize covers the exported pre-check: under the limit it
// accepts, over it it refuses with a ValidationErrors.
func TestCheckYAMLSize(t *testing.T) {
	items := func(n int) string { return "a: [" + strings.TrimSuffix(strings.Repeat("1,", n), ",") + "]" }
	// The document, its mapping, the sequence and its items: exactly the
	// limit, which DecodeYAML accepts.
	at := items(maxTreeNodes - 3)
	if err := CheckYAMLSize([]byte(at)); err != nil {
		t.Fatalf("document at the limit: %v", err)
	}
	var v struct{ A []int }
	if err := yaml.Unmarshal([]byte(at), &v); err != nil || len(v.A) != maxTreeNodes-3 {
		t.Fatalf("yaml.v3: %v, %d items", err, len(v.A))
	}
	if n := treeCount(t, []byte(at)); n != maxTreeNodes {
		t.Fatalf("tree count %d, want %d", n, maxTreeNodes)
	}
	err := CheckYAMLSize([]byte(items(maxTreeNodes)))
	var ve ValidationErrors
	if !errors.As(err, &ve) || !strings.Contains(err.Error(), "document too large") {
		t.Fatalf("over the limit: %v", err)
	}
	if err := CheckYAMLSize(make([]byte, MaxConfigBytes+1)); err == nil {
		t.Fatal("oversized document accepted")
	}
}

// treeCount returns the values treeBuilder counts for data, or -1 when it
// rejects the document (or yaml.v3 cannot parse it).
func treeCount(t testing.TB, data []byte) int {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return -1
	}
	if err := dec.Decode(&extra); err == nil || !strings.Contains(err.Error(), "EOF") {
		return -1 // DecodeYAML refuses a second document
	}
	b := &treeBuilder{}
	if _, err := b.fromYAML(&doc, nil, 0); err != nil {
		return -1
	}
	return b.nodes
}

// rawNodes counts the distinct nodes yaml.v3 built for the first two
// documents of data (what DecodeYAML parses), or -1 on a parse error.
func rawNodes(data []byte) int {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		for _, c := range n.Content {
			walk(c)
		}
	}
	for range 2 {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if strings.Contains(err.Error(), "EOF") {
				break
			}
			return -1
		}
		walk(&doc)
	}
	return len(seen)
}

// checkYAMLCount checks the two properties the pre-check relies on: it
// never counts more values than treeBuilder for a document treeBuilder
// accepts (so it rejects nothing DecodeYAML accepts), and yaml.v3 never
// builds more than about three nodes per value it counts (so it bounds
// the tree).
func checkYAMLCount(t *testing.T, data []byte) {
	t.Helper()
	got := yamlValueCount(data, 1<<62)
	if tc := treeCount(t, data); tc >= 0 && got > tc {
		t.Fatalf("pre-scan counted %d values, treeBuilder %d, for %q", got, tc, data)
	}
	if raw := rawNodes(data); raw > 3*got+4 {
		t.Fatalf("yaml.v3 built %d nodes, pre-scan counted %d values, for %q", raw, got, data)
	}
}

func TestYAMLValueCountShapes(t *testing.T) {
	docs := []string{
		"", "a", "a: b", "- a", "[a]", "{a}", "[a: b]", "[? a]", "[: b]", "{? a : b}",
		"? a\n: b\n", "? a\n? b\n: c\n", "? a\nb: c\n", ": x\n", "a:\n  : x\n",
		"a: |\n  - x\n  - y\nb: [1, 2]\n", "a: >-\n  x: y\n\n  z\n", "- |2\n   x\n  - y\n",
		"a: 'x: y\n  - z'\nb: \"q\\\" [\\n\n  w\"\n", "a: x # [1,2,3]\nb: [1, # c\n 2]\n",
		"a: x\n  - y\n  'z\nb: [1]\n", "a: x\n 'y\nb: 1\n", "- - - a\n  - b\n- c: d\n  e: f\n",
		"---\na: 1\n...\n", "%YAML 1.1\n---\n[1, 2]\n", "a: &x [1, 2]\nb: *x\nc: !!str 3\n",
		"a: 'it''s'\n", "a:\tb\n", "\ufeffa: 1\n", "a: [1,\n  2,\n  3]\n", "a: {b: [1, {c: d}], e}\n",
		"key with spaces: v\nother: w\n", "a:\n- b\n- c\nd: e\n", "a: x\n\n  y\n\n  z\nb: 1\n",
		"a: \"\\\nb\"\nc: 1\n", "a: |+\n\n  x\n\n\nb: 1\n", "a: >\n\tx\n", "[a, b, ]", "{a: 1, }",
		"a: -1\nb: ?x\nc: :x\n", "- ? a\n  : b\n", "a: x\u2028b: 1\n", "a: x\r\nb: [1, 2]\r\n",
		strings.Repeat("a: [", 30) + strings.Repeat("]", 30),
	}
	for _, d := range docs {
		checkYAMLCount(t, []byte(d))
	}
	for name, d := range hostileYAMLShapes(1000) {
		t.Run(name, func(t *testing.T) { checkYAMLCount(t, []byte(d)) })
	}
}

// TestYAMLValueCountRepoFiles runs the properties on every YAML file in
// the repository (examples, testdata, CI and docs fixtures).
func TestYAMLValueCountRepoFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	n := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if ext := filepath.Ext(p); ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		checkYAMLCount(t, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no YAML files found")
	}
}

// TestYAMLValueCountRandom checks the properties on random documents
// emitted by yaml.v3 in every style, with scalars full of indicators.
func TestYAMLValueCountRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 3000 {
		n := randomYAMLNode(r, 0)
		data, err := yaml.Marshal(n)
		if err != nil {
			continue
		}
		t.Run(fmt.Sprint(i), func(t *testing.T) { checkYAMLCount(t, data) })
	}
}

var yamlScalarPieces = []string{
	"a", "b c", "-", "- ", "?", "? ", ":", ": ", ",", "[", "]", "{", "}", "#", " #", "&x", "*x", "!",
	"|", ">", "'", "\"", "%", "@", "`", "\n", "\n\n", "  ", "\t", "\\", "---", "...", "é", "\u2028",
	"1", "true", "null", "~", "0x1F", "1.5",
}

func randomScalar(r *rand.Rand) string {
	var b strings.Builder
	for range r.IntN(5) {
		b.WriteString(yamlScalarPieces[r.IntN(len(yamlScalarPieces))])
	}
	return b.String()
}

func randomYAMLNode(r *rand.Rand, depth int) *yaml.Node {
	styles := []yaml.Style{0, yaml.DoubleQuotedStyle, yaml.SingleQuotedStyle, yaml.LiteralStyle, yaml.FoldedStyle}
	k := r.IntN(10)
	if depth > 4 {
		k = 0
	}
	switch {
	case k < 4:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: randomScalar(r), Style: styles[r.IntN(len(styles))]}
	case k < 7:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		if r.IntN(2) == 0 {
			n.Style = yaml.FlowStyle
		}
		for range r.IntN(5) {
			n.Content = append(n.Content, randomYAMLNode(r, depth+1))
		}
		return n
	default:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if r.IntN(2) == 0 {
			n.Style = yaml.FlowStyle
		}
		for i := range r.IntN(5) {
			key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(i, randomScalar(r)), Style: styles[r.IntN(len(styles))]}
			n.Content = append(n.Content, key, randomYAMLNode(r, depth+1))
		}
		return n
	}
}

// FuzzYAMLValueCount checks the pre-scan properties on arbitrary input.
func FuzzYAMLValueCount(f *testing.F) {
	for _, d := range []string{"a: [1, 2]", "? a\n: b", "- - a\n", "a: |\n  x\n", "{a, b: [c]}", "a: 'x\n  y'"} {
		f.Add([]byte(d))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		checkYAMLCount(t, data)
	})
}

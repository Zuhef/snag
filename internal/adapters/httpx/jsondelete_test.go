package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/rules"
)

// TestJSONMutateDeleteLinear: json_mutate.delete has no entry limit
// beyond the config's size, so many index deletes on one large array must
// not cost a copy of the array each (that took minutes of CPU per
// response, holding a jsonGate slot).
func TestJSONMutateDeleteLinear(t *testing.T) {
	const n, k = 100_000, 50_000
	var b bytes.Buffer
	b.WriteByte('[')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(i))
	}
	b.WriteByte(']')
	del := make([]string, k)
	for i := range del {
		del[i] = "[0]"
	}
	type result struct {
		out     []byte
		changed bool
		err     error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		out, changed, err := mutateJSON(context.Background(), b.Bytes(), &rules.JSONMutateAction{Delete: del})
		done <- result{out, changed, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || !r.changed {
			t.Fatalf("changed %v, err %v", r.changed, r.err)
		}
		var got []int
		if err := json.Unmarshal(r.out, &got); err != nil {
			t.Fatal(err)
		}
		if len(got) != n-k || got[0] != k || got[len(got)-1] != n-1 {
			t.Fatalf("got %d elements, first %d, last %d", len(got), got[0], got[len(got)-1])
		}
		t.Logf("%d deletes on %d elements took %v", k, n, time.Since(start))
	case <-time.After(10 * time.Second):
		t.Fatalf("%d deletes on %d elements still running after 10s", k, n)
	}
}

// TestJSONMutateCanceled: a long list of paths is abandoned when ctx
// ends, not only while waiting for jsonGate.
func TestJSONMutateCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := []byte(`{"a":[1,2,3]}`)
	del := make([]string, 4096)
	for i := range del {
		del[i] = "b"
	}
	if _, _, err := mutateJSON(ctx, body, &rules.JSONMutateAction{Delete: del}); !errors.Is(err, context.Canceled) {
		t.Fatalf("delete: err %v, want context.Canceled", err)
	}
	set := make(map[string]any, 4096)
	for i := range 4096 {
		set["k"+strconv.Itoa(i)] = i
	}
	if _, _, err := mutateJSON(ctx, body, &rules.JSONMutateAction{Set: set}); !errors.Is(err, context.Canceled) {
		t.Fatalf("set: err %v, want context.Canceled", err)
	}
	// A short list on a small document is not affected.
	out, changed, err := mutateJSON(ctx, body, &rules.JSONMutateAction{Delete: []string{"a[0]"}})
	if err != nil || !changed || string(out) != `{"a":[2,3]}` {
		t.Fatalf("got %s, %v, %v", out, changed, err)
	}
}

// TestJSONMutateDeleteMatchesReference compares mutateJSON with the
// straightforward copy-per-delete implementation on random documents and
// paths: deletes apply in order, each seeing the indexes left by the
// previous ones.
func TestJSONMutateDeleteMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	cases := []struct {
		doc string
		act rules.JSONMutateAction
	}{
		{`[1,2,3]`, rules.JSONMutateAction{Delete: []string{"[0]", "[0]", "[0]"}}},
		{`[1,2,3]`, rules.JSONMutateAction{Delete: []string{"[0]", "[0]", "[0]", "[0]"}}},
		{`{"a":[[1],[2,3]]}`, rules.JSONMutateAction{Delete: []string{"a[0][0]", "a[1][1]", "a[1][0]", "a[0]"}}},
		{`[{"a":1},{"a":2},{"a":3}]`, rules.JSONMutateAction{Delete: []string{"[0]", "[0].a", "[5]", "[1].a"}}},
		{`{"a":[1,2,3],"b":4}`, rules.JSONMutateAction{Delete: []string{"a[1]", "a", "a[0]", "b"}}},
		{`{"a":[1,2,3]}`, rules.JSONMutateAction{Set: map[string]any{"a[1]": []any{7, 8}}, Delete: []string{"a[1][0]", "a[0]", "a[0][0]"}}},
		{`[[],[1]]`, rules.JSONMutateAction{Delete: []string{"[1][0]", "[0][0]"}}},
	}
	for range 3000 {
		doc, _ := json.Marshal(randJSON(r, 4))
		act := rules.JSONMutateAction{}
		for range r.IntN(8) {
			act.Delete = append(act.Delete, randPath(r))
		}
		if r.IntN(4) == 0 {
			act.Set = map[string]any{randPath(r): randJSON(r, 2)}
		}
		cases = append(cases, struct {
			doc string
			act rules.JSONMutateAction
		}{string(doc), act})
	}
	for _, c := range cases {
		want, wantChanged, wantErr := referenceMutateJSON([]byte(c.doc), &c.act)
		got, gotChanged, gotErr := mutateJSON(context.Background(), []byte(c.doc), &c.act)
		if (wantErr != nil) != (gotErr != nil) || wantChanged != gotChanged || !bytes.Equal(want, got) {
			t.Fatalf("doc %s, set %v, delete %q:\n got %s %v %v\nwant %s %v %v",
				c.doc, c.act.Set, c.act.Delete, got, gotChanged, gotErr, want, wantChanged, wantErr)
		}
	}
}

func randJSON(r *rand.Rand, depth int) any {
	switch k := r.IntN(6); {
	case depth == 0 || k < 2:
		return r.IntN(100)
	case k < 4:
		a := make([]any, r.IntN(6))
		for i := range a {
			a[i] = randJSON(r, depth-1)
		}
		return a
	default:
		m := map[string]any{}
		for range r.IntN(4) {
			m[string(rune('a'+r.IntN(3)))] = randJSON(r, depth-1)
		}
		return m
	}
}

func randPath(r *rand.Rand) string {
	var b strings.Builder
	for i := range 1 + r.IntN(4) {
		if r.IntN(2) == 0 {
			b.WriteString("[" + strconv.Itoa(r.IntN(6)) + "]")
		} else {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteByte(byte('a' + r.IntN(3)))
		}
	}
	return b.String()
}

// referenceMutateJSON is mutateJSON without the gate, deleting array
// elements by copying the array each time.
func referenceMutateJSON(body []byte, a *rules.JSONMutateAction) ([]byte, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, false, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("trailing data after JSON value")
	}
	changed := false
	keys := make([]string, 0, len(a.Set))
	for k := range a.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		path, err := rules.ParseJSONPath(k)
		if err != nil {
			continue
		}
		val, err := cloneJSON(a.Set[k])
		if err != nil {
			continue
		}
		if nd, ok := setPath(doc, path, val); ok {
			doc = nd
			changed = true
		}
	}
	for _, k := range a.Delete {
		path, err := rules.ParseJSONPath(k)
		if err != nil {
			continue
		}
		if nd, ok := referenceDeletePath(doc, path); ok {
			doc = nd
			changed = true
		}
	}
	if !changed {
		return body, false, nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, false, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true, nil
}

func referenceDeletePath(cur any, path []rules.PathElem) (any, bool) {
	if len(path) == 0 {
		return cur, false
	}
	e := path[0]
	last := len(path) == 1
	if e.IsIndex {
		arr, ok := cur.([]any)
		if !ok || e.Index >= len(arr) {
			return cur, false
		}
		if last {
			out := make([]any, 0, len(arr)-1)
			out = append(out, arr[:e.Index]...)
			return append(out, arr[e.Index+1:]...), true
		}
		nv, ok := referenceDeletePath(arr[e.Index], path[1:])
		if !ok {
			return cur, false
		}
		arr[e.Index] = nv
		return arr, true
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return cur, false
	}
	child, exists := m[e.Key]
	if !exists {
		return cur, false
	}
	if last {
		delete(m, e.Key)
		return m, true
	}
	nv, ok := referenceDeletePath(child, path[1:])
	if !ok {
		return cur, false
	}
	m[e.Key] = nv
	return m, true
}

package mysql

import (
	"container/list"
	"io"
)

// stmt is a prepared statement the relay remembers.
type stmt struct {
	sql     string
	class   string // sql's class, worked out once for all its executes
	known   bool   // sql is the statement's text; false when it was not kept
	nparams int
	// longData is set by COM_STMT_SEND_LONG_DATA: the server holds
	// parameter data for the next execute, which must not be replaced.
	longData bool
	// types are the parameter types of an execute an Error replaced: the
	// server never got them, so the next execute without types gets them.
	types []byte
	at    *list.Element // place in the eviction order; nil while pinned
}

// pinned reports whether the statement must not be forgotten: the next
// execute depends on what the relay keeps for it.
func (s *stmt) pinned() bool { return s.longData || s.types != nil }

// stmtTable maps statement ids to statements within a bound on entries, on
// text bytes and on saved type bytes. Past it the least recently used
// statement is forgotten; a pinned one never is.
type stmtTable struct {
	m           map[uint32]*stmt
	lru         list.List // ids of unpinned statements, most recently used first
	bytes       int       // text bytes held
	pinnedBytes int       // text bytes of pinned statements
	pins        int       // pinned statements
	typeBytes   int       // saved type bytes
	maxN        int
	maxBytes    int
	maxTypes    int
}

func newStmtTable(maxN, maxBytes, maxTypes int) stmtTable {
	return stmtTable{m: map[uint32]*stmt{}, maxN: maxN, maxBytes: maxBytes, maxTypes: maxTypes}
}

// get returns statement id, or nil, and marks it used.
func (t *stmtTable) get(id uint32) *stmt {
	s := t.m[id]
	if s != nil && s.at != nil {
		t.lru.MoveToFront(s.at)
	}
	return s
}

// put remembers statement id, forgetting the least recently used one when
// the table is full. With only pinned statements left it keeps nothing.
// The bytes of sql must have been made room for (makeRoom).
func (t *stmtTable) put(id uint32, sql, class string, known bool, nparams int) {
	t.del(id)
	if len(t.m) >= t.maxN && !t.evict() {
		return
	}
	s := &stmt{sql: sql, class: class, known: known, nparams: nparams}
	s.at = t.lru.PushFront(id)
	t.m[id] = s
	t.bytes += len(sql)
}

// evict forgets the least recently used unpinned statement.
func (t *stmtTable) evict() bool {
	e := t.lru.Back()
	if e == nil {
		return false
	}
	t.del(e.Value.(uint32))
	return true
}

// makeRoom forgets statements until n more bytes fit beside pending bytes
// held elsewhere, and reports whether they do. When they cannot fit even
// with every unpinned statement gone, it forgets none.
func (t *stmtTable) makeRoom(n, pending int) bool {
	if t.pinnedBytes+pending+n > t.maxBytes {
		return false
	}
	for t.bytes+pending+n > t.maxBytes {
		if !t.evict() {
			return false
		}
	}
	return true
}

func (t *stmtTable) del(id uint32) {
	s := t.m[id]
	if s == nil {
		return
	}
	if s.pinned() {
		t.pinnedBytes -= len(s.sql)
		t.pins--
		t.typeBytes -= len(s.types)
	} else {
		t.lru.Remove(s.at)
	}
	t.bytes -= len(s.sql)
	delete(t.m, id)
}

// clear forgets every statement: the server deallocated them.
func (t *stmtTable) clear() {
	clear(t.m)
	t.lru.Init()
	t.bytes, t.pinnedBytes, t.pins, t.typeBytes = 0, 0, 0, 0
}

// update applies change to statement id, keeping its pin and the counts
// in step.
func (t *stmtTable) update(id uint32, change func(s *stmt)) {
	s := t.m[id]
	if s == nil {
		return
	}
	was := s.pinned()
	t.typeBytes -= len(s.types)
	change(s)
	t.typeBytes += len(s.types)
	switch now := s.pinned(); {
	case now && !was:
		t.lru.Remove(s.at)
		s.at = nil
		t.pinnedBytes += len(s.sql)
		t.pins++
	case was && !now:
		s.at = t.lru.PushFront(id)
		t.pinnedBytes -= len(s.sql)
		t.pins--
	}
}

// setLongData pins statement id while the server holds long data for it.
func (t *stmtTable) setLongData(id uint32, on bool) {
	t.update(id, func(s *stmt) { s.longData = on })
}

// setTypes keeps types for the next execute of statement id (nil drops
// them) and reports whether the statement is still known.
func (t *stmtTable) setTypes(id uint32, types []byte) bool {
	t.update(id, func(s *stmt) { s.types = types })
	return t.m[id] != nil
}

// canSave reports whether n type bytes can be kept for statement id:
// within the type budget, and without pinning the last statement slot.
func (t *stmtTable) canSave(id uint32, n int) bool {
	s := t.m[id]
	return s != nil && t.typeBytes-len(s.types)+n <= t.maxTypes && (s.pinned() || t.pins+1 < t.maxN)
}

// execPrefixLen is the length of a COM_STMT_EXECUTE before its bind flag's
// types: command, statement id, flags and iteration count, then, with
// parameters, the NULL bitmap and the new-params-bind flag.
func execPrefixLen(nparams int) int {
	if nparams == 0 {
		return 10
	}
	return 10 + (nparams+7)/8 + 1
}

// readExecPrefix reads the part of a COM_STMT_EXECUTE before its parameter
// values from its first fragment, of n bytes: with the bind flag set, the
// prefix ends with the 2*nparams bytes of parameter types. A fragment too
// short for it is a protocol violation.
func readExecPrefix(fr *frameReader, n, nparams int) ([]byte, error) {
	m := execPrefixLen(nparams)
	if m > n {
		return nil, violation("client sent a COM_STMT_EXECUTE of %d bytes for %d parameters", n, nparams)
	}
	p, err := fr.readBody(m)
	if err != nil || !binds(p, nparams) {
		return p, err
	}
	if m+2*nparams > n {
		return nil, violation("client sent a COM_STMT_EXECUTE of %d bytes for %d parameter types", n, nparams)
	}
	t, err := fr.readBody(2 * nparams)
	return append(p, t...), err
}

// binds reports whether an execute prefix carries parameter types.
func binds(prefix []byte, nparams int) bool {
	return nparams > 0 && prefix[execPrefixLen(nparams)-1] != 0
}

// replayExecute writes a COM_STMT_EXECUTE that came without parameter
// types with the saved ones added: the bind flag set and types inserted
// after its prefix p, read from the first fragment of n bytes. fr holds the
// rest of the packet; its values are streamed unchanged, keeping at most
// len(p)+len(types) bytes, and re-fragmented with sequence ids from 0. frag
// sees each output fragment's sequence id, with the input's current one,
// before the fragment is written, and last set for the final one.
func replayExecute(w io.Writer, fr *frameReader, p, types []byte, n int, frag func(out, in byte, last bool)) error {
	carry := append(append(make([]byte, 0, len(p)+len(types)), p...), types...)
	carry[len(p)-1] = 1
	rem := n - len(p) // bytes of the current input fragment not read yet
	var out, in byte
	for n == maxFragment {
		// A full input fragment makes a full output fragment; its last
		// len(carry)+rem-maxFragment bytes move to the next one.
		frag(out, in, false)
		if err := writeHeader(w, maxFragment, out); err != nil {
			return err
		}
		if _, err := w.Write(carry); err != nil {
			return err
		}
		if err := fr.copyBody(w, maxFragment-len(carry)); err != nil {
			return err
		}
		carry = carry[:len(carry)+rem-maxFragment]
		if _, err := io.ReadFull(fr.br, carry); err != nil {
			return unexpected(err)
		}
		out++
		var err error
		if n, in, err = fr.readHeader(); err != nil {
			return err
		}
		rem = n
	}
	total := len(carry) + rem
	first := min(total, maxFragment)
	frag(out, in, total < maxFragment)
	if err := writeHeader(w, first, out); err != nil {
		return err
	}
	if _, err := w.Write(carry); err != nil {
		return err
	}
	if err := fr.copyBody(w, first-len(carry)); err != nil || total < maxFragment {
		return err
	}
	// The values reach past the last fragment: one more, empty when they
	// end at its boundary.
	frag(out+1, in, true)
	if err := writeHeader(w, total-maxFragment, out+1); err != nil {
		return err
	}
	return fr.copyBody(w, total-maxFragment)
}

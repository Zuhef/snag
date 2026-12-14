package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrPolicyChanged is returned by Encode when the policy the entries were
// recorded under changed while they were being written; the document
// written so far is incomplete and must be discarded.
var ErrPolicyChanged = errors.New("har: capture policy tightened while encoding")

// Slot is one stored entry and its sequence number, which starts at 1 (or
// above those of removed captures) and is never reused within a store.
type Slot struct {
	Seq   uint64
	Entry *Entry
}

// Snapshot is a copy of a store's slots, oldest first, with the store's
// epoch (bumped whenever its policy tightens) and the last sequence number
// it handed out.
type Snapshot struct {
	Slots   []Slot
	Epoch   uint64
	LastSeq uint64

	src *ring
}

// Valid reports whether the store the snapshot was taken from still has
// the same epoch, so its entries may still be written: pass it to Encode.
// A snapshot not taken from a store is always valid.
func (s Snapshot) Valid() bool { return s.src == nil || s.src.epoch.Load() == s.Epoch }

// Encode writes snap as a HAR 1.2 document to w, one entry at a time.
// valid is called before each entry and before the end of the document;
// when it returns false Encode stops with ErrPolicyChanged, without
// closing the document. A nil valid is
// always true. creatorVersion is snag's build version.
func Encode(w io.Writer, creatorVersion string, snap Snapshot, valid func() bool) error {
	ver, _ := json.Marshal(creatorVersion) // a string always marshals
	if _, err := fmt.Fprintf(w, `{"log":{"version":"1.2","creator":{"name":"snag","version":%s},"entries":[`, ver); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf) // escapes HTML by default
	for i, s := range snap.Slots {
		if valid != nil && !valid() {
			return ErrPolicyChanged
		}
		buf.Reset()
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := enc.Encode(s.Entry.view(s.Seq)); err != nil {
			return err
		}
		if _, err := w.Write(buf.Bytes()); err != nil {
			return err
		}
	}
	if valid != nil && !valid() { // a tightening while the last entry was written
		return ErrPolicyChanged
	}
	_, err := io.WriteString(w, "]}}\n")
	return err
}

// view returns the entry as written: the stored objects plus seq and the
// bodies, base64-encoded where needed.
func (e *Entry) view(seq uint64) *harEntry {
	v := e.har
	v.Snag.Seq = seq
	if len(e.reqBody) > 0 {
		pd := *v.Request.PostData
		pd.Text = text(e.reqBody, e.reqBase64)
		v.Request.PostData = &pd
	}
	if len(e.respBody) > 0 {
		v.Response.Content.Text = text(e.respBody, e.respBase64)
	}
	return &v
}

func text(b []byte, b64 bool) string {
	if b64 {
		return base64.StdEncoding.EncodeToString(b)
	}
	return string(b)
}

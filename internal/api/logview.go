package api

import (
	"encoding/json"
	"net/http"

	"github.com/zuhef/snag/internal/events"
)

// The LogView encoding around the events, exactly as writeJSON writes it.
const (
	logPrefix = `{"events":[`
	logSuffix = "]}\n"
)

// hasBody reports whether e carries captured body text.
func hasBody(e *events.Event) bool {
	return e.Body != nil && (e.Body.Before != "" || e.Body.After != "")
}

// encodeLogEvents encodes evs (oldest first, as Bus.Recent returns them)
// for a LogView whose events take at most budget bytes, commas included
// (see MaxLogResponseBytes). Over budget, the oldest bodies are replaced
// by the placeholder the Bus uses, then events are left out: the oldest
// ones, or the newest when forward (a since_seq page). It returns the
// encoded events that are kept, in order. evs and the bodies it points to
// are not modified (the bodies are shared with the ring).
func encodeLogEvents(evs []events.Event, forward bool, budget int) ([][]byte, error) {
	enc := make([][]byte, len(evs))
	// Pass 1: every event with its body replaced by the placeholder,
	// from the end pollers resume from, until the budget is spent.
	used := 0
	lo, hi := 0, len(evs)
	for k := range evs {
		i := k
		if !forward {
			i = len(evs) - 1 - k
		}
		e := evs[i]
		if hasBody(&e) {
			e.Body = &events.BodyDiff{Truncated: true}
		}
		b, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		if used+len(b)+1 > budget {
			if forward {
				hi = i
			} else {
				lo = i + 1
			}
			break
		}
		enc[i] = b
		used += len(b) + 1
	}
	// Pass 2: put the bodies back, newest first, while they fit. Older
	// bodies are not encoded once one does not fit.
	for i := hi - 1; i >= lo; i-- {
		if !hasBody(&evs[i]) {
			continue
		}
		b, err := json.Marshal(evs[i])
		if err != nil {
			return nil, err
		}
		extra := len(b) - len(enc[i])
		if used+extra > budget {
			break
		}
		enc[i] = b
		used += extra
	}
	return enc[lo:hi], nil
}

// writeLog writes evs as a LogView of at most MaxLogResponseBytes. A log
// within budget is encoded exactly as writeJSON would encode it.
func writeLog(w http.ResponseWriter, evs []events.Event, forward bool) {
	enc, err := encodeLogEvents(evs, forward, MaxLogResponseBytes-len(logPrefix)-len(logSuffix))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(encodeFailedBody))
		return
	}
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(logPrefix)); err != nil {
		return
	}
	for i, b := range enc {
		if i > 0 {
			if _, err := w.Write([]byte{','}); err != nil {
				return
			}
		}
		if _, err := w.Write(b); err != nil {
			return
		}
	}
	_, _ = w.Write([]byte(logSuffix))
}

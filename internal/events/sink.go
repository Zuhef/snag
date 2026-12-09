package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
)

// fileSink appends events as JSON lines from its own goroutine. Producers
// enqueue without blocking; a full queue drops the event for the file.
type fileSink struct {
	f       *os.File
	q       chan Event
	done    chan struct{}
	dropped atomic.Uint64
	errors  atomic.Uint64
	werr    error // first write error; owned by the goroutine until done

	// bodyMax bounds the captured body bytes of queued events, including
	// the one being written; bodyQueued counts them.
	bodyMax    int64
	bodyQueued atomic.Int64
}

// openFileSink opens path for appending (created with mode 0600) and starts
// the writer goroutine. An existing regular file is narrowed to mode 0600
// so events are never left readable by other users. On Unix, path must
// not be a symbolic link and must be os.DevNull or a regular file owned
// by the current user with one hard link (see checkLogFile); FIFOs are
// refused without blocking.
func openFileSink(path string, queue int) (*fileSink, error) {
	f, fi, err := openLogFile(path)
	if err != nil {
		return nil, fmt.Errorf("events: open log file: %w", err)
	}
	if fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("events: restrict log file mode: %w", err)
		}
	}
	s := &fileSink{f: f, q: make(chan Event, queue), done: make(chan struct{}), bodyMax: MaxSinkBodyBytes}
	go s.run()
	return s, nil
}

// enqueue must be called with the bus lock held and before close. When the
// queued bodies would exceed bodyMax, the event is queued with its body
// replaced by a placeholder (see droppedBody); a body is always queued
// when no other body is waiting.
func (s *fileSink) enqueue(e Event) {
	sz := bodySize(e.Body)
	if sz > 0 {
		if q := s.bodyQueued.Load(); q > 0 && q+sz > s.bodyMax {
			e.Body, sz = droppedBody(), 0
		}
	}
	select {
	case s.q <- e:
		s.bodyQueued.Add(sz)
	default:
		s.dropped.Add(1)
	}
}

func (s *fileSink) run() {
	defer close(s.done)
	w := bufio.NewWriterSize(s.f, 64<<10)
	var line []byte
	for e := range s.q {
		var err error
		line, err = appendJSONLine(line[:0], &e)
		if err == nil {
			_, err = w.Write(line)
		}
		if err == nil && len(s.q) == 0 {
			err = w.Flush()
		}
		s.bodyQueued.Add(-bodySize(e.Body))
		if err != nil {
			s.fail(err)
			// A failed bufio.Writer keeps returning the error; start a
			// fresh one so a transient failure (disk full) can recover.
			w = bufio.NewWriterSize(s.f, 64<<10)
		}
	}
	if err := w.Flush(); err != nil {
		s.fail(err)
	}
}

func (s *fileSink) fail(err error) {
	s.errors.Add(1)
	if s.werr == nil {
		s.werr = err
	}
}

func appendJSONLine(dst []byte, e *Event) ([]byte, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return dst, err
	}
	dst = append(dst, b...)
	return append(dst, '\n'), nil
}

// close stops accepting events (the bus guarantees no enqueue follows),
// waits for the writer to drain and flush, then closes the file. It
// returns the first write error, if any, joined with the close error.
func (s *fileSink) close() error {
	close(s.q)
	<-s.done
	var errs []error
	if s.werr != nil {
		errs = append(errs, fmt.Errorf("events: write log file: %w", s.werr))
	}
	if err := s.f.Close(); err != nil {
		errs = append(errs, fmt.Errorf("events: close log file: %w", err))
	}
	return errors.Join(errs...)
}

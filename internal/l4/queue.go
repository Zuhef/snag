package l4

import (
	"io"
	"sync"
	"time"
)

// Buffer size classes. Reads are done into chunk-sized buffers; small reads
// are copied into a smaller class so that many tiny in-flight chunks (for
// example keystrokes under high latency) do not pin 32 KiB each.
var sizeClasses = [...]int{512, 4 << 10, chunkSize}

var bufPools [len(sizeClasses)]sync.Pool

func init() {
	for i, size := range sizeClasses {
		bufPools[i].New = func() any {
			b := make([]byte, size)
			return &b
		}
	}
}

// getBuf returns a pooled buffer with capacity for at least n bytes
// (at most one chunk).
func getBuf(n int) *[]byte {
	for i, size := range sizeClasses {
		if n <= size {
			b := bufPools[i].Get().(*[]byte)
			*b = (*b)[:size]
			return b
		}
	}
	b := bufPools[len(sizeClasses)-1].Get().(*[]byte)
	*b = (*b)[:chunkSize]
	return b
}

// putBuf returns b to its pool; buffers of foreign sizes are dropped.
func putBuf(b *[]byte) {
	if b == nil {
		return
	}
	for i, size := range sizeClasses {
		if cap(*b) == size {
			*b = (*b)[:size]
			bufPools[i].Put(b)
			return
		}
	}
}

// itemOverhead approximates the bookkeeping memory of one queued item; it
// is charged against the queue budget in addition to the buffer.
const itemOverhead = 64

func itemCost(it item) int64 {
	return int64(cap(*it.buf)) + itemOverhead
}

// queue is a FIFO of chunks bounded by memory rather than item count, with
// one producer and one consumer.
type queue struct {
	mu     sync.Mutex
	items  []item
	head   int
	bytes  int64
	budget int64
	eof    bool
	eofAt  time.Time // release time of the end of stream; zero means immediately

	notEmpty chan struct{} // signalled after push and close
	notFull  chan struct{} // signalled after pop
}

func newQueue(budget int64) *queue {
	return &queue{
		budget:   budget,
		notEmpty: make(chan struct{}, 1),
		notFull:  make(chan struct{}, 1),
	}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// push appends it, waiting while the queue is over budget. An item is
// always accepted into an empty queue, whatever its size.
func (q *queue) push(it item, st stops) error {
	cost := itemCost(it)
	for {
		// Refuse new data once the connection is over, even if there is
		// room, so writers learn about the end promptly.
		if err := st.check(); err != nil {
			return err
		}
		q.mu.Lock()
		if q.bytes == 0 || q.bytes+cost <= q.budget {
			q.items = append(q.items, it)
			q.bytes += cost
			q.mu.Unlock()
			signal(q.notEmpty)
			return nil
		}
		q.mu.Unlock()
		select {
		case <-q.notFull:
		case <-st.done:
			return errStopped
		case <-st.closed:
			return errLocalClosed
		case <-st.dl:
			return deadlineErr()
		}
	}
}

// tryPop removes the head item if there is one. It returns io.EOF when the
// queue is empty and closed; the returned item then carries only the release
// time of the end of stream.
func (q *queue) tryPop() (item, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head < len(q.items) {
		it := q.items[q.head]
		q.items[q.head] = item{}
		q.head++
		switch {
		case q.head == len(q.items):
			q.items = q.items[:0]
			q.head = 0
		case q.head >= 64 && q.head*2 >= len(q.items):
			n := copy(q.items, q.items[q.head:])
			clear(q.items[n:])
			q.items = q.items[:n]
			q.head = 0
		}
		q.bytes -= itemCost(it)
		signal(q.notFull)
		return it, true, nil
	}
	if q.eof {
		return item{at: q.eofAt}, false, io.EOF
	}
	return item{}, false, nil
}

// pop waits for the head item. It returns io.EOF after the producer closed
// the queue and every item was popped, together with an item whose at field
// is the release time of the end of stream.
func (q *queue) pop(st stops) (item, error) {
	for {
		it, ok, err := q.tryPop()
		if ok || err != nil {
			return it, err
		}
		select {
		case <-q.notEmpty:
		case <-st.done:
			return item{}, errStopped
		case <-st.closed:
			return item{}, errLocalClosed
		case <-st.dl:
			return item{}, deadlineErr()
		}
	}
}

// close marks the end of the stream, to be released at at; items already
// pushed stay poppable.
func (q *queue) close(at time.Time) {
	q.mu.Lock()
	if !q.eof {
		q.eof = true
		q.eofAt = at
	}
	q.mu.Unlock()
	signal(q.notEmpty)
}

// drain returns every queued buffer to the pool.
func (q *queue) drain() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := q.head; i < len(q.items); i++ {
		putBuf(q.items[i].buf)
	}
	clear(q.items)
	q.items = q.items[:0]
	q.head = 0
	q.bytes = 0
}

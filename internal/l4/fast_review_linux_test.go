package l4

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// sockQueue returns the bytes in the receive queue (req TIOCINQ) or the
// send queue (req TIOCOUTQ) of c.
func sockQueue(t *testing.T, c net.Conn, req uintptr) int64 {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int32
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(&n)))
	}); err != nil || errno != 0 {
		t.Fatalf("ioctl: %v %v", err, errno)
	}
	return int64(n)
}

// TestPipeLimitWhileClientSlowBulk adds a data limit while a bulk download
// is blocked on a client that does not read. The bytes forwarded so far
// are what the kernel holds between the proxy and the client (the
// client's receive queue plus the proxy's send queue). Past a limit just
// above that, at most the rest of the one write in progress may arrive,
// at most one chunk on the queued path; a relay that moves larger
// unchecked batches (a splice of up to 1 MiB) fails this, though not in
// every round, hence several rounds.
func TestPipeLimitWhileClientSlowBulk(t *testing.T) {
	for range 4 {
		limitWhileClientSlowBulk(t)
	}
}

func limitWhileClientSlowBulk(t *testing.T) {
	live := NewLive(Params{})
	chunk := make([]byte, 64<<10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pl, ul := listen(t), listen(t)
	defer pl.Close()
	defer ul.Close()
	go func() {
		c, err := ul.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	proxySide := make(chan net.Conn, 1)
	res := make(chan pipeResult, 1)
	go func() {
		c, err := pl.Accept()
		if err != nil {
			res <- pipeResult{err: err}
			return
		}
		u, err := net.Dial("tcp", ul.Addr().String())
		if err != nil {
			c.Close()
			res <- pipeResult{err: err}
			return
		}
		proxySide <- c
		st, err := Pipe(ctx, c, u, live, Options{})
		res <- pipeResult{stats: st, err: err}
	}()
	cl, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ps := <-proxySide

	forwarded := func() int64 {
		return sockQueue(t, cl, syscall.TIOCINQ) + sockQueue(t, ps, syscall.TIOCOUTQ)
	}
	deadline := time.Now().Add(15 * time.Second)
	last, since := int64(-1), time.Now()
	for {
		cur := forwarded()
		if cur != last {
			last, since = cur, time.Now()
		} else if cur > 0 && time.Since(since) >= 300*time.Millisecond {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay did not block: %d bytes forwarded", cur)
		}
		time.Sleep(time.Millisecond)
	}
	limit := last + 1
	live.Set(Params{Down: DirParams{LimitBytes: limit}})
	_ = cl.SetReadDeadline(time.Now().Add(30 * time.Second))
	n, _ := io.Copy(io.Discard, cl)
	var r pipeResult
	select {
	case r = <-res:
	case <-time.After(10 * time.Second):
		t.Fatal("Pipe did not return")
	}
	if r.stats.End != EndLimit {
		t.Fatalf("result = %v, %+v; want the data limit", r.err, r.stats)
	}
	if over := n - limit; over > chunkSize {
		t.Fatalf("client received %d bytes past the limit (the write in progress may pass, at most %d)", over, chunkSize)
	}
	t.Logf("limit %d, client read %d", limit, n)
}

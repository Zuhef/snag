package l4

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// TestPipeFastPathUpstreamResetAfterBulk checks that an upstream that
// resets the connection after bulk traffic ends the relay with an error,
// as on the queued path, rather than with a clean half-close.
func TestPipeFastPathUpstreamResetAfterBulk(t *testing.T) {
	const piece = 64 << 10
	const pieces = 32
	for i := range 5 {
		readAll := make(chan struct{})
		h := newHarness(t, Static{}, Options{}, func(c net.Conn) {
			buf := make([]byte, piece)
			for range pieces {
				if _, err := c.Write(buf); err != nil {
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
			<-readAll
			time.Sleep(20 * time.Millisecond) // the proxy is waiting for more
			_ = c.(*net.TCPConn).SetLinger(0)
		})
		c := h.dial()
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, piece*pieces)); err != nil {
			t.Fatal(err)
		}
		close(readAll)
		r := h.result()
		if r.stats.End != EndError || r.err == nil {
			t.Fatalf("run %d: upstream reset ended the relay with %q, err %v; want %q with the reset error", i, r.stats.End, r.err, EndError)
		}
		if !errors.Is(r.err, syscall.ECONNRESET) {
			t.Fatalf("run %d: err = %v, want ECONNRESET", i, r.err)
		}
	}
}

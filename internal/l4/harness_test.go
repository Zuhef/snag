package l4

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type pipeResult struct {
	stats Stats
	err   error
}

// harness runs a Pipe proxy in front of an upstream handler, both on
// loopback listeners.
type harness struct {
	t       *testing.T
	proxyLn net.Listener
	upLn    net.Listener
	results chan pipeResult
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return ln
}

func newHarness(t *testing.T, src ParamsSource, opts Options, upstream func(net.Conn)) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{
		t:       t,
		proxyLn: listen(t),
		upLn:    listen(t),
		results: make(chan pipeResult, 512),
		ctx:     ctx,
		cancel:  cancel,
	}
	h.wg.Add(2)
	go func() {
		defer h.wg.Done()
		for {
			c, err := h.upLn.Accept()
			if err != nil {
				return
			}
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				defer c.Close()
				upstream(c)
			}()
		}
	}()
	go func() {
		defer h.wg.Done()
		for {
			c, err := h.proxyLn.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", h.upLn.Addr().String())
			if err != nil {
				c.Close()
				h.results <- pipeResult{err: err}
				continue
			}
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				st, err := Pipe(ctx, c, u, src, opts)
				h.results <- pipeResult{stats: st, err: err}
			}()
		}
	}()
	t.Cleanup(h.close)
	return h
}

func (h *harness) close() {
	h.proxyLn.Close()
	h.upLn.Close()
	h.cancel()
	h.wg.Wait()
}

func (h *harness) dial() *net.TCPConn {
	h.t.Helper()
	c, err := net.Dial("tcp", h.proxyLn.Addr().String())
	if err != nil {
		h.t.Fatalf("dial proxy: %v", err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

func (h *harness) result() pipeResult {
	h.t.Helper()
	select {
	case r := <-h.results:
		return r
	case <-time.After(10 * time.Second):
		h.t.Fatal("timed out waiting for Pipe to return")
		return pipeResult{}
	}
}

// echo copies everything back and half-closes.
func echo(c net.Conn) {
	_, _ = io.Copy(c, c)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// rtt sends one byte and waits for its echo.
func rtt(t *testing.T, c net.Conn) time.Duration {
	t.Helper()
	b := []byte{'x'}
	start := time.Now()
	if _, err := c.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	return time.Since(start)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

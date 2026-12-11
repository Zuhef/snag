package mysqltest

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// echoOnce accepts one connection, reads it to EOF, then answers and
// closes, so the reply crosses a half-closed relay.
func echoOnce(t *testing.T, reply []byte) (addr string, got chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got = make(chan []byte, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		c.Write(reply)
		got <- b
	}()
	return ln.Addr().String(), got
}

func TestRecorderHalfCloseAndCapture(t *testing.T) {
	addr, got := echoOnce(t, []byte("pong"))
	rec, err := NewRecorder(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	c, err := net.Dial("tcp", rec.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	c.(*net.TCPConn).CloseWrite()
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "pong" {
		t.Fatalf("reply %q %v", reply, err)
	}
	if b := <-got; string(b) != "ping" {
		t.Fatalf("upstream got %q", b)
	}
	rec.Close()
	caps := rec.Captures()
	if len(caps) != 1 || string(caps[0].ClientToServer) != "ping" || string(caps[0].ServerToClient) != "pong" || caps[0].Truncated {
		t.Fatalf("captures %+v", caps)
	}
}

func TestRecorderCaptureLimit(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 100)
	addr, got := echoOnce(t, big)
	rec, err := newRecorder(addr, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	c, err := net.Dial("tcp", rec.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).CloseWrite()
	// Relaying continues past the limit; only the capture stops.
	if reply, _ := io.ReadAll(c); !bytes.Equal(reply, big) {
		t.Fatalf("relayed %d bytes", len(reply))
	}
	<-got
	rec.Close()
	caps := rec.Captures()
	if len(caps) != 1 || len(caps[0].ServerToClient) != 10 || !caps[0].Truncated {
		t.Fatalf("captured %d bytes, truncated %v", len(caps[0].ServerToClient), caps[0].Truncated)
	}
}

func TestRecorderUpstreamDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	rec, err := NewRecorder(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	c, err := net.Dial("tcp", rec.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("got %q", b)
	}
}

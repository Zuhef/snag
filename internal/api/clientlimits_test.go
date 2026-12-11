package api

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/zuhef/snag/pkg/client"
)

// remoteTokenOK is the server's rule for a token with AllowRemote.
func remoteTokenOK(tok string) bool {
	return checkToken(tok) == nil && len(tok) >= MinRemoteTokenLen
}

// The Go client's remote token check matches what the server accepts with
// AllowRemote: the same limits and the same characters.
func TestClientRemoteTokenRuleMatchesServer(t *testing.T) {
	if client.MinRemoteTokenBytes != MinRemoteTokenLen || client.MaxServerTokenBytes != MaxTokenLen {
		t.Fatalf("client limits %d..%d, server %d..%d",
			client.MinRemoteTokenBytes, client.MaxServerTokenBytes, MinRemoteTokenLen, MaxTokenLen)
	}
	for b := 0; b < 256; b++ {
		tok := strings.Repeat("a", 16) + string([]byte{byte(b)}) + strings.Repeat("a", 15)
		if got, want := client.CheckRemoteToken(tok) == nil, remoteTokenOK(tok); got != want {
			t.Errorf("byte %#02x: client accepts %v, server %v", b, got, want)
		}
	}
	for _, n := range []int{0, 1, MinTokenLen, MinRemoteTokenLen - 1, MinRemoteTokenLen, MaxTokenLen, MaxTokenLen + 1} {
		tok := strings.Repeat("a", n)
		if got, want := client.CheckRemoteToken(tok) == nil, remoteTokenOK(tok); got != want {
			t.Errorf("length %d: client accepts %v, server %v", n, got, want)
		}
	}
}

// FuzzHostHeader: a Host value the Go client accepts is one the API
// accepts on that port without AllowRemote, and a value the API accepts on
// a port it can listen on is one the client accepts. The only form the
// client refuses that the API takes is a Host without a port (port 80).
func FuzzHostHeader(f *testing.F) {
	for _, s := range []string{
		"127.0.0.1:8475", "localhost:1", "[::1]:65535", "LocalHost:80", "127.0.0.1", "localhost", "[::1]",
		":8475", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:08475", "127.0.0.1:+1", "127.0.0.1:1x",
		"[127.0.0.1]:1", "[localhost]:1", "::1:1", "[::1%25eth0]:1", "example.com:1", "10.0.0.1:1",
		"127.0.0.2:1", "0:0:0:0:0:0:0:1", "[0:0:0:0:0:0:0:1]:1", "localhost.:1", " 127.0.0.1:1", "127.0.0.1:1\r\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		c, err := client.New("http://127.0.0.1:1", strings.Repeat("t", MinRemoteTokenLen), client.WithHostHeader(v))
		accepted := err == nil
		if accepted {
			c.Close()
		}
		_, p, err := net.SplitHostPort(v)
		if err != nil {
			if accepted {
				t.Fatalf("client accepted %q without a port", v)
			}
			return
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			// No listener has this port string.
			if accepted {
				t.Fatalf("client accepted %q with port %q", v, p)
			}
			return
		}
		s := &Server{port: p}
		if got := s.hostAllowed(v); got != accepted {
			t.Fatalf("Host %q: client accepts %v, API allows %v", v, accepted, got)
		}
	})
}

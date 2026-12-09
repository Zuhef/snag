package proxy

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/events"
	"github.com/zuhef/snag/internal/rules"
)

// echoBulk sends n random bytes through an echo connection and checks that
// they come back unchanged.
func echoBulk(t *testing.T, c net.Conn, n int, seed uint64) {
	t.Helper()
	payload := make([]byte, n)
	rng := rand.New(rand.NewPCG(seed, 1))
	for i := range payload {
		payload[i] = byte(rng.Uint32())
	}
	werr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		werr <- err
	}()
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed bytes differ")
	}
}

// TestTCPRuleAppliesAfterBulkTraffic checks the conn-phase live semantics
// (the adapter connection contract) on a tcp connection after unshaped traffic, bulk (the
// l4 queued path) and 1-byte round trips (the l4 fast path): a rule added
// afterwards slows the open connection down, a data limit counts the
// bytes that passed before it was added, and conn_close reports every
// byte.
func TestTCPRuleAppliesAfterBulkTraffic(t *testing.T) {
	checkGoroutines(t)
	e := newEnv(t, nil)
	spec := tcpSpec("p", echoServer(t))
	specs := []rules.ProxySpec{spec}
	e.setRules(specs, "")
	addr := e.start(spec)
	c := dial(t, addr)

	const bulk = 4 << 20
	echoBulk(t, c, bulk, 1)
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("unshaped rtt %v", d)
	}
	e.setRules(specs, `  - {name: lag, proxy: p, actions: [{latency: {ms: 150}}]}`+"\n")
	if d := rtt(t, c); d < 290*time.Millisecond {
		t.Fatalf("rtt with 150ms each way = %v", d)
	}
	e.setRules(specs, "")
	echoBulk(t, c, bulk, 2)
	if d := rtt(t, c); d > 400*time.Millisecond {
		t.Fatalf("rtt after deleting the rule = %v", d)
	}

	// Down so far: 2*bulk+3 bytes. A limit 100 bytes above that lets at
	// most 100 bytes of the next transfer through.
	sent := int64(2*bulk + 3)
	e.setRules(specs, `  - {name: cut, proxy: p, actions: [{limit_data: {bytes: `+strconv.FormatInt(sent+100, 10)+`, direction: down}}]}`+"\n")
	go func() { _, _ = c.Write(make([]byte, 1<<20)) }()
	n, _ := io.Copy(io.Discard, c)
	if n > 100 {
		t.Fatalf("echoed %d bytes after the limit was added, want at most 100", n)
	}
	waitFor(t, "conn_close", func() bool { return len(e.rec.kind(events.KindConnClose)) == 1 })
	cl := e.rec.kind(events.KindConnClose)[0]
	if cl.Detail != "end=limit" || cl.Bytes < 2*sent+100 {
		t.Fatalf("conn_close = %q with %d bytes, want end=limit and at least %d", cl.Detail, cl.Bytes, 2*sent+100)
	}
}

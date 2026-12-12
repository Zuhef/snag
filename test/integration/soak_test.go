//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

// procSample is a resource snapshot of a process, read from /proc.
type procSample struct {
	Label   string
	Threads int
	FDs     int
	RSSKiB  int
	Active  float64 // snag_connections_active summed over proxies; -1 = not read
}

func (s procSample) String() string {
	str := fmt.Sprintf("%-8s threads=%d fds=%d rss=%.1fMiB", s.Label, s.Threads, s.FDs, float64(s.RSSKiB)/1024)
	if s.Active >= 0 {
		str += fmt.Sprintf(" active_conns=%g", s.Active)
	}
	return str
}

// sampleProc is readProc that fails the test on error. Call it only from
// the test goroutine.
func sampleProc(t testing.TB, pid int, label string) procSample {
	t.Helper()
	s, err := readProc(pid, label)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// readProc reads Threads and VmRSS from /proc/PID/status and counts
// /proc/PID/fd.
func readProc(pid int, label string) (procSample, error) {
	s := procSample{Label: label}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return s, fmt.Errorf("read /proc status: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		switch k {
		case "Threads":
			s.Threads, _ = strconv.Atoi(f[0])
		case "VmRSS":
			s.RSSKiB, _ = strconv.Atoi(f[0])
		}
	}
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return s, fmt.Errorf("read /proc fd: %w", err)
	}
	s.FDs = len(ents)
	return s, nil
}

// activeConns sums snag_connections_active from /metrics.
func activeConns(t testing.TB, p *snagProc) float64 {
	t.Helper()
	b, err := p.Client.Metrics(ctxFor(t, 10*time.Second))
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	return sumMetric(b, "snag_connections_active")
}

// sumMetric sums every sample of a metric family in Prometheus text.
func sumMetric(text []byte, name string) float64 {
	var sum float64
	sc := bufio.NewScanner(bytes.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, name) {
			continue
		}
		rest := line[len(name):]
		if rest == "" || (rest[0] != '{' && rest[0] != ' ') {
			continue
		}
		f := strings.Fields(line)
		v, err := strconv.ParseFloat(f[len(f)-1], 64)
		if err == nil {
			sum += v
		}
	}
	return sum
}

// soakCounters counts what the traffic workers saw.
type soakCounters struct {
	httpOK, httpFault, httpErr atomic.Int64
	tcpOK, tcpErr              atomic.Int64
	// tcpErrUnexpected counts TCP errors that raw-reset cannot explain:
	// dial failures, and errors while the rule was off (with a grace
	// period after it was switched off).
	tcpErrUnexpected     atomic.Int64
	resetOn              atomic.Bool
	resetGraceUntil      atomic.Int64 // unix nanoseconds
	pgOK, pgFault, pgErr atomic.Int64
	redisOK, redisFault  atomic.Int64
	redisErr             atomic.Int64
	mysqlOK, mysqlFault  atomic.Int64
	mysqlErr             atomic.Int64
}

func (c *soakCounters) String() string {
	return fmt.Sprintf("http ok=%d fault=%d err=%d | tcp echo ok=%d err=%d (unexplained by raw-reset %d) | pg ok=%d fault=%d err=%d | redis ok=%d fault=%d err=%d | mysql ok=%d fault=%d err=%d",
		c.httpOK.Load(), c.httpFault.Load(), c.httpErr.Load(), c.tcpOK.Load(), c.tcpErr.Load(), c.tcpErrUnexpected.Load(),
		c.pgOK.Load(), c.pgFault.Load(), c.pgErr.Load(), c.redisOK.Load(), c.redisFault.Load(), c.redisErr.Load(),
		c.mysqlOK.Load(), c.mysqlFault.Load(), c.mysqlErr.Load())
}

// tcpError records a TCP echo error and whether raw-reset explains it.
func (c *soakCounters) tcpError(t *testing.T, err error) {
	c.tcpErr.Add(1)
	if c.resetOn.Load() || time.Now().UnixNano() < c.resetGraceUntil.Load() {
		return
	}
	if n := c.tcpErrUnexpected.Add(1); n <= 5 {
		t.Logf("tcp echo error while raw-reset was off: %v", err)
	}
}

// soakTraffic runs mixed HTTP, TCP, Postgres, Redis and MySQL traffic
// until ctx ends and closes every client connection before returning.
func soakTraffic(ctx context.Context, t *testing.T, snag *snagProc, pgCfg *pgx.ConnConfig, rd *redisServer, my *mysqlServer, cnt *soakCounters) {
	var wg sync.WaitGroup
	webAddr, rawAddr := snag.Addr("web"), snag.Addr("raw")
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8, DisableCompression: true}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ctx.Err() == nil; i++ {
				path := "/s"
				if i%5 == 0 {
					path = "/big?n=20000"
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+webAddr+path, nil)
				resp, err := hc.Do(req)
				if err != nil {
					if ctx.Err() == nil {
						cnt.httpErr.Add(1)
					}
					continue
				}
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				switch {
				case err != nil && ctx.Err() == nil:
					cnt.httpErr.Add(1)
				case resp.StatusCode == 200:
					cnt.httpOK.Add(1)
				default:
					cnt.httpFault.Add(1)
				}
			}
		}(w)
	}
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := bytes.Repeat([]byte("soak"), 256)
			buf := make([]byte, len(msg))
			for ctx.Err() == nil {
				d := net.Dialer{Timeout: 5 * time.Second}
				c, err := d.DialContext(ctx, "tcp", rawAddr)
				if err != nil {
					if ctx.Err() == nil {
						cnt.tcpErr.Add(1)
						if cnt.tcpErrUnexpected.Add(1) <= 5 {
							t.Logf("tcp dial: %v", err)
						}
					}
					continue
				}
				stop := context.AfterFunc(ctx, func() { c.Close() })
				for i := 0; i < 20 && ctx.Err() == nil; i++ {
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := c.Write(msg); err != nil {
						if ctx.Err() == nil {
							cnt.tcpError(t, err)
						}
						break
					}
					if _, err := io.ReadFull(c, buf); err != nil {
						if ctx.Err() == nil {
							cnt.tcpError(t, err)
						}
						break
					}
					if !bytes.Equal(buf, msg) {
						cnt.tcpError(t, fmt.Errorf("echo mismatch"))
						break
					}
					cnt.tcpOK.Add(1)
				}
				stop()
				c.Close()
			}
		}()
	}
	if pgCfg != nil {
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil {
					c, err := pgx.ConnectConfig(ctx, pgCfg)
					if err != nil {
						if ctx.Err() == nil {
							cnt.pgErr.Add(1)
						}
						time.Sleep(50 * time.Millisecond)
						continue
					}
					for i := 0; i < 50 && ctx.Err() == nil && !c.IsClosed(); i++ {
						var v int
						err := c.QueryRow(ctx, "SELECT $1::int AS snag_soak", i).Scan(&v)
						switch {
						case err == nil && v == i:
							cnt.pgOK.Add(1)
						case sqlState(err) == "40001":
							cnt.pgFault.Add(1)
						case ctx.Err() == nil:
							cnt.pgErr.Add(1)
						}
					}
					cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = c.Close(cctx)
					cancel()
				}
			}()
		}
	}
	if rd != nil {
		addr := snag.Addr("cache")
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for ctx.Err() == nil {
					soakRedisConn(ctx, t, addr, *rd, w, cnt)
				}
			}(w)
		}
	}
	if my != nil {
		addr := snag.Addr("sql")
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil {
					soakMySQLConn(ctx, t, addr, *my, cnt)
				}
			}()
		}
	}
	wg.Wait()
	tr.CloseIdleConnections()
}

// soakMySQLConn opens one connection to the mysql proxy and runs up to 50
// statements that select their own position; an answer is the row asked
// for or the injected deadlock, anything else counts as an error.
func soakMySQLConn(ctx context.Context, t *testing.T, addr string, srv mysqlServer, cnt *soakCounters) {
	fail := func(format string, a ...any) {
		if ctx.Err() == nil && cnt.mysqlErr.Add(1) <= 5 {
			t.Logf("mysql soak: "+format, a...)
		}
	}
	c, err := mysqltest.Dial(addr, mysqltest.Config{User: srv.user, Password: srv.pass})
	if err != nil {
		fail("login: %v", err)
		time.Sleep(50 * time.Millisecond)
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	for i := 0; i < 50 && ctx.Err() == nil; i++ {
		res, err := c.Query(fmt.Sprintf("SELECT %d AS snag_soak", i))
		var se *mysqltest.ServerError
		switch {
		case err == nil && len(res.Rows) == 1 && string(res.Rows[0]) == string(mysqltest.TextRow(strconv.Itoa(i))):
			cnt.mysqlOK.Add(1)
		case errors.As(err, &se) && se.Code == 1213 && se.State == "40001":
			cnt.mysqlFault.Add(1)
		case err != nil:
			fail("statement %d: %v", i, err)
			return
		default:
			fail("statement %d: rows %q", i, res.Rows)
			return
		}
	}
}

// soakRedisConn opens one connection to the redis proxy and sends
// pipelines of 60 mixed commands until ctx ends or 20 pipelines are done.
// Every reply is checked against what the rules can produce; ECHO replies
// carry their position, so a reply out of step counts as an error.
func soakRedisConn(ctx context.Context, t *testing.T, addr string, srv redisServer, w int, cnt *soakCounters) {
	fail := func(format string, a ...any) {
		if ctx.Err() == nil && cnt.redisErr.Add(1) <= 5 {
			t.Logf("redis soak: "+format, a...)
		}
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fail("dial: %v", err)
		time.Sleep(50 * time.Millisecond)
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	r := bufio.NewReader(c)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, respCmd("AUTH", srv.user, srv.pass)+respCmd("SELECT", redisTestDB)); err != nil {
		fail("login: %v", err)
		return
	}
	for i := 0; i < 2; i++ {
		if s, err := readFrame(r); err != nil || s != "+OK\r\n" {
			fail("login reply %q, %v", s, err)
			return
		}
	}
	key := fmt.Sprintf("snag-soak:%d:%d", os.Getpid(), w)
	for p := 0; p < 20 && ctx.Err() == nil; p++ {
		var req strings.Builder
		for i := 0; i < 10; i++ {
			req.WriteString(respCmd("SET", key, "v"))
			req.WriteString(respCmd("GET", key))
			req.WriteString(respCmd("ECHO", strconv.Itoa(p*100+i)))
			req.WriteString(respCmd("MULTI"))
			req.WriteString(respCmd("INCR", key+":n"))
			req.WriteString(respCmd("EXEC"))
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, req.String()); err != nil {
			fail("write: %v", err)
			return
		}
		for i := 0; i < 10; i++ {
			var got [6]string
			for j := range got {
				s, err := readFrame(r)
				if err != nil {
					fail("read: %v", err)
					return
				}
				got[j] = s
			}
			echo := strconv.Itoa(p*100 + i)
			faulted := false
			ok := got[0] == "+OK\r\n" && got[2] == "$"+strconv.Itoa(len(echo))+"\r\n"+echo+"\r\n" &&
				got[3] == "+OK\r\n" && got[4] == "+QUEUED\r\n"
			switch got[1] {
			case "$1\r\nv\r\n":
			case "$-1\r\n", "-LOADING Redis is loading the dataset in memory\r\n":
				faulted = true
			default:
				ok = false
			}
			switch {
			case got[5] == "*-1\r\n":
				faulted = true
			case !strings.HasPrefix(got[5], "*1\r\n:"):
				ok = false
			}
			switch {
			case !ok:
				fail("replies out of step: %q", got)
				return
			case faulted:
				cnt.redisFault.Add(1)
			default:
				cnt.redisOK.Add(1)
			}
		}
	}
}

// quiesce waits until snag reports no open client connection.
func quiesce(t *testing.T, snag *snagProc) float64 {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var a float64
	for time.Now().Before(deadline) {
		if a = activeConns(t, snag); a == 0 {
			// Let closed connections finish their teardown.
			time.Sleep(500 * time.Millisecond)
			return activeConns(t, snag)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return a
}

// TestSoak runs mixed traffic for SNAG_SOAK (a Go duration such as "2m")
// while rules toggle and sliders move every second, and checks that the
// snag process does not leak file descriptors, threads or memory.
func TestSoak(t *testing.T) {
	durStr := os.Getenv("SNAG_SOAK")
	if durStr == "" {
		t.Skip("set SNAG_SOAK to a duration (e.g. 2m) to run the soak test")
	}
	dur, err := time.ParseDuration(durStr)
	if err != nil || dur < 10*time.Second {
		t.Fatalf("SNAG_SOAK=%q: want a duration of at least 10s", durStr)
	}
	up := startHTTPUpstream(t)
	echo := startEcho(t)
	var pgCfg *pgx.ConnConfig
	pgProxy, pgRules := "", ""
	if dsn := os.Getenv("SNAG_TEST_PG_DSN"); dsn != "" {
		pgCfg, err = pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		pgProxy = yamlf("  - { name: db, protocol: pg, listen: \"127.0.0.1:0\", upstream: \"%s\" }\n",
			net.JoinHostPort(pgCfg.Host, strconv.Itoa(int(pgCfg.Port))))
		pgRules = `
  - name: db-err
    proxy: db
    match: { statement: snag_soak }
    trigger: { percent: 10 }
    actions:
      - pg_error: { preset: serialization_failure }
  - name: db-delay
    proxy: db
    trigger: { percent: 20 }
    actions:
      - pg_delay: { ms: 2 }
`
	} else {
		t.Log("SNAG_TEST_PG_DSN not set: soak runs without Postgres traffic")
	}
	var rd *redisServer
	redisProxy, redisRules := "", ""
	if os.Getenv("SNAG_TEST_REDIS_URL") != "" {
		srv := redisFromEnv(t)
		rd = &srv
		redisProxy = yamlf("  - { name: cache, protocol: redis, listen: \"127.0.0.1:0\", upstream: \"%s\" }\n", srv.addr)
		redisRules = `
  - name: redis-get-err
    proxy: cache
    match: { redis_command: get }
    trigger: { percent: 5 }
    actions:
      - redis_error: { preset: redis_loading }
  - name: redis-miss
    proxy: cache
    match: { redis_command: get }
    trigger: { percent: 5 }
    actions:
      - redis_miss
  - name: redis-abort
    proxy: cache
    match: { redis_command: exec }
    trigger: { percent: 10 }
    actions:
      - redis_watch_abort
  - name: redis-delay
    proxy: cache
    trigger: { percent: 10 }
    actions:
      - redis_delay: { ms: 1 }
`
	} else {
		t.Log("SNAG_TEST_REDIS_URL not set: soak runs without Redis traffic")
	}
	var my *mysqlServer
	mysqlProxy, mysqlRules := "", ""
	if os.Getenv("SNAG_TEST_MYSQL_DSN") != "" {
		srv := mysqlFromEnv(t, "mysqld")
		my = &srv
		mysqlProxy = yamlf("  - { name: sql, protocol: mysql, listen: \"127.0.0.1:0\", upstream: \"%s\" }\n", srv.addr)
		mysqlRules = `
  - name: mysql-err
    proxy: sql
    match: { statement: snag_soak }
    trigger: { percent: 10 }
    actions:
      - mysql_error: { preset: mysql_deadlock }
  - name: mysql-delay
    proxy: sql
    trigger: { percent: 10 }
    actions:
      - mysql_delay: { ms: 1 }
`
	} else {
		t.Log("SNAG_TEST_MYSQL_DSN not set: soak runs without MySQL traffic")
	}
	snag := startSnag(t, yamlf(`version: 1
seed: 2024
proxies:
  - { name: web, protocol: http, listen: "127.0.0.1:0", upstream: "%s" }
  - { name: raw, protocol: tcp, listen: "127.0.0.1:0", upstream: "%s" }
%s%s%srules:
  - name: web-delay
    proxy: web
    trigger: { percent: 20 }
    actions:
      - delay: { ms: 5 }
  - name: web-abort
    proxy: web
    trigger: { percent: 5 }
    actions:
      - abort: { status: 503 }
  - name: web-trunc
    proxy: web
    match: { path: "/big*" }
    trigger: { percent: 10 }
    actions:
      - truncate: { fraction: 0.5, fix_length: true }
  - name: raw-lat
    proxy: raw
    actions:
      - latency: { ms: 1 }
  - name: raw-reset
    proxy: raw
    enabled: false
    actions:
      - reset_peer: { after_ms: 200 }
%s%s%s`, up.Addr(), echo.Addr(), pgProxy, redisProxy, mysqlProxy, pgRules, redisRules, mysqlRules))
	if pgCfg != nil {
		host, port, _ := net.SplitHostPort(snag.Addr("db"))
		p, _ := strconv.Atoi(port)
		pgCfg.Host, pgCfg.Port = host, uint16(p)
		pgCfg.ConnectTimeout = 5 * time.Second
	}
	cnt := &soakCounters{}

	// Warm up, then take the baseline with no client connection open.
	warm, cancelWarm := context.WithTimeout(context.Background(), 10*time.Second)
	soakTraffic(warm, t, snag, pgCfg, rd, my, cnt)
	cancelWarm()
	if a := quiesce(t, snag); a != 0 {
		t.Fatalf("after warmup snag still reports %g active connections", a)
	}
	base := sampleProc(t, snag.PID, "baseline")
	base.Active = 0
	t.Log(base)
	baseG, _, _ := snagGauges(t, snag)

	// Main phase: traffic plus a controller that toggles rules and moves
	// sliders every second.
	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()
	var ctlWG sync.WaitGroup
	var patches, toggles, ctlErrs atomic.Int64
	var mid procSample
	ctlWG.Add(1)
	go func() {
		defer ctlWG.Done()
		rng := rand.New(rand.NewPCG(1, 2))
		toggleable := []string{"web-abort", "web-trunc", "raw-reset"}
		if pgCfg != nil {
			toggleable = append(toggleable, "db-err")
		}
		if rd != nil {
			toggleable = append(toggleable, "redis-get-err", "redis-abort")
		}
		if my != nil {
			toggleable = append(toggleable, "mysql-err")
		}
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		half := time.After(dur / 2)
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case <-half:
				var err error
				if mid, err = readProc(snag.PID, "middle"); err == nil {
					mid.Active = -1
				} else {
					ctlErrs.Add(1)
					t.Logf("middle sample: %v", err)
				}
				continue
			case <-tick.C:
			}
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			name := toggleable[i%len(toggleable)]
			var err error
			if (i/len(toggleable))%2 == 0 {
				_, err = snag.Client.DisableRule(cctx, name)
				if name == "raw-reset" && err == nil {
					// Connections that were already being reset may
					// still fail for a moment.
					cnt.resetGraceUntil.Store(time.Now().Add(2 * time.Second).UnixNano())
					cnt.resetOn.Store(false)
				}
			} else {
				if name == "raw-reset" {
					cnt.resetOn.Store(true)
				}
				_, err = snag.Client.EnableRule(cctx, name)
			}
			if err != nil {
				ctlErrs.Add(1)
				t.Logf("toggle %s: %v", name, err)
			} else {
				toggles.Add(1)
			}
			type slider struct{ rule, patch string }
			sliders := []slider{
				{"web-delay", fmt.Sprintf(`{"actions":[{"delay":{"ms":%d}}]}`, 1+rng.IntN(20))},
				{"raw-lat", fmt.Sprintf(`{"actions":[{"latency":{"ms":%d}}]}`, 1+rng.IntN(5))},
				{"web-abort", fmt.Sprintf(`{"trigger":{"percent":%d}}`, 1+rng.IntN(10))},
			}
			if rd != nil {
				sliders = append(sliders, slider{"redis-delay", fmt.Sprintf(`{"actions":[{"redis_delay":{"ms":%d}}]}`, 1+rng.IntN(3))})
			}
			if my != nil {
				sliders = append(sliders, slider{"mysql-delay", fmt.Sprintf(`{"actions":[{"mysql_delay":{"ms":%d}}]}`, 1+rng.IntN(3))})
			}
			for _, pt := range sliders {
				var patch map[string]any
				if err := json.Unmarshal([]byte(pt.patch), &patch); err != nil {
					t.Error(err)
					continue
				}
				if _, err := snag.Client.PatchRule(cctx, pt.rule, patch); err != nil {
					ctlErrs.Add(1)
					t.Logf("patch %s: %v", pt.rule, err)
				} else {
					patches.Add(1)
				}
			}
			ccancel()
		}
	}()
	soakTraffic(ctx, t, snag, pgCfg, rd, my, cnt)
	ctlWG.Wait()
	if mid.Label != "" {
		// Taken while traffic runs: open client connections hold fds, so
		// the bound is loose; it still catches runaway growth.
		t.Log(mid)
		if mid.FDs > base.FDs+256 {
			t.Errorf("middle: fd count %d (baseline %d) with at most ~16 client connections open", mid.FDs, base.FDs)
		}
		if mid.RSSKiB-base.RSSKiB > 128*1024 {
			t.Errorf("middle: RSS grew by %.1f MiB", float64(mid.RSSKiB-base.RSSKiB)/1024)
		}
	} else {
		t.Errorf("no middle sample was taken")
	}

	a := quiesce(t, snag)
	end := sampleProc(t, snag.PID, "end")
	end.Active = a
	t.Log(end)
	endG, _, _ := snagGauges(t, snag)
	t.Logf("goroutines: baseline %g, end %g", baseG, endG)
	if endG > baseG+8 {
		t.Errorf("goroutine count grew from %g to %g", baseG, endG)
	}
	t.Logf("traffic: %s", cnt)
	t.Logf("controller: %d toggles, %d slider PATCHes, %d errors", toggles.Load(), patches.Load(), ctlErrs.Load())

	if a != 0 {
		t.Errorf("snag reports %g active connections after all clients closed", a)
	}
	if ctlErrs.Load() != 0 {
		t.Errorf("%d control API calls failed", ctlErrs.Load())
	}
	if cnt.httpOK.Load() == 0 || cnt.tcpOK.Load() == 0 || (pgCfg != nil && cnt.pgOK.Load() == 0) {
		t.Errorf("a traffic class made no progress: %s", cnt)
	}
	if cnt.httpErr.Load() != 0 {
		t.Errorf("%d HTTP transport errors (faults are 503s and truncated bodies, never transport errors)", cnt.httpErr.Load())
	}
	if cnt.tcpErrUnexpected.Load() != 0 {
		t.Errorf("%d TCP echo errors happened while raw-reset was off (or were dial failures)", cnt.tcpErrUnexpected.Load())
	}
	if cnt.pgErr.Load() != 0 {
		t.Errorf("%d unexpected Postgres errors", cnt.pgErr.Load())
	}
	if rd != nil && (cnt.redisOK.Load() == 0 || cnt.redisFault.Load() == 0) {
		t.Errorf("Redis traffic made no progress or saw no fault: %s", cnt)
	}
	if cnt.redisErr.Load() != 0 {
		t.Errorf("%d unexpected Redis errors", cnt.redisErr.Load())
	}
	if my != nil && (cnt.mysqlOK.Load() == 0 || cnt.mysqlFault.Load() == 0) {
		t.Errorf("MySQL traffic made no progress or saw no fault: %s", cnt)
	}
	if cnt.mysqlErr.Load() != 0 {
		t.Errorf("%d unexpected MySQL errors", cnt.mysqlErr.Load())
	}
	if d := end.FDs - base.FDs; d > 4 {
		t.Errorf("fd count grew from %d to %d", base.FDs, end.FDs)
	}
	if d := end.Threads - base.Threads; d > 8 {
		t.Errorf("thread count grew from %d to %d", base.Threads, end.Threads)
	}
	if d := end.RSSKiB - base.RSSKiB; d > 64*1024 {
		t.Errorf("RSS grew by %.1f MiB (from %.1f to %.1f MiB)", float64(d)/1024, float64(base.RSSKiB)/1024, float64(end.RSSKiB)/1024)
	}
	// snag still answers.
	if _, err := snag.Client.State(ctxFor(t, 10*time.Second)); err != nil {
		t.Errorf("state after soak: %v", err)
	}
}

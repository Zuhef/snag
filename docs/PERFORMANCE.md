# snag performance: proxy overhead

> **Caveat: indicative only.** All numbers come from a shared 4-vCPU
> container. Other workloads ran at the same time. During the
> before/after runs below, a process outside snag (`bash -c 'while :; do
> :; done'`) kept one of the four vCPUs at about 98% for the whole session,
> and the 1-minute load average was between 3 and 8 (it is printed with
> every run). The load generator, the upstreams and snag also share the
> same vCPUs. The scenarios within one run are comparable, but single
> runs swing by a factor of two or more (see scenario (b) in the "before"
> runs). The before/after comparison therefore uses several interleaved
> runs and an in-process benchmark that alternates the two builds. The
> busy loop was still running during the review runs (section "Review of
> the TCP fast path"), with the load average between about 2 and 7. Re-run
> `scripts/bench.sh` on your own machine before you rely on any figure.

## Machine

| | |
|---|---|
| nproc | 4 |
| CPU (`/proc/cpuinfo` model name) | Intel(R) Xeon(R) Processor @ 2.10GHz |
| Memory | 15.7 GiB |
| Kernel | 6.18.44-fc-v1401 |
| Go | go1.27.5 linux/amd64 |
| Date | 2026-12-09 |

## How it was measured

### End to end: `scripts/bench.sh`

```sh
scripts/bench.sh
# which runs:
SNAG_BENCH=1 go test -tags integration -count=1 -timeout 30m \
  -run '^TestBenchOverhead$' -v ./test/integration/
```

`TestBenchOverhead` (in `test/integration/bench_test.go`) builds the real
`snag` binary and starts it with `snag up`. It then drives the binary
with a load generator written in Go. No external tools are used, and
neither the binary nor the test is built with `-race`. The script prints
the 1-minute load average before and after the run.

- **HTTP.** 16 closed-loop workers send `GET /bench` over keep-alive
  connections (`MaxConnsPerHost` 16). The upstream is a `net/http` server
  in the test process that answers with a 585-byte JSON body. Each
  scenario gets a 1 s warmup and is then measured for 10 s. Latency is
  timed per request on the client, from sending the request until the
  whole body has been read.
  - (a) Direct to the upstream.
  - (b) Through a snag `http` proxy with no rules.
  - (c) Through a snag `http` proxy with one rule that never fires
    (`match: {method: POST, path: /never/*}`, `trigger: {percent: 50}`,
    `abort`).
  - (extra) Through a snag `http` proxy with a rule that fires on every
    request (`set_headers` on the response).
- **TCP (d).** One-way download from an upstream that writes 256 KiB
  buffers as fast as it can. The client reads with 256 KiB buffers for
  10 s, over 1 stream and then over 4 parallel streams. Each stream count
  is measured direct and then through a snag `tcp` proxy with no rules.
  MB/s means 10^6 bytes per second, summed over the streams.

### Profiling harness: `internal/proxy/profile_test.go`

The benchmarks `BenchmarkOverheadHTTP` and `BenchmarkOverheadTCP` run the
real engine (events bus, proxy manager, HTTP adapter, as `snag up` wires
them) in the test process, with the same scenarios as (b) and (d). That
way the standard profiling flags apply:

```sh
go test -c -o proxy.test ./internal/proxy/
./proxy.test -test.run '^$' -test.bench 'OverheadHTTP/via' -test.benchtime 5s \
  -test.cpuprofile cpu.out -test.memprofile mem.out
./proxy.test -test.run '^$' -test.bench 'OverheadHTTP/via' -test.benchtime 5s \
  -test.mutexprofile mutex.out -test.blockprofile block.out
go tool pprof -tagfocus side=snag -top -cum proxy.test cpu.out
```

Every goroutine of the proxy carries the pprof label `side=snag` and
every upstream goroutine `side=upstream`, so `-tagfocus side=snag`
separates the proxy's CPU from the load generator's. Memory and mutex
profiles have no labels; there the proxy's frames are identified by
package. Mutex and block profiling were switched on only in a separate
run, because they slow everything down. The HTTP benchmark also reports
`upstream-conns`, the number of connections the upstream accepted during
the timed run.

## Why the proxy was slow: findings

The "before" profiles were taken from the tree as it was before this
work. The percentages are shares of all CPU samples of the process (load
generator included) unless marked otherwise.

### HTTP, no rules

1. **A 32 KiB buffer allocated for every response.** The HTTP adapter's
   `httputil.ReverseProxy` had no `BufferPool`. Without one, ReverseProxy
   allocates a fresh 32 KiB buffer to copy every response body. In the
   allocation profile, `ReverseProxy.copyBuffer` accounted for 3.26 GB of
   the 4.76 GB allocated (68.5%). The proxy's CPU profile showed the cost
   as GC work: `runtime.gcAssistAlloc` was 4.4% of all samples, and the
   allocation itself (`makeslice`) another 3.7%.
   **Fixed:** the adapter now passes a `sync.Pool`-backed `BufferPool`
   with the same 32 KiB buffers. The behaviour is the same; only the
   buffers are reused. With the fix, `gcAssistAlloc` is 0.8% of samples.
   `TestResponseCopyBufferReused` (`internal/adapters/httpx/perf_test.go`)
   measures the bytes allocated per proxied request (client, upstream and
   proxy in one process). Without the fix it measured 47,927 bytes per
   request (52,943 with `-race`); with it, 14,905 (about 28,000–29,000 with
   `-race`, where `sync.Pool` drops some buffers on purpose). The test
   fails above 40 KiB.
2. **Upstream `http.Transport` settings: not a cause.** The adapter
   already sets `MaxIdleConnsPerHost: 64` (not the default 2),
   `MaxIdleConns: 256`, `DisableCompression: true`, HTTP/1.1 only (it is
   an HTTP/1.1 proxy, so `ForceAttemptHTTP2` stays false) and a 10 s dial
   timeout. The evidence that connections are reused: during a timed
   `BenchmarkOverheadHTTP/via` run of 64,155 requests the upstream
   accepted 0 new connections (`upstream-conns`), so there is no
   connection churn and no TIME_WAIT build-up. In the mutex profile, about
   2.5 s of the 3.2 s total wait was in `net/http`'s
   `Transport.tryPutIdleConn` (the idle-pool mutex that `persistConn`'s
   read loop takes after each response). That is internal to `net/http`,
   and the profile also includes the load generator's own Transport.
   `events.(*Bus).Publish` accounted for 1.8% of the wait.
3. **snag's own per-request work is small.** After fix 1, these are the
   proxy's per-request steps as shares of all samples:
   `emitTerminal` (building the terminal event) 1.0%, `Bus.Publish` 0.8%,
   `modifyResponse` 0.5%, and the l4 parameter check
   (`(*session).refresh`, which reads the clock) 0.6%. In the proxy's
   CPU and allocation profiles there is no `regexp` frame, and the
   header redaction functions (`events.RedactHeaders`,
   `events.IsSensitiveHeader`) do not appear. The only `fmt` frame is `fmt.Fprintf` (0.8%), called by
   `net/http.(*Request).write` for the upstream request line. Rule
   evaluation is also cheap: the non-firing rule (c) is within
   run-to-run noise of (b). Each wrapped connection also has a control
   goroutine that wakes every 100 ms (`PollInterval`) to arm stall and
   reset timers; `(*session).control` does not appear in the HTTP or
   the TCP CPU profile.
4. **Each response is written to the client twice (kept).** The adapter
   uses `FlushInterval: -1`, so that streamed bodies (server-sent events
   and slow upstreams) reach the client as soon as they are written.
   With a negative interval, ReverseProxy also arms a zero-delay timer
   that flushes the response headers on their own. An instrumented run
   counted exactly 2.000 writes to the client connection per request with
   `-1`, and 1.000 with `FlushInterval: 0`. Setting it to 0 made the
   in-process benchmark about 10% faster (32.0–33.5 µs/op against
   35.9–36.8 µs/op, three interleaved pairs). It was not changed: with 0,
   the headers of a response whose body is slow, or delayed by
   `delay_body`, would wait for the first body bytes, and the adapter
   documents the immediate flush.
5. **The l4 wrapper on HTTP connections (kept).** Every client
   connection goes through `l4.WrapConn`, which adds a goroutine hop in
   each direction. An experiment that handed the raw connection to the
   adapter was 5–8% faster (39.6 µs/op against 41.4–43.1 µs/op).
   The wrapper stays. It is what lets a connection-phase rule added later
   (for example `profile: 3g`) slow down pooled connections that are
   already open (the adapter connection contract in internal/adapter). Inside it, `(*deadline).set` costs 1.8%
   of samples, because `http.Server` resets the read deadline several
   times per request.

### TCP, no rules

6. **Every byte was copied through user space twice, in 32 KiB pieces.**
   In the 4-stream profile, 93% of all CPU samples were system calls. The
   proxy accounted for 59% of all samples: `read` from the source
   socket 32% and `write` to the destination 22%. The l4 bookkeeping
   (queue, lanes, parameter checks) was about 4%. A first fix moved bulk
   data with `splice(2)`; in the same benchmark the proxy then accounted
   for 28% of all samples, almost all of it in `splice(2)`. That version
   was withdrawn in review because it changed fault behaviour (see
   "Review of the TCP fast path"). **What remains:** small messages skip
   the hand-over between goroutines (a 3x faster round trip); bulk data
   is copied as before, so this finding still describes the bulk path.
7. **Remaining TCP cost: a second loopback TCP hop.** System-wide CPU
   was sampled from `/proc/stat` during the in-process benchmarks (one of
   the 4 vCPUs was busy with the external loop throughout, which shows up
   as about 25% user time). The "after" rows were measured on the
   withdrawn splice build:

   | benchmark | MB/s | user | system | softirq | idle |
   |---|---:|---:|---:|---:|---:|
   | TCP 4 streams, direct | 9964 | 26.6% | 52.8% | 17.1% | 1.4% |
   | TCP 4 streams, via snag (after) | 4362 | 27.1% | 48.3% | 21.1% | 1.9% |
   | TCP 4 streams, via snag (before) | 3798 | 30.6% | 44.6% | 18.9% | 3.9% |
   | TCP 1 stream, direct | 3131 | 25.2% | 21.0% | 13.7% | 38.6% |
   | TCP 1 stream, via snag (after) | 3006 | 25.5% | 30.4% | 16.6% | 25.7% |

   With 4 streams the machine is saturated both direct and through snag.
   Through snag, every byte crosses the loopback TCP stack twice (source
   to snag, then snag to client), so the kernel does twice the TCP work
   per byte. Splice removed the user-space copies but not that work. With
   1 stream the CPUs are not saturated, and in this in-process benchmark
   snag kept 96% of the direct throughput (3006 against 3131 MB/s).
   The extra kernel work shows up as system time (21.0% to 30.4%) and
   softirq time (13.7% to 16.6%) for slightly less data.

## Review of the TCP fast path

The first version of the fast path (by the engineer who did the work
above) wrote every read directly and, on Linux, moved bulk data with
`splice(2)` once at least 16 KiB were waiting in the source socket
(`ioctl(TIOCINQ)`), up to 1 MiB per splice. An independent review found
two behaviour changes in it. Both were reproduced with a test that fails
on that build and passes on the tree from before the work (or, for the
second, against the bound the queued path guarantees):

1. **An upstream or client reset after bulk traffic became a clean
   half-close.** To decide whether to wait for more data before a splice,
   the probe peeked at the socket with `recv(MSG_PEEK|MSG_DONTWAIT)`. On a
   socket with a pending reset, that call returns `ECONNRESET` *and clears
   the error*, so the read that followed returned EOF. `Pipe` then
   half-closed the other side instead of ending with an error: the relay
   hung until the client closed it, and `conn_close` reported `end=eof`
   instead of `end=error`.
   `TestPipeFastPathUpstreamResetAfterBulk` (`internal/l4/fast_reset_test.go`)
   timed out after 10 s on that build ("timed out waiting for Pipe to
   return") and passes on the tree from before the work and on the final
   tree. `TestPipeFastPathClientResetAfterBulk` (the mirror case) failed
   on that build with `end=error` from a failed half-close instead of the
   reset error.
2. **A rule could wait behind up to 1 MiB of unshaped data.** On the
   queued path at most one write of one piece (at most one 32 KiB chunk)
   is in progress when a rule arrives; bandwidth, slicer, stall and
   `limit_data` apply to everything after it. A splice of up to 1 MiB
   blocks on a slow receiver and cannot be interrupted, so a stall or a
   data limit added meanwhile only applied after the whole splice.
   `TestPipeLimitWhileClientSlowBulk`
   (`internal/l4/fast_review_linux_test.go`) adds a limit just above the
   bytes forwarded so far (read from the kernel: the client's receive
   queue plus snag's send queue) while a bulk download is blocked on a
   client that does not read, and allows at most one chunk past it. On
   the splice build, 6 of 10 single rounds failed (33,738 and 33,791
   bytes past the limit; a later run saw 491,006), so the test runs four
   rounds. It passes on the
   tree from before the work and on the final tree (at most 32,201
   bytes past the limit in the review's runs). An earlier, bulk-driven
   form of `TestPipeFastPathLimitWhileClientSlow` measured 65,482 bytes
   on the splice build; its committed form drives paced messages and
   passes on the splice build too, so it is not the evidence for this
   defect.

Fixing the probe (a zero-timeout `ppoll(2)`, which does not clear the
error) repaired the first. For the second, splices bounded by the room in
the destination's send buffer (`SO_SNDBUF`/2 minus `SIOCOUTQ`, so a
splice never blocks on the receiver) were tried. The review then measured
the variants against the tree from before the work, in-process,
interleaved (`BenchmarkOverheadTCP`/`BenchmarkOverheadTCPEcho`, via
snag, `-test.benchtime 2s`, three rounds, load 2.9 to 4.2; MB/s, echo in
µs per 1-byte round trip):

| build | 1 stream | 4 streams | echo |
|---|---|---|---|
| before the work (queued path only) | 3133, 3296, 3378 | 4347, 4259, 4534 | 33.8, 33.5, 35.1 |
| splice up to 1 MiB (probe fixed) | 3085, 3299, 3162 | 4976, 4924, 4837 | 12.3, 12.0, 12.2 |
| splice bounded by send-buffer room | 2645, 2895, 2825 | 4610, 4594, 4775 | 11.9, 12.1, 11.7 |
| no splice; direct write for reads under 32 KiB (final) | 3336, 3308, 3434 | 4208, 4139, 4513 | 12.4, 12.1, 11.8 |

An earlier round with the 1 MiB cap lowered instead (same harness,
`-test.benchtime 3s`) gave 1948, 2027, 1667 MB/s with 1 stream at 64 KiB
and 4282, 4392, 4484 MB/s with 4 streams at 32 KiB, which is no better
than before the work. The 4-stream gain of splice exists only with large
splices, which is what breaks the rule bound; the bounded variant lost
about 15% with 1 stream. The final tree therefore has no splice: a read
that fills the 32 KiB buffer (bulk data) goes through the queue as
before, with one goroutine reading while the other writes, and a shorter
read (a message) is written directly. That keeps the 3x faster
small-message round trip, is level with the old tree for bulk, and
removes the probe code where the first defect was, and the pooled splice
pipes.

## What changed

- **`internal/adapters/httpx`:** `ReverseProxy.BufferPool` is a pool of
  32 KiB buffers (finding 1).
- **`internal/l4`: fast path of `Pipe`** (`fast.go`). It applies only
  when both connections are plain `*net.TCPConn`, and a direction takes it
  only while its `DirParams` are all zero and every chunk queued earlier
  in that direction has been delivered. Then a read that did not fill the
  32 KiB read buffer is written to the destination by the reading
  goroutine itself, without the queue and the hop to the writer
  goroutine. Reads that fill the buffer keep the queued path.

  The parameters are checked where the queued path checks them, after
  every read. A direct write is at most one chunk, like the one piece the
  queued path can have in progress, so a rule that starts shaping a
  direction (latency, bandwidth, slicer, stall, limit, corruption)
  applies to the next bytes, as before. An idle connection picks it up
  on its next byte, and the existing poll still arms stall and reset
  timers. Bytes that take the fast path are counted in the same `Stats`,
  so `conn_close` reports them. They also count toward `limit_data`,
  which counts from the start of the connection. A bandwidth cap set
  later starts from an empty bucket, as it does after unshaped traffic on
  the queued path. TLS upstreams, wrapped connections (`l4.WrapConn`,
  used by http/grpc/pg) and test fakes such as `net.Pipe` keep the queued
  path. Read and write errors end the relay as on the queued path. One
  timing difference: while a direct write waits for a slow receiver, the
  reading goroutine does not read ahead into the queue (up to 1 MiB), so
  an EOF or reset from the source is seen only when that write returns.
  The queued path behaves the same once its queue is full.
- **Tests added:** `internal/l4/fast_test.go` covers messages taking the
  fast path and bulk data keeping the queue, with byte-identical data and
  exact `Stats`. It also covers a data limit added while a stream is
  flowing after fast-path traffic (exactly the limit arrives in total),
  latency added after fast-path traffic, bandwidth after fast-path
  traffic, continuous toggling between shaped and unshaped parameters
  with byte-exact echo in both directions, and no fast path for
  `net.Pipe`. `internal/l4/fast_reset_test.go`,
  `internal/l4/fast_review_test.go` and
  `internal/l4/fast_review_linux_test.go` (added in review) cover a reset from
  either side after bulk traffic, cancelling the context while a direct
  write is blocked on a client that does not read (`Pipe` returns with
  `EndCanceled`), stall and `reset_peer` enabled on a connection idle in
  the fast path, and the bytes past a data limit added while the client
  is not reading (at most one chunk), for messages and for bulk data. `internal/proxy/fast_test.go`
  checks the adapter connection semantics end to end through the proxy manager
  on a tcp proxy after bulk and message traffic: a latency rule added
  later slows the open connection, deleting it restores it, a
  `limit_data` rule added later counts the earlier bytes, and
  `conn_close` reports them.
- **Measurement:** the profiling harness above. `scripts/bench.sh` now
  prints the load average before and after the run.

## Results

### Final tree (after review)

In-process, interleaved (`internal/proxy/profile_test.go`, a binary
built from the tree before this work against one built from the final
tree, `-test.benchtime 3s`, three rounds, load 6.40 to 5.36, so lower
absolute figures than the earlier runs below):

| benchmark | before | final |
|---|---|---|
| HTTP via snag, 16 workers (ns per request, lower is better) | 60874, 57769, 57291 | 42721, 41398, 40612 |
| TCP via snag, 1 stream (MB/s) | 2465, 2687, 2527 | 2125, 2370, 2690 |
| TCP via snag, 4 streams (MB/s) | 3214, 3452, 3753 | 3685, 3467, 3641 |
| TCP echo via snag, 1-byte round trip (ns, lower is better) | 43094, 43773, 40771 | 13855, 13709, 14199 |

HTTP is about 30% less time per request (about 40% more requests per
second), and the small-message round trip is 3x faster. The TCP bulk
rows overlap: 1 stream has the lowest and the highest single value on
the final side (median 2527 before, 2370 after), and 4 streams moves
within the spread of the old tree. A smaller harness that runs only
`l4.Pipe` (one stream, 256 KiB reads, 3 s, four interleaved rounds, load
about 4.6) gave 2733, 2668, 2664, 2512 MB/s before and 2769, 2812, 2683,
2607 MB/s with the final fast path; there, bulk took the fast path for 3
and 36 writes in two 3-second runs of about 9 GB each, so bulk data runs
the old code path. A small 1-stream loss is therefore not expected, but
the end-to-end figures below do not rule one out.

`scripts/bench.sh`, two interleaved pairs (before = copy of the tree
before this work with its own `scripts/bench.sh`; the load rose during
the session):

| run | load | (a) direct | (b) no rules | (b) p50 | (b) p99 | (c) non-firing | (extra) set_headers |
|---|---|---:|---:|---:|---:|---:|---:|
| before R1 | 4.47 → 6.57 | 76880 | 15600 | 0.740 | 4.644 | 15435 | 14860 |
| final R1 | 6.57 → 7.05 | 76638 | 21500 | 0.566 | 3.696 | 21086 | 20111 |
| before R2 | 7.05 → 7.17 | 73557 | 14799 | 0.771 | 4.955 | 15341 | 13453 |
| final R2 | 7.17 → 7.21 | 69598 | 18000 | 0.673 | 4.343 | 18525 | 18744 |

| run | 1 stream direct | 1 stream via | via/direct | 4 streams direct | 4 streams via | via/direct |
|---|---:|---:|---:|---:|---:|---:|
| before R1 | 3157 | 2136 | 67.7% | 10532 | 3793 | 36.0% |
| final R1 | 3189 | 2194 | 68.8% | 9880 | 3667 | 37.1% |
| before R2 | 2933 | 2035 | 69.4% | 8484 | 3337 | 39.3% |
| final R2 | 3034 | 1858 | 61.2% | 8525 | 3027 | 35.5% |

(b) went from 15600 and 14799 req/s to 21500 and 18000 req/s (about 38%
and 22% more; the second pair ran at the highest load of the session),
p50 from 0.74 and 0.77 ms to 0.57 and 0.67 ms, p99 from 4.6 and 5.0 ms to
3.7 and 4.3 ms. That is in line with the HTTP figures of the work below
(22549 and 22465 req/s at load 5.7 to 6.7). With 4 streams TCP via snag
is level with the old tree (via/direct 36.0% and 39.3% before, 37.1% and
35.5% after); the 4-stream gain reported below came from splice, which
was withdrawn. With 1 stream the first pair is level (2136 against 2194
MB/s, 67.7% against 68.8% of direct) and the second, at the highest load
of the session, is lower (2035 against 1858 MB/s, 69.4% against 61.2%).
That is open: it is not confirmed by the in-process runs above, but it
is not ruled out either.

### Before review (splice build, superseded)

The "after" figures in the following subsections, up to "Earlier
measurements", were measured on the first version of the fast path, with
splice. The HTTP figures still apply (the HTTP change is the same); the
TCP figures do not describe the final tree. "Earlier measurements" is
the tree from before this work.

#### In-process benchmark, interleaved (splice build)

Two test binaries were run alternately: one built from the tree before
this work, one from the splice build (its final version). The values are
per run, three interleaved pairs, `-test.benchtime 3s`. The 1-minute
load average went from 1.70 to 4.22 during the run.
`BenchmarkOverheadTCPEcho` measures the round trip of a 1-byte message
over one connection (direct: 5.8–6.0 µs in both binaries).

| benchmark | before | after |
|---|---|---|
| HTTP via snag, 16 workers (ns per request, lower is better) | 50126, 49951, 50278 | 33664, 34117, 35789 |
| TCP via snag, 4 streams (MB/s) | 4099, 4069, 3967 | 5020, 4652, 4604 |
| TCP via snag, 1 stream (MB/s) | 3543, 3296, 3042 | 3165, 2980, 3070 |
| TCP echo via snag, 1-byte round trip (ns, lower is better) | 37494, 37598, 38444 | 12064, 12501, 12297 |

That is about 45% more HTTP requests per second, about 14–18% more TCP
throughput with 4 streams (by median and by mean), and a 3x faster
small-message round trip (the reader writes directly, without the hop
to the writer goroutine). With 1 stream there is no gain. In-process,
the "after" median is lower in both interleaved runs: 3296 against
3070 MB/s (7% lower) in this one, 3176 against 3078 MB/s (3% lower) in
the next one. The splice-build `scripts/bench.sh` pairs below show no
loss with 1 stream (2141 and 2215 MB/s before, 2348 and 2204 after), so
this may be noise, but a small 1-stream regression in-process is not
ruled out.

A second interleaved run (load not recorded) added a third binary, the
splice build with splice switched off (`spliceSupported = false`; every
read, bulk included, then written directly), to see what splice
contributes on top of the direct write:

| benchmark | before | after | after, no splice |
|---|---|---|---|
| TCP via snag, 1 stream (MB/s) | 2890, 3237, 3176 | 3023, 3078, 3150 | 2291, 2249, 2424 |
| TCP via snag, 4 streams (MB/s) | 4039, 4016, 4090 | 4630, 4594, 4898 | 4215, 4180, 4949 |
| TCP echo via snag (ns) | 37229, 37669, 34648 | 12561, 12532, 11699 | 12281, 12029, 12055 |

Without splice the direct write alone loses about a quarter of the
1-stream throughput (the reader then copies every byte itself in 32 KiB
pieces, and no longer overlaps reading with writing), so splice is
what kept the 1-stream rate level with the queued path in that build.
The final tree avoids that loss differently: bulk reads keep the queued
path, and only reads under 32 KiB are written directly.

Larger chunks were tried first and rejected: before the fast path
existed, a build of the queued path with 256 KiB chunks instead of
32 KiB gave 2056 and 2111 MB/s with 4 streams, against 3216 and
3181 MB/s with 32 KiB chunks (interleaved, load 3.92).

#### `scripts/bench.sh` (splice build; SNAG_BENCH_DURATION=10s, SNAG_BENCH_CONC=16)

"Before" runs used a copy of the tree from before this work (without
the `BufferPool` and the l4 fast path), run with its own
`scripts/bench.sh`; "after" runs used the splice build. The runs were
interleaved. The load average is the 1-minute figure before and after
each run. The external busy loop was running during all of them.

Splice build, final version (two interleaved pairs, run in the order shown):

| run | load | (a) direct | (b) no rules | (b) p50 | (b) p99 | (c) non-firing | (extra) set_headers |
|---|---|---:|---:|---:|---:|---:|---:|
| before 6 | 2.45 → 5.68 | 76749 | 15329 | 0.773 | 4.489 | 15254 | 15332 |
| after 5 | 5.68 → 6.33 | 82236 | 22549 | 0.546 | 3.481 | 21817 | 21734 |
| before 7 | 5.90 → 6.74 | 82552 | 15933 | 0.733 | 4.376 | 15254 | 15124 |
| after 6 | 6.74 → 6.23 | 78835 | 22465 | 0.546 | 3.482 | 23222 | 21798 |

| run | 1 stream direct | 1 stream via | via/direct | 4 streams direct | 4 streams via | via/direct |
|---|---:|---:|---:|---:|---:|---:|
| before 6 | 3253 | 2141 | 65.8% | 9861 | 3805 | 38.6% |
| after 5 | 3306 | 2348 | 71.0% | 10259 | 4369 | 42.6% |
| before 7 | 3108 | 2215 | 71.3% | 10284 | 3772 | 36.7% |
| after 6 | 3237 | 2204 | 68.1% | 10781 | 4367 | 40.5% |

In these pairs, (b) went from 15329 and 15933 req/s to 22549 and
22465 req/s (about 44% more), p50 from 0.77 and 0.73 ms to 0.55 ms, and
p99 from 4.5 and 4.4 ms to 3.5 ms. The non-firing rule (c) and the
always-firing `set_headers` rule moved the same way. TCP through snag
with 4 streams went from 3805 and 3772 MB/s to 4369 and 4367 MB/s (about
15% more; via/direct from 37–39% to 41–43%). With 1 stream the runs
overlap (2141 and 2215 before, 2348 and 2204 after).

Earlier runs, same settings. The "after" rows here used an
intermediate build of the fast path, before its last change (gating the
splice probe and capping a splice at 1 MiB):

HTTP (req/s; p50 and p99 in ms for (b)):

| run | load | (a) direct | (b) no rules | (b) p50 | (b) p99 | (c) non-firing | (extra) set_headers |
|---|---|---:|---:|---:|---:|---:|---:|
| before 1 | 1.06 → 4.89 | 72888 | 14505 | 0.806 | 5.002 | 14745 | 14021 |
| before 2 | 4.29 → 6.74 | 63489 | 8518 | 1.320 | 9.443 | 13936 | 11748 |
| before 3 | 7.94 → 7.11 | 76843 | 15302 | 0.750 | 4.700 | 15360 | 15046 |
| before 4 | 3.17 → 6.63 | 30166 | 5575 | 1.566 | 14.401 | 16239 | 15939 |
| before 5 | 6.65 → 7.05 | 80465 | 16329 | 0.705 | 4.488 | 16210 | 14450 |
| after 1 | 3.72 → 7.94 | 38842 | 15858 | 0.764 | 5.566 | 12169 | 11753 |
| after 2 | 7.11 → 7.19 | 64495 | 12915 | 1.040 | 6.085 | 21120 | 20316 |
| after 3 | 6.63 → 6.65 | 83540 | 23195 | 0.542 | 3.097 | 18019 | 16034 |
| after 4 | 7.05 → 6.54 | 82824 | 22529 | 0.538 | 3.626 | 22061 | 21275 |

TCP (MB/s, via/direct):

| run | 1 stream direct | 1 stream via | via/direct | 4 streams direct | 4 streams via | via/direct |
|---|---:|---:|---:|---:|---:|---:|
| before 1 | 2970 | 2056 | 69.2% | 9847 | 3381 | 34.3% |
| before 2 | 3159 | 1894 | 60.0% | 8835 | 2288 | 25.9% |
| before 3 | 3150 | 2174 | 69.0% | 9977 | 3804 | 38.1% |
| before 4 | 3348 | 2214 | 66.1% | 10148 | 4028 | 39.7% |
| before 5 | 3216 | 2078 | 64.6% | 10007 | 3754 | 37.5% |
| after 1 | 4486 | 2183 | 48.7% | 10463 | 4314 | 41.2% |
| after 2 | 3213 | 2196 | 68.3% | 9276 | 3992 | 43.0% |
| after 3 | 3594 | 2339 | 65.1% | 10797 | 4355 | 40.3% |
| after 4 | 3365 | 2313 | 68.8% | 10102 | 4385 | 43.4% |

Medians of these earlier runs: (b) went from 14505 to 19194 req/s (p50 0.806 to
0.653 ms, p99 5.002 to 4.596 ms). TCP through snag went from 2078 to
2255 MB/s with 1 stream and from 3754 to 4335 MB/s with 4 streams
(via/direct 37.5% to 42.1%). Scenario (b) alone swung between 5575 and
16329 req/s across these before runs, so single runs prove little; the
interleaved pairs above and the in-process benchmark are the better
comparison.

#### Earlier measurements (before this work)

The first version of this document measured the same tree on the same
machine. The external busy loop was not noted then, and the load average
was 3.69 before and 5.62 after the run:

| scenario | req/s | p50 ms | p99 ms |
|---|---:|---:|---:|
| (a) HTTP direct to upstream | 82748 | 0.156 | 1.113 |
| (b) HTTP via snag, no rules | 15798 | 0.727 | 4.456 |
| (c) HTTP via snag, non-firing rule | 15141 | 0.753 | 4.715 |
| (extra) HTTP via snag, set_headers on every request | 15400 | 0.736 | 4.615 |

TCP: 1 stream 2842 direct vs 2336 MB/s via (82.2%), 4 streams 9451 vs
3587 MB/s (38.0%). An independent re-run gave figures within 6% of these.

## After the security hardening

The numbers in "Results" were measured before a later round of security
hardening (Host checks, header and cookie stripping, bounded buffers and
rule-state caps). Re-measured on the same container with the busy loop
gone (1-minute load average about 1), two runs each, back to back:

| build | (a) direct req/s | (b) no rules req/s | (b) p50 ms | (b) p99 ms | (c) non-firing req/s | TCP 4 streams via/direct |
|---|---:|---:|---:|---:|---:|---:|
| after the first hardening pass | 74794, 75394 | 17707, 18288 | 0.71, 0.69 | 4.0, 3.8 | 17783, 17737 | 36.6%, 36.9% |
| current | 71074, 73500 | 16539, 17328 | 0.79, 0.73 | 3.9, 4.0 | 16420, 17778 | 37.2%, 36.7% |

The last hardening pass costs at most a few percent, within run-to-run
noise. Against the "after" rows in "Results" (about 22500 req/s for (b)
with direct at about 80000), proxied HTTP is now about 17000 req/s with
direct at about 73000: snag reaches about 24% of direct instead of about
28%, so the hardening as a whole costs roughly 15% of HTTP throughput.
TCP throughput did not change. Same caveat as above: one shared machine,
indicative only.

## Remaining overhead, and its measured cause

- **HTTP.** A request through snag is a second HTTP/1.1 exchange: a
  second request parse, a header clone, an upstream round trip through
  `net/http`'s Transport (with its read and write loop goroutines and the
  idle-pool mutex), and a response write. After the fix, the biggest
  proxy-side items in the profile are `net/http` itself:
  `(*conn).serve` is 22% of all samples, `ReverseProxy.ServeHTTP` 14%,
  and the Transport's read and write loops 7% each. Write system calls
  account for 10%. Allocation is dominated by `net/textproto` header
  parsing (13%) and `Header.Clone` (9%), both inside `net/http`. Two
  measured costs were kept on purpose (findings 4 and 5): the separate
  header flush (about 10%) and the l4 wrapper's goroutine hops (5–8%).
- **TCP bulk data.** It still takes the queued path: each byte is read
  and written through user space in 32 KiB pieces, with one goroutine
  hop per piece (finding 6, about 59% of samples with 4 streams in the
  old profile). With 4 streams on loopback the machine is also
  CPU-saturated, and the proxied path does twice the kernel TCP work per
  byte (finding 7). The only measured way to cut the copies, splice with
  large batches, makes a rule wait behind up to 1 MiB (see "Review of the
  TCP fast path"), so it is not used. With 1 stream, snag kept 61–69% of
  the direct throughput in the review's `scripts/bench.sh` runs (separate
  snag process); the work below measured 96% in-process for the splice
  build. The cause of the gap between the two harnesses was not
  measured; the 1-stream path is not CPU-saturated in either. Either
  way, the proxied rate (2–3 GB/s) is far above any bandwidth a chaos
  rule would shape to.
- **Shaped connections** (any conn-phase rule active on the direction)
  use the queued path for all data, with its goroutine hop and 32 KiB
  chunks. That is needed to apply latency without serializing
  throughput.

## Redis

Measured on 2026-12-10 on the same kind of container (4 vCPUs, Linux
6.18), idle apart from the benchmark (1-minute load average below 1
before the run), with redis-server 7.0.15 (no persistence) on loopback
and one `snag up` holding three proxies to it: a `tcp` proxy, a `redis`
proxy without rules, and a `redis` proxy with 10 rules that never match
the benchmark's commands (five with a `redis_command` glob and five with
a `redis_key` glob, so every command is matched against all 10). A `tcp`
proxy has no match field that selects traffic, so it was measured
without rules only.
`redis-benchmark -c 50 -t get,set,lpush,lpop,mset -q` ran against four
targets: the server directly, the `tcp` proxy and both `redis` proxies,
with 16 commands pipelined per connection (`-P 16 -n 3000000`) and
without pipelining (`-P 1 -n 400000`). Each MSET sets 10 keys. The
targets were run alternately, five rounds; the table shows the medians
of the five rounds (throughput, and p50 latency as redis-benchmark
reports it). Absolute rates on this shared container vary from run to
run; compare the targets within the table.

| workload | direct req/s | `tcp` proxy req/s | `redis` proxy req/s | `redis`, 10 rules req/s | `redis` vs `tcp` | `redis`, 10 rules vs `tcp` | `redis` vs direct | p50 ms direct / `tcp` / `redis` / `redis`, 10 rules |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SET, `-P 16` | 1143729 | 911300 | 402685 | 375752 | -56% | -59% | -65% | 0.535 / 0.727 / 1.599 / 1.743 |
| GET, `-P 16` | 1352570 | 966184 | 411466 | 390269 | -57% | -60% | -70% | 0.447 / 0.663 / 1.567 / 1.655 |
| LPUSH, `-P 16` | 1145913 | 899550 | 402468 | 377169 | -55% | -58% | -65% | 0.583 / 0.743 / 1.607 / 1.711 |
| LPOP, `-P 16` | 966495 | 825310 | 400909 | 363152 | -51% | -56% | -59% | 0.687 / 0.839 / 1.591 / 1.791 |
| MSET, `-P 16` | 411692 | 363769 | 243962 | 228519 | -33% | -37% | -41% | 1.727 / 2.023 / 2.871 / 2.983 |
| SET, `-P 1` | 109709 | 89787 | 66258 | 64072 | -26% | -29% | -40% | 0.223 / 0.359 / 0.575 / 0.591 |
| GET, `-P 1` | 108637 | 91158 | 66811 | 66489 | -27% | -27% | -39% | 0.223 / 0.351 / 0.583 / 0.575 |
| LPUSH, `-P 1` | 110162 | 92060 | 66957 | 64579 | -27% | -30% | -39% | 0.215 / 0.359 / 0.575 / 0.599 |
| LPOP, `-P 1` | 111669 | 89706 | 64537 | 63786 | -28% | -29% | -42% | 0.215 / 0.359 / 0.591 / 0.599 |
| MSET, `-P 1` | 124844 | 80923 | 56306 | 54385 | -30% | -33% | -55% | 0.303 / 0.423 / 0.679 / 0.695 |

The round-to-round spread was small next to these gaps: with `-P 16`
the `redis` proxy without rules stayed between 373274 and 442347 SET/s
and between 385802 and 419522 GET/s, and with 10 rules between 342818
and 396668 SET/s.

**The `redis` proxy misses its target.** The target was a throughput loss
of at most 15% against a `tcp` proxy with 16 commands pipelined; the
measured loss is 51-57% for the single-key commands and 33% for MSET,
and 56-60%
and 37% with 10 non-matching rules. Without pipelining it is 26-30%
(27-33% with the rules). With 16 commands pipelined, the proxy with
the 10 rules was slower than the one without in every round, by 1-13%
(medians 5-9% lower); without pipelining the difference (medians 0-4%
lower) was within the round-to-round spread.

Measured cause. The `redis` proxy is CPU-bound where the `tcp` proxy
only copies bytes: it frames and classifies every command, frames every
reply and publishes one event per command. In a CPU profile of the
`redis` proxy taken in an earlier run with the same kind of workload
(`redis-benchmark -c 50 -P 16 -t get,set`, no rules), publishing events
on the process-wide event bus took 15-18% of the samples, framing and
classifying commands about 10%, system calls about 21%, and reading and
framing the replies about 1%; allocation and garbage collection also
showed in the profile.

## Soak (leak check)

`SNAG_SOAK=2m go test -tags integration -count=1 -timeout 15m -run '^TestSoak$' -v ./test/integration/`
was run on the same machine with `SNAG_TEST_PG_DSN` set. The test sends
mixed traffic:

- HTTP: 4 workers, keep-alive, with a 20 kB body on every 5th request.
- TCP echo: 2 workers that reconnect every 20 echoes.
- Postgres: 2 pgx workers that reconnect every 50 statements.

Every second during the run, the test toggles a rule and sends three
slider `PATCH` requests. Before the baseline and end samples it closes
every client connection and waits for `snag_connections_active` to reach
0. The middle sample is taken while traffic is running. Each sample reads
`/proc/<pid>` of the snag process (`/metrics` has no goroutine count, so
goroutines were not measured). It also asserts that every TCP echo error
is explained by the `raw-reset` rule: an error while that rule is off
(after a 2 s grace period) or a failed dial fails the test.

Final tree after review (no splice), 2 minutes:

| sample | threads | fds | RSS |
|---|---:|---:|---:|
| baseline | 11 | 15 | 25.6 MiB |
| middle (traffic running) | 12 | 29 | 25.8 MiB |
| end (after 2 min) | 12 | 16 | 26.1 MiB |

Traffic: HTTP 268220 ok, 6970 faults, 0 errors; TCP echo 49233 ok, 131
errors (0 unexplained by `raw-reset`); Postgres 304947 ok, 17343 faults,
0 errors; 119 toggles, 357 PATCH requests, 0 errors; 0 connections
active at the end. `PASS` in 131.17 s.

Splice build, before review (2 minutes, load 2.61 before and 5.29
after):

| sample | threads | fds | RSS |
|---|---:|---:|---:|
| baseline | 11 | 15 | 25.5 MiB |
| middle (traffic running) | 12 | 28 | 25.8 MiB |
| end (after 2 min) | 12 | 13 | 26.0 MiB |

Traffic: HTTP 268531 ok, 6968 faults, 0 errors; TCP echo 49262 ok, 127
errors (0 of them unexplained by `raw-reset`); Postgres 307275 ok, 17494
faults, 0 errors. The controller made 119 toggles and 357 PATCH
requests, with 0 errors, and 0 connections were active at the end. The
fd count, thread count and RSS were flat. (An earlier run of the
fast path, before the splice probe was gated, gave 13/13/13 threads,
17/29/17 fds and 25.4/25.7/26.3 MiB.)

Before this work (a copy of the tree without the `BufferPool` and the
l4 fast path), run with the same command right after the final "after"
build, 2 minutes, load 1.73 before and 4.87 after:

| sample | threads | fds | RSS |
|---|---:|---:|---:|
| baseline | 12 | 14 | 24.9 MiB |
| middle (traffic running) | 12 | 28 | 24.8 MiB |
| end (after 2 min) | 13 | 17 | 25.6 MiB |

Traffic: HTTP 254141 ok, 6532 faults, 0 errors; TCP echo 48693 ok, 124
errors (0 unexplained by `raw-reset`); Postgres 295147 ok, 16894 faults,
0 errors; 119 toggles, 357 PATCH requests, 0 errors. Earlier runs of
the old tree gave the same picture: a 3-minute run 11/12/12 threads,
16/28/17 fds and 24.4/24.7/24.5 MiB RSS (baseline/middle/end), and a
2-minute run 11/12/12 threads, 16/29/17 fds and 24.3/25.0/24.7 MiB.
Threads, fds and RSS are the same before and after this work within
one or two units and about 1 MiB.

## HAR capture overhead

In-process benchmarks in `internal/adapters/httpx/proxy_test.go`: one
client sends `GET` requests one after another through the HTTP adapter
to an upstream that answers with a 4 KiB body (client, proxy and
upstream in one process, loopback). `BenchmarkPassThrough` has no
capture; `BenchmarkCaptureHeadersOnly` records every exchange into a
capture without bodies, and `BenchmarkCaptureBodies64K` into one with
bodies at the default 64 KiB cap, so the whole 4 KiB response body is
kept. Six interleaved rounds of one test binary (go1.27.5, no `-race`,
`-test.benchtime 3s`, load 1.9 to 3.0); the table gives the median of
the six runs (benchstat-style), with their range in brackets:

```sh
go test -c -o httpx.test ./internal/adapters/httpx/
for i in 1 2 3 4 5 6; do
  ./httpx.test -test.run '^$' -test.bench 'PassThrough|Capture' -test.benchtime 3s
done
```

| benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| PassThrough | 176452 (169248–181902) | 15758 | 157 |
| CaptureHeadersOnly | 197722 (187595–206230), +12.1% | 18274 | 206 |
| CaptureBodies64K | 190222 (184674–209341), +7.8% | 26729 | 210 |

Recording costs about 14 to 21 µs, 49 to 53 allocations and 2.5 KiB
per request without bodies (10.7 KiB with the 4 KiB response body teed
and kept); the spread between the two capture rows is run-to-run
noise. A proxy that no capture records allocates exactly as before:
`TestHARNoCaptureNoAlloc` compares a proxy without captures, one whose
captures list returns nothing and one whose captures all record another
proxy.

## Trace export

Measured on 2026-12-14 on the same kind of 4-vCPU container (Intel(R)
Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1607, go1.27.5, no
`-race`). Unrelated test processes kept the 1-minute load average
between 33 and 36 for the whole session, about eight runnable threads
per vCPU, so ns/op swings by 10 to 50% between runs of the same build.
Treat the ns/op columns as rough. B/op and allocs/op do not depend on
load and are the solid evidence below.

### Tracing off, against the tree before trace export

`BenchmarkTracingHTTP` and `BenchmarkTracingGRPC` in
`internal/proxy/trace_bench_test.go` run a whole engine (config loaded
from YAML, HTTP and gRPC adapters, event bus) in one process. One
client sends requests one after another through the proxy to a loopback
upstream: `GET /bench` answered with a 585-byte JSON body for HTTP, a unary
`grpc.health.v1.Health/Check` for gRPC. `norule` has no rules;
`onerule` has one rule that sets a response header (`set_headers`) on
every request. `off` has no `otel` block; `on` (next section) adds one
that exports every span to a loopback receiver discarding it.

The same test file builds unchanged in the tree before trace export
(where only the `off` cases can run). Six interleaved rounds, one of
each binary per round, `-test.benchtime 2s`; the table gives the median
of the six runs with their range in brackets:

```sh
go test -c -o proxy-cur.test ./internal/proxy/    # this tree
go test -c -o proxy-base.test ./internal/proxy/   # the tree before trace export, same test file
for i in 1 2 3 4 5 6; do
  ./proxy-cur.test  -test.run '^$' -test.bench 'Tracing'      -test.benchtime 2s
  ./proxy-base.test -test.run '^$' -test.bench 'Tracing//off' -test.benchtime 2s
done
```

| benchmark | before: ns/op | now, off: ns/op | before: B/op | now: B/op | allocs/op (both) |
|---|---:|---:|---:|---:|---:|
| HTTP norule | 88420 (84428–102255) | 87439 (84896–96463) | 15115 | 15144 | 169 |
| HTTP onerule | 89555 (84022–118958) | 89681 (83028–108247) | 16167 | 16197 | 181 |
| gRPC norule | 269039 (196474–510083) | 249280 (216326–263713) | 21691 | 21693 | 275 |
| gRPC onerule | 239029 (211001–367506) | 259970 (209259–334517) | 22335 | 22332 | 287 |

These rounds ran before `Offer` gained its check for a missing block
(see below); one run of the final tree (`-test.benchtime 3000x`) gave
the same 169, 181, 275 and 287 allocs/op without a block, and 176, 192,
283 and 298 or 299 with one (gRPC with one rule varies by one between
runs).

With no `otel` block, every request allocates exactly as before; B/op
moves by 30 bytes or less (0.2%). The HTTP medians agree to within
1.1%. The gRPC medians differ by up to 9% in both directions, well
inside their run-to-run ranges, so this machine cannot resolve a 1%
change there; the identical allocation counts are the evidence that the
off path does no new work.

### Tracing on

Same benchmarks, `on` against `off` in the same binary and rounds:

| benchmark | off: ns/op | on: ns/op | added B/op | added allocs/op |
|---|---:|---:|---:|---:|
| HTTP norule | 87439 (84896–96463) | 94157 (85694–97205) | +2706 | +7 (169 → 176) |
| HTTP onerule | 89681 (83028–108247) | 95126 (85357–100132) | +3023 | +11 (181 → 192) |
| gRPC norule | 249280 (216326–263713) | 281733 (227292–343585) | +2851 | +8 (275 → 283) |
| gRPC onerule | 259970 (209259–334517) | 263518 (229693–270968) | +3125 | +11 to +12 (287 → 298–299) |

The medians put the added time at about 3.5 to 7 µs per request (the
gRPC no-rule 32 µs is inside that row's spread), but every on/off pair
of ranges overlaps, so the added time is not resolved more precisely
than "a few microseconds" on this machine.

Where the added allocations come from, from an allocation profile
(`-test.memprofile`, `-test.memprofilerate 1`, 20000 requests each, on
against off) of the HTTP benchmarks:

- On the request path, 4 per request: the trace ID and the span ID as
  hex strings, and the `traceparent` value and its header slice.
- In the export worker, in `toSpan`, which builds the span's attribute
  list: 1 per span with no rule and 5 per span with the one rule, whose
  requests become fault spans carrying the applied rule. Encoding and
  posting the batch add less than 0.1 per span.
- The rest, about 2 per request, is the in-process test upstream
  parsing the extra `traceparent` header. That is the upstream's cost,
  not snag's.

So snag adds 5 allocations per HTTP request without rules when tracing
is on: 4 while it handles the request and 1 later in the worker.

### Event bus and exporter

In-process benchmarks in `internal/otel/bench_test.go`, `-test.benchtime
1s`, medians with ranges in brackets: `EncodeBatch` over six runs,
`PublishTap` without a block over six runs in separate processes,
`tap-block` and `OfferFullQueue` over eight runs:

```sh
go test -c -o otel.test ./internal/otel/
./otel.test -test.run '^$' -test.bench . -test.benchtime 1s
```

| benchmark | what it measures | result |
|---|---|---|
| `EncodeBatch` | build and encode one OTLP request of 512 HTTP fault spans (one applied rule and a parent each) on one goroutine | 1.78 ms per batch (1.68–2.06), about 287000 spans/s on one core, 162 MB/s of protobuf (564 bytes per span); 1.3 MB and 3073 allocs per batch |
| `PublishTap/no-tap` | `Publish` of one such event, one goroutine, no tap | 496 ns (408–637), 64 B, 1 alloc |
| `PublishTap/tap-no-block` | the exporter installed as the tap, no `otel` block | 535 ns (417–621), 64 B, 1 alloc |
| `PublishTap/tap-block` | with a block and a worker posting to a discarding receiver | 1105 ns (904–1265), 1 alloc; the loop publishes faster than the worker encodes, so 84% of the spans were dropped (`queue_full`) and the figure is mostly the drop path |
| `OfferFullQueue` | `Offer` into a full queue (64 spans, the smallest `max_queue_spans`) from 16 goroutines | 109 ns (90–125), 0 allocs |
| `PublishWhileEncoding` | `Publish` from 16 goroutines while the worker sleeps 50 ms in every encode | see below |

The two `PublishTap` rows without a block ran in separate processes,
alternating, so that neither runs warm after the other. The exporter
checks for a block before it takes its lock, so a bus with the exporter
as its tap and no `otel` block pays one atomic load per event; the
difference left between the two rows is within their ranges.

`PublishWhileEncoding` checks that the worker holds no lock while it
encodes: if it did, publishers would queue behind the 50 ms sleep of
every batch. Publish latency, six rounds with each case in its own
process:

| case | ns/op | p50 | p99 | slowest publish |
|---|---:|---:|---:|---:|
| no tap | 661 (591–717) | 288 ns (285–309) | 42.0 µs (20.0–74.7) | 27 ms (22–50) |
| tap, worker sleeping 50 ms per batch | 705 (672–754) | 340 ns (340–341) | 6.2 µs (2.2–20.5) | 38 ms (28–62) |

With the worker asleep in encode, the 2048-span queue stays full, so
99.3% of the offers took the full-queue drop path; the p50 difference,
about 50 ns, is that path plus the call under the bus lock. Throughput
and p99 do not get worse: the tap case's p99 was lower than the
baseline's in every round. On this machine the tail of both cases is
set by the scheduler, which preempts whichever goroutine holds the bus
lock (16 publishers, 4 vCPUs, load 35): the slowest single publish took
tens of milliseconds even without a tap, and p99 moves by a factor of
ten between runs. A 10% comparison of the two p99 values, or a
statement about the slowest publish, needs an idle machine.

### Idle re-run

The same binaries and commands, six interleaved rounds, on the same
container with the 1-minute load average below 0.3 throughout. Absolute
ns/op differ from the loaded session above (compare rows within one
session only); medians with ranges in brackets:

| benchmark | before: ns/op | now, off: ns/op | now, on: ns/op | allocs/op before / off / on |
|---|---:|---:|---:|---:|
| HTTP norule | 146843 (141686–153183) | 147715 (111067–162366) | 146960 (143061–158399) | 169 / 169 / 176 |
| HTTP onerule | 147968 (144602–155659) | 143745 (137543–160023) | 148576 (142240–154930) | 181 / 181 / 192 |
| gRPC norule | 307887 (292648–322726) | 307560 (299732–319599) | 340852 (331592–371028) | 274 / 274 / 283 |
| gRPC onerule | 306696 (284412–323018) | 332615 (317460–356154) | 340652 (333086–357844) | 286 / 286 / 298–299 |

With no block, allocations are identical to the tree before trace export
and B/op moves by 20 bytes or less; the gRPC one-rule median is 8% higher
than before, inside overlapping ranges, with the same allocations. With
tracing on, HTTP shows no resolvable added time without rules and about
5 µs with one; gRPC without rules adds about 33 µs, the one on/off pair
whose ranges do not overlap. The discarding receiver and the export
worker run in the benchmark's own process, so their work is included.

`PublishWhileEncoding`, idle: no tap p50 309 ns (293–328), p99 236 µs
(221–269); tap with the worker sleeping 50 ms per batch p50 343 ns
(342–344), p99 83 µs (26–111), with 99.4% of the offers taking the
full-queue drop path. The tap's p99 is again below the baseline's, so a
worker asleep in encode does not hold publishers back. `EncodeBatch`,
idle: 1.09 ms per 512-span batch, about 470000 spans/s on one core.

### Summary

With tracing on, snag adds 5 allocations to an HTTP request without
rules (4 on the request path, 1 in the export worker) and about 2.7 KiB,
almost all of it in the worker. The added time is a few microseconds
and is not resolved more precisely on this machine. With no `otel`
block, the proxy path allocates exactly as before.

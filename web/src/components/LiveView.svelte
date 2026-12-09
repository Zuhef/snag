<script lang="ts">
  import { app, HISTORY_SECONDS } from '../lib/app.svelte';
  import type { ProxyStats } from '../lib/types';
  import { fmtDur, fmtRate, ownValue, printable, uid } from '../lib/util';
  import BarChart from './BarChart.svelte';
  import LineChart from './LineChart.svelte';

  const histId = uid('hist');
  let histProxy = $state('');

  const stats = $derived(app.stats);
  const names = $derived(Object.keys(stats?.proxies ?? {}).sort());
  const now = $derived(stats ? Date.now() : 0);
  const effectiveHist = $derived(histProxy && names.includes(histProxy) ? histProxy : (names.includes(app.selectedProxy) ? app.selectedProxy : (names[0] ?? '')));
  const hp = $derived<ProxyStats | undefined>(ownValue(stats?.proxies, effectiveHist));

  const totals = $derived.by(() => {
    let req = 0,
      faults = 0,
      errors = 0,
      conns = 0,
      requests = 0;
    for (const n of names) {
      const last = app.history.get(n)?.at(-1);
      req += last?.requests ?? 0;
      faults += last?.faults ?? 0;
      errors += last?.errors ?? 0;
      const ps = stats?.proxies[n];
      conns += ps?.conns_active ?? 0;
      requests += ps?.requests ?? 0;
    }
    return { req, faults, errors, conns, requests };
  });

  function histBars(ps: ProxyStats | undefined) {
    if (!ps?.latency?.bounds_ms) return [];
    const { bounds_ms, counts } = ps.latency;
    const out: { label: string; value: number; cls: string }[] = [];
    let prev = 0;
    for (let i = 0; i < counts.length; i++) {
      const c = counts[i] ?? 0;
      const b = bounds_ms[i];
      // Labels are bucket upper bounds (the caption says so); the last
      // bucket is everything above the largest bound.
      out.push({ label: b === undefined ? '>' + fmtBound(bounds_ms.at(-1) ?? 0) : fmtBound(b), value: Math.max(0, c - prev), cls: 'b1' });
      prev = c;
    }
    return out;
  }

  function fmtBound(ms: number): string {
    return ms >= 1000 ? `${ms / 1000}s` : `${ms}ms`;
  }

  // Status / SQLSTATE breakdown from the events received by this page.
  const breakdown = $derived.by(() => {
    const status = new Map<string, number>();
    const sql = new Map<string, number>();
    let n = 0;
    for (const e of app.events) {
      if (e.kind !== 'pass' && e.kind !== 'fault') continue;
      if (!e.req_id) continue;
      n++;
      if (e.sqlstate) sql.set(e.sqlstate, (sql.get(e.sqlstate) ?? 0) + 1);
      else if (e.status) {
        const k = e.protocol === 'grpc' ? `gRPC ${e.status}` : String(e.status);
        status.set(k, (status.get(k) ?? 0) + 1);
      }
    }
    const sort = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12);
    return { n, status: sort(status), sql: sort(sql) };
  });

  const injected = $derived(
    names.map((n) => {
      const ps = stats!.proxies[n]!;
      return { name: n, faults: Math.max(0, ps.faults - ps.conn_faults), passes: ps.passes, conn: ps.conn_faults };
    }),
  );

  const byAction = $derived.by(() => {
    const m = new Map<string, number>();
    for (const n of names) for (const [k, v] of Object.entries(stats!.proxies[n]!.faults_by_action ?? {})) m.set(k, (m.get(k) ?? 0) + v);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  });

  function pct(a: number, b: number): number {
    return a + b === 0 ? 0 : (a / (a + b)) * 100;
  }
</script>

{#if !stats}
  <div class="empty card"><strong>Waiting for statistics</strong>Live charts start with the first stats frame from the event stream.</div>
{:else}
  <section class="card panel totals" aria-label="Totals">
    <div class="stat-row">
      <div class="stat"><span class="v">{fmtRate(totals.req)}</span><span class="k">requests/s</span></div>
      <div class="stat"><span class="v">{fmtRate(totals.faults)}</span><span class="k">faults/s</span></div>
      <div class="stat"><span class="v">{fmtRate(totals.errors)}</span><span class="k">errors/s</span></div>
      <div class="stat"><span class="v">{totals.conns}</span><span class="k">active connections</span></div>
      <div class="stat"><span class="v">{totals.requests}</span><span class="k">requests since reset</span></div>
    </div>
  </section>

  {#if names.length === 0}
    <div class="empty card"><strong>No traffic yet</strong>Send requests through a proxy to see live charts.</div>
  {:else}
    <div class="grid">
      {#each names as n (n)}
        {@const h = app.history.get(n) ?? []}
        {@const ps = stats.proxies[n]}
        <section class="card panel" aria-label={`Traffic of ${n}`}>
          <header class="ph">
            <h3 class="mono">{printable(n)}</h3>
            <span class="muted small">60 s avg: {fmtRate(ps?.rates.requests ?? 0)} req/s · {fmtRate(ps?.rates.faults ?? 0)} faults/s</span>
          </header>
          {#if h.length === 0}
            <p class="muted small">Collecting… the first rate appears after two stats frames.</p>
          {:else}
            <LineChart
              title={`${n} requests and faults per second`}
              {now}
              windowSec={HISTORY_SECONDS}
              unit="/s"
              series={[
                { label: 'requests', cls: 's1', points: h.map((p) => ({ t: p.t, v: p.requests })) },
                { label: 'faults', cls: 's2', points: h.map((p) => ({ t: p.t, v: p.faults })) },
              ]}
            />
          {/if}
        </section>
      {/each}
    </div>

    <div class="grid">
      <section class="card panel" aria-label="Latency histogram">
        <header class="ph">
          <h3>Latency histogram</h3>
          <span class="grow"></span>
          <label class="small muted" for={histId}>Proxy</label>
          <select id={histId} value={effectiveHist} onchange={(e) => (histProxy = e.currentTarget.value)}>
            {#each names as n (n)}<option value={n}>{n}</option>{/each}
          </select>
        </header>
        {#if !hp || hp.latency.count === 0}
          <p class="muted small">No requests measured yet.</p>
        {:else}
          <BarChart title={`Request latency of ${effectiveHist}, requests per bucket (upper bound)`} bars={histBars(hp)} unit="requests" />
          <p class="muted small">
            {hp.latency.count} requests, mean {fmtDur(hp.latency.sum_ms / Math.max(1, hp.latency.count))} · bars are labelled with the bucket's upper bound
          </p>
        {/if}
      </section>

      <section class="card panel" aria-label="Injected versus passed">
        <header class="ph"><h3>Injected vs passed</h3></header>
        <ul class="ivp">
          {#each injected as r (r.name)}
            {@const p = pct(r.faults, r.passes)}
            <li>
              <div class="ivp-head">
                <span class="mono">{printable(r.name)}</span>
                <span class="small muted">{r.faults} faulted · {r.passes} passed{r.conn ? ` · ${r.conn} connection faults` : ''}</span>
              </div>
              <svg class="meter" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label={`${r.name}: ${p.toFixed(1)}% of requests faulted`}>
                <rect class="pass" x="0" y="0" width="100" height="8" />
                <rect class="fault" x="0" y="0" width={p} height="8" />
              </svg>
            </li>
          {/each}
        </ul>
        {#if byAction.length > 0}
          <h4 class="sub">Faults by action</h4>
          <table class="data">
            <thead><tr><th scope="col">Action</th><th scope="col" class="num">Count</th></tr></thead>
            <tbody>
              {#each byAction as [k, v] (k)}
                <tr><td class="mono">{printable(k)}</td><td class="num">{v}</td></tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </section>

      <section class="card panel" aria-label="Status codes">
        <header class="ph"><h3>Status codes / SQLSTATE</h3></header>
        {#if breakdown.n === 0}
          <p class="muted small">No requests in the log buffer yet.</p>
        {:else}
          {#if breakdown.status.length > 0}
            <BarChart title="Responses by status" bars={breakdown.status.map(([k, v]) => ({ label: k, value: v, cls: k.startsWith('2') ? 'b1' : 'b2' }))} />
          {/if}
          {#if breakdown.sql.length > 0}
            <table class="data">
              <thead><tr><th scope="col">SQLSTATE</th><th scope="col" class="num">Count</th></tr></thead>
              <tbody>
                {#each breakdown.sql as [k, v] (k)}
                  <tr><td class="mono">{printable(k)}</td><td class="num">{v}</td></tr>
                {/each}
              </tbody>
            </table>
          {/if}
          <p class="muted small">From the last {breakdown.n} requests received by this page{app.filter.proxy || app.filter.rule || app.filter.kind ? ' (log filter applied)' : ''}.</p>
        {/if}
      </section>
    </div>
  {/if}
{/if}

<style>
  .panel {
    padding: var(--s3) var(--s4);
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    min-width: 0;
  }
  .totals {
    margin-bottom: var(--s3);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
    gap: var(--s3);
    margin-bottom: var(--s3);
  }
  .ph {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s2);
    justify-content: space-between;
  }
  .ph .grow {
    flex: 1;
  }
  .ivp {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .ivp-head {
    display: flex;
    justify-content: space-between;
    gap: var(--s2);
    flex-wrap: wrap;
    margin-bottom: 4px;
  }
  .meter {
    width: 100%;
    height: 8px;
    display: block;
    border-radius: 4px;
    overflow: hidden;
  }
  .meter .pass {
    fill: var(--surface-3);
  }
  .meter .fault {
    fill: var(--chart-2);
  }
  .sub {
    font-size: 12px;
    color: var(--text-3);
    margin-top: var(--s2);
  }
</style>

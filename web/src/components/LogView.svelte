<script lang="ts">
  import { app, LOG_CAP } from '../lib/app.svelte';
  import type { SnagEvent } from '../lib/types';
  import { EVENT_KINDS } from '../lib/types';
  import { fmtDur, fmtTime, printable, uid } from '../lib/util';
  import EventDetail from './EventDetail.svelte';

  const ids = { proxy: uid('lf'), rule: uid('lf'), kind: uid('lf') };
  let detail = $state<SnagEvent | null>(null);

  const proxies = $derived(app.state?.proxies.map((p) => p.name) ?? []);
  const rules = $derived(app.state?.rules.map((r) => r.name) ?? []);
  const visible = $derived(app.events.filter((e) => app.matches(e)));

  function update(key: 'proxy' | 'rule' | 'kind', value: string) {
    app.setFilter({ ...app.filter, [key]: value });
  }

  // A MySQL startup fault has an errno but no SQLSTATE.
  const errCode = (e: SnagEvent) => e.sqlstate || e.redis?.error || (e.mysql?.errno ? String(e.mysql.errno) : '');

  function statusClass(e: SnagEvent): string {
    if (e.kind === 'error') return 'err';
    if (errCode(e)) return 'err';
    if (!e.status) return '';
    if (e.protocol === 'grpc') return e.status === 0 ? 'ok' : 'err';
    if (e.status >= 500) return 'err';
    if (e.status >= 400) return 'warn';
    return 'ok';
  }

  function what(e: SnagEvent): string {
    if (e.method || e.path) return `${e.method ?? ''} ${e.path ?? ''}`.trim();
    if (e.kind === 'conn_open' || e.kind === 'conn_close') return `connection #${e.conn_id}`;
    return '';
  }
</script>

<section class="card log" aria-label="Request log">
  <div class="toolbar bar">
    <div class="f">
      <label for={ids.proxy}>Proxy</label>
      <select id={ids.proxy} value={app.filter.proxy} onchange={(e) => update('proxy', e.currentTarget.value)}>
        <option value="">all</option>
        {#each proxies as p (p)}<option value={p}>{p}</option>{/each}
        {#if app.filter.proxy && !proxies.includes(app.filter.proxy)}<option value={app.filter.proxy}>{app.filter.proxy} (removed)</option>{/if}
      </select>
    </div>
    <div class="f">
      <label for={ids.rule}>Rule</label>
      <select id={ids.rule} value={app.filter.rule} onchange={(e) => update('rule', e.currentTarget.value)}>
        <option value="">all</option>
        {#each rules as r (r)}<option value={r}>{r}</option>{/each}
        {#if app.filter.rule && !rules.includes(app.filter.rule)}<option value={app.filter.rule}>{app.filter.rule} (removed)</option>{/if}
      </select>
    </div>
    <div class="f">
      <label for={ids.kind}>Kind</label>
      <select id={ids.kind} value={app.filter.kind} onchange={(e) => update('kind', e.currentTarget.value)}>
        <option value="">all</option>
        {#each EVENT_KINDS as k (k)}<option value={k}>{k}</option>{/each}
      </select>
    </div>
    <span class="grow"></span>
    <span class="small muted" aria-live="polite">
      {visible.length} shown{app.paused && app.heldCount > 0 ? ` · ${app.heldCount} new while paused` : ''} · keeps the last {LOG_CAP}
    </span>
    <button type="button" class="btn sm" aria-pressed={app.paused} onclick={() => app.setPaused(!app.paused)}>
      {app.paused ? 'Resume' : 'Pause'}
    </button>
    <button type="button" class="btn sm" onclick={() => app.clearLog()}>Clear</button>
  </div>

  {#if app.dropped > 0}
    <div class="banner warn" role="status">
      {app.dropped} events dropped — the stream was too fast for this page; the log has gaps.
      <button type="button" class="btn sm" onclick={() => (app.dropped = 0)}>Dismiss</button>
    </div>
  {/if}

  {#if visible.length === 0}
    <p class="empty">
      <strong>No events yet</strong>
      {app.filter.proxy || app.filter.rule || app.filter.kind ? 'Nothing matches the filter — change or clear it.' : 'Send traffic through a proxy and events appear here live.'}
    </p>
  {:else}
    <div class="scroller">
      <div class="head row" aria-hidden="true">
        <span>time</span><span>kind</span><span>proxy</span><span>request</span><span>status</span><span>duration</span><span>rule / action</span><span>detail</span>
      </div>
      <ul class="rows" aria-label="Events, newest first">
        {#each visible as e (e.seq)}
          <li>
            <button type="button" class="row" onclick={() => (detail = e)} aria-label={`Event ${e.seq}: ${e.kind} ${printable(what(e))}, open details`}>
              <span class="mono t">{fmtTime(e.time)}</span>
              <span><span class="badge kind-{e.kind}">{e.kind}</span></span>
              <span class="mono ell">{printable(e.proxy)}</span>
              <span class="mono ell">{printable(what(e))}</span>
              <span class="mono ell st {statusClass(e)}">{errCode(e) ? printable(errCode(e)) : e.status ? e.status : ''}</span>
              <span class="mono num">{fmtDur(e.dur_ms)}</span>
              <span class="mono ell">{e.rule ? `${printable(e.rule)}${e.action ? ` · ${printable(e.action)}` : ''}` : ''}{(e.applied?.length ?? 0) > 1 ? ` +${(e.applied?.length ?? 1) - 1}` : ''}</span>
              <span class="ell muted">{#if e.retry_after?.violation}<span class="badge warn" title="Retry sent before the Retry-After wait was over">early retry {fmtDur(e.retry_after.early_ms)}{e.retry_after.refaulted ? ' · refaulted' : ''}</span> {/if}{printable(e.detail)}</span>
            </button>
          </li>
        {/each}
      </ul>
    </div>
  {/if}
</section>

<EventDetail event={detail} onclose={() => (detail = null)} />

<style>
  .log {
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }
  .bar {
    padding: var(--s3);
    border-bottom: 1px solid var(--border);
  }
  .f {
    display: flex;
    align-items: center;
    gap: var(--s1);
  }
  .f label {
    font-size: 12px;
    color: var(--text-3);
    font-weight: 600;
  }
  .grow {
    flex: 1;
  }
  .row {
    display: grid;
    grid-template-columns: 96px 84px minmax(60px, 0.7fr) minmax(120px, 1.6fr) 56px 72px minmax(100px, 1.2fr) minmax(100px, 1.5fr);
    gap: var(--s2);
    align-items: center;
    padding: 5px var(--s3);
    font-size: 12.5px;
    width: 100%;
    text-align: left;
  }
  .scroller {
    overflow: auto;
    max-height: calc(100vh - 230px);
  }
  .head,
  .rows {
    min-width: 780px;
  }
  /* Narrow screens: the detail column moves to the event dialog only. */
  @media (max-width: 1100px) {
    .row {
      grid-template-columns: 88px 84px minmax(56px, 0.7fr) minmax(110px, 1.6fr) 52px 68px minmax(96px, 1.2fr);
    }
    .row > :nth-child(8) {
      display: none;
    }
    .head,
    .rows {
      min-width: 620px;
    }
  }
  .head {
    position: sticky;
    top: 0;
    z-index: 1;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-3);
    border-bottom: 1px solid var(--border);
    background: var(--surface-2);
  }
  .rows {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  button.row {
    border: 0;
    border-bottom: 1px solid var(--border);
    background: none;
    color: inherit;
    font: inherit;
    font-size: 12.5px;
    cursor: pointer;
  }
  button.row:hover {
    background: var(--surface-2);
  }
  .ell {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .t {
    color: var(--text-3);
  }
  .num {
    text-align: right;
  }
  .st.ok {
    color: var(--ok);
  }
  .st.warn {
    color: var(--warn);
  }
  .st.err {
    color: var(--danger);
    font-weight: 600;
  }
  .badge.kind-fault {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .badge.kind-pass {
    background: var(--ok-soft);
    color: var(--ok);
  }
  .badge.kind-error {
    background: var(--warn-soft);
    color: var(--warn);
  }
  .badge.kind-config {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .banner {
    border-bottom: 1px solid var(--border);
  }
</style>

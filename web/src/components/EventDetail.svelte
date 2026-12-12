<script lang="ts">
  // Every field of one event, plus the captured body before and after the
  // fault. All values are untrusted and rendered as text only.
  import type { SnagEvent } from '../lib/types';
  import { fmtBytes, fmtDur, printable } from '../lib/util';
  import Modal from './Modal.svelte';

  interface Props {
    event: SnagEvent | null;
    onclose: () => void;
  }

  let { event, onclose }: Props = $props();

  /** Hex dump of a base64 body (first 4 KiB), for binary captures. */
  function hexDump(b64: string | undefined): string {
    if (!b64) return '';
    let bin: string;
    try {
      bin = atob(b64);
    } catch {
      return '(invalid base64)';
    }
    const n = Math.min(bin.length, 4096);
    const lines: string[] = [];
    for (let off = 0; off < n; off += 16) {
      const bytes: string[] = [];
      let ascii = '';
      for (let i = off; i < Math.min(off + 16, n); i++) {
        const c = bin.charCodeAt(i);
        bytes.push(c.toString(16).padStart(2, '0'));
        ascii += c >= 0x20 && c < 0x7f ? bin[i] : '.';
      }
      lines.push(`${off.toString(16).padStart(6, '0')}  ${bytes.join(' ').padEnd(47)}  ${ascii}`);
    }
    if (bin.length > n) lines.push(`… ${bin.length - n} more bytes`);
    return lines.join('\n');
  }

  const rows = $derived.by(() => {
    const e = event;
    if (!e) return [];
    const r: [string, string][] = [
      ['seq', String(e.seq)],
      ['time', e.time],
      ['kind', e.kind],
      ['proxy', e.proxy],
      ['protocol', e.protocol],
      ['connection', String(e.conn_id)],
    ];
    if (e.req_id) r.push(['request', String(e.req_id)]);
    if (e.method) r.push(['method', e.method]);
    if (e.path) r.push(['path', e.path]);
    if (e.status !== undefined) r.push(['status', String(e.status)]);
    if (e.sqlstate) r.push(['SQLSTATE', e.sqlstate]);
    if (e.dur_ms !== undefined) r.push(['duration', fmtDur(e.dur_ms)]);
    if (e.bytes !== undefined) r.push(['bytes', `${e.bytes} (${fmtBytes(e.bytes)})`]);
    if (e.rule) r.push(['rule', e.rule]);
    if (e.action) r.push(['action', e.action]);
    if (e.detail) r.push(['detail', e.detail]);
    const ra = e.retry_after;
    if (ra?.violation) {
      r.push(['early retry', `${fmtDur(ra.early_ms)} before the wait armed by request ${ra.armed_req_id ?? '?'} was over${ra.refaulted ? '; answered again with the armed status' : ''}`]);
    } else if (ra?.honored) {
      r.push(['retry honoured', `came ${fmtDur(ra.waited_ms)} after the response to request ${ra.armed_req_id ?? '?'} armed a wait`]);
    }
    if (ra?.armed_ms) r.push(['retry-after armed', fmtDur(ra.armed_ms)]);
    const sse = e.sse;
    if (sse) {
      const counts = [`${sse.events_in} in`, `${sse.events_out} out`];
      if (sse.dropped) counts.push(`${sse.dropped} dropped`);
      if (sse.duplicated) counts.push(`${sse.duplicated} duplicated`);
      if (sse.stripped) counts.push(`${sse.stripped} end markers stripped`);
      r.push(['stream events', counts.join(', ')]);
      if (sse.delayed_ms) r.push(['stream delay', fmtDur(sse.delayed_ms)]);
      if (sse.error_injected) r.push(['stream error', sse.error_injected]);
      if (sse.cut) r.push(['stream cut', `by ${sse.cut}, ${sse.end ?? ''} end`]);
      if (sse.passthrough) r.push(['stream passed through', sse.passthrough]);
    }
    const rd = e.redis;
    if (rd?.keys) r.push(['redis keys', String(rd.keys)]);
    if (rd?.key) r.push(['redis key', rd.key]);
    if (rd?.error) r.push(['redis error', rd.error]);
    if (rd?.reply) r.push(['redis reply', rd.reply]);
    if (rd?.passthrough) r.push(['redis passthrough', rd.passthrough]);
    const my = e.mysql;
    if (my?.command) r.push(['mysql command', my.command]);
    if (my?.errno) r.push(['mysql errno', String(my.errno)]);
    if (my?.rollback) r.push(['mysql rollback', 'yes']);
    if (my?.skipped) r.push(['mysql skipped', my.skipped]);
    return r;
  });

  const body = $derived(event?.body);
  const b64 = $derived(body?.encoding === 'base64');
</script>

<Modal open={event !== null} size="wide" title={event ? `Event #${event.seq}` : 'Event'} {onclose}>
  {#if event}
    <dl class="fields">
      {#each rows as [k, v] (k)}
        <dt>{k}</dt>
        <dd class="mono">{printable(v, true)}</dd>
      {/each}
    </dl>

    {#if event.applied && event.applied.length > 0}
      <section>
        <h3>Applied actions</h3>
        <table class="data">
          <thead><tr><th scope="col">#</th><th scope="col">Rule</th><th scope="col">Action</th></tr></thead>
          <tbody>
            {#each event.applied as a, i (i)}
              <tr><td>{i + 1}</td><td class="mono">{printable(a.rule)}</td><td class="mono">{printable(a.action)}</td></tr>
            {/each}
          </tbody>
        </table>
      </section>
    {/if}

    <section>
      <h3>Body</h3>
      {#if !body}
        <p class="muted small">No body captured. Set log.capture_bodies: true in the config to record bodies of mutated responses.</p>
      {:else}
        <p class="small muted">
          {b64 ? 'Binary body, shown as base64 and hex.' : 'Text body.'}
          {#if body.truncated}<span class="badge warn">capture truncated at the size cap</span>{/if}
        </p>
        <div class="diff">
          <div class="side">
            <h4>Before the fault</h4>
            <pre class="mono" aria-label="Body before the fault">{b64 ? body.before ?? '' : printable(body.before, true)}</pre>
            {#if b64 && body.before}
              <pre class="mono hex" aria-label="Hex dump before the fault">{hexDump(body.before)}</pre>
            {/if}
          </div>
          <div class="side">
            <h4>After the fault</h4>
            <pre class="mono" aria-label="Body after the fault">{b64 ? body.after ?? '' : printable(body.after, true)}</pre>
            {#if b64 && body.after}
              <pre class="mono hex" aria-label="Hex dump after the fault">{hexDump(body.after)}</pre>
            {/if}
          </div>
        </div>
      {/if}
    </section>
  {/if}
</Modal>

<style>
  .fields {
    display: grid;
    grid-template-columns: 120px 1fr;
    gap: 4px var(--s3);
    margin: 0;
  }
  dt {
    color: var(--text-3);
    font-size: 12px;
    font-weight: 600;
    padding-top: 1px;
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
  }
  .diff {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--s3);
  }
  .side {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: var(--s1);
  }
  h4 {
    font-size: 12px;
    color: var(--text-3);
  }
  pre {
    margin: 0;
    padding: var(--s2);
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    max-height: 320px;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  pre.hex {
    white-space: pre;
  }
</style>

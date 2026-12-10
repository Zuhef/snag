<script lang="ts">
  import { api, ApiError, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { confirmer } from '../lib/confirm.svelte';
  import type { FieldError } from '../lib/types';
  import { fmtCountdown } from '../lib/util';
  import Modal from './Modal.svelte';

  const MAX_IMPORT = 1 << 20;

  let fileInput: HTMLInputElement | undefined = $state();
  let busy = $state(false);
  let importError = $state<{ file: string; message: string; errors: FieldError[] } | null>(null);

  const st = $derived(app.state);

  async function togglePanic() {
    if (!st) return;
    busy = true;
    try {
      const r = await api.setPanic(!st.panic);
      app.toast('info', r.panic ? 'Panic mode on: every rule is bypassed' : 'Panic mode off: rules apply again');
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Panic toggle failed: ${errorMessage(e)}`);
    } finally {
      busy = false;
    }
  }

  /** Panic mode for a while: every rule applies again when it ends. */
  async function timedPanic(ttl: string) {
    busy = true;
    try {
      await api.setPanic(true, ttl);
      app.toast('info', `Panic mode on for ${ttl}: faults return automatically`);
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Timed panic failed: ${errorMessage(e)}`);
    } finally {
      busy = false;
    }
  }

  const autoOff = $derived(st?.panic && st.panicExpiresAt ? fmtCountdown(Date.parse(st.panicExpiresAt) - app.serverNow) : '');

  async function exportYAML() {
    try {
      const yaml = await api.exportYAML();
      const blob = new Blob([yaml], { type: 'application/yaml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'snag.yaml';
      a.rel = 'noopener';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      app.toast('error', `Export failed: ${errorMessage(e)}`);
    }
  }

  function contentTypeFor(name: string, text: string): string {
    const n = name.toLowerCase();
    if (n.endsWith('.json')) return 'application/json';
    if (n.endsWith('.yaml') || n.endsWith('.yml')) return 'application/yaml';
    return text.trimStart().startsWith('{') ? 'application/json' : 'application/yaml';
  }

  async function importFile(ev: Event) {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    if (file.size > MAX_IMPORT) {
      importError = { file: file.name, message: 'The file is larger than 1 MiB, the API limit.', errors: [] };
      return;
    }
    const ok = await confirmer.ask({
      title: 'Import configuration',
      message: `Replace the whole running configuration (proxies and rules) with "${file.name}"? Listeners that change restart.`,
      confirmLabel: 'Import and apply',
      danger: true,
    });
    if (!ok) return;
    busy = true;
    try {
      // Sent byte for byte: the file is never parsed and re-encoded here.
      const text = await file.text();
      const r = await api.importConfig(text, contentTypeFor(file.name, text));
      app.toast('info', `Imported ${file.name} (version ${r.version})`);
      // An exported config is a snapshot: rules past their deadline are
      // dropped when it is applied.
      if (r.expired && r.expired.length > 0) app.toast('info', `Expired rules dropped: ${r.expired.join(', ')}`);
      importError = null;
      await app.refreshState();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return;
      importError = { file: file.name, message: errorMessage(e), errors: e instanceof ApiError ? e.fieldErrors() : [] };
    } finally {
      busy = false;
    }
  }

  async function reset() {
    const ok = await confirmer.ask({
      title: 'Reset',
      message: 'Disable every rule and reset all counters and statistics? Proxies keep running.',
      confirmLabel: 'Reset',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.reset();
      app.toast('info', 'All rules disabled and statistics reset');
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Reset failed: ${errorMessage(e)}`);
    }
  }

  const connLabel = $derived(
    app.conn === 'open' ? 'live' : app.conn === 'connecting' ? 'connecting' : `reconnecting${app.attempts > 1 ? ` (try ${app.attempts})` : ''}`,
  );
</script>

<header class="top">
  <div class="brand">
    <h1>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="/logo-dark.svg" />
        <img class="wordmark" src="/logo-light.svg" alt="snag" />
      </picture>
    </h1>
  </div>
  {#if st}
    <span class="badge {st.panic ? 'err' : 'ok'}" data-testid="run-state">
      <span class="dot {st.panic ? 'err' : 'ok'}" aria-hidden="true"></span>
      {st.panic ? 'panic: rules bypassed' : 'running'}{autoOff ? ` (auto-off in ${autoOff})` : ''}
    </span>
    <span class="meta small">
      <span class="muted">seed</span>
      <span class="mono" data-testid="seed" title={st.seedExact ? 'Random seed of this run' : 'This browser cannot read the exact seed; the value may be rounded'}
        >{st.seedExact ? '' : '≈'}{st.seed}</span
      >
      <span class="muted">version</span> <span class="mono">{st.version}</span>
    </span>
  {/if}
  <span class="conn small" role="status" aria-live="polite">
    <span class="dot {app.conn === 'open' ? 'ok' : 'warn'}" aria-hidden="true"></span>
    <span><span class="sr-only">Event stream:</span> {connLabel}</span>
  </span>
  <span class="grow"></span>
  <div class="actions">
    <button type="button" class="btn" onclick={exportYAML}>Export YAML</button>
    <button type="button" class="btn" disabled={busy} onclick={() => fileInput?.click()}>Import…</button>
    <input
      bind:this={fileInput}
      class="sr-only"
      type="file"
      accept=".yaml,.yml,.json,application/json,application/yaml"
      tabindex="-1"
      aria-hidden="true"
      data-testid="import-file"
      onchange={importFile}
    />
    <button type="button" class="btn" onclick={reset}>Reset…</button>
    <span class="timed" role="group" aria-label="Timed panic: faults return automatically">
      <span class="small muted">panic for</span>
      {#each ['30s', '5m'] as d (d)}
        <button
          type="button"
          class="btn sm"
          disabled={busy || !st}
          onclick={() => timedPanic(d)}
          aria-label={`Panic for ${d} (faults return automatically)`}
          title={`Bypass every rule for ${d}; faults return automatically`}>{d}</button
        >
      {/each}
    </span>
    <button
      type="button"
      class="btn panic {st?.panic ? 'on' : ''}"
      aria-pressed={st?.panic ?? false}
      disabled={busy || !st}
      onclick={togglePanic}
      title="Kill switch: bypass every rule at once"
    >
      <span class="pwr" aria-hidden="true">⏻</span>
      {st?.panic ? 'Panic on — resume rules' : 'Panic'}
    </button>
  </div>
</header>

<Modal open={importError !== null} title="Import failed" onclose={() => (importError = null)}>
  {#if importError}
    <p>
      <strong class="mono">{importError.file}</strong> was not applied; the running configuration is unchanged.
    </p>
    <div class="alert" role="alert" data-testid="import-errors">
      {importError.message}
      {#if importError.errors.length > 0}
        <ul>
          {#each importError.errors as e, i (i)}
            <li><code>{e.field || '(config)'}</code>: {e.error}</li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn primary" onclick={() => (importError = null)}>Close</button>
  {/snippet}
</Modal>

<style>
  .top {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s3);
    padding: var(--s2) var(--s4);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    min-height: 56px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: var(--s2);
  }
  .wordmark {
    display: block;
    height: 38px;
    width: auto;
  }
  h1 {
    font-size: 18px;
    font-weight: 750;
    letter-spacing: -0.01em;
  }
  .meta {
    display: inline-flex;
    align-items: center;
    gap: var(--s1);
  }
  .meta .mono + .muted {
    margin-left: var(--s2);
  }
  .conn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-2);
  }
  .grow {
    flex: 1;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s2);
  }
  .timed {
    display: inline-flex;
    align-items: center;
    gap: var(--s1);
  }
  .panic {
    border-color: var(--danger);
    color: var(--danger);
    font-weight: 700;
    min-width: 96px;
  }
  .panic:hover:not(:disabled) {
    background: var(--danger-soft);
  }
  .panic.on {
    background: var(--danger);
    color: var(--on-danger);
  }
  .panic.on:hover:not(:disabled) {
    background: var(--danger);
    filter: brightness(1.1);
  }
  .pwr {
    font-size: 15px;
  }
</style>

<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { FieldError, Protocol, ProxySpec, ProxyView, TLSSpec } from '../lib/types';
  import { PROTOCOLS } from '../lib/types';
  import { fieldErrorFor, uid } from '../lib/util';
  import Modal from './Modal.svelte';

  interface Props {
    open: boolean;
    /** The proxy to edit; null creates a new one. */
    proxy: ProxyView | null;
    onclose: () => void;
  }

  let { open, proxy, onclose }: Props = $props();

  let name = $state('');
  let protocol = $state<Protocol>('http');
  let listen = $state('');
  let upstream = $state('');
  let maxConns = $state('0');
  let enabled = $state(true);
  let allowRemote = $state(false);
  let tlsUpstream = $state(false);
  let serverName = $state('');
  let caFile = $state('');
  let insecure = $state(false);
  let clientTLS = $state('deny');

  let saving = $state(false);
  let error = $state('');
  let errors = $state<FieldError[]>([]);

  const ids = {
    name: uid('p'),
    protocol: uid('p'),
    listen: uid('p'),
    upstream: uid('p'),
    maxConns: uid('p'),
    serverName: uid('p'),
    caFile: uid('p'),
    clientTLS: uid('p'),
  };

  // Reset the form whenever the dialog opens.
  $effect(() => {
    if (!open) return;
    const p = proxy;
    untrack(() => reset(p));
  });

  function reset(p: ProxyView | null) {
    name = p?.name ?? '';
    protocol = p?.protocol ?? 'http';
    listen = p?.listen ?? '';
    upstream = p?.upstream ?? '';
    maxConns = String(p?.max_conns ?? 0);
    enabled = p?.enabled ?? true;
    allowRemote = p?.allow_remote ?? false;
    tlsUpstream = p?.tls?.upstream ?? false;
    serverName = p?.tls?.server_name ?? '';
    caFile = p?.tls?.ca_file ?? '';
    insecure = p?.tls?.insecure_skip_verify ?? false;
    clientTLS = p?.pg?.client_tls || p?.mysql?.client_tls || 'deny';
    error = '';
    errors = [];
    saving = false;
  }

  const editing = $derived(proxy !== null);
  // An http proxy with a mock block may have no upstream; saving keeps the block.
  const upstreamOptional = $derived(protocol === 'http' && !!proxy?.status.mock);
  const nameHint = $derived(/^[a-z0-9][a-z0-9-]{0,62}$/.test(name) || name === '' ? '' : 'Use lowercase letters, digits and dashes (max 63).');
  const listenHint = $derived(
    /^(\[[0-9a-fA-F:.]+\]|[^:\s]*):\d{1,5}$/.test(listen) || listen === '' ? '' : 'Use host:port or :port (for example 127.0.0.1:18080).',
  );

  function build(): ProxySpec {
    const spec: ProxySpec = { name: name.trim(), protocol, listen: listen.trim(), upstream: upstream.trim(), enabled };
    const mc = Number(maxConns);
    if (Number.isFinite(mc) && mc !== 0) spec.max_conns = Math.trunc(mc);
    if (allowRemote) spec.allow_remote = true;
    // Start from the proxy's tls block, so the client TLS fields this form
    // does not show are written back unchanged.
    const tls: TLSSpec = { ...(proxy?.tls ?? {}) };
    delete tls.upstream;
    delete tls.server_name;
    delete tls.ca_file;
    delete tls.insecure_skip_verify;
    if (tlsUpstream) tls.upstream = true;
    if (serverName.trim()) tls.server_name = serverName.trim();
    if (caFile.trim()) tls.ca_file = caFile.trim();
    if (insecure) tls.insecure_skip_verify = true;
    if (Object.keys(tls).length > 0) spec.tls = tls;
    if ((protocol === 'pg' || protocol === 'mysql') && clientTLS && clientTLS !== 'deny') spec[protocol] = { client_tls: clientTLS };
    return spec;
  }

  const known = ['name', 'protocol', 'listen', 'upstream', 'max_conns', 'enabled', 'allow_remote', 'tls.upstream', 'tls.server_name', 'tls.ca_file', 'tls.insecure_skip_verify', 'pg.client_tls', 'mysql.client_tls'];
  const otherErrors = $derived(errors.filter((e) => !known.includes(e.field)));
  const fe = (f: string) => fieldErrorFor(errors, f);

  async function submit(ev: SubmitEvent) {
    ev.preventDefault();
    saving = true;
    error = '';
    errors = [];
    try {
      const spec = build();
      if (editing && proxy) await api.updateProxy(proxy.name, spec);
      else await api.createProxy(spec);
      app.toast('info', `Proxy ${spec.name} ${editing ? 'updated' : 'created'}`);
      await app.refreshState();
      if (!editing) app.selectedProxy = spec.name;
      onclose();
    } catch (e) {
      error = errorMessage(e);
      if (e instanceof ApiError) errors = e.fieldErrors();
    } finally {
      saving = false;
    }
  }
</script>

<Modal {open} title={editing ? `Edit proxy ${proxy?.name ?? ''}` : 'Add proxy'} {onclose}>
  <form id="proxy-form" class="form" onsubmit={submit} novalidate>
    {#if error}
      <div class="alert" role="alert">
        {error}
        {#if otherErrors.length > 0}
          <ul>
            {#each otherErrors as e, i (i)}
              <li><code>{e.field || '(proxy)'}</code>: {e.error}</li>
            {/each}
          </ul>
        {/if}
      </div>
    {/if}
    <div class="grid-2">
      <div class="field">
        <label for={ids.name}>Name</label>
        <input id={ids.name} type="text" bind:value={name} readonly={editing} required autocomplete="off" spellcheck="false" aria-invalid={!!fe('name')} />
        {#if fe('name')}<span class="field-error">{fe('name')}</span>{:else if nameHint}<span class="hint">{nameHint}</span>{/if}
      </div>
      <div class="field">
        <label for={ids.protocol}>Protocol</label>
        <select id={ids.protocol} bind:value={protocol} aria-invalid={!!fe('protocol')}>
          {#each PROTOCOLS as p (p)}
            <option value={p}>{p}</option>
          {/each}
        </select>
        {#if fe('protocol')}<span class="field-error">{fe('protocol')}</span>{/if}
      </div>
      <div class="field">
        <label for={ids.listen}>Listen</label>
        <input id={ids.listen} type="text" bind:value={listen} placeholder={protocol === 'redis' ? '127.0.0.1:16379' : protocol === 'mysql' ? '127.0.0.1:13306' : '127.0.0.1:18080'} required spellcheck="false" aria-invalid={!!fe('listen')} />
        {#if fe('listen')}<span class="field-error">{fe('listen')}</span>{:else if listenHint}<span class="hint">{listenHint}</span>{:else}<span class="hint">A bare :port binds 127.0.0.1.</span>{/if}
      </div>
      <div class="field">
        <label for={ids.upstream}>Upstream</label>
        <input id={ids.upstream} type="text" bind:value={upstream} placeholder="127.0.0.1:8080" required={!upstreamOptional} spellcheck="false" aria-invalid={!!fe('upstream')} />
        {#if fe('upstream')}<span class="field-error">{fe('upstream')}</span>{:else if upstreamOptional}<span class="hint">Optional: without one, requests no mock route matches get the unmatched answer.</span>{/if}
      </div>
      <div class="field">
        <label for={ids.maxConns}>Max connections (0 = unlimited)</label>
        <input id={ids.maxConns} type="number" min="0" step="1" bind:value={maxConns} aria-invalid={!!fe('max_conns')} />
        {#if fe('max_conns')}<span class="field-error">{fe('max_conns')}</span>{/if}
      </div>
      <div class="field checks">
        <span class="label">Options</span>
        <label class="check"><input type="checkbox" bind:checked={enabled} /> Enabled (listening)</label>
        <label class="check"><input type="checkbox" bind:checked={allowRemote} /> Allow non-loopback listen address</label>
        {#if fe('enabled')}<span class="field-error">{fe('enabled')}</span>{/if}
        {#if fe('allow_remote')}<span class="field-error">{fe('allow_remote')}</span>{/if}
      </div>
    </div>

    <fieldset>
      <legend>TLS to upstream</legend>
      <div class="grid-2">
        <div class="field checks">
          <label class="check"><input type="checkbox" bind:checked={tlsUpstream} /> Connect to the upstream over TLS</label>
          <label class="check"><input type="checkbox" bind:checked={insecure} /> Skip certificate verification (insecure)</label>
          {#if fe('tls.upstream')}<span class="field-error">{fe('tls.upstream')}</span>{/if}
          {#if fe('tls.insecure_skip_verify')}<span class="field-error">{fe('tls.insecure_skip_verify')}</span>{/if}
        </div>
        <div class="field">
          <label for={ids.serverName}>Server name (SNI)</label>
          <input id={ids.serverName} type="text" bind:value={serverName} spellcheck="false" aria-invalid={!!fe('tls.server_name')} />
          {#if fe('tls.server_name')}<span class="field-error">{fe('tls.server_name')}</span>{/if}
        </div>
        <div class="field">
          <label for={ids.caFile}>CA file</label>
          <input id={ids.caFile} type="text" bind:value={caFile} spellcheck="false" aria-invalid={!!fe('tls.ca_file')} />
          {#if fe('tls.ca_file')}<span class="field-error">{fe('tls.ca_file')}</span>{/if}
        </div>
      </div>
    </fieldset>

    {#if protocol === 'pg' || protocol === 'mysql'}
      <div class="field">
        <label for={ids.clientTLS}>Client TLS ({protocol === 'pg' ? 'Postgres' : 'MySQL'})</label>
        <select id={ids.clientTLS} bind:value={clientTLS} aria-invalid={!!fe(`${protocol}.client_tls`)}>
          <option value="deny">{protocol === 'pg' ? 'deny: answer SSLRequest with N (L7 faults work)' : 'deny: hide TLS from the client (L7 faults work)'}</option>
          <option value="passthrough">passthrough: relay TLS (L4 faults only)</option>
        </select>
        {#if fe(`${protocol}.client_tls`)}<span class="field-error">{fe(`${protocol}.client_tls`)}</span>{/if}
      </div>
    {/if}
  </form>
  {#snippet footer()}
    <button type="button" class="btn" onclick={onclose}>Cancel</button>
    <button type="submit" form="proxy-form" class="btn primary" disabled={saving}>{saving ? 'Saving…' : editing ? 'Save proxy' : 'Create proxy'}</button>
  {/snippet}
</Modal>

<style>
  .form {
    display: flex;
    flex-direction: column;
    gap: var(--s4);
  }
  .checks {
    gap: var(--s2);
  }
</style>

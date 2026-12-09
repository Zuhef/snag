<script lang="ts">
  import { api, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { confirmer } from '../lib/confirm.svelte';
  import type { ProxyView, Rule } from '../lib/types';
  import { ownValue, printable } from '../lib/util';
  import RuleCard from './RuleCard.svelte';

  interface Props {
    onnewrule: () => void;
    onpreset: () => void;
    onedit: (r: Rule) => void;
    oneditproxy: (p: ProxyView) => void;
    onaddproxy: () => void;
  }

  let { onnewrule, onpreset, onedit, oneditproxy, onaddproxy }: Props = $props();

  const proxy = $derived(app.state?.proxies.find((p) => p.name === app.selectedProxy) ?? null);
  const rules = $derived(
    (app.state?.rules ?? []).filter((r) => r.proxy === '*' || (proxy !== null && r.proxy === proxy.name)),
  );
  const stats = $derived(proxy ? ownValue(app.stats?.proxies, proxy.name) : undefined);

  async function deleteRule(r: Rule) {
    const ok = await confirmer.ask({
      title: 'Delete rule',
      message: `Delete rule "${r.name}"? This cannot be undone.`,
      confirmLabel: 'Delete rule',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteRule(r.name);
      app.toast('info', `Rule ${r.name} deleted`);
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Could not delete ${r.name}: ${errorMessage(e)}`);
    }
  }

  async function deleteProxy(p: ProxyView) {
    const used = (app.state?.rules ?? []).filter((r) => r.proxy === p.name).length;
    const ok = await confirmer.ask({
      title: 'Delete proxy',
      message: `Delete proxy "${p.name}" and stop its listener on ${p.listen}?${used > 0 ? ` ${used} rule(s) still reference it; delete them first or the server will refuse.` : ''}`,
      confirmLabel: 'Delete proxy',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteProxy(p.name);
      app.toast('info', `Proxy ${p.name} deleted`);
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Could not delete ${p.name}: ${errorMessage(e)}`);
    }
  }
</script>

{#if !proxy}
  <div class="empty card">
    <strong>No proxies yet</strong>
    Add a proxy in front of a service, then add rules to inject faults.
    <div class="cta"><button type="button" class="btn primary" onclick={onaddproxy}>Add proxy</button></div>
  </div>
  {#if rules.length > 0}
    <div class="toolbar rules-bar">
      <h2>Rules for every proxy (*) <span class="muted small">({rules.length})</span></h2>
    </div>
    <div class="rules">
      {#each rules as r (r.name)}
        <RuleCard rule={r} global={true} {onedit} ondelete={deleteRule} />
      {/each}
    </div>
  {/if}
{:else}
  <section class="proxy-head card" aria-label={`Proxy ${proxy.name}`}>
    <div class="title">
      <h2 class="mono">{printable(proxy.name)}</h2>
      <span class="badge">{proxy.protocol}</span>
      {#if !proxy.enabled}
        <span class="badge warn">down (disabled)</span>
      {:else if proxy.status.error}
        <span class="badge err">error</span>
      {:else if proxy.status.listening}
        <span class="badge ok">listening</span>
      {:else}
        <span class="badge warn">not listening</span>
      {/if}
      <span class="grow"></span>
      <button type="button" class="btn sm" onclick={() => oneditproxy(proxy)}>Edit proxy</button>
      <button type="button" class="btn sm danger" onclick={() => deleteProxy(proxy)}>Delete proxy</button>
    </div>
    <p class="route mono">
      {printable(proxy.status.addr || proxy.listen)} → {printable(proxy.upstream)}{proxy.tls?.upstream ? ' (TLS)' : ''}
    </p>
    {#if proxy.status.error}
      <p class="err small" role="alert">{printable(proxy.status.error)}</p>
    {/if}
    <div class="stat-row">
      <div class="stat"><span class="v">{proxy.status.active_conns}</span><span class="k">active connections</span></div>
      <div class="stat"><span class="v">{stats?.requests ?? 0}</span><span class="k">requests</span></div>
      <div class="stat"><span class="v">{stats?.faults ?? 0}</span><span class="k">faults</span></div>
      <div class="stat"><span class="v">{stats?.errors ?? 0}</span><span class="k">errors</span></div>
    </div>
  </section>

  <div class="toolbar rules-bar">
    <h2>Rules <span class="muted small">({rules.length})</span></h2>
    <span class="grow"></span>
    <button type="button" class="btn" onclick={onpreset}>From preset…</button>
    <button type="button" class="btn primary" onclick={onnewrule}>+ New rule</button>
  </div>

  {#if rules.length === 0}
    <div class="empty card">
      <strong>No rules yet</strong>
      Add one with “+ New rule” or apply a preset.
    </div>
  {:else}
    <div class="rules">
      {#each rules as r (r.name)}
        <RuleCard rule={r} global={r.proxy === '*'} {onedit} ondelete={deleteRule} />
      {/each}
    </div>
  {/if}
{/if}

<style>
  .proxy-head {
    padding: var(--s4);
    display: flex;
    flex-direction: column;
    gap: var(--s2);
  }
  .title {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s2);
  }
  .title h2 {
    font-size: 18px;
    overflow-wrap: anywhere;
  }
  .grow {
    flex: 1;
  }
  .route {
    color: var(--text-2);
    overflow-wrap: anywhere;
  }
  .err {
    color: var(--danger);
    overflow-wrap: anywhere;
  }
  .rules-bar {
    margin-top: var(--s2);
  }
  .rules {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .cta {
    margin-top: var(--s3);
  }
</style>

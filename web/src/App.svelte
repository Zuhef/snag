<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { app } from './lib/app.svelte';
  import type { ProxyView, Rule } from './lib/types';
  import { fmtCountdown } from './lib/util';
  import ConfirmHost from './components/ConfirmHost.svelte';
  import Header from './components/Header.svelte';
  import LiveView from './components/LiveView.svelte';
  import LogView from './components/LogView.svelte';
  import PresetDialog from './components/PresetDialog.svelte';
  import ProxyDialog from './components/ProxyDialog.svelte';
  import ProxyList from './components/ProxyList.svelte';
  import RuleEditor from './components/RuleEditor.svelte';
  import RulesView from './components/RulesView.svelte';
  import Toasts from './components/Toasts.svelte';

  type Tab = 'rules' | 'live' | 'log';
  const TABS: { id: Tab; label: string }[] = [
    { id: 'rules', label: 'Rules' },
    { id: 'live', label: 'Live' },
    { id: 'log', label: 'Request log' },
  ];

  let tab = $state<Tab>(tabFromHash());
  let proxyDialog = $state<{ open: boolean; proxy: ProxyView | null }>({ open: false, proxy: null });
  let ruleDialog = $state<{ open: boolean; rule: Rule | null; proxy: string }>({ open: false, rule: null, proxy: '' });
  let presetDialog = $state<{ open: boolean; proxy: string }>({ open: false, proxy: '' });

  function tabFromHash(): Tab {
    const h = location.hash.replace(/^#\/?/, '');
    return h === 'live' || h === 'log' ? h : 'rules';
  }

  function selectTab(t: Tab, focus = false) {
    tab = t;
    if (location.hash !== `#${t}`) history.replaceState(null, '', `#${t}`);
    if (focus) document.getElementById(`tab-${t}`)?.focus();
  }

  function tabKey(e: KeyboardEvent, i: number) {
    let j = -1;
    if (e.key === 'ArrowRight') j = (i + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') j = (i + TABS.length - 1) % TABS.length;
    else if (e.key === 'Home') j = 0;
    else if (e.key === 'End') j = TABS.length - 1;
    if (j < 0) return;
    e.preventDefault();
    selectTab(TABS[j]!.id, true);
  }

  const onHash = () => (tab = tabFromHash());

  onMount(() => {
    window.addEventListener('hashchange', onHash);
    void app.start();
  });

  onDestroy(() => {
    window.removeEventListener('hashchange', onHash);
    app.stop();
  });
</script>

{#if app.sessionExpired}
  <main class="center">
    <div class="card notice" role="alert" data-testid="session-expired">
      <h1>Session expired</h1>
      <p>Session expired — reopen the Dashboard URL printed by <code>snag up</code>.</p>
      <p class="muted small">
        The dashboard signs in with the link (<code>http://127.0.0.1:…/auth?t=…</code>) shown in the terminal where snag
        runs. The session ends when snag restarts or the browser closes.
      </p>
    </div>
  </main>
{:else if !app.state}
  <main class="center">
    {#if app.loadError}
      <div class="card notice" role="alert">
        <h1>Cannot load snag</h1>
        <p>{app.loadError}</p>
        <button type="button" class="btn primary" onclick={() => app.start()}>Retry</button>
      </div>
    {:else}
      <p class="muted" role="status">Loading…</p>
    {/if}
  </main>
{:else}
  <div class="shell">
    <Header />
    {#if app.state.panic}
      <div class="banner danger" role="status">
        Panic mode is on: every rule is bypassed and traffic passes through untouched.
        {#if app.state.panicExpiresAt}
          <span data-testid="panic-countdown"
            >Faults return in {fmtCountdown(Date.parse(app.state.panicExpiresAt) - app.serverNow)}.</span
          >
        {/if}
      </div>
    {/if}
    {#if app.conn === 'reconnecting'}
      <div class="banner warn" role="status" data-testid="reconnecting">
        Event stream disconnected — reconnecting…
        <button type="button" class="btn sm" onclick={() => app.reconnectNow()}>Retry now</button>
      </div>
    {/if}
    {#if app.loadError}
      <div class="banner warn" role="alert">Could not refresh the state: {app.loadError}</div>
    {/if}
    <div class="body">
      <aside class="side">
        <ProxyList onadd={() => (proxyDialog = { open: true, proxy: null })} />
      </aside>
      <main class="main">
        <div class="tabs" role="tablist" aria-label="Views">
          {#each TABS as t, i (t.id)}
            <button
              type="button"
              role="tab"
              class="tab"
              id={`tab-${t.id}`}
              aria-selected={tab === t.id}
              aria-controls={`panel-${t.id}`}
              tabindex={tab === t.id ? 0 : -1}
              onclick={() => selectTab(t.id)}
              onkeydown={(e) => tabKey(e, i)}>{t.label}</button
            >
          {/each}
        </div>
        <div class="panel" role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
          {#if tab === 'rules'}
            <RulesView
              onnewrule={() => (ruleDialog = { open: true, rule: null, proxy: app.selectedProxy || '*' })}
              onpreset={() => (presetDialog = { open: true, proxy: app.selectedProxy })}
              onedit={(r) => (ruleDialog = { open: true, rule: r, proxy: r.proxy })}
              oneditproxy={(p) => (proxyDialog = { open: true, proxy: p })}
              onaddproxy={() => (proxyDialog = { open: true, proxy: null })}
            />
          {:else if tab === 'live'}
            <LiveView />
          {:else}
            <LogView />
          {/if}
        </div>
      </main>
    </div>
  </div>
  <ProxyDialog open={proxyDialog.open} proxy={proxyDialog.proxy} onclose={() => (proxyDialog = { open: false, proxy: null })} />
  <RuleEditor
    open={ruleDialog.open}
    rule={ruleDialog.rule}
    defaultProxy={ruleDialog.proxy}
    onclose={() => (ruleDialog = { open: false, rule: null, proxy: '' })}
  />
  <PresetDialog open={presetDialog.open} defaultProxy={presetDialog.proxy} onclose={() => (presetDialog = { open: false, proxy: '' })} />
{/if}
<ConfirmHost />
<Toasts />

<style>
  .shell {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  .body {
    flex: 1;
    display: grid;
    grid-template-columns: 250px minmax(0, 1fr);
    min-height: 0;
  }
  .side {
    border-right: 1px solid var(--border);
    background: var(--surface);
    min-width: 0;
  }
  .main {
    min-width: 0;
    padding: var(--s3) var(--s5) var(--s6);
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .panel {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    min-width: 0;
  }
  .center {
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: var(--s5);
  }
  .notice {
    max-width: 520px;
    padding: var(--s5) var(--s6);
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .notice h1 {
    font-size: 20px;
  }
  @media (max-width: 1100px) {
    .body {
      grid-template-columns: 210px minmax(0, 1fr);
    }
    .main {
      padding: var(--s3);
    }
  }
</style>

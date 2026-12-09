<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { actionSummary, triggerSummary } from '../lib/schema';
  import type { Action, FieldError, Rule, Trigger } from '../lib/types';
  import { ttlProblem, uid } from '../lib/util';
  import Modal from './Modal.svelte';

  interface Props {
    open: boolean;
    defaultProxy: string;
    onclose: () => void;
  }

  let { open, defaultProxy, onclose }: Props = $props();

  type Group = 'network' | 'http' | 'pg';
  interface Item {
    group: Group;
    name: string;
    title: string;
    description: string;
    trigger?: Trigger;
    actions: Action[];
  }

  let group = $state<Group>('network');
  let selected = $state('');
  let proxy = $state('');
  let ruleName = $state('');
  let ttl = $state('');
  let nameTouched = $state(false);
  let saving = $state(false);
  let error = $state('');
  let errors = $state<FieldError[]>([]);
  let loading = $state(false);

  const ids = { proxy: uid('pr'), name: uid('pr'), list: uid('pr'), ttl: uid('pr') };
  const groups: { id: Group; label: string }[] = [
    { id: 'network', label: 'Network' },
    { id: 'http', label: 'HTTP' },
    { id: 'pg', label: 'Postgres' },
  ];

  // Reset whenever the dialog opens; state refreshes must not reset it.
  $effect(() => {
    if (!open) return;
    const p = defaultProxy;
    untrack(() => {
      proxy = p || '*';
      setGroup(defaultGroup(p));
      ruleName = '';
      ttl = '';
      nameTouched = false;
      error = '';
      errors = [];
      saving = false;
      loading = true;
      void app.loadPresets().finally(() => (loading = false));
    });
  });

  function defaultGroup(p: string): Group {
    const proto = app.state?.proxies.find((x) => x.name === p)?.protocol;
    if (proto === 'http' || proto === 'grpc') return 'http';
    if (proto === 'pg') return 'pg';
    return 'network';
  }

  const items = $derived.by<Item[]>(() => {
    const c = app.presets;
    if (!c) return [];
    switch (group) {
      case 'network':
        return c.network.map((n) => ({
          group,
          name: n.name,
          title: n.name,
          description: `${n.rtt_ms} ms RTT, ${n.down_kbps} kbps down, ${n.up_kbps} kbps up (${n.source})`,
          actions: [{ profile: { name: n.name } }],
        }));
      case 'http':
        return c.http.map((h) => {
          const it: Item = { group, name: h.name, title: h.name, description: h.description, actions: h.actions };
          if (h.trigger && Object.keys(h.trigger).length > 0) it.trigger = h.trigger;
          return it;
        });
      case 'pg':
        return c.pg.map((p) => ({
          group,
          name: p.name,
          title: `${p.name} (${p.sqlstate})`,
          description: `${p.severity} in ${p.phase} phase. ${p.description}`,
          actions: [{ pg_error: { preset: p.name } }],
        }));
    }
    return [];
  });

  const current = $derived(items.find((i) => i.name === selected) ?? null);
  const ttlError = $derived(ttl.trim() === '' ? '' : ttlProblem(ttl));
  const proxies = $derived(app.state?.proxies ?? []);
  const compatible = $derived(
    proxies.filter((p) => group === 'network' || (group === 'http' ? p.protocol === 'http' : p.protocol === 'pg')),
  );

  function pick(name: string) {
    selected = name;
    if (!nameTouched) ruleName = name.replace(/_/g, '-');
    error = '';
    errors = [];
  }

  async function create() {
    if (!current) return;
    const rule: Rule = { name: ruleName.trim(), proxy, enabled: true, scope: 'rule', actions: current.actions };
    if (current.trigger) rule.trigger = current.trigger;
    if (ttl.trim() !== '') rule.ttl = ttl.trim();
    saving = true;
    error = '';
    errors = [];
    try {
      await api.createRule(rule);
      app.toast('info', `Rule ${rule.name} created from preset ${current.name}`);
      await app.refreshState();
      onclose();
    } catch (e) {
      error = errorMessage(e);
      if (e instanceof ApiError) errors = e.fieldErrors();
    } finally {
      saving = false;
    }
  }

  function setGroup(g: Group) {
    group = g;
    selected = '';
    error = '';
    errors = [];
    // "*" (every proxy) is offered for network profiles only.
    if (g !== 'network' && proxy === '*') {
      const all = app.state?.proxies ?? [];
      const ok = all.filter((p) => (g === 'http' ? p.protocol === 'http' : p.protocol === 'pg'));
      proxy = ok[0]?.name ?? all[0]?.name ?? '';
    }
  }

  function groupKey(e: KeyboardEvent, i: number) {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const n = groups.length;
    const next = groups[(i + (e.key === 'ArrowRight' ? 1 : n - 1)) % n]!;
    setGroup(next.id);
    document.getElementById(`${ids.list}-${next.id}`)?.focus();
  }
</script>

<Modal {open} title="Add rule from preset" size="wide" {onclose}>
  <div class="tabs" role="tablist" aria-label="Preset groups">
    {#each groups as g, i (g.id)}
      <button
        type="button"
        role="tab"
        class="tab"
        id={`${ids.list}-${g.id}`}
        aria-selected={group === g.id}
        aria-controls={ids.list}
        tabindex={group === g.id ? 0 : -1}
        onclick={() => setGroup(g.id)}
        onkeydown={(e) => groupKey(e, i)}>{g.label}</button
      >
    {/each}
  </div>

  <div class="layout">
    <div class="list" role="tabpanel" id={ids.list} aria-labelledby={`${ids.list}-${group}`}>
      {#if loading && items.length === 0}
        <p class="muted">Loading presets…</p>
      {:else if items.length === 0}
        <p class="muted">No presets in this group.</p>
      {:else}
        <ul aria-label="Presets">
          {#each items as it (it.name)}
            <li>
              <button type="button" class="preset" class:active={selected === it.name} aria-pressed={selected === it.name} onclick={() => pick(it.name)}>
                <span class="mono title">{it.title}</span>
                <span class="desc">{it.description}</span>
              </button>
            </li>
          {/each}
        </ul>
      {/if}
    </div>
    <div class="detail">
      {#if current}
        <h3 class="mono">{current.title}</h3>
        <p class="small">{current.description}</p>
        <p class="small"><span class="muted">Trigger:</span> {triggerSummary(current.trigger)}</p>
        <p class="small"><span class="muted">Actions:</span> {current.actions.map(actionSummary).join(', ')}</p>
        <div class="field">
          <label for={ids.proxy}>Apply to proxy</label>
          <select id={ids.proxy} bind:value={proxy} aria-invalid={errors.some((e) => e.field === 'proxy')}>
            {#if group === 'network'}<option value="*">* (every proxy)</option>{/if}
            {#each compatible as p (p.name)}
              <option value={p.name}>{p.name} ({p.protocol})</option>
            {/each}
            {#each proxies.filter((p) => !compatible.includes(p)) as p (p.name)}
              <option value={p.name}>{p.name} ({p.protocol}, not compatible)</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for={ids.name}>Rule name</label>
          <input
            id={ids.name}
            type="text"
            bind:value={ruleName}
            oninput={() => (nameTouched = true)}
            spellcheck="false"
            aria-invalid={errors.some((e) => e.field === 'name')}
          />
        </div>
        <div class="field">
          <label for={ids.ttl}>Delete after (optional)</label>
          <input
            id={ids.ttl}
            type="text"
            bind:value={ttl}
            placeholder="10m"
            spellcheck="false"
            autocomplete="off"
            aria-invalid={!!ttlError || errors.some((e) => e.field === 'ttl')}
          />
          {#if ttlError}<span class="field-error">{ttlError}</span>{:else}<span class="hint">A TTL such as 10m: the server deletes the rule then. Empty: it stays.</span>{/if}
        </div>
        {#if error}
          <div class="alert" role="alert">
            {error}
            {#if errors.length > 0}
              <ul>
                {#each errors as e, i (i)}
                  <li><code>{e.field || '(rule)'}</code>: {e.error}</li>
                {/each}
              </ul>
            {/if}
          </div>
        {/if}
      {:else}
        <p class="empty">Choose a preset to see what it does.</p>
      {/if}
    </div>
  </div>

  {#snippet footer()}
    <button type="button" class="btn" onclick={onclose}>Cancel</button>
    <button type="button" class="btn primary" disabled={!current || saving || !ruleName.trim() || !proxy || !!ttlError} onclick={create}>
      {saving ? 'Creating…' : 'Create rule'}
    </button>
  {/snippet}
</Modal>

<style>
  .layout {
    display: grid;
    grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr);
    gap: var(--s4);
    min-height: 320px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--s1);
    max-height: 52vh;
    overflow: auto;
  }
  .preset {
    width: 100%;
    display: flex;
    flex-direction: column;
    gap: 2px;
    text-align: left;
    padding: var(--s2) var(--s3);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: inherit;
    font: inherit;
    cursor: pointer;
  }
  .preset:hover {
    background: var(--surface-2);
  }
  .preset.active {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .title {
    font-weight: 650;
  }
  .desc {
    font-size: 12px;
    color: var(--text-3);
  }
  .detail {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    border-left: 1px solid var(--border);
    padding-left: var(--s4);
  }
</style>

<script lang="ts">
  import { untrack } from 'svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { RuleModel } from '../lib/ruleform';
  import { emptyModel, modelToRule, newActionModel, overlayRule, ruleToModel } from '../lib/ruleform';
  import type { Option, ParamDef } from '../lib/schema';
  import { actionDef, actionsFor, REDIS_CATEGORIES, REDIS_COMMAND_HINT, TRIGGER_KINDS } from '../lib/schema';
  import type { FieldError, Protocol, Rule } from '../lib/types';
  import { clone, errorsUnder, fieldErrorFor, fmtCountdown, uid } from '../lib/util';
  import Modal from './Modal.svelte';

  interface Props {
    open: boolean;
    /** The rule to edit; null creates a new one. */
    rule: Rule | null;
    defaultProxy: string;
    onclose: () => void;
  }

  let { open, rule, defaultProxy, onclose }: Props = $props();

  let model = $state<RuleModel>(emptyModel(''));
  /**
   * The document the form edits: the server's rule, or the last raw
   * document loaded into the form. Fields the form does not model are
   * sent back from it unchanged.
   */
  let base = $state.raw<Rule | null>(null);
  let mode = $state<'form' | 'raw'>('form');
  let rawText = $state('');
  let modeError = $state('');
  let validation = $state<{ ok: boolean; errors: FieldError[] } | null>(null);
  let validating = $state(false);
  let saveErrors = $state<FieldError[]>([]);
  let saveError = $state('');
  /** The document a failed save sent; its errors show until it changes. */
  let failedDoc = $state<string | null>(null);
  let saving = $state(false);
  let newKind = $state('');
  /** The document as opened; validation problems show once it changes. */
  let initialDoc = $state('');

  const formId = uid('rule-form');
  const ids = {
    name: uid('r'),
    proxy: uid('r'),
    scope: uid('r'),
    tkind: uid('r'),
    tval: uid('r'),
    won: uid('r'),
    woff: uid('r'),
    method: uid('r'),
    path: uid('r'),
    host: uid('r'),
    headers: uid('r'),
    gsvc: uid('r'),
    gmeth: uid('r'),
    stmt: uid('r'),
    rcmd: uid('r'),
    rkey: uid('r'),
    rcat: uid('r'),
    dir: uid('r'),
    raw: uid('r'),
    newKind: uid('r'),
    expiry: uid('r'),
    ttl: uid('r'),
    tabForm: uid('tab'),
    tabRaw: uid('tab'),
    panel: uid('panel'),
  };

  // Reset the editor whenever it opens (only open, rule and defaultProxy
  // are dependencies; state refreshes must not wipe edits).
  $effect(() => {
    if (!open) return;
    const r = rule;
    const p = defaultProxy;
    untrack(() => {
      const m = r ? ruleToModel(r) : emptyModel(p);
      model = m;
      base = r ? clone(r) : null;
      initialDoc = JSON.stringify(overlayRule(base, modelToRule(m).rule));
      mode = 'form';
      rawText = '';
      modeError = '';
      validation = null;
      saveErrors = [];
      saveError = '';
      failedDoc = null;
      saving = false;
      newKind = '';
      void app.loadPresets();
    });
  });

  const editing = $derived(rule !== null);
  const proxies = $derived(app.state?.proxies ?? []);
  const protocol = $derived<Protocol | '*'>(model.proxy === '*' ? '*' : (proxies.find((p) => p.name === model.proxy)?.protocol ?? '*'));
  const kinds = $derived(actionsFor(protocol));
  const built = $derived(modelToRule(model));
  /** What a form save sends. */
  const outgoing = $derived(overlayRule(base, built.rule));
  // A document starting with a brace is sent as JSON only when it parses
  // as JSON; otherwise it is YAML (a flow mapping such as {name: x} is
  // valid YAML, and the server reports YAML syntax errors with lines).
  const isJSON = (s: string) => {
    if (!s.trimStart().startsWith('{')) return false;
    try {
      JSON.parse(s);
      return true;
    } catch {
      return false;
    }
  };
  const docType = (s: string) => (isJSON(s) ? 'application/json' : 'application/yaml');
  const doc = $derived(mode === 'raw' ? rawText : JSON.stringify(outgoing));

  // Live validation against the server (debounced).
  $effect(() => {
    const d = doc;
    if (!open || d.trim() === '') return;
    const ctrl = new AbortController();
    const t = setTimeout(async () => {
      validating = true;
      try {
        const r = await api.validate(d, docType(d), ctrl.signal);
        validation = { ok: r.ok, errors: r.errors ?? [] };
      } catch (e) {
        if (ctrl.signal.aborted) return;
        validation = { ok: false, errors: [{ field: '', error: errorMessage(e) }] };
      } finally {
        if (!ctrl.signal.aborted) validating = false;
      }
    }, 300);
    return () => {
      clearTimeout(t);
      ctrl.abort();
    };
  });

  const clientErrors = $derived(mode === 'form' ? built.errors : []);
  const dirty = $derived(editing || doc !== initialDoc);
  // What the user edits: the raw text, or the whole form model (a form edit
  // can change nothing in the built rule, e.g. removing a malformed line).
  const editKey = $derived(mode === 'raw' ? `raw:${rawText}` : `form:${JSON.stringify(model)}`);
  const saveFailed = $derived(failedDoc !== null && failedDoc === editKey);
  const shownSaveError = $derived(saveFailed ? saveError : '');
  const shown = $derived<FieldError[]>(
    saveFailed && saveErrors.length > 0 ? saveErrors : dirty ? [...clientErrors, ...(validation?.errors ?? [])] : [],
  );
  const fe = (f: string) => fieldErrorFor(shown, f);

  function profileOptions(): Option[] {
    return (app.presets?.network ?? []).map((n) => ({ value: n.name, label: `${n.name} (${n.rtt_ms} ms, ${n.down_kbps} kbps down)` }));
  }

  function pgPresetOptions(): Option[] {
    return [{ value: '', label: 'none' }, ...(app.presets?.pg ?? []).map((p) => ({ value: p.name, label: `${p.name} (${p.sqlstate})` }))];
  }

  function redisPresetOptions(): Option[] {
    return [{ value: '', label: 'none' }, ...(app.presets?.redis ?? []).map((p) => ({ value: p.name, label: `${p.name} (${p.code})` }))];
  }

  function mysqlPresetOptions(): Option[] {
    return [{ value: '', label: 'none' }, ...(app.presets?.mysql ?? []).map((p) => ({ value: p.name, label: `${p.name} (${p.errno})` }))];
  }

  function optionsFor(kind: string, p: ParamDef): Option[] {
    if (kind === 'profile' && p.key === 'name') return profileOptions();
    if (kind === 'pg_error' && p.key === 'preset') return pgPresetOptions();
    if (kind === 'redis_error' && p.key === 'preset') return redisPresetOptions();
    if (kind === 'mysql_error' && p.key === 'preset') return mysqlPresetOptions();
    const opts = p.options ?? [];
    if (!p.required && !opts.some((o) => o.value === '')) return [{ value: '', label: 'not set' }, ...opts];
    return opts;
  }

  function addAction() {
    if (!newKind) return;
    const m = newActionModel(newKind);
    if (newKind === 'abort' && protocol === 'grpc') {
      m.values.status = '';
      m.values.code = '14';
    }
    if (newKind === 'profile') m.values.name = app.presets?.network[0]?.name ?? '';
    model.actions.push(m);
    newKind = '';
  }

  function moveAction(i: number, d: -1 | 1) {
    const j = i + d;
    if (j < 0 || j >= model.actions.length) return;
    const a = model.actions.slice();
    [a[i], a[j]] = [a[j]!, a[i]!];
    model.actions = a;
  }

  function setMode(next: 'form' | 'raw') {
    if (next === mode) return;
    modeError = '';
    if (next === 'raw') {
      // An untouched form shows the document exactly as the server sent
      // it; after form edits, the edited fields over that document.
      const unchanged = base !== null && JSON.stringify(outgoing) === initialDoc;
      rawText = JSON.stringify(unchanged ? base : outgoing, null, 2);
      mode = 'raw';
      return;
    }
    if (!isJSON(rawText)) {
      modeError = 'The form can only load JSON. Fix the document or keep editing it here.';
      return;
    }
    try {
      const parsed = JSON.parse(rawText) as Rule;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
      // Without ttl or expires_at, a save keeps the rule's deadline.
      model = ruleToModel({ ...parsed, actions: Array.isArray(parsed.actions) ? parsed.actions : [] }, rule?.expires_at ?? '');
      base = parsed;
      mode = 'form';
    } catch {
      modeError = 'The JSON is not a valid rule object; fix it before switching to the form.';
    }
  }

  function tabKey(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = mode === 'form' ? 'raw' : 'form';
      setMode(next);
      document.getElementById(next === 'form' ? ids.tabForm : ids.tabRaw)?.focus();
    }
  }

  async function submit(ev: SubmitEvent) {
    ev.preventDefault();
    saveErrors = [];
    saveError = '';
    failedDoc = editKey;
    let save: () => Promise<Rule>;
    if (mode === 'raw') {
      // The document is sent as written, JSON or YAML; the server decodes
      // it strictly and answers 400/422 with field paths.
      const text = rawText;
      if (text.trim() === '') {
        saveError = 'The document is empty.';
        return;
      }
      const ct = docType(text);
      save = () => (editing && rule ? api.updateRuleDoc(rule.name, text, ct) : api.createRuleDoc(text, ct));
    } else {
      if (built.errors.length > 0) {
        saveError = 'Fix the highlighted fields first.';
        saveErrors = built.errors;
        return;
      }
      const body = outgoing;
      save = () => (editing && rule ? api.updateRule(rule.name, body) : api.createRule(body));
    }
    saving = true;
    try {
      const saved = await save();
      const name = saved?.name || rule?.name || '';
      app.toast('info', `Rule ${name} ${editing ? 'saved' : 'created'}`);
      failedDoc = null;
      await app.refreshState();
      onclose();
    } catch (e) {
      saveError = errorMessage(e);
      if (e instanceof ApiError) saveErrors = e.fieldErrors();
      if (expiredWhileEditing(e)) saveError = 'The rule expired while you were editing it; your changes are still here.';
    } finally {
      saving = false;
    }
  }

  /** A failed save hit a rule whose deadline passed while it was open. */
  function expiredWhileEditing(e: unknown): boolean {
    if (!(e instanceof ApiError) || e.status !== 404 || !rule) return false;
    if (e.message === 'rule expired') return true;
    const at = rule.expires_at ? Date.parse(rule.expires_at) : Number.NaN;
    return Number.isFinite(at) && at <= app.serverNow;
  }

  const expiresIn = $derived(model.expiresAt ? fmtCountdown(Date.parse(model.expiresAt) - app.serverNow) : '');

  const showHTTP = $derived(protocol === 'http' || protocol === '*');
  const showGRPC = $derived(protocol === 'grpc' || protocol === '*');
  const showSQL = $derived(protocol === 'pg' || protocol === 'mysql' || protocol === '*');
  const showRedis = $derived(protocol === 'redis' || protocol === '*');
  const showHeaders = $derived(showHTTP || showGRPC);
  const triggerNumeric = $derived(['percent', 'every_nth', 'first_n', 'after_n'].includes(model.triggerKind));
</script>

<Modal {open} size="wide" title={editing ? `Edit rule ${rule?.name ?? ''}` : 'New rule'} {onclose}>
  <div class="tabs" role="tablist" aria-label="Editor mode">
    <button
      type="button"
      role="tab"
      class="tab"
      id={ids.tabForm}
      aria-selected={mode === 'form'}
      aria-controls={ids.panel}
      tabindex={mode === 'form' ? 0 : -1}
      onclick={() => setMode('form')}
      onkeydown={tabKey}>Form</button
    >
    <button
      type="button"
      role="tab"
      class="tab"
      id={ids.tabRaw}
      aria-selected={mode === 'raw'}
      aria-controls={ids.panel}
      tabindex={mode === 'raw' ? 0 : -1}
      onclick={() => setMode('raw')}
      onkeydown={tabKey}>Raw JSON / YAML</button
    >
  </div>

  {#if modeError}
    <div class="alert" role="alert">{modeError}</div>
  {/if}

  {#if shownSaveError || shown.length > 0}
    <div class="alert" role="alert" data-testid="rule-errors">
      {#if shownSaveError}<strong>{shownSaveError}</strong>{:else}<strong>{shown.length === 1 ? '1 problem' : `${shown.length} problems`}</strong>{/if}
      {#if shown.length > 0}
        <ul>
          {#each shown as e, i (i)}
            <li><code>{e.field || '(rule)'}</code>: {e.error}</li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}

  <form id={formId} class="form" onsubmit={submit} novalidate>
    <div role="tabpanel" id={ids.panel} aria-labelledby={mode === 'form' ? ids.tabForm : ids.tabRaw}>
      {#if mode === 'raw'}
        <div class="field">
          <label for={ids.raw}>Rule document</label>
          <textarea id={ids.raw} rows="20" spellcheck="false" bind:value={rawText} aria-invalid={shown.length > 0}></textarea>
          <span class="hint">
            Validated live by the server. JSON or YAML (including flow style); both can be saved.
          </span>
        </div>
      {:else}
        <div class="sections">
          <div class="grid-3">
            <div class="field">
              <label for={ids.name}>Name</label>
              <input id={ids.name} type="text" bind:value={model.name} readonly={editing} autocomplete="off" spellcheck="false" aria-invalid={!!fe('name')} />
              {#if fe('name')}<span class="field-error">{fe('name')}</span>{:else}<span class="hint">Lowercase letters, digits, dashes.</span>{/if}
            </div>
            <div class="field">
              <label for={ids.proxy}>Proxy</label>
              <select id={ids.proxy} bind:value={model.proxy} aria-invalid={!!fe('proxy')}>
                <option value="*">* (every proxy)</option>
                {#each proxies as p (p.name)}
                  <option value={p.name}>{p.name} ({p.protocol})</option>
                {/each}
                {#if model.proxy !== '*' && model.proxy !== '' && !proxies.some((p) => p.name === model.proxy)}
                  <option value={model.proxy}>{model.proxy} (unknown)</option>
                {/if}
              </select>
              {#if fe('proxy')}<span class="field-error">{fe('proxy')}</span>{/if}
            </div>
            <div class="field">
              <label for={ids.scope}>Counter scope</label>
              <select id={ids.scope} bind:value={model.scope} aria-invalid={!!fe('scope')}>
                <option value="rule">rule (one counter)</option>
                <option value="route">route (per route / statement / command)</option>
                <option value="connection">connection</option>
              </select>
              {#if fe('scope')}<span class="field-error">{fe('scope')}</span>{/if}
            </div>
          </div>
          <label class="check"><input type="checkbox" bind:checked={model.enabled} /> Enabled</label>

          <fieldset>
            <legend>Expiry</legend>
            <div class="grid-3">
              <div class="field">
                <label for={ids.expiry}>When the rule ends</label>
                <select
                  id={ids.expiry}
                  bind:value={model.expiry}
                  onchange={() => {
                    if (model.expiry === 'ttl' && model.ttl.trim() === '') model.ttl = '10m';
                  }}
                  aria-invalid={!!fe('expires_at')}
                >
                  {#if model.expiresAt}
                    <option value="keep">keep the current deadline (in {expiresIn})</option>
                    <option value="ttl">new deadline from now</option>
                    <option value="never">never (remove the expiry)</option>
                  {:else}
                    <option value="none">never</option>
                    <option value="ttl">delete it after a while</option>
                  {/if}
                </select>
                {#if fe('expires_at')}<span class="field-error">{fe('expires_at')}</span>{:else}<span class="hint">The server deletes an expired rule.</span>{/if}
              </div>
              {#if model.expiry === 'ttl'}
                <div class="field">
                  <label for={ids.ttl}>Delete after (TTL)</label>
                  <input id={ids.ttl} type="text" bind:value={model.ttl} placeholder="10m" spellcheck="false" autocomplete="off" aria-invalid={!!fe('ttl')} />
                  {#if fe('ttl')}<span class="field-error">{fe('ttl')}</span>{:else}<span class="hint">10ms to 168h, counted from the save.</span>{/if}
                </div>
              {/if}
            </div>
          </fieldset>

          <fieldset>
            <legend>Trigger</legend>
            <div class="grid-3">
              <div class="field">
                <label for={ids.tkind}>Fires on</label>
                <select
                  id={ids.tkind}
                  bind:value={model.triggerKind}
                  onchange={() => {
                    model.triggerValue = model.triggerKind === 'percent' ? '10' : model.triggerKind === 'every_nth' ? '2' : model.triggerKind === 'header' ? 'x-snag-fault' : model.triggerKind === 'always' ? '' : '5';
                  }}
                >
                  {#each TRIGGER_KINDS as t (t.kind)}
                    <option value={t.kind}>{t.label}</option>
                  {/each}
                </select>
              </div>
              {#if triggerNumeric || model.triggerKind === 'header'}
                {@const f = `trigger.${model.triggerKind}`}
                <div class="field">
                  <label for={ids.tval}>{model.triggerKind === 'header' ? 'Header name' : model.triggerKind === 'percent' ? 'Percent (0–100)' : 'N'}</label>
                  <input
                    id={ids.tval}
                    type={model.triggerKind === 'header' ? 'text' : 'number'}
                    step={model.triggerKind === 'percent' ? 'any' : '1'}
                    bind:value={model.triggerValue}
                    aria-invalid={!!fe(f)}
                  />
                  {#if fe(f)}<span class="field-error">{fe(f)}</span>{/if}
                </div>
              {:else if model.triggerKind === 'window'}
                <div class="field">
                  <label for={ids.won}>On for</label>
                  <input id={ids.won} type="text" bind:value={model.windowOn} placeholder="30s" aria-invalid={!!fe('trigger.window.on')} />
                  {#if fe('trigger.window.on')}<span class="field-error">{fe('trigger.window.on')}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.woff}>Then off for</label>
                  <input id={ids.woff} type="text" bind:value={model.windowOff} placeholder="90s" aria-invalid={!!fe('trigger.window.off')} />
                  {#if fe('trigger.window.off')}<span class="field-error">{fe('trigger.window.off')}</span>{/if}
                </div>
              {/if}
            </div>
            {#if fe('trigger')}<span class="field-error">{fe('trigger')}</span>{/if}
          </fieldset>

          <fieldset>
            <legend>Match (all set fields must match)</legend>
            <div class="grid-3">
              {#if showHTTP}
                <div class="field">
                  <label for={ids.method}>HTTP method</label>
                  <input id={ids.method} type="text" bind:value={model.match.method} placeholder="GET" aria-invalid={!!fe('match.method')} />
                  {#if fe('match.method')}<span class="field-error">{fe('match.method')}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.path}>Path glob</label>
                  <input id={ids.path} type="text" bind:value={model.match.path} placeholder="/v1/charges*" spellcheck="false" aria-invalid={!!fe('match.path')} />
                  {#if fe('match.path')}<span class="field-error">{fe('match.path')}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.host}>Host glob</label>
                  <input id={ids.host} type="text" bind:value={model.match.host} spellcheck="false" aria-invalid={!!fe('match.host')} />
                  {#if fe('match.host')}<span class="field-error">{fe('match.host')}</span>{/if}
                </div>
              {/if}
              {#if showGRPC}
                <div class="field">
                  <label for={ids.gsvc}>gRPC service glob</label>
                  <input id={ids.gsvc} type="text" bind:value={model.match.grpc_service} placeholder="pkg.Service" spellcheck="false" aria-invalid={!!fe('match.grpc_service')} />
                  {#if fe('match.grpc_service')}<span class="field-error">{fe('match.grpc_service')}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.gmeth}>gRPC method glob</label>
                  <input id={ids.gmeth} type="text" bind:value={model.match.grpc_method} spellcheck="false" aria-invalid={!!fe('match.grpc_method')} />
                  {#if fe('match.grpc_method')}<span class="field-error">{fe('match.grpc_method')}</span>{/if}
                </div>
              {/if}
              {#if showSQL}
                <div class="field">
                  <label for={ids.stmt}>SQL statement regexp</label>
                  <input id={ids.stmt} type="text" bind:value={model.match.statement} placeholder="^UPDATE" spellcheck="false" aria-invalid={!!fe('match.statement')} />
                  {#if fe('match.statement')}<span class="field-error">{fe('match.statement')}</span>{/if}
                </div>
              {/if}
              {#if showRedis}
                <div class="field">
                  <label for={ids.rcmd}>Redis command glob</label>
                  <input id={ids.rcmd} type="text" bind:value={model.match.redis_command} placeholder="config|set" spellcheck="false" aria-invalid={!!fe('match.redis_command')} />
                  {#if fe('match.redis_command')}<span class="field-error">{fe('match.redis_command')}</span>{:else}<span class="hint">{REDIS_COMMAND_HINT}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.rkey}>Redis key glob</label>
                  <input id={ids.rkey} type="text" bind:value={model.match.redis_key} placeholder="session:*" spellcheck="false" aria-invalid={!!fe('match.redis_key')} />
                  {#if fe('match.redis_key')}<span class="field-error">{fe('match.redis_key')}</span>{/if}
                </div>
                <div class="field">
                  <label for={ids.rcat}>Redis category</label>
                  <select id={ids.rcat} bind:value={model.match.redis_category} aria-invalid={!!fe('match.redis_category')}>
                    <option value="">not set</option>
                    {#each REDIS_CATEGORIES as c (c)}
                      <option value={c}>{c}</option>
                    {/each}
                    {#if model.match.redis_category && !REDIS_CATEGORIES.includes(model.match.redis_category)}
                      <option value={model.match.redis_category}>{model.match.redis_category} (unknown)</option>
                    {/if}
                  </select>
                  {#if fe('match.redis_category')}<span class="field-error">{fe('match.redis_category')}</span>{/if}
                </div>
              {/if}
              <div class="field">
                <label for={ids.dir}>Default direction (L4)</label>
                <select id={ids.dir} bind:value={model.match.direction} aria-invalid={!!fe('match.direction')}>
                  <option value="">not set</option>
                  <option value="both">both</option>
                  <option value="up">up</option>
                  <option value="down">down</option>
                </select>
                {#if fe('match.direction')}<span class="field-error">{fe('match.direction')}</span>{/if}
              </div>
            </div>
            {#if showHeaders}
              <div class="field">
                <label for={ids.headers}>Header globs</label>
                <textarea id={ids.headers} rows="2" bind:value={model.match.headers} placeholder="X-Tenant: acme-*" aria-invalid={!!fe('match.headers')}></textarea>
                {#if fe('match.headers')}<span class="field-error">{fe('match.headers')}</span>{:else}<span class="hint">One "Name: glob" per line.</span>{/if}
              </div>
            {/if}
            {#if fe('match')}<span class="field-error">{fe('match')}</span>{/if}
          </fieldset>

          <fieldset>
            <legend>Actions (applied in order, 1 to 8)</legend>
            {#if model.actions.length === 0}
              <p class="muted small">No actions yet — add one below.</p>
            {/if}
            <ol class="actions">
              {#each model.actions as a, i (a)}
                {@const def = actionDef(a.kind)}
                {@const base = `actions[${i}]`}
                <li class="action-row">
                  <div class="action-head">
                    <strong>{i + 1}. {def?.label ?? a.kind}</strong>
                    <span class="muted small">{def?.help ?? 'Unknown action: edit it in the Raw tab.'}</span>
                    <span class="grow"></span>
                    <button type="button" class="btn sm ghost" aria-label={`Move action ${i + 1} up`} disabled={i === 0} onclick={() => moveAction(i, -1)}>↑</button>
                    <button type="button" class="btn sm ghost" aria-label={`Move action ${i + 1} down`} disabled={i === model.actions.length - 1} onclick={() => moveAction(i, 1)}>↓</button>
                    <button type="button" class="btn sm danger" aria-label={`Remove action ${i + 1}`} onclick={() => model.actions.splice(i, 1)}>Remove</button>
                  </div>
                  {#if errorsUnder(shown, base).some((e) => e.field === base)}
                    <span class="field-error">{fe(base)}</span>
                  {/if}
                  {#if def && def.params.length > 0}
                    <div class="grid-3">
                      {#each def.params as p (p.key)}
                        {@const f = `${base}.${a.kind}.${p.key}`}
                        {@const pid = `${formId}-a${i}-${p.key}`}
                        <div class="field" class:wide={p.type === 'map' || p.type === 'list' || p.type === 'json' || p.key === 'body'}>
                          {#if p.type === 'bool'}
                            <span class="label">{p.label}</span>
                            <label class="check"><input type="checkbox" bind:checked={a.bools[p.key]} /> {p.label}</label>
                          {:else}
                            <label for={pid}>{p.label}{p.unit ? ` (${p.unit})` : ''}{p.required ? '' : ' (optional)'}</label>
                            {#if p.type === 'int' || p.type === 'float'}
                              <input id={pid} type="number" step={p.type === 'int' ? '1' : 'any'} bind:value={a.values[p.key]} aria-invalid={!!fe(f)} />
                            {:else if p.type === 'select'}
                              <select id={pid} bind:value={a.values[p.key]} aria-invalid={!!fe(f)}>
                                {#each optionsFor(a.kind, p) as o (o.value)}
                                  <option value={o.value}>{o.label}</option>
                                {/each}
                                {#if a.values[p.key] && !optionsFor(a.kind, p).some((o) => o.value === a.values[p.key])}
                                  <option value={a.values[p.key]}>{a.values[p.key]}</option>
                                {/if}
                              </select>
                            {:else if p.type === 'text'}
                              <input id={pid} type="text" bind:value={a.values[p.key]} spellcheck="false" aria-invalid={!!fe(f)} />
                            {:else}
                              <textarea id={pid} rows="3" bind:value={a.values[p.key]} spellcheck="false" aria-invalid={!!fe(f)}></textarea>
                            {/if}
                          {/if}
                          {#if fe(f)}<span class="field-error">{fe(f)}</span>{:else if p.hint}<span class="hint">{p.hint}</span>{/if}
                        </div>
                      {/each}
                    </div>
                  {/if}
                </li>
              {/each}
            </ol>
            <div class="toolbar add">
              <label for={ids.newKind} class="small muted">Add action</label>
              <select id={ids.newKind} bind:value={newKind}>
                <option value="">Choose an action…</option>
                {#each [['conn', 'Connection (L4)'], ['request', 'HTTP / gRPC request'], ['statement', protocol === 'mysql' ? 'MySQL' : protocol === 'pg' ? 'Postgres' : 'Postgres / MySQL'], ['command', 'Redis']] as [phase, label] (phase)}
                  {@const list = kinds.filter((k) => k.phase === phase)}
                  {#if list.length > 0}
                    <optgroup {label}>
                      {#each list as k (k.kind)}
                        <option value={k.kind}>{k.label}</option>
                      {/each}
                    </optgroup>
                  {/if}
                {/each}
              </select>
              <button type="button" class="btn sm" disabled={!newKind || model.actions.length >= 8} onclick={addAction}>Add</button>
            </div>
            {#if fe('actions')}<span class="field-error">{fe('actions')}</span>{/if}
          </fieldset>
        </div>
      {/if}
    </div>
  </form>

  {#snippet footer()}
    <span class="vstate small" role="status" aria-live="polite">
      {#if validating}
        Validating…
      {:else if validation?.ok && clientErrors.length === 0}
        <span class="ok">✓ Valid</span>
      {:else if validation && !validation.ok}
        <span class="bad">Server validation failed</span>
      {/if}
    </span>
    <span class="spacer"></span>
    <button type="button" class="btn" onclick={onclose}>Cancel</button>
    <button type="submit" form={formId} class="btn primary" disabled={saving}>
      {saving ? 'Saving…' : editing ? 'Save rule' : 'Create rule'}
    </button>
  {/snippet}
</Modal>

<style>
  .form,
  .sections {
    display: flex;
    flex-direction: column;
    gap: var(--s4);
  }
  .actions {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--s3);
  }
  .action-row {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: var(--s3);
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    background: var(--surface-2);
  }
  .action-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--s2);
  }
  .grow {
    flex: 1;
  }
  .field.wide {
    grid-column: 1 / -1;
  }
  .add {
    margin-top: var(--s3);
  }
  .vstate .ok {
    color: var(--ok);
    font-weight: 600;
  }
  .vstate .bad {
    color: var(--danger);
    font-weight: 600;
  }
</style>

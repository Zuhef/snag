<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import type { ParamDef } from '../lib/schema';
  import { actionDef, actionKind, actionSummary, TRIGGER_KNOBS, triggerKind, triggerSummary } from '../lib/schema';
  import type { Action, FieldError, Match, Rule } from '../lib/types';
  import { clone, errorsUnder, fmtCountdown, ownValue, printable } from '../lib/util';
  import Knob from './Knob.svelte';

  interface Props {
    rule: Rule;
    /** The rule applies to every proxy (proxy "*"). */
    global: boolean;
    onedit: (r: Rule) => void;
    ondelete: (r: Rule) => void;
  }

  let { rule, global, onedit, ondelete }: Props = $props();

  type SaveState = 'idle' | 'pending' | 'saving' | 'saved' | 'error';

  /** Local copy edited by the sliders; synced from the server when idle. */
  let draft = $state<Rule>(initialDraft());
  let saveState = $state<SaveState>('idle');
  let saveError = $state('');
  let saveErrors = $state<FieldError[]>([]);
  let toggling = $state(false);

  let timer: ReturnType<typeof setTimeout> | undefined;
  let savedTimer: ReturnType<typeof setTimeout> | undefined;
  let inflight = false;
  let queued = false;
  let touchedActions = false;
  let touchedTrigger = false;

  function initialDraft(): Rule {
    return clone(rule);
  }

  // Server state wins unless the user has unsaved or failed edits.
  $effect(() => {
    const r = rule;
    untrack(() => {
      if ((saveState === 'idle' || saveState === 'saved') && !inflight) draft = clone(r);
    });
  });

  onDestroy(() => {
    clearTimeout(savedTimer);
    if (saveState === 'pending') {
      clearTimeout(timer);
      void flush();
    }
  });

  const tKind = $derived(triggerKind(draft.trigger));
  const tKnob = $derived(TRIGGER_KNOBS[tKind]);
  const fired = $derived(ownValue(app.stats?.rules, rule.name)?.fired ?? 0);

  function schedule() {
    saveState = 'pending';
    clearTimeout(timer);
    clearTimeout(savedTimer);
    timer = setTimeout(() => void flush(), 150);
  }

  function setParam(i: number, key: string, value: number) {
    const a = draft.actions[i];
    if (!a) return;
    const { kind } = actionKind(a);
    const params = a[kind];
    if (!params || typeof params !== 'object') {
      a[kind] = { [key]: value };
    } else {
      params[key] = value;
    }
    touchedActions = true;
    schedule();
  }

  function setTrigger(key: string, value: number) {
    draft.trigger = { ...(draft.trigger ?? {}), [key]: value };
    touchedTrigger = true;
    schedule();
  }

  async function flush(): Promise<void> {
    if (inflight) {
      queued = true;
      return;
    }
    const patch: { trigger?: Record<string, unknown>; actions?: Action[] } = {};
    if (touchedActions) patch.actions = $state.snapshot(draft.actions) as Action[];
    if (touchedTrigger) patch.trigger = $state.snapshot(draft.trigger) as Record<string, unknown>;
    touchedActions = touchedTrigger = false;
    if (!patch.actions && !patch.trigger) return;
    inflight = true;
    saveState = 'saving';
    try {
      const updated = await api.patchRule(rule.name, patch);
      if (!queued && saveState === 'saving') {
        draft = clone(updated);
        saveState = 'saved';
        saveError = '';
        saveErrors = [];
        savedTimer = setTimeout(() => {
          if (saveState === 'saved') saveState = 'idle';
        }, 1500);
      }
    } catch (e) {
      if (queued) return;
      saveState = 'error';
      saveError = errorMessage(e);
      saveErrors = e instanceof ApiError ? e.fieldErrors() : [];
    } finally {
      inflight = false;
      if (queued) {
        queued = false;
        void flush();
      }
    }
  }

  function revert() {
    clearTimeout(timer);
    touchedActions = touchedTrigger = false;
    saveState = 'idle';
    saveError = '';
    saveErrors = [];
    draft = clone(rule);
  }

  async function toggle(input: HTMLInputElement) {
    const on = input.checked;
    toggling = true;
    try {
      await api.setRuleEnabled(rule.name, on);
      await app.refreshState();
    } catch (e) {
      app.toast('error', `Could not ${on ? 'enable' : 'disable'} ${rule.name}: ${errorMessage(e)}`);
    } finally {
      toggling = false;
      // The switch shows the server's state, also when the call failed
      // (checked={rule.enabled} does not re-apply an unchanged value).
      input.checked = rule.enabled;
    }
  }

  function matchSummary(m: Match | undefined): string {
    if (!m) return '';
    const parts: string[] = [];
    if (m.method) parts.push(m.method.toUpperCase());
    if (m.path) parts.push(m.path);
    if (m.host) parts.push(`host ${m.host}`);
    if (m.grpc_service || m.grpc_method) parts.push(`/${m.grpc_service ?? '*'}/${m.grpc_method ?? '*'}`);
    if (m.statement) parts.push(`sql ~ ${m.statement}`);
    if (m.redis_command) parts.push(m.redis_command);
    if (m.redis_category) parts.push(`@${m.redis_category}`);
    if (m.redis_key) parts.push(`key ${m.redis_key}`);
    if (m.headers && Object.keys(m.headers).length) parts.push(`${Object.keys(m.headers).length} header match`);
    if (m.direction) parts.push(`direction ${m.direction}`);
    return parts.join(' ');
  }

  function knobsFor(a: Action): { def: ParamDef; value: number }[] {
    const { kind, params } = actionKind(a);
    const def = actionDef(kind);
    if (!def) return [];
    const out: { def: ParamDef; value: number }[] = [];
    for (const p of def.params) {
      if (!p.knob) continue;
      const v = params[p.key];
      if (typeof v === 'number') out.push({ def: p, value: v });
      else if (v === undefined && !p.exclusive && (p.type === 'int' || p.type === 'float')) out.push({ def: p, value: 0 });
    }
    return out;
  }

  const errForTrigger = $derived(errorsUnder(saveErrors, 'trigger'));
  // Counted against the server's clock; the rule itself disappears with
  // the state frame that follows its deletion.
  const expiresIn = $derived(rule.expires_at ? fmtCountdown(Date.parse(rule.expires_at) - app.serverNow) : '');
  const matchText = $derived(matchSummary(draft.match));
</script>

<article class="rule card" class:disabled={!rule.enabled} data-rule={rule.name} aria-label={`Rule ${rule.name}`}>
  <header class="head">
    <input
      type="checkbox"
      class="switch"
      checked={rule.enabled}
      disabled={toggling}
      aria-label={`Enable rule ${rule.name}`}
      onchange={(e) => toggle(e.currentTarget)}
    />
    <h3 class="name mono">{printable(rule.name)}</h3>
    {#if !rule.enabled}
      <span class="badge">off</span>
    {/if}
    {#if global}
      <span class="badge accent" title="This rule applies to every proxy">all proxies (*)</span>
    {/if}
    <span class="badge">{triggerSummary(draft.trigger)}</span>
    {#if draft.scope && draft.scope !== 'rule'}
      <span class="badge">scope {draft.scope}</span>
    {/if}
    {#if expiresIn}
      <span class="badge warn" data-testid="expires" title={`Deleted by the server at ${printable(rule.expires_at)}`}>expires in {expiresIn}</span>
    {/if}
    <span class="grow"></span>
    <span class="save {saveState}" role="status" aria-live="polite">
      {#if saveState === 'pending' || saveState === 'saving'}
        Saving…
      {:else if saveState === 'saved'}
        Saved
      {:else if saveState === 'error'}
        Not saved
      {/if}
    </span>
    {#if fired > 0}
      <span class="badge warn" title="Times this rule's actions took effect">fired {fired}</span>
    {/if}
    <button type="button" class="btn sm" onclick={() => onedit(rule)} aria-label={`Edit rule ${rule.name}`}>Edit</button>
    <button type="button" class="btn sm danger" onclick={() => ondelete(rule)} aria-label={`Delete rule ${rule.name}`}>Delete</button>
  </header>

  {#if matchText}
    <p class="match"><span class="muted">match</span> <code>{printable(matchText)}</code></p>
  {/if}

  <div class="body">
    {#if tKnob}
      <div class="action">
        <div class="action-name">trigger</div>
        <div class="knobs">
          <Knob
            def={tKnob}
            value={draft.trigger?.[tKnob.key as 'percent'] as number | undefined}
            context={`rule ${rule.name}, trigger`}
            invalid={errForTrigger.length > 0}
            onchange={(v) => setTrigger(tKnob.key, v)}
          />
        </div>
      </div>
    {/if}
    {#each draft.actions as a, i (i)}
      {@const knobs = knobsFor(a)}
      {@const kind = actionKind(a).kind}
      <div class="action">
        <div class="action-name" title={actionDef(kind)?.help ?? ''}>{printable(actionSummary(a))}</div>
        {#if knobs.length > 0}
          <div class="knobs">
            {#each knobs as k (k.def.key)}
              <Knob
                def={k.def}
                value={k.value}
                context={`rule ${rule.name}, action ${kind}`}
                invalid={saveErrors.some((e) => e.field === `actions[${i}].${kind}.${k.def.key}`)}
                onchange={(v) => setParam(i, k.def.key, v)}
              />
            {/each}
          </div>
        {/if}
      </div>
    {/each}
  </div>

  {#if saveState === 'error'}
    <div class="alert" role="alert">
      <strong>Change not saved:</strong>
      {saveError}
      {#if saveErrors.length > 0}
        <ul>
          {#each saveErrors as fe, i (i)}
            <li><code>{fe.field || '(rule)'}</code>: {fe.error}</li>
          {/each}
        </ul>
      {/if}
      <div class="alert-actions">
        <button type="button" class="btn sm" onclick={revert}>Revert to saved</button>
      </div>
    </div>
  {/if}
</article>

<style>
  .rule {
    padding: var(--s3) var(--s4);
    display: flex;
    flex-direction: column;
    gap: var(--s2);
  }
  /* Disabled rules stay fully readable (and editable); only the card
     background and the slider accent change. */
  .rule.disabled {
    background: var(--surface-2);
    box-shadow: none;
  }
  .rule.disabled .body {
    --accent: var(--text-3);
  }
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--s2);
  }
  .name {
    font-size: 14px;
    font-weight: 650;
    overflow-wrap: anywhere;
  }
  .grow {
    flex: 1;
  }
  .save {
    font-size: 12px;
    color: var(--text-3);
    min-width: 56px;
    text-align: right;
  }
  .save.saved {
    color: var(--ok);
  }
  .save.error {
    color: var(--danger);
    font-weight: 600;
  }
  .match {
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
  }
  .action {
    display: grid;
    grid-template-columns: 180px 1fr;
    gap: var(--s3);
    align-items: start;
    padding-top: var(--s2);
    border-top: 1px dashed var(--border);
  }
  .action-name {
    font-weight: 600;
    font-size: 12.5px;
    padding-top: 8px;
    overflow-wrap: anywhere;
  }
  .knobs {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .alert-actions {
    margin-top: var(--s2);
  }
</style>

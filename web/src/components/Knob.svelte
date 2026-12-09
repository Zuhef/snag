<script lang="ts">
  import type { ParamDef } from '../lib/schema';
  import { fmtNum } from '../lib/schema';
  import { uid } from '../lib/util';

  interface Props {
    def: ParamDef;
    value: number | undefined;
    /** Accessible context, e.g. the rule and action name. */
    context: string;
    disabled?: boolean;
    invalid?: boolean;
    onchange: (v: number) => void;
  }

  let { def, value, context, disabled = false, invalid = false, onchange }: Props = $props();
  const id = uid('knob');
  const ctxId = uid('knobctx');

  const v = $derived(typeof value === 'number' && Number.isFinite(value) ? value : 0);
  const min = $derived(Math.min(def.min ?? 0, v));
  const max = $derived(Math.max(def.max ?? 100, v));
  const baseStep = $derived(def.type === 'int' ? Math.max(1, Math.round(def.step ?? 1)) : (def.step ?? 0));
  // A value off the step grid (5 with step 10) would be snapped by the
  // range input and shown differently from the number; use a fine step
  // until the value is back on the grid.
  const onGrid = $derived(baseStep > 0 && Math.abs((v - min) / baseStep - Math.round((v - min) / baseStep)) < 1e-9);
  const step = $derived(onGrid ? baseStep : def.type === 'int' ? 1 : 'any');
  const unit = $derived(def.unit ?? '');
  const options = $derived.by(() => {
    const opts = def.options ?? [];
    if (opts.some((o) => Number(o.value) === v)) return opts;
    return [{ value: String(v), label: String(v) }, ...opts];
  });

  function emit(raw: string) {
    let n = Number(raw);
    if (raw.trim() === '' || !Number.isFinite(n)) return;
    if (def.type === 'int') n = Math.round(n);
    if (n !== v) onchange(n);
  }
</script>

<div class="knob" class:invalid>
  <label for={id}>{def.label}</label>
  <span class="sr-only" id={ctxId}>{context}</span>
  {#if def.type === 'select'}
    <select
      {id}
      {disabled}
      aria-invalid={invalid}
      value={String(v)}
      onchange={(e) => emit(e.currentTarget.value)}
      aria-describedby={ctxId}
    >
      {#each options as o (o.value)}
        <option value={o.value}>{o.label}</option>
      {/each}
    </select>
  {:else}
    <input
      {id}
      type="range"
      {min}
      {max}
      {step}
      value={v}
      {disabled}
      aria-valuetext={`${fmtNum(v)}${unit ? ` ${unit}` : ''}`}
      aria-describedby={ctxId}
      oninput={(e) => emit(e.currentTarget.value)}
    />
    <span class="num">
      <input
        type="number"
        {min}
        {step}
        value={v}
        {disabled}
        aria-invalid={invalid}
        aria-label={`${def.label} value${unit ? ` in ${unit}` : ''} (${context})`}
        onchange={(e) => emit(e.currentTarget.value)}
      />
      <span class="unit" aria-hidden={unit ? undefined : 'true'}>{unit}</span>
    </span>
  {/if}
</div>

<style>
  .knob {
    display: grid;
    grid-template-columns: 120px minmax(80px, 1fr) auto;
    align-items: center;
    gap: var(--s3);
    min-height: 34px;
  }
  .knob > label {
    font-size: 12.5px;
    color: var(--text-2);
    font-weight: 550;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .knob select {
    grid-column: 2 / 4;
    justify-self: start;
    min-width: 200px;
  }
  .num {
    display: inline-flex;
    align-items: center;
    gap: var(--s1);
  }
  .unit {
    font-size: 12px;
    color: var(--text-3);
    min-width: 28px;
  }
  .num input {
    width: 88px;
    min-height: 28px;
  }
</style>

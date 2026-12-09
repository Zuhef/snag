<script lang="ts">
  // A vertical bar chart drawn with plain SVG elements, with a text
  // alternative listing every bar.
  import { uid } from '../lib/util';

  interface Bar {
    label: string;
    value: number;
    /** Optional CSS class for the bar colour (b1, b2, b3). */
    cls?: string;
  }

  interface Props {
    title: string;
    bars: Bar[];
    unit?: string;
  }

  let { title, bars, unit = '' }: Props = $props();

  const W = 600;
  const H = 160;
  const PAD_T = 16;
  const PAD_B = 22;
  const descId = uid('bardesc');

  const max = $derived(Math.max(1, ...bars.map((b) => b.value)));
  const slot = $derived(bars.length > 0 ? W / bars.length : W);
  const bw = $derived(Math.min(56, Math.max(4, slot * 0.7)));
  const summary = $derived(`${title}: ` + bars.map((b) => `${b.label} ${b.value}${unit ? ` ${unit}` : ''}`).join(', '));

  function h(v: number): number {
    return (v / max) * (H - PAD_T - PAD_B);
  }
</script>

<figure class="chart">
  <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={summary} aria-describedby={descId}>
    <title>{summary}</title>
    <line class="base" x1="0" x2={W} y1={H - PAD_B} y2={H - PAD_B} />
    {#each bars as b, i (b.label)}
      {@const bh = h(b.value)}
      <rect class="bar {b.cls ?? 'b1'}" x={i * slot + (slot - bw) / 2} y={H - PAD_B - bh} width={bw} height={bh} rx="2" />
      {#if b.value > 0}
        <text class="val" x={i * slot + slot / 2} y={H - PAD_B - bh - 4} text-anchor="middle">{b.value}</text>
      {/if}
      <text class="axis" x={i * slot + slot / 2} y={H - 6} text-anchor="middle">{b.label}</text>
    {/each}
  </svg>
  <ul class="sr-only" id={descId}>
    {#each bars as b (b.label)}
      <li>{b.label}: {b.value}{unit ? ` ${unit}` : ''}</li>
    {/each}
  </ul>
</figure>

<style>
  .chart {
    margin: 0;
  }
  svg {
    width: 100%;
    height: auto;
    display: block;
  }
  .base {
    stroke: var(--chart-grid);
  }
  .bar.b1 {
    fill: var(--chart-1);
  }
  .bar.b2 {
    fill: var(--chart-2);
  }
  .bar.b3 {
    fill: var(--chart-3);
  }
  .axis {
    fill: var(--text-3);
    font-size: 11.5px;
    font-family: var(--font);
  }
  .val {
    fill: var(--text-2);
    font-size: 11.5px;
    font-family: var(--font);
  }
</style>

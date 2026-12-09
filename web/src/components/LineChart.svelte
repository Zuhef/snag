<script lang="ts">
  // A time-series line chart drawn with plain SVG elements. The text
  // alternative (aria-label plus a hidden table) carries the same numbers.
  import { fmtRate, uid } from '../lib/util';

  interface Series {
    label: string;
    /** CSS class giving the stroke colour (s1, s2, s3). */
    cls: string;
    points: { t: number; v: number }[];
  }

  interface Props {
    title: string;
    series: Series[];
    /** End of the time axis (ms). */
    now: number;
    windowSec: number;
    unit: string;
  }

  let { title, series, now, windowSec, unit }: Props = $props();

  const W = 600;
  const H = 150;
  const PAD_L = 40;
  const PAD_R = 8;
  const PAD_T = 10;
  const PAD_B = 20;
  const descId = uid('chartdesc');

  const maxV = $derived.by(() => {
    let m = 0;
    for (const s of series) for (const p of s.points) if (p.v > m) m = p.v;
    return niceCeil(m);
  });

  function niceCeil(v: number): number {
    if (v <= 0) return 1;
    const e = 10 ** Math.floor(Math.log10(v));
    for (const f of [1, 2, 2.5, 5, 10]) if (v <= f * e) return f * e;
    return 10 * e;
  }

  function x(t: number): number {
    const start = now - windowSec * 1000;
    return PAD_L + ((t - start) / (windowSec * 1000)) * (W - PAD_L - PAD_R);
  }

  function y(v: number): number {
    return PAD_T + (1 - v / maxV) * (H - PAD_T - PAD_B);
  }

  function path(s: Series): string {
    return s.points
      .filter((p) => p.t >= now - windowSec * 1000)
      .map((p) => `${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`)
      .join(' ');
  }

  const latest = $derived(series.map((s) => ({ label: s.label, v: s.points.at(-1)?.v ?? 0 })));
  const summary = $derived(
    `${title}: ` + latest.map((l) => `${l.label} ${fmtRate(l.v)} ${unit}`).join(', ') + ` (last ${windowSec} seconds)`,
  );
  const grid = $derived([0, 0.5, 1].map((f) => ({ v: maxV * f, y: y(maxV * f) })));
</script>

<figure class="chart">
  <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={summary} aria-describedby={descId} preserveAspectRatio="xMidYMid meet">
    <title>{summary}</title>
    {#each grid as g (g.v)}
      <line class="grid" x1={PAD_L} x2={W - PAD_R} y1={g.y} y2={g.y} />
      <text class="axis" x={PAD_L - 6} y={g.y + 4} text-anchor="end">{fmtRate(g.v)}</text>
    {/each}
    <text class="axis" x={PAD_L} y={H - 4}>-{windowSec}s</text>
    <text class="axis" x={(W + PAD_L) / 2} y={H - 4} text-anchor="middle">-{windowSec / 2}s</text>
    <text class="axis" x={W - PAD_R} y={H - 4} text-anchor="end">now</text>
    {#each series as s (s.label)}
      {#if s.points.length > 1}
        <polyline class="line {s.cls}" points={path(s)} />
      {:else if s.points.length === 1}
        <circle class="pt {s.cls}" cx={x(s.points[0]!.t)} cy={y(s.points[0]!.v)} r="2.5" />
      {/if}
    {/each}
  </svg>
  <table class="sr-only" id={descId}>
    <caption>{title}, one row per second</caption>
    <thead><tr><th>seconds ago</th>{#each series as s (s.label)}<th>{s.label}</th>{/each}</tr></thead>
    <tbody>
      {#each series[0]?.points ?? [] as p, i (p.t)}
        <tr>
          <td>{Math.max(0, Math.round((now - p.t) / 1000))}</td>
          {#each series as s (s.label)}<td>{fmtRate(s.points[i]?.v ?? 0)}</td>{/each}
        </tr>
      {/each}
    </tbody>
  </table>
  <figcaption class="legend">
    {#each latest as l, i (l.label)}
      <span class="key"><span class="swatch {series[i]?.cls}" aria-hidden="true"></span>{l.label} <strong>{fmtRate(l.v)}{unit}</strong></span>
    {/each}
  </figcaption>
</figure>

<style>
  .chart {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: var(--s1);
  }
  svg {
    width: 100%;
    height: auto;
    display: block;
  }
  .grid {
    stroke: var(--chart-grid);
    stroke-width: 1;
  }
  .axis {
    fill: var(--text-3);
    font-size: 12px;
    font-family: var(--font);
  }
  .line {
    fill: none;
    stroke-width: 2;
    stroke-linejoin: round;
    stroke-linecap: round;
  }
  .line.s1,
  .pt.s1 {
    stroke: var(--chart-1);
    fill: var(--chart-1);
  }
  .line.s1 {
    fill: none;
  }
  .line.s2,
  .pt.s2 {
    stroke: var(--chart-2);
  }
  .pt.s2 {
    fill: var(--chart-2);
  }
  .line.s3 {
    stroke: var(--chart-3);
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: var(--s4);
    font-size: 12px;
    color: var(--text-2);
  }
  .key {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .swatch {
    width: 10px;
    height: 3px;
    border-radius: 2px;
    background: var(--text-3);
  }
  .swatch.s1 {
    background: var(--chart-1);
  }
  .swatch.s2 {
    background: var(--chart-2);
  }
  .swatch.s3 {
    background: var(--chart-3);
  }
</style>

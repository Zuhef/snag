// Small helpers shared by components.

let nextId = 0;

/** A document-unique id for label/control association. */
export function uid(prefix = 'f'): string {
  nextId += 1;
  return `${prefix}-${nextId}`;
}

/**
 * The value stored under key in a record parsed from JSON, or undefined.
 * Only own properties count: keys such as proxy names come from the config,
 * and "constructor" (a valid proxy name) must not resolve to the inherited
 * Object.prototype member.
 */
export function ownValue<T>(rec: Record<string, T> | null | undefined, key: string): T | undefined {
  return rec != null && Object.hasOwn(rec, key) ? rec[key] : undefined;
}

/** Deep copy of a JSON value. */
export function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

// C0/C1 control characters except tab and newline, plus bidi overrides
// that could make untrusted text display in a misleading order.
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f‪-‮⁦-⁩]/g;

/**
 * Makes untrusted text safe to show on one line: control characters become
 * visible escapes. (Svelte renders text with textContent, so markup is never
 * interpreted; this only keeps the display honest.)
 */
export function printable(s: string | undefined | null, keepNewlines = false): string {
  if (!s) return '';
  const out = s.replace(CONTROL, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
  return keepNewlines ? out : out.replace(/\r?\n/g, '⏎');
}

export function fmtTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function fmtDur(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms)) return '';
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 1000) return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`;
}

export function fmtBytes(n: number | undefined): string {
  if (n === undefined || !Number.isFinite(n)) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export function fmtRate(n: number): string {
  if (!Number.isFinite(n)) return '0';
  if (n === 0) return '0';
  if (n < 10) return n.toFixed(1);
  return String(Math.round(n));
}

/** The messages reported for exactly field (for example "actions[0].delay.ms"). */
export function fieldErrorFor(errors: { field: string; error: string }[], field: string): string {
  return errors
    .filter((e) => e.field === field)
    .map((e) => e.error)
    .join('; ');
}

/** Errors whose field starts with prefix (prefix itself included). */
export function errorsUnder(errors: { field: string; error: string }[], prefix: string): { field: string; error: string }[] {
  return errors.filter((e) => e.field === prefix || e.field.startsWith(`${prefix}.`) || e.field.startsWith(`${prefix}[`));
}

/** Debounces fn; the returned function has cancel(). */
export function debounce<A extends unknown[]>(fn: (...a: A) => void, ms: number): ((...a: A) => void) & { cancel(): void } {
  let t: ReturnType<typeof setTimeout> | undefined;
  const f = (...a: A) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
  f.cancel = () => clearTimeout(t);
  return f;
}

const DURATION_UNITS: Record<string, number> = { ns: 1e-6, us: 1e-3, 'µs': 1e-3, ms: 1, s: 1000, m: 60_000, h: 3_600_000 };

/**
 * Parses a Go duration ("30s", "1h30m", "250ms") into milliseconds, or
 * null when it is not one. Negative durations are refused.
 */
export function parseDuration(s: string): number | null {
  const t = s.trim();
  if (t === '' || t.length > 64) return null;
  const re = /(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|ms|s|m|h)/y;
  let ms = 0;
  let i = 0;
  while (i < t.length) {
    re.lastIndex = i;
    const m = re.exec(t);
    if (!m || m[1] === undefined || m[2] === undefined) return null;
    ms += Number(m[1]) * (DURATION_UNITS[m[2]] ?? Number.NaN);
    i = re.lastIndex;
  }
  return Number.isFinite(ms) ? ms : null;
}

/** Rule TTL bounds (ms), as the server checks them. */
export const RULE_TTL_MIN = 10;
export const RULE_TTL_MAX = 168 * 3_600_000;

/** The problem with a TTL typed by the user, or '' when it looks valid. */
export function ttlProblem(s: string, max = RULE_TTL_MAX): string {
  const ms = parseDuration(s);
  if (ms === null) return 'must be a duration such as 30s, 10m or 2h';
  if (ms < RULE_TTL_MIN || ms > max) return `must be 10ms..${max === RULE_TTL_MAX ? '168h' : `${max / 3_600_000}h`}`;
  return '';
}

/** Time left, rounded to seconds like Go prints durations ("4m12s"); never negative. */
export function fmtCountdown(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '0s';
  let s = Math.round(ms / 1000);
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  if (h > 0) return `${h}h${m}m${s}s`;
  if (m > 0) return `${m}m${s}s`;
  return `${s}s`;
}

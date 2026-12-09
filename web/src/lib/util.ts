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

// Same-origin client for the control API. Authentication is the HttpOnly
// session cookie set by GET /auth plus the session key (see session.ts);
// this code never sees the token. Every state-changing request carries
// X-Snag-CSRF: 1.

import type {
  Action,
  FieldError,
  PresetCatalog,
  ProxySpec,
  ProxyView,
  Rule,
  SnagEvent,
  State,
  ValidateResult,
} from './types';
import { SESSION_KEY_HEADER, sessionKey } from './session';

/** An API failure. errors lists every field problem of a 400/422. */
export class ApiError extends Error {
  readonly status: number;
  readonly field: string;
  readonly errors: FieldError[];

  constructor(status: number, message: string, field = '', errors: FieldError[] = []) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.field = field;
    this.errors = errors;
  }

  /** Field errors, including the single field of a 400. */
  fieldErrors(): FieldError[] {
    if (this.errors.length > 0) return this.errors;
    if (this.field) return [{ field: this.field, error: this.message }];
    return [];
  }
}

let unauthorizedHandler: () => void = () => {};

/** Registers the callback run when any request answers 401. */
export function onUnauthorized(fn: () => void): void {
  unauthorizedHandler = fn;
}

interface RequestOptions {
  json?: unknown;
  body?: string;
  contentType?: string;
  accept?: string;
  signal?: AbortSignal;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function asString(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function parseFieldErrors(v: unknown): FieldError[] {
  if (!Array.isArray(v)) return [];
  const out: FieldError[] = [];
  for (const item of v) {
    if (item && typeof item === 'object') {
      const o = item as Record<string, unknown>;
      out.push({ field: asString(o.field), error: asString(o.error) || 'invalid' });
    }
  }
  return out;
}

async function errorFrom(res: Response): Promise<ApiError> {
  let msg = `${res.status} ${res.statusText}`.trim();
  let field = '';
  let errors: FieldError[] = [];
  try {
    const text = await res.text();
    const body: unknown = JSON.parse(text);
    if (body && typeof body === 'object') {
      const o = body as Record<string, unknown>;
      msg = asString(o.error) || msg;
      field = asString(o.field);
      errors = parseFieldErrors(o.errors);
    }
  } catch {
    // Not JSON: keep the status line.
  }
  return new ApiError(res.status, msg, field, errors);
}

/** Sends a request and returns the raw response text (empty for 204). */
export async function requestText(method: string, path: string, opts: RequestOptions = {}): Promise<string> {
  const headers: Record<string, string> = { Accept: opts.accept ?? 'application/json' };
  let body: string | undefined;
  if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    headers['Content-Type'] = opts.contentType ?? 'application/json';
  } else if (opts.body !== undefined) {
    body = opts.body;
    headers['Content-Type'] = opts.contentType ?? 'application/json';
  }
  if (MUTATING.has(method)) headers['X-Snag-CSRF'] = '1';
  const key = sessionKey();
  if (key) headers[SESSION_KEY_HEADER] = key;
  let res: Response;
  try {
    const init: RequestInit = {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    };
    if (body !== undefined) init.body = body;
    if (opts.signal) init.signal = opts.signal;
    res = await fetch(path, init);
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiError(0, 'cannot reach the snag API (is snag still running?)');
  }
  if (res.status === 401) {
    unauthorizedHandler();
    throw await errorFrom(res);
  }
  if (!res.ok) throw await errorFrom(res);
  return res.status === 204 ? '' : await res.text();
}

async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  const text = await requestText(method, path, opts);
  return (text ? JSON.parse(text) : null) as T;
}

const enc = encodeURIComponent;

interface ReviverContext {
  source?: string;
}

/**
 * Parses a /v1/state body keeping the uint64 seed exact. Numbers above
 * 2^53 lose precision in JSON.parse, so the seed is taken from its source
 * text: through the reviver context where the browser supports it, else
 * from the raw body (the server always encodes version, then seed, first).
 */
export function parseState(text: string): State {
  let seedSource: string | undefined;
  let seedHolder: unknown;
  const raw = JSON.parse(text, function (this: unknown, key: string, value: unknown, ctx?: ReviverContext) {
    if (key === 'seed' && typeof value === 'number' && ctx && typeof ctx.source === 'string') {
      seedSource = ctx.source;
      seedHolder = this;
    }
    return value;
  } as (key: string, value: unknown) => unknown) as Record<string, unknown>;
  let seed = '';
  let exact = false;
  if (seedSource !== undefined && seedHolder === raw && /^\d+$/.test(seedSource)) {
    seed = seedSource;
    exact = true;
  } else {
    const m = /^\s*\{\s*"version"\s*:\s*\d+\s*,\s*"seed"\s*:\s*(\d+)/.exec(text);
    if (m && m[1] !== undefined) {
      seed = m[1];
      exact = true;
    } else if (typeof raw.seed === 'number') {
      seed = String(raw.seed);
      exact = Number.isSafeInteger(raw.seed);
    }
  }
  return {
    version: Number(raw.version) || 0,
    seed,
    seedExact: exact,
    panic: raw.panic === true,
    now: typeof raw.now === 'string' ? raw.now : '',
    panicExpiresAt: typeof raw.panic_expires_at === 'string' ? raw.panic_expires_at : '',
    proxies: Array.isArray(raw.proxies) ? (raw.proxies as ProxyView[]) : [],
    rules: Array.isArray(raw.rules) ? (raw.rules as Rule[]) : [],
  };
}

export const api = {
  async state(signal?: AbortSignal): Promise<State> {
    const opts: RequestOptions = {};
    if (signal) opts.signal = signal;
    return parseState(await requestText('GET', '/v1/state', opts));
  },
  presets: () => request<PresetCatalog>('GET', '/v1/presets'),
  createProxy: (p: ProxySpec) => request<ProxyView>('POST', '/v1/proxies', { json: p }),
  updateProxy: (name: string, p: ProxySpec) => request<ProxyView>('PUT', `/v1/proxies/${enc(name)}`, { json: p }),
  deleteProxy: (name: string) => request<null>('DELETE', `/v1/proxies/${enc(name)}`),
  createRule: (r: Rule) => request<Rule>('POST', '/v1/rules', { json: r }),
  updateRule: (name: string, r: Rule) => request<Rule>('PUT', `/v1/rules/${enc(name)}`, { json: r }),
  /** Creates a rule from a raw JSON or YAML document (contentType picks). */
  createRuleDoc: (body: string, contentType: string) => request<Rule>('POST', '/v1/rules', { body, contentType }),
  /** Replaces a rule with a raw JSON or YAML document (contentType picks). */
  updateRuleDoc: (name: string, body: string, contentType: string) =>
    request<Rule>('PUT', `/v1/rules/${enc(name)}`, { body, contentType }),
  patchRule: (name: string, patch: { trigger?: Record<string, unknown>; actions?: Action[] }) =>
    request<Rule>('PATCH', `/v1/rules/${enc(name)}`, { json: patch, contentType: 'application/merge-patch+json' }),
  deleteRule: (name: string) => request<null>('DELETE', `/v1/rules/${enc(name)}`),
  setRuleEnabled: (name: string, on: boolean) =>
    request<Rule>('POST', `/v1/rules/${enc(name)}/${on ? 'enable' : 'disable'}`),
  /** Sets panic mode; a ttl (Go duration, on only) turns it off again after that long. */
  setPanic: (on: boolean, ttl?: string) =>
    request<{ panic: boolean; version: number; expires_at?: string }>('POST', '/v1/panic', { json: ttl ? { on, ttl } : { on } }),
  reset: () => request<{ version: number }>('POST', '/v1/reset'),
  exportYAML: () => requestText('GET', '/v1/config', { accept: 'application/yaml' }),
  importConfig: (body: string, contentType: string) =>
    request<{ version: number; expired?: string[] }>('PUT', '/v1/config', { body, contentType }),
  validate: (body: string, contentType: string, signal?: AbortSignal) => {
    const opts: RequestOptions = { body, contentType };
    if (signal) opts.signal = signal;
    return request<ValidateResult>('POST', '/v1/validate', opts);
  },
  log: (q: { limit: number; proxy?: string; rule?: string; kind?: string; sinceSeq?: number }) => {
    const p = new URLSearchParams({ limit: String(q.limit) });
    if (q.proxy) p.set('proxy', q.proxy);
    if (q.rule) p.set('rule', q.rule);
    if (q.kind) p.set('kind', q.kind);
    if (q.sinceSeq) p.set('since_seq', String(q.sinceSeq));
    return request<{ events: SnagEvent[] }>('GET', `/v1/log?${p.toString()}`);
  },
};

/** A short, user-facing description of any error. */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

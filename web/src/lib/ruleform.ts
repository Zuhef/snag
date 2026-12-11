// Conversion between the rule editor's form model (strings, as typed) and
// the API's Rule JSON.

import type { ParamDef, TriggerKind } from './schema';
import { actionDef, actionKind, triggerKind } from './schema';
import type { Action, ActionParams, FieldError, Match, Rule, Trigger } from './types';
import { ttlProblem } from './util';

/** A form value: text, or a number/null from a bound number input. */
export type FormValue = string | number | null | undefined;

/** The text of a form value ('' when empty). */
export function text(v: FormValue): string {
  return v === null || v === undefined ? '' : String(v);
}

export interface ActionModel {
  kind: string;
  /** Param values as typed (numbers, text, map/list/json text). */
  values: Record<string, FormValue>;
  bools: Record<string, boolean>;
  /** Params of a kind this dashboard does not know; kept as they are. */
  raw: ActionParams | null;
}

/**
 * What a save does with the rule's expiry: keep the current deadline
 * (sent back unchanged), set a new one with a TTL, remove it (never), or
 * nothing for a rule that has none.
 */
export type Expiry = 'keep' | 'ttl' | 'never' | 'none';

export interface RuleModel {
  /** The rule's current deadline as the server sent it, or ''. */
  expiresAt: string;
  expiry: Expiry;
  /** The TTL typed for expiry 'ttl' (Go duration). */
  ttl: string;
  name: string;
  proxy: string;
  enabled: boolean;
  scope: string;
  triggerKind: TriggerKind;
  triggerValue: FormValue;
  windowOn: string;
  windowOff: string;
  match: {
    method: string;
    path: string;
    host: string;
    headers: string;
    grpc_service: string;
    grpc_method: string;
    statement: string;
    direction: string;
    redis_command: string;
    redis_key: string;
    redis_category: string;
  };
  actions: ActionModel[];
}

export function emptyModel(proxy: string): RuleModel {
  return {
    expiresAt: '',
    expiry: 'none',
    ttl: '',
    name: '',
    proxy,
    enabled: true,
    scope: 'rule',
    triggerKind: 'always',
    triggerValue: '',
    windowOn: '30s',
    windowOff: '90s',
    match: {
      method: '',
      path: '',
      host: '',
      headers: '',
      grpc_service: '',
      grpc_method: '',
      statement: '',
      direction: '',
      redis_command: '',
      redis_key: '',
      redis_category: '',
    },
    actions: [],
  };
}

function mapToText(v: unknown): string {
  if (!v || typeof v !== 'object') return '';
  return Object.entries(v as Record<string, unknown>)
    .map(([k, x]) => `${k}: ${String(x)}`)
    .join('\n');
}

function listToText(v: unknown): string {
  return Array.isArray(v) ? v.map(String).join('\n') : '';
}

export function newActionModel(kind: string): ActionModel {
  const def = actionDef(kind);
  const m: ActionModel = { kind, values: {}, bools: {}, raw: def ? null : {} };
  for (const p of def?.params ?? []) {
    if (p.type === 'bool') m.bools[p.key] = false;
    else if (p.required && (p.type === 'int' || p.type === 'float')) m.values[p.key] = String(p.type === 'int' ? Math.max(1, Math.round((p.max ?? 100) / 10)) : 0);
    else if (p.required && p.type === 'select') m.values[p.key] = p.options?.[0]?.value ?? '';
    else m.values[p.key] = '';
  }
  if (kind === 'abort') m.values.status = '503';
  if (kind === 'truncate') m.values.fraction = '0.5';
  if (kind === 'sse_drop' || kind === 'sse_duplicate') m.values.every_nth = '5';
  if (kind === 'sse_delay') m.values.each_ms = '250';
  return m;
}

export function actionToModel(a: Action): ActionModel {
  const { kind, params } = actionKind(a);
  const def = actionDef(kind);
  if (!def) return { kind, values: {}, bools: {}, raw: params };
  const m: ActionModel = { kind, values: {}, bools: {}, raw: null };
  for (const p of def.params) {
    const v = params[p.key];
    switch (p.type) {
      case 'bool':
        m.bools[p.key] = v === true;
        break;
      case 'map':
        m.values[p.key] = mapToText(v);
        break;
      case 'list':
        m.values[p.key] = listToText(v);
        break;
      case 'json':
        m.values[p.key] = v === undefined ? '' : JSON.stringify(v, null, 2);
        break;
      default:
        m.values[p.key] = v === undefined || v === null ? '' : String(v);
    }
  }
  return m;
}

/**
 * The form model of a rule document. current is the deadline the rule
 * has on the server: a document with neither ttl nor expires_at keeps it
 * when saved, so the form shows it as kept.
 */
export function ruleToModel(r: Rule, current = ''): RuleModel {
  const m = emptyModel(r.proxy);
  m.expiresAt = typeof r.expires_at === 'string' ? r.expires_at : current;
  if (typeof r.ttl === 'string' && r.ttl !== '') {
    m.expiry = 'ttl';
    m.ttl = r.ttl;
  } else if (r.expires_at === null) {
    // Removing a deadline the rule does not have changes nothing.
    m.expiry = m.expiresAt ? 'never' : 'none';
  } else {
    m.expiry = m.expiresAt ? 'keep' : 'none';
  }
  m.name = r.name ?? '';
  m.enabled = r.enabled !== false;
  m.scope = r.scope || 'rule';
  const t: Trigger = r.trigger ?? {};
  m.triggerKind = triggerKind(t);
  switch (m.triggerKind) {
    case 'percent':
      m.triggerValue = String(t.percent ?? '');
      break;
    case 'every_nth':
      m.triggerValue = String(t.every_nth ?? '');
      break;
    case 'first_n':
      m.triggerValue = String(t.first_n ?? '');
      break;
    case 'after_n':
      m.triggerValue = String(t.after_n ?? '');
      break;
    case 'header':
      m.triggerValue = t.header ?? '';
      break;
    case 'window':
      m.windowOn = t.window?.on ?? '';
      m.windowOff = t.window?.off ?? '';
      break;
    default:
      break;
  }
  const mt: Match = r.match ?? {};
  m.match = {
    method: mt.method ?? '',
    path: mt.path ?? '',
    host: mt.host ?? '',
    headers: mapToText(mt.headers),
    grpc_service: mt.grpc_service ?? '',
    grpc_method: mt.grpc_method ?? '',
    statement: mt.statement ?? '',
    direction: mt.direction ?? '',
    redis_command: mt.redis_command ?? '',
    redis_key: mt.redis_key ?? '',
    redis_category: mt.redis_category ?? '',
  };
  m.actions = (r.actions ?? []).map(actionToModel);
  return m;
}

function parseMap(src: string, field: string, errors: FieldError[]): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  let n = 0;
  for (const [i, line] of src.split('\n').entries()) {
    if (!line.trim()) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) {
      errors.push({ field, error: `line ${i + 1}: expected "Name: value"` });
      continue;
    }
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    n++;
  }
  return n > 0 ? out : undefined;
}

function parseList(src: string): string[] | undefined {
  const out = src
    .split('\n')
    .map((s) => s.trim())
    .filter((s) => s !== '');
  return out.length > 0 ? out : undefined;
}

function parseNumber(p: ParamDef, raw: string, field: string, errors: FieldError[]): number | undefined {
  const s = raw.trim();
  if (s === '') return undefined;
  const n = Number(s);
  if (!Number.isFinite(n)) {
    errors.push({ field, error: 'must be a number' });
    return undefined;
  }
  if (p.type === 'int' && !Number.isInteger(n)) {
    errors.push({ field, error: 'must be an integer' });
    return undefined;
  }
  return n;
}

export function modelToAction(m: ActionModel, index: number, errors: FieldError[]): Action {
  if (m.raw) return { [m.kind]: m.raw };
  const def = actionDef(m.kind);
  const params: ActionParams = {};
  for (const p of def?.params ?? []) {
    const field = `actions[${index}].${m.kind}.${p.key}`;
    const value = text(m.values[p.key]);
    switch (p.type) {
      case 'bool':
        if (m.bools[p.key]) params[p.key] = true;
        break;
      case 'int':
      case 'float': {
        const n = parseNumber(p, value, field, errors);
        if (n !== undefined) params[p.key] = n;
        break;
      }
      case 'select':
        if (value !== '') params[p.key] = p.numeric ? Number(value) : p.boolean ? value === 'true' : value;
        break;
      case 'text':
        if (value !== '') params[p.key] = value;
        break;
      case 'map': {
        const v = parseMap(value, field, errors);
        if (v) params[p.key] = v;
        break;
      }
      case 'list': {
        const v = parseList(value);
        if (v) params[p.key] = v;
        break;
      }
      case 'json':
        if (value.trim() !== '') {
          try {
            const v: unknown = JSON.parse(value);
            if (!v || typeof v !== 'object' || Array.isArray(v)) errors.push({ field, error: 'must be a JSON object' });
            else params[p.key] = v;
          } catch {
            errors.push({ field, error: 'invalid JSON' });
          }
        }
        break;
    }
  }
  return { [m.kind]: params };
}

/** Builds the API rule from the form; errors lists client-side problems. */
export function modelToRule(m: RuleModel): { rule: Rule; errors: FieldError[] } {
  const errors: FieldError[] = [];
  const rule: Rule = { name: m.name.trim(), proxy: m.proxy, enabled: m.enabled, actions: [] };
  if (m.scope && m.scope !== 'rule') rule.scope = m.scope;
  const tv = text(m.triggerValue).trim();
  const num = (int: boolean): number | undefined => {
    if (tv === '') {
      errors.push({ field: `trigger.${m.triggerKind}`, error: 'required' });
      return undefined;
    }
    const n = Number(tv);
    if (!Number.isFinite(n) || (int && !Number.isInteger(n))) {
      errors.push({ field: `trigger.${m.triggerKind}`, error: int ? 'must be an integer' : 'must be a number' });
      return undefined;
    }
    return n;
  };
  switch (m.triggerKind) {
    case 'always':
      break;
    case 'percent': {
      const n = num(false);
      if (n !== undefined) rule.trigger = { percent: n };
      break;
    }
    case 'every_nth':
    case 'first_n':
    case 'after_n': {
      const n = num(true);
      if (n !== undefined) rule.trigger = { [m.triggerKind]: n };
      break;
    }
    case 'header':
      rule.trigger = { header: tv };
      break;
    case 'window':
      rule.trigger = { window: { on: m.windowOn.trim(), off: m.windowOff.trim() } };
      break;
  }
  const match: Match = {};
  const mm = m.match;
  if (mm.method.trim()) match.method = mm.method.trim();
  if (mm.path.trim()) match.path = mm.path.trim();
  if (mm.host.trim()) match.host = mm.host.trim();
  const headers = parseMap(mm.headers, 'match.headers', errors);
  if (headers) match.headers = headers;
  if (mm.grpc_service.trim()) match.grpc_service = mm.grpc_service.trim();
  if (mm.grpc_method.trim()) match.grpc_method = mm.grpc_method.trim();
  if (mm.statement.trim()) match.statement = mm.statement;
  if (mm.direction) match.direction = mm.direction;
  if (mm.redis_command.trim()) match.redis_command = mm.redis_command.trim();
  // Not trimmed: spaces are significant in a key glob.
  if (mm.redis_key !== '') match.redis_key = mm.redis_key;
  if (mm.redis_category) match.redis_category = mm.redis_category;
  if (Object.keys(match).length > 0) rule.match = match;
  rule.actions = m.actions.map((a, i) => modelToAction(a, i, errors));
  switch (m.expiry) {
    case 'keep':
      if (m.expiresAt) rule.expires_at = m.expiresAt;
      break;
    case 'ttl': {
      const problem = ttlProblem(m.ttl);
      if (problem) errors.push({ field: 'ttl', error: problem });
      else rule.ttl = m.ttl.trim();
      break;
    }
    case 'never':
      rule.expires_at = null;
      break;
    case 'none':
      break;
  }
  return { rule, errors };
}

/** The rule fields the form edits; everything else of a document is kept. */
const MODELLED: readonly string[] = ['name', 'proxy', 'enabled', 'scope', 'trigger', 'match', 'actions', 'ttl', 'expires_at'];

/**
 * The document to send for a rule built by the form over base (the
 * server's document, or the last raw one): base's fields the form does not
 * model are kept, the modelled ones come from built.
 */
export function overlayRule(base: Rule | null, built: Rule): Rule {
  if (!base) return built;
  const out: Record<string, unknown> = JSON.parse(JSON.stringify(base)) as Record<string, unknown>;
  for (const k of MODELLED) delete out[k];
  return { ...out, ...built } as Rule;
}

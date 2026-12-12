// Client-side description of rule actions and triggers. It drives the rule
// form, the inline sliders and the summaries. The server's validation is
// the source of truth: ranges here are only slider hints.

import type { Action, ActionParams, Protocol, Trigger } from './types';

export type ParamType = 'int' | 'float' | 'text' | 'bool' | 'select' | 'map' | 'list' | 'json';

export interface Option {
  value: string;
  label: string;
}

export interface ParamDef {
  key: string;
  label: string;
  type: ParamType;
  /** Slider range hint; the numeric input accepts any value. */
  min?: number;
  max?: number;
  step?: number;
  unit?: string;
  /** Shown as an inline slider on the rule card. */
  knob?: boolean;
  /** Choices for a select (values are strings; numeric when numeric is set). */
  options?: Option[];
  numeric?: boolean;
  /** A select of '', 'true' and 'false' sent as a boolean, so an explicit false is kept apart from unset. */
  boolean?: boolean;
  /** Whether the server requires it (for the form). */
  required?: boolean;
  /** One of a mutually exclusive group: shown as a knob only when set. */
  exclusive?: boolean;
  hint?: string;
}

export interface ActionDef {
  kind: string;
  label: string;
  phase: 'conn' | 'request' | 'statement' | 'command';
  protocols: Protocol[];
  params: ParamDef[];
  help: string;
}

const ALL: Protocol[] = ['tcp', 'http', 'grpc', 'pg', 'redis', 'mysql'];

/** Options of a boolean select: unset (the preset's value or false), yes or no. */
const TRI_STATE: Option[] = [
  { value: '', label: 'default' },
  { value: 'true', label: 'yes' },
  { value: 'false', label: 'no' },
];

/** Redis ACL categories, the values of match.redis_category. */
export const REDIS_CATEGORIES: readonly string[] = [
  'admin', 'bitmap', 'blocking', 'connection', 'dangerous', 'fast', 'geo', 'hash', 'hyperloglog', 'keyspace', 'list',
  'pubsub', 'read', 'scripting', 'set', 'slow', 'sortedset', 'stream', 'string', 'transaction', 'write',
];

/** Help for match.redis_command: commands that only their literal name matches. */
export const REDIS_COMMAND_HINT =
  'Glob on the lower-case command name, "config|set" for subcommands. auth, hello, select, reset, quit, multi, client|setname and client|setinfo match only their exact name.';

const DIRECTION: ParamDef = {
  key: 'direction',
  label: 'Direction',
  type: 'select',
  options: [
    { value: '', label: 'default' },
    { value: 'both', label: 'both' },
    { value: 'up', label: 'up (client to upstream)' },
    { value: 'down', label: 'down (upstream to client)' },
  ],
};

const DIST: ParamDef = {
  key: 'dist',
  label: 'Jitter distribution',
  type: 'select',
  options: [
    { value: '', label: 'uniform (default)' },
    { value: 'uniform', label: 'uniform' },
    { value: 'normal', label: 'normal' },
  ],
};

export const HTTP_STATUSES: Option[] = [
  ['400', 'Bad Request'],
  ['401', 'Unauthorized'],
  ['403', 'Forbidden'],
  ['404', 'Not Found'],
  ['408', 'Request Timeout'],
  ['409', 'Conflict'],
  ['413', 'Content Too Large'],
  ['422', 'Unprocessable Content'],
  ['429', 'Too Many Requests'],
  ['500', 'Internal Server Error'],
  ['502', 'Bad Gateway'],
  ['503', 'Service Unavailable'],
  ['504', 'Gateway Timeout'],
  ['529', 'Overloaded'],
].map(([v, l]) => ({ value: v as string, label: `${v} ${l}` }));

export const GRPC_CODES: Option[] = [
  'OK',
  'CANCELLED',
  'UNKNOWN',
  'INVALID_ARGUMENT',
  'DEADLINE_EXCEEDED',
  'NOT_FOUND',
  'ALREADY_EXISTS',
  'PERMISSION_DENIED',
  'RESOURCE_EXHAUSTED',
  'FAILED_PRECONDITION',
  'ABORTED',
  'OUT_OF_RANGE',
  'UNIMPLEMENTED',
  'INTERNAL',
  'UNAVAILABLE',
  'DATA_LOSS',
  'UNAUTHENTICATED',
].map((name, i) => ({ value: String(i), label: `${i} ${name}` }));

const ms = (key: string, label: string, max: number, knob = true, required = false): ParamDef => ({
  key,
  label,
  type: 'int',
  min: 0,
  max,
  step: 10,
  unit: 'ms',
  knob,
  required,
});

function sseEnd(dflt: 'clean' | 'abort'): ParamDef {
  return {
    key: 'end',
    label: 'End',
    type: 'select',
    options: [
      { value: '', label: `${dflt} (default)` },
      { value: 'clean', label: 'clean (chunked end)' },
      { value: 'abort', label: 'abort (close the connection)' },
    ],
  };
}

const SSE_SELECT: ParamDef[] = [
  { key: 'percent', label: 'Percent of events', type: 'float', min: 0, max: 100, step: 0.5, unit: '%' },
  { key: 'every_nth', label: 'Every Nth event', type: 'int', min: 1, max: 50, step: 1 },
];

export const ACTIONS: ActionDef[] = [
  {
    kind: 'latency',
    label: 'Latency',
    phase: 'conn',
    protocols: ALL,
    help: 'Delay bytes on the stream.',
    params: [
      { key: 'ms', label: 'Latency', type: 'float', min: 0, max: 5000, step: 10, unit: 'ms', knob: true, required: true },
      { key: 'jitter_ms', label: 'Jitter', type: 'float', min: 0, max: 2000, step: 10, unit: 'ms', knob: true },
      DIST,
      DIRECTION,
    ],
  },
  {
    kind: 'bandwidth',
    label: 'Bandwidth',
    phase: 'conn',
    protocols: ALL,
    help: 'Cap throughput per direction.',
    params: [
      { key: 'kbps', label: 'Bandwidth', type: 'float', min: 1, max: 20000, step: 1, unit: 'kbps', knob: true, required: true },
      DIRECTION,
    ],
  },
  {
    kind: 'slicer',
    label: 'Slicer',
    phase: 'conn',
    protocols: ALL,
    help: 'Split writes into small chunks with a pause between them.',
    params: [
      { key: 'avg_bytes', label: 'Average chunk', type: 'int', min: 1, max: 4096, step: 1, unit: 'B', knob: true, required: true },
      { key: 'var_bytes', label: 'Variation', type: 'int', min: 0, max: 2048, step: 1, unit: 'B', knob: true },
      { key: 'delay_us', label: 'Delay', type: 'int', min: 0, max: 100000, step: 100, unit: 'µs', knob: true },
    ],
  },
  {
    kind: 'stall',
    label: 'Stall',
    phase: 'conn',
    protocols: ALL,
    help: 'Stop forwarding but keep the connection open.',
    params: [ms('after_ms', 'Stall after', 30000), ms('close_after_ms', 'Close after (0 = never)', 60000)],
  },
  {
    kind: 'reset_peer',
    label: 'Reset peer',
    phase: 'conn',
    protocols: ALL,
    help: 'Send a TCP reset.',
    params: [ms('after_ms', 'Reset after', 30000)],
  },
  {
    kind: 'slow_close',
    label: 'Slow close',
    phase: 'conn',
    protocols: ALL,
    help: 'Delay closing the connection.',
    params: [ms('ms', 'Close delay', 30000, true, true)],
  },
  {
    kind: 'limit_data',
    label: 'Limit data',
    phase: 'conn',
    protocols: ALL,
    help: 'Close the connection after N bytes.',
    params: [
      { key: 'bytes', label: 'Limit', type: 'int', min: 0, max: 1048576, step: 64, unit: 'B', knob: true, required: true },
      DIRECTION,
    ],
  },
  {
    kind: 'corrupt_bytes',
    label: 'Corrupt bytes',
    phase: 'conn',
    protocols: ALL,
    help: 'Flip one random byte in a percentage of chunks.',
    params: [
      { key: 'percent', label: 'Chunks', type: 'float', min: 0, max: 100, step: 0.5, unit: '%', knob: true, required: true },
      DIRECTION,
    ],
  },
  { kind: 'refuse', label: 'Refuse', phase: 'conn', protocols: ALL, help: 'Close right after accept.', params: [] },
  {
    kind: 'accept_delay',
    label: 'Accept delay',
    phase: 'conn',
    protocols: ALL,
    help: 'Delay handling an accepted connection.',
    params: [ms('ms', 'Delay', 30000, true, true)],
  },
  {
    kind: 'profile',
    label: 'Network profile',
    phase: 'conn',
    protocols: ALL,
    help: 'Latency and bandwidth of a network preset.',
    params: [{ key: 'name', label: 'Profile', type: 'select', options: [], required: true }],
  },
  {
    kind: 'delay',
    label: 'Delay',
    phase: 'request',
    protocols: ['http', 'grpc'],
    help: 'Delay the request before forwarding it.',
    params: [ms('ms', 'Delay', 10000, true, true), ms('jitter_ms', 'Jitter', 5000), DIST],
  },
  {
    kind: 'abort',
    label: 'Abort',
    phase: 'request',
    protocols: ['http', 'grpc'],
    help: 'Answer without contacting the upstream (HTTP status or gRPC code).',
    params: [
      { key: 'status', label: 'HTTP status', type: 'select', options: HTTP_STATUSES, numeric: true, knob: true, exclusive: true },
      { key: 'code', label: 'gRPC code', type: 'select', options: GRPC_CODES, numeric: true, knob: true, exclusive: true },
      { key: 'message', label: 'gRPC message', type: 'text' },
      { key: 'body', label: 'Body', type: 'text' },
      { key: 'content_type', label: 'Content-Type', type: 'text' },
      { key: 'retry_after_s', label: 'Retry-After', type: 'int', min: 0, max: 300, step: 1, unit: 's' },
      { key: 'headers', label: 'Response headers', type: 'map', hint: 'One "Name: value" per line' },
    ],
  },
  {
    kind: 'rate_limit',
    label: 'Rate limit',
    phase: 'request',
    protocols: ['http'],
    help: 'Allow N requests per period, reject the rest.',
    params: [
      { key: 'requests', label: 'Requests', type: 'int', min: 1, max: 1000, step: 1, knob: true, required: true },
      {
        key: 'per',
        label: 'Per',
        type: 'select',
        required: true,
        options: [
          { value: '1s', label: 'second' },
          { value: '1m', label: 'minute' },
        ],
      },
      { key: 'status', label: 'Status', type: 'select', options: HTTP_STATUSES, numeric: true },
      { key: 'retry_after_s', label: 'Retry-After', type: 'int', min: 0, max: 300, step: 1, unit: 's' },
    ],
  },
  {
    kind: 'delay_body',
    label: 'Delay body',
    phase: 'request',
    protocols: ['http'],
    help: 'Pause the response body after N bytes.',
    params: [
      { key: 'after_bytes', label: 'After', type: 'int', min: 0, max: 65536, step: 64, unit: 'B', knob: true, required: true },
      ms('ms', 'Pause', 10000, true, true),
    ],
  },
  {
    kind: 'truncate',
    label: 'Truncate',
    phase: 'request',
    protocols: ['http'],
    help: 'Cut the response body (set a fraction or a byte count).',
    params: [
      { key: 'fraction', label: 'Keep fraction', type: 'float', min: 0, max: 1, step: 0.01, knob: true, exclusive: true },
      { key: 'bytes', label: 'Keep bytes', type: 'int', min: 0, max: 65536, step: 16, unit: 'B', knob: true, exclusive: true },
      { key: 'fix_length', label: 'Fix Content-Length', type: 'bool' },
    ],
  },
  {
    kind: 'corrupt_body',
    label: 'Corrupt body',
    phase: 'request',
    protocols: ['http'],
    help: 'Flip a percentage of response body bytes.',
    params: [{ key: 'percent_bytes', label: 'Bytes', type: 'float', min: 0, max: 100, step: 0.5, unit: '%', knob: true, required: true }],
  },
  {
    kind: 'json_mutate',
    label: 'JSON mutate',
    phase: 'request',
    protocols: ['http'],
    help: 'Edit a JSON response body by dot paths such as a.b[0].c.',
    params: [
      { key: 'set', label: 'Set', type: 'json', hint: 'JSON object: {"path": value}' },
      { key: 'delete', label: 'Delete', type: 'list', hint: 'One path per line' },
    ],
  },
  {
    kind: 'set_headers',
    label: 'Set headers',
    phase: 'request',
    protocols: ['http', 'grpc'],
    help: 'Set request and response headers.',
    params: [
      { key: 'request', label: 'Request', type: 'map', hint: 'One "Name: value" per line' },
      { key: 'response', label: 'Response', type: 'map', hint: 'One "Name: value" per line' },
    ],
  },
  {
    kind: 'remove_headers',
    label: 'Remove headers',
    phase: 'request',
    protocols: ['http', 'grpc'],
    help: 'Remove request and response headers.',
    params: [
      { key: 'request', label: 'Request', type: 'list', hint: 'One name per line' },
      { key: 'response', label: 'Response', type: 'list', hint: 'One name per line' },
    ],
  },
  { kind: 'drop', label: 'Drop', phase: 'request', protocols: ['http'], help: 'Close the client connection without a response.', params: [] },
  {
    kind: 'deadline',
    label: 'Deadline',
    phase: 'request',
    protocols: ['grpc'],
    help: 'Wait for the call deadline, then answer DEADLINE_EXCEEDED.',
    params: [ms('ms', 'Wait when no grpc-timeout', 30000)],
  },
  { kind: 'reset_stream', label: 'Reset stream', phase: 'request', protocols: ['grpc'], help: 'Send RST_STREAM.', params: [] },
  {
    kind: 'pg_error',
    label: 'Postgres error',
    phase: 'statement',
    protocols: ['pg'],
    help: 'Send an ErrorResponse (choose a preset or a SQLSTATE).',
    params: [
      { key: 'preset', label: 'Preset', type: 'select', options: [] },
      { key: 'sqlstate', label: 'SQLSTATE', type: 'text' },
      { key: 'message', label: 'Message', type: 'text' },
      {
        key: 'severity',
        label: 'Severity',
        type: 'select',
        options: [
          { value: '', label: 'default' },
          { value: 'ERROR', label: 'ERROR' },
          { value: 'FATAL', label: 'FATAL' },
        ],
      },
      {
        key: 'phase',
        label: 'Phase',
        type: 'select',
        options: [
          { value: '', label: 'default' },
          { value: 'statement', label: 'statement' },
          { value: 'startup', label: 'startup' },
        ],
      },
    ],
  },
  {
    kind: 'pg_delay',
    label: 'Postgres delay',
    phase: 'statement',
    protocols: ['pg'],
    help: 'Delay a statement before forwarding it.',
    params: [ms('ms', 'Delay', 10000, true, true), ms('jitter_ms', 'Jitter', 5000)],
  },
  { kind: 'pg_terminate', label: 'Postgres terminate', phase: 'statement', protocols: ['pg'], help: 'Send FATAL 57P01, then close.', params: [] },
  {
    kind: 'redis_error',
    label: 'Redis error',
    phase: 'command',
    protocols: ['redis'],
    help: 'Answer the command with an error instead of running it (choose a preset or a code).',
    params: [
      { key: 'preset', label: 'Preset', type: 'select', options: [] },
      { key: 'code', label: 'Code', type: 'text', hint: 'Default: ERR' },
      { key: 'message', label: 'Message', type: 'text' },
      {
        key: 'phase',
        label: 'Phase',
        type: 'select',
        options: [
          { value: '', label: 'default' },
          { value: 'command', label: 'command' },
          { value: 'startup', label: 'startup (on connect, then close)' },
        ],
      },
    ],
  },
  {
    kind: 'redis_delay',
    label: 'Redis delay',
    phase: 'command',
    protocols: ['redis'],
    help: 'Hold the command, and everything pipelined after it, before forwarding it.',
    params: [ms('ms', 'Delay', 10000, true, true), ms('jitter_ms', 'Jitter', 5000)],
  },
  {
    kind: 'redis_miss',
    label: 'Redis miss',
    phase: 'command',
    protocols: ['redis'],
    help: 'Run a read-only command against keys that cannot exist, so it gets what Redis returns for missing keys.',
    params: [],
  },
  {
    kind: 'redis_watch_abort',
    label: 'Redis watch abort',
    phase: 'command',
    protocols: ['redis'],
    help: 'Fail EXEC as when a watched key changed; the server discards the transaction.',
    params: [],
  },
  {
    kind: 'redis_drop',
    label: 'Redis drop reply',
    phase: 'command',
    protocols: ['redis'],
    help: 'Forward the command, then lose its reply and close the connection.',
    params: [],
  },
  { kind: 'redis_terminate', label: 'Redis terminate', phase: 'command', protocols: ['redis'], help: 'Close both connections without sending the command.', params: [] },
  {
    kind: 'mysql_error',
    label: 'MySQL error',
    phase: 'statement',
    protocols: ['mysql'],
    help: 'Answer the statement with an error instead of running it (choose a preset or an error number).',
    params: [
      { key: 'preset', label: 'Preset', type: 'select', options: [] },
      { key: 'errno', label: 'Error number', type: 'int', min: 1, max: 65534, step: 1 },
      { key: 'sqlstate', label: 'SQLSTATE', type: 'text', hint: 'Default: HY000' },
      { key: 'message', label: 'Message', type: 'text' },
      {
        key: 'phase',
        label: 'Phase',
        type: 'select',
        options: [
          { value: '', label: 'default' },
          { value: 'statement', label: 'statement' },
          { value: 'startup', label: 'startup (on connect, then close)' },
        ],
      },
      { key: 'rollback', label: 'Roll back the transaction', type: 'select', options: TRI_STATE, boolean: true },
      { key: 'close', label: 'Close the connection', type: 'select', options: TRI_STATE, boolean: true },
    ],
  },
  {
    kind: 'mysql_delay',
    label: 'MySQL delay',
    phase: 'statement',
    protocols: ['mysql'],
    help: 'Hold the statement, and everything pipelined after it, before forwarding it.',
    params: [ms('ms', 'Delay', 10000, true, true), ms('jitter_ms', 'Jitter', 5000)],
  },
  { kind: 'mysql_terminate', label: 'MySQL terminate', phase: 'statement', protocols: ['mysql'], help: 'Close both connections without sending the statement.', params: [] },
  {
    kind: 'sse_truncate',
    label: 'Stream: truncate',
    phase: 'request',
    protocols: ['http'],
    help: 'End an event stream (text/event-stream) after N data events.',
    params: [
      { key: 'after_events', label: 'After events', type: 'int', min: 0, max: 100, step: 1, knob: true, required: true },
      sseEnd('abort'),
    ],
  },
  {
    kind: 'sse_disconnect',
    label: 'Stream: disconnect',
    phase: 'request',
    protocols: ['http'],
    help: 'End an event stream a time after the response started, on an event boundary.',
    params: [{ ...ms('after_ms', 'After', 30000, true, true), min: 1 }, sseEnd('abort')],
  },
  {
    kind: 'sse_delay',
    label: 'Stream: delay events',
    phase: 'request',
    protocols: ['http'],
    help: 'Hold back the first event and every later one of an event stream.',
    params: [ms('first_ms', 'First event', 10000), ms('each_ms', 'Each later event', 2000), ms('jitter_ms', 'Jitter', 1000, false), DIST],
  },
  {
    kind: 'sse_drop',
    label: 'Stream: drop events',
    phase: 'request',
    protocols: ['http'],
    help: 'Leave out data events of an event stream (set a percent or every Nth).',
    params: SSE_SELECT,
  },
  {
    kind: 'sse_duplicate',
    label: 'Stream: duplicate events',
    phase: 'request',
    protocols: ['http'],
    help: 'Send data events of an event stream twice (set a percent or every Nth).',
    params: SSE_SELECT,
  },
  {
    kind: 'sse_strip_done',
    label: 'Stream: strip end marker',
    phase: 'request',
    protocols: ['http'],
    help: 'Remove the end-of-stream events: data: [DONE], message_stop, response.completed.',
    params: [{ key: 'markers', label: 'Markers', type: 'list', hint: 'One per line: done, message_stop, response.completed (empty: done and message_stop)' }],
  },
  {
    kind: 'sse_error',
    label: 'Stream: inject error',
    phase: 'request',
    protocols: ['http'],
    help: 'Send a provider-shaped error event after N data events, then end the stream.',
    params: [
      {
        key: 'provider',
        label: 'Provider',
        type: 'select',
        required: true,
        options: [
          { value: 'openai', label: 'OpenAI Chat Completions' },
          { value: 'openai-responses', label: 'OpenAI Responses' },
          { value: 'anthropic', label: 'Anthropic Messages' },
        ],
      },
      { key: 'after_events', label: 'After events', type: 'int', min: 0, max: 100, step: 1 },
      sseEnd('clean'),
      { key: 'type', label: 'Error type', type: 'text', hint: 'Default: the provider\'s usual type' },
      { key: 'code', label: 'Error code', type: 'text', hint: 'OpenAI providers only' },
      { key: 'message', label: 'Message', type: 'text' },
    ],
  },
];

const BY_KIND = new Map(ACTIONS.map((a) => [a.kind, a]));

export function actionDef(kind: string): ActionDef | undefined {
  return BY_KIND.get(kind);
}

/** Action kinds usable on a proxy of the given protocol ('*' = any). */
export function actionsFor(protocol: Protocol | '*'): ActionDef[] {
  if (protocol === '*') return ACTIONS;
  return ACTIONS.filter((a) => a.protocols.includes(protocol));
}

/** The kind and params of a single-key action object. */
export function actionKind(a: Action): { kind: string; params: ActionParams } {
  const kind = Object.keys(a)[0] ?? '';
  const p = a[kind];
  return { kind, params: p && typeof p === 'object' ? p : {} };
}

// ----- triggers -----

export type TriggerKind = 'always' | 'percent' | 'every_nth' | 'first_n' | 'after_n' | 'header' | 'window';

export const TRIGGER_KINDS: { kind: TriggerKind; label: string }[] = [
  { kind: 'always', label: 'Always' },
  { kind: 'percent', label: 'Percent of requests' },
  { kind: 'every_nth', label: 'Every Nth' },
  { kind: 'first_n', label: 'First N' },
  { kind: 'after_n', label: 'After N' },
  { kind: 'header', label: 'Request header present' },
  { kind: 'window', label: 'Time window (on/off)' },
];

/** Numeric trigger knobs shown as sliders. */
export const TRIGGER_KNOBS: Partial<Record<TriggerKind, ParamDef>> = {
  percent: { key: 'percent', label: 'Probability', type: 'float', min: 0, max: 100, step: 0.5, unit: '%', knob: true },
  every_nth: { key: 'every_nth', label: 'Every Nth', type: 'int', min: 1, max: 50, step: 1, knob: true },
  first_n: { key: 'first_n', label: 'First N', type: 'int', min: 0, max: 1000, step: 1, knob: true },
  after_n: { key: 'after_n', label: 'After N', type: 'int', min: 0, max: 1000, step: 1, knob: true },
};

export function triggerKind(t: Trigger | undefined): TriggerKind {
  if (!t) return 'always';
  for (const k of ['always', 'percent', 'every_nth', 'first_n', 'after_n', 'header', 'window'] as const) {
    if (t[k] !== undefined && t[k] !== null) return k;
  }
  return 'always';
}

export function triggerSummary(t: Trigger | undefined): string {
  const k = triggerKind(t);
  switch (k) {
    case 'always':
      return 'always';
    case 'percent':
      return `${fmtNum(t?.percent ?? 0)}% of requests`;
    case 'every_nth':
      return `every ${ordinal(t?.every_nth ?? 0)}`;
    case 'first_n':
      return `first ${t?.first_n ?? 0}`;
    case 'after_n':
      return `after ${t?.after_n ?? 0}`;
    case 'header':
      return `header ${t?.header ?? ''}`;
    case 'window':
      return `window ${t?.window?.on ?? '?'} on / ${t?.window?.off ?? '?'} off`;
  }
}

export function fmtNum(n: number): string {
  if (!Number.isFinite(n)) return String(n);
  if (Number.isInteger(n)) return String(n);
  return String(Math.round(n * 1000) / 1000);
}

function ordinal(n: number): string {
  if (n === 1) return 'request';
  const s = ['th', 'st', 'nd', 'rd'];
  const v = n % 100;
  return `${n}${s[(v - 20) % 10] ?? s[v] ?? s[0]}`;
}

/** A one-line summary of an action and its main parameters. */
export function actionSummary(a: Action): string {
  const { kind, params } = actionKind(a);
  const p = params as Record<string, unknown>;
  const n = (k: string) => (typeof p[k] === 'number' ? fmtNum(p[k] as number) : undefined);
  switch (kind) {
    case 'latency':
      return `latency ${n('ms') ?? 0} ms${p.jitter_ms ? ` ±${n('jitter_ms')}` : ''}`;
    case 'delay':
    case 'pg_delay':
    case 'redis_delay':
    case 'mysql_delay':
      return `${kind.replace('_', ' ')} ${n('ms') ?? 0} ms${p.jitter_ms ? ` ±${n('jitter_ms')}` : ''}`;
    case 'abort':
      if (p.status) return `abort ${n('status')}`;
      if (p.code !== undefined) return `abort gRPC ${n('code')}`;
      return 'abort';
    case 'bandwidth':
      return `bandwidth ${n('kbps') ?? 0} kbps`;
    case 'profile':
      return `profile ${String(p.name ?? '')}`;
    case 'pg_error':
      return `pg error ${String(p.preset || p.sqlstate || '')}`.trim();
    case 'redis_error':
      return `redis error ${String(p.code || p.preset || '')}`.trim();
    case 'mysql_error':
      return `mysql error ${String(p.preset || p.errno || '')}`.trim();
    case 'truncate':
      return p.fraction !== undefined ? `truncate to ${n('fraction')}` : `truncate to ${n('bytes') ?? 0} B`;
    case 'corrupt_body':
      return `corrupt ${n('percent_bytes') ?? 0}% of body`;
    case 'corrupt_bytes':
      return `corrupt ${n('percent') ?? 0}% of chunks`;
    case 'rate_limit':
      return `rate limit ${n('requests') ?? 0}/${String(p.per ?? '')}`;
    case 'sse_truncate':
      return `stream cut after ${n('after_events') ?? 0} events`;
    case 'sse_disconnect':
      return `stream cut after ${n('after_ms') ?? 0} ms`;
    case 'sse_delay':
      return `stream delay ${n('first_ms') ?? 0} ms, then ${n('each_ms') ?? 0} ms${p.jitter_ms ? ` ±${n('jitter_ms')}` : ''}`;
    case 'sse_drop':
    case 'sse_duplicate': {
      const verb = kind === 'sse_drop' ? 'drop' : 'duplicate';
      return p.percent !== undefined ? `stream ${verb} ${n('percent')}% of events` : `stream ${verb} every ${ordinalEvent(p.every_nth)}`;
    }
    case 'sse_strip_done':
      return 'stream strip end marker';
    case 'sse_error':
      return `stream ${String(p.provider ?? '')} error after ${n('after_events') ?? 0} events`;
    default:
      return kind.replace(/_/g, ' ');
  }
}

function ordinalEvent(v: unknown): string {
  const n = typeof v === 'number' ? v : 0;
  return n === 1 ? 'event' : `${ordinal(n)} event`;
}

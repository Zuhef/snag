// Wire types of the snag control API (internal/api, internal/rules,
// internal/events). Fields the server omits when zero are optional.

export type Protocol = 'tcp' | 'http' | 'grpc' | 'pg' | 'redis' | 'mysql';
export const PROTOCOLS: readonly Protocol[] = ['tcp', 'http', 'grpc', 'pg', 'redis', 'mysql'];

export interface TLSSpec {
  upstream?: boolean;
  server_name?: string;
  ca_file?: string;
  insecure_skip_verify?: boolean;
  /** "terminate": snag terminates the clients' TLS (http, grpc and redis; pg and mysql use client_tls). */
  client?: string;
  /** Names of the certificate served to clients. */
  cert_names?: string[];
  /** none, optional or require. */
  client_auth?: string;
  client_ca_file?: string;
}

export interface ProxySpec {
  name: string;
  protocol: Protocol;
  listen: string;
  upstream: string;
  allow_remote?: boolean;
  max_conns?: number;
  enabled: boolean;
  tls?: TLSSpec;
  pg?: { client_tls?: string };
  mysql?: { client_tls?: string };
}

/** Summary of a proxy's mock block; the block itself is not in views. */
export interface MockStatusSummary {
  routes: number;
  enabled_routes: number;
  block_unmatched: boolean;
  upstream_less: boolean;
}

export interface ProxyStatus {
  listening: boolean;
  addr: string;
  active_conns: number;
  error: string;
  mock?: MockStatusSummary;
  /** Client TLS termination of a running proxy. */
  tls?: TLSStatus;
}

export interface TLSStatus {
  mode: string;
  cert_names: string[];
  leaf_not_after?: string;
  leaf_sha256?: string;
  /** Fingerprint of the root of the CA that issued the certificate. */
  ca_sha256?: string;
  client_auth?: string;
  /** Why the certificate can no longer be renewed. */
  problem?: string;
}

export interface ProxyView extends ProxySpec {
  status: ProxyStatus;
}

export interface Match {
  method?: string;
  path?: string;
  host?: string;
  headers?: Record<string, string>;
  grpc_service?: string;
  grpc_method?: string;
  statement?: string;
  direction?: string;
  redis_command?: string;
  redis_key?: string;
  redis_category?: string;
}

export interface Trigger {
  always?: boolean;
  percent?: number;
  every_nth?: number;
  first_n?: number;
  after_n?: number;
  header?: string;
  window?: { on: string; off: string };
}

export type ActionParams = Record<string, unknown>;
/** A single-key object: {"<kind>": {params}}. */
export type Action = Record<string, ActionParams>;

export interface Rule {
  name: string;
  proxy: string;
  enabled: boolean;
  match?: Match;
  trigger?: Trigger;
  scope?: string;
  actions: Action[];
  /** Write only: the server turns it into expires_at (now + ttl). */
  ttl?: string;
  /**
   * When the server deletes the rule (RFC 3339, UTC). null in a write
   * removes the expiry; a PUT without the key keeps the current one.
   */
  expires_at?: string | null;
}

/** GET /v1/state. seed is kept as the exact decimal text (uint64). */
export interface State {
  version: number;
  seed: string;
  seedExact: boolean;
  panic: boolean;
  /** The server's clock when it answered (RFC 3339), or ''. */
  now: string;
  /** When timed panic mode ends (RFC 3339), or '' when it has no end. */
  panicExpiresAt: string;
  proxies: ProxyView[];
  rules: Rule[];
}

export interface FieldError {
  field: string;
  error: string;
}

export interface ValidateResult {
  ok: boolean;
  kind: string;
  errors: FieldError[];
}

export interface BodyDiff {
  encoding?: string;
  before?: string;
  after?: string;
  truncated?: boolean;
}

export interface Applied {
  rule: string;
  action: string;
}

export interface SnagEvent {
  seq: number;
  time: string;
  kind: string;
  proxy: string;
  protocol: string;
  conn_id: number;
  req_id?: number;
  rule?: string;
  action?: string;
  detail?: string;
  method?: string;
  path?: string;
  status?: number;
  sqlstate?: string;
  dur_ms?: number;
  bytes?: number;
  body?: BodyDiff;
  applied?: Applied[];
  /** The exchange with the upstream failed (dial, reset, timeout, bad response). */
  upstream_error?: boolean;
  /** Retry-After bookkeeping for proxies covered by the retry_after block. */
  retry_after?: RetryAfterInfo;
  /** What the event-stream (sse_*) stage did to the response. */
  sse?: SSEInfo;
  /** Present (possibly empty) on every Redis command event. */
  redis?: RedisInfo;
  /** Present on every MySQL statement event and MySQL startup fault. */
  mysql?: MySQLInfo;
  /** The client TLS session, on proxies that terminate client TLS. */
  tls?: TLSInfo;
}

export interface TLSInfo {
  /** "1.2" or "1.3". */
  version: string;
  alpn?: string;
  /** The client's server_name, cleaned. */
  sni?: string;
  /** SHA-256 of the verified client certificate. */
  client_cert?: string;
  resumed?: boolean;
}

export interface RedisInfo {
  /** Number of keys examined. */
  keys?: number;
  /** The first examined key, escaped; only with log.redis_keys. */
  key?: string;
  /** Code of the injected error, e.g. READONLY. */
  error?: string;
  /** What became of the server's reply: miss, watch_abort, dropped or lost. */
  reply?: string;
  /** Why the connection is relayed uninspected from this command on. */
  passthrough?: string;
}

export interface MySQLInfo {
  /** query, execute or startup. */
  command: string;
  /** Error number sent to the client. */
  errno?: number;
  /** snag rolled the transaction back before answering. */
  rollback?: boolean;
  /** Why an error action was not applied: long_data, bind_budget or unclassified. */
  skipped?: string;
}

export interface SSEInfo {
  /** Upstream data events parsed. */
  events_in: number;
  /** Data events written to the client, duplicates and an injected error included. */
  events_out: number;
  dropped?: number;
  duplicated?: number;
  stripped?: number;
  /** Total time events were held back. */
  delayed_ms?: number;
  /** "<provider>/<type or code>" of an injected error event. */
  error_injected?: string;
  /** Why snag ended the stream: events, time or error. */
  cut?: string;
  /** How snag ended the stream: clean or abort. */
  end?: string;
  /** Why the stream passed through untouched: encoded, oversize, budget, panic or rule_inactive. */
  passthrough?: string;
}

export interface RetryAfterInfo {
  /** The wait (at least 1) this response asked for. */
  armed_ms?: number;
  /** The request is a retry that came before the wait was over. */
  violation?: boolean;
  early_ms?: number;
  /** The request is a retry that waited long enough. */
  honored?: boolean;
  waited_ms?: number;
  /** The request whose response armed the wait. */
  armed_req_id?: number;
  /** The early retry was answered again with the armed status. */
  refaulted?: boolean;
}

export interface RetryAfterStats {
  armed: number;
  honored: number;
  violations: number;
  refaulted: number;
}

export const EVENT_KINDS = ['fault', 'pass', 'error', 'conn_open', 'conn_close', 'config'] as const;

export interface Histogram {
  bounds_ms: number[];
  counts: number[];
  sum_ms: number;
  count: number;
}

export interface ProxyStats {
  requests: number;
  passes: number;
  faults: number;
  conn_faults: number;
  errors: number;
  /** Requests whose terminal event has upstream_error set. */
  requests_with_errors: number;
  conns_opened: number;
  conns_closed: number;
  conns_active: number;
  bytes: number;
  faults_by_action: Record<string, number>;
  latency: Histogram;
  rates: { requests: number; faults: number; errors: number };
  /** Absent while every Retry-After counter is zero. */
  retry_after?: RetryAfterStats;
}

export interface RuleStats {
  fired: number;
  by_action: Record<string, number>;
  last_fired: string;
}

export interface Snapshot {
  time: string;
  since: string;
  seq: number;
  /** Number of statistics resets since the server started. */
  resets: number;
  sink_dropped: number;
  sink_errors: number;
  proxies: Record<string, ProxyStats>;
  rules: Record<string, RuleStats>;
}

export interface NetworkProfile {
  name: string;
  rtt_ms: number;
  down_kbps: number;
  up_kbps: number;
  source: string;
  note?: string;
}

export interface HTTPPreset {
  name: string;
  description: string;
  trigger?: Trigger;
  actions: Action[];
}

export interface PGPreset {
  name: string;
  sqlstate: string;
  phase: string;
  severity: string;
  message: string;
  description: string;
}

export interface RedisPreset {
  name: string;
  code: string;
  message: string;
  phase: string;
  /** Suggested match.redis_category. */
  category?: string;
  /** Suggested match.redis_command. */
  command?: string;
  description: string;
}

export interface MySQLPreset {
  name: string;
  errno: number;
  /** Absent for startup errors, which carry none. */
  sqlstate?: string;
  phase: string;
  rollback?: boolean;
  close?: boolean;
  message: string;
  description: string;
}

export interface PresetCatalog {
  network: NetworkProfile[];
  http: HTTPPreset[];
  pg: PGPreset[];
  redis: RedisPreset[];
  mysql: MySQLPreset[];
}

export interface EventFilter {
  proxy: string;
  rule: string;
  kind: string;
}

export type ServerFrame =
  | { type: 'event'; event: SnagEvent }
  | { type: 'stats'; stats: Snapshot }
  | { type: 'state'; version: number; panic: boolean; panic_expires_at?: string }
  | { type: 'dropped'; n: number };

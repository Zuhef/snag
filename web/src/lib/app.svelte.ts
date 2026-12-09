// Application state shared by every screen: the server state, the live
// event stream (WebSocket), statistics history and notifications.

import { api, errorMessage, onUnauthorized } from './api';
import type { EventFilter, PresetCatalog, ServerFrame, SnagEvent, Snapshot, State } from './types';
import { SESSION_KEY_PARAM, sessionKey } from './session';

/** Events kept in the request log (oldest dropped first). */
export const LOG_CAP = 1000;
/** Seconds of history kept for the rate charts. */
export const HISTORY_SECONDS = 60;
const RECONNECT_MIN_MS = 500;
const RECONNECT_MAX_MS = 10_000;
const TOAST_CAP = 5;

export type ConnState = 'connecting' | 'open' | 'reconnecting';

export interface RatePoint {
  /** Wall-clock time of the stats frame (ms). */
  t: number;
  requests: number;
  faults: number;
  errors: number;
}

export interface Toast {
  id: number;
  kind: 'info' | 'error';
  text: string;
}

interface Counters {
  t: number;
  requests: number;
  faults: number;
  errors: number;
}

class AppState {
  state = $state.raw<State | null>(null);
  loadError = $state<string | null>(null);
  sessionExpired = $state(false);
  conn = $state<ConnState>('connecting');
  /** Consecutive failed reconnect attempts. */
  attempts = $state(0);
  selectedProxy = $state<string>('');
  presets = $state.raw<PresetCatalog | null>(null);

  /** Request log, newest first, at most LOG_CAP entries. */
  events = $state.raw<SnagEvent[]>([]);
  paused = $state(false);
  /** Events that arrived while paused (newest first). */
  heldCount = $state(0);
  dropped = $state(0);
  filter = $state<EventFilter>({ proxy: '', rule: '', kind: '' });

  stats = $state.raw<Snapshot | null>(null);
  /**
   * Rate history per proxy name. A Map, not a plain object: proxy names
   * come from the config, and "constructor" is a valid name that a plain
   * object would resolve to an inherited Object.prototype member.
   */
  history = $state.raw<Map<string, RatePoint[]>>(new Map());

  toasts = $state<Toast[]>([]);

  /** The local clock, advanced once a second (drives countdowns). */
  clock = $state(Date.now());
  /** The server clock minus the local one, from the last fetched state. */
  serverOffset = $state(0);

  /** The local clock corrected to the server's (ms since the epoch). */
  get serverNow(): number {
    return this.clock + this.serverOffset;
  }

  #ws: WebSocket | null = null;
  #stopped = false;
  #reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  #pending: SnagEvent[] = [];
  #held: SnagEvent[] = [];
  #flushScheduled = false;
  #lastCounters = new Map<string, Counters>();
  #refreshing: Promise<void> | null = null;
  #refreshAgain = false;
  #toastId = 0;
  #ticker: ReturnType<typeof setInterval> | undefined;
  #lastSeq = 0;
  /** The filter the server applies on the open socket (query or last message). */
  #wsFilter: EventFilter = { proxy: '', rule: '', kind: '' };

  constructor() {
    onUnauthorized(() => this.expire());
  }

  /** Loads the initial state and opens the event stream. */
  async start(): Promise<void> {
    if (this.#ticker === undefined) this.#ticker = setInterval(() => (this.clock = Date.now()), 1000);
    await this.refreshState();
    if (!this.sessionExpired && this.state) this.connect();
  }

  expire(): void {
    if (this.sessionExpired) return;
    this.sessionExpired = true;
    // The expired screen says it all; failures caused by the 401 are noise.
    this.toasts = [];
    this.stop();
  }

  stop(): void {
    this.#stopped = true;
    clearTimeout(this.#reconnectTimer);
    clearInterval(this.#ticker);
    this.#ticker = undefined;
    if (this.#ws) {
      const ws = this.#ws;
      this.#ws = null;
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
      ws.close(1000);
    }
  }

  /** Re-fetches /v1/state; concurrent calls coalesce into one extra fetch. */
  refreshState(): Promise<void> {
    if (this.#refreshing) {
      this.#refreshAgain = true;
      return this.#refreshing;
    }
    const run = async () => {
      do {
        this.#refreshAgain = false;
        try {
          const st = await api.state();
          const serverNow = Date.parse(st.now);
          if (Number.isFinite(serverNow)) {
            this.clock = Date.now();
            this.serverOffset = serverNow - this.clock;
          }
          this.state = st;
          this.loadError = null;
          if (!this.selectedProxy || (this.selectedProxy !== '*' && !st.proxies.some((p) => p.name === this.selectedProxy))) {
            this.selectedProxy = st.proxies[0]?.name ?? '';
          }
        } catch (e) {
          if (this.sessionExpired) return;
          this.loadError = errorMessage(e);
        }
      } while (this.#refreshAgain && !this.sessionExpired);
    };
    this.#refreshing = run().finally(() => {
      this.#refreshing = null;
    });
    return this.#refreshing;
  }

  async loadPresets(): Promise<PresetCatalog | null> {
    if (this.presets) return this.presets;
    try {
      this.presets = await api.presets();
    } catch (e) {
      this.toast('error', `Could not load presets: ${errorMessage(e)}`);
    }
    return this.presets;
  }

  toast(kind: Toast['kind'], text: string): void {
    if (this.sessionExpired) return;
    const id = ++this.#toastId;
    this.toasts = [...this.toasts, { id, kind, text }].slice(-TOAST_CAP);
    setTimeout(() => this.dismissToast(id), kind === 'error' ? 8000 : 4000);
  }

  dismissToast(id: number): void {
    this.toasts = this.toasts.filter((t) => t.id !== id);
  }

  // ----- event stream -----

  connect(): void {
    // At most one socket: a reconnect timer, "retry now" and a repeated
    // start() may all ask for one.
    if (this.#stopped || this.#ws) return;
    clearTimeout(this.#reconnectTimer);
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    // The initial filter travels in the upgrade request, so the server
    // subscribes with it before the handshake completes and no matching
    // event is missed (and no unfiltered burst arrives first).
    const f = { ...this.filter };
    const p = new URLSearchParams(filterQuery(f));
    // Browsers cannot set headers on a WebSocket, so the session key
    // travels in the query (the server removes it before filtering).
    const key = sessionKey();
    if (key) p.set(SESSION_KEY_PARAM, key);
    const q = p.toString();
    let ws: WebSocket;
    try {
      ws = new WebSocket(`${proto}//${location.host}/v1/events${q ? `?${q}` : ''}`);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.#ws = ws;
    this.#wsFilter = f;
    ws.onopen = () => {
      this.conn = 'open';
      this.attempts = 0;
      // The filter changed while the socket was connecting.
      if (!sameFilter(this.filter, this.#wsFilter)) this.sendFilter();
      void this.backfill();
      void this.refreshState();
    };
    ws.onmessage = (m: MessageEvent) => {
      if (typeof m.data !== 'string') return;
      let frame: ServerFrame;
      try {
        frame = JSON.parse(m.data) as ServerFrame;
      } catch {
        return;
      }
      this.handleFrame(frame);
    };
    ws.onclose = () => {
      if (this.#ws !== ws) return;
      this.#ws = null;
      if (this.#stopped) return;
      this.conn = 'reconnecting';
      this.scheduleReconnect();
    };
    ws.onerror = () => {
      // onclose follows and handles reconnection.
    };
  }

  private scheduleReconnect(): void {
    clearTimeout(this.#reconnectTimer);
    const n = this.attempts;
    this.attempts = n + 1;
    const base = Math.min(RECONNECT_MAX_MS, RECONNECT_MIN_MS * 2 ** Math.min(n, 10));
    const delay = base / 2 + Math.random() * (base / 2);
    const timer = setTimeout(async () => {
      // A failed upgrade does not say why; ask the REST API whether the
      // session is still valid (a 401 shows the expired screen).
      await this.refreshState();
      // "Retry now" may have connected (or rescheduled) meanwhile.
      if (this.#reconnectTimer === timer) this.connect();
    }, delay);
    this.#reconnectTimer = timer;
  }

  /** Reconnects at once (the "retry now" button). */
  reconnectNow(): void {
    if (this.#stopped || this.conn === 'open') return;
    clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = undefined;
    this.attempts = 0;
    this.connect();
  }

  private handleFrame(f: ServerFrame): void {
    switch (f.type) {
      case 'event':
        if (f.event && typeof f.event.seq === 'number') this.addEvents([f.event]);
        break;
      case 'stats':
        if (f.stats) this.addStats(f.stats);
        break;
      case 'state': {
        const st = this.state;
        if (!st || st.version !== f.version || st.panic !== f.panic || st.panicExpiresAt !== (f.panic_expires_at ?? '')) {
          void this.refreshState();
        }
        break;
      }
      case 'dropped':
        if (typeof f.n === 'number' && f.n > 0) this.dropped += f.n;
        break;
    }
  }

  private sendFilter(): void {
    const ws = this.#ws;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const f = { ...this.filter };
    ws.send(JSON.stringify({ type: 'filter', proxy: f.proxy, rule: f.rule, kind: f.kind }));
    this.#wsFilter = f;
  }

  /** Fetches recent events from the ring buffer to fill gaps. */
  private async backfill(): Promise<void> {
    const f = this.filter;
    try {
      const q: Parameters<typeof api.log>[0] = { limit: LOG_CAP, proxy: f.proxy, rule: f.rule, kind: f.kind };
      if (this.#lastSeq > 0) q.sinceSeq = this.#lastSeq;
      const res = await api.log(q);
      if (res && Array.isArray(res.events)) this.addEvents(res.events);
    } catch {
      // The live stream still works; history is best effort.
    }
  }

  /**
   * Changes the log filter. The open socket gets a filter message (the
   * next connection carries it in its query); events of the old filter
   * can still trail the switch, so the log also filters locally (matches).
   */
  setFilter(f: EventFilter): void {
    this.filter = { proxy: f.proxy, rule: f.rule, kind: f.kind };
    this.sendFilter();
    this.#lastSeq = 0;
    void this.backfill();
  }

  /** Whether an event passes the current filter. */
  matches(e: SnagEvent): boolean {
    const f = this.filter;
    if (f.proxy && e.proxy !== f.proxy) return false;
    if (f.kind && e.kind !== f.kind) return false;
    if (f.rule && e.rule !== f.rule && !(e.applied ?? []).some((a) => a.rule === f.rule)) return false;
    return true;
  }

  private addEvents(evs: SnagEvent[]): void {
    for (const e of evs) {
      if (e.seq > this.#lastSeq) this.#lastSeq = e.seq;
      this.#pending.push(e);
    }
    if (this.#pending.length > LOG_CAP) this.#pending.splice(0, this.#pending.length - LOG_CAP);
    if (!this.#flushScheduled) {
      this.#flushScheduled = true;
      setTimeout(() => this.flush(), 100);
    }
  }

  private flush(): void {
    this.#flushScheduled = false;
    const incoming = this.#pending;
    this.#pending = [];
    if (incoming.length === 0) return;
    if (this.paused) {
      this.#held = mergeEvents(this.#held, incoming);
      this.heldCount = this.#held.length;
      return;
    }
    this.events = mergeEvents(this.events, incoming);
  }

  setPaused(p: boolean): void {
    this.paused = p;
    if (!p) {
      this.events = mergeEvents(this.events, this.#held);
      this.#held = [];
      this.heldCount = 0;
    }
  }

  clearLog(): void {
    this.events = [];
    this.#held = [];
    this.heldCount = 0;
    this.dropped = 0;
  }

  private addStats(s: Snapshot): void {
    this.stats = s;
    const now = Date.now();
    const next = new Map<string, RatePoint[]>();
    const cutoff = now - HISTORY_SECONDS * 1000;
    for (const [name, ps] of Object.entries(s.proxies ?? {})) {
      const prev = this.#lastCounters.get(name);
      const cur: Counters = { t: now, requests: ps.requests, faults: ps.faults, errors: ps.errors };
      this.#lastCounters.set(name, cur);
      const old = (this.history.get(name) ?? []).filter((p) => p.t >= cutoff);
      if (prev) {
        const dt = Math.max(0.2, (now - prev.t) / 1000);
        // Counters go back to zero on reset: clamp negative deltas.
        const rate = (a: number, b: number) => Math.max(0, a - b) / dt;
        old.push({
          t: now,
          requests: rate(cur.requests, prev.requests),
          faults: rate(cur.faults, prev.faults),
          errors: rate(cur.errors, prev.errors),
        });
      }
      next.set(name, old);
    }
    for (const name of [...this.#lastCounters.keys()]) {
      if (!Object.hasOwn(s.proxies ?? {}, name)) this.#lastCounters.delete(name);
    }
    this.history = next;
  }
}

/** The /v1/events query for a filter, omitting empty members. */
export function filterQuery(f: EventFilter): string {
  const p = new URLSearchParams();
  if (f.proxy) p.set('proxy', f.proxy);
  if (f.rule) p.set('rule', f.rule);
  if (f.kind) p.set('kind', f.kind);
  return p.toString();
}

function sameFilter(a: EventFilter, b: EventFilter): boolean {
  return a.proxy === b.proxy && a.rule === b.rule && a.kind === b.kind;
}

/** Merges new events into a newest-first list, deduplicated by seq. */
function mergeEvents(list: SnagEvent[], incoming: SnagEvent[]): SnagEvent[] {
  if (incoming.length === 0) return list;
  const seen = new Set<number>();
  const all = [...incoming, ...list].filter((e) => {
    if (seen.has(e.seq)) return false;
    seen.add(e.seq);
    return true;
  });
  all.sort((a, b) => b.seq - a.seq);
  return all.length > LOG_CAP ? all.slice(0, LOG_CAP) : all;
}

export const app = new AppState();

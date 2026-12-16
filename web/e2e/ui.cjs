#!/usr/bin/env node
// End-to-end test of the web dashboard against a real snag binary.
//
// Usage (after "npm run build" and building snag so the dist is embedded):
//   SNAG_BIN=/path/to/snag npm run e2e
// Optional: SNAG_E2E_SHOTS=<dir> for screenshots (default: a new private
//           directory made with mkdtemp, see shotsdir.cjs; it is kept),
//           SNAG_E2E_HEADED=1 to watch the browser,
//           SNAG_REDIS_BIN=<path> (redis-server 7.0 or later; default:
//           redis-server on PATH).
//
// It starts a local HTTP upstream and a private redis-server, runs "snag up" with a temporary config
// and state directory, opens the printed Dashboard URL in Chromium and
// drives every screen. It fails on any CSP violation, console error,
// page error, failed same-origin request or unexpected HTTP error status.
// After a pass it runs securecookie.cjs (HTTPS proxy cookies against the
// dashboard session) and exits with its status.
'use strict';

const { chromium } = require('playwright');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { shotsDir } = require('./shotsdir.cjs');

const SNAG_BIN = process.env.SNAG_BIN;
let SHOTS = null; // screenshot directory, set by main
const SEED = '18446744073709551557'; // > 2^53: must be shown exactly

const cleanups = [];
let failPage = null; // screenshot target when the run fails
let snagDiag = null; // returns the snag process status and output tail
let cleaning = null;
function cleanup() {
  if (!cleaning) {
    cleaning = (async () => {
      for (const fn of cleanups.reverse()) {
        try {
          await fn();
        } catch (e) {
          console.error('cleanup:', e && e.message ? e.message : e);
        }
      }
    })();
  }
  return cleaning;
}
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    cleanup().finally(() => process.exit(130));
  });
}
for (const ev of ['uncaughtException', 'unhandledRejection']) {
  process.on(ev, (err) => {
    console.error(`[e2e] FAIL (${ev}):`, err && err.stack ? err.stack : err);
    cleanup().finally(() => process.exit(1));
  });
}

function log(...a) {
  console.log('[e2e]', ...a);
}

function assert(cond, msg) {
  if (!cond) throw new Error(`assertion failed: ${msg}`);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let sessionKey = null; // the dashboard's session key, read after sign-in

// The filter part of an event socket URL. The socket must also carry the
// session key (browsers cannot set headers on a WebSocket), which is
// removed here.
function wsFilterQuery(u) {
  const p = new URL(u).searchParams;
  assert(sessionKey && p.get('session_key') === sessionKey, `socket URL without the session key: ${u}`);
  p.delete('session_key');
  return p.toString();
}

async function poll(desc, fn, timeoutMs = 8000) {
  const end = Date.now() + timeoutMs;
  let last;
  for (;;) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    if (Date.now() > end) throw new Error(`timed out waiting for ${desc} (last: ${last && last.message ? last.message : JSON.stringify(last)})`);
    await sleep(100);
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function startUpstream() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const body = JSON.stringify({
        ok: true,
        path: req.url,
        items: Array.from({ length: 8 }, (_, i) => ({ id: i, name: `item-${i}`, note: '<b>not markup</b>' })),
      });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
    });
    srv.keepAliveTimeout = 1000;
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

function hit(port, p = '/v1/items') {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: p, agent: false, timeout: 5000 }, (res) => {
      res.on('data', () => {});
      res.on('end', () => resolve(res.statusCode));
      res.on('error', () => resolve(0));
      res.on('aborted', () => resolve(0));
    });
    req.on('error', () => resolve(0));
    req.on('timeout', () => req.destroy());
  });
}

async function traffic(port, n, concurrency = 4) {
  let i = 0;
  const codes = {};
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (i < n) {
        i++;
        const c = await hit(port, `/v1/items/${i}`);
        codes[c] = (codes[c] || 0) + 1;
      }
    }),
  );
  return codes;
}

// A private redis-server for the redis proxy's upstream; the relay checks
// the server's real replies, so a stand-in would not do.
async function startRedis(dir, port) {
  const bin = process.env.SNAG_REDIS_BIN || 'redis-server';
  // --enable-protected-configs makes a pre-7.0 server, which lets any local
  // client CONFIG SET dir, refuse to start.
  const p = spawn(bin, ['--port', String(port), '--bind', '127.0.0.1', '--save', '', '--appendonly', 'no', '--dir', dir, '--enable-protected-configs', 'no'], { stdio: 'ignore' });
  let failed = null;
  p.on('error', (e) => (failed = e));
  p.on('exit', (c, sig) => (failed ||= new Error(`exited (${c ?? sig})`)));
  cleanups.push(() => {
    if (p.exitCode === null && p.signalCode === null) p.kill('SIGTERM');
  });
  await poll(`${bin} on port ${port}`, async () => {
    if (failed) throw new Error(`cannot start ${bin} 7.0 or later (set SNAG_REDIS_BIN): ${failed.message}`);
    // Another server may own the port; only ours reports our pid.
    return (await redisCmd(port, ['INFO', 'server'], /process_id:(\d+)\r\n/)) === String(p.pid);
  });
}

// Sends one command and resolves with the first line of the reply, or with
// the first group of re once the reply matches it.
function redisCmd(port, args, re = /^(.*?)\r\n/s) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    let buf = '';
    s.setTimeout(5000, () => {
      s.destroy();
      reject(new Error(`no reply to ${args[0]}`));
    });
    s.on('error', reject);
    // Settles on a peer that closes without a matching reply.
    s.on('close', () => reject(new Error(`connection closed before a reply to ${args[0]}`)));
    s.on('data', (d) => {
      buf += d;
      const m = buf.match(re);
      if (!m) return;
      s.destroy();
      resolve(m[1]);
    });
    s.write(`*${args.length}\r\n` + args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join(''));
  });
}

// Connects, sends nothing and resolves with every byte read until the
// peer closes.
function readUntilClose(port) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    const chunks = [];
    s.setTimeout(5000, () => {
      s.destroy();
      reject(new Error(`port ${port} did not close`));
    });
    s.on('error', reject);
    s.on('data', (d) => chunks.push(d));
    s.on('close', () => resolve(Buffer.concat(chunks)));
  });
}

function apiClient(base, token) {
  return async function api(method, p, body) {
    const res = await fetch(base + p, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${p}: ${res.status} ${text}`);
    return text ? JSON.parse(text) : null;
  };
}

async function main() {
  if (!SNAG_BIN || !fs.existsSync(SNAG_BIN)) {
    console.error('e2e: set SNAG_BIN to a snag binary built after "npm run build"');
    process.exit(2);
  }
  SHOTS = shotsDir();
  log('screenshots:', SHOTS);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'snag-e2e-'));
  cleanups.push(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const stateDir = path.join(tmp, 'state');

  const upstream = await startUpstream();
  cleanups.push(
    () =>
      new Promise((r) => {
        upstream.closeAllConnections();
        upstream.close(() => r());
      }),
  );
  const upPort = upstream.address().port;
  const proxyPort = await freePort();
  const apiPort = await freePort();
  const redisPort = await freePort();
  const cachePort = await freePort();
  await startRedis(tmp, redisPort);
  const base = `http://127.0.0.1:${apiPort}`;

  const cfgPath = path.join(tmp, 'snag.yaml');
  fs.writeFileSync(
    cfgPath,
    [
      'version: 1',
      `seed: ${SEED}`,
      'log: { capture_bodies: true, redis_keys: true }',
      'proxies:',
      '  - name: web',
      '    protocol: http',
      `    listen: 127.0.0.1:${proxyPort}`,
      `    upstream: 127.0.0.1:${upPort}`,
      '  - name: cache',
      '    protocol: redis',
      `    listen: 127.0.0.1:${cachePort}`,
      `    upstream: 127.0.0.1:${redisPort}`,
      'retry_after: { proxies: [web], statuses: [429], source: injected, refault: true }',
      'rules:',
      '  - name: slow-half',
      '    proxy: web',
      '    trigger: { every_nth: 2 }',
      '    actions: [ { delay: { ms: 20 } } ]',
      '  - name: trunc',
      '    proxy: web',
      '    match: { path: "/v1/items/*" }',
      '    trigger: { percent: 50 }',
      '    actions: [ { truncate: { fraction: 0.5 } } ]',
      '  - name: mutate',
      '    proxy: web',
      '    match: { path: "/v1/mutate/*" }',
      '    actions: [ { json_mutate: { set: { ok: false }, delete: [ items ] } } ]',
      '  - name: corrupt',
      '    proxy: web',
      '    match: { path: "/v1/corrupt/*" }',
      '    actions: [ { corrupt_body: { percent_bytes: 50 } } ]',
      '  - name: multi',
      '    proxy: web',
      '    match: { path: "/never/*" }',
      '    actions:',
      '      - delay: { ms: 10 }',
      '      - abort: { status: 503, body: busy, headers: { X-Why: test } }',
      '  - name: limited',
      '    proxy: web',
      '    match: { path: "/v1/limited/*" }',
      '    actions: [ { abort: { status: 429, headers: { Retry-After: "30" } } } ]',
      '  - name: everywhere',
      '    proxy: "*"',
      '    enabled: false',
      '    actions: [ { latency: { ms: 5 } } ]',
      '  - name: cache-match',
      '    proxy: cache',
      '    match: { redis_command: "get", redis_category: read, redis_key: " session:* " }',
      '    trigger: { every_nth: 2 }',
      '    actions: [ { redis_delay: { ms: 1 } } ]',
      '  - name: cache-err',
      '    proxy: cache',
      '    match: { redis_command: strlen }',
      '    actions: [ { redis_error: { code: READONLY, message: replica } } ]',
      '',
    ].join('\n'),
  );

  // ----- snag up -----
  const env = { ...process.env, XDG_STATE_HOME: stateDir, HOME: tmp };
  delete env.SNAG_TOKEN;
  delete env.SNAG_API;
  const snag = spawn(SNAG_BIN, ['up', '-c', cfgPath, '--api', `127.0.0.1:${apiPort}`], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let snagExited = false;
  let snagExit = '';
  snag.on('exit', (code, signal) => {
    snagExited = true;
    snagExit = `code=${code} signal=${signal}`;
  });
  cleanups.push(async () => {
    if (snagExited) return;
    snag.kill('SIGTERM');
    const t = Date.now();
    while (!snagExited && Date.now() - t < 5000) await sleep(50);
    if (!snagExited) snag.kill('SIGKILL');
  });
  let out = '';
  let errOut = '';
  snag.stdout.on('data', (d) => (out += d));
  snag.stderr.on('data', (d) => (errOut += d));
  snagDiag = () => `${snagExited ? `exited (${snagExit})` : 'running'}\n--- stderr (tail) ---\n${errOut.slice(-4000)}`;
  const dashboard = await poll(
    'the Dashboard line',
    () => {
      if (snagExited) throw new Error(`snag exited early:\n${out}\n${errOut}`);
      const m = /^Dashboard: (\S+)$/m.exec(out);
      return m && m[1];
    },
    15000,
  );
  log('snag up, API', base);
  const token = fs.readFileSync(path.join(stateDir, 'snag', 'token'), 'utf8').trim();
  assert(token.length >= 32, 'token file');
  const api = apiClient(base, token);

  // ----- browser -----
  const browser = await chromium.launch(process.env.SNAG_E2E_HEADED ? { headless: false } : undefined);
  cleanups.push(() => browser.close());
  const context = await browser.newContext({
    viewport: { width: 1360, height: 900 },
    deviceScaleFactor: 1,
    acceptDownloads: true,
  });

  const violations = [];
  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  const badResponses = [];
  const expected = []; // {method, path, status}
  const expect4xx = (method, p, status) => expected.push({ method, path: p, status, seen: 0 });
  const isExpected = (method, url, status) => {
    const u = new URL(url);
    return expected.find((x) => x.method === method && u.pathname === x.path && x.status === status);
  };

  await context.exposeBinding('__snagCSP', (_src, v) => violations.push(v));
  // Track the page's WebSockets so the test can drop the stream and count
  // open sockets. While __snagWS.block is set, new sockets go to a path
  // the API refuses, so reconnecting fails until it is cleared.
  await context.addInitScript(() => {
    const Native = window.WebSocket;
    const reg = { all: [], block: false };
    window.__snagWS = reg;
    window.WebSocket = class extends Native {
      constructor(url, protocols) {
        super(reg.block ? String(url).replace('/v1/events', '/v1/events-blocked') : url, protocols);
        reg.all.push(this);
      }
    };
  });
  await context.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__snagCSP({
        directive: e.violatedDirective,
        blocked: e.blockedURI,
        sample: e.sample,
        source: e.sourceFile,
        line: e.lineNumber,
      });
    });
  });

  const page = await context.newPage();
  failPage = page;
  const sameOrigin = (url) => url.startsWith(base + '/') || url === base;
  // Every mutation carries the CSRF header; the SPA never sends the seed
  // back (a config PUT may only carry the bytes of a file the user picked).
  const requestProblems = [];
  const importedFiles = [];
  let patches = 0;
  let stateFetches = 0;
  const ruleWrites = []; // {method, path, type} of rule POSTs and PUTs
  page.on('request', (req) => {
    if (!sameOrigin(req.url())) return;
    const m = req.method();
    const p = new URL(req.url()).pathname;
    if (m === 'GET' && p === '/v1/state') stateFetches++;
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(m)) return;
    if (m === 'PATCH') patches++;
    if ((m === 'POST' || m === 'PUT') && /^\/v1\/rules(\/[^/]+)?$/.test(p)) {
      ruleWrites.push({ method: m, path: p, type: req.headers()['content-type'] || '' });
    }
    if (req.headers()['x-snag-csrf'] !== '1') requestProblems.push(`${m} ${p} without X-Snag-CSRF: 1`);
    const body = req.postData() || '';
    if (m === 'PUT' && p === '/v1/config') {
      if (!importedFiles.includes(body)) requestProblems.push('PUT /v1/config with a body that is not a picked file');
    } else if (body.includes(SEED)) {
      requestProblems.push(`${m} ${p} sent the seed`);
    }
  });
  const sockets = [];
  const wsSent = []; // per socket: {url, frames sent by the page}
  page.on('websocket', (ws) => {
    sockets.push(ws.url());
    const rec = { url: ws.url(), frames: [] };
    wsSent.push(rec);
    ws.on('framesent', (f) => rec.frames.push(String(f.payload)));
    if (!ws.url().startsWith(`ws://127.0.0.1:${apiPort}/v1/events`)) requestProblems.push(`WebSocket to ${ws.url()}`);
  });
  page.on('console', (msg) => {
    if (msg.type() !== 'error') return;
    consoleErrors.push({ text: msg.text(), url: msg.location().url });
  });
  page.on('pageerror', (err) => pageErrors.push(String(err && err.stack ? err.stack : err)));
  page.on('requestfailed', (req) => {
    if (!sameOrigin(req.url())) return;
    failedRequests.push({ method: req.method(), url: req.url(), error: req.failure() && req.failure().errorText });
  });
  page.on('response', (res) => {
    if (!sameOrigin(res.url()) || res.status() < 400) return;
    badResponses.push({ method: res.request().method(), url: res.url(), status: res.status() });
  });

  const shot = async (name) => {
    const file = path.join(SHOTS, `ui-${name}.png`);
    await page.screenshot({ path: file, fullPage: false });
    log('screenshot', file);
  };

  // 1. Sign in through the Dashboard URL and land on "/".
  await page.goto(dashboard);
  await page.getByTestId('run-state').waitFor();
  const landed = new URL(page.url());
  assert(landed.origin === base && landed.pathname === '/' && landed.search === '', `landed on ${page.url()}`);
  assert(!page.url().includes(token), 'token left in the URL');
  // The session key came in the redirect's fragment; the page moved it to
  // storage and out of the address bar.
  assert(landed.hash === '' && !page.url().includes('session_key'), `session key left in the URL: ${page.url()}`);
  const cookies = await context.cookies(base);
  const sess = cookies.find((c) => c.name === 'snag_session');
  assert(sess && sess.httpOnly && sess.sameSite === 'Strict', 'session cookie flags');
  const storage = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  assert(!storage.includes(token), 'token in web storage');
  sessionKey = await page.evaluate(() => localStorage.getItem('snag.session_key'));
  assert(/^[A-Za-z0-9_-]{43}$/.test(sessionKey || ''), 'session key in localStorage');
  // Other local services receive the cookie (browsers do not scope cookies
  // by port); replayed alone from outside the browser it must not reach
  // the API, only with the key that this origin's storage holds.
  {
    const replay = async (p, extra) =>
      (await fetch(base + p, { headers: { Cookie: `snag_session=${sess.value}`, 'X-Snag-CSRF': '1', ...extra } })).status;
    assert((await replay('/v1/config', {})) === 401, 'cookie alone reads the config');
    assert((await replay('/v1/config', { 'X-Snag-Session-Key': sessionKey })) === 200, 'cookie with the session key');
  }
  // A page of another site opening the dashboard gets a 401 (the
  // SameSite=Strict cookie is not sent); that must not clear the
  // dashboard's storage and so sign it out.
  {
    const other = await context.newPage();
    await other.goto(`data:text/html,<a id="go" href="${base}/">dashboard</a>`);
    const [nav] = await Promise.all([other.waitForNavigation(), other.click('#go')]);
    assert(nav && nav.status() === 401, `cross-site navigation answered ${nav && nav.status()}`);
    assert(!nav.headers()['clear-site-data'], 'cross-site 401 clears the site data');
    await other.close();
    const kept = await page.evaluate(() => localStorage.getItem('snag.session_key'));
    assert(kept === sessionKey, 'session key wiped by a cross-site navigation');
  }
  log('session key moved to storage; cookie alone refused by the API; foreign pages cannot wipe it');
  assert((await page.getByTestId('seed').textContent()).trim() === SEED, 'exact uint64 seed');
  log('signed in; seed shown exactly');

  // 2. Proxies listed.
  const nav = page.getByRole('navigation', { name: 'Proxies' });
  await nav.getByText('web', { exact: true }).waitFor();
  await page.locator('article[data-rule="slow-half"]').waitFor();
  await page.locator('article[data-rule="everywhere"]').getByText('all proxies (*)').waitFor();
  await shot('rules');

  // 3. Create a rule from a preset.
  await page.getByRole('button', { name: 'From preset…' }).click();
  const presetDlg = page.getByRole('dialog', { name: 'Add rule from preset' });
  await presetDlg.getByRole('tab', { name: 'HTTP' }).click();
  await presetDlg.getByRole('button', { name: /http-429-retry-after/ }).click();
  await presetDlg.getByLabel('Delete after (optional)').fill('soon');
  await presetDlg.locator('.field-error', { hasText: 'must be a duration' }).waitFor();
  assert(await presetDlg.getByRole('button', { name: 'Create rule' }).isDisabled(), 'a bad TTL blocks the preset');
  await presetDlg.getByLabel('Delete after (optional)').fill('1h');
  await shot('presets');
  await presetDlg.getByRole('button', { name: 'Create rule' }).click();
  await presetDlg.waitFor({ state: 'hidden' });
  await page.locator('article[data-rule="http-429-retry-after"]').waitFor();
  const presetRule = await api('GET', '/v1/rules/http-429-retry-after');
  assert(presetRule.actions[0].abort.status === 429 && presetRule.proxy === 'web', 'preset rule via API');
  const presetLeft = Date.parse(presetRule.expires_at) - Date.now();
  assert(presetRule.ttl === undefined && presetLeft > 3500e3 && presetLeft <= 3601e3, `preset rule TTL: ${presetRule.expires_at}`);
  await page.locator('article[data-rule="http-429-retry-after"] [data-testid="expires"]').getByText(/^expires in (59m\d+s|1h0m0s)$/).waitFor();
  log('rule created from preset, with a TTL and its countdown');

  // 4. Toggle a rule (disable the 429 rule so traffic passes).
  await page.getByLabel('Enable rule http-429-retry-after').uncheck();
  await poll('rule disabled', async () => (await api('GET', '/v1/rules/http-429-retry-after')).enabled === false);
  await page.getByLabel('Enable rule http-429-retry-after').waitFor();
  assert(!(await page.getByLabel('Enable rule http-429-retry-after').isChecked()), 'switch shows disabled');
  log('rule toggled off');

  // 5. Create a rule from the form.
  await page.getByRole('button', { name: '+ New rule' }).click();
  const ruleDlg = page.getByRole('dialog', { name: 'New rule' });
  await ruleDlg.getByLabel('Name', { exact: true }).fill('e2e-delay');
  await ruleDlg.getByLabel('Fires on').selectOption('percent');
  await ruleDlg.getByLabel('Percent (0–100)').fill('25');
  await ruleDlg.getByLabel('Add action').selectOption('delay');
  await ruleDlg.getByRole('button', { name: 'Add', exact: true }).click();
  await ruleDlg.getByLabel('Delay (ms)').fill('30');
  await ruleDlg.getByLabel('Path glob').fill('/v1/items/*');
  await ruleDlg.getByText('✓ Valid').waitFor();
  await shot('rule-form');
  await ruleDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  const raw = JSON.parse(await ruleDlg.getByLabel('Rule document').inputValue());
  assert(raw.name === 'e2e-delay' && raw.trigger.percent === 25 && raw.actions[0].delay.ms === 30, 'raw tab mirrors the form');
  await ruleDlg.getByRole('tab', { name: 'Form' }).click();
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  await ruleDlg.waitFor({ state: 'hidden' });
  await page.locator('article[data-rule="e2e-delay"]').waitFor();
  const formRule = await api('GET', '/v1/rules/e2e-delay');
  assert(formRule.trigger.percent === 25 && formRule.actions[0].delay.ms === 30 && formRule.match.path === '/v1/items/*', 'form rule via API');
  log('rule created from the form');

  // 6. Server-side validation errors shown next to fields (422 on POST).
  expect4xx('POST', '/v1/rules', 422);
  await page.getByRole('button', { name: '+ New rule' }).click();
  await ruleDlg.getByLabel('Name', { exact: true }).fill('bad-rule');
  await ruleDlg.getByLabel('Add action').selectOption('delay');
  await ruleDlg.getByRole('button', { name: 'Add', exact: true }).click();
  await ruleDlg.getByLabel('Delay (ms)').fill('-5');
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  await ruleDlg.locator('.field-error', { hasText: 'must be 0..3600000' }).first().waitFor();
  await shot('rule-errors');
  // Fixing the field clears the errors of the failed save.
  await ruleDlg.getByLabel('Delay (ms)').fill('15');
  await ruleDlg.getByTestId('rule-errors').waitFor({ state: 'hidden' });
  await ruleDlg.getByText('✓ Valid').waitFor();
  await ruleDlg.getByRole('button', { name: 'Cancel' }).click();
  await ruleDlg.waitFor({ state: 'hidden' });
  log('rule validation errors shown');

  // 7. Move a slider with the keyboard; the API sees the new value.
  const card = page.locator('article[data-rule="slow-half"]');
  const slider = card.getByRole('slider', { name: 'Delay' });
  await slider.focus();
  for (let i = 0; i < 3; i++) await page.keyboard.press('ArrowRight');
  await poll('slider PATCH', async () => {
    const r = await api('GET', '/v1/rules/slow-half');
    return r.actions[0].delay.ms === 50 && r.trigger.every_nth === 2;
  });
  await card.getByText('Saved').waitFor();
  const trig = card.getByRole('slider', { name: 'Every Nth' });
  await trig.focus();
  await page.keyboard.press('ArrowRight');
  await poll('trigger slider PATCH', async () => (await api('GET', '/v1/rules/slow-half')).trigger.every_nth === 3);
  // A burst of key presses is debounced into few PATCHes; the last value wins.
  await card.getByText('Saved').waitFor();
  await poll('idle card', async () => !(await card.getByText(/Saving|Saved/).count()), 5000);
  const patchesBefore = patches;
  await slider.focus();
  for (let i = 0; i < 10; i++) await page.keyboard.press('ArrowRight');
  await poll('burst PATCH', async () => (await api('GET', '/v1/rules/slow-half')).actions[0].delay.ms === 150);
  await card.getByText('Saved').waitFor();
  const burst = patches - patchesBefore;
  assert(burst >= 1 && burst <= 4, `10 key presses sent ${burst} PATCHes`);
  assert((await card.getByRole('spinbutton', { name: /^Delay value/ }).inputValue()) === '150', 'number box shows the final value');
  log(`10 key presses -> ${burst} PATCH(es), final value 150`);
  // The numeric box and a select knob on a rule with two actions: the
  // whole actions array is sent and the other action keeps every param.
  const multi = page.locator('article[data-rule="multi"]');
  await multi.getByRole('spinbutton', { name: /^Delay value/ }).fill('250');
  await multi.getByRole('spinbutton', { name: /^Delay value/ }).press('Tab');
  await multi.getByLabel('HTTP status').selectOption('502');
  await poll('multi-action PATCH', async () => {
    const r = await api('GET', '/v1/rules/multi');
    const ab = r.actions[1] && r.actions[1].abort;
    return (
      r.actions.length === 2 &&
      r.actions[0].delay.ms === 250 &&
      ab &&
      ab.status === 502 &&
      ab.body === 'busy' &&
      ab.headers &&
      ab.headers['X-Why'] === 'test' &&
      r.match.path === '/never/*'
    );
  });
  // A value off the slider's step grid is shown as it is (latency 5, step 10).
  const lat = page.locator('article[data-rule="everywhere"]');
  assert((await lat.getByRole('slider', { name: 'Latency' }).inputValue()) === '5', 'off-grid slider value kept');
  // Changes made elsewhere reach the page through the state frame.
  await api('PATCH', '/v1/rules/slow-half', { trigger: { every_nth: 7 } });
  await poll('external change shown', async () => (await card.getByRole('spinbutton', { name: /^Every Nth value/ }).inputValue()) === '7');
  log('keyboard slider changes reached the API; siblings intact; external changes shown');

  // Edit a rule in the Raw JSON tab: live server validation, then PUT.
  await page.getByRole('button', { name: 'Edit rule trunc' }).click();
  const editDlg = page.getByRole('dialog', { name: 'Edit rule trunc' });
  await editDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  const doc = JSON.parse(await editDlg.getByLabel('Rule document').inputValue());
  doc.trigger = { percent: 150 };
  await editDlg.getByLabel('Rule document').fill(JSON.stringify(doc, null, 2));
  await editDlg.getByTestId('rule-errors').getByText('trigger.percent').waitFor();
  await editDlg.getByText('Server validation failed').waitFor();
  await shot('rule-raw-errors');
  doc.trigger = { percent: 40 };
  doc.actions = [{ truncate: { fraction: 0.25 } }];
  await editDlg.getByLabel('Rule document').fill(JSON.stringify(doc, null, 2));
  await editDlg.getByText('✓ Valid').waitFor();
  await editDlg.getByRole('button', { name: 'Save rule' }).click();
  await editDlg.waitFor({ state: 'hidden' });
  const edited = await api('GET', '/v1/rules/trunc');
  assert(
    edited.trigger.percent === 40 && edited.actions[0].truncate.fraction === 0.25 && edited.match.path === '/v1/items/*' && edited.enabled,
    'raw edit saved via PUT',
  );
  log('raw JSON edit saved');

  // Create and update a rule as YAML in the Raw tab: the text is sent as
  // is with Content-Type application/yaml (POST, then PUT), and the
  // server's 400/422 field errors are shown.
  expect4xx('POST', '/v1/rules', 400);
  expect4xx('PUT', '/v1/rules/yaml-rule', 422);
  await page.getByRole('button', { name: '+ New rule' }).click();
  await ruleDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  const yamlDoc = (extra, ms) =>
    [
      'name: yaml-rule',
      'proxy: web',
      'enabled: false',
      'match: { path: "/yaml-only/*" }',
      'trigger: { every_nth: 3 }',
      'actions:',
      `  - delay: { ms: ${ms}${extra} }`,
      '',
    ].join('\n');
  await ruleDlg.getByLabel('Rule document').fill(yamlDoc(', jitter: 1', 12));
  let writesBefore = ruleWrites.length;
  const unknown400 = page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/v1/rules');
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  assert((await unknown400).status() === 400, 'YAML with an unknown field is a 400');
  await ruleDlg.getByTestId('rule-errors').getByText('actions[0].delay.jitter').waitFor();
  assert(ruleWrites.length === writesBefore + 1 && ruleWrites[writesBefore].type === 'application/yaml', 'YAML POST content type');
  await ruleDlg.getByLabel('Rule document').fill(yamlDoc('', 12));
  await ruleDlg.getByText('✓ Valid').waitFor();
  writesBefore = ruleWrites.length;
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  await ruleDlg.waitFor({ state: 'hidden' });
  await page.locator('article[data-rule="yaml-rule"]').waitFor();
  await page.getByText('Rule yaml-rule created').waitFor();
  const w1 = ruleWrites.slice(writesBefore);
  assert(w1.length === 1 && w1[0].method === 'POST' && w1[0].path === '/v1/rules' && w1[0].type === 'application/yaml', `YAML create request ${JSON.stringify(w1)}`);
  const yCreated = await api('GET', '/v1/rules/yaml-rule');
  assert(
    yCreated.enabled === false && yCreated.trigger.every_nth === 3 && yCreated.actions[0].delay.ms === 12 && yCreated.match.path === '/yaml-only/*',
    'YAML rule created via POST',
  );
  await shot('rule-yaml-created');
  // Update it as YAML; an invalid value first (422 with the field shown).
  await page.getByRole('button', { name: 'Edit rule yaml-rule' }).click();
  const yamlDlg = page.getByRole('dialog', { name: 'Edit rule yaml-rule' });
  await yamlDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  await yamlDlg.getByLabel('Rule document').fill(yamlDoc('', -5));
  await yamlDlg.getByRole('button', { name: 'Save rule' }).click();
  await yamlDlg.getByTestId('rule-errors').getByText('validation failed').waitFor();
  await yamlDlg.getByTestId('rule-errors').getByText('actions[0].delay.ms').waitFor();
  await shot('rule-yaml-errors');
  await yamlDlg.getByLabel('Rule document').fill(yamlDoc('', 77).replace('every_nth: 3', 'percent: 10'));
  await yamlDlg.getByText('✓ Valid').waitFor();
  writesBefore = ruleWrites.length;
  await yamlDlg.getByRole('button', { name: 'Save rule' }).click();
  await yamlDlg.waitFor({ state: 'hidden' });
  const w2 = ruleWrites.slice(writesBefore);
  assert(
    w2.length === 1 && w2[0].method === 'PUT' && w2[0].path === '/v1/rules/yaml-rule' && w2[0].type === 'application/yaml',
    `YAML update request ${JSON.stringify(w2)}`,
  );
  const yUpdated = await api('GET', '/v1/rules/yaml-rule');
  assert(
    yUpdated.trigger.percent === 10 && yUpdated.trigger.every_nth === undefined && yUpdated.actions[0].delay.ms === 77 && yUpdated.enabled === false,
    'YAML rule updated via PUT',
  );
  log('YAML rule created (POST) and updated (PUT) from the Raw tab; 400/422 field errors shown');

  // A YAML flow mapping starts with a brace but is not JSON: it is still
  // valid server-side ("✓ Valid") and saved as YAML. Malformed JSON is
  // sent as YAML too; the server's 400 (POST /v1/rules 400, expected
  // above) is shown and nothing is created.
  await page.getByRole('button', { name: '+ New rule' }).click();
  await ruleDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  await ruleDlg.getByLabel('Rule document').fill('{"name": "yaml-flow", "proxy": "web",');
  writesBefore = ruleWrites.length;
  const malformed400 = page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/v1/rules');
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  assert((await malformed400).status() === 400, 'malformed JSON is a 400');
  await ruleDlg.getByTestId('rule-errors').getByText(/yaml: line 1/).first().waitFor();
  assert(await ruleDlg.isVisible(), 'dialog stays open after a 400');
  assert(ruleWrites.length === writesBefore + 1 && ruleWrites[writesBefore].type === 'application/yaml', 'malformed JSON sent as YAML');
  assert(!(await api('GET', '/v1/rules')).some((r) => r.name === 'yaml-flow'), 'malformed JSON created nothing');
  await ruleDlg.getByLabel('Rule document').fill('{name: yaml-flow, proxy: web, enabled: false, actions: [{delay: {ms: 3}}]}');
  await ruleDlg.getByText('✓ Valid').waitFor();
  writesBefore = ruleWrites.length;
  await ruleDlg.getByRole('button', { name: 'Create rule' }).click();
  await ruleDlg.waitFor({ state: 'hidden' });
  await page.getByText('Rule yaml-flow created').waitFor();
  const w3 = ruleWrites.slice(writesBefore);
  assert(w3.length === 1 && w3[0].method === 'POST' && w3[0].type === 'application/yaml', `YAML flow create request ${JSON.stringify(w3)}`);
  const yFlow = await api('GET', '/v1/rules/yaml-flow');
  assert(yFlow.enabled === false && yFlow.actions[0].delay.ms === 3, 'YAML flow rule created');
  await api('DELETE', '/v1/rules/yaml-flow');
  await page.locator('article[data-rule="yaml-flow"]').waitFor({ state: 'detached' });
  log('YAML flow mapping (starting with a brace) validated and saved as YAML');

  // 8. Panic on and off.
  await page.getByRole('button', { name: 'Panic', exact: true }).click();
  await page.getByText('Panic mode is on').waitFor();
  assert((await api('GET', '/v1/state')).panic === true, 'panic on via API');
  await shot('panic');
  await page.emulateMedia({ colorScheme: 'dark' });
  await sleep(400); // let CSS colour transitions finish
  await shot('dark-panic');
  await page.emulateMedia({ colorScheme: 'light' });
  await page.getByRole('button', { name: /Panic on/ }).click();
  await page.getByText('Panic mode is on').waitFor({ state: 'hidden' });
  assert((await api('GET', '/v1/state')).panic === false, 'panic off via API');
  log('panic toggled');

  // 8b. Timed panic: a separate control; faults return when it ends.
  await page.getByRole('button', { name: 'Panic for 30s (faults return automatically)' }).click();
  await page.getByTestId('panic-countdown').filter({ hasText: /^Faults return in \d+s\.$/ }).waitFor();
  const timed = await api('GET', '/v1/state');
  assert(timed.panic === true && typeof timed.panic_expires_at === 'string', 'timed panic via API');
  await page.getByTestId('run-state').getByText(/auto-off in \d+s/).waitFor();
  await shot('panic-timed');
  await page.getByRole('button', { name: /Panic on/ }).click();
  await page.getByText('Panic mode is on').waitFor({ state: 'hidden' });
  const timedOff = await api('GET', '/v1/state');
  assert(timedOff.panic === false && timedOff.panic_expires_at === undefined, 'timed panic ended at once');
  log('timed panic on and off');

  // 8c. Rule expiry: a whole-rule save keeps the deadline, "never" removes
  // it, and a rule with a short TTL disappears by itself.
  await api('POST', '/v1/rules', { name: 'e2e-exp', proxy: 'web', match: { path: '/nowhere' }, actions: [{ delay: { ms: 5 } }], ttl: '1h' });
  const expBefore = await api('GET', '/v1/rules/e2e-exp');
  assert(typeof expBefore.expires_at === 'string' && expBefore.ttl === undefined, 'ttl stored as expires_at');
  const expCard = page.locator('article[data-rule="e2e-exp"]');
  await expCard.getByTestId('expires').getByText(/^expires in (59m\d+s|1h0m0s)$/).waitFor();
  await shot('rule-expiry');
  await page.getByRole('button', { name: 'Edit rule e2e-exp' }).click();
  const expDlg = page.getByRole('dialog', { name: 'Edit rule e2e-exp' });
  assert((await expDlg.getByLabel('When the rule ends').inputValue()) === 'keep', 'an expiring rule opens with its deadline kept');
  await expDlg.getByRole('tab', { name: 'Raw JSON / YAML' }).click();
  const expRaw = JSON.parse(await expDlg.getByLabel('Rule document').inputValue());
  assert(expRaw.expires_at === expBefore.expires_at, 'the raw tab starts from the server document');
  await expDlg.getByRole('tab', { name: 'Form' }).click();
  await expDlg.getByLabel('Delay (ms)').fill('7');
  await expDlg.getByText('✓ Valid').waitFor();
  await expDlg.getByRole('button', { name: 'Save rule' }).click();
  await expDlg.waitFor({ state: 'hidden' });
  const expKept = await api('GET', '/v1/rules/e2e-exp');
  assert(expKept.actions[0].delay.ms === 7 && expKept.expires_at === expBefore.expires_at, `deadline kept by an edit: ${expKept.expires_at}`);
  await page.getByRole('button', { name: 'Edit rule e2e-exp' }).click();
  await expDlg.getByLabel('When the rule ends').selectOption('never');
  await expDlg.getByRole('button', { name: 'Save rule' }).click();
  await expDlg.waitFor({ state: 'hidden' });
  const expNever = await api('GET', '/v1/rules/e2e-exp');
  assert(expNever.expires_at === undefined && expNever.actions[0].delay.ms === 7, 'never removed the deadline');
  await expCard.getByTestId('expires').waitFor({ state: 'detached' });
  await api('DELETE', '/v1/rules/e2e-exp');
  await expCard.waitFor({ state: 'detached' });
  await page.getByRole('button', { name: '+ New rule' }).click();
  const briefDlg = page.getByRole('dialog', { name: 'New rule' });
  await briefDlg.getByLabel('Name', { exact: true }).fill('e2e-brief');
  await briefDlg.getByLabel('Add action').selectOption('delay');
  await briefDlg.getByRole('button', { name: 'Add', exact: true }).click();
  await briefDlg.getByLabel('Delay (ms)').fill('3');
  await briefDlg.getByLabel('Path glob').fill('/nowhere');
  await briefDlg.getByLabel('When the rule ends').selectOption('ttl');
  await briefDlg.getByLabel('Delete after (TTL)').fill('2s');
  await briefDlg.getByText('✓ Valid').waitFor();
  await briefDlg.getByRole('button', { name: 'Create rule' }).click();
  await briefDlg.waitFor({ state: 'hidden' });
  const briefCard = page.locator('article[data-rule="e2e-brief"]');
  await briefCard.getByTestId('expires').waitFor();
  await poll('2s rule deleted by the server', async () => !(await api('GET', '/v1/state')).rules.some((r) => r.name === 'e2e-brief'), 6000);
  await briefCard.waitFor({ state: 'detached', timeout: 5000 });
  log('rule expiry: countdown, edit keeps the deadline, never clears it, a 2s rule disappears');

  // 8d. Event-stream actions: a rule with every sse_* action (an
  // after_events of 0 included) survives a save from the form unchanged.
  const sseActions = [
    { sse_truncate: { after_events: 0, end: 'clean' } },
    { sse_disconnect: { after_ms: 5000 } },
    { sse_delay: { first_ms: 100, each_ms: 20, jitter_ms: 5, dist: 'normal' } },
    { sse_drop: { percent: 12.5 } },
    { sse_duplicate: { every_nth: 3 } },
    { sse_strip_done: { markers: ['done', 'response.completed'] } },
    { sse_error: { provider: 'anthropic', after_events: 2, type: 'api_error', message: 'boom' } },
  ];
  await api('POST', '/v1/rules', { name: 'e2e-sse', proxy: 'web', match: { path: '/nowhere' }, actions: sseActions });
  const sseCard = page.locator('article[data-rule="e2e-sse"]');
  await sseCard.waitFor();
  await page.getByRole('button', { name: 'Edit rule e2e-sse' }).click();
  const sseDlg = page.getByRole('dialog', { name: 'Edit rule e2e-sse' });
  await sseDlg.getByText('✓ Valid').waitFor();
  await sseDlg.getByRole('button', { name: 'Save rule' }).click();
  await sseDlg.waitFor({ state: 'hidden' });
  const sseSaved = await api('GET', '/v1/rules/e2e-sse');
  assert(require('node:util').isDeepStrictEqual(sseSaved.actions, sseActions), `sse actions changed by a form save: ${JSON.stringify(sseSaved.actions)}`);
  await api('DELETE', '/v1/rules/e2e-sse');
  await sseCard.waitFor({ state: 'detached' });
  log('event-stream actions saved from the form unchanged');

  // 8e. Redis. A rule loaded from the config keeps its redis match through a
  // form save that changes another field.
  await nav.getByText('cache', { exact: true }).click();
  const rmCard = page.locator('article[data-rule="cache-match"]');
  await rmCard.getByText('get @read key  session:* ').waitFor();
  const rmBefore = await api('GET', '/v1/rules/cache-match');
  assert(rmBefore.match.redis_key === ' session:* ', `redis match as loaded: ${JSON.stringify(rmBefore.match)}`);
  await page.getByRole('button', { name: 'Edit rule cache-match' }).click();
  const rmDlg = page.getByRole('dialog', { name: 'Edit rule cache-match' });
  await rmDlg.getByText('✓ Valid').waitFor();
  assert((await rmDlg.getByLabel('Redis command glob').inputValue()) === 'get', 'redis command in the form');
  assert((await rmDlg.getByLabel('Redis key glob').inputValue()) === ' session:* ', 'redis key in the form');
  assert((await rmDlg.getByLabel('Redis category').inputValue()) === 'read', 'redis category in the form');
  assert((await rmDlg.locator('optgroup[label="Redis"] option[value="redis_error"]').count()) === 1, 'Redis actions offered');
  // A startup-phase redis_error conflicts with the redis match: the server's
  // message shows under the command field and the save is refused.
  expect4xx('PUT', '/v1/rules/cache-match', 422);
  await rmDlg.getByLabel('Add action').selectOption('redis_error');
  await rmDlg.getByRole('button', { name: 'Add', exact: true }).click();
  await rmDlg.getByLabel('Phase (optional)', { exact: true }).selectOption('startup');
  await rmDlg.getByRole('button', { name: 'Remove action 1' }).click();
  const phaseErr = "needs phase command, but the rule's actions run in phase startup";
  const rcmdField = rmDlg.locator('.field', { has: page.getByLabel('Redis command glob') });
  await rcmdField.locator('.field-error', { hasText: phaseErr }).waitFor();
  await rmDlg.getByRole('button', { name: 'Save rule' }).click();
  await rmDlg.getByTestId('rule-errors').waitFor();
  await rcmdField.locator('.field-error', { hasText: phaseErr }).waitFor();
  assert(await rmDlg.isVisible(), 'rule editor closed after a refused save');
  await rmDlg.getByRole('button', { name: 'Cancel' }).click();
  await rmDlg.waitFor({ state: 'hidden' });
  assert(require('node:util').isDeepStrictEqual(await api('GET', '/v1/rules/cache-match'), rmBefore), 'refused save changed the rule');
  log('redis phase conflict shown under the command field');
  await page.getByRole('button', { name: 'Edit rule cache-match' }).click();
  await rmDlg.getByText('✓ Valid').waitFor();
  await rmDlg.getByLabel('Add action').selectOption('redis_error');
  await rmDlg.getByRole('button', { name: 'Add', exact: true }).click();
  await rmDlg.getByLabel('Preset').locator('option', { hasText: 'redis_readonly (READONLY)' }).waitFor({ state: 'attached' });
  await rmDlg.getByRole('button', { name: 'Remove action 2' }).click();
  assert((await rmDlg.getByLabel('Path glob').count()) === 0, 'HTTP match fields hidden on a redis proxy');
  await shot('rule-form-redis');
  await rmDlg.getByLabel('N', { exact: true }).fill('3');
  await rmDlg.getByText('✓ Valid').waitFor();
  await rmDlg.getByRole('button', { name: 'Save rule' }).click();
  await rmDlg.waitFor({ state: 'hidden' });
  const rmAfter = await api('GET', '/v1/rules/cache-match');
  assert(rmAfter.trigger.every_nth === 3, `unrelated field not saved: ${JSON.stringify(rmAfter.trigger)}`);
  assert(require('node:util').isDeepStrictEqual(rmAfter.match, rmBefore.match), `redis match changed by a form save: ${JSON.stringify(rmAfter.match)}`);
  log('redis match saved from the form unchanged');

  // A Redis preset offers only redis proxies and brings its suggested match.
  await page.getByRole('button', { name: 'From preset…' }).click();
  await presetDlg.getByRole('tab', { name: 'Redis', selected: true }).waitFor();
  await presetDlg.getByRole('button', { name: /redis_readonly/ }).click();
  await presetDlg.getByText('redis_category=write').waitFor();
  const presetProxy = presetDlg.getByLabel('Apply to proxy');
  const proxyOpts = (await presetProxy.locator('option').allTextContents()).map((t) => t.trim());
  assert(proxyOpts.includes('cache (redis)') && proxyOpts.includes('web (http, not compatible)'), `preset proxies: ${proxyOpts}`);
  assert((await presetProxy.inputValue()) === 'cache', 'redis proxy chosen for a Redis preset');
  await presetDlg.getByRole('button', { name: 'Create rule' }).click();
  await presetDlg.waitFor({ state: 'hidden' });
  const rp = await api('GET', '/v1/rules/redis-readonly');
  assert(
    rp.proxy === 'cache' &&
      require('node:util').isDeepStrictEqual(rp.match, { redis_category: 'write' }) &&
      require('node:util').isDeepStrictEqual(rp.actions, [{ redis_error: { preset: 'redis_readonly' } }]),
    `redis preset rule: ${JSON.stringify(rp)}`,
  );
  await api('DELETE', '/v1/rules/redis-readonly');
  log('redis preset applied with its suggested match');

  // A key with markup in an event renders as text.
  const scriptKey = '<script>alert(1)</script>';
  const rReply = await redisCmd(cachePort, ['STRLEN', scriptKey]);
  assert(rReply === '-READONLY replica', `redis_error reply: ${rReply}`);
  await page.getByRole('tab', { name: 'Request log' }).click();
  const rRow = page.locator('button.row', { hasText: 'cache-err' }).first();
  await rRow.waitFor();
  assert((await rRow.locator('.st.err').textContent()).trim() === 'READONLY', 'redis error code shown as an error');
  await shot('log-redis');
  await rRow.click();
  const rEv = page.getByRole('dialog', { name: /^Event #\d+$/ });
  await rEv.getByText(scriptKey, { exact: true }).waitFor();
  const rFields = await rEv.locator('.fields').textContent();
  assert(/redis keys\s*1(?!\d)/.test(rFields) && /redis error\s*READONLY/.test(rFields), `redis detail: ${rFields}`);
  assert((await rEv.locator('script').count()) === 0, 'markup from a redis key');
  await shot('event-redis');
  await rEv.getByRole('button', { name: 'Close dialog' }).click();
  await rEv.waitFor({ state: 'hidden' });
  await page.getByRole('tab', { name: 'Rules' }).click();
  log('redis event detail renders the key as text');

  // Create a redis proxy from the dialog: upstream TLS offered, client TLS never.
  const cache2Port = await freePort();
  await nav.getByRole('button', { name: '+ Add' }).click();
  const rpDlg = page.getByRole('dialog', { name: 'Add proxy' });
  await rpDlg.getByLabel('Name', { exact: true }).fill('cache2');
  await rpDlg.getByLabel('Protocol').selectOption('redis');
  assert((await rpDlg.getByLabel('Listen', { exact: true }).getAttribute('placeholder')) === '127.0.0.1:16379', 'redis listen hint');
  await rpDlg.getByLabel('Listen', { exact: true }).fill(`127.0.0.1:${cache2Port}`);
  await rpDlg.getByLabel('Upstream', { exact: true }).fill(`127.0.0.1:${redisPort}`);
  await rpDlg.getByText('Connect to the upstream over TLS').waitFor();
  assert((await rpDlg.getByText(/client tls/i).count()) === 0, 'client TLS offered for a redis proxy');
  await rpDlg.getByRole('button', { name: 'Create proxy' }).click();
  await rpDlg.waitFor({ state: 'hidden' });
  const c2 = await api('GET', '/v1/proxies/cache2');
  assert(c2.protocol === 'redis' && c2.status.listening === true && !c2.pg, `redis proxy: ${JSON.stringify(c2)}`);
  assert((await redisCmd(cache2Port, ['PING'])) === '+PONG', 'redis proxy relays');
  await api('DELETE', '/v1/proxies/cache2');
  await nav.getByText('cache2', { exact: true }).waitFor({ state: 'hidden' });
  await nav.getByText('web', { exact: true }).click();
  log('redis proxy created from the dialog');

  // 8f. MySQL: rollback and close are tri-state. An explicit false (which
  // overrides the preset's true) and an absent field both survive a save
  // from the form; a rule on "*" needs no mysql proxy.
  const myActions = [
    { mysql_error: { rollback: false, preset: 'mysql_deadlock' } },
    { mysql_error: { errno: 1205, close: true } },
  ];
  await api('POST', '/v1/rules', { name: 'e2e-mysql', proxy: '*', match: { statement: '^insert' }, actions: myActions });
  const myCard = page.locator('article[data-rule="e2e-mysql"]');
  await myCard.waitFor();
  await page.getByRole('button', { name: 'Edit rule e2e-mysql' }).click();
  const myDlg = page.getByRole('dialog', { name: 'Edit rule e2e-mysql' });
  await myDlg.getByText('✓ Valid').waitFor();
  assert((await myDlg.locator('optgroup[label="Postgres / MySQL"] option[value="mysql_error"]').count()) === 1, 'SQL actions grouped for "*"');
  const rollbacks = myDlg.getByLabel('Roll back the transaction (optional)');
  const closes = myDlg.getByLabel('Close the connection (optional)');
  assert((await rollbacks.nth(0).inputValue()) === 'false', 'explicit rollback: false shown as no');
  assert((await closes.nth(0).inputValue()) === '', 'absent close shown as default');
  assert((await closes.nth(1).inputValue()) === 'true', 'close: true shown as yes');
  await myDlg.getByRole('button', { name: 'Save rule' }).click();
  await myDlg.waitFor({ state: 'hidden' });
  const mySaved = await api('GET', '/v1/rules/e2e-mysql');
  assert(require('node:util').isDeepStrictEqual(mySaved.actions, myActions), `mysql actions changed by a form save: ${JSON.stringify(mySaved.actions)}`);
  // Choosing "no" in the form writes false; "default" leaves the key out.
  await page.getByRole('button', { name: 'Edit rule e2e-mysql' }).click();
  await myDlg.getByText('✓ Valid').waitFor();
  await closes.nth(1).selectOption('false');
  await rollbacks.nth(0).selectOption('');
  await myDlg.getByRole('button', { name: 'Save rule' }).click();
  await myDlg.waitFor({ state: 'hidden' });
  const myEdited = await api('GET', '/v1/rules/e2e-mysql');
  assert(
    require('node:util').isDeepStrictEqual(myEdited.actions, [{ mysql_error: { preset: 'mysql_deadlock' } }, { mysql_error: { errno: 1205, close: false } }]),
    `mysql tri-state edit: ${JSON.stringify(myEdited.actions)}`,
  );
  await api('DELETE', '/v1/rules/e2e-mysql');
  await myCard.waitFor({ state: 'detached' });
  log('mysql rollback/close: false, true and unset saved from the form as given');

  // A mysql proxy from the dialog: client_tls passthrough round-trips
  // through create and edit, and switching back to deny is saved.
  const cfgProxy = async (n) => (await api('GET', '/v1/config')).proxies.find((p) => p.name === n);
  const cfgRule = async (n) => (await api('GET', '/v1/config')).rules.find((r) => r.name === n);
  const dbPort = await freePort();
  await nav.getByRole('button', { name: '+ Add' }).click();
  const mpDlg = page.getByRole('dialog', { name: 'Add proxy' });
  await mpDlg.getByLabel('Name', { exact: true }).fill('mydb');
  await mpDlg.getByLabel('Protocol').selectOption('mysql');
  assert((await mpDlg.getByLabel('Listen', { exact: true }).getAttribute('placeholder')) === '127.0.0.1:13306', 'mysql listen hint');
  await mpDlg.getByLabel('Listen', { exact: true }).fill(`127.0.0.1:${dbPort}`);
  await mpDlg.getByLabel('Upstream', { exact: true }).fill('127.0.0.1:1');
  await mpDlg.getByLabel('Client TLS (MySQL)').selectOption('passthrough');
  await mpDlg.getByRole('button', { name: 'Create proxy' }).click();
  await mpDlg.waitFor({ state: 'hidden' });
  let mp = await cfgProxy('mydb');
  assert(mp.protocol === 'mysql' && mp.mysql?.client_tls === 'passthrough' && !mp.pg, `mysql proxy as created: ${JSON.stringify(mp)}`);
  await nav.getByText('mydb', { exact: true }).click();
  await page.getByRole('button', { name: 'Edit proxy' }).click();
  const mpEdit = page.getByRole('dialog', { name: 'Edit proxy mydb' });
  assert((await mpEdit.getByLabel('Client TLS (MySQL)').inputValue()) === 'passthrough', 'mysql client_tls shown');
  await mpEdit.getByRole('button', { name: 'Save proxy' }).click();
  await mpEdit.waitFor({ state: 'hidden' });
  mp = await cfgProxy('mydb');
  assert(mp.mysql?.client_tls === 'passthrough' && !mp.pg, `mysql client_tls after a dialog save: ${JSON.stringify(mp)}`);
  await page.getByRole('button', { name: 'Edit proxy' }).click();
  await mpEdit.getByLabel('Client TLS (MySQL)').selectOption('deny');
  await mpEdit.getByRole('button', { name: 'Save proxy' }).click();
  await mpEdit.waitFor({ state: 'hidden' });
  mp = await cfgProxy('mydb');
  assert(mp.mysql?.client_tls === 'deny' && !mp.pg, `mysql deny after a dialog save: ${JSON.stringify(mp)}`);
  log('mysql proxy client_tls round-trips through the proxy dialog');

  // A MySQL preset opens on its own tab for a mysql proxy and keeps
  // rollback and close unset, so the preset's values apply.
  await page.getByRole('button', { name: 'From preset…' }).click();
  await presetDlg.getByRole('tab', { name: 'MySQL', selected: true }).waitFor();
  await presetDlg.getByRole('button', { name: /mysql_deadlock \(1213\)/ }).click();
  const myPresetProxy = presetDlg.getByLabel('Apply to proxy');
  const myProxyOpts = (await myPresetProxy.locator('option').allTextContents()).map((t) => t.trim());
  assert(myProxyOpts.includes('mydb (mysql)') && myProxyOpts.includes('cache (redis, not compatible)'), `mysql preset proxies: ${myProxyOpts}`);
  assert((await myPresetProxy.inputValue()) === 'mydb', 'mysql proxy chosen for a MySQL preset');
  await presetDlg.getByRole('button', { name: 'Create rule' }).click();
  await presetDlg.waitFor({ state: 'hidden' });
  let md = await cfgRule('mysql-deadlock');
  assert(md.proxy === 'mydb' && !md.match && require('node:util').isDeepStrictEqual(md.actions, [{ mysql_error: { preset: 'mysql_deadlock' } }]), `mysql preset rule: ${JSON.stringify(md)}`);
  const mdCard = page.locator('article[data-rule="mysql-deadlock"]');
  await mdCard.getByText('mysql error mysql_deadlock').waitFor();
  log('mysql preset applied');

  // Editing the message leaves rollback and close out of the saved rule.
  await page.getByRole('button', { name: 'Edit rule mysql-deadlock' }).click();
  const mdDlg = page.getByRole('dialog', { name: 'Edit rule mysql-deadlock' });
  await mdDlg.getByText('✓ Valid').waitFor();
  await mdDlg.getByLabel('Preset').locator('option', { hasText: 'mysql_deadlock (1213)' }).waitFor({ state: 'attached' });
  assert((await mdDlg.locator('optgroup[label="MySQL"] option[value="mysql_error"]').count()) === 1, 'MySQL actions offered');
  assert((await mdDlg.locator('optgroup[label="Postgres"], optgroup[label="Redis"]').count()) === 0, 'other protocols offered on a mysql proxy');
  assert((await mdDlg.getByLabel('SQL statement regexp').count()) === 1, 'statement match offered on a mysql proxy');
  assert((await mdDlg.getByLabel('Path glob').count()) === 0, 'HTTP match fields hidden on a mysql proxy');
  await mdDlg.getByLabel('Message (optional)').fill('e2e deadlock');
  await mdDlg.getByText('✓ Valid').waitFor();
  await shot('rule-form-mysql');
  await mdDlg.getByRole('button', { name: 'Save rule' }).click();
  await mdDlg.waitFor({ state: 'hidden' });
  md = await cfgRule('mysql-deadlock');
  assert(require('node:util').isDeepStrictEqual(md.actions, [{ mysql_error: { preset: 'mysql_deadlock', message: 'e2e deadlock' } }]), `mysql message edit: ${JSON.stringify(md.actions)}`);
  // An explicit rollback: false survives a later edit of another field.
  await page.getByRole('button', { name: 'Edit rule mysql-deadlock' }).click();
  await mdDlg.getByText('✓ Valid').waitFor();
  await mdDlg.getByLabel('Roll back the transaction (optional)').selectOption('false');
  await mdDlg.getByRole('button', { name: 'Save rule' }).click();
  await mdDlg.waitFor({ state: 'hidden' });
  await page.getByRole('button', { name: 'Edit rule mysql-deadlock' }).click();
  await mdDlg.getByText('✓ Valid').waitFor();
  assert((await mdDlg.getByLabel('Roll back the transaction (optional)').inputValue()) === 'false', 'rollback: false shown as no');
  await mdDlg.getByLabel('Message (optional)').fill('e2e deadlock 2');
  await mdDlg.getByRole('button', { name: 'Save rule' }).click();
  await mdDlg.waitFor({ state: 'hidden' });
  md = await cfgRule('mysql-deadlock');
  assert(
    require('node:util').isDeepStrictEqual(md.actions, [{ mysql_error: { preset: 'mysql_deadlock', message: 'e2e deadlock 2', rollback: false } }]),
    `mysql rollback: false after an edit: ${JSON.stringify(md.actions)}`,
  );
  await api('DELETE', '/v1/rules/mysql-deadlock');
  await mdCard.waitFor({ state: 'detached' });
  log('mysql preset rule edited: rollback absent, then an explicit false kept');

  // A startup-phase mysql_error answers before the greeting, with no
  // upstream; its event shows the errno in the log and the drawer.
  await api('POST', '/v1/rules', { name: 'mydb-full', proxy: 'mydb', actions: [{ mysql_error: { preset: 'mysql_too_many_connections' } }] });
  const fullPkt = await readUntilClose(dbPort);
  assert(fullPkt.length > 6 && fullPkt[4] === 0xff && fullPkt.readUInt16LE(5) === 1040, `startup error packet: ${fullPkt.toString('hex')}`);
  await page.getByRole('tab', { name: 'Request log' }).click();
  const mRow = page.locator('button.row', { hasText: 'mydb-full' }).first();
  await mRow.waitFor();
  assert((await mRow.locator('.st.err').textContent()).trim() === '1040', 'mysql startup errno shown as an error');
  await mRow.click();
  const mEv = page.getByRole('dialog', { name: /^Event #\d+$/ });
  await mEv.getByText('mysql command').waitFor();
  const mFields = await mEv.locator('.fields').textContent();
  assert(/mysql command\s*startup/.test(mFields) && /mysql errno\s*1040(?!\d)/.test(mFields), `mysql detail: ${mFields}`);
  await shot('event-mysql');
  await mEv.getByRole('button', { name: 'Close dialog' }).click();
  await mEv.waitFor({ state: 'hidden' });
  await page.getByRole('tab', { name: 'Rules' }).click();
  await api('DELETE', '/v1/rules/mydb-full');
  await api('DELETE', '/v1/proxies/mydb');
  await nav.getByText('mydb', { exact: true }).waitFor({ state: 'hidden' });
  await nav.getByText('web', { exact: true }).click();
  log('mysql startup error event shown in the log and the drawer');

  // 9. Traffic: events in the log, charts update.
  await page.getByRole('tab', { name: 'Request log' }).click();
  const codes = await traffic(proxyPort, 60);
  log('traffic status codes', JSON.stringify(codes));
  const rows = page.locator('ul[aria-label="Events, newest first"] > li');
  await poll('log rows', async () => (await rows.count()) >= 20);
  await page.locator('button.row', { hasText: 'trunc' }).first().waitFor();
  await shot('log');
  // No filter yet: the event sockets so far carry no query.
  const wsURLs = () => page.evaluate(() => window.__snagWS.all.map((s) => s.url));
  for (const u of await wsURLs()) assert(new URL(u).pathname === '/v1/events' && wsFilterQuery(u) === '', `unfiltered socket URL ${u}`);
  // Nothing is sent after connecting: the filter travels in the query.
  const liveSent = wsSent[wsSent.length - 1];
  assert(liveSent.frames.length === 0, `frames sent after connect: ${JSON.stringify(liveSent.frames)}`);
  // Filter (sent to the open socket as a filter message and applied locally).
  await page.getByLabel('Kind').selectOption('fault');
  await poll('filter message on the open socket', async () =>
    liveSent.frames.some((f) => {
      const m = JSON.parse(f);
      return m.type === 'filter' && m.kind === 'fault' && m.proxy === '' && m.rule === '';
    }),
  );
  await poll('filtered rows', async () => {
    const n = await rows.count();
    if (n === 0) return false;
    const kinds = await page.locator('button.row .badge').allTextContents();
    return kinds.every((k) => k.trim() === 'fault');
  });
  // A new connection carries the active filter in the upgrade query.
  const socketsBefore = (await wsURLs()).length;
  await page.evaluate(() => {
    for (const s of window.__snagWS.all) if (s.readyState <= 1) s.close();
  });
  await poll('a reconnect with the filter', async () =>
    page.evaluate((n) => window.__snagWS.all.length > n && window.__snagWS.all[window.__snagWS.all.length - 1].readyState === 1, socketsBefore),
  );
  const filteredURL = new URL((await wsURLs()).pop());
  assert(
    filteredURL.pathname === '/v1/events' && wsFilterQuery(filteredURL.href) === 'kind=fault',
    `socket URL with the filter: ${filteredURL.href}`,
  );
  await page.getByTestId('reconnecting').waitFor({ state: 'hidden' });
  // The filter is not re-sent as a message on the new socket.
  const reSent = wsSent[wsSent.length - 1];
  assert(new URL(reSent.url).pathname === '/v1/events' && wsFilterQuery(reSent.url) === 'kind=fault', `recorded socket ${reSent.url}`);
  await sleep(500);
  assert(reSent.frames.length === 0, `frames sent after reconnecting with the filter: ${JSON.stringify(reSent.frames)}`);
  log('WebSocket reconnected with ?kind=fault and sent no filter message');
  // Open an event with a body diff (json_mutate: a real before/after).
  for (let k = 1; k <= 3; k++) {
    await hit(proxyPort, `/v1/mutate/${k}`);
    await hit(proxyPort, `/v1/corrupt/${k}`);
  }
  await page.locator('button.row', { hasText: 'json_mutate' }).first().click();
  const evDlg = page.getByRole('dialog', { name: /^Event #\d+$/ });
  await evDlg.getByText('Before the fault').waitFor();
  const before = await evDlg.getByLabel('Body before the fault').textContent();
  const after = await evDlg.getByLabel('Body after the fault').textContent();
  assert(before.includes('"items"') && before.includes('<b>not markup</b>'), 'body before rendered as text');
  assert(!after.includes('"items"') && after.includes('"ok":false'), 'body after shows the mutation');
  assert((await evDlg.locator('b').count()) === 0, 'no markup from the body');
  await shot('event');
  await evDlg.getByRole('button', { name: 'Close dialog' }).click();
  await evDlg.waitFor({ state: 'hidden' });
  await page.locator('button.row', { hasText: 'corrupt_body' }).first().click();
  await evDlg.getByText('Before the fault').waitFor();
  const cb = await evDlg.getByLabel('Body before the fault').textContent();
  const ca = await evDlg.getByLabel('Body after the fault').textContent();
  assert(cb.length > 0 && cb !== ca, 'corrupted body differs');
  await shot('event-binary');
  await evDlg.getByRole('button', { name: 'Close dialog' }).click();
  await page.getByLabel('Kind').selectOption('');
  // A retry inside the Retry-After wait is flagged in the log and the detail.
  await hit(proxyPort, '/v1/limited/1');
  await hit(proxyPort, '/v1/limited/1');
  const earlyRow = page.locator('button.row', { hasText: 'early retry' }).first();
  await earlyRow.waitFor();
  assert((await earlyRow.locator('.badge.warn').textContent()).includes('refaulted'), 'early retry badge');
  await earlyRow.click();
  await evDlg.getByText('early retry', { exact: true }).waitFor();
  const raText = await evDlg.locator('.fields').textContent();
  assert(raText.includes('answered again with the armed status') && raText.includes('_retry_after'), `retry detail: ${raText}`);
  await shot('event-retry-after');
  await evDlg.getByRole('button', { name: 'Close dialog' }).click();
  await evDlg.waitFor({ state: 'hidden' });
  const raStats = (await api('GET', '/v1/stats')).proxies.web.retry_after;
  assert(raStats && raStats.armed >= 1 && raStats.violations >= 1 && raStats.refaulted >= 1, `retry_after stats ${JSON.stringify(raStats)}`);
  log('retry-after badge and detail ok');
  // Pause and resume.
  await page.getByRole('button', { name: 'Pause' }).click();
  await traffic(proxyPort, 10);
  await page.getByText(/new while paused/).waitFor();
  await page.getByRole('button', { name: 'Resume' }).click();
  log('log, filter, detail, pause ok');

  await page.getByRole('tab', { name: 'Live' }).click();
  const load = (async () => {
    for (let k = 0; k < 6; k++) {
      await traffic(proxyPort, 15);
      await sleep(400);
    }
  })();
  await page.locator('section[aria-label="Traffic of web"] svg polyline.line').first().waitFor({ timeout: 10000 });
  await load;
  await page.locator('figure svg rect.bar').first().waitFor();
  const totalReq = await page.locator('.stat', { hasText: 'requests since reset' }).locator('.v').textContent();
  assert(Number(totalReq) > 0, 'live totals updated');
  await shot('live');
  log('live charts updated');

  // A proxy named like an Object.prototype member ("constructor" is the
  // only one the name rules allow) must not break the Live view or the
  // Rules view stats of any proxy.
  const ctorPort = await freePort();
  await api('POST', '/v1/proxies', {
    name: 'constructor',
    protocol: 'http',
    listen: `127.0.0.1:${ctorPort}`,
    upstream: `127.0.0.1:${upPort}`,
  });
  const pageErrorsBefore = pageErrors.length;
  const ctorLoad = (async () => {
    for (let k = 0; k < 6; k++) {
      await traffic(proxyPort, 5);
      await traffic(ctorPort, 5);
      await sleep(400);
    }
  })();
  try {
    for (const n of ['web', 'constructor']) {
      await page.locator(`section[aria-label="Traffic of ${n}"] svg polyline.line`).first().waitFor({ timeout: 10000 });
    }
  } finally {
    await ctorLoad;
  }
  assert(pageErrors.length === pageErrorsBefore, `page errors with a proxy named constructor: ${pageErrors.slice(pageErrorsBefore).join('\n')}`);
  await page.getByRole('tab', { name: 'Rules' }).click();
  await nav.getByText('constructor', { exact: true }).click();
  await poll('Rules view stats of the constructor proxy', async () => {
    const v = await page.locator('.stat', { hasText: /^\s*\d+\s*requests\s*$/ }).locator('.v').first().textContent();
    return Number(v) > 0;
  });
  await nav.getByText('web', { exact: true }).click();
  await api('DELETE', '/v1/proxies/constructor');
  await nav.getByText('constructor', { exact: true }).waitFor({ state: 'hidden' });
  await page.getByRole('tab', { name: 'Live' }).click();
  assert(pageErrors.length === pageErrorsBefore, `page errors after removing the constructor proxy: ${pageErrors.slice(pageErrorsBefore).join('\n')}`);
  log('a proxy named constructor does not break the Live view');

  // Stream loss: banner, recovery, state re-fetched, one socket afterwards.
  await page.getByRole('tab', { name: 'Rules' }).click();
  await page.evaluate(() => {
    window.__snagWS.block = true;
    for (const s of window.__snagWS.all) if (s.readyState <= 1) s.close();
  });
  await page.getByTestId('reconnecting').waitFor();
  await poll('a refused reconnect', async () => page.evaluate(() => window.__snagWS.all.some((s) => s.url.includes('/v1/events-blocked'))));
  await api('PATCH', '/v1/rules/slow-half', { trigger: { every_nth: 9 } });
  await shot('reconnecting');
  const fetchesBefore = stateFetches;
  await page.evaluate(() => {
    window.__snagWS.block = false;
  });
  await page.getByTestId('reconnecting').getByRole('button', { name: 'Retry now' }).click();
  await page.getByTestId('reconnecting').waitFor({ state: 'hidden' });
  await poll('state re-fetched', async () => stateFetches > fetchesBefore);
  await poll('change made while offline shown', async () => (await card.getByRole('spinbutton', { name: /^Every Nth value/ }).inputValue()) === '9');
  await sleep(2500); // any reconnect timer still pending has fired by now
  const open = await page.evaluate(() => window.__snagWS.all.filter((s) => s.readyState <= 1).length);
  assert(open === 1, `${open} event sockets open after reconnecting`);
  // The filter was cleared before: the new socket has no query.
  const reURL = new URL(await page.evaluate(() => window.__snagWS.all.find((s) => s.readyState === 1).url));
  assert(reURL.pathname === '/v1/events' && wsFilterQuery(reURL.href) === '', `socket URL after clearing the filter: ${reURL.href}`);
  // A dropped frame shows the gap notice in the log.
  await page.evaluate(() => {
    const ws = window.__snagWS.all.find((s) => s.readyState === 1);
    ws.dispatchEvent(new MessageEvent('message', { data: JSON.stringify({ type: 'dropped', n: 7 }) }));
  });
  await page.getByRole('tab', { name: 'Request log' }).click();
  await page.getByText('7 events dropped').waitFor();
  await page.getByRole('button', { name: 'Dismiss', exact: true }).click();
  await page.getByText('7 events dropped').waitFor({ state: 'hidden' });
  log('reconnect, re-fetch, single socket and dropped notice ok');

  // Review pass: every main screen and the dialogs at 900x700 and 1440x900,
  // light and dark. The document must never scroll sideways.
  await traffic(proxyPort, 30);
  for (const [w, h] of [
    [900, 700],
    [1440, 900],
  ]) {
    await page.setViewportSize({ width: w, height: h });
    for (const scheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme: scheme });
      await sleep(350); // let CSS colour transitions finish
      const tag = `review-${w}-${scheme}`;
      const noSideScroll = async (where) => {
        const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        assert(over <= 0, `${where} at ${w}px scrolls sideways by ${over}px`);
      };
      for (const [tabName, name] of [
        ['Rules', 'rules'],
        ['Live', 'live'],
        ['Request log', 'log'],
      ]) {
        await page.getByRole('tab', { name: tabName }).click();
        await sleep(150);
        await noSideScroll(name);
        await shot(`${tag}-${name}`);
      }
      await page.getByRole('tab', { name: 'Rules' }).click();
      await page.getByRole('button', { name: 'Edit rule multi' }).click();
      const dlg = page.getByRole('dialog', { name: 'Edit rule multi' });
      await dlg.getByText('✓ Valid').waitFor();
      await noSideScroll('rule editor');
      await shot(`${tag}-editor`);
      await dlg.getByRole('button', { name: 'Cancel' }).click();
      await dlg.waitFor({ state: 'hidden' });
      await page.getByRole('button', { name: 'From preset…' }).click();
      const pd = page.getByRole('dialog', { name: 'Add rule from preset' });
      await pd.locator('button.preset').first().click();
      await shot(`${tag}-presets`);
      await pd.getByRole('button', { name: 'Cancel' }).click();
      await pd.waitFor({ state: 'hidden' });
      await page.getByRole('tab', { name: 'Request log' }).click();
      await rows.first().click();
      const ed = page.getByRole('dialog', { name: /^Event #\d+$/ });
      await ed.waitFor();
      await shot(`${tag}-event`);
      await ed.getByRole('button', { name: 'Close dialog' }).click();
      await ed.waitFor({ state: 'hidden' });
    }
  }
  await page.setViewportSize({ width: 1360, height: 900 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.getByRole('tab', { name: 'Rules' }).click();
  log('review screenshots saved');

  // 10. Export YAML downloads the config.
  await page.getByRole('tab', { name: 'Rules' }).click();
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export YAML' }).click()]);
  assert(download.suggestedFilename() === 'snag.yaml', 'download name');
  const yamlPath = path.join(tmp, 'export.yaml');
  await download.saveAs(yamlPath);
  const yaml = fs.readFileSync(yamlPath, 'utf8');
  assert(yaml.includes('name: slow-half') && yaml.includes(`seed: ${SEED}`) && yaml.includes('e2e-delay') && yaml.includes('retry_after:'), 'exported YAML');
  log('export ok');
  // Importing the exported file applies it unchanged (a new version).
  const v0 = (await api('GET', '/v1/state')).version;
  importedFiles.push(yaml);
  await page.getByTestId('import-file').setInputFiles(yamlPath);
  await page.getByRole('dialog', { name: 'Import configuration' }).getByTestId('confirm-ok').click();
  await page.getByText(/^Imported export\.yaml/).waitFor();
  const afterImport = await api('GET', '/v1/state');
  assert(afterImport.version > v0 && afterImport.rules.some((r) => r.name === 'e2e-delay'), 'import applied');
  const raCfg = (await api('GET', '/v1/config')).retry_after;
  assert(raCfg && raCfg.refault === true && raCfg.statuses.join() === '429', `retry_after kept by the import: ${JSON.stringify(raCfg)}`);
  log('import of the exported YAML ok');

  // 11. Import an invalid config: field errors shown, nothing applied.
  expect4xx('PUT', '/v1/config', 422);
  const broken =
    'version: 1\nproxies:\n  - name: Bad_Name\n    protocol: http\n    listen: 127.0.0.1:1\n    upstream: nowhere\nrules:\n  - name: r1\n    proxy: missing\n    actions: [ { delay: { ms: -1 } } ]\n';
  importedFiles.push(broken);
  await page.getByTestId('import-file').setInputFiles({
    name: 'broken.yaml',
    mimeType: 'application/yaml',
    buffer: Buffer.from(broken),
  });
  await page.getByRole('dialog', { name: 'Import configuration' }).getByTestId('confirm-ok').click();
  const importErr = page.getByTestId('import-errors');
  await importErr.waitFor();
  const importText = await importErr.textContent();
  assert(importText.includes('proxies[0].name') && importText.includes('rules[0].actions[0].delay.ms'), 'import field errors');
  await shot('import-error');
  await page.getByRole('dialog', { name: 'Import failed' }).getByRole('button', { name: 'Close', exact: true }).click();
  assert((await api('GET', '/v1/state')).proxies[0].name === 'web', 'config unchanged after failed import');
  log('import errors shown');

  // 12. Proxy create (with a 422 first), edit dialog, delete.
  expect4xx('POST', '/v1/proxies', 422);
  const extraPort = await freePort();
  await nav.getByRole('button', { name: '+ Add' }).click();
  const pDlg = page.getByRole('dialog', { name: 'Add proxy' });
  await pDlg.getByLabel('Name', { exact: true }).fill('extra');
  await pDlg.getByLabel('Protocol').selectOption('tcp');
  await pDlg.getByLabel('Listen', { exact: true }).fill('0.0.0.0:1');
  await pDlg.getByLabel('Upstream', { exact: true }).fill(`127.0.0.1:${upPort}`);
  await pDlg.getByRole('button', { name: 'Create proxy' }).click();
  await pDlg.locator('.field-error', { hasText: 'not a loopback address' }).waitFor();
  await shot('proxy-error');
  await pDlg.getByLabel('Listen', { exact: true }).fill(`127.0.0.1:${extraPort}`);
  await pDlg.getByRole('button', { name: 'Create proxy' }).click();
  await pDlg.waitFor({ state: 'hidden' });
  await nav.getByText('extra', { exact: true }).waitFor();
  assert((await api('GET', '/v1/proxies/extra')).status.listening === true, 'new proxy listening');
  await page.getByRole('button', { name: 'Edit proxy' }).click();
  const epDlg = page.getByRole('dialog', { name: 'Edit proxy extra' });
  await epDlg.getByLabel('Max connections (0 = unlimited)').fill('5');
  await epDlg.getByRole('button', { name: 'Save proxy' }).click();
  await epDlg.waitFor({ state: 'hidden' });
  const ex = await api('GET', '/v1/proxies/extra');
  assert(ex.max_conns === 5 && ex.protocol === 'tcp' && ex.listen === `127.0.0.1:${extraPort}`, 'proxy edit saved via PUT');
  await page.getByRole('button', { name: 'Delete proxy' }).click();
  await page.getByRole('dialog', { name: 'Delete proxy' }).getByTestId('confirm-ok').click();
  await nav.getByText('extra', { exact: true }).waitFor({ state: 'hidden' });
  await poll('proxy deleted', async () => !(await api('GET', '/v1/state')).proxies.some((p) => p.name === 'extra'));
  log('proxy create/delete ok');

  // An upstream-less mock proxy: Upstream is optional in its dialog, and
  // saving it (views carry no mock block) keeps the block.
  const stubPort = await freePort();
  await api('POST', '/v1/proxies', {
    name: 'stub',
    protocol: 'http',
    listen: `127.0.0.1:${stubPort}`,
    mock: { routes: [{ name: 'hi', enabled: true, match: { path: '/hi' }, responses: [{ status: 200, body: 'hi' }] }] },
  });
  await nav.getByText('stub', { exact: true }).click();
  await page.getByRole('button', { name: 'Edit proxy' }).click();
  const smDlg = page.getByRole('dialog', { name: 'Edit proxy stub' });
  assert(!(await smDlg.getByLabel('Upstream', { exact: true }).evaluate((el) => el.required)), 'upstream optional for a mock proxy');
  await smDlg.getByText('Optional: without one').waitFor();
  await smDlg.getByLabel('Max connections (0 = unlimited)').fill('3');
  await smDlg.getByRole('button', { name: 'Save proxy' }).click();
  await smDlg.waitFor({ state: 'hidden' });
  const sm = await api('GET', '/v1/proxies/stub');
  assert(sm.max_conns === 3 && sm.mock === undefined && sm.status.mock?.routes === 1 && sm.status.mock.upstream_less, 'mock block kept on dialog save');
  await api('DELETE', '/v1/proxies/stub');
  await nav.getByText('stub', { exact: true }).waitFor({ state: 'hidden' });
  log('mock proxy edit ok');

  // A proxy that terminates client TLS: the dialog has no client TLS
  // controls, and saving it writes tls.client, cert_names and client_auth
  // back unchanged, with upstream TLS switched on and off around them.
  // Disabled, so it needs no local CA.
  const securePort = await freePort();
  await api('POST', '/v1/proxies', {
    name: 'secure',
    protocol: 'http',
    listen: `127.0.0.1:${securePort}`,
    upstream: `127.0.0.1:${upPort}`,
    enabled: false,
    tls: { client: 'terminate', cert_names: ['localhost', '127.0.0.1'] },
  });
  const clientTLS = { client: 'terminate', cert_names: ['localhost', '127.0.0.1'], client_auth: 'none' };
  const sameTLS = (got, want) => JSON.stringify(got, Object.keys(got ?? {}).sort()) === JSON.stringify(want, Object.keys(want).sort());
  assert(sameTLS((await api('GET', '/v1/proxies/secure')).tls, clientTLS), 'terminating proxy stored');
  await nav.getByText('secure', { exact: true }).click();
  for (const [upstreamTLS, maxConns, want] of [
    [true, '4', { ...clientTLS, upstream: true }],
    [false, '0', clientTLS],
  ]) {
    await page.getByRole('button', { name: 'Edit proxy' }).click();
    const tDlg = page.getByRole('dialog', { name: 'Edit proxy secure' });
    await tDlg.getByLabel('Max connections (0 = unlimited)').fill(maxConns);
    await tDlg.getByLabel('Connect to the upstream over TLS').setChecked(upstreamTLS);
    await tDlg.getByRole('button', { name: 'Save proxy' }).click();
    await tDlg.waitFor({ state: 'hidden' });
    const sv = await api('GET', '/v1/proxies/secure');
    assert(sv.max_conns === Number(maxConns) || (maxConns === '0' && sv.max_conns === undefined), `terminating proxy saved: ${JSON.stringify(sv)}`);
    assert(sameTLS(sv.tls, want), `client TLS fields kept on dialog save: ${JSON.stringify(sv.tls)}`);
  }
  await api('DELETE', '/v1/proxies/secure');
  await nav.getByText('secure', { exact: true }).waitFor({ state: 'hidden' });
  log('terminating proxy edit ok');

  // Postgres and MySQL proxies that terminate client TLS: a dialog save
  // that changes only the upstream writes every other field back as
  // stored. Both proxies are disabled, like "secure", so this checks the
  // stored config only: the client CA file (a root made by "snag cert
  // init" in a separate state directory) is stored, never opened.
  const caState = path.join(tmp, 'ca-state');
  const caInit = spawnSync(SNAG_BIN, ['cert', 'init'], { env: { ...env, XDG_STATE_HOME: caState }, encoding: 'utf8' });
  assert(caInit.status === 0, `snag cert init: ${caInit.stderr}`);
  const clientCA = path.join(caState, 'snag', 'ca', 'root.pem');
  const certNames = ['localhost', '127.0.0.1'];
  for (const [pname, extra] of [
    ['pgtls', { protocol: 'pg', pg: { client_tls: 'terminate' }, tls: { cert_names: certNames, client_auth: 'require', client_ca_file: clientCA } }],
    ['mytls', { protocol: 'mysql', mysql: { client_tls: 'terminate' }, tls: { upstream: true, cert_names: certNames } }],
  ]) {
    await api('POST', '/v1/proxies', { name: pname, listen: `127.0.0.1:${await freePort()}`, upstream: '127.0.0.1:1', enabled: false, ...extra });
    const before = await cfgProxy(pname);
    assert(
      require('node:util').isDeepStrictEqual(before.tls, { ...extra.tls, ...(extra.tls.client_auth ? {} : { client_auth: 'none' }) }) &&
        require('node:util').isDeepStrictEqual(before[extra.protocol], { client_tls: 'terminate' }),
      `${pname} stored: ${JSON.stringify(before)}`,
    );
    await nav.getByText(pname, { exact: true }).click();
    await page.getByRole('button', { name: 'Edit proxy' }).click();
    const tDlg = page.getByRole('dialog', { name: `Edit proxy ${pname}` });
    await tDlg.getByLabel('Upstream', { exact: true }).fill('127.0.0.1:2');
    await tDlg.getByRole('button', { name: 'Save proxy' }).click();
    await tDlg.waitFor({ state: 'hidden' });
    const after = await cfgProxy(pname);
    assert(require('node:util').isDeepStrictEqual(after, { ...before, upstream: '127.0.0.1:2' }), `${pname} after a dialog save:\n${JSON.stringify(after)}\nwant:\n${JSON.stringify({ ...before, upstream: '127.0.0.1:2' })}`);
    await api('DELETE', `/v1/proxies/${pname}`);
    await nav.getByText(pname, { exact: true }).waitFor({ state: 'hidden' });
  }
  log('pg and mysql terminating proxy edits keep client_tls and the TLS fields');

  // 13. Delete a rule with confirmation; reset.
  await nav.getByText('web', { exact: true }).click();
  await page.getByRole('button', { name: 'Delete rule e2e-delay' }).click();
  await page.getByRole('dialog', { name: 'Delete rule' }).getByTestId('confirm-ok').click();
  await page.locator('article[data-rule="e2e-delay"]').waitFor({ state: 'detached' });
  await page.getByRole('button', { name: 'Reset…', exact: true }).click();
  await page.getByRole('dialog', { name: 'Reset' }).getByTestId('confirm-ok').click();
  await poll('reset', async () => (await api('GET', '/v1/rules')).every((r) => !r.enabled));
  const offCard = page.locator('article[data-rule="multi"]');
  await offCard.getByText('off', { exact: true }).waitFor();
  await offCard.screenshot({ path: path.join(SHOTS, 'ui-rule-disabled-light.png') });
  await page.emulateMedia({ colorScheme: 'dark' });
  await sleep(350);
  await offCard.screenshot({ path: path.join(SHOTS, 'ui-rule-disabled-dark.png') });
  await page.emulateMedia({ colorScheme: 'light' });
  log('delete and reset ok');

  // 14. Empty states: no rules, then no proxies.
  for (const r of await api('GET', '/v1/rules')) await api('DELETE', `/v1/rules/${encodeURIComponent(r.name)}`);
  await page.getByText('No rules yet').waitFor();
  await shot('empty-rules');
  // A proxy named by retry_after cannot be deleted until the block is gone.
  let refused = '';
  await api('DELETE', '/v1/proxies/web').catch((e) => (refused = String(e)));
  assert(refused.includes('422') && refused.includes('retry_after.proxies[0]'), `delete of a retry_after proxy: ${refused}`);
  // YAML, not JSON: the seed is above 2^53 and must survive the round trip.
  const auth = { Authorization: `Bearer ${token}` };
  const cfgYAML = await (await fetch(`${base}/v1/config`, { headers: { ...auth, Accept: 'application/yaml' } })).text();
  const noRA = cfgYAML.replace(/^retry_after:\n(?:[ -].*\n)*/m, '');
  assert(noRA !== cfgYAML && !noRA.includes('retry_after'), `retry_after block removed from:\n${cfgYAML}`);
  const putRes = await fetch(`${base}/v1/config`, { method: 'PUT', headers: { ...auth, 'Content-Type': 'application/yaml' }, body: noRA });
  assert(putRes.ok, `PUT config without retry_after: ${putRes.status} ${await putRes.text()}`);
  await api('DELETE', '/v1/proxies/web');
  await api('DELETE', '/v1/proxies/cache');
  await page.getByText('No proxies yet').first().waitFor();
  await shot('empty-proxies');
  await page.getByRole('tab', { name: 'Live' }).click();
  await page.locator('section[aria-label="Totals"]').waitFor();
  await page.getByRole('tab', { name: 'Request log' }).click();
  await page.getByRole('button', { name: 'Clear' }).click();
  await page.getByText('No events yet').waitFor();
  await shot('empty-log');
  await page.getByRole('tab', { name: 'Rules' }).click();
  log('empty states ok');

  // 15. Session expiry: a request without the cookie shows the expired screen.
  expect4xx('POST', '/v1/panic', 401);
  await context.clearCookies();
  await page.getByRole('button', { name: 'Panic', exact: true }).click();
  await page.getByTestId('session-expired').waitFor();
  assert((await page.locator('.toast').count()) === 0, 'no stale notifications on the expired screen');
  await shot('expired');
  log('session expired screen ok');

  // ----- final checks -----
  await sleep(300);
  const unexpected = badResponses.filter((r) => {
    if (r.url.includes('/v1/events-blocked')) return false;
    const x = isExpected(r.method, r.url, r.status);
    if (x) x.seen++;
    return !x;
  });
  for (const x of expected) assert(x.seen > 0, `expected ${x.status} on ${x.method} ${x.path} was not observed`);
  const loadErr = /^Failed to load resource: the server responded with a status of (\d+)/;
  const realConsole = consoleErrors.filter((c) => {
    if (c.text.includes('/v1/events-blocked')) return false; // the refused reconnects caused on purpose
    const m = loadErr.exec(c.text);
    if (!m) return true;
    const st = Number(m[1]);
    return !expected.some((x) => x.status === st && c.url && new URL(c.url).pathname === x.path);
  });
  // Live validation cancels superseded /v1/validate requests on purpose.
  const realFailed = failedRequests.filter(
    (f) => !(f.error === 'net::ERR_ABORTED' && new URL(f.url).pathname === '/v1/validate') && !f.url.includes('/v1/events-blocked'),
  );
  const aborted = failedRequests.length - realFailed.length;
  log(`CSP violations: ${violations.length}`);
  log(`console errors: ${consoleErrors.length} (${consoleErrors.length - realConsole.length} expected: deliberate 4xx and refused reconnects)`);
  log(`page errors: ${pageErrors.length}`);
  log(`failed same-origin requests: ${realFailed.length} (+${aborted} superseded validations cancelled by the page)`);
  log(`unexpected HTTP error responses: ${unexpected.length}; expected: ${expected.map((x) => `${x.method} ${x.path} ${x.status} x${x.seen}`).join(', ')}`);
  const problems = [];
  log(`requests checked: ${patches} PATCHes; WebSockets opened: ${sockets.length}; request problems: ${requestProblems.length}`);
  if (violations.length) problems.push(`CSP violations: ${JSON.stringify(violations, null, 2)}`);
  if (requestProblems.length) problems.push(`request problems: ${JSON.stringify(requestProblems, null, 2)}`);
  if (realConsole.length) problems.push(`console errors: ${JSON.stringify(realConsole, null, 2)}`);
  if (pageErrors.length) problems.push(`page errors: ${pageErrors.join('\n')}`);
  if (realFailed.length) problems.push(`failed requests: ${JSON.stringify(realFailed, null, 2)}`);
  if (unexpected.length) problems.push(`unexpected responses: ${JSON.stringify(unexpected, null, 2)}`);
  if (problems.length) throw new Error(problems.join('\n'));
  log('PASS');
}

main()
  .then(() => cleanup())
  .then(() => process.exit(spawnSync(process.execPath, [path.join(__dirname, 'securecookie.cjs')], { stdio: 'inherit' }).status ?? 1))
  .catch(async (e) => {
    console.error('[e2e] FAIL:', e && e.stack ? e.stack : e);
    if (snagDiag) console.error('[e2e] snag process:', snagDiag());
    if (failPage && SHOTS) {
      const file = path.join(SHOTS, 'ui-failure.png');
      await failPage.screenshot({ path: file }).then(
        () => console.error('[e2e] failure screenshot:', file),
        () => {},
      );
    }
    await cleanup();
    process.exit(1);
  });

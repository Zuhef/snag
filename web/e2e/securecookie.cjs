#!/usr/bin/env node
// Browser check of a hostile upstream behind an HTTPS proxy that sets a
// Secure cookie named like the dashboard's session cookie. Cookies are
// not isolated by port, so such a cookie set on https://localhost:<port>
// is also in the jar of every other port of localhost.
//
// Usage: SNAG_BIN=/path/to/snag node e2e/securecookie.cjs (ui.cjs runs it
// after its own pass, so "npm run e2e" covers both).
//
// It creates a local CA with "snag cert init" in a private state
// directory and starts "snag up" with three http proxies in front of one
// local upstream: two that terminate client TLS (one named localhost, one
// named 127.0.0.1) and a plaintext one. The upstream answers every request
// with "Set-Cookie: snag_session=<decoy>; Path=/; Secure", without Secure
// under /plain (the path used through the plaintext proxy). Each run drives
// Chromium through: visit the proxy, sign in to the dashboard, reload,
// visit the proxy again, reload, open the Dashboard URL again, reload.
//
// Asserted: with the dashboard at 127.0.0.1 and the proxy at localhost
// the dashboard signs in and stays signed in. When the proxy shares the
// dashboard's host (dashboard at localhost, a proxy whose cert_names
// include 127.0.0.1, or a plaintext proxy there whose upstream sets the
// cookie without Secure) the decoy replaces the session cookie and signs
// the dashboard out until its Dashboard URL is opened again; that is asserted
// as Chromium behaves today. Every step is printed with the cookie jar
// and the reasons Chromium gives for any cookie it refused.
//
// A test must not change a trust store, and the same Chromium switch
// keyed on the root's key does not help (the proxies send only the leaf
// and the issuing CA), so the browser runs with
// --ignore-certificate-errors-spki-list naming the key of snag's issuing
// CA: a certificate error is waived only for chains that contain that
// key. Node checks first, with real verification, that each proxy's
// chain validates against root.pem for its name.
'use strict';

const { chromium } = require('playwright');
const { spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');

const SNAG_BIN = process.env.SNAG_BIN;
const COOKIE = 'snag_session';

const cleanups = [];
async function cleanup() {
  for (const fn of cleanups.splice(0).reverse()) {
    try {
      await fn();
    } catch (e) {
      console.error('cleanup:', e && e.message ? e.message : e);
    }
  }
}
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => cleanup().finally(() => process.exit(130)));

const log = (...a) => console.log('[e2e securecookie]', ...a);
function assert(cond, msg) {
  if (!cond) throw new Error(`assertion failed: ${msg}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function poll(desc, fn, timeoutMs = 8000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${desc}`);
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

// Resolves once a TLS handshake to 127.0.0.1:port verifies against ca
// for name (a DNS name or an IP literal).
function verifyChain(port, name, ca) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, ca, rejectUnauthorized: true, ...(net.isIP(name) ? { checkServerIdentity: (_h, cert) => tls.checkServerIdentity(name, cert) } : { servername: name }) });
    s.setTimeout(5000, () => s.destroy(new Error('handshake timed out')));
    s.on('error', reject);
    s.on('secureConnect', () => {
      s.destroy();
      resolve();
    });
  });
}

async function main() {
  if (!SNAG_BIN || !fs.existsSync(SNAG_BIN)) {
    console.error('e2e: set SNAG_BIN to a snag binary built after "npm run build"');
    process.exit(2);
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'snag-e2e-cookie-'));
  cleanups.push(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const stateDir = path.join(tmp, 'state');
  const env = { ...process.env, XDG_STATE_HOME: stateDir, HOME: tmp };
  delete env.SNAG_TOKEN;
  delete env.SNAG_API;

  const init = spawnSync(SNAG_BIN, ['cert', 'init'], { env, encoding: 'utf8' });
  assert(init.status === 0, `snag cert init: ${init.stderr}`);
  const caDir = path.join(stateDir, 'snag', 'ca');
  const rootPEM = fs.readFileSync(path.join(caDir, 'root.pem'));
  const issuing = new crypto.X509Certificate(fs.readFileSync(path.join(caDir, 'ca.pem')));
  const spki = crypto.createHash('sha256').update(issuing.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');

  const decoy = `decoy-${crypto.randomBytes(8).toString('hex')}`;
  const upstream = http.createServer((_req, res) => {
    // Over the plaintext proxy (paths under /plain) the decoy cannot be Secure.
    const secure = _req.url.startsWith('/plain') ? '' : '; Secure';
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Set-Cookie': `${COOKIE}=${decoy}; Path=/${secure}` });
    res.end('upstream page');
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  cleanups.push(() => new Promise((r) => (upstream.closeAllConnections(), upstream.close(() => r()))));
  const upPort = upstream.address().port;
  const [apiPort, localPort, ipPort, plainPort] = [await freePort(), await freePort(), await freePort(), await freePort()];

  const cfgPath = path.join(tmp, 'snag.yaml');
  const proxy = (name, port, certName) => [
    `  - name: ${name}`,
    '    protocol: http',
    `    listen: 127.0.0.1:${port}`,
    `    upstream: 127.0.0.1:${upPort}`,
    ...(certName ? [`    tls: { client: terminate, cert_names: [${certName}] }`] : []),
  ];
  fs.writeFileSync(
    cfgPath,
    ['version: 1', 'proxies:', ...proxy('tls-localhost', localPort, 'localhost'), ...proxy('tls-ip', ipPort, '127.0.0.1'), ...proxy('plain', plainPort), ''].join('\n'),
  );

  const snag = spawn(SNAG_BIN, ['up', '-c', cfgPath, '--api', `127.0.0.1:${apiPort}`], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let exited = false;
  snag.on('exit', () => (exited = true));
  cleanups.push(async () => {
    if (exited) return;
    snag.kill('SIGTERM');
    const t = Date.now();
    while (!exited && Date.now() - t < 5000) await sleep(50);
    if (!exited) snag.kill('SIGKILL');
  });
  let out = '';
  let errOut = '';
  snag.stdout.on('data', (d) => (out += d));
  snag.stderr.on('data', (d) => (errOut += d));
  const dashboard = await poll(
    'the Dashboard line',
    () => {
      if (exited) throw new Error(`snag exited early:\n${out}\n${errOut}`);
      const m = /^Dashboard: (\S+)$/m.exec(out);
      return m && new URL(m[1]);
    },
    15000,
  );
  assert(dashboard.host === `127.0.0.1:${apiPort}` && dashboard.pathname === '/auth', `Dashboard URL ${dashboard}`);

  await verifyChain(localPort, 'localhost', rootPEM);
  await verifyChain(ipPort, '127.0.0.1', rootPEM);
  log('both proxies serve chains that verify against root.pem');

  const browser = await chromium.launch({
    args: [`--ignore-certificate-errors-spki-list=${spki}`],
    ...(process.env.SNAG_E2E_HEADED ? { headless: false } : {}),
  });
  cleanups.push(() => browser.close());
  log(`Chromium ${browser.version()}; certificate errors waived only for chains holding the issuing CA key (sha256/${spki})`);

  const violations = [];
  // run drives one context through the sequence and returns what the
  // dashboard showed at each step.
  async function run(label, proxyOrigin, dashOrigin, sitePath = '/page') {
    const context = await browser.newContext();
    await context.exposeBinding('__snagCSP', (_src, v) => violations.push({ label, ...v }));
    await context.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__snagCSP({ directive: e.violatedDirective, blocked: e.blockedURI, source: e.sourceFile, line: e.lineNumber });
      });
    });
    const dash = await context.newPage();
    const site = await context.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    dash.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
    dash.on('pageerror', (e) => pageErrors.push(String(e)));
    // Chromium's own reasons for refusing to store or send a cookie.
    const refused = [];
    for (const p of [dash, site]) {
      const cdp = await context.newCDPSession(p);
      await cdp.send('Network.enable');
      cdp.on('Network.responseReceivedExtraInfo', (e) => {
        for (const b of e.blockedCookies || []) refused.push(`set ${b.cookieLine}: ${b.blockedReasons.join(',')}`);
      });
      cdp.on('Network.requestWillBeSentExtraInfo', (e) => {
        for (const c of e.associatedCookies || []) {
          if (c.blockedReasons.length && c.cookie.name === COOKIE) refused.push(`send ${c.cookie.domain}${c.cookie.path} ${c.cookie.secure ? 'Secure' : ''}: ${c.blockedReasons.join(',')}`);
        }
      });
    }
    // Read the whole jar by host: context.cookies(url) leaves Secure
    // cookies out for http://127.0.0.1 although Chromium sends them there.
    const jar = async (origin) =>
      (await context.cookies())
        .filter((c) => c.name === COOKIE && c.domain === new URL(origin).hostname)
        .map((c) => `${c.value === decoy ? 'decoy' : 'session'}${c.secure ? '(Secure)' : ''}`)
        .sort()
        .join('+') || 'none';
    const view = async (res) => {
      const status = res.status();
      if (status === 401) return { status, shown: 'signed out' };
      const shown = await poll('a dashboard view', async () =>
        (await dash.getByTestId('run-state').count()) ? 'signed in' : (await dash.getByTestId('session-expired').count()) ? 'session expired' : null,
      );
      return { status, shown };
    };
    const steps = [];
    const step = async (name, fn) => {
      const v = await fn();
      steps.push({ step: name, ...v, jar: await jar(dashOrigin) });
    };
    const visitSite = async () => {
      const res = await site.goto(proxyOrigin + sitePath);
      assert(res.status() === 200, `${label}: proxy answered ${res.status()}`);
      const wantDecoy = proxyOrigin.startsWith('https:') ? 'decoy(Secure)' : 'decoy';
      assert((await jar(proxyOrigin)).split('+').includes(wantDecoy), `${label}: ${wantDecoy} cookie not stored for ${proxyOrigin}: ${await jar(proxyOrigin)}`);
      return { status: res.status(), shown: 'upstream page' };
    };
    await step('visit the proxy', visitSite);
    const signIn = async () => view(await dash.goto(`${dashOrigin}/auth?t=${dashboard.searchParams.get('t')}`));
    await step('sign in', signIn);
    await step('reload', async () => view(await dash.reload()));
    await step('visit the proxy again', visitSite);
    await step('reload', async () => view(await dash.reload()));
    await step('open the Dashboard URL again', signIn);
    await step('reload', async () => view(await dash.reload()));
    await context.close();
    log(`${label}: proxy ${proxyOrigin}, dashboard ${dashOrigin}`);
    for (const s of steps) log(`  ${s.step}: HTTP ${s.status}, ${s.shown}; ${COOKIE} cookies for the dashboard: ${s.jar}`);
    log(`  cookies Chromium refused: ${refused.length ? [...new Set(refused)].join('; ') : 'none'}`);
    return { steps, consoleErrors, pageErrors };
  }

  const shown = (r) => r.steps.map((s) => s.shown).join(' / ');
  const want = 'upstream page / signed in / signed in / upstream page / signed in / signed in / signed in';

  // The advised setup: dashboard under another host name than the
  // HTTPS proxies.
  const apart = await run('separate hosts', `https://localhost:${localPort}`, `http://127.0.0.1:${apiPort}`);
  assert(shown(apart) === want, `dashboard at 127.0.0.1 with the proxy at localhost: ${shown(apart)}`);
  assert(apart.steps.every((s) => !s.jar.includes('decoy')), 'decoy cookie in the 127.0.0.1 jar');
  assert(!apart.consoleErrors.length && !apart.pageErrors.length, `dashboard errors: ${apart.consoleErrors.concat(apart.pageErrors).join('\n')}`);

  // The proxy on the dashboard's own host, both ways it can happen.
  const sameName = await run('same host name (localhost)', `https://localhost:${localPort}`, `http://localhost:${apiPort}`);
  const sameIP = await run('same host (proxy names 127.0.0.1)', `https://127.0.0.1:${ipPort}`, `http://127.0.0.1:${apiPort}`);
  // Chromium lets the plain-HTTP dashboard on localhost or 127.0.0.1
  // replace the Secure decoy, so signing in works; the next decoy
  // replaces the session cookie in turn (same name, host and path), which
  // signs the dashboard out until the Dashboard URL is opened again.
  const shared = 'upstream page / signed in / signed in / upstream page / signed out / signed in / signed in';
  // The same holds without TLS: a plaintext proxy on the dashboard's host.
  const plain = await run('plaintext proxy on the same host', `http://127.0.0.1:${plainPort}`, `http://127.0.0.1:${apiPort}`, '/plain');
  for (const r of [sameName, sameIP, plain]) assert(shown(r) === shared, `unexpected sequence on a shared host: ${shown(r)}`);

  log(`CSP violations: ${violations.length}`);
  assert(!violations.length, `CSP violations: ${JSON.stringify(violations, null, 2)}`);
  log('PASS');
}

main()
  .then(() => cleanup())
  .then(() => process.exit(0))
  .catch(async (e) => {
    console.error('[e2e securecookie] FAIL:', e && e.stack ? e.stack : e);
    await cleanup();
    process.exit(1);
  });

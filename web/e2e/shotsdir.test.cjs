// Unit test for shotsdir.cjs: run with "node --test web/e2e/shotsdir.test.cjs".
// It needs no browser and no snag binary. The integration suite runs it
// (TestE2EShotsDir in test/integration).
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { shotsDir } = require('./shotsdir.cjs');

// withTmpdir points os.tmpdir() at a fresh private directory that stands
// in for a shared /tmp.
function withTmpdir(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'shotsdir-test-')));
  const shared = path.join(root, 'sharedtmp');
  fs.mkdirSync(shared);
  fs.chmodSync(shared, 0o1777);
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = shared;
  t.after(() => {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    fs.rmSync(root, { recursive: true, force: true });
  });
  assert.strictEqual(os.tmpdir(), shared);
  return { root, shared };
}

test('default directory is fresh and private, not a planted shared one', (t) => {
  const { root, shared } = withTmpdir(t);
  // Another local user pre-creates the old fixed directory, world
  // writable, with a link from a screenshot name to a victim file.
  const planted = path.join(shared, 'snag-e2e-shots');
  fs.mkdirSync(planted);
  fs.chmodSync(planted, 0o777);
  const victim = path.join(root, 'victim.txt');
  fs.writeFileSync(victim, 'important');
  fs.symlinkSync(victim, path.join(planted, 'ui-rules.png'));

  const dir = shotsDir({});
  assert.notStrictEqual(path.resolve(dir), planted, 'reused the predictable shared directory');
  assert.strictEqual(path.dirname(path.resolve(dir)), shared);
  const st = fs.lstatSync(dir);
  assert.ok(st.isDirectory() && !st.isSymbolicLink());
  assert.strictEqual(st.mode & 0o077, 0, `mode ${(st.mode & 0o777).toString(8)} is open to others`);
  if (typeof process.getuid === 'function') assert.strictEqual(st.uid, process.getuid());
  assert.deepStrictEqual(fs.readdirSync(dir), []);

  fs.writeFileSync(path.join(dir, 'ui-rules.png'), 'PNG');
  assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'important');
  assert.deepStrictEqual(fs.readdirSync(planted), ['ui-rules.png']);

  // A second run gets its own directory too.
  const again = shotsDir({});
  assert.notStrictEqual(again, dir);
});

test('SNAG_E2E_SHOTS is used as given and created when missing', (t) => {
  const { root } = withTmpdir(t);
  const want = path.join(root, 'my', 'shots');
  assert.strictEqual(shotsDir({ SNAG_E2E_SHOTS: want }), want);
  assert.ok(fs.statSync(want).isDirectory());
  // An existing directory is accepted.
  assert.strictEqual(shotsDir({ SNAG_E2E_SHOTS: want }), want);
});

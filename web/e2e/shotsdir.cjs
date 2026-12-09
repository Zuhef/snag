// Picks the directory the e2e test writes its screenshots to.
//
// SNAG_E2E_SHOTS, when set, is used as given (created if missing). Without
// it every run gets a fresh directory made by mkdtemp (mode 0700) in the
// temp directory. A fixed name such as $TMPDIR/snag-e2e-shots would be
// unsafe in a shared /tmp: another local user could create it first and
// plant symlinks named like the screenshots, so that writing them
// overwrites the victim's files, and could read every screenshot. The
// directory is kept after the run so the screenshots can be looked at.
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function shotsDir(env = process.env) {
  if (env.SNAG_E2E_SHOTS) {
    fs.mkdirSync(env.SNAG_E2E_SHOTS, { recursive: true });
    return env.SNAG_E2E_SHOTS;
  }
  return fs.mkdtempSync(path.join(os.tmpdir(), 'snag-e2e-shots-'));
}

module.exports = { shotsDir };

// node-postgres driver check through the snag Postgres relay.
//
// The relay must be configured to fail every statement containing
// "snag_inject" with SQLSTATE 40001, and every second execution (per
// connection) of a statement containing "snag_every2".
//
// Connection settings come from SNAG_PG_HOST, SNAG_PG_PORT, SNAG_PG_USER,
// SNAG_PG_PASSWORD and SNAG_PG_DB. SNAG_PG_PARAMS, a URL query string, adds
// connection-string parameters (sslmode, sslrootcert, sslcert, sslkey,
// sslnegotiation, uselibpqcompat) and enableChannelBinding=true. With
// SNAG_PG_CHECK=login the script only logs in and runs SELECT 1. Both are
// set by the TLS driver test; leave them unset when running the plaintext
// checks. Exits 0 when every check passes.

import pg from "pg";

const TABLE = "snag_drv_node";

function config() {
  const c = {
    host: process.env.SNAG_PG_HOST,
    port: Number(process.env.SNAG_PG_PORT),
    user: process.env.SNAG_PG_USER,
    password: process.env.SNAG_PG_PASSWORD,
    database: process.env.SNAG_PG_DB,
    ssl: false,
    connectionTimeoutMillis: 10000,
    statement_timeout: 20000,
    query_timeout: 30000,
  };
  const extra = new URLSearchParams(process.env.SNAG_PG_PARAMS ?? "");
  if (extra.size === 0) return c;
  c.enableChannelBinding = extra.get("enableChannelBinding") === "true";
  extra.delete("enableChannelBinding");
  // The connection string's settings replace host, port, user, password,
  // database and ssl above, as they do for applications that use one.
  delete c.ssl;
  c.connectionString = `postgresql://${encodeURIComponent(c.user)}:${encodeURIComponent(c.password)}@${c.host}:${c.port}/${encodeURIComponent(c.database)}?${extra}`;
  return c;
}

function assert(cond, what) {
  if (!cond) throw new Error(what);
}

async function expectSQLState(promise, code, what) {
  try {
    await promise;
  } catch (e) {
    if (e.code !== code) throw new Error(`${what}: want SQLSTATE ${code}, got ${e.code}: ${e.message}`);
    return;
  }
  throw new Error(`${what}: want SQLSTATE ${code}, got success`);
}

async function scalar(client, text, values) {
  const r = await client.query({ text, values, rowMode: "array" });
  return Number(r.rows[0][0]);
}

// Simple protocol: no parameters. Extended protocol: with parameters.
const modes = [
  { name: "simple", q: (c, sql) => scalar(c, sql) },
  { name: "extended", q: (c, sql) => scalar(c, `${sql} LIMIT $1`, [1]) },
];

async function checkMode(mode) {
  const c = new pg.Client(config());
  await c.connect();
  try {
    const { name, q } = mode;
    for (let i = 0; i < 3; i++) {
      assert((await q(c, "SELECT 1")) === 1, `${name}: before`);
      await expectSQLState(q(c, "SELECT 1 AS snag_inject"), "40001", `${name}: outside tx`);
      assert((await q(c, "SELECT 2")) === 2, `${name}: after`);
    }

    // Inside a transaction: insert, injected error, rollback.
    await c.query(`TRUNCATE ${TABLE}`);
    await c.query("BEGIN");
    await c.query(`INSERT INTO ${TABLE} VALUES ($1)`, [1]);
    await expectSQLState(q(c, "SELECT 1 AS snag_inject"), "40001", `${name}: in tx`);
    await expectSQLState(q(c, "SELECT 1"), "25P02", `${name}: server in failed tx`);
    await c.query("ROLLBACK");
    assert((await scalar(c, `SELECT count(*) FROM ${TABLE}`)) === 0, `${name}: row survived rollback`);

    // Injected error, then COMMIT: the server answers ROLLBACK.
    await c.query("BEGIN");
    await c.query(`INSERT INTO ${TABLE} VALUES ($1)`, [2]);
    await expectSQLState(q(c, "SELECT 1 AS snag_inject"), "40001", `${name}: in tx 2`);
    const commit = await c.query("COMMIT");
    assert(commit.command === "ROLLBACK", `${name}: commit answered ${commit.command}`);
    assert((await scalar(c, `SELECT count(*) FROM ${TABLE}`)) === 0, `${name}: row survived failed commit`);

    // The next transaction works.
    await c.query("BEGIN");
    await c.query(`INSERT INTO ${TABLE} VALUES ($1)`, [3]);
    await c.query("COMMIT");
    assert((await scalar(c, `SELECT sum(v) FROM ${TABLE}`)) === 3, `${name}: next tx`);
  } finally {
    await c.end();
  }
}

// Named prepared statements are parsed once per connection and reused;
// every second execution fails.
async function checkPrepared() {
  const c = new pg.Client(config());
  await c.connect();
  try {
    for (let i = 1; i <= 6; i++) {
      const p = c.query({ name: "snag_every2_stmt", text: "SELECT $1::int AS snag_every2", values: [i], rowMode: "array" });
      if (i % 2 === 0) {
        await expectSQLState(p, "40001", `prepared exec ${i}`);
      } else {
        const r = await p;
        assert(Number(r.rows[0][0]) === i, `prepared exec ${i}`);
      }
    }
    assert((await scalar(c, "SELECT 5")) === 5, "after prepared");
  } finally {
    await c.end();
  }
}

async function main() {
  if (process.env.SNAG_PG_CHECK === "login") {
    const c = new pg.Client(config());
    await c.connect();
    try {
      assert((await scalar(c, "SELECT 1")) === 1, "login: SELECT 1");
    } finally {
      await c.end();
    }
    console.log("node-postgres login OK");
    return;
  }
  const setup = new pg.Client(config());
  await setup.connect();
  await setup.query(`CREATE TABLE IF NOT EXISTS ${TABLE} (v int)`);
  try {
    for (const m of modes) await checkMode(m);
    await checkPrepared();
  } finally {
    await setup.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await setup.end();
  }
  console.log("node-postgres OK");
}

main().catch((e) => {
  console.error("FAIL:", e.message);
  process.exit(1);
});

"""psycopg 3 driver check through the snag Postgres relay.

The relay must be configured to fail every statement containing
"snag_inject" with SQLSTATE 40001, and every second execution (per
connection) of a statement containing "snag_every2".

Connection settings come from SNAG_PG_HOST, SNAG_PG_PORT, SNAG_PG_USER,
SNAG_PG_PASSWORD and SNAG_PG_DB; SNAG_PG_PARAMS adds or overrides libpq
parameters (for example sslmode=require&channel_binding=disable), written
as a URL query string. With SNAG_PG_CHECK=login the script only logs in
and runs SELECT 1. Both are set by the TLS driver test; leave them unset
when running the plaintext checks. Exits 0 when every check passes.
"""

import os
import sys
from urllib.parse import parse_qsl

import psycopg
from psycopg import ClientCursor

TABLE = "snag_drv_python"


def conninfo():
    params = dict(
        host=os.environ["SNAG_PG_HOST"],
        port=os.environ["SNAG_PG_PORT"],
        user=os.environ["SNAG_PG_USER"],
        password=os.environ["SNAG_PG_PASSWORD"],
        dbname=os.environ["SNAG_PG_DB"],
        sslmode="disable",
        connect_timeout="10",
        options="-c statement_timeout=20000",
    )
    params.update(parse_qsl(os.environ.get("SNAG_PG_PARAMS", "")))
    return psycopg.conninfo.make_conninfo(**params)


def expect_sqlstate(fn, code, what):
    try:
        fn()
    except psycopg.Error as e:
        if e.sqlstate != code:
            raise AssertionError(f"{what}: want SQLSTATE {code}, got {e.sqlstate}: {e}")
        return
    raise AssertionError(f"{what}: want SQLSTATE {code}, got success")


def scalar(conn, sql, params=None, cursor_factory=None):
    cur = conn.cursor() if cursor_factory is None else cursor_factory(conn)
    with cur:
        cur.execute(sql, params)
        return cur.fetchone()[0]


def check_mode(name, cursor_factory):
    """Runs the checks with one protocol mode.

    cursor_factory: None for the default server-side binding cursor
    (extended protocol), ClientCursor for the simple query protocol.
    """
    with psycopg.connect(conninfo(), autocommit=True) as conn:
        q = lambda sql, p=None: scalar(conn, sql, p, cursor_factory)  # noqa: E731

        # Outside a transaction: error, then the same connection works.
        for i in range(3):
            assert q("SELECT %s::int + 1", (i,)) == i + 1, f"{name}: before"
            expect_sqlstate(lambda: q("SELECT 1 AS snag_inject"), "40001", f"{name}: no params")
            expect_sqlstate(lambda: q("SELECT %s::int AS snag_inject", (i,)), "40001", f"{name}: params")
            assert q("SELECT 2") == 2, f"{name}: after"
            assert conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE

        # Inside a transaction: insert, injected error, rollback.
        cur = conn.cursor() if cursor_factory is None else cursor_factory(conn)
        cur.execute(f"TRUNCATE {TABLE}")
        cur.execute("BEGIN")
        cur.execute(f"INSERT INTO {TABLE} VALUES (%s)", (1,))
        expect_sqlstate(lambda: cur.execute("SELECT %s::int AS snag_inject", (1,)), "40001", f"{name}: in tx")
        assert conn.info.transaction_status == psycopg.pq.TransactionStatus.INERROR, f"{name}: tx status"
        expect_sqlstate(lambda: cur.execute("SELECT 1"), "25P02", f"{name}: server in failed tx")
        cur.execute("ROLLBACK")
        assert q(f"SELECT count(*) FROM {TABLE}") == 0, f"{name}: row survived rollback"

        # Injected error then COMMIT: the server reports ROLLBACK.
        cur.execute("BEGIN")
        cur.execute(f"INSERT INTO {TABLE} VALUES (%s)", (2,))
        expect_sqlstate(lambda: cur.execute("SELECT 1 AS snag_inject"), "40001", f"{name}: in tx 2")
        cur.execute("COMMIT")
        assert cur.statusmessage == "ROLLBACK", f"{name}: commit status {cur.statusmessage}"
        assert q(f"SELECT count(*) FROM {TABLE}") == 0, f"{name}: row survived failed commit"

        # The next transaction works.
        cur.execute("BEGIN")
        cur.execute(f"INSERT INTO {TABLE} VALUES (%s)", (3,))
        cur.execute("COMMIT")
        assert q(f"SELECT sum(v) FROM {TABLE}") == 3, f"{name}: next tx"
        cur.close()

        # psycopg's transaction context manager.
        try:
            with conn.transaction():
                conn.execute(f"INSERT INTO {TABLE} VALUES (4)")
                conn.execute("SELECT 1 AS snag_inject")
            raise AssertionError(f"{name}: transaction block did not fail")
        except psycopg.errors.SerializationFailure:
            pass
        assert q(f"SELECT sum(v) FROM {TABLE}") == 3, f"{name}: tx block rolled back"


def check_prepared():
    """Server-side prepared statements: every second execution fails."""
    with psycopg.connect(conninfo(), autocommit=True) as conn:
        for i in range(1, 7):
            def run():
                return conn.execute("SELECT %s::int AS snag_every2", (i,), prepare=True).fetchone()[0]

            if i % 2 == 0:
                expect_sqlstate(run, "40001", f"prepared exec {i}")
            else:
                assert run() == i, f"prepared exec {i}"
        assert conn.execute("SELECT 5").fetchone()[0] == 5


def main():
    if os.environ.get("SNAG_PG_CHECK") == "login":
        with psycopg.connect(conninfo(), autocommit=True) as conn:
            assert conn.execute("SELECT 1").fetchone()[0] == 1, "login: SELECT 1"
        print("python psycopg", psycopg.__version__, "libpq", psycopg.pq.version(), "login OK")
        return
    with psycopg.connect(conninfo(), autocommit=True) as conn:
        conn.execute(f"CREATE TABLE IF NOT EXISTS {TABLE} (v int)")
    try:
        check_mode("extended", None)
        check_mode("simple", ClientCursor)
        check_prepared()
    finally:
        with psycopg.connect(conninfo(), autocommit=True) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {TABLE}")
    print("python psycopg", psycopg.__version__, "OK")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print("FAIL:", e, file=sys.stderr)
        sys.exit(1)

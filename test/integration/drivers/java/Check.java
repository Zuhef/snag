// pgJDBC driver check through the snag Postgres relay.
//
// The relay must be configured to fail every statement containing
// "snag_inject" with SQLSTATE 40001, and every second execution (per
// connection) of a statement containing "snag_every2".
//
// Connection settings come from SNAG_PG_HOST, SNAG_PG_PORT, SNAG_PG_USER,
// SNAG_PG_PASSWORD and SNAG_PG_DB. SNAG_PG_PARAMS, a URL query string,
// is appended to the JDBC URL, whose parameters override the properties
// set below (for example ssl=true&sslmode=verify-full&sslrootcert=FILE).
// With SNAG_PG_CHECK=login the program only logs in and runs SELECT 1.
// Both are set by the TLS driver test; leave them unset when running the
// plaintext checks. Exits 0 when every check passes.

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

public class Check {
    static final String TABLE = "snag_drv_java";

    interface SQLAction {
        void run() throws SQLException;
    }

    static Connection connect(String queryMode) throws SQLException {
        String url = "jdbc:postgresql://" + System.getenv("SNAG_PG_HOST") + ":" + System.getenv("SNAG_PG_PORT")
                + "/" + System.getenv("SNAG_PG_DB");
        String extra = System.getenv("SNAG_PG_PARAMS");
        if (extra != null && !extra.isEmpty()) {
            url += "?" + extra;
        }
        Properties p = new Properties();
        p.setProperty("user", System.getenv("SNAG_PG_USER"));
        p.setProperty("password", System.getenv("SNAG_PG_PASSWORD"));
        p.setProperty("sslmode", "disable");
        p.setProperty("connectTimeout", "10");
        p.setProperty("socketTimeout", "30");
        p.setProperty("options", "-c statement_timeout=20000");
        p.setProperty("preferQueryMode", queryMode);
        // Switch to named server-side statements early so the cached
        // statement path is exercised.
        p.setProperty("prepareThreshold", "2");
        return DriverManager.getConnection(url, p);
    }

    static void check(boolean cond, String what) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    static void expectSQLState(SQLAction a, String code, String what) {
        try {
            a.run();
        } catch (SQLException e) {
            if (!code.equals(e.getSQLState())) {
                throw new AssertionError(what + ": want SQLSTATE " + code + ", got " + e.getSQLState() + ": " + e.getMessage());
            }
            return;
        }
        throw new AssertionError(what + ": want SQLSTATE " + code + ", got success");
    }

    static long scalar(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            check(rs.next(), "no row for " + sql);
            return rs.getLong(1);
        }
    }

    static long scalarParam(Connection c, String sql, int v) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, v);
            try (ResultSet rs = ps.executeQuery()) {
                check(rs.next(), "no row for " + sql);
                return rs.getLong(1);
            }
        }
    }

    static void checkMode(String mode) throws SQLException {
        try (Connection c = connect(mode)) {
            for (int i = 0; i < 3; i++) {
                final int n = i;
                check(scalar(c, "SELECT 1") == 1, mode + ": before");
                expectSQLState(() -> scalar(c, "SELECT 1 AS snag_inject"), "40001", mode + ": statement");
                expectSQLState(() -> scalarParam(c, "SELECT ?::int AS snag_inject", n), "40001", mode + ": prepared");
                check(scalar(c, "SELECT 2") == 2, mode + ": after");
            }

            // Inside a transaction: insert, injected error, rollback.
            try (Statement st = c.createStatement()) {
                st.execute("TRUNCATE " + TABLE);
            }
            c.setAutoCommit(false);
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + TABLE + " VALUES (?)")) {
                ps.setInt(1, 1);
                ps.executeUpdate();
            }
            expectSQLState(() -> scalarParam(c, "SELECT ?::int AS snag_inject", 1), "40001", mode + ": in tx");
            expectSQLState(() -> scalar(c, "SELECT 1"), "25P02", mode + ": server in failed tx");
            c.rollback();
            check(scalar(c, "SELECT count(*) FROM " + TABLE) == 0, mode + ": row survived rollback");
            c.commit();

            // Injected error, then commit: the server rolls back and the
            // driver reports it.
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + TABLE + " VALUES (?)")) {
                ps.setInt(1, 2);
                ps.executeUpdate();
            }
            expectSQLState(() -> scalar(c, "SELECT 1 AS snag_inject"), "40001", mode + ": in tx 2");
            try {
                c.commit();
                // Older drivers commit silently; the server state is what matters.
            } catch (SQLException e) {
                check("40P02".equals(e.getSQLState()) || "25P02".equals(e.getSQLState()),
                        mode + ": commit failed with " + e.getSQLState());
            }
            check(scalar(c, "SELECT count(*) FROM " + TABLE) == 0, mode + ": row survived failed commit");
            c.commit();

            // The next transaction works.
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + TABLE + " VALUES (?)")) {
                ps.setInt(1, 3);
                ps.executeUpdate();
            }
            c.commit();

            // The injected statement is the first one of a transaction, so
            // the driver's BEGIN travels in the same pipeline segment.
            expectSQLState(() -> scalar(c, "SELECT 1 AS snag_inject"), "40001", mode + ": first in tx");
            expectSQLState(() -> scalar(c, "SELECT 1"), "25P02", mode + ": first in tx, server failed");
            c.rollback();
            c.setAutoCommit(true);
            check(scalar(c, "SELECT sum(v) FROM " + TABLE) == 3, mode + ": next tx");

            // A reused server-side prepared statement: every second
            // execution fails.
            try (PreparedStatement ps = c.prepareStatement("SELECT ?::int AS snag_every2")) {
                for (int i = 1; i <= 6; i++) {
                    final int n = i;
                    SQLAction run = () -> {
                        ps.setInt(1, n);
                        try (ResultSet rs = ps.executeQuery()) {
                            check(rs.next() && rs.getInt(1) == n, mode + ": prepared value " + n);
                        }
                    };
                    if (i % 2 == 0) {
                        expectSQLState(run, "40001", mode + ": prepared exec " + i);
                    } else {
                        run.run();
                    }
                }
            }
            check(scalar(c, "SELECT 5") == 5, mode + ": after prepared");
        }
    }

    public static void main(String[] args) throws Exception {
        if ("login".equals(System.getenv("SNAG_PG_CHECK"))) {
            try (Connection c = connect("extended")) {
                check(scalar(c, "SELECT 1") == 1, "login: SELECT 1");
            }
            System.out.println("pgjdbc " + org.postgresql.util.DriverInfo.DRIVER_VERSION + " login OK");
            return;
        }
        try (Connection c = connect("extended"); Statement st = c.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS " + TABLE + " (v int)");
        }
        try {
            checkMode("extended");
            checkMode("simple");
        } catch (AssertionError e) {
            System.err.println("FAIL: " + e.getMessage());
            System.exit(1);
        } finally {
            try (Connection c = connect("extended"); Statement st = c.createStatement()) {
                st.execute("DROP TABLE IF EXISTS " + TABLE);
            }
        }
        System.out.println("pgjdbc OK");
    }
}

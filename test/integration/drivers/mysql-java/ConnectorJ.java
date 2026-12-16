// MySQL Connector/J and MariaDB Connector/J checks through the snag MySQL
// relay.
//
// Usage: java ConnectorJ <properties file> <case>. The properties file
// (mode 0600) holds scheme (mysql or mariadb: the JDBC URL scheme, which
// picks the driver), host, port, user, password and database; the
// password is never put on a command line or in the URL. Both drivers
// prepare on the server (useServerPrepStmts=true); MariaDB Connector/J
// keeps its default pipelining. The relay in front of the server applies
// the faults each case expects:
//
//   pass       none
//   rollback   1213/40001 with rollback on statements containing "snag_inject"
//   retry      1213/40001 with rollback on the first two executions of
//              statements containing "snag_retry"
//   terminate  the connection is closed at statements containing "snag_kill"
//   batch      1062/23000 on the second and fourth executions of statements
//              containing "snag_batch"
//   sha2       none; the account uses caching_sha2_password and has never
//              logged in (MySQL Connector/J only)
//   tls        none; the relay terminates client TLS with a certificate
//              for 127.0.0.1 issued by the root in the file named by the
//              properties ca (PEM, for MariaDB Connector/J) and truststore
//              (PKCS12 with password truststorepass, for MySQL Connector/J).
//              With MySQL Connector/J on mysqld the account uses
//              caching_sha2_password and has never logged in.
//
// The table snag_cj (k INT PRIMARY KEY, v VARCHAR(32)) exists and is empty.
// Exits 0 when every check passes.

import java.io.FileInputStream;
import java.io.IOException;
import java.sql.BatchUpdateException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.Properties;

public class ConnectorJ {
    static Properties conf = new Properties();

    static Connection connect(String... extra) throws SQLException {
        String url = "jdbc:" + conf.getProperty("scheme") + "://" + conf.getProperty("host") + ":" + conf.getProperty("port") + "/"
                + conf.getProperty("database");
        Properties p = new Properties();
        p.setProperty("user", conf.getProperty("user"));
        p.setProperty("password", conf.getProperty("password"));
        p.setProperty("connectTimeout", "10000");
        p.setProperty("socketTimeout", "30000");
        p.setProperty("useServerPrepStmts", "true");
        if (conf.getProperty("scheme").equals("mariadb")) {
            // MariaDB Connector/J asks for TLS by default; the relay offers none.
            p.setProperty("sslMode", "disable");
        }
        for (int i = 0; i < extra.length; i += 2) {
            p.setProperty(extra[i], extra[i + 1]);
        }
        return DriverManager.getConnection(url, p);
    }

    static void check(boolean cond, String what) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    static String scalar(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            check(rs.next(), "no row for " + sql);
            return rs.getString(1);
        }
    }

    static void insert(PreparedStatement ps, int k, String v) throws SQLException {
        ps.setInt(1, k);
        ps.setString(2, v);
        check(ps.executeUpdate() == 1, "insert " + k);
    }

    static void pass() throws SQLException {
        try (Connection c = connect()) {
            System.out.println("driver " + c.getMetaData().getDriverName() + " " + c.getMetaData().getDriverVersion());
            System.out.println("server " + c.getMetaData().getDatabaseProductVersion());
            try (PreparedStatement ins = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, ?)")) {
                for (int k = 1; k <= 3; k++) {
                    insert(ins, k, "v" + k);
                }
            }
            try (PreparedStatement sel = c.prepareStatement("SELECT v FROM snag_cj WHERE k = ?")) {
                sel.setInt(1, 2);
                try (ResultSet rs = sel.executeQuery()) {
                    check(rs.next() && rs.getString(1).equals("v2"), "select k = 2");
                    check(!rs.next(), "one row for k = 2");
                }
            }
            System.out.println("pass ok");
        }
    }

    static void rollback() throws SQLException {
        try (Connection c = connect()) {
            c.setAutoCommit(false);
            try (PreparedStatement ins = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, ?)");
                    PreparedStatement upd = c.prepareStatement("UPDATE snag_cj SET v = 'x' WHERE k = ? /* snag_inject */")) {
                insert(ins, 10, "a");
                upd.setInt(1, 10);
                try {
                    upd.executeUpdate();
                    throw new AssertionError("injected deadlock: got success");
                } catch (SQLException e) {
                    System.out.println("injected: " + e.getErrorCode() + " " + e.getSQLState() + " " + e.getMessage());
                    check(e.getErrorCode() == 1213, "errorCode " + e.getErrorCode());
                    check("40001".equals(e.getSQLState()), "SQLState " + e.getSQLState());
                }
                // The relay rolled the transaction back: its own row is gone,
                // and the commit below must not bring it back.
                check(scalar(c, "SELECT COUNT(*) FROM snag_cj WHERE k = 10").equals("0"), "row 10 survived the rollback");
                insert(ins, 11, "b");
                c.commit();
            }
            System.out.println("rollback ok");
        }
    }

    static void retry() throws SQLException {
        try (Connection c = connect()) {
            c.setAutoCommit(false);
            try (PreparedStatement ins = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, ?)");
                    PreparedStatement upd = c.prepareStatement("UPDATE snag_cj SET v = ? WHERE k = ? /* snag_retry */")) {
                int attempt = 0;
                while (true) {
                    attempt++;
                    check(attempt <= 5, "no success after 5 attempts");
                    try {
                        insert(ins, 20, "try" + attempt);
                        upd.setString(1, "done" + attempt);
                        upd.setInt(2, 20);
                        check(upd.executeUpdate() == 1, "update k = 20");
                        c.commit();
                        break;
                    } catch (SQLException e) {
                        if (e.getErrorCode() != 1213 || !"40001".equals(e.getSQLState())) {
                            throw e;
                        }
                        System.out.println("attempt " + attempt + ": " + e.getErrorCode() + " " + e.getSQLState());
                        c.rollback();
                    }
                }
                System.out.println("retry ok after " + attempt + " attempts");
                check(attempt == 3, "want success on attempt 3, got " + attempt);
            }
        }
    }

    static void terminate() throws SQLException {
        try (Connection c = connect()) {
            try (PreparedStatement kill = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, 'snag_kill')")) {
                kill.setInt(1, 30);
                kill.executeUpdate();
                throw new AssertionError("terminate: got success");
            } catch (SQLException e) {
                System.out.println("terminated: " + e.getClass().getName() + " " + e.getSQLState());
                check(e instanceof java.sql.SQLRecoverableException || e instanceof java.sql.SQLNonTransientConnectionException,
                        "not a connection exception: " + e);
                check(e.getSQLState() != null && e.getSQLState().startsWith("08"), "SQLState " + e.getSQLState());
            }
            check(c.isClosed() || !c.isValid(5), "the terminated connection still looks usable");
        }
        try (Connection c = connect();
                PreparedStatement ins = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, ?)")) {
            insert(ins, 31, "after");
        }
        System.out.println("terminate ok");
    }

    static void batch() throws SQLException {
        try (Connection c = connect();
                PreparedStatement ins = c.prepareStatement("INSERT INTO snag_cj (k, v) VALUES (?, 'snag_batch')")) {
            for (int k = 40; k <= 45; k++) {
                ins.setInt(1, k);
                ins.addBatch();
            }
            try {
                ins.executeBatch();
                throw new AssertionError("batch with injected errors: got success");
            } catch (BatchUpdateException e) {
                System.out.println("batch: " + e.getErrorCode() + " " + e.getSQLState() + " counts "
                        + Arrays.toString(e.getUpdateCounts()));
                for (SQLException n = e.getNextException(); n != null; n = n.getNextException()) {
                    System.out.println("next: " + n.getErrorCode() + " " + n.getSQLState() + " " + n.getMessage());
                }
                check(e.getErrorCode() == 1062 && "23000".equals(e.getSQLState()), "batch error " + e);
                // MariaDB Connector/J pipelines the batch as separate executes
                // (the relay offers no bulk capability) and marks every
                // statement failed when one fails, although the others were
                // applied. Against the server directly its bulk batch writes
                // no row at all.
                String want = conf.getProperty("scheme").equals("mysql") ? "[1, -3, 1, -3, 1, 1]" : "[-3, -3, -3, -3, -3, -3]";
                check(Arrays.toString(e.getUpdateCounts()).equals(want), "update counts, want " + want);
            }
            // The connection is still in step with the server.
            check(scalar(c, "SELECT GROUP_CONCAT(k ORDER BY k) FROM snag_cj").equals("40,42,44,45"), "rows after the batch");
            ins.setInt(1, 46);
            check(ins.executeUpdate() == 1, "insert after the batch");
        }
        System.out.println("batch ok");
    }

    static void sha2() throws SQLException {
        // The account has never logged in, so the server's cache is cold
        // and it asks for full authentication, which over plaintext needs
        // its RSA public key.
        try (Connection c = connect()) {
            throw new AssertionError("cold login without allowPublicKeyRetrieval: got success");
        } catch (SQLException e) {
            System.out.println("cold, no key retrieval: " + e.getMessage());
            check(e.getMessage().contains("Public Key Retrieval is not allowed"), "unexpected error: " + e);
        }
        try (Connection c = connect("allowPublicKeyRetrieval", "true")) {
            System.out.println("cold, key retrieval: " + scalar(c, "SELECT CURRENT_USER()"));
        }
        try (Connection c = connect()) {
            System.out.println("warm, no key retrieval: " + scalar(c, "SELECT CURRENT_USER()"));
        }
        System.out.println("sha2 ok");
    }

    static void tls() throws SQLException {
        boolean mysql = conf.getProperty("scheme").equals("mysql");
        String[] verify = mysql
                ? new String[] {"sslMode", "VERIFY_IDENTITY", "trustCertificateKeyStoreUrl", "file:" + conf.getProperty("truststore"),
                        "trustCertificateKeyStoreType", "PKCS12", "trustCertificateKeyStorePassword", conf.getProperty("truststorepass")}
                : new String[] {"sslMode", "verify-full", "serverSslCert", conf.getProperty("ca")};
        // Without the root the driver refuses the certificate.
        try (Connection c = connect("sslMode", mysql ? "VERIFY_CA" : "verify-ca")) {
            throw new AssertionError("TLS without the root: got success");
        } catch (SQLException e) {
            System.out.println("untrusted: " + e.getClass().getName() + ": " + e.getMessage());
        }
        try (Connection c = connect(verify)) {
            System.out.println("tls: " + scalar(c, "SELECT CURRENT_USER()"));
            try (PreparedStatement sel = c.prepareStatement("SELECT ? + 1")) {
                sel.setInt(1, 41);
                try (ResultSet rs = sel.executeQuery()) {
                    check(rs.next() && rs.getInt(1) == 42, "prepared select over TLS");
                }
            }
        }
        System.out.println("tls ok");
    }

    public static void main(String[] args) throws IOException, SQLException {
        try (FileInputStream in = new FileInputStream(args[0])) {
            conf.load(in);
        }
        String pw = conf.getProperty("password");
        for (String v : System.getenv().values()) {
            check(pw.isEmpty() || !v.contains(pw), "the password is in this program's environment");
        }
        switch (args[1]) {
            case "pass" -> pass();
            case "rollback" -> rollback();
            case "retry" -> retry();
            case "terminate" -> terminate();
            case "batch" -> batch();
            case "sha2" -> sha2();
            case "tls" -> tls();
            default -> throw new IllegalArgumentException("unknown case " + args[1]);
        }
    }
}

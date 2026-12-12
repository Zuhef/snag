package mysql

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// clientConfig writes a mysql client option file for the server named by
// the DSN in env and returns its path; it skips the test when env is unset.
func clientConfig(t *testing.T, env, server string) string {
	t.Helper()
	raw := os.Getenv(env)
	if raw == "" {
		t.Skipf("%s not set; run scripts/%s-test-server.sh start", env, server)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "mysql" || u.Host == "" {
		t.Fatalf("%s must be mysql://user:password@host:port/", env)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	pass, _ := u.User.Password()
	// The password reaches the client only through a 0600 option file.
	cnf := filepath.Join(t.TempDir(), "client.cnf")
	body := "[client]\nuser=" + u.User.Username() + "\npassword=\"" + pass + "\"\nhost=" + host + "\nport=" + port + "\nprotocol=TCP\nget-server-public-key\n"
	if err := os.WriteFile(cnf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cnf
}

// runClient feeds script to the mysql client, which goes on after errors,
// and returns its output and error messages.
func runClient(t *testing.T, cnf, script string) (out, errs string) {
	t.Helper()
	cmd := exec.Command("mysql", "--defaults-file="+cnf, "--force", "-N", "-B")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	o, err := cmd.Output()
	if err != nil && len(o) == 0 {
		t.Fatalf("mysql client: %v %s", err, stderr.Bytes())
	}
	return string(o), stderr.String()
}

// TestLiveDigestOracle uses the server's own lexer as an independent check:
// mysqld's STATEMENT_DIGEST_TEXT() replaces literals with ?, so wherever
// its digest drops MARKER, MARKER was a literal and our output must not
// show it either. It runs against the mysqld named by SNAG_TEST_MYSQL_DSN
// (scripts/mysql-test-server.sh start) under three session sql_modes and
// under SET NAMES swe7, and skips without it.
func TestLiveDigestOracle(t *testing.T) {
	cnf := clientConfig(t, "SNAG_TEST_MYSQL_DSN", "mysql")

	const d, n, a, s = 1, 2, 4, 8 // the sessions under which a row must parse
	corpus := []struct {
		sql   string
		parse int
	}{
		{`SELECT 'MARKER'`, d | n | a},
		{`SELECT "MARKER"`, d | n | a},
		{`SELECT 'a''MARKER'`, d | n | a},
		{`SELECT "a""MARKER"`, d | n | a},
		{`SELECT 'a' 'MARKER'`, d | n | a},
		{`SELECT 'a\'MARKER'`, d | a},
		{`SELECT 'a\', 'MARKER'`, n},
		{`SELECT "a\", 'MARKER'`, n | a},
		{`SELECT 'a\\', 'MARKER'`, d | n | a},
		{`SELECT _utf8mb4'MARKER'`, d | n | a},
		{`SELECT _binary 'MARKER'`, d | n | a},
		{`SELECT N'MARKER'`, d | n | a},
		{`SELECT @'MARKER'`, d | n | a},
		{"SELECT `M1`, 'MARKER'", d | n | a},
		{`SELECT 1 FROM DUAL WHERE X'4d' = 'MARKER'`, d | n | a},
		{`SELECT /* 'a*/ 'MARKER'`, d | n | a},
		{`SELECT 1 /*key='MARKER'*/`, d | n | a},
		{`SELECT /*! 'a*/MARKER' */`, d | n | a},
		{`SELECT /*!80000 'MARKER' */`, d | n | a},
		{`SELECT /*! 1 /* x */ , 'MARKER' */`, d | n | a},
		{`SELECT /*!99999 /* */ ' */ 'MARKER', ' '`, d | n | a},
		{`SELECT /*!99999 # */ 'MARKER', ' '`, d | n | a},
		{`SELECT /*+ /* */ 'MARKER', ' '`, d | n | a},
		{`SELECT 1 /*!/*/ , ' */ , ' MARKER ' */`, d | n | a},
		{`SELECT /*+ SET_VAR(sort_buffer_size = 16) */ 'MARKER'`, d | n | a},
		{"SELECT 1 # x\r, 'MARKER'", d | n | a},
		{"SELECT 1 #\n, 'MARKER'", d | n | a},
		{"SELECT 1 -- x\r, 'MARKER'", d | n | a},
		{"SELECT 1 --\x01, 'MARKER'", d | n | a},
		{"SELECT .5e-- 0, '\nMARKER'", d | n | a},
		{"SELECT 1.e-- 0, '\nMARKER' AS m", d | n | a},
		{"SELECT 2 /*!1.e*/* ' */ 3, 'MARKER' */", d | n | a},
		{"SELECT @a|1.e-- 0, '\nMARKER' AS m", d | n | a},
		{`SELECT @MARKER`, d | n | a | s},
		{`CREATE USER u@MARKER`, d | n | a | s},
		{"SELECT @a`, 'MARKER' AS m, 1 AS `b`", s},
		{`SELECT @a{MARKER`, s},
		{`SELECT @{MARKER`, s},
	}
	for _, mode := range []struct {
		bit     int
		set, cs string
	}{
		{d, "", "utf8mb4"},
		{n, "SET SESSION sql_mode = CONCAT(@@sql_mode, ',NO_BACKSLASH_ESCAPES');", "utf8mb4"},
		{a, "SET SESSION sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES');", "utf8mb4"},
		{s, "SET NAMES swe7;", "swe7"},
	} {
		var script strings.Builder
		script.WriteString(mode.set)
		for i, c := range corpus {
			fmt.Fprintf(&script, "SELECT %d, HEX(STATEMENT_DIGEST_TEXT(CONVERT(X'%x' USING %s)));\n", i, c.sql, mode.cs)
		}
		out, _ := runClient(t, cnf, script.String())
		digests := map[int]string{}
		for _, line := range strings.Split(out, "\n") {
			idx, h, ok := strings.Cut(line, "\t")
			i, err := strconv.Atoi(idx)
			if !ok || err != nil || h == "NULL" {
				continue
			}
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatalf("digest hex %q: %v", h, err)
			}
			digests[i] = string(b)
		}
		for i, c := range corpus {
			digest, ok := digests[i]
			if !ok {
				if c.parse&mode.bit != 0 {
					t.Errorf("mode %q: no digest for %q", mode.set, c.sql)
				}
				continue
			}
			if strings.Contains(digest, "MARKER") {
				continue
			}
			if got := Normalize(c.sql, 0); strings.Contains(got, "MARKER") {
				t.Errorf("mode %q: server digest %q hides MARKER, Normalize(%q) = %q", mode.set, digest, c.sql, got)
			}
			if got := Fingerprint(c.sql); strings.Contains(got, "marker") {
				t.Errorf("mode %q: server digest %q hides MARKER, Fingerprint(%q) = %q", mode.set, digest, c.sql, got)
			}
		}
	}
}

// TestLiveClassifyCommits runs every statement shape that Classify calls
// Commit or Implicit inside an open transaction and checks that the server
// either commits it or rejects the statement: a statement accepted without a
// commit would let a fake COMMIT through. It runs against mysqld
// (SNAG_TEST_MYSQL_DSN) and MariaDB (SNAG_TEST_MARIADB_DSN), the latter also
// under sql_mode=ORACLE, and skips a server whose DSN is unset. Rows that
// change server state beyond uniquely named objects they remove again
// (replication, plugins, undo tablespaces, global locks, the privilege
// and authentication caches) run only with
// SNAG_TEST_CLASSIFY_GLOBAL=1, which must
// point the DSNs at private servers (the test scripts with their own
// SNAG_MYSQL_DIR and SNAG_MARIADB_DIR).
func TestLiveClassifyCommits(t *testing.T) {
	// Outcomes: the server commits, rejects the statement, or runs it and keeps the transaction open.
	const c, r, k = "commit", "reject", "kept open"
	rows := []struct {
		setup, stmt, cleanup string
		my, ma, ora          string
		global               bool
	}{
		{"", "COMMIT", "", c, c, c, false},
		{"", "BEGIN", "", c, c, r, false},
		{"", "BEGIN WORK", "", c, c, r, false},
		{"", "START TRANSACTION", "", c, c, c, false},
		{"", "START TRANSACTION READ ONLY", "", c, c, c, false},
		// ALTER, every object kind; a temporary target too.
		{"CREATE TABLE a1 (a INT)", "ALTER TABLE a1 ADD b INT", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE a2 (a INT)", "ALTER TABLE a2 ADD b INT", "DROP TEMPORARY TABLE IF EXISTS a2", c, c, c, false},
		{"CREATE TABLE a3 (a INT)", "ALTER ONLINE TABLE a3 ADD b INT", "", r, c, c, false},
		{"CREATE TABLE a4 (a INT)", "ALTER IGNORE TABLE a4 ADD b INT", "", r, c, c, false},
		{"", "ALTER DATABASE snagcls{r} CHARACTER SET utf8mb4", "", c, c, c, false},
		{"", "ALTER SCHEMA snagcls{r} CHARACTER SET utf8mb4", "", c, c, c, false},
		{"CREATE VIEW a5 AS SELECT 1", "ALTER VIEW a5 AS SELECT 2", "", c, c, c, false},
		{"CREATE VIEW a6 AS SELECT 1", "ALTER DEFINER = CURRENT_USER VIEW a6 AS SELECT 2", "", c, c, c, false},
		{"CREATE VIEW a7 AS SELECT 1", "ALTER ALGORITHM = MERGE VIEW a7 AS SELECT 2", "", c, c, c, false},
		{"CREATE EVENT a8 ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 DAY DISABLE DO SET @x = 1", "ALTER EVENT a8 COMMENT 'x'", "", c, c, c, false},
		{"CREATE FUNCTION a9() RETURNS INT DETERMINISTIC RETURN 1", "ALTER FUNCTION a9 COMMENT 'x'", "", c, c, c, false},
		{"CREATE PROCEDURE a10() SELECT 1", "ALTER PROCEDURE a10 COMMENT 'x'", "", c, c, c, false},
		{"CREATE USER a11{r}", "ALTER USER a11{r} ACCOUNT LOCK", "DROP USER IF EXISTS a11{r}", c, c, c, false},
		{"CREATE SERVER a12{r} FOREIGN DATA WRAPPER mysql OPTIONS (HOST '127.0.0.1')", "ALTER SERVER a12{r} OPTIONS (USER 'x')", "DROP SERVER IF EXISTS a12{r}", c, c, c, false},
		{"CREATE TABLESPACE a13{r} ADD DATAFILE 'a13{r}.ibd'", "ALTER TABLESPACE a13{r} RENAME TO a13b{r}", "DROP TABLESPACE a13b{r}; DROP TABLESPACE a13{r}", c, r, r, false},
		{"CREATE RESOURCE GROUP a14{r} TYPE = USER", "ALTER RESOURCE GROUP a14{r} DISABLE", "DROP RESOURCE GROUP a14{r} FORCE", c, r, r, false},
		{"CREATE SEQUENCE a15", "ALTER SEQUENCE a15 RESTART", "", r, c, c, false},
		{"CREATE TEMPORARY SEQUENCE a16", "ALTER SEQUENCE a16 RESTART", "DROP TEMPORARY SEQUENCE IF EXISTS a16", r, c, c, false},
		{"", "ALTER LOGFILE GROUP a17 ADD UNDOFILE 'a17.dat' ENGINE = NDB", "", c, r, r, false},
		{"CREATE UNDO TABLESPACE a18{r} ADD DATAFILE 'a18{r}.ibu'", "ALTER UNDO TABLESPACE a18{r} SET INACTIVE", "DROP UNDO TABLESPACE a18{r}", c, r, r, true},
		{"", "ALTER INSTANCE RELOAD TLS", "", c, r, r, true},
		{"", "ALTER INSTANCE ROTATE INNODB MASTER KEY", "", c, r, r, true},
		// CREATE, every object kind.
		{"", "CREATE TABLE c1 (a INT)", "", c, c, c, false},
		{"", "CREATE TABLE c2 SELECT 1 AS a", "", c, c, c, false},
		{"", "CREATE TABLE c2s (a INT) START TRANSACTION", "", c, r, r, false},
		{"CREATE TEMPORARY TABLE c3t (a INT)", "CREATE TABLE c3 LIKE c3t", "DROP TEMPORARY TABLE IF EXISTS c3t", c, c, c, false},
		{"CREATE TEMPORARY TABLE c4 (a INT)", "CREATE TABLE IF NOT EXISTS c4 (a INT)", "DROP TEMPORARY TABLE IF EXISTS c4", c, c, c, false},
		{"", "CREATE OR REPLACE TABLE c5 (a INT)", "", r, c, c, false},
		{"CREATE TEMPORARY TABLE c6 (a INT)", "CREATE OR REPLACE TABLE c6 (a INT)", "DROP TEMPORARY TABLE IF EXISTS c6", r, c, c, false},
		{"", "CREATE GLOBAL TEMPORARY TABLE c7 (a INT)", "", r, r, r, false},
		{"", "CREATE TEMPORARY SEQUENCE c8", "DROP TEMPORARY SEQUENCE IF EXISTS c8", r, c, c, false},
		{"", "CREATE OR REPLACE TEMPORARY SEQUENCE c9", "DROP TEMPORARY SEQUENCE IF EXISTS c9", r, c, c, false},
		{"", "CREATE SEQUENCE c10", "", r, c, c, false},
		{"CREATE TABLE c11t (a INT)", "CREATE INDEX c11 ON c11t (a)", "", c, c, c, false},
		{"CREATE TABLE c12t (a INT)", "CREATE UNIQUE INDEX c12 ON c12t (a)", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE c13t (a INT)", "CREATE INDEX c13 ON c13t (a)", "DROP TEMPORARY TABLE IF EXISTS c13t", c, c, c, false},
		{"", "CREATE VIEW c14 AS SELECT 1", "", c, c, c, false},
		{"", "CREATE OR REPLACE VIEW c15 AS SELECT 1", "", c, c, c, false},
		{"", "CREATE ALGORITHM = MERGE VIEW c16 AS SELECT 1", "", c, c, c, false},
		{"", "CREATE DEFINER = CURRENT_USER VIEW c17 AS SELECT 1", "", c, c, c, false},
		{"", "CREATE SQL SECURITY INVOKER VIEW c18 AS SELECT 1", "", c, c, c, false},
		{"", "CREATE DATABASE snagcls{r}c19", "DROP DATABASE IF EXISTS snagcls{r}c19", c, c, c, false},
		{"", "CREATE SCHEMA snagcls{r}c20", "DROP SCHEMA IF EXISTS snagcls{r}c20", c, c, c, false},
		{"", "CREATE EVENT c21 ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 DAY DISABLE DO SET @x = 1", "", c, c, c, false},
		{"", "CREATE PROCEDURE c22() SELECT 1", "", c, c, r, false},
		{"", "CREATE DEFINER = CURRENT_USER PROCEDURE c23() SELECT 1", "", c, c, r, false},
		{"", "CREATE FUNCTION c24() RETURNS INT DETERMINISTIC RETURN 1", "", c, c, r, false},
		{"", "CREATE FUNCTION c25{r} RETURNS INTEGER SONAME 'snag_none{r}.so'", "", c, c, c, false},
		{"", "CREATE AGGREGATE FUNCTION c26{r} RETURNS INTEGER SONAME 'snag_none{r}.so'", "", c, c, c, false},
		{"CREATE TABLE c27t (a INT)", "CREATE TRIGGER c27 BEFORE INSERT ON c27t FOR EACH ROW SET @x = 1", "", c, c, c, false},
		{"", "CREATE USER c28{r}", "DROP USER IF EXISTS c28{r}", c, c, c, false},
		{"", "CREATE ROLE c29{r}", "DROP ROLE IF EXISTS c29{r}", c, c, c, false},
		{"", "CREATE SERVER c30{r} FOREIGN DATA WRAPPER mysql OPTIONS (HOST '127.0.0.1')", "DROP SERVER IF EXISTS c30{r}", c, c, c, false},
		{"", "CREATE TABLESPACE c31{r} ADD DATAFILE 'c31{r}.ibd'", "DROP TABLESPACE c31{r}", c, r, r, false},
		{"", "CREATE RESOURCE GROUP c32{r} TYPE = USER", "DROP RESOURCE GROUP c32{r} FORCE", c, r, r, false},
		{"", "CREATE SPATIAL REFERENCE SYSTEM {srid} NAME 'snagcls{r}' DEFINITION '" + srsWKT + "'", "DROP SPATIAL REFERENCE SYSTEM IF EXISTS {srid}", c, r, r, false},
		{"", "CREATE LOGFILE GROUP c34 ADD UNDOFILE 'c34.dat' ENGINE = NDB", "", c, r, r, false},
		{"", "CREATE PACKAGE c35 END", "", r, c, r, false},
		{"", "CREATE UNDO TABLESPACE c36{r} ADD DATAFILE 'c36{r}.ibu'", "ALTER UNDO TABLESPACE c36{r} SET INACTIVE; DROP UNDO TABLESPACE c36{r}", c, r, r, true},
		// DROP, every object kind; temporary targets without TEMPORARY too.
		{"CREATE TABLE d1 (a INT)", "DROP TABLE d1", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE d2 (a INT)", "DROP TABLE d2", "DROP TEMPORARY TABLE IF EXISTS d2", c, c, c, false},
		{"", "DROP TABLE IF EXISTS d3", "", c, c, c, false},
		{"CREATE VIEW d4 AS SELECT 1", "DROP VIEW d4", "", c, c, c, false},
		{"CREATE DATABASE snagcls{r}d5", "DROP DATABASE snagcls{r}d5", "DROP DATABASE IF EXISTS snagcls{r}d5", c, c, c, false},
		{"CREATE SCHEMA snagcls{r}d6", "DROP SCHEMA snagcls{r}d6", "DROP SCHEMA IF EXISTS snagcls{r}d6", c, c, c, false},
		{"CREATE EVENT d7 ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 DAY DISABLE DO SET @x = 1", "DROP EVENT d7", "", c, c, c, false},
		{"CREATE PROCEDURE d8() SELECT 1", "DROP PROCEDURE d8", "", c, c, c, false},
		{"CREATE FUNCTION d9() RETURNS INT DETERMINISTIC RETURN 1", "DROP FUNCTION d9", "", c, c, c, false},
		{"CREATE TABLE d10t (a INT, KEY d10 (a))", "DROP INDEX d10 ON d10t", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE d11t (a INT, KEY d11 (a))", "DROP INDEX d11 ON d11t", "DROP TEMPORARY TABLE IF EXISTS d11t", c, c, c, false},
		{"CREATE TABLE d12t (a INT); CREATE TRIGGER d12 BEFORE INSERT ON d12t FOR EACH ROW SET @x = 1", "DROP TRIGGER d12", "", c, c, c, false},
		{"CREATE USER d13{r}", "DROP USER d13{r}", "DROP USER IF EXISTS d13{r}", c, c, c, false},
		{"CREATE ROLE d14{r}", "DROP ROLE d14{r}", "DROP ROLE IF EXISTS d14{r}", c, c, c, false},
		{"CREATE SERVER d15{r} FOREIGN DATA WRAPPER mysql OPTIONS (HOST '127.0.0.1')", "DROP SERVER d15{r}", "DROP SERVER IF EXISTS d15{r}", c, c, c, false},
		{"CREATE TABLESPACE d16{r} ADD DATAFILE 'd16{r}.ibd'", "DROP TABLESPACE d16{r}", "", c, r, r, false},
		{"CREATE RESOURCE GROUP d17{r} TYPE = USER", "DROP RESOURCE GROUP d17{r}", "DROP RESOURCE GROUP d17{r} FORCE", c, r, r, false},
		{"CREATE SPATIAL REFERENCE SYSTEM {srid}1 NAME 'snagcls{r}1' DEFINITION '" + srsWKT + "'", "DROP SPATIAL REFERENCE SYSTEM {srid}1", "DROP SPATIAL REFERENCE SYSTEM IF EXISTS {srid}1", c, r, r, false},
		{"CREATE SEQUENCE d19", "DROP SEQUENCE d19", "", r, c, c, false},
		{"CREATE TEMPORARY SEQUENCE d20", "DROP SEQUENCE d20", "DROP TEMPORARY SEQUENCE IF EXISTS d20", r, c, c, false},
		{"", "DROP LOGFILE GROUP d21 ENGINE = NDB", "", c, r, r, false},
		{"", "DROP PACKAGE IF EXISTS d22", "", r, c, c, false},
		{"", "DROP PACKAGE BODY IF EXISTS d23", "", r, c, c, false},
		{"", "DROP FUNCTION IF EXISTS d24{r}", "", c, c, c, false},
		{"CREATE UNDO TABLESPACE d25{r} ADD DATAFILE 'd25{r}.ibu'; ALTER UNDO TABLESPACE d25{r} SET INACTIVE; DO SLEEP(2)", "DROP UNDO TABLESPACE d25{r}", "", c, r, r, true},
		// The other keywords.
		{"CREATE TABLE r1 (a INT)", "RENAME TABLE r1 TO r1b", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE r2 (a INT)", "RENAME TABLE r2 TO r2b", "DROP TEMPORARY TABLE IF EXISTS r2; DROP TEMPORARY TABLE IF EXISTS r2b", c, c, c, false},
		{"CREATE USER r3{r}", "RENAME USER r3{r} TO r3b{r}", "DROP USER IF EXISTS r3{r}; DROP USER IF EXISTS r3b{r}", c, c, c, false},
		{"CREATE TABLE t1 (a INT)", "TRUNCATE TABLE t1", "", c, c, c, false},
		{"CREATE TABLE t2 (a INT)", "TRUNCATE t2", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE t3 (a INT)", "TRUNCATE TABLE t3", "DROP TEMPORARY TABLE IF EXISTS t3", c, c, c, false},
		{"CREATE USER g1{r}", "GRANT SELECT ON snagcls{r}.* TO g1{r}", "DROP USER IF EXISTS g1{r}", c, c, c, false},
		{"CREATE USER g2{r}; CREATE ROLE g2r{r}", "GRANT g2r{r} TO g2{r}", "DROP USER IF EXISTS g2{r}; DROP ROLE IF EXISTS g2r{r}", c, c, c, false},
		{"CREATE USER v1{r}; GRANT SELECT ON snagcls{r}.* TO v1{r}", "REVOKE SELECT ON snagcls{r}.* FROM v1{r}", "DROP USER IF EXISTS v1{r}", c, c, c, false},
		{"", "INSTALL PLUGIN snag_none{r} SONAME 'snag_none{r}.so'", "", c, c, c, false},
		{"", "INSTALL SONAME 'snag_none{r}'", "", r, c, c, false},
		{"", "INSTALL COMPONENT 'file://snag_none{r}'", "", c, r, r, false},
		{"", "UNINSTALL PLUGIN snag_none{r}", "", c, c, c, false},
		{"", "UNINSTALL SONAME 'snag_none{r}'", "", r, c, c, false},
		{"", "UNINSTALL COMPONENT 'file://snag_none{r}'", "", c, r, r, false},
		{"", "INSTALL PLUGIN mysql_no_login SONAME 'mysql_no_login.so'", "UNINSTALL PLUGIN mysql_no_login", c, c, c, true},
		{"INSTALL PLUGIN mysql_no_login SONAME 'mysql_no_login.so'", "UNINSTALL PLUGIN mysql_no_login", "", c, c, c, true},
		{"", "INSTALL SONAME 'disks'", "UNINSTALL SONAME 'disks'", r, c, c, true},
		{"INSTALL SONAME 'disks'", "UNINSTALL SONAME 'disks'", "", r, c, c, true},
		{"CREATE TABLE o1 (a INT)", "OPTIMIZE TABLE o1", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE o2 (a INT)", "OPTIMIZE TABLE o2", "DROP TEMPORARY TABLE IF EXISTS o2", c, c, c, false},
		{"CREATE TABLE p1 (a INT) ENGINE = MyISAM", "REPAIR TABLE p1", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE p2 (a INT) ENGINE = MyISAM", "REPAIR TABLE p2", "DROP TEMPORARY TABLE IF EXISTS p2", c, c, c, false},
		{"CREATE VIEW p3 AS SELECT 1", "REPAIR VIEW p3", "", r, c, c, false},
		{"CREATE TABLE k1 (a INT)", "CHECK TABLE k1", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE k2 (a INT)", "CHECK TABLE k2", "DROP TEMPORARY TABLE IF EXISTS k2", c, c, c, false},
		{"CREATE VIEW k3 AS SELECT 1", "CHECK VIEW k3", "", r, c, c, false},
		{"CREATE TABLE n1 (a INT)", "ANALYZE TABLE n1", "", c, c, c, false},
		{"CREATE TABLE n2 (a INT)", "ANALYZE TABLES n2", "", c, c, c, false},
		{"CREATE TABLE n3 (a INT)", "ANALYZE NO_WRITE_TO_BINLOG TABLE n3", "", c, c, c, false},
		{"CREATE TABLE n4 (a INT)", "ANALYZE LOCAL TABLE n4", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE n5 (a INT)", "ANALYZE TABLE n5", "DROP TEMPORARY TABLE IF EXISTS n5", c, c, c, false},
		{"CREATE TABLE f1 (a INT)", "FLUSH TABLES f1", "", c, c, c, false},
		{"CREATE TABLE f2 (a INT)", "FLUSH LOCAL TABLES f2", "", c, c, c, false},
		{"CREATE TABLE f3 (a INT)", "FLUSH TABLES f3 WITH READ LOCK", "", c, c, c, false},
		{"CREATE TABLE f4 (a INT)", "FLUSH TABLES f4 FOR EXPORT", "", c, c, c, false},
		{"", "FLUSH PRIVILEGES", "", c, c, c, true},
		{"", "FLUSH TABLES WITH READ LOCK", "", c, c, c, true},
		{"", "FLUSH LOGS", "", c, c, c, true},
		{"", "FLUSH STATUS", "", c, c, c, true},
		{"", "IMPORT TABLE FROM 'snag_none{r}.sdi'", "", c, r, r, false},
		{"CREATE TABLE b1 (a INT)", "BACKUP LOCK b1", "BACKUP UNLOCK", r, c, c, false},
		{"", "BACKUP UNLOCK", "", r, c, c, false},
		{"", "BACKUP STAGE START", "BACKUP STAGE END", r, c, c, true},
		{"", "CHANGE REPLICATION SOURCE TO SOURCE_HOST = '127.0.0.1'", "RESET REPLICA ALL", c, r, r, true},
		{"", "CHANGE REPLICATION FILTER REPLICATE_DO_DB = ()", "", c, r, r, true},
		{"INSTALL PLUGIN clone SONAME 'mysql_clone.so'", "CLONE INSTANCE FROM 'snag'@'127.0.0.1':1 IDENTIFIED BY 'x'", "UNINSTALL PLUGIN clone", c, r, r, true},
		{"CREATE TABLE l1 (a INT)", "LOCK TABLES l1 READ", "", c, c, c, false},
		{"CREATE TABLE l2 (a INT)", "LOCK TABLE l2 WRITE", "", c, c, c, false},
		{"CREATE TEMPORARY TABLE l3 (a INT)", "LOCK TABLES l3 WRITE", "DROP TEMPORARY TABLE IF EXISTS l3", c, c, c, false},
		{"CREATE USER s1{r}", "SET PASSWORD FOR s1{r} = 'x'", "DROP USER IF EXISTS s1{r}", c, c, c, false},
		{"CREATE USER s2{r}", "SET DEFAULT ROLE NONE TO s2{r}", "DROP USER IF EXISTS s2{r}", c, r, r, false},
		{"CREATE USER s3{r}", "SET DEFAULT ROLE NONE FOR s3{r}", "DROP USER IF EXISTS s3{r}", r, c, c, false},
		{"", "RESET QUERY CACHE", "", r, c, c, false},
		{"", "RESET MASTER", "", c, c, c, true},
		{"", "RESET REPLICA", "", c, c, c, true},
		{"", "RESET BINARY LOGS AND GTIDS", "", r, r, r, true},
		// sql_mode=ORACLE reads a non-reserved keyword before := as a variable.
		{"", "INSTALL := 1", "", r, r, r, false},
		{"", "FLUSH := 1", "", r, r, r, false},
		{"", "RESET := 1", "", r, r, r, false},
		{"", "COMMIT.a := 1", "", r, r, r, false},
		{"", "COMMIT.key_buffer_size := 1", "", r, r, r, true},
		{"CREATE USER s4{r}", "SET PASSWORD FOR s4{r} = PASSWORD('x')", "DROP USER IF EXISTS s4{r}", r, c, c, false},
		{"INSTALL PLUGIN clone SONAME 'mysql_clone.so'", "CLONE LOCAL DATA DIRECTORY = '{dir}'", "UNINSTALL PLUGIN clone", c, r, r, true},
		{"", "RESET SLAVE", "", c, c, c, true},
		// No server commits these (Other), or only some do (Unclassified).
		{"", "CREATE TEMPORARY TABLE x1 (a INT)", "", k, k, k, false},
		{"CREATE TEMPORARY TABLE x2 (a INT)", "DROP TEMPORARY TABLE x2", "", k, k, k, false},
		{"PREPARE x3 FROM 'SELECT 1'", "DROP PREPARE x3", "", k, k, k, false},
		{"", "UNLOCK TABLES", "", k, k, k, false},
		{"CREATE TABLE x4 (a INT, KEY (a)) ENGINE = MyISAM", "CACHE INDEX x4 IN DEFAULT", "", c, k, k, false},
		{"CREATE TABLE x5 (a INT, KEY (a)) ENGINE = MyISAM", "LOAD INDEX INTO CACHE x5", "", c, k, k, false},
		{"", "ANALYZE SELECT 1", "", r, k, k, false},
		{"", "RESET PERSIST IF EXISTS snag_none", "", k, r, r, false},
		{"", "LOCK INSTANCE FOR BACKUP", "UNLOCK INSTANCE", k, r, r, true},
		{"", "CHANGE MASTER TO MASTER_HOST = '127.0.0.1'", "RESET SLAVE ALL", c, k, k, true},
	}
	// Each row's outcomes fix its class: every accepting server commits ->
	// Commit or Implicit; none commits -> Other; some commit and some keep the
	// transaction open -> Unclassified. A row every server rejects may be any.
	for _, row := range rows {
		outs := []string{row.my, row.ma, row.ora}
		commits, open := slices.Contains(outs, c), slices.Contains(outs, k)
		got := Classify(row.stmt)
		var ok bool
		switch {
		case commits && open:
			ok = got == Unclassified
		case commits:
			ok = got == Commit || got == Implicit
		case !open:
			ok = true
		default:
			ok = got == Other
		}
		if !ok {
			t.Errorf("Classify(%q) = %q; outcomes %v", row.stmt, got, outs)
		}
	}
	global := os.Getenv("SNAG_TEST_CLASSIFY_GLOBAL") == "1"
	sfx := fmt.Sprintf("%d_%d", os.Getpid(), rand.IntN(1e6))
	srid := strconv.Itoa(1000000 + rand.IntN(100000)) // a user range, away from EPSG codes
	db := "snagcls" + sfx
	lineRe := regexp.MustCompile(`(?m)^ERROR (\d+) \(\w+\) at line (\d+)`)
	for _, run := range []struct {
		name, env, server, mode string
		want                    func(i int) string
	}{
		{"mysqld", "SNAG_TEST_MYSQL_DSN", "mysql", "DEFAULT", func(i int) string { return rows[i].my }},
		{"mariadb", "SNAG_TEST_MARIADB_DSN", "mariadb", "DEFAULT", func(i int) string { return rows[i].ma }},
		{"mariadb-oracle", "SNAG_TEST_MARIADB_DSN", "mariadb", "ORACLE", func(i int) string { return rows[i].ora }},
	} {
		t.Run(run.name, func(t *testing.T) {
			cnf := clientConfig(t, run.env, run.server)
			// {r} keeps server-wide names apart from other runs.
			rep := strings.NewReplacer("{r}", sfx, "{srid}", srid, "{dir}", filepath.Join(t.TempDir(), "clone"))
			lines := []string{"CREATE DATABASE " + db + ";", "USE " + db + ";", "CREATE TABLE snag_count (id INT) ENGINE = InnoDB;"}
			stmtRow := map[int]int{}
			for i, row := range rows {
				if row.global && !global {
					continue
				}
				lines = append(lines, "USE "+db+";", "SET SESSION sql_mode = DEFAULT;")
				if row.setup != "" {
					lines = append(lines, rep.Replace(row.setup)+";")
				}
				// Not BEGIN: sql_mode=ORACLE reads it as the start of a block.
				lines = append(lines, "SET SESSION sql_mode = "+run.mode+";", "START TRANSACTION;", fmt.Sprintf("INSERT INTO snag_count VALUES (%d);", i))
				stmtRow[len(lines)+1] = i
				lines = append(lines, rep.Replace(row.stmt)+";", "ROLLBACK;", "UNLOCK TABLES;", "SET SESSION sql_mode = DEFAULT;")
				if row.cleanup != "" {
					lines = append(lines, rep.Replace(row.cleanup)+";")
				}
				lines = append(lines, fmt.Sprintf("SELECT 'snag_count', %d, COUNT(*) FROM %s.snag_count WHERE id = %d;", i, db, i))
			}
			lines = append(lines, "DROP DATABASE "+db+";")
			out, errs := runClient(t, cnf, strings.Join(lines, "\n")+"\n")
			code := map[int]string{}
			for _, m := range lineRe.FindAllStringSubmatch(errs, -1) {
				n, _ := strconv.Atoi(m[2])
				if i, ok := stmtRow[n]; ok {
					code[i] = m[1]
				} else {
					t.Logf("setup or cleanup line %d: %s", n, m[0])
				}
			}
			count := map[int]string{}
			for _, line := range strings.Split(out, "\n") {
				if f := strings.Split(line, "\t"); len(f) == 3 && f[0] == "snag_count" {
					i, _ := strconv.Atoi(f[1])
					count[i] = f[2]
				}
			}
			for i, row := range rows {
				if row.global && !global {
					continue
				}
				var got string
				switch {
				case count[i] == "1":
					got = c
				case count[i] == "0" && code[i] != "":
					got = r
				case count[i] == "0":
					got = k
				default:
					got = "no count"
				}
				t.Logf("row %d: %s, error %q: %s", i, got, code[i], rep.Replace(row.stmt))
				if want := run.want(i); got != want {
					t.Errorf("%q: %s, want %s (error %q)", row.stmt, got, want, code[i])
				}
			}
		})
	}
}

// srsWKT is a minimal geographic spatial reference system definition.
const srsWKT = `GEOGCS["snag",DATUM["snag",SPHEROID["snag",6378137,298.257223563]],PRIMEM["Greenwich",0],UNIT["degree",0.017453292519943278],AXIS["Lat",NORTH],AXIS["Lon",EAST]]`

// oracleFrags are the raw pieces generated statements put inside and
// between whole tokens.
var oracleFrags = []string{
	"'", `"`, "`", `\`, "/*", "*/", "/*!", "/*!80000", "/*!99999", "/*M!", "/*+", "--", "#", "@", "@@",
	".", "e", "E", "+", "-", "/", "*", "0", "1", "5", "0x", "0b", "[", "]", "|", "{", "}", "^", "~", ";", ",", "(", ")",
	" ", "\t", "\n", "\r", "\f", "\x80", "\xa0", "\xff", "\x81\x5c", "\x81\x60",
	"N", "X", "B", "_utf8mb4", "_binary", "SELECT", "AS", "FROM", "a",
}

// oracleCore are the fragments that open or close a literal, identifier or
// comment; half of all fragments come from here.
var oracleCore = []string{"'", `"`, "`", `\`, "/", "*", "*/", "/*", "-- ", "#", "\n", " "}

// gen builds a SELECT list from weighted productions: whole tokens with raw
// fragments inside and between them, so that a useful share of statements
// parse while their token boundaries vary.
type gen struct{ r *rand.Rand }

func (g gen) pick(s ...string) string { return s[g.r.IntN(len(s))] }

func (g gen) frags(n int) string {
	var b strings.Builder
	for ; n > 0; n-- {
		if g.r.IntN(2) == 0 {
			b.WriteString(g.pick(oracleCore...))
		} else {
			b.WriteString(g.pick(oracleFrags...))
		}
	}
	return b.String()
}

func (g gen) sep() string { return g.pick("", "", "", " ", " ", ", ", ", ", "\n", "\t", "\r", "\f") }

func (g gen) marker() string {
	q := g.pick("'", `"`)
	// Inner quotes are doubled so the literal parses; a newline ends a line comment one reading may see.
	in := func() string { return strings.ReplaceAll(g.pick("", "", "\n", g.frags(1)), q, q+q) }
	return g.pick("", "", "N", "_utf8mb4", "_binary ") + q + in() + "MARKER" + in() + q
}

func (g gen) piece(depth int) string {
	switch g.r.IntN(10) {
	case 0, 1, 2: // a decoy literal
		q := g.pick("'", `"`)
		return g.pick("", "N", "_utf8mb4", "X", "B") + q + g.frags(1+g.r.IntN(2)) + q
	case 3:
		if g.r.IntN(4) == 0 {
			return g.pick("0x41", "0b1", "0x", "0b2", "0x4g")
		}
		return g.pick("", "1", "0", "15") + g.pick("", ".", ".5") + g.pick("", "e", "E") + g.pick("", "", "+", "-") + g.pick("", "1")
	case 4:
		return g.pick("@", "@@", "@a", "@a.b", "@@session.", "u@", "@'h'", "@`h`") + g.pick("", "", "a", "`", "{", "|", "[", `\`, "]", "^", "~", "}", "@")
	case 5:
		return g.pick("a", "t1", "a.b", "`a`", "`"+g.frags(1)+"`", "["+g.frags(1)+"]", "AS", "FROM", "SELECT", "AS m", "FROM DUAL")
	case 6: // a block comment, sometimes holding whole pieces; a / or * at its edge can join the delimiter next to it
		body := g.frags(g.r.IntN(3))
		if depth < 2 && g.r.IntN(2) == 0 {
			body = g.pieces(depth+1, 1+g.r.IntN(2))
		}
		edge := func() string { return g.pick("", "", "/", "*", " ") }
		return g.pick("/*", "/*!", "/*!80000", "/*!99999", "/*M!", "/*M!100000", "/*+") + edge() + body + edge() + g.pick("*/", "*/", "*/", "")
	case 7:
		return g.pick("-- ", "--", "#", "--\t", "--\f") + g.frags(g.r.IntN(3)) + g.pick("\n", "\n", "\r", "")
	case 8:
		return g.pick(",", "+", "-", "--", "|", "^", "~", "*", "/", "(", ")", ";", ".")
	}
	return g.frags(1 + g.r.IntN(2))
}

func (g gen) pieces(depth, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(g.sep())
		}
		b.WriteString(g.piece(depth))
	}
	return b.String()
}

// genStatement returns generated statement i for seed; it depends only on
// both, so a hit replays whatever N and batching. Each statement ends in a
// trap: a piece, fragments that may hide the opening quote of the one MARKER
// literal from one reading of the piece, the literal and a closing
// fragment.
func genStatement(seed uint64, i int) string {
	g := gen{rand.New(rand.NewPCG(seed, uint64(i)))}
	s := "SELECT " + g.pick("", "1 ") // a value first lets an identifier be an alias
	if n := g.r.IntN(3); n > 0 {
		s += g.pieces(0, n) + g.sep()
	}
	gap := ""
	for n := g.r.IntN(3); n > 0; n-- {
		gap += g.pick(oracleCore...)
	}
	return s + g.piece(0) + g.sep() + gap + g.sep() + g.marker() + g.sep() + g.pick("", "", "*/", "]", "`a`", g.frags(1))
}

// showsMarker reports whether Normalize or Fingerprint of sql shows MARKER.
func showsMarker(sql string) bool {
	return strings.Contains(Normalize(sql, 0), "MARKER") || strings.Contains(strings.ToLower(Fingerprint(sql)), "marker")
}

// oracleRange reads the seed and count of generated statements: seed 1
// and 1000 by default, SNAG_TEST_ORACLE_SEED and SNAG_TEST_ORACLE_N for
// long runs.
func oracleRange(t *testing.T) (seed uint64, n int) {
	seed, n = 1, 1000
	if v := os.Getenv("SNAG_TEST_ORACLE_SEED"); v != "" {
		s, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		seed = s
	}
	if v := os.Getenv("SNAG_TEST_ORACLE_N"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil {
			t.Fatal(err)
		}
	}
	return seed, n
}

// TestLiveGeneratedOracle checks generated statements against the servers'
// own lexers. On mysqld, wherever STATEMENT_DIGEST_TEXT parses a statement
// and hides MARKER, MARKER was a literal and Normalize and Fingerprint must
// hide it too. MariaDB has no digest function, so there the statement runs:
// a result row holding MARKER means the server read it as a literal. Each
// session setting has a canary that shows the setting took effect.
func TestLiveGeneratedOracle(t *testing.T) {
	seed, n := oracleRange(t)
	report := func(t *testing.T, i int, sql, server string) {
		t.Helper()
		t.Errorf("seed %d statement %d: %s MARKER in %q; Normalize = %q, Fingerprint = %q", seed, i, server, sql, Normalize(sql, 0), Fingerprint(sql))
	}
	// chunks runs each batch of statements as a parallel subtest, one client call each, then done.
	chunks := func(t *testing.T, each func(t *testing.T, lo, hi int), done func()) {
		const size = 5000
		for lo := 0; lo < n; lo += size {
			t.Run(strconv.Itoa(lo), func(t *testing.T) {
				t.Parallel()
				each(t, lo, min(lo+size, n))
			})
		}
		t.Cleanup(done)
	}
	t.Run("mysqld", func(t *testing.T) {
		cnf := clientConfig(t, "SNAG_TEST_MYSQL_DSN", "mysql")
		for _, set := range []struct {
			name, set, cs, canary string
			marker                bool // the canary's digest shows MARKER
		}{
			{"default", "", "utf8mb4", `SELECT 'MARKER'`, false},
			{"ANSI_QUOTES", "SET SESSION sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES');", "utf8mb4", `SELECT "MARKER"`, true},
			{"NO_BACKSLASH_ESCAPES", "SET SESSION sql_mode = CONCAT(@@sql_mode, ',NO_BACKSLASH_ESCAPES');", "utf8mb4", `SELECT 'a\', MARKER, 'b'`, true},
			{"latin1", "SET NAMES latin1;", "latin1", "SELECT 1 --\xa0MARKER", false},
			{"swe7", "SET NAMES swe7;", "swe7", "SELECT @a`, MARKER", true},
			{"gbk", "SET NAMES gbk;", "gbk", "SELECT '\x81\x5c', MARKER", true},
			{"sjis", "SET NAMES sjis;", "sjis", "SELECT '\x95\x5c', MARKER", true},
		} {
			t.Run(set.name, func(t *testing.T) {
				var parsed, hidden atomic.Int64
				chunks(t, func(t *testing.T, lo, hi int) {
					var script strings.Builder
					script.WriteString(set.set)
					fmt.Fprintf(&script, "SELECT 'canary', HEX(STATEMENT_DIGEST_TEXT(CONVERT(X'%x' USING %s)));\n", set.canary, set.cs)
					for i := lo; i < hi; i++ {
						fmt.Fprintf(&script, "SELECT %d, HEX(STATEMENT_DIGEST_TEXT(CONVERT(X'%x' USING %s)));\n", i, genStatement(seed, i), set.cs)
					}
					out, _ := runClient(t, cnf, script.String())
					canary := false
					for _, line := range strings.Split(out, "\n") {
						idx, h, ok := strings.Cut(line, "\t")
						if !ok || h == "NULL" {
							continue
						}
						b, err := hex.DecodeString(h)
						if err != nil {
							t.Fatalf("digest hex %q: %v", h, err)
						}
						digest := string(b)
						if idx == "canary" {
							canary = strings.Contains(digest, "MARKER") == set.marker
							continue
						}
						i, err := strconv.Atoi(idx)
						if err != nil {
							continue
						}
						parsed.Add(1)
						if sql := genStatement(seed, i); !strings.Contains(digest, "MARKER") {
							hidden.Add(1)
							if showsMarker(sql) {
								report(t, i, sql, "digest "+strconv.Quote(digest)+" hides")
							}
						}
					}
					if !canary {
						t.Fatalf("canary %q did not show the setting took effect", set.canary)
					}
				}, func() {
					t.Logf("%s, seed %d: %d statements, %d parsed, %d hide MARKER", set.name, seed, n, parsed.Load(), hidden.Load())
					if parsed.Load() < int64(n/50) {
						t.Errorf("only %d of %d statements parsed", parsed.Load(), n)
					}
				})
			})
		}
	})
	t.Run("mariadb", func(t *testing.T) {
		cnf := clientConfig(t, "SNAG_TEST_MARIADB_DSN", "mariadb")
		for _, set := range []struct {
			mode, canary string
			marker       bool // the canary's row shows MARKER
		}{
			{"DEFAULT", `SELECT 'MARKER'`, true},
			{"MSSQL", `SELECT 1 AS [x'], 'MARKER' AS [y']`, true},
			{"ORACLE", `SELECT 'MAR' || 'KER'`, true},
			{"ANSI_QUOTES", `SELECT 'MARKER' FROM (SELECT 1) "t"`, true},
			{"NO_BACKSLASH_ESCAPES", `SELECT 'MARKER\', 'x'`, true},
		} {
			t.Run(set.mode, func(t *testing.T) {
				var shown atomic.Int64
				chunks(t, func(t *testing.T, lo, hi int) {
					var script strings.Builder
					fmt.Fprintf(&script, "SET SESSION sql_mode = %s;\n", set.mode)
					// The client never lexes a statement: it arrives as hex and runs as a prepared statement.
					run := func(tag string, sql string) {
						fmt.Fprintf(&script, "SELECT 'snag_row', '%s';\nSET @q = X'%x';\nPREPARE s FROM @q;\nEXECUTE s;\n", tag, sql)
					}
					run("canary", set.canary)
					for i := lo; i < hi; i++ {
						run(strconv.Itoa(i), genStatement(seed, i))
					}
					out, _ := runClient(t, cnf, script.String())
					rows := map[string]bool{}
					tag := ""
					for _, line := range strings.Split(out, "\n") {
						if f := strings.Split(line, "\t"); len(f) == 2 && f[0] == "snag_row" {
							tag = f[1]
						} else if strings.Contains(line, "MARKER") {
							rows[tag] = true
						}
					}
					if rows["canary"] != set.marker {
						t.Fatalf("canary %q did not show the setting took effect", set.canary)
					}
					for i := lo; i < hi; i++ {
						// A statement holds one MARKER, so a row holding it means it was a literal.
						if sql := genStatement(seed, i); rows[strconv.Itoa(i)] {
							shown.Add(1)
							if showsMarker(sql) {
								report(t, i, sql, "a result row shows")
							}
						}
					}
				}, func() {
					t.Logf("%s, seed %d: %d statements, %d return MARKER", set.mode, seed, n, shown.Load())
				})
			})
		}
	})
}

package mysql

import (
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalize(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// Strings, introducers and doubled quotes.
		{`SELECT "pw"`, `SELECT ?`},
		{`SELECT 'a''b', "c""d"`, `SELECT ?, ?`},
		{`SELECT _utf8mb4'x', _binary"y", 1`, `SELECT ?, ?, ?`},
		{`SELECT _utf8mb4 'x'`, `SELECT _utf8mb4 ?`},
		{`SELECT X'41', x'41', B'01', b'1', N'x', n'x'`, `SELECT ?, ?, ?, ?, ?, ?`},
		{`SELECT 'a' 'b'`, `SELECT ? ?`},
		// A backslash in a literal hides everything from its opening quote.
		{`SELECT 'a\'b', c FROM t`, `SELECT ?`},
		{`SELECT 'a\\', c FROM t`, `SELECT ?`},
		{`SELECT "a\", 'MARKER'`, `SELECT ?`},
		{`SELECT x FROM t WHERE a = _utf8mb4'\n'`, `SELECT x FROM t WHERE a = ?`},
		// Numbers.
		{`SELECT 0x41, 0b01, 1.5e-3, .5, 1., 1e5, 1E+5`, `SELECT ?, ?, ?, ?, ?, ?, ?`},
		// The 0x and 0b prefixes are lowercase only: 0X41 and 0B1 are identifiers.
		{`SELECT 0X41, 0B1, 0x41`, `SELECT 0X41, 0B1, ?`},
		{`SELECT 1e5abc, 1abc, 0x4g, 0x, t1, a.b, t.5`, `SELECT ?abc, 1abc, 0x4g, 0x, t1, a.b, t?`},
		// mysqld reads e, a sign and the next byte after a '.' number as one token.
		{"SELECT .5e-- 0, '\nMARKER'", `SELECT ?`},
		{"SELECT 1.e-- 0, '\nMARKER' AS m", `SELECT ?`},
		{"SELECT 2 /*!1.e*/* ' */ 3, 'MARKER' */", `SELECT ? ?`},
		// Comments.
		{"SELECT 1 # c", `SELECT ?`},
		{"SELECT 1 # c\n, 2", `SELECT ? , ?`},
		{"SELECT 1 # c\r, 'x'", `SELECT ?`},
		{"SELECT 1 --c", `SELECT ? - -c`},
		{"SELECT 1 -- c\n, 2", `SELECT ? , ?`},
		{"SELECT 1 -- x\r, 'y'", `SELECT ?`},
		{"SELECT 1 --\x01, 2", `SELECT ?`},
		{"SELECT 1 --\x7f, 2", `SELECT ?`},
		{"SELECT 1 --\xa0\n, 'x'", `SELECT ? ?`},
		{"SELECT 1 --", `SELECT ?`},
		{"SELECT 1 --1", `SELECT ? - -?`},
		{"SELECT a--/**/b", `SELECT a- - b`},
		{`SELECT /* 'a*/ 'MARKER'`, `SELECT ?`},
		{`SELECT /* a /* b */ c`, `SELECT c`},
		{`SELECT /* /*! */ c`, `SELECT c`},
		{`SELECT /*key='v'*/ 1`, `SELECT ?`},
		{`SELECT/**/1`, `SELECT ?`},
		// Executable comments and hints: dropped whole when their end is
		// the same however the server reads them, otherwise fail closed.
		{`SELECT /*!80000 SQL_NO_CACHE */ 1`, `SELECT ?`},
		{`SELECT /*M!100100 SQL_NO_CACHE */ 1`, `SELECT ?`},
		{`SELECT /*+ BKA(t1) */ 1`, `SELECT ?`},
		{`SELECT a**/ b`, `SELECT a**/ b`},
		{`SELECT /*! a**/ b`, `SELECT b`},
		{`SELECT /*!80000 'x' */ 1`, `SELECT ?`},
		{`SELECT /*! 'a*/MARKER' */ 1`, `SELECT ?`},
		{`SELECT /*!99999 'a*/MARKER' */ 1`, `SELECT ?`},
		{"SELECT /*+ QB_NAME(`a*/b`) */ 'MARKER', `c`", `SELECT ?`},
		{`SELECT /*!99999 /* */ ' */ 'MARKER', ' '`, `SELECT ?`},
		{`SELECT /*+ /* */ 'MARKER', ' '`, `SELECT ?`},
		{`SELECT /*! 1 # */ , 'MARKER' */`, `SELECT ?`},
		{`SELECT /*! 1 -- */ , 'MARKER' */`, `SELECT ?`},
		{`SELECT /*! 1 \ */ , 'MARKER' */`, `SELECT ?`},
		{`SELECT /*M! "a*/MARKER" */ 1`, `SELECT ?`},
		// A body ending in / makes a /* with the terminator's *.
		{`SELECT /*!/*/ ' */ , ' MARKER ' */`, `SELECT ?`},
		{`SELECT /*!1/*/ ' */ , ' MARKER ' */`, `SELECT ?`},
		{`SELECT /*M!000001/*/ ' */ , ' MARKER ' */`, `SELECT ?`},
		{`SELECT /*!99999 1/*/ ' */ , ' MARKER ' */`, `SELECT ?`},
		{`SELECT /*+/*/ ' */ , ' MARKER ' */`, `SELECT ?`},
		{`SELECT 1 /*!/*/ , ' */ , ' MARKER ' */`, `SELECT ? ?`},
		{`SELECT 1 /*!/`, `SELECT ? ?`},
		// MariaDB's MSSQL mode reads [...] as an identifier, even in /*! */.
		{`SELECT 1 AS [x'], 'MARKER' AS [y']`, `SELECT ? AS ?`},
		{"SELECT 1 AS [x`], 'MARKER' AS [y`]", `SELECT ? AS ?`},
		{`SELECT 1 /*! AS [a*/ ' ] */ , ' MARKER '`, `SELECT ? ?`},
		{`SELECT 1 /*M! AS [a*/ ' ] */ , ' MARKER '`, `SELECT ? ?`},
		// An exec comment fails closed on anything that fails closed as code, not only numbers.
		{`SELECT /*! @a| */ 1, 'x'`, `SELECT ?`},
		{`SELECT /*! @a */ 1, 'x'`, `SELECT ?, ?`},
		{`SELECT a[1]`, `SELECT a?`},
		{`SELECT '[x', "]"`, `SELECT ?, ?`},
		// The word after @ is hidden; under SET NAMES swe7 it also takes in
		// @[\]^`{|}~, so one of those right after it fails closed.
		{"SELECT @MARKER, @a.b$c_1", "SELECT @?, @?"},
		{"CREATE USER u@MARKER", "CREATE USER u@?"},
		{"SELECT 'u'@'h', @`x`, @\"y\", @@version, @@session.sql_mode, @ a, @?", "SELECT ?@?, @`x`, @?, @@version, @@session.sql_mode, @ a, @?"},
		{"SELECT @a`, 'MARKER' AS m, 1 AS `b`", "SELECT ?"},
		{"SELECT @a{`, 'MARKER' AS m, 1 AS `b`", "SELECT ?"},
		{"SELECT @{`, 'MARKER' AS m, 1 AS `b`", "SELECT ?"},
		{"SELECT @a@`, 'MARKER' AS m, 1 AS `b`", "SELECT ?"},
		{"SELECT @a{MARKER", "SELECT ?"},
		{"SELECT @{MARKER", "SELECT ?"},
		{"SELECT @a | @b, @a|@b", "SELECT @? | @?, ?"},
		{"SELECT @a|1.e-- 0, '\nMARKER' AS m", "SELECT ?"},
		// Unterminated forms.
		{`SELECT 'abc`, `SELECT ?`},
		{`SELECT "abc`, `SELECT ?`},
		{"SELECT `abc", `SELECT ?`},
		{"SELECT `a``", `SELECT ?`},
		{`SELECT 1 /* abc`, `SELECT ?`},
		{`SELECT 1 /*! abc`, `SELECT ?`},
		{`SELECT 1 /*! 'abc`, `SELECT ? ?`},
		{`SELECT 1 /*`, `SELECT ?`},
		// Backtick identifiers are kept; control bytes become spaces.
		{"SELECT `a``b` FROM `t\x1b[31mx`", "SELECT `a``b` FROM `t [31mx`"},
		{"SELECT `'MARKER'`", "SELECT `'MARKER'`"},
		// Bytes >= 0x80 end the output wherever they are.
		{"SELECT \x81\x60, 'MARKER'", `SELECT ?`},
		{"SELECT `a\x81\x60b`, 'MARKER'", `SELECT ?`},
		{"\xe4\xb8\x81\x60\x2c'MARKER'", `?`},
		{"SELECT 'é', 'MARKER'", `SELECT ?`},
		{"SELECT abc\x81, 1", `SELECT ?`},
		{"SELECT 1\x81, 1", `SELECT ?`},
		{"COMMIT\x81", `?`},
		{"SELECT 1 -- \x81\n, 'x'", `SELECT ? ?`},
		{"SELECT 1 /* \x81 */ , 'x'", `SELECT ? ?`},
		{"SELECT \xff", `SELECT ?`},
		{"SELECT '\x95\x5c', 'MARKER'", `SELECT ?`}, // Shift-JIS 0x955C
		{"SELECT '\xa5\x5c', 'MARKER'", `SELECT ?`}, // Big5 0xA55C
		{"SELECT '\x81\x5c', 'MARKER'", `SELECT ?`}, // GBK 0x815C
		{"SELECT `\x95\x5c`, 'MARKER'", `SELECT ?`},
		{"SELECT \x95\x5c', 'MARKER'", `SELECT ?`},
		// Whitespace and control bytes collapse.
		{"  SELECT \t\n 1  ", `SELECT ?`},
		{"SELECT\x00\x01a\x7fFROM\x1b[31m t", `SELECT a FROM ?`},
		{"SELECT ? , ?", `SELECT ? , ?`},
		{"", ``},
		{" /* only */ ", ``},
	} {
		if got := Normalize(c.in, 0); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
		// A limited result is the unlimited one cut.
		for _, max := range []int{1, 5, 12} {
			cut := Normalize(c.in, max)
			if cut != c.want && (!strings.HasSuffix(cut, "…") || !strings.HasPrefix(c.want, strings.TrimSuffix(cut, "…"))) {
				t.Errorf("Normalize(%q, %d) = %q, not a cut of %q", c.in, max, cut, c.want)
			}
		}
	}
}

// TestHugeTokenAlloc pins that a single huge token costs memory in
// proportion to the output, not to the token.
func TestHugeTokenAlloc(t *testing.T) {
	word := "SELECT " + strings.Repeat("a", 16<<20)
	lower := strings.Repeat("a", 16<<20)
	ident := "`" + strings.Repeat("\x1b", 16<<20) + "`"
	for _, c := range []struct {
		name string
		f    func()
	}{
		{"Normalize word", func() { Normalize(word, 200) }},
		{"Normalize ident", func() { Normalize(ident, 200) }},
		{"Fingerprint word", func() { Fingerprint(word) }},
		{"Fingerprint ident", func() { Fingerprint(ident) }},
		{"Classify word", func() { Classify(lower) }},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		c.f()
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
			t.Errorf("%s allocated %d bytes", c.name, n)
		}
	}
}

func TestNormalizeLimit(t *testing.T) {
	if got := Normalize("SELECT a, b, c", 10); got != "SELECT a,…" {
		t.Errorf("cut: %q", got)
	}
	if got := Normalize("SELECT a, b, c", 14); got != "SELECT a, b, c" {
		t.Errorf("exact fit: %q", got)
	}
	if got := Normalize("SELECT a, b, c", 8); got != "SELECT…" {
		t.Errorf("trailing space before the cut: %q", got)
	}
	if got := Normalize("SELECT a", 1); got != "…" {
		t.Errorf("max 1: %q", got)
	}
	huge := "SELECT " + strings.Repeat("abc,", 1<<20)
	if got := Normalize(huge, 200); utf8.RuneCountInString(got) != 200 || !strings.HasSuffix(got, "…") {
		t.Errorf("huge: %d runes", utf8.RuneCountInString(got))
	}
	// A statement cut mid-token by the caller still yields no literal text.
	for _, c := range []struct{ in, want string }{
		{"SELECT 'secr", "SELECT ?"},
		{"SELECT `ta", "SELECT ?"},
		{"SELECT 0x4", "SELECT ?"},
		{"SELECT 0x", "SELECT 0x"},
		{"SELECT 1.5e", "SELECT ?"},
		{"SELECT \xe4\xb8", "SELECT ?"},
		{"SELECT 1 /*! 'a", "SELECT ? ?"},
		{"SELECT 1 /*", "SELECT ?"},
		{"SELECT 1 -", "SELECT ? -"},
		{"SELECT _utf8mb4'", "SELECT ?"},
	} {
		if got := Normalize(c.in, 0); got != c.want {
			t.Errorf("cut input Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"SELECT * FROM T WHERE A = 'x' AND B IN (1, 2)", "select * from t where a = ? and b in (?, ?)"},
		{"select  *\nfrom t -- c\nwhere a=1", "select * from t where a=?"},
		{"SELECT `A``B`, 0X41", "select `a``b`, ?"},
		{"SELECT 0B1, 0x41", "select ?, ?"},
		{"SELECT 1 --c", "select ? - -c"},
		{"SELECT \x81 'MARKER'", "select ?"},
		{"SELECT @MARKER", "select @?"},
		{"CREATE USER u@MARKER", "create user u@?"},
		{"SELECT @a`, 'MARKER' AS m, 1 AS `b`", "select ?"},
		{"SELECT @a{`, 'MARKER' AS m, 1 AS `b`", "select ?"},
		{"SELECT @{`, 'MARKER' AS m, 1 AS `b`", "select ?"},
	} {
		if got := Fingerprint(c.in); got != c.want {
			t.Errorf("Fingerprint(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	long := Fingerprint("SELECT " + strings.Repeat("abc, ", 200))
	if len(long) > maxFingerprint || Fingerprint(long) != long {
		t.Errorf("long fingerprint: %d bytes, not stable", len(long))
	}
	// A token that does not fit is left out whole.
	if got := Fingerprint("SELECT `" + strings.Repeat("x", 300) + "`"); got != "select" {
		t.Errorf("oversized identifier: %q", got)
	}
}

// TestDriverTraffic pins that ordinary driver and ORM statements keep their
// structure, with ? only where a literal was; Fingerprint is the same
// lowercased.
func TestDriverTraffic(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"SELECT /*+ BKA(t1) */ a FROM t1 JOIN t2 ON t1.id = t2.id", "SELECT a FROM t1 JOIN t2 ON t1.id = t2.id"},
		// Executable comments are dropped whole, so a dump preamble reads as nothing.
		{"/*!40101 SET NAMES utf8mb4 */", ""},
		{"SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci", "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"},
		{"SELECT @@session.autocommit, @@version", "SELECT @@session.autocommit, @@version"},
		{"SELECT @x", "SELECT @?"},
		{"SET @x = 5", "SET @? = ?"},
		{"CREATE USER 'u'@'h' IDENTIFIED BY 'pw'", "CREATE USER ?@? IDENTIFIED BY ?"},
		{"CREATE USER u@localhost", "CREATE USER u@?"},
		{"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = ?"},
		{"SELECT * FROM t WHERE id IN (?, ?)", "SELECT * FROM t WHERE id IN (?, ?)"},
		{"SELECT col->'$.a', col->>'$.b' FROM t", "SELECT col->?, col->>? FROM t"},
		{"SELECT `col1`, `t$2`.`a b` FROM `db1`.`t$2`", "SELECT `col1`, `t$2`.`a b` FROM `db1`.`t$2`"},
		{"SELECT t1.c2, t2.c10 FROM t1, t2 WHERE t1.c2 = 3", "SELECT t1.c2, t2.c10 FROM t1, t2 WHERE t1.c2 = ?"},
		{"SELECT * FROM t ORDER BY id LIMIT ?, ?", "SELECT * FROM t ORDER BY id LIMIT ?, ?"},
		{"INSERT INTO t (a, b) VALUES (1, 'x'), (2, 'y')", "INSERT INTO t (a, b) VALUES (?, ?), (?, ?)"},
		{"INSERT INTO t (a, b) VALUES (?, ?) ON DUPLICATE KEY UPDATE b = VALUES(b)", "INSERT INTO t (a, b) VALUES (?, ?) ON DUPLICATE KEY UPDATE b = VALUES(b)"},
		{"CALL p(?, @out)", "CALL p(?, @?)"},
		{"SET autocommit=0", "SET autocommit=?"},
		{"SELECT * FROM t WHERE id = ? FOR UPDATE", "SELECT * FROM t WHERE id = ? FOR UPDATE"},
		{"SELECT COUNT(*) AS `count` FROM `t` WHERE (`t`.`deleted_at` IS NULL)", "SELECT COUNT(*) AS `count` FROM `t` WHERE (`t`.`deleted_at` IS NULL)"},
		// These fail closed from the literal or @ run on: a backslash, a byte >= 0x80, and an @ run followed by one of @[\]^`{|}~.
		{`UPDATE t SET name = 'it\'s' WHERE id = 1`, "UPDATE t SET name = ?"},
		{"UPDATE t SET name = 'café' WHERE id = 1", "UPDATE t SET name = ?"},
		{"SELECT @a|@b FROM t", "SELECT ?"},
	} {
		if got := Normalize(c.in, 0); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
		if got, want := Fingerprint(c.in), strings.ToLower(c.want); got != want {
			t.Errorf("Fingerprint(%q) = %q, want %q", c.in, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"COMMIT", Commit},
		{"commit work and no chain no release", Commit},
		{"/* c */ -- x\n # y\n COMMIT", Commit},
		{"COMMIT; DROP TABLE t", Unclassified},
		{"COMMIT;", Commit},
		{"COMMIT ; -- x\n /* y */ # z", Commit},
		{"COMMIT;;", Unclassified},
		{"COMMIT /*! */", Unclassified},
		{"COMMIT; /*! x */", Unclassified},
		{"XA COMMIT 'x'", Other},
		{"`COMMIT`", Other},
		{"/*!50000 COMMIT */", Unclassified},
		{"/*M! COMMIT */", Unclassified},
		{"/*!*/ COMMIT", Unclassified},
		{"/*+ x */ COMMIT", Commit},
		{"", Unclassified},
		{" /* only */ ", Unclassified},
		{"; COMMIT", Unclassified},
		{"COMMIT\x81", Unclassified},
		{"\x81 COMMIT", Unclassified},
		{"ALTER TABLE t ADD c INT", Implicit},
		{"CREATE TABLE t (a INT)", Implicit},
		{"CREATE TEMPORARY TABLE t (a INT)", Other},
		{"create or replace temporary table t (a int)", Other},
		{"CREATE OR REPLACE TABLE t (a INT)", Implicit},
		// MariaDB commits before a temporary sequence; mysqld has none.
		{"CREATE TEMPORARY SEQUENCE s", Implicit},
		{"create or replace temporary sequence s", Implicit},
		{"CREATE TEMPORARY /*! SEQUENCE */ s", Unclassified},
		{"CREATE /*!32302 TEMPORARY */ TABLE t (a INT)", Unclassified},
		{"DROP TABLE t", Implicit},
		{"DROP TEMPORARY TABLE t", Other},
		// Some client charsets read a high byte after "--" as a space or
		// control character, and the server drops trailing ';' and charset
		// whitespace before lexing: either can make "--" a comment.
		{"CREATE --\xa0\nTEMPORARY TABLE t (a INT)", Unclassified},
		{"DROP --\xa0\nTEMPORARY TABLE t", Unclassified},
		{"create or replace --\xa0\ntemporary table t (a int)", Unclassified},
		{"BEGIN--\xa0", Unclassified},
		{"BEGIN WORK --\x80", Unclassified},
		{"begin --\xa0\n", Unclassified},
		{"--\xa0\nCOMMIT", Unclassified},
		{"--\x80\nBEGIN", Unclassified},
		{"BEGIN--;", Unclassified},
		{"BEGIN WORK--;", Unclassified},
		{"BEGIN--;;", Unclassified},
		{"begin--;\n", Unclassified},
		{"BEGIN--;\xa0", Unclassified},
		{"BEGIN--;x", Other},
		{"DROP PREPARE ps", Other},
		{"drop prepare ps", Other},
		{"DROP /*! PREPARE */ ps", Unclassified},
		{"RENAME TABLE a TO b", Implicit},
		{"TRUNCATE t", Implicit},
		{"GRANT SELECT ON *.* TO u", Implicit},
		{"REVOKE SELECT ON *.* FROM u", Implicit},
		{"INSTALL PLUGIN p SONAME 'p.so'", Implicit},
		{"UNINSTALL PLUGIN p", Implicit},
		{"LOCK TABLES t READ", Implicit},
		{"lock table t write", Implicit},
		{"LOCK /*! TABLES */ t READ", Unclassified},
		{"LOCK INSTANCE FOR BACKUP", Other},
		// UNLOCK TABLES commits only while tables are locked.
		{"UNLOCK TABLES", Other},
		{"UNLOCK INSTANCE", Other},
		{"SET PASSWORD FOR 'u'@'h' = 'p'", Implicit},
		{"set password = 'p'", Implicit},
		{"SET DEFAULT ROLE NONE TO 'u'@'h'", Implicit},
		{"SET DEFAULT ROLE NONE FOR 'u'@'h'", Implicit},
		{"SET /*! PASSWORD */ = 'p'", Unclassified},
		{"SET @a = 1", Other},
		{"SET STATEMENT max_statement_time=1 FOR COMMIT", Unclassified},
		{"SET STATEMENT a=1 FOR CREATE TABLE t (a INT)", Unclassified},
		{"set statement a=1 for select 1", Unclassified},
		{"EXECUTE ps", Unclassified},
		{"EXECUTE ps USING @a", Unclassified},
		{"execute immediate 'commit'", Unclassified},
		{"EXECUTE /*! x */", Unclassified},
		{"PREPARE ps FROM 'COMMIT'", Other},
		{"IMPORT TABLE FROM 'f.sdi'", Implicit},
		{"BACKUP STAGE START", Implicit},
		{"BACKUP LOCK t", Implicit},
		{"BACKUP UNLOCK", Implicit},
		// MySQL commits before these, MariaDB does not: neither Implicit nor Other fits both.
		{"LOAD INDEX INTO CACHE t", Unclassified},
		{"load index into cache t", Unclassified},
		{"LOAD DATA INFILE 'f' INTO TABLE t", Other},
		{"CACHE INDEX t IN c", Unclassified},
		{"START REPLICA", Unclassified},
		{"START SLAVE", Unclassified},
		{"STOP REPLICA", Unclassified},
		{"STOP SLAVE", Unclassified},
		{"START TRANSACTION", Implicit},
		{"START TRANSACTION READ ONLY", Implicit},
		{"START /*! TRANSACTION */", Unclassified},
		{"START GROUP_REPLICATION", Other},
		{"STOP GROUP_REPLICATION", Other},
		{"BEGIN", Implicit},
		{"BEGIN;", Implicit},
		{"begin work", Implicit},
		{"BEGIN WORK;", Implicit},
		{"BEGIN WORK ; -- x", Implicit},
		{"BEGIN WORK; SELECT 1", Unclassified},
		{"BEGIN WORK; END", Unclassified},
		{"begin work ; end;", Unclassified},
		{"BEGIN WORK; /*! END */", Unclassified},
		{"BEGIN;;", Unclassified},
		{"BEGIN NOT ATOMIC SELECT 1; END", Other},
		{"BEGIN /*M! NOT ATOMIC */", Unclassified},
		{"BEGIN WORK /*! x */", Unclassified},
		{"BEGIN 'x'", Other},
		{"ANALYZE TABLE t", Implicit},
		{"ANALYZE NO_WRITE_TO_BINLOG TABLE t", Implicit},
		{"ANALYZE LOCAL TABLE t", Implicit},
		{"ANALYZE SELECT 1", Other},
		{"OPTIMIZE TABLE t", Implicit},
		{"REPAIR TABLE t", Implicit},
		{"CHECK TABLE t", Implicit},
		{"FLUSH TABLES", Implicit},
		{"RESET MASTER", Implicit},
		{"RESET PERSIST", Other},
		{"RESET --\xff\nPERSIST", Unclassified},
		{"CHANGE REPLICATION SOURCE TO SOURCE_HOST='h'", Implicit},
		{"CHANGE REPLICATION FILTER REPLICATE_DO_DB=()", Implicit},
		{"CLONE LOCAL DATA DIRECTORY = '/d'", Implicit},
		{"CLONE := 1", Other},
		{"CHANGE /*! REPLICATION */ SOURCE TO SOURCE_HOST='h'", Unclassified},
		{"CHANGE MASTER TO MASTER_HOST='h'", Unclassified},
		{"CALL p()", Other},
		{"SET autocommit = 1", Other},
		{"ROLLBACK", Other},
		{"LOAD DATA LOCAL INFILE 'f' INTO TABLE t", Other},
		{"SELECT 1", Other},
		{"(SELECT 1)", Other},
		{"[a] COMMIT", Unclassified},
		{"INSERT INTO t VALUES (1); COMMIT", Other},
		{"SELECT 1 /*! x */", Other},
		// Anything that fails closed or executes from a comment, anywhere.
		{"CREATE TABLE t (a INT) /*!80000 x */", Unclassified},
		{"CREATE TABLE t (a INT) COMMENT 'a\\'", Unclassified},
		{"ALTER TABLE t COMMENT '\xe9'", Unclassified},
		{"ALTER TABLE t ADD [b] INT", Unclassified},
		{"DROP TABLE t # \xa0", Unclassified},
		{"TRUNCATE t; -- \x81", Unclassified},
		{"GRANT SELECT ON *.* TO u@h`", Unclassified},
		{"CREATE TABLE t (a INT) COMMENT '[x'", Implicit},
		{"DROP TABLE t; ", Implicit},
		{"CREATE PROCEDURE p() BEGIN SELECT 1; END", Unclassified},
	} {
		if got := Classify(c.in); got != c.want {
			t.Errorf("Classify(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

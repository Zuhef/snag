//go:build integration

package integration

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// cliHello is the statement the mysql client sends after it logs in.
const cliHello = "query select @@version_comment limit ?"

// TestMySQLPassThrough sends traffic no rule touches through the proxy with
// the stock mysql client and PHP mysqlnd, on mysqld and MariaDB. Each
// client sees what the server answers, the server holds what the client
// wrote, and every statement produces exactly one pass event.
func TestMySQLPassThrough(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", "", "--log-level", "debug")

		t.Run("plain queries", func(t *testing.T) {
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct), "-e",
				"CREATE TABLE plain (id INT PRIMARY KEY, v VARCHAR(8)); INSERT INTO plain VALUES (1, 'a'), (2, 'b'); UPDATE plain SET v = 'c' WHERE id = 2; SELECT id, v FROM plain ORDER BY id")
			if err != nil || out != "1\ta\n2\tc" {
				t.Fatalf("mysql: %v\n%s", err, out)
			}
			if got := e.scalar(t, "SELECT GROUP_CONCAT(id, v ORDER BY id) FROM plain"); got != "1a,2c" {
				t.Errorf("server holds %q, want 1a,2c", got)
			}
			wantPassed(t, e.connEvents(t, since), cliHello,
				"query CREATE TABLE plain (id INT PRIMARY KEY, v VARCHAR(?))",
				"query INSERT INTO plain VALUES (?, ?), (?, ?)",
				"query UPDATE plain SET v = ? WHERE id = ?",
				"query SELECT id, v FROM plain ORDER BY id")
		})

		t.Run("multi-statement", func(t *testing.T) {
			e.exec(t, "CREATE TABLE multi (id INT PRIMARY KEY)")
			since := e.mark()
			out, err := e.php(t, `$m = new mysqli($c['host'], $c['user'], $c['pass'], $c['db'], $c['port']);
$m->multi_query("INSERT INTO multi VALUES (1); INSERT INTO multi VALUES (2); SELECT COUNT(*) FROM multi");
do {
	if ($r = $m->store_result()) { echo $r->fetch_row()[0]; }
} while ($m->more_results() && $m->next_result());`, e.acct)
			if err != nil || out != "2" {
				t.Fatalf("php: %v\n%s", err, out)
			}
			if got := e.scalar(t, "SELECT COUNT(*) FROM multi"); got != "2" {
				t.Errorf("server holds %s rows, want 2", got)
			}
			// One COM_QUERY, one event.
			wantPassed(t, e.connEvents(t, since),
				"query INSERT INTO multi VALUES (?); INSERT INTO multi VALUES (?); SELECT COUNT(*) FROM multi")
		})

		t.Run("CALL with several result sets", func(t *testing.T) {
			e.exec(t, "CREATE PROCEDURE two() BEGIN SELECT 1 AS a; SELECT 'x' AS b, 2 AS c; END")
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct), "-e", "CALL two()")
			if err != nil || out != "1\nx\t2" {
				t.Fatalf("mysql: %v\n%s", err, out)
			}
			wantPassed(t, e.connEvents(t, since), cliHello, "query CALL two()")
		})

		t.Run("PDO native prepares", func(t *testing.T) {
			e.exec(t, "CREATE TABLE pdo (id INT PRIMARY KEY, v VARCHAR(32))")
			bound := rand.Text()
			e.secrets = append(e.secrets, bound)
			since := e.mark()
			out, err := e.php(t, `$p = new PDO("mysql:host=$c[host];port=$c[port];dbname=$c[db]", $c['user'], $c['pass'],
	[PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$s = $p->prepare("INSERT INTO pdo (id, v) VALUES (?, ?)");
$s->execute([1, "a"]);
$s->execute([2, "`+bound+`"]);
$q = $p->prepare("SELECT v FROM pdo WHERE id = ?");
$q->execute([2]);
echo $q->fetchColumn();`, e.acct)
			if err != nil || out != bound {
				t.Fatalf("php: %v\n%s", err, out)
			}
			if got := e.scalar(t, "SELECT GROUP_CONCAT(id, v ORDER BY id) FROM pdo"); got != "1a,2"+bound {
				t.Errorf("server holds %q, want 1a,2%s", got, bound)
			}
			// Native prepares run as COM_STMT_EXECUTE: an emulated one
			// would show up as a query.
			wantPassed(t, e.connEvents(t, since),
				"execute INSERT INTO pdo (id, v) VALUES (?, ?)",
				"execute INSERT INTO pdo (id, v) VALUES (?, ?)",
				"execute SELECT v FROM pdo WHERE id = ?")
		})

		t.Run("LOAD DATA LOCAL", func(t *testing.T) {
			e.exec(t, "CREATE TABLE loaded (id INT PRIMARY KEY, v VARCHAR(32))")
			row := rand.Text()
			e.secrets = append(e.secrets, row)
			data := filepath.Join(t.TempDir(), "rows.tsv")
			if err := os.WriteFile(data, []byte("1\ta\n2\tb\n3\t"+row+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			since := e.mark()
			out, err := e.cli(t, e.cnf(t, e.acct), "--local-infile=1", "-e",
				fmt.Sprintf("LOAD DATA LOCAL INFILE '%s' INTO TABLE loaded; SELECT COUNT(*) FROM loaded", data))
			if err != nil || out != "3" {
				t.Fatalf("mysql: %v\n%s", err, out)
			}
			if got := e.scalar(t, "SELECT GROUP_CONCAT(id, v ORDER BY id) FROM loaded"); got != "1a,2b,3"+row {
				t.Errorf("server holds %q, want 1a,2b,3%s", got, row)
			}
			wantPassed(t, e.connEvents(t, since), cliHello,
				"query LOAD DATA LOCAL INFILE ? INTO TABLE loaded",
				"query SELECT COUNT(*) FROM loaded")
		})

		t.Run("change_user", func(t *testing.T) {
			other := e.account(t, "mysql_native_password")
			since := e.mark()
			out, err := e.php(t, `$m = new mysqli($c['host'], $c['user'], $c['pass'], $c['db'], $c['port']);
echo explode("@", $m->query("SELECT CURRENT_USER()")->fetch_row()[0])[0], "\n";
$o = $c['more'][0];
if (!$m->change_user($o['user'], $o['pass'], $c['db'])) { exit(1); }
echo explode("@", $m->query("SELECT CURRENT_USER()")->fetch_row()[0])[0];`, e.acct, other)
			if want := e.acct.user + "\n" + other.user; err != nil || out != want {
				t.Fatalf("php: %v\n%s\nwant:\n%s", err, out, want)
			}
			wantPassed(t, e.connEvents(t, since),
				"query SELECT CURRENT_USER()",
				"query SELECT CURRENT_USER()")
		})
	})
}

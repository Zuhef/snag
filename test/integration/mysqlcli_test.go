//go:build integration

package integration

import (
	"strings"
	"testing"
)

// TestMySQLCLI drives a mysql proxy with the snag CLI: a preset rule added
// with rule add fails UPDATEs with a deadlock, and snag log prints the
// mysql token of the faulted and the passed statement.
func TestMySQLCLI(t *testing.T) {
	forEachMySQL(t, func(t *testing.T, srv mysqlServer) {
		e := startMySQLSnag(t, srv, "", "rules: []\n")
		out := e.snag.CLI("rule", "add", "--preset", "mysql_deadlock", "--proxy", "db", "--match", `statement=^\s*update`)
		if !strings.Contains(out, "added rule mysql-deadlock on db: on, trigger always, actions mysql_error") {
			t.Fatalf("rule add: %q", out)
		}
		e.exec(t, "CREATE TABLE t (k INT)")
		cnf := e.cnf(t, e.acct)
		if out, err := e.cli(t, cnf, "-e", "UPDATE t SET k = 1"); err == nil ||
			out != "ERROR 1213 (40001) at line 1: Deadlock found when trying to get lock; try restarting transaction" {
			t.Fatalf("mysql UPDATE: %v\n%s", err, out)
		}
		if out, err := e.cli(t, cnf, "-N", "-e", "SELECT 7"); err != nil || out != "7" {
			t.Fatalf("mysql SELECT: %v\n%s", err, out)
		}

		var fault, pass string
		waitFor(t, "snag log to show both statements", func() bool {
			fault, pass = "", ""
			for _, l := range strings.Split(e.snag.CLI("log", "--proxy", "db", "--limit", "1000"), "\n") {
				switch {
				case strings.Contains(l, " fault ") && strings.HasSuffix(l, "UPDATE t SET k = ?"):
					fault = l
				case strings.Contains(l, " pass ") && strings.HasSuffix(l, "SELECT ?"):
					pass = l
				}
			}
			return fault != "" && pass != ""
		})
		if !strings.Contains(fault, " [mysql-deadlock/mysql_error] sqlstate=40001 dur=") ||
			!strings.HasSuffix(fault, " mysql=command:query,errno:1213,rollback:true UPDATE t SET k = ?") {
			t.Errorf("fault line %q", fault)
		}
		if !strings.HasSuffix(pass, " mysql=command:query SELECT ?") {
			t.Errorf("pass line %q", pass)
		}
		js := e.snag.CLI("log", "--proxy", "db", "--kind", "fault", "--json")
		if !strings.Contains(js, `"mysql":{"command":"query","errno":1213,"rollback":true}`) {
			t.Errorf("snag log --json: %s", js)
		}
	})
}

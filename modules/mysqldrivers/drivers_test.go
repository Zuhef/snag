//go:build integration

package mysqldrivers_test

import (
	"context"
	"crypto/rand"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestInterpolateParams checks that with interpolateParams the driver sends
// a statement with arguments as one COM_QUERY, and without it as a
// prepared statement, and that snag sees and relays both: the events name
// the command, the rows reach the server, and the binary result set of the
// prepared SELECT comes back intact.
func TestInterpolateParams(t *testing.T) {
	forEachServer(t, func(t *testing.T, srv server) {
		e := start(t, srv, "")
		e.exec(t, "CREATE TABLE "+e.db+".ip (k INT, v VARCHAR(16))")
		// The driver interpolates the string as 'it\'s \\ é': from a
		// backslash or a byte >= 0x80 in a literal, the logged text of the
		// rest of the statement is one ?, whatever the client's charset.
		for k, mode := range []struct {
			interpolate     bool
			command, insert string
		}{{true, "query", "INSERT INTO ip (k, v) VALUES (?, ?"}, {false, "execute", "INSERT INTO ip (k, v) VALUES (?, ?)"}} {
			db := e.open(t, mode.interpolate)
			if _, err := db.Exec("INSERT INTO ip (k, v) VALUES (?, ?)", k, `it's \ é`); err != nil {
				t.Fatalf("interpolateParams=%v: insert: %v", mode.interpolate, err)
			}
			var v string
			if err := db.QueryRow("SELECT v FROM ip WHERE k = ?", k).Scan(&v); err != nil || v != `it's \ é` {
				t.Fatalf("interpolateParams=%v: select: %q, %v", mode.interpolate, v, err)
			}
			got := e.closed(t, db)
			wantConns(t, got[len(got)-1:], []string{
				"pass " + mode.command + " " + mode.insert,
				"pass " + mode.command + " SELECT v FROM ip WHERE k = ?",
			})
		}
		if got := e.ints(t, "SELECT k FROM "+e.db+".ip WHERE v = 'it''s \\\\ é' ORDER BY k"); !slices.Equal(got, []int{0, 1}) {
			t.Fatalf("rows on the server: %v", got)
		}
	})
}

// TestPoolAfterTerminate checks database/sql over a connection snag
// terminates: the call that was terminated fails, the statement never
// reaches the server, a connection pinned with DB.Conn then fails with
// driver.ErrBadConn, and the pool goes on with a new server connection
// without the caller seeing an error.
func TestPoolAfterTerminate(t *testing.T) {
	forEachServer(t, func(t *testing.T, srv server) {
		e := start(t, srv, `rules:
  - {name: term, proxy: db, match: {statement: "^insert into pt "}, trigger: {first_n: 2}, actions: [mysql_terminate]}
`)
		e.exec(t, "CREATE TABLE "+e.db+".pt (k INT)")
		ctx := context.Background()
		db := e.open(t, false)
		ids := []int64{0}
		id := func() {
			t.Helper()
			var n int64
			if err := db.QueryRow("SELECT CONNECTION_ID()").Scan(&n); err != nil {
				t.Fatalf("SELECT CONNECTION_ID() after %d connections: %v", len(ids)-1, err)
			}
			ids = append(ids, n)
		}

		// Through the pool: the terminated call fails, and is not retried
		// because the driver had already sent it.
		id()
		_, err := db.Exec("INSERT INTO pt (k) VALUES (1)")
		if !errors.Is(err, mysql.ErrInvalidConn) || errors.Is(err, driver.ErrBadConn) {
			t.Fatalf("terminated insert through the pool: %v, want %v", err, mysql.ErrInvalidConn)
		}
		id()

		// Pinned: the next call on the dead connection gets ErrBadConn.
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ExecContext(ctx, "INSERT INTO pt (k) VALUES (2)"); !errors.Is(err, mysql.ErrInvalidConn) {
			t.Fatalf("terminated insert on a pinned connection: %v, want %v", err, mysql.ErrInvalidConn)
		}
		if _, err := c.ExecContext(ctx, "SELECT 1"); !errors.Is(err, driver.ErrBadConn) {
			t.Fatalf("next call on the pinned connection: %v, want %v", err, driver.ErrBadConn)
		}
		c.Close()
		id()
		if _, err := db.Exec("INSERT INTO pt (k) VALUES (3)"); err != nil {
			t.Fatalf("insert after the rule's two terminations: %v", err)
		}
		if ids[1] == ids[2] || ids[2] == ids[3] || ids[1] == ids[3] {
			t.Fatalf("server connection ids %v: want a new one after each termination", ids[1:])
		}
		if n := db.Stats().OpenConnections; n != 1 {
			t.Fatalf("pool holds %d connections, want 1", n)
		}

		wantConns(t, e.closed(t, db),
			[]string{"pass query SELECT CONNECTION_ID()", "fault query INSERT INTO pt (k) VALUES (?) [term/mysql_terminate]"},
			[]string{"pass query SELECT CONNECTION_ID()", "fault query INSERT INTO pt (k) VALUES (?) [term/mysql_terminate]"},
			[]string{"pass query SELECT CONNECTION_ID()", "pass query INSERT INTO pt (k) VALUES (?)"})
		if got := e.ints(t, "SELECT k FROM "+e.db+".pt"); !slices.Equal(got, []int{3}) {
			t.Fatalf("rows on the server: %v, want only the insert after the terminations", got)
		}
	})
}

// TestDeadlockRetry checks a transaction retry loop against the
// mysql_deadlock preset: the faulted UPDATE returns 1213/40001 with the
// preset's message, snag has rolled the transaction back, and the retried
// transaction commits exactly once. The table has no key, so a first
// attempt that leaked would show as a second row.
func TestDeadlockRetry(t *testing.T) {
	forEachServer(t, func(t *testing.T, srv server) {
		e := start(t, srv, `rules:
  - {name: dl, proxy: db, match: {statement: "^update dr "}, trigger: {first_n: 1}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
`)
		e.exec(t, "CREATE TABLE "+e.db+".dr (k INT)")
		db := e.open(t, false)
		attempts := 0
		for {
			attempts++
			if attempts > 3 {
				t.Fatal("no commit after 3 attempts")
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("INSERT INTO dr (k) VALUES (1)"); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec("UPDATE dr SET k = 2 WHERE k = 1")
			var me *mysql.MySQLError
			if errors.As(err, &me) && me.Number == 1213 {
				if string(me.SQLState[:]) != "40001" || me.Message != "Deadlock found when trying to get lock; try restarting transaction" {
					t.Fatalf("deadlock error: %+v", me)
				}
				if err := tx.Rollback(); err != nil {
					t.Fatalf("rollback after the deadlock: %v", err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("update: %v", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			break
		}
		if attempts != 2 {
			t.Fatalf("committed on attempt %d, want 2", attempts)
		}
		wantConns(t, e.closed(t, db), []string{
			"pass query START TRANSACTION",
			"pass query INSERT INTO dr (k) VALUES (?)",
			"fault query UPDATE dr SET k = ? WHERE k = ? [dl/mysql_error] 1213 40001 rollback",
			"pass query ROLLBACK",
			"pass query START TRANSACTION",
			"pass query INSERT INTO dr (k) VALUES (?)",
			"pass query UPDATE dr SET k = ? WHERE k = ?",
			"pass query COMMIT",
		})
		if got := e.ints(t, "SELECT k FROM "+e.db+".dr"); !slices.Equal(got, []int{2}) {
			t.Fatalf("rows on the server: %v, want exactly one row 2", got)
		}
	})
}

// TestEd25519 logs in through snag with an account of MariaDB's ed25519
// plugin, which this driver speaks and the mysql client and mysqlnd do
// not: the login works and its statements pass and fault as any other.
// mysqld has no ed25519 plugin and refuses such an account.
func TestEd25519(t *testing.T) {
	forEachServer(t, func(t *testing.T, srv server) {
		e := start(t, srv, `rules:
  - {name: dl, proxy: db, match: {statement: "^update ed "}, actions: [{mysql_error: {preset: mysql_deadlock}}]}
`)
		user, pass := "snag_dr_"+strings.ToLower(rand.Text()[:12]), rand.Text()
		t.Cleanup(func() { e.admin.Exec(fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%'", user)) })
		if srv.name == "mysqld" {
			_, err := e.admin.Exec(fmt.Sprintf("CREATE USER '%s'@'%%' IDENTIFIED WITH ed25519 BY '%s'", user, pass))
			var me *mysql.MySQLError
			if !errors.As(err, &me) || me.Number != 1524 || me.Message != "Plugin 'ed25519' is not loaded" {
				t.Fatalf("ed25519 account on mysqld: %v, want ERROR 1524", err)
			}
			return
		}
		var status string
		if err := e.admin.QueryRow("SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'ed25519'").Scan(&status); err != nil || status != "ACTIVE" {
			t.Fatalf("ed25519 plugin: %q, %v; scripts/mariadb-test-server.sh loads it at start: stop and start the container again", status, err)
		}
		e.exec(t, fmt.Sprintf("CREATE USER '%s'@'%%' IDENTIFIED VIA ed25519 USING PASSWORD('%s')", user, pass))
		e.exec(t, fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO '%s'@'%%'", e.db, user))
		e.exec(t, "CREATE TABLE "+e.db+".ed (k INT)")
		e.user, e.pass = user, pass
		e.secrets = append(e.secrets, pass)
		db := e.open(t, false)
		var who string
		if err := db.QueryRow("SELECT CURRENT_USER()").Scan(&who); err != nil || !strings.HasPrefix(who, user+"@") {
			t.Fatalf("login through snag: %q, %v", who, err)
		}
		if _, err := db.Exec("INSERT INTO ed (k) VALUES (1)"); err != nil {
			t.Fatal(err)
		}
		var me *mysql.MySQLError
		if _, err := db.Exec("UPDATE ed SET k = 2"); !errors.As(err, &me) || me.Number != 1213 {
			t.Fatalf("faulted update: %v, want ERROR 1213", err)
		}
		wantConns(t, e.closed(t, db), []string{
			"pass query SELECT CURRENT_USER()",
			"pass query INSERT INTO ed (k) VALUES (?)",
			"fault query UPDATE ed SET k = ? [dl/mysql_error] 1213 40001 rollback",
		})
		if got := e.ints(t, "SELECT k FROM "+e.db+".ed"); !slices.Equal(got, []int{1}) {
			t.Fatalf("rows on the server: %v, want the inserted row unchanged", got)
		}
	})
}

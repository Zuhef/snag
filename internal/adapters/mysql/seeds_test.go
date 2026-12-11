package mysql

import (
	"crypto/rand"
	"errors"
	"flag"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
)

var updateSeeds = flag.Bool("update", false, "re-record testdata/*.s2c from the servers at SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN")

// TestRecordSeeds records what real servers send during a short session,
// for the fuzz seeds. Only the server-to-client direction is kept, and the
// session logs in as a throwaway mysql_native_password account that is
// dropped afterwards, so the few password-derived bytes a server sends
// (MariaDB's certificate check digest) belong to no account:
//
//	SNAG_TEST_MYSQL_DSN=$(scripts/mysql-test-server.sh start) \
//	SNAG_TEST_MARIADB_DSN=$(scripts/mariadb-test-server.sh start) \
//	  go test ./internal/adapters/mysql -run TestRecordSeeds -update
func TestRecordSeeds(t *testing.T) {
	if !*updateSeeds {
		t.Skip("run with -update to re-record the seeds")
	}
	for _, srv := range []struct{ env, name, auth string }{
		{"SNAG_TEST_MYSQL_DSN", "mysqld", "IDENTIFIED WITH mysql_native_password BY"},
		{"SNAG_TEST_MARIADB_DSN", "mariadb", "IDENTIFIED BY"}, // native is MariaDB's default
	} {
		u, err := url.Parse(os.Getenv(srv.env))
		if err != nil || u.Scheme != "mysql" || u.Host == "" {
			t.Fatalf("%s must be mysql://user:password@host:port/", srv.env)
		}
		pass, _ := u.User.Password()
		admin, err := mysqltest.Dial(u.Host, mysqltest.Config{User: u.User.Username(), Password: pass})
		if err != nil {
			t.Fatal(err)
		}
		user, pass := "snag_seed_"+rand.Text()[:8], rand.Text()
		if _, err := admin.Query("CREATE USER '" + user + "'@'%' " + srv.auth + " '" + pass + "'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { admin.Query("DROP USER '" + user + "'@'%'"); admin.Close() })
		rec, err := mysqltest.NewRecorder(u.Host)
		if err != nil {
			t.Fatal(err)
		}
		modes := []struct {
			name string
			caps uint32
		}{{"de", mysqltest.DefaultCaps}, {"eof", mysqltest.DefaultCaps &^ mysqltest.CapDeprecateEOF}}
		for _, m := range modes {
			c, err := mysqltest.Dial(rec.Addr(), mysqltest.Config{User: user, Password: pass, Caps: m.caps})
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{"SELECT 1 AS n, 'a' AS s, NULL", "DO 1; SELECT 2"} {
				if _, err := c.Query(q); err != nil {
					t.Fatal(err)
				}
			}
			var se *mysqltest.ServerError
			if _, err := c.Query("SELEC 1"); !errors.As(err, &se) {
				t.Fatalf("syntax error: %v", err)
			}
			st, err := c.Prepare("SELECT ? + 1, ?")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Execute(st, int64(1), "x"); err != nil {
				t.Fatal(err)
			}
			c.Close()
		}
		rec.Close()
		caps := rec.Captures()
		if len(caps) != len(modes) {
			t.Fatalf("%d captures", len(caps))
		}
		for i, m := range modes {
			f := filepath.Join("testdata", srv.name+"-"+m.name+".s2c")
			if err := os.WriteFile(f, caps[i].ServerToClient, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

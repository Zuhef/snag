// Package mysqldrivers tests snag's mysql proxy with the Go MySQL driver
// github.com/go-sql-driver/mysql and database/sql. It holds tests only.
//
// It is a separate Go module so that the driver stays out of snag's own
// go.mod and binary. It does not import snag: the tests build the snag
// binary from the repository root (or use the one named by SNAG_BIN), run
// it, and talk to it over its HTTP API and the MySQL protocol.
//
// The tests build with the integration tag and run against the servers
// named by SNAG_TEST_MYSQL_DSN and SNAG_TEST_MARIADB_DSN
// (mysql://user:password@host:port/, as scripts/mysql-test-server.sh and
// scripts/mariadb-test-server.sh print them). They fail without the first
// and skip the MariaDB cases without the second. scripts/integration.sh
// runs them:
//
//	go -C modules/mysqldrivers test -tags integration -race -count=1 ./...
//
// # Licence
//
// github.com/go-sql-driver/mysql is under the Mozilla Public License 2.0.
// This module uses it unmodified, only in tests, and does not distribute
// it; snag itself is MIT and never links it.
package mysqldrivers

package events

import sqllex "github.com/zuhef/snag/internal/sqllex/mysql"

// NormalizeMySQL turns a MySQL or MariaDB statement into a short,
// literal-free form that is safe to record, with the cut rules of
// NormalizeSQL; see the sqllex/mysql package for the lexing rules.
func NormalizeMySQL(sql string, max int) string { return sqllex.Normalize(sql, max) }

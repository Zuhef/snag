package mysql

import (
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"

	sqlmysql "github.com/zuhef/snag/internal/sqllex/mysql"
)

// The transaction statements sent before a SIGNAL. AND NO CHAIN NO RELEASE
// overrides completion_type, which could chain a new transaction or end
// the session.
const (
	preludeRollback = "ROLLBACK AND NO CHAIN NO RELEASE"
	preludeCommit   = "COMMIT AND NO CHAIN NO RELEASE"
)

// signalText is the most characters of MESSAGE_TEXT, a VARCHAR(128) that
// strict mysqld refuses to truncate.
const signalText = 128

// maxSubErr is the largest error packet read where a substitute's answer
// belongs.
const maxSubErr = 4 << 10

// applicable reports whether e can be applied to the statement st: the
// server must answer its SIGNAL with exactly that error, and nothing may
// depend on the replaced statement.
func applicable(e *ErrorSpec, st StatementInfo) bool {
	if e.Errno == 0 || e.Errno == 0xFFFF || len(e.SQLState) != 5 || st.Skip != "" ||
		st.Class == sqlmysql.Unclassified && !e.Rollback {
		return false
	}
	for i := range 5 {
		if c := e.SQLState[i]; (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	// Class 00 is refused with another error and class 01 is a warning
	// that answers OK; class 02 raises the error.
	return e.SQLState[:2] != "00" && e.SQLState[:2] != "01"
}

// prelude is the transaction statement sent before the SIGNAL that
// replaces a statement of class with e, "" for none: a faulted COMMIT ends
// its transaction, as a failed one does, a statement that commits
// implicitly commits earlier work even when it fails, and Rollback rolls
// back whatever the statement.
func prelude(class string, rollback bool) string {
	switch {
	case rollback || class == sqlmysql.Commit:
		return preludeRollback
	case class == sqlmysql.Implicit:
		return preludeCommit
	}
	return ""
}

// signal is the statement that has the server raise e: the message goes
// as a hex literal, immune to the session's sql_mode, cut to signalText
// characters, and k numbers it for server logs.
func signal(e *ErrorSpec, k uint64) string {
	msg := strings.ToValidUTF8(e.Message, "\uFFFD")
	i, chars := 0, 0
	for ; i < len(msg) && chars < signalText; chars++ {
		_, w := utf8.DecodeRuneInString(msg[i:])
		i += w
	}
	return "SIGNAL SQLSTATE '" + e.SQLState + "' SET MYSQL_ERRNO = " + strconv.Itoa(int(e.Errno)) +
		", MESSAGE_TEXT = _utf8mb4 X'" + hex.EncodeToString([]byte(msg[:i])) + "' /* snag " + strconv.FormatUint(k, 10) + " */"
}

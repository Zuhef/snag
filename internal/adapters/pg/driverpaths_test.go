package pg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// driverTools returns the Python interpreter (with psycopg 3) and the pgJDBC
// jar that TestDrivers (build tag drivers) runs: SNAG_PYTHON and
// SNAG_JDBC_JAR as given, otherwise snag/venv/bin/python and
// snag/jdbc/postgresql.jar in the user's cache directory
// ($XDG_CACHE_HOME or ~/.cache on Linux). The defaults are never in a shared
// directory such as /var/tmp, where another local user could create them
// first and have the tester run their code.
func driverTools() (python, jar string, err error) {
	python, jar = os.Getenv("SNAG_PYTHON"), os.Getenv("SNAG_JDBC_JAR")
	if python != "" && jar != "" {
		return python, jar, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", "", err
	}
	if python == "" {
		python = filepath.Join(cache, "snag", "venv", "bin", "python")
	}
	if jar == "" {
		jar = filepath.Join(cache, "snag", "jdbc", "postgresql.jar")
	}
	return python, jar, nil
}

// TestDriverToolDefaultsArePerUser checks that the driver tests never default
// to a fixed path in a shared directory such as /var/tmp, where another local
// user could create the interpreter or jar first and have the tester run it.
func TestDriverToolDefaultsArePerUser(t *testing.T) {
	t.Setenv("SNAG_PYTHON", "")
	t.Setenv("SNAG_JDBC_JAR", "")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip("no user cache directory:", err)
	}
	python, jar, err := driverTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{python, jar} {
		if !strings.HasPrefix(p, filepath.Join(cache, "snag")+string(filepath.Separator)) {
			t.Errorf("default %s is not under the user cache directory %s", p, cache)
		}
	}

	t.Setenv("SNAG_PYTHON", "/opt/py/bin/python")
	t.Setenv("SNAG_JDBC_JAR", "/opt/jdbc.jar")
	if python, jar, err = driverTools(); err != nil || python != "/opt/py/bin/python" || jar != "/opt/jdbc.jar" {
		t.Errorf("explicit settings: got %q, %q, %v", python, jar, err)
	}
}

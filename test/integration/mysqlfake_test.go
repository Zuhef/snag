//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The fake mysqld, mysql, docker and MariaDB container that the script tests
// put on PATH: the test binary re-executed with SNAG_INTEG_CHILD set to
// "mysqld", "mysql", "docker" or "mariadb-container". The fake servers
// really listen (so the scripts' port ownership checks see real listeners)
// and speak a one-line text protocol with the fake mysql client:
// "user\tpassword\tquery\n" in, "OK\tanswer\n" or "ERR\tmessage\n" out.
// They never run longer than fakeLifetime.

// mariadbImage is the image reference scripts/mariadb-test-server.sh must
// run.
const mariadbImage = "mariadb:11.4@sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476"

// mysqlArgs parses --key=value and --flag arguments.
func mysqlArgs(args []string) map[string]string {
	m := map[string]string{}
	for _, a := range args {
		k, v, _ := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		m[k] = v
	}
	return m
}

func appendPID(envName string) {
	if p := os.Getenv(envName); p != "" {
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
			fmt.Fprintln(f, os.Getpid())
			f.Close()
		}
	}
}

func fakeMySQLD(args []string) int {
	if len(args) == 0 || args[0] != "--no-defaults" {
		fmt.Fprintln(os.Stderr, "fake mysqld: --no-defaults must come first")
		return 2
	}
	a := mysqlArgs(args[1:])
	logf := func(format string, v ...any) {
		if f, err := os.OpenFile(a["log-error"], os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
			fmt.Fprintf(f, format+"\n", v...)
			f.Close()
		}
	}
	if a["log-error"] == "" || a["datadir"] == "" {
		fmt.Fprintln(os.Stderr, "fake mysqld: want --log-error and --datadir")
		return 2
	}
	if os.Geteuid() == 0 && a["user"] != "root" {
		logf("[ERROR] [MY-010123] [Server] Fatal error: Please read \"Security\" section of the manual to find out how to run mysqld as root!")
		return 1
	}
	if _, ok := a["initialize-insecure"]; ok {
		return fakeMySQLDInit(a, logf)
	}
	appendPID("STUB_MYSQLD_PIDS")
	pw, err := os.ReadFile(filepath.Join(a["datadir"], "fake-auth"))
	if err != nil {
		logf("[ERROR] [MY-010119] [Server] Aborting: %v", err)
		return 1
	}
	if fi, err := os.Stat(a["secure-file-priv"]); err != nil || !fi.IsDir() {
		logf("[ERROR] [MY-010095] [Server] Failed to access directory for --secure-file-priv.")
		return 1
	}
	if os.Getenv("STUB_MYSQLD_FAIL") != "" {
		logf("[ERROR] [MY-010119] [Server] Aborting (stub failure)")
		return 1
	}
	if a["bind-address"] != "127.0.0.1" {
		logf("[ERROR] fake mysqld: want --bind-address=127.0.0.1")
		return 1
	}
	var lns []net.Listener
	if os.Getenv("STUB_MYSQLD_NOLISTEN") == "" {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", a["port"]))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				logf("[ERROR] [MY-010262] [Server] Can't start server: Bind on TCP/IP port: Address already in use")
			} else {
				logf("[ERROR] listen: %v", err)
			}
			return 1
		}
		lns = append(lns, ln)
	}
	// The X Protocol plugin listens on a second port unless it is off.
	if a["mysqlx"] != "OFF" || os.Getenv("STUB_MYSQLD_XPORT") != "" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			logf("[ERROR] listen: %v", err)
			return 1
		}
		lns = append(lns, ln)
	}
	_ = os.Remove(a["socket"])
	uln, err := net.Listen("unix", a["socket"])
	if err != nil {
		logf("[ERROR] unix listen: %v", err)
		return 1
	}
	lns = append(lns, uln)
	if err := os.WriteFile(a["pid-file"], []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		logf("[ERROR] pid file: %v", err)
		return 1
	}
	logf("[System] [MY-010931] [Server] /usr/sbin/mysqld: ready for connections. port: %s", a["port"])
	answer := func(user, pass, query string) (string, bool) {
		if (user != "root" && user != "snag_native") || pass != strings.TrimSpace(string(pw)) {
			return fmt.Sprintf("ERROR 1045 (28000): Access denied for user '%s'@'localhost'", user), false
		}
		if query == "SELECT @@datadir" {
			return filepath.Clean(a["datadir"]) + "/", true
		}
		return "ERROR 1064 (42000): fake mysqld cannot run " + query, false
	}
	if os.Getenv("STUB_MYSQLD_MUTE") != "" {
		// A wedged server: it accepts connections but never answers.
		answer = func(string, string, string) (string, bool) { time.Sleep(fakeLifetime); return "", false }
	}
	serveFakeSQL(lns, answer)
	return 0
}

var initPassword = regexp.MustCompile(`ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '([0-9a-f]{64})';`)

// fakeMySQLDInit creates the data directory and keeps the password the init
// file gives root, after checking that the file also creates snag_native.
func fakeMySQLDInit(a map[string]string, logf func(string, ...any)) int {
	if os.Getenv("STUB_MYSQLD_INIT_FAIL") != "" {
		logf("[ERROR] [MY-013236] [Server] stub initialize failure")
		return 1
	}
	if ents, err := os.ReadDir(a["datadir"]); err == nil && len(ents) > 0 {
		logf("[ERROR] [MY-010457] [Server] --initialize specified but the data directory has files in it. Aborting.")
		return 1
	}
	b, err := os.ReadFile(a["init-file"])
	if err != nil {
		logf("[ERROR] init file: %v", err)
		return 1
	}
	m := initPassword.FindSubmatch(b)
	if m == nil || !strings.Contains(string(b), fmt.Sprintf("CREATE USER 'snag_native'@'localhost' IDENTIFIED WITH mysql_native_password BY '%s';", m[1])) {
		logf("[ERROR] init file lacks the root password or the snag_native user:\n%s", b)
		return 1
	}
	if err := os.MkdirAll(a["datadir"], 0o700); err != nil {
		logf("[ERROR] %v", err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(a["datadir"], "fake-auth"), m[1], 0o600); err != nil {
		logf("[ERROR] %v", err)
		return 1
	}
	return 0
}

// serveFakeSQL answers fake-protocol requests on lns for fakeLifetime.
func serveFakeSQL(lns []net.Listener, answer func(user, pass, query string) (string, bool)) {
	for _, ln := range lns {
		go func(ln net.Listener) {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
					line, err := bufio.NewReader(conn).ReadString('\n')
					if err != nil {
						return
					}
					f := strings.SplitN(strings.TrimSuffix(line, "\n"), "\t", 3)
					if len(f) != 3 {
						fmt.Fprintf(conn, "ERR\tbad request\n")
						return
					}
					if out, ok := answer(f[0], f[1], f[2]); ok {
						fmt.Fprintf(conn, "OK\t%s\n", out)
					} else {
						fmt.Fprintf(conn, "ERR\t%s\n", out)
					}
				}()
			}
		}(ln)
	}
	time.Sleep(fakeLifetime)
}

// fakeMySQLClient is "mysql --defaults-file=<cnf> [-N] [-B]
// [--connect-timeout=<s>] -e <query>". It refuses a password on the command
// line or in MYSQL_PWD and an option file that group or others can read. As
// the real client, it takes the host and port from MYSQL_HOST and
// MYSQL_TCP_PORT when the option file names none, and waits for the server
// without a limit unless --connect-timeout is given (fakeLifetime here).
func fakeMySQLClient(args []string) int {
	if len(args) == 0 || !strings.HasPrefix(args[0], "--defaults-file=") {
		fmt.Fprintln(os.Stderr, "fake mysql: --defaults-file must come first")
		return 2
	}
	if _, ok := os.LookupEnv("MYSQL_PWD"); ok {
		fmt.Fprintln(os.Stderr, "fake mysql: refusing MYSQL_PWD")
		return 9
	}
	cnf := strings.TrimPrefix(args[0], "--defaults-file=")
	query, timeout := "", fakeLifetime
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-e" && i+1 < len(args):
			query = args[i+1]
			i++
		case strings.HasPrefix(a, "--connect-timeout="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--connect-timeout="))
			if err != nil || n <= 0 {
				fmt.Fprintf(os.Stderr, "fake mysql: bad %s\n", a)
				return 2
			}
			timeout = time.Duration(n) * time.Second
		case a == "-N", a == "-B":
		case strings.HasPrefix(a, "-p"), strings.HasPrefix(a, "--password"):
			fmt.Fprintln(os.Stderr, "fake mysql: refusing a password on the command line")
			return 9
		default:
			fmt.Fprintf(os.Stderr, "fake mysql: unexpected argument %q\n", a)
			return 2
		}
	}
	fi, err := os.Stat(cnf)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "fake mysql: option file %s missing or readable by others\n", cnf)
		return 9
	}
	b, _ := os.ReadFile(cnf)
	c := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			c[k] = v
		}
	}
	for k, env := range map[string]string{"host": "MYSQL_HOST", "port": "MYSQL_TCP_PORT"} {
		if _, ok := c[k]; !ok {
			c[k] = os.Getenv(env)
		}
	}
	network, addr := "unix", c["socket"]
	if c["protocol"] == "TCP" || (c["host"] != "" && c["host"] != "localhost") || addr == "" {
		network, addr = "tcp", net.JoinHostPort(c["host"], c["port"])
	}
	conn, err := net.DialTimeout(network, addr, timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR 2002 (HY000): Can't connect to %s: %v\n", addr, err)
		return 1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "%s\t%s\t%s\n", c["user"], c["password"], query)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR 2013 (HY000): Lost connection to MySQL server")
		return 1
	}
	status, out, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
	if status != "OK" {
		fmt.Fprintln(os.Stderr, out)
		return 1
	}
	fmt.Println(out)
	return 0
}

// procRunning reports whether pid exists and is not a zombie.
func procRunning(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(b, ')')
	return i >= 0 && i+2 < len(b) && b[i+2] != 'Z'
}

// nativeHash is MariaDB's mysql_native_password hash of pw.
func nativeHash(pw string) string {
	h1 := sha1.Sum([]byte(pw))
	h2 := sha1.Sum(h1[:])
	return "*" + strings.ToUpper(hex.EncodeToString(h2[:]))
}

// fakeDocker keeps its containers as files in STUB_DOCKER_DIR: the file
// named by the container id holds "<pid> <port>".
func fakeDocker(args []string) int {
	dir := os.Getenv("STUB_DOCKER_DIR")
	if dir == "" || len(args) == 0 {
		fmt.Fprintln(os.Stderr, "fake docker: want STUB_DOCKER_DIR and a command")
		return 2
	}
	if os.Getenv("STUB_DOCKER_DOWN") != "" {
		fmt.Fprintln(os.Stderr, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
		return 1
	}
	container := func(id string) (pid int, port string, ok bool) {
		b, err := os.ReadFile(filepath.Join(dir, filepath.Base(id)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error response from daemon: No such container: %s\n", id)
			return 0, "", false
		}
		p, port, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
		pid, _ = strconv.Atoi(p)
		return pid, port, true
	}
	switch {
	case args[0] == "info":
		fmt.Println("Server Version: fake")
		return 0
	case len(args) == 3 && args[0] == "image" && args[1] == "inspect":
		if os.Getenv("STUB_DOCKER_NOIMAGE") != "" || args[2] != mariadbImage {
			fmt.Fprintf(os.Stderr, "Error response from daemon: No such image: %s\n", args[2])
			return 1
		}
		fmt.Println("[]")
		return 0
	case args[0] == "run":
		return fakeDockerRun(dir, args[1:])
	case len(args) == 3 && args[0] == "port" && args[2] == "3306/tcp":
		_, port, ok := container(args[1])
		if !ok {
			return 1
		}
		fmt.Println("127.0.0.1:" + port)
		return 0
	case len(args) == 4 && args[0] == "inspect" && args[1] == "-f" && args[2] == "{{.State.Running}}":
		pid, _, ok := container(args[3])
		if !ok {
			return 1
		}
		fmt.Println(procRunning(pid))
		return 0
	case len(args) == 2 && args[0] == "stop":
		pid, _, ok := container(args[1])
		if !ok {
			return 1
		}
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
		for i := 0; i < 100 && procRunning(pid); i++ {
			time.Sleep(50 * time.Millisecond)
		}
		_ = os.Remove(filepath.Join(dir, filepath.Base(args[1])))
		fmt.Println(args[1])
		return 0
	}
	fmt.Fprintf(os.Stderr, "fake docker: unexpected command %q\n", args)
	return 2
}

func fakeDockerRun(dir string, args []string) int {
	var envFile, publish, image string
	var command []string // the arguments after the image
	flags := map[string]bool{}
	for i := 0; i < len(args) && command == nil; i++ {
		switch a := args[i]; {
		case (a == "--env-file" || a == "-p") && i+1 < len(args):
			if a == "-p" {
				publish = args[i+1]
			} else {
				envFile = args[i+1]
			}
			i++
		case a == "--rm", a == "-d", a == "--pull=never":
			flags[a] = true
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "fake docker: unexpected run option %q\n", a)
			return 125
		default:
			image, command = a, args[i+1:]
		}
	}
	host, port, ok := strings.Cut(strings.TrimSuffix(publish, ":3306"), ":")
	if len(flags) != 3 || image != mariadbImage || host != "127.0.0.1" || !ok || !strings.HasSuffix(publish, ":3306") ||
		strings.Join(command, " ") != "--max-allowed-packet=64M --plugin-load-add=auth_ed25519" {
		fmt.Fprintf(os.Stderr, "fake docker: want --rm -d --pull=never -p 127.0.0.1:<port>:3306 %s --max-allowed-packet=64M --plugin-load-add=auth_ed25519, got %q\n", mariadbImage, args)
		return 125
	}
	fi, err := os.Stat(envFile)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "fake docker: env file %q missing or readable by others\n", envFile)
		return 125
	}
	b, _ := os.ReadFile(envFile)
	hash := ""
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "MARIADB_ROOT_PASSWORD_HASH="); ok {
			hash = v
		}
	}
	if hash == "" {
		fmt.Fprintln(os.Stderr, "fake docker: the env file sets no MARIADB_ROOT_PASSWORD_HASH")
		return 125
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if c, _ := os.ReadFile(filepath.Join(dir, e.Name())); strings.HasSuffix(strings.TrimSpace(string(c)), " "+port) {
			fmt.Fprintf(os.Stderr, "docker: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint x (y): Bind for 127.0.0.1:%s failed: port is already allocated\n", port)
			return 125
		}
	}
	// docker-proxy binds the host port before the container starts.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint x (y): failed to bind host port 127.0.0.1:%s/tcp: address already in use\n", port)
		return 125
	}
	f, err := ln.(*net.TCPListener).File()
	ln.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake docker:", err)
		return 125
	}
	defer f.Close()
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	cid := hex.EncodeToString(id)
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake docker:", err)
		return 125
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), childEnv+"=mariadb-container", "STUB_MARIADB_CID="+cid, "STUB_MARIADB_HASH="+hash)
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "fake docker:", err)
		return 125
	}
	if err := os.WriteFile(filepath.Join(dir, cid), []byte(fmt.Sprintf("%d %s\n", cmd.Process.Pid, port)), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "fake docker:", err)
		return 125
	}
	_ = cmd.Process.Release()
	fmt.Println(cid)
	return 0
}

// fakeMariaDBContainer serves root with the password hash docker run got,
// on the listener inherited as fd 3, and answers SELECT @@hostname with the
// short container id, as a real container does.
func fakeMariaDBContainer() int {
	appendPID("STUB_DOCKER_PIDS")
	cid, hash := os.Getenv("STUB_MARIADB_CID"), os.Getenv("STUB_MARIADB_HASH")
	if os.Getenv("STUB_MARIADB_EXIT") != "" {
		return 1
	}
	ln, err := net.FileListener(os.NewFile(3, "listener"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake container:", err)
		return 1
	}
	serveFakeSQL([]net.Listener{ln}, func(user, pass, query string) (string, bool) {
		if user != "root" || nativeHash(pass) != hash {
			return fmt.Sprintf("ERROR 1045 (28000): Access denied for user '%s'@'172.17.0.1'", user), false
		}
		if query == "SELECT @@hostname" {
			return cid[:12], true
		}
		return "ERROR 1064 (42000): fake container cannot run " + query, false
	})
	return 0
}

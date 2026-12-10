//go:build integration

package integration

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The fake redis-server and redis-cli that the script tests put on PATH:
// the test binary re-executed with SNAG_INTEG_CHILD set to "redis-server" or
// "redis-cli". The fake server reads the config file the script wrote,
// really listens on its loopback port and unix socket (so the script's port
// ownership check sees a real listener), and answers AUTH, PING and INFO
// with the configured password. It never runs longer than
// fakeRedisLifetime, so a leaked one cannot outlive the test run for long.

const fakeRedisLifetime = 2 * time.Minute

type fakeRedisConfig struct {
	port, password, socket, logfile string
	socketPerm                      os.FileMode
}

func readFakeRedisConfig(path string) (fakeRedisConfig, error) {
	var c fakeRedisConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "port":
			c.port = v
		case "requirepass":
			c.password = v
		case "unixsocket":
			c.socket = v
		case "unixsocketperm":
			p, err := strconv.ParseUint(v, 8, 32)
			if err != nil {
				return c, fmt.Errorf("unixsocketperm %q: %v", v, err)
			}
			c.socketPerm = os.FileMode(p)
		case "logfile":
			c.logfile = v
		}
	}
	if c.port == "" || c.password == "" || c.socket == "" || c.logfile == "" {
		return c, fmt.Errorf("config %s lacks port, requirepass, unixsocket or logfile", path)
	}
	return c, nil
}

func fakeRedisServer(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "fake redis-server: want one config file argument")
		return 2
	}
	c, err := readFakeRedisConfig(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake redis-server:", err)
		return 1
	}
	logf := func(format string, a ...any) {
		f, err := os.OpenFile(c.logfile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err == nil {
			fmt.Fprintf(f, format+"\n", a...)
			f.Close()
		}
	}
	if p := os.Getenv("STUB_REDIS_PIDS"); p != "" {
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
			fmt.Fprintln(f, os.Getpid())
			f.Close()
		}
	}
	if os.Getenv("STUB_REDIS_FAIL") != "" {
		logf("# stub failure")
		return 1
	}
	var lns []net.Listener
	if os.Getenv("STUB_REDIS_NOLISTEN") == "" {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", c.port))
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				logf("# Could not create server TCP listening socket 127.0.0.1:%s: bind: Address already in use", c.port)
			} else {
				logf("# listen: %v", err)
			}
			return 1
		}
		lns = append(lns, ln)
	}
	_ = os.Remove(c.socket)
	uln, err := net.Listen("unix", c.socket)
	if err != nil {
		logf("# unix listen: %v", err)
		return 1
	}
	if err := os.Chmod(c.socket, c.socketPerm); err != nil {
		logf("# chmod socket: %v", err)
		return 1
	}
	lns = append(lns, uln)
	logf("* Ready to accept connections")
	for _, ln := range lns {
		go func(ln net.Listener) {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go fakeRedisConn(conn, c)
			}
		}(ln)
	}
	time.Sleep(fakeRedisLifetime)
	return 0
}

// fakeRedisConn serves one connection.
func fakeRedisConn(conn net.Conn, c fakeRedisConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	authed := false
	for {
		argv, err := readFakeCommand(br)
		if err != nil {
			return
		}
		var reply string
		switch name := strings.ToLower(argv[0]); {
		case name == "auth":
			if len(argv) == 2 && argv[1] == c.password {
				authed, reply = true, "+OK\r\n"
			} else {
				reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
			}
		case !authed:
			reply = "-NOAUTH Authentication required.\r\n"
		case name == "ping":
			reply = "+PONG\r\n"
		case name == "info":
			body := fmt.Sprintf("# Server\r\nprocess_id:%d\r\ntcp_port:%s\r\n", os.Getpid(), c.port)
			reply = fmt.Sprintf("$%d\r\n%s\r\n", len(body), body)
		default:
			reply = fmt.Sprintf("-ERR unknown command '%s'\r\n", argv[0])
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

// readFakeCommand reads one multibulk request of the small commands the
// script sends.
func readFakeCommand(br *bufio.Reader) ([]string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(line, "*"), "\r\n"))
	if err != nil || n < 1 || n > 16 || line[0] != '*' {
		return nil, fmt.Errorf("bad request line %q", line)
	}
	argv := make([]string, 0, n)
	for range n {
		h, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		l, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(h, "$"), "\r\n"))
		if err != nil || l < 0 || l > 4096 || h[0] != '$' {
			return nil, fmt.Errorf("bad bulk header %q", h)
		}
		b := make([]byte, l+2)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		argv = append(argv, string(b[:l]))
	}
	return argv, nil
}

// fakeRedisCLI is "redis-cli -s <socket> <command...>". It refuses -a (a
// password on the command line) and authenticates with REDISCLI_AUTH.
func fakeRedisCLI(args []string) int {
	sock := ""
	var cmd []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-a" || strings.HasPrefix(a, "--pass") || strings.HasPrefix(a, "--user"):
			fmt.Fprintln(os.Stderr, "fake redis-cli: refusing a password on the command line")
			return 9
		case a == "-s" && i+1 < len(args):
			sock = args[i+1]
			i++
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "fake redis-cli: unexpected option %q\n", a)
			return 2
		default:
			cmd = append(cmd, args[i:]...)
			i = len(args)
		}
	}
	if sock == "" || len(cmd) == 0 {
		fmt.Fprintln(os.Stderr, "fake redis-cli: want -s <socket> <command>")
		return 2
	}
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not connect to Redis at %s: %v\n", sock, err)
		return 1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	if pw, ok := os.LookupEnv("REDISCLI_AUTH"); ok {
		if out, ok := fakeCLIDo(conn, br, []string{"AUTH", pw}); !ok || out != "OK" {
			fmt.Fprintln(os.Stderr, "AUTH failed:", out)
			return 1
		}
	}
	out, ok := fakeCLIDo(conn, br, cmd)
	fmt.Println(out)
	if !ok {
		return 1
	}
	return 0
}

func fakeCLIDo(conn net.Conn, br *bufio.Reader, argv []string) (string, bool) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(argv))
	for _, a := range argv {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err.Error(), false
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return err.Error(), false
	}
	line = strings.TrimSuffix(line, "\r\n")
	switch {
	case strings.HasPrefix(line, "+"):
		return line[1:], true
	case strings.HasPrefix(line, "$"):
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 || n > 1<<16 {
			return "bad bulk header", false
		}
		p := make([]byte, n+2)
		if _, err := io.ReadFull(br, p); err != nil {
			return err.Error(), false
		}
		return string(p[:n]), true
	default:
		return line, false
	}
}

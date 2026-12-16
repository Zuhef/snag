//go:build integration

package integration

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/zuhef/snag/internal/adapters/mysql/mysqltest"
	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/localca"
)

// trustEnvVars are host settings that would add or replace trusted roots
// or route the clients through a proxy; the test sets each one itself.
var trustEnvVars = []string{
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS", "NODE_OPTIONS", "HTTPS_PROXY", "https_proxy",
	"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
}

// pgMarker is the FATAL message of the fake Postgres server; psql prints
// it only after it has verified the server certificate.
const pgMarker = "trust check reached the server"

// TestTrustCommands runs the per-application trust settings that snag
// cert init prints, with the root that snag cert export wrote, against
// servers with a leaf from that CA. Each client must accept the server
// with that root and refuse it with the root of another CA, so the
// setting, not something else on the host, decides. A missing tool is a
// skip.
func TestTrustCommands(t *testing.T) {
	work := t.TempDir()
	env := slices.DeleteFunc(interopEnv(work, javaOptionVars...), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return strings.HasPrefix(k, "PG") || slices.Contains(trustEnvVars, k)
	})
	root := filepath.Join(work, "snag-ca.pem")
	for _, args := range [][]string{{"cert", "init"}, {"cert", "export", "-o", root}} {
		if code, out := runSnagOnce(t, time.Minute, env, args...); code != 0 {
			t.Fatalf("snag %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
	}
	leaves, err := localca.NewLeafSource(localca.NewDirSource(filepath.Join(work, "state", "snag", "ca"), nil),
		[]string{"localhost", "127.0.0.1"}, clock.Real, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherDir := filepath.Join(t.TempDir(), "ca")
	if _, _, err := localca.Create(otherDir, localca.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(otherDir, "root.pem")
	port := strconv.Itoa(serveHTTPS(t, leaves.GetCertificate))
	url := "https://127.0.0.1:" + port + "/"
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	// check runs a client with root and with the other CA's root; refused
	// must match the client's certificate verification failure.
	check := func(t *testing.T, refused string, run func(ca string) (bool, string)) {
		t.Helper()
		if ok, out := run(root); !ok {
			t.Fatalf("refused the server with the snag root:\n%s", out)
		}
		ok, out := run(other)
		if ok || !regexp.MustCompile(refused).MatchString(out) {
			t.Fatalf("with another CA's root: accepted=%v, want a verification failure matching %q:\n%s", ok, refused, out)
		}
		t.Logf("accepted with the snag root; refused with another root: %s", firstLine(out, refused))
	}
	command := func(set string, name string, args ...string) func(ca string) (bool, string) {
		return func(ca string) (bool, string) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = env
			if set != "" {
				cmd.Env = append(slices.Clone(env), set+"="+ca)
			}
			cmd.Stdin = strings.NewReader("")
			out, err := cmd.CombinedOutput()
			return err == nil, string(out)
		}
	}

	t.Run("curl --cacert", func(t *testing.T) {
		curl, _ := interopTool(t, "curl", "--version")
		check(t, `SSL certificate problem`, func(ca string) (bool, string) {
			return command("", curl, "-sS", "--fail", "--cacert", ca, url)(ca)
		})
	})

	t.Run("NODE_EXTRA_CA_CERTS", func(t *testing.T) {
		node, _ := interopTool(t, "node", "--version")
		const get = `require('https').get(process.argv[1], (r) => r.resume()).on('error', (e) => { console.error(e.code, e.message); process.exit(1); });`
		check(t, `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`, command("NODE_EXTRA_CA_CERTS", node, "-e", get, url))
	})

	t.Run("REQUESTS_CA_BUNDLE", func(t *testing.T) {
		python, _ := interopTool(t, "python3", "--version")
		if out, err := exec.Command(python, "-I", "-c", "import requests; print(requests.__version__)").CombinedOutput(); err != nil {
			t.Skipf("python requests is not installed: %s", out)
		} else {
			t.Logf("requests %s", strings.TrimSpace(string(out)))
		}
		const get = `import requests, sys; requests.get(sys.argv[1], timeout=20).raise_for_status()`
		check(t, `CERTIFICATE_VERIFY_FAILED`, command("REQUESTS_CA_BUNDLE", python, "-I", "-c", get, url))
	})

	t.Run("SSL_CERT_FILE openssl", func(t *testing.T) {
		openssl := opensslTool(t)
		check(t, `verify error`, command("SSL_CERT_FILE", openssl, "s_client", "-connect", "127.0.0.1:"+port,
			"-verify_ip", "127.0.0.1", "-verify_return_error", "-brief"))
	})

	t.Run("SSL_CERT_FILE go", func(t *testing.T) {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		check(t, `certificate signed by unknown authority`, func(ca string) (bool, string) {
			cmd := exec.CommandContext(ctx, self, url)
			cmd.Env = append(slices.Clone(env), childEnv+"=https-get", "SSL_CERT_FILE="+ca)
			out, err := cmd.CombinedOutput()
			return err == nil, string(out)
		})
	})

	t.Run("libpq sslrootcert", func(t *testing.T) {
		psql, _ := interopTool(t, "psql", "--version")
		pgPort := strconv.Itoa(servePGTLS(t, leaves.GetCertificate))
		check(t, `certificate verify failed`, func(ca string) (bool, string) {
			conn := "host=127.0.0.1 port=" + pgPort + " sslmode=verify-full sslrootcert=" + ca +
				" gssencmode=disable user=snag dbname=snag connect_timeout=20"
			_, out := command("", psql, conn, "-c", "select 1")(ca)
			return strings.Contains(out, pgMarker), out
		})
	})

	t.Run("mysql --ssl-ca", func(t *testing.T) {
		mysql, _ := interopTool(t, "mysql", "--version")
		srv := &mysqltest.Server{TLS: &tls.Config{GetCertificate: leaves.GetCertificate}}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Close() })
		_, myPort, _ := net.SplitHostPort(srv.Addr())
		// The fake server knows no account: Access denied proves the
		// client verified the certificate and logged in over TLS.
		check(t, `ERROR 2026`, func(ca string) (bool, string) {
			_, out := command("", mysql, "--no-defaults", "--host=localhost", "--protocol=TCP", "--port="+myPort,
				"--ssl-mode=VERIFY_IDENTITY", "--ssl-ca="+ca, "--user=nobody", "--connect-timeout=20", "-e", "SELECT 1")(ca)
			return strings.Contains(out, "ERROR 1045"), out
		})
		if err := srv.Err(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("java keytool truststore", func(t *testing.T) {
		keytool, _ := interopTool(t, "keytool", "")
		java, _ := interopTool(t, "java", "-version")
		src := filepath.Join(work, "Probe.java")
		writeFile(t, src, javaProbe)
		check(t, `REJECT 127\.0\.0\.1 .*PKIX`, func(ca string) (bool, string) {
			store := filepath.Join(t.TempDir(), "snag-truststore.p12")
			if ok, out := command("", keytool, "-importcert", "-noprompt", "-alias", "snag-ca", "-file", ca,
				"-keystore", store, "-storepass", "changeit")(ca); !ok {
				t.Fatalf("keytool -importcert:\n%s", out)
			}
			_, out := command("", java, "-Djavax.net.ssl.trustStore="+store, "-Djavax.net.ssl.trustStorePassword=changeit",
				src, "127.0.0.1:"+port)(ca)
			return strings.HasPrefix(out, "OK 127.0.0.1"), out
		})
	})

	t.Run("grpc-go NewClientTLSFromFile", func(t *testing.T) {
		addr := serveGRPCTLS(t, leaves.GetCertificate)
		check(t, `certificate signed by unknown authority`, func(ca string) (bool, string) {
			creds, err := credentials.NewClientTLSFromFile(ca, "")
			if err != nil {
				t.Fatal(err)
			}
			conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			cctx, ccancel := context.WithTimeout(ctx, 20*time.Second)
			defer ccancel()
			// The server has no services: Unimplemented proves the handshake succeeded.
			_, err = healthpb.NewHealthClient(conn).Check(cctx, &healthpb.HealthCheckRequest{})
			return status.Code(err) == codes.Unimplemented, fmt.Sprint(err)
		})
	})
}

// childHTTPSGet is the "https-get" helper mode: a GET of args[0] with
// Go's default roots, so SSL_CERT_FILE is read the way any Go program
// reads it.
func childHTTPSGet(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: URL")
		return 2
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Get(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	return 0
}

func firstLine(out, re string) string {
	for l := range strings.Lines(out) {
		if regexp.MustCompile(re).MatchString(l) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// serveHTTPS serves "ok" over HTTPS on 127.0.0.1:0 with getCert alone.
func serveHTTPS(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") }),
		TLSConfig:         &tls.Config{GetCertificate: getCert},
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // refused handshakes are expected
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		srv.Close()
		<-done
	})
	return ln.Addr().(*net.TCPAddr).Port
}

// serveGRPCTLS serves gRPC over TLS, with no services, on 127.0.0.1:0.
func serveGRPCTLS(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{GetCertificate: getCert})))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	return ln.Addr().String()
}

// servePGTLS is a fake Postgres server on 127.0.0.1:0: it declines GSS
// encryption, accepts SSLRequest, completes the TLS handshake, reads the
// StartupMessage and answers with a FATAL error carrying pgMarker.
func servePGTLS(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{GetCertificate: getCert, NextProtos: []string{"postgresql"}}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				if err := pgFakeSession(c, cfg); err != nil && !errors.Is(err, io.EOF) {
					t.Logf("fake postgres: %v", err)
				}
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port
}

func pgFakeSession(c net.Conn, cfg *tls.Config) error {
	const sslRequest, gssEncRequest = 80877103, 80877104
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return err
		}
		switch binary.BigEndian.Uint32(hdr[4:]) {
		case gssEncRequest:
			if _, err := c.Write([]byte("N")); err != nil {
				return err
			}
			continue
		case sslRequest:
			if _, err := c.Write([]byte("S")); err != nil {
				return err
			}
		default:
			return errors.New("expected SSLRequest")
		}
		break
	}
	tc := tls.Server(c, cfg)
	if err := tc.Handshake(); err != nil {
		return err
	}
	if _, err := io.ReadFull(tc, hdr[:4]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 8 || n > 10000 {
		return fmt.Errorf("startup message length %d", n)
	}
	if _, err := io.CopyN(io.Discard, tc, int64(n)-4); err != nil {
		return err
	}
	body := "SFATAL\x00VFATAL\x00C28000\x00M" + pgMarker + "\x00\x00"
	msg := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(4+len(body)))
	_, err := tc.Write(append(msg, body...))
	return err
}

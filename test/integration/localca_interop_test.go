//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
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

	"github.com/zuhef/snag/internal/clock"
	"github.com/zuhef/snag/internal/localca"
)

// interopCase is one TLS connection a client makes to 127.0.0.1:port while
// verifying the server certificate for name.
type interopCase struct {
	name  string
	port  int
	valid bool // the chain is inside the CA's name constraints
}

// TestLocalCAConstraintInterop checks that the local CA chain (root,
// intermediate with critical name constraints, leaf for localhost and
// 127.0.0.1) is accepted by the OpenSSL CLI, Node, Python ssl and Java,
// and records whether each of them rejects leaves for example.com and
// 10.0.0.1 signed directly with the intermediate key. openssl verify must
// reject those; for the TLS clients the outcome is logged, since name
// constraint enforcement differs by client. A missing tool is a skip.
func TestLocalCAConstraintInterop(t *testing.T) {
	work := t.TempDir()
	caDir := filepath.Join(work, "state", "ca")
	if _, _, err := localca.Create(caDir, localca.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	rootPEM, caPEM := filepath.Join(caDir, "root.pem"), filepath.Join(caDir, "ca.pem")
	leaves, err := localca.NewLeafSource(localca.NewDirSource(caDir, nil), []string{"localhost", "127.0.0.1"}, clock.Real, nil)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := leaves.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if len(valid.Certificate) != 2 {
		t.Fatalf("leaf chain has %d certificates, want leaf + intermediate", len(valid.Certificate))
	}
	exampleCert := signWithIntermediate(t, caDir, func(c *x509.Certificate) {
		c.Subject.CommonName = "example.com"
		c.DNSNames = []string{"example.com"}
	})
	ipCert := signWithIntermediate(t, caDir, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.0.0.1")} })
	// Same signing path inside the constraints: proves a rejection of the
	// two leaves above comes from the constraints, not from the re-signing.
	controlCert := signWithIntermediate(t, caDir, func(c *x509.Certificate) {
		c.Subject.CommonName = "localhost"
		c.DNSNames = []string{"localhost"}
	})
	leafPEM := writeLeafPEM(t, work, "leaf.pem", valid)
	examplePEM := writeLeafPEM(t, work, "leaf-example.pem", exampleCert)
	ipPEM := writeLeafPEM(t, work, "leaf-ip.pem", ipCert)
	controlPEM := writeLeafPEM(t, work, "leaf-control.pem", controlCert)

	validPort := serveInterop(t, leaves.GetCertificate)
	examplePort := serveInterop(t, fixedCert(exampleCert))
	ipPort := serveInterop(t, fixedCert(ipCert))
	cases := []interopCase{
		{"localhost", validPort, true},
		{"127.0.0.1", validPort, true},
		{"example.com", examplePort, false},
		{"10.0.0.1", ipPort, false},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	t.Run("openssl-verify", func(t *testing.T) {
		openssl := opensslTool(t)
		verify := func(leaf string) (string, error) {
			out, err := exec.CommandContext(ctx, openssl, "verify", "-CAfile", rootPEM, "-untrusted", caPEM, leaf).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
		for _, leaf := range []string{leafPEM, controlPEM} {
			if out, err := verify(leaf); err != nil {
				t.Errorf("openssl verify rejected the valid chain %s: %v: %s", filepath.Base(leaf), err, out)
			}
		}
		for _, leaf := range []string{examplePEM, ipPEM} {
			out, err := verify(leaf)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || !strings.Contains(out, "subtree violation") {
				t.Errorf("openssl verify %s: %v: %s; want a name constraint (subtree violation) rejection", filepath.Base(leaf), err, out)
				continue
			}
			t.Logf("openssl verify %s: rejected: %s", filepath.Base(leaf), out)
		}
	})

	t.Run("openssl-s_client", func(t *testing.T) {
		openssl := opensslTool(t)
		got := map[string]interopResult{}
		for _, c := range cases {
			args := []string{"s_client", "-connect", "127.0.0.1:" + strconv.Itoa(c.port), "-CAfile", rootPEM, "-verify_return_error", "-brief"}
			if net.ParseIP(c.name) != nil {
				args = append(args, "-verify_ip", c.name)
			} else {
				args = append(args, "-servername", c.name, "-verify_hostname", c.name)
			}
			cmd := exec.CommandContext(ctx, openssl, args...)
			cmd.Stdin = strings.NewReader("")
			out, err := cmd.CombinedOutput()
			switch text := strings.TrimSpace(string(out)); {
			case err == nil:
				got[c.name] = interopResult{ok: true}
			case strings.Contains(text, "verify error"):
				got[c.name] = interopResult{msg: text}
			default:
				t.Fatalf("openssl s_client %s: %v: %s", c.name, err, text)
			}
		}
		checkInterop(t, "openssl s_client", cases, got)
	})

	t.Run("node", func(t *testing.T) {
		node, _ := interopTool(t, "node", "--version")
		script := filepath.Join(work, "probe.cjs")
		writeFile(t, script, nodeProbe)
		cmd := exec.CommandContext(ctx, node, append([]string{script}, caseArgs(cases)...)...)
		cmd.Env = append(interopEnv(work, "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS"), "NODE_EXTRA_CA_CERTS="+rootPEM)
		checkInterop(t, "node", cases, runProbe(t, cmd))
	})

	t.Run("python", func(t *testing.T) {
		python, _ := interopTool(t, "python3", "--version")
		script := filepath.Join(work, "probe.py")
		writeFile(t, script, pythonProbe)
		cmd := exec.CommandContext(ctx, python, append([]string{"-I", script, rootPEM}, caseArgs(cases)...)...)
		cmd.Env = interopEnv(work)
		checkInterop(t, "python ssl", cases, runProbe(t, cmd))
	})

	t.Run("java", func(t *testing.T) {
		keytool, _ := interopTool(t, "keytool", "")
		java, version := interopTool(t, "java", "-version")
		if m := regexp.MustCompile(`version "(?:1\.)?(\d+)`).FindStringSubmatch(version); m != nil {
			if major, _ := strconv.Atoi(m[1]); major < 11 {
				t.Skipf("java %d cannot run a single source file (needs 11 or later)", major)
			}
		}
		env := interopEnv(work, javaOptionVars...)
		store, pass := filepath.Join(work, "trust.p12"), rand.Text()
		imp := exec.CommandContext(ctx, keytool, "-importcert", "-noprompt", "-alias", "localca", "-file", rootPEM,
			"-keystore", store, "-storetype", "PKCS12", "-storepass", pass)
		imp.Env = env
		if out, err := imp.CombinedOutput(); err != nil {
			t.Fatalf("keytool -importcert: %v: %s", err, out)
		}
		src := filepath.Join(work, "Probe.java")
		writeFile(t, src, javaProbe)
		cmd := exec.CommandContext(ctx, java, append([]string{
			"-Djavax.net.ssl.trustStore=" + store, "-Djavax.net.ssl.trustStoreType=PKCS12",
			"-Djavax.net.ssl.trustStorePassword=" + pass, src,
		}, caseArgs(cases)...)...)
		cmd.Env = env
		checkInterop(t, "java", cases, runProbe(t, cmd))
	})
}

type interopResult struct {
	ok  bool
	msg string // the client's rejection
}

// checkInterop fails unless every valid case was accepted, and logs what
// the client did with each out-of-constraint leaf.
func checkInterop(t *testing.T, client string, cases []interopCase, got map[string]interopResult) {
	t.Helper()
	for _, c := range cases {
		r, seen := got[c.name]
		switch {
		case !seen:
			t.Errorf("%s: no result for %s", client, c.name)
		case c.valid && !r.ok:
			t.Errorf("%s rejected the valid chain for %s: %s", client, c.name, r.msg)
		case c.valid:
			t.Logf("%s: %s: valid chain accepted", client, c.name)
		case r.ok:
			t.Logf("%s: %s: out-of-constraint leaf ACCEPTED", client, c.name)
		default:
			t.Logf("%s: %s: out-of-constraint leaf rejected: %s", client, c.name, r.msg)
		}
	}
}

// runProbe runs a probe script that prints "OK NAME" or "REJECT NAME
// REASON" per case; any other failure (exit status, connect error,
// timeout) fails the test.
func runProbe(t *testing.T, cmd *exec.Cmd) map[string]interopResult {
	t.Helper()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\nstdout:\n%s\nstderr:\n%s", filepath.Base(cmd.Path), err, out, stderr.Bytes())
	}
	got := map[string]interopResult{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		verdict, rest, _ := strings.Cut(sc.Text(), " ")
		name, msg, _ := strings.Cut(rest, " ")
		switch verdict {
		case "OK":
			got[name] = interopResult{ok: true}
		case "REJECT":
			got[name] = interopResult{msg: msg}
		default:
			t.Fatalf("%s: unexpected output line %q\nstderr:\n%s", filepath.Base(cmd.Path), sc.Text(), stderr.Bytes())
		}
	}
	return got
}

func caseArgs(cases []interopCase) []string {
	var args []string
	for _, c := range cases {
		args = append(args, c.name+":"+strconv.Itoa(c.port))
	}
	return args
}

// interopTool finds bin on PATH or skips, and logs and returns its version
// output.
func interopTool(t *testing.T, bin, versionFlag string) (path, version string) {
	t.Helper()
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Skipf("%s not found in PATH: %v", bin, err)
	}
	if versionFlag != "" {
		cmd := exec.Command(path, versionFlag)
		cmd.Env = interopEnv(t.TempDir(), javaOptionVars...)
		out, _ := cmd.CombinedOutput()
		version = strings.TrimSpace(string(out))
		t.Logf("%s: %s", path, version)
	}
	return path, version
}

// opensslTool is interopTool for OpenSSL; LibreSSL's openssl differs in
// the flags and messages the test depends on.
func opensslTool(t *testing.T) string {
	t.Helper()
	path, version := interopTool(t, "openssl", "version")
	if strings.HasPrefix(version, "LibreSSL") {
		t.Skipf("%s is LibreSSL, not OpenSSL", path)
	}
	return path
}

// javaOptionVars are the variables the JVM reads options from; the host's
// would override the test's trust store.
var javaOptionVars = []string{"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"}

// interopEnv is baseEnv without the named variables; the host sets trust
// stores and proxies for these clients that would otherwise apply.
func interopEnv(dir string, drop ...string) []string {
	var env []string
	for _, kv := range baseEnv(dir) {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(drop, k) {
			env = append(env, kv)
		}
	}
	return env
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeLeafPEM(t *testing.T, dir, name string, c *tls.Certificate) string {
	t.Helper()
	path := filepath.Join(dir, name)
	writeFile(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})))
	return path
}

func fixedCert(c *tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c, nil }
}

// signWithIntermediate signs a server leaf with the CA's intermediate key
// read from disk, without any check of the CA's permitted names. The chain
// is leaf plus intermediate.
func signWithIntermediate(t *testing.T, caDir string, set func(*x509.Certificate)) *tls.Certificate {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(caDir, name))
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			t.Fatalf("%s: no PEM block", name)
		}
		return blk.Bytes
	}
	inter, err := x509.ParseCertificate(read("ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(read("ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	set(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der, inter.Raw}, PrivateKey: key}
}

// serveInterop serves TLS on 127.0.0.1:0 with getCert alone (no static
// certificates, so clients that send no SNI also go through getCert). Each
// connection completes the handshake and is read until the client closes.
func serveInterop(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{GetCertificate: getCert, NextProtos: []string{"http/1.1"}}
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
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = io.Copy(io.Discard, tc)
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

// The probes take NAME:PORT arguments, connect to 127.0.0.1:PORT, verify
// the server certificate for NAME with the client's own default checks and
// print "OK NAME" or "REJECT NAME REASON". Anything else is an error.

const nodeProbe = `'use strict';
const net = require('net');
const tls = require('tls');
function probe(arg) {
  const i = arg.lastIndexOf(':');
  const name = arg.slice(0, i), port = Number(arg.slice(i + 1));
  return new Promise((resolve, reject) => {
    const opts = { host: '127.0.0.1', port, checkServerIdentity: (_, cert) => tls.checkServerIdentity(name, cert) };
    if (!net.isIP(name)) opts.servername = name;
    const s = tls.connect(opts, () => { s.end(); resolve('OK ' + name); });
    s.setTimeout(20000, () => { s.destroy(); reject(new Error('timeout ' + name)); });
    s.on('error', (e) => e.syscall ? reject(e) : resolve('REJECT ' + name + ' ' + (e.code || '') + ': ' + e.message));
  });
}
(async () => {
  for (const arg of process.argv.slice(2)) console.log(await probe(arg));
})().catch((e) => { console.error(e); process.exit(1); });
`

const pythonProbe = `import socket, ssl, sys
ctx = ssl.create_default_context(cafile=sys.argv[1])
for arg in sys.argv[2:]:
    name, port = arg.rsplit(':', 1)
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=20) as raw:
            with ctx.wrap_socket(raw, server_hostname=name):
                pass
        print('OK', name)
    except ssl.SSLCertVerificationError as e:
        print('REJECT', name, e)
`

const javaProbe = `import java.net.InetSocketAddress;
import java.net.Socket;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class Probe {
    public static void main(String[] args) throws Exception {
        SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
        for (String arg : args) {
            int i = arg.lastIndexOf(':');
            String name = arg.substring(0, i);
            int port = Integer.parseInt(arg.substring(i + 1));
            Socket raw = new Socket();
            raw.connect(new InetSocketAddress("127.0.0.1", port), 20000);
            raw.setSoTimeout(20000);
            try (SSLSocket s = (SSLSocket) f.createSocket(raw, name, port, true)) {
                SSLParameters p = s.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                s.setSSLParameters(p);
                s.startHandshake();
                System.out.println("OK " + name);
            } catch (SSLHandshakeException e) {
                System.out.println("REJECT " + name + " " + e.getMessage());
            }
        }
    }
}
`

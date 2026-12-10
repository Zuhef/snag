//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// startTLSRedis starts a TLS-only redis-server (SNAG_REDIS_BIN, default
// redis-server on PATH) of its own on a random loopback port, with a CA,
// certificate and password generated in a private directory, and stops it
// when the test ends. It returns the server and the CA file, and skips
// when the binary is missing or built without TLS.
func startTLSRedis(t *testing.T) (redisServer, string) {
	t.Helper()
	bin, err := exec.LookPath(cmp.Or(os.Getenv("SNAG_REDIS_BIN"), "redis-server"))
	if err != nil {
		t.Skip("no redis-server to serve TLS (set SNAG_REDIS_BIN, or SNAG_TEST_REDIS_TLS_URL and SNAG_TEST_REDIS_TLS_CA)")
	}
	exe, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(exe, []byte("SSL_CTX_new")) {
		t.Skipf("%s is built without TLS", bin)
	}
	dir := t.TempDir()
	ca, pool := writeTLSFiles(t, dir)
	pw := make([]byte, 32)
	if _, err := rand.Read(pw); err != nil {
		t.Fatal(err)
	}
	srv := redisServer{user: "default", pass: hex.EncodeToString(pw)}
	conf, logf := filepath.Join(dir, "redis.conf"), filepath.Join(dir, "log")
	for attempt := 1; ; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		srv.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		q := func(name string) string { return strconv.Quote(filepath.Join(dir, name)) }
		cfg := fmt.Sprintf("bind 127.0.0.1\nprotected-mode yes\nport 0\ntls-port %d\ntls-cert-file %s\ntls-key-file %s\ntls-ca-cert-file %s\ntls-auth-clients no\nrequirepass %s\nsave \"\"\nappendonly no\ndir %s\nlogfile %s\ndaemonize no\n",
			port, q("server.crt"), q("server.key"), q("ca.crt"), srv.pass, strconv.Quote(dir), strconv.Quote(logf))
		if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, conf)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		stop := func() {
			_ = cmd.Process.Kill()
			<-exited
		}
		if pingTLSRedis(srv, pool, exited) {
			t.Cleanup(stop)
			return srv, ca
		}
		stop()
		log, _ := os.ReadFile(logf)
		if attempt < 5 && bytes.Contains(log, []byte("Address already in use")) {
			continue
		}
		t.Fatalf("the TLS redis-server did not start on %s:\n%s", srv.addr, log)
	}
}

// pingTLSRedis waits up to 10 s for the server to answer AUTH and PING
// over TLS, until exited is closed.
func pingTLSRedis(srv redisServer, pool *x509.CertPool, exited chan struct{}) bool {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return false
		default:
		}
		d := &net.Dialer{Timeout: time.Second}
		c, err := tls.DialWithDialer(d, "tcp", srv.addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(redisIO))
			_, err = io.WriteString(c, respCmd("AUTH", srv.user, srv.pass)+respCmd("PING"))
			r := bufio.NewReader(c)
			a, _ := r.ReadString('\n')
			p, _ := r.ReadString('\n')
			c.Close()
			if err == nil && a == "+OK\r\n" && p == "+PONG\r\n" {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// writeTLSFiles writes a throwaway CA (ca.crt) and a server certificate
// for 127.0.0.1 signed by it (server.crt, server.key) to dir, and returns
// the CA file and a pool holding the CA.
func writeTLSFiles(t *testing.T, dir string) (string, *x509.CertPool) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name, typ string, der []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	caKey, srvKey := key(), key()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "snag test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	write("ca.crt", "CERTIFICATE", caDER)
	write("server.crt", "CERTIFICATE", srvDER)
	write("server.key", "PRIVATE KEY", srvKeyDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return filepath.Join(dir, "ca.crt"), pool
}

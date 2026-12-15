package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zuhef/snag/internal/localca"
)

// The CA errors of the library are stated with the flags of the command
// that took the values: snag cert and the up/run flags.
func TestCAFlagsExplain(t *testing.T) {
	upFlags := caFlags{permit: "--ca-permit", allowRealNames: "--ca-allow-real-names"}
	permitErr := func(permit []string, allow bool) error {
		t.Helper()
		_, _, err := localca.CheckPermits(permit, allow)
		if err == nil {
			t.Fatalf("CheckPermits(%q, %v) accepted", permit, allow)
		}
		return err
	}
	_, validErr := localca.NewEphemeral(localca.CreateOptions{ValidFor: time.Hour})
	if !errors.Is(validErr, localca.ErrValidFor) {
		t.Fatalf("NewEphemeral with 1h: %v", validErr)
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("n%d.test", i)
	}
	const realNames = `refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root.`
	for _, tc := range []struct {
		err      error
		cert, up string
	}{
		{permitErr([]string{"local"}, false),
			`--permit "local": ` + realNames + ` Pass --allow-real-names to accept the risk.`,
			`--ca-permit "local": ` + realNames + ` Pass --ca-allow-real-names to accept the risk.`},
		{permitErr([]string{"API.Example.com"}, false),
			`--permit "api.example.com": ` + realNames + ` Pass --allow-real-names to accept the risk.`,
			`--ca-permit "api.example.com": ` + realNames + ` Pass --ca-allow-real-names to accept the risk.`},
		{permitErr([]string{"10.0.0.0/8"}, false),
			`--permit "10.0.0.0/8": ` + realNames + ` Pass --allow-real-names to accept the risk.`,
			`--ca-permit "10.0.0.0/8": ` + realNames + ` Pass --ca-allow-real-names to accept the risk.`},
		{permitErr([]string{"dev"}, true),
			`--permit: refusing single-label "dev": it would let the CA sign every name under a top-level domain`,
			`--ca-permit: refusing single-label "dev": it would let the CA sign every name under a top-level domain`},
		{permitErr([]string{"*.test"}, true),
			`--permit "*.test": not a DNS name or IP range (letters, digits and hyphens in dot-separated labels; no wildcards)`,
			`--ca-permit "*.test": not a DNS name or IP range (letters, digits and hyphens in dot-separated labels; no wildcards)`},
		{permitErr(many, true), `--permit: at most 32 names`, `--ca-permit: at most 32 names`},
		{fmt.Errorf("create: %w", validErr),
			`--valid-for: CA lifetime must be between 24h and 43800h`,
			`create: CA lifetime must be between 24h and 43800h`},
		{localca.ErrNoCA, "no local CA", "no local CA"},
	} {
		if got := certCAFlags.explain(tc.err).Error(); got != tc.cert {
			t.Errorf("snag cert flags:\n got %s\nwant %s", got, tc.cert)
		}
		if got := upFlags.explain(tc.err).Error(); got != tc.up {
			t.Errorf("up/run flags:\n got %s\nwant %s", got, tc.up)
		}
	}
	if certCAFlags.explain(nil) != nil {
		t.Error("explain(nil) is not nil")
	}
}

func TestParseSHA256(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	colons := strings.ToUpper(fp[:2])
	for i := 2; i < len(fp); i += 2 {
		colons += ":" + strings.ToUpper(fp[i:i+2])
	}
	for _, in := range []string{fp, strings.ToUpper(fp), colons} {
		if got, err := parseSHA256(in); err != nil || got != fp {
			t.Errorf("parseSHA256(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", fp[:63], fp + "0", "g" + fp[1:], " " + fp[1:], "sha256:" + fp} {
		if _, err := parseSHA256(in); err == nil {
			t.Errorf("parseSHA256(%q) accepted", in)
		}
	}
}

func FuzzParseSHA256(f *testing.F) {
	f.Add("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Add("AB:CD")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := parseSHA256(s)
		if err != nil {
			return
		}
		if len(got) != 64 || strings.Trim(got, "0123456789abcdef") != "" {
			t.Fatalf("parseSHA256(%q) = %q", s, got)
		}
		if again, err := parseSHA256(got); err != nil || again != got {
			t.Fatalf("not idempotent: %q -> %q, %v", got, again, err)
		}
	})
}

// snag cert --help starts with what the commands never do, and every
// subcommand has a short help line.
func TestCertHelp(t *testing.T) {
	isolateHome(t)
	out := mustCLI(t, "cert", "--help")
	if first, _, _ := strings.Cut(out, "\n"); first != "snag never installs or removes certificates in trust stores; these commands only manage files under your state directory and print instructions." {
		t.Errorf("first help line %q", first)
	}
	root := newRootCmd()
	cert, _, err := root.Find([]string{"cert"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cert.Commands() {
		names = append(names, c.Name())
		if c.Short == "" || c.Long == "" {
			t.Errorf("snag cert %s has no short or long help", c.Name())
		}
	}
	if got := strings.Join(names, " "); got != "ensure export init rm status" {
		t.Errorf("subcommands %q", got)
	}
	flat := strings.Join(strings.Fields(mustCLI(t, "cert", "export", "--help")), " ")
	for _, want := range []string{"curl --cacert", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "sslrootcert",
		"keytool -importcert", "javax.net.ssl.trustStore", "credentials.NewClientTLSFromFile", "update-ca-certificates",
		"trust anchor", "security add-trusted-cert", "certutil -user -addstore Root", "Firefox"} {
		if !strings.Contains(flat, want) {
			t.Errorf("cert export --help does not mention %q", want)
		}
	}
	for _, args := range [][]string{{"cert", "--help"}, {"cert", "init", "--help"}} {
		if flat := strings.Join(strings.Fields(mustCLI(t, args...)), " "); !strings.Contains(flat, "0 on success, 1 on failure, 2 for a usage error") {
			t.Errorf("snag %s does not state the exit codes", strings.Join(args, " "))
		}
	}
}

// Unknown subcommands, arguments and bad flag values are usage errors.
func TestCertUsage(t *testing.T) {
	isolateHome(t)
	for _, args := range [][]string{
		{"cert", "bogus"},
		{"cert", "init", "extra"},
		{"cert", "init", "--valid-for", "soon"},
		{"cert", "ensure", "--min-remaining", "-1h"},
		{"cert", "ensure", "--valid-for", "24h"}, // default --min-remaining 720h is longer
		{"cert", "export", "--expect-sha256", "abc"},
		{"cert", "export", "--expect-sha256", ""},
		{"cert", "status", "--bogus"},
		{"cert", "rm", "--yes", "x"},
	} {
		if r := runCLI(t, args...); r.code != codeUsage {
			t.Errorf("snag %s: exit %d, want 2\nstderr: %s", strings.Join(args, " "), r.code, r.stderr)
		}
	}
}

// checkValidFor accepts exactly the lifetimes localca accepts.
func TestCheckValidFor(t *testing.T) {
	for _, d := range []time.Duration{-time.Hour, 0, 24*time.Hour - 1, 24 * time.Hour, 8760 * time.Hour, 43800 * time.Hour, 43800*time.Hour + 1} {
		_, libErr := localca.NewEphemeral(localca.CreateOptions{ValidFor: d})
		got := checkValidFor(d)
		if (got != nil) != (d == 0 || errors.Is(libErr, localca.ErrValidFor)) || (got != nil && !errors.Is(got, localca.ErrValidFor)) {
			t.Errorf("checkValidFor(%v) = %v; localca: %v", d, got, libErr)
		}
	}
}

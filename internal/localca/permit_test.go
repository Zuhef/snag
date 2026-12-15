package localca

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheckPermitsReservedNamesAreSilent(t *testing.T) {
	for _, p := range []string{"localhost", "test", "example", "invalid", "app.localhost", "a.b.test", "x.example", "LOCALHOST", "127.0.0.1", "127.1.0.0/16", "::1"} {
		_, warn, err := CheckPermits([]string{p}, false)
		if err != nil || len(warn) != 0 {
			t.Errorf("%q: warnings %q, err %v", p, warn, err)
		}
	}
}

func TestCheckPermitsRealNamesNeedTheFlag(t *testing.T) {
	for _, p := range []string{"local", "alt", "home.arpa", "example.com", "api.example.com", "10.0.0.0/8", "192.168.1.0/24", "10.0.0.1", "fd00::/64", "2001:db8::1"} {
		_, _, err := CheckPermits([]string{p}, false)
		var pe *PermitError
		if !errors.As(err, &pe) || !pe.NeedsRealNames || !strings.Contains(err.Error(), "refusing a name that real hosts use") {
			t.Errorf("%q without the flag: %v", p, err)
		}
		_, warn, err := CheckPermits([]string{p}, true)
		if err != nil || len(warn) != 1 || !strings.HasPrefix(warn[0], "warning: this CA can sign certificates for ") {
			t.Errorf("%q with the flag: warnings %q, err %v", p, warn, err)
		}
	}
	want := `permit "local": refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root. Allow real names to accept the risk.`
	for _, err := range []error{
		func() error { _, _, err := CheckPermits([]string{"local"}, false); return err }(),
		func() error {
			_, _, err := Create(filepath.Join(t.TempDir(), "ca"), CreateOptions{Permit: []string{"LOCAL"}})
			return err
		}(),
		func() error { _, err := NewEphemeral(CreateOptions{Permit: []string{"local"}}); return err }(),
	} {
		var pe *PermitError
		if !errors.As(err, &pe) || err.Error() != want || pe.Permit != "local" || !pe.NeedsRealNames {
			t.Errorf("message: %v", err)
		}
	}
	_, warn, _ := CheckPermits([]string{"local"}, true)
	if len(warn) != 1 || warn[0] != "warning: this CA can sign certificates for local and its subdomains" {
		t.Errorf("warning: %q", warn)
	}
}

func TestCheckPermitsRefusals(t *testing.T) {
	for _, tc := range []struct{ permit, want string }{
		{"dev", `permit: refusing single-label "dev": it would let the CA sign every name under a top-level domain`},
		{"com", "single-label"},
		{"internal", "single-label"},
		{"*.localhost", "not a DNS name"},
		{"localhost.", "trailing dot"},
		{"a..test", "not a DNS name"},
		{"-a.test", "not a DNS name"},
		{"a_b.test", "not a DNS name"},
		{"a.1", "not a DNS name"},
		{"", "not a DNS name"},
		{strings.Repeat("a", 64) + ".test", "not a DNS name"},
		{strings.Repeat("a.", 127) + "test", "longer than 253"},
		{"10.0.0.0/7", "prefix"},
		{"fd00::/63", "prefix"},
		{"0.0.0.0/8", "unspecified"},
		{"::/64", "unspecified"},
		{"224.0.0.0/8", "multicast"},
		{"ff02::/64", "multicast"},
		{"::ffff:127.0.0.1", "IPv4-mapped"},
		{"::1%lo", "zone"},
		{"127.0.0.1/33", "not a valid"},
	} {
		_, _, err := CheckPermits([]string{tc.permit}, true)
		var pe *PermitError
		if !errors.As(err, &pe) || pe.NeedsRealNames || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "--") {
			t.Errorf("%q: got %v, want %q", tc.permit, err, tc.want)
		}
	}
	var many []string
	for i := range 33 {
		many = append(many, fmt.Sprintf("n%d.test", i))
	}
	if _, _, err := CheckPermits(many, false); err == nil || !strings.Contains(err.Error(), "at most 32") {
		t.Errorf("33 permits: %v", err)
	}
	if _, _, err := CheckPermits(many[:32], false); err != nil {
		t.Errorf("32 permits: %v", err)
	}
}

func TestPermittedSetNormalizes(t *testing.T) {
	p, _, err := parsePermits([]string{"App.Localhost", "10.1.2.3/16", "localhost", "127.0.0.1", "test", "TEST"}, true)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(p.strings(), ",")
	want := "localhost,app.localhost,test,127.0.0.0/8,::1/128,10.1.0.0/16,127.0.0.1/32"
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestPermits(t *testing.T) {
	p, _, err := parsePermits([]string{"test", "10.1.0.0/16", "fd00::/64"}, true)
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{perm: p}
	for name, want := range map[string]bool{
		"localhost":                            true,
		"a.localhost":                          true,
		"a.b.localhost":                        true,
		"xlocalhost":                           false,
		"localhost.com":                        false,
		"127.0.0.1":                            true,
		"127.255.255.254":                      true,
		"128.0.0.1":                            false,
		"::1":                                  true,
		"::2":                                  false,
		"::ffff:127.0.0.1":                     true,
		"10.1.200.3":                           true,
		"10.2.0.1":                             false,
		"fd00::5":                              true,
		"fd00:0:0:1::5":                        false,
		"x.test":                               true,
		"example.com":                          false,
		"LOCALHOST":                            false,
		"localhost.":                           false,
		"*.localhost":                          false,
		"":                                     false,
		"::1%lo":                               false,
		"a..localhost":                         false,
		strings.Repeat("a", 64) + ".localhost": false,
	} {
		if got := iss.Permits(name); got != want {
			t.Errorf("Permits(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCheckPermitsNormalizes(t *testing.T) {
	got, _, err := CheckPermits([]string{"App.Test", "10.1.2.3/16", "10.0.0.1", "::1"}, true)
	if want := []string{"app.test", "10.1.0.0/16", "10.0.0.1/32", "::1/128"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v; want %q", got, err, want)
	}
}

func TestCovers(t *testing.T) {
	src, err := NewEphemeral(CreateOptions{Permit: []string{"10.0.0.0/8", "fd00::/64", "Home.Arpa"}, AllowRealNames: true})
	if err != nil {
		t.Fatal(err)
	}
	iss, _ := src.Issuer()
	for permit, want := range map[string]bool{
		"10.0.0.0/8":        true,
		"10.0.0.1/8":        true,
		"10.1.0.0/16":       true,
		"10.1.2.3":          true,
		"9.0.0.0/8":         false,
		"10.0.0.0/7":        false,
		"11.0.0.1":          false,
		"fd00::/64":         true,
		"fd00::5":           true,
		"fd00::/63":         false,
		"127.0.0.1":         true,
		"::1":               true,
		"localhost":         true,
		"app.localhost":     true,
		"HOME.ARPA":         true,
		"printer.home.arpa": true,
		"arpa":              false,
		"example.com":       false,
		"test":              false,
		"*.home.arpa":       false,
		"":                  false,
	} {
		if got := iss.Covers(permit); got != want {
			t.Errorf("Covers(%q) = %v, want %v", permit, got, want)
		}
	}
	narrow, _ := NewEphemeral(CreateOptions{Permit: []string{"10.1.0.0/16"}, AllowRealNames: true})
	if iss, _ := narrow.Issuer(); iss.Covers("10.0.0.0/8") {
		t.Error("a /16 covers a /8")
	}
}

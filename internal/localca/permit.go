package localca

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

const (
	maxPermits    = 32
	maxNameLen    = 253
	maxLabelLen   = 63
	minIPv4Prefix = 8
	minIPv6Prefix = 64
)

// defaultPermits are in every CA's permitted set.
var defaultPermits = []string{"localhost", "127.0.0.0/8", "::1/128"}

// reserved names are special-use names that no real host answers to, so
// permitting them needs no extra flag.
var reserved = []string{"localhost", "test", "example", "invalid"}

var (
	loopback4 = netip.MustParsePrefix("127.0.0.0/8")
	loopback6 = netip.MustParsePrefix("::1/128")
)

// permitted is a CA's permitted name set: DNS subtrees and IP ranges.
type permitted struct {
	dns []string
	ips []netip.Prefix
}

// strings lists the set in its stored order, IP ranges in CIDR form.
func (p permitted) strings() []string {
	out := slices.Clone(p.dns)
	for _, pfx := range p.ips {
		out = append(out, pfx.String())
	}
	return out
}

// add appends a normalized entry unless it is already present.
func (p *permitted) add(entry string) {
	if pfx, err := netip.ParsePrefix(entry); err == nil {
		if !slices.Contains(p.ips, pfx) {
			p.ips = append(p.ips, pfx)
		}
	} else if !slices.Contains(p.dns, entry) {
		p.dns = append(p.dns, entry)
	}
}

func (p permitted) ipNets() []*net.IPNet {
	out := make([]*net.IPNet, len(p.ips))
	for i, pfx := range p.ips {
		out[i] = &net.IPNet{IP: pfx.Addr().AsSlice(), Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen())}
	}
	return out
}

// permits reports whether name, a lower-case DNS name or an IP literal, lies
// inside the set, matching the subtree rules x509 verification applies.
func (p permitted) permits(name string) bool {
	if a, err := netip.ParseAddr(name); err == nil {
		if a.Zone() != "" {
			return false
		}
		a = a.Unmap()
		return slices.ContainsFunc(p.ips, func(pfx netip.Prefix) bool { return pfx.Contains(a) })
	}
	if !validName(name) {
		return false
	}
	return slices.ContainsFunc(p.dns, func(d string) bool { return name == d || strings.HasSuffix(name, "."+d) })
}

// PermitError is a refused permit. Error gives text without flag names,
// starting with "permit"; a CLI states it with the flag the permit came
// from and, when NeedsRealNames is set, the flag that accepts the risk.
type PermitError struct {
	Permit         string // the permit, when the refusal is about one
	Reason         string
	NeedsRealNames bool // allowing real names would accept the permit
}

func (e *PermitError) Error() string {
	s := "permit"
	if e.Permit != "" {
		s += fmt.Sprintf(" %q", e.Permit)
	}
	s += ": " + e.Reason
	if e.NeedsRealNames {
		s += ". Allow real names to accept the risk."
	}
	return s
}

// CheckPermits validates extra permitted names (see CreateOptions.Permit).
// It returns each one normalized (a lower-case DNS domain or a masked
// CIDR, as Info lists them) and one warning per accepted name that real
// hosts may use. Errors are *PermitError.
func CheckPermits(permit []string, allowRealNames bool) (normalized, warnings []string, err error) {
	if len(permit) > maxPermits {
		return nil, nil, &PermitError{Reason: fmt.Sprintf("at most %d names", maxPermits)}
	}
	for _, raw := range permit {
		n, warn, err := normalizePermit(raw, allowRealNames)
		if err != nil {
			return nil, nil, err
		}
		normalized = append(normalized, n)
		if warn != "" {
			warnings = append(warnings, warn)
		}
	}
	return normalized, warnings, nil
}

// Covers reports whether the CA permits everything permit (as given to
// CreateOptions.Permit) would: a stored DNS subtree contains the name or a
// stored IP range contains the whole range.
func (i *Issuer) Covers(permit string) bool {
	n, _, err := normalizePermit(permit, true)
	if err != nil {
		return false
	}
	q, err := netip.ParsePrefix(n)
	if err != nil {
		return i.perm.permits(n)
	}
	return slices.ContainsFunc(i.perm.ips, func(p netip.Prefix) bool { return p.Bits() <= q.Bits() && p.Contains(q.Addr()) })
}

// parsePermits returns the defaults plus the normalized extra permits.
func parsePermits(permit []string, allowRealNames bool) (permitted, []string, error) {
	norm, warnings, err := CheckPermits(permit, allowRealNames)
	if err != nil {
		return permitted{}, nil, err
	}
	var p permitted
	for _, d := range append(slices.Clone(defaultPermits), norm...) {
		p.add(d)
	}
	return p, warnings, nil
}

// normalizePermit validates one permit and returns its normalized form (a
// lower-case DNS domain or a masked CIDR) and a warning when it needs
// allowRealNames.
func normalizePermit(raw string, allowRealNames bool) (string, string, error) {
	if len(raw) > maxNameLen {
		return "", "", &PermitError{Permit: raw[:64] + "...", Reason: fmt.Sprintf("longer than %d bytes", maxNameLen)}
	}
	s := strings.ToLower(raw)
	realNames := &PermitError{Permit: s, Reason: "refusing a name that real hosts use; a leaked ca-key.pem could impersonate them to every program that trusts this root", NeedsRealNames: true}

	if pfx, ok, err := parseIPPermit(s); ok {
		if err != nil {
			return "", "", &PermitError{Permit: raw, Reason: err.Error()}
		}
		if loopback4.Contains(pfx.Addr()) || pfx == loopback6 {
			return pfx.String(), "", nil
		}
		if !allowRealNames {
			return "", "", realNames
		}
		return pfx.String(), "warning: this CA can sign certificates for addresses in " + pfx.String(), nil
	}

	if strings.HasSuffix(s, ".") {
		return "", "", &PermitError{Permit: raw, Reason: "no trailing dot"}
	}
	if !validName(s) {
		return "", "", &PermitError{Permit: raw, Reason: "not a DNS name or IP range (letters, digits and hyphens in dot-separated labels; no wildcards)"}
	}
	for _, r := range reserved {
		if s == r || strings.HasSuffix(s, "."+r) {
			return s, "", nil
		}
	}
	if !strings.Contains(s, ".") && s != "local" && s != "alt" {
		return "", "", &PermitError{Reason: fmt.Sprintf("refusing single-label %q: it would let the CA sign every name under a top-level domain", s)}
	}
	if !allowRealNames {
		return "", "", realNames
	}
	return s, "warning: this CA can sign certificates for " + s + " and its subdomains", nil
}

// parseIPPermit parses an IP address or CIDR permit. ok is false when s is
// not meant as one (no '/' and not an address).
func parseIPPermit(s string) (netip.Prefix, bool, error) {
	var pfx netip.Prefix
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if strings.Contains(s, "%") {
				return pfx, true, errors.New("an IP range must not carry a zone")
			}
			return pfx, true, errors.New("not a valid IP range")
		}
		pfx = p
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return pfx, false, nil
		}
		if a.Zone() != "" {
			return pfx, true, errors.New("an IP address must not carry a zone")
		}
		pfx = netip.PrefixFrom(a, a.BitLen())
	}
	a := pfx.Addr()
	switch {
	case a.Is4In6():
		return pfx, true, errors.New("write IPv4-mapped addresses in IPv4 form")
	case a.Is4() && pfx.Bits() < minIPv4Prefix:
		return pfx, true, fmt.Errorf("an IPv4 prefix must be at least /%d", minIPv4Prefix)
	case a.Is6() && pfx.Bits() < minIPv6Prefix:
		return pfx, true, fmt.Errorf("an IPv6 prefix must be at least /%d", minIPv6Prefix)
	}
	pfx = pfx.Masked()
	switch {
	case pfx.Addr().IsUnspecified():
		return pfx, true, errors.New("the unspecified network cannot be permitted")
	case pfx.Addr().IsMulticast():
		return pfx, true, errors.New("a multicast network cannot be permitted")
	}
	return pfx, true, nil
}

// validName reports whether s is a lower-case LDH DNS name of at most 253
// bytes with labels of 1 to 63 bytes, no wildcard and no trailing dot,
// whose last label is not all digits.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

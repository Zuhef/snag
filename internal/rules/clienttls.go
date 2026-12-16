package rules

import (
	"net"
	"slices"
	"strings"
)

// TerminatesClientTLS reports whether snag terminates the client's TLS on p.
func (p *ProxySpec) TerminatesClientTLS() bool {
	return p.TLS != nil && p.TLS.Client == ClientTLSTerminate ||
		p.PG != nil && p.PG.ClientTLS == ClientTLSTerminate ||
		p.MySQL != nil && p.MySQL.ClientTLS == ClientTLSTerminate
}

// normalizeCertName writes an IP address in canonical form (an IPv4-mapped
// IPv6 address as IPv4) and lower-cases A-Z of anything else; a non-ASCII
// name stays as written for Validate to refuse it.
func normalizeCertName(n string) string {
	if ip := net.ParseIP(n); ip != nil {
		return ip.String()
	}
	return lowerASCII(n)
}

// certNameProblem says why n cannot be a tls.cert_names entry, "" when it can.
func certNameProblem(n string) string {
	switch {
	case n == "":
		return "must not be empty"
	case len(n) > 253:
		return "longer than 253 bytes"
	case strings.Contains(n, "*"):
		return "wildcard names are not supported; list each name"
	case strings.HasSuffix(n, "."):
		return "must not end with a dot"
	case strings.Contains(n, "%"):
		return "must not contain a zone (%)"
	case strings.ContainsAny(n, "[]"):
		return "write IP addresses without brackets"
	}
	if ip := net.ParseIP(n); ip != nil {
		if ip.IsUnspecified() {
			return "the unspecified address cannot be a certificate name"
		}
		return ""
	}
	// A numeric last label (127.1, 1.0x7f) is read as an IPv4 address by
	// URL parsers and resolvers, so it is not a usable DNS name.
	if numericLabel(n[strings.LastIndexByte(n, '.')+1:]) || !isDNSName(n) {
		return "not a DNS name (letters, digits and hyphens, labels of 1 to 63 bytes) or an IP address"
	}
	return ""
}

// numericLabel reports whether l is all decimal digits, or 0x followed by
// hex digits only: the labels the URL standard reads as a number.
func numericLabel(l string) bool {
	if len(l) >= 2 && l[0] == '0' && (l[1] == 'x' || l[1] == 'X') {
		l = strings.TrimLeft(l[2:], "0123456789abcdefABCDEF")
		return l == ""
	}
	return l != "" && strings.Trim(l, "0123456789") == ""
}

// clientCertProtocols are the protocols whose proxies check client
// certificates (tls.client_auth optional or require); the refusal on any
// other protocol names them. A pg proxy that checks them refuses
// plaintext startups, so the check cannot be skipped.
var clientCertProtocols = []Protocol{ProtocolHTTP, ProtocolGRPC, ProtocolPG}

// validateClientTLS checks the client TLS fields of p's tls block, and
// requires a tls block with cert_names when p terminates client TLS.
func validateClientTLS(path string, p *ProxySpec, errs *ValidationErrors) {
	// A refused termination makes the cert_names checks meaningless; the
	// client_auth and client_ca_file checks below stand on their own.
	names := !(p.MySQL != nil && p.MySQL.ClientTLS == ClientTLSTerminate)
	t := p.TLS
	if t == nil {
		if names && p.TerminatesClientTLS() {
			errs.add(path+".tls.cert_names", "required when snag terminates client TLS")
		}
		return
	}
	path += ".tls"
	switch {
	case t.Client == "":
	case t.Client != ClientTLSTerminate:
		errs.addf(path+".client", "must be terminate (got %q)", t.Client)
		names = false
	case p.Protocol == ProtocolTCP:
		errs.add(path+".client", "tcp proxies cannot terminate TLS (use protocol http, grpc, pg, redis or mysql)")
		names = false
	case p.Protocol == ProtocolPG:
		errs.add(path+".client", "use pg.client_tls: terminate on pg proxies")
		names = false
	case p.Protocol == ProtocolMySQL:
		errs.add(path+".client", "use mysql.client_tls: terminate on mysql proxies")
		names = false
	}
	if names {
		validateCertNames(path, p, errs)
	}
	certs := t.ClientAuth == ClientAuthOptional || t.ClientAuth == ClientAuthRequire
	if !certs && t.ClientAuth != "" && t.ClientAuth != ClientAuthNone {
		errs.addf(path+".client_auth", "must be none, optional or require (got %q)", t.ClientAuth)
	}
	// clientCertField reports a client certificate field that cannot work
	// on p, or pairing (when not "") if p could check certificates.
	clientCertField := func(field, pairing string) {
		switch {
		case !slices.Contains(clientCertProtocols, p.Protocol):
			protos := make([]string, len(clientCertProtocols))
			for i, proto := range clientCertProtocols {
				protos[i] = string(proto)
			}
			list := protos[len(protos)-1]
			if len(protos) > 1 {
				list = strings.Join(protos[:len(protos)-1], ", ") + " and " + list
			}
			errs.add(path+"."+field, "client certificates are checked only on "+list+" proxies")
		case !p.TerminatesClientTLS():
			notTerminating(path, field, p, errs)
		case pairing != "":
			errs.add(path+"."+field, pairing)
		}
	}
	if certs {
		pairing := ""
		if t.ClientCAFile == "" {
			pairing = t.ClientAuth + " needs client_ca_file (a PEM file of the CAs that sign client certificates)"
		}
		clientCertField("client_auth", pairing)
	}
	if t.ClientCAFile != "" {
		pairing := ""
		if t.ClientAuth == "" || t.ClientAuth == ClientAuthNone {
			pairing = "needs client_auth: optional or require"
		}
		clientCertField("client_ca_file", pairing)
	}
}

// notTerminating reports field, set on p's tls block while p does not
// terminate client TLS, naming the terminate setting of p's protocol.
func notTerminating(path, field string, p *ProxySpec, errs *ValidationErrors) {
	switch {
	case p.PG != nil && p.PG.ClientTLS == ClientTLSPassthrough:
		errs.add(path+"."+field, "cannot be combined with pg.client_tls: passthrough")
	case p.MySQL != nil && p.MySQL.ClientTLS == ClientTLSPassthrough:
		errs.add(path+"."+field, "cannot be combined with mysql.client_tls: passthrough")
	case p.Protocol == ProtocolPG:
		errs.add(path+"."+field, "only valid with pg.client_tls: terminate")
	case p.Protocol == ProtocolMySQL:
		errs.add(path+"."+field, "only valid with mysql.client_tls: terminate")
	default:
		errs.add(path+"."+field, "only valid with tls.client: terminate")
	}
}

// validateCertNames checks tls.cert_names against p's termination.
func validateCertNames(path string, p *ProxySpec, errs *ValidationErrors) {
	t := p.TLS
	term := p.TerminatesClientTLS()
	switch {
	case len(t.CertNames) > 0 && !term:
		notTerminating(path, "cert_names", p, errs)
	case len(t.CertNames) == 0 && term:
		errs.add(path+".cert_names", "required when snag terminates client TLS")
	case len(t.CertNames) > MaxCertNames:
		errs.addf(path+".cert_names", "at most %d names", MaxCertNames)
	default:
		seen := make(map[string]int, len(t.CertNames))
		for j, n := range t.CertNames {
			jp := joinIndex(path+".cert_names", j)
			if msg := certNameProblem(n); msg != "" {
				errs.add(jp, msg)
				continue
			}
			k := normalizeCertName(n)
			if i, dup := seen[k]; dup {
				errs.addf(jp, "duplicate of cert_names[%d]", i)
				continue
			}
			seen[k] = j
		}
	}
}

package rules

import "strings"

// NormalizeListen turns a bare ":port" into "127.0.0.1:port" so that a
// listener never binds all interfaces by accident. Other values are
// returned unchanged.
func NormalizeListen(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

// ApplyDefaults fills defaults in place: version 1, api.listen
// DefaultAPIListen, log.max_body_bytes DefaultMaxBodyBytes, bare ":port"
// listen addresses normalized to loopback, the proxy defaults of
// ProxySpec.ApplyDefaults, scope "rule", non-nil Proxies/Rules slices and
// the retry_after and otel defaults (see RetryAfterConfig.ApplyDefaults
// and OTelConfig.ApplyDefaults). It is idempotent and does not touch
// Enabled (which only defaults to true on decode).
// Validate still rejects listen addresses without a host, so callers that
// skip ApplyDefaults fail closed.
func (c *Config) ApplyDefaults() {
	if c == nil {
		return
	}
	if c.Version == 0 {
		c.Version = 1
	}
	if c.API.Listen == "" {
		c.API.Listen = DefaultAPIListen
	}
	c.API.Listen = NormalizeListen(c.API.Listen)
	if c.Log.MaxBodyBytes == 0 {
		c.Log.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.Proxies == nil {
		c.Proxies = []ProxySpec{}
	}
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	for i := range c.Proxies {
		c.Proxies[i].ApplyDefaults()
	}
	for i := range c.Rules {
		c.Rules[i].ApplyDefaults()
	}
	c.RetryAfter.ApplyDefaults()
	canonicalScenarios(c)
	if len(c.Captures) == 0 {
		c.Captures = nil
	}
	for i := range c.Captures {
		c.Captures[i].ApplyDefaults()
	}
	c.OTel.ApplyDefaults()
}

// ApplyDefaults normalizes the listen address and tls.cert_names, sets
// pg.client_tls and mysql.client_tls to "deny" for pg and mysql proxies,
// and writes tls.client_auth back as "none" on a proxy that terminates
// client TLS (and drops an explicit "none" on one that does not).
func (p *ProxySpec) ApplyDefaults() {
	p.Listen = NormalizeListen(p.Listen)
	if p.Protocol == ProtocolPG {
		if p.PG == nil {
			p.PG = &PGOptions{}
		}
		if p.PG.ClientTLS == "" {
			p.PG.ClientTLS = ClientTLSDeny
		}
	}
	if p.Protocol == ProtocolMySQL {
		if p.MySQL == nil {
			p.MySQL = &MySQLOptions{}
		}
		if p.MySQL.ClientTLS == "" {
			p.MySQL.ClientTLS = ClientTLSDeny
		}
	}
	if t := p.TLS; t != nil {
		for i, n := range t.CertNames {
			t.CertNames[i] = normalizeCertName(n)
		}
		if len(t.CertNames) == 0 {
			t.CertNames = nil
		}
		switch term := p.TerminatesClientTLS(); {
		case term && t.ClientAuth == "":
			t.ClientAuth = ClientAuthNone
		case !term && t.ClientAuth == ClientAuthNone:
			t.ClientAuth = ""
		}
	}
}

// ApplyDefaults sets scope "rule" when empty.
func (r *Rule) ApplyDefaults() {
	if r.Scope == "" {
		r.Scope = ScopeRule
	}
}

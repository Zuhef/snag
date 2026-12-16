package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// ClientTLSConfig returns the server TLS config of spec and the leaf
// source behind it, or nil, nil, nil when snag does not terminate the
// client's TLS on spec. The leaf covers tls.cert_names and is minted from
// ca, which is only read here when spec terminates; a nil ca means there
// is none. logger should identify the proxy.
//
// The config allows TLS 1.2 and 1.3, offers only the ECDHE-ECDSA AEAD
// suites for TLS 1.2 (the leaf is ECDSA), and negotiates the protocol's
// own ALPN value: http/1.1 for http, h2 for grpc, postgresql for pg, and
// none for redis and mysql.
//
// With tls.client_auth optional or require, Go verifies client
// certificates (VerifyClientCertIfGiven, RequireAndVerifyClientCert)
// against the CAs of tls.client_ca_file.
func ClientTLSConfig(spec rules.ProxySpec, ca localca.Source, logger *slog.Logger) (*tls.Config, *localca.LeafSource, error) {
	cfg, leaf, _, err := clientTLSConfig(spec, ca, logger)
	return cfg, leaf, err
}

// clientTLSConfig is ClientTLSConfig that also returns the identity of
// the tls.client_ca_file it read (zero without one).
func clientTLSConfig(spec rules.ProxySpec, ca localca.Source, logger *slog.Logger) (*tls.Config, *localca.LeafSource, safefile.FileID, error) {
	var none safefile.FileID
	if !spec.TerminatesClientTLS() {
		return nil, nil, none, nil
	}
	var names []string
	auth := tls.NoClientCert
	var clientCAs *x509.CertPool
	var caID safefile.FileID
	if t := spec.TLS; t != nil {
		names = t.CertNames
		switch t.ClientAuth {
		case "", rules.ClientAuthNone:
		case rules.ClientAuthOptional:
			auth = tls.VerifyClientCertIfGiven
		case rules.ClientAuthRequire:
			auth = tls.RequireAndVerifyClientCert
		default:
			return nil, nil, none, fmt.Errorf("proxy %s: tls.client_auth: must be none, optional or require (got %q)", spec.Name, t.ClientAuth)
		}
		// Without client CAs Go would verify against the system roots.
		if auth != tls.NoClientCert && t.ClientCAFile == "" {
			return nil, nil, none, fmt.Errorf("proxy %s: tls.client_auth: %s needs tls.client_ca_file", spec.Name, t.ClientAuth)
		}
		if t.ClientCAFile != "" {
			var err error
			if clientCAs, caID, err = loadCAFile(t.ClientCAFile); err != nil {
				return nil, nil, none, fmt.Errorf("proxy %s: tls.client_ca_file: %w", spec.Name, err)
			}
			// The names Go sends; Subjects is complete for a pool that is
			// not the system pool.
			n := 0
			for _, s := range clientCAs.Subjects() {
				n += 2 + len(s)
			}
			if n > maxClientCANames {
				return nil, nil, none, fmt.Errorf("proxy %s: tls.client_ca_file: %s: the names of its CAs are too long for a TLS certificate request (%d bytes, at most %d)", spec.Name, t.ClientCAFile, n, maxClientCANames)
			}
		}
	}
	if ca == nil {
		return nil, nil, none, noCA(spec.Name)
	}
	leaf, err := localca.NewLeafSource(ca, names, nil, logger)
	switch {
	case errors.Is(err, localca.ErrNoCA):
		return nil, nil, none, noCA(spec.Name)
	case errors.Is(err, localca.ErrNotPermitted):
		hint := "; re-create the CA with snag cert init --force --permit ... (names outside localhost, test, example and invalid also need --allow-real-names)"
		if info, _ := ca.Info(); info.Source == "ephemeral" {
			hint = "; restart with --ca-permit ... (names outside localhost, test, example and invalid also need --ca-allow-real-names)"
		}
		return nil, nil, none, fmt.Errorf("proxy %s: %w%s", spec.Name, err, hint)
	case err != nil:
		return nil, nil, none, fmt.Errorf("proxy %s: client TLS needs a usable local CA: %w", spec.Name, err)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		GetCertificate:     leaf.GetCertificate,
		GetConfigForClient: adapter.HelloHook,
		ClientAuth:         auth,
		ClientCAs:          clientCAs,
	}
	switch spec.Protocol {
	case rules.ProtocolHTTP:
		cfg.NextProtos = []string{"http/1.1"}
	case rules.ProtocolGRPC:
		cfg.NextProtos = []string{"h2"}
	case rules.ProtocolPG:
		cfg.NextProtos = []string{"postgresql"}
	}
	return cfg, leaf, caID, nil
}

// maxClientCANames bounds the CA names (2 bytes plus the DER subject of
// each client CA) a server sends in its certificate request: TLS caps that
// list at 64 KiB and clients refuse larger handshake messages; the margin
// covers the rest of the message.
const maxClientCANames = 63 << 10

// noCA is the error of a terminating proxy without a local CA.
func noCA(name string) error {
	return fmt.Errorf("proxy %s: client TLS needs a local CA; run \"snag cert init\" (snag never creates one by itself) or start with --ephemeral-ca", name)
}

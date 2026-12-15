package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"

	"github.com/zuhef/snag/internal/adapter"
	"github.com/zuhef/snag/internal/localca"
	"github.com/zuhef/snag/internal/rules"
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
// none for redis.
func ClientTLSConfig(spec rules.ProxySpec, ca localca.Source, logger *slog.Logger) (*tls.Config, *localca.LeafSource, error) {
	if !spec.TerminatesClientTLS() {
		return nil, nil, nil
	}
	var names []string
	if spec.TLS != nil {
		names = spec.TLS.CertNames
	}
	if ca == nil {
		return nil, nil, noCA(spec.Name)
	}
	leaf, err := localca.NewLeafSource(ca, names, nil, logger)
	switch {
	case errors.Is(err, localca.ErrNoCA):
		return nil, nil, noCA(spec.Name)
	case errors.Is(err, localca.ErrNotPermitted):
		hint := "; re-create the CA with snag cert init --force --permit ... (names outside localhost, test, example and invalid also need --allow-real-names)"
		if info, _ := ca.Info(); info.Source == "ephemeral" {
			hint = "; restart with --ca-permit ... (names outside localhost, test, example and invalid also need --ca-allow-real-names)"
		}
		return nil, nil, fmt.Errorf("proxy %s: %w%s", spec.Name, err, hint)
	case err != nil:
		return nil, nil, fmt.Errorf("proxy %s: client TLS needs a usable local CA: %w", spec.Name, err)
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
	}
	switch spec.Protocol {
	case rules.ProtocolHTTP:
		cfg.NextProtos = []string{"http/1.1"}
	case rules.ProtocolGRPC:
		cfg.NextProtos = []string{"h2"}
	case rules.ProtocolPG:
		cfg.NextProtos = []string{"postgresql"}
	}
	return cfg, leaf, nil
}

// noCA is the error of a terminating proxy without a local CA.
func noCA(name string) error {
	return fmt.Errorf("proxy %s: client TLS needs a local CA; run \"snag cert init\" (snag never creates one by itself) or start with --ephemeral-ca", name)
}

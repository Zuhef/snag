package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"github.com/zuhef/snag/internal/rules"
	"github.com/zuhef/snag/internal/safefile"
)

// maxCAFileBytes bounds the size of a ca_file.
const maxCAFileBytes = 4 << 20

// UpstreamTLSConfig builds the client TLS configuration snag uses towards
// the upstream of spec. It returns nil, nil when spec.TLS.Upstream is off.
//
// The configuration verifies the server certificate unless
// insecure_skip_verify is set explicitly, in which case a warning is
// logged. MinVersion is TLS 1.2. RootCAs come from ca_file when given (an
// unreadable file, or one without a single PEM certificate, is an error),
// else from the system pool. ServerName is server_name, or the host part
// of the upstream address.
func UpstreamTLSConfig(spec rules.ProxySpec, logger *slog.Logger) (*tls.Config, error) {
	if spec.TLS == nil || !spec.TLS.Upstream {
		return nil, nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	t := spec.TLS
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cfg.ServerName = t.ServerName
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(spec.Upstream)
		if err != nil {
			return nil, fmt.Errorf("proxy %s: upstream %q: %w", spec.Name, spec.Upstream, err)
		}
		cfg.ServerName = host
	}
	if t.CAFile != "" {
		pool, _, err := loadCAFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("proxy %s: tls.ca_file: %w", spec.Name, err)
		}
		cfg.RootCAs = pool
	}
	if t.InsecureSkipVerify {
		cfg.InsecureSkipVerify = true
		logger.Warn("upstream TLS certificate verification is disabled (insecure_skip_verify)",
			"proxy", spec.Name, "upstream", spec.Upstream)
	}
	return cfg, nil
}

// loadCAFile reads the PEM certificates of a ca_file and returns them
// with the identity of the file read. It refuses anything but a regular
// file (following symbolic links). The file is opened without waiting on
// a FIFO (see openCAFile): a blocked open would hold the engine lock, and
// with it panic mode and shutdown, indefinitely.
func loadCAFile(path string) (*x509.CertPool, safefile.FileID, error) {
	f, err := openCAFile(path)
	if err != nil {
		return nil, safefile.FileID{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, safefile.FileID{}, err
	}
	if !st.Mode().IsRegular() {
		return nil, safefile.FileID{}, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCAFileBytes+1))
	if err != nil {
		return nil, safefile.FileID{}, err
	}
	if len(b) > maxCAFileBytes {
		return nil, safefile.FileID{}, fmt.Errorf("%s: larger than %d bytes", path, maxCAFileBytes)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, safefile.FileID{}, errors.New(path + ": no PEM certificate found")
	}
	return pool, safefile.IDOf(st), nil
}

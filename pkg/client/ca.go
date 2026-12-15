package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// CAInfo describes snag's local CA without any key material (GET /v1/ca).
type CAInfo struct {
	// Source is "file" (created by snag cert init), "ephemeral" (in
	// memory, from --ephemeral-ca) or "none".
	Source string `json:"source"`
	// Path is the root certificate file of a "file" CA.
	Path string `json:"path,omitempty"`
	// RootPEM is the root certificate, the one clients trust.
	RootPEM string `json:"root_pem,omitempty"`
	// SHA256 is the root's SHA-256 fingerprint, lower-case hex.
	SHA256    string    `json:"sha256,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	// Permitted are the names and ranges the CA can sign:
	// "localhost", "127.0.0.0/8", "::1/128" and the extra permits.
	Permitted []string `json:"permitted,omitempty"`
	// IssuerSHA256 is the fingerprint of the issuing intermediate.
	IssuerSHA256 string `json:"issuer_sha256,omitempty"`
	// Error says why a "file" CA does not load, or why there is none.
	Error string `json:"error,omitempty"`
}

// CA returns the local CA of the running snag (GET /v1/ca). Source is
// "none" when it has none. The root crosses the control API in plain
// HTTP: pin it with CertPoolExpect when talking to the wrong instance is
// possible.
func (c *Client) CA(ctx context.Context) (*CAInfo, error) {
	var info CAInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/ca", nil, nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// CertPool returns a pool holding only the root certificate, for
// tls.Config.RootCAs. It fails when there is no CA, when RootPEM is not
// exactly one certificate, or when that certificate does not match SHA256.
func (i *CAInfo) CertPool() (*x509.CertPool, error) {
	c, err := i.root()
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool, nil
}

// CertPoolExpect is CertPool, but fails unless the root's SHA-256
// fingerprint is sha256Hex: 64 hex digits, colons between pairs allowed.
func (i *CAInfo) CertPoolExpect(sha256Hex string) (*x509.CertPool, error) {
	want := strings.ToLower(strings.ReplaceAll(sha256Hex, ":", ""))
	if len(want) != 64 || strings.Trim(want, "0123456789abcdef") != "" {
		return nil, fmt.Errorf("snag client: expected fingerprint %q is not 64 hex digits", sha256Hex)
	}
	c, err := i.root()
	if err != nil {
		return nil, err
	}
	if got := fingerprint(c.Raw); got != want {
		return nil, fmt.Errorf("snag client: the local CA's root fingerprint is %s, not the expected %s", got, want)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool, nil
}

// root parses RootPEM, which must hold one certificate and nothing else
// but white space.
func (i *CAInfo) root() (*x509.Certificate, error) {
	if i == nil || i.Source == "none" || i.RootPEM == "" {
		msg := "snag client: snag has no local CA"
		if i != nil && i.Error != "" {
			msg += ": " + i.Error
		}
		return nil, errors.New(msg)
	}
	// Only the canonical encoding of the one block is accepted: pem.Decode
	// skips text and malformed blocks before a valid one.
	data := bytes.TrimSpace([]byte(i.RootPEM))
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) > 0 || !bytes.Equal(bytes.TrimSpace(pem.EncodeToMemory(b)), data) {
		return nil, errors.New("snag client: root_pem is not exactly one PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("snag client: root_pem: %w", err)
	}
	if i.SHA256 != "" && fingerprint(c.Raw) != i.SHA256 {
		return nil, fmt.Errorf("snag client: root_pem has fingerprint %s, not the sha256 %s it came with", fingerprint(c.Raw), i.SHA256)
	}
	return c, nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

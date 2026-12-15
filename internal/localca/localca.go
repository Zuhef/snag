package localca

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/zuhef/snag/internal/fsutil"
)

// Source supplies the issuer used to mint leaves. Implementations are safe
// for concurrent use.
type Source interface {
	// Issuer returns the current issuer, or ErrNoCA. Persistent sources
	// re-check the files' identity on each call (a stat of each file).
	Issuer() (*Issuer, error)
	// Info describes the CA without any key material. ok is false when
	// there is none.
	Info() (Info, bool)
}

var (
	// ErrNoCA means no CA exists.
	ErrNoCA = errors.New("no local CA")
	// ErrExists is returned by Create when a CA exists and Force is unset.
	ErrExists = errors.New("a local CA already exists")
	// ErrValidFor is returned by Create and NewEphemeral for a lifetime
	// outside 24h to 43800h. The CLI names its own flag when it prints it.
	ErrValidFor = errors.New("CA lifetime must be between 24h and 43800h")
	// ErrCAExpired is wrapped by GetCertificate errors when the CA has
	// expired and the current leaf too.
	ErrCAExpired = errors.New("local CA expired")
	// ErrCAUnavailable is wrapped by GetCertificate errors when the CA is
	// gone, broken or no longer permits the names and the current leaf has
	// expired.
	ErrCAUnavailable = errors.New("local CA unavailable")
	// ErrNotPermitted is wrapped by NewLeafSource when a certificate name
	// lies outside the CA's permitted names. The caller adds how to
	// re-create the CA, because that depends on the command and the source.
	ErrNotPermitted = errors.New("name not permitted by the local CA")
)

// CreateOptions configures a new CA.
type CreateOptions struct {
	// Permit lists extra permitted DNS domains and IP ranges beyond
	// localhost, 127.0.0.0/8 and ::1/128 (at most 32).
	Permit []string
	// AllowRealNames accepts permits other than the reserved names
	// localhost, test, example and invalid and loopback addresses.
	AllowRealNames bool
	// ValidFor is the CA lifetime: 24h to 43800h, default 8760h.
	ValidFor time.Duration
	// Force lets Create replace an existing CA.
	Force bool
	// Now is the clock; default time.Now.
	Now func() time.Time
}

const (
	defaultValidFor = 8760 * time.Hour
	minValidFor     = 24 * time.Hour
	maxValidFor     = 43800 * time.Hour
)

// Info describes a CA without key material.
type Info struct {
	Source       string    `json:"source"`         // "file" | "ephemeral" | "none"
	Path         string    `json:"path,omitempty"` // root.pem path (file source only)
	RootPEM      string    `json:"root_pem,omitempty"`
	SHA256       string    `json:"sha256,omitempty"` // root fingerprint, lower-case hex
	Subject      string    `json:"subject,omitempty"`
	NotBefore    time.Time `json:"not_before,omitzero"`
	NotAfter     time.Time `json:"not_after,omitzero"`
	Permitted    []string  `json:"permitted,omitempty"` // "localhost", "127.0.0.0/8", ...
	IssuerSHA256 string    `json:"issuer_sha256,omitempty"`
	Error        string    `json:"error,omitempty"` // why a file source failed to load
}

// DefaultDir is the CA directory: snag's state directory plus "/ca".
func DefaultDir() (string, error) {
	dir, err := fsutil.StateDir()
	if err != nil {
		return "", fmt.Errorf("local CA dir: %w", err)
	}
	return filepath.Join(dir, "ca"), nil
}

// check validates opts and fills in defaults.
func (opts CreateOptions) check() (permitted, []string, CreateOptions, error) {
	if opts.ValidFor == 0 {
		opts.ValidFor = defaultValidFor
	}
	if opts.ValidFor < minValidFor || opts.ValidFor > maxValidFor {
		return permitted{}, nil, opts, ErrValidFor
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	p, warnings, err := parsePermits(opts.Permit, opts.AllowRealNames)
	return p, warnings, opts, err
}

package snagtc

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
)

// noCARecord is CACertPool's error when the log has no usable record.
const noCARecord = `snagtc: CACertPool: no "local CA loaded" record with a sha256 fingerprint in the first 64 KiB of the container log`

// caRecord matches the text-log record snag writes when it creates its CA.
// slog quotes attribute values and escapes the quotes inside them, so text
// echoed into another record cannot match.
var caRecord = regexp.MustCompile(`(?m) level=INFO msg="local CA loaded" sha256=([0-9a-f]{64})\r?$`)

// caFingerprint returns the fingerprint of the first CA record in text.
func caFingerprint(text string) (string, bool) {
	m := caRecord.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// CACertPool returns a pool holding only the root of the container's local
// CA, for tls.Config.RootCAs of a client of a proxy that terminates TLS.
// The container must have been started with WithClientTLS.
//
// The root comes from GET /v1/ca through Client(). Its SHA-256 fingerprint
// must equal the one in the "local CA loaded" record that snag logs when
// it creates the CA, read from the start of the container's log (at most
// 64 KiB) through the Docker API. That check catches a client that talks
// to another snag instance by mistake; it is not a security boundary,
// since anyone who can change the API's plain-HTTP traffic can already
// reconfigure snag. It fails when the record is not in the first 64 KiB
// of the log the daemon still holds, and on a container created with a
// TTY, whose log is not framed.
func (c *Container) CACertPool(ctx context.Context) (*x509.CertPool, error) {
	if c == nil {
		return nil, ErrTerminated
	}
	c.mu.Lock()
	cl, terminated, on, logs, ctr, token := c.cl, c.terminated, c.clientTLS, c.logs, c.Container, c.token
	c.mu.Unlock()
	switch {
	case terminated:
		return nil, ErrTerminated
	case !on:
		return nil, errors.New("snagtc: CACertPool: the container was started without WithClientTLS; CACertPool checks only the in-memory CA that WithClientTLS creates")
	case cl == nil:
		return nil, errors.New("snagtc: CACertPool: the container never became ready")
	}

	lctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel() // after the stream is read
	rc, err := logs(lctx, ctr.GetContainerID(), "all")
	if err != nil {
		return nil, fmt.Errorf("snagtc: CACertPool: reading the container log: %s", cleanText(err.Error(), maxFieldText))
	}
	text, err := readLog(rc)
	rc.Close()
	want, ok := caFingerprint(text)
	switch {
	case !ok && err != nil:
		return nil, fmt.Errorf("snagtc: CACertPool: reading the container log: %s", cleanText(err.Error(), maxFieldText))
	case !ok:
		return nil, errors.New(noCARecord)
	}

	// Both errors can carry text from the container.
	info, err := cl.CA(ctx)
	if err != nil {
		return nil, errors.New("snagtc: CACertPool: " + cleanText(scrubToken(err, token()).Error(), maxFieldText))
	}
	pool, err := info.CertPoolExpect(want)
	if err != nil {
		return nil, errors.New("snagtc: CACertPool: checking the root from the API against the container log: " + cleanText(scrubToken(err, token()).Error(), maxFieldText))
	}
	return pool, nil
}

package localca

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/zuhef/snag/internal/clock"
)

const (
	// renewAfter is the leaf age at which a handshake mints a new one.
	renewAfter = 72 * time.Hour
	// checkEvery is how often a handshake re-checks the source.
	checkEvery = time.Minute
	// maxProblemLen caps an error quoted in LeafInfo.Problem.
	maxProblemLen = 300
	// maxErrorLen caps a NewLeafSource error, which lists the permitted set.
	maxErrorLen = 1024
)

// LeafSource serves one leaf certificate for a fixed set of names, renews
// it every 72 hours and follows rotation and removal of its CA.
type LeafSource struct {
	src    Source
	names  []string
	clk    clock.Clock
	logger *slog.Logger

	cur       atomic.Pointer[leafState]
	lastCheck atomic.Int64 // clk time of the last source check, Unix ns

	mu       sync.Mutex // held for a refresh
	issuer   *Issuer    // nil while the CA is unusable
	problem  string
	failure  error // what GetCertificate returns once the leaf has expired
	lastWarn string
}

type leafState struct {
	cert     *tls.Certificate
	minted   time.Time
	fp       string
	issuerFP string
}

// LeafInfo describes the current leaf.
type LeafInfo struct {
	NotAfter time.Time
	SHA256   string
	Names    []string
	CASHA256 string // root fingerprint of the CA that issued the leaf
	Problem  string // why the leaf can no longer be renewed, if it cannot
}

// NewLeafSource mints the first leaf for names (DNS names and IP literals,
// all inside the CA's permitted set) from src. logger should identify the
// proxy. A nil clk uses clock.Real.
func NewLeafSource(src Source, names []string, clk clock.Clock, logger *slog.Logger) (*LeafSource, error) {
	if len(names) == 0 {
		return nil, errors.New("tls.cert_names: at least one name is needed")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if clk == nil {
		clk = clock.Real
	}
	iss, err := src.Issuer()
	if err != nil {
		return nil, err
	}
	for i, n := range names {
		if !iss.Permits(n) {
			return nil, notPermittedError(clip(fmt.Sprintf("tls.cert_names[%d]: %q is not permitted by the local CA (permitted: %s)",
				i, n, strings.Join(iss.perm.strings(), ", ")), maxErrorLen))
		}
	}
	l := &LeafSource{src: src, names: slices.Clone(names), clk: clk, logger: logger, issuer: iss}
	now := clk.Now()
	if err := l.mint(iss, now); err != nil {
		return nil, err
	}
	l.lastCheck.Store(now.UnixNano())
	return l, nil
}

// mint signs a new leaf from iss and makes it current. Callers hold mu or
// own l exclusively.
func (l *LeafSource) mint(iss *Issuer, now time.Time) error {
	c, err := iss.mint(l.names, now)
	if err != nil {
		return err
	}
	l.cur.Store(&leafState{cert: c, minted: now, fp: fingerprint(c.Leaf.Raw), issuerFP: iss.rootFP})
	return nil
}

// GetCertificate returns the current leaf whatever the SNI. When the leaf
// is due for renewal or the source for a check, the one handshake that
// gets the lock refreshes while the others keep the still-valid leaf. Once
// the leaf has expired and no usable CA remains it fails with an error
// wrapping ErrCAExpired or ErrCAUnavailable.
func (l *LeafSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := l.clk.Now()
	st := l.cur.Load()
	switch {
	case expiredAt(st, now):
		l.mu.Lock() // never serve an expired leaf: wait for a refresh in progress
	case l.due(st, now) && l.mu.TryLock():
	default:
		return st.cert, nil
	}
	defer l.mu.Unlock()
	// Another handshake may have refreshed while this one waited for the
	// lock; a fresh now keeps its check from looking like a clock step back.
	now = l.clk.Now()
	if st = l.cur.Load(); l.due(st, now) || l.failure == nil && expiredAt(st, now) {
		l.refresh(now)
		st = l.cur.Load()
	}
	if !expiredAt(st, now) {
		return st.cert, nil
	}
	if l.failure != nil {
		return nil, l.failure
	}
	return nil, ErrCAUnavailable
}

func expiredAt(st *leafState, now time.Time) bool { return !now.Before(st.cert.Leaf.NotAfter) }

// due reports whether the leaf has reached renewAfter since the last check
// or the source is due for a check. A leaf that could not be renewed is
// retried only with the checks, at most once per checkEvery. A wall clock
// stepped back since the last check makes the source due at once.
func (l *LeafSource) due(st *leafState, now time.Time) bool {
	renew := st.minted.Add(renewAfter)
	last := l.lastCheck.Load()
	elapsed := now.UnixNano() - last
	return !now.Before(renew) && last < renew.UnixNano() || elapsed < 0 || elapsed >= int64(checkEvery)
}

// refresh re-checks the source and renews or replaces the leaf. mu is
// held.
func (l *LeafSource) refresh(now time.Time) {
	l.lastCheck.Store(now.UnixNano())
	st := l.cur.Load()
	iss, err := l.src.Issuer()
	if err != nil {
		l.unusable(err)
		return
	}
	if iss.rootFP != st.issuerFP {
		for i, n := range l.names {
			if !iss.Permits(n) {
				l.issuer = nil
				l.fail(fmt.Errorf("%w: the CA no longer permits %q", ErrCAUnavailable, n),
					fmt.Sprintf("the local CA changed and no longer permits cert_names[%d] %q; re-create it with --permit or change cert_names", i, n))
				return
			}
		}
	} else if now.Sub(st.minted) < renewAfter && now.Before(st.cert.Leaf.NotAfter) {
		l.issuer = iss
		l.ok()
		return
	}
	if err := l.mint(iss, now); err != nil {
		l.unusable(err)
		return
	}
	l.issuer = iss
	if iss.rootFP != st.issuerFP {
		l.logger.Info("local CA changed; serving a new certificate", "old_sha256", st.issuerFP, "sha256", iss.rootFP)
	}
	l.ok()
}

// unusable drops the issuer after err made the CA unusable.
func (l *LeafSource) unusable(err error) {
	l.issuer = nil
	if errors.Is(err, ErrCAExpired) {
		l.fail(err, "local CA expired")
		return
	}
	l.fail(fmt.Errorf("%w: %v", ErrCAUnavailable, err), "local CA unavailable: "+clean(err.Error()))
}

func (l *LeafSource) ok() { l.problem, l.failure, l.lastWarn = "", nil, "" }

// fail records why the leaf cannot be renewed and warns once per distinct
// problem.
func (l *LeafSource) fail(err error, problem string) {
	l.problem, l.failure = problem, err
	if problem != l.lastWarn {
		l.lastWarn = problem
		l.logger.Warn("local CA problem; no new certificate is issued", "problem", problem)
	}
}

// Info describes the current leaf and any problem renewing it.
func (l *LeafSource) Info() LeafInfo {
	l.mu.Lock()
	problem := l.problem
	l.mu.Unlock()
	st := l.cur.Load()
	return LeafInfo{NotAfter: st.cert.Leaf.NotAfter, SHA256: st.fp, Names: slices.Clone(l.names), CASHA256: st.issuerFP, Problem: problem}
}

// clean makes an error printable on one line and caps its length.
func clean(s string) string {
	return clip(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, strings.ToValidUTF8(s, "?")), maxProblemLen)
}

// clip cuts s to at most n bytes, ending a cut one with "...".
// notPermittedError is NewLeafSource's refusal: its own text, matching ErrNotPermitted.
type notPermittedError string

func (e notPermittedError) Error() string      { return string(e) }
func (notPermittedError) Is(target error) bool { return target == ErrNotPermitted }

func clip(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n-3], "") + "..."
	}
	return s
}

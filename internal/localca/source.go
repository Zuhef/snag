package localca

import (
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zuhef/snag/internal/fsutil"
)

// NewDirSource returns the persistent source for the CA in dir. It loads
// lazily on the first Issuer call and reloads when any file's identity
// (device, inode, size, modification time) changes. A failed load drops the
// cached issuer, so no reference to an old key remains.
func NewDirSource(dir string, logger *slog.Logger) Source {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &dirSource{dir: dir, logger: logger, now: time.Now}
}

type dirSource struct {
	dir    string
	logger *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	iss      *Issuer
	ids      []os.FileInfo // identity of the files iss was loaded from
	loadErr  error         // last key-content failure, seen with the files errIDs
	errIDs   []os.FileInfo
	loggedFP string
}

// stat returns the identity of the three files.
func (s *dirSource) stat() ([]os.FileInfo, error) {
	var ids []os.FileInfo
	for _, name := range fileNames {
		fi, err := os.Lstat(filepath.Join(s.dir, name))
		if err != nil {
			return nil, err
		}
		ids = append(ids, fi)
	}
	return ids, nil
}

func sameFiles(a, b []os.FileInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !os.SameFile(a[i], b[i]) || a[i].Size() != b[i].Size() || !a[i].ModTime().Equal(b[i].ModTime()) {
			return false
		}
	}
	return true
}

func (s *dirSource) Issuer() (*Issuer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	// Stat before loading, so a change during the load triggers another.
	ids, statErr := s.stat()
	if statErr == nil && s.iss != nil && sameFiles(ids, s.ids) {
		if _, err := checkCerts(s.iss.root, s.iss.cert, now); err != nil {
			s.iss, s.ids = nil, nil
			return nil, err
		}
		return s.iss, nil
	}
	s.iss, s.ids, s.loadErr = nil, nil, nil
	iss, err := load(s.dir, now)
	if err != nil {
		if statErr == nil && errors.As(err, new(keyError)) {
			s.loadErr, s.errIDs = err, ids
		}
		return nil, err
	}
	if statErr == nil {
		s.iss, s.ids = iss, ids
	}
	if iss.rootFP != s.loggedFP {
		s.loggedFP = iss.rootFP
		s.logger.Info("local CA loaded", "sha256", iss.rootFP)
	}
	return iss, nil
}

// Info reads the public certificates only. A problem with them or with
// the key file's metadata is reported in Error, and so is the last bad
// key contents Issuer found while the files are unchanged; the key is
// never read.
func (s *dirSource) Info() (Info, bool) {
	info, err := s.publicInfo()
	if errors.Is(err, ErrNoCA) {
		return Info{Source: "none"}, false
	}
	info.Source, info.Path = "file", filepath.Join(s.dir, "root.pem")
	if err == nil {
		s.mu.Lock()
		if ids, statErr := s.stat(); s.loadErr != nil && statErr == nil && sameFiles(ids, s.errIDs) {
			err = s.loadErr
		}
		s.mu.Unlock()
	}
	if err != nil {
		info.Error = clean(err.Error())
	}
	return info, true
}

func (s *dirSource) publicInfo() (Info, error) {
	if err := checkDir(s.dir); err != nil {
		return Info{}, err
	}
	b, err := readFile(s.dir, "root.pem", false)
	if err != nil {
		return Info{}, err
	}
	root, err := parseCert(b, "root.pem")
	if err != nil {
		return Info{}, err
	}
	info := Info{
		RootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})), SHA256: fingerprint(root.Raw), Subject: clean(root.Subject.String()),
		NotBefore: root.NotBefore, NotAfter: root.NotAfter,
	}
	if b, err = readFile(s.dir, "ca.pem", false); err != nil {
		return info, err
	}
	inter, err := parseCert(b, "ca.pem")
	if err != nil {
		return info, err
	}
	info = certInfo(root, inter)
	if _, err := checkCerts(root, inter, s.now()); err != nil {
		return info, err
	}
	key := filepath.Join(s.dir, "ca-key.pem")
	fi, err := os.Lstat(key)
	if err == nil {
		err = fsutil.CheckFile(key, fi, maxFileBytes, true)
	}
	return info, renamed(err, key, "ca-key.pem")
}

// NewEphemeral builds a CA in memory for one process. The key is never
// written; the root key is discarded before it returns.
func NewEphemeral(opts CreateOptions) (Source, error) {
	p, _, opts, err := opts.check()
	if err != nil {
		return nil, err
	}
	now := opts.Now()
	rootPEM, caPEM, keyPEM, err := generate(p, now, opts.ValidFor)
	if err != nil {
		return nil, err
	}
	iss, err := parseIssuer(rootPEM, caPEM, keyPEM, now)
	if err != nil {
		return nil, err
	}
	return ephemeral{iss}, nil
}

type ephemeral struct{ iss *Issuer }

func (e ephemeral) Issuer() (*Issuer, error) { return e.iss, nil }

func (e ephemeral) Info() (Info, bool) { return e.iss.info("ephemeral", ""), true }

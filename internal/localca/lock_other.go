//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package localca

import "os"

// lockDir only checks that dir exists: this platform has no flock, so
// concurrent Create and Remove calls are not serialized.
func lockDir(dir string) (func(), error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return func() {}, nil
}

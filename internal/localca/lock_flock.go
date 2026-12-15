//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package localca

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// lockWait bounds how long lockDir waits for another holder.
var lockWait = 5 * time.Second

// lockDir takes an exclusive lock on dir itself, so concurrent Create and
// Remove calls cannot remove each other's temporary directories. The lock
// ends when the returned func closes dir. The open never blocks (a FIFO
// planted at dir fails at once). When the lock is refused (NFS needs a
// writable fd) or still held by another process after lockWait, the caller
// goes on unlocked: the lock only avoids a confusing error in a race and
// must never block removing a key.
func lockDir(dir string) (func(), error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(lockWait); ; {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() { f.Close() }, nil
}

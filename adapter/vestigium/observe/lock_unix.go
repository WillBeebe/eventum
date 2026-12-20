//go:build unix

package observe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/WillBeebe/eventum/contract"
	"golang.org/x/sys/unix"
)

func schedulerLockSupported() bool {
	return true
}

// LockPath returns the scheduler exclusion lock path compatible with
// `dag-ctl recheck` (`<graph>.recheck.lock`), distinct from Vestigium's short
// writer lock (`<dir>/.<base>.lock`).
func LockPath(canonicalGraphPath string) string {
	return canonicalGraphPath + ".recheck.lock"
}

// AcquireSchedulerLock acquires the exclusive non-blocking cross-process
// scheduler lock (`<graph>.recheck.lock`) using the exact O_NOFOLLOW +
// flock(LOCK_EX|LOCK_NB) protocol shared with `dag-ctl recheck` (C13).
// Read-only Observe and Plan operations MUST never call AcquireSchedulerLock.
func (o *Observer) AcquireSchedulerLock(ctx context.Context, graphPath string) (contract.SchedulerLock, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "acquire scheduler lock canceled", err)
		}
	}
	if o != nil && o.cfg.LockCompatOverride != nil && !*o.cfg.LockCompatOverride {
		return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"scheduler lock compatibility disabled")
	}

	canonicalGraphPath, err := ValidateGraphPath(graphPath)
	if err != nil {
		return nil, err
	}
	lockPath := LockPath(canonicalGraphPath)

	var fd int
	err = retryEINTR(func() error {
		var openErr error
		fd, openErr = unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0o600)
		return openErr
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink scheduler lock file %q", lockPath))
		}
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("open scheduler lock %q", lockPath), err)
	}

	f := os.NewFile(uintptr(fd), lockPath)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphCorrupt,
			fmt.Sprintf("scheduler lock %q is not a regular file", lockPath))
	}

	if err := retryEINTR(func() error { return unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) }); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld,
				fmt.Sprintf("scheduler lock %q is already held by another owner", lockPath))
		}
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("flock scheduler lock %q", lockPath), err)
	}

	return &unixSchedulerLock{
		path: lockPath,
		file: f,
	}, nil
}

type unixSchedulerLock struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	released bool
}

func (l *unixSchedulerLock) Path() string {
	return l.path
}

// Release unlocks and closes the open file description cleanly without
// unlinking the lock file (unlinking an active flock file can cause split-brain
// locking across concurrent openers). Safe to call multiple times.
func (l *unixSchedulerLock) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.file == nil {
		return nil
	}
	l.released = true
	fd := int(l.file.Fd())
	unlockErr := retryEINTR(func() error { return unix.Flock(fd, unix.LOCK_UN) })
	closeErr := l.file.Close()
	l.file = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func retryEINTR(fn func() error) error {
	for {
		err := fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

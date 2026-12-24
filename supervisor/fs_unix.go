//go:build unix

package supervisor

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/WillBeebe/eventum/contract"
	"golang.org/x/sys/unix"
)

type flockHandle struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	released bool
}

func acquireLockFile(lockPath string) (*flockHandle, error) {
	if info, lerr := os.Lstat(lockPath); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink supervisor lock file %q", lockPath))
		}
		if !info.Mode().IsRegular() {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("supervisor lock file %q is not a regular file", lockPath))
		}
	}

	var fd int
	err := retryEINTR(func() error {
		var openErr error
		fd, openErr = unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0o600)
		return openErr
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink supervisor lock file %q", lockPath))
		}
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("open supervisor lock %q", lockPath), err)
	}

	f := os.NewFile(uintptr(fd), lockPath)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("supervisor lock %q is not a regular file", lockPath))
	}
	if err := verifyPathOwner(info, os.Geteuid(), "supervisor lock file"); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = f.Close()
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized,
			"chmod supervisor lock file 0600", err)
	}

	if err := retryEINTR(func() error { return unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) }); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld,
				fmt.Sprintf("supervisor lock %q is already held by another writer", lockPath))
		}
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("flock supervisor lock %q", lockPath), err)
	}

	return &flockHandle{
		path: lockPath,
		file: f,
	}, nil
}

// Release unlocks and closes the lock file without unlinking it to prevent split-brain locking.
func (l *flockHandle) Release() error {
	if l == nil {
		return nil
	}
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

func rejectSymlinksAndVerifyFiles(mustExistFirst bool, paths ...string) error {
	expectedUID := os.Geteuid()
	for i, p := range paths {
		linfo, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if i == 0 && mustExistFirst {
					return contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound,
						fmt.Sprintf("supervisor store file %q does not exist", p))
				}
				continue
			}
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("stat supervisor path %q", p), err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink supervisor path %q", p))
		}
		if !linfo.Mode().IsRegular() {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("supervisor path %q is not a regular file", p))
		}
		var fd int
		openErr := retryEINTR(func() error {
			var e error
			fd, e = unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			return e
		})
		if openErr != nil {
			if errors.Is(openErr, unix.ELOOP) {
				return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
					fmt.Sprintf("refusing symlink supervisor path %q", p))
			}
			if errors.Is(openErr, os.ErrNotExist) && !(i == 0 && mustExistFirst) {
				continue
			}
			return contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("open nofollow supervisor path %q", p), openErr)
		}
		f := os.NewFile(uintptr(fd), p)
		finfo, serr := f.Stat()
		_ = f.Close()
		if serr != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("fstat supervisor path %q", p), serr)
		}
		if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("supervisor path %q changed or is not a regular file", p))
		}
		if err := verifyPathOwner(finfo, expectedUID, "supervisor store file"); err != nil {
			return err
		}
	}
	return nil
}

func precreatePrivateDBFile(dbPath string) error {
	var fd int
	err := retryEINTR(func() error {
		var openErr error
		fd, openErr = unix.Open(dbPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		return openErr
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink supervisor db %q", dbPath))
		}
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("open nofollow supervisor db %q", dbPath), err)
	}
	f := os.NewFile(uintptr(fd), dbPath)
	info, serr := f.Stat()
	_ = f.Close()
	if serr != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("stat supervisor db %q", dbPath), serr)
	}
	if !info.Mode().IsRegular() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("supervisor db %q is not a regular file", dbPath))
	}
	if err := verifyPathOwner(info, os.Geteuid(), "supervisor database"); err != nil {
		return err
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized,
			"chmod supervisor db 0600", err)
	}
	return nil
}

func ensurePrivateDir(dir string, label string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink %s %q", label, dir))
		}
		if !info.IsDir() {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("%s %q is not a directory", label, dir))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("stat %s %q", label, dir), err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull,
			fmt.Sprintf("create %s %q", label, dir), err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized,
			fmt.Sprintf("chmod %s 0700", label), err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("re-stat %s %q", label, dir), err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
			fmt.Sprintf("%s %q must be a real non-symlink directory", label, dir))
	}
	if info.Mode().Perm()&0o077 != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			fmt.Sprintf("%s %q has insecure permissions %04o", label, dir, info.Mode().Perm()))
	}
	return verifyPathOwner(info, os.Geteuid(), label)
}

func retryEINTR(fn func() error) error {
	for {
		err := fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

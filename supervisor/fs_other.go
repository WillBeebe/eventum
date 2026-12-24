//go:build !unix

package supervisor

import (
	"errors"
	"fmt"
	"os"

	"github.com/WillBeebe/eventum/contract"
)

type flockHandle struct{}

func acquireLockFile(_ string) (*flockHandle, error) {
	return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"exclusive supervisor flock locking requires Unix")
}

func (l *flockHandle) Release() error {
	return nil
}

func rejectSymlinksAndVerifyFiles(mustExistFirst bool, paths ...string) error {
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
	}
	return nil
}

func precreatePrivateDBFile(dbPath string) error {
	if err := rejectSymlinksAndVerifyFiles(false, dbPath); err != nil {
		return err
	}
	f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open supervisor db", err)
	}
	return f.Close()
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
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

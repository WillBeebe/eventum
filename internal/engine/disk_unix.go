//go:build unix

package engine

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/WillBeebe/eventum/contract"
	"golang.org/x/sys/unix"
)

func engineDiskFreeBytes(path string) (uint64, error) {
	if path == "" {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "disk check path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve disk path", err)
	}
	probe := abs
	for {
		info, lerr := os.Lstat(probe)
		if lerr == nil {
			if !info.IsDir() {
				probe = filepath.Dir(probe)
			}
			break
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, fmt.Sprintf("lstat %q", probe), lerr)
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	var st unix.Statfs_t
	for {
		err = unix.Statfs(probe, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, fmt.Sprintf("statfs %q", probe), err)
	}
	if int64(st.Bsize) <= 0 {
		return 0, nil
	}
	bsize := uint64(st.Bsize)
	bavail := uint64(st.Bavail)
	if bavail == 0 {
		return 0, nil
	}
	if bavail > math.MaxUint64/bsize {
		return math.MaxUint64, nil
	}
	return bavail * bsize, nil
}

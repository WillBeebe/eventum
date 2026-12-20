//go:build unix

package admin

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/WillBeebe/eventum/contract"
	"golang.org/x/sys/unix"
)

// DiskFreeBytes returns available non-privileged free bytes on the filesystem
// containing path (walking up to the nearest existing ancestor directory).
func DiskFreeBytes(path string) (uint64, error) {
	probe, err := existingAncestor(path)
	if err != nil {
		return 0, err
	}
	var st unix.Statfs_t
	for {
		err = unix.Statfs(probe, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull,
			fmt.Sprintf("statfs %q", probe), err)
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

func existingAncestor(path string) (string, error) {
	if path == "" {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "disk check path must not be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve disk check path", err)
	}
	cur := abs
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.IsDir() {
				return cur, nil
			}
			return filepath.Dir(cur), nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, fmt.Sprintf("lstat %q", cur), lerr)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur, nil
		}
		cur = parent
	}
}

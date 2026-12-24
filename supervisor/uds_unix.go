//go:build linux || darwin || freebsd

package supervisor

import (
	"fmt"
	"os"
	"syscall"

	"github.com/WillBeebe/eventum/contract"
)

func verifyPathOwner(info os.FileInfo, expectedUID int, label string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			fmt.Sprintf("unable to verify owner of %s", label))
	}
	if int(st.Uid) != expectedUID {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			fmt.Sprintf("%s owned by uid %d (expected %d)", label, st.Uid, expectedUID))
	}
	return nil
}

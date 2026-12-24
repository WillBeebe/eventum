//go:build darwin || freebsd

package supervisor

import (
	"fmt"
	"net"

	"github.com/WillBeebe/eventum/contract"
	"golang.org/x/sys/unix"
)

func verifyUnixPeerCred(conn net.Conn, expectedUID int) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "connection is not a Unix domain socket")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized, "inspect Unix peer credentials", err)
	}
	var cred *unix.Xucred
	var credErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); ctrlErr != nil {
		return contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized, "access socket fd for LOCAL_PEERCRED", ctrlErr)
	}
	if credErr != nil {
		return contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized, "read LOCAL_PEERCRED", credErr)
	}
	if cred == nil || int(cred.Uid) != expectedUID {
		got := -1
		if cred != nil {
			got = int(cred.Uid)
		}
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			fmt.Sprintf("Unix peer UID %d denied (expected owner UID %d)", got, expectedUID))
	}
	return nil
}

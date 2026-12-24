//go:build !(linux || darwin || freebsd)

package supervisor

import (
	"net"
	"os"

	"github.com/WillBeebe/eventum/contract"
)

func verifyUnixPeerCred(_ net.Conn, _ int) error {
	return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"owner-only Unix domain socket peer credential verification is unsupported on this OS")
}

func verifyPathOwner(_ os.FileInfo, _ int, _ string) error {
	return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"owner-only Unix path ownership verification is unsupported on this OS")
}

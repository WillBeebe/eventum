//go:build !unix

package engine

import "github.com/WillBeebe/eventum/contract"

func engineDiskFreeBytes(_ string) (uint64, error) {
	return 0, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"disk free space check requires a Unix host or injected DiskFreeFn")
}

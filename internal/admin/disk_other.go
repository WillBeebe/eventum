//go:build !unix

package admin

import "github.com/WillBeebe/eventum/contract"

// DiskFreeBytes reports unsupported on non-Unix hosts so callers can inject a
// platform checker or fail closed when disk thresholds are enforced.
func DiskFreeBytes(path string) (uint64, error) {
	return 0, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"disk free space check requires a Unix host or injected DiskFreeFn")
}

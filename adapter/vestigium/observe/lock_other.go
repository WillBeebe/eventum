//go:build !unix

package observe

import (
	"context"

	"github.com/WillBeebe/eventum/contract"
)

func schedulerLockSupported() bool {
	return false
}

// LockPath returns the scheduler exclusion lock path convention.
func LockPath(canonicalGraphPath string) string {
	return canonicalGraphPath + ".recheck.lock"
}

// AcquireSchedulerLock fails closed on non-Unix platforms where `<graph>.recheck.lock`
// cross-process lock interoperability with `dag-ctl recheck` is unproven.
func (o *Observer) AcquireSchedulerLock(_ context.Context, _ string) (contract.SchedulerLock, error) {
	return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"scheduler lock compatibility (<graph>.recheck.lock) is unsupported on this platform; live adoption disabled")
}

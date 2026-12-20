// Package dispatch implements Eventum's transactional capacity admission,
// persisted fair round-robin scheduling, mandatory guard and authorization
// rechecks, fenced lease dispatch, crash/unknown-outcome recovery, and urgent
// cancellation handling (docs/runtime.md §2.4 & §4, docs/operations.md,
// C06, C07, C08, C14).
//
// Invariant: No external Executor, GuardPort, or Authorizer call ever executes
// inside a SQLite write transaction. Active reservations and `sending` state
// with a bumped lease epoch are durably committed BEFORE any external I/O.
package dispatch

import (
	"context"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Store is the narrow durable persistence surface required by Dispatcher.
// *store.SQLiteStore satisfies this interface directly.
type Store interface {
	AppendEvent(ctx context.Context, ev contract.Event, principal string, policyDigest contract.Digest, lineage contract.EventLineage, internal bool, recordedAt time.Time) (contract.JournalRecord, bool, error)
	GetInstance(ctx context.Context, runKey contract.Key) (contract.WorkflowState, bool, error)
	GetEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error)
	ListEffectsByStatus(ctx context.Context, status contract.EffectStatus, dueBefore time.Time, limit int) ([]contract.EffectRecord, error)
	ListUnresolvedEffects(ctx context.Context) ([]contract.EffectRecord, error)
	ClaimEffectForSend(ctx context.Context, effectKey contract.Key, leaseOwner string, expectedEpoch uint64, leaseUntil time.Time, limits contract.LimitsSpec, rootID, utcDay string, now time.Time) (uint64, error)
	CommitEffectSent(ctx context.Context, effectKey contract.Key, leaseEpoch uint64, handle contract.Handle, now time.Time) error
	ReclaimEffectLease(ctx context.Context, effectKey contract.Key, expectedEpoch uint64, newOwner string, leaseUntil time.Time, now time.Time) (uint64, error)
	CommitEffectOutcome(ctx context.Context, effectKey contract.Key, leaseEpoch uint64, status contract.EffectStatus, reason contract.ReasonCode, receiptRef string, outputDigest contract.Digest, releaseActiveSlot bool, now time.Time) error
	CountActiveReservations(ctx context.Context, namespace string) (int, error)
	CountDailyReservations(ctx context.Context, namespace, utcDay string) (int, error)
	GetRuntimeState(ctx context.Context, key string) (string, bool, error)
	SetRuntimeState(ctx context.Context, key, value string, now time.Time) error
	AppendAudit(ctx context.Context, rec contract.AuditRecord) error
	InsertDeadLetter(ctx context.Context, dl contract.DeadLetterRecord) error
}

// ExecutorResolver maps an immutable TargetSpec to its registered Executor adapter.
type ExecutorResolver interface {
	ResolveExecutor(target contract.TargetSpec) (contract.Executor, error)
}

// ExecutorResolverFunc adapts a function to ExecutorResolver.
type ExecutorResolverFunc func(target contract.TargetSpec) (contract.Executor, error)

// ResolveExecutor calls f(target).
func (f ExecutorResolverFunc) ResolveExecutor(target contract.TargetSpec) (contract.Executor, error) {
	return f(target)
}

// GuardLookup optionally resolves the GuardSpec required by an effect's step.
// Returning (nil, nil) means the step has no requires_fresh guard.
// Returning a non-nil *contract.GuardSpec makes GuardPort evaluation mandatory;
// a missing GuardPort fails closed and NEVER bypasses the guard.
type GuardLookup func(ctx context.Context, rec contract.EffectRecord, cmd contract.EffectCommand) (*contract.GuardSpec, error)

// LimitsProvider resolves the active LimitsSpec for a namespace.
// When nil, contract.DefaultLimits() is used.
type LimitsProvider func(namespace string) contract.LimitsSpec

// OutcomeNotice reports a settled or deferred effect event to the owning engine
// or reducer loop.
type OutcomeNotice struct {
	EffectKey    contract.Key
	RunKey       contract.Key
	Namespace    string
	StepID       string
	Iteration    int
	Attempt      int
	Handle       contract.Handle
	Status       contract.EffectStatus
	Reason       contract.ReasonCode
	Observation  *contract.Observation
	Evidence     *contract.Evidence
	GuardResult  *contract.GuardEvaluation
	ObservedAt   time.Time
	WasCancelled bool
}

// OutcomeHandler is invoked outside all store transactions after an effect
// transitions to a settled, unknown, or guard-deferred state.
type OutcomeHandler func(ctx context.Context, notice OutcomeNotice) error

// Config configures a Dispatcher instance.
type Config struct {
	Store          Store
	Executors      ExecutorResolver
	Authorizer     contract.Authorizer
	Guard          contract.GuardPort
	GuardLookup    GuardLookup
	Limits         LimitsProvider
	Clock          contract.Clock
	Principal      string
	PolicyDigest   contract.Digest
	OwnerID        string
	LeaseDuration  time.Duration
	BatchLimit     int
	RetryDelaysS   []int64
	OutcomeHandler OutcomeHandler
}

// CancelReport summarizes one urgent cancellation pass.
type CancelReport struct {
	PendingCancelled int
	CancelRequested  int
	ActiveCancelled  int
	UnresolvedActive int
	Errors           []error
}

// RecoveryReport summarizes one startup or periodic recovery/reconciliation pass.
type RecoveryReport struct {
	HandlesRecovered int
	Resubmitted      int
	MarkedUnknown    int
	Accepted         int
	Completed        int
	Rejected         int
	Failed           int
	Cancelled        int
	StillActive      int
	StillUnknown     int
	LateIgnored      int
	Errors           []error
}

// DispatchReport summarizes one fair admission & dispatch pass.
type DispatchReport struct {
	Paused         bool
	Halted         bool
	HaltReason     contract.ReasonCode
	Started        int
	DeferredQuota  int
	DeferredGuard  int
	DeferredRetry  int
	BlockedGuard   int
	DeniedAuthz    int
	DeniedDepth    int
	ExpiredPending int
	MarkedUnknown  int
	NotStarted     int
	RepairRequests []contract.RepairRequest
	Errors         []error
}

// TickReport combines cancellation, recovery/reconciliation, and admission results.
type TickReport struct {
	EvaluatedAt time.Time
	ClockSkew   time.Duration
	Halted      bool
	HaltReason  contract.ReasonCode
	Cancel      CancelReport
	Recovery    RecoveryReport
	Dispatch    DispatchReport
}

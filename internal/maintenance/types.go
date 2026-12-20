// Package maintenance implements Eventum's selective Vestigium claim
// maintenance planner, edge-triggered journal emission, earliest future expiry
// timer coordination, upstream-first frontier selection, shared repair coalescing,
// supersession, and durable negative-outcome retention (docs/vestigium.md).
package maintenance

import (
	"context"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	// AuthorityPrincipal identifies internal maintenance/reconciler journal events.
	AuthorityPrincipal = "vestigium.reconciler"

	// DefaultSweepIntervalS specifies the low-frequency safety sweep cadence.
	DefaultSweepIntervalS = 300
)

// Canonical RepairRow statuses stored in SQLite `repairs.status`.
const (
	RepairDesired      = "desired"
	RepairActive       = "active"
	RepairSupersedable = "supersedable"
	RepairSuperseded   = "superseded"
	RepairSucceeded    = "succeeded"
	RepairFailed       = "failed"
	RepairRejected     = "rejected"
	RepairExhausted    = "exhausted"
)

func isTerminalNegativeRepairStatus(status string) bool {
	return status == RepairFailed || status == RepairRejected || status == RepairExhausted
}

func isInFlightRepairStatus(status string) bool {
	return status == RepairActive || status == RepairSupersedable
}

// Store captures the SQLite durability subset required by the maintenance planner.
// *store.SQLiteStore implements every method of this interface.
type Store interface {
	UpsertObservation(ctx context.Context, namespace, graphID string, graphEpoch uint64, claim contract.ClaimView, observedAt time.Time) error
	ListObservations(ctx context.Context, namespace, graphID string, graphEpoch uint64) (map[string]contract.ClaimView, error)
	UpsertRepair(ctx context.Context, row store.RepairRow) error
	ListRepairs(ctx context.Context, namespace, graphID string, graphEpoch uint64) ([]store.RepairRow, error)
	AppendEvent(ctx context.Context, ev contract.Event, principal string, policyDigest contract.Digest, lineage contract.EventLineage, internal bool, recordedAt time.Time) (contract.JournalRecord, bool, error)
	AppendAudit(ctx context.Context, rec contract.AuditRecord) error
	GetRuntimeState(ctx context.Context, key string) (string, bool, error)
	SetRuntimeState(ctx context.Context, key, value string, now time.Time) error
}

// ClaimObserver provides explicit-time read-only Vestigium graph evaluation.
// Both *observe.Observer and *testkit.FakeClaimPort implement this interface.
type ClaimObserver interface {
	Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error)
}

// ExpiryScheduler manages durable earliest-future-expiry timers per graph.
// *timers.Scheduler implements every method of this interface.
type ExpiryScheduler interface {
	ArmClaimExpiry(ctx context.Context, namespace, graphID string, generation uint64, earliestExpiry *time.Time, now time.Time) (*contract.TimerRecord, error)
	ArmOneShot(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string, generation uint64, dueAt time.Time, summary string) (contract.TimerRecord, error)
	CancelOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error
}

// Config configures a selective maintenance Planner.
type Config struct {
	Store          Store
	Observer       ClaimObserver
	Scheduler      ExpiryScheduler
	Principal      string
	PolicyDigest   contract.Digest
	SweepIntervalS int
}

// ReconcileResult reports the exact snapshot diff, frontier decisions, repair
// dispatches, timer updates, and journal events emitted in a reconciliation pass.
type ReconcileResult struct {
	Snapshot           contract.Snapshot          `json:"snapshot"`
	Plan               contract.PlanReport        `json:"plan"`
	BaselineScan       bool                       `json:"baseline_scan"`
	EmittedEvents      []contract.JournalRecord   `json:"emitted_events,omitempty"`
	ClaimStatuses      map[string]ClaimStatusInfo `json:"claim_statuses"`
	EligibleDispatches []RepairDispatch           `json:"eligible_dispatches,omitempty"`
	CoalescedClaims    []string                   `json:"coalesced_claims,omitempty"`
	SupersededRepairs  []contract.Key             `json:"superseded_repairs,omitempty"`
	HeldByNegative     []string                   `json:"held_by_negative,omitempty"`
	HeldByInFlight     []string                   `json:"held_by_in_flight,omitempty"`
	ExpiryGeneration   uint64                     `json:"expiry_generation,omitempty"`
	ArmedExpiry        *time.Time                 `json:"armed_expiry,omitempty"`
	SafetySweepDue     *time.Time                 `json:"safety_sweep_due,omitempty"`
}

// ClaimStatusInfo records the planner's per-claim status and blocking reason.
type ClaimStatusInfo struct {
	ClaimID              string              `json:"claim_id"`
	Status               string              `json:"status"` // "ready", "waiting_dependency", "manual", "quarantined", "fresh"
	Reason               contract.ReasonCode `json:"reason,omitempty"`
	BlockingDependencies []string            `json:"blocking_dependencies,omitempty"`
	RepairKey            contract.Key        `json:"repair_key,omitempty"`
	TargetID             string              `json:"target_id,omitempty"`
}

// RepairDispatch describes one ready-frontier desired repair cleared for
// dispatch (single active slot per claim, unbound/revoked/in-flight safe).
type RepairDispatch struct {
	ClaimID          string                   `json:"claim_id"`
	RepairKey        contract.Key             `json:"repair_key"`
	Binding          contract.MaintenanceSpec `json:"binding"`
	InputFingerprint contract.Digest          `json:"input_fingerprint"`
	BindingDigest    contract.Digest          `json:"binding_digest"`
	RedriveGen       uint64                   `json:"redrive_gen"`
	Waiters          []string                 `json:"waiters,omitempty"`
}

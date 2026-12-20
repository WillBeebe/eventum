// Package guards implements Eventum's pre-dispatch freshness guards
// (contract.GuardPort), shared repair waiter coalescing, branch quarantine,
// bounded wait deadlines, read-only output fencing, and irreversible-effect
// precondition enforcement (docs/vestigium.md, C09, C10, C12).
//
// Invariant: guards are independent of maintenance subscriptions. Every
// evaluation inspects all requested claims and their full transitive
// provenance on a single current Vestigium snapshot at explicit UTC time.
package guards

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	// AuthorityPrincipal identifies audit and authorization checks made by guards.
	AuthorityPrincipal = "eventum.guards"

	// DefaultWaitDeadlineS is applied when a GuardSpec omits WaitDeadlineS.
	DefaultWaitDeadlineS int64 = 1800

	// DefaultMaxWaitDeadlineS caps all guard wait deadlines (docs/vestigium.md).
	DefaultMaxWaitDeadlineS int64 = 86400

	runtimeKeyWaitDuePrefix = "guard_wait_due:"
	runtimeKeyWaitGenPrefix = "guard_wait_gen:"
)

// ClaimObserver reads a single authoritative explicit-time Vestigium snapshot.
// *observe.Observer, *apply.Applier, and *testkit.FakeClaimPort satisfy it.
type ClaimObserver interface {
	Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error)
}

// RepairCoordinator registers or joins a shared repair waiter for a stale claim.
// *maintenance.Planner satisfies this interface directly.
type RepairCoordinator interface {
	RequestRepair(ctx context.Context, req contract.RepairRequest, ref contract.GraphRef, binding contract.MaintenanceSpec, now time.Time) (store.RepairRow, error)
}

// StateStore captures the optional narrow SQLite durability surface for
// rollback detection, durable wait deadlines, and audit logging.
// *store.SQLiteStore satisfies every method directly.
type StateStore interface {
	ListObservations(ctx context.Context, namespace, graphID string, graphEpoch uint64) (map[string]contract.ClaimView, error)
	GetRuntimeState(ctx context.Context, key string) (string, bool, error)
	SetRuntimeState(ctx context.Context, key, value string, now time.Time) error
	AppendAudit(ctx context.Context, rec contract.AuditRecord) error
}

// WaitTimerScheduler arms and cancels durable guard wait-deadline timers.
// *timers.Scheduler satisfies every method directly.
type WaitTimerScheduler interface {
	ArmOneShot(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string, generation uint64, dueAt time.Time, summary string) (contract.TimerRecord, error)
	CancelOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error
}

// CapabilityProvider reports verified ExecutorCapabilities for a TargetSpec so
// irreversible target bindings lacking destination commit preconditions fail closed.
type CapabilityProvider interface {
	TargetCapabilities(ctx context.Context, target contract.TargetSpec) (contract.ExecutorCapabilities, error)
}

// CapabilityFunc adapts a function to CapabilityProvider.
type CapabilityFunc func(ctx context.Context, target contract.TargetSpec) (contract.ExecutorCapabilities, error)

// TargetCapabilities invokes f(ctx, target).
func (f CapabilityFunc) TargetCapabilities(ctx context.Context, target contract.TargetSpec) (contract.ExecutorCapabilities, error) {
	return f(ctx, target)
}

// GraphConfig binds a registered (namespace, graph_id) to its resolved GraphRef,
// revocation requirement, and active per-claim maintenance bindings.
type GraphConfig struct {
	Ref               contract.GraphRef
	RequireRevocation bool
	Bindings          map[string]contract.MaintenanceSpec
}

// GraphResolver looks up the active GraphConfig for (namespace, graphID).
type GraphResolver interface {
	ResolveGraph(ctx context.Context, namespace, graphID string) (GraphConfig, bool, error)
}

// StaticGraphResolver is a concurrency-safe in-memory GraphResolver.
type StaticGraphResolver struct {
	mu     sync.RWMutex
	graphs map[string]GraphConfig
}

// NewStaticGraphResolver creates an empty StaticGraphResolver.
func NewStaticGraphResolver() *StaticGraphResolver {
	return &StaticGraphResolver{graphs: make(map[string]GraphConfig)}
}

// Register adds or updates the GraphConfig for (cfg.Ref.Namespace, cfg.Ref.GraphID).
func (r *StaticGraphResolver) Register(cfg GraphConfig) error {
	if err := contract.ValidateID(cfg.Ref.Namespace); err != nil {
		return err
	}
	if err := contract.ValidateID(cfg.Ref.GraphID); err != nil {
		return err
	}
	if cfg.Ref.Epoch == 0 {
		cfg.Ref.Epoch = 1
	}
	cp := GraphConfig{
		Ref:               cfg.Ref,
		RequireRevocation: cfg.RequireRevocation,
		Bindings:          maps.Clone(cfg.Bindings),
	}
	r.mu.Lock()
	r.graphs[graphKey(cfg.Ref.Namespace, cfg.Ref.GraphID)] = cp
	r.mu.Unlock()
	return nil
}

// ResolveGraph returns a defensive copy of the registered GraphConfig.
func (r *StaticGraphResolver) ResolveGraph(_ context.Context, namespace, graphID string) (GraphConfig, bool, error) {
	r.mu.RLock()
	cfg, ok := r.graphs[graphKey(namespace, graphID)]
	r.mu.RUnlock()
	if !ok {
		return GraphConfig{}, false, nil
	}
	cfg.Bindings = maps.Clone(cfg.Bindings)
	return cfg, true, nil
}

func graphKey(namespace, graphID string) string {
	return fmt.Sprintf("%s\x00%s", namespace, graphID)
}

// Config configures a freshness guard Evaluator.
type Config struct {
	Observer             ClaimObserver
	Graphs               GraphResolver
	Repairs              RepairCoordinator
	Store                StateStore
	Scheduler            WaitTimerScheduler
	Capabilities         CapabilityProvider
	Authorizer           contract.Authorizer
	Clock                contract.Clock
	Principal            string
	PolicyDigest         contract.Digest
	DefaultWaitDeadlineS int64
	MaxWaitDeadlineS     int64
}

// FenceRequest checks whether a completed read-only/repeatable guarded step
// output is still valid against the authoritative graph at At, fencing out
// outputs whose guarded claims or ancestors changed, expired, or were revoked
// mid-flight (docs/vestigium.md).
type FenceRequest struct {
	Namespace                string
	RunKey                   contract.Key
	StepID                   string
	Guard                    contract.GuardSpec
	Target                   contract.TargetSpec
	GraphEpoch               uint64
	DispatchedPins           map[string]contract.ClaimPin
	DispatchedSnapshotDigest contract.Digest
	At                       time.Time
}

// FenceResult reports whether a guarded read-only execution output may be
// accepted or must be fenced/superseded due to mid-flight evidence drift.
type FenceResult struct {
	Allowed               bool                         `json:"allowed"`
	Fresh                 bool                         `json:"fresh"`
	Superseded            bool                         `json:"superseded,omitempty"`
	Quarantined           bool                         `json:"quarantined,omitempty"`
	Reason                contract.ReasonCode          `json:"reason,omitempty"`
	ChangedClaims         []string                     `json:"changed_claims,omitempty"`
	RevokedClaims         []string                     `json:"revoked_claims,omitempty"`
	CurrentPins           map[string]contract.ClaimPin `json:"current_pins,omitempty"`
	CurrentSnapshotDigest contract.Digest              `json:"current_snapshot_digest,omitempty"`
	EvaluatedAt           time.Time                    `json:"evaluated_at"`
	Message               string                       `json:"message,omitempty"`
}

// Package apply implements Eventum's four-step two-store conditional Vestigium
// evidence apply protocol, per-target serialized apply/cancellation/retirement
// lanes, and startup crash recovery (docs/vestigium.md, C09, C11, C12).
//
// SQLite and a Vestigium JSON file cannot commit atomically. This package
// coordinates a verified evidence gate, a durable SQLite apply_prepared intent
// (released before graph I/O), a short writer-locked vestigium.Update
// precondition recheck + Revise + postimage verification, and deterministic
// crash recovery without ever calling Save/nested Update/external I/O inside
// the Vestigium callback or initializing missing graph files.
package apply

import (
	"context"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	// AuthorityPrincipal identifies audit records written by the Vestigium applier.
	AuthorityPrincipal = "vestigium.applier"

	runtimeKeyOutcomePrefix       = "apply_outcome:"
	runtimeKeyCancelPrefix        = "apply_cancelled:"
	runtimeKeyRepairAppliedPrefix = "apply_repair_applied:"
	runtimeKeyRetiredPrefix       = "apply_retired_binding:"
	runtimeKeyQuarantinePrefix    = "apply_quarantined:"
)

// Store captures the narrow SQLite durability surface required by the two-store
// conditional apply protocol. *store.SQLiteStore satisfies every method.
type Store interface {
	PrepareApplyIntent(ctx context.Context, intent contract.ApplyIntent, now time.Time) (bool, error)
	UpdateApplyIntent(ctx context.Context, applyKey contract.Key, outcome contract.ApplyOutcome, now time.Time) error
	ListUnresolvedApplyIntents(ctx context.Context, namespace, graphID string) ([]store.ApplyIntentRow, error)
	ListObservations(ctx context.Context, namespace, graphID string, graphEpoch uint64) (map[string]contract.ClaimView, error)
	AppendAudit(ctx context.Context, rec contract.AuditRecord) error
	GetRuntimeState(ctx context.Context, key string) (string, bool, error)
	SetRuntimeState(ctx context.Context, key, value string, now time.Time) error
}

// EffectLookup is an optional Store capability (satisfied by *store.SQLiteStore)
// used to cross-check that an apply receipt matches the trusted adapter's
// durably recorded effect handle, receipt ref, digest, and non-cancelled status.
type EffectLookup interface {
	GetEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error)
}

// RevocationChecker provides optional claim revocation status (e.g., from a
// revocation-capable test overlay or future Vestigium version). Because pinned
// vestigium/v1 has no native revocation API, nil means no revocations reported.
type RevocationChecker interface {
	RevokedClaims(ctx context.Context, ref contract.GraphRef) (map[string]string, error)
}

// RescanFunc enqueues or triggers an authoritative graph rescan after a
// confirmed mutation, known supersession/conflict, or crash recovery outcome.
// Claim freshness events (vestigium.claim.refreshed) are emitted ONLY by an
// authoritative observation rescan, never directly by the applier.
type RescanFunc func(ctx context.Context, ref contract.GraphRef, outcome contract.ApplyOutcome)

// Config configures an Applier.
type Config struct {
	Store                 Store
	Clock                 contract.Clock
	Authorizer            contract.Authorizer
	Principal             string
	Faults                contract.CrashHook
	Revocations           RevocationChecker
	OnRescan              RescanFunc
	RequireRecordedEffect bool
	LockCompatOverride    *bool
	// ExpectedEpochFn optionally supplies the currently registered active epoch
	// for (namespace, graphID) so Apply and Recover detect epoch rollbacks or
	// explicit epoch bumps cleanly.
	ExpectedEpochFn func(namespace, graphID string) (uint64, bool)
}

// PrepareRequest supplies the verified evidence and original repair snapshot
// pins needed to construct a deterministic, pre-validated ApplyIntent on an
// isolated copy of the Vestigium graph (docs/vestigium.md step 2).
type PrepareRequest struct {
	RepairKey                  contract.Key
	Attempt                    int
	Graph                      contract.GraphRef
	ClaimID                    string
	ExpectedPreimage           contract.ClaimPinEntry
	ExpectedAncestors          []contract.ClaimPinEntry
	ExpectedFingerprint        contract.Digest
	TargetWasExpiredAtDispatch bool
	Evidence                   contract.Evidence
	Binding                    contract.MaintenanceSpec
	BindingDigest              contract.Digest
	PolicyDigest               contract.Digest
	ProposedStatement          *string
	ProposedAuthor             string
	ProposedConfidence         *float64
	// WriteTime optionally pins the deterministic graph revision timestamp;
	// zero defaults to Applier.Clock.Now().UTC().
	WriteTime time.Time
	// ProofNotAfter optionally bounds proof freshness against CompletedAt/Now.
	ProofNotAfter time.Time
}

// ApplyRequest drives the complete 4-step verified apply pipeline from an
// unverified Executor Observation through live Executor.Verify (never trusting
// caller-supplied Verified: true flags) into conditional Vestigium mutation.
type ApplyRequest struct {
	Executor                   contract.Executor
	Pins                       contract.Pins
	Observation                contract.Observation
	RecordedHandle             contract.Handle
	RepairKey                  contract.Key
	Attempt                    int
	Graph                      contract.GraphRef
	ClaimID                    string
	ExpectedPreimage           contract.ClaimPinEntry
	ExpectedAncestors          []contract.ClaimPinEntry
	ExpectedFingerprint        contract.Digest
	TargetWasExpiredAtDispatch bool
	Binding                    contract.MaintenanceSpec
	BindingDigest              contract.Digest
	PolicyDigest               contract.Digest
	ProposedStatement          *string
	ProposedAuthor             string
	ProposedConfidence         *float64
	WriteTime                  time.Time
}

// ApplyResult combines the prepared ApplyIntent (when created) with its final
// ApplyOutcome and verified Evidence.
type ApplyResult struct {
	Intent   *contract.ApplyIntent `json:"intent,omitempty"`
	Evidence *contract.Evidence    `json:"evidence,omitempty"`
	Outcome  contract.ApplyOutcome `json:"outcome"`
}

// CancelTargetResult reports the outcome of a serialized cancellation request
// on a target claim's apply lane (docs/vestigium.md step 2).
type CancelTargetResult struct {
	Cancelled bool                `json:"cancelled"`
	TooLate   bool                `json:"too_late"`
	ApplyKey  contract.Key        `json:"apply_key,omitempty"`
	Reason    contract.ReasonCode `json:"reason,omitempty"`
}

// RecoveryOptions controls policy, epoch, proof, and time checks performed
// when recovering unresolved apply_prepared / apply_unknown intents on startup.
type RecoveryOptions struct {
	Now                 time.Time
	ExpectedEpoch       uint64
	CurrentPolicyDigest contract.Digest
	ProofNotAfter       time.Time
	VerifyProof         func(ctx context.Context, intent contract.ApplyIntent) error
}

// RecoveryOutcome summarizes how one unresolved apply intent was reconciled.
type RecoveryOutcome struct {
	ApplyKey       contract.Key          `json:"apply_key"`
	ClaimID        string                `json:"claim_id"`
	PreviousStatus contract.ApplyStatus  `json:"previous_status"`
	Outcome        contract.ApplyOutcome `json:"outcome"`
	Retried        bool                  `json:"retried"`
}

// OperatorResolveRequest records an explicit operator resolution of an
// apply_unknown or quarantined apply intent so the target lane may resume.
type OperatorResolveRequest struct {
	ApplyKey      contract.Key
	Operator      string
	TargetStatus  contract.ApplyStatus // ApplyObsolete or ApplyPostimageObserved
	Justification string
	ReceiptRef    string
}

package contract

import (
	"context"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract/internal/faripolicy"
)

// ReducerInputKind classifies explicit inputs folded by the pure workflow Reducer.
type ReducerInputKind string

const (
	InputTrigger           ReducerInputKind = "trigger"
	InputEffectObservation ReducerInputKind = "effect_observation"
	InputEffectEvidence    ReducerInputKind = "effect_evidence"
	InputGuardEvaluation   ReducerInputKind = "guard_evaluation"
	InputTimer             ReducerInputKind = "timer"
	InputCancel            ReducerInputKind = "cancel"
	InputOperatorResolve   ReducerInputKind = "operator_resolve"
)

// ReducerInput bundles every explicit fact, timestamp, and pinned policy needed
// by Reducer.Reduce. Reducers never read wall clocks, live registries, or I/O.
type ReducerInput struct {
	Kind               ReducerInputKind      `json:"kind"`
	Now                time.Time             `json:"now"`
	PolicyDigest       Digest                `json:"policy_digest"`
	Definition         WorkflowSpec          `json:"definition"`
	Targets            map[string]TargetSpec `json:"targets"`
	TriggerEvent       *JournalRecord        `json:"trigger_event,omitempty"`
	Occurrence         *ScheduledOccurrence  `json:"occurrence,omitempty"`
	StepID             string                `json:"step_id,omitempty"`
	EffectKey          Key                   `json:"effect_key,omitempty"`
	Iteration          int                   `json:"iteration,omitempty"`
	Attempt            int                   `json:"attempt,omitempty"`
	Observation        *Observation          `json:"observation,omitempty"`
	Evidence           *Evidence             `json:"evidence,omitempty"`
	GuardResult        *GuardEvaluation      `json:"guard_result,omitempty"`
	Timer              *TimerFiring          `json:"timer,omitempty"`
	OperatorResolution *OperatorResolution   `json:"operator_resolution,omitempty"`
	Reason             ReasonCode            `json:"reason,omitempty"`
}

// EffectCommand instructs the durable outbox to enqueue a new external effect.
type EffectCommand struct {
	EffectKey       Key                    `json:"effect_key"`
	RunKey          Key                    `json:"run_key"`
	Namespace       string                 `json:"namespace"`
	StepID          string                 `json:"step_id"`
	Iteration       int                    `json:"iteration"`
	MemberID        string                 `json:"member_id"`
	Attempt         int                    `json:"attempt"`
	Target          TargetSpec             `json:"target"`
	Inputs          map[string]any         `json:"inputs,omitempty"`
	PredecessorRefs map[string]ArtifactRef `json:"predecessor_refs,omitempty"`
	ClaimPins       map[string]ClaimPin    `json:"claim_pins,omitempty"`
	NotBefore       time.Time              `json:"not_before"`
	DeadlineAt      time.Time              `json:"deadline_at"`
}

// CancelCommand requests best-effort cancellation of an active external handle.
type CancelCommand struct {
	EffectKey Key        `json:"effect_key"`
	Handle    Handle     `json:"handle"`
	TargetID  string     `json:"target_id"`
	Reason    ReasonCode `json:"reason"`
}

// TimerCommand arms, replaces, or cancels a durable timer atomically with a Decision.
type TimerCommand struct {
	Op         string    `json:"op"` // "arm" or "cancel"
	TimerKey   Key       `json:"timer_key"`
	Namespace  string    `json:"namespace"`
	Kind       TimerKind `json:"kind"`
	OwnerKey   string    `json:"owner_key"`
	Generation uint64    `json:"generation"`
	DueAt      time.Time `json:"due_at"`
}

// Decision is the deterministic output of Reducer.Reduce, committed atomically
// by DecisionCommitter.Commit and verified during isolated replay.
type Decision struct {
	RunKey          Key                `json:"run_key"`
	FromVersion     Version            `json:"from_version"`
	ToVersion       Version            `json:"to_version"`
	NextState       WorkflowState      `json:"next_state"`
	EvaluatedAt     time.Time          `json:"evaluated_at"`
	PolicyDigest    Digest             `json:"policy_digest"`
	CompilerVersion string             `json:"compiler_version"`
	InputDigest     Digest             `json:"input_digest"`
	StateDigest     Digest             `json:"state_digest"`
	IntentsDigest   Digest             `json:"intents_digest"`
	Commands        []EffectCommand    `json:"commands,omitempty"`
	Cancellations   []CancelCommand    `json:"cancellations,omitempty"`
	Timers          []TimerCommand     `json:"timers,omitempty"`
	DerivedEvents   []Event            `json:"derived_events,omitempty"`
	RepairRequests  []RepairRequest    `json:"repair_requests,omitempty"`
	AuditRecords    []AuditRecord      `json:"audit_records,omitempty"`
	DeadLetters     []DeadLetterRecord `json:"dead_letters,omitempty"`
	Reason          ReasonCode         `json:"reason,omitempty"`
	Ignored         bool               `json:"ignored,omitempty"`
}

// Reducer is the pure workflow transition port (docs/operations.md).
type Reducer interface {
	Version() string
	Reduce(state WorkflowState, input ReducerInput) (Decision, error)
}

// DecisionCommitter persists a Reducer Decision conditionally on expected Version.
// Safe to call in simulation; MUST NOT execute external adapter I/O inside a Tx.
type DecisionCommitter interface {
	Commit(ctx context.Context, expected Version, decision Decision) (CommitReceipt, error)
}

// JournalPort exposes append and ordered scan operations on the durable journal.
type JournalPort interface {
	AppendEvent(ctx context.Context, ev Event, principal string, policyDigest Digest, lineage EventLineage, internal bool, recordedAt time.Time) (JournalRecord, bool, error)
	ReadJournal(ctx context.Context, afterSeq uint64, limit int) ([]JournalRecord, error)
	LatestSeq(ctx context.Context) (uint64, error)
}

// BackupPort provides consistent offline SQLite backup and schema inspection.
type BackupPort interface {
	Backup(ctx context.Context, destPath string) (BackupManifest, error)
	SchemaInfo(ctx context.Context) (SchemaInfo, error)
}

// Store is the composite durable persistence port implemented by internal/store
// (E02), combining atomic decision commits, journal append/scan, and backup/schema
// inspection. Callers may depend on the narrower sub-interfaces where appropriate.
type Store interface {
	DecisionCommitter
	JournalPort
	BackupPort
}

// RedriveResult reports the dry-run count or committed keys of an operator redrive.
type RedriveResult struct {
	DryRun       bool   `json:"dry_run"`
	MatchedCount int    `json:"matched_count"`
	RedrivenKeys []Key  `json:"redriven_keys,omitempty"`
	Generation   uint64 `json:"generation,omitempty"`
}

// AdminPort is the operator administration and recovery port shared between
// internal/admin (E15) and qualification tests (E16) (docs/operations.md).
type AdminPort interface {
	BackupPort
	Pause(ctx context.Context, operator, reason string) error
	Resume(ctx context.Context, operator string) error
	Status(ctx context.Context, at time.Time) (StatusReport, error)
	Explain(ctx context.Context, runKey Key) (ExplainReport, error)
	Plan(ctx context.Context, namespace, graphID string, at time.Time) (PlanReport, error)
	ListDeadLetters(ctx context.Context, namespace string, limit int) ([]DeadLetterRecord, error)
	Redrive(ctx context.Context, req RedriveRequest) (RedriveResult, error)
	Resolve(ctx context.Context, res OperatorResolution) error
}

// AuthzRequest describes one ingress, dispatch, or operator capability check.
type AuthzRequest struct {
	Principal    string     `json:"principal"`
	Capability   Capability `json:"capability"`
	Namespace    string     `json:"namespace"`
	Source       string     `json:"source,omitempty"`
	Topic        string     `json:"topic,omitempty"`
	TargetID     string     `json:"target_id,omitempty"`
	GraphID      string     `json:"graph_id,omitempty"`
	Audience     string     `json:"audience,omitempty"`
	Internal     bool       `json:"internal,omitempty"`
	PolicyDigest Digest     `json:"policy_digest,omitempty"`
}

// Authorizer enforces separated capability checks at ingress and dispatch.
type Authorizer interface {
	Authorize(ctx context.Context, req AuthzRequest) error
}

// Authz aliases Authorizer for callers referencing the short port name.
type Authz = Authorizer

// GuardStage identifies when a freshness guard is being evaluated.
type GuardStage string

const (
	GuardStageEligible    GuardStage = "eligible"
	GuardStagePreDispatch GuardStage = "pre_dispatch"
)

// GuardOutcome is the decision produced by GuardPort.EvaluateGuard.
type GuardOutcome string

const (
	GuardAllow      GuardOutcome = "allow"
	GuardWait       GuardOutcome = "wait"
	GuardBlocked    GuardOutcome = "block"
	GuardQuarantine GuardOutcome = "quarantine"
)

// GuardRequest supplies the current context for a requires_fresh evaluation.
type GuardRequest struct {
	Namespace string     `json:"namespace"`
	RunKey    Key        `json:"run_key"`
	StepID    string     `json:"step_id"`
	Guard     GuardSpec  `json:"guard"`
	Target    TargetSpec `json:"target"`
	At        time.Time  `json:"at"`
	Stage     GuardStage `json:"stage"`
}

// GuardEvaluation is the authoritative freshness result returned by GuardPort.
type GuardEvaluation struct {
	Fresh          bool                `json:"fresh"`
	Outcome        GuardOutcome        `json:"outcome"`
	Reason         ReasonCode          `json:"reason,omitempty"`
	GraphID        string              `json:"graph_id"`
	GraphEpoch     uint64              `json:"graph_epoch"`
	SnapshotDigest Digest              `json:"snapshot_digest,omitempty"`
	ClaimPins      map[string]ClaimPin `json:"claim_pins,omitempty"`
	StaleClaims    []string            `json:"stale_claims,omitempty"`
	RevokedClaims  []string            `json:"revoked_claims,omitempty"`
	RepairRequests []RepairRequest     `json:"repair_requests,omitempty"`
	EvaluatedAt    time.Time           `json:"evaluated_at"`
}

// GuardPort enforces claim freshness before admission and immediately before dispatch.
// Dispatch MUST accept a GuardPort and never bypass it.
type GuardPort interface {
	EvaluateGuard(ctx context.Context, req GuardRequest) (GuardEvaluation, error)
}

// ExecutorCapabilities advertises the verified live or fake features of an
// Executor adapter (docs/operations.md, docs/compatibility.md).
type ExecutorCapabilities struct {
	Adapter              string            `json:"adapter"`
	Version              string            `json:"version"`
	IdempotentStart      bool              `json:"idempotent_start"`
	LookupByKey          bool              `json:"lookup_by_key"`
	CancelGuarantee      bool              `json:"cancel_guarantee"`
	VerifyLevels         []VerifyLevel     `json:"verify_levels"`
	SupportsPrecondition bool              `json:"supports_precondition"`
	UnavailableReasons   map[string]string `json:"unavailable_reasons,omitempty"`
}

// SupportsVerifyLevel reports whether c advertises level.
func (c ExecutorCapabilities) SupportsVerifyLevel(level VerifyLevel) bool {
	req := string(level)
	if !utf8.ValidString(req) || len(req) > 64 {
		return false
	}
	levels := make([]string, 0, len(c.VerifyLevels))
	for _, v := range c.VerifyLevels {
		s := string(v)
		if !utf8.ValidString(s) || len(s) > 64 || len(levels) >= 16 {
			continue
		}
		levels = append(levels, s)
	}
	ok, err := faripolicy.TrySupportsVerifyLevel(levels, req)
	return err == nil && ok
}

// Command is the immutable dispatch payload passed to Executor.Start.
type Command struct {
	EffectKey        Key                    `json:"effect_key"`
	RunKey           Key                    `json:"run_key"`
	Namespace        string                 `json:"namespace"`
	StepID           string                 `json:"step_id"`
	Iteration        int                    `json:"iteration"`
	MemberID         string                 `json:"member_id"`
	Attempt          int                    `json:"attempt"`
	Target           TargetSpec             `json:"target"`
	EvidenceNode     string                 `json:"evidence_node,omitempty"`
	Inputs           map[string]any         `json:"inputs,omitempty"`
	PredecessorRefs  map[string]ArtifactRef `json:"predecessor_refs,omitempty"`
	ClaimPins        map[string]ClaimPin    `json:"claim_pins,omitempty"`
	InputFingerprint Digest                 `json:"input_fingerprint,omitempty"`
	DeadlineAt       time.Time              `json:"deadline_at"`
	PolicyDigest     Digest                 `json:"policy_digest"`
	LeaseEpoch       uint64                 `json:"lease_epoch"`
}

// Observation is the unverified execution status reported by an Executor.
// Only Executor.Verify may promote EffectCompleted to verified Evidence.
type Observation struct {
	Handle        Handle       `json:"handle"`
	EffectKey     Key          `json:"effect_key,omitempty"`
	Status        EffectStatus `json:"status"`
	ObservedAt    time.Time    `json:"observed_at"`
	CompletedAt   *time.Time   `json:"completed_at,omitempty"`
	NodeID        string       `json:"node_id,omitempty"`
	TaskID        string       `json:"task_id,omitempty"`
	ProtocolID    string       `json:"protocol_id,omitempty"`
	ResultHash    Digest       `json:"result_hash,omitempty"`
	OutputDigest  Digest       `json:"output_digest,omitempty"`
	OutputRef     string       `json:"output_ref,omitempty"`
	HandoffDigest Digest       `json:"handoff_digest,omitempty"`
	HeadDigest    Digest       `json:"head_digest,omitempty"`
	RawProof      []byte       `json:"raw_proof,omitempty"`
	ErrorKind     ErrorKind    `json:"error_kind,omitempty"`
	Reason        ReasonCode   `json:"reason,omitempty"`
	Message       string       `json:"message,omitempty"`
}

// Pins enumerates the exact expected identities that Executor.Verify must check.
type Pins struct {
	Namespace           string      `json:"namespace"`
	RunKey              Key         `json:"run_key"`
	EffectKey           Key         `json:"effect_key"`
	StepID              string      `json:"step_id"`
	Iteration           int         `json:"iteration"`
	Attempt             int         `json:"attempt"`
	Handle              Handle      `json:"handle"`
	TargetID            string      `json:"target_id"`
	Pipeline            string      `json:"pipeline"`
	TargetContentDigest Digest      `json:"target_content_digest,omitempty"`
	EvidenceNode        string      `json:"evidence_node,omitempty"`
	RequiredLevel       VerifyLevel `json:"required_level"`
	InputFingerprint    Digest      `json:"input_fingerprint,omitempty"`
	PolicyDigest        Digest      `json:"policy_digest"`
	NotAfter            time.Time   `json:"not_after,omitempty"`
}

// Evidence is the verified acceptance receipt returned by Executor.Verify.
type Evidence struct {
	Verified         bool        `json:"verified"`
	Level            VerifyLevel `json:"level"`
	ReceiptRef       string      `json:"receipt_ref"`
	Handle           Handle      `json:"handle"`
	EffectKey        Key         `json:"effect_key"`
	RunKey           Key         `json:"run_key"`
	NodeID           string      `json:"node_id,omitempty"`
	TaskID           string      `json:"task_id,omitempty"`
	ResultHash       Digest      `json:"result_hash,omitempty"`
	OutputDigest     Digest      `json:"output_digest"`
	ArtifactRef      string      `json:"artifact_ref,omitempty"`
	CompletedAt      time.Time   `json:"completed_at"`
	VerifiedAt       time.Time   `json:"verified_at"`
	PolicyVersion    string      `json:"policy_version"`
	PolicyDigest     Digest      `json:"policy_digest"`
	InputFingerprint Digest      `json:"input_fingerprint,omitempty"`
	Reason           ReasonCode  `json:"reason,omitempty"`
}

// Executor is the narrow execution & verification port (docs/operations.md).
type Executor interface {
	Capabilities(ctx context.Context) (ExecutorCapabilities, error)
	Start(ctx context.Context, cmd Command) (Handle, error)
	Lookup(ctx context.Context, key Key) (Observation, error)
	Inspect(ctx context.Context, h Handle) (Observation, error)
	Cancel(ctx context.Context, h Handle) (Observation, error)
	Verify(ctx context.Context, expected Pins, obs Observation) (Evidence, error)
}

// ClaimCapabilities advertises the live or fake capabilities of a ClaimStore.
type ClaimCapabilities struct {
	Adapter             string            `json:"adapter"`
	Version             string            `json:"version"`
	ReadOnlyPlan        bool              `json:"read_only_plan"`
	WriterLock          bool              `json:"writer_lock"`
	SchedulerLockCompat bool              `json:"scheduler_lock_compat"`
	ConditionalApply    bool              `json:"conditional_apply"`
	Revocation          bool              `json:"revocation"`
	UnavailableReasons  map[string]string `json:"unavailable_reasons,omitempty"`
}

// GraphRef identifies one registered Vestigium evidence graph.
type GraphRef struct {
	Namespace        string `json:"namespace"`
	GraphID          string `json:"graph_id"`
	Epoch            uint64 `json:"epoch"`
	StorageAlias     string `json:"storage_alias"`
	ResolvedPath     string `json:"resolved_path,omitempty"`
	ExpectedIdentity string `json:"expected_identity,omitempty"`
}

// ClaimStaleReason mirrors Vestigium's explicit-time staleness reasons plus revocation.
type ClaimStaleReason struct {
	Kind     string `json:"kind"` // "expired", "upstream_revised", "upstream_expired", "upstream_stale", "revoked"
	SourceID string `json:"source_id"`
	ViaID    string `json:"via_id,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ClaimView summarizes one claim evaluated at Snapshot.ObservedAt.
type ClaimView struct {
	ID                   string                    `json:"id"`
	Statement            string                    `json:"statement,omitempty"`
	Revision             uint64                    `json:"revision"`
	EvidenceSHA256       Digest                    `json:"evidence_sha256"`
	Author               string                    `json:"author"`
	Confidence           float64                   `json:"confidence"`
	Expiry               time.Time                 `json:"expiry"`
	CreatedAt            time.Time                 `json:"created_at"`
	UpdatedAt            time.Time                 `json:"updated_at"`
	Depth                int                       `json:"depth"`
	Stale                bool                      `json:"stale"`
	Expired              bool                      `json:"expired"`
	Revoked              bool                      `json:"revoked"`
	RevokedReason        string                    `json:"revoked_reason,omitempty"`
	Dependencies         []string                  `json:"dependencies"`
	DependencySnapshots  map[string]DepSnapshotPin `json:"dependency_snapshots,omitempty"`
	StaleReasons         []ClaimStaleReason        `json:"stale_reasons,omitempty"`
	BlockingDependencies []string                  `json:"blocking_dependencies,omitempty"`
	InputFingerprint     Digest                    `json:"input_fingerprint"`
	ReasonFingerprint    Digest                    `json:"reason_fingerprint"`
}

// RevalidationEntry is one ordered stale claim from the upstream-first queue.
type RevalidationEntry struct {
	Priority             int                `json:"priority"`
	ClaimID              string             `json:"claim_id"`
	Depth                int                `json:"depth"`
	Revision             uint64             `json:"revision"`
	Expiry               time.Time          `json:"expiry"`
	Expired              bool               `json:"expired"`
	Revoked              bool               `json:"revoked"`
	Reasons              []ClaimStaleReason `json:"reasons"`
	BlockingDependencies []string           `json:"blocking_dependencies"`
}

// Snapshot is the read-only observation returned by ClaimStore.Observe at a
// single recorded UTC instant.
type Snapshot struct {
	Graph          GraphRef             `json:"graph"`
	ObservedAt     time.Time            `json:"observed_at"`
	GraphDigest    Digest               `json:"graph_digest"`
	Claims         map[string]ClaimView `json:"claims"`
	Queue          []RevalidationEntry  `json:"queue"`
	EarliestExpiry *time.Time           `json:"earliest_expiry,omitempty"`
	Capabilities   ClaimCapabilities    `json:"capabilities"`
}

// ApplyIntent is the durable write-ahead intent for a conditional Vestigium
// mutation (docs/vestigium.md two-store apply protocol).
type ApplyIntent struct {
	ApplyKey                   Key             `json:"apply_key"`
	RepairKey                  Key             `json:"repair_key"`
	Graph                      GraphRef        `json:"graph"`
	ClaimID                    string          `json:"claim_id"`
	ExpectedPreimage           ClaimPinEntry   `json:"expected_preimage"`
	ExpectedAncestors          []ClaimPinEntry `json:"expected_ancestors"`
	ExpectedFingerprint        Digest          `json:"expected_fingerprint"`
	TargetWasExpiredAtDispatch bool            `json:"target_was_expired_at_dispatch"`
	ProposedStatement          *string         `json:"proposed_statement,omitempty"`
	ProposedEvidenceSHA256     Digest          `json:"proposed_evidence_sha256"`
	ProposedAuthor             string          `json:"proposed_author"`
	ProposedConfidence         *float64        `json:"proposed_confidence,omitempty"`
	ProposedExpiry             time.Time       `json:"proposed_expiry"`
	WriteTime                  time.Time       `json:"write_time"`
	PredictedPostimage         ClaimPinEntry   `json:"predicted_postimage"`
	PredictedPostimageDigest   Digest          `json:"predicted_postimage_digest"`
	Evidence                   Evidence        `json:"evidence"`
	BindingDigest              Digest          `json:"binding_digest"`
	PolicyDigest               Digest          `json:"policy_digest"`
}

// ApplyOutcome reports the result of ClaimStore.Apply or startup reconciliation.
type ApplyOutcome struct {
	ApplyKey              Key            `json:"apply_key"`
	Status                ApplyStatus    `json:"status"`
	Reason                ReasonCode     `json:"reason,omitempty"`
	NewRevision           uint64         `json:"new_revision,omitempty"`
	ActualPostimage       *ClaimPinEntry `json:"actual_postimage,omitempty"`
	ActualPostimageDigest Digest         `json:"actual_postimage_digest,omitempty"`
	AppliedAt             time.Time      `json:"applied_at,omitempty"`
	Message               string         `json:"message,omitempty"`
}

// ClaimStore is the narrow Vestigium observation and conditional apply port
// (docs/operations.md, docs/vestigium.md).
type ClaimStore interface {
	Capabilities(ctx context.Context) (ClaimCapabilities, error)
	Observe(ctx context.Context, g GraphRef, at time.Time) (Snapshot, error)
	Apply(ctx context.Context, intent ApplyIntent) (ApplyOutcome, error)
}

// ClaimPort aliases ClaimStore for callers referencing the spec port name.
type ClaimPort = ClaimStore

// SchedulerLock represents an exclusive scheduler ownership handle for a
// managed Vestigium graph (compatible with `<graph>.recheck.lock`).
type SchedulerLock interface {
	Path() string
	Release() error
}

// SchedulerLocker acquires exclusive scheduler ownership for a graph path.
type SchedulerLocker interface {
	AcquireSchedulerLock(ctx context.Context, graphPath string) (SchedulerLock, error)
}

// SchedulerPort allows deterministic injection of a scheduled occurrence
// (e.g., `trigger_daily` in docs/conformance.md) without advancing the clock.
type SchedulerPort interface {
	InjectOccurrence(ctx context.Context, namespace, scheduleID string, version uint64, nominalUTC time.Time) (ScheduledOccurrence, error)
}

// CrashHook allows testkit and subprocess crash qualification harnesses to
// inject deterministic failures at named durability boundaries.
type CrashHook interface {
	OnFaultPoint(ctx context.Context, point FaultPoint) error
}

// PeerTransport is the opt-in M4 two-peer federation transport port.
type PeerTransport interface {
	SendFrame(ctx context.Context, frame FederationFrame) (FederationAck, error)
	PollReceipts(ctx context.Context, afterSeq uint64, limit int) ([]FederationFrame, error)
}

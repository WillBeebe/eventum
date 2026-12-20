package contract

import "time"

// WorkflowStatus is the durable lifecycle state of a workflow instance
// (docs/runtime.md §3).
type WorkflowStatus string

const (
	WorkflowWaiting   WorkflowStatus = "waiting"
	WorkflowReady     WorkflowStatus = "ready"
	WorkflowRunning   WorkflowStatus = "running"
	WorkflowSucceeded WorkflowStatus = "succeeded"
	WorkflowFailed    WorkflowStatus = "failed"
	WorkflowBlocked   WorkflowStatus = "blocked"
	WorkflowUncertain WorkflowStatus = "uncertain"
	WorkflowCancelled WorkflowStatus = "cancelled"
	WorkflowTimedOut  WorkflowStatus = "timed_out"
)

// Valid reports whether s is a defined WorkflowStatus.
func (s WorkflowStatus) Valid() bool {
	switch s {
	case WorkflowWaiting, WorkflowReady, WorkflowRunning, WorkflowSucceeded,
		WorkflowFailed, WorkflowBlocked, WorkflowUncertain, WorkflowCancelled, WorkflowTimedOut:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is an immutable terminal workflow state.
func (s WorkflowStatus) IsTerminal() bool {
	switch s {
	case WorkflowSucceeded, WorkflowFailed, WorkflowCancelled, WorkflowTimedOut:
		return true
	default:
		return false
	}
}

// EffectStatus is the durable lifecycle state of an external effect
// (docs/runtime.md §3, docs/operations.md).
type EffectStatus string

const (
	EffectPending    EffectStatus = "pending"
	EffectSending    EffectStatus = "sending"
	EffectSubmitted  EffectStatus = "submitted"
	EffectRunning    EffectStatus = "running"
	EffectCompleted  EffectStatus = "completed"
	EffectAccepted   EffectStatus = "accepted"
	EffectRejected   EffectStatus = "rejected"
	EffectFailed     EffectStatus = "failed"
	EffectCancelled  EffectStatus = "cancelled"
	EffectUnknown    EffectStatus = "unknown"
	EffectSuperseded EffectStatus = "superseded"
)

// Valid reports whether s is a defined EffectStatus.
func (s EffectStatus) Valid() bool {
	switch s {
	case EffectPending, EffectSending, EffectSubmitted, EffectRunning, EffectCompleted,
		EffectAccepted, EffectRejected, EffectFailed, EffectCancelled, EffectUnknown, EffectSuperseded:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is a settled terminal effect outcome.
// Note that EffectCompleted requires promotion to EffectAccepted by the verifier
// before satisfying an acceptance join or evidence binding.
func (s EffectStatus) IsTerminal() bool {
	switch s {
	case EffectAccepted, EffectRejected, EffectFailed, EffectCancelled, EffectSuperseded:
		return true
	default:
		return false
	}
}

// VerifyLevel specifies the required evidence level for a registered target.
type VerifyLevel string

const (
	VerifyAccepted  VerifyLevel = "accepted"
	VerifyCompleted VerifyLevel = "completed"
)

// Valid reports whether v is a supported VerifyLevel.
func (v VerifyLevel) Valid() bool {
	return v == VerifyAccepted || v == VerifyCompleted
}

// EffectMode characterizes the external side-effect risk of a target.
type EffectMode string

const (
	EffectModeReadOnly     EffectMode = "read_only"
	EffectModeRepeatable   EffectMode = "repeatable"
	EffectModeIrreversible EffectMode = "irreversible"
)

// Valid reports whether m is a supported EffectMode.
func (m EffectMode) Valid() bool {
	return m == EffectModeReadOnly || m == EffectModeRepeatable || m == EffectModeIrreversible
}

// MisfirePolicy governs overdue cron occurrences (docs/runtime.md §4).
type MisfirePolicy string

const (
	MisfireSkip     MisfirePolicy = "skip"
	MisfireCoalesce MisfirePolicy = "coalesce"
	MisfireCatchUp  MisfirePolicy = "catch_up"
)

// Valid reports whether p is a supported MisfirePolicy.
func (p MisfirePolicy) Valid() bool {
	return p == MisfireSkip || p == MisfireCoalesce || p == MisfireCatchUp
}

// GuardOnStale selects behavior when a requires_fresh guard observes stale claims.
type GuardOnStale string

const (
	GuardRevalidateAndResume GuardOnStale = "revalidate_and_resume"
	GuardBlock               GuardOnStale = "block"
)

// Valid reports whether g is a supported GuardOnStale value.
func (g GuardOnStale) Valid() bool {
	return g == GuardRevalidateAndResume || g == GuardBlock
}

// ApplyStatus records the outcome of a two-store conditional Vestigium apply
// (docs/vestigium.md).
type ApplyStatus string

const (
	ApplyPrepared          ApplyStatus = "apply_prepared"
	ApplyApplied           ApplyStatus = "applied"
	ApplySuperseded        ApplyStatus = "superseded"
	ApplyPostimageObserved ApplyStatus = "postimage_observed"
	ApplyUnknown           ApplyStatus = "apply_unknown"
	ApplyQuarantined       ApplyStatus = "quarantined"
	ApplyObsolete          ApplyStatus = "obsolete"
)

// TimerKind classifies durable timers persisted in SQLite.
type TimerKind string

const (
	TimerSchedule    TimerKind = "schedule"
	TimerWorkflowEnd TimerKind = "workflow_deadline"
	TimerStepEnd     TimerKind = "step_deadline"
	TimerGuardEnd    TimerKind = "guard_deadline"
	TimerRetry       TimerKind = "retry"
	TimerClaimExpiry TimerKind = "claim_expiry"
	TimerSafetySweep TimerKind = "safety_sweep"
)

// DeliveryStatus classifies subscription fan-out deliveries.
type DeliveryStatus string

const (
	DeliveryPending    DeliveryStatus = "pending"
	DeliveryConsumed   DeliveryStatus = "consumed"
	DeliveryDeadLetter DeliveryStatus = "dead_letter"
)

// Capability enumerates the separated authorization privileges (docs/operations.md).
type Capability string

const (
	CapPublish      Capability = "publish"
	CapSubscribe    Capability = "subscribe"
	CapStart        Capability = "start"
	CapReadEvidence Capability = "read_evidence"
	CapMutateClaim  Capability = "mutate_claim"
	CapAdminister   Capability = "administer"
	CapRedrive      Capability = "redrive"
)

// FaultPoint names a deterministic crash-injection boundary for testkit and
// subprocess qualification (docs/conformance.md, examples/scenarios.json).
type FaultPoint string

const (
	FaultBeforeAppend         FaultPoint = "before_append"
	FaultAfterAppend          FaultPoint = "after_append"
	FaultBeforeCursorCommit   FaultPoint = "before_cursor_commit"
	FaultAfterCursorCommit    FaultPoint = "after_cursor_commit"
	FaultBeforeReducerCommit  FaultPoint = "before_reducer_commit"
	FaultAfterReducerCommit   FaultPoint = "after_reducer_commit"
	FaultAfterSendingNoHandle FaultPoint = "after_sending_before_handle"
	FaultAfterAcceptNoHandle  FaultPoint = "after_accept_before_handle"
	FaultBeforeGraphCommit    FaultPoint = "before_graph_commit"
	FaultAfterGraphCommit     FaultPoint = "after_graph_commit"
	FaultAfterApplyRecorded   FaultPoint = "after_apply_recorded"
)

// JournalEntryKind distinguishes persisted journal records.
type JournalEntryKind string

const (
	JournalFact        JournalEntryKind = "fact"
	JournalObservation JournalEntryKind = "observation"
	JournalDecision    JournalEntryKind = "decision"
	JournalAudit       JournalEntryKind = "audit"
)

// EventLineage captures authority-assigned provenance for derived events.
type EventLineage struct {
	ParentSeqs        []uint64          `json:"parent_seqs,omitempty"`
	RootID            string            `json:"root_id,omitempty"`
	RootSeq           uint64            `json:"root_seq,omitempty"`
	HopCount          int               `json:"hop_count,omitempty"`
	DefinitionID      string            `json:"definition_id,omitempty"`
	DefinitionVersion uint64            `json:"definition_version,omitempty"`
	PinnedVersions    map[string]string `json:"pinned_versions,omitempty"`
}

// JournalRecord is the durable, authority-owned wrapper around an Event or
// internal decision record. External callers never populate these fields.
type JournalRecord struct {
	Seq           uint64           `json:"seq"`
	Kind          JournalEntryKind `json:"kind"`
	EventKey      Key              `json:"event_key"`
	ContentDigest Digest           `json:"content_digest"`
	Event         Event            `json:"event"`
	RecordedAt    time.Time        `json:"recorded_at"`
	Principal     string           `json:"principal"`
	PolicyDigest  Digest           `json:"policy_digest"`
	Lineage       EventLineage     `json:"lineage,omitempty"`
	Internal      bool             `json:"internal,omitempty"`
}

// ArtifactRef is an opaque, audience-scoped reference to a verified output.
type ArtifactRef struct {
	Ref      string `json:"ref"`
	Digest   Digest `json:"digest"`
	Audience string `json:"audience"`
}

// ClaimPin records the authoritative revision and digest observed for a claim
// at guard evaluation or dispatch time.
type ClaimPin struct {
	GraphID        string    `json:"graph_id"`
	GraphEpoch     uint64    `json:"graph_epoch"`
	ClaimID        string    `json:"claim_id"`
	Revision       uint64    `json:"revision"`
	EvidenceSHA256 Digest    `json:"evidence_sha256"`
	Expiry         time.Time `json:"expiry"`
	Fingerprint    Digest    `json:"fingerprint"`
}

// MemberState tracks one frozen step member inside a WorkflowState (join rule).
type MemberState struct {
	StepID              string       `json:"step_id"`
	MemberID            string       `json:"member_id"`
	TargetID            string       `json:"target_id"`
	TargetVersion       string       `json:"target_version,omitempty"`
	TargetContentDigest Digest       `json:"target_content_digest,omitempty"`
	RequiredLevel       VerifyLevel  `json:"required_level"`
	Optional            bool         `json:"optional,omitempty"`
	Iteration           int          `json:"iteration"`
	Attempt             int          `json:"attempt"`
	MaxAttempts         int          `json:"max_attempts"`
	EffectKey           Key          `json:"effect_key,omitempty"`
	Handle              Handle       `json:"handle,omitempty"`
	Status              EffectStatus `json:"status"`
	ReceiptRef          string       `json:"receipt_ref,omitempty"`
	OutputDigest        Digest       `json:"output_digest,omitempty"`
	ArtifactRef         *ArtifactRef `json:"artifact_ref,omitempty"`
	GuardState          string       `json:"guard_state,omitempty"`
	GuardSnapshotDigest Digest       `json:"guard_snapshot_digest,omitempty"`
	Reason              ReasonCode   `json:"reason,omitempty"`
	NextRetryAt         *time.Time   `json:"next_retry_at,omitempty"`
	UpdatedAt           time.Time    `json:"updated_at"`
}

// WorkflowState is the deterministic, replayable state of a single workflow run.
type WorkflowState struct {
	RunKey            Key                    `json:"run_key"`
	Namespace         string                 `json:"namespace"`
	DefinitionID      string                 `json:"definition_id"`
	DefinitionVersion uint64                 `json:"definition_version"`
	DefinitionDigest  Digest                 `json:"definition_digest,omitempty"`
	StateVersion      Version                `json:"state_version"`
	Status            WorkflowStatus         `json:"status"`
	TriggerKey        Key                    `json:"trigger_key"`
	TriggerSeq        uint64                 `json:"trigger_seq,omitempty"`
	RootID            string                 `json:"root_id,omitempty"`
	Depth             int                    `json:"depth,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
	UpdatedAt         time.Time              `json:"updated_at"`
	DeadlineAt        time.Time              `json:"deadline_at"`
	Inputs            map[string]any         `json:"inputs,omitempty"`
	Members           map[string]MemberState `json:"members"`
	Reason            ReasonCode             `json:"reason,omitempty"`
	UnresolvedHandles []Handle               `json:"unresolved_handles,omitempty"`
}

// SubscriptionSpec defines an immutable, sequence-bounded subscription range.
type SubscriptionSpec struct {
	Namespace      string         `json:"namespace"`
	SubscriptionID string         `json:"subscription_id"`
	Version        uint64         `json:"version"`
	DefinitionID   string         `json:"definition_id"`
	Source         string         `json:"source"`
	Topic          string         `json:"topic"`
	Match          map[string]any `json:"match,omitempty"`
	ActiveFromSeq  uint64         `json:"active_from_seq"`
	RetiredAtSeq   uint64         `json:"retired_at_seq,omitempty"`
	Disabled       bool           `json:"disabled,omitempty"`
}

// DeliveryRecord is one durable fan-out match for a subscription.
type DeliveryRecord struct {
	DeliveryKey    Key            `json:"delivery_key"`
	Namespace      string         `json:"namespace"`
	EventKey       Key            `json:"event_key"`
	EventSeq       uint64         `json:"event_seq"`
	SubscriptionID string         `json:"subscription_id"`
	Version        uint64         `json:"version"`
	Status         DeliveryStatus `json:"status"`
	Attempts       int            `json:"attempts"`
	DueAt          time.Time      `json:"due_at"`
	LastReason     ReasonCode     `json:"last_reason,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// ScheduledOccurrence represents one durable UTC schedule firing.
type ScheduledOccurrence struct {
	OccurrenceKey Key       `json:"occurrence_key"`
	Namespace     string    `json:"namespace"`
	ScheduleID    string    `json:"schedule_id"`
	Version       uint64    `json:"version"`
	NominalUTC    time.Time `json:"nominal_utc"`
	FiredAt       time.Time `json:"fired_at"`
	DroppedCount  int       `json:"dropped_count,omitempty"`
}

// TimerRecord is a persisted durable timer row.
type TimerRecord struct {
	TimerKey       Key           `json:"timer_key"`
	Namespace      string        `json:"namespace"`
	Kind           TimerKind     `json:"kind"`
	OwnerKey       string        `json:"owner_key"`
	Generation     uint64        `json:"generation"`
	State          string        `json:"state"` // "armed", "fired", "cancelled"
	DueAt          time.Time     `json:"due_at"`
	NominalUTC     *time.Time    `json:"nominal_utc,omitempty"`
	Misfire        MisfirePolicy `json:"misfire,omitempty"`
	CatchUpLimit   int           `json:"catch_up_limit,omitempty"`
	CronExpr       string        `json:"cron_expr,omitempty"`
	ScheduleID     string        `json:"schedule_id,omitempty"`
	ScheduleVer    uint64        `json:"schedule_version,omitempty"`
	PayloadSummary string        `json:"payload_summary,omitempty"`
}

// TimerFiring is the explicit input delivered to a reducer or maintenance loop
// when a durable timer fires at Now >= DueAt.
type TimerFiring struct {
	TimerKey   Key       `json:"timer_key"`
	Kind       TimerKind `json:"kind"`
	OwnerKey   string    `json:"owner_key"`
	Generation uint64    `json:"generation"`
	DueAt      time.Time `json:"due_at"`
	FiredAt    time.Time `json:"fired_at"`
}

// EffectRecord is the durable outbox and lease state for one external effect.
type EffectRecord struct {
	EffectKey    Key          `json:"effect_key"`
	RunKey       Key          `json:"run_key"`
	Namespace    string       `json:"namespace"`
	StepID       string       `json:"step_id"`
	Iteration    int          `json:"iteration"`
	MemberID     string       `json:"member_id"`
	Attempt      int          `json:"attempt"`
	TargetID     string       `json:"target_id"`
	TargetDigest Digest       `json:"target_digest,omitempty"`
	Status       EffectStatus `json:"status"`
	LeaseOwner   string       `json:"lease_owner,omitempty"`
	LeaseEpoch   uint64       `json:"lease_epoch"`
	LeaseUntil   *time.Time   `json:"lease_until,omitempty"`
	Handle       Handle       `json:"handle,omitempty"`
	NotBefore    time.Time    `json:"not_before"`
	DeadlineAt   time.Time    `json:"deadline_at"`
	CancelReq    bool         `json:"cancel_requested,omitempty"`
	Reason       ReasonCode   `json:"reason,omitempty"`
	ReceiptRef   string       `json:"receipt_ref,omitempty"`
	OutputDigest Digest       `json:"output_digest,omitempty"`
	CommandJSON  []byte       `json:"command_json,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

// ReservationRecord tracks durable concurrency and daily quota charges.
type ReservationRecord struct {
	Namespace string    `json:"namespace"`
	Scope     string    `json:"scope"` // "active", "daily", "root"
	Window    string    `json:"window"`
	EffectKey Key       `json:"effect_key"`
	RootID    string    `json:"root_id,omitempty"`
	Released  bool      `json:"released"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DeadLetterRecord stores permanent or exhausted failures without raw secret payloads.
type DeadLetterRecord struct {
	DeadLetterKey Key        `json:"dead_letter_key"`
	Namespace     string     `json:"namespace"`
	Kind          string     `json:"kind"` // "delivery" or "effect"
	OriginKey     Key        `json:"origin_key"`
	Generation    uint64     `json:"generation"`
	Reason        ReasonCode `json:"reason"`
	ErrorKind     ErrorKind  `json:"error_kind"`
	Diagnostic    string     `json:"diagnostic,omitempty"`
	Operator      string     `json:"operator,omitempty"`
	RedriveLink   Key        `json:"redrive_link,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// AuditRecord captures security, conflict, operator, and recovery actions
// without logging raw event payloads, prompts, or credentials.
type AuditRecord struct {
	Seq        uint64     `json:"seq,omitempty"`
	Namespace  string     `json:"namespace"`
	Principal  string     `json:"principal"`
	Action     string     `json:"action"`
	SubjectKey string     `json:"subject_key,omitempty"`
	Reason     ReasonCode `json:"reason"`
	Detail     string     `json:"detail,omitempty"`
	RecordedAt time.Time  `json:"recorded_at"`
}

// RepairRequest requests or joins a shared Vestigium claim repair.
type RepairRequest struct {
	Namespace string `json:"namespace"`
	GraphID   string `json:"graph_id"`
	ClaimID   string `json:"claim_id"`
	RunKey    Key    `json:"run_key,omitempty"`
	StepID    string `json:"step_id,omitempty"`
}

// OperatorResolution records an authenticated operator reconciliation of an
// unknown external effect or uncertain apply intent.
type OperatorResolution struct {
	Operator      string    `json:"operator"`
	Justification string    `json:"justification"`
	EffectKey     Key       `json:"effect_key,omitempty"`
	ApplyKey      Key       `json:"apply_key,omitempty"`
	TargetStatus  string    `json:"target_status"` // "accepted" (requires Evidence), "failed", "cancelled", "obsolete"
	Evidence      *Evidence `json:"evidence,omitempty"`
	ResolvedAt    time.Time `json:"resolved_at"`
}

// RedriveRequest represents an explicit operator redrive of a dead-lettered item.
type RedriveRequest struct {
	Operator      string    `json:"operator"`
	Justification string    `json:"justification"`
	Key           Key       `json:"key"`
	DryRun        bool      `json:"dry_run"`
	MaxCount      int       `json:"max_count,omitempty"`
	RequestedAt   time.Time `json:"requested_at"`
}

// CommitReceipt is returned by DecisionCommitter.Commit after durable persistence.
type CommitReceipt struct {
	RunKey      Key       `json:"run_key"`
	Version     Version   `json:"version"`
	JournalSeq  uint64    `json:"journal_seq"`
	StateDigest Digest    `json:"state_digest"`
	CommittedAt time.Time `json:"committed_at"`
}

// SchemaInfo describes the on-disk SQLite database identity and migration state.
type SchemaInfo struct {
	ApplicationID uint32 `json:"application_id"`
	SchemaVersion int    `json:"schema_version"`
	JournalMode   string `json:"journal_mode"`
}

// BackupManifest records metadata required for safe offline restore (docs/operations.md).
type BackupManifest struct {
	Schema           string            `json:"schema"`
	CreatedAt        time.Time         `json:"created_at"`
	DatabasePath     string            `json:"database_path"`
	DatabaseSHA256   Digest            `json:"database_sha256"`
	SchemaVersion    int               `json:"schema_version"`
	JournalWatermark uint64            `json:"journal_watermark"`
	RegistryDigest   Digest            `json:"registry_digest,omitempty"`
	GraphEpochs      map[string]uint64 `json:"graph_epochs,omitempty"`
	GraphDigests     map[string]Digest `json:"graph_digests,omitempty"`
	UnresolvedCount  int               `json:"unresolved_count"`
	PausedOnRestore  bool              `json:"paused_on_restore"`
}

// ValidateReport is returned by `eventum validate`.
type ValidateReport struct {
	Valid             bool              `json:"valid"`
	Offline           bool              `json:"offline"`
	CompilerVersion   string            `json:"compiler_version"`
	RegistryDigest    Digest            `json:"registry_digest"`
	UnresolvedAliases []UnresolvedAlias `json:"unresolved_aliases,omitempty"`
	Errors            []string          `json:"errors,omitempty"`
}

// PlannedClaim summarizes one claim in a read-only `eventum plan` output.
type PlannedClaim struct {
	ClaimID              string     `json:"claim_id"`
	Depth                int        `json:"depth"`
	Revision             uint64     `json:"revision"`
	Status               string     `json:"status"` // "ready", "waiting_dependency", "manual", "quarantined"
	Target               string     `json:"target,omitempty"`
	Reason               ReasonCode `json:"reason,omitempty"`
	RepairKey            Key        `json:"repair_key,omitempty"`
	BlockingDependencies []string   `json:"blocking_dependencies,omitempty"`
	InputFingerprint     Digest     `json:"input_fingerprint,omitempty"`
}

// PlanReport is returned by read-only `eventum plan`.
type PlanReport struct {
	Namespace       string         `json:"namespace"`
	GraphID         string         `json:"graph_id"`
	GraphEpoch      uint64         `json:"graph_epoch"`
	EvaluatedAt     time.Time      `json:"evaluated_at"`
	StaleSet        []string       `json:"stale_set"`
	ReadyFrontier   []string       `json:"ready_frontier"`
	Quarantined     []string       `json:"quarantined,omitempty"`
	Claims          []PlannedClaim `json:"claims"`
	EstimatedStarts int            `json:"estimated_starts"`
	EarliestExpiry  *time.Time     `json:"earliest_expiry,omitempty"`
}

// ExplainReport is returned by `eventum explain --run <id>`.
type ExplainReport struct {
	RunKey            Key            `json:"run_key"`
	Namespace         string         `json:"namespace"`
	DefinitionID      string         `json:"definition_id"`
	DefinitionVersion uint64         `json:"definition_version"`
	Status            WorkflowStatus `json:"status"`
	Reason            ReasonCode     `json:"reason,omitempty"`
	TriggerKey        Key            `json:"trigger_key"`
	TriggerSeq        uint64         `json:"trigger_seq,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	DeadlineAt        time.Time      `json:"deadline_at"`
	Members           []MemberState  `json:"members"`
	UnresolvedHandles []Handle       `json:"unresolved_handles,omitempty"`
	StateDigest       Digest         `json:"state_digest"`
}

// StatusReport summarizes bounded operational metrics without dynamic IDs as labels.
type StatusReport struct {
	Paused             bool              `json:"paused"`
	JournalWatermark   uint64            `json:"journal_watermark"`
	PendingDeliveries  int               `json:"pending_deliveries"`
	OldestDeliveryAgeS int64             `json:"oldest_delivery_age_s"`
	QueueDepth         int               `json:"queue_depth"`
	ActiveSlots        int               `json:"active_slots"`
	UnknownEffects     int               `json:"unknown_effects"`
	DeadLetters        int               `json:"dead_letters"`
	SupersededCount    int               `json:"superseded_count"`
	MaxStaleAgeS       int64             `json:"max_stale_age_s"`
	TimerLatenessS     int64             `json:"timer_lateness_s"`
	LastSweepAt        *time.Time        `json:"last_sweep_at,omitempty"`
	EvaluatedAt        time.Time         `json:"evaluated_at"`
	DiskFreeBytes      uint64            `json:"disk_free_bytes,omitempty"`
	EffectsByStatus    map[string]int    `json:"effects_by_status,omitempty"`
	Capabilities       map[string]string `json:"capabilities,omitempty"`
}

// FederationFrame is the versioned M4 opt-in peer envelope (eventum.federation/v1).
// It carries scoped artifact references and policy digests, never credentials
// or raw graph files.
type FederationFrame struct {
	Schema          string                 `json:"schema"`
	FrameKind       string                 `json:"frame_kind"` // "dispatch", "event", "ack", "receipt"
	OriginAuthority string                 `json:"origin_authority"`
	DestinationPeer string                 `json:"destination_peer"`
	Namespace       string                 `json:"namespace"`
	Source          string                 `json:"source"`
	Seq             uint64                 `json:"seq"`
	Key             Key                    `json:"key"`
	ParentKey       Key                    `json:"parent_key,omitempty"`
	HopBudget       int                    `json:"hop_budget"`
	PolicyDigest    Digest                 `json:"policy_digest"`
	ExpiresAt       string                 `json:"expires_at"`
	Epoch           uint64                 `json:"epoch"`
	Audience        string                 `json:"audience"`
	ArtifactRefs    map[string]ArtifactRef `json:"artifact_refs,omitempty"`
	Payload         map[string]any         `json:"payload,omitempty"`
}

// FederationAck is the transport-level inbox receipt from a remote peer.
// It confirms durable inbox persistence, never remote verification/acceptance.
type FederationAck struct {
	Key             Key        `json:"key"`
	OriginAuthority string     `json:"origin_authority"`
	DestinationPeer string     `json:"destination_peer"`
	InboxSeq        uint64     `json:"inbox_seq"`
	Duplicate       bool       `json:"duplicate,omitempty"`
	RecordedAt      time.Time  `json:"recorded_at"`
	Reason          ReasonCode `json:"reason,omitempty"`
}

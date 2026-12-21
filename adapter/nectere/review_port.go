package nectere

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// DefaultReviewPortVersion identifies the typed Watch & Repair Port schema/protocol version.
	DefaultReviewPortVersion = "2.0.0"

	// SchemaReviewSnapshotV1 identifies the redacted SnapshotReviews payload schema.
	SchemaReviewSnapshotV1 = "eventum.nectere.review_snapshot/v1"

	defaultReviewMaxBatchSize = 128
	maxReviewIDBytes          = 256
	maxReviewReasonBytes      = 512
	maxReviewDependencies     = 64
)

// ReviewPortCapabilities advertises typed Watch & Repair Port support separately
// from legacy CLI ExecutorCapabilities (catena-incremental-execution.md §5).
type ReviewPortCapabilities struct {
	Adapter            string            `json:"adapter"`
	Version            string            `json:"version"`
	ObserveReviews     bool              `json:"observe_reviews"`
	SnapshotReviews    bool              `json:"snapshot_reviews"`
	ConditionalRepair  bool              `json:"conditional_repair"`
	LookupByEffectKey  bool              `json:"lookup_by_effect_key"`
	RequiresAuth       bool              `json:"requires_auth"`
	ShadowModeOnly     bool              `json:"shadow_mode_only"`
	MaxBatchSize       int               `json:"max_batch_size"`
	UnavailableReasons map[string]string `json:"unavailable_reasons,omitempty"`
}

// LiveReviewCapabilities constructs the honest capability matrix for the
// typed authenticated Nectere Watch & Repair Port. Setting repairEnabled=false
// advertises read-only shadow observation before conditional repair is enabled.
func LiveReviewCapabilities(version string, repairEnabled bool) ReviewPortCapabilities {
	if strings.TrimSpace(version) == "" {
		version = DefaultReviewPortVersion
	}
	caps := ReviewPortCapabilities{
		Adapter:           "nectere",
		Version:           version,
		ObserveReviews:    true,
		SnapshotReviews:   true,
		ConditionalRepair: repairEnabled,
		LookupByEffectKey: repairEnabled,
		RequiresAuth:      true,
		ShadowModeOnly:    !repairEnabled,
		MaxBatchSize:      defaultReviewMaxBatchSize,
	}
	if !repairEnabled {
		caps.UnavailableReasons = map[string]string{
			"conditional_repair":   "shadow observation mode only; conditional slot repair not yet enabled",
			"lookup_by_effect_key": "shadow observation mode only; repair lookup disabled",
		}
	}
	return caps
}

// LegacyCLIReviewCapabilities reports fail-closed Watch & Repair Port capabilities
// for legacy dag-ctl CLI binaries, kept separate from ExecutorCapabilities.
func LegacyCLIReviewCapabilities(version string) ReviewPortCapabilities {
	if strings.TrimSpace(version) == "" {
		version = DefaultCLIVersion
	}
	return ReviewPortCapabilities{
		Adapter:           "nectere",
		Version:           version,
		ObserveReviews:    false,
		SnapshotReviews:   false,
		ConditionalRepair: false,
		LookupByEffectKey: false,
		RequiresAuth:      true,
		ShadowModeOnly:    false,
		UnavailableReasons: map[string]string{
			"observe_reviews":      "legacy dag-ctl CLI exposes no incremental review watch cursor",
			"snapshot_reviews":     "legacy dag-ctl CLI exposes no typed review slot snapshot",
			"conditional_repair":   "legacy dag-ctl CLI exposes no conditional slot repair endpoint",
			"lookup_by_effect_key": "legacy dag-ctl CLI exposes no repair receipt lookup",
		},
	}
}

// CanObserve reports whether both incremental observation and snapshot recovery are supported.
func (c ReviewPortCapabilities) CanObserve() bool {
	return c.ObserveReviews && c.SnapshotReviews
}

// CanRepair reports whether idempotent conditional slot repair and lookup are supported.
func (c ReviewPortCapabilities) CanRepair() bool {
	return c.ConditionalRepair && c.LookupByEffectKey
}

// ReviewCursor is an opaque ordered sequence cursor returned by ObserveReviews and SnapshotReviews.
type ReviewCursor string

// ParseReviewCursorSeq parses a non-negative sequence cursor. Empty cursor maps to 0.
func ParseReviewCursorSeq(c ReviewCursor) (uint64, error) {
	trimmed := strings.TrimSpace(string(c))
	if trimmed == "" {
		return 0, nil
	}
	seq, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid review cursor %q", c), err)
	}
	return seq, nil
}

// FormatReviewCursorSeq formats a sequence cursor cleanly.
func FormatReviewCursorSeq(seq uint64) ReviewCursor {
	return ReviewCursor(strconv.FormatUint(seq, 10))
}

// ReviewScope identifies the caller-scoped swarm/stage boundary for Watch & Repair Port calls.
type ReviewScope struct {
	Namespace       string `json:"namespace,omitempty"`
	SwarmID         string `json:"swarm_id"`
	TaskName        string `json:"task_name,omitempty"`
	GoalID          string `json:"goal_id,omitempty"`
	ProtocolID      string `json:"protocol_id,omitempty"`
	StageID         string `json:"stage_id,omitempty"`
	CallerPrincipal string `json:"caller_principal,omitempty"`
}

// Validate checks scope bounds and rejects control/traversal tokens or sensitive values.
func (s ReviewScope) Validate() error {
	if strings.TrimSpace(s.SwarmID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "review scope requires non-empty swarm_id")
	}
	fields := []struct {
		name string
		val  string
	}{
		{"namespace", s.Namespace},
		{"swarm_id", s.SwarmID},
		{"task_name", s.TaskName},
		{"goal_id", s.GoalID},
		{"protocol_id", s.ProtocolID},
		{"stage_id", s.StageID},
		{"caller_principal", s.CallerPrincipal},
	}
	for _, f := range fields {
		if err := validatePortToken(f.name, f.val, maxReviewIDBytes); err != nil {
			return err
		}
	}
	return nil
}

// ReviewSubject carries the immutable/bound identity of the artifact or stage under review.
// Payloads never include prompts, source diffs, or private ballot rationales.
type ReviewSubject struct {
	SwarmID           string   `json:"swarm_id"`
	TaskName          string   `json:"task_name,omitempty"`
	GoalID            string   `json:"goal_id,omitempty"`
	ProtocolID        string   `json:"protocol_id,omitempty"`
	StageID           string   `json:"stage_id,omitempty"`
	SubjectDigest     string   `json:"subject_digest,omitempty"`
	ArtifactDigest    string   `json:"artifact_digest,omitempty"`
	TargetDigest      string   `json:"target_digest,omitempty"`
	Generation        uint64   `json:"generation,omitempty"`
	Revision          uint64   `json:"revision,omitempty"`
	DependencyRefs    []string `json:"dependency_refs,omitempty"`
	WorkerModelFamily string   `json:"worker_model_family,omitempty"`
	RequiresWitness   bool     `json:"requires_witness,omitempty"`
	RequiresQuorum    bool     `json:"requires_quorum,omitempty"`
	QuorumRequiredM   int      `json:"quorum_required_m,omitempty"`
	QuorumTotalN      int      `json:"quorum_total_n,omitempty"`
	Settled           bool     `json:"settled,omitempty"`
	StageTerminal     bool     `json:"stage_terminal,omitempty"`
	TerminalOutcome   string   `json:"terminal_outcome,omitempty"`
}

// Validate checks subject identifiers and bounded fields.
func (s ReviewSubject) Validate() error {
	if strings.TrimSpace(s.SwarmID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "review subject requires swarm_id")
	}
	checks := []struct {
		name string
		val  string
	}{
		{"swarm_id", s.SwarmID},
		{"task_name", s.TaskName},
		{"goal_id", s.GoalID},
		{"protocol_id", s.ProtocolID},
		{"stage_id", s.StageID},
		{"subject_digest", s.SubjectDigest},
		{"artifact_digest", s.ArtifactDigest},
		{"target_digest", s.TargetDigest},
		{"worker_model_family", s.WorkerModelFamily},
		{"terminal_outcome", s.TerminalOutcome},
	}
	for _, c := range checks {
		if err := validatePortToken(c.name, c.val, maxReviewIDBytes); err != nil {
			return err
		}
	}
	if len(s.DependencyRefs) > maxReviewDependencies {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "too many dependency_refs in review subject")
	}
	for _, dep := range s.DependencyRefs {
		if err := validatePortToken("dependency_ref", dep, maxReviewIDBytes); err != nil {
			return err
		}
	}
	if s.QuorumRequiredM < 0 || s.QuorumTotalN < 0 || (s.QuorumTotalN > 0 && s.QuorumRequiredM > s.QuorumTotalN) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid quorum bounds in review subject")
	}
	return nil
}

// ReviewSlotRef identifies a specific review obligation slot and its pin constraints.
type ReviewSlotRef struct {
	SlotID                   string `json:"slot_id"`
	Role                     string `json:"role,omitempty"`
	RequiredFamily           string `json:"required_family,omitempty"`
	PinnedReviewer           string `json:"pinned_reviewer,omitempty"`
	GuidedPin                bool   `json:"guided_pin,omitempty"`
	PolicyAllowsSubstitution bool   `json:"policy_allows_substitution,omitempty"`
}

// Validate checks slot reference bounds.
func (s ReviewSlotRef) Validate() error {
	if strings.TrimSpace(s.SlotID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "slot_id is required")
	}
	for _, c := range []struct {
		name string
		val  string
	}{
		{"slot_id", s.SlotID},
		{"role", s.Role},
		{"required_family", s.RequiredFamily},
		{"pinned_reviewer", s.PinnedReviewer},
	} {
		if err := validatePortToken(c.name, c.val, maxReviewIDBytes); err != nil {
			return err
		}
	}
	return nil
}

// ReviewerIdentity identifies a concrete reviewer candidate or assignee without secrets.
type ReviewerIdentity struct {
	MemberName  string `json:"member_name"`
	AgentID     string `json:"agent_id,omitempty"`
	ModelFamily string `json:"model_family,omitempty"`
	Eligible    bool   `json:"eligible"`
	Active      bool   `json:"active"`
}

// BuildBrokerJobStatus classifies build/check job execution states followed without model wakes.
type BuildBrokerJobStatus string

const (
	JobStatusQueued     BuildBrokerJobStatus = "queued"
	JobStatusRunning    BuildBrokerJobStatus = "running"
	JobStatusWaitingDep BuildBrokerJobStatus = "waiting_dependency"
	JobStatusSucceeded  BuildBrokerJobStatus = "succeeded"
	JobStatusFailed     BuildBrokerJobStatus = "failed"
	JobStatusCancelled  BuildBrokerJobStatus = "cancelled"
	JobStatusExpired    BuildBrokerJobStatus = "expired"
	JobStatusLost       BuildBrokerJobStatus = "lost"
	JobStatusUnknown    BuildBrokerJobStatus = "unknown"
)

// BuildBrokerJobRef tracks an active or terminal BuildBroker job associated with a review obligation.
type BuildBrokerJobRef struct {
	JobID         string               `json:"job_id"`
	Queue         string               `json:"queue,omitempty"`
	Status        BuildBrokerJobStatus `json:"status"`
	WorkerID      string               `json:"worker_id,omitempty"`
	EnqueuedAt    time.Time            `json:"enqueued_at"`
	StartedAt     *time.Time           `json:"started_at,omitempty"`
	UpdatedAt     time.Time            `json:"updated_at"`
	CompletedAt   *time.Time           `json:"completed_at,omitempty"`
	Terminal      bool                 `json:"terminal,omitempty"`
	LossConfirmed bool                 `json:"loss_confirmed,omitempty"`
	FailureReason string               `json:"failure_reason,omitempty"`
}

// ReviewAssignmentState describes the lifecycle state of a reviewer assignment.
type ReviewAssignmentState string

const (
	AssignmentAssigned   ReviewAssignmentState = "assigned"
	AssignmentQueued     ReviewAssignmentState = "queued"
	AssignmentRunning    ReviewAssignmentState = "running"
	AssignmentCompleted  ReviewAssignmentState = "completed"
	AssignmentSilent     ReviewAssignmentState = "silent"
	AssignmentReleased   ReviewAssignmentState = "released"
	AssignmentLost       ReviewAssignmentState = "lost"
	AssignmentRevoked    ReviewAssignmentState = "revoked"
	AssignmentSuperseded ReviewAssignmentState = "superseded"
)

// ReviewAssignment records a reviewer lease/assignment bound to a slot and epoch.
type ReviewAssignment struct {
	AssignmentID              string                `json:"assignment_id"`
	Epoch                     uint64                `json:"epoch"`
	Reviewer                  ReviewerIdentity      `json:"reviewer"`
	State                     ReviewAssignmentState `json:"state"`
	AssignedAt                time.Time             `json:"assigned_at"`
	LastHeartbeatAt           *time.Time            `json:"last_heartbeat_at,omitempty"`
	ExecutionID               string                `json:"execution_id,omitempty"`
	Job                       *BuildBrokerJobRef    `json:"job,omitempty"`
	LossConfirmed             bool                  `json:"loss_confirmed,omitempty"`
	ReleaseConfirmed          bool                  `json:"release_confirmed,omitempty"`
	RevocationConfirmed       bool                  `json:"revocation_confirmed,omitempty"`
	ProcessExitedAfterVerdict bool                  `json:"process_exited_after_verdict,omitempty"`
	ReasonRef                 string                `json:"reason_ref,omitempty"`
	SupersedesAssignmentID    string                `json:"supersedes_assignment_id,omitempty"`
}

// VerdictDecision captures committed witness outcomes.
type VerdictDecision string

const (
	VerdictApprove     VerdictDecision = "approve"
	VerdictDissent     VerdictDecision = "dissent"
	VerdictRevoke      VerdictDecision = "revoke"
	VerdictAbstain     VerdictDecision = "abstain"
	VerdictEarlyReject VerdictDecision = "early_reject"
)

// SignatureCheckStatus records local verification of a cryptographic review signature.
type SignatureCheckStatus string

const (
	SignatureUnchecked  SignatureCheckStatus = "unchecked"
	SignatureValid      SignatureCheckStatus = "valid"
	SignatureInvalid    SignatureCheckStatus = "invalid"
	SignatureMissingKey SignatureCheckStatus = "missing_key"
)

// ReviewVerdict represents a witness verdict or repeat attestation bound to a slot & artifact.
type ReviewVerdict struct {
	VerdictID           string               `json:"verdict_id"`
	Decision            VerdictDecision      `json:"decision"`
	Severity            nex.ReviewSeverity   `json:"severity,omitempty"`
	Approve             bool                 `json:"approve"`
	SlotID              string               `json:"slot_id"`
	Epoch               uint64               `json:"epoch"`
	AssignmentID        string               `json:"assignment_id"`
	Reviewer            ReviewerIdentity     `json:"reviewer"`
	ArtifactDigest      string               `json:"artifact_digest,omitempty"`
	ExecutionID         string               `json:"execution_id,omitempty"`
	AttestationID       string               `json:"attestation_id,omitempty"`
	IsRepeatAttestation bool                 `json:"is_repeat_attestation,omitempty"`
	IssuedAt            time.Time            `json:"issued_at"`
	ReasonRef           string               `json:"reason_ref,omitempty"`
	ReasonSummary       string               `json:"reason_summary,omitempty"`
	ReasonCode          string               `json:"reason_code,omitempty"`
	SignedReview        *nex.GradedReview    `json:"signed_review,omitempty"`
	SignerPublicKey     nex.Public           `json:"signer_public_key,omitempty"`
	SignatureStatus     SignatureCheckStatus `json:"signature_status,omitempty"`
}

// ReviewSlotStatus represents the durable state of a pending or settled slot.
type ReviewSlotStatus string

const (
	SlotPending     ReviewSlotStatus = "pending"
	SlotFilled      ReviewSlotStatus = "filled"
	SlotSuperseded  ReviewSlotStatus = "superseded"
	SlotBlocked     ReviewSlotStatus = "blocked"
	SlotDissentHeld ReviewSlotStatus = "dissent_held"
	SlotRevoked     ReviewSlotStatus = "revoked"
	SlotSettled     ReviewSlotStatus = "settled"
)

// ReviewEventKind classifies bounded committed facts emitted on the Watch & Repair Port.
type ReviewEventKind string

const (
	EventExecutionRecorded ReviewEventKind = "execution_recorded"
	EventSlotOpened        ReviewEventKind = "slot_opened"
	EventAssignmentChanged ReviewEventKind = "assignment_changed"
	EventJobProgress       ReviewEventKind = "job_progress"
	EventAttemptLost       ReviewEventKind = "attempt_lost"
	EventAttemptReleased   ReviewEventKind = "attempt_released"
	EventAttemptRevoked    ReviewEventKind = "attempt_revoked"
	EventVerdictRecorded   ReviewEventKind = "verdict_recorded"
	EventRepeatAttestation ReviewEventKind = "repeat_attestation"
	EventDissentRecorded   ReviewEventKind = "dissent_recorded"
	EventVerdictRevoked    ReviewEventKind = "verdict_revoked"
	EventSubjectChanged    ReviewEventKind = "subject_changed"
	EventStageSettled      ReviewEventKind = "stage_settled"
	EventRepairApplied     ReviewEventKind = "repair_applied"
)

// ReviewEvent is one ordered committed observation from Nectere/Nexum.
type ReviewEvent struct {
	SourceID              string             `json:"source_id"`
	Cursor                ReviewCursor       `json:"cursor"`
	Seq                   uint64             `json:"seq"`
	OccurredAt            time.Time          `json:"occurred_at"`
	Kind                  ReviewEventKind    `json:"kind"`
	Scope                 ReviewScope        `json:"scope"`
	Subject               ReviewSubject      `json:"subject"`
	Slot                  ReviewSlotRef      `json:"slot"`
	Epoch                 uint64             `json:"epoch"`
	SlotStatus            ReviewSlotStatus   `json:"slot_status"`
	Assignment            *ReviewAssignment  `json:"assignment,omitempty"`
	Job                   *BuildBrokerJobRef `json:"job,omitempty"`
	Verdict               *ReviewVerdict     `json:"verdict,omitempty"`
	CandidateReplacements []ReviewerIdentity `json:"candidate_replacements,omitempty"`
	ReasonRef             string             `json:"reason_ref,omitempty"`
	ReasonCode            string             `json:"reason_code,omitempty"`
}

// ObserveReviewsResponse holds bounded deduplicated deltas or a gap signal requesting SnapshotReviews.
type ObserveReviewsResponse struct {
	Scope           ReviewScope   `json:"scope"`
	AfterCursor     ReviewCursor  `json:"after_cursor,omitempty"`
	HighWaterCursor ReviewCursor  `json:"high_water_cursor"`
	HighWaterSeq    uint64        `json:"high_water_seq"`
	CursorExpired   bool          `json:"cursor_expired,omitempty"`
	GapDetected     bool          `json:"gap_detected,omitempty"`
	GapReason       string        `json:"gap_reason,omitempty"`
	Truncated       bool          `json:"truncated,omitempty"`
	Events          []ReviewEvent `json:"events,omitempty"`
}

// ReviewSlotProjection summarizes one review slot in a consistent redacted snapshot.
type ReviewSlotProjection struct {
	Subject               ReviewSubject      `json:"subject"`
	Slot                  ReviewSlotRef      `json:"slot"`
	Epoch                 uint64             `json:"epoch"`
	Status                ReviewSlotStatus   `json:"status"`
	CurrentAssignment     *ReviewAssignment  `json:"current_assignment,omitempty"`
	ActiveJob             *BuildBrokerJobRef `json:"active_job,omitempty"`
	SatisfiedVerdicts     []ReviewVerdict    `json:"satisfied_verdicts,omitempty"`
	Dissents              []ReviewVerdict    `json:"dissents,omitempty"`
	Revocations           []ReviewVerdict    `json:"revocations,omitempty"`
	RepeatAttestations    []ReviewVerdict    `json:"repeat_attestations,omitempty"`
	CandidateReplacements []ReviewerIdentity `json:"candidate_replacements,omitempty"`
	KnownExecutions       []string           `json:"known_executions,omitempty"`
	BlockedReason         string             `json:"blocked_reason,omitempty"`
	UpdatedAt             time.Time          `json:"updated_at"`
}

// ReviewSnapshot is a consistent, redacted point-in-time state with an exact high-water cursor.
type ReviewSnapshot struct {
	Schema          string                 `json:"schema"`
	Scope           ReviewScope            `json:"scope"`
	HighWaterCursor ReviewCursor           `json:"high_water_cursor"`
	HighWaterSeq    uint64                 `json:"high_water_seq"`
	CapturedAt      time.Time              `json:"captured_at"`
	Slots           []ReviewSlotProjection `json:"slots,omitempty"`
	Jobs            []BuildBrokerJobRef    `json:"jobs,omitempty"`
	Redacted        bool                   `json:"redacted"`
}

// RepairOutcome classifies the result of RepairPendingSlot or LookupRepair.
type RepairOutcome string

const (
	RepairApplied       RepairOutcome = "applied"
	RepairAlreadyFilled RepairOutcome = "already_filled"
	RepairSuperseded    RepairOutcome = "superseded"
	RepairBlocked       RepairOutcome = "blocked"
	RepairUnknown       RepairOutcome = "unknown"
)

// RepairReason* constants classify why a conditional slot repair is requested,
// matching Nexum AssignmentTransitionReason wire values.
const (
	RepairReasonConfirmedTerminalLoss = "confirmed_terminal_loss"
	RepairReasonExplicitRelease       = "explicit_release"
	RepairReasonAuthorizedRevocation  = "authorized_revocation"
)

// RepairPendingSlotRequest carries an idempotent conditional slot repair request.
// Eventum never chooses a replacement reviewer identity; Nectere selects the
// eligible non-disqualified replacement under its own serialized lock.
type RepairPendingSlotRequest struct {
	EffectKey          string        `json:"effect_key"`
	Scope              ReviewScope   `json:"scope"`
	Subject            ReviewSubject `json:"subject"`
	SubjectDigest      string        `json:"subject_digest,omitempty"`
	Slot               ReviewSlotRef `json:"slot"`
	ExpectedEpoch      uint64        `json:"expected_epoch"`
	ExpectedAssignment string        `json:"expected_assignment"`
	ReasonCode         string        `json:"reason_code,omitempty"`
	ReasonRef          string        `json:"reason_ref"`
	RequestedBy        string        `json:"requested_by,omitempty"`
	RequestedAt        time.Time     `json:"requested_at,omitempty"`
}

// NewRepairPendingSlotRequest builds a canonical conditional slot repair request and
// fills a deterministic EffectKey if effectKey is empty.
func NewRepairPendingSlotRequest(
	effectKey string,
	subject ReviewSubject,
	slot ReviewSlotRef,
	expectedEpoch uint64,
	expectedAssignment string,
	reasonRef string,
) (RepairPendingSlotRequest, error) {
	req := RepairPendingSlotRequest{
		EffectKey:          strings.TrimSpace(effectKey),
		Scope:              ReviewScope{SwarmID: subject.SwarmID, TaskName: subject.TaskName, GoalID: subject.GoalID, ProtocolID: subject.ProtocolID, StageID: subject.StageID},
		Subject:            subject,
		SubjectDigest:      strings.TrimSpace(subject.SubjectDigest),
		Slot:               slot,
		ExpectedEpoch:      expectedEpoch,
		ExpectedAssignment: strings.TrimSpace(expectedAssignment),
		ReasonRef:          strings.TrimSpace(reasonRef),
	}
	if req.EffectKey == "" {
		k, err := ComputeRepairEffectKey(req)
		if err != nil {
			return RepairPendingSlotRequest{}, err
		}
		req.EffectKey = k
	}
	if err := req.Validate(); err != nil {
		return RepairPendingSlotRequest{}, err
	}
	return req, nil
}

// canonicalRepairPayload defines the exact fields included in the repair EffectKey and conflict hash.
type canonicalRepairPayload struct {
	SwarmID            string `json:"swarm_id"`
	TaskName           string `json:"task_name,omitempty"`
	ProtocolID         string `json:"protocol_id,omitempty"`
	StageID            string `json:"stage_id,omitempty"`
	SubjectDigest      string `json:"subject_digest,omitempty"`
	ArtifactDigest     string `json:"artifact_digest,omitempty"`
	Generation         uint64 `json:"generation,omitempty"`
	Revision           uint64 `json:"revision,omitempty"`
	SlotID             string `json:"slot_id"`
	ExpectedEpoch      uint64 `json:"expected_epoch"`
	ExpectedAssignment string `json:"expected_assignment"`
	ReasonCode         string `json:"reason_code,omitempty"`
	ReasonRef          string `json:"reason_ref"`
}

// CanonicalDigest returns the deterministic SHA-256 digest of the canonical repair intent.
// Reusing the same EffectKey with a different CanonicalDigest MUST be rejected as a conflict.
func (r RepairPendingSlotRequest) CanonicalDigest() (string, error) {
	subjectDigest := strings.TrimSpace(r.SubjectDigest)
	if subjectDigest == "" {
		subjectDigest = strings.TrimSpace(r.Subject.SubjectDigest)
	}
	p := canonicalRepairPayload{
		SwarmID:            strings.TrimSpace(r.Subject.SwarmID),
		TaskName:           strings.TrimSpace(r.Subject.TaskName),
		ProtocolID:         strings.TrimSpace(r.Subject.ProtocolID),
		StageID:            strings.TrimSpace(r.Subject.StageID),
		SubjectDigest:      subjectDigest,
		ArtifactDigest:     strings.TrimSpace(r.Subject.ArtifactDigest),
		Generation:         r.Subject.Generation,
		Revision:           r.Subject.Revision,
		SlotID:             strings.TrimSpace(r.Slot.SlotID),
		ExpectedEpoch:      r.ExpectedEpoch,
		ExpectedAssignment: strings.TrimSpace(r.ExpectedAssignment),
		ReasonCode:         strings.TrimSpace(r.ReasonCode),
		ReasonRef:          strings.TrimSpace(r.ReasonRef),
	}
	raw, err := contract.CanonicalizeValue(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ComputeRepairEffectKey computes a deterministic, collision-resistant key for the repair request.
func ComputeRepairEffectKey(req RepairPendingSlotRequest) (string, error) {
	dig, err := req.CanonicalDigest()
	if err != nil {
		return "", err
	}
	return "rr_" + dig[:48], nil
}

// Validate checks request bounds, safe tokens, mandatory CAS preconditions, and non-empty required fields.
func (r RepairPendingSlotRequest) Validate() error {
	if err := validatePortToken("effect_key", r.EffectKey, maxReviewIDBytes); err != nil {
		return err
	}
	if strings.TrimSpace(r.EffectKey) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "effect_key is required")
	}
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if err := r.Subject.Validate(); err != nil {
		return err
	}
	if r.Scope.SwarmID != r.Subject.SwarmID {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scope.swarm_id must match subject.swarm_id")
	}
	if err := validatePortToken("subject_digest", r.SubjectDigest, maxReviewIDBytes); err != nil {
		return err
	}
	if strings.TrimSpace(r.SubjectDigest) != "" && strings.TrimSpace(r.Subject.SubjectDigest) != "" &&
		strings.TrimSpace(r.SubjectDigest) != strings.TrimSpace(r.Subject.SubjectDigest) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "subject_digest must match subject.subject_digest")
	}
	if err := r.Slot.Validate(); err != nil {
		return err
	}
	if r.ExpectedEpoch == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPreconditionRequired, "expected_epoch must be > 0")
	}
	if strings.TrimSpace(r.ExpectedAssignment) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPreconditionRequired, "expected_assignment is required")
	}
	if err := validatePortToken("expected_assignment", r.ExpectedAssignment, maxReviewIDBytes); err != nil {
		return err
	}
	if err := validatePortToken("reason_code", r.ReasonCode, maxReviewIDBytes); err != nil {
		return err
	}
	if err := validateReasonRef("reason_ref", r.ReasonRef); err != nil {
		return err
	}
	if strings.TrimSpace(r.ReasonRef) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "reason_ref is required")
	}
	if err := validatePortToken("requested_by", r.RequestedBy, maxReviewIDBytes); err != nil {
		return err
	}
	return nil
}

// RepairPendingSlotResult holds the destination state after RepairPendingSlot.
type RepairPendingSlotResult struct {
	EffectKey       string           `json:"effect_key"`
	CanonicalDigest string           `json:"canonical_digest"`
	Outcome         RepairOutcome    `json:"outcome"`
	SlotStatus      ReviewSlotStatus `json:"slot_status,omitempty"`
	Epoch           uint64           `json:"epoch,omitempty"`
	AssignmentID    string           `json:"assignment_id,omitempty"`
	ReviewerID      string           `json:"reviewer_id,omitempty"`
	ReceiptDigest   string           `json:"receipt_digest,omitempty"`
	BlockedReason   string           `json:"blocked_reason,omitempty"`
	ReasonRef       string           `json:"reason_ref,omitempty"`
	RecordedAt      time.Time        `json:"recorded_at"`
}

// RepairLookupResult returns stored repair state for an EffectKey.
type RepairLookupResult struct {
	Found           bool                     `json:"found"`
	EffectKey       string                   `json:"effect_key"`
	CanonicalDigest string                   `json:"canonical_digest,omitempty"`
	Result          *RepairPendingSlotResult `json:"result,omitempty"`
}

// ReviewPort is the typed, authenticated Watch & Repair boundary between Eventum and Nectere/Nexum.
type ReviewPort interface {
	ReviewCapabilities(ctx context.Context) (ReviewPortCapabilities, error)
	ObserveReviews(ctx context.Context, scope ReviewScope, afterCursor ReviewCursor) (ObserveReviewsResponse, error)
	SnapshotReviews(ctx context.Context, scope ReviewScope) (ReviewSnapshot, error)
	RepairPendingSlot(ctx context.Context, req RepairPendingSlotRequest) (RepairPendingSlotResult, error)
	LookupRepair(ctx context.Context, scope ReviewScope, effectKey string, expectedCanonicalDigest string) (RepairLookupResult, error)
}

func validatePortToken(field, val string, maxBytes int) error {
	if val == "" {
		return nil
	}
	if !utf8.ValidString(val) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, fmt.Sprintf("%s contains invalid UTF-8", field))
	}
	if len(val) > maxBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("%s exceeds %d bytes", field, maxBytes))
	}
	if containsControlOrTraversal(val) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("%s contains control or traversal characters", field))
	}
	return nil
}

func validateReasonRef(field, val string) error {
	if err := validatePortToken(field, val, maxReviewReasonBytes); err != nil {
		return err
	}
	lower := strings.ToLower(val)
	for _, banned := range []string{"bearer ", "prompt:", "sealed_ballot", "private_rationale", "secret="} {
		if strings.Contains(lower, banned) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening,
				fmt.Sprintf("%s must be a bounded reference without sensitive payload markers (%q)", field, banned))
		}
	}
	return nil
}

// ValidateSnapshotRedacted enforces zero sensitive payload leakage on snapshots and events.
func ValidateSnapshotRedacted(snap ReviewSnapshot) error {
	if err := snap.Scope.Validate(); err != nil {
		return err
	}
	for _, slot := range snap.Slots {
		if err := slot.Subject.Validate(); err != nil {
			return err
		}
		if err := slot.Slot.Validate(); err != nil {
			return err
		}
		if slot.CurrentAssignment != nil {
			if err := validateReasonRef("assignment.reason_ref", slot.CurrentAssignment.ReasonRef); err != nil {
				return err
			}
		}
		for _, v := range slot.SatisfiedVerdicts {
			if err := validateReasonRef("verdict.reason_ref", v.ReasonRef); err != nil {
				return err
			}
		}
		for _, v := range slot.Dissents {
			if err := validateReasonRef("dissent.reason_ref", v.ReasonRef); err != nil {
				return err
			}
		}
	}
	return nil
}

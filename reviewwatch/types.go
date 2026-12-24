// Package reviewwatch implements Eventum's durable, evidence-driven Review
// Obligation Observer and Reconciler (catena-incremental-execution.md §§4-5).
//
// It consumes bounded committed review observations and redacted snapshots from
// Nectere's Watch & Repair Port, follows active BuildBroker/queued work without
// model wakes, enforces bounded deduplicated probing on silence (never swapping
// reviewers on elapsed time alone), persists repair intents + stable effect
// keys before conditional slot repairs, recovers ambiguous replies via
// LookupRepair, and preserves safety holds on dissent, revocation, and invalid
// cryptographic signatures.
package reviewwatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/nexum/v3/nex"
)

// ObligationState identifies the durable lifecycle state of a review slot obligation.
type ObligationState string

const (
	StateNoOpUnwitnessed ObligationState = "noop_unwitnessed"
	StateNoOpTerminal    ObligationState = "noop_terminal"
	StateFollowJob       ObligationState = "follow_job"
	StateProbeScheduled  ObligationState = "probe_scheduled"
	StateNeedsAttention  ObligationState = "needs_attention"
	StateRepairPending   ObligationState = "repair_pending"
	StateSafetyHold      ObligationState = "safety_hold"
	StateSuperseded      ObligationState = "superseded"
	StateIncidentOpened  ObligationState = "incident_opened"
)

// RepairIntentStatus tracks two-store durability across Nectere repair calls.
type RepairIntentStatus string

const (
	IntentPrepared    RepairIntentStatus = "intent_prepared"
	IntentSentUnknown RepairIntentStatus = "intent_sent_unknown"
	IntentResolved    RepairIntentStatus = "intent_resolved"
	IntentSuperseded  RepairIntentStatus = "superseded"
)

const (
	defaultProbeInitialInterval = 30 * time.Second
	defaultProbeMaxCount        = 3
	defaultBackoffMultiplier    = 2
)

// Config configures a Reconciler instance.
type Config struct {
	Clock                  contract.Clock
	Store                  Store
	Port                   nectere.ReviewPort
	ProbeInitialInterval   time.Duration
	MaxProbesPerAssignment int
	BackoffMultiplier      int
	PinnedKeys             map[string]nex.Public
	SignedReviewPolicy     *nex.GradedReviewPolicy

	// ProbeHook is invoked at most once per deduplicated (slot, epoch, assignment, probeIdx).
	ProbeHook func(ctx context.Context, ob ReviewObligation, probeID string) error
	// WakeHook is invoked only when a model review wake is authorized; queued/running BuildBroker jobs must produce 0 calls.
	WakeHook func(ctx context.Context, ob ReviewObligation) error
}

func (c *Config) normalize() {
	if c.Clock == nil {
		c.Clock = contract.SystemClock{}
	}
	if c.ProbeInitialInterval <= 0 {
		c.ProbeInitialInterval = defaultProbeInitialInterval
	}
	if c.MaxProbesPerAssignment <= 0 {
		c.MaxProbesPerAssignment = defaultProbeMaxCount
	}
	if c.BackoffMultiplier < 1 {
		c.BackoffMultiplier = defaultBackoffMultiplier
	}
}

// SlotKey computes the stable canonical key for an obligation slot across artifact revisions and epochs.
func SlotKey(subj nectere.ReviewSubject, slot nectere.ReviewSlotRef) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s",
		subj.SwarmID, subj.TaskName, subj.ProtocolID, subj.StageID, slot.SlotID)
}

// ScopeKey computes the durable cursor storage key for a ReviewScope.
func ScopeKey(scope nectere.ReviewScope) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s",
		scope.Namespace, scope.SwarmID, scope.TaskName, scope.ProtocolID, scope.StageID)
}

// SignatureCheckRecord captures the result of verifying a review verdict signature locally.
type SignatureCheckRecord struct {
	VerdictID      string                       `json:"verdict_id"`
	ReviewerID     string                       `json:"reviewer_id"`
	ArtifactDigest string                       `json:"artifact_digest,omitempty"`
	Status         nectere.SignatureCheckStatus `json:"status"`
	Detail         string                       `json:"detail,omitempty"`
	CheckedAt      time.Time                    `json:"checked_at"`
}

// IncidentRecord captures post-settlement dissent or custody anomalies preserved without rewriting settled history.
type IncidentRecord struct {
	IncidentID     string    `json:"incident_id"`
	Kind           string    `json:"kind"`
	ReviewerID     string    `json:"reviewer_id,omitempty"`
	ArtifactDigest string    `json:"artifact_digest,omitempty"`
	ReasonRef      string    `json:"reason_ref,omitempty"`
	Detail         string    `json:"detail"`
	RecordedAt     time.Time `json:"recorded_at"`
}

// RepairIntent persists intent + deterministic EffectKey BEFORE crossing to Nectere RepairPendingSlot.
type RepairIntent struct {
	EffectKey       string                           `json:"effect_key"`
	CanonicalDigest string                           `json:"canonical_digest"`
	SlotKey         string                           `json:"slot_key"`
	SwarmID         string                           `json:"swarm_id"`
	Request         nectere.RepairPendingSlotRequest `json:"request"`
	Status          RepairIntentStatus               `json:"status"`
	Outcome         nectere.RepairOutcome            `json:"outcome,omitempty"`
	Result          *nectere.RepairPendingSlotResult `json:"result,omitempty"`
	AttemptCount    int                              `json:"attempt_count"`
	ShadowOnly      bool                             `json:"shadow_only,omitempty"`
	CreatedAt       time.Time                        `json:"created_at"`
	UpdatedAt       time.Time                        `json:"updated_at"`
}

// DecisionRecord explains a single reconciliation decision for an obligation.
type DecisionRecord struct {
	SlotKey        string                `json:"slot_key"`
	Action         string                `json:"action"`
	State          ObligationState       `json:"state"`
	ReasonCode     contract.ReasonCode   `json:"reason_code,omitempty"`
	Explanation    string                `json:"explanation"`
	NeedsAttention bool                  `json:"needs_attention"`
	ModelWake      bool                  `json:"model_wake"`
	EffectKey      string                `json:"effect_key,omitempty"`
	RepairOutcome  nectere.RepairOutcome `json:"repair_outcome,omitempty"`
	EvaluatedAt    time.Time             `json:"evaluated_at"`
}

// ReviewObligation holds the complete durable state for one logical review slot.
type ReviewObligation struct {
	SlotKey               string                     `json:"slot_key"`
	Scope                 nectere.ReviewScope        `json:"scope"`
	Subject               nectere.ReviewSubject      `json:"subject"`
	Slot                  nectere.ReviewSlotRef      `json:"slot"`
	Epoch                 uint64                     `json:"epoch"`
	State                 ObligationState            `json:"state"`
	CurrentAssignment     *nectere.ReviewAssignment  `json:"current_assignment,omitempty"`
	ActiveJob             *nectere.BuildBrokerJobRef `json:"active_job,omitempty"`
	CandidateReplacements []nectere.ReviewerIdentity `json:"candidate_replacements,omitempty"`

	// Evidence separated strictly per catena P1 qualification rules:
	ActualExecutionIDs  []string                `json:"actual_execution_ids,omitempty"`
	Verdicts            []nectere.ReviewVerdict `json:"verdicts,omitempty"`
	HistoricalVerdicts  []nectere.ReviewVerdict `json:"historical_verdicts,omitempty"`
	RepeatAttestations  []nectere.ReviewVerdict `json:"repeat_attestations,omitempty"`
	Revocations         []nectere.ReviewVerdict `json:"revocations,omitempty"`
	FencedStaleVerdicts []nectere.ReviewVerdict `json:"fenced_stale_verdicts,omitempty"`
	SignatureChecks     []SignatureCheckRecord  `json:"signature_checks,omitempty"`
	Incidents           []IncidentRecord        `json:"incidents,omitempty"`

	// Persisted bounded probe state & negative outcome retention across restarts:
	ProbedAssignmentID   string          `json:"probed_assignment_id,omitempty"`
	ProbeCount           int             `json:"probe_count"`
	LastProbeAt          *time.Time      `json:"last_probe_at,omitempty"`
	NextProbeAt          *time.Time      `json:"next_probe_at,omitempty"`
	SentProbeIDs         []string        `json:"sent_probe_ids,omitempty"`
	LastProgressAt       *time.Time      `json:"last_progress_at,omitempty"`
	BlockedReason        string          `json:"blocked_reason,omitempty"`
	PriorRejectionReason string          `json:"prior_rejection_reason,omitempty"`
	SafetyHoldReason     string          `json:"safety_hold_reason,omitempty"`
	PendingEffectKey     string          `json:"pending_effect_key,omitempty"`
	SupersededCount      int             `json:"superseded_count"`
	RepairCount          int             `json:"repair_count"`
	LastDecision         *DecisionRecord `json:"last_decision,omitempty"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

// OperatorAttentionRow is the bounded single-row-per-condition projection defined in §4.
// It carries zero prompts, secrets, or private ballot payloads.
type OperatorAttentionRow struct {
	SwarmID              string                     `json:"swarm_id"`
	TaskName             string                     `json:"task_name"`
	StageID              string                     `json:"stage_id,omitempty"`
	SlotID               string                     `json:"slot_id"`
	Epoch                uint64                     `json:"epoch"`
	State                ObligationState            `json:"state"`
	ExpectedSubject      nectere.ReviewSubject      `json:"expected_subject"`
	Pins                 OperatorPinSummary         `json:"pins"`
	SatisfiedSlots       []string                   `json:"satisfied_slots,omitempty"`
	BlockedReason        string                     `json:"blocked_reason"`
	LastProgressAt       *time.Time                 `json:"last_progress_at,omitempty"`
	ActiveJob            *nectere.BuildBrokerJobRef `json:"active_job,omitempty"`
	NextSafeAction       string                     `json:"next_safe_action"`
	PriorRejectionReason string                     `json:"prior_rejection_reason,omitempty"`
}

// OperatorPinSummary surfaces pinned slot constraints concisely.
type OperatorPinSummary struct {
	RequiredFamily string `json:"required_family,omitempty"`
	PinnedReviewer string `json:"pinned_reviewer,omitempty"`
	GuidedPin      bool   `json:"guided_pin,omitempty"`
}

// ReconcileReport summarizes one ReconcileScope pass or ReplayEvents run.
type ReconcileReport struct {
	Scope                  nectere.ReviewScope    `json:"scope"`
	SnapshotUsed           bool                   `json:"snapshot_used,omitempty"`
	EventsConsumed         int                    `json:"events_consumed"`
	DeduplicatedEvents     int                    `json:"deduplicated_events"`
	ActualExecutions       int                    `json:"actual_executions"`
	DistinctReviews        int                    `json:"distinct_reviews"`
	RepeatAttestations     int                    `json:"repeat_attestations"`
	FencedStaleVerdicts    int                    `json:"fenced_stale_verdicts"`
	SignatureChecksTotal   int                    `json:"signature_checks_total"`
	SignatureChecksValid   int                    `json:"signature_checks_valid"`
	SignatureChecksInvalid int                    `json:"signature_checks_invalid"`
	ModelWakes             int                    `json:"model_wakes"`
	ProbesSent             int                    `json:"probes_sent"`
	RepairsAttempted       int                    `json:"repairs_attempted"`
	RepairsApplied         int                    `json:"repairs_applied"`
	ShadowRecommendations  int                    `json:"shadow_recommendations,omitempty"`
	Decisions              []DecisionRecord       `json:"decisions,omitempty"`
	AttentionRows          []OperatorAttentionRow `json:"attention_rows,omitempty"`
	Obligations            []ReviewObligation     `json:"obligations,omitempty"`
	EvaluatedAt            time.Time              `json:"evaluated_at"`
}

func computeProbeID(slotKey string, epoch uint64, assignmentID string, probeNum int) string {
	raw := fmt.Sprintf("%s|%d|%s|%d", slotKey, epoch, assignmentID, probeNum)
	sum := sha256.Sum256([]byte(raw))
	return "prb_" + hex.EncodeToString(sum[:16])
}

func computeEventDigest(ev nectere.ReviewEvent) string {
	raw, err := contract.CanonicalizeValue(map[string]any{
		"source_id":   ev.SourceID,
		"cursor":      string(ev.Cursor),
		"seq":         ev.Seq,
		"kind":        string(ev.Kind),
		"swarm_id":    ev.Subject.SwarmID,
		"task_name":   ev.Subject.TaskName,
		"stage_id":    ev.Subject.StageID,
		"artifact":    ev.Subject.ArtifactDigest,
		"generation":  ev.Subject.Generation,
		"slot_id":     ev.Slot.SlotID,
		"epoch":       ev.Epoch,
		"reason_ref":  ev.ReasonRef,
		"reason_code": ev.ReasonCode,
	})
	if err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%s:%s", ev.SourceID, ev.Cursor, ev.Seq, ev.Kind, ev.Slot.SlotID)))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

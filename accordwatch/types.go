// Package accordwatch implements Eventum's standalone, pure, deterministic
// state machine for Accord quorum liveness in the Eventumd Supervisor.
//
// Zero LLM calls, zero free-text parsing or emission, zero I/O, and zero
// wall-clock calls occur inside Reduce. All decisions carry deterministic
// SHA-256 EffectKeys and compare-and-swap (Generation, Epoch) fences.
package accordwatch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Phase identifies the lifecycle phase of an Accord gate.
type Phase string

const (
	PhaseProposalOpen   Phase = "proposal_open"
	PhaseVotingOpen     Phase = "voting_open"
	PhaseReadyToResolve Phase = "ready_to_resolve"
	PhaseResolved       Phase = "resolved"
	PhaseAborted        Phase = "aborted"
	PhaseExpired        Phase = "expired"
	PhaseClosed         Phase = "closed"
)

// IsOpen reports whether the Accord phase is an active open phase monitored
// by accordwatch.
func (p Phase) IsOpen() bool {
	return p == PhaseProposalOpen || p == PhaseVotingOpen || p == PhaseReadyToResolve
}

// Action identifies the deterministic supervisor decision emitted by Reduce.
type Action string

const (
	ActionNoop              Action = "noop"
	ActionProbeVoter        Action = "probe_voter"
	ActionEscalateAttention Action = "escalate_attention"
	ActionDeadLetterLatch   Action = "dead_letter_latch"
)

// ReasonCode is a strictly typed enum code explaining a Decision.
// Zero arbitrary free-text is permitted.
type ReasonCode string

const (
	ReasonNone                 ReasonCode = ""
	ReasonNotOpen              ReasonCode = "accord_not_open"
	ReasonStaleCAS             ReasonCode = "stale_cas"
	ReasonWithinWindow         ReasonCode = "within_window"
	ReasonCooldownActive       ReasonCode = "cooldown_active"
	ReasonDeadLetterLatched    ReasonCode = "dead_letter_latched"
	ReasonAccordVoterIncapable ReasonCode = "accord_voter_incapable"
	ReasonAccordQuorumStalled  ReasonCode = "accord_quorum_stalled"
)

const (
	// DefaultProposalIdleThresholdSec is the idle threshold for proposal_open (>180s).
	DefaultProposalIdleThresholdSec int64 = 180
	// DefaultMissingBallotThresholdSec is the idle threshold for voting_open (>300s).
	DefaultMissingBallotThresholdSec int64 = 300
	// DefaultUnresolvedQuorumThresholdSec is the idle threshold for ready_to_resolve (>60s).
	DefaultUnresolvedQuorumThresholdSec int64 = 60

	// DefaultMaxProbes bounds local probe_voter attempts to 2 before escalation.
	DefaultMaxProbes = 2
	// DefaultMaxAttempts bounds total repair/escalation attempts to 3 before dead_letter_latch.
	DefaultMaxAttempts = 3

	// DefaultBackoffFirstSec is the cooldown after attempt 1 (60s).
	DefaultBackoffFirstSec int64 = 60
	// DefaultBackoffSecondSec is the cooldown after attempt 2 (180s).
	DefaultBackoffSecondSec int64 = 180
	// DefaultBackoffThirdSec is the cooldown after escalation / attempt 3 (600s).
	DefaultBackoffThirdSec int64 = 600
)

// PolicyConfig parameterizes thresholds and bounds while keeping Reduce pure.
type PolicyConfig struct {
	ProposalIdleThresholdSec     int64 `json:"proposal_idle_threshold_sec"`
	MissingBallotThresholdSec    int64 `json:"missing_ballot_threshold_sec"`
	UnresolvedQuorumThresholdSec int64 `json:"unresolved_quorum_threshold_sec"`
	MaxProbes                    int   `json:"max_probes"`
	MaxAttempts                  int   `json:"max_attempts"`
	BackoffFirstSec              int64 `json:"backoff_first_sec"`
	BackoffSecondSec             int64 `json:"backoff_second_sec"`
	BackoffThirdSec              int64 `json:"backoff_third_sec"`
}

// DefaultPolicyConfig returns the canonical Eventumd Supervisor Phase 1 thresholds.
func DefaultPolicyConfig() PolicyConfig {
	return PolicyConfig{
		ProposalIdleThresholdSec:     DefaultProposalIdleThresholdSec,
		MissingBallotThresholdSec:    DefaultMissingBallotThresholdSec,
		UnresolvedQuorumThresholdSec: DefaultUnresolvedQuorumThresholdSec,
		MaxProbes:                    DefaultMaxProbes,
		MaxAttempts:                  DefaultMaxAttempts,
		BackoffFirstSec:              DefaultBackoffFirstSec,
		BackoffSecondSec:             DefaultBackoffSecondSec,
		BackoffThirdSec:              DefaultBackoffThirdSec,
	}
}

func (c PolicyConfig) normalized() PolicyConfig {
	def := DefaultPolicyConfig()
	if c.ProposalIdleThresholdSec <= 0 {
		c.ProposalIdleThresholdSec = def.ProposalIdleThresholdSec
	}
	if c.MissingBallotThresholdSec <= 0 {
		c.MissingBallotThresholdSec = def.MissingBallotThresholdSec
	}
	if c.UnresolvedQuorumThresholdSec <= 0 {
		c.UnresolvedQuorumThresholdSec = def.UnresolvedQuorumThresholdSec
	}
	if c.MaxProbes <= 0 {
		c.MaxProbes = def.MaxProbes
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = def.MaxAttempts
	}
	if c.BackoffFirstSec <= 0 {
		c.BackoffFirstSec = def.BackoffFirstSec
	}
	if c.BackoffSecondSec <= 0 {
		c.BackoffSecondSec = def.BackoffSecondSec
	}
	if c.BackoffThirdSec <= 0 {
		c.BackoffThirdSec = def.BackoffThirdSec
	}
	return c
}

// VoterSnapshot is a strictly redacted metadata view of a single named Accord voter.
type VoterSnapshot struct {
	MemberID      string `json:"member_id"`
	IsRemote      bool   `json:"is_remote"`
	AccordCapable bool   `json:"accord_capable"`
	HasProposed   bool   `json:"has_proposed"`
	HasVoted      bool   `json:"has_voted"`
}

// Input is the pure, self-contained observation fed to Reduce.
type Input struct {
	SwarmID          string          `json:"swarm_id"`
	GateID           string          `json:"gate_id"`
	Phase            Phase           `json:"phase"`
	Generation       uint64          `json:"generation"`
	Epoch            uint64          `json:"epoch"`
	NowUnix          int64           `json:"now_unix"`
	PhaseOpenedUnix  int64           `json:"phase_opened_unix"`
	LastActivityUnix int64           `json:"last_activity_unix"`
	QuorumRequired   int             `json:"quorum_required"`
	BallotsCast      int             `json:"ballots_cast"`
	Voters           []VoterSnapshot `json:"voters,omitempty"`
}

// State is the durable per-Accord obligation state persisted between Reduce ticks.
type State struct {
	SwarmID        string     `json:"swarm_id"`
	GateID         string     `json:"gate_id"`
	Phase          Phase      `json:"phase"`
	Generation     uint64     `json:"generation"`
	Epoch          uint64     `json:"epoch"`
	ProbeCount     int        `json:"probe_count"`
	AttemptCount   int        `json:"attempt_count"`
	Escalated      bool       `json:"escalated"`
	Latched        bool       `json:"latched"`
	NextActionUnix int64      `json:"next_action_unix"`
	LastAction     Action     `json:"last_action,omitempty"`
	LastReason     ReasonCode `json:"last_reason,omitempty"`
	LastEffectKey  string     `json:"last_effect_key,omitempty"`
}

// Decision is the deterministic output of Reduce(State, Input).
type Decision struct {
	Action          Action     `json:"action"`
	Reason          ReasonCode `json:"reason,omitempty"`
	SwarmID         string     `json:"swarm_id"`
	GateID          string     `json:"gate_id"`
	Phase           Phase      `json:"phase"`
	TargetVoterID   string     `json:"target_voter_id,omitempty"`
	IncapableVoters []string   `json:"incapable_voters,omitempty"`
	EffectKey       string     `json:"effect_key,omitempty"`
	CASGeneration   uint64     `json:"cas_generation"`
	CASEpoch        uint64     `json:"cas_epoch"`
	AttemptNumber   int        `json:"attempt_number,omitempty"`
	ProbeNumber     int        `json:"probe_number,omitempty"`
	StuckSeconds    int64      `json:"stuck_seconds,omitempty"`
	NextActionUnix  int64      `json:"next_action_unix,omitempty"`
	NextState       State      `json:"next_state"`
}

// ObligationKey returns the stable canonical key for an Accord obligation.
func ObligationKey(swarmID, gateID string) string {
	return fmt.Sprintf("accord|%s|%s", swarmID, gateID)
}

// ComputeEffectKey derives a deterministic, idempotent SHA-256 EffectKey
// scoped to the Accord identity, CAS (generation, epoch), phase, action,
// reason, target voter, and attempt index.
func ComputeEffectKey(
	swarmID, gateID string,
	generation, epoch uint64,
	phase Phase,
	action Action,
	reason ReasonCode,
	targetVoter string,
	attempt int,
) string {
	raw := fmt.Sprintf("accordwatch:v1|%s|%s|%d|%d|%s|%s|%s|%s|%d",
		swarmID, gateID, generation, epoch, phase, action, reason, targetVoter, attempt)
	sum := sha256.Sum256([]byte(raw))
	return "aw_" + hex.EncodeToString(sum[:16])
}

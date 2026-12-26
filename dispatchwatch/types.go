// Package dispatchwatch implements Eventum's standalone, pure deterministic
// state machine for task lease liveness in Eventumd Supervisor Phase 1.
//
// Design invariants:
//   - Pure Go stdlib only: zero LLM calls, zero free-text ingestion, zero I/O,
//     and zero wall-clock calls inside Reduce (all timestamps arrive via Input).
//   - Zero-copy value types for State, Input, Policy, and Decision so supervisor
//     adapters can translate port snapshots cleanly without heap aliasing.
//   - Deterministic EffectKey derived from
//     (swarm_id, obligation_id, generation, epoch, action, attempt).
//   - Strict CAS generation/epoch fencing and bounded liveness progression:
//     2x probe_dispatch (exponential backoff) -> escalate_attention ->
//     dead_letter_latch (max 3 attempts total per generation/epoch).
package dispatchwatch

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Phase identifies the lifecycle state of a watched dispatch/lease obligation.
type Phase string

const (
	PhaseHealthy    Phase = "healthy"
	PhaseObserving  Phase = "observing"
	PhaseProbing    Phase = "probing"
	PhaseEscalated  Phase = "escalated"
	PhaseDeadLetter Phase = "dead_letter"
)

// Action identifies the deterministic side effect emitted by Reduce.
type Action string

const (
	ActionNoOp              Action = "noop"
	ActionProbeDispatch     Action = "probe_dispatch"
	ActionEscalateAttention Action = "escalate_attention"
	ActionDeadLetterLatch   Action = "dead_letter_latch"
)

// Reason classifies why liveness intervention is required.
type Reason string

const (
	ReasonNone                Reason = ""
	ReasonDispatchUnmatchable Reason = "dispatch_unmatchable"
	ReasonDispatchPaused      Reason = "dispatch_paused"
	ReasonRemoteLeaseOrphaned Reason = "remote_lease_orphaned"
	ReasonLocalLeaseUnstarted Reason = "local_lease_unstarted"
	ReasonHeldFrontierIdle    Reason = "held_frontier_idle"
)

// Canonical policy defaults matching dispatch_watch.fari.
const (
	DefaultUnmatchableThreshold         = 60 * time.Second
	DefaultPausedThreshold              = 0 * time.Second
	DefaultReconnectHeartbeatGrace      = 30 * time.Second
	DefaultLocalLeaseUnstartedThreshold = 45 * time.Second
	DefaultHeldFrontierIdleThreshold    = 60 * time.Second
	DefaultBaseBackoff                  = 30 * time.Second
	DefaultBackoffMultiplier            = 2
	MaxProbeAttempts                    = 2
	MaxTotalAttempts                    = 3
)

// Policy configures deterministic thresholds and backoff parameters.
// Zero values normalize to package defaults.
type Policy struct {
	UnmatchableThreshold         time.Duration `json:"unmatchable_threshold"`
	PausedThreshold              time.Duration `json:"paused_threshold"`
	ReconnectHeartbeatGrace      time.Duration `json:"reconnect_heartbeat_grace"`
	LocalLeaseUnstartedThreshold time.Duration `json:"local_lease_unstarted_threshold"`
	HeldFrontierIdleThreshold    time.Duration `json:"held_frontier_idle_threshold"`
	BaseBackoff                  time.Duration `json:"base_backoff"`
	BackoffMultiplier            int           `json:"backoff_multiplier"`
}

// DefaultPolicy returns the canonical liveness policy.
func DefaultPolicy() Policy {
	return Policy{
		UnmatchableThreshold:         DefaultUnmatchableThreshold,
		PausedThreshold:              DefaultPausedThreshold,
		ReconnectHeartbeatGrace:      DefaultReconnectHeartbeatGrace,
		LocalLeaseUnstartedThreshold: DefaultLocalLeaseUnstartedThreshold,
		HeldFrontierIdleThreshold:    DefaultHeldFrontierIdleThreshold,
		BaseBackoff:                  DefaultBaseBackoff,
		BackoffMultiplier:            DefaultBackoffMultiplier,
	}
}

func (p Policy) normalized() Policy {
	if p.UnmatchableThreshold <= 0 {
		p.UnmatchableThreshold = DefaultUnmatchableThreshold
	}
	if p.PausedThreshold < 0 {
		p.PausedThreshold = 0
	}
	if p.ReconnectHeartbeatGrace < 0 {
		p.ReconnectHeartbeatGrace = DefaultReconnectHeartbeatGrace
	}
	if p.LocalLeaseUnstartedThreshold <= 0 {
		p.LocalLeaseUnstartedThreshold = DefaultLocalLeaseUnstartedThreshold
	}
	if p.HeldFrontierIdleThreshold <= 0 {
		p.HeldFrontierIdleThreshold = DefaultHeldFrontierIdleThreshold
	}
	if p.BaseBackoff <= 0 {
		p.BaseBackoff = DefaultBaseBackoff
	}
	if p.BackoffMultiplier < 1 {
		p.BackoffMultiplier = DefaultBackoffMultiplier
	}
	return p
}

// State holds the durable, zero-copy value state for one dispatch obligation.
type State struct {
	SwarmID         string    `json:"swarm_id"`
	ObligationID    string    `json:"obligation_id"`
	Generation      uint64    `json:"generation"`
	Epoch           uint64    `json:"epoch"`
	Phase           Phase     `json:"phase"`
	ActiveReason    Reason    `json:"active_reason,omitempty"`
	ConditionSince  time.Time `json:"condition_since,omitempty"`
	ProbeCount      int       `json:"probe_count"`
	AttemptCount    int       `json:"attempt_count"`
	Escalated       bool      `json:"escalated,omitempty"`
	DeadLettered    bool      `json:"dead_lettered,omitempty"`
	LastAction      Action    `json:"last_action,omitempty"`
	LastActionAt    time.Time `json:"last_action_at,omitempty"`
	NextActionAt    time.Time `json:"next_action_at,omitempty"`
	LastEffectKey   string    `json:"last_effect_key,omitempty"`
	LastEvaluatedAt time.Time `json:"last_evaluated_at,omitempty"`
	SupersededCount uint64    `json:"superseded_count,omitempty"`
}

// Input is a self-contained, zero-copy observation fed into Reduce.
// No free-text fields exist; all signals are typed booleans, counters, IDs, and timestamps.
type Input struct {
	SwarmID      string    `json:"swarm_id"`
	ObligationID string    `json:"obligation_id"`
	Generation   uint64    `json:"generation"`
	Epoch        uint64    `json:"epoch"`
	Now          time.Time `json:"now"`

	// Terminal short-circuit when the task/obligation is already complete or cancelled.
	CompletedOrTerminal bool `json:"completed_or_terminal,omitempty"`

	// Condition (a): tag_mismatch / eligible_workers == 0 for >60s.
	TagMismatch     bool `json:"tag_mismatch,omitempty"`
	EligibleWorkers int  `json:"eligible_workers"`

	// Condition (b): paused dispatcher with idle ready frontier.
	DispatcherPaused   bool `json:"dispatcher_paused,omitempty"`
	ReadyFrontierCount int  `json:"ready_frontier_count"`
	ActiveLeases       int  `json:"active_leases"`

	// Condition (c): orphaned remote Comlink lease with no heartbeat after reconnect.
	RemoteComlinkLease bool      `json:"remote_comlink_lease,omitempty"`
	ReconnectedAt      time.Time `json:"reconnected_at,omitempty"`
	LastHeartbeatAt    time.Time `json:"last_heartbeat_at,omitempty"`

	// Condition (d): local leased task whose assignee has not started working.
	LeaseActive   bool      `json:"lease_active,omitempty"`
	MemberWorking bool      `json:"member_working,omitempty"`
	LeasedAt      time.Time `json:"leased_at,omitempty"`

	// Condition (e): frontier idle with ready held tasks waiting on release.
	HeldReadyCount int `json:"held_ready_count,omitempty"`

	// Optional earlier observation timestamp supplied by the adapter (<= Now).
	ConditionObservedAt time.Time `json:"condition_observed_at,omitempty"`
}

// Decision is the pure output of Reduce, including CAS preconditions and next state.
type Decision struct {
	NextState          State     `json:"next_state"`
	Action             Action    `json:"action"`
	Reason             Reason    `json:"reason,omitempty"`
	Attempt            int       `json:"attempt,omitempty"`
	EffectKey          string    `json:"effect_key,omitempty"`
	ExpectedGeneration uint64    `json:"expected_generation"`
	ExpectedEpoch      uint64    `json:"expected_epoch"`
	TargetGeneration   uint64    `json:"target_generation"`
	TargetEpoch        uint64    `json:"target_epoch"`
	NextWakeAt         time.Time `json:"next_wake_at,omitempty"`
	Fenced             bool      `json:"fenced,omitempty"`
	Superseded         bool      `json:"superseded,omitempty"`
}

// IsValidPhase reports whether p is a canonical dispatchwatch phase.
func IsValidPhase(p Phase) bool {
	switch p {
	case PhaseHealthy, PhaseObserving, PhaseProbing, PhaseEscalated, PhaseDeadLetter:
		return true
	default:
		return false
	}
}

// IsValidAction reports whether a is a canonical dispatchwatch action.
func IsValidAction(a Action) bool {
	switch a {
	case ActionNoOp, ActionProbeDispatch, ActionEscalateAttention, ActionDeadLetterLatch:
		return true
	default:
		return false
	}
}

// IsValidReason reports whether r is a canonical dispatchwatch reason.
func IsValidReason(r Reason) bool {
	switch r {
	case ReasonNone, ReasonDispatchUnmatchable, ReasonDispatchPaused, ReasonRemoteLeaseOrphaned, ReasonLocalLeaseUnstarted, ReasonHeldFrontierIdle:
		return true
	default:
		return false
	}
}

// CanTransitionPhase reports whether a within-epoch lifecycle transition is permitted.
// Dead-letter is terminal within a (generation, epoch) and can only reset via CAS advancement.
func CanTransitionPhase(from, to Phase) bool {
	if !IsValidPhase(from) || !IsValidPhase(to) {
		return false
	}
	if from == PhaseDeadLetter {
		return to == PhaseDeadLetter
	}
	switch from {
	case PhaseHealthy:
		return to == PhaseHealthy || to == PhaseObserving || to == PhaseProbing || to == PhaseEscalated || to == PhaseDeadLetter
	case PhaseObserving:
		return to == PhaseObserving || to == PhaseHealthy || to == PhaseProbing || to == PhaseEscalated || to == PhaseDeadLetter
	case PhaseProbing:
		return to == PhaseProbing || to == PhaseHealthy || to == PhaseEscalated || to == PhaseDeadLetter
	case PhaseEscalated:
		return to == PhaseEscalated || to == PhaseHealthy || to == PhaseDeadLetter
	default:
		return false
	}
}

// DeriveEffectKey computes the deterministic 64-hex SHA-256 effect key from
// (swarm_id, obligation_id, generation, epoch, action, attempt) using RFC 8785
// canonical JSON array encoding with domain tag "dispatch_effect".
func DeriveEffectKey(swarmID, obligationID string, generation, epoch uint64, action Action, attempt int) string {
	var b strings.Builder
	b.Grow(64 + len(swarmID) + len(obligationID) + len(action))
	b.WriteString(`["dispatch_effect",`)
	writeCanonicalJSONString(&b, swarmID)
	b.WriteByte(',')
	writeCanonicalJSONString(&b, obligationID)
	b.WriteByte(',')
	b.WriteString(strconv.FormatUint(generation, 10))
	b.WriteByte(',')
	b.WriteString(strconv.FormatUint(epoch, 10))
	b.WriteByte(',')
	writeCanonicalJSONString(&b, string(action))
	b.WriteByte(',')
	b.WriteString(strconv.Itoa(attempt))
	b.WriteByte(']')
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func writeCanonicalJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				const hexDigits = "0123456789abcdef"
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0x0f])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

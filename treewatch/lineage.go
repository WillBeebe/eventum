package treewatch

import (
	"slices"
	"sort"
)

// LineageConfig configures thresholds for the Lineage Escalator.
type LineageConfig struct {
	// StallThresholdSec is the strict lower bound (stuck_seconds > StallThresholdSec)
	// before emitting a child_stall_advisory. Defaults to 180 seconds.
	StallThresholdSec int64 `json:"stall_threshold_sec"`
	// AdvisoryCooldownSec is the minimum interval between repeated advisories
	// for the same non-latched child. Defaults to 300 seconds.
	AdvisoryCooldownSec int64 `json:"advisory_cooldown_sec"`
}

func (c LineageConfig) normalized() LineageConfig {
	if c.StallThresholdSec <= 0 {
		c.StallThresholdSec = DefaultStallThresholdSec
	}
	if c.AdvisoryCooldownSec <= 0 {
		c.AdvisoryCooldownSec = DefaultAdvisoryCooldownSec
	}
	return c
}

// LineageEdge represents a parent<->child edge in the swarm lineage graph.
// Only edges with Verified == true and Depth >= 1 are eligible for escalation.
type LineageEdge struct {
	ParentSwarmID string `json:"parent_swarm_id"`
	ChildSwarmID  string `json:"child_swarm_id"`
	Depth         int    `json:"depth"`
	Verified      bool   `json:"verified"`
}

// IsVerifiedChildEdge reports whether e is a valid, verified parent<->child
// edge with depth >= 1 and distinct non-empty endpoints.
func (e LineageEdge) IsVerifiedChildEdge() bool {
	if !e.Verified || e.Depth < 1 {
		return false
	}
	if e.ParentSwarmID == "" || e.ChildSwarmID == "" || e.ParentSwarmID == e.ChildSwarmID {
		return false
	}
	if ValidateOpaqueID(e.ParentSwarmID) != nil || ValidateOpaqueID(e.ChildSwarmID) != nil {
		return false
	}
	return true
}

// ChildObservation is a bounded, zero-free-text observation of a child swarm
// at a caller-supplied timestamp (NowUnixSec in LineageInput).
type ChildObservation struct {
	ChildSwarmID           string `json:"child_swarm_id"`
	ClaimedParentSwarmID   string `json:"claimed_parent_swarm_id,omitempty"`
	Depth                  int    `json:"depth"`
	BoardSeq               uint64 `json:"board_seq"`
	HasUnresolvedAttention bool   `json:"has_unresolved_attention"`
	AttentionSinceUnixSec  int64  `json:"attention_since_unix_sec,omitempty"`
	HasDeadLetter          bool   `json:"has_dead_letter"`
	DeadLetterSinceUnixSec int64  `json:"dead_letter_since_unix_sec,omitempty"`
	CoordinatorWaiting     bool   `json:"coordinator_waiting"`
	OpenObligations        int    `json:"open_obligations"`
	LastProgressUnixSec    int64  `json:"last_progress_unix_sec,omitempty"`
	Terminal               bool   `json:"terminal,omitempty"`
}

// ChildTrackState holds the durable per-child state tracked by Lineage Escalator.
type ChildTrackState struct {
	ChildSwarmID            string `json:"child_swarm_id"`
	DeadLetterLatched       bool   `json:"dead_letter_latched"`
	DeadLetterSinceUnixSec  int64  `json:"dead_letter_since_unix_sec,omitempty"`
	DeadLetterEscalated     bool   `json:"dead_letter_escalated"`
	AttentionSinceUnixSec   int64  `json:"attention_since_unix_sec,omitempty"`
	LastProgressUnixSec     int64  `json:"last_progress_unix_sec,omitempty"`
	LastProgressBoardSeq    uint64 `json:"last_progress_board_seq,omitempty"`
	ProgressInitialized     bool   `json:"progress_initialized,omitempty"`
	LastAdvisoryUnixSec     int64  `json:"last_advisory_unix_sec,omitempty"`
	HasEmittedAdvisory      bool   `json:"has_emitted_advisory,omitempty"`
	AdvisoryCount           uint64 `json:"advisory_count,omitempty"`
	LastObservedBoardSeq    uint64 `json:"last_observed_board_seq,omitempty"`
}

// LineageState is the complete immutable-by-convention state of the Lineage Escalator.
type LineageState struct {
	Config        LineageConfig              `json:"config"`
	VerifiedEdges map[string]LineageEdge     `json:"verified_edges,omitempty"` // keyed by ChildSwarmID
	Children      map[string]ChildTrackState `json:"children,omitempty"`       // keyed by ChildSwarmID
}

// Clone returns a deep copy of LineageState so Reduce never mutates caller state.
func (s LineageState) Clone() LineageState {
	out := LineageState{
		Config:        s.Config.normalized(),
		VerifiedEdges: make(map[string]LineageEdge, len(s.VerifiedEdges)),
		Children:      make(map[string]ChildTrackState, len(s.Children)),
	}
	for k, v := range s.VerifiedEdges {
		out.VerifiedEdges[k] = v
	}
	for k, v := range s.Children {
		out.Children[k] = v
	}
	return out
}

// LineageInput is the pure input to ReduceLineage.
type LineageInput struct {
	NowUnixSec   int64              `json:"now_unix_sec"`
	Edges        []LineageEdge      `json:"edges,omitempty"`
	Observations []ChildObservation `json:"observations,omitempty"`
}

// LineageResult is the pure output of ReduceLineage.
type LineageResult struct {
	State   LineageState `json:"state"`
	Effects []Effect     `json:"effects,omitempty"`
}

// ReduceLineage executes one pure deterministic step of the Lineage Escalator.
//
// Invariants:
//   - Reads ONLY verified parent<->child edges (Verified==true, Depth>=1).
//   - Never escalates to an unverified, missing, or unrelated parent.
//   - Rejects any URL in edge or observation identifiers.
//   - Dead-letter state latches on first observation and never silently clears.
//   - Emits at most ONE rate-limited typed child_stall_advisory per stalled child.
//   - Deterministic output order sorted by ChildSwarmID.
func ReduceLineage(state LineageState, in LineageInput) (LineageResult, error) {
	// Validate all IDs upfront (zero URLs) before mutating cloned state.
	for _, e := range in.Edges {
		if e.ParentSwarmID != "" {
			if err := ValidateOpaqueID(e.ParentSwarmID); err != nil {
				return LineageResult{}, err
			}
		}
		if e.ChildSwarmID != "" {
			if err := ValidateOpaqueID(e.ChildSwarmID); err != nil {
				return LineageResult{}, err
			}
		}
	}
	for _, obs := range in.Observations {
		if err := ValidateOpaqueID(obs.ChildSwarmID); err != nil {
			return LineageResult{}, err
		}
		if obs.ClaimedParentSwarmID != "" {
			if err := ValidateOpaqueID(obs.ClaimedParentSwarmID); err != nil {
				return LineageResult{}, err
			}
		}
	}

	next := state.Clone()
	cfg := next.Config

	// Apply edge updates: only verified depth>=1 edges are retained; unverified
	// updates for an existing child revoke verification so escalation stops.
	for _, e := range in.Edges {
		if e.ChildSwarmID == "" {
			continue
		}
		if e.IsVerifiedChildEdge() {
			next.VerifiedEdges[e.ChildSwarmID] = e
		} else {
			delete(next.VerifiedEdges, e.ChildSwarmID)
		}
	}

	// Sort observations deterministically by ChildSwarmID (preserving last if duplicate).
	obsList := slices.Clone(in.Observations)
	sort.SliceStable(obsList, func(i, j int) bool {
		return obsList[i].ChildSwarmID < obsList[j].ChildSwarmID
	})

	var effects []Effect
	now := in.NowUnixSec

	for _, obs := range obsList {
		// Always update child tracking state (including dead-letter latch),
		// even if edge is not currently verified, so latch cannot be lost.
		tr := next.Children[obs.ChildSwarmID]
		tr.ChildSwarmID = obs.ChildSwarmID
		if obs.BoardSeq > tr.LastObservedBoardSeq {
			tr.LastObservedBoardSeq = obs.BoardSeq
		}

		// 1. Dead-letter latches: once seen, DeadLetterLatched stays true.
		if obs.HasDeadLetter {
			if !tr.DeadLetterLatched {
				tr.DeadLetterLatched = true
				if obs.DeadLetterSinceUnixSec > 0 && obs.DeadLetterSinceUnixSec <= now {
					tr.DeadLetterSinceUnixSec = obs.DeadLetterSinceUnixSec
				} else {
					tr.DeadLetterSinceUnixSec = now
				}
			} else if obs.DeadLetterSinceUnixSec > 0 && obs.DeadLetterSinceUnixSec < tr.DeadLetterSinceUnixSec {
				tr.DeadLetterSinceUnixSec = obs.DeadLetterSinceUnixSec
			}
		}

		// 2. Unresolved attention tracking.
		if obs.HasUnresolvedAttention {
			if tr.AttentionSinceUnixSec == 0 {
				if obs.AttentionSinceUnixSec > 0 && obs.AttentionSinceUnixSec <= now {
					tr.AttentionSinceUnixSec = obs.AttentionSinceUnixSec
				} else {
					tr.AttentionSinceUnixSec = now
				}
			} else if obs.AttentionSinceUnixSec > 0 && obs.AttentionSinceUnixSec < tr.AttentionSinceUnixSec {
				tr.AttentionSinceUnixSec = obs.AttentionSinceUnixSec
			}
		} else {
			tr.AttentionSinceUnixSec = 0
		}

		// 3. Progress tracking for waiting coordinator with open obligations.
		if !tr.ProgressInitialized {
			tr.ProgressInitialized = true
			tr.LastProgressBoardSeq = obs.BoardSeq
			if obs.LastProgressUnixSec > 0 && obs.LastProgressUnixSec <= now {
				tr.LastProgressUnixSec = obs.LastProgressUnixSec
			} else {
				tr.LastProgressUnixSec = now
			}
		} else if obs.BoardSeq > tr.LastProgressBoardSeq {
			// Board sequence advanced -> real progress observed.
			tr.LastProgressBoardSeq = obs.BoardSeq
			if obs.LastProgressUnixSec > tr.LastProgressUnixSec && obs.LastProgressUnixSec <= now {
				tr.LastProgressUnixSec = obs.LastProgressUnixSec
			} else {
				tr.LastProgressUnixSec = now
			}
		} else if obs.LastProgressUnixSec > tr.LastProgressUnixSec && obs.LastProgressUnixSec <= now {
			tr.LastProgressUnixSec = obs.LastProgressUnixSec
		}

		// Persist updated tracking state before checking escalation eligibility.
		next.Children[obs.ChildSwarmID] = tr

		// Terminal children do not emit new stall advisories unless dead-letter
		// already latched (dead-letter latches even across terminal transitions).
		if obs.Terminal && !tr.DeadLetterLatched {
			continue
		}

		// Verify parent<->child edge strictly.
		edge, ok := next.VerifiedEdges[obs.ChildSwarmID]
		if !ok || !edge.IsVerifiedChildEdge() {
			continue
		}
		// Depth must be >= 1 in both the verified edge and observation (if supplied).
		if obs.Depth < 1 && obs.Depth != 0 {
			continue
		}
		// If the observation claims a parent, it MUST match the verified edge.
		// Never escalate to an unverified or unrelated parent.
		if obs.ClaimedParentSwarmID != "" && obs.ClaimedParentSwarmID != edge.ParentSwarmID {
			continue
		}

		// Evaluate stall conditions in strict priority order:
		//   1. Latched dead_letter (> 180s) — emits ONCE and latches DeadLetterEscalated.
		//   2. Unresolved attention (> 180s) — rate-limited by AdvisoryCooldownSec.
		//   3. Waiting coordinator with 0 progress on open obligations (> 180s) — rate-limited.
		var (
			emit      bool
			obClass   ObligationClass
			reason    ReasonCode
			stuckSecs int64
			isDL      bool
		)

		if tr.DeadLetterLatched {
			if !tr.DeadLetterEscalated {
				stuck := clampNonNegative(now - tr.DeadLetterSinceUnixSec)
				if stuck > cfg.StallThresholdSec {
					emit = true
					obClass = ObligationClassDeadLetter
					reason = ReasonDeadLetterStall
					stuckSecs = stuck
					isDL = true
				}
			}
		} else if obs.HasUnresolvedAttention && tr.AttentionSinceUnixSec > 0 {
			stuck := clampNonNegative(now - tr.AttentionSinceUnixSec)
			if stuck > cfg.StallThresholdSec && advisoryAllowed(tr, now, cfg.AdvisoryCooldownSec) {
				emit = true
				obClass = ObligationClassAttention
				reason = ReasonUnresolvedAttentionStall
				stuckSecs = stuck
			}
		} else if obs.CoordinatorWaiting && obs.OpenObligations > 0 && obs.BoardSeq <= tr.LastProgressBoardSeq {
			stuck := clampNonNegative(now - tr.LastProgressUnixSec)
			if stuck > cfg.StallThresholdSec && advisoryAllowed(tr, now, cfg.AdvisoryCooldownSec) {
				emit = true
				obClass = ObligationClassOpenObligations
				reason = ReasonCoordinatorZeroProgress
				stuckSecs = stuck
			}
		}

		if !emit {
			continue
		}

		tr.AdvisoryCount++
		tr.HasEmittedAdvisory = true
		tr.LastAdvisoryUnixSec = now
		if isDL {
			tr.DeadLetterEscalated = true
		}
		next.Children[obs.ChildSwarmID] = tr

		boardSeq := tr.LastObservedBoardSeq
		effKey := ChildStallAdvisoryEffectKey(
			edge.ParentSwarmID,
			obs.ChildSwarmID,
			obClass,
			reason,
			boardSeq,
			tr.AdvisoryCount,
		)
		effects = append(effects, Effect{
			EffectKey: effKey,
			Kind:      EffectChildStallAdvisory,
			ChildStallAdvisory: &ChildStallAdvisory{
				ParentSwarmID:   edge.ParentSwarmID,
				ChildSwarmID:    obs.ChildSwarmID,
				ObligationClass: obClass,
				ReasonCode:      reason,
				StuckSeconds:    stuckSecs,
				BoardSeq:        boardSeq,
			},
		})
	}

	return LineageResult{
		State:   next,
		Effects: effects,
	}, nil
}

func advisoryAllowed(tr ChildTrackState, nowUnixSec, cooldownSec int64) bool {
	if !tr.HasEmittedAdvisory {
		return true
	}
	return (nowUnixSec - tr.LastAdvisoryUnixSec) >= cooldownSec
}

func clampNonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

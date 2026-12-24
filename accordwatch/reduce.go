package accordwatch

import "sort"

// Reduce evaluates one Accord observation against prior durable State using
// DefaultPolicyConfig and returns a deterministic Decision (including NextState).
//
// Reduce performs zero I/O, zero wall-clock reads, and zero LLM calls.
func Reduce(state State, in Input) Decision {
	return ReduceWithConfig(state, in, DefaultPolicyConfig())
}

// ReduceWithConfig evaluates one Accord observation using an explicit PolicyConfig.
func ReduceWithConfig(state State, in Input, cfg PolicyConfig) Decision {
	cfg = cfg.normalized()

	// 1. Compare-and-swap (Generation, Epoch) monotonicity fence.
	if isStaleCAS(state, in) {
		return Decision{
			Action:        ActionNoop,
			Reason:        ReasonStaleCAS,
			SwarmID:       in.SwarmID,
			GateID:        in.GateID,
			Phase:         in.Phase,
			CASGeneration: in.Generation,
			CASEpoch:      in.Epoch,
			NextState:     state,
		}
	}

	// 2. Non-open / terminal phases clear active stall tracking and no-op.
	if !in.Phase.IsOpen() {
		next := resetState(in)
		return Decision{
			Action:        ActionNoop,
			Reason:        ReasonNotOpen,
			SwarmID:       in.SwarmID,
			GateID:        in.GateID,
			Phase:         in.Phase,
			CASGeneration: in.Generation,
			CASEpoch:      in.Epoch,
			NextState:     next,
		}
	}

	// 3. Advance state on newer (Generation, Epoch) or phase transition.
	next := state
	if hasCASOrPhaseAdvanced(state, in) {
		next = resetState(in)
	} else {
		next.SwarmID = in.SwarmID
		next.GateID = in.GateID
		next.Phase = in.Phase
		next.Generation = in.Generation
		next.Epoch = in.Epoch
	}

	// 4. Dead-letter latch is terminal for this (Generation, Epoch, Phase).
	if next.Latched {
		return Decision{
			Action:        ActionNoop,
			Reason:        ReasonDeadLetterLatched,
			SwarmID:       in.SwarmID,
			GateID:        in.GateID,
			Phase:         in.Phase,
			CASGeneration: in.Generation,
			CASEpoch:      in.Epoch,
			NextState:     next,
		}
	}

	elapsed := computeElapsedSec(in)

	// 5. Condition (a): Voter lacking Accord capability (accord_capable == false).
	// Never probe an incapable voter; immediately escalate or latch.
	if in.Phase == PhaseProposalOpen || in.Phase == PhaseVotingOpen {
		incapable := collectIncapablePendingVoters(in.Voters)
		if len(incapable) > 0 {
			return decideIncapableVoter(next, in, incapable, elapsed, cfg)
		}
	}

	// 6. Conditions (b), (c), (d): Phase-specific stall windows.
	threshold := stallThresholdSec(in.Phase, cfg)
	if elapsed <= threshold {
		return Decision{
			Action:        ActionNoop,
			Reason:        ReasonWithinWindow,
			SwarmID:       in.SwarmID,
			GateID:        in.GateID,
			Phase:         in.Phase,
			CASGeneration: in.Generation,
			CASEpoch:      in.Epoch,
			StuckSeconds:  elapsed,
			NextState:     next,
		}
	}

	// 7. Cooldown / exponential backoff fence.
	if next.NextActionUnix > 0 && in.NowUnix < next.NextActionUnix {
		return Decision{
			Action:         ActionNoop,
			Reason:         ReasonCooldownActive,
			SwarmID:        in.SwarmID,
			GateID:         in.GateID,
			Phase:          in.Phase,
			CASGeneration:  in.Generation,
			CASEpoch:       in.Epoch,
			StuckSeconds:   elapsed,
			NextActionUnix: next.NextActionUnix,
			NextState:      next,
		}
	}

	// 8. If already escalated or max attempts exhausted, transition to dead_letter_latch.
	if next.Escalated || next.AttemptCount >= cfg.MaxAttempts {
		return emitDeadLetterLatch(next, in, ReasonAccordQuorumStalled, nil, elapsed)
	}

	// 9. Bounded 2x probe_voter for LOCAL capable pending voters ONLY.
	// Never probe remote voters, never probe incapable voters, never probe in ready_to_resolve.
	if (in.Phase == PhaseProposalOpen || in.Phase == PhaseVotingOpen) &&
		next.ProbeCount < cfg.MaxProbes &&
		next.AttemptCount < cfg.MaxAttempts {
		if target := selectLocalProbeTarget(in.Phase, in.Voters); target != "" {
			next.ProbeCount++
			next.AttemptCount++
			next.NextActionUnix = in.NowUnix + backoffSec(next.AttemptCount, false, cfg)
			effKey := ComputeEffectKey(
				in.SwarmID, in.GateID, in.Generation, in.Epoch,
				in.Phase, ActionProbeVoter, ReasonAccordQuorumStalled, target, next.AttemptCount,
			)
			next.LastAction = ActionProbeVoter
			next.LastReason = ReasonAccordQuorumStalled
			next.LastEffectKey = effKey
			return Decision{
				Action:         ActionProbeVoter,
				Reason:         ReasonAccordQuorumStalled,
				SwarmID:        in.SwarmID,
				GateID:         in.GateID,
				Phase:          in.Phase,
				TargetVoterID:  target,
				EffectKey:      effKey,
				CASGeneration:  in.Generation,
				CASEpoch:       in.Epoch,
				AttemptNumber:  next.AttemptCount,
				ProbeNumber:    next.ProbeCount,
				StuckSeconds:   elapsed,
				NextActionUnix: next.NextActionUnix,
				NextState:      next,
			}
		}
	}

	// 10. Escalate attention (probes exhausted, no eligible local voter, or ready_to_resolve).
	return emitEscalateAttention(next, in, ReasonAccordQuorumStalled, nil, elapsed, cfg)
}

func decideIncapableVoter(
	next State,
	in Input,
	incapable []string,
	elapsed int64,
	cfg PolicyConfig,
) Decision {
	if next.NextActionUnix > 0 && in.NowUnix < next.NextActionUnix {
		return Decision{
			Action:          ActionNoop,
			Reason:          ReasonCooldownActive,
			SwarmID:         in.SwarmID,
			GateID:          in.GateID,
			Phase:           in.Phase,
			IncapableVoters: incapable,
			CASGeneration:   in.Generation,
			CASEpoch:        in.Epoch,
			StuckSeconds:    elapsed,
			NextActionUnix:  next.NextActionUnix,
			NextState:       next,
		}
	}
	if next.Escalated || next.AttemptCount >= cfg.MaxAttempts {
		return emitDeadLetterLatch(next, in, ReasonAccordVoterIncapable, incapable, elapsed)
	}
	return emitEscalateAttention(next, in, ReasonAccordVoterIncapable, incapable, elapsed, cfg)
}

func emitEscalateAttention(
	next State,
	in Input,
	reason ReasonCode,
	incapable []string,
	elapsed int64,
	cfg PolicyConfig,
) Decision {
	next.AttemptCount++
	next.Escalated = true
	next.NextActionUnix = in.NowUnix + backoffSec(next.AttemptCount, true, cfg)
	targetKey := ""
	if len(incapable) > 0 {
		targetKey = incapable[0]
	}
	effKey := ComputeEffectKey(
		in.SwarmID, in.GateID, in.Generation, in.Epoch,
		in.Phase, ActionEscalateAttention, reason, targetKey, next.AttemptCount,
	)
	next.LastAction = ActionEscalateAttention
	next.LastReason = reason
	next.LastEffectKey = effKey
	return Decision{
		Action:          ActionEscalateAttention,
		Reason:          reason,
		SwarmID:         in.SwarmID,
		GateID:          in.GateID,
		Phase:           in.Phase,
		IncapableVoters: incapable,
		EffectKey:       effKey,
		CASGeneration:   in.Generation,
		CASEpoch:        in.Epoch,
		AttemptNumber:   next.AttemptCount,
		StuckSeconds:    elapsed,
		NextActionUnix:  next.NextActionUnix,
		NextState:       next,
	}
}

func emitDeadLetterLatch(
	next State,
	in Input,
	reason ReasonCode,
	incapable []string,
	elapsed int64,
) Decision {
	next.Latched = true
	next.NextActionUnix = 0
	targetKey := ""
	if len(incapable) > 0 {
		targetKey = incapable[0]
	}
	latchAttempt := next.AttemptCount + 1
	effKey := ComputeEffectKey(
		in.SwarmID, in.GateID, in.Generation, in.Epoch,
		in.Phase, ActionDeadLetterLatch, reason, targetKey, latchAttempt,
	)
	next.LastAction = ActionDeadLetterLatch
	next.LastReason = reason
	next.LastEffectKey = effKey
	return Decision{
		Action:          ActionDeadLetterLatch,
		Reason:          reason,
		SwarmID:         in.SwarmID,
		GateID:          in.GateID,
		Phase:           in.Phase,
		IncapableVoters: incapable,
		EffectKey:       effKey,
		CASGeneration:   in.Generation,
		CASEpoch:        in.Epoch,
		AttemptNumber:   latchAttempt,
		StuckSeconds:    elapsed,
		NextState:       next,
	}
}

func isStaleCAS(state State, in Input) bool {
	if state.Generation == 0 && state.Epoch == 0 {
		return false
	}
	if in.Generation < state.Generation {
		return true
	}
	return in.Generation == state.Generation && in.Epoch < state.Epoch
}

func hasCASOrPhaseAdvanced(state State, in Input) bool {
	if state.Generation == 0 && state.Epoch == 0 && state.Phase == "" {
		return false
	}
	if in.Generation > state.Generation || in.Epoch > state.Epoch {
		return true
	}
	return state.Phase != "" && in.Phase != state.Phase
}

func resetState(in Input) State {
	return State{
		SwarmID:    in.SwarmID,
		GateID:     in.GateID,
		Phase:      in.Phase,
		Generation: in.Generation,
		Epoch:      in.Epoch,
	}
}

func computeElapsedSec(in Input) int64 {
	ref := in.LastActivityUnix
	if ref <= 0 {
		ref = in.PhaseOpenedUnix
	}
	if ref <= 0 || in.NowUnix <= ref {
		return 0
	}
	return in.NowUnix - ref
}

func stallThresholdSec(phase Phase, cfg PolicyConfig) int64 {
	switch phase {
	case PhaseProposalOpen:
		return cfg.ProposalIdleThresholdSec
	case PhaseVotingOpen:
		return cfg.MissingBallotThresholdSec
	case PhaseReadyToResolve:
		return cfg.UnresolvedQuorumThresholdSec
	default:
		return 0
	}
}

func backoffSec(attempt int, escalated bool, cfg PolicyConfig) int64 {
	if escalated || attempt >= 3 {
		return cfg.BackoffThirdSec
	}
	if attempt <= 1 {
		return cfg.BackoffFirstSec
	}
	return cfg.BackoffSecondSec
}

// collectIncapablePendingVoters returns sorted MemberIDs of named voters that
// lack Accord capability and have not already cast a valid ballot.
func collectIncapablePendingVoters(voters []VoterSnapshot) []string {
	var out []string
	for _, v := range voters {
		if !v.AccordCapable && !v.HasVoted && v.MemberID != "" {
			out = append(out, v.MemberID)
		}
	}
	sort.Strings(out)
	return out
}

// selectLocalProbeTarget chooses the lexicographically smallest MemberID among
// local, Accord-capable voters that still owe a proposal or ballot for the phase.
// Remote and incapable voters are strictly excluded.
func selectLocalProbeTarget(phase Phase, voters []VoterSnapshot) string {
	var best string
	for _, v := range voters {
		if v.IsRemote || !v.AccordCapable || v.MemberID == "" {
			continue
		}
		pending := false
		switch phase {
		case PhaseProposalOpen:
			pending = !v.HasProposed
		case PhaseVotingOpen:
			pending = !v.HasVoted
		}
		if !pending {
			continue
		}
		if best == "" || v.MemberID < best {
			best = v.MemberID
		}
	}
	return best
}

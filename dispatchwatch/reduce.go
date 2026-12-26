package dispatchwatch

import "time"

// Reduce evaluates one deterministic liveness transition using DefaultPolicy().
// It performs zero I/O, zero wall-clock reads, and zero mutations of caller state.
func Reduce(state State, input Input) Decision {
	return ReduceWithPolicy(state, input, DefaultPolicy())
}

// ReduceWithPolicy evaluates one deterministic liveness transition under policy.
func ReduceWithPolicy(state State, input Input, policy Policy) Decision {
	pol := policy.normalized()
	expectedGen := state.Generation
	expectedEpoch := state.Epoch

	// Normalize empty phase on zero-value State.
	if state.Phase == "" {
		state.Phase = PhaseHealthy
	}

	// Reject invalid/missing identity or timestamp without mutating state.
	if input.SwarmID == "" || input.ObligationID == "" || input.Now.IsZero() {
		return fencedDecision(state, expectedGen, expectedEpoch)
	}

	// Fence mismatched obligation identity.
	if state.SwarmID != "" && (state.SwarmID != input.SwarmID || state.ObligationID != input.ObligationID) {
		return fencedDecision(state, expectedGen, expectedEpoch)
	}

	// CAS generation/epoch comparison.
	initialized := state.SwarmID != ""
	if initialized && isStaleCAS(input.Generation, input.Epoch, state.Generation, state.Epoch) {
		return fencedDecision(state, expectedGen, expectedEpoch)
	}

	next := state
	superseded := false
	if !initialized {
		next.SwarmID = input.SwarmID
		next.ObligationID = input.ObligationID
		next.Generation = input.Generation
		next.Epoch = input.Epoch
		expectedGen = input.Generation
		expectedEpoch = input.Epoch
	} else if isNewerCAS(input.Generation, input.Epoch, state.Generation, state.Epoch) {
		// Supersede prior generation/epoch: reset per-epoch liveness counters and dead-letter latch.
		next = State{
			SwarmID:         input.SwarmID,
			ObligationID:    input.ObligationID,
			Generation:      input.Generation,
			Epoch:           input.Epoch,
			Phase:           PhaseHealthy,
			SupersededCount: state.SupersededCount + 1,
		}
		superseded = true
	} else if !state.LastEvaluatedAt.IsZero() && input.Now.Before(state.LastEvaluatedAt) {
		// Monotonic timestamp guard within the same (generation, epoch).
		return fencedDecision(state, expectedGen, expectedEpoch)
	}

	next.LastEvaluatedAt = input.Now

	// Once latched in dead_letter for this (generation, epoch), emit no further actions.
	if next.Phase == PhaseDeadLetter || next.DeadLettered {
		next.Phase = PhaseDeadLetter
		next.DeadLettered = true
		return Decision{
			NextState:          next,
			Action:             ActionNoOp,
			Reason:             next.ActiveReason,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			Superseded:         superseded,
		}
	}

	// Classify active liveness fault condition (strict deterministic priority).
	reason := classifyCondition(input)
	if reason == ReasonNone {
		next.Phase = PhaseHealthy
		next.ActiveReason = ReasonNone
		next.ConditionSince = time.Time{}
		next.NextActionAt = time.Time{}
		return Decision{
			NextState:          next,
			Action:             ActionNoOp,
			Reason:             ReasonNone,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			Superseded:         superseded,
		}
	}

	// Determine condition start timestamp and threshold window.
	condSince := resolveConditionStart(next, input, reason)
	next.ActiveReason = reason
	next.ConditionSince = condSince

	threshold := thresholdForReason(reason, pol)
	if !thresholdSatisfied(reason, input.Now.Sub(condSince), threshold) {
		if next.Phase != PhaseProbing && next.Phase != PhaseEscalated {
			next.Phase = PhaseObserving
		}
		nextWake := condSince.Add(threshold)
		if requiresStrictGreater(reason) {
			nextWake = nextWake.Add(time.Nanosecond)
		}
		if !next.NextActionAt.IsZero() && next.NextActionAt.After(nextWake) {
			nextWake = next.NextActionAt
		}
		return Decision{
			NextState:          next,
			Action:             ActionNoOp,
			Reason:             reason,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			NextWakeAt:         nextWake,
			Superseded:         superseded,
		}
	}

	// Enforce exponential backoff window between actions.
	if !next.LastActionAt.IsZero() && !next.NextActionAt.IsZero() && input.Now.Before(next.NextActionAt) {
		return Decision{
			NextState:          next,
			Action:             ActionNoOp,
			Reason:             reason,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			NextWakeAt:         next.NextActionAt,
			Superseded:         superseded,
		}
	}

	// Bounded progression:
	//   Attempt 1: probe_dispatch (probe 1/2) -> backoff BaseBackoff * 1
	//   Attempt 2: probe_dispatch (probe 2/2) -> backoff BaseBackoff * Mult
	//   Attempt 3: escalate_attention         -> backoff BaseBackoff * Mult^2
	//   Terminal : dead_letter_latch          -> latched for (generation, epoch)
	// Reasons where skipsProbe(reason) is true bypass probe_dispatch and go straight to escalate_attention.
	if !skipsProbe(reason) && next.ProbeCount < MaxProbeAttempts && next.AttemptCount < MaxTotalAttempts {
		next.ProbeCount++
		next.AttemptCount++
		attempt := next.AttemptCount
		effectKey := DeriveEffectKey(next.SwarmID, next.ObligationID, next.Generation, next.Epoch, ActionProbeDispatch, attempt)
		backoff := computeBackoff(pol, attempt)
		nextWake := input.Now.Add(backoff)

		next.Phase = PhaseProbing
		next.LastAction = ActionProbeDispatch
		next.LastActionAt = input.Now
		next.NextActionAt = nextWake
		next.LastEffectKey = effectKey

		return Decision{
			NextState:          next,
			Action:             ActionProbeDispatch,
			Reason:             reason,
			Attempt:            attempt,
			EffectKey:          effectKey,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			NextWakeAt:         nextWake,
			Superseded:         superseded,
		}
	}

	if !next.Escalated && next.AttemptCount < MaxTotalAttempts {
		next.AttemptCount++
		attempt := next.AttemptCount
		effectKey := DeriveEffectKey(next.SwarmID, next.ObligationID, next.Generation, next.Epoch, ActionEscalateAttention, attempt)
		backoff := computeBackoff(pol, attempt)
		nextWake := input.Now.Add(backoff)

		next.Phase = PhaseEscalated
		next.Escalated = true
		next.LastAction = ActionEscalateAttention
		next.LastActionAt = input.Now
		next.NextActionAt = nextWake
		next.LastEffectKey = effectKey

		return Decision{
			NextState:          next,
			Action:             ActionEscalateAttention,
			Reason:             reason,
			Attempt:            attempt,
			EffectKey:          effectKey,
			ExpectedGeneration: expectedGen,
			ExpectedEpoch:      expectedEpoch,
			TargetGeneration:   next.Generation,
			TargetEpoch:        next.Epoch,
			NextWakeAt:         nextWake,
			Superseded:         superseded,
		}
	}

	// All 3 attempts exhausted: latch into dead_letter for this (generation, epoch).
	attempt := next.AttemptCount
	if attempt <= 0 {
		attempt = MaxTotalAttempts
	}
	effectKey := DeriveEffectKey(next.SwarmID, next.ObligationID, next.Generation, next.Epoch, ActionDeadLetterLatch, attempt)

	next.Phase = PhaseDeadLetter
	next.DeadLettered = true
	next.LastAction = ActionDeadLetterLatch
	next.LastActionAt = input.Now
	next.NextActionAt = time.Time{}
	next.LastEffectKey = effectKey

	return Decision{
		NextState:          next,
		Action:             ActionDeadLetterLatch,
		Reason:             reason,
		Attempt:            attempt,
		EffectKey:          effectKey,
		ExpectedGeneration: expectedGen,
		ExpectedEpoch:      expectedEpoch,
		TargetGeneration:   next.Generation,
		TargetEpoch:        next.Epoch,
		Superseded:         superseded,
	}
}

func fencedDecision(state State, expectedGen, expectedEpoch uint64) Decision {
	return Decision{
		NextState:          state,
		Action:             ActionNoOp,
		Reason:             state.ActiveReason,
		ExpectedGeneration: expectedGen,
		ExpectedEpoch:      expectedEpoch,
		TargetGeneration:   state.Generation,
		TargetEpoch:        state.Epoch,
		Fenced:             true,
	}
}

func isStaleCAS(inGen, inEpoch, curGen, curEpoch uint64) bool {
	return inGen < curGen || (inGen == curGen && inEpoch < curEpoch)
}

func isNewerCAS(inGen, inEpoch, curGen, curEpoch uint64) bool {
	return inGen > curGen || (inGen == curGen && inEpoch > curEpoch)
}

// classifyCondition maps structured Input signals to a canonical Reason with
// deterministic precedence:
//  1. remote_lease_orphaned
//  2. local_lease_unstarted
//  3. dispatch_paused
//  4. held_frontier_idle
//  5. dispatch_unmatchable
func classifyCondition(in Input) Reason {
	if in.CompletedOrTerminal {
		return ReasonNone
	}
	// (c) Orphaned remote Comlink lease with no heartbeat after reconnect.
	if in.RemoteComlinkLease && !in.ReconnectedAt.IsZero() &&
		(in.LastHeartbeatAt.IsZero() || !in.LastHeartbeatAt.After(in.ReconnectedAt)) {
		return ReasonRemoteLeaseOrphaned
	}
	// (d) Local lease assigned without worker starting progress.
	if !in.RemoteComlinkLease && in.LeaseActive && !in.MemberWorking {
		return ReasonLocalLeaseUnstarted
	}
	// (b) Paused dispatcher with idle ready frontier.
	if in.DispatcherPaused && in.ReadyFrontierCount > 0 && in.ActiveLeases == 0 {
		return ReasonDispatchPaused
	}
	// (e) Frontier idle with ready held tasks waiting on release.
	if in.ActiveLeases == 0 && in.ReadyFrontierCount == 0 && in.HeldReadyCount > 0 {
		return ReasonHeldFrontierIdle
	}
	// (a) tag_mismatch / eligible_workers == 0 while unleased.
	if in.ActiveLeases == 0 && (in.TagMismatch || in.EligibleWorkers <= 0) {
		return ReasonDispatchUnmatchable
	}
	return ReasonNone
}

func resolveConditionStart(state State, input Input, reason Reason) time.Time {
	if reason == ReasonRemoteLeaseOrphaned && !input.ReconnectedAt.IsZero() {
		return input.ReconnectedAt
	}
	if reason == ReasonLocalLeaseUnstarted && !input.LeasedAt.IsZero() {
		return input.LeasedAt
	}
	if !state.ConditionSince.IsZero() && state.ActiveReason == reason {
		return state.ConditionSince
	}
	if !input.ConditionObservedAt.IsZero() && !input.ConditionObservedAt.After(input.Now) {
		return input.ConditionObservedAt
	}
	return input.Now
}

func thresholdForReason(reason Reason, pol Policy) time.Duration {
	switch reason {
	case ReasonDispatchUnmatchable:
		return pol.UnmatchableThreshold
	case ReasonDispatchPaused:
		return pol.PausedThreshold
	case ReasonRemoteLeaseOrphaned:
		return pol.ReconnectHeartbeatGrace
	case ReasonLocalLeaseUnstarted:
		return pol.LocalLeaseUnstartedThreshold
	case ReasonHeldFrontierIdle:
		return pol.HeldFrontierIdleThreshold
	default:
		return 0
	}
}

func skipsProbe(reason Reason) bool {
	return reason == ReasonHeldFrontierIdle
}

func requiresStrictGreater(reason Reason) bool {
	// Condition (a) specifies strictly ">60s".
	return reason == ReasonDispatchUnmatchable
}

func thresholdSatisfied(reason Reason, elapsed, threshold time.Duration) bool {
	if threshold <= 0 {
		return true
	}
	if requiresStrictGreater(reason) {
		return elapsed > threshold
	}
	return elapsed >= threshold
}

// computeBackoff returns BaseBackoff * BackoffMultiplier^(attempt-1).
func computeBackoff(pol Policy, attempt int) time.Duration {
	if attempt <= 1 {
		return pol.BaseBackoff
	}
	delay := pol.BaseBackoff
	for i := 1; i < attempt; i++ {
		delay *= time.Duration(pol.BackoffMultiplier)
	}
	return delay
}

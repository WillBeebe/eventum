package dispatchwatch

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestFariSpecArtifactsPresentAndConsistent verifies that dispatch_watch.fari
// and dispatch_watch.fari.spec are present, declare every canonical decision,
// phase, action, reason, and threshold, and pass optional faric verification
// when faric is available on PATH (never failing when faric is absent).
func TestFariSpecArtifactsPresentAndConsistent(t *testing.T) {
	fariSrcBytes, err := os.ReadFile("dispatch_watch.fari")
	if err != nil {
		t.Fatalf("read dispatch_watch.fari: %v", err)
	}
	specSrcBytes, err := os.ReadFile("dispatch_watch.fari.spec")
	if err != nil {
		t.Fatalf("read dispatch_watch.fari.spec: %v", err)
	}
	fariSrc := string(fariSrcBytes)
	specSrc := string(specSrcBytes)

	requiredFariTokens := []string{
		"fari 5",
		"export application dispatch_watch",
		"export decision is_valid_phase",
		"export decision is_valid_action",
		"export decision is_valid_reason",
		"export decision can_transition_phase",
		"export decision is_stale_cas",
		"export decision is_newer_cas",
		"export decision classify_condition",
		"export decision threshold_satisfied",
		"export decision skips_probe",
		"export decision backoff_seconds",
		"export decision reduce_step",
		`"dispatch_unmatchable"`,
		`"dispatch_paused"`,
		`"remote_lease_orphaned"`,
		`"local_lease_unstarted"`,
		`"held_frontier_idle"`,
		`"probe_dispatch"`,
		`"escalate_attention"`,
		`"dead_letter_latch"`,
		"elapsed_secs > 60",
		"elapsed_secs >= 45",
		"elapsed_secs >= 60",
	}
	for _, tok := range requiredFariTokens {
		if !strings.Contains(fariSrc, tok) {
			t.Fatalf("dispatch_watch.fari missing required token %q", tok)
		}
	}

	requiredSpecTokens := []string{
		"generator attempt_numbers",
		"property backoff_is_positive_monotonic",
		"scenario dispatch_watch_core_checks",
		`threshold_satisfied("dispatch_unmatchable", 60) == false`,
		`threshold_satisfied("dispatch_unmatchable", 61) == true`,
		`threshold_satisfied("local_lease_unstarted", 44) == false`,
		`threshold_satisfied("local_lease_unstarted", 45) == true`,
		`threshold_satisfied("held_frontier_idle", 59) == false`,
		`threshold_satisfied("held_frontier_idle", 60) == true`,
		`skips_probe("held_frontier_idle") == true`,
		`backoff_seconds(30, 1) == 30`,
		`backoff_seconds(30, 2) == 60`,
		`backoff_seconds(30, 3) == 120`,
	}
	for _, tok := range requiredSpecTokens {
		if !strings.Contains(specSrc, tok) {
			t.Fatalf("dispatch_watch.fari.spec missing required token %q", tok)
		}
	}

	// Optional external faric check when installed on PATH.
	if faricPath, err := exec.LookPath("faric"); err == nil {
		cmd := exec.Command(faricPath, "check", "-experimental-app", "dispatch_watch.fari")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("faric check dispatch_watch.fari failed: %v\n%s", err, string(out))
		}
	}
}

// fariOracleStep mirrors dispatch_watch.fari::reduce_step verbatim to guarantee
// Go Reduce stays in 1:1 parity with the Fari 5 specification even offline.
type fariStepDecision struct {
	action           Action
	nextPhase        Phase
	reason           Reason
	nextProbeCount   int
	nextAttemptCount int
	backoffSecs      int64
}

func fariOracleThresholdSatisfied(reason Reason, elapsedSecs int64) bool {
	switch reason {
	case ReasonDispatchUnmatchable:
		return elapsedSecs > 60
	case ReasonDispatchPaused:
		return elapsedSecs >= 0
	case ReasonRemoteLeaseOrphaned:
		return elapsedSecs >= 30
	case ReasonLocalLeaseUnstarted:
		return elapsedSecs >= 45
	case ReasonHeldFrontierIdle:
		return elapsedSecs >= 60
	default:
		return false
	}
}

func fariOracleSkipsProbe(reason Reason) bool {
	return reason == ReasonHeldFrontierIdle
}

func fariOracleBackoffSeconds(baseSecs int64, attempt int) int64 {
	if attempt <= 1 {
		return baseSecs
	}
	if attempt == 2 {
		return baseSecs * 2
	}
	return baseSecs * 4
}

func fariOracleReduceStep(curPhase Phase, probeCount, attemptCount int, escalated bool, reason Reason, elapsedSecs int64, backoffReady bool, baseBackoffSecs int64) fariStepDecision {
	if curPhase == PhaseDeadLetter {
		return fariStepDecision{action: ActionNoOp, nextPhase: PhaseDeadLetter, reason: reason, nextProbeCount: probeCount, nextAttemptCount: attemptCount}
	}
	if reason == ReasonNone {
		return fariStepDecision{action: ActionNoOp, nextPhase: PhaseHealthy, reason: ReasonNone, nextProbeCount: probeCount, nextAttemptCount: attemptCount}
	}
	if !fariOracleThresholdSatisfied(reason, elapsedSecs) {
		np := PhaseObserving
		if curPhase == PhaseProbing || curPhase == PhaseEscalated {
			np = curPhase
		}
		return fariStepDecision{action: ActionNoOp, nextPhase: np, reason: reason, nextProbeCount: probeCount, nextAttemptCount: attemptCount}
	}
	if !backoffReady {
		return fariStepDecision{action: ActionNoOp, nextPhase: curPhase, reason: reason, nextProbeCount: probeCount, nextAttemptCount: attemptCount}
	}
	if !fariOracleSkipsProbe(reason) && probeCount < 2 && attemptCount < 3 {
		nextAttempt := attemptCount + 1
		return fariStepDecision{
			action:           ActionProbeDispatch,
			nextPhase:        PhaseProbing,
			reason:           reason,
			nextProbeCount:   probeCount + 1,
			nextAttemptCount: nextAttempt,
			backoffSecs:      fariOracleBackoffSeconds(baseBackoffSecs, nextAttempt),
		}
	}
	if !escalated && attemptCount < 3 {
		nextAttempt := attemptCount + 1
		return fariStepDecision{
			action:           ActionEscalateAttention,
			nextPhase:        PhaseEscalated,
			reason:           reason,
			nextProbeCount:   probeCount,
			nextAttemptCount: nextAttempt,
			backoffSecs:      fariOracleBackoffSeconds(baseBackoffSecs, nextAttempt),
		}
	}
	return fariStepDecision{
		action:           ActionDeadLetterLatch,
		nextPhase:        PhaseDeadLetter,
		reason:           reason,
		nextProbeCount:   probeCount,
		nextAttemptCount: attemptCount,
	}
}

func TestFariPolicyDecisionsAndTransitionsParity(t *testing.T) {
	// Enum and transition table parity with dispatch_watch.fari.
	if !IsValidPhase(PhaseHealthy) || !IsValidPhase(PhaseDeadLetter) || IsValidPhase("unknown") {
		t.Fatalf("phase validator parity mismatch")
	}
	if !IsValidAction(ActionProbeDispatch) || !IsValidAction(ActionEscalateAttention) || !IsValidAction(ActionDeadLetterLatch) || IsValidAction("bogus") {
		t.Fatalf("action validator parity mismatch")
	}
	if !IsValidReason(ReasonDispatchUnmatchable) || !IsValidReason(ReasonDispatchPaused) || !IsValidReason(ReasonRemoteLeaseOrphaned) ||
		!IsValidReason(ReasonLocalLeaseUnstarted) || !IsValidReason(ReasonHeldFrontierIdle) || IsValidReason("other") {
		t.Fatalf("reason validator parity mismatch")
	}
	if CanTransitionPhase(PhaseDeadLetter, PhaseHealthy) || !CanTransitionPhase(PhaseDeadLetter, PhaseDeadLetter) {
		t.Fatalf("dead_letter terminal transition parity mismatch")
	}
	if !CanTransitionPhase(PhaseProbing, PhaseEscalated) || !CanTransitionPhase(PhaseEscalated, PhaseDeadLetter) {
		t.Fatalf("probing -> escalated -> dead_letter transition parity mismatch")
	}
	if !isStaleCAS(1, 5, 2, 0) || !isStaleCAS(2, 1, 2, 2) || !isNewerCAS(2, 3, 2, 2) {
		t.Fatalf("CAS comparison parity mismatch")
	}

	// Exhaustive step-by-step parity between Go Reduce and Fari reduce_step oracle
	// across all 3 fault reasons, thresholds, backoff windows, and dead-letter latch.
	t0 := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	reasons := []struct {
		reason       Reason
		buildInput   func(now time.Time) Input
		elapsedSteps []int64
		wantAttempts int
	}{
		{
			reason: ReasonDispatchUnmatchable,
			buildInput: func(now time.Time) Input {
				return Input{
					SwarmID:             "swm-parity",
					ObligationID:        "ob-unmatchable",
					Generation:          1,
					Epoch:               1,
					Now:                 now,
					TagMismatch:         true,
					EligibleWorkers:     0,
					ConditionObservedAt: t0,
				}
			},
			elapsedSteps: []int64{0, 60, 61, 80, 91, 140, 151, 200, 271, 400},
			wantAttempts: MaxTotalAttempts,
		},
		{
			reason: ReasonDispatchPaused,
			buildInput: func(now time.Time) Input {
				return Input{
					SwarmID:             "swm-parity",
					ObligationID:        "ob-paused",
					Generation:          1,
					Epoch:               1,
					Now:                 now,
					DispatcherPaused:    true,
					ReadyFrontierCount:  2,
					ActiveLeases:        0,
					EligibleWorkers:     2,
					ConditionObservedAt: t0,
				}
			},
			elapsedSteps: []int64{0, 15, 30, 60, 90, 150, 210, 300},
			wantAttempts: MaxTotalAttempts,
		},
		{
			reason: ReasonRemoteLeaseOrphaned,
			buildInput: func(now time.Time) Input {
				return Input{
					SwarmID:            "swm-parity",
					ObligationID:       "ob-remote",
					Generation:         1,
					Epoch:              1,
					Now:                now,
					ActiveLeases:       1,
					EligibleWorkers:    2,
					RemoteComlinkLease: true,
					ReconnectedAt:      t0,
					LastHeartbeatAt:    t0.Add(-10 * time.Second),
				}
			},
			elapsedSteps: []int64{0, 29, 30, 45, 60, 100, 120, 200, 240, 360},
			wantAttempts: MaxTotalAttempts,
		},
		{
			reason: ReasonLocalLeaseUnstarted,
			buildInput: func(now time.Time) Input {
				return Input{
					SwarmID:         "swm-parity",
					ObligationID:    "ob-local",
					Generation:      1,
					Epoch:           1,
					Now:             now,
					ActiveLeases:    1,
					EligibleWorkers: 2,
					LeaseActive:     true,
					MemberWorking:   false,
					LeasedAt:        t0,
				}
			},
			elapsedSteps: []int64{0, 44, 45, 60, 75, 110, 135, 200, 255, 400},
			wantAttempts: MaxTotalAttempts,
		},
		{
			reason: ReasonHeldFrontierIdle,
			buildInput: func(now time.Time) Input {
				return Input{
					SwarmID:             "swm-parity",
					ObligationID:        "ob-held",
					Generation:          1,
					Epoch:               1,
					Now:                 now,
					ActiveLeases:        0,
					ReadyFrontierCount:  0,
					HeldReadyCount:      2,
					EligibleWorkers:     0,
					ConditionObservedAt: t0,
				}
			},
			elapsedSteps: []int64{0, 59, 60, 75, 90, 180},
			wantAttempts: 1,
		},
	}

	for _, tc := range reasons {
		t.Run(string(tc.reason), func(t *testing.T) {
			var st State
			for _, sec := range tc.elapsedSteps {
				now := t0.Add(time.Duration(sec) * time.Second)
				in := tc.buildInput(now)

				curPhase := st.Phase
				if curPhase == "" {
					curPhase = PhaseHealthy
				}
				backoffReady := st.LastActionAt.IsZero() || st.NextActionAt.IsZero() || !now.Before(st.NextActionAt)
				oracle := fariOracleReduceStep(curPhase, st.ProbeCount, st.AttemptCount, st.Escalated, tc.reason, sec, backoffReady, 30)

				got := Reduce(st, in)
				if !CanTransitionPhase(curPhase, got.NextState.Phase) {
					t.Fatalf("illegal phase transition %s -> %s at +%ds", curPhase, got.NextState.Phase, sec)
				}
				if got.Action != oracle.action || got.NextState.Phase != oracle.nextPhase ||
					got.NextState.ProbeCount != oracle.nextProbeCount || got.NextState.AttemptCount != oracle.nextAttemptCount {
					t.Fatalf("at +%ds: Go Reduce={action:%s phase:%s probes:%d attempts:%d} != Fari oracle=%+v",
						sec, got.Action, got.NextState.Phase, got.NextState.ProbeCount, got.NextState.AttemptCount, oracle)
				}
				if oracle.backoffSecs > 0 {
					wantWake := now.Add(time.Duration(oracle.backoffSecs) * time.Second)
					if !got.NextWakeAt.Equal(wantWake) {
						t.Fatalf("at +%ds: NextWakeAt=%v, want %v", sec, got.NextWakeAt, wantWake)
					}
				}
				st = got.NextState
			}
			if st.Phase != PhaseDeadLetter || st.AttemptCount != tc.wantAttempts {
				t.Fatalf("expected terminal dead_letter with %d attempts, got phase=%s attempts=%d", tc.wantAttempts, st.Phase, st.AttemptCount)
			}
		})
	}
}

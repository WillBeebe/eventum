package dispatchwatch

import (
	"sync"
	"testing"
	"time"
)

func baseTime() time.Time {
	return time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
}

func TestConditionA_UnmatchableTagMismatchAndZeroEligibleWorkers(t *testing.T) {
	cases := []struct {
		name            string
		tagMismatch     bool
		eligibleWorkers int
	}{
		{name: "tag_mismatch_with_workers", tagMismatch: true, eligibleWorkers: 3},
		{name: "eligible_workers_zero", tagMismatch: false, eligibleWorkers: 0},
		{name: "both_tag_mismatch_and_zero", tagMismatch: true, eligibleWorkers: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t0 := baseTime()
			mkInput := func(at time.Time) Input {
				return Input{
					SwarmID:         "swm-1",
					ObligationID:    "ob-a",
					Generation:      1,
					Epoch:           1,
					Now:             at,
					TagMismatch:     tc.tagMismatch,
					EligibleWorkers: tc.eligibleWorkers,
					ActiveLeases:    0,
				}
			}

			// T=0s: observed, not yet >60s.
			d := Reduce(State{}, mkInput(t0))
			if d.Action != ActionNoOp || d.NextState.Phase != PhaseObserving || d.Reason != ReasonDispatchUnmatchable {
				t.Fatalf("T=0s: got action=%s phase=%s reason=%s", d.Action, d.NextState.Phase, d.Reason)
			}

			// T=60s exactly: still <=60s (must be strictly >60s).
			d = Reduce(d.NextState, mkInput(t0.Add(60*time.Second)))
			if d.Action != ActionNoOp || d.NextState.Phase != PhaseObserving {
				t.Fatalf("T=60s: expected noop/observing, got action=%s phase=%s", d.Action, d.NextState.Phase)
			}

			// T=60s+1ns (via NextWakeAt): Probe #1 (Attempt 1), backoff = 30s.
			tProbe1 := d.NextWakeAt
			d = Reduce(d.NextState, mkInput(tProbe1))
			if d.Action != ActionProbeDispatch || d.Attempt != 1 || d.NextState.ProbeCount != 1 || d.NextState.AttemptCount != 1 {
				t.Fatalf("probe 1: unexpected decision %+v", d)
			}
			wantKey1 := DeriveEffectKey("swm-1", "ob-a", 1, 1, ActionProbeDispatch, 1)
			if d.EffectKey != wantKey1 {
				t.Fatalf("probe 1 effect key = %q, want %q", d.EffectKey, wantKey1)
			}
			if !d.NextWakeAt.Equal(tProbe1.Add(30 * time.Second)) {
				t.Fatalf("probe 1 next wake = %v, want +30s", d.NextWakeAt.Sub(tProbe1))
			}

			// Mid-backoff (T=tProbe1+29s): noop.
			dMid := Reduce(d.NextState, mkInput(tProbe1.Add(29*time.Second)))
			if dMid.Action != ActionNoOp || dMid.NextState.AttemptCount != 1 {
				t.Fatalf("mid-backoff 1: expected noop, got %+v", dMid)
			}

			// Probe #2 (Attempt 2) at T=tProbe1+30s: backoff = 60s.
			tProbe2 := tProbe1.Add(30 * time.Second)
			d = Reduce(dMid.NextState, mkInput(tProbe2))
			if d.Action != ActionProbeDispatch || d.Attempt != 2 || d.NextState.ProbeCount != 2 || d.NextState.AttemptCount != 2 {
				t.Fatalf("probe 2: unexpected decision %+v", d)
			}
			wantKey2 := DeriveEffectKey("swm-1", "ob-a", 1, 1, ActionProbeDispatch, 2)
			if d.EffectKey != wantKey2 || d.EffectKey == wantKey1 {
				t.Fatalf("probe 2 effect key = %q, want distinct %q", d.EffectKey, wantKey2)
			}
			if !d.NextWakeAt.Equal(tProbe2.Add(60 * time.Second)) {
				t.Fatalf("probe 2 next wake = %v, want +60s", d.NextWakeAt.Sub(tProbe2))
			}

			// Mid-backoff 2 (T=tProbe2+59s): noop.
			dMid2 := Reduce(d.NextState, mkInput(tProbe2.Add(59*time.Second)))
			if dMid2.Action != ActionNoOp || dMid2.NextState.AttemptCount != 2 {
				t.Fatalf("mid-backoff 2: expected noop, got %+v", dMid2)
			}

			// Attempt 3 at T=tProbe2+60s: escalate_attention(reason=dispatch_unmatchable), backoff = 120s.
			tEsc := tProbe2.Add(60 * time.Second)
			d = Reduce(dMid2.NextState, mkInput(tEsc))
			if d.Action != ActionEscalateAttention || d.Reason != ReasonDispatchUnmatchable || d.Attempt != 3 || d.NextState.Phase != PhaseEscalated {
				t.Fatalf("escalate: unexpected decision %+v", d)
			}
			wantKey3 := DeriveEffectKey("swm-1", "ob-a", 1, 1, ActionEscalateAttention, 3)
			if d.EffectKey != wantKey3 {
				t.Fatalf("escalate effect key = %q, want %q", d.EffectKey, wantKey3)
			}
			if !d.NextWakeAt.Equal(tEsc.Add(120 * time.Second)) {
				t.Fatalf("escalate next wake = %v, want +120s", d.NextWakeAt.Sub(tEsc))
			}

			// At T=tEsc+120s: dead_letter_latch (max 3 attempts preserved).
			tDL := tEsc.Add(120 * time.Second)
			d = Reduce(d.NextState, mkInput(tDL))
			if d.Action != ActionDeadLetterLatch || d.NextState.Phase != PhaseDeadLetter || !d.NextState.DeadLettered {
				t.Fatalf("dead letter: unexpected decision %+v", d)
			}
			if d.NextState.AttemptCount != MaxTotalAttempts || d.Attempt != MaxTotalAttempts {
				t.Fatalf("dead letter attempt count = %d/%d, want %d", d.Attempt, d.NextState.AttemptCount, MaxTotalAttempts)
			}
			wantKeyDL := DeriveEffectKey("swm-1", "ob-a", 1, 1, ActionDeadLetterLatch, 3)
			if d.EffectKey != wantKeyDL {
				t.Fatalf("dead letter effect key = %q, want %q", d.EffectKey, wantKeyDL)
			}

			// Latched: subsequent evaluations in the same (gen, epoch) emit noop forever.
			dAfter := Reduce(d.NextState, mkInput(tDL.Add(10*time.Minute)))
			if dAfter.Action != ActionNoOp || dAfter.NextState.Phase != PhaseDeadLetter || dAfter.NextState.AttemptCount != MaxTotalAttempts {
				t.Fatalf("post-latch: expected noop/dead_letter, got %+v", dAfter)
			}
		})
	}
}

func TestConditionA_ActiveLeasePreventsFalseUnmatchable(t *testing.T) {
	t0 := baseTime()
	d := Reduce(State{}, Input{
		SwarmID:         "swm-1",
		ObligationID:    "ob-leased",
		Generation:      1,
		Epoch:           1,
		Now:             t0,
		TagMismatch:     false,
		EligibleWorkers: 0,
		ActiveLeases:    1,
	})
	if d.Action != ActionNoOp || d.NextState.Phase != PhaseHealthy || d.Reason != ReasonNone {
		t.Fatalf("active lease must not trigger unmatchable: %+v", d)
	}
}

func TestConditionB_PausedDispatcherWithIdleReadyFrontier(t *testing.T) {
	t0 := baseTime()
	mkPaused := func(at time.Time) Input {
		return Input{
			SwarmID:            "swm-2",
			ObligationID:       "ob-b",
			Generation:         2,
			Epoch:              4,
			Now:                at,
			DispatcherPaused:   true,
			ReadyFrontierCount: 3,
			ActiveLeases:       0,
			EligibleWorkers:    4,
		}
	}

	// Probe 1 immediately (DefaultPausedThreshold == 0).
	d1 := Reduce(State{}, mkPaused(t0))
	if d1.Action != ActionProbeDispatch || d1.Reason != ReasonDispatchPaused || d1.Attempt != 1 {
		t.Fatalf("paused probe 1: got %+v", d1)
	}
	// Probe 2 after 30s.
	d2 := Reduce(d1.NextState, mkPaused(t0.Add(30*time.Second)))
	if d2.Action != ActionProbeDispatch || d2.Reason != ReasonDispatchPaused || d2.Attempt != 2 {
		t.Fatalf("paused probe 2: got %+v", d2)
	}
	// Escalate after 60s more.
	d3 := Reduce(d2.NextState, mkPaused(t0.Add(90*time.Second)))
	if d3.Action != ActionEscalateAttention || d3.Reason != ReasonDispatchPaused || d3.Attempt != 3 {
		t.Fatalf("paused escalate: got %+v", d3)
	}
	// Dead-letter latch after 120s more.
	d4 := Reduce(d3.NextState, mkPaused(t0.Add(210*time.Second)))
	if d4.Action != ActionDeadLetterLatch || d4.Reason != ReasonDispatchPaused || d4.NextState.Phase != PhaseDeadLetter {
		t.Fatalf("paused dead letter: got %+v", d4)
	}

	// Non-idle frontier (active leases > 0) or empty frontier (ready == 0) is healthy.
	dNoReady := Reduce(State{}, Input{
		SwarmID:            "swm-2",
		ObligationID:       "ob-b2",
		Generation:         1,
		Epoch:              1,
		Now:                t0,
		DispatcherPaused:   true,
		ReadyFrontierCount: 0,
		ActiveLeases:       0,
		EligibleWorkers:    2,
	})
	if dNoReady.Action != ActionNoOp || dNoReady.NextState.Phase != PhaseHealthy {
		t.Fatalf("paused with empty frontier should be healthy, got %+v", dNoReady)
	}

	dBusy := Reduce(State{}, Input{
		SwarmID:            "swm-2",
		ObligationID:       "ob-b3",
		Generation:         1,
		Epoch:              1,
		Now:                t0,
		DispatcherPaused:   true,
		ReadyFrontierCount: 2,
		ActiveLeases:       1,
		EligibleWorkers:    2,
	})
	if dBusy.Action != ActionNoOp || dBusy.NextState.Phase != PhaseHealthy {
		t.Fatalf("paused with active leases should be healthy, got %+v", dBusy)
	}
}

func TestConditionC_OrphanedRemoteComlinkLease(t *testing.T) {
	t0 := baseTime()
	reconnectAt := t0
	mkRemote := func(at time.Time, lastHB time.Time) Input {
		return Input{
			SwarmID:            "swm-3",
			ObligationID:       "ob-c",
			Generation:         3,
			Epoch:              2,
			Now:                at,
			ActiveLeases:       1,
			EligibleWorkers:    2,
			RemoteComlinkLease: true,
			ReconnectedAt:      reconnectAt,
			LastHeartbeatAt:    lastHB,
		}
	}

	// Within 30s grace window after reconnect: observing.
	d0 := Reduce(State{}, mkRemote(t0.Add(15*time.Second), t0.Add(-5*time.Second)))
	if d0.Action != ActionNoOp || d0.NextState.Phase != PhaseObserving || d0.Reason != ReasonRemoteLeaseOrphaned {
		t.Fatalf("remote grace window: got %+v", d0)
	}

	// At 30s after reconnect with no post-reconnect heartbeat: probe 1.
	d1 := Reduce(d0.NextState, mkRemote(t0.Add(30*time.Second), t0.Add(-5*time.Second)))
	if d1.Action != ActionProbeDispatch || d1.Reason != ReasonRemoteLeaseOrphaned || d1.Attempt != 1 {
		t.Fatalf("remote probe 1: got %+v", d1)
	}

	// Heartbeat arrives after reconnect -> recovers to healthy!
	dRecover := Reduce(d1.NextState, mkRemote(t0.Add(40*time.Second), t0.Add(35*time.Second)))
	if dRecover.Action != ActionNoOp || dRecover.NextState.Phase != PhaseHealthy || dRecover.Reason != ReasonNone {
		t.Fatalf("remote recovery on post-reconnect heartbeat: got %+v", dRecover)
	}

	// Continue unrecovered branch to escalate + dead-letter.
	d2 := Reduce(d1.NextState, mkRemote(t0.Add(60*time.Second), time.Time{}))
	if d2.Action != ActionProbeDispatch || d2.Attempt != 2 {
		t.Fatalf("remote probe 2: got %+v", d2)
	}
	d3 := Reduce(d2.NextState, mkRemote(t0.Add(120*time.Second), time.Time{}))
	if d3.Action != ActionEscalateAttention || d3.Reason != ReasonRemoteLeaseOrphaned || d3.Attempt != 3 {
		t.Fatalf("remote escalate: got %+v", d3)
	}
	d4 := Reduce(d3.NextState, mkRemote(t0.Add(240*time.Second), time.Time{}))
	if d4.Action != ActionDeadLetterLatch || d4.Reason != ReasonRemoteLeaseOrphaned || d4.NextState.Phase != PhaseDeadLetter {
		t.Fatalf("remote dead letter: got %+v", d4)
	}
}

func TestCASFencingAndSupersedingClearsDeadLetterLatch(t *testing.T) {
	t0 := baseTime()
	st := State{
		SwarmID:         "swm-cas",
		ObligationID:    "ob-cas",
		Generation:      2,
		Epoch:           5,
		Phase:           PhaseDeadLetter,
		ActiveReason:    ReasonDispatchPaused,
		ProbeCount:      2,
		AttemptCount:    3,
		Escalated:       true,
		DeadLettered:    true,
		LastEvaluatedAt: t0,
	}

	// Stale generation fenced.
	dStaleGen := Reduce(st, Input{
		SwarmID:            "swm-cas",
		ObligationID:       "ob-cas",
		Generation:         1,
		Epoch:              99,
		Now:                t0.Add(time.Second),
		DispatcherPaused:   true,
		ReadyFrontierCount: 1,
	})
	if !dStaleGen.Fenced || dStaleGen.Action != ActionNoOp || dStaleGen.NextState != st {
		t.Fatalf("stale generation must be fenced: %+v", dStaleGen)
	}

	// Stale epoch fenced.
	dStaleEpoch := Reduce(st, Input{
		SwarmID:            "swm-cas",
		ObligationID:       "ob-cas",
		Generation:         2,
		Epoch:              4,
		Now:                t0.Add(time.Second),
		DispatcherPaused:   true,
		ReadyFrontierCount: 1,
	})
	if !dStaleEpoch.Fenced || dStaleEpoch.Action != ActionNoOp || dStaleEpoch.NextState != st {
		t.Fatalf("stale epoch must be fenced: %+v", dStaleEpoch)
	}

	// Backward clock within same (gen, epoch) fenced.
	dBackClock := Reduce(st, Input{
		SwarmID:      "swm-cas",
		ObligationID: "ob-cas",
		Generation:   2,
		Epoch:        5,
		Now:          t0.Add(-time.Second),
	})
	if !dBackClock.Fenced || dBackClock.Action != ActionNoOp {
		t.Fatalf("backward clock must be fenced: %+v", dBackClock)
	}

	// Mismatched obligation identity fenced.
	dMismatch := Reduce(st, Input{
		SwarmID:      "swm-cas",
		ObligationID: "ob-other",
		Generation:   3,
		Epoch:        1,
		Now:          t0.Add(time.Second),
	})
	if !dMismatch.Fenced || dMismatch.Action != ActionNoOp {
		t.Fatalf("mismatched obligation must be fenced: %+v", dMismatch)
	}

	// Newer epoch supersedes dead-letter latch and starts fresh with CAS metadata.
	dNewEpoch := Reduce(st, Input{
		SwarmID:            "swm-cas",
		ObligationID:       "ob-cas",
		Generation:         2,
		Epoch:              6,
		Now:                t0.Add(time.Second),
		DispatcherPaused:   true,
		ReadyFrontierCount: 1,
		EligibleWorkers:    1,
	})
	if !dNewEpoch.Superseded || dNewEpoch.Fenced {
		t.Fatalf("newer epoch must supersede: %+v", dNewEpoch)
	}
	if dNewEpoch.ExpectedGeneration != 2 || dNewEpoch.ExpectedEpoch != 5 || dNewEpoch.TargetGeneration != 2 || dNewEpoch.TargetEpoch != 6 {
		t.Fatalf("CAS mismatch: %+v", dNewEpoch)
	}
	if dNewEpoch.Action != ActionProbeDispatch || dNewEpoch.Attempt != 1 || dNewEpoch.NextState.SupersededCount != 1 {
		t.Fatalf("superseded epoch should reset to probe 1: %+v", dNewEpoch)
	}
}

func TestConditionPriorityAndObservingSwitchDoesNotStall(t *testing.T) {
	t0 := baseTime()

	// Start observing condition (a) at T=0.
	d0 := Reduce(State{}, Input{
		SwarmID:         "swm-p",
		ObligationID:    "ob-p",
		Generation:      1,
		Epoch:           1,
		Now:             t0,
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	if d0.NextState.Phase != PhaseObserving || d0.Reason != ReasonDispatchUnmatchable {
		t.Fatalf("expected observing unmatchable, got %+v", d0)
	}

	// At T=10s, dispatcher pauses with ready frontier -> condition (b) takes priority immediately.
	d1 := Reduce(d0.NextState, Input{
		SwarmID:            "swm-p",
		ObligationID:       "ob-p",
		Generation:         1,
		Epoch:              1,
		Now:                t0.Add(10 * time.Second),
		TagMismatch:        true,
		EligibleWorkers:    0,
		DispatcherPaused:   true,
		ReadyFrontierCount: 2,
		ActiveLeases:       0,
	})
	if d1.Action != ActionProbeDispatch || d1.Reason != ReasonDispatchPaused || d1.Attempt != 1 {
		t.Fatalf("expected immediate dispatch_paused probe 1, got %+v", d1)
	}

	// Precedence: remote_lease_orphaned > dispatch_paused > dispatch_unmatchable.
	r := classifyCondition(Input{
		RemoteComlinkLease: true,
		ReconnectedAt:      t0,
		DispatcherPaused:   true,
		ReadyFrontierCount: 1,
		TagMismatch:        true,
		EligibleWorkers:    0,
	})
	if r != ReasonRemoteLeaseOrphaned {
		t.Fatalf("priority = %q, want %q", r, ReasonRemoteLeaseOrphaned)
	}
}

func TestDeriveEffectKeyDeterminismAndUniqueness(t *testing.T) {
	base := DeriveEffectKey("swm-1", "ob-1", 1, 2, ActionProbeDispatch, 1)
	if len(base) != 64 {
		t.Fatalf("effect key length = %d, want 64 hex chars", len(base))
	}
	if again := DeriveEffectKey("swm-1", "ob-1", 1, 2, ActionProbeDispatch, 1); again != base {
		t.Fatalf("effect key not deterministic: %q != %q", again, base)
	}

	variants := []string{
		DeriveEffectKey("swm-2", "ob-1", 1, 2, ActionProbeDispatch, 1),
		DeriveEffectKey("swm-1", "ob-2", 1, 2, ActionProbeDispatch, 1),
		DeriveEffectKey("swm-1", "ob-1", 2, 2, ActionProbeDispatch, 1),
		DeriveEffectKey("swm-1", "ob-1", 1, 3, ActionProbeDispatch, 1),
		DeriveEffectKey("swm-1", "ob-1", 1, 2, ActionEscalateAttention, 1),
		DeriveEffectKey("swm-1", "ob-1", 1, 2, ActionProbeDispatch, 2),
		DeriveEffectKey("swm-1\"x", "ob-1", 1, 2, ActionProbeDispatch, 1),
	}
	seen := map[string]bool{base: true}
	for i, k := range variants {
		if seen[k] {
			t.Fatalf("variant %d collided with existing effect key %q", i, k)
		}
		seen[k] = true
	}
}

func TestReduceConcurrentValueSafety(t *testing.T) {
	t0 := baseTime()
	seed := State{
		SwarmID:      "swm-race",
		ObligationID: "ob-race",
		Generation:   1,
		Epoch:        1,
		Phase:        PhaseHealthy,
	}
	in := Input{
		SwarmID:            "swm-race",
		ObligationID:       "ob-race",
		Generation:         1,
		Epoch:              1,
		Now:                t0,
		DispatcherPaused:   true,
		ReadyFrontierCount: 1,
		EligibleWorkers:    2,
	}
	want := Reduce(seed, in)

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				got := Reduce(seed, in)
				if got != want {
					t.Errorf("non-deterministic decision: got %+v, want %+v", got, want)
				}
			}
		}()
	}
	wg.Wait()
}

func TestReduceZeroAllocOnNoOp(t *testing.T) {
	t0 := baseTime()
	st := State{
		SwarmID:         "swm-alloc",
		ObligationID:    "ob-alloc",
		Generation:      1,
		Epoch:           1,
		Phase:           PhaseHealthy,
		LastEvaluatedAt: t0,
	}
	in := Input{
		SwarmID:         "swm-alloc",
		ObligationID:    "ob-alloc",
		Generation:      1,
		Epoch:           1,
		Now:             t0.Add(time.Second),
		EligibleWorkers: 4,
		ActiveLeases:    1,
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = Reduce(st, in)
	})
	if allocs != 0 {
		t.Fatalf("noop Reduce allocated %.2f times, want 0", allocs)
	}
}

func TestReduce_RetainsProbingEscalatedPhaseOnUnelapsedFaultSwitch(t *testing.T) {
	t0 := time.Unix(1000, 0).UTC()
	for _, startPhase := range []Phase{PhaseProbing, PhaseEscalated} {
		st := State{
			SwarmID:      "s1",
			ObligationID: "o1",
			Phase:        startPhase,
			ActiveReason: ReasonDispatchPaused,
			Generation:   1,
			Epoch:        1,
			ProbeCount:   1,
			AttemptCount: 1,
		}
		dec := Reduce(st, Input{
			SwarmID:             "s1",
			ObligationID:        "o1",
			Generation:          1,
			Epoch:               1,
			Now:                 t0,
			ReadyFrontierCount:  1,
			TagMismatch:         true,
			EligibleWorkers:     0,
			ConditionObservedAt: t0,
		})
		if dec.NextState.Phase != startPhase {
			t.Fatalf("start=%s: got phase=%s, want %s", startPhase, dec.NextState.Phase, startPhase)
		}
		if !CanTransitionPhase(startPhase, dec.NextState.Phase) {
			t.Fatalf("illegal transition %s -> %s", startPhase, dec.NextState.Phase)
		}
	}
}

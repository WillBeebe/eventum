package treewatch

import (
	"errors"
	"sync"
	"testing"
)

func TestLineageVerifiedEdgesOnlyAndParentProtection(t *testing.T) {
	cases := []struct {
		name string
		edge LineageEdge
		obs  ChildObservation
	}{
		{
			name: "unverified_edge_never_escalates",
			edge: LineageEdge{ParentSwarmID: "swm-parent", ChildSwarmID: "swm-child", Depth: 1, Verified: false},
			obs: ChildObservation{
				ChildSwarmID: "swm-child", Depth: 1, BoardSeq: 5,
				HasUnresolvedAttention: true, AttentionSinceUnixSec: 100,
			},
		},
		{
			name: "depth_zero_never_escalates",
			edge: LineageEdge{ParentSwarmID: "swm-parent", ChildSwarmID: "swm-root", Depth: 0, Verified: true},
			obs: ChildObservation{
				ChildSwarmID: "swm-root", Depth: 0, BoardSeq: 5,
				HasUnresolvedAttention: true, AttentionSinceUnixSec: 100,
			},
		},
		{
			name: "unrelated_claimed_parent_never_escalates",
			edge: LineageEdge{ParentSwarmID: "swm-parent-real", ChildSwarmID: "swm-child", Depth: 1, Verified: true},
			obs: ChildObservation{
				ChildSwarmID: "swm-child", ClaimedParentSwarmID: "swm-parent-spoofed", Depth: 1, BoardSeq: 5,
				HasUnresolvedAttention: true, AttentionSinceUnixSec: 100,
			},
		},
		{
			name: "self_loop_edge_never_escalates",
			edge: LineageEdge{ParentSwarmID: "swm-self", ChildSwarmID: "swm-self", Depth: 1, Verified: true},
			obs: ChildObservation{
				ChildSwarmID: "swm-self", Depth: 1, BoardSeq: 5,
				HasDeadLetter: true, DeadLetterSinceUnixSec: 100,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ReduceLineage(LineageState{}, LineageInput{
				NowUnixSec:   500,
				Edges:        []LineageEdge{tc.edge},
				Observations: []ChildObservation{tc.obs},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(res.Effects) != 0 {
				t.Fatalf("expected 0 effects, got %+v", res.Effects)
			}
		})
	}
}

func TestLineageAttentionStallBoundaryAndRateLimit(t *testing.T) {
	edge := LineageEdge{ParentSwarmID: "swm-p", ChildSwarmID: "swm-c1", Depth: 1, Verified: true}
	var st LineageState

	// Exactly 180s -> must NOT emit (strictly > 180s).
	res, err := ReduceLineage(st, LineageInput{
		NowUnixSec: 1180,
		Edges:      []LineageEdge{edge},
		Observations: []ChildObservation{{
			ChildSwarmID:           "swm-c1",
			ClaimedParentSwarmID:   "swm-p",
			Depth:                  1,
			BoardSeq:               12,
			HasUnresolvedAttention: true,
			AttentionSinceUnixSec:  1000,
		}},
	})
	if err != nil {
		t.Fatalf("ReduceLineage err: %v", err)
	}
	if len(res.Effects) != 0 {
		t.Fatalf("at 180s expected 0 effects, got %d", len(res.Effects))
	}
	st = res.State

	// At 181s -> emits ONE typed child_stall_advisory.
	res, err = ReduceLineage(st, LineageInput{
		NowUnixSec: 1181,
		Observations: []ChildObservation{{
			ChildSwarmID:           "swm-c1",
			ClaimedParentSwarmID:   "swm-p",
			Depth:                  1,
			BoardSeq:               12,
			HasUnresolvedAttention: true,
			AttentionSinceUnixSec:  1000,
		}},
	})
	if err != nil {
		t.Fatalf("ReduceLineage err: %v", err)
	}
	if len(res.Effects) != 1 {
		t.Fatalf("at 181s expected 1 effect, got %d", len(res.Effects))
	}
	eff := res.Effects[0]
	if eff.Kind != EffectChildStallAdvisory || eff.ChildStallAdvisory == nil {
		t.Fatalf("unexpected effect: %+v", eff)
	}
	adv := eff.ChildStallAdvisory
	if adv.ParentSwarmID != "swm-p" || adv.ChildSwarmID != "swm-c1" ||
		adv.ObligationClass != ObligationClassAttention ||
		adv.ReasonCode != ReasonUnresolvedAttentionStall ||
		adv.StuckSeconds != 181 || adv.BoardSeq != 12 {
		t.Fatalf("advisory mismatch: %+v", adv)
	}
	wantKey := ChildStallAdvisoryEffectKey("swm-p", "swm-c1", ObligationClassAttention, ReasonUnresolvedAttentionStall, 12, 1)
	if eff.EffectKey != wantKey {
		t.Fatalf("EffectKey = %q, want %q", eff.EffectKey, wantKey)
	}
	st = res.State

	// Within cooldown (default 300s) -> rate-limited, emits 0.
	res, err = ReduceLineage(st, LineageInput{
		NowUnixSec: 1480,
		Observations: []ChildObservation{{
			ChildSwarmID:           "swm-c1",
			Depth:                  1,
			BoardSeq:               12,
			HasUnresolvedAttention: true,
			AttentionSinceUnixSec:  1000,
		}},
	})
	if err != nil {
		t.Fatalf("ReduceLineage err: %v", err)
	}
	if len(res.Effects) != 0 {
		t.Fatalf("within cooldown expected 0 effects, got %d", len(res.Effects))
	}
	st = res.State

	// At cooldown boundary (1181 + 300 = 1481) -> emits next rate-limited advisory with new deterministic key.
	res, err = ReduceLineage(st, LineageInput{
		NowUnixSec: 1481,
		Observations: []ChildObservation{{
			ChildSwarmID:           "swm-c1",
			Depth:                  1,
			BoardSeq:               12,
			HasUnresolvedAttention: true,
			AttentionSinceUnixSec:  1000,
		}},
	})
	if err != nil {
		t.Fatalf("ReduceLineage err: %v", err)
	}
	if len(res.Effects) != 1 {
		t.Fatalf("after cooldown expected 1 effect, got %d", len(res.Effects))
	}
	if res.Effects[0].EffectKey == eff.EffectKey {
		t.Fatalf("second advisory must have distinct deterministic EffectKey")
	}
}

func TestLineageDeadLetterLatchesAcrossTransientClear(t *testing.T) {
	edge := LineageEdge{ParentSwarmID: "swm-parent", ChildSwarmID: "swm-dl", Depth: 2, Verified: true}

	// Step 1: dead-letter observed at t=1000 -> latches, not yet >180s.
	res, err := ReduceLineage(LineageState{}, LineageInput{
		NowUnixSec: 1000,
		Edges:      []LineageEdge{edge},
		Observations: []ChildObservation{{
			ChildSwarmID:           "swm-dl",
			Depth:                  2,
			BoardSeq:               33,
			HasDeadLetter:          true,
			DeadLetterSinceUnixSec: 1000,
		}},
	})
	if err != nil {
		t.Fatalf("step 1 err: %v", err)
	}
	if len(res.Effects) != 0 || !res.State.Children["swm-dl"].DeadLetterLatched {
		t.Fatalf("expected dead-letter latched with 0 effects, got effects=%d state=%+v", len(res.Effects), res.State.Children["swm-dl"])
	}

	// Step 2: transient snapshot reports HasDeadLetter=false at t=1100 -> latch MUST persist.
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 1100,
		Observations: []ChildObservation{{
			ChildSwarmID:  "swm-dl",
			Depth:         2,
			BoardSeq:      33,
			HasDeadLetter: false,
		}},
	})
	if err != nil {
		t.Fatalf("step 2 err: %v", err)
	}
	if !res.State.Children["swm-dl"].DeadLetterLatched {
		t.Fatalf("dead-letter latch was cleared by transient observation")
	}

	// Step 3: at t=1181 (>180s since latch), still HasDeadLetter=false -> emits ONE dead_letter advisory.
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 1181,
		Observations: []ChildObservation{{
			ChildSwarmID:  "swm-dl",
			Depth:         2,
			BoardSeq:      34,
			HasDeadLetter: false,
		}},
	})
	if err != nil {
		t.Fatalf("step 3 err: %v", err)
	}
	if len(res.Effects) != 1 {
		t.Fatalf("expected 1 dead_letter advisory, got %d", len(res.Effects))
	}
	adv := res.Effects[0].ChildStallAdvisory
	if adv.ObligationClass != ObligationClassDeadLetter ||
		adv.ReasonCode != ReasonDeadLetterStall ||
		adv.StuckSeconds != 181 ||
		adv.BoardSeq != 34 ||
		adv.ParentSwarmID != "swm-parent" {
		t.Fatalf("unexpected dead_letter advisory: %+v", adv)
	}

	// Step 4: much later (t=5000), latched dead-letter has already escalated -> emits 0 (no spam).
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 5000,
		Observations: []ChildObservation{{
			ChildSwarmID:  "swm-dl",
			Depth:         2,
			BoardSeq:      34,
			HasDeadLetter: true,
		}},
	})
	if err != nil {
		t.Fatalf("step 4 err: %v", err)
	}
	if len(res.Effects) != 0 {
		t.Fatalf("latched dead-letter must not re-emit after escalation, got %d", len(res.Effects))
	}
}

func TestLineageWaitingCoordinatorZeroProgress(t *testing.T) {
	edge := LineageEdge{ParentSwarmID: "swm-p", ChildSwarmID: "swm-wait", Depth: 1, Verified: true}

	// Baseline at t=1000, board_seq=7, waiting coordinator with 2 open obligations.
	res, err := ReduceLineage(LineageState{}, LineageInput{
		NowUnixSec: 1000,
		Edges:      []LineageEdge{edge},
		Observations: []ChildObservation{{
			ChildSwarmID:       "swm-wait",
			Depth:              1,
			BoardSeq:           7,
			CoordinatorWaiting: true,
			OpenObligations:    2,
		}},
	})
	if err != nil {
		t.Fatalf("baseline err: %v", err)
	}
	if len(res.Effects) != 0 {
		t.Fatalf("baseline expected 0 effects")
	}

	// BoardSeq advances at t=1150 -> resets zero-progress clock!
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 1150,
		Observations: []ChildObservation{{
			ChildSwarmID:       "swm-wait",
			Depth:              1,
			BoardSeq:           8,
			CoordinatorWaiting: true,
			OpenObligations:    2,
		}},
	})
	if err != nil {
		t.Fatalf("progress err: %v", err)
	}
	if len(res.Effects) != 0 {
		t.Fatalf("progress tick expected 0 effects")
	}

	// At t=1330 (180s since t=1150) -> still 0 effects.
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 1330,
		Observations: []ChildObservation{{
			ChildSwarmID:       "swm-wait",
			Depth:              1,
			BoardSeq:           8,
			CoordinatorWaiting: true,
			OpenObligations:    2,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("at 180s expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}

	// At t=1331 (181s with 0 progress on open obligations) -> emits advisory.
	res, err = ReduceLineage(res.State, LineageInput{
		NowUnixSec: 1331,
		Observations: []ChildObservation{{
			ChildSwarmID:       "swm-wait",
			Depth:              1,
			BoardSeq:           8,
			CoordinatorWaiting: true,
			OpenObligations:    2,
		}},
	})
	if err != nil {
		t.Fatalf("stall err: %v", err)
	}
	if len(res.Effects) != 1 {
		t.Fatalf("expected 1 effect, got %d", len(res.Effects))
	}
	adv := res.Effects[0].ChildStallAdvisory
	if adv.ObligationClass != ObligationClassOpenObligations ||
		adv.ReasonCode != ReasonCoordinatorZeroProgress ||
		adv.StuckSeconds != 181 || adv.BoardSeq != 8 {
		t.Fatalf("unexpected advisory: %+v", adv)
	}
}

func TestBridgeWatchBackoffScheduleAndEscalationAfter3Failures(t *testing.T) {
	var st BridgeWatchState

	// Idle healthy with 0 peers and 0 active remote tasks -> no reconnect.
	res, err := ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1000,
		Observations: []BridgeObservation{{
			BridgeID:          "comlink-east",
			State:             BridgeStateHealthy,
			OnlinePeers:       0,
			ActiveRemoteTasks: 0,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("idle healthy expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}
	st = res.State

	// Attempt 1: 0 online peers while remote tasks active -> bridge_reconnect (backoff 30s).
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1000,
		Observations: []BridgeObservation{{
			BridgeID:          "comlink-east",
			State:             BridgeStateHealthy,
			OnlinePeers:       0,
			ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 1 {
		t.Fatalf("attempt 1 expected 1 effect, err=%v n=%d", err, len(res.Effects))
	}
	eff1 := res.Effects[0]
	if eff1.Kind != EffectBridgeReconnect || eff1.BridgeReconnect.Attempt != 1 ||
		eff1.BridgeReconnect.BackoffSeconds != 30 ||
		eff1.BridgeReconnect.ReasonCode != ReasonBridgeZeroOnlinePeers {
		t.Fatalf("unexpected attempt 1 effect: %+v", eff1)
	}
	st = res.State

	// Duplicate tick while attempt 1 in-flight -> 0 effects.
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1005,
		Observations: []BridgeObservation{{
			BridgeID:          "comlink-east",
			State:             BridgeStateUnavailable,
			OnlinePeers:       0,
			ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("in-flight expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}
	st = res.State

	// Attempt 1 fails at t=1010 -> sets backoff 30s (next retry at 1040).
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1010,
		Observations: []BridgeObservation{{
			BridgeID:           "comlink-east",
			State:              BridgeStateUnavailable,
			OnlinePeers:        0,
			ActiveRemoteTasks:  2,
			ReconnectResult:    ReconnectFailed,
			ReconnectEffectKey: eff1.EffectKey,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("failure 1 should wait 30s, err=%v n=%d", err, len(res.Effects))
	}
	if res.State.Bridges["comlink-east"].NextRetryAtUnixSec != 1040 {
		t.Fatalf("NextRetryAt = %d, want 1040", res.State.Bridges["comlink-east"].NextRetryAtUnixSec)
	}
	st = res.State

	// At t=1039 -> still before 30s backoff.
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1039,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("t=1039 expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}

	// At t=1040 -> Attempt 2 emitted with backoff 120s.
	res, err = ReduceBridgeWatch(res.State, BridgeWatchInput{
		NowUnixSec: 1040,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 1 {
		t.Fatalf("attempt 2 expected 1 effect, err=%v n=%d", err, len(res.Effects))
	}
	eff2 := res.Effects[0]
	if eff2.BridgeReconnect.Attempt != 2 || eff2.BridgeReconnect.BackoffSeconds != 120 ||
		eff2.BridgeReconnect.ReasonCode != ReasonBridgeUnavailable {
		t.Fatalf("unexpected attempt 2 effect: %+v", eff2)
	}
	st = res.State

	// Attempt 2 fails at t=1045 -> sets backoff 120s (next retry at 1165).
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1045,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
			ReconnectResult: ReconnectFailed, ReconnectEffectKey: eff2.EffectKey,
		}},
	})
	if err != nil || len(res.Effects) != 0 || res.State.Bridges["comlink-east"].NextRetryAtUnixSec != 1165 {
		t.Fatalf("failure 2 mismatch: err=%v effects=%d state=%+v", err, len(res.Effects), res.State.Bridges["comlink-east"])
	}
	st = res.State

	// At t=1165 -> Attempt 3 emitted with backoff 300s.
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1165,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 1 {
		t.Fatalf("attempt 3 expected 1 effect, err=%v n=%d", err, len(res.Effects))
	}
	eff3 := res.Effects[0]
	if eff3.BridgeReconnect.Attempt != 3 || eff3.BridgeReconnect.BackoffSeconds != 300 {
		t.Fatalf("unexpected attempt 3 effect: %+v", eff3)
	}
	st = res.State

	// Attempt 3 fails at t=1170 -> escalates immediately with bridge_escalate (backoff 300s).
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 1170,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
			ReconnectResult: ReconnectFailed, ReconnectEffectKey: eff3.EffectKey,
		}},
	})
	if err != nil || len(res.Effects) != 1 {
		t.Fatalf("failure 3 expected 1 escalate effect, err=%v n=%d", err, len(res.Effects))
	}
	esc := res.Effects[0]
	if esc.Kind != EffectBridgeEscalate || esc.BridgeEscalate == nil ||
		esc.BridgeEscalate.FailedAttempts != 3 ||
		esc.BridgeEscalate.BackoffSeconds != 300 ||
		esc.BridgeEscalate.ReasonCode != ReasonBridgeReconnectExhausted {
		t.Fatalf("unexpected escalate effect: %+v", esc)
	}
	if esc.EffectKey != BridgeEscalateEffectKey("comlink-east", 1, 3) {
		t.Fatalf("escalate EffectKey mismatch: %q", esc.EffectKey)
	}
	st = res.State

	// Further ticks while escalated -> 0 effects (latched until recovery).
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 2000,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateUnavailable, OnlinePeers: 0, ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("post-escalation expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}
	st = res.State

	// Recovery resets state and increments Epoch so future outage gets fresh deterministic EffectKeys.
	res, err = ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 2100,
		Observations: []BridgeObservation{{
			BridgeID: "comlink-east", State: BridgeStateHealthy, OnlinePeers: 2, ActiveRemoteTasks: 2,
		}},
	})
	if err != nil || len(res.Effects) != 0 {
		t.Fatalf("recovery expected 0 effects, err=%v n=%d", err, len(res.Effects))
	}
	if res.State.Bridges["comlink-east"].Epoch != 2 || res.State.Bridges["comlink-east"].Escalated {
		t.Fatalf("recovery did not reset state: %+v", res.State.Bridges["comlink-east"])
	}
}

func TestZeroURLsRejectedEverywhere(t *testing.T) {
	badURLs := []string{
		"https://bridge.example.com",
		"http://127.0.0.1:8080/api",
		"wss://peer.internal/ws",
		"ws://localhost:9000",
		"file:///etc/passwd",
		"bridge.local:8443",
		"bridge/path",
		"bridge?token=secret",
		"user@host",
	}
	for _, u := range badURLs {
		_, err := ReduceBridgeWatch(BridgeWatchState{}, BridgeWatchInput{
			NowUnixSec: 1000,
			Observations: []BridgeObservation{{
				BridgeID: u, State: BridgeStateUnavailable,
			}},
		})
		if !errors.Is(err, ErrURLRejected) {
			t.Fatalf("BridgeWatch accepted URL %q: err=%v", u, err)
		}

		_, err = ReduceLineage(LineageState{}, LineageInput{
			NowUnixSec: 1000,
			Edges: []LineageEdge{{
				ParentSwarmID: u, ChildSwarmID: "swm-c", Depth: 1, Verified: true,
			}},
		})
		if !errors.Is(err, ErrURLRejected) {
			t.Fatalf("Lineage accepted URL %q: err=%v", u, err)
		}
	}
}

func TestSupervisorReducePureDeterminismAndRaceSafety(t *testing.T) {
	initState := SupervisorState{}
	in := SupervisorInput{
		NowUnixSec: 1500,
		LineageEdges: []LineageEdge{
			{ParentSwarmID: "swm-p", ChildSwarmID: "swm-c2", Depth: 1, Verified: true},
			{ParentSwarmID: "swm-p", ChildSwarmID: "swm-c1", Depth: 1, Verified: true},
		},
		ChildObservations: []ChildObservation{
			{ChildSwarmID: "swm-c2", Depth: 1, BoardSeq: 9, HasUnresolvedAttention: true, AttentionSinceUnixSec: 1000},
			{ChildSwarmID: "swm-c1", Depth: 1, BoardSeq: 4, HasDeadLetter: true, DeadLetterSinceUnixSec: 1000},
		},
		BridgeObservations: []BridgeObservation{
			{BridgeID: "br-b", State: BridgeStateUnavailable},
			{BridgeID: "br-a", State: BridgeStateHealthy, OnlinePeers: 0, ActiveRemoteTasks: 1},
		},
	}

	base, err := Reduce(initState, in)
	if err != nil {
		t.Fatalf("Reduce err: %v", err)
	}
	if len(base.Effects) != 4 {
		t.Fatalf("expected 4 effects, got %d", len(base.Effects))
	}
	// Deterministic sorted order: c1, c2, br-a, br-b.
	if base.Effects[0].ChildStallAdvisory.ChildSwarmID != "swm-c1" ||
		base.Effects[1].ChildStallAdvisory.ChildSwarmID != "swm-c2" ||
		base.Effects[2].BridgeReconnect.BridgeID != "br-a" ||
		base.Effects[3].BridgeReconnect.BridgeID != "br-b" {
		t.Fatalf("non-deterministic effect ordering: %+v", base.Effects)
	}

	// Concurrent pure calls on the same input state must be race-free and identical.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Reduce(initState, in)
			if err != nil {
				t.Errorf("concurrent Reduce err: %v", err)
				return
			}
			if len(got.Effects) != len(base.Effects) {
				t.Errorf("len mismatch: %d vs %d", len(got.Effects), len(base.Effects))
				return
			}
			for j := range base.Effects {
				if got.Effects[j].EffectKey != base.Effects[j].EffectKey {
					t.Errorf("EffectKey[%d] mismatch: %q vs %q", j, got.Effects[j].EffectKey, base.Effects[j].EffectKey)
				}
			}
		}()
	}
	wg.Wait()
}

func TestBridgeWatch_RejectsURLAndInvalidReconnectResult(t *testing.T) {
	st := BridgeWatchState{
		Bridges: map[string]BridgeTrackState{
			"br-1": {BridgeID: "br-1", Epoch: 1, InFlightEffectKey: "eff-1", InFlightAttempt: 1},
		},
	}
	if _, err := ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 100,
		Observations: []BridgeObservation{{
			BridgeID: "br-1", State: BridgeStateUnavailable, ReconnectResult: ReconnectOutcome("https://evil.example"),
		}},
	}); err == nil || !errors.Is(err, ErrURLRejected) {
		t.Fatalf("expected ErrURLRejected, got %v", err)
	}
	if _, err := ReduceBridgeWatch(st, BridgeWatchInput{
		NowUnixSec: 100,
		Observations: []BridgeObservation{{
			BridgeID: "br-1", State: BridgeStateUnavailable, ReconnectResult: ReconnectOutcome("timeout"),
		}},
	}); err == nil || !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}
	// FailedAttempts==3 rehydrated tracker escalates once even before backoff elapses.
	st3 := BridgeWatchState{
		Bridges: map[string]BridgeTrackState{
			"br-1": {BridgeID: "br-1", Epoch: 1, FailedAttempts: 3, NextRetryAtUnixSec: 9999},
		},
	}
	res, err := ReduceBridgeWatch(st3, BridgeWatchInput{
		NowUnixSec:   100,
		Observations: []BridgeObservation{{BridgeID: "br-1", State: BridgeStateUnavailable}},
	})
	if err != nil || len(res.Effects) != 1 || res.Effects[0].Kind != EffectBridgeEscalate || !res.State.Bridges["br-1"].Escalated {
		t.Fatalf("expected single bridge_escalate, got res=%+v err=%v", res, err)
	}
}

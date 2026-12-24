package supervisor

import (
	"context"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/treewatch"
)

func replayObID(name string) string {
	return obligationIDForKey("dec23_replay:" + name)
}

func dec23BaseTime() time.Time {
	return time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
}

type replayHarness struct {
	t      *testing.T
	ctx    context.Context
	dbPath string
	clk    *testkit.FakeClock
	port   *nectere.MemoryWatchPort
	store  *Store
	rec    *Reconciler
	cfg    Config
}

func newReplayHarness(t *testing.T, t0 time.Time, shadow bool, bridge nectere.WatchBridgeStatus) *replayHarness {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "replay.db")
	clk := testkit.NewFakeClock(t0)
	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock:  clk,
		Bridge: bridge,
	})
	st, err := OpenStore(ctx, dbPath, StoreOptions{
		Clock:                clk,
		ShadowMode:           shadow,
		ApplyShadowOnStartup: true,
	})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = shadow
	cfg.ApplyShadowOnStartup = true

	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	return &replayHarness{
		t:      t,
		ctx:    ctx,
		dbPath: dbPath,
		clk:    clk,
		port:   port,
		store:  st,
		rec:    rec,
		cfg:    cfg,
	}
}

func (h *replayHarness) tickAt(target time.Time) TickResult {
	h.t.Helper()
	cur := h.clk.Now()
	if target.After(cur) {
		h.clk.Advance(target.Sub(cur))
	}
	res, err := h.rec.Tick(h.ctx)
	if err != nil {
		h.t.Fatalf("Tick at %s failed: %v", target.Format(time.RFC3339), err)
	}
	return res
}

func (h *replayHarness) step5s(until time.Time) {
	h.t.Helper()
	for !h.clk.Now().After(until) {
		if _, err := h.rec.Tick(h.ctx); err != nil {
			h.t.Fatalf("Tick at %s failed: %v", h.clk.Now().Format(time.RFC3339), err)
		}
		if h.clk.Now().Equal(until) {
			break
		}
		h.clk.Advance(DefaultTickInterval)
	}
}

func (h *replayHarness) assertVerifyLogValid(minEntries uint64) VerifyLogReport {
	h.t.Helper()
	rep, err := VerifyLog(h.dbPath)
	if err != nil || !rep.Valid {
		h.t.Fatalf("VerifyLog(%s) failed: rep=%+v err=%v", h.dbPath, rep, err)
	}
	if rep.EntriesChecked < minEntries {
		h.t.Fatalf("VerifyLog(%s): checked %d entries, want >= %d", h.dbPath, rep.EntriesChecked, minEntries)
	}
	return rep
}

func (h *replayHarness) assertZeroShadowMutations() {
	h.t.Helper()
	if len(h.port.ProbeCalls()) != 0 || len(h.port.EscalateCalls()) != 0 || len(h.port.ReconnectCalls()) != 0 {
		h.t.Fatalf("shadow mode emitted WatchPort mutations: probes=%d escalates=%d reconnects=%d",
			len(h.port.ProbeCalls()), len(h.port.EscalateCalls()), len(h.port.ReconnectCalls()))
	}
	decs, err := h.store.ListDecisions(h.ctx, "", 0, false)
	if err != nil || len(decs) == 0 {
		h.t.Fatalf("expected shadow decision_log entries, got %d err=%v", len(decs), err)
	}
	for _, d := range decs {
		if !d.Shadow || d.Dispatched {
			h.t.Fatalf("shadow decision must have Shadow=true Dispatched=false: %+v", d)
		}
	}
}

func seedDec23Child(port *nectere.MemoryWatchPort, rootID, childID, grantHash string) {
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       rootID,
		Status:        "active",
		Depth:         0,
		RootSwarmID:   rootID,
		ChildSwarmIDs: []string{childID},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       childID,
		Status:        "waiting",
		Depth:         1,
		RootSwarmID:   rootID,
		ParentSwarmID: rootID,
	})
	port.SetLineageEdges([]nectere.WatchLineageEdge{{
		RootSwarmID:         rootID,
		ParentSwarmID:       rootID,
		ChildSwarmID:        childID,
		Depth:               1,
		DelegationGrantHash: grantHash,
	}})
}

// TestOvernightReplay_StallA_R00FariGoldenV2_TagMismatchUnmatchable replays Dec 23 Stall (a):
// r00_fari_golden_v2 (tag-mismatch / eligible_workers == 0 unclaimed ready task).
//
// DefaultPolicy constants verified:
//   - dispatchwatch.DefaultUnmatchableThreshold == 60s (strictly >60s -> first probe at t0+65s on 5s ticks)
//   - dispatchwatch.DefaultBaseBackoff == 30s (probe 2 at t0+95s, escalate at t0+155s, dead-letter at t0+275s)
//   - dispatchwatch.MaxProbeAttempts == 2, MaxTotalAttempts == 3
func TestOvernightReplay_StallA_R00FariGoldenV2_TagMismatchUnmatchable(t *testing.T) {
	if dispatchwatch.DefaultUnmatchableThreshold != 60*time.Second ||
		dispatchwatch.DefaultBaseBackoff != 30*time.Second ||
		dispatchwatch.MaxProbeAttempts != 2 ||
		dispatchwatch.MaxTotalAttempts != 3 {
		t.Fatalf("unexpected dispatchwatch DefaultPolicy constants")
	}

	const (
		rootID  = "swm-dec23-root"
		childID = "swm-r00-fari-golden-v2"
	)
	obID := replayObID("r00_fari_golden_v2")

	t.Run("active_auto_repaired_under_2m", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: false, State: "unconfigured"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r00")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:         obID,
			Class:                "task_lease",
			Generation:           1,
			Epoch:                1,
			State:                "pending",
			TagMismatch:          true,
			EligibleWorkers:      0,
			RejectedReasonCounts: map[string]int{"tag_mismatch": 4},
		})

		var repairedAt time.Time
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			if swarmID == childID && req.ObligationID == obID {
				repairedAt = h.clk.Now()
				// Simulate Nectere dispatcher widening/reconciling worker pool, leasing task,
				// and resuming the child swarm from waiting -> active.
				h.port.UpsertSwarm(nectere.WatchSwarmSummary{
					SwarmID:       childID,
					Status:        "active",
					Depth:         1,
					RootSwarmID:   rootID,
					ParentSwarmID: rootID,
				})
				h.port.UpsertObligation(childID, nectere.WatchObligation{
					ObligationID:    obID,
					Class:           "task_lease",
					Generation:      1,
					Epoch:           1,
					State:           "running",
					TagMismatch:     false,
					EligibleWorkers: 2,
				})
			}
			return nectere.WatchProbeResult{}, false, nil
		})

		// Run 5s ticks across 5 simulated minutes.
		h.step5s(t0.Add(5 * time.Minute))

		if repairedAt.IsZero() {
			t.Fatalf("r00_fari_golden_v2 was never probed/repaired")
		}
		latency := repairedAt.Sub(t0)
		if latency != 65*time.Second || latency >= 2*time.Minute {
			t.Fatalf("r00_fari_golden_v2 repair latency = %v (at %s), want exact DefaultPolicy 65s (<2m)", latency, repairedAt.Format(time.RFC3339))
		}
		if got := len(h.port.ProbeCalls()); got != 1 {
			t.Fatalf("expected exactly 1 probe (zero storm), got %d", got)
		}
		if got := len(h.port.EscalateCalls()); got != 0 {
			t.Fatalf("expected 0 escalations after auto-repair, got %d", got)
		}
		h.assertVerifyLogValid(2)
	})

	t.Run("active_unrepaired_bounded_escalate_and_latch", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: false, State: "unconfigured"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r00")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:         obID,
			Class:                "task_lease",
			Generation:           1,
			Epoch:                1,
			State:                "pending",
			TagMismatch:          true,
			EligibleWorkers:      0,
			RejectedReasonCounts: map[string]int{"tag_mismatch": 4},
		})

		var probeTimes, escTimes []time.Time
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			probeTimes = append(probeTimes, h.clk.Now())
			return nectere.WatchProbeResult{}, false, nil
		})
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			escTimes = append(escTimes, h.clk.Now())
			return nectere.WatchEscalateResult{}, false, nil
		})

		// Tick at key 5s grid points through 15 simulated minutes.
		h.step5s(t0.Add(5 * time.Minute))
		// Advance further in 30s steps to +15m to verify dead-letter + treewatch parent advisory latch with zero storm.
		for step := 1; step <= 20; step++ {
			h.tickAt(t0.Add(5*time.Minute + time.Duration(step)*30*time.Second))
		}

		if len(probeTimes) != 2 {
			t.Fatalf("expected exactly 2 probes, got %d (%v)", len(probeTimes), probeTimes)
		}
		if probeTimes[0].Sub(t0) != 65*time.Second || probeTimes[1].Sub(t0) != 95*time.Second {
			t.Fatalf("unexpected DefaultPolicy probe timestamps: p1=%v p2=%v (want 65s, 95s; both <2m)",
				probeTimes[0].Sub(t0), probeTimes[1].Sub(t0))
		}
		if len(escTimes) == 0 || escTimes[0].Sub(t0) != 155*time.Second {
			t.Fatalf("expected dispatch escalate at exact DefaultPolicy 155s (65+30+60s), got %v", escTimes)
		}
		// Verify parent escalation occurred (dispatch escalate + bounded treewatch dead-letter advisory).
		if countEscalatesWithParent(h.port.EscalateCalls(), childID, rootID) < 1 || len(h.port.EscalateCalls()) > 3 {
			t.Fatalf("expected bounded parent escalation (1..3 total), got %+v", h.port.EscalateCalls())
		}
		latched, err := h.store.IsDeadLetterLatched(h.ctx, childID, obID, 1, 1)
		if err != nil || !latched {
			t.Fatalf("expected dead-letter latch on (gen=1, epoch=1), got latched=%v err=%v", latched, err)
		}
		h.assertVerifyLogValid(4)
	})

	t.Run("shadow_zero_mutations", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, true, nectere.WatchBridgeStatus{Configured: false, State: "unconfigured"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r00")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:    obID,
			Class:           "task_lease",
			Generation:      1,
			Epoch:           1,
			State:           "pending",
			TagMismatch:     true,
			EligibleWorkers: 0,
		})

		for _, off := range []time.Duration{0, 65 * time.Second, 95 * time.Second, 155 * time.Second, 275 * time.Second} {
			h.tickAt(t0.Add(off))
		}
		h.assertZeroShadowMutations()
		h.assertVerifyLogValid(4)
	})
}

// TestOvernightReplay_StallB_R02CtrlViewpoint_SilentPinnedRemoteReview replays Dec 23 Stall (b):
// r02_ctrl_viewpoint (post-restart dropped/silent pinned remote review).
//
// DefaultPolicy constants verified:
//   - DefaultReviewProbeInitial == 30s, DefaultReviewMaxProbes == 2, backoff multiplier == 2
//   - Silent probe 1 at t0+30s (<2m), probe 2 at t0+60s (<2m), escalate at t0+120s (zero reviewer swap)
//   - Confirmed-loss pinned review escalates immediately at t0+0s (<2m) with policy_widening (0 probes/swaps)
func TestOvernightReplay_StallB_R02CtrlViewpoint_SilentPinnedRemoteReview(t *testing.T) {
	if DefaultReviewProbeInitial != 30*time.Second || DefaultReviewMaxProbes != 2 {
		t.Fatalf("unexpected reviewwatch DefaultConfig constants")
	}

	const (
		rootID  = "swm-dec23-root"
		childID = "swm-r02-ctrl-viewpoint"
	)
	obID := replayObID("r02_ctrl_viewpoint")

	t.Run("active_silent_probe_repaired_under_2m", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r02")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  obID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ProbeEligible: true,
		})

		var repairedAt time.Time
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			if swarmID == childID && req.ObligationID == obID {
				repairedAt = h.clk.Now()
				// Same-slot probe wakes pinned remote witness -> review settles without swapping reviewer.
				h.port.UpsertObligation(childID, nectere.WatchObligation{
					ObligationID:  obID,
					Class:         "witness_review",
					Generation:    1,
					Epoch:         1,
					State:         "settled",
					Transport:     "remote_comlink",
					Pinned:        true,
					ProbeEligible: false,
				})
			}
			return nectere.WatchProbeResult{}, false, nil
		})

		h.step5s(t0.Add(4 * time.Minute))

		if repairedAt.IsZero() {
			t.Fatalf("r02_ctrl_viewpoint pinned remote review was never probed/repaired")
		}
		if latency := repairedAt.Sub(t0); latency != 30*time.Second || latency >= 2*time.Minute {
			t.Fatalf("r02_ctrl_viewpoint repair latency = %v, want exact DefaultPolicy 30s (<2m)", latency)
		}
		if len(h.port.ProbeCalls()) != 1 || h.port.ProbeCalls()[0].Request.ObligationID != obID {
			t.Fatalf("expected strictly 1 same-slot probe, got %+v", h.port.ProbeCalls())
		}
		if len(h.port.EscalateCalls()) != 0 {
			t.Fatalf("expected 0 escalations after probe repair, got %d", len(h.port.EscalateCalls()))
		}
		h.assertVerifyLogValid(2)
	})

	t.Run("active_persistent_silent_pinned_bounded_escalate_no_swap", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r02")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  obID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ProbeEligible: true,
		})

		var probeTimes, escTimes []time.Time
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			probeTimes = append(probeTimes, h.clk.Now())
			return nectere.WatchProbeResult{}, false, nil
		})
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			escTimes = append(escTimes, h.clk.Now())
			return nectere.WatchEscalateResult{}, false, nil
		})

		h.step5s(t0.Add(4 * time.Minute))
		// Continue ticking to +10m to prove zero probe storm.
		for step := 1; step <= 12; step++ {
			h.tickAt(t0.Add(4*time.Minute + time.Duration(step)*30*time.Second))
		}

		if len(probeTimes) != 2 {
			t.Fatalf("expected strictly 2 same-slot probes, got %d (%v)", len(probeTimes), probeTimes)
		}
		if probeTimes[0].Sub(t0) != 30*time.Second || probeTimes[1].Sub(t0) != 60*time.Second {
			t.Fatalf("unexpected DefaultPolicy review probe latencies: p1=%v p2=%v (want 30s, 60s; both <2m)",
				probeTimes[0].Sub(t0), probeTimes[1].Sub(t0))
		}
		if len(escTimes) == 0 || escTimes[0].Sub(t0) != 120*time.Second {
			t.Fatalf("expected review escalation at exact DefaultPolicy 120s (30+30+60s), got %v", escTimes)
		}
		if countEscalatesWithParent(h.port.EscalateCalls(), childID, rootID) < 1 {
			t.Fatalf("expected parent escalation to %s, got %+v", rootID, h.port.EscalateCalls())
		}
		h.assertVerifyLogValid(3)
	})

	t.Run("active_confirmed_loss_pinned_immediate_parent_escalate_under_2m", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r02")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  obID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ConfirmedLoss: true,
			ProbeEligible: true,
		})

		var escAt time.Time
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			if escAt.IsZero() {
				escAt = h.clk.Now()
			}
			return nectere.WatchEscalateResult{}, false, nil
		})

		h.tickAt(t0)
		h.tickAt(t0.Add(30 * time.Second))
		h.tickAt(t0.Add(2 * time.Minute))

		if escAt.IsZero() || escAt.Sub(t0) != 0 {
			t.Fatalf("expected immediate parent escalation at t0+0s (<2m), got %v", escAt)
		}
		if len(h.port.ProbeCalls()) != 0 {
			t.Fatalf("confirmed-loss pinned slot must send 0 probes/swaps, got %d", len(h.port.ProbeCalls()))
		}
		if len(h.port.EscalateCalls()) != 1 || h.port.EscalateCalls()[0].Request.ReasonCode != string(contract.ReasonPolicyWidening) ||
			h.port.EscalateCalls()[0].Request.ParentSwarmID != rootID {
			t.Fatalf("unexpected confirmed-loss pinned escalate calls: %+v", h.port.EscalateCalls())
		}
		h.assertVerifyLogValid(1)
	})

	t.Run("shadow_zero_mutations", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, true, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-r02")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  obID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ProbeEligible: true,
		})

		for _, off := range []time.Duration{0, 30 * time.Second, 60 * time.Second, 120 * time.Second} {
			h.tickAt(t0.Add(off))
		}
		h.assertZeroShadowMutations()
		h.assertVerifyLogValid(3)
	})
}

// TestOvernightReplay_StallC_N06FariCtrl_ComlinkBridgeAndDroppedWitness replays Dec 23 Stall (c):
// n06_fari_ctrl (Comlink bridge unavailable / invalid_request latch + dropped remote witness).
//
// DefaultPolicy constants verified:
//   - treewatch.BridgeBackoffSec1 == 30s, BridgeBackoffSec2 == 120s, BridgeBackoffSec3 == 300s
//   - treewatch.BridgeMaxFailedAttempts == 3
//   - Reconnect #1 at t0+0s (<2m), #2 at t0+35s (<2m), #3 at t0+160s, bridge_escalate at t0+165s
func TestOvernightReplay_StallC_N06FariCtrl_ComlinkBridgeAndDroppedWitness(t *testing.T) {
	if treewatch.BridgeBackoffSec1 != 30 ||
		treewatch.BridgeBackoffSec2 != 120 ||
		treewatch.BridgeBackoffSec3 != 300 ||
		treewatch.BridgeMaxFailedAttempts != 3 {
		t.Fatalf("unexpected treewatch BridgeWatch constants")
	}

	const (
		rootID  = "swm-dec23-root"
		childID = "swm-n06-fari-ctrl"
	)
	witnessObID := replayObID("n06_fari_ctrl_witness")

	t.Run("active_bridge_and_dropped_witness_repaired_under_2m", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-n06")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  witnessObID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Orphaned:      true,
			ConfirmedLoss: true,
			ProbeEligible: true,
		})

		var bridgeRepairedAt, witnessRepairedAt time.Time
		h.port.SetReconnectHook(func(req nectere.WatchReconnectRequest) (nectere.WatchReconnectResult, bool, error) {
			bridgeRepairedAt = h.clk.Now()
			h.port.SetBridgeStatus(nectere.WatchBridgeStatus{Configured: true, State: "connected", HasError: false})
			cfgTrue := true
			return nectere.WatchReconnectResult{
				EffectKey:  req.EffectKey,
				Triggered:  true,
				Status:     "accepted",
				State:      "connected",
				Configured: &cfgTrue,
				Attempt:    1,
			}, true, nil
		})
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			if swarmID == childID && req.ObligationID == witnessObID {
				witnessRepairedAt = h.clk.Now()
				h.port.UpsertObligation(childID, nectere.WatchObligation{
					ObligationID:  witnessObID,
					Class:         "witness_review",
					Generation:    1,
					Epoch:         1,
					State:         "settled",
					Transport:     "remote_comlink",
					Orphaned:      false,
					ConfirmedLoss: false,
					ProbeEligible: false,
				})
			}
			return nectere.WatchProbeResult{}, false, nil
		})

		h.step5s(t0.Add(3 * time.Minute))

		if bridgeRepairedAt.IsZero() || witnessRepairedAt.IsZero() {
			t.Fatalf("expected both bridge (%v) and dropped witness (%v) repaired", bridgeRepairedAt, witnessRepairedAt)
		}
		if bridgeRepairedAt.Sub(t0) >= 2*time.Minute || witnessRepairedAt.Sub(t0) >= 2*time.Minute {
			t.Fatalf("repair exceeded 2m: bridge=%v witness=%v", bridgeRepairedAt.Sub(t0), witnessRepairedAt.Sub(t0))
		}
		if len(h.port.ProbeCalls()) != 1 {
			t.Fatalf("expected strictly 1 witness repair probe, got %d", len(h.port.ProbeCalls()))
		}
		h.assertVerifyLogValid(2)
	})

	t.Run("active_invalid_request_latch_and_silent_dropped_witness_bounded", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-n06")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  witnessObID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Orphaned:      true,
			ProbeEligible: true,
		})

		var reconnectTimes, probeTimes, escTimes []time.Time
		invalidReqErr := nectere.NewWatchPortError(http.StatusBadRequest, "invalid_request",
			contract.ErrKindInvalid, contract.ReasonInvalidID, "comlink bridge invalid_request latch", 0)

		h.port.SetReconnectHook(func(req nectere.WatchReconnectRequest) (nectere.WatchReconnectResult, bool, error) {
			reconnectTimes = append(reconnectTimes, h.clk.Now())
			return nectere.WatchReconnectResult{}, true, invalidReqErr
		})
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			probeTimes = append(probeTimes, h.clk.Now())
			return nectere.WatchProbeResult{}, false, nil
		})
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			escTimes = append(escTimes, h.clk.Now())
			return nectere.WatchEscalateResult{}, false, nil
		})

		// Run 5s ticks through 4 minutes, then 30s ticks to +10 minutes to prove zero storm.
		h.step5s(t0.Add(4 * time.Minute))
		for step := 1; step <= 12; step++ {
			h.tickAt(t0.Add(4*time.Minute + time.Duration(step)*30*time.Second))
		}

		if len(reconnectTimes) != 3 {
			t.Fatalf("expected strictly 3 bridge reconnect attempts before latch, got %d (%v)", len(reconnectTimes), reconnectTimes)
		}
		if reconnectTimes[0].Sub(t0) != 0 || reconnectTimes[1].Sub(t0) != 35*time.Second || reconnectTimes[2].Sub(t0) != 160*time.Second {
			t.Fatalf("unexpected DefaultPolicy bridge reconnect schedule: %v (want 0s, 35s, 160s)", reconnectTimes)
		}
		if len(probeTimes) != 2 || probeTimes[0].Sub(t0) != 30*time.Second || probeTimes[1].Sub(t0) != 60*time.Second {
			t.Fatalf("unexpected dropped witness probe schedule: %v (want 30s, 60s; both <2m)", probeTimes)
		}
		if len(escTimes) < 2 {
			t.Fatalf("expected both witness escalate (120s) and bridge_escalate (165s), got %v", escTimes)
		}
		if escTimes[0].Sub(t0) != 120*time.Second || escTimes[1].Sub(t0) != 165*time.Second {
			t.Fatalf("expected escalates at exact DefaultPolicy 120s (witness) and 165s (bridge), got %v", escTimes)
		}
		bridgeLatched, err := h.store.IsDeadLetterLatched(h.ctx, ControlSwarmID, BridgeObligationID, 0, 1)
		if err != nil || !bridgeLatched {
			t.Fatalf("expected global bridge dead-letter latch, got latched=%v err=%v", bridgeLatched, err)
		}
		h.assertVerifyLogValid(6)
	})

	t.Run("shadow_zero_mutations", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, true, nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-n06")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  witnessObID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Orphaned:      true,
			ProbeEligible: true,
		})

		for _, off := range []time.Duration{0, 30 * time.Second, 60 * time.Second, 90 * time.Second, 210 * time.Second, 600 * time.Second} {
			h.tickAt(t0.Add(off))
		}
		h.assertZeroShadowMutations()
		h.assertVerifyLogValid(4)
	})
}

// TestOvernightReplay_StallD_GatePreregFreeze_AccordVoterIncapable replays Dec 23 Stall (d):
// gate-prereg-freeze (remote-voter Accord lacking nex_accord_vote capability).
//
// DefaultPolicy constants verified:
//   - accordwatch.DefaultBackoffThirdSec == 600s, DefaultMaxProbes == 2, DefaultMaxAttempts == 3
//   - Immediate parent escalation at t0+0s (<2m) with reason=accord_voter_incapable and 0 probes
//   - Dead-letter latch at t0+600s, 0 further mutations forever
func TestOvernightReplay_StallD_GatePreregFreeze_AccordVoterIncapable(t *testing.T) {
	defPol := accordwatch.DefaultPolicyConfig()
	if defPol.BackoffThirdSec != 600 || defPol.MaxProbes != 2 || defPol.MaxAttempts != 3 {
		t.Fatalf("unexpected accordwatch DefaultPolicyConfig: %+v", defPol)
	}

	const (
		rootID  = "swm-dec23-root"
		childID = "swm-gate-prereg-freeze"
	)
	gateObID := replayObID("gate-prereg-freeze")

	t.Run("active_immediate_parent_escalation_under_2m_and_latch", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-prereg")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  gateObID,
			Class:         "accord_gate",
			Generation:    1,
			Epoch:         1,
			State:         "voting_open",
			Transport:     "remote_comlink",
			AccordCapable: boolPtr(false),
		})

		var accordEscAt time.Time
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			if swarmID == childID && req.ReasonCode == string(accordwatch.ReasonAccordVoterIncapable) && accordEscAt.IsZero() {
				accordEscAt = h.clk.Now()
			}
			return nectere.WatchEscalateResult{}, false, nil
		})

		// Tick at t0, 5s intervals to +2m, then key intervals through +20m (past 600s latch).
		h.step5s(t0.Add(2 * time.Minute))
		for _, off := range []time.Duration{
			5 * time.Minute,
			9*time.Minute + 55*time.Second,
			10 * time.Minute,
			15 * time.Minute,
			20 * time.Minute,
		} {
			h.tickAt(t0.Add(off))
		}

		if accordEscAt.IsZero() || accordEscAt.Sub(t0) != 0 {
			t.Fatalf("expected immediate parent escalation at t0+0s (<2m), got %v", accordEscAt)
		}
		// Never probe an incapable remote voter!
		if len(h.port.ProbeCalls()) != 0 {
			t.Fatalf("accordwatch must NEVER probe incapable remote voter, got %d probes", len(h.port.ProbeCalls()))
		}

		// Verify exact accord escalation payload (reason_code + parent_swarm_id) and zero duplicate accord escalations.
		var accordEscCount int
		for _, esc := range h.port.EscalateCalls() {
			if esc.SwarmID == childID && esc.Request.ReasonCode == string(accordwatch.ReasonAccordVoterIncapable) {
				accordEscCount++
				if esc.Request.ParentSwarmID != rootID {
					t.Fatalf("expected ParentSwarmID=%q, got %q", rootID, esc.Request.ParentSwarmID)
				}
			}
		}
		if accordEscCount != 1 {
			t.Fatalf("expected strictly 1 accord_voter_incapable escalation (zero storm), got %d", accordEscCount)
		}

		latched, err := h.store.IsDeadLetterLatched(h.ctx, childID, gateObID, 1, 1)
		if err != nil || !latched {
			t.Fatalf("expected accord obligation latched in dead-letter after 600s cooldown, got latched=%v err=%v", latched, err)
		}
		h.assertVerifyLogValid(2)
	})

	t.Run("shadow_zero_mutations", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, true, nectere.WatchBridgeStatus{Configured: true, State: "connected"})
		seedDec23Child(h.port, rootID, childID, "sha256:grant-dec23-prereg")
		h.port.UpsertObligation(childID, nectere.WatchObligation{
			ObligationID:  gateObID,
			Class:         "accord_gate",
			Generation:    1,
			Epoch:         1,
			State:         "voting_open",
			Transport:     "remote_comlink",
			AccordCapable: boolPtr(false),
		})

		for _, off := range []time.Duration{0, 60 * time.Second, 600 * time.Second, 900 * time.Second} {
			h.tickAt(t0.Add(off))
		}
		h.assertZeroShadowMutations()
		h.assertVerifyLogValid(2)
	})
}

// TestOvernightReplay_AllFourDec23StallsCombined replays all 4 Dec 23 stalls concurrently
// under one supervisor.Reconciler with DefaultConfig() (2/min per-swarm, 6/min global, 3 attempts),
// asserting every stall is detected & repaired or parent-escalated in <2 simulated minutes,
// bounded total mutations (zero storm), valid VerifyLog, and 0 mutations in --shadow mode.
func TestOvernightReplay_AllFourDec23StallsCombined(t *testing.T) {
	const (
		rootID = "swm-dec23-overnight-root"
		swA    = "swm-r00-fari-golden-v2"
		swB    = "swm-r02-ctrl-viewpoint"
		swC    = "swm-n06-fari-ctrl"
		swD    = "swm-gate-prereg-freeze"
	)
	obA := replayObID("combined:r00_fari_golden_v2")
	obB := replayObID("combined:r02_ctrl_viewpoint")
	obC := replayObID("combined:n06_fari_ctrl")
	obD := replayObID("combined:gate-prereg-freeze")

	seedAllFour := func(port *nectere.MemoryWatchPort) {
		port.UpsertSwarm(nectere.WatchSwarmSummary{
			SwarmID:       rootID,
			Status:        "active",
			Depth:         0,
			RootSwarmID:   rootID,
			ChildSwarmIDs: []string{swA, swB, swC, swD},
		})
		for _, cid := range []string{swA, swB, swC, swD} {
			port.UpsertSwarm(nectere.WatchSwarmSummary{
				SwarmID:       cid,
				Status:        "waiting",
				Depth:         1,
				RootSwarmID:   rootID,
				ParentSwarmID: rootID,
			})
		}
		port.SetLineageEdges([]nectere.WatchLineageEdge{
			{RootSwarmID: rootID, ParentSwarmID: rootID, ChildSwarmID: swA, Depth: 1, DelegationGrantHash: "sha256:grant-a"},
			{RootSwarmID: rootID, ParentSwarmID: rootID, ChildSwarmID: swB, Depth: 1, DelegationGrantHash: "sha256:grant-b"},
			{RootSwarmID: rootID, ParentSwarmID: rootID, ChildSwarmID: swC, Depth: 1, DelegationGrantHash: "sha256:grant-c"},
			{RootSwarmID: rootID, ParentSwarmID: rootID, ChildSwarmID: swD, Depth: 1, DelegationGrantHash: "sha256:grant-d"},
		})

		// (a) r00_fari_golden_v2
		port.UpsertObligation(swA, nectere.WatchObligation{
			ObligationID:         obA,
			Class:                "task_lease",
			Generation:           1,
			Epoch:                1,
			State:                "pending",
			TagMismatch:          true,
			EligibleWorkers:      0,
			RejectedReasonCounts: map[string]int{"tag_mismatch": 4},
		})
		// (b) r02_ctrl_viewpoint
		port.UpsertObligation(swB, nectere.WatchObligation{
			ObligationID:  obB,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ProbeEligible: true,
		})
		// (c) n06_fari_ctrl (Comlink bridge unavailable + dropped remote witness)
		port.UpsertObligation(swC, nectere.WatchObligation{
			ObligationID:  obC,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Orphaned:      true,
			ConfirmedLoss: true,
			ProbeEligible: true,
		})
		// (d) gate-prereg-freeze (incapable remote Accord voter)
		port.UpsertObligation(swD, nectere.WatchObligation{
			ObligationID:  obD,
			Class:         "accord_gate",
			Generation:    1,
			Epoch:         1,
			State:         "voting_open",
			Transport:     "remote_comlink",
			AccordCapable: boolPtr(false),
		})
	}

	// 1. Active overnight replay: all 4 stalls repaired or parent-escalated in < 2 simulated minutes!
	t.Run("active_all_four_under_2m", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, false, nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		})
		seedAllFour(h.port)

		var mu sync.Mutex
		resolvedAt := make(map[string]time.Time)

		h.port.SetReconnectHook(func(req nectere.WatchReconnectRequest) (nectere.WatchReconnectResult, bool, error) {
			mu.Lock()
			if _, ok := resolvedAt["c_bridge"]; !ok {
				resolvedAt["c_bridge"] = h.clk.Now()
			}
			mu.Unlock()
			h.port.SetBridgeStatus(nectere.WatchBridgeStatus{Configured: true, State: "connected", HasError: false})
			cfgTrue := true
			return nectere.WatchReconnectResult{
				EffectKey:  req.EffectKey,
				Triggered:  true,
				Status:     "accepted",
				State:      "connected",
				Configured: &cfgTrue,
				Attempt:    1,
			}, true, nil
		})
		h.port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			mu.Lock()
			now := h.clk.Now()
			switch swarmID {
			case swA:
				if _, ok := resolvedAt["a_r00"]; !ok {
					resolvedAt["a_r00"] = now
				}
				h.port.UpsertSwarm(nectere.WatchSwarmSummary{
					SwarmID:       swA,
					Status:        "active",
					Depth:         1,
					RootSwarmID:   rootID,
					ParentSwarmID: rootID,
				})
				h.port.UpsertObligation(swA, nectere.WatchObligation{
					ObligationID: obA, Class: "task_lease", Generation: 1, Epoch: 1,
					State: "running", TagMismatch: false, EligibleWorkers: 2,
				})
			case swB:
				if _, ok := resolvedAt["b_r02"]; !ok {
					resolvedAt["b_r02"] = now
				}
				h.port.UpsertObligation(swB, nectere.WatchObligation{
					ObligationID: obB, Class: "witness_review", Generation: 1, Epoch: 1,
					State: "settled", Transport: "remote_comlink", Pinned: true,
				})
			case swC:
				if _, ok := resolvedAt["c_witness"]; !ok {
					resolvedAt["c_witness"] = now
				}
				h.port.UpsertObligation(swC, nectere.WatchObligation{
					ObligationID: obC, Class: "witness_review", Generation: 1, Epoch: 1,
					State: "settled", Transport: "remote_comlink",
				})
			}
			mu.Unlock()
			return nectere.WatchProbeResult{}, false, nil
		})
		h.port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
			mu.Lock()
			if swarmID == swD && req.ParentSwarmID == rootID && req.ReasonCode == string(accordwatch.ReasonAccordVoterIncapable) {
				if _, ok := resolvedAt["d_prereg"]; !ok {
					resolvedAt["d_prereg"] = h.clk.Now()
				}
			}
			mu.Unlock()
			return nectere.WatchEscalateResult{}, false, nil
		})

		// Run 5s ticks across the first 3 minutes, then 1m ticks to +15m to verify post-recovery stability.
		h.step5s(t0.Add(3 * time.Minute))
		for m := 4; m <= 15; m++ {
			h.tickAt(t0.Add(time.Duration(m) * time.Minute))
		}

		// Assert every single one of the 4 Dec 23 stalls resolved/escalated in < 2 simulated minutes.
		for _, key := range []string{"a_r00", "b_r02", "c_bridge", "c_witness", "d_prereg"} {
			at, ok := resolvedAt[key]
			if !ok {
				t.Fatalf("stall %q was never repaired or parent-escalated", key)
			}
			if lat := at.Sub(t0); lat >= 2*time.Minute {
				t.Fatalf("stall %q latency = %v (at %s), want < 2m", key, lat, at.Format(time.RFC3339))
			}
		}

		// Assert bounded total mutations (zero storm).
		if got := len(h.port.ProbeCalls()); got != 3 {
			t.Fatalf("expected strictly 3 total probes (a, b, c_witness), got %d", got)
		}
		if got := len(h.port.ReconnectCalls()); got > 1 {
			t.Fatalf("expected <=1 bridge reconnect after recovery, got %d", got)
		}
		if got := len(h.port.EscalateCalls()); got < 1 || got > 4 {
			t.Fatalf("expected bounded escalations for swD (1..4 total across 15m), got %d (%+v)", got, h.port.EscalateCalls())
		}
		h.assertVerifyLogValid(5)
	})

	// 2. Shadow twin: runs the exact same 4-stall overnight schedule with strictly 0 mutations!
	t.Run("shadow_all_four_zero_mutations", func(t *testing.T) {
		t0 := dec23BaseTime()
		h := newReplayHarness(t, t0, true, nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		})
		seedAllFour(h.port)

		for _, off := range []time.Duration{
			0, 30 * time.Second, 65 * time.Second, 95 * time.Second,
			155 * time.Second, 210 * time.Second, 600 * time.Second,
		} {
			h.tickAt(t0.Add(off))
		}
		h.assertZeroShadowMutations()
		h.assertVerifyLogValid(8)
	})
}

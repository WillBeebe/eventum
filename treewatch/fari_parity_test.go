package treewatch

import (
	"os"
	"strings"
	"testing"
)

// TestFariSpecOfflineStructureAndZeroURLs verifies that treewatch.fari and
// treewatch.fari.spec exist, declare the expected Fari 5 module, exported
// decisions, and constants, and contain zero URLs.
func TestFariSpecOfflineStructureAndZeroURLs(t *testing.T) {
	fariBytes, err := os.ReadFile("treewatch.fari")
	if err != nil {
		t.Fatalf("read treewatch.fari: %v", err)
	}
	fariSrc := string(fariBytes)
	if !strings.HasPrefix(fariSrc, "fari 5\n") {
		t.Fatalf("treewatch.fari must begin with 'fari 5'")
	}
	requiredTokens := []string{
		"export application treewatch_policy",
		"export decision is_verified_child_edge(",
		"export decision eval_lineage_stall(",
		"export decision is_valid_bridge_state(",
		"export decision bridge_needs_reconnect(",
		"export decision bridge_backoff_sec(",
		"export decision eval_bridge_watch(",
		`"dead_letter"`,
		`"dead_letter_stall"`,
		`"attention"`,
		`"unresolved_attention_stall"`,
		`"open_obligations"`,
		`"coordinator_zero_progress"`,
		`"bridge_reconnect"`,
		`"bridge_escalate"`,
		`"bridge_unavailable"`,
		`"bridge_zero_online_peers"`,
		`"bridge_reconnect_exhausted"`,
		"30",
		"120",
		"300",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(fariSrc, tok) {
			t.Fatalf("treewatch.fari missing required token %q", tok)
		}
	}
	for _, forbidden := range []string{"http://", "https://", "ws://", "wss://"} {
		if strings.Contains(strings.ToLower(fariSrc), forbidden) {
			t.Fatalf("treewatch.fari must contain zero URLs, found %q", forbidden)
		}
	}

	specBytes, err := os.ReadFile("treewatch.fari.spec")
	if err != nil {
		t.Fatalf("read treewatch.fari.spec: %v", err)
	}
	specSrc := string(specBytes)
	for _, tok := range []string{
		"property backoff_bounded_30_to_300",
		"scenario treewatch_core_checks",
		"bridge_backoff_sec(1) == 30",
		"bridge_backoff_sec(2) == 120",
		"bridge_backoff_sec(3) == 300",
	} {
		if !strings.Contains(specSrc, tok) {
			t.Fatalf("treewatch.fari.spec missing required token %q", tok)
		}
	}
}

// fariEvalLineageStall mirrors treewatch.fari's export decision eval_lineage_stall
// 1:1 for offline Go<->Fari parity verification.
func fariEvalLineageStall(
	edgeVerified, terminal, dlLatched, dlEscalated bool, dlStuck int64,
	hasAtt bool, attStuck int64,
	coordWaiting bool, openObs int64, zeroProg bool, progStuck int64,
	threshold int64, cooldownAllowed bool,
) (emit bool, obClass ObligationClass, reason ReasonCode, stuck int64) {
	if !edgeVerified {
		return false, "", "", 0
	}
	if terminal && !dlLatched {
		return false, "", "", 0
	}
	if dlLatched {
		if dlStuck < 0 {
			dlStuck = 0
		}
		if !dlEscalated && dlStuck > threshold {
			return true, ObligationClassDeadLetter, ReasonDeadLetterStall, dlStuck
		}
		return false, "", "", 0
	}
	if hasAtt {
		if attStuck < 0 {
			attStuck = 0
		}
		if attStuck > threshold && cooldownAllowed {
			return true, ObligationClassAttention, ReasonUnresolvedAttentionStall, attStuck
		}
		return false, "", "", 0
	}
	if coordWaiting && openObs > 0 && zeroProg {
		if progStuck < 0 {
			progStuck = 0
		}
		if progStuck > threshold && cooldownAllowed {
			return true, ObligationClassOpenObligations, ReasonCoordinatorZeroProgress, progStuck
		}
	}
	return false, "", "", 0
}

// fariEvalBridgeWatch mirrors treewatch.fari's export decision eval_bridge_watch
// 1:1 for offline Go<->Fari parity verification.
func fariEvalBridgeWatch(
	state BridgeState, onlinePeers, activeRemoteTasks, failedAttempts int,
	inFlight, escalated, backoffElapsed bool,
) (action string, reason ReasonCode, nextAttempt int, backoff int64) {
	needs := state == BridgeStateUnavailable || (onlinePeers <= 0 && activeRemoteTasks > 0)
	if !needs {
		return "noop", "", 0, 0
	}
	if failedAttempts >= 3 {
		if escalated {
			return "noop", "", 0, 300
		}
		return "bridge_escalate", ReasonBridgeReconnectExhausted, 0, 300
	}
	if inFlight || !backoffElapsed {
		return "wait", "", 0, BridgeBackoffSec(failedAttempts)
	}
	attempt := failedAttempts + 1
	r := ReasonBridgeZeroOnlinePeers
	if state == BridgeStateUnavailable {
		r = ReasonBridgeUnavailable
	}
	return "bridge_reconnect", r, attempt, BridgeBackoffSec(attempt)
}

func TestFariLineageParity(t *testing.T) {
	type tc struct {
		name            string
		edge            LineageEdge
		obs             ChildObservation
		now             int64
		priorState      LineageState
		cooldownAllowed bool
	}

	verifiedEdge := LineageEdge{ParentSwarmID: "swm-p", ChildSwarmID: "swm-c", Depth: 1, Verified: true}
	unverifiedEdge := LineageEdge{ParentSwarmID: "swm-p", ChildSwarmID: "swm-c", Depth: 1, Verified: false}

	tests := []tc{
		{
			name: "verified_attention_180s_no_emit",
			edge: verifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 1, HasUnresolvedAttention: true, AttentionSinceUnixSec: 1000},
			now:  1180, cooldownAllowed: true,
		},
		{
			name: "verified_attention_181s_emit",
			edge: verifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 2, HasUnresolvedAttention: true, AttentionSinceUnixSec: 1000},
			now:  1181, cooldownAllowed: true,
		},
		{
			name: "unverified_attention_500s_no_emit",
			edge: unverifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 2, HasUnresolvedAttention: true, AttentionSinceUnixSec: 1000},
			now:  1500, cooldownAllowed: true,
		},
		{
			name: "verified_dead_letter_181s_emit",
			edge: verifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 3, HasDeadLetter: true, DeadLetterSinceUnixSec: 1000},
			now:  1181, cooldownAllowed: true,
		},
		{
			name: "verified_waiting_coord_zero_progress_200s_emit",
			edge: verifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 4, CoordinatorWaiting: true, OpenObligations: 3, LastProgressUnixSec: 1000},
			now:  1200, cooldownAllowed: true,
		},
		{
			name: "verified_waiting_coord_zero_open_obligations_no_emit",
			edge: verifiedEdge,
			obs:  ChildObservation{ChildSwarmID: "swm-c", Depth: 1, BoardSeq: 4, CoordinatorWaiting: true, OpenObligations: 0, LastProgressUnixSec: 1000},
			now:  1500, cooldownAllowed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := ReduceLineage(tt.priorState, LineageInput{
				NowUnixSec:   tt.now,
				Edges:        []LineageEdge{tt.edge},
				Observations: []ChildObservation{tt.obs},
			})
			if err != nil {
				t.Fatalf("ReduceLineage err: %v", err)
			}

			edgeOK := tt.edge.IsVerifiedChildEdge() &&
				(tt.obs.ClaimedParentSwarmID == "" || tt.obs.ClaimedParentSwarmID == tt.edge.ParentSwarmID)
			tr := res.State.Children[tt.obs.ChildSwarmID]
			dlStuck := tt.now - tr.DeadLetterSinceUnixSec
			attStuck := tt.now - tr.AttentionSinceUnixSec
			progStuck := tt.now - tr.LastProgressUnixSec
			zeroProg := tt.obs.BoardSeq <= tr.LastProgressBoardSeq

			wantEmit, wantClass, wantReason, wantStuck := fariEvalLineageStall(
				edgeOK, tt.obs.Terminal, tr.DeadLetterLatched, false, dlStuck,
				tt.obs.HasUnresolvedAttention, attStuck,
				tt.obs.CoordinatorWaiting, int64(tt.obs.OpenObligations), zeroProg, progStuck,
				DefaultStallThresholdSec, tt.cooldownAllowed,
			)

			if wantEmit != (len(res.Effects) == 1) {
				t.Fatalf("parity emit mismatch: fari=%v go_effects=%d", wantEmit, len(res.Effects))
			}
			if wantEmit {
				adv := res.Effects[0].ChildStallAdvisory
				if adv.ObligationClass != wantClass || adv.ReasonCode != wantReason || adv.StuckSeconds != wantStuck {
					t.Fatalf("parity payload mismatch: go=%+v fari=(%q,%q,%d)", adv, wantClass, wantReason, wantStuck)
				}
			}
		})
	}
}

func TestFariBridgeWatchParity(t *testing.T) {
	// Backoff schedule 30s -> 120s -> 300s.
	wantBackoffs := map[int]int64{0: 30, 1: 30, 2: 120, 3: 300, 4: 300}
	for attempt, want := range wantBackoffs {
		if got := BridgeBackoffSec(attempt); got != want {
			t.Fatalf("BridgeBackoffSec(%d) = %d, want %d", attempt, got, want)
		}
	}

	// Exhaustive state-matrix parity between Fari decision and Go reducer.
	states := []BridgeState{BridgeStateHealthy, BridgeStateDegraded, BridgeStateUnavailable}
	for _, bs := range states {
		for _, peers := range []int{0, 1} {
			for _, remote := range []int{0, 1} {
				for _, failed := range []int{0, 1, 2, 3} {
					initSt := BridgeWatchState{
						Bridges: map[string]BridgeTrackState{
							"br-1": {
								BridgeID:       "br-1",
								Epoch:          1,
								FailedAttempts: failed,
							},
						},
					}
					res, err := ReduceBridgeWatch(initSt, BridgeWatchInput{
						NowUnixSec: 1000,
						Observations: []BridgeObservation{{
							BridgeID:          "br-1",
							State:             bs,
							OnlinePeers:       peers,
							ActiveRemoteTasks: remote,
						}},
					})
					if err != nil {
						t.Fatalf("ReduceBridgeWatch err: %v", err)
					}
					fariAct, fariReason, fariAttempt, fariBackoff := fariEvalBridgeWatch(bs, peers, remote, failed, false, false, true)
					if fariAct == "bridge_reconnect" {
						if len(res.Effects) != 1 || res.Effects[0].Kind != EffectBridgeReconnect {
							t.Fatalf("parity mismatch (bs=%s peers=%d remote=%d failed=%d): fari=bridge_reconnect go=%+v",
								bs, peers, remote, failed, res.Effects)
						}
						r := res.Effects[0].BridgeReconnect
						if r.ReasonCode != fariReason || r.Attempt != fariAttempt || r.BackoffSeconds != fariBackoff {
							t.Fatalf("reconnect fields mismatch: go=%+v fari=(%q,%d,%d)", r, fariReason, fariAttempt, fariBackoff)
						}
					} else if fariAct == "bridge_escalate" {
						if len(res.Effects) != 1 || res.Effects[0].Kind != EffectBridgeEscalate {
							t.Fatalf("parity mismatch (bs=%s peers=%d remote=%d failed=%d): fari=bridge_escalate go=%+v",
								bs, peers, remote, failed, res.Effects)
						}
						if res.Effects[0].BridgeEscalate.ReasonCode != fariReason || !res.State.Bridges["br-1"].Escalated {
							t.Fatalf("escalate fields mismatch: go=%+v state=%+v", res.Effects[0].BridgeEscalate, res.State.Bridges["br-1"])
						}
					} else if len(res.Effects) != 0 {
						t.Fatalf("parity mismatch: fari=%q go_effects=%+v", fariAct, res.Effects)
					}
				}
			}
		}
	}
}

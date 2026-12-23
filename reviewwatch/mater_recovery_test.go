package reviewwatch_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/mater/contracttest"
	"github.com/WillBeebe/mater/effect"
)

func TestReviewWatchMaterRecoveryContractMatrix(t *testing.T) {
	contracttest.Recovery(t, reviewwatch.ClassifyRecovery)

	openDedup := effect.Replay{GateCurrent: true, DurableDeduplication: true}
	for _, unknown := range []effect.Lookup{"", "timeout", "canceled", "not_found"} {
		if got := reviewwatch.ClassifyRecovery(unknown, openDedup); got != effect.Hold {
			t.Fatalf("unknown lookup %q: got %q, want %q", unknown, got, effect.Hold)
		}
	}
}

func TestReviewWatchMaterShadowParityMatrix(t *testing.T) {
	lookupErr := contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "lookup unavailable")
	conflictErr := contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "canonical digest conflict")

	cases := []struct {
		name      string
		res       nectere.RepairLookupResult
		lookupErr error
	}{
		{
			name: "found_applied",
			res:  nectere.RepairLookupResult{Found: true, Result: &nectere.RepairPendingSlotResult{Outcome: nectere.RepairApplied}},
		},
		{
			name: "found_already_filled",
			res:  nectere.RepairLookupResult{Found: true, Result: &nectere.RepairPendingSlotResult{Outcome: nectere.RepairAlreadyFilled}},
		},
		{
			name: "found_superseded",
			res:  nectere.RepairLookupResult{Found: true, Result: &nectere.RepairPendingSlotResult{Outcome: nectere.RepairSuperseded}},
		},
		{
			name: "found_blocked",
			res:  nectere.RepairLookupResult{Found: true, Result: &nectere.RepairPendingSlotResult{Outcome: nectere.RepairBlocked}},
		},
		{
			name: "found_unknown",
			res:  nectere.RepairLookupResult{Found: true, Result: &nectere.RepairPendingSlotResult{Outcome: nectere.RepairUnknown}},
		},
		{
			name: "found_nil_result",
			res:  nectere.RepairLookupResult{Found: true, Result: nil},
		},
		{
			name: "proven_absent",
			res:  nectere.RepairLookupResult{Found: false},
		},
		{
			name:      "lookup_error",
			lookupErr: lookupErr,
		},
		{
			name:      "lookup_conflict",
			lookupErr: conflictErr,
		},
	}

	for _, tc := range cases {
		for _, gateCurrent := range []bool{false, true} {
			cmp := reviewwatch.CompareRepairLookupParity(tc.res, tc.lookupErr, gateCurrent, false, tc.name)
			if !cmp.Match {
				t.Fatalf("parity mismatch for %s (gate=%v): %+v", tc.name, gateCurrent, cmp)
			}
		}
	}

	// On LookupRepair failure, claiming DurableDeduplication=true must trigger a
	// shadow disagreement because reviewwatch requires LookupRepair proof.
	mismatch := reviewwatch.CompareRepairLookupParity(nectere.RepairLookupResult{}, lookupErr, true, true, "missing_lookup_proof")
	if mismatch.Match || mismatch.Mater != effect.RetrySame || mismatch.Host != effect.Hold {
		t.Fatalf("expected shadow mismatch when lookup error claims dedup, got %+v", mismatch)
	}
}

type lookupErrPort struct {
	*nectere.MemoryReviewPort
	lookupErr    error
	lookupRes    nectere.RepairLookupResult
	hasLookupRes bool
	repairHit    int
}

func (p *lookupErrPort) LookupRepair(context.Context, nectere.ReviewScope, string, string) (nectere.RepairLookupResult, error) {
	if p.hasLookupRes {
		return p.lookupRes, p.lookupErr
	}
	return nectere.RepairLookupResult{}, p.lookupErr
}

func (p *lookupErrPort) RepairPendingSlot(ctx context.Context, req nectere.RepairPendingSlotRequest) (nectere.RepairPendingSlotResult, error) {
	p.repairHit++
	return p.MemoryReviewPort.RepairPendingSlot(ctx, req)
}

func TestReviewWatchRecoverPendingIntent_RoutesThroughMaterAndPreservesHolds(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 11, 1, 10, 0, 0, 0, time.UTC))

	t.Run("lookup_unavailable_holds_without_retry_and_records_shadow", func(t *testing.T) {
		st, err := reviewwatch.OpenSQLite(ctx, filepath.Join(t.TempDir(), "rw-lookup-err.db"), reviewwatch.SQLiteOptions{Clock: clk})
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer st.Close()

		basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
			Clock:                    clk,
			ConditionalRepairEnabled: true,
		})
		port := &lookupErrPort{
			MemoryReviewPort: basePort,
			lookupErr:        contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "port lookup unreachable"),
		}
		scope := nectere.ReviewScope{SwarmID: "swm-rw-err", TaskName: "task-rw"}
		subj := nectere.ReviewSubject{
			SwarmID: "swm-rw-err", TaskName: "task-rw", ArtifactDigest: "sha256:rw-err",
			Generation: 1, RequiresWitness: true,
		}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		lossAssign := &nectere.ReviewAssignment{
			AssignmentID: "assign-1", Epoch: 1,
			Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
			State:         nectere.AssignmentLost,
			LossConfirmed: true,
			AssignedAt:    clk.Now(),
		}
		req, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 1, "assign-1", "confirmed-loss")
		if err != nil {
			t.Fatalf("NewRepairPendingSlotRequest: %v", err)
		}
		dig, _ := req.CanonicalDigest()
		slotKey := reviewwatch.SlotKey(subj, slot)
		if err := st.SaveRepairIntentAndObligation(ctx, reviewwatch.RepairIntent{
			EffectKey:       req.EffectKey,
			CanonicalDigest: dig,
			SlotKey:         slotKey,
			SwarmID:         scope.SwarmID,
			Request:         req,
			Status:          reviewwatch.IntentSentUnknown,
			AttemptCount:    1,
			CreatedAt:       clk.Now(),
			UpdatedAt:       clk.Now(),
		}, reviewwatch.ReviewObligation{
			SlotKey:           slotKey,
			Scope:             scope,
			Subject:           subj,
			Slot:              slot,
			Epoch:             1,
			State:             reviewwatch.StateNeedsAttention,
			CurrentAssignment: lossAssign,
			PendingEffectKey:  req.EffectKey,
			UpdatedAt:         clk.Now(),
		}); err != nil {
			t.Fatalf("SaveRepairIntentAndObligation: %v", err)
		}

		rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}
		ob, dec, err := rec.EvaluateSlot(ctx, slotKey)
		if err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
		if port.repairHit != 0 {
			t.Fatalf("expected 0 RepairPendingSlot retries when LookupRepair fails, got %d", port.repairHit)
		}
		if dec.Action != "lookup_repair_unavailable" || ob.State != reviewwatch.StateNeedsAttention {
			t.Fatalf("expected lookup_repair_unavailable / StateNeedsAttention, got dec=%+v ob=%+v", dec, ob)
		}
		shadow := rec.RecoveryShadowReport()
		if shadow.Total != 1 || shadow.Matches != 1 || shadow.Disagreements != 0 {
			t.Fatalf("unexpected shadow report: %+v", shadow)
		}
		if shadow.Comparisons[0].Mater != effect.Hold {
			t.Fatalf("expected Hold disposition on lookup failure, got %+v", shadow.Comparisons[0])
		}
	})

	t.Run("lookup_conflict_triggers_safety_hold_without_retry", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
			Clock:                    clk,
			ConditionalRepairEnabled: true,
		})
		port := &lookupErrPort{
			MemoryReviewPort: basePort,
			lookupErr:        contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "canonical digest mismatch"),
		}
		scope := nectere.ReviewScope{SwarmID: "swm-rw-conf", TaskName: "task-conf"}
		subj := nectere.ReviewSubject{
			SwarmID: "swm-rw-conf", TaskName: "task-conf", ArtifactDigest: "sha256:rw-conf",
			Generation: 1, RequiresWitness: true,
		}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		req, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 1, "assign-1", "confirmed-loss")
		if err != nil {
			t.Fatalf("NewRepairPendingSlotRequest: %v", err)
		}
		dig, _ := req.CanonicalDigest()
		slotKey := reviewwatch.SlotKey(subj, slot)
		if err := st.SaveRepairIntentAndObligation(ctx, reviewwatch.RepairIntent{
			EffectKey:       req.EffectKey,
			CanonicalDigest: dig,
			SlotKey:         slotKey,
			SwarmID:         scope.SwarmID,
			Request:         req,
			Status:          reviewwatch.IntentPrepared,
			AttemptCount:    1,
			CreatedAt:       clk.Now(),
			UpdatedAt:       clk.Now(),
		}, reviewwatch.ReviewObligation{
			SlotKey:          slotKey,
			Scope:            scope,
			Subject:          subj,
			Slot:             slot,
			Epoch:            1,
			State:            reviewwatch.StateRepairPending,
			PendingEffectKey: req.EffectKey,
			UpdatedAt:        clk.Now(),
		}); err != nil {
			t.Fatalf("SaveRepairIntentAndObligation: %v", err)
		}

		rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}
		ob, dec, err := rec.EvaluateSlot(ctx, slotKey)
		if err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
		if port.repairHit != 0 || dec.Action != "lookup_repair_conflict" || ob.State != reviewwatch.StateSafetyHold {
			t.Fatalf("expected conflict safety hold without retry, got repairHit=%d dec=%+v ob=%+v", port.repairHit, dec, ob)
		}
		shadow := rec.RecoveryShadowReport()
		if shadow.Total != 1 || shadow.Matches != 1 || shadow.Disagreements != 0 {
			t.Fatalf("unexpected shadow report: %+v", shadow)
		}
	})

	t.Run("found_uncertain_outcome_holds_without_resolving", func(t *testing.T) {
		for _, outcome := range []nectere.RepairOutcome{nectere.RepairUnknown, "", nectere.RepairOutcome("future_pending_state")} {
			label := string(outcome)
			if label == "" {
				label = "empty_outcome"
			}
			t.Run(label, func(t *testing.T) {
				st := reviewwatch.NewMemoryStore(nil)
				basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
					Clock:                    clk,
					ConditionalRepairEnabled: true,
				})
				port := &lookupErrPort{
					MemoryReviewPort: basePort,
					hasLookupRes:     true,
					lookupRes: nectere.RepairLookupResult{
						Found:  true,
						Result: &nectere.RepairPendingSlotResult{Outcome: outcome, BlockedReason: "still synchronizing"},
					},
				}
				scope := nectere.ReviewScope{SwarmID: "swm-rw-hold", TaskName: "task-hold"}
				subj := nectere.ReviewSubject{
					SwarmID: "swm-rw-hold", TaskName: "task-hold", ArtifactDigest: "sha256:rw-hold",
					Generation: 1, RequiresWitness: true,
				}
				slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
				lossAssign := &nectere.ReviewAssignment{
					AssignmentID: "assign-1", Epoch: 1,
					Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
					State:         nectere.AssignmentLost,
					LossConfirmed: true,
					AssignedAt:    clk.Now(),
				}
				req, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 1, "assign-1", "confirmed-loss")
				if err != nil {
					t.Fatalf("NewRepairPendingSlotRequest: %v", err)
				}
				dig, _ := req.CanonicalDigest()
				slotKey := reviewwatch.SlotKey(subj, slot)
				if err := st.SaveRepairIntentAndObligation(ctx, reviewwatch.RepairIntent{
					EffectKey:       req.EffectKey,
					CanonicalDigest: dig,
					SlotKey:         slotKey,
					SwarmID:         scope.SwarmID,
					Request:         req,
					Status:          reviewwatch.IntentSentUnknown,
					AttemptCount:    1,
					CreatedAt:       clk.Now(),
					UpdatedAt:       clk.Now(),
				}, reviewwatch.ReviewObligation{
					SlotKey:           slotKey,
					Scope:             scope,
					Subject:           subj,
					Slot:              slot,
					Epoch:             1,
					State:             reviewwatch.StateRepairPending,
					CurrentAssignment: lossAssign,
					PendingEffectKey:  req.EffectKey,
					UpdatedAt:         clk.Now(),
				}); err != nil {
					t.Fatalf("SaveRepairIntentAndObligation: %v", err)
				}

				rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
				if err != nil {
					t.Fatalf("NewReconciler: %v", err)
				}
				ob, dec, err := rec.EvaluateSlot(ctx, slotKey)
				if err != nil {
					t.Fatalf("EvaluateSlot: %v", err)
				}
				if port.repairHit != 0 {
					t.Fatalf("expected 0 repair retries on uncertain outcome, got %d", port.repairHit)
				}
				if dec.Action != "lookup_repair_unavailable" || dec.State != reviewwatch.StateNeedsAttention || !dec.NeedsAttention || dec.ReasonCode != contract.ReasonDispatchUnknown || dec.EffectKey != req.EffectKey {
					t.Fatalf("unexpected decision for uncertain outcome %q: %+v", outcome, dec)
				}
				if ob.State != reviewwatch.StateNeedsAttention || ob.BlockedReason != "lookup_repair_uncertain_outcome" || ob.PendingEffectKey != req.EffectKey {
					t.Fatalf("expected PendingEffectKey preserved in StateNeedsAttention, got %+v", ob)
				}
				persistedOb, ok, err := st.GetObligation(ctx, slotKey)
				if err != nil || !ok {
					t.Fatalf("GetObligation: ok=%v err=%v", ok, err)
				}
				if persistedOb.PendingEffectKey != req.EffectKey || persistedOb.State != reviewwatch.StateNeedsAttention {
					t.Fatalf("persisted obligation dropped PendingEffectKey or wrong state: %+v", persistedOb)
				}
				persistedIntent, ok, err := st.GetRepairIntent(ctx, req.EffectKey)
				if err != nil || !ok {
					t.Fatalf("GetRepairIntent: ok=%v err=%v", ok, err)
				}
				if persistedIntent.Status != reviewwatch.IntentSentUnknown || persistedIntent.Result != nil {
					t.Fatalf("uncertain outcome must NOT resolve intent, got %+v", persistedIntent)
				}
				shadow := rec.RecoveryShadowReport()
				if shadow.Total != 1 || shadow.Matches != 1 || shadow.Disagreements != 0 || shadow.Comparisons[0].Mater != effect.Hold || shadow.Comparisons[0].Host != effect.Hold {
					t.Fatalf("unexpected shadow report: %+v", shadow)
				}
			})
		}
	})
}

func TestReviewWatchShadowVerifierBoundedThroughEvaluateSlot(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 11, 1, 11, 0, 0, 0, time.UTC))
	st := reviewwatch.NewMemoryStore(nil)
	basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
		Clock:                    clk,
		ConditionalRepairEnabled: true,
	})
	port := &lookupErrPort{
		MemoryReviewPort: basePort,
		lookupErr:        contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "port lookup unreachable"),
	}
	scope := nectere.ReviewScope{SwarmID: "swm-rw-bound", TaskName: "task-bound"}
	subj := nectere.ReviewSubject{
		SwarmID: "swm-rw-bound", TaskName: "task-bound", ArtifactDigest: "sha256:rw-bound",
		Generation: 1, RequiresWitness: true,
	}
	slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
	req, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 1, "assign-1", "confirmed-loss")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest: %v", err)
	}
	dig, _ := req.CanonicalDigest()
	slotKey := reviewwatch.SlotKey(subj, slot)
	if err := st.SaveRepairIntentAndObligation(ctx, reviewwatch.RepairIntent{
		EffectKey:       req.EffectKey,
		CanonicalDigest: dig,
		SlotKey:         slotKey,
		SwarmID:         scope.SwarmID,
		Request:         req,
		Status:          reviewwatch.IntentSentUnknown,
		AttemptCount:    1,
		CreatedAt:       clk.Now(),
		UpdatedAt:       clk.Now(),
	}, reviewwatch.ReviewObligation{
		SlotKey:          slotKey,
		Scope:            scope,
		Subject:          subj,
		Slot:             slot,
		Epoch:            1,
		State:            reviewwatch.StateNeedsAttention,
		PendingEffectKey: req.EffectKey,
		UpdatedAt:        clk.Now(),
	}); err != nil {
		t.Fatalf("SaveRepairIntentAndObligation: %v", err)
	}

	rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	const iterations = 300
	for range iterations {
		if _, _, err := rec.EvaluateSlot(ctx, slotKey); err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
	}
	shadow := rec.RecoveryShadowReport()
	if shadow.Total != iterations || shadow.Matches != iterations || shadow.Disagreements != 0 {
		t.Fatalf("unexpected lifetime counters: total=%d matches=%d disagreements=%d", shadow.Total, shadow.Matches, shadow.Disagreements)
	}
	if len(shadow.Comparisons) != 256 {
		t.Fatalf("expected bounded 256 comparisons, got %d", len(shadow.Comparisons))
	}
}

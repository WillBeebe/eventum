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
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestRecoveryPolicy_EdgeCasesAndSafetyHolds(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 8, 1, 9, 0, 0, 0, time.UTC))

	t.Run("process_exit_after_valid_verdict_never_revokes", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk, ConditionalRepairEnabled: true})
		rec, _ := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
		scope := nectere.ReviewScope{SwarmID: "swm-exit"}
		subj := nectere.ReviewSubject{SwarmID: "swm-exit", TaskName: "t-exit", ArtifactDigest: "sha256:e1", Generation: 1, RequiresWitness: true}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}

		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "a-exit", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true, Active: true},
				State: nectere.AssignmentCompleted, ProcessExitedAfterVerdict: true, LossConfirmed: true,
			},
			Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-valid", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				AssignmentID: "a-exit", Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true, Active: true},
			},
		})
		rep, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope: %v", err)
		}
		if rep.RepairsAttempted != 0 || len(rep.Obligations) != 1 || rep.Obligations[0].State != reviewwatch.StateNoOpTerminal {
			t.Fatalf("process exit after verdict must remain StateNoOpTerminal with 0 repairs, got repairs=%d obs=%+v", rep.RepairsAttempted, rep.Obligations)
		}
	})

	t.Run("revocation_and_invalid_signature_quarantine", func(t *testing.T) {
		st, err := reviewwatch.OpenSQLite(ctx, filepath.Join(t.TempDir(), "edge.db"), reviewwatch.SQLiteOptions{Clock: clk})
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer st.Close()

		id, err := nex.NewIdentity()
		if err != nil {
			t.Fatalf("NewIdentity: %v", err)
		}
		pub := mustPub(t, id)
		rec, _ := reviewwatch.NewReconciler(reviewwatch.Config{
			Clock:      clk,
			Store:      st,
			PinnedKeys: map[string]nex.Public{"@ver-signed": pub},
		})

		scope := nectere.ReviewScope{SwarmID: "swm-sec"}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness"}

		// Tampered signed review must fail local verification and hold slot.
		targetDig := nex.Hash("target-1")
		signed := mustSignGradedReview(t, id, "proto-sec", "stage-1", targetDig, "anthropic", true, nex.SeverityMinor, "ok")
		signed.Assessment = "tampered after signing"
		tamperedSubj := nectere.ReviewSubject{
			SwarmID: "swm-sec", TaskName: "tampered", ProtocolID: "proto-sec", StageID: "stage-1",
			ArtifactDigest: targetDig, Generation: 1, RequiresWitness: true,
		}
		// Revoked verdict must quarantine and hold slot.
		revSubj := nectere.ReviewSubject{
			SwarmID: "swm-sec", TaskName: "revoked", Generation: 1, RequiresWitness: true,
		}

		rep, err := rec.ReplayEvents(ctx, scope, []nectere.ReviewEvent{
			{SourceID: "sec", Cursor: "1", Kind: nectere.EventVerdictRecorded, Subject: tamperedSubj, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-tampered", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-signed", Eligible: true}, ArtifactDigest: targetDig, SignedReview: &signed,
			}},
			{SourceID: "sec", Cursor: "2", Kind: nectere.EventVerdictRecorded, Subject: revSubj, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-pre-rev", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true},
			}},
			{SourceID: "sec", Cursor: "3", Kind: nectere.EventVerdictRevoked, Subject: revSubj, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-revoke", Decision: nectere.VerdictRevoke, Approve: false, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true}, ReasonRef: "key-revoked-ref",
			}},
		})
		if err != nil {
			t.Fatalf("ReplayEvents: %v", err)
		}
		if rep.SignatureChecksInvalid != 1 || len(rep.AttentionRows) != 2 {
			t.Fatalf("expected 1 invalid sig check & 2 safety_hold attention rows, got sigInvalid=%d rows=%+v", rep.SignatureChecksInvalid, rep.AttentionRows)
		}
	})

	t.Run("guided_pin_no_replacement_and_shadow_mode", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk, ConditionalRepairEnabled: false}) // ShadowModeOnly!
		rec, _ := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
		scope := nectere.ReviewScope{SwarmID: "swm-pin"}

		// Guided pin blocks even when repair enabled or shadow mode.
		subjPin := nectere.ReviewSubject{SwarmID: "swm-pin", TaskName: "pinned", Generation: 1, RequiresWitness: true}
		slotPin := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PinnedReviewer: "@ver-exact", GuidedPin: true, PolicyAllowsSubstitution: true}
		// Shadow mode recommends without mutating Nectere or choosing a replacement identity.
		subjShadow := nectere.ReviewSubject{SwarmID: "swm-pin", TaskName: "shadow", Generation: 1, RequiresWitness: true}
		slotShadow := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", RequiredFamily: "neon", PolicyAllowsSubstitution: true}

		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAttemptLost, Scope: scope, Subject: subjPin, Slot: slotPin, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{{MemberName: "@ver-other", ModelFamily: "neon", Eligible: true, Active: true}},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "a-pin", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-exact"},
				State: nectere.AssignmentLost, LossConfirmed: true, AssignedAt: clk.Now(),
			},
		})
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAttemptLost, Scope: scope, Subject: subjShadow, Slot: slotShadow, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{{MemberName: "@ver-neon", ModelFamily: "neon", Eligible: true, Active: true}},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "a-sh", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "neon"},
				State: nectere.AssignmentLost, LossConfirmed: true, AssignedAt: clk.Now(),
			},
		})

		rep, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope(shadow): %v", err)
		}
		if rep.RepairsAttempted != 0 || rep.ShadowRecommendations != 1 || len(rep.AttentionRows) != 2 {
			t.Fatalf("expected 0 repairs, 1 shadow recommendation, 2 attention rows; got attempted=%d shadow=%d rows=%d",
				rep.RepairsAttempted, rep.ShadowRecommendations, len(rep.AttentionRows))
		}

		// Live mode with no candidate matching RequiredFamily: Eventum delegates selection to Nectere/port, which returns RepairBlocked.
		stLive := reviewwatch.NewMemoryStore(nil)
		portLive := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk, ConditionalRepairEnabled: true})
		recLive, _ := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: stLive, Port: portLive})
		scopeLive := nectere.ReviewScope{SwarmID: "swm-nocand"}
		subjNoCand := nectere.ReviewSubject{SwarmID: "swm-nocand", TaskName: "nocand", Generation: 1, RequiresWitness: true}
		_, _ = portLive.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAttemptLost, Scope: scopeLive, Subject: subjNoCand, Slot: slotShadow, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{{MemberName: "@ver-gemini", ModelFamily: "gemini", Eligible: true, Active: true}},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "a-nc", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-old2", ModelFamily: "neon"},
				State: nectere.AssignmentLost, LossConfirmed: true, AssignedAt: clk.Now(),
			},
		})
		repLive, err := recLive.ReconcileScope(ctx, scopeLive)
		if err != nil {
			t.Fatalf("ReconcileScope(nocand live): %v", err)
		}
		if repLive.RepairsAttempted != 1 || repLive.RepairsApplied != 0 || len(repLive.AttentionRows) != 1 || len(repLive.Decisions) != 1 || repLive.Decisions[0].Action != "repair_blocked" {
			t.Fatalf("expected port-side RepairBlocked attention row, got attempted=%d applied=%d dec=%+v rows=%+v",
				repLive.RepairsAttempted, repLive.RepairsApplied, repLive.Decisions, repLive.AttentionRows)
		}
		_ = contract.ReasonPolicyWidening
	})
}

type rereadRacePort struct {
	*nectere.MemoryReviewPort
	onSnapshot    func()
	snapshotErr   error
	repairHit     int
	lastRepairReq *nectere.RepairPendingSlotRequest
}

func (p *rereadRacePort) SnapshotReviews(ctx context.Context, scope nectere.ReviewScope) (nectere.ReviewSnapshot, error) {
	if p.snapshotErr != nil {
		err := p.snapshotErr
		return nectere.ReviewSnapshot{}, err
	}
	if p.onSnapshot != nil {
		fn := p.onSnapshot
		p.onSnapshot = nil
		fn()
	}
	return p.MemoryReviewPort.SnapshotReviews(ctx, scope)
}

func (p *rereadRacePort) RepairPendingSlot(ctx context.Context, req nectere.RepairPendingSlotRequest) (nectere.RepairPendingSlotResult, error) {
	p.repairHit++
	cp := req
	p.lastRepairReq = &cp
	return p.MemoryReviewPort.RepairPendingSlot(ctx, req)
}

func TestPreRepairSnapshotReread_NoDeadlockAndPersists(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 9, 1, 10, 0, 0, 0, time.UTC))

	newBase := func(t *testing.T, taskName string) (*reviewwatch.SQLiteStore, *rereadRacePort, *reviewwatch.Reconciler, nectere.ReviewScope, nectere.ReviewSubject, nectere.ReviewSlotRef, string) {
		t.Helper()
		st, err := reviewwatch.OpenSQLite(ctx, filepath.Join(t.TempDir(), taskName+".db"), reviewwatch.SQLiteOptions{Clock: clk})
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
			Clock:                    clk,
			ConditionalRepairEnabled: true,
		})
		port := &rereadRacePort{MemoryReviewPort: basePort}
		rec, err := reviewwatch.NewReconciler(reviewwatch.Config{
			Clock: clk,
			Store: st,
			Port:  port,
		})
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}

		scope := nectere.ReviewScope{SwarmID: "swm-reread", TaskName: taskName}
		subj := nectere.ReviewSubject{
			SwarmID: "swm-reread", TaskName: taskName, ProtocolID: "proto-rr", StageID: "stage-rr",
			ArtifactDigest: nex.Hash(taskName + "-art"), Generation: 1, RequiresWitness: true,
		}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		cand2 := nectere.ReviewerIdentity{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true}

		// Seed confirmed assignment loss directly in local store AND destination port at Epoch 1.
		lossAssign := &nectere.ReviewAssignment{
			AssignmentID:  "assign-lost-1",
			Epoch:         1,
			Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
			State:         nectere.AssignmentLost,
			LossConfirmed: true,
			AssignedAt:    clk.Now(),
		}
		_, err = basePort.RecordEvent(nectere.ReviewEvent{
			Kind:                  nectere.EventAttemptLost,
			Scope:                 scope,
			Subject:               subj,
			Slot:                  slot,
			Epoch:                 1,
			SlotStatus:            nectere.SlotPending,
			Assignment:            lossAssign,
			CandidateReplacements: []nectere.ReviewerIdentity{cand2},
			ReasonRef:             "confirmed-loss",
		})
		if err != nil {
			t.Fatalf("RecordEvent(loss): %v", err)
		}
		slotKey := reviewwatch.SlotKey(subj, slot)
		ob := reviewwatch.ReviewObligation{
			SlotKey:               slotKey,
			Scope:                 scope,
			Subject:               subj,
			Slot:                  slot,
			Epoch:                 1,
			State:                 reviewwatch.StateProbeScheduled,
			CurrentAssignment:     lossAssign,
			CandidateReplacements: []nectere.ReviewerIdentity{cand2},
			UpdatedAt:             clk.Now(),
		}
		if err := st.UpsertObligation(ctx, ob); err != nil {
			t.Fatalf("UpsertObligation: %v", err)
		}
		if err := st.SaveCursor(ctx, reviewwatch.ScopeKey(scope), "1", clk.Now()); err != nil {
			t.Fatalf("SaveCursor: %v", err)
		}
		return st, port, rec, scope, subj, slot, slotKey
	}

	t.Run("already_filled_verdict_reread_persists_without_deadlock", func(t *testing.T) {
		st, port, rec, scope, subj, slot, slotKey := newBase(t, "filled-race")

		// Verdict lands on destination right as pre-repair SnapshotReviews runs.
		port.onSnapshot = func() {
			_, _, err := port.CommitVerdict(ctx, scope, subj, slot, nectere.ReviewVerdict{
				VerdictID:      "v-landed-just-in-time",
				Decision:       nectere.VerdictApprove,
				Approve:        true,
				SlotID:         slot.SlotID,
				Epoch:          1,
				AssignmentID:   "assign-lost-1",
				Reviewer:       nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
				ArtifactDigest: subj.ArtifactDigest,
				IssuedAt:       clk.Now(),
				ReasonRef:      "just-in-time-approval",
			})
			if err != nil {
				t.Errorf("CommitVerdict: %v", err)
			}
		}

		ob, dec, err := rec.EvaluateSlot(ctx, slotKey)
		if err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
		if dec.Action != "reread_already_filled" || dec.State != reviewwatch.StateNoOpTerminal {
			t.Fatalf("expected reread_already_filled / noop_terminal, got %+v", dec)
		}
		if port.repairHit != 0 {
			t.Fatalf("expected 0 RepairPendingSlot calls, got %d", port.repairHit)
		}
		if ob.State != reviewwatch.StateNoOpTerminal || len(ob.Verdicts) != 1 || ob.Verdicts[0].VerdictID != "v-landed-just-in-time" {
			t.Fatalf("returned obligation missing re-read verdict: %+v", ob)
		}

		// Reload from SQLiteStore to prove evaluateSlotLocked persisted merged verdicts instead of overwriting with stale *ob.
		persisted, ok, err := st.GetObligation(ctx, slotKey)
		if err != nil || !ok {
			t.Fatalf("GetObligation after reread: ok=%v err=%v", ok, err)
		}
		if persisted.State != reviewwatch.StateNoOpTerminal || len(persisted.Verdicts) != 1 || persisted.Verdicts[0].VerdictID != "v-landed-just-in-time" {
			t.Fatalf("SQLite persisted obligation lost re-read verdict: %+v", persisted)
		}
	})

	t.Run("reconcile_scope_stage_terminal_reread_persists", func(t *testing.T) {
		st, port, rec, scope, subj, slot, slotKey := newBase(t, "terminal-race")

		// Stage settles on destination right as pre-repair SnapshotReviews runs during ReconcileScope.
		port.onSnapshot = func() {
			settledSubj := subj
			settledSubj.Settled = true
			settledSubj.StageTerminal = true
			settledSubj.TerminalOutcome = "accepted"
			_, err := port.RecordEvent(nectere.ReviewEvent{
				Kind:       nectere.EventStageSettled,
				Scope:      scope,
				Subject:    settledSubj,
				Slot:       slot,
				Epoch:      1,
				SlotStatus: nectere.SlotSettled,
			})
			if err != nil {
				t.Errorf("RecordEvent(settled): %v", err)
			}
		}

		rep, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope: %v", err)
		}
		if port.repairHit != 0 || len(rep.Decisions) != 1 || rep.Decisions[0].Action != "reread_already_filled" {
			t.Fatalf("expected 0 repairs and reread_already_filled, got repairs=%d decisions=%+v", port.repairHit, rep.Decisions)
		}
		persisted, ok, err := st.GetObligation(ctx, slotKey)
		if err != nil || !ok {
			t.Fatalf("GetObligation: ok=%v err=%v", ok, err)
		}
		if persisted.State != reviewwatch.StateNoOpTerminal || !persisted.Subject.Settled || !persisted.Subject.StageTerminal {
			t.Fatalf("expected persisted settled terminal obligation, got %+v", persisted)
		}
	})

	t.Run("dissent_reread_triggers_safety_hold", func(t *testing.T) {
		st, port, rec, scope, subj, slot, slotKey := newBase(t, "dissent-race")

		port.onSnapshot = func() {
			_, _, err := port.CommitVerdict(ctx, scope, subj, slot, nectere.ReviewVerdict{
				VerdictID:      "v-dissent-just-in-time",
				Decision:       nectere.VerdictDissent,
				Approve:        false,
				SlotID:         slot.SlotID,
				Epoch:          1,
				AssignmentID:   "assign-lost-1",
				Reviewer:       nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
				ArtifactDigest: subj.ArtifactDigest,
				IssuedAt:       clk.Now(),
				ReasonSummary:  "blocking issue found before swap",
			})
			if err != nil {
				t.Errorf("CommitVerdict(dissent): %v", err)
			}
		}

		_, dec, err := rec.EvaluateSlot(ctx, slotKey)
		if err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
		if port.repairHit != 0 || dec.Action != "reread_safety_hold" || dec.State != reviewwatch.StateSafetyHold {
			t.Fatalf("expected 0 repairs and reread_safety_hold, got repairs=%d dec=%+v", port.repairHit, dec)
		}
		persisted, ok, err := st.GetObligation(ctx, slotKey)
		if err != nil || !ok {
			t.Fatalf("GetObligation: ok=%v err=%v", ok, err)
		}
		if persisted.State != reviewwatch.StateSafetyHold || len(persisted.Verdicts) != 1 || persisted.Verdicts[0].VerdictID != "v-dissent-just-in-time" {
			t.Fatalf("expected persisted safety hold with dissent verdict, got %+v", persisted)
		}
	})

	t.Run("superseded_epoch_reread_persists", func(t *testing.T) {
		st, port, rec, scope, subj, slot, slotKey := newBase(t, "epoch-race")

		port.onSnapshot = func() {
			_, err := port.RecordEvent(nectere.ReviewEvent{
				Kind:       nectere.EventAssignmentChanged,
				Scope:      scope,
				Subject:    subj,
				Slot:       slot,
				Epoch:      2,
				SlotStatus: nectere.SlotPending,
				Assignment: &nectere.ReviewAssignment{
					AssignmentID: "assign-ep2",
					Epoch:        2,
					Reviewer:     nectere.ReviewerIdentity{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true},
					State:        nectere.AssignmentAssigned,
					AssignedAt:   clk.Now(),
				},
			})
			if err != nil {
				t.Errorf("RecordEvent(ep2): %v", err)
			}
		}

		_, dec, err := rec.EvaluateSlot(ctx, slotKey)
		if err != nil {
			t.Fatalf("EvaluateSlot: %v", err)
		}
		if port.repairHit != 0 || dec.Action != "reread_superseded" || dec.State != reviewwatch.StateSuperseded {
			t.Fatalf("expected 0 repairs and reread_superseded, got repairs=%d dec=%+v", port.repairHit, dec)
		}
		persisted, ok, err := st.GetObligation(ctx, slotKey)
		if err != nil || !ok {
			t.Fatalf("GetObligation: ok=%v err=%v", ok, err)
		}
		if persisted.Epoch != 2 || persisted.CurrentAssignment == nil || persisted.CurrentAssignment.AssignmentID != "assign-ep2" {
			t.Fatalf("expected persisted epoch 2 assignment, got %+v", persisted)
		}
	})

	t.Run("snapshot_reread_error_aborts_repair_cleanly", func(t *testing.T) {
		st, port, rec, scope, _, _, slotKey := newBase(t, "snap-err")
		port.snapshotErr = contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "snapshot endpoint temporarily unavailable")

		_, _, err := rec.EvaluateSlot(ctx, slotKey)
		if err == nil {
			t.Fatalf("expected EvaluateSlot to surface pre-repair SnapshotReviews error")
		}
		if port.repairHit != 0 {
			t.Fatalf("expected 0 RepairPendingSlot calls when pre-repair SnapshotReviews fails, got %d", port.repairHit)
		}
		intents, listErr := st.ListRepairIntents(ctx, scope.SwarmID)
		if listErr != nil {
			t.Fatalf("ListRepairIntents: %v", listErr)
		}
		if len(intents) != 0 {
			t.Fatalf("expected 0 persisted RepairIntents on pre-repair snapshot failure, got %+v", intents)
		}
	})
}

func TestCrashAfterIntentSave_AtomicPersistenceAndIdenticalEffectKeyRecovery(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 10, 1, 12, 0, 0, 0, time.UTC))

	for _, useSQLite := range []bool{true, false} {
		name := "memory"
		if useSQLite {
			name = "sqlite"
		}
		t.Run(name+"_atomic_crash_after_intent_save", func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "crash_intent.db")
			crashFired := false
			crashHook := func(_ context.Context, pt reviewwatch.CrashPoint, _ string) error {
				if pt == reviewwatch.CrashAfterIntentSave && !crashFired {
					crashFired = true
					return contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "simulated crash immediately after intent save")
				}
				return nil
			}

			var st reviewwatch.Store
			var err error
			if useSQLite {
				st, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk, CrashHook: crashHook})
				if err != nil {
					t.Fatalf("OpenSQLite: %v", err)
				}
			} else {
				st = reviewwatch.NewMemoryStore(crashHook)
			}

			basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
				Clock:                    clk,
				ConditionalRepairEnabled: true,
			})
			port := &rereadRacePort{MemoryReviewPort: basePort}
			scope := nectere.ReviewScope{SwarmID: "swm-crash-intent", TaskName: "task-crash"}
			subj := nectere.ReviewSubject{
				SwarmID:         "swm-crash-intent",
				TaskName:        "task-crash",
				SubjectDigest:   nex.Hash("crash-subject-v1"),
				ArtifactDigest:  "sha256:crash-art",
				Generation:      1,
				RequiresWitness: true,
			}
			slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
			cand2 := nectere.ReviewerIdentity{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true}
			_, err = basePort.RecordEvent(nectere.ReviewEvent{
				Kind:                  nectere.EventAttemptLost,
				Scope:                 scope,
				Subject:               subj,
				Slot:                  slot,
				Epoch:                 1,
				SlotStatus:            nectere.SlotPending,
				CandidateReplacements: []nectere.ReviewerIdentity{cand2},
				Assignment: &nectere.ReviewAssignment{
					AssignmentID:  "assign-lost-crash",
					Epoch:         1,
					Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
					State:         nectere.AssignmentLost,
					LossConfirmed: true,
					AssignedAt:    clk.Now(),
				},
				ReasonRef: "confirmed-loss",
			})
			if err != nil {
				t.Fatalf("RecordEvent: %v", err)
			}

			rec1, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
			if err != nil {
				t.Fatalf("NewReconciler(1): %v", err)
			}

			// First reconcile crashes right after atomic intent+obligation commit, before RepairPendingSlot is called.
			if _, err := rec1.ReconcileScope(ctx, scope); err == nil {
				t.Fatalf("expected simulated CrashAfterIntentSave error")
			}
			if !crashFired {
				t.Fatalf("expected CrashAfterIntentSave hook to fire")
			}
			if port.repairHit != 0 {
				t.Fatalf("expected 0 RepairPendingSlot calls before crash, got %d", port.repairHit)
			}

			// Reopen SQLite (or clear MemoryStore hook) to simulate process restart.
			if useSQLite {
				_ = st.Close()
				st, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
				if err != nil {
					t.Fatalf("reopen SQLite: %v", err)
				}
				defer func() { _ = st.Close() }()
			} else {
				st.(*reviewwatch.MemoryStore).SetCrashHook(nil)
			}

			// Verify atomic persistence: BOTH repair_intents (IntentPrepared) AND obligation.PendingEffectKey were saved together!
			intentsBefore, err := st.ListRepairIntents(ctx, scope.SwarmID)
			if err != nil || len(intentsBefore) != 1 {
				t.Fatalf("expected exactly 1 IntentPrepared row after crash, got len=%d err=%v intents=%+v", len(intentsBefore), err, intentsBefore)
			}
			origEffectKey := intentsBefore[0].EffectKey
			if intentsBefore[0].Status != reviewwatch.IntentPrepared {
				t.Fatalf("expected IntentPrepared status, got %s", intentsBefore[0].Status)
			}
			obBefore, ok, err := st.GetObligation(ctx, reviewwatch.SlotKey(subj, slot))
			if err != nil || !ok {
				t.Fatalf("GetObligation after crash: ok=%v err=%v", ok, err)
			}
			if obBefore.PendingEffectKey != origEffectKey || obBefore.State != reviewwatch.StateRepairPending {
				t.Fatalf("expected atomic obligation PendingEffectKey=%q and StateRepairPending, got key=%q state=%s",
					origEffectKey, obBefore.PendingEffectKey, obBefore.State)
			}

			// Second reconcile after restart must recover and send the EXACT SAME EffectKey!
			rec2, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
			if err != nil {
				t.Fatalf("NewReconciler(2): %v", err)
			}
			rep2, err := rec2.ReconcileScope(ctx, scope)
			if err != nil {
				t.Fatalf("ReconcileScope(2): %v", err)
			}
			if port.repairHit != 1 || port.lastRepairReq == nil || port.lastRepairReq.EffectKey != origEffectKey {
				t.Fatalf("expected exactly 1 RepairPendingSlot call with identical EffectKey %q, got hits=%d req=%+v",
					origEffectKey, port.repairHit, port.lastRepairReq)
			}
			if rep2.RepairsApplied != 1 {
				t.Fatalf("expected 1 repair applied on recovery, got %d", rep2.RepairsApplied)
			}

			intentsAfter, err := st.ListRepairIntents(ctx, scope.SwarmID)
			if err != nil || len(intentsAfter) != 1 {
				t.Fatalf("expected still exactly 1 RepairIntent (no duplicate effect key), got len=%d err=%v intents=%+v", len(intentsAfter), err, intentsAfter)
			}
			if intentsAfter[0].EffectKey != origEffectKey || intentsAfter[0].Status != reviewwatch.IntentResolved || intentsAfter[0].Outcome != nectere.RepairApplied {
				t.Fatalf("unexpected final RepairIntent: %+v", intentsAfter[0])
			}
			obAfter, ok, err := st.GetObligation(ctx, reviewwatch.SlotKey(subj, slot))
			if err != nil || !ok {
				t.Fatalf("GetObligation after recovery: ok=%v err=%v", ok, err)
			}
			if obAfter.PendingEffectKey != "" || obAfter.Epoch != 2 || obAfter.CurrentAssignment == nil || obAfter.CurrentAssignment.Reviewer.MemberName != "@ver-backup" {
				t.Fatalf("unexpected final obligation after recovery: %+v", obAfter)
			}
		})

		t.Run(name+"_orphaned_intent_prepared_recovery_by_tuple", func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "orphan_intent.db")
			var st reviewwatch.Store
			var err error
			if useSQLite {
				st, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
				if err != nil {
					t.Fatalf("OpenSQLite: %v", err)
				}
				defer func() { _ = st.Close() }()
			} else {
				st = reviewwatch.NewMemoryStore(nil)
			}

			basePort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
				Clock:                    clk,
				ConditionalRepairEnabled: true,
			})
			port := &rereadRacePort{MemoryReviewPort: basePort}
			scope := nectere.ReviewScope{SwarmID: "swm-orphan", TaskName: "task-orphan"}
			subj := nectere.ReviewSubject{
				SwarmID:         "swm-orphan",
				TaskName:        "task-orphan",
				SubjectDigest:   nex.Hash("orphan-subject-v1"),
				ArtifactDigest:  "sha256:orphan-art",
				Generation:      1,
				RequiresWitness: true,
			}
			slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
			cand2 := nectere.ReviewerIdentity{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true}
			lossAssign := &nectere.ReviewAssignment{
				AssignmentID:  "assign-orphan-1",
				Epoch:         1,
				Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
				State:         nectere.AssignmentLost,
				LossConfirmed: true,
				AssignedAt:    clk.Now(),
			}
			_, err = basePort.RecordEvent(nectere.ReviewEvent{
				Kind:                  nectere.EventAttemptLost,
				Scope:                 scope,
				Subject:               subj,
				Slot:                  slot,
				Epoch:                 1,
				SlotStatus:            nectere.SlotPending,
				CandidateReplacements: []nectere.ReviewerIdentity{cand2},
				Assignment:            lossAssign,
				ReasonRef:             "confirmed-loss",
			})
			if err != nil {
				t.Fatalf("RecordEvent: %v", err)
			}

			// Simulate a legacy/crashed store state where an IntentPrepared row exists with a distinct EffectKey
			// while review_obligations.PendingEffectKey is empty.
			orphanReq, err := nectere.NewRepairPendingSlotRequest("rr_preexisting_orphan_key", subj, slot, 1, "assign-orphan-1", "custom_prior_reason_ref")
			if err != nil {
				t.Fatalf("NewRepairPendingSlotRequest: %v", err)
			}
			orphanReq.ReasonCode = nectere.RepairReasonConfirmedTerminalLoss
			orphanDig, _ := orphanReq.CanonicalDigest()
			slotKey := reviewwatch.SlotKey(subj, slot)
			if err := st.SaveRepairIntent(ctx, reviewwatch.RepairIntent{
				EffectKey:       orphanReq.EffectKey,
				CanonicalDigest: orphanDig,
				SlotKey:         slotKey,
				SwarmID:         scope.SwarmID,
				Request:         orphanReq,
				Status:          reviewwatch.IntentPrepared,
				AttemptCount:    1,
				CreatedAt:       clk.Now(),
				UpdatedAt:       clk.Now(),
			}); err != nil {
				t.Fatalf("SaveRepairIntent(orphan): %v", err)
			}
			if err := st.UpsertObligation(ctx, reviewwatch.ReviewObligation{
				SlotKey:               slotKey,
				Scope:                 scope,
				Subject:               subj,
				Slot:                  slot,
				Epoch:                 1,
				State:                 reviewwatch.StateProbeScheduled,
				CurrentAssignment:     lossAssign,
				CandidateReplacements: []nectere.ReviewerIdentity{cand2},
				PendingEffectKey:      "", // intentionally empty!
				UpdatedAt:             clk.Now(),
			}); err != nil {
				t.Fatalf("UpsertObligation: %v", err)
			}
			if err := st.SaveCursor(ctx, reviewwatch.ScopeKey(scope), "1", clk.Now()); err != nil {
				t.Fatalf("SaveCursor: %v", err)
			}

			rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
			if err != nil {
				t.Fatalf("NewReconciler: %v", err)
			}
			if _, err := rec.ReconcileScope(ctx, scope); err != nil {
				t.Fatalf("ReconcileScope(orphan): %v", err)
			}
			if port.repairHit != 1 || port.lastRepairReq == nil || port.lastRepairReq.EffectKey != "rr_preexisting_orphan_key" {
				t.Fatalf("expected recovery of orphaned IntentPrepared key %q without creating a second key, got hits=%d req=%+v",
					"rr_preexisting_orphan_key", port.repairHit, port.lastRepairReq)
			}
			intents, err := st.ListRepairIntents(ctx, scope.SwarmID)
			if err != nil || len(intents) != 1 || intents[0].EffectKey != "rr_preexisting_orphan_key" || intents[0].Status != reviewwatch.IntentResolved {
				t.Fatalf("expected single resolved orphaned intent, got err=%v intents=%+v", err, intents)
			}
		})
	}
}

package reviewwatch_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
)

type raceOp int

const (
	opRepair raceOp = iota
	opRepairRetry
	opOldVerdict
	opOldVerdictRetry
	opTimer
	opRestart
)

func allPermutations6() [][6]raceOp {
	a := [6]raceOp{opRepair, opRepairRetry, opOldVerdict, opOldVerdictRetry, opTimer, opRestart}
	var out [][6]raceOp
	var gen func(k int)
	gen = func(k int) {
		if k == 1 {
			out = append(out, a)
			return
		}
		for i := 0; i < k; i++ {
			gen(k - 1)
			if k%2 == 0 {
				a[i], a[k-1] = a[k-1], a[i]
			} else {
				a[0], a[k-1] = a[k-1], a[0]
			}
		}
	}
	gen(6)
	return out
}

func runSingleSlotRaceSchedule(t *testing.T, sched [6]raceOp, approve bool, useSQLite bool) (preservedOriginal bool, fencedOld bool) {
	t.Helper()
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC))

	port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
		Clock:                    clk,
		ConditionalRepairEnabled: true,
	})
	scope := nectere.ReviewScope{SwarmID: "swm-race", TaskName: "task-race"}
	subj := nectere.ReviewSubject{
		SwarmID: "swm-race", TaskName: "task-race", ProtocolID: "proto-race", StageID: "stage-race",
		ArtifactDigest: "sha256:race-artifact", Generation: 1, RequiresWitness: true,
	}
	slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
	cand2 := nectere.ReviewerIdentity{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true}

	// Initial durable baseline: assign-1 assigned at Epoch=1 to @ver-old.
	_, err := port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
		CandidateReplacements: []nectere.ReviewerIdentity{cand2},
		Assignment: &nectere.ReviewAssignment{
			AssignmentID: "assign-1", Epoch: 1,
			Reviewer:   nectere.ReviewerIdentity{MemberName: "@ver-old", ModelFamily: "gemini", Eligible: true, Active: true},
			State:      nectere.AssignmentAssigned,
			AssignedAt: clk.Now(),
		},
	})
	if err != nil {
		t.Fatalf("seed assignment: %v", err)
	}

	var dbPath string
	var st reviewwatch.Store
	if useSQLite {
		dbPath = filepath.Join(t.TempDir(), "race.db")
		st, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = st.Close() }()
	} else {
		st = reviewwatch.NewMemoryStore(nil)
	}

	var wakeCount int
	newRec := func(store reviewwatch.Store) *reviewwatch.Reconciler {
		r, err := reviewwatch.NewReconciler(reviewwatch.Config{
			Clock: clk,
			Store: store,
			Port:  port,
			WakeHook: func(context.Context, reviewwatch.ReviewObligation) error {
				wakeCount++
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}
		return r
	}

	rec := newRec(st)
	if _, err := rec.ReconcileScope(ctx, scope); err != nil {
		t.Fatalf("initial ReconcileScope: %v", err)
	}

	// Deterministic shared EffectKey for both opRepair and opRepairRetry targeting Epoch=1, assign-1.
	fixedReq, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 1, "assign-1", "confirmed-loss-race")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest: %v", err)
	}
	fixedDig, _ := fixedReq.CanonicalDigest()

	verdictDecision := nectere.VerdictApprove
	if !approve {
		verdictDecision = nectere.VerdictDissent
	}
	oldVerdict := nectere.ReviewVerdict{
		VerdictID:      "verdict-old-1",
		Decision:       verdictDecision,
		Approve:        approve,
		SlotID:         "witness:0",
		Epoch:          1,
		AssignmentID:   "assign-1",
		Reviewer:       nectere.ReviewerIdentity{MemberName: "@ver-old", Eligible: true, Active: true},
		ArtifactDigest: subj.ArtifactDigest,
		IssuedAt:       clk.Now(),
		ReasonRef:      "old-verdict-ref",
	}

	var repairWon bool
	var verdictWon bool
	var oldVerdictFencedByDest int
	var siblingRepairs int
	slotKey := reviewwatch.SlotKey(subj, slot)

	runRepair := func() {
		// Persist intent before crossing store if not already recorded; reuse identical EffectKey.
		if _, exists, _ := st.GetRepairIntent(ctx, fixedReq.EffectKey); !exists {
			_ = st.SaveRepairIntent(ctx, reviewwatch.RepairIntent{
				EffectKey: fixedReq.EffectKey, CanonicalDigest: fixedDig, SlotKey: slotKey,
				SwarmID: scope.SwarmID, Request: fixedReq, Status: reviewwatch.IntentPrepared,
				AttemptCount: 1, CreatedAt: clk.Now(), UpdatedAt: clk.Now(),
			})
		}
		res, repErr := port.RepairPendingSlot(ctx, fixedReq)
		if repErr != nil {
			t.Fatalf("RepairPendingSlot: %v", repErr)
		}
		if res.Outcome == nectere.RepairApplied && !verdictWon && !repairWon {
			repairWon = true
			siblingRepairs++
		}
		// Ensure reconciler consumes any port event synchronously before next op.
		if _, err := rec.ReconcileScope(ctx, scope); err != nil {
			t.Fatalf("ReconcileScope after repair: %v", err)
		}
	}

	runOldVerdict := func() {
		fenced, _, cErr := port.CommitVerdict(ctx, scope, subj, slot, oldVerdict)
		if cErr != nil {
			t.Fatalf("CommitVerdict: %v", cErr)
		}
		if fenced {
			oldVerdictFencedByDest++
			// Deliver the late fenced event directly into reconciler as well to verify reconciler fencing too.
			ev := nectere.ReviewEvent{
				Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subj, Slot: slot,
				Epoch: 1, Verdict: &oldVerdict,
			}
			if !approve {
				ev.Kind = nectere.EventDissentRecorded
			}
			if _, _, pErr := rec.ProcessSingleEvent(ctx, ev); pErr != nil {
				t.Fatalf("ProcessSingleEvent(fenced): %v", pErr)
			}
			return
		}
		if !repairWon {
			verdictWon = true
		}
		if _, err := rec.ReconcileScope(ctx, scope); err != nil {
			t.Fatalf("ReconcileScope after verdict: %v", err)
		}
	}

	for _, op := range sched {
		switch op {
		case opRepair, opRepairRetry:
			runRepair()
		case opOldVerdict, opOldVerdictRetry:
			runOldVerdict()
		case opTimer:
			clk.Advance(120 * time.Second)
			if _, _, err := rec.EvaluateSlot(ctx, slotKey); err != nil {
				t.Fatalf("EvaluateSlot(timer): %v", err)
			}
		case opRestart:
			if useSQLite {
				_ = st.Close()
				st, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
				if err != nil {
					t.Fatalf("reopen SQLite: %v", err)
				}
			}
			rec = newRec(st)
		}
	}

	snap, err := port.SnapshotReviews(ctx, scope)
	if err != nil || len(snap.Slots) != 1 {
		t.Fatalf("SnapshotReviews: len=%d err=%v", len(snap.Slots), err)
	}
	dest := snap.Slots[0]
	ob, ok, err := st.GetObligation(ctx, slotKey)
	if err != nil || !ok {
		t.Fatalf("GetObligation: ok=%v err=%v", ok, err)
	}

	// Never request a second sibling review/repair on any schedule.
	if siblingRepairs > 1 || dest.Epoch > 2 || ob.Epoch > 2 {
		t.Fatalf("second sibling review created! siblingRepairs=%d destEpoch=%d obEpoch=%d", siblingRepairs, dest.Epoch, ob.Epoch)
	}

	if verdictWon {
		if repairWon || dest.Epoch != 1 {
			t.Fatalf("verdictWon yet destEpoch=%d repairWon=%v", dest.Epoch, repairWon)
		}
		if approve {
			if len(dest.SatisfiedVerdicts) != 1 || ob.State != reviewwatch.StateNoOpTerminal {
				t.Fatalf("expected original approval preserved, dest=%+v obState=%s", dest, ob.State)
			}
		} else {
			if len(dest.Dissents) != 1 || ob.State != reviewwatch.StateSafetyHold {
				t.Fatalf("expected original dissent preserved, dest=%+v obState=%s", dest, ob.State)
			}
		}
		return true, false
	}

	if !repairWon || dest.Epoch != 2 || oldVerdictFencedByDest != 2 {
		t.Fatalf("expected repairWon with both old verdicts fenced, repairWon=%v epoch=%d fenced=%d", repairWon, dest.Epoch, oldVerdictFencedByDest)
	}
	if len(dest.SatisfiedVerdicts) != 0 || len(dest.Dissents) != 0 || dest.CurrentAssignment == nil || dest.CurrentAssignment.Reviewer.MemberName != "@ver-backup" {
		t.Fatalf("stale write leaked into epoch 2 replacement slot: %+v", dest)
	}
	if len(ob.Verdicts) != 0 || ob.SafetyHoldReason != "" {
		t.Fatalf("reconciler accepted stale verdict after fencing: %+v", ob)
	}
	return false, true
}

func TestSlotRace_1440Schedules(t *testing.T) {
	perms := allPermutations6()
	seen := make(map[[6]raceOp]bool, len(perms))
	for _, p := range perms {
		seen[p] = true
	}
	if len(perms) != 720 || len(seen) != 720 {
		t.Fatalf("expected 720 unique permutations, got len=%d unique=%d", len(perms), len(seen))
	}

	var totalPreserved, totalFenced int
	for _, approve := range []bool{true, false} {
		for idx, sched := range perms {
			// Exercise real SQLiteStore restarts across representative edge indices as well.
			useSQLite := idx%60 == 0
			preserved, fenced := runSingleSlotRaceSchedule(t, sched, approve, useSQLite)
			if preserved == fenced {
				t.Fatalf("schedule %d approve=%v ambiguous outcome: preserved=%v fenced=%v", idx, approve, preserved, fenced)
			}
			if preserved {
				totalPreserved++
			}
			if fenced {
				totalFenced++
			}
		}
	}

	if totalPreserved+totalFenced != 1440 || totalPreserved != 720 || totalFenced != 720 {
		t.Fatalf("unexpected 1,440-schedule distribution: total=%d preserved=%d fenced=%d",
			totalPreserved+totalFenced, totalPreserved, totalFenced)
	}
}

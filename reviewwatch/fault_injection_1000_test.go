package reviewwatch_test

import (
	"context"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
)

func TestFaultInjection_1000Seeds(t *testing.T) {
	ctx := context.Background()
	crashPoints := []reviewwatch.CrashPoint{
		reviewwatch.CrashNone,
		reviewwatch.CrashAfterEventIngest,
		reviewwatch.CrashBeforeCursorSave,
		reviewwatch.CrashAfterIntentSave,
		reviewwatch.CrashBeforeIntentResolve,
		reviewwatch.CrashAfterObligationUpsert,
	}

	for seed := uint64(1); seed <= 1000; seed++ {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		clk := testkit.NewFakeClock(time.Date(2030, 7, 1, 0, 0, 0, 0, time.UTC))

		maxHist := 0
		if seed%7 == 0 {
			maxHist = 2 // force cursor expiry -> snapshot fallback
		}
		port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
			Clock:                    clk,
			ConditionalRepairEnabled: true,
			MaxEventHistory:          maxHist,
		})

		armedCrash := crashPoints[rng.IntN(len(crashPoints))]
		var store reviewwatch.Store
		var dbPath string
		useSQLite := seed%50 == 0 // real on-disk SQLite WAL crash/restart every 50th seed
		var crashOnce func(ctx context.Context, pt reviewwatch.CrashPoint, key string) error
		crashFired := false
		crashOnce = func(_ context.Context, pt reviewwatch.CrashPoint, _ string) error {
			if armedCrash != reviewwatch.CrashNone && !crashFired && pt == armedCrash {
				crashFired = true
				return contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "injected fault crash")
			}
			return nil
		}

		var err error
		if useSQLite {
			dbPath = filepath.Join(t.TempDir(), "fault.db")
			store, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk, CrashHook: crashOnce})
			if err != nil {
				t.Fatalf("seed %d OpenSQLite: %v", seed, err)
			}
		} else {
			store = reviewwatch.NewMemoryStore(crashOnce)
		}

		scope := nectere.ReviewScope{SwarmID: "swm-fault", TaskName: "task-fault"}
		subj := nectere.ReviewSubject{
			SwarmID: "swm-fault", TaskName: "task-fault", ArtifactDigest: "sha256:fault", Generation: 1, RequiresWitness: true,
		}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		cand1 := nectere.ReviewerIdentity{MemberName: "@ver-primary", ModelFamily: "gemini", Eligible: true, Active: true}
		cand2 := nectere.ReviewerIdentity{MemberName: "@ver-secondary", ModelFamily: "neon", Eligible: true, Active: true}

		var wakes int
		newRec := func(st reviewwatch.Store) *reviewwatch.Reconciler {
			r, err := reviewwatch.NewReconciler(reviewwatch.Config{
				Clock:                  clk,
				Store:                  st,
				Port:                   port,
				ProbeInitialInterval:   20 * time.Second,
				MaxProbesPerAssignment: 2,
				BackoffMultiplier:      2,
				WakeHook: func(context.Context, reviewwatch.ReviewObligation) error {
					wakes++
					return nil
				},
			})
			if err != nil {
				t.Fatalf("seed %d NewReconciler: %v", seed, err)
			}
			return r
		}

		// Record initial assignment.
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{cand2},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "assign-1", Epoch: 1, Reviewer: cand1, State: nectere.AssignmentRunning, AssignedAt: clk.Now(),
			},
		})

		silentOnly := rng.IntN(3) == 0
		injectAmbiguous := !silentOnly && rng.IntN(2) == 0
		if !silentOnly {
			// Emit confirmed terminal loss of assign-1.
			clk.Advance(time.Duration(1+rng.IntN(10)) * time.Second)
			_, _ = port.RecordEvent(nectere.ReviewEvent{
				Kind: nectere.EventAttemptLost, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
				CandidateReplacements: []nectere.ReviewerIdentity{cand2},
				Assignment: &nectere.ReviewAssignment{
					AssignmentID: "assign-1", Epoch: 1, Reviewer: cand1, State: nectere.AssignmentLost, LossConfirmed: true, AssignedAt: clk.Now(),
				},
				ReasonRef: "confirmed-loss-fault-test",
			})
			if injectAmbiguous {
				port.SetInjectAmbiguousReply(true)
			}
		}

		rec := newRec(store)
		steps := 3 + rng.IntN(4)
		for step := 0; step < steps; step++ {
			switch rng.IntN(4) {
			case 0:
				clk.Advance(time.Duration(25+rng.IntN(60)) * time.Second)
			case 1:
				if silentOnly {
					// Test clock regression resilience without dropping probe budget.
					clk.Rollback(5 * time.Second)
				} else {
					clk.Advance(10 * time.Second)
				}
			case 2:
				port.ForceNextGap()
			default:
				clk.Advance(5 * time.Second)
			}

			_, recErr := rec.ReconcileScope(ctx, scope)
			if recErr != nil {
				// Expected whenever injected CrashHook or simulated unknown reply fired -> simulate process restart cleanly.
				if mem, ok := store.(*reviewwatch.MemoryStore); ok {
					mem.SetCrashHook(nil)
				} else if sq, ok := store.(*reviewwatch.SQLiteStore); ok {
					_ = sq.Close()
					store, err = reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
					if err != nil {
						t.Fatalf("seed %d reopen SQLite: %v", seed, err)
					}
				}
				rec = newRec(store)
			}
		}

		// Disarm crash hook if still active, then settle cleanly with one final restart pass.
		if mem, ok := store.(*reviewwatch.MemoryStore); ok {
			mem.SetCrashHook(nil)
		} else if sq, ok := store.(*reviewwatch.SQLiteStore); ok {
			sq.SetCrashHook(nil)
		}
		if silentOnly {
			clk.Advance(120 * time.Second)
		}
		if _, err := rec.ReconcileScope(ctx, scope); err != nil {
			t.Fatalf("seed %d final ReconcileScope: %v", seed, err)
		}
		if silentOnly {
			clk.Advance(120 * time.Second)
			_, _ = rec.ReconcileScope(ctx, scope)
		}

		ob, ok, err := store.GetObligation(ctx, reviewwatch.SlotKey(subj, slot))
		if err != nil || !ok {
			t.Fatalf("seed %d GetObligation: ok=%v err=%v", seed, ok, err)
		}

		if silentOnly {
			if ob.RepairCount != 0 || ob.Epoch != 1 || (ob.CurrentAssignment != nil && ob.CurrentAssignment.Reviewer.MemberName != "@ver-primary") {
				t.Fatalf("seed %d silent scenario illegally swapped reviewer! ob=%+v", seed, ob)
			}
		} else {
			// Confirmed terminal loss: must apply AT MOST 1 replacement (@ver-secondary at Epoch 2), never 2 repairs!
			if ob.Epoch != 2 || ob.RepairCount > 1 || ob.CurrentAssignment == nil || ob.CurrentAssignment.Reviewer.MemberName != "@ver-secondary" {
				t.Fatalf("seed %d confirmed loss failed convergence: epoch=%d repairCount=%d assign=%+v obState=%s blocked=%q",
					seed, ob.Epoch, ob.RepairCount, ob.CurrentAssignment, ob.State, ob.BlockedReason)
			}
			intents, _ := store.ListRepairIntents(ctx, scope.SwarmID)
			if len(intents) != 1 || intents[0].Outcome != nectere.RepairApplied {
				t.Fatalf("seed %d expected single applied RepairIntent (stable effect_key across crashes/ambiguous replies), got %+v", seed, intents)
			}
		}
		_ = store.Close()
	}
}

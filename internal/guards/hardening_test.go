package guards_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/internal/timers"
)

type flakyWaitScheduler struct {
	inner     *timers.Scheduler
	mu        sync.Mutex
	failNext  int
	armCalls  int
	cancelErr error
}

func (f *flakyWaitScheduler) ArmOneShot(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string, generation uint64, dueAt time.Time, summary string) (contract.TimerRecord, error) {
	f.mu.Lock()
	f.armCalls++
	shouldFail := f.failNext > 0
	if shouldFail {
		f.failNext--
	}
	f.mu.Unlock()
	if shouldFail {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindTransient, contract.ReasonClockRegression, "injected timer arm failure")
	}
	return f.inner.ArmOneShot(ctx, namespace, kind, ownerKey, generation, dueAt, summary)
}

func (f *flakyWaitScheduler) CancelOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error {
	f.mu.Lock()
	err := f.cancelErr
	f.cancelErr = nil
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.inner.CancelOwner(ctx, namespace, kind, ownerKey)
}

type failingRepairCoord struct {
	err error
}

func (f failingRepairCoord) RequestRepair(_ context.Context, _ contract.RepairRequest, _ contract.GraphRef, _ contract.MaintenanceSpec, _ time.Time) (store.RepairRow, error) {
	return store.RepairRow{}, f.err
}

func TestEvaluateGuard_WaitTimerFailureDoesNotLoseTimerAndCancelOrder(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	bindings := defaultBindings()
	res := newResolver(t, ref, true, bindings)
	polDig, _ := contract.CanonicalDigest("flaky-timer-pol")
	baseSched := timers.NewScheduler(st, clk, polDig)
	flaky := &flakyWaitScheduler{inner: baseSched, failNext: 1}
	planner, err := maintenance.New(maintenance.Config{Store: st, Observer: fp, Scheduler: baseSched})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}

	// Make build stale so GuardWait tries to arm TimerGuardEnd.
	if _, err := fp.ReviseClaim("release", "source", tBase.Add(5*time.Second)); err != nil {
		t.Fatalf("ReviseClaim: %v", err)
	}
	tEval := tBase.Add(10 * time.Second)
	clk.Set(tEval)

	ev, err := guards.New(guards.Config{
		Observer:  fp,
		Graphs:    res,
		Repairs:   planner,
		Store:     st,
		Scheduler: flaky,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	rk := mustRunKey(t, "timer-arm-fail")
	req := contract.GuardRequest{
		Namespace: "demo",
		RunKey:    rk,
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 120,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     tEval,
	}

	// 1. First attempt hits injected ArmOneShot failure: dueStateKey MUST NOT be persisted without an armed timer.
	eval1, err1 := ev.EvaluateGuard(ctx, req)
	if err1 == nil || eval1.Outcome != contract.GuardQuarantine {
		t.Fatalf("expected error on ArmOneShot failure, got eval=%+v err=%v", eval1, err1)
	}
	dueList1, err := st.ListDueTimers(ctx, tEval.Add(time.Hour), 10)
	if err != nil || len(dueList1) != 0 {
		t.Fatalf("expected zero armed timers after failed ArmOneShot, got %+v err=%v", dueList1, err)
	}

	// 2. Retry succeeds and arms TimerGuardEnd cleanly at generation 3 (> failed gen 2).
	eval2, err2 := ev.EvaluateGuard(ctx, req)
	if err2 != nil || eval2.Outcome != contract.GuardWait {
		t.Fatalf("expected GuardWait on retry after transient timer failure, got eval=%+v err=%v", eval2, err2)
	}
	dueList2, err := st.ListDueTimers(ctx, tEval.Add(time.Hour), 10)
	if err != nil || len(dueList2) != 1 || dueList2[0].Kind != contract.TimerGuardEnd {
		t.Fatalf("expected 1 armed TimerGuardEnd after retry, got %+v err=%v", dueList2, err)
	}

	// 3. CancelOwner error during ClearWaitDeadline preserves persisted dueStateKey rather than erasing it early.
	flaky.mu.Lock()
	flaky.cancelErr = contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded, "cancel failed")
	flaky.mu.Unlock()
	if err := ev.ClearWaitDeadline(ctx, "demo", rk, "report", tEval.Add(time.Second)); err == nil {
		t.Fatalf("expected ClearWaitDeadline error when CancelOwner fails")
	}
	// Retry ClearWaitDeadline succeeds and removes the armed timer cleanly.
	if err := ev.ClearWaitDeadline(ctx, "demo", rk, "report", tEval.Add(2*time.Second)); err != nil {
		t.Fatalf("ClearWaitDeadline retry: %v", err)
	}
	dueList3, err := st.ListDueTimers(ctx, tEval.Add(time.Hour), 10)
	if err != nil || len(dueList3) != 0 {
		t.Fatalf("expected zero armed timers after ClearWaitDeadline retry, got %+v err=%v", dueList3, err)
	}

	// 4. RepairCoordinator failure before wait arming MUST NOT leave any stray TimerGuardEnd armed.
	evFailRep, err := guards.New(guards.Config{
		Observer:  fp,
		Graphs:    res,
		Repairs:   failingRepairCoord{err: contract.NewError(contract.ErrKindTransient, contract.ReasonDiskFull, "repair failed")},
		Store:     st,
		Scheduler: baseSched,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("guards.New(failingRepair): %v", err)
	}
	rk2 := mustRunKey(t, "repair-fail-no-timer")
	req2 := req
	req2.RunKey = rk2
	if _, err := evFailRep.EvaluateGuard(ctx, req2); err == nil {
		t.Fatalf("expected error from failing RepairCoordinator")
	}
	dueList4, err := st.ListDueTimers(ctx, tEval.Add(time.Hour), 10)
	if err != nil || len(dueList4) != 0 {
		t.Fatalf("expected zero stray timers when RequestRepair fails, got %+v err=%v", dueList4, err)
	}
}

func TestEvaluateGuard_SilentUnrevocationAndDepSnapshotTamperQuarantine(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, nil)

	snap0, err := fp.Observe(ctx, ref, tBase)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	// Seed persisted observation showing `build` was previously revoked at revision 1.
	revokedBuild := snap0.Claims["build"]
	revokedBuild.Revoked = true
	if err := st.UpsertObservation(ctx, "demo", "release", 1, revokedBuild, tBase); err != nil {
		t.Fatalf("UpsertObservation: %v", err)
	}

	ev, err := guards.New(guards.Config{Observer: fp, Graphs: res, Store: st, Clock: clk})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}
	// Live graph shows build unrevoked at the same revision 1 -> MUST quarantine as ReasonGraphRollback!
	eval1, err1 := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
		At:        tBase,
	})
	if err1 == nil || !contract.IsReason(err1, contract.ReasonGraphRollback) || eval1.Outcome != contract.GuardQuarantine {
		t.Fatalf("expected ReasonGraphRollback on silent unrevocation, got eval=%+v err=%v", eval1, err1)
	}

	// Subtest: DependencySnapshots tamper at unchanged revision -> MUST quarantine as ReasonGraphRollback!
	st2, _ := newTestStore(t, clk)
	tamperedAssess := snap0.Claims["assessment"]
	tamperedAssess.DependencySnapshots = map[string]contract.DepSnapshotPin{
		"build": {DepID: "build", Revision: 99, EvidenceSHA256: string(contract.FixtureEvidenceDigest("build", 99))},
	}
	if err := st2.UpsertObservation(ctx, "demo", "release", 1, tamperedAssess, tBase); err != nil {
		t.Fatalf("UpsertObservation(tampered): %v", err)
	}
	ev2, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Store: st2, Clock: clk})
	eval2, err2 := ev2.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
		At:        tBase,
	})
	if err2 == nil || !contract.IsReason(err2, contract.ReasonGraphRollback) || eval2.Outcome != contract.GuardQuarantine {
		t.Fatalf("expected ReasonGraphRollback on DependencySnapshots tamper, got eval=%+v err=%v", eval2, err2)
	}
}

func TestBuildGuardedPins_FallbackCanonicalFingerprint(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, nil)

	// Custom observer strips InputFingerprint to verify guards fallback canonical SnapshotFingerprint computation.
	strippingObs := staticObserverFunc(func(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
		snap, err := fp.Observe(ctx, g, at)
		if err != nil {
			return snap, err
		}
		for k, v := range snap.Claims {
			v.InputFingerprint = ""
			snap.Claims[k] = v
		}
		return snap, nil
	})
	ev, err := guards.New(guards.Config{Observer: strippingObs, Graphs: res, Clock: clk})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}
	gSpec := contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock}
	target := contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly}
	eval1, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "fallback-fp"),
		StepID:    "report",
		Stage:     contract.GuardStagePreDispatch,
		Guard:     gSpec,
		Target:    target,
		At:        tBase,
	})
	if err != nil || !eval1.Fresh || eval1.ClaimPins["assessment"].Fingerprint == "" {
		t.Fatalf("expected computed non-empty fallback Fingerprint, got eval=%+v err=%v", eval1, err)
	}

	// Revise ancestor `source`: FenceOutput MUST detect fingerprint drift even with stripped observer!
	tMid := tBase.Add(15 * time.Second)
	if _, err := fp.ReviseClaim("release", "source", tMid); err != nil {
		t.Fatalf("ReviseClaim: %v", err)
	}
	fres, ferr := ev.FenceOutput(ctx, guards.FenceRequest{
		Namespace:                "demo",
		RunKey:                   mustRunKey(t, "fallback-fp"),
		StepID:                   "report",
		Guard:                    gSpec,
		Target:                   target,
		GraphEpoch:               1,
		DispatchedPins:           eval1.ClaimPins,
		DispatchedSnapshotDigest: eval1.SnapshotDigest,
		At:                       tMid,
	})
	if ferr != nil || fres.Allowed || !fres.Superseded || fres.Reason != contract.ReasonSuperseded {
		t.Fatalf("expected FenceOutput to catch mid-flight drift via fallback Fingerprint, got res=%+v err=%v", fres, ferr)
	}
}

func TestEvaluateGuard_ConcurrentSharedWaitersAndSameStepRace(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	bindings := defaultBindings()
	res := newResolver(t, ref, true, bindings)
	polDig, _ := contract.CanonicalDigest("race-pol")
	sched := timers.NewScheduler(st, clk, polDig)
	planner, err := maintenance.New(maintenance.Config{Store: st, Observer: fp, Scheduler: sched})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}
	// Make assessment stale (leaving build & compat fresh) so concurrent waiters share one assessment repair.
	tExp := tBase.Add(21600 * time.Second)
	clk.Set(tExp)

	ev, err := guards.New(guards.Config{
		Observer:  fp,
		Graphs:    res,
		Repairs:   planner,
		Store:     st,
		Scheduler: sched,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Half share the same runKey/stepID; half are distinct runs waiting on the same claim.
			rk := mustRunKey(t, fmt.Sprintf("concurrent-run-%d", idx%4))
			eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
				Namespace: "demo",
				RunKey:    rk,
				StepID:    "report",
				Stage:     contract.GuardStageEligible,
				Guard: contract.GuardSpec{
					Graph:         "release",
					Claims:        []string{"assessment"},
					OnStale:       contract.GuardRevalidateAndResume,
					WaitDeadlineS: 600,
				},
				Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
				At:     tExp,
			})
			if err != nil {
				errs <- err
				return
			}
			if eval.Outcome != contract.GuardWait {
				errs <- fmt.Errorf("worker %d expected GuardWait, got %s", idx, eval.Outcome)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent EvaluateGuard failed: %v", err)
	}

	repairs, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(repairs) != 1 || repairs[0].ClaimID != "assessment" {
		t.Fatalf("expected 1 coalesced shared repair for assessment under concurrency, got %+v err=%v", repairs, err)
	}
}

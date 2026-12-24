package guards_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/internal/timers"
	"github.com/WillBeebe/vestigium"
)

var tBase = time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

func mustRunKey(t *testing.T, id string) contract.Key {
	t.Helper()
	tk, err := contract.EventKey("demo", "test", id)
	if err != nil {
		t.Fatalf("EventKey(%s): %v", id, err)
	}
	k, err := contract.RunKey("demo", "daily-report", 1, tk)
	if err != nil {
		t.Fatalf("RunKey(%s): %v", id, err)
	}
	return k
}

func defaultBindings() map[string]contract.MaintenanceSpec {
	return map[string]contract.MaintenanceSpec{
		"build": {
			Graph:       "release",
			Claim:       "build",
			Target:      "check-build",
			Node:        "verify",
			TTLS:        86400,
			Attempts:    3,
			DeadlineS:   300,
			Concurrency: 1,
		},
		"compat": {
			Graph:       "release",
			Claim:       "compat",
			Target:      "check-compat",
			Node:        "verify",
			TTLS:        86400,
			Attempts:    3,
			DeadlineS:   300,
			Concurrency: 1,
		},
		"assessment": {
			Graph:       "release",
			Claim:       "assessment",
			Target:      "check-assessment",
			Node:        "verify",
			TTLS:        21600,
			Attempts:    3,
			DeadlineS:   300,
			Concurrency: 1,
		},
	}
}

func newReleaseClaimPort(t *testing.T, clk contract.Clock, at time.Time) (*testkit.FakeClaimPort, contract.GraphRef) {
	t.Helper()
	ref := contract.GraphRef{
		Namespace: "demo",
		GraphID:   "release",
		Epoch:     1,
	}
	fp := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
	if err := fp.InitFromScenario(contract.ScenarioSuite{
		Schema: contract.SchemaScenariosV1,
		At:     contract.FormatUTC(at),
		Graph:  "release",
		Claims: []contract.ScenarioClaim{
			{ID: "source", Revision: 7, Deps: []string{}, TTLS: 604800},
			{ID: "build", Revision: 1, Deps: []string{"source"}, TTLS: 86400},
			{ID: "compat", Revision: 1, Deps: []string{"source"}, TTLS: 86400},
			{ID: "assessment", Revision: 1, Deps: []string{"build", "compat"}, TTLS: 21600},
			{ID: "cost", Revision: 1, Deps: []string{}, TTLS: 604800},
		},
	}, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}
	return fp, ref
}

func newTestStore(t *testing.T, clk contract.Clock) (*store.SQLiteStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "eventum.sqlite")
	st, err := store.Open(context.Background(), dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func newResolver(t *testing.T, ref contract.GraphRef, reqRevocation bool, bindings map[string]contract.MaintenanceSpec) *guards.StaticGraphResolver {
	t.Helper()
	r := guards.NewStaticGraphResolver()
	if err := r.Register(guards.GraphConfig{
		Ref:               ref,
		RequireRevocation: reqRevocation,
		Bindings:          bindings,
	}); err != nil {
		t.Fatalf("Register graph: %v", err)
	}
	return r
}

func writeRealVestigiumGraph(t *testing.T, at time.Time) (string, contract.GraphRef) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "release.vestigium.json")
	g := vestigium.New()
	add := func(id string, deps []string, ttl time.Duration) {
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      id + " statement",
			EvidenceSHA256: fmt.Sprintf("%064x", 100+len(id)),
			Author:         "test-author",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         at.Add(ttl),
		}, at); err != nil {
			t.Fatalf("g.Add(%s): %v", id, err)
		}
	}
	add("source", nil, 604800*time.Second)
	add("build", []string{"source"}, 86400*time.Second)
	add("compat", []string{"source"}, 86400*time.Second)
	add("assessment", []string{"build", "compat"}, 21600*time.Second)
	add("cost", nil, 604800*time.Second)
	if err := vestigium.Save(path, g); err != nil {
		t.Fatalf("vestigium.Save: %v", err)
	}
	return path, contract.GraphRef{
		Namespace:    "demo",
		GraphID:      "release",
		Epoch:        1,
		ResolvedPath: path,
	}
}

func TestEvaluateGuard_FreshSupplyPinsAndOrderIndependentDigest(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, defaultBindings())

	ev, err := guards.New(guards.Config{
		Observer: fp,
		Graphs:   res,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	reqA := contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "r1"),
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment", "build"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 1800,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     tBase.Add(10 * time.Second),
	}
	evalA, err := ev.EvaluateGuard(ctx, reqA)
	if err != nil {
		t.Fatalf("EvaluateGuard(A): %v", err)
	}
	if !evalA.Fresh || evalA.Outcome != contract.GuardAllow {
		t.Fatalf("expected Fresh/GuardAllow, got fresh=%v outcome=%s reason=%s", evalA.Fresh, evalA.Outcome, evalA.Reason)
	}
	if len(evalA.ClaimPins) != 2 {
		t.Fatalf("expected 2 claim pins, got %d", len(evalA.ClaimPins))
	}
	if evalA.ClaimPins["assessment"].Revision != 1 || evalA.ClaimPins["build"].Revision != 1 {
		t.Fatalf("unexpected pin revisions: %+v", evalA.ClaimPins)
	}
	if err := contract.ValidateDigest(evalA.SnapshotDigest); err != nil {
		t.Fatalf("invalid snapshot digest: %v", err)
	}

	// Reversed + duplicated claim list at GuardStagePreDispatch must produce identical SnapshotDigest.
	reqB := reqA
	reqB.Stage = contract.GuardStagePreDispatch
	reqB.Guard.Claims = []string{"build", "assessment", "build"}
	evalB, err := ev.EvaluateGuard(ctx, reqB)
	if err != nil {
		t.Fatalf("EvaluateGuard(B): %v", err)
	}
	if !evalB.Fresh || evalB.Outcome != contract.GuardAllow {
		t.Fatalf("expected Fresh/GuardAllow for B, got %+v", evalB)
	}
	if evalA.SnapshotDigest != evalB.SnapshotDigest {
		t.Fatalf("snapshot digest not order-independent: %s != %s", evalA.SnapshotDigest, evalB.SnapshotDigest)
	}
}

func TestEvaluateGuard_MultipleWaitersCoalesceOntoOneRepair_C09_C10(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	bindings := defaultBindings()
	res := newResolver(t, ref, true, bindings)
	polDig, _ := contract.CanonicalDigest("guard-test-policy")
	sched := timers.NewScheduler(st, clk, polDig)
	planner, err := maintenance.New(maintenance.Config{
		Store:     st,
		Observer:  fp,
		Scheduler: sched,
	})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}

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

	// Revise build -> assessment becomes stale (while build & compat are fresh => assessment is on ready frontier).
	t1 := tBase.Add(60 * time.Second)
	clk.Set(t1)
	if _, err := fp.ReviseClaim("release", "build", t1); err != nil {
		t.Fatalf("ReviseClaim(build): %v", err)
	}

	// Four concurrent waiters guard assessment simultaneously (exercises -race too!).
	const waiterCount = 4
	runKeys := make([]contract.Key, waiterCount)
	for i := range waiterCount {
		runKeys[i] = mustRunKey(t, fmt.Sprintf("waiter-%d", i))
	}

	var wg sync.WaitGroup
	evals := make([]contract.GuardEvaluation, waiterCount)
	errs := make([]error, waiterCount)
	for i := range waiterCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			evals[idx], errs[idx] = ev.EvaluateGuard(ctx, contract.GuardRequest{
				Namespace: "demo",
				RunKey:    runKeys[idx],
				StepID:    "report",
				Stage:     contract.GuardStageEligible,
				Guard: contract.GuardSpec{
					Graph:         "release",
					Claims:        []string{"assessment"},
					OnStale:       contract.GuardRevalidateAndResume,
					WaitDeadlineS: 1800,
				},
				Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
				At:     t1,
			})
		}(i)
	}
	wg.Wait()

	for i := range waiterCount {
		if errs[i] != nil {
			t.Fatalf("waiter %d error: %v", i, errs[i])
		}
		if evals[i].Fresh || evals[i].Outcome != contract.GuardWait {
			t.Fatalf("waiter %d expected GuardWait, got %+v", i, evals[i])
		}
		if len(evals[i].RepairRequests) != 1 || evals[i].RepairRequests[0].ClaimID != "assessment" {
			t.Fatalf("waiter %d expected 1 repair request for assessment, got %+v", i, evals[i].RepairRequests)
		}
	}

	// Verify SQLite repairs table coalesced ALL 4 waiters onto ONE shared RepairKey!
	rows, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil {
		t.Fatalf("ListRepairs: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected exactly 1 coalesced repair row, got %d: %+v", len(rows), rows)
	}
	if rows[0].ClaimID != "assessment" {
		t.Fatalf("expected repair for assessment, got %q", rows[0].ClaimID)
	}
	if len(rows[0].Waiters) != waiterCount {
		t.Fatalf("expected %d merged waiters on shared RepairKey, got %d: %v", waiterCount, len(rows[0].Waiters), rows[0].Waiters)
	}

	// Now revise source -> build, compat, AND assessment are all stale.
	// Ready frontier is ONLY {build, compat}; assessment MUST NOT be requested yet!
	t2 := tBase.Add(120 * time.Second)
	clk.Set(t2)
	if _, err := fp.ReviseClaim("release", "source", t2); err != nil {
		t.Fatalf("ReviseClaim(source): %v", err)
	}
	rkFrontier := mustRunKey(t, "frontier-check")
	feval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    rkFrontier,
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 1800,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     t2,
	})
	if err != nil {
		t.Fatalf("EvaluateGuard(frontier): %v", err)
	}
	if feval.Outcome != contract.GuardWait {
		t.Fatalf("expected GuardWait, got %s", feval.Outcome)
	}
	if !slices.Equal(feval.StaleClaims, []string{"assessment", "build", "compat"}) {
		t.Fatalf("expected full stale subgraph [assessment build compat], got %v", feval.StaleClaims)
	}
	reqClaims := make([]string, 0, len(feval.RepairRequests))
	for _, rr := range feval.RepairRequests {
		reqClaims = append(reqClaims, rr.ClaimID)
	}
	if !slices.Equal(reqClaims, []string{"build", "compat"}) {
		t.Fatalf("expected ONLY ready-frontier repair requests [build compat], got %v", reqClaims)
	}
}

func TestEvaluateGuard_OnStaleBlockSkipsRepair(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, defaultBindings())
	planner, err := maintenance.New(maintenance.Config{Store: st, Observer: fp})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}
	ev, err := guards.New(guards.Config{
		Observer: fp,
		Graphs:   res,
		Repairs:  planner,
		Store:    st,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	// Expire assessment (TTL 21600s).
	tExp := tBase.Add(21600 * time.Second)
	eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "block-on-stale"),
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:   "release",
			Claims:  []string{"assessment"},
			OnStale: contract.GuardBlock,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     tExp,
	})
	if err != nil {
		t.Fatalf("EvaluateGuard(block): %v", err)
	}
	if eval.Fresh || eval.Outcome != contract.GuardBlocked || eval.Reason != contract.ReasonClaimExpired {
		t.Fatalf("expected GuardBlocked/ReasonClaimExpired, got %+v", eval)
	}
	if len(eval.RepairRequests) != 0 {
		t.Fatalf("on_stale=block must skip automatic repair, got %+v", eval.RepairRequests)
	}
	rows, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil {
		t.Fatalf("ListRepairs: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("expected zero repair rows in SQLite for on_stale=block, got %d", len(rows))
	}
}

func TestEvaluateGuard_WaitDeadlineCappedNonSlidingPersistsAndReArms(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, dbPath := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, defaultBindings())
	polDig, _ := contract.CanonicalDigest("deadline-policy")
	sched := timers.NewScheduler(st, clk, polDig)

	// Cap wait deadlines at 120s.
	ev1, err := guards.New(guards.Config{
		Observer:         fp,
		Graphs:           res,
		Store:            st,
		Scheduler:        sched,
		Clock:            clk,
		MaxWaitDeadlineS: 120,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	// Make assessment stale at t1.
	t1 := tBase.Add(10 * time.Second)
	if _, err := fp.ReviseClaim("release", "build", t1); err != nil {
		t.Fatalf("ReviseClaim: %v", err)
	}
	rk := mustRunKey(t, "deadline-run")
	req := contract.GuardRequest{
		Namespace: "demo",
		RunKey:    rk,
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 9999, // must be capped to 120s!
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     t1,
	}

	// Episode 1 starts at t1 -> dueAt = t1 + 120s (capped).
	e1, err := ev1.EvaluateGuard(ctx, req)
	if err != nil || e1.Outcome != contract.GuardWait {
		t.Fatalf("episode 1 start: eval=%+v err=%v", e1, err)
	}
	// Verify TimerGuardEnd armed at t1 + 120s with gen=2.
	dueAt1 := t1.Add(120 * time.Second)
	dueBefore, err := st.ListDueTimers(ctx, dueAt1.Add(-1*time.Second), 10)
	if err != nil || len(dueBefore) != 0 {
		t.Fatalf("expected 0 due timers before cap, got %d (err=%v)", len(dueBefore), err)
	}
	dueExact, err := st.ListDueTimers(ctx, dueAt1, 10)
	if err != nil || len(dueExact) != 1 || dueExact[0].Kind != contract.TimerGuardEnd || dueExact[0].Generation != 2 {
		t.Fatalf("expected 1 TimerGuardEnd(gen=2) at dueAt1, got %+v (err=%v)", dueExact, err)
	}

	// Poll again at t1 + 60s -> still waiting, deadline MUST NOT slide!
	req.At = t1.Add(60 * time.Second)
	eMid, err := ev1.EvaluateGuard(ctx, req)
	if err != nil || eMid.Outcome != contract.GuardWait {
		t.Fatalf("mid poll: eval=%+v err=%v", eMid, err)
	}

	// Simulate restart: close and reopen SQLite with fresh Evaluator + Scheduler!
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	st2, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	sched2 := timers.NewScheduler(st2, clk, polDig)
	ev2, err := guards.New(guards.Config{
		Observer:         fp,
		Graphs:           res,
		Store:            st2,
		Scheduler:        sched2,
		Clock:            clk,
		MaxWaitDeadlineS: 120,
	})
	if err != nil {
		t.Fatalf("guards.New(reopen): %v", err)
	}

	// At exact dueAt1 (t1 + 120s), deadline is exceeded -> GuardBlocked / ReasonDeadlineExceeded!
	req.At = dueAt1
	eExp, err := ev2.EvaluateGuard(ctx, req)
	if err != nil {
		t.Fatalf("deadline equality eval err: %v", err)
	}
	if eExp.Outcome != contract.GuardBlocked || eExp.Reason != contract.ReasonDeadlineExceeded {
		t.Fatalf("expected GuardBlocked/ReasonDeadlineExceeded at exact dueAt1, got %+v", eExp)
	}
	// Timer gen=2 must be cancelled when cleared.
	dueAfterClear, err := st2.ListDueTimers(ctx, dueAt1.Add(time.Hour), 10)
	if err != nil || len(dueAfterClear) != 0 {
		t.Fatalf("expected 0 armed timers after deadline clear, got %+v (err=%v)", dueAfterClear, err)
	}

	// Refresh assessment -> GuardAllow clears wait state cleanly.
	tRefresh := dueAt1.Add(10 * time.Second)
	if _, err := fp.ReviseClaim("release", "assessment", tRefresh); err != nil {
		t.Fatalf("ReviseClaim(assessment): %v", err)
	}
	req.At = tRefresh
	eFresh, err := ev2.EvaluateGuard(ctx, req)
	if err != nil || !eFresh.Fresh || eFresh.Outcome != contract.GuardAllow {
		t.Fatalf("expected GuardAllow after refresh, got %+v (err=%v)", eFresh, err)
	}

	// Episode 2: claim expires later at GuardStagePreDispatch -> MUST arm a brand-new
	// monotonic generation (gen=3) in SQLite timers (never silently dropped!).
	tEp2 := tRefresh.Add(21600 * time.Second)
	req.Stage = contract.GuardStagePreDispatch
	req.Guard.WaitDeadlineS = 60
	req.At = tEp2
	eEp2, err := ev2.EvaluateGuard(ctx, req)
	if err != nil || eEp2.Outcome != contract.GuardWait {
		t.Fatalf("episode 2 start: eval=%+v err=%v", eEp2, err)
	}
	dueEp2 := tEp2.Add(60 * time.Second)
	timersEp2, err := st2.ListDueTimers(ctx, dueEp2, 10)
	if err != nil || len(timersEp2) != 1 || timersEp2[0].Generation != 3 || !timersEp2[0].DueAt.Equal(dueEp2) {
		t.Fatalf("expected live TimerGuardEnd(gen=3) at dueEp2, got %+v (err=%v)", timersEp2, err)
	}
}

func TestEvaluateGuard_RevokedTargetAndRevokedAncestorQuarantine_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, defaultBindings())
	planner, err := maintenance.New(maintenance.Config{Store: st, Observer: fp})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}
	ev, err := guards.New(guards.Config{
		Observer: fp,
		Graphs:   res,
		Repairs:  planner,
		Store:    st,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	// Revoke upstream ancestor source (even while assessment is also expired at tBase+30000s!).
	tRev := tBase.Add(30000 * time.Second)
	if err := fp.RevokeClaim("release", "source", "compromised-source", tRev); err != nil {
		t.Fatalf("RevokeClaim: %v", err)
	}

	eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "revoked-ancestor"),
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard: contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 1800,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     tRev,
	})
	if err != nil {
		t.Fatalf("EvaluateGuard(revoked ancestor): %v", err)
	}
	if eval.Fresh || eval.Outcome != contract.GuardQuarantine || eval.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("expected GuardQuarantine/ReasonClaimRevoked, got %+v", eval)
	}
	if !slices.Contains(eval.RevokedClaims, "source") {
		t.Fatalf("expected source in RevokedClaims, got %v", eval.RevokedClaims)
	}
	if len(eval.RepairRequests) != 0 {
		t.Fatalf("revoked branch must produce zero repair requests, got %+v", eval.RepairRequests)
	}
	rows, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(rows) != 0 {
		t.Fatalf("expected zero SQLite repair rows for revoked branch, got %d (err=%v)", len(rows), err)
	}

	// Direct revocation of unrelated claim cost must also quarantine when cost is guarded.
	if err := fp.RevokeClaim("release", "cost", "cost-revoked", tRev); err != nil {
		t.Fatalf("RevokeClaim(cost): %v", err)
	}
	evalDirect, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "revoked-direct"),
		StepID:    "cost-report",
		Stage:     contract.GuardStagePreDispatch,
		Guard: contract.GuardSpec{
			Graph:   "release",
			Claims:  []string{"cost"},
			OnStale: contract.GuardRevalidateAndResume,
		},
		Target: contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly},
		At:     tRev,
	})
	if err != nil {
		t.Fatalf("EvaluateGuard(revoked direct): %v", err)
	}
	if evalDirect.Outcome != contract.GuardQuarantine || evalDirect.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("expected GuardQuarantine/ReasonClaimRevoked on direct revocation, got %+v", evalDirect)
	}
}

func TestEvaluateGuard_FailClosedMissingCorruptRollbackUnsupportedAuthz_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)

	t.Run("unregistered_graph", func(t *testing.T) {
		fp, _ := newReleaseClaimPort(t, clk, tBase)
		ev, _ := guards.New(guards.Config{Observer: fp, Graphs: guards.NewStaticGraphResolver(), Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "unknown", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || !contract.IsReason(err, contract.ReasonGraphMissing) || eval.Outcome != contract.GuardQuarantine {
			t.Fatalf("expected quarantine/ReasonGraphMissing, got eval=%+v err=%v", eval, err)
		}
	})

	t.Run("missing_and_corrupt_vestigium_file", func(t *testing.T) {
		obs := observe.New(observe.Config{})
		missingPath := filepath.Join(t.TempDir(), "does-not-exist.json")
		res := newResolver(t, contract.GraphRef{Namespace: "demo", GraphID: "missing", Epoch: 1, ResolvedPath: missingPath}, false, nil)
		ev, _ := guards.New(guards.Config{Observer: obs, Graphs: res, Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "missing", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || eval.Outcome != contract.GuardQuarantine {
			t.Fatalf("missing file must fail closed: eval=%+v err=%v", eval, err)
		}

		corruptPath := filepath.Join(t.TempDir(), "corrupt.json")
		if err := os.WriteFile(corruptPath, []byte("{not valid json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := res.Register(guards.GraphConfig{
			Ref: contract.GraphRef{Namespace: "demo", GraphID: "corrupt", Epoch: 1, ResolvedPath: corruptPath},
		}); err != nil {
			t.Fatal(err)
		}
		evalC, errC := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "corrupt", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if errC == nil || evalC.Outcome != contract.GuardQuarantine {
			t.Fatalf("corrupt file must fail closed: eval=%+v err=%v", evalC, errC)
		}
	})

	t.Run("unsupported_revocation_capability", func(t *testing.T) {
		_, ref := writeRealVestigiumGraph(t, tBase)
		noRevObs := staticObserverFunc(func(_ context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
			return contract.Snapshot{
				Graph:      g,
				ObservedAt: at,
				Capabilities: contract.ClaimCapabilities{
					Adapter:            "synth-no-rev",
					ReadOnlyPlan:       true,
					Revocation:         false,
					UnavailableReasons: map[string]string{"revocation": "disabled in test"},
				},
			}, nil
		})
		res := newResolver(t, ref, true, nil)
		ev, _ := guards.New(guards.Config{Observer: noRevObs, Graphs: res, Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || !contract.IsReason(err, contract.ReasonCapabilityMissing) || eval.Outcome != contract.GuardQuarantine {
			t.Fatalf("expected quarantine/ReasonCapabilityMissing, got eval=%+v err=%v", eval, err)
		}
	})

	t.Run("live_vestigium_native_revocation", func(t *testing.T) {
		graphPath, ref := writeRealVestigiumGraph(t, tBase)
		obs := observe.New(observe.Config{})
		res := newResolver(t, ref, true, nil)
		ev, _ := guards.New(guards.Config{Observer: obs, Graphs: res, Clock: clk})
		evalOK, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err != nil || !evalOK.Fresh || evalOK.Outcome != contract.GuardAllow {
			t.Fatalf("expected live vestigium with RequireRevocation=true to allow fresh branch, got eval=%+v err=%v", evalOK, err)
		}

		tRev := tBase.Add(time.Minute)
		if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
			_, rerr := g.RevokeClaim("source", "native revocation", "rev-guard-1", tRev)
			return rerr
		}); err != nil {
			t.Fatalf("RevokeClaim(source): %v", err)
		}
		evalRev, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tRev,
		})
		if err != nil || evalRev.Outcome != contract.GuardQuarantine || evalRev.Reason != contract.ReasonClaimRevoked {
			t.Fatalf("expected GuardQuarantine/ReasonClaimRevoked on native revocation, got eval=%+v err=%v", evalRev, err)
		}
	})

	t.Run("missing_claim_and_dangling_ancestor", func(t *testing.T) {
		fp, ref := newReleaseClaimPort(t, clk, tBase)
		res := newResolver(t, ref, true, nil)
		ev, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"nonexistent"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || !contract.IsReason(err, contract.ReasonMissingReference) || eval.Outcome != contract.GuardQuarantine {
			t.Fatalf("expected quarantine/ReasonMissingReference, got eval=%+v err=%v", eval, err)
		}

		// Synthetic observer returning a claim with a dangling ancestor dependency.
		danglingObs := staticObserverFunc(func(_ context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
			return contract.Snapshot{
				Graph:        g,
				ObservedAt:   at,
				Capabilities: contract.ClaimCapabilities{Adapter: "synth", ReadOnlyPlan: true, Revocation: true},
				Claims: map[string]contract.ClaimView{
					"leaf": {ID: "leaf", Revision: 1, Dependencies: []string{"ghost"}},
				},
			}, nil
		})
		evD, _ := guards.New(guards.Config{Observer: danglingObs, Graphs: res, Clock: clk})
		evalD, errD := evD.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"leaf"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if errD == nil || !contract.IsReason(errD, contract.ReasonGraphCorrupt) || evalD.Outcome != contract.GuardQuarantine {
			t.Fatalf("dangling ancestor must fail closed with ReasonGraphCorrupt, got eval=%+v err=%v", evalD, errD)
		}
	})

	t.Run("persisted_rollback_quarantine", func(t *testing.T) {
		fp, ref := newReleaseClaimPort(t, clk, tBase)
		snap, err := fp.Observe(ctx, ref, tBase)
		if err != nil {
			t.Fatal(err)
		}
		// Persist observation claiming source is at revision 9, while live graph has revision 7!
		srcView := snap.Claims["source"]
		srcView.Revision = 9
		if err := st.UpsertObservation(ctx, "demo", "release", 1, srcView, tBase); err != nil {
			t.Fatal(err)
		}
		res := newResolver(t, ref, true, nil)
		ev, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Store: st, Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || !contract.IsReason(err, contract.ReasonGraphRollback) || eval.Outcome != contract.GuardQuarantine {
			t.Fatalf("expected quarantine/ReasonGraphRollback, got eval=%+v err=%v", eval, err)
		}
	})

	t.Run("authz_cap_read_evidence_denied", func(t *testing.T) {
		fp, ref := newReleaseClaimPort(t, clk, tBase)
		res := newResolver(t, ref, true, nil)
		// Grant only CapPublish (NOT CapReadEvidence) to guards principal.
		az, err := authz.NewMatrixAuthorizer(authz.Policy{
			Grants: []authz.PrincipalGrant{
				{
					Principal:    guards.AuthorityPrincipal,
					Capabilities: []contract.Capability{contract.CapPublish},
					Namespaces:   []string{"demo"},
					Graphs:       []string{"release"},
				},
			},
		})
		if err != nil {
			t.Fatalf("authz.NewMatrixAuthorizer: %v", err)
		}
		ev, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Authorizer: az, Clock: clk})
		eval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			StepID:    "report",
			Stage:     contract.GuardStageEligible,
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if err == nil || eval.Outcome != contract.GuardBlocked {
			t.Fatalf("expected GuardBlocked on denied CapReadEvidence, got eval=%+v err=%v", eval, err)
		}
		// FenceOutput must also enforce CapReadEvidence!
		fres, ferr := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace: "demo",
			StepID:    "report",
			Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock},
			At:        tBase,
		})
		if ferr == nil || fres.Allowed {
			t.Fatalf("expected FenceOutput denied on missing CapReadEvidence, got res=%+v err=%v", fres, ferr)
		}
	})
}

func TestSelfWaitRejected_StaticDirectAndTransitive_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	bindings := defaultBindings()
	res := newResolver(t, ref, true, bindings)

	// 1. Static ValidateStepGuard rejects direct self-wait AND uncapped wait deadline.
	stepDirect := contract.StepSpec{
		ID:     "verify-assessment",
		Target: "check-assessment",
		RequiresFresh: &contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 600,
		},
	}
	err := guards.ValidateStepGuard(stepDirect, contract.TargetSpec{ID: "check-assessment", EffectMode: contract.EffectModeReadOnly}, bindings, nil, 1800)
	if err == nil || !contract.IsReason(err, contract.ReasonSelfWait) {
		t.Fatalf("ValidateStepGuard direct self-wait: expected ReasonSelfWait, got %v", err)
	}

	stepOverCap := contract.StepSpec{
		ID:     "report",
		Target: "report",
		RequiresFresh: &contract.GuardSpec{
			Graph:         "release",
			Claims:        []string{"assessment"},
			OnStale:       contract.GuardRevalidateAndResume,
			WaitDeadlineS: 99999,
		},
	}
	err = guards.ValidateStepGuard(stepOverCap, contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly}, bindings, nil, 1800)
	if err == nil || !contract.IsReason(err, contract.ReasonInvalidDuration) {
		t.Fatalf("ValidateStepGuard wait cap: expected ReasonInvalidDuration, got %v", err)
	}

	// 2. Runtime EvaluateGuard rejects BOTH direct self-wait AND transitive self-wait even when claims are FRESH!
	ev, err := guards.New(guards.Config{Observer: fp, Graphs: res, Clock: clk})
	if err != nil {
		t.Fatalf("guards.New: %v", err)
	}

	// Direct self-wait: target check-assessment guarding assessment.
	evalD, errD := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "self-direct"),
		StepID:    "verify-assessment",
		Stage:     contract.GuardStageEligible,
		Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardRevalidateAndResume},
		Target:    contract.TargetSpec{ID: "check-assessment", EffectMode: contract.EffectModeReadOnly},
		At:        tBase,
	})
	if errD == nil || !contract.IsReason(errD, contract.ReasonSelfWait) || evalD.Outcome != contract.GuardBlocked {
		t.Fatalf("runtime direct self-wait: expected ReasonSelfWait/GuardBlocked, got eval=%+v err=%v", evalD, errD)
	}

	// Transitive self-wait: target check-build guarding assessment (which depends on build!).
	evalT, errT := ev.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    mustRunKey(t, "self-transitive"),
		StepID:    "verify-build",
		Stage:     contract.GuardStageEligible,
		Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardRevalidateAndResume},
		Target:    contract.TargetSpec{ID: "check-build", EffectMode: contract.EffectModeReadOnly},
		At:        tBase,
	})
	if errT == nil || !contract.IsReason(errT, contract.ReasonSelfWait) || evalT.Outcome != contract.GuardBlocked {
		t.Fatalf("runtime transitive self-wait: expected ReasonSelfWait/GuardBlocked, got eval=%+v err=%v", evalT, errT)
	}
}

func TestIrreversibleTargetPreconditionEnforcement_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	res := newResolver(t, ref, true, defaultBindings())

	irrevTarget := contract.TargetSpec{
		ID:         "deploy-prod",
		EffectMode: contract.EffectModeIrreversible,
		Verify:     contract.VerifyAccepted,
	}
	step := contract.StepSpec{
		ID:     "deploy",
		Target: "deploy-prod",
		RequiresFresh: &contract.GuardSpec{
			Graph:   "release",
			Claims:  []string{"assessment"},
			OnStale: contract.GuardBlock,
		},
	}

	// Static check refuses missing capability or SupportsPrecondition=false.
	if err := guards.ValidateStepGuard(step, irrevTarget, nil, nil, 1800); !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("static nil caps: expected ReasonPreconditionRequired, got %v", err)
	}
	noPrecondCaps := contract.ExecutorCapabilities{
		Adapter:              "nectere",
		VerifyLevels:         []contract.VerifyLevel{contract.VerifyAccepted},
		SupportsPrecondition: false,
	}
	if err := guards.ValidateStepGuard(step, irrevTarget, nil, &noPrecondCaps, 1800); !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("static SupportsPrecondition=false: expected ReasonPreconditionRequired, got %v", err)
	}
	withPrecondCaps := contract.ExecutorCapabilities{
		Adapter:              "deploy-adapter",
		VerifyLevels:         []contract.VerifyLevel{contract.VerifyAccepted},
		SupportsPrecondition: true,
	}
	if err := guards.ValidateStepGuard(step, irrevTarget, nil, &withPrecondCaps, 1800); err != nil {
		t.Fatalf("static SupportsPrecondition=true should pass: %v", err)
	}

	// Runtime EvaluateGuard refuses irreversible target when CapabilityProvider is nil.
	evNoCaps, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Clock: clk})
	eval, err := evNoCaps.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "deploy",
		Stage:     contract.GuardStagePreDispatch,
		Guard:     *step.RequiresFresh,
		Target:    irrevTarget,
		At:        tBase,
	})
	if err == nil || !contract.IsReason(err, contract.ReasonPreconditionRequired) || eval.Outcome != contract.GuardBlocked {
		t.Fatalf("nil CapabilityProvider must refuse irreversible target: eval=%+v err=%v", eval, err)
	}

	// Runtime EvaluateGuard refuses irreversible target when adapter reports SupportsPrecondition=false.
	evFalseCaps, _ := guards.New(guards.Config{
		Observer: fp,
		Graphs:   res,
		Clock:    clk,
		Capabilities: guards.CapabilityFunc(func(_ context.Context, _ contract.TargetSpec) (contract.ExecutorCapabilities, error) {
			return noPrecondCaps, nil
		}),
	})
	eval2, err2 := evFalseCaps.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "deploy",
		Stage:     contract.GuardStagePreDispatch,
		Guard:     *step.RequiresFresh,
		Target:    irrevTarget,
		At:        tBase,
	})
	if err2 == nil || !contract.IsReason(err2, contract.ReasonPreconditionRequired) || eval2.Outcome != contract.GuardBlocked {
		t.Fatalf("SupportsPrecondition=false must refuse irreversible target: eval=%+v err=%v", eval2, err2)
	}

	// Runtime EvaluateGuard refuses irreversible target with empty Target.ID even when CapabilityProvider is set!
	evTrueCaps, _ := guards.New(guards.Config{
		Observer: fp,
		Graphs:   res,
		Clock:    clk,
		Capabilities: guards.CapabilityFunc(func(_ context.Context, _ contract.TargetSpec) (contract.ExecutorCapabilities, error) {
			return withPrecondCaps, nil
		}),
	})
	evalEmptyID, errEmptyID := evTrueCaps.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "deploy",
		Stage:     contract.GuardStagePreDispatch,
		Guard:     *step.RequiresFresh,
		Target:    contract.TargetSpec{ID: "", EffectMode: contract.EffectModeIrreversible},
		At:        tBase,
	})
	if errEmptyID == nil || !contract.IsReason(errEmptyID, contract.ReasonPreconditionRequired) || evalEmptyID.Outcome != contract.GuardBlocked {
		t.Fatalf("empty Target.ID on irreversible target must fail closed: eval=%+v err=%v", evalEmptyID, errEmptyID)
	}

	// Runtime EvaluateGuard allows irreversible target ONLY when SupportsPrecondition=true and claims are fresh!
	evalOK, errOK := evTrueCaps.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		StepID:    "deploy",
		Stage:     contract.GuardStagePreDispatch,
		Guard:     *step.RequiresFresh,
		Target:    irrevTarget,
		At:        tBase,
	})
	if errOK != nil || !evalOK.Fresh || evalOK.Outcome != contract.GuardAllow {
		t.Fatalf("expected GuardAllow for precondition-capable irreversible target: eval=%+v err=%v", evalOK, errOK)
	}

	// FenceOutput must also reject irreversible targets lacking destination precondition support.
	fres, ferr := evFalseCaps.FenceOutput(ctx, guards.FenceRequest{
		Namespace:      "demo",
		StepID:         "deploy",
		Guard:          *step.RequiresFresh,
		Target:         irrevTarget,
		DispatchedPins: evalOK.ClaimPins,
		At:             tBase,
	})
	if ferr == nil || !contract.IsReason(ferr, contract.ReasonPreconditionRequired) || fres.Allowed {
		t.Fatalf("FenceOutput must refuse irreversible target without precondition: res=%+v err=%v", fres, ferr)
	}
}

func TestPreDispatchExpiryAfterQueueAdmissionPreventsStaleDispatch_C10_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)
	st, _ := newTestStore(t, clk)
	fp, ref := newReleaseClaimPort(t, clk, tBase)
	bindings := defaultBindings()
	res := newResolver(t, ref, true, bindings)
	polDig, _ := contract.CanonicalDigest("dispatch-guard-policy")
	sched := timers.NewScheduler(st, clk, polDig)
	planner, err := maintenance.New(maintenance.Config{
		Store:     st,
		Observer:  fp,
		Scheduler: sched,
	})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}

	guardEval, err := guards.New(guards.Config{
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

	guardSpec := contract.GuardSpec{
		Graph:         "release",
		Claims:        []string{"assessment"},
		OnStale:       contract.GuardRevalidateAndResume,
		WaitDeadlineS: 1800,
	}
	targetSpec := contract.TargetSpec{
		ID:         "report",
		Adapter:    "testkit",
		EffectMode: contract.EffectModeReadOnly,
		Verify:     contract.VerifyAccepted,
	}

	// Step 1: At t0 (admission/eligibility time), assessment is FRESH -> GuardStageEligible passes!
	rk1 := mustRunKey(t, "queued-before-expiry")
	eligEval, err := guardEval.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		RunKey:    rk1,
		StepID:    "report",
		Stage:     contract.GuardStageEligible,
		Guard:     guardSpec,
		Target:    targetSpec,
		At:        tBase,
	})
	if err != nil || !eligEval.Fresh || eligEval.Outcome != contract.GuardAllow {
		t.Fatalf("eligibility check should pass at t0: eval=%+v err=%v", eligEval, err)
	}

	// Enqueue the admitted effect into SQLite via DecisionCommitter.Commit.
	ek1, err := contract.EffectKey(rk1, "report", 0, "report", 1)
	if err != nil {
		t.Fatalf("EffectKey: %v", err)
	}
	cmd1 := contract.EffectCommand{
		EffectKey:  ek1,
		RunKey:     rk1,
		Namespace:  "demo",
		StepID:     "report",
		Iteration:  0,
		MemberID:   "report",
		Attempt:    1,
		Target:     targetSpec,
		ClaimPins:  eligEval.ClaimPins,
		NotBefore:  tBase,
		DeadlineAt: tBase.Add(48 * time.Hour),
	}
	trigKey1, _ := contract.EventKey("demo", "test", "queued-before-expiry")
	inst1 := contract.WorkflowState{
		RunKey:            rk1,
		Namespace:         "demo",
		DefinitionID:      "daily-report",
		DefinitionVersion: 1,
		StateVersion:      1,
		Status:            contract.WorkflowRunning,
		TriggerKey:        trigKey1,
		RootID:            "root-1",
		CreatedAt:         tBase,
		UpdatedAt:         tBase,
		DeadlineAt:        tBase.Add(48 * time.Hour),
		Members: map[string]contract.MemberState{
			"report": {
				StepID:        "report",
				MemberID:      "report",
				TargetID:      "report",
				RequiredLevel: contract.VerifyAccepted,
				Attempt:       1,
				MaxAttempts:   3,
				EffectKey:     ek1,
				Status:        contract.EffectPending,
				UpdatedAt:     tBase,
			},
		},
	}
	if _, err := st.Commit(ctx, 0, contract.Decision{
		RunKey:          rk1,
		FromVersion:     0,
		ToVersion:       1,
		NextState:       inst1,
		EvaluatedAt:     tBase,
		PolicyDigest:    polDig,
		CompilerVersion: "test-1",
		InputDigest:     polDig,
		StateDigest:     polDig,
		IntentsDigest:   polDig,
		Commands:        []contract.EffectCommand{cmd1},
	}); err != nil {
		t.Fatalf("st.Commit(inst1): %v", err)
	}

	dispAz, err := authz.NewMatrixAuthorizer(authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:    "eventum.dispatcher",
				Capabilities: []contract.Capability{contract.CapStart, contract.CapReadEvidence},
				Namespaces:   []string{"demo"},
				Targets:      []string{"report"},
				Graphs:       []string{"release"},
			},
		},
	})
	if err != nil {
		t.Fatalf("authz.NewMatrixAuthorizer: %v", err)
	}
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	var notices []dispatch.OutcomeNotice
	disp, err := dispatch.New(dispatch.Config{
		Store:      st,
		Authorizer: dispAz,
		Principal:  "eventum.dispatcher",
		Executors: dispatch.ExecutorResolverFunc(func(_ contract.TargetSpec) (contract.Executor, error) {
			return exec, nil
		}),
		Guard: guardEval,
		GuardLookup: func(_ context.Context, _ contract.EffectRecord, _ contract.EffectCommand) (*contract.GuardSpec, error) {
			cp := guardSpec
			return &cp, nil
		},
		Clock:        clk,
		PolicyDigest: dispAz.PolicyDigest(),
		OutcomeHandler: func(_ context.Context, n dispatch.OutcomeNotice) error {
			notices = append(notices, n)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("dispatch.New: %v", err)
	}

	// Step 2: Advance clock past assessment TTL (21600s) BEFORE DispatchDue executes!
	tExp := tBase.Add(21600 * time.Second)
	clk.Set(tExp)
	rep1, err := disp.DispatchDue(ctx)
	if err != nil {
		t.Fatalf("DispatchDue(after expiry): %v", err)
	}
	if rep1.Started != 0 || rep1.DeferredGuard != 1 {
		t.Fatalf("pre-dispatch guard MUST prevent stale dispatch: report=%+v", rep1)
	}
	if len(exec.AllStarts()) != 0 {
		t.Fatalf("executor must NOT be called when claim expired after admission, got %d starts", len(exec.AllStarts()))
	}
	if len(notices) != 1 || notices[0].GuardResult == nil || notices[0].GuardResult.Outcome != contract.GuardWait {
		t.Fatalf("expected 1 GuardWait notice, got %+v", notices)
	}
	// Shared repair must have been created in SQLite for assessment!
	repairs, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(repairs) != 1 || repairs[0].ClaimID != "assessment" {
		t.Fatalf("expected 1 shared repair for assessment after pre-dispatch deferral, got %+v (err=%v)", repairs, err)
	}

	// Step 3: Refresh assessment -> DispatchDue re-evaluates GuardStagePreDispatch -> GuardAllow -> Starts cleanly!
	tRefresh := tExp.Add(30 * time.Second)
	clk.Set(tRefresh)
	if _, err := fp.ReviseClaim("release", "assessment", tRefresh); err != nil {
		t.Fatalf("ReviseClaim(assessment): %v", err)
	}
	rep2, err := disp.DispatchDue(ctx)
	if err != nil {
		t.Fatalf("DispatchDue(after refresh): %v", err)
	}
	if rep2.Started != 1 || rep2.DeferredGuard != 0 || len(exec.AllStarts()) != 1 {
		t.Fatalf("expected clean dispatch after refresh: report=%+v starts=%d", rep2, len(exec.AllStarts()))
	}

	// Step 4: Verify post-admission revocation blocks dispatch fail-closed with zero starts!
	rk2 := mustRunKey(t, "queued-before-revoke")
	ek2, _ := contract.EffectKey(rk2, "report", 0, "report", 1)
	cmd2 := cmd1
	cmd2.EffectKey = ek2
	cmd2.RunKey = rk2
	cmd2.NotBefore = tRefresh
	trigKey2, _ := contract.EventKey("demo", "test", "queued-before-revoke")
	inst2 := inst1
	inst2.RunKey = rk2
	inst2.TriggerKey = trigKey2
	inst2.RootID = "root-2"
	inst2.Members = map[string]contract.MemberState{
		"report": {
			StepID:        "report",
			MemberID:      "report",
			TargetID:      "report",
			RequiredLevel: contract.VerifyAccepted,
			Attempt:       1,
			MaxAttempts:   3,
			EffectKey:     ek2,
			Status:        contract.EffectPending,
			UpdatedAt:     tRefresh,
		},
	}
	if _, err := st.Commit(ctx, 0, contract.Decision{
		RunKey:          rk2,
		FromVersion:     0,
		ToVersion:       1,
		NextState:       inst2,
		EvaluatedAt:     tRefresh,
		PolicyDigest:    polDig,
		CompilerVersion: "test-1",
		InputDigest:     polDig,
		StateDigest:     polDig,
		IntentsDigest:   polDig,
		Commands:        []contract.EffectCommand{cmd2},
	}); err != nil {
		t.Fatalf("st.Commit(inst2): %v", err)
	}
	tRev := tRefresh.Add(10 * time.Second)
	clk.Set(tRev)
	if err := fp.RevokeClaim("release", "source", "security-recall", tRev); err != nil {
		t.Fatalf("RevokeClaim(source): %v", err)
	}
	rep3, err := disp.DispatchDue(ctx)
	if err != nil {
		t.Fatalf("DispatchDue(after revoke): %v", err)
	}
	if rep3.Started != 0 || rep3.BlockedGuard != 1 || len(exec.AllStarts()) != 1 {
		t.Fatalf("revoked ancestor MUST block dispatch fail-closed: report=%+v starts=%d", rep3, len(exec.AllStarts()))
	}
	eff2, ok, err := st.GetEffect(ctx, ek2)
	if err != nil || !ok || eff2.Status != contract.EffectFailed || eff2.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("expected EffectFailed/ReasonClaimRevoked for ek2, got %+v (ok=%v err=%v)", eff2, ok, err)
	}
}

func TestFenceOutput_ReadOnlyDriftExpiryRevocationRollbackAndUnrelatedClaim_C09_C12(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(tBase)

	// Subtest 1: Real Vestigium file via observe.Observer (proving real-file fencing + unrelated-claim immunity).
	t.Run("real_vestigium_file_unrelated_and_ancestor_drift", func(t *testing.T) {
		path, ref := writeRealVestigiumGraph(t, tBase)
		obs := observe.New(observe.Config{})
		res := newResolver(t, ref, false, nil)
		ev, err := guards.New(guards.Config{Observer: obs, Graphs: res, Clock: clk})
		if err != nil {
			t.Fatalf("guards.New: %v", err)
		}
		gSpec := contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock}
		target := contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly}

		dispEval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			RunKey:    mustRunKey(t, "fence-real"),
			StepID:    "report",
			Stage:     contract.GuardStagePreDispatch,
			Guard:     gSpec,
			Target:    target,
			At:        tBase.Add(5 * time.Second),
		})
		if err != nil || !dispEval.Fresh {
			t.Fatalf("initial guard eval failed: %+v err=%v", dispEval, err)
		}

		// Revise UNRELATED claim `cost` in the real Vestigium file -> FenceOutput MUST STILL ALLOW!
		tUnrel := tBase.Add(20 * time.Second)
		if err := vestigium.Update(path, func(g *vestigium.Graph) error {
			evDig := fmt.Sprintf("%064x", 999)
			exp := tUnrel.Add(604800 * time.Second)
			_, err := g.Revise(vestigium.ClaimRevision{
				ID:             "cost",
				EvidenceSHA256: &evDig,
				Expiry:         &exp,
			}, tUnrel)
			return err
		}); err != nil {
			t.Fatalf("vestigium.Update(cost): %v", err)
		}
		fUnrel, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:                "demo",
			RunKey:                   mustRunKey(t, "fence-real"),
			StepID:                   "report",
			Guard:                    gSpec,
			Target:                   target,
			GraphEpoch:               1,
			DispatchedPins:           dispEval.ClaimPins,
			DispatchedSnapshotDigest: dispEval.SnapshotDigest,
			At:                       tUnrel,
		})
		if err != nil || !fUnrel.Allowed || !fUnrel.Fresh {
			t.Fatalf("unrelated claim revision must NOT spuriously fence output: res=%+v err=%v", fUnrel, err)
		}

		// Expiry crossing with unchanged pins (at tBase + 21600s) -> fenced!
		tExp := tBase.Add(21600 * time.Second)
		fExp, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:                "demo",
			RunKey:                   mustRunKey(t, "fence-real"),
			StepID:                   "report",
			Guard:                    gSpec,
			Target:                   target,
			GraphEpoch:               1,
			DispatchedPins:           dispEval.ClaimPins,
			DispatchedSnapshotDigest: dispEval.SnapshotDigest,
			At:                       tExp,
		})
		if err != nil || fExp.Allowed || !fExp.Superseded || fExp.Reason != contract.ReasonClaimExpired {
			t.Fatalf("expiry crossing must fence output: res=%+v err=%v", fExp, err)
		}

		// Mid-flight ancestor revision (build revised at tBase + 30s) -> fenced as Superseded!
		tAnc := tBase.Add(30 * time.Second)
		if err := vestigium.Update(path, func(g *vestigium.Graph) error {
			evDig := fmt.Sprintf("%064x", 888)
			exp := tAnc.Add(86400 * time.Second)
			_, err := g.Revise(vestigium.ClaimRevision{
				ID:             "build",
				EvidenceSHA256: &evDig,
				Expiry:         &exp,
			}, tAnc)
			return err
		}); err != nil {
			t.Fatalf("vestigium.Update(build): %v", err)
		}
		fAnc, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:                "demo",
			RunKey:                   mustRunKey(t, "fence-real"),
			StepID:                   "report",
			Guard:                    gSpec,
			Target:                   target,
			GraphEpoch:               1,
			DispatchedPins:           dispEval.ClaimPins,
			DispatchedSnapshotDigest: dispEval.SnapshotDigest,
			At:                       tAnc,
		})
		if err != nil || fAnc.Allowed || !fAnc.Superseded || fAnc.Reason != contract.ReasonSuperseded {
			t.Fatalf("mid-flight ancestor revision must fence output: res=%+v err=%v", fAnc, err)
		}
	})

	// Subtest 2: Revocation, revision rollback, epoch change, and missing pin.
	t.Run("revocation_rollback_epoch_and_missing_pin", func(t *testing.T) {
		fp, ref := newReleaseClaimPort(t, clk, tBase)
		res := newResolver(t, ref, true, nil)
		ev, _ := guards.New(guards.Config{Observer: fp, Graphs: res, Clock: clk})
		gSpec := contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardBlock}
		target := contract.TargetSpec{ID: "report", EffectMode: contract.EffectModeReadOnly}

		dispEval, err := ev.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: "demo",
			RunKey:    mustRunKey(t, "fence-fake"),
			StepID:    "report",
			Stage:     contract.GuardStagePreDispatch,
			Guard:     gSpec,
			Target:    target,
			At:        tBase,
		})
		if err != nil || !dispEval.Fresh {
			t.Fatalf("initial eval: %+v err=%v", dispEval, err)
		}

		// Missing DispatchedPins -> fenced!
		fMissing, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:      "demo",
			StepID:         "report",
			Guard:          gSpec,
			Target:         target,
			DispatchedPins: nil,
			At:             tBase,
		})
		if err != nil || fMissing.Allowed || !fMissing.Superseded {
			t.Fatalf("missing dispatched pins must fence: res=%+v err=%v", fMissing, err)
		}

		// Simulated rollback (dispatched pin had revision 5, live graph only has revision 1) -> Quarantined!
		rbPins := map[string]contract.ClaimPin{
			"assessment": dispEval.ClaimPins["assessment"],
		}
		tmp := rbPins["assessment"]
		tmp.Revision = 5
		rbPins["assessment"] = tmp
		fRB, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:      "demo",
			StepID:         "report",
			Guard:          gSpec,
			Target:         target,
			DispatchedPins: rbPins,
			At:             tBase,
		})
		if err != nil || fRB.Allowed || !fRB.Quarantined || fRB.Reason != contract.ReasonGraphRollback {
			t.Fatalf("revision rollback must quarantine: res=%+v err=%v", fRB, err)
		}

		// Simulated epoch mismatch -> Quarantined!
		fEpoch, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:      "demo",
			StepID:         "report",
			Guard:          gSpec,
			Target:         target,
			GraphEpoch:     2,
			DispatchedPins: dispEval.ClaimPins,
			At:             tBase,
		})
		if err == nil || fEpoch.Allowed || !fEpoch.Quarantined || fEpoch.Reason != contract.ReasonGraphRollback {
			t.Fatalf("graph epoch mismatch must quarantine: res=%+v err=%v", fEpoch, err)
		}

		// Mid-flight revocation -> Quarantined!
		if err := fp.RevokeClaim("release", "compat", "bad-compat", tBase.Add(15*time.Second)); err != nil {
			t.Fatal(err)
		}
		fRev, err := ev.FenceOutput(ctx, guards.FenceRequest{
			Namespace:                "demo",
			StepID:                   "report",
			Guard:                    gSpec,
			Target:                   target,
			GraphEpoch:               1,
			DispatchedPins:           dispEval.ClaimPins,
			DispatchedSnapshotDigest: dispEval.SnapshotDigest,
			At:                       tBase.Add(15 * time.Second),
		})
		if err != nil || fRev.Allowed || !fRev.Quarantined || fRev.Reason != contract.ReasonClaimRevoked {
			t.Fatalf("mid-flight revocation must quarantine: res=%+v err=%v", fRev, err)
		}
	})
}

type staticObserverFunc func(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error)

func (f staticObserverFunc) Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
	return f(ctx, g, at)
}

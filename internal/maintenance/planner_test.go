package maintenance_test

import (
	"context"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/internal/timers"
	"github.com/WillBeebe/vestigium"
)

var (
	_ maintenance.Store           = (*store.SQLiteStore)(nil)
	_ maintenance.ClaimObserver   = (*observe.Observer)(nil)
	_ maintenance.ClaimObserver   = (*testkit.FakeClaimPort)(nil)
	_ maintenance.ExpiryScheduler = (*timers.Scheduler)(nil)
)

func testBindings() map[string]contract.MaintenanceSpec {
	return map[string]contract.MaintenanceSpec{
		"build":      {Graph: "release", Claim: "build", Target: "check-build", Node: "verify", TTLS: 3600, Attempts: 2, DeadlineS: 900},
		"compat":     {Graph: "release", Claim: "compat", Target: "check-compat", Node: "verify", TTLS: 3600, Attempts: 2, DeadlineS: 900},
		"assessment": {Graph: "release", Claim: "assessment", Target: "check-assessment", Node: "decision", TTLS: 1800, Attempts: 1, DeadlineS: 1200},
		"report":     {Graph: "release", Claim: "report", Target: "check-report", Node: "verify", TTLS: 1800, Attempts: 1, DeadlineS: 1200},
		"side":       {Graph: "release", Claim: "side", Target: "check-side", Node: "verify", TTLS: 3600, Attempts: 2, DeadlineS: 900},
	}
}

func setupDiamondGraph(t *testing.T, path string, t0 time.Time, sourceExpiry, buildExpiry, compatExpiry, assessExpiry, reportExpiry, sideExpiry time.Time) {
	t.Helper()
	g := vestigium.New()
	add := func(id string, deps []string, exp time.Time) {
		ev := string(contract.FixtureEvidenceDigest(id, 1))
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "claim " + id,
			EvidenceSHA256: ev,
			Author:         "fixture",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         exp,
		}, t0); err != nil {
			t.Fatalf("g.Add(%s): %v", id, err)
		}
	}
	add("source", nil, sourceExpiry)
	add("side", nil, sideExpiry)
	add("build", []string{"source"}, buildExpiry)
	add("compat", []string{"source"}, compatExpiry)
	add("assessment", []string{"build", "compat"}, assessExpiry)
	add("report", []string{"assessment"}, reportExpiry)
	if err := vestigium.Save(path, g); err != nil {
		t.Fatalf("vestigium.Save: %v", err)
	}
}

func reviseClaim(t *testing.T, path, claimID string, rev uint64, at, exp time.Time) {
	t.Helper()
	if err := vestigium.Update(path, func(g *vestigium.Graph) error {
		ev := string(contract.FixtureEvidenceDigest(claimID, rev))
		_, err := g.Revise(vestigium.ClaimRevision{
			ID:             claimID,
			EvidenceSHA256: &ev,
			Expiry:         &exp,
		}, at)
		return err
	}); err != nil {
		t.Fatalf("reviseClaim(%s, %d): %v", claimID, rev, err)
	}
}

func dispatchClaimIDs(dispatches []maintenance.RepairDispatch) []string {
	out := make([]string, 0, len(dispatches))
	for _, d := range dispatches {
		out = append(out, d.ClaimID)
	}
	slices.Sort(out)
	return out
}

func openMaintenanceEnv(t *testing.T, t0 time.Time) (*testkit.FakeClock, *store.SQLiteStore, *timers.Scheduler, *observe.Observer, *maintenance.Planner) {
	t.Helper()
	ctx := context.Background()
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "maint.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	polDig := contract.FixtureEvidenceDigest("policy", 1)
	sched := timers.NewScheduler(st, clk, polDig, timers.WithAutoConsumeNonSchedule(true))
	obs := observe.New(observe.Config{})
	pl, err := maintenance.New(maintenance.Config{
		Store:        st,
		Observer:     obs,
		Scheduler:    sched,
		PolicyDigest: polDig,
	})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}
	return clk, st, sched, obs, pl
}

func TestPlanner_DiamondGraphAndSelectiveFrontier_C09(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 1, 10, 0, 0, 0, time.UTC)
	clk, st, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "diamond.graph.json")
	// Add at t0 all fresh; advance clock to t0+20m so build, compat, side expire while source remains fresh.
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute),
		t0.Add(10*time.Minute),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	clk.Advance(20 * time.Minute)
	res1, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil {
		t.Fatalf("Reconcile #1: %v", err)
	}
	if !res1.BaselineScan {
		t.Fatal("expected BaselineScan=true on first scan")
	}
	// Only ready frontier claims (build, compat, side) are eligible; assessment and report wait on dependencies.
	if got := dispatchClaimIDs(res1.EligibleDispatches); !slices.Equal(got, []string{"build", "compat", "side"}) {
		t.Fatalf("EligibleDispatches #1 = %v, want [build compat side]", got)
	}
	if res1.ClaimStatuses["assessment"].Status != "waiting_dependency" || res1.ClaimStatuses["report"].Status != "waiting_dependency" {
		t.Fatalf("expected assessment & report waiting_dependency, got assessment=%+v report=%+v",
			res1.ClaimStatuses["assessment"], res1.ClaimStatuses["report"])
	}

	// Repeat reconcile at unchanged state -> repairs coalesce, ZERO duplicate edge events.
	res2, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("Reconcile #2: %v", err)
	}
	if res2.BaselineScan || len(res2.EmittedEvents) != 0 {
		t.Fatalf("unchanged rescan emitted unexpected events: baseline=%v events=%d", res2.BaselineScan, len(res2.EmittedEvents))
	}
	repairs, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(repairs) != 3 {
		t.Fatalf("expected 3 coalesced repairs, got %d (err=%v)", len(repairs), err)
	}

	// Refresh ONLY build: assessment MUST still wait on compat!
	reviseClaim(t, graphPath, "build", 2, clk.Now(), clk.Now().Add(time.Hour))
	res3, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil {
		t.Fatalf("Reconcile after build refresh: %v", err)
	}
	if res3.ClaimStatuses["assessment"].Status != "waiting_dependency" {
		t.Fatalf("assessment unlocked prematurely before compat refreshed: %+v", res3.ClaimStatuses["assessment"])
	}

	// Now refresh compat: assessment becomes ready frontier while report still waits on assessment.
	reviseClaim(t, graphPath, "compat", 2, clk.Now(), clk.Now().Add(time.Hour))
	res4, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil {
		t.Fatalf("Reconcile after compat refresh: %v", err)
	}
	if got := dispatchClaimIDs(res4.EligibleDispatches); !slices.Equal(got, []string{"assessment", "side"}) {
		t.Fatalf("EligibleDispatches after join ready = %v, want [assessment side]", got)
	}
	if res4.ClaimStatuses["report"].Status != "waiting_dependency" {
		t.Fatalf("report must wait on assessment: %+v", res4.ClaimStatuses["report"])
	}
}

type blockingHookObserver struct {
	inner      maintenance.ClaimObserver
	mu         sync.Mutex
	calls      int
	onCallHook func(callNum int)
}

func (o *blockingHookObserver) Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
	o.mu.Lock()
	o.calls++
	n := o.calls
	fn := o.onCallHook
	o.mu.Unlock()
	if fn != nil {
		fn(n)
	}
	return o.inner.Observe(ctx, g, at)
}

func TestPlanner_UnrelatedEditBurstHintsAndSilentEdit_C09_C10(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 2, 10, 0, 0, 0, time.UTC)
	clk, st, _, obs, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "hints.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute),
		t0.Add(10*time.Minute),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	clk.Advance(20 * time.Minute)
	res0, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	var buildKey contract.Key
	for _, d := range res0.EligibleDispatches {
		if d.ClaimID == "build" {
			buildKey = d.RepairKey
		}
	}
	if _, err := pl.RecordRepairStarted(ctx, "demo", "release", 1, buildKey, contract.Key(contract.FixtureEvidenceDigest("eff", 1)), "h-build-1", 1, clk.Now()); err != nil {
		t.Fatalf("RecordRepairStarted: %v", err)
	}

	// Unrelated silent edit on "side" (without hint) MUST NOT obsolete active "build" repair!
	reviseClaim(t, graphPath, "side", 2, clk.Now(), clk.Now().Add(2*time.Hour))
	resSilent, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("safety sweep Reconcile: %v", err)
	}
	if len(resSilent.SupersededRepairs) != 0 {
		t.Fatalf("unrelated edit unexpectedly superseded build repair: %+v", resSilent.SupersededRepairs)
	}
	foundRevisedEvent := false
	for _, ev := range resSilent.EmittedEvents {
		if ev.Event.Type == contract.TopicVestigiumClaimRevised && ev.Event.Subject == "side" {
			foundRevisedEvent = true
		}
	}
	if !foundRevisedEvent {
		t.Fatal("safety sweep failed to detect silent revision on side")
	}

	// Concurrent burst of hints coalesces cleanly via dirty bit and re-runs once afterward.
	inPass := make(chan struct{})
	resumePass := make(chan struct{})
	hookObs := &blockingHookObserver{
		inner: obs,
		onCallHook: func(n int) {
			if n == 1 {
				close(inPass)
				<-resumePass
			}
		},
	}
	burstPlanner, err := maintenance.New(maintenance.Config{Store: st, Observer: hookObs})
	if err != nil {
		t.Fatalf("New burstPlanner: %v", err)
	}

	type triggerOut struct {
		results   []maintenance.ReconcileResult
		coalesced bool
		err       error
	}
	ch := make(chan triggerOut, 1)
	go func() {
		r, c, err := burstPlanner.TriggerHint(ctx, ref, bindings, clk)
		ch <- triggerOut{r, c, err}
	}()

	<-inPass
	// Burst of 5 hints while pass #1 is running -> all coalesce and set dirty=true.
	for i := 0; i < 5; i++ {
		_, coalesced, err := burstPlanner.TriggerHint(ctx, ref, bindings, clk)
		if err != nil || !coalesced {
			t.Fatalf("hint %d expected coalesced=true, got (%v, %v)", i, coalesced, err)
		}
	}
	close(resumePass)

	out := <-ch
	if out.err != nil || out.coalesced || len(out.results) != 2 {
		t.Fatalf("expected primary TriggerHint to execute 2 passes (initial + dirty rerun), got len=%d coalesced=%v err=%v",
			len(out.results), out.coalesced, out.err)
	}
}

func TestPlanner_SharedWaitersSupersessionAndInFlightSlot(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 3, 10, 0, 0, 0, time.UTC)
	clk, st, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "waiters.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	// Two independent workflows request shared repair for "build" -> identical RepairKey & merged waiters.
	runA, _ := contract.RunKey("demo", "wfA", 1, contract.Key(contract.FixtureEvidenceDigest("dA", 1)))
	runB, _ := contract.RunKey("demo", "wfB", 1, contract.Key(contract.FixtureEvidenceDigest("dB", 1)))

	rowA, err := pl.RequestRepair(ctx, contract.RepairRequest{Namespace: "demo", GraphID: "release", ClaimID: "build", RunKey: runA, StepID: "s1"}, ref, bindings["build"], t0)
	if err != nil {
		t.Fatalf("RequestRepair A: %v", err)
	}
	rowB, err := pl.RequestRepair(ctx, contract.RepairRequest{Namespace: "demo", GraphID: "release", ClaimID: "build", RunKey: runB, StepID: "s2"}, ref, bindings["build"], t0)
	if err != nil {
		t.Fatalf("RequestRepair B: %v", err)
	}
	if rowA.RepairKey != rowB.RepairKey || len(rowB.Waiters) != 2 {
		t.Fatalf("expected shared RepairKey and 2 waiters, got keyA=%s keyB=%s waiters=%v", rowA.RepairKey, rowB.RepairKey, rowB.Waiters)
	}

	// Mark repair active -> holds single slot.
	clk.Advance(20 * time.Minute)
	if _, err := pl.RecordRepairStarted(ctx, "demo", "release", 1, rowA.RepairKey, contract.Key(contract.FixtureEvidenceDigest("eff", 1)), "h-1", 1, clk.Now()); err != nil {
		t.Fatalf("RecordRepairStarted: %v", err)
	}

	// Revise upstream "source" -> "build" InputFingerprint changes!
	// Active run becomes supersedable (holding slot), new desired repair saved cleanly with carried waiters, NOT yet dispatched.
	reviseClaim(t, graphPath, "source", 2, clk.Now(), clk.Now().Add(2*time.Hour))
	res1, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil {
		t.Fatalf("Reconcile after fingerprint drift: %v", err)
	}
	if slices.Contains(dispatchClaimIDs(res1.EligibleDispatches), "build") || !slices.Contains(res1.HeldByInFlight, "build") {
		t.Fatalf("expected new desired build repair held behind active run, got dispatches=%+v held=%v", res1.EligibleDispatches, res1.HeldByInFlight)
	}
	repairs, _ := st.ListRepairs(ctx, "demo", "release", 1)
	var buildRepairs []store.RepairRow
	for _, rp := range repairs {
		if rp.ClaimID == "build" {
			buildRepairs = append(buildRepairs, rp)
		}
	}
	if len(buildRepairs) != 2 || buildRepairs[0].Status != maintenance.RepairSupersedable || buildRepairs[1].Status != maintenance.RepairDesired {
		t.Fatalf("expected 2 build repair rows (old supersedable + new desired), got %+v", buildRepairs)
	}

	// When "compat" also finished settling before check #2, only "build" remains ready -> now dispatches!
	for _, d := range res1.EligibleDispatches {
		if d.ClaimID != "build" {
			_, _ = pl.RecordRepairStarted(ctx, "demo", "release", 1, d.RepairKey, contract.Key(contract.FixtureEvidenceDigest("eff", 2)), "h-2", 1, clk.Now())
			_, _ = pl.RecordRepairOutcome(ctx, "demo", "release", 1, d.RepairKey, maintenance.RepairSucceeded, contract.ReasonNone, clk.Now())
			reviseClaim(t, graphPath, d.ClaimID, 2, clk.Now(), clk.Now().Add(2*time.Hour))
		}
	}
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, rowA.RepairKey, maintenance.RepairSuperseded, contract.ReasonSuperseded, clk.Now()); err != nil {
		t.Fatalf("RecordRepairOutcome: %v", err)
	}
	res2, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("Reconcile after slot freed: %v", err)
	}
	if len(res2.EligibleDispatches) != 1 || res2.EligibleDispatches[0].ClaimID != "build" || len(res2.EligibleDispatches[0].Waiters) != 2 {
		t.Fatalf("expected successor build dispatch with 2 carried waiters, got %+v", res2.EligibleDispatches)
	}
}

func TestPlanner_ExpiryEqualityAndNegativeNoRetryAfterRestart_C10(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 4, 9, 0, 0, 0, time.UTC)
	dbDir := t.TempDir()
	dbPath := filepath.Join(dbDir, "restart.db")
	graphPath := filepath.Join(t.TempDir(), "expiry.graph.json")

	expTime := t0.Add(15 * time.Minute)
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		expTime,
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	clk := testkit.NewFakeClock(t0)
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	sched := timers.NewScheduler(st, clk, polDig, timers.WithAutoConsumeNonSchedule(true))
	pl, _ := maintenance.New(maintenance.Config{Store: st, Observer: observe.New(observe.Config{}), Scheduler: sched, PolicyDigest: polDig})

	res0, err := pl.Reconcile(ctx, ref, bindings, t0)
	if err != nil || res0.ArmedExpiry == nil || !res0.ArmedExpiry.Equal(expTime) {
		t.Fatalf("Reconcile expected ArmedExpiry=%s, got (%v, err=%v)", expTime, res0.ArmedExpiry, err)
	}

	// Exercise 300s safety sweeps at +5m and +10m; each Reconcile generation-replaces the prior sweep timer cleanly.
	for _, m := range []time.Duration{5 * time.Minute, 10 * time.Minute} {
		sweepAt := t0.Add(m)
		clk.Set(sweepAt)
		sweepScan, err := sched.Scan(ctx, sweepAt)
		if err != nil || len(sweepScan.Firings) != 1 || sweepScan.Firings[0].Kind != contract.TimerSafetySweep {
			t.Fatalf("expected 1 TimerSafetySweep at +%s, got %+v (err=%v)", m, sweepScan, err)
		}
		if _, err := pl.Reconcile(ctx, ref, bindings, sweepAt); err != nil {
			t.Fatalf("Reconcile at +%s sweep: %v", m, err)
		}
	}

	clk.Set(expTime.Add(-time.Second))
	dueBefore, err := sched.ListDue(ctx, clk.Now(), 10)
	if err != nil || len(dueBefore) != 0 {
		t.Fatalf("early timer fired before equality: %+v (err=%v)", dueBefore, err)
	}

	// Fires cleanly at exact equality (expTime).
	clk.Set(expTime)
	scan, err := sched.Scan(ctx, clk.Now())
	hasExpiry := false
	for _, f := range scan.Firings {
		if f.Kind == contract.TimerClaimExpiry {
			hasExpiry = true
		}
	}
	if err != nil || !hasExpiry {
		t.Fatalf("expected TimerClaimExpiry at exact equality, got %+v (err=%v)", scan, err)
	}

	// Reconcile at expiry -> emits expired+stale edges, creates repair, and arms NO immediate looping timer.
	resExp, err := pl.Reconcile(ctx, ref, bindings, expTime)
	if err != nil || len(resExp.EligibleDispatches) != 1 {
		t.Fatalf("Reconcile at expiry = (%+v, err=%v)", resExp, err)
	}
	if resExp.ArmedExpiry == nil || !resExp.ArmedExpiry.After(expTime) {
		t.Fatalf("ArmedExpiry must stay strictly future after expiry, got %v", resExp.ArmedExpiry)
	}
	if dueNow, _ := sched.ListDue(ctx, clk.Now(), 10); len(dueNow) != 0 {
		t.Fatalf("no immediate timer may be due at current instant: %+v", dueNow)
	}

	// Record rejected outcome -> negative durable outcome persists across full SQLite close/reopen.
	rKey := resExp.EligibleDispatches[0].RepairKey
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, rKey, maintenance.RepairRejected, contract.ReasonRejected, clk.Now()); err != nil {
		t.Fatalf("RecordRepairOutcome(rejected): %v", err)
	}
	_ = st.Close()

	st2, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	pl2, _ := maintenance.New(maintenance.Config{Store: st2, Observer: observe.New(observe.Config{}), Scheduler: timers.NewScheduler(st2, clk, polDig), PolicyDigest: polDig})

	resRestart, err := pl2.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("Reconcile after restart: %v", err)
	}
	if len(resRestart.EligibleDispatches) != 0 || !slices.Contains(resRestart.HeldByNegative, "build") {
		t.Fatalf("restart unexpectedly retried rejected repair: dispatches=%+v heldNeg=%v", resRestart.EligibleDispatches, resRestart.HeldByNegative)
	}

	// Explicit RedriveRepair bumps generation & writes audit, permitting one new attempt.
	gen, err := pl2.RedriveRepair(ctx, "operator", "fixed upstream credentials", "demo", "release", 1, "build", bindings["build"], clk.Now().Add(2*time.Second))
	if err != nil || gen != 1 {
		t.Fatalf("RedriveRepair = (%d, err=%v), want 1", gen, err)
	}
	resRedrive, err := pl2.Reconcile(ctx, ref, bindings, clk.Now().Add(3*time.Second))
	if err != nil || len(resRedrive.EligibleDispatches) != 1 || resRedrive.EligibleDispatches[0].RedriveGen != 1 {
		t.Fatalf("expected 1 repair after explicit redrive, got %+v (err=%v)", resRedrive.EligibleDispatches, err)
	}
	audits, err := st2.ListAudit(ctx, "demo", 0, 10)
	if err != nil || len(audits) != 1 || audits[0].Action != "maintenance_redrive" {
		t.Fatalf("expected maintenance_redrive audit row, got (%+v, err=%v)", audits, err)
	}
}

func TestPlanner_RevokedBranchQuarantineUnboundManualAndRollback_C12(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 5, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fake.db"), store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Use testkit.FakeClaimPort loaded from examples/scenarios.json with revocation enabled (C12).
	_, suite, err := testkit.LoadExampleSuite(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("LoadExampleSuite: %v", err)
	}
	fc := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
	if err := fc.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}
	if err := fc.RevokeClaim("release", "source", "compromised upstream", t0); err != nil {
		t.Fatalf("RevokeClaim: %v", err)
	}

	pl, err := maintenance.New(maintenance.Config{Store: st, Observer: fc})
	if err != nil {
		t.Fatalf("maintenance.New: %v", err)
	}
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1}
	bindings := testBindings()

	res, err := pl.Reconcile(ctx, ref, bindings, t0)
	if err != nil {
		t.Fatalf("Reconcile revoked: %v", err)
	}
	for _, cid := range []string{"source", "build", "compat", "assessment"} {
		if res.ClaimStatuses[cid].Status != "quarantined" || res.ClaimStatuses[cid].Reason != contract.ReasonClaimRevoked {
			t.Fatalf("expected %q quarantined, got %+v", cid, res.ClaimStatuses[cid])
		}
	}
	if res.ClaimStatuses["cost"].Status != "manual" {
		t.Fatalf("unrelated unbound claim 'cost' should remain unaffected manual, got %+v", res.ClaimStatuses["cost"])
	}
	if len(res.EligibleDispatches) != 0 {
		t.Fatalf("revoked graph expected 0 dispatches for revoked branch, got %+v", res.EligibleDispatches)
	}

	// Unbound stale root (no MaintenanceSpec for "source") -> "manual", while unrelated stale "side" dispatches.
	graphPath := filepath.Join(t.TempDir(), "manual.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(5*time.Minute),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(5*time.Minute),
	)
	clk2 := testkit.NewFakeClock(t0.Add(10 * time.Minute))
	_, st2, sched2, _, pl2 := openMaintenanceEnv(t, clk2.Now())
	_ = st2
	_ = sched2
	ref2 := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	resManual, err := pl2.Reconcile(ctx, ref2, bindings, clk2.Now())
	if err != nil {
		t.Fatalf("Reconcile manual: %v", err)
	}
	if resManual.ClaimStatuses["source"].Status != "manual" || resManual.ClaimStatuses["source"].Reason != contract.ReasonManualMaintenance {
		t.Fatalf("expected unbound expired source=manual, got %+v", resManual.ClaimStatuses["source"])
	}
	if got := dispatchClaimIDs(resManual.EligibleDispatches); !slices.Equal(got, []string{"side"}) {
		t.Fatalf("expected unrelated bound claim 'side' to dispatch while source=manual, got %v", got)
	}

	// Persisted rollback check: save backup before revise, restore old bytes -> ReasonGraphRollback.
	rev1Copy := filepath.Join(t.TempDir(), "rev1.graph.json")
	setupDiamondGraph(t, rev1Copy, t0,
		t0.Add(5*time.Minute), t0.Add(2*time.Hour), t0.Add(2*time.Hour),
		t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(5*time.Minute),
	)
	reviseClaim(t, graphPath, "side", 2, clk2.Now(), clk2.Now().Add(time.Hour))
	if _, err := pl2.Reconcile(ctx, ref2, bindings, clk2.Now().Add(time.Second)); err != nil {
		t.Fatalf("Reconcile rev2: %v", err)
	}
	rolledRef := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: rev1Copy}
	if _, err := pl2.Reconcile(ctx, rolledRef, bindings, clk2.Now().Add(2*time.Second)); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback when claim revision regressed, got %v", err)
	}
}

func TestPlanner_SafetySweepArmedAndReplaced_C10(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 6, 9, 0, 0, 0, time.UTC)
	clk, _, sched, _, pl := openMaintenanceEnv(t, t0)

	// Graph where ALL claims are already expired -> ArmClaimExpiry arms nothing,
	// yet Reconcile MUST still arm a 300s TimerSafetySweep to catch silent external edits.
	graphPath := filepath.Join(t.TempDir(), "sweep.graph.json")
	pastExp := t0.Add(time.Minute)
	setupDiamondGraph(t, graphPath, t0, pastExp, pastExp, pastExp, pastExp, pastExp, pastExp)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	clk.Advance(5 * time.Minute)
	scanNow := clk.Now()
	res, err := pl.Reconcile(ctx, ref, bindings, scanNow)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	wantSweep := scanNow.Add(time.Duration(maintenance.DefaultSweepIntervalS) * time.Second)
	if res.ArmedExpiry != nil {
		t.Fatalf("expected nil ArmedExpiry when all claims expired, got %v", res.ArmedExpiry)
	}
	if res.SafetySweepDue == nil || !res.SafetySweepDue.Equal(wantSweep) {
		t.Fatalf("SafetySweepDue = %v, want %v", res.SafetySweepDue, wantSweep)
	}

	// Not due at +299s.
	clk.Set(wantSweep.Add(-time.Second))
	if due, err := sched.ListDue(ctx, clk.Now(), 10); err != nil || len(due) != 0 {
		t.Fatalf("safety sweep fired early: %+v (err=%v)", due, err)
	}

	// Fires cleanly at +300s equality.
	clk.Set(wantSweep)
	scanRes, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(scanRes.Firings) != 1 || scanRes.Firings[0].Kind != contract.TimerSafetySweep {
		t.Fatalf("expected 1 TimerSafetySweep firing at +300s, got %+v (err=%v)", scanRes, err)
	}

	// Subsequent Reconcile generation-replaces the safety sweep cleanly.
	clk.Advance(time.Second)
	res2, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil || res2.SafetySweepDue == nil || !res2.SafetySweepDue.Equal(clk.Now().Add(300*time.Second)) {
		t.Fatalf("re-armed SafetySweepDue = (%v, err=%v)", res2.SafetySweepDue, err)
	}
}

func TestPlanner_NonFrontierSupersessionRedriveAndTimestamps(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 7, 9, 0, 0, 0, time.UTC)
	clk, st, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "nonfrontier.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute), // assessment expires first -> ready frontier
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	// Advance so assessment expires and enters RepairActive.
	clk.Advance(20 * time.Minute)
	res1, err := pl.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil || len(res1.EligibleDispatches) != 1 || res1.EligibleDispatches[0].ClaimID != "assessment" {
		t.Fatalf("expected assessment eligible dispatch, got (%+v, err=%v)", res1.EligibleDispatches, err)
	}
	assessKey := res1.EligibleDispatches[0].RepairKey

	// Zero timestamps rejected on RecordRepairStarted / RecordRepairOutcome.
	if _, err := pl.RecordRepairStarted(ctx, "demo", "release", 1, assessKey, contract.Key(contract.FixtureEvidenceDigest("e", 1)), "h-a", 1, time.Time{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
		t.Fatalf("zero timestamp RecordRepairStarted expected ReasonInvalidTimestamp, got %v", err)
	}
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, assessKey, maintenance.RepairFailed, contract.ReasonFailed, time.Time{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
		t.Fatalf("zero timestamp RecordRepairOutcome expected ReasonInvalidTimestamp, got %v", err)
	}

	if _, err := pl.RecordRepairStarted(ctx, "demo", "release", 1, assessKey, contract.Key(contract.FixtureEvidenceDigest("e", 1)), "h-a", 1, clk.Now()); err != nil {
		t.Fatalf("RecordRepairStarted: %v", err)
	}

	// Also mark "side" as RepairDesired to test transition to "manual" when its binding is removed.
	_, err = pl.RequestRepair(ctx, contract.RepairRequest{Namespace: "demo", GraphID: "release", ClaimID: "side"}, ref, bindings["side"], clk.Now())
	if err != nil {
		t.Fatalf("RequestRepair side: %v", err)
	}

	// Now upstream "build" expires / "source" revises so "build" is stale and "assessment" becomes waiting_dependency!
	// Also drop "side" binding so "side" is manual!
	reviseClaim(t, graphPath, "source", 2, clk.Now(), clk.Now().Add(2*time.Hour))
	reducedBindings := testBindings()
	delete(reducedBindings, "side")

	res2, err := pl.Reconcile(ctx, ref, reducedBindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("Reconcile non-frontier transition: %v", err)
	}
	if res2.ClaimStatuses["assessment"].Status != "waiting_dependency" {
		t.Fatalf("expected assessment waiting_dependency, got %+v", res2.ClaimStatuses["assessment"])
	}
	repairs, err := st.ListRepairs(ctx, "demo", "release", 1)
	if err != nil {
		t.Fatalf("ListRepairs: %v", err)
	}
	var gotAssess, gotSide string
	for _, rp := range repairs {
		if rp.RepairKey == assessKey {
			gotAssess = rp.Status
		} else if rp.ClaimID == "side" {
			gotSide = rp.Status
		}
	}
	if gotAssess != maintenance.RepairSupersedable {
		t.Fatalf("assessment RepairActive moved to waiting_dependency -> expected RepairSupersedable, got %q", gotAssess)
	}
	if gotSide != maintenance.RepairSuperseded {
		t.Fatalf("side RepairDesired moved to manual -> expected RepairSuperseded, got %q", gotSide)
	}

	// Two consecutive RedriveRepair calls before Reconcile increment cleanly 1 -> 2.
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, assessKey, maintenance.RepairRejected, contract.ReasonRejected, clk.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("RecordRepairOutcome: %v", err)
	}
	g1, err := pl.RedriveRepair(ctx, "op", "redrive 1", "demo", "release", 1, "assessment", bindings["assessment"], clk.Now().Add(3*time.Second))
	if err != nil || g1 != 1 {
		t.Fatalf("Redrive #1 = (%d, err=%v), want 1", g1, err)
	}
	g2, err := pl.RedriveRepair(ctx, "op", "redrive 2", "demo", "release", 1, "assessment", bindings["assessment"], clk.Now().Add(4*time.Second))
	if err != nil || g2 != 2 {
		t.Fatalf("consecutive Redrive #2 = (%d, err=%v), want 2", g2, err)
	}
}

func TestPlanner_ConcurrentReconcileAndHintSerialization(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 8, 9, 0, 0, 0, time.UTC)
	clk, _, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "concurrent.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour), t0.Add(time.Hour), t0.Add(time.Hour),
		t0.Add(time.Hour), t0.Add(time.Hour), t0.Add(10*time.Minute),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	const workers = 6
	var wg sync.WaitGroup
	genCh := make(chan uint64, workers*3)
	errCh := make(chan error, workers*3)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				res, err := pl.Reconcile(ctx, ref, bindings, t0.Add(time.Duration(i)*time.Second))
				if err != nil {
					errCh <- err
					return
				}
				genCh <- res.ExpiryGeneration
				return
			}
			results, _, err := pl.TriggerHint(ctx, ref, bindings, clk)
			if err != nil {
				errCh <- err
				return
			}
			for _, r := range results {
				genCh <- r.ExpiryGeneration
			}
		}()
	}
	wg.Wait()
	close(genCh)
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Reconcile/TriggerHint error: %v", err)
	}
	seen := make(map[uint64]bool)
	for g := range genCh {
		if g == 0 {
			t.Fatal("unexpected zero ExpiryGeneration")
		}
		if seen[g] {
			t.Fatalf("duplicate ExpiryGeneration %d across concurrent Reconcile/TriggerHint passes", g)
		}
		seen[g] = true
	}
}

func TestPlanner_FaultAfterAppendRecoveryWithoutEventConflict(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 9, 9, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "crash-edge.db")
	graphPath := filepath.Join(t.TempDir(), "crash-edge.graph.json")

	expSoon := t0.Add(10 * time.Minute)
	setupDiamondGraph(t, graphPath, t0, t0.Add(2*time.Hour), expSoon, t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour))
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	faults := testkit.NewFaultController()
	clk := testkit.NewFakeClock(t0.Add(20 * time.Minute)) // build is expired/stale!
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk, CrashHook: faults})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	pl, _ := maintenance.New(maintenance.Config{Store: st, Observer: observe.New(observe.Config{}), Scheduler: timers.NewScheduler(st, clk, polDig), PolicyDigest: polDig})

	// Inject FaultAfterAppend right after the first vestigium.claim.expired edge event, BEFORE UpsertObservation!
	faults.ArmOnce(contract.FaultAfterAppend)
	if _, err := pl.Reconcile(ctx, ref, bindings, clk.Now()); !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected injected FaultAfterAppend crash, got %v", err)
	}
	_ = st.Close()

	// Reopen DB on disk and advance clock to t2 != t1: recovery Reconcile MUST NOT hit ReasonEventConflict!
	clk.Advance(15 * time.Minute)
	st2, err := store.Open(ctx, dbPath, store.Options{Clock: clk, CrashHook: faults})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	pl2, _ := maintenance.New(maintenance.Config{Store: st2, Observer: observe.New(observe.Config{}), Scheduler: timers.NewScheduler(st2, clk, polDig), PolicyDigest: polDig})

	// Also test FaultAfterAppend on revalidation.required event before completing!
	resOK, err := pl2.Reconcile(ctx, ref, bindings, clk.Now())
	if err != nil || len(resOK.EligibleDispatches) != 1 || resOK.EligibleDispatches[0].ClaimID != "build" {
		t.Fatalf("recovery Reconcile(t2) failed after FaultAfterAppend: dispatches=%+v err=%v", resOK.EligibleDispatches, err)
	}

	// Verify RequestRepair-created RepairDesired also emits revalidation.required cleanly on subsequent Reconcile.
	reviseClaim(t, graphPath, "compat", 2, clk.Now(), clk.Now().Add(-time.Second))
	_, err = pl2.RequestRepair(ctx, contract.RepairRequest{Namespace: "demo", GraphID: "release", ClaimID: "compat"}, ref, bindings["compat"], clk.Now())
	if err != nil {
		t.Fatalf("RequestRepair compat: %v", err)
	}
	resReq, err := pl2.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("Reconcile after RequestRepair: %v", err)
	}
	foundCompatReval := false
	for _, ev := range resReq.EmittedEvents {
		if ev.Event.Type == contract.TopicVestigiumRevalidationReq && ev.Event.Subject == "compat" {
			foundCompatReval = true
		}
	}
	if !foundCompatReval {
		t.Fatalf("expected revalidation.required emitted for RequestRepair-created RepairDesired compat, got %+v", resReq.EmittedEvents)
	}
}

func TestPlanner_TriggerHintNoLostWakeup(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 10, 9, 0, 0, 0, time.UTC)
	clk, st, _, obs, _ := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "wakeup.graph.json")
	setupDiamondGraph(t, graphPath, t0, t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(10*time.Minute))
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	// Exercise rapid concurrent TriggerHint handoffs under -race to verify zero lost hints.
	const rounds = 20
	for round := 0; round < rounds; round++ {
		pl, err := maintenance.New(maintenance.Config{Store: st, Observer: obs})
		if err != nil {
			t.Fatalf("round %d New: %v", round, err)
		}
		const callers = 6
		var wg sync.WaitGroup
		totalPasses := make(chan int, callers)
		errCh := make(chan error, callers)
		for c := 0; c < callers; c++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, coalesced, err := pl.TriggerHint(ctx, ref, bindings, clk)
				if err != nil {
					errCh <- err
					return
				}
				if !coalesced {
					totalPasses <- len(res)
				}
			}()
		}
		wg.Wait()
		close(totalPasses)
		close(errCh)
		for err := range errCh {
			t.Fatalf("round %d TriggerHint error: %v", round, err)
		}
		passes := 0
		for n := range totalPasses {
			passes += n
		}
		if passes == 0 {
			t.Fatalf("round %d: all callers returned coalesced with 0 executed passes (lost wakeup!)", round)
		}
	}
}

func TestPlanner_WaitersPreservedAcrossNonFrontierAndConcurrentMutations(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 11, 9, 0, 0, 0, time.UTC)
	clk, st, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "waiter-nf.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
		t0.Add(10*time.Minute), // assessment expires first
		t0.Add(2*time.Hour),
		t0.Add(2*time.Hour),
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()
	runA, _ := contract.RunKey("demo", "wfA", 1, contract.Key(contract.FixtureEvidenceDigest("dA", 1)))

	// Reject mismatched namespace/graph RequestRepair.
	if _, err := pl.RequestRepair(ctx, contract.RepairRequest{Namespace: "wrong", GraphID: "release", ClaimID: "assessment"}, ref, bindings["assessment"], t0); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("mismatched namespace RequestRepair expected ReasonInvalidID, got %v", err)
	}

	// Register waiter on assessment while assessment is ready frontier.
	clk.Advance(20 * time.Minute)
	_, err := pl.RequestRepair(ctx, contract.RepairRequest{
		Namespace: "demo", GraphID: "release", ClaimID: "assessment", RunKey: runA, StepID: "waiter-step",
	}, ref, bindings["assessment"], clk.Now())
	if err != nil {
		t.Fatalf("RequestRepair assessment: %v", err)
	}

	// Upstream "source" revises -> "build" & "compat" become stale -> "assessment" leaves frontier (waiting_dependency)!
	reviseClaim(t, graphPath, "source", 2, clk.Now(), clk.Now().Add(2*time.Hour))
	resWaitDep, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(time.Second))
	if err != nil || resWaitDep.ClaimStatuses["assessment"].Status != "waiting_dependency" {
		t.Fatalf("expected assessment waiting_dependency, got (%+v, err=%v)", resWaitDep.ClaimStatuses["assessment"], err)
	}

	// Refresh "build" and "compat" -> "assessment" re-enters ready frontier AND MUST preserve runA:waiter-step!
	reviseClaim(t, graphPath, "build", 2, clk.Now().Add(2*time.Second), clk.Now().Add(2*time.Hour))
	reviseClaim(t, graphPath, "compat", 2, clk.Now().Add(2*time.Second), clk.Now().Add(2*time.Hour))
	resBack, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(3*time.Second))
	if err != nil || len(resBack.EligibleDispatches) != 1 || resBack.EligibleDispatches[0].ClaimID != "assessment" {
		t.Fatalf("expected assessment back on frontier, got (%+v, err=%v)", resBack.EligibleDispatches, err)
	}
	wantWaiter := string(runA) + ":waiter-step"
	if !slices.Contains(resBack.EligibleDispatches[0].Waiters, wantWaiter) {
		t.Fatalf("lost waiter across waiting_dependency -> ready transition: got waiters=%v want %q",
			resBack.EligibleDispatches[0].Waiters, wantWaiter)
	}

	// Concurrent RequestRepair + Reconcile under -race preserves waiters cleanly without clobbering.
	runB, _ := contract.RunKey("demo", "wfB", 1, contract.Key(contract.FixtureEvidenceDigest("dB", 1)))
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			if _, err := pl.RequestRepair(ctx, contract.RepairRequest{
				Namespace: "demo", GraphID: "release", ClaimID: "assessment", RunKey: runB, StepID: "sB",
			}, ref, bindings["assessment"], clk.Now().Add(4*time.Second)); err != nil {
				errCh <- err
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			if _, err := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(4*time.Second)); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent RequestRepair/Reconcile error: %v", err)
	}
	repairs, _ := st.ListRepairs(ctx, "demo", "release", 1)
	foundBoth := false
	for _, rp := range repairs {
		if rp.ClaimID == "assessment" && rp.Status == maintenance.RepairDesired &&
			slices.Contains(rp.Waiters, wantWaiter) && slices.Contains(rp.Waiters, string(runB)+":sB") {
			foundBoth = true
		}
	}
	if !foundBoth {
		t.Fatalf("concurrent RequestRepair/Reconcile lost waiters: repairs=%+v", repairs)
	}
}

func TestPlanner_RedriveRejectsStaleHistoricalNegativeWhenHealthyOrActive(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 12, 9, 0, 0, 0, time.UTC)
	clk, _, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "redrive-stale.graph.json")
	setupDiamondGraph(t, graphPath, t0, t0.Add(2*time.Hour), t0.Add(10*time.Minute), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour))
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	// 1. Build fails/rejected at FP1 -> Redrive succeeds -> redriven repair r2 SUCCEEDS.
	clk.Advance(20 * time.Minute)
	res1, _ := pl.Reconcile(ctx, ref, bindings, clk.Now())
	r1 := res1.EligibleDispatches[0].RepairKey
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, r1, maintenance.RepairRejected, contract.ReasonRejected, clk.Now()); err != nil {
		t.Fatalf("RecordRepairOutcome r1: %v", err)
	}
	if _, err := pl.RedriveRepair(ctx, "op", "retry once", "demo", "release", 1, "build", bindings["build"], clk.Now().Add(time.Second)); err != nil {
		t.Fatalf("RedriveRepair gen 1: %v", err)
	}
	res2, _ := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(2*time.Second))
	r2 := res2.EligibleDispatches[0].RepairKey
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 1, r2, maintenance.RepairSucceeded, contract.ReasonNone, clk.Now().Add(3*time.Second)); err != nil {
		t.Fatalf("RecordRepairOutcome r2 succeeded: %v", err)
	}

	// Now historical r1 is rejected, latest r2 succeeded -> RedriveRepair MUST be rejected!
	if _, err := pl.RedriveRepair(ctx, "op", "stale redrive attempt", "demo", "release", 1, "build", bindings["build"], clk.Now().Add(4*time.Second)); !contract.IsReason(err, contract.ReasonNotFound) {
		t.Fatalf("RedriveRepair after RepairSucceeded expected ReasonNotFound, got %v", err)
	}

	// 2. If a new revision runs RepairActive at FP2, RedriveRepair MUST reject because active repair is in flight.
	reviseClaim(t, graphPath, "source", 2, clk.Now().Add(5*time.Second), clk.Now().Add(2*time.Hour))
	reviseClaim(t, graphPath, "build", 2, clk.Now().Add(5*time.Second), clk.Now().Add(6*time.Second))
	res3, _ := pl.Reconcile(ctx, ref, bindings, clk.Now().Add(10*time.Second))
	for _, d := range res3.EligibleDispatches {
		if d.ClaimID == "build" {
			_, _ = pl.RecordRepairStarted(ctx, "demo", "release", 1, d.RepairKey, contract.Key(contract.FixtureEvidenceDigest("eff-act", 1)), "h-act", 1, clk.Now().Add(11*time.Second))
			if _, err := pl.RedriveRepair(ctx, "op", "cannot redrive active", "demo", "release", 1, "build", bindings["build"], clk.Now().Add(12*time.Second)); !contract.IsReason(err, contract.ReasonVersionConflict) {
				t.Fatalf("RedriveRepair during active repair expected ReasonVersionConflict, got %v", err)
			}
		}
	}
}

func TestPlanner_SupersededReactivationAndCrashRecoveryNoEventConflict(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 13, 9, 0, 0, 0, time.UTC)

	t.Run("binding_toggle_superseded_to_desired_reuses_created_at", func(t *testing.T) {
		clk, _, _, _, pl := openMaintenanceEnv(t, t0)
		graphPath := filepath.Join(t.TempDir(), "toggle.graph.json")
		setupDiamondGraph(t, graphPath, t0,
			t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour),
			t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(10*time.Minute), // side expires at t0+10m
		)
		ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
		bindings := testBindings()

		// t1: Reconcile creates K1 (CreatedAt=t1) and emits reval_event (OccurredAt=t1).
		t1 := t0.Add(20 * time.Minute)
		clk.Set(t1)
		res1, err := pl.Reconcile(ctx, ref, bindings, t1)
		if err != nil || len(res1.EligibleDispatches) != 1 || res1.EligibleDispatches[0].ClaimID != "side" {
			t.Fatalf("Reconcile(t1) = (%+v, err=%v)", res1.EligibleDispatches, err)
		}
		k1 := res1.EligibleDispatches[0].RepairKey

		// t2: Binding temporarily removed -> "manual" marks K1 RepairSuperseded.
		t2 := t1.Add(time.Minute)
		clk.Set(t2)
		noSide := testBindings()
		delete(noSide, "side")
		res2, err := pl.Reconcile(ctx, ref, noSide, t2)
		if err != nil || res2.ClaimStatuses["side"].Status != "manual" || !slices.Contains(res2.SupersededRepairs, k1) {
			t.Fatalf("Reconcile(t2 manual) = (status=%+v, superseded=%v, err=%v)", res2.ClaimStatuses["side"], res2.SupersededRepairs, err)
		}

		// t3 != t1: Binding restored with identical pins -> MUST reactivate K1 cleanly without ReasonEventConflict!
		t3 := t2.Add(time.Minute)
		clk.Set(t3)
		res3, err := pl.Reconcile(ctx, ref, bindings, t3)
		if err != nil || len(res3.EligibleDispatches) != 1 || res3.EligibleDispatches[0].RepairKey != k1 {
			t.Fatalf("Reconcile(t3 restore) = (%+v, err=%v), want reactivated %s", res3.EligibleDispatches, err, k1)
		}
	})

	t.Run("request_repair_superseded_then_fault_after_append_on_reactivation", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "reactivate-crash.db")
		graphPath := filepath.Join(t.TempDir(), "reactivate-crash.graph.json")
		setupDiamondGraph(t, graphPath, t0,
			t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour),
			t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(10*time.Minute), // side expires at t0+10m
		)
		ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "local", ResolvedPath: graphPath}
		bindings := testBindings()

		faults := testkit.NewFaultController()
		t1 := t0.Add(20 * time.Minute)
		clk := testkit.NewFakeClock(t1)
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk, CrashHook: faults})
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		polDig := contract.FixtureEvidenceDigest("policy", 1)
		pl, _ := maintenance.New(maintenance.Config{Store: st, Observer: observe.New(observe.Config{}), Scheduler: timers.NewScheduler(st, clk, polDig), PolicyDigest: polDig})

		// t1: RequestRepair inserts K1 (CreatedAt=t1, no reval_event yet).
		row, err := pl.RequestRepair(ctx, contract.RepairRequest{Namespace: "demo", GraphID: "release", ClaimID: "side"}, ref, bindings["side"], t1)
		if err != nil {
			t.Fatalf("RequestRepair(t1): %v", err)
		}

		// t2: "side" becomes "manual" -> K1 transitions to RepairSuperseded (created_at stays t1).
		t2 := t1.Add(time.Minute)
		clk.Set(t2)
		noSide := testBindings()
		delete(noSide, "side")
		if _, err := pl.Reconcile(ctx, ref, noSide, t2); err != nil {
			t.Fatalf("Reconcile(t2 manual): %v", err)
		}

		// t3: Restore binding and crash on FaultAfterAppend during Step 3 reval_event append!
		t3 := t2.Add(time.Minute)
		clk.Set(t3)
		faults.ArmOnce(contract.FaultAfterAppend)
		if _, err := pl.Reconcile(ctx, ref, bindings, t3); !testkit.IsInjectedCrash(err) {
			t.Fatalf("Reconcile(t3) expected FaultAfterAppend crash, got %v", err)
		}
		_ = st.Close()

		// t4: Reopen DB and recover -> MUST NOT hit ReasonEventConflict!
		t4 := t3.Add(time.Minute)
		clk.Set(t4)
		st2, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer st2.Close()
		pl2, _ := maintenance.New(maintenance.Config{Store: st2, Observer: observe.New(observe.Config{}), Scheduler: timers.NewScheduler(st2, clk, polDig), PolicyDigest: polDig})
		res4, err := pl2.Reconcile(ctx, ref, bindings, t4)
		if err != nil || len(res4.EligibleDispatches) != 1 || res4.EligibleDispatches[0].RepairKey != row.RepairKey {
			t.Fatalf("Reconcile(t4 recovery) = (%+v, err=%v), want %s without ReasonEventConflict", res4.EligibleDispatches, err, row.RepairKey)
		}
	})
}

func TestPlanner_FreshClearsStaleWaitersAndEpochZeroParity(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 7, 14, 9, 0, 0, 0, time.UTC)
	clk, _, _, _, pl := openMaintenanceEnv(t, t0)

	graphPath := filepath.Join(t.TempDir(), "fresh-waiters.graph.json")
	setupDiamondGraph(t, graphPath, t0,
		t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(2*time.Hour),
		t0.Add(2*time.Hour), t0.Add(2*time.Hour), t0.Add(10*time.Minute), // side expires at t0+10m
	)
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 0, StorageAlias: "local", ResolvedPath: graphPath}
	bindings := testBindings()

	// Advance so side expires; register waiter runOld on side, start with epoch=0 (normalized to 1).
	t1 := t0.Add(20 * time.Minute)
	clk.Set(t1)
	runOld, _ := contract.RunKey("demo", "wfOld", 1, contract.Key(contract.FixtureEvidenceDigest("old", 1)))
	row1, err := pl.RequestRepair(ctx, contract.RepairRequest{
		Namespace: "demo", GraphID: "release", ClaimID: "side", RunKey: runOld, StepID: "old-step",
	}, ref, bindings["side"], t1)
	if err != nil {
		t.Fatalf("RequestRepair(epoch=0): %v", err)
	}
	if _, err := pl.RecordRepairStarted(ctx, "demo", "release", 0, row1.RepairKey, contract.Key(contract.FixtureEvidenceDigest("eff", 1)), "h-0", 1, t1); err != nil {
		t.Fatalf("RecordRepairStarted(epoch=0): %v", err)
	}

	// Remove binding temporarily so row1 becomes RepairSupersedable with runOld still attached.
	noSide := testBindings()
	delete(noSide, "side")
	t2 := t1.Add(time.Minute)
	clk.Set(t2)
	if _, err := pl.Reconcile(ctx, ref, noSide, t2); err != nil {
		t.Fatalf("Reconcile(manual): %v", err)
	}

	// Refresh "side" to fresh (new expiry t2 + 10m) -> fresh scan MUST clear stale waiters on RepairSupersedable!
	t3 := t2.Add(time.Minute)
	clk.Set(t3)
	nextExp := t3.Add(10 * time.Minute)
	reviseClaim(t, graphPath, "side", 2, t3, nextExp)
	if _, err := pl.Reconcile(ctx, ref, bindings, t3); err != nil {
		t.Fatalf("Reconcile(fresh): %v", err)
	}
	// Settle the old active run using epoch=0 normalization parity.
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 0, row1.RepairKey, maintenance.RepairSuperseded, contract.ReasonSuperseded, t3.Add(time.Second)); err != nil {
		t.Fatalf("RecordRepairOutcome(epoch=0): %v", err)
	}

	// Later "side" expires again in a brand-new cycle -> old waiter MUST NOT resurrect!
	t4 := nextExp.Add(time.Minute)
	clk.Set(t4)
	resNew, err := pl.Reconcile(ctx, ref, bindings, t4)
	if err != nil || len(resNew.EligibleDispatches) != 1 || resNew.EligibleDispatches[0].ClaimID != "side" {
		t.Fatalf("Reconcile(new expiry cycle) = (%+v, err=%v)", resNew.EligibleDispatches, err)
	}
	if len(resNew.EligibleDispatches[0].Waiters) != 0 {
		t.Fatalf("stale waiter leaked across settled fresh cycle: got waiters=%v, want empty", resNew.EligibleDispatches[0].Waiters)
	}

	// Verify RedriveRepair(epoch=0) parity on a rejected repair.
	rNew := resNew.EligibleDispatches[0].RepairKey
	if _, err := pl.RecordRepairOutcome(ctx, "demo", "release", 0, rNew, maintenance.RepairRejected, contract.ReasonRejected, t4.Add(time.Second)); err != nil {
		t.Fatalf("RecordRepairOutcome(rejected, epoch=0): %v", err)
	}
	gen, err := pl.RedriveRepair(ctx, "op", "epoch-0 parity check", "demo", "release", 0, "side", bindings["side"], t4.Add(2*time.Second))
	if err != nil || gen != 1 {
		t.Fatalf("RedriveRepair(epoch=0) = (%d, err=%v), want 1", gen, err)
	}
}

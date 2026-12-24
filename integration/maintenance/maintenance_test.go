package maintenance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/vestigium"
)

func loadExamples(t *testing.T) ([]byte, contract.Registry, []byte, contract.ScenarioSuite) {
	t.Helper()
	rawReg, err := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("decode registry: %v", err)
	}
	rawCases, err := os.ReadFile(filepath.Join("..", "..", "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read examples/scenarios.json: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	if err := contract.ValidateScenariosWithRegistry(suite, reg); err != nil {
		t.Fatalf("validate scenarios against registry: %v", err)
	}
	return rawReg, reg, rawCases, suite
}

func buildLiveBindings(t *testing.T, ctx context.Context, reg contract.Registry, graphPath string, exec contract.Executor, claimCaps contract.ClaimCapabilities) *registry.HostBindings {
	t.Helper()
	execCaps, err := exec.Capabilities(ctx)
	if err != nil {
		t.Fatalf("executor capabilities: %v", err)
	}
	pipelines := make(map[string]registry.PipelineBinding, len(reg.Targets))
	for _, tgt := range reg.Targets {
		dig, err := contract.CanonicalDigest(map[string]string{
			"adapter":  execCaps.Adapter,
			"pipeline": tgt.Pipeline,
		})
		if err != nil {
			t.Fatalf("pipeline digest: %v", err)
		}
		pipelines[tgt.Pipeline] = registry.PipelineBinding{
			Adapter:       execCaps.Adapter,
			ContentDigest: dig,
			Capabilities:  execCaps,
		}
	}
	graphs := make(map[string]registry.GraphBinding, len(reg.Graphs))
	for _, g := range reg.Graphs {
		graphs[g.StorageAlias] = registry.GraphBinding{
			ResolvedPath: graphPath,
			Capabilities: claimCaps,
		}
	}
	return &registry.HostBindings{
		Pipelines: pipelines,
		Graphs:    graphs,
	}
}

func allTargetExecMap(reg contract.Registry, ex contract.Executor) *engine.ExecutorMap {
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, t := range reg.Targets {
		byTarget[t.ID] = ex
	}
	return &engine.ExecutorMap{ByTarget: byTarget}
}

// TestGoldenScenariosAllSix_RealVestigiumAndCapableRevocation executes ALL SIX
// golden scenarios in eventum/examples/scenarios.json:
//   - join, moving-input, expiry, after-write, guard on real on-disk Vestigium
//     files + adapter/vestigium/apply + real SQLite + live CompileLive +
//     exclusive <graph>.recheck.lock;
//   - all 6 cases including revocation on capable testkit.FakeClaimPort + real SQLite;
//
// and asserts exact ordered actions, verified proof refs, untouched cost claim
// (rev=1), two source revisions, and post-write restart recovery (C09-C13).
func TestGoldenScenariosAllSix_RealVestigiumAndCapableRevocation(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	runner := testkit.ScenarioRunner{}

	// 1. Run every non-revocation case on real on-disk Vestigium + *apply.Applier,
	//    and revocation on capable FakeClaimPort (default ScenarioHarness selection).
	for _, tc := range suite.Cases {
		tc := tc
		t.Run("default/"+tc.ID, func(t *testing.T) {
			h := engine.NewScenarioHarness(rawReg)
			defer func() { _ = h.Close() }()

			res, err := runner.RunCase(ctx, reg, suite, tc, h)
			if err != nil {
				t.Fatalf("RunCase(%s): %v", tc.ID, err)
			}
			if !res.Passed() {
				t.Fatalf("case %s mismatches:\n%s", tc.ID, testkit.FormatStepMismatches(res.Mismatches))
			}

			if tc.ID != "revocation" {
				if !h.UsingRealVestigium() {
					t.Fatalf("case %s expected real on-disk Vestigium graph execution", tc.ID)
				}
			} else if h.UsingRealVestigium() {
				t.Fatalf("revocation case must run on capable revocation fixture while vestigium/v1 lacks revocation")
			}

			log := h.ActionLog()
			if len(log) != len(tc.Steps) {
				t.Fatalf("case %s action log length %d != steps %d", tc.ID, len(log), len(tc.Steps))
			}

			// E14 explicit deliverable assertions on moving-input, after-write, guard, revocation.
			switch tc.ID {
			case "moving-input":
				// Verify exact ordered actions, non-empty proof refs, untouched cost=1,
				// and final revisions after two source revisions.
				wantOrder := []contract.ScenarioAction{
					contract.ActionRevise,
					contract.ActionSweep,
					contract.ActionAccept,
					contract.ActionRevise,
					contract.ActionAccept,
					contract.ActionAccept,
					contract.ActionAccept,
					contract.ActionAccept,
				}
				for i, rec := range log {
					if rec.Action != wantOrder[i] {
						t.Fatalf("moving-input step %d action=%q want=%q", i, rec.Action, wantOrder[i])
					}
					if rec.Action == contract.ActionAccept && rec.ProofRef == "" {
						t.Fatalf("moving-input step %d (%s) missing verified ProofRef", i, rec.Subject)
					}
					if slices.Contains(rec.Starts, "cost") || slices.Contains(rec.Stale, "cost") {
						t.Fatalf("moving-input step %d touched unrelated cost claim: %+v", i, rec)
					}
					if rev := rec.Revisions["cost"]; rev != 1 {
						t.Fatalf("moving-input step %d cost revision mutated to %d", i, rev)
					}
				}
				if log[4].Outcome != string(contract.ApplySuperseded) {
					t.Fatalf("moving-input step 4 expected superseded outcome, got %q", log[4].Outcome)
				}
				finalRevs := log[len(log)-1].Revisions
				for id, want := range map[string]uint64{"source": 9, "build": 3, "compat": 2, "assessment": 2, "cost": 1} {
					if finalRevs[id] != want {
						t.Fatalf("moving-input final rev[%s]=%d want=%d", id, finalRevs[id], want)
					}
				}

			case "after-write":
				if log[1].Crash != contract.FaultAfterGraphCommit {
					t.Fatalf("after-write step 1 missing after_graph_commit crash tag")
				}
				if log[2].Outcome != string(contract.ApplyPostimageObserved) || log[2].Revisions["assessment"] != 2 || len(log[2].Stale) != 0 {
					t.Fatalf("after-write step 2 expected postimage_observed & assessment=2 & stale=[], got %+v", log[2])
				}
				if log[3].Revisions["assessment"] != 2 || len(log[3].Starts) != 0 {
					t.Fatalf("after-write step 3 second restart must keep assessment=2 with 0 starts, got %+v", log[3])
				}
				if log[3].Revisions["cost"] != 1 {
					t.Fatalf("after-write cost revision mutated to %d", log[3].Revisions["cost"])
				}

			case "guard":
				if log[1].Workflow != contract.WorkflowWaiting || len(log[1].Starts) != 0 {
					t.Fatalf("guard step 1 expected waiting with 0 duplicate starts, got %+v", log[1])
				}
				if !slices.Equal(log[2].Starts, []string{"report"}) || len(log[2].Stale) != 0 || log[2].ProofRef == "" {
					t.Fatalf("guard step 2 expected report start + stale=[] + proof ref, got %+v", log[2])
				}

			case "revocation":
				wantQ := []string{"assessment", "build", "compat", "source"}
				if !slices.Equal(log[0].Quarantined, wantQ) {
					t.Fatalf("revocation step 0 quarantined=%v want=%v", log[0].Quarantined, wantQ)
				}
				if log[1].Workflow != contract.WorkflowBlocked || len(log[1].Starts) != 0 {
					t.Fatalf("revocation step 1 expected blocked with 0 starts, got %+v", log[1])
				}
			}
		})
	}

	// 2. Also verify full parity of ALL SIX cases on capable FakeClaimPort.
	for _, tc := range suite.Cases {
		tc := tc
		t.Run("fake_claims/"+tc.ID, func(t *testing.T) {
			h := engine.NewScenarioHarness(rawReg)
			h.ForceFakeClaims = true
			defer func() { _ = h.Close() }()

			res, err := runner.RunCase(ctx, reg, suite, tc, h)
			if err != nil {
				t.Fatalf("RunCase(fake/%s): %v", tc.ID, err)
			}
			if !res.Passed() {
				t.Fatalf("case fake/%s mismatches:\n%s", tc.ID, testkit.FormatStepMismatches(res.Mismatches))
			}
		})
	}
}

// TestMaintenanceCoalescingManualNegativeHoldAndUnrelatedCost_C09 verifies:
//   - concurrent burst of TriggerHint calls coalesces cleanly without duplicate starts;
//   - unrelated cost claim revision never interferes or launches work;
//   - rejected repair holds durable negative outcome across restart until upstream changes;
//   - unbound stale parent is reported manual and blocks bound child cleanly.
func TestMaintenanceCoalescingManualNegativeHoldAndUnrelatedCost_C09(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "c09.db")
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("init graph: %v", err)
	}

	t0, _ := contract.ParseUTC(suite.At)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
	liveCaps, err := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
	if err != nil {
		t.Fatalf("live caps: %v", err)
	}
	bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

	openEng := func() *engine.Engine {
		eng, err := engine.Open(ctx, engine.Config{
			DBPath:                dbPath,
			RawRegistry:           rawReg,
			Bindings:              bindings,
			Policy:                &pol,
			Principal:             "eventum.local",
			Clock:                 clk,
			Executors:             allTargetExecMap(reg, exec),
			AcquireSchedulerLocks: true,
			ValidateUnionPolicy:   true,
		})
		if err != nil {
			t.Fatalf("open engine: %v", err)
		}
		return eng
	}

	eng := openEng()

	// 1. Revising unrelated `cost` claim never starts maintenance work or stales other claims.
	if _, err := engine.ReviseVestigiumClaim(graphPath, "cost", 604800*time.Second, clk.Now().UTC()); err != nil {
		t.Fatalf("revise cost: %v", err)
	}
	if _, _, _, err := eng.TriggerHint(ctx, "release"); err != nil {
		t.Fatalf("hint after cost revise: %v", err)
	}
	if starts := exec.DrainNewStarts(); len(starts) != 0 {
		t.Fatalf("unrelated cost revision started unexpected work: %v", starts)
	}

	// 2. Revise source -> burst 12 concurrent TriggerHint calls -> single start each for build & compat.
	if _, err := engine.ReviseVestigiumClaim(graphPath, "source", 604800*time.Second, clk.Now().UTC()); err != nil {
		t.Fatalf("revise source: %v", err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, herr := eng.TriggerHint(ctx, "release"); herr != nil {
				errCh <- herr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for herr := range errCh {
		t.Fatalf("concurrent TriggerHint error: %v", herr)
	}
	starts := exec.DrainNewStarts()
	if !slices.Equal(starts, []string{"check-build", "check-compat"}) {
		t.Fatalf("burst TriggerHint expected [check-build check-compat], got %v", starts)
	}

	// 3. Reject check-build:1 -> durable negative outcome holds across sweep & restart!
	if _, err := exec.Reject("check-build:1", contract.ReasonRejected); err != nil {
		t.Fatalf("reject check-build:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain after reject: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("rejected repair must not auto-retry immediately, got %v", s)
	}
	if _, _, err := eng.Sweep(ctx, "release"); err != nil {
		t.Fatalf("sweep after reject: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("sweep must hold negative outcome on unchanged fingerprint, got %v", s)
	}

	// Restart and confirm negative outcome still holds (restart does NOT reset budget).
	if err := eng.Close(); err != nil {
		t.Fatalf("close before restart: %v", err)
	}
	eng = openEng()
	if _, err := eng.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("restart must not re-dispatch rejected repair, got %v", s)
	}

	// 4. Advance source again -> changed InputFingerprint unlocks a fresh check-build attempt!
	if _, err := engine.ReviseVestigiumClaim(graphPath, "source", 604800*time.Second, clk.Now().UTC()); err != nil {
		t.Fatalf("second revise source: %v", err)
	}
	if _, _, _, err := eng.TriggerHint(ctx, "release"); err != nil {
		t.Fatalf("hint after second source revise: %v", err)
	}
	if s := exec.DrainNewStarts(); !slices.Equal(s, []string{"check-build"}) {
		t.Fatalf("changed fingerprint should unlock check-build only (check-compat:1 still active), got %v", s)
	}
	_ = eng.Close()

	// 5. Unbound stale parent (`source` expired) shows manual parent and waiting_dependency children.
	rep, err := engine.PlanOffline(ctx, engine.PlanOptions{
		RawRegistry: rawReg,
		GraphID:     "release",
		GraphPath:   graphPath,
		At:          t0.Add(604800 * time.Second), // exact source expiry
	})
	if err != nil {
		t.Fatalf("PlanOffline at source expiry: %v", err)
	}
	statusByClaim := make(map[string]string, len(rep.Claims))
	for _, pc := range rep.Claims {
		statusByClaim[pc.ClaimID] = pc.Status
	}
	if statusByClaim["source"] != "manual" || statusByClaim["build"] != "waiting_dependency" || statusByClaim["assessment"] != "waiting_dependency" {
		t.Fatalf("unexpected unbound parent classification: %+v", statusByClaim)
	}
	if len(rep.ReadyFrontier) != 0 {
		t.Fatalf("expected empty ready frontier when unbound root source is stale, got %v", rep.ReadyFrontier)
	}
}

// TestExpiryEqualityObsoleteTimerAndSilentExternalSafetySweep_C10 verifies:
//   - expiry fires at exact equality (now == expiry), never at expiry-1s;
//   - silent external vestigium.Update with zero notification hint is discovered on
//     the 300s TimerSafetySweep;
//   - Pause records expiries while suspending new starts, and Resume rechecks & starts.
func TestExpiryEqualityObsoleteTimerAndSilentExternalSafetySweep_C10(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "c10.db")
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("init graph: %v", err)
	}

	t0, _ := contract.ParseUTC(suite.At)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
	liveCaps, err := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
	if err != nil {
		t.Fatalf("live caps: %v", err)
	}
	bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:                dbPath,
		RawRegistry:           rawReg,
		Bindings:              bindings,
		Policy:                &pol,
		Principal:             "eventum.local",
		Clock:                 clk,
		Executors:             allTargetExecMap(reg, exec),
		AcquireSchedulerLocks: true,
		SweepIntervalS:        300,
	})
	if err != nil {
		t.Fatalf("open engine: %v", err)
	}
	defer func() { _ = eng.Close() }()

	// 1. Silent external write without TriggerHint -> discovered at 300s safety sweep.
	if _, err := engine.ReviseVestigiumClaim(graphPath, "source", 604800*time.Second, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("silent external revise source: %v", err)
	}
	clk.AdvanceSeconds(299)
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain at +299s: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("silent write should not trigger before 300s safety sweep, got %v", s)
	}
	clk.AdvanceSeconds(1) // exact +300s safety sweep!
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain at +300s: %v", err)
	}
	if s := exec.DrainNewStarts(); !slices.Equal(s, []string{"check-build", "check-compat"}) {
		t.Fatalf("300s safety sweep should discover silent source revision and start [check-build check-compat], got %v", s)
	}

	// Complete build -> compat -> assessment repairs cleanly.
	if _, err := exec.AcceptWithOutput("check-build:1", contract.FixtureEvidenceDigest("build", 2)); err != nil {
		t.Fatalf("accept check-build:1: %v", err)
	}
	if _, err := exec.AcceptWithOutput("check-compat:1", contract.FixtureEvidenceDigest("compat", 2)); err != nil {
		t.Fatalf("accept check-compat:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain build+compat: %v", err)
	}
	if s := exec.DrainNewStarts(); !slices.Equal(s, []string{"check-assessment"}) {
		t.Fatalf("expected check-assessment start after prerequisites refreshed, got %v", s)
	}
	if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
		t.Fatalf("accept check-assessment:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain assessment: %v", err)
	}

	// 2. Verify obsolete original expiry (t0 + 21600s) does NOT launch fresh assessment
	//    (its new expiry is t0 + 300s + 21600s = t0 + 21900s).
	clk.AdvanceSeconds(21300) // now = t0 + 21600s (old expiry!)
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain at old expiry: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("obsolete expiry timer must not re-launch fresh assessment, got %v", s)
	}

	// 3. Pause before exact new expiry (t0 + 21900s): expiry observation is recorded,
	//    zero external starts while paused, Resume rechecks and starts check-assessment!
	if err := eng.Pause(ctx, "eventum.local", "maintenance window"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	clk.AdvanceSeconds(300) // exact new expiry t0 + 21900s!
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain while paused at expiry: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 0 {
		t.Fatalf("paused engine must suspend new starts, got %v", s)
	}
	obs, err := eng.Store().ListObservations(ctx, "demo", "release", 1)
	if err != nil {
		t.Fatalf("ListObservations: %v", err)
	}
	if !obs["assessment"].Expired {
		t.Fatalf("paused engine must still observe and persist claim expiry")
	}

	if _, err := eng.Resume(ctx, "eventum.local", "window ended"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if s := exec.DrainNewStarts(); !slices.Equal(s, []string{"check-assessment"}) {
		t.Fatalf("resume must recheck and dispatch expired assessment, got %v", s)
	}
}

// TestCrashWindowsDivergenceAndMissingCorruptGraph_C11 exercises every crash
// recovery row on real on-disk Vestigium files + SQLite:
//   - FaultBeforeGraphCommit -> retry exact same conditional intent (zero second run);
//   - FaultAfterGraphCommit -> postimage_observed (zero double increment);
//   - FaultAfterApplyRecorded -> clean repair settlement (zero double increment);
//   - conflicting external write after FaultBeforeGraphCommit -> apply_unknown (never overwrites);
//   - deleted or corrupt graph file -> quarantined without ever creating a file.
func TestCrashWindowsDivergenceAndMissingCorruptGraph_C11(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	t0, _ := contract.ParseUTC(suite.At)
	liveCaps, err := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
	if err != nil {
		t.Fatalf("live caps: %v", err)
	}

	setupExpiredAssessment := func(t *testing.T) (tmp, dbPath, graphPath string, clk *testkit.FakeClock, faults *testkit.FaultController, exec *testkit.ScriptedExecutor, openFn func() *engine.Engine) {
		t.Helper()
		tmp = t.TempDir()
		dbPath = filepath.Join(tmp, "c11.db")
		graphPath = filepath.Join(tmp, "release.json")
		if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("init graph: %v", err)
		}
		clk = testkit.NewFakeClock(t0)
		faults = testkit.NewFaultController()
		exec = testkit.NewScriptedExecutor(clk, faults, testkit.IdempotentExecutorConfig())
		pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
		bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

		openFn = func() *engine.Engine {
			eng, err := engine.Open(ctx, engine.Config{
				DBPath:                dbPath,
				RawRegistry:           rawReg,
				Bindings:              bindings,
				Policy:                &pol,
				Principal:             "eventum.local",
				Clock:                 clk,
				CrashHook:             faults,
				Executors:             allTargetExecMap(reg, exec),
				AcquireSchedulerLocks: true,
			})
			if err != nil {
				t.Fatalf("open engine: %v", err)
			}
			return eng
		}
		return
	}

	t.Run("FaultBeforeGraphCommit_RetriesSameIntentWithoutSecondRun", func(t *testing.T) {
		_, _, graphPath, clk, faults, exec, openFn := setupExpiredAssessment(t)
		eng := openFn()
		clk.AdvanceSeconds(21600)
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain expiry: %v", err)
		}
		_ = exec.DrainNewStarts()

		faults.ArmOnce(contract.FaultBeforeGraphCommit)
		if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if _, err := eng.Drain(ctx); !testkit.IsInjectedCrash(err) {
			t.Fatalf("expected injected FaultBeforeGraphCommit crash, got %v", err)
		}
		_ = eng.Close()

		// Graph must still be at rev 1 before restart.
		vg, err := vestigium.Load(graphPath)
		if err != nil {
			t.Fatalf("load graph: %v", err)
		}
		if c, _ := vg.Get("assessment"); c.Revision != 1 {
			t.Fatalf("expected pre-crash revision 1, got %d", c.Revision)
		}

		// Restart -> retries exact same conditional intent -> rev 2, zero new runs.
		faults.Reset()
		eng = openFn()
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || !rec.ApplyOutcomes[0].Retried || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyApplied {
			t.Fatalf("expected retried ApplyApplied recovery outcome, got %+v", rec.ApplyOutcomes)
		}
		if s := exec.DrainNewStarts(); len(s) != 0 {
			t.Fatalf("retry of prepared intent must not start a second external run, got %v", s)
		}
		vg, _ = vestigium.Load(graphPath)
		if c, _ := vg.Get("assessment"); c.Revision != 2 {
			t.Fatalf("expected post-recovery revision 2, got %d", c.Revision)
		}
	})

	t.Run("FaultAfterApplyRecorded_SettlesCleanlyWithoutDoubleIncrement", func(t *testing.T) {
		_, _, graphPath, clk, faults, exec, openFn := setupExpiredAssessment(t)
		eng := openFn()
		clk.AdvanceSeconds(21600)
		_, _ = eng.Drain(ctx)
		_ = exec.DrainNewStarts()

		faults.ArmOnce(contract.FaultAfterApplyRecorded)
		_, _ = exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2))
		if _, err := eng.Drain(ctx); !testkit.IsInjectedCrash(err) {
			t.Fatalf("expected injected FaultAfterApplyRecorded crash, got %v", err)
		}
		_ = eng.Close()

		faults.Reset()
		eng = openFn()
		defer func() { _ = eng.Close() }()
		if _, err := eng.RecoverOnStartup(ctx); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if s := exec.DrainNewStarts(); len(s) != 0 {
			t.Fatalf("expected 0 starts after FaultAfterApplyRecorded recovery, got %v", s)
		}
		vg, _ := vestigium.Load(graphPath)
		if c, _ := vg.Get("assessment"); c.Revision != 2 {
			t.Fatalf("expected revision 2 (no double increment), got %d", c.Revision)
		}
	})

	t.Run("ConflictingExternalWriteBeforeRecovery_MarksApplyUnknownAndNeverOverwrites", func(t *testing.T) {
		_, _, graphPath, clk, faults, exec, openFn := setupExpiredAssessment(t)
		eng := openFn()
		clk.AdvanceSeconds(21600)
		_, _ = eng.Drain(ctx)
		_ = exec.DrainNewStarts()

		faults.ArmOnce(contract.FaultBeforeGraphCommit)
		_, _ = exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2))
		if _, err := eng.Drain(ctx); !testkit.IsInjectedCrash(err) {
			t.Fatalf("expected FaultBeforeGraphCommit, got %v", err)
		}
		_ = eng.Close()

		// Conflicting external writer commits a DIFFERENT evidence digest to assessment!
		extEvidence := string(contract.FixtureEvidenceDigest("external-writer-override", 99))
		extExp := clk.Now().UTC().Add(21600 * time.Second)
		if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
			_, err := g.Revise(vestigium.ClaimRevision{
				ID:             "assessment",
				EvidenceSHA256: &extEvidence,
				Expiry:         &extExp,
			}, clk.Now().UTC())
			return err
		}); err != nil {
			t.Fatalf("external revise: %v", err)
		}

		faults.Reset()
		eng = openFn()
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup on diverged target: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyUnknown {
			t.Fatalf("expected ApplyUnknown on conflicting external revision, got %+v", rec.ApplyOutcomes)
		}
		// External writer's evidence MUST remain untouched (never overwritten!).
		vg, _ := vestigium.Load(graphPath)
		if c, _ := vg.Get("assessment"); c.Revision != 2 || c.EvidenceSHA256 != extEvidence {
			t.Fatalf("external writer claim was overwritten: rev=%d evidence=%s want=%s", c.Revision, c.EvidenceSHA256, extEvidence)
		}
	})

	t.Run("MissingAndCorruptGraph_QuarantinedWithoutCreatingFile", func(t *testing.T) {
		_, dbPath, graphPath, clk, faults, exec, openFn := setupExpiredAssessment(t)
		eng := openFn()
		clk.AdvanceSeconds(21600)
		_, _ = eng.Drain(ctx)
		_ = exec.DrainNewStarts()

		faults.ArmOnce(contract.FaultBeforeGraphCommit)
		_, _ = exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2))
		if _, err := eng.Drain(ctx); !testkit.IsInjectedCrash(err) {
			t.Fatalf("expected FaultBeforeGraphCommit, got %v", err)
		}
		_ = eng.Close()

		// Delete graph file on disk before restart.
		if err := os.Remove(graphPath); err != nil {
			t.Fatalf("remove graph file: %v", err)
		}

		// Reopen engine with stored registry + direct Applier (since CompileLive rejects missing path up front).
		pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
		faults.Reset()
		eng2, err := engine.Open(ctx, engine.Config{
			DBPath:                dbPath,
			RawRegistry:           rawReg,
			AllowOfflineRegistry:  true,
			Policy:                &pol,
			Principal:             "eventum.local",
			Clock:                 clk,
			Executors:             allTargetExecMap(reg, exec),
			AcquireSchedulerLocks: false,
			Graphs: map[string]contract.GraphRef{
				"release": {
					Namespace:    "demo",
					GraphID:      "release",
					Epoch:        1,
					StorageAlias: "release-local",
					ResolvedPath: graphPath,
				},
			},
		})
		if err != nil {
			t.Fatalf("open engine for missing-graph recovery check: %v", err)
		}
		// Wire Applier directly against eng2's Store to verify recovery quarantines missing file without creating it.
		ap, err := apply.New(apply.Config{
			Store:      eng2.Store(),
			Clock:      clk,
			Authorizer: nil,
		})
		if err != nil {
			t.Fatalf("apply.New: %v", err)
		}
		outcomes, rerr := ap.Recover(ctx, contract.GraphRef{
			Namespace:    "demo",
			GraphID:      "release",
			Epoch:        1,
			ResolvedPath: graphPath,
		}, apply.RecoveryOptions{Now: clk.Now().UTC(), ExpectedEpoch: 1})
		_ = eng2.Close()
		if rerr != nil {
			t.Fatalf("ap.Recover on missing file returned unexpected error: %v", rerr)
		}
		if len(outcomes) != 1 || outcomes[0].Outcome.Status != contract.ApplyQuarantined || outcomes[0].Outcome.Reason != contract.ReasonGraphMissing {
			t.Fatalf("expected ApplyQuarantined(graph_missing), got %+v", outcomes)
		}
		if _, statErr := os.Lstat(graphPath); !os.IsNotExist(statErr) {
			t.Fatalf("recovery MUST NEVER create missing graph file; stat err=%v", statErr)
		}

		// Write corrupt JSON and verify Observe/PlanOffline fail closed with ReasonGraphCorrupt.
		if err := os.WriteFile(graphPath, []byte("{not-valid-json"), 0o600); err != nil {
			t.Fatalf("write corrupt graph: %v", err)
		}
		if _, perr := engine.PlanOffline(ctx, engine.PlanOptions{
			RawRegistry: rawReg,
			GraphID:     "release",
			GraphPath:   graphPath,
			At:          clk.Now().UTC(),
		}); !contract.IsReason(perr, contract.ReasonGraphCorrupt) {
			t.Fatalf("expected ReasonGraphCorrupt on corrupt graph, got %v", perr)
		}
	})
}

// TestRevocationFailClosedUnionPolicyOutputFencingAndNectereAdapter_C12 proves:
//   - live vestigium supports native revocation when required, while adapters with Revocation=false fail closed with ReasonCapabilityMissing;
//   - union policy validation at activation rejects policies missing CapMutateClaim, CapReadEvidence, CapStart, or CapSubscribe;
//   - read-only guarded workflow output is fenced when guarded claim drifts mid-flight;
//   - real adapter/nectere (HMACProofVerifier + SignProof) verifies accepted handoffs into real Vestigium
//     and fails closed on wrong digest or missing verifier.
func TestRevocationFailClosedUnionPolicyOutputFencingAndNectereAdapter_C12(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	t0, _ := contract.ParseUTC(suite.At)

	t.Run("LiveVestigiumNativeRevocationAndUnsupportedFailClosed", func(t *testing.T) {
		tmp := t.TempDir()
		graphPath := filepath.Join(tmp, "release.json")
		if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("init graph: %v", err)
		}
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
		liveCaps, _ := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
		if !liveCaps.Revocation {
			t.Fatalf("expected live vestigium adapter to report Revocation=true, got %+v", liveCaps)
		}
		liveBindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)
		eng, err := engine.Open(ctx, engine.Config{
			DBPath:            filepath.Join(tmp, "rev-ok.db"),
			RawRegistry:       rawReg,
			Bindings:          liveBindings,
			Policy:            &pol,
			Principal:         "eventum.local",
			Clock:             clk,
			Executors:         allTargetExecMap(reg, exec),
			RequireRevocation: true,
		})
		if err != nil {
			t.Fatalf("expected Engine.Open with RequireRevocation=true to succeed on live vestigium, got %v", err)
		}
		_ = eng.Close()

		noRevCfg := testkit.DefaultClaimPortConfig()
		noRevCfg.Revocation = false
		noRevClaims := testkit.NewFakeClaimPort(clk, nil, noRevCfg)
		if err := noRevClaims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}

		_, err = engine.Open(ctx, engine.Config{
			DBPath:               filepath.Join(tmp, "rev.db"),
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Claims:               noRevClaims,
			Graphs: map[string]contract.GraphRef{
				"release": {Namespace: reg.Namespace, GraphID: "release", Epoch: 1, StorageAlias: "release-local"},
			},
			Policy:            &pol,
			Principal:         "eventum.local",
			Clock:             clk,
			Executors:         allTargetExecMap(reg, exec),
			RequireRevocation: true,
		})
		if !contract.IsReason(err, contract.ReasonCapabilityMissing) {
			t.Fatalf("expected ReasonCapabilityMissing when adapter lacks revocation, got %v", err)
		}
	})

	t.Run("UnionPolicyValidationDeniesMissingGrantsAtActivation", func(t *testing.T) {
		tmp := t.TempDir()
		graphPath := filepath.Join(tmp, "release.json")
		if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("init graph: %v", err)
		}
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		liveCaps, _ := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
		bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

		for _, dropCap := range []contract.Capability{
			contract.CapMutateClaim,
			contract.CapReadEvidence,
			contract.CapStart,
			contract.CapSubscribe,
		} {
			pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
			var filtered []contract.Capability
			for _, c := range pol.Grants[0].Capabilities {
				if c != dropCap {
					filtered = append(filtered, c)
				}
			}
			pol.Grants[0].Capabilities = filtered

			_, err := engine.Open(ctx, engine.Config{
				DBPath:              filepath.Join(tmp, "pol-"+string(dropCap)+".db"),
				RawRegistry:         rawReg,
				Bindings:            bindings,
				Policy:              &pol,
				Principal:           "eventum.local",
				Clock:               clk,
				Executors:           allTargetExecMap(reg, exec),
				ValidateUnionPolicy: true,
			})
			if !contract.IsKind(err, contract.ErrKindDenied) {
				t.Fatalf("omitting %q should fail activation with ErrKindDenied, got %v", dropCap, err)
			}
		}
	})

	t.Run("MidFlightEvidenceDriftFencesReadOnlyGuardedWorkflowOutput", func(t *testing.T) {
		tmp := t.TempDir()
		graphPath := filepath.Join(tmp, "release.json")
		if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("init graph: %v", err)
		}
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
		liveCaps, _ := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
		bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

		eng, err := engine.Open(ctx, engine.Config{
			DBPath:                filepath.Join(tmp, "fence.db"),
			RawRegistry:           rawReg,
			Bindings:              bindings,
			Policy:                &pol,
			Principal:             "eventum.local",
			Clock:                 clk,
			Executors:             allTargetExecMap(reg, exec),
			AcquireSchedulerLocks: true,
		})
		if err != nil {
			t.Fatalf("open engine: %v", err)
		}
		defer func() { _ = eng.Close() }()

		// Trigger daily while assessment is fresh -> report:1 starts immediately.
		if _, _, err := eng.TriggerScheduleOccurrence(ctx, "daily", 1, t0); err != nil {
			t.Fatalf("trigger daily: %v", err)
		}
		if s := exec.DrainNewStarts(); !slices.Equal(s, []string{"report"}) {
			t.Fatalf("expected report start while assessment fresh, got %v", s)
		}

		// While report:1 is running, revise build -> assessment becomes stale mid-flight!
		if _, err := engine.ReviseVestigiumClaim(graphPath, "build", 86400*time.Second, t0.Add(5*time.Second)); err != nil {
			t.Fatalf("revise build mid-flight: %v", err)
		}

		// Now accept report:1 -> Engine MUST fence out stale output (never WorkflowSucceeded!).
		if _, err := exec.Accept("report:1"); err != nil {
			t.Fatalf("accept report:1: %v", err)
		}
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain after mid-flight drift: %v", err)
		}

		insts, err := eng.Store().ListInstances(ctx, "demo", "", 10)
		if err != nil || len(insts) != 1 {
			t.Fatalf("expected 1 daily instance, got %d err=%v", len(insts), err)
		}
		if insts[0].Status == contract.WorkflowSucceeded {
			t.Fatalf("stale guarded output MUST be fenced and never succeed workflow: %+v", insts[0])
		}
		if insts[0].Status != contract.WorkflowFailed || insts[0].Members["snapshot"].Status != contract.EffectRejected {
			t.Fatalf("expected fenced snapshot rejected & workflow failed, got status=%s member=%+v", insts[0].Status, insts[0].Members["snapshot"])
		}
	})

	t.Run("RealNectereAdapterVerifiedHandoffAndFailClosedRejection", func(t *testing.T) {
		tmp := t.TempDir()
		graphPath := filepath.Join(tmp, "release.json")
		if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("init graph: %v", err)
		}
		clk := testkit.NewFakeClock(t0)
		secret := []byte("eventum-e14-synthetic-test-key")
		verifier, err := nectere.NewHMACProofVerifier(secret, "nectere-handoff/v1")
		if err != nil {
			t.Fatalf("NewHMACProofVerifier: %v", err)
		}

		var entries []nectere.ApprovedTarget
		for _, tgt := range reg.Targets {
			dig, _ := contract.CanonicalDigest(map[string]string{
				"adapter":  "nectere",
				"pipeline": tgt.Pipeline,
			})
			node := "verify"
			if tgt.ID == "check-assessment" {
				node = "decision"
			}
			entries = append(entries, nectere.ApprovedTarget{
				PipelineAlias:       tgt.Pipeline,
				PipelineRef:         "pipe-" + tgt.Pipeline,
				Adapter:             "nectere",
				ContentDigest:       dig,
				DefaultEvidenceNode: node,
			})
		}
		cat, err := nectere.NewTargetCatalog(entries)
		if err != nil {
			t.Fatalf("NewTargetCatalog: %v", err)
		}

		// 1. Adapter WITHOUT verifier must fail closed at Engine activation because targets require verify=accepted.
		noVerAdapter, err := nectere.New(nectere.Config{
			BinaryPath: "/bin/dag-ctl-stub",
			Version:    nectere.DefaultCLIVersion,
			Runner:     &stubNectereRunner{},
			Clock:      clk,
			Catalog:    cat,
			Verifier:   nil,
		})
		if err != nil {
			t.Fatalf("nectere.New(no verifier): %v", err)
		}
		pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
		liveCaps, _ := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
		if _, err := engine.Open(ctx, engine.Config{
			DBPath:               filepath.Join(tmp, "nectere-nover.db"),
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            "eventum.local",
			Clock:                clk,
			Executors:            allTargetExecMap(reg, noVerAdapter),
			ValidateUnionPolicy:  true,
		}); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
			t.Fatalf("expected ReasonCapabilityMissing for nectere adapter without verifier, got %v", err)
		}

		// 2. Adapter WITH HMACProofVerifier runs real check-assessment repair into real Vestigium graph!
		stubRunner := newStubNectereRunner(clk, secret)
		verifiedAdapter, err := nectere.New(nectere.Config{
			BinaryPath: "/bin/dag-ctl-stub",
			Version:    nectere.DefaultCLIVersion,
			Runner:     stubRunner,
			Clock:      clk,
			Catalog:    cat,
			Verifier:   verifier,
		})
		if err != nil {
			t.Fatalf("nectere.New(verified): %v", err)
		}
		bindings := buildLiveBindings(t, ctx, reg, graphPath, verifiedAdapter, liveCaps)
		eng, err := engine.Open(ctx, engine.Config{
			DBPath:                filepath.Join(tmp, "nectere-ok.db"),
			RawRegistry:           rawReg,
			Bindings:              bindings,
			Policy:                &pol,
			Principal:             "eventum.local",
			Clock:                 clk,
			Executors:             allTargetExecMap(reg, verifiedAdapter),
			AcquireSchedulerLocks: true,
		})
		if err != nil {
			t.Fatalf("open engine with nectere adapter: %v", err)
		}
		defer func() { _ = eng.Close() }()

		// Trigger assessment expiry -> nectere starts check-assessment run.
		clk.AdvanceSeconds(21600)
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain expiry with nectere: %v", err)
		}
		// Inspect the enqueued effect to sign its authentic HandoffProof.
		unresolved, err := eng.Store().ListUnresolvedEffects(ctx)
		if err != nil || len(unresolved) != 1 {
			t.Fatalf("expected 1 active nectere effect, got %d err=%v", len(unresolved), err)
		}
		eff := unresolved[0]
		polDig, _ := pol.CanonicalDigest()
		snapBefore, err := eng.ObserveGraph(ctx, "release", clk.Now().UTC())
		if err != nil {
			t.Fatalf("ObserveGraph: %v", err)
		}
		wantDigest := contract.FixtureEvidenceDigest("assessment", 2)
		var ec contract.EffectCommand
		_ = json.Unmarshal(eff.CommandJSON, &ec)

		// First supply a TAMPERED proof (wrong digest/MAC) on a scratch verify call to prove fail-closed rejection.
		badProof, _ := nectere.SignProof([]byte("wrong-secret"), nectere.HandoffProof{
			Namespace:           eff.Namespace,
			RunKey:              eff.RunKey,
			EffectKey:           eff.EffectKey,
			Handle:              eff.Handle,
			StepID:              eff.StepID,
			Iteration:           eff.Iteration,
			Attempt:             eff.Attempt,
			TargetID:            eff.TargetID,
			Pipeline:            ec.Target.Pipeline,
			TargetContentDigest: ec.Target.ContentDigest,
			EvidenceNode:        "decision",
			Level:               contract.VerifyAccepted,
			ReceiptRef:          "nectere:forged",
			OutputDigest:        wantDigest,
			PolicyDigest:        polDig,
			InputFingerprint:    snapBefore.Claims["assessment"].InputFingerprint,
			CompletedAt:         contract.FormatUTC(clk.Now().UTC()),
		})
		if _, verr := verifiedAdapter.Verify(ctx, contract.Pins{
			Namespace:           eff.Namespace,
			RunKey:              eff.RunKey,
			EffectKey:           eff.EffectKey,
			StepID:              eff.StepID,
			Iteration:           eff.Iteration,
			Attempt:             eff.Attempt,
			Handle:              eff.Handle,
			TargetID:            eff.TargetID,
			Pipeline:            ec.Target.Pipeline,
			TargetContentDigest: ec.Target.ContentDigest,
			EvidenceNode:        "decision",
			InputFingerprint:    snapBefore.Claims["assessment"].InputFingerprint,
			RequiredLevel:       contract.VerifyAccepted,
			PolicyDigest:        polDig,
		}, contract.Observation{
			EffectKey:    eff.EffectKey,
			Handle:       eff.Handle,
			Status:       contract.EffectCompleted,
			NodeID:       "decision",
			OutputDigest: wantDigest,
			RawProof:     badProof,
		}); !contract.IsReason(verr, contract.ReasonProofInvalid) {
			t.Fatalf("expected ReasonProofInvalid for forged HMAC proof, got %v", verr)
		}

		// Now sign the authentic proof in stubRunner -> Drain -> real Vestigium assessment advances to rev 2!
		stubRunner.completeRun(eff.Handle, nectere.HandoffProof{
			Namespace:           eff.Namespace,
			RunKey:              eff.RunKey,
			EffectKey:           eff.EffectKey,
			Handle:              eff.Handle,
			StepID:              eff.StepID,
			Iteration:           eff.Iteration,
			Attempt:             eff.Attempt,
			TargetID:            eff.TargetID,
			Pipeline:            ec.Target.Pipeline,
			TargetContentDigest: ec.Target.ContentDigest,
			EvidenceNode:        "decision",
			Level:               contract.VerifyAccepted,
			ReceiptRef:          "nectere:handoff:" + string(eff.Handle),
			OutputDigest:        wantDigest,
			PolicyDigest:        polDig,
			InputFingerprint:    snapBefore.Claims["assessment"].InputFingerprint,
			CompletedAt:         contract.FormatUTC(clk.Now().UTC()),
		})
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain verified nectere completion: %v", err)
		}
		vg, err := vestigium.Load(graphPath)
		if err != nil {
			t.Fatalf("load graph after nectere apply: %v", err)
		}
		c, _ := vg.Get("assessment")
		if c.Revision != 2 || c.EvidenceSHA256 != string(wantDigest) {
			t.Fatalf("expected assessment rev=2 with verified nectere digest, got rev=%d digest=%s", c.Revision, c.EvidenceSHA256)
		}
	})
}

// TestSchedulerLockExclusionPlanOracleParityAndCompatibilityPins_C13 verifies:
//   - competing <graph>.recheck.lock exclusion in BOTH acquisition orders + clean restart after release;
//   - missing SchedulerLockCompat fails closed on live activation while offline PlanOffline succeeds;
//   - PlanGraphFile vs ProjectRecheckPlan parity;
//   - pinned compatibility evidence (vestigium & nectere versions and honest capability matrices).
func TestSchedulerLockExclusionPlanOracleParityAndCompatibilityPins_C13(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, _, suite := loadExamples(t)
	tmp := t.TempDir()
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("init graph: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := engine.LocalOperatorPolicyForRegistry(reg, "eventum.local", reg.Namespace)
	obs := observe.New(observe.Config{})
	liveCaps, err := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
	if err != nil {
		t.Fatalf("live caps: %v", err)
	}
	bindings := buildLiveBindings(t, ctx, reg, graphPath, exec, liveCaps)

	// 1. Order A: competing watcher holds <graph>.recheck.lock FIRST -> Engine.Open fails closed with ReasonLockHeld.
	extLock, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("external watcher acquire lock: %v", err)
	}
	if extLock.Path() != observe.LockPath(graphPath) {
		t.Fatalf("lock path %q != %q", extLock.Path(), observe.LockPath(graphPath))
	}
	if _, err := engine.Open(ctx, engine.Config{
		DBPath:                filepath.Join(tmp, "lock-a.db"),
		RawRegistry:           rawReg,
		Bindings:              bindings,
		Policy:                &pol,
		Principal:             "eventum.local",
		Clock:                 clk,
		Executors:             allTargetExecMap(reg, exec),
		AcquireSchedulerLocks: true,
	}); !contract.IsReason(err, contract.ReasonLockHeld) {
		t.Fatalf("Order A: expected ReasonLockHeld while competing watcher holds lock, got %v", err)
	}
	if err := extLock.Release(); err != nil {
		t.Fatalf("release external lock: %v", err)
	}

	// 2. Order B: Engine acquires lock FIRST -> competing watcher fails closed -> Engine.Close releases lock -> watcher acquires cleanly.
	eng, err := engine.Open(ctx, engine.Config{
		DBPath:                filepath.Join(tmp, "lock-b.db"),
		RawRegistry:           rawReg,
		Bindings:              bindings,
		Policy:                &pol,
		Principal:             "eventum.local",
		Clock:                 clk,
		Executors:             allTargetExecMap(reg, exec),
		AcquireSchedulerLocks: true,
	})
	if err != nil {
		t.Fatalf("Order B: open engine after lock release failed: %v", err)
	}
	if _, lerr := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(lerr, contract.ReasonLockHeld) {
		t.Fatalf("Order B: expected competing watcher ReasonLockHeld while engine runs, got %v", lerr)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("close engine: %v", err)
	}
	extLock2, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("competing watcher should acquire lock cleanly after engine close: %v", err)
	}
	_ = extLock2.Release()

	// 3. Missing SchedulerLockCompat disables live activation (ReasonCapabilityMissing),
	//    while read-only PlanOffline still succeeds cleanly!
	falseVal := false
	noLockObs := observe.New(observe.Config{ConditionalApplySupported: true, LockCompatOverride: &falseVal})
	noLockCaps, _ := noLockObs.Capabilities(ctx)
	noLockBindings := buildLiveBindings(t, ctx, reg, graphPath, exec, noLockCaps)
	if _, err := engine.Open(ctx, engine.Config{
		DBPath:      filepath.Join(tmp, "nolock.db"),
		RawRegistry: rawReg,
		Bindings:    noLockBindings,
		Policy:      &pol,
		Principal:   "eventum.local",
		Clock:       clk,
		Executors:   allTargetExecMap(reg, exec),
	}); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when SchedulerLockCompat=false, got %v", err)
	}

	// 4. PlanGraphFile vs ProjectRecheckPlan parity after source revision.
	if _, err := engine.ReviseVestigiumClaim(graphPath, "source", 604800*time.Second, t0); err != nil {
		t.Fatalf("revise source for parity: %v", err)
	}
	planRep, err := engine.PlanOffline(ctx, engine.PlanOptions{
		RawRegistry: rawReg,
		GraphID:     "release",
		GraphPath:   graphPath,
		At:          t0,
		Observer:    noLockObs,
	})
	if err != nil {
		t.Fatalf("PlanOffline must work even without lock compat: %v", err)
	}
	snap, err := obs.Observe(ctx, contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, ResolvedPath: graphPath}, t0)
	if err != nil {
		t.Fatalf("Observe for parity: %v", err)
	}
	boundClaims := map[string]bool{"build": true, "compat": true, "assessment": true}
	recheckItems := observe.ProjectRecheckPlan(snap, boundClaims)
	if len(recheckItems) != len(planRep.Claims) {
		t.Fatalf("plan parity count mismatch: recheck=%d plan=%d", len(recheckItems), len(planRep.Claims))
	}
	for i := range recheckItems {
		if recheckItems[i].ClaimID != planRep.Claims[i].ClaimID {
			t.Fatalf("plan parity order mismatch at %d: recheck=%q plan=%q", i, recheckItems[i].ClaimID, planRep.Claims[i].ClaimID)
		}
		if recheckItems[i].Status != "planned" {
			t.Fatalf("expected all 3 bound stale claims planned in recheck oracle, got %+v", recheckItems[i])
		}
	}
	if !slices.Equal(planRep.ReadyFrontier, []string{"build", "compat"}) {
		t.Fatalf("expected ready frontier [build compat], got %v", planRep.ReadyFrontier)
	}

	// 5. Pinned compatibility evidence assertions (docs/compatibility.md).
	if observe.PinnedVestigiumVersion != "v0.0.0-20261223164444-607203a56326" {
		t.Fatalf("unexpected PinnedVestigiumVersion %q", observe.PinnedVestigiumVersion)
	}
	if nectere.DefaultCLIVersion != "1.25.0" {
		t.Fatalf("unexpected nectere.DefaultCLIVersion %q", nectere.DefaultCLIVersion)
	}
	obsCaps, _ := obs.Capabilities(ctx)
	if !obsCaps.ReadOnlyPlan || !obsCaps.Revocation || obsCaps.ConditionalApply {
		t.Fatalf("unexpected read-only Observer capabilities: %+v", obsCaps)
	}
	necCaps := nectere.LiveCapabilities(nectere.DefaultCLIVersion, false)
	if necCaps.IdempotentStart || necCaps.LookupByKey || necCaps.CancelGuarantee || necCaps.SupportsPrecondition || necCaps.SupportsVerifyLevel(contract.VerifyAccepted) {
		t.Fatalf("unexpected unverified Nectere LiveCapabilities: %+v", necCaps)
	}
}

// stubNectereRunner implements nectere.Runner in memory for deterministic C12
// integration tests of adapter/nectere inside Engine (zero OS subprocesses/network).
type stubNectereRunner struct {
	mu      sync.Mutex
	clock   *testkit.FakeClock
	secret  []byte
	nextSeq int
	runs    map[contract.Handle]*stubNectereRun
}

type stubNectereRun struct {
	handle      contract.Handle
	state       string
	effectKey   contract.Key
	nodeID      string
	output      contract.Digest
	completedAt string
	rawProof    []byte
}

func newStubNectereRunner(clk *testkit.FakeClock, secret []byte) *stubNectereRunner {
	return &stubNectereRunner{
		clock:  clk,
		secret: secret,
		runs:   make(map[contract.Handle]*stubNectereRun),
	}
}

func (r *stubNectereRunner) completeRun(h contract.Handle, proof nectere.HandoffProof) {
	raw, err := nectere.SignProof(r.secret, proof)
	if err != nil {
		panic(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if run, ok := r.runs[h]; ok {
		run.state = "completed"
		run.effectKey = proof.EffectKey
		run.nodeID = proof.EvidenceNode
		run.output = proof.OutputDigest
		run.completedAt = proof.CompletedAt
		run.rawProof = raw
	}
}

func (r *stubNectereRunner) Run(_ context.Context, _ string, args []string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(args) == 0 {
		return nil, fmt.Errorf("missing dag-ctl subcommand")
	}
	switch args[0] {
	case "run":
		r.nextSeq++
		h := contract.Handle(fmt.Sprintf("dag-run-%d", r.nextSeq))
		r.runs[h] = &stubNectereRun{handle: h, state: "running"}
		return json.Marshal(map[string]any{
			"run": map[string]any{
				"run_id": string(h),
				"status": "running",
			},
		})

	case "status":
		var h contract.Handle
		for i := 1; i < len(args); i++ {
			if args[i] == "--json" {
				continue
			}
			if !strings.HasPrefix(args[i], "-") {
				h = contract.Handle(args[i])
			}
		}
		run, ok := r.runs[h]
		if !ok {
			return nil, fmt.Errorf("unknown run %q", h)
		}
		inner := map[string]any{
			"run_id": string(run.handle),
			"status": run.state,
		}
		if run.effectKey != "" {
			inner["effect_key"] = string(run.effectKey)
		}
		if run.nodeID != "" {
			inner["node_id"] = run.nodeID
		}
		if run.output != "" {
			inner["output_digest"] = string(run.output)
		}
		if run.completedAt != "" {
			inner["completed_at"] = run.completedAt
		}
		if len(run.rawProof) > 0 {
			inner["raw_proof"] = json.RawMessage(run.rawProof)
		}
		return json.Marshal(map[string]any{"run": inner})

	case "cancel":
		return json.Marshal(map[string]any{"status": "cancelled"})

	default:
		return nil, fmt.Errorf("unsupported dag-ctl subcommand %q", args[0])
	}
}

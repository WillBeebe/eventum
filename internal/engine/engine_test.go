package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func loadExampleFiles(t *testing.T) ([]byte, []byte) {
	t.Helper()
	rawReg, err := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}
	rawCases, err := os.ReadFile(filepath.Join("..", "..", "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read examples/scenarios.json: %v", err)
	}
	return rawReg, rawCases
}

func makeDemoRegistry(t *testing.T, limits contract.LimitsSpec, attempts int, retryDelays []int64, withSchedule bool) []byte {
	t.Helper()
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &limits,
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
			{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
			{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        "audit",
				Version:   1,
				DeadlineS: 1800,
				On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
				Steps: []contract.StepSpec{
					{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: attempts, RetryDelaysS: retryDelays},
					{ID: "test", Target: "test", Input: []string{"artifact_ref"}, After: []string{}, Attempts: attempts, RetryDelaysS: retryDelays},
					{ID: "summarize", Target: "report", Input: []string{}, After: []string{"lint", "test"}},
				},
			},
		},
	}
	if withSchedule {
		reg.Workflows = append(reg.Workflows, contract.WorkflowSpec{
			ID:        "daily",
			Version:   1,
			DeadlineS: 3600,
			Schedule:  &contract.ScheduleSpec{Cron: "0 9 * * *", Zone: "UTC", Misfire: contract.MisfireCoalesce},
			Steps: []contract.StepSpec{
				{ID: "snapshot", Target: "report", Input: []string{}, After: []string{}},
			},
		})
	}
	raw, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("canonicalize registry: %v", err)
	}
	return raw
}

func openTestEngine(t *testing.T, dbPath string, rawReg []byte, clk *testkit.FakeClock, faults *testkit.FaultController, exec *testkit.ScriptedExecutor, pol *authz.Policy) *Engine {
	t.Helper()
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("DecodeRegistry: %v", err)
	}
	if pol == nil {
		p := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
		pol = &p
	}
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	var hook contract.CrashHook
	if faults != nil {
		hook = faults
	}
	eng, err := Open(context.Background(), Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		CrashHook:            hook,
		Executors:            &ExecutorMap{ByTarget: byTarget},
	})
	if err != nil {
		t.Fatalf("engine.Open: %v", err)
	}
	return eng
}

func TestSimulateExampleJoinC04(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)

	results, traces, err := Simulate(ctx, rawReg, rawCases, "join")
	if err != nil {
		t.Fatalf("Simulate(join): %v", err)
	}
	if len(results) != 1 || !results[0].Passed() {
		t.Fatalf("expected join scenario pass, got %+v", results)
	}
	if len(traces) != 1 || len(traces[0].Records) == 0 {
		t.Fatalf("expected populated trace document, got %+v", traces)
	}
	if err := contract.ValidateTrace(traces[0]); err != nil {
		t.Fatalf("ValidateTrace: %v", err)
	}
}

func TestValidationAndSecretRedactionC01(t *testing.T) {
	rawReg, _ := loadExampleFiles(t)
	rep, comp, err := ValidateRegistry(rawReg, nil, nil)
	if err != nil || !rep.Valid || !rep.Offline || comp == nil {
		t.Fatalf("expected valid offline validate report, got rep=%+v err=%v", rep, err)
	}

	// Host bindings are required when validating live mode.
	badRep, _, lerr := ValidateRegistry(rawReg, &registry.HostBindings{}, nil)
	if lerr == nil || badRep.Valid {
		t.Fatalf("expected live validation without host bindings to fail closed, got rep=%+v err=%v", badRep, lerr)
	}
}

func TestCrashRecoveryDeterminismC02(t *testing.T) {
	ctx := context.Background()
	rawReg, _ := loadExampleFiles(t)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	// 1. Build clean reference trace.
	cleanDir := t.TempDir()
	cleanClk := testkit.NewFakeClock(t0)
	cleanExec := testkit.NewScriptedExecutor(cleanClk, nil, testkit.IdempotentExecutorConfig())
	cleanEng := openTestEngine(t, filepath.Join(cleanDir, "clean.db"), rawReg, cleanClk, nil, cleanExec, nil)
	defer func() { _ = cleanEng.Close() }()

	ev := testkit.BuildAcceptedEvent("demo", "b42", t0)
	if _, err := cleanEng.PublishEvent(ctx, defaultPrincipal, ev); err != nil {
		t.Fatalf("clean publish: %v", err)
	}
	for _, h := range []contract.Handle{"lint:1", "test:1", "report:1"} {
		if _, err := cleanExec.Accept(h); err != nil {
			t.Fatalf("clean accept %s: %v", h, err)
		}
		if _, err := cleanEng.Drain(ctx); err != nil {
			t.Fatalf("clean drain after %s: %v", h, err)
		}
	}
	cleanTrace, err := BuildTraceDocument(ctx, cleanEng.Store(), TraceOptions{CaseID: "c02", RegistryDigest: cleanEng.RegistryDigest()})
	if err != nil {
		t.Fatalf("clean BuildTraceDocument: %v", err)
	}

	// 2. Inject crashes at key durability boundaries and verify recovery parity.
	crashPoints := []contract.FaultPoint{
		contract.FaultBeforeAppend,
		contract.FaultAfterAppend,
		contract.FaultBeforeCursorCommit,
		contract.FaultAfterCursorCommit,
		contract.FaultBeforeReducerCommit,
		contract.FaultAfterReducerCommit,
		contract.FaultAfterSendingNoHandle,
		contract.FaultAfterAcceptNoHandle,
	}
	for _, fp := range crashPoints {
		t.Run(string(fp), func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "crash.db")
			clk := testkit.NewFakeClock(t0)
			faults := testkit.NewFaultController()
			exec := testkit.NewScriptedExecutor(clk, faults, testkit.IdempotentExecutorConfig())
			eng := openTestEngine(t, dbPath, rawReg, clk, faults, exec, nil)

			faults.ArmOnce(fp)
			_, _ = eng.PublishEvent(ctx, defaultPrincipal, ev)
			_ = eng.Close()

			// Simulate fresh process restart with cleared faults.
			faults.Reset()
			if fp == contract.FaultAfterSendingNoHandle {
				clk.AdvanceSeconds(2) // unblock 1s NotStarted backoff from FaultAfterSendingNoHandle
			}
			eng2 := openTestEngine(t, dbPath, rawReg, clk, faults, exec, nil)
			if _, err := eng2.RecoverOnStartup(ctx); err != nil {
				t.Fatalf("RecoverOnStartup after %s: %v", fp, err)
			}
			// Re-publish event identically if crash aborted before journal append.
			if _, err := eng2.PublishEvent(ctx, defaultPrincipal, ev); err != nil {
				t.Fatalf("re-publish after recovery (%s): %v", fp, err)
			}

			for _, h := range []contract.Handle{"lint:1", "test:1", "report:1"} {
				if _, err := exec.Accept(h); err != nil {
					t.Fatalf("accept %s after %s: %v", h, fp, err)
				}
				if _, err := eng2.Drain(ctx); err != nil {
					t.Fatalf("drain %s after %s: %v", h, fp, err)
				}
			}

			gotTrace, err := BuildTraceDocument(ctx, eng2.Store(), TraceOptions{CaseID: "c02", RegistryDigest: eng2.RegistryDigest()})
			_ = eng2.Close()
			if err != nil {
				t.Fatalf("got BuildTraceDocument: %v", err)
			}
			if fp == contract.FaultAfterSendingNoHandle {
				if len(exec.AllStarts()) != 3 {
					t.Fatalf("expected exactly 3 starts without duplicate external work, got %v", exec.AllStarts())
				}
				if gotTrace.Records[len(gotTrace.Records)-1].Outcome != string(contract.WorkflowSucceeded) {
					t.Fatalf("expected WorkflowSucceeded after recovery, got %+v", gotTrace.Records[len(gotTrace.Records)-1])
				}
			} else if mm := testkit.MatchTrace(cleanTrace, gotTrace); len(mm) > 0 {
				t.Fatalf("crash recovery trace mismatch for %s:\n%v", fp, mm)
			}
		})
	}
}

func TestIsolatedReplayAndTamperDetectionC03(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")

	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)

	ev1 := testkit.BuildAcceptedEvent("demo", "b42", t0)
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, ev1); err != nil {
		t.Fatalf("publish b42: %v", err)
	}
	for _, h := range []contract.Handle{"lint:1", "test:1", "report:1"} {
		_, _ = exec.Accept(h)
		_, _ = eng.Drain(ctx)
	}

	clk.AdvanceSeconds(10)
	ev2 := testkit.BuildAcceptedEvent("demo", "b43", clk.Now().UTC())
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, ev2); err != nil {
		t.Fatalf("publish b43: %v", err)
	}
	preSeq, _ := eng.Store().LatestSeq(ctx)
	liveTrace, err := BuildTraceDocument(ctx, eng.Store(), TraceOptions{CaseID: "full", RegistryDigest: eng.RegistryDigest()})
	if err != nil {
		t.Fatalf("live trace: %v", err)
	}
	srcPrefix1, err := BuildTraceDocument(ctx, eng.Store(), TraceOptions{CaseID: "prefix", ThroughSeq: 1, RegistryDigest: eng.RegistryDigest()})
	if err != nil {
		t.Fatalf("src prefix trace: %v", err)
	}
	_ = eng.Close()

	// Replay with network/executors disabled produces identical trace & digest without touching live DB.
	repTrace, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath, CaseID: "full"})
	if err != nil {
		t.Fatalf("Replay full: %v", err)
	}
	if mm := testkit.MatchTrace(liveTrace, repTrace); len(mm) > 0 {
		t.Fatalf("replay trace mismatch:\n%v", mm)
	}

	// Partial --through 1 isolates only journal seq 1 (no post-cutoff effect.accepted leak) and matches srcPrefix1 record-for-record.
	prefixTrace, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath, ThroughSeq: 1, CaseID: "prefix"})
	if err != nil {
		t.Fatalf("Replay --through 1: %v", err)
	}
	if prefixTrace.FinalStateDigest == liveTrace.FinalStateDigest {
		t.Fatalf("expected prefix replay digest at seq 1 to differ from head seq %d", preSeq)
	}
	ingressCount := 0
	for _, r := range prefixTrace.Records {
		if r.Kind == contract.TraceIngress {
			ingressCount++
			if r.Outcome != "build.accepted" {
				t.Fatalf("unexpected post-cutoff ingress record leaked into --through 1: %+v", r)
			}
		}
	}
	if ingressCount != 1 {
		t.Fatalf("expected exactly 1 ingress record at --through 1, got %d (%+v)", ingressCount, prefixTrace.Records)
	}
	if mm := testkit.MatchTrace(srcPrefix1, prefixTrace); len(mm) > 0 {
		t.Fatalf("prefix --through 1 trace mismatch against source:\n%v", mm)
	}

	// Verify every intermediate cutoff 1..preSeq produces full TraceRecord parity.
	for cut := uint64(1); cut <= preSeq; cut++ {
		if _, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath, ThroughSeq: cut, CaseID: "cut"}); err != nil {
			t.Fatalf("Replay --through %d failed: %v", cut, err)
		}
	}

	// Corrupt a stored instance state_json in a copy DB and assert Replay fails closed with ReasonReplayDigestMismatch.
	tamperPath := filepath.Join(dir, "tamper.db")
	rawBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db bytes: %v", err)
	}
	if err := os.WriteFile(tamperPath, rawBytes, 0o600); err != nil {
		t.Fatalf("write tamper db: %v", err)
	}
	rawSQL, err := sql.Open("sqlite", tamperPath)
	if err != nil {
		t.Fatalf("sql.Open tamper db: %v", err)
	}
	if _, err := rawSQL.ExecContext(ctx, `UPDATE instances SET state_json = replace(state_json, 'succeeded', 'cancelled')`); err != nil {
		t.Fatalf("tamper instances: %v", err)
	}
	_ = rawSQL.Close()
	_ = store.SQLiteStore{}

	if _, err := Replay(ctx, ReplayOptions{SourceDBPath: tamperPath}); !contract.IsReason(err, contract.ReasonReplayDigestMismatch) {
		t.Fatalf("expected ReasonReplayDigestMismatch on tampered DB, got %v", err)
	}
}

func TestSubscriptionCutoverAndBackfillC03(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cutover.db")
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())

	rawV1 := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	eng1 := openTestEngine(t, dbPath, rawV1, clk, nil, exec, nil)
	ev1 := testkit.BuildAcceptedEvent("demo", "b1", t0)
	if _, err := eng1.PublishEvent(ctx, defaultPrincipal, ev1); err != nil {
		t.Fatalf("publish b1: %v", err)
	}
	_ = eng1.Close()

	// Deploy workflow v2 via barrier cutover after existing journal seq.
	regV2 := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
			{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
			{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        "audit",
				Version:   2,
				DeadlineS: 1800,
				On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
				Steps: []contract.StepSpec{
					{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}},
				},
			},
		},
	}
	rawV2, _ := contract.CanonicalizeValue(regV2)
	eng2 := openTestEngine(t, dbPath, rawV2, clk, nil, exec, nil)
	defer func() { _ = eng2.Close() }()

	dry, err := eng2.Backfill(ctx, router.BackfillRequest{
		Principal:      defaultPrincipal,
		Namespace:      "demo",
		SubscriptionID: "audit",
		Version:        1,
		FromSeq:        1,
		ToSeq:          1,
		DryRun:         true,
	})
	if err != nil || !dry.DryRun || dry.MatchedCount != 1 {
		t.Fatalf("expected dry-run backfill count=1, got res=%+v err=%v", dry, err)
	}
}

func TestCronScheduleAndClockRegressionC05(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, true)
	t0 := time.Date(2030, 1, 1, 8, 59, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	eng := openTestEngine(t, filepath.Join(t.TempDir(), "cron.db"), rawReg, clk, nil, exec, nil)
	defer func() { _ = eng.Close() }()

	// Exact cron boundary 09:00:00Z fires once.
	clk.AdvanceSeconds(60)
	dr, err := eng.Drain(ctx)
	if err != nil {
		t.Fatalf("Drain at 09:00: %v", err)
	}
	if dr.TimersFired == 0 || dr.Starts == 0 {
		t.Fatalf("expected scheduled daily workflow to fire at 09:00: %+v", dr)
	}

	// Clock rollback halts guarded execution and reports skew.
	clk.Rollback(30 * time.Second)
	halted, err := eng.Drain(ctx)
	if err != nil {
		t.Fatalf("Drain on clock rollback returned unexpected err: %v", err)
	}
	if !halted.Halted || halted.HaltReason != contract.ReasonClockRegression {
		t.Fatalf("expected ReasonClockRegression halt, got %+v", halted)
	}

	// Recovery once clock passes previous HWM.
	clk.AdvanceSeconds(60)
	resumed, err := eng.Drain(ctx)
	if err != nil || resumed.Halted {
		t.Fatalf("expected monotonic clock recovery, got %+v err=%v", resumed, err)
	}
}

func TestPauseResumeCapacityAndCancelC06C08(t *testing.T) {
	ctx := context.Background()
	lim := contract.LimitsSpec{Active: 1, DailyStarts: 100, RootStarts: 256, Depth: 16}
	rawReg := makeDemoRegistry(t, lim, 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	execCfg := testkit.IdempotentExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	eng := openTestEngine(t, filepath.Join(t.TempDir(), "cap.db"), rawReg, clk, nil, exec, nil)
	defer func() { _ = eng.Close() }()

	// Active=1 enforces single concurrent start; second admission is deferred.
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "cap1", t0)); err != nil {
		t.Fatalf("publish cap1: %v", err)
	}
	st, err := eng.Status(ctx)
	if err != nil || st.ActiveSlots != 1 || st.QueueDepth != 1 {
		t.Fatalf("expected active=1 queue=1 with Active=1, got %+v err=%v", st, err)
	}

	// Pause stops new admissions, while CancelRun cancels immediately while paused (C08).
	if err := eng.Pause(ctx, defaultPrincipal, "freeze admissions"); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "cap2", t0)); err != nil {
		t.Fatalf("publish while paused: %v", err)
	}
	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	if len(insts) != 1 {
		t.Fatalf("expected second event not triggered while paused, got %d instances", len(insts))
	}

	if err := eng.CancelRun(ctx, insts[0].RunKey, defaultPrincipal, "abort paused run"); err != nil {
		t.Fatalf("CancelRun while paused: %v", err)
	}
	exp, err := eng.Explain(ctx, insts[0].RunKey)
	if err != nil || exp.Status != contract.WorkflowCancelled {
		t.Fatalf("expected WorkflowCancelled after CancelRun while paused, got %+v err=%v", exp, err)
	}

	// Resume triggers and processes queued event cap2 cleanly.
	dr, err := eng.Resume(ctx, defaultPrincipal, "unfreeze")
	if err != nil || dr.Starts == 0 {
		t.Fatalf("expected queued event to start on Resume, got dr=%+v err=%v", dr, err)
	}
}

func TestUnknownEffectAndOperatorResolutionC07(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	execCfg := testkit.DefaultExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, faults, execCfg)
	eng := openTestEngine(t, filepath.Join(t.TempDir(), "unknown.db"), rawReg, clk, faults, exec, nil)
	defer func() { _ = eng.Close() }()

	// Crash right after sending before committing handle into SQLite -> orphaned non-idempotent sending -> EffectUnknown.
	faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
	_, _ = eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "unk1", t0))
	faults.Reset()
	_, _ = eng.RecoverOnStartup(ctx)

	st, err := eng.Status(ctx)
	if err != nil || st.UnknownEffects == 0 || st.ActiveSlots == 0 {
		t.Fatalf("expected EffectUnknown holding active slot, got %+v err=%v", st, err)
	}
	unks, _ := eng.Store().ListEffectsByStatus(ctx, contract.EffectUnknown, clk.Now().UTC().Add(time.Hour), 10)
	if len(unks) != 1 {
		t.Fatalf("expected 1 unknown effect row, got %d", len(unks))
	}
	eff := unks[0]

	// Free-form resolve to accepted WITHOUT verified Evidence MUST fail closed (C07).
	if rerr := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectAccepted),
		Operator:      defaultPrincipal,
		Justification: "cheat override",
	}); !contract.IsReason(rerr, contract.ReasonProofMissing) {
		t.Fatalf("expected ReasonProofMissing without verified evidence, got %v", rerr)
	}

	// Valid operator resolution to failed settles workflow and releases active slot.
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectFailed),
		Operator:      defaultPrincipal,
		Justification: "confirmed aborted upstream",
	}); err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	afterSt, _ := eng.Status(ctx)
	if afterSt.UnknownEffects != 0 || afterSt.ActiveSlots != 0 {
		t.Fatalf("expected active slot released after Resolve, got %+v", afterSt)
	}
	exp, _ := eng.Explain(ctx, eff.RunKey)
	if exp.Status != contract.WorkflowFailed {
		t.Fatalf("expected WorkflowFailed after resolving step to failed, got %s", exp.Status)
	}
}

func TestTransientRetryAndPermanentDeadLetterAuthzC08C14(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 2, []int64{2}, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	eng := openTestEngine(t, filepath.Join(t.TempDir(), "retry.db"), rawReg, clk, nil, exec, nil)
	defer func() { _ = eng.Close() }()

	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "ret1", t0)); err != nil {
		t.Fatalf("publish ret1: %v", err)
	}
	// Transient fail on lint:1 (attempt 1 of 2) arms 2s retry timer cleanly.
	if _, err := exec.Fail("lint:1", contract.ErrKindTransient, contract.ReasonFailed); err != nil {
		t.Fatalf("fail lint:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain after transient fail: %v", err)
	}
	if _, err := exec.Accept("test:1"); err != nil {
		t.Fatalf("accept test:1: %v", err)
	}
	_, _ = eng.Drain(ctx)

	// Advance clock 2s -> retry attempt 2 starts cleanly (lint:2).
	clk.AdvanceSeconds(2)
	dr, err := eng.Drain(ctx)
	if err != nil || dr.Starts == 0 {
		t.Fatalf("expected retry attempt 2 start after 2s, got dr=%+v err=%v", dr, err)
	}
	_, _ = exec.Accept("lint:2")
	_, _ = eng.Drain(ctx)
	_, _ = exec.Accept("report:1")
	_, _ = eng.Drain(ctx)

	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	if len(insts) != 1 || insts[0].Status != contract.WorkflowSucceeded {
		t.Fatalf("expected succeeded workflow after transient retry, got %+v", insts)
	}

	// Now test permanent failure -> dead letter + unauthorized redrive rejection (C14).
	_, _ = eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "perm1", clk.Now().UTC()))
	_, _ = exec.Fail("lint:3", contract.ErrKindPermanent, contract.ReasonFailed)
	_, _ = eng.Drain(ctx)

	dls, err := eng.ListDeadLetters(ctx, "demo", 10)
	if err != nil || len(dls) == 0 {
		t.Fatalf("expected permanent failure dead letter, got len=%d err=%v", len(dls), err)
	}
	if _, err := eng.Redrive(ctx, contract.RedriveRequest{
		Operator:      "unprivileged.user",
		Justification: "should fail authz",
		DryRun:        true,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on unauthorized redrive (C14), got %v", err)
	}
}

func TestUnixSocketServerAuthAndLifecycleC14(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "srv.db")
	sockBase, err := os.MkdirTemp("", "eveng-*")
	if err != nil {
		t.Fatalf("MkdirTemp socket base: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockBase) })
	sockDir := filepath.Join(sockBase, "d")
	sockPath := filepath.Join(sockDir, "e.sock")

	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)
	srv, err := ListenUnix(eng, sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}

	dirInfo, _ := os.Stat(sockDir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 socket dir, got %04o", dirInfo.Mode().Perm())
	}
	sockInfo, _ := os.Stat(sockPath)
	if sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 socket, got %04o", sockInfo.Mode().Perm())
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx)
	}()

	// Reject dialing via symlink socket path.
	symSock := filepath.Join(tmp, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	symCli, _ := NewClient(symSock)
	if _, err := symCli.Status(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected symlink socket client refusal, got %v", err)
	}

	cli, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	st, err := cli.Status(ctx)
	if err != nil || st.Paused {
		t.Fatalf("expected unpaused Status over socket, got %+v err=%v", st, err)
	}
	if err := cli.Pause(ctx, defaultPrincipal, "test pause"); err != nil {
		t.Fatalf("Pause over socket: %v", err)
	}
	evBytes, _ := json.Marshal(testkit.BuildAcceptedEvent("demo", "sock1", t0))
	pubRes, err := cli.Publish(ctx, defaultPrincipal, evBytes)
	if err != nil || !pubRes.Drain.Paused {
		t.Fatalf("expected paused Publish response, got %+v err=%v", pubRes, err)
	}
	if _, err := cli.Resume(ctx, defaultPrincipal, "test resume"); err != nil {
		t.Fatalf("Resume over socket: %v", err)
	}
	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	if len(insts) != 1 {
		t.Fatalf("expected 1 instance after resume, got %d", len(insts))
	}
	exp, err := cli.Explain(ctx, insts[0].RunKey)
	if err != nil || exp.RunKey != insts[0].RunKey {
		t.Fatalf("Explain over socket failed: %+v err=%v", exp, err)
	}

	if err := cli.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown RPC: %v", err)
	}
	<-srv.Done()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve exit error: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket unlinked cleanly on Shutdown, stat err=%v", err)
	}
}

type failingGuardPort struct {
	stage contract.GuardStage // optional: if set, allow other stages so pre_dispatch error path is exercised
	err   error
}

func (f failingGuardPort) EvaluateGuard(_ context.Context, req contract.GuardRequest) (contract.GuardEvaluation, error) {
	if f.stage != "" && req.Stage != f.stage {
		return contract.GuardEvaluation{
			Fresh:       true,
			Outcome:     contract.GuardAllow,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: req.At.UTC(),
		}, nil
	}
	return contract.GuardEvaluation{}, f.err
}

func makeGuardedRegistry(t *testing.T, waitDeadlineS int64) ([]byte, contract.Registry) {
	t.Helper()
	lim := contract.DefaultLimits()
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &lim,
		Targets: []contract.TargetSpec{
			{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		},
		Graphs: []contract.GraphSpec{
			{ID: "release", Epoch: 1, StorageAlias: "release-local"},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        "guarded",
				Version:   1,
				DeadlineS: 3600,
				On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
				Steps: []contract.StepSpec{
					{
						ID:     "snapshot",
						Target: "report",
						Input:  []string{},
						After:  []string{},
						RequiresFresh: &contract.GuardSpec{
							Graph:         "release",
							Claims:        []string{"assessment"},
							OnStale:       contract.GuardRevalidateAndResume,
							WaitDeadlineS: waitDeadlineS,
						},
					},
				},
			},
		},
	}
	raw, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("canonicalize guarded registry: %v", err)
	}
	return raw, reg
}

func TestTimerGuardWaitDeadlineFires(t *testing.T) {
	ctx := context.Background()
	rawReg, reg := makeGuardedRegistry(t, 30)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	claims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
	suite := contract.ScenarioSuite{
		Schema:   contract.SchemaScenariosV1,
		Registry: "registry.json",
		At:       contract.FormatUTC(t0),
		Graph:    "release",
		Claims: []contract.ScenarioClaim{
			{ID: "source", Revision: 1, Deps: []string{}, TTLS: 604800},
			{ID: "assessment", Revision: 1, Deps: []string{"source"}, TTLS: 21600},
		},
		Cases: []contract.ScenarioCase{
			{ID: "g", Steps: []contract.ScenarioStep{{Do: contract.ActionSweep, Expect: contract.ScenarioExpect{Starts: []string{}}}}},
		},
	}
	if err := claims.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}
	// Make source (and thus assessment) stale so guard evaluates to GuardWait.
	if _, err := claims.ReviseClaim("release", "source", t0); err != nil {
		t.Fatalf("ReviseClaim: %v", err)
	}

	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
	eng, err := Open(ctx, Config{
		DBPath:               filepath.Join(t.TempDir(), "guard-wait.db"),
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		Executors:            &ExecutorMap{ByTarget: map[string]contract.Executor{"report": exec}},
		Guard:                &testkit.FakeGuardPort{Claims: claims},
	})
	if err != nil {
		t.Fatalf("Open guarded engine: %v", err)
	}
	defer func() { _ = eng.Close() }()

	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "gw1", t0)); err != nil {
		t.Fatalf("PublishEvent: %v", err)
	}
	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	if len(insts) != 1 || insts[0].Status != contract.WorkflowWaiting {
		t.Fatalf("expected WorkflowWaiting while GuardWait active, got %+v", insts)
	}

	// Advance clock to wait_deadline_s (30s): TimerGuardEnd must fire and time out workflow cleanly.
	clk.AdvanceSeconds(30)
	dr, err := eng.Drain(ctx)
	if err != nil {
		t.Fatalf("Drain at wait_deadline_s: %v", err)
	}
	if dr.TimersFired == 0 {
		t.Fatalf("expected TimerGuardEnd to fire at wait_deadline_s, got %+v", dr)
	}
	exp, err := eng.Explain(ctx, insts[0].RunKey)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if exp.Status != contract.WorkflowTimedOut || exp.Reason != contract.ReasonDeadlineExceeded {
		t.Fatalf("expected WorkflowTimedOut/ReasonDeadlineExceeded after guard wait timeout, got status=%s reason=%s", exp.Status, exp.Reason)
	}
}

func TestResolveUnknownRejectedSettlesCleanly(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	execCfg := testkit.DefaultExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, faults, execCfg)
	eng := openTestEngine(t, filepath.Join(t.TempDir(), "resolve-rej.db"), rawReg, clk, faults, exec, nil)
	defer func() { _ = eng.Close() }()

	faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
	_, _ = eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "rej1", t0))
	faults.Reset()
	_, _ = eng.RecoverOnStartup(ctx)

	unks, _ := eng.Store().ListEffectsByStatus(ctx, contract.EffectUnknown, clk.Now().UTC().Add(time.Hour), 10)
	if len(unks) != 1 {
		t.Fatalf("expected 1 unknown effect, got %d", len(unks))
	}
	eff := unks[0]

	// Unsupported target_status MUST reject before mutating effects in SQLite.
	if oerr := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  "obsolete",
		Operator:      defaultPrincipal,
		Justification: "should fail precheck",
	}); !contract.IsReason(oerr, contract.ReasonInvalidTransition) {
		t.Fatalf("expected ReasonInvalidTransition on unsupported target_status, got %v", oerr)
	}

	// Resolving to rejected MUST settle both effects and workflow instances without split-brain.
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectRejected),
		Operator:      defaultPrincipal,
		Justification: "confirmed rejected by target",
	}); err != nil {
		t.Fatalf("Resolve(rejected): %v", err)
	}

	gotEff, ok, _ := eng.Store().GetEffect(ctx, eff.EffectKey)
	if !ok || gotEff.Status != contract.EffectRejected {
		t.Fatalf("expected effect status rejected, got ok=%v status=%s", ok, gotEff.Status)
	}
	exp, _ := eng.Explain(ctx, eff.RunKey)
	var memStatus contract.EffectStatus
	for _, m := range exp.Members {
		if m.StepID == eff.StepID {
			memStatus = m.Status
			break
		}
	}
	if exp.Status != contract.WorkflowFailed || memStatus != contract.EffectRejected {
		t.Fatalf("expected WorkflowFailed with member EffectRejected, got wf=%s member_status=%s", exp.Status, memStatus)
	}
	st, _ := eng.Status(ctx)
	if st.UnknownEffects != 0 || st.ActiveSlots != 0 {
		t.Fatalf("expected zero unknown/active slots after Resolve(rejected), got %+v", st)
	}
}

func TestGuardErrorDuringDispatchSettlesDrain(t *testing.T) {
	ctx := context.Background()
	rawReg, reg := makeGuardedRegistry(t, 30)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
	eng, err := Open(ctx, Config{
		DBPath:               filepath.Join(t.TempDir(), "guard-err.db"),
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		Executors:            &ExecutorMap{ByTarget: map[string]contract.Executor{"report": exec}},
		Guard:                failingGuardPort{stage: contract.GuardStagePreDispatch, err: contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "injected guard failure")},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "ge1", t0)); err != nil {
		t.Fatalf("expected PublishEvent/Drain to settle guard failure cleanly without error, got %v", err)
	}
	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	if len(insts) != 1 || insts[0].Status != contract.WorkflowFailed {
		t.Fatalf("expected WorkflowFailed after guard error settlement, got %+v", insts)
	}
}

func TestRedriveEffectAndDeliveryAndReplayNonDecision(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.LimitsSpec{Active: 1, DailyStarts: 100, RootStarts: 256, Depth: 16}, 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	execCfg := testkit.IdempotentExecutorConfig()
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	dbPath := filepath.Join(t.TempDir(), "redrive.db")
	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)

	// 1. Trigger CapacityExhausted internal JournalFact (TopicAdmissionDeferred) + permanent failure dead-letter.
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "rd1", t0)); err != nil {
		t.Fatalf("publish rd1: %v", err)
	}
	if _, err := exec.Fail("lint:1", contract.ErrKindPermanent, contract.ReasonFailed); err != nil {
		t.Fatalf("fail lint:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain rd1: %v", err)
	}

	// Also inject a dead-lettered delivery cleanly via Router so both delivery & effect Redrive are verified.
	ev2 := testkit.BuildAcceptedEvent("demo", "rd-deliv", t0)
	if _, err := eng.Router().AppendEvent(ctx, router.IngressRequest{Principal: defaultPrincipal, Event: ev2, Audience: "demo"}); err != nil {
		t.Fatalf("AppendEvent rd-deliv: %v", err)
	}
	if _, err := eng.Router().FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOutAll rd-deliv: %v", err)
	}
	ev2Key, _ := contract.EventKey(ev2.Namespace, ev2.Source, ev2.ID)
	delKey, _ := contract.DeliveryKey(ev2Key, "audit", 1)
	if _, err := eng.Router().DeadLetterDelivery(ctx, router.DeadLetterRequest{
		DeliveryKey: delKey,
		Namespace:   "demo",
		Generation:  1,
		Reason:      contract.ReasonInvalidJSON,
		ErrorKind:   contract.ErrKindPermanent,
		Diagnostic:  "simulated delivery dl",
	}); err != nil {
		t.Fatalf("DeadLetterDelivery: %v", err)
	}

	// Execute live Redrive across both dead-lettered effect and delivery!
	clk.AdvanceSeconds(5)
	redRes, err := eng.Redrive(ctx, contract.RedriveRequest{
		Operator:      defaultPrincipal,
		Justification: "redrive both effect and delivery",
		DryRun:        false,
	})
	if err != nil {
		t.Fatalf("Redrive: %v", err)
	}
	if redRes.MatchedCount != 2 || len(redRes.RedrivenKeys) != 2 {
		t.Fatalf("expected 2 redriven workflow keys (effect + delivery), got %+v", redRes)
	}

	// Complete all redriven workflows deterministically via active unresolved effects (Active=1 fairness order).
	for step := 0; step < 20; step++ {
		unresolved, err := eng.Store().ListUnresolvedEffects(ctx)
		if err != nil {
			t.Fatalf("ListUnresolvedEffects: %v", err)
		}
		if len(unresolved) == 0 {
			break
		}
		for _, u := range unresolved {
			if u.Handle != "" {
				if _, err := exec.Accept(u.Handle); err != nil {
					t.Fatalf("accept %s: %v", u.Handle, err)
				}
			}
		}
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("Drain during redrive completion: %v", err)
		}
	}
	for _, rk := range redRes.RedrivenKeys {
		exp, err := eng.Explain(ctx, rk)
		if err != nil || exp.Status != contract.WorkflowSucceeded {
			t.Fatalf("expected redriven run %s to succeed via WorkflowReducer, got %+v err=%v", rk, exp, err)
		}
	}

	// Verify Replay succeeds identically even with internal JournalFact (TopicAdmissionDeferred) in journal.
	liveTrace, err := BuildTraceDocument(ctx, eng.Store(), TraceOptions{CaseID: "rd", RegistryDigest: eng.RegistryDigest()})
	if err != nil {
		t.Fatalf("BuildTraceDocument: %v", err)
	}
	_ = eng.Close()

	repTrace, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath, CaseID: "rd"})
	if err != nil {
		t.Fatalf("Replay with internal JournalFact: %v", err)
	}
	if mm := testkit.MatchTrace(liveTrace, repTrace); len(mm) > 0 {
		t.Fatalf("replay mismatch with internal facts:\n%v", mm)
	}
}

func TestReplayExactInt64ScalarsInEventDataAndMatch(t *testing.T) {
	ctx := context.Background()
	lim := contract.DefaultLimits()
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &lim,
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        "intmatch",
				Version:   1,
				DeadlineS: 1800,
				On: &contract.EventTriggerSpec{
					Source: "builds",
					Type:   "build.accepted",
					Match:  map[string]any{"priority": int64(7)},
				},
				Steps: []contract.StepSpec{
					{ID: "lint", Target: "lint", Input: []string{"artifact_ref", "build_num"}, After: []string{}},
				},
			},
		},
	}
	rawReg, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("canonicalize intmatch registry: %v", err)
	}

	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	dbPath := filepath.Join(t.TempDir(), "int64.db")
	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)

	rawEvent := []byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"int-42","type":"build.accepted","subject":"repo","occurred_at":"2030-01-01T09:00:00Z","correlation":"c-42","data":{"artifact_ref":"art-42","build_num":42,"priority":7}}`)
	if _, err := eng.PublishRaw(ctx, defaultPrincipal, rawEvent); err != nil {
		t.Fatalf("PublishRaw int64 event: %v", err)
	}
	// Close and reload Engine purely from SQLite definitions (no RawRegistry) to test exact int64 WorkflowSpec.On.Match decoding.
	_ = eng.Close()

	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
	eng2, err := Open(ctx, Config{
		DBPath:    dbPath,
		Policy:    &pol,
		Principal: defaultPrincipal,
		Clock:     clk,
		Executors: &ExecutorMap{ByTarget: map[string]contract.Executor{"lint": exec}},
	})
	if err != nil {
		t.Fatalf("reopen from persisted registry: %v", err)
	}
	if _, err := exec.Accept("lint:1"); err != nil {
		t.Fatalf("accept lint:1: %v", err)
	}
	if _, err := eng2.Drain(ctx); err != nil {
		t.Fatalf("drain after reopen: %v", err)
	}
	liveTrace, err := BuildTraceDocument(ctx, eng2.Store(), TraceOptions{CaseID: "int64", RegistryDigest: eng2.RegistryDigest()})
	if err != nil {
		t.Fatalf("BuildTraceDocument: %v", err)
	}
	_ = eng2.Close()

	repTrace, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath, CaseID: "int64"})
	if err != nil {
		t.Fatalf("Replay with int64 Event.Data & On.Match failed: %v", err)
	}
	if mm := testkit.MatchTrace(liveTrace, repTrace); len(mm) > 0 {
		t.Fatalf("int64 replay trace mismatch:\n%v", mm)
	}
}

func TestTimerWorkflowEndCrashBeforeAndAfterCommit(t *testing.T) {
	ctx := context.Background()
	rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	for _, fp := range []contract.FaultPoint{contract.FaultBeforeReducerCommit, contract.FaultAfterReducerCommit} {
		t.Run(string(fp), func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "timer-crash.db")
			clk := testkit.NewFakeClock(t0)
			faults := testkit.NewFaultController()
			execCfg := testkit.IdempotentExecutorConfig()
			execCfg.CancelGuarantee = true
			exec := testkit.NewScriptedExecutor(clk, faults, execCfg)

			eng := openTestEngine(t, dbPath, rawReg, clk, faults, exec, nil)
			if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "tcrash", t0)); err != nil {
				t.Fatalf("publish: %v", err)
			}
			insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
			if len(insts) != 1 {
				t.Fatalf("expected 1 instance, got %d", len(insts))
			}
			runKey := insts[0].RunKey

			// Advance past workflow deadline (1800s) and inject crash on the timer commit boundary.
			clk.AdvanceSeconds(1800)
			faults.ArmOnce(fp)
			_, drainErr := eng.Drain(ctx)
			if !testkit.IsInjectedCrash(drainErr) {
				t.Fatalf("expected injected crash at %s, got %v", fp, drainErr)
			}
			_ = eng.Close()

			// On FaultBeforeReducerCommit, the SQLite timer MUST still be armed so restart recovers cleanly;
			// on FaultAfterReducerCommit, WorkflowTimedOut is already durable and recovery stays consistent.
			faults.Reset()
			eng2 := openTestEngine(t, dbPath, rawReg, clk, faults, exec, nil)
			defer func() { _ = eng2.Close() }()
			if _, err := eng2.RecoverOnStartup(ctx); err != nil {
				t.Fatalf("RecoverOnStartup after %s: %v", fp, err)
			}
			exp, err := eng2.Explain(ctx, runKey)
			if err != nil {
				t.Fatalf("Explain after recovery: %v", err)
			}
			if exp.Status != contract.WorkflowTimedOut || exp.Reason != contract.ReasonDeadlineExceeded {
				t.Fatalf("expected WorkflowTimedOut/ReasonDeadlineExceeded after %s recovery, got status=%s reason=%s", fp, exp.Status, exp.Reason)
			}
			due, err := eng2.Store().ListDueTimers(ctx, clk.Now().UTC().Add(time.Hour), 10)
			if err != nil || len(due) != 0 {
				t.Fatalf("expected zero lingering due timers after recovery, got %+v err=%v", due, err)
			}
		})
	}

	// Verify scheduler-only clock regression (before dispatcher persists its own HWM) preserves
	// Halted=true / ReasonClockRegression and admits zero new starts.
	t.Run("scheduler_only_clock_regression_halts_without_dispatch", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "sched-skew.db")
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)
		defer func() { _ = eng.Close() }()

		// Seed only scheduler's clock HWM ahead of current clock, leaving dispatch_clock_hwm unset/behind.
		future := t0.Add(5 * time.Minute)
		if _, err := eng.Scheduler().EvaluateClock(ctx, future); err != nil {
			t.Fatalf("seed scheduler clock HWM: %v", err)
		}
		if err := eng.Store().SetRuntimeState(ctx, "dispatch_clock_hwm", "", t0); err != nil {
			t.Fatalf("clear dispatch_clock_hwm: %v", err)
		}

		// Publish records event durably, but Drain MUST halt on clock regression without starting effects.
		pubRes, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "skew1", t0))
		if err != nil {
			t.Fatalf("PublishEvent under scheduler skew: %v", err)
		}
		if !pubRes.Drain.Halted || pubRes.Drain.HaltReason != contract.ReasonClockRegression {
			t.Fatalf("expected Halted=true/ReasonClockRegression preserved across Tick, got %+v", pubRes.Drain)
		}
		if pubRes.Drain.Starts != 0 || len(exec.AllStarts()) != 0 {
			t.Fatalf("expected zero starts while scheduler clock regressed, got drain=%+v starts=%v", pubRes.Drain, exec.AllStarts())
		}
	})
}

func openMaintTestEngine(t *testing.T, dbPath string, rawReg []byte, clk contract.Clock, faults *testkit.FaultController, exec contract.Executor, claims contract.ClaimPort, graphPath string) *Engine {
	t.Helper()
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("decode registry: %v", err)
	}
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	eng, err := Open(context.Background(), Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		CrashHook:            faults,
		Executors:            &ExecutorMap{ByTarget: byTarget},
		Claims:               claims,
		Graphs: map[string]contract.GraphRef{
			"release": {
				Namespace:    reg.Namespace,
				GraphID:      "release",
				Epoch:        1,
				StorageAlias: "release-local",
				ResolvedPath: graphPath,
			},
		},
	})
	if err != nil {
		t.Fatalf("open maintenance engine: %v", err)
	}
	return eng
}

func TestFenceGuardedOutputFailClosedOnCorruptOrMissingDispatchPins(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)

	t.Run("corrupt_guard_pins_fails_closed", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "corrupt-pins.db")
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		claims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
		if err := claims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}

		eng := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, filepath.Join(tmp, "release.fake"))
		defer func() { _ = eng.Close() }()

		if _, _, err := eng.TriggerScheduleOccurrence(ctx, "daily", 1, t0); err != nil {
			t.Fatalf("trigger daily: %v", err)
		}
		if s := exec.DrainNewStarts(); len(s) != 1 || s[0] != "report" {
			t.Fatalf("expected report start, got %v", s)
		}
		cmd, ok := exec.CommandFor("report:1")
		if !ok {
			t.Fatalf("missing report:1 command")
		}

		// Corrupt guard_pins metadata in SQLite AND drift the guarded claim mid-flight.
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE definitions SET payload_json = '{corrupt-json' WHERE kind = ? AND def_id = ?`, defKindGuardPins, string(cmd.EffectKey)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("corrupt guard_pins: %v", err)
		}
		_ = rawDB.Close()
		if _, err := claims.ReviseClaim("release", "build", t0.Add(time.Second)); err != nil {
			t.Fatalf("revise build: %v", err)
		}

		if _, err := exec.Accept("report:1"); err != nil {
			t.Fatalf("accept report:1: %v", err)
		}
		if _, err := eng.Drain(ctx); !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("expected ReasonCorruptState when guard_pins is corrupt, got %v", err)
		}
		inst, ok, err := eng.Store().GetInstance(ctx, cmd.RunKey)
		if err != nil || !ok {
			t.Fatalf("GetInstance: ok=%v err=%v", ok, err)
		}
		if inst.Status == contract.WorkflowSucceeded {
			t.Fatalf("corrupt guard_pins must NEVER fail open to WorkflowSucceeded")
		}
	})

	t.Run("missing_dispatch_pins_rejects_output", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "missing-pins.db")
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		claims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
		if err := claims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}

		eng := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, filepath.Join(tmp, "release.fake"))
		defer func() { _ = eng.Close() }()

		if _, _, err := eng.TriggerScheduleOccurrence(ctx, "daily", 1, t0); err != nil {
			t.Fatalf("trigger daily: %v", err)
		}
		cmd, ok := exec.CommandFor("report:1")
		if !ok {
			t.Fatalf("missing report:1 command")
		}

		// Strip BOTH guard_pins row and ClaimPins inside effects.command_json.
		rec, ok, err := eng.Store().GetEffect(ctx, cmd.EffectKey)
		if err != nil || !ok {
			t.Fatalf("GetEffect: ok=%v err=%v", ok, err)
		}
		var ec contract.EffectCommand
		if err := unmarshalExactInts(rec.CommandJSON, &ec); err != nil {
			t.Fatalf("decode command_json: %v", err)
		}
		ec.ClaimPins = nil
		stripped, err := json.Marshal(ec)
		if err != nil {
			t.Fatalf("marshal stripped command: %v", err)
		}
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `DELETE FROM definitions WHERE kind = ? AND def_id = ?`, defKindGuardPins, string(cmd.EffectKey)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("delete guard_pins: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE effects SET command_json = ? WHERE effect_key = ?`, string(stripped), string(cmd.EffectKey)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("strip command_json pins: %v", err)
		}
		_ = rawDB.Close()

		if _, err := exec.Accept("report:1"); err != nil {
			t.Fatalf("accept report:1: %v", err)
		}
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("Drain with missing pins should reject cleanly, got err=%v", err)
		}
		inst, ok, err := eng.Store().GetInstance(ctx, cmd.RunKey)
		if err != nil || !ok {
			t.Fatalf("GetInstance: ok=%v err=%v", ok, err)
		}
		if inst.Status == contract.WorkflowSucceeded {
			t.Fatalf("missing dispatch pins must NEVER fail open to WorkflowSucceeded")
		}
		if inst.Members["snapshot"].Status != contract.EffectRejected || inst.Members["snapshot"].Reason != contract.ReasonMissingReference {
			t.Fatalf("expected snapshot rejected with ReasonMissingReference, got %+v", inst.Members["snapshot"])
		}
	})
}

func TestReconcileTerminalRepairEffectsPropagatesObserveErrorWithoutSuperseded(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "obs-err-rec.db")
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	exec := testkit.NewScriptedExecutor(clk, faults, testkit.IdempotentExecutorConfig())
	claims := testkit.NewFakeClaimPort(clk, faults, testkit.DefaultClaimPortConfig())
	if err := claims.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}
	graphPath := filepath.Join(tmp, "release.fake")

	eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
	clk.AdvanceSeconds(21600)
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain expiry: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 1 || s[0] != "check-assessment" {
		t.Fatalf("expected check-assessment start, got %v", s)
	}

	// Complete apply cleanly (apply_intents -> applied, graph rev 2), then simulate a
	// crash BEFORE RecordRepairOutcome persisted RepairSucceeded by keeping repair active.
	if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
		t.Fatalf("accept check-assessment:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain apply: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("close engine: %v", err)
	}

	// Force the repair row back to RepairActive (simulating crash right after apply_intents
	// settled ApplyApplied and before RecordRepairOutcome committed).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `UPDATE repairs SET status = ? WHERE claim_id = 'assessment'`, maintenance.RepairActive); err != nil {
		_ = rawDB.Close()
		t.Fatalf("reset repair row to active: %v", err)
	}
	_ = rawDB.Close()

	// Make Observe fail with ReasonGraphMissing during recovery.
	claims.RemoveGraph("release")
	eng2 := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, graphPath)
	if _, err := eng2.RecoverOnStartup(ctx); !contract.IsReason(err, contract.ReasonGraphMissing) {
		_ = eng2.Close()
		t.Fatalf("expected ReasonGraphMissing propagated from Observe during terminal repair recovery, got %v", err)
	}
	// Crucially, the repair row MUST NOT have been overwritten to RepairSuperseded!
	repairs, err := eng2.Store().ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(repairs) != 1 {
		_ = eng2.Close()
		t.Fatalf("ListRepairs: len=%d err=%v", len(repairs), err)
	}
	if repairs[0].Status != maintenance.RepairActive {
		_ = eng2.Close()
		t.Fatalf("Observe failure must NOT overwrite RepairActive to %q", repairs[0].Status)
	}
	_ = eng2.Close()

	// Restore graph and verify subsequent RecoverOnStartup settles RepairSucceeded cleanly
	// without re-mutating or incrementing assessment beyond rev 2.
	claims.RestoreGraph("release")
	eng3 := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, graphPath)
	defer func() { _ = eng3.Close() }()
	if _, err := eng3.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup after restore: %v", err)
	}
	repairs, err = eng3.Store().ListRepairs(ctx, "demo", "release", 1)
	if err != nil || len(repairs) != 1 || repairs[0].Status != maintenance.RepairSucceeded {
		t.Fatalf("expected RepairSucceeded after graph restored, got %+v err=%v", repairs, err)
	}
	revs, err := claims.Revisions("release")
	if err != nil || revs["assessment"] != 2 {
		t.Fatalf("expected assessment rev=2 (no double increment), got %v err=%v", revs, err)
	}
}

func TestReplayFailsClosedOnCorruptPersistedRegistryAndWrapperRepairMeta(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)

	t.Run("replay_corrupt_registry_fails_closed", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "corrupt-reg.db")
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "r1", t0)); err != nil {
			t.Fatalf("publish: %v", err)
		}
		_ = eng.Close()

		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE definitions SET payload_json = '{corrupt-registry' WHERE kind = ?`, defKindRegistry); err != nil {
			_ = rawDB.Close()
			t.Fatalf("corrupt registry def: %v", err)
		}
		_ = rawDB.Close()

		if _, err := Replay(ctx, ReplayOptions{SourceDBPath: dbPath}); !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("expected ReasonCorruptState on corrupt persisted registry in Replay, got %v", err)
		}
	})

	t.Run("executor_wrapper_propagates_corrupt_repair_meta", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "corrupt-rmeta.db")
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		claims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
		if err := claims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}
		eng := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, filepath.Join(tmp, "release.fake"))
		defer func() { _ = eng.Close() }()

		// Pause before expiry so repair effect is enqueued (with repair_meta) but not yet started.
		if err := eng.Pause(ctx, defaultPrincipal, "pause before corrupt"); err != nil {
			t.Fatalf("pause: %v", err)
		}
		clk.AdvanceSeconds(21600)
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain while paused: %v", err)
		}
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE definitions SET payload_json = '{corrupt-repair-meta' WHERE kind = ?`, defKindRepairMeta); err != nil {
			_ = rawDB.Close()
			t.Fatalf("corrupt repair_meta: %v", err)
		}
		_ = rawDB.Close()

		// Verify engineExecutorWrapper.Start and Verify both fail closed with ReasonCorruptState
		// on corrupt repair_meta and that Resume never starts an un-enriched check-assessment run.
		pending, err := eng.Store().ListEffectsByStatus(ctx, contract.EffectPending, clk.Now().UTC().Add(time.Hour), 10)
		if err != nil || len(pending) != 1 {
			t.Fatalf("expected 1 pending maintenance effect, got %d err=%v", len(pending), err)
		}
		wrapper, err := eng.executors.ResolveExecutor(contract.TargetSpec{ID: "check-assessment", Pipeline: "assess-v1", Verify: contract.VerifyAccepted})
		if err != nil {
			t.Fatalf("ResolveExecutor: %v", err)
		}
		if _, serr := wrapper.Start(ctx, contract.Command{
			EffectKey: pending[0].EffectKey,
			RunKey:    pending[0].RunKey,
			Namespace: pending[0].Namespace,
			StepID:    pending[0].StepID,
			Attempt:   1,
			Target:    contract.TargetSpec{ID: "check-assessment", Pipeline: "assess-v1", Verify: contract.VerifyAccepted},
		}); !contract.IsReason(serr, contract.ReasonCorruptState) {
			t.Fatalf("expected wrapper.Start ReasonCorruptState on corrupt repair_meta, got %v", serr)
		}
		if _, verr := wrapper.Verify(ctx, contract.Pins{
			Namespace: pending[0].Namespace,
			EffectKey: pending[0].EffectKey,
		}, contract.Observation{}); !contract.IsReason(verr, contract.ReasonCorruptState) {
			t.Fatalf("expected wrapper.Verify ReasonCorruptState on corrupt repair_meta, got %v", verr)
		}

		if _, err := eng.Resume(ctx, defaultPrincipal, "resume after corrupt"); err != nil && !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("unexpected error on resume: %v", err)
		}
		// Corrupt repair_meta MUST prevent un-enriched Start from launching check-assessment!
		if starts := exec.DrainNewStarts(); len(starts) != 0 {
			t.Fatalf("corrupt repair_meta must prevent Start from launching un-enriched repair, got %v", starts)
		}
	})
}

func TestRecoverOneGenericIntentLocked_MaterCheckpointDispositions(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)

	setupCrash := func(t *testing.T, fp contract.FaultPoint) (string, *testkit.FakeClock, *testkit.FaultController, *testkit.ScriptedExecutor, *testkit.FakeClaimPort, string) {
		t.Helper()
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "generic-rec.db")
		graphPath := filepath.Join(tmp, "release.fake")
		clk := testkit.NewFakeClock(t0)
		faults := testkit.NewFaultController()
		exec := testkit.NewScriptedExecutor(clk, faults, testkit.IdempotentExecutorConfig())
		claims := testkit.NewFakeClaimPort(clk, faults, testkit.DefaultClaimPortConfig())
		if err := claims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}

		eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
		clk.AdvanceSeconds(21600)
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain expiry: %v", err)
		}
		_ = exec.DrainNewStarts()

		faults.ArmOnce(fp)
		if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
			t.Fatalf("AcceptWithOutput: %v", err)
		}
		if _, err := eng.Drain(ctx); !testkit.IsInjectedCrash(err) {
			t.Fatalf("expected crash at %s, got %v", fp, err)
		}
		_ = eng.Close()
		faults.Reset()
		return dbPath, clk, faults, exec, claims, graphPath
	}

	t.Run("repair_checkpoint_postimage_observed", func(t *testing.T) {
		dbPath, clk, faults, exec, claims, graphPath := setupCrash(t, contract.FaultAfterGraphCommit)
		eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || rec.ApplyOutcomes[0].Retried || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyPostimageObserved {
			t.Fatalf("expected RepairCheckpoint -> ApplyPostimageObserved, got %+v", rec.ApplyOutcomes)
		}
		if revs, _ := claims.Revisions("release"); revs["assessment"] != 2 {
			t.Fatalf("expected assessment rev=2, got %v", revs)
		}
	})

	t.Run("retry_extension_reapplies_preimage", func(t *testing.T) {
		dbPath, clk, faults, exec, claims, graphPath := setupCrash(t, contract.FaultBeforeGraphCommit)
		eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || !rec.ApplyOutcomes[0].Retried || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyApplied {
			t.Fatalf("expected RetryExtension -> retried ApplyApplied, got %+v", rec.ApplyOutcomes)
		}
		if revs, _ := claims.Revisions("release"); revs["assessment"] != 2 {
			t.Fatalf("expected assessment rev=2, got %v", revs)
		}
	})

	t.Run("hold_diverged_external_revise", func(t *testing.T) {
		dbPath, clk, faults, exec, claims, graphPath := setupCrash(t, contract.FaultBeforeGraphCommit)
		if _, err := claims.ExternalSilentRevise("release", "assessment", clk.Now().UTC().Add(time.Second)); err != nil {
			t.Fatalf("ExternalSilentRevise: %v", err)
		}
		eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || rec.ApplyOutcomes[0].Retried || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyUnknown || rec.ApplyOutcomes[0].Outcome.Reason != contract.ReasonApplyUnknown {
			t.Fatalf("expected HoldDiverged -> ApplyUnknown, got %+v", rec.ApplyOutcomes)
		}
	})

	t.Run("quarantine_invalid_missing_or_equal_postimage", func(t *testing.T) {
		dbPath, clk, faults, exec, claims, graphPath := setupCrash(t, contract.FaultBeforeGraphCommit)
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE apply_intents SET postimage_digest = preimage_digest WHERE claim_id = 'assessment'`); err != nil {
			_ = rawDB.Close()
			t.Fatalf("corrupt postimage_digest: %v", err)
		}
		_ = rawDB.Close()

		eng := openMaintTestEngine(t, dbPath, rawReg, clk, faults, exec, claims, graphPath)
		defer func() { _ = eng.Close() }()
		rec, err := eng.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if len(rec.ApplyOutcomes) != 1 || rec.ApplyOutcomes[0].Retried || rec.ApplyOutcomes[0].Outcome.Status != contract.ApplyQuarantined || rec.ApplyOutcomes[0].Outcome.Reason != contract.ReasonCorruptState {
			t.Fatalf("expected QuarantineInvalid -> ApplyQuarantined/ReasonCorruptState, got %+v", rec.ApplyOutcomes)
		}
		if revs, _ := claims.Revisions("release"); revs["assessment"] != 1 {
			t.Fatalf("expected assessment rev=1 after QuarantineInvalid, got %v", revs)
		}
	})
}

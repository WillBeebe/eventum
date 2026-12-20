package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func makeSingleStepRegistry(t *testing.T, limits contract.LimitsSpec, maxAttempts int) ([]byte, contract.Registry) {
	t.Helper()
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &limits,
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        "single",
				Version:   1,
				DeadlineS: 7200,
				On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
				Steps: []contract.StepSpec{
					{
						ID:       "lint",
						Target:   "lint",
						Input:    []string{"artifact_ref"},
						After:    []string{},
						Attempts: maxAttempts,
					},
				},
			},
		},
	}
	raw, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("canonicalize single-step registry: %v", err)
	}
	return raw, reg
}

func TestCapacityAndDailyQuotaWithRestartWindowResetCancelC06(t *testing.T) {
	ctx := context.Background()
	limits := contract.LimitsSpec{Active: 4, DailyStarts: 5, RootStarts: 256, Depth: 16}
	rawReg, reg := makeSingleStepRegistry(t, limits, 1)
	t0 := time.Date(2030, 1, 1, 23, 50, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	execCfg := testkit.IdempotentExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	dbPath := filepath.Join(t.TempDir(), "quota.db")
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)

	openEng := func() *Engine {
		eng, err := Open(ctx, Config{
			DBPath:               dbPath,
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            defaultPrincipal,
			Clock:                clk,
			Executors:            &ExecutorMap{ByTarget: map[string]contract.Executor{"lint": exec}},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return eng
	}

	eng := openEng()

	// Submit 20 starts with active cap 4 and daily cap 5.
	for i := 1; i <= 20; i++ {
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", fmt.Sprintf("q-%02d", i), t0)); err != nil {
			t.Fatalf("publish q-%02d: %v", i, err)
		}
	}
	st, err := eng.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.ActiveSlots != 4 || len(exec.AllStarts()) != 4 {
		t.Fatalf("expected exactly 4 active starts under cap=4, got active=%d starts=%d", st.ActiveSlots, len(exec.AllStarts()))
	}

	// Complete 1 active effect -> 5th start admitted (hits daily cap=5).
	if _, err := exec.Accept("lint:1"); err != nil {
		t.Fatalf("accept lint:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain after 1st complete: %v", err)
	}
	if len(exec.AllStarts()) != 5 {
		t.Fatalf("expected 5 total starts (daily cap=5), got %d", len(exec.AllStarts()))
	}

	// Complete remaining 4 active effects -> daily cap 5 MUST block 6th start even with 0 active!
	for _, h := range []contract.Handle{"lint:2", "lint:3", "lint:4", "lint:5"} {
		if _, err := exec.Accept(h); err != nil {
			t.Fatalf("accept %s: %v", h, err)
		}
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain after 5th complete: %v", err)
	}
	if len(exec.AllStarts()) != 5 {
		t.Fatalf("daily cap 5 must prevent 6th start before UTC midnight, got %d", len(exec.AllStarts()))
	}

	// Restart Engine BEFORE UTC midnight -> daily reservations MUST survive restart with no bypass/double charge.
	if err := eng.Close(); err != nil {
		t.Fatalf("close before restart: %v", err)
	}
	eng2 := openEng()
	defer func() { _ = eng2.Close() }()
	if _, err := eng2.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if len(exec.AllStarts()) != 5 {
		t.Fatalf("restart must not bypass daily cap 5, got %d starts", len(exec.AllStarts()))
	}

	// Advance clock across UTC midnight (2030-01-02T00:00:00Z) -> fair pending items resume up to active cap 4.
	clk.AdvanceSeconds(600)
	if _, err := eng2.Drain(ctx); err != nil {
		t.Fatalf("drain after UTC day reset: %v", err)
	}
	if len(exec.AllStarts()) != 9 {
		t.Fatalf("expected 4 new starts after UTC reset (total 9), got %d", len(exec.AllStarts()))
	}
	st2, _ := eng2.Status(ctx)
	if st2.ActiveSlots != 4 {
		t.Fatalf("expected active_slots=4 after reset, got %+v", st2)
	}

	// Cancel one active workflow -> releases active slot immediately and allows 10th start (day 2 cap=5).
	unresolved, _ := eng2.Store().ListUnresolvedEffects(ctx)
	if len(unresolved) != 4 {
		t.Fatalf("expected 4 unresolved effects, got %d", len(unresolved))
	}
	cancelRunKey := unresolved[0].RunKey
	if err := eng2.CancelRun(ctx, cancelRunKey, defaultPrincipal, "operator cancel during quota test"); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	if len(exec.AllStarts()) != 10 {
		t.Fatalf("expected 10th start admitted after cancel freed slot (day 2 total 5), got %d", len(exec.AllStarts()))
	}
	exp, _ := eng2.Explain(ctx, cancelRunKey)
	if exp.Status != contract.WorkflowCancelled {
		t.Fatalf("expected cancelled run, got %s", exp.Status)
	}
}

func TestResolveUnknownAntiForgeryReceiptAndApplyIntentC07C14(t *testing.T) {
	ctx := context.Background()
	rawReg, reg := makeSingleStepRegistry(t, contract.DefaultLimits(), 1)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	execCfg := testkit.DefaultExecutorConfig() // LookupByKey=false -> crash leaves EffectUnknown holding slot
	exec := testkit.NewScriptedExecutor(clk, faults, execCfg)
	dbPath := filepath.Join(t.TempDir(), "resolve-antiforgery.db")
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)

	eng, err := Open(ctx, Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		CrashHook:            faults,
		Executors:            &ExecutorMap{ByTarget: map[string]contract.Executor{"lint": exec}},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	// Inject crash after adapter acceptance and before handle persistence.
	faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
	_, _ = eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "unk-af-1", t0))
	faults.Reset()
	if _, err := eng.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	unks, _ := eng.Store().ListEffectsByStatus(ctx, contract.EffectUnknown, clk.Now().UTC().Add(time.Hour), 10)
	if len(unks) != 1 {
		t.Fatalf("expected 1 EffectUnknown, got %d", len(unks))
	}
	eff := unks[0]

	// 1. Redriving an EffectUnknown MUST be explicitly blocked (C07/C08).
	if _, err := eng.Redrive(ctx, contract.RedriveRequest{
		Operator:      defaultPrincipal,
		Justification: "attempt blind redrive of unknown",
		Key:           eff.EffectKey,
		DryRun:        false,
	}); !contract.IsReason(err, contract.ReasonDispatchUnknown) {
		t.Fatalf("expected ReasonDispatchUnknown blocking redrive of unknown effect, got %v", err)
	}

	// 2. Unauthorized operator resolution MUST fail closed (C14).
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectFailed),
		Operator:      "unprivileged.user",
		Justification: "unauthorized",
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on unauthorized Resolve, got %v", err)
	}

	// 3. Forged verified Evidence JSON BEFORE external run completes MUST fail closed!
	fakeDig, _ := contract.CanonicalDigest("forged-output")
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectAccepted),
		Operator:      defaultPrincipal,
		Justification: "forged json override",
		Evidence: &contract.Evidence{
			EffectKey:     eff.EffectKey,
			RunKey:        eff.RunKey,
			Handle:        "lint:1",
			Level:         contract.VerifyAccepted,
			ReceiptRef:    "forged-receipt-001",
			OutputDigest:  fakeDig,
			PolicyVersion: "v1",
			PolicyDigest:  eng.PolicyDigest(),
			CompletedAt:   t0,
			VerifiedAt:    t0,
			Verified:      true,
		},
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied rejecting forged verified Evidence JSON, got %v", err)
	}

	// 4. Complete lint:1 genuinely in the trusted executor, then reject a WRONG receipt ref.
	obs, err := exec.Accept("lint:1")
	if err != nil {
		t.Fatalf("exec.Accept(lint:1): %v", err)
	}
	cmd, ok := exec.CommandFor("lint:1")
	if !ok {
		t.Fatalf("missing command for lint:1")
	}
	realEv, err := exec.Verify(ctx, contract.Pins{
		Namespace:           eff.Namespace,
		RunKey:              eff.RunKey,
		EffectKey:           eff.EffectKey,
		StepID:              eff.StepID,
		Iteration:           eff.Iteration,
		Attempt:             eff.Attempt,
		Handle:              "lint:1",
		TargetID:            cmd.Target.ID,
		Pipeline:            cmd.Target.Pipeline,
		TargetContentDigest: cmd.Target.ContentDigest,
		RequiredLevel:       contract.VerifyAccepted,
		PolicyDigest:        eng.PolicyDigest(),
		NotAfter:            eff.DeadlineAt,
	}, obs)
	if err != nil {
		t.Fatalf("exec.Verify(lint:1): %v", err)
	}
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectAccepted),
		Operator:      defaultPrincipal,
		Justification: "wrong receipt ref",
		Evidence: &contract.Evidence{
			Handle:     "lint:1",
			ReceiptRef: "wrong-receipt-999",
			Verified:   false,
		},
	}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch for mismatched receipt, got %v", err)
	}

	// 5. Genuine receipt-anchored resolution verifies live against trusted executor and settles workflow cleanly!
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     eff.EffectKey,
		TargetStatus:  string(contract.EffectAccepted),
		Operator:      defaultPrincipal,
		Justification: "confirmed live receipt against executor",
		Evidence: &contract.Evidence{
			Handle:     "lint:1",
			ReceiptRef: realEv.ReceiptRef,
			Verified:   false,
		},
	}); err != nil {
		t.Fatalf("expected receipt-verified Resolve(accepted) to succeed, got %v", err)
	}
	exp, err := eng.Explain(ctx, eff.RunKey)
	if err != nil || exp.Status != contract.WorkflowSucceeded {
		t.Fatalf("expected WorkflowSucceeded after verified Resolve, got %+v err=%v", exp, err)
	}
	st, _ := eng.Status(ctx)
	if st.UnknownEffects != 0 || st.ActiveSlots != 0 {
		t.Fatalf("expected zero unknown/active slots after Resolve, got %+v", st)
	}
}

func TestResolveQuarantinedApplyIntentViaEngine(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("DecodeRegistry: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("DecodeScenarios: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "apply-resolve.db")
	graphPath := filepath.Join(tmp, "release.json")
	if err := InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	exec := testkit.NewScriptedExecutor(clk, faults, testkit.IdempotentExecutorConfig())
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
	execCaps, err := exec.Capabilities(ctx)
	if err != nil {
		t.Fatalf("exec.Capabilities: %v", err)
	}
	claimCaps, err := observe.New(observe.Config{}).Capabilities(ctx)
	if err != nil {
		t.Fatalf("observe.Capabilities: %v", err)
	}
	claimCaps.WriterLock = true
	claimCaps.ConditionalApply = true
	hostBindings := &registry.HostBindings{
		Pipelines: make(map[string]registry.PipelineBinding, len(reg.Targets)),
		Graphs: map[string]registry.GraphBinding{
			"release-local": {
				ResolvedPath: graphPath,
				Capabilities: claimCaps,
			},
		},
	}
	for _, tgt := range reg.Targets {
		dig, derr := contract.CanonicalDigest(map[string]string{"target": tgt.ID, "pipeline": tgt.Pipeline})
		if derr != nil {
			t.Fatalf("digest target %s: %v", tgt.ID, derr)
		}
		hostBindings.Pipelines[tgt.Pipeline] = registry.PipelineBinding{
			Adapter:       "testkit",
			ContentDigest: dig,
			Capabilities:  execCaps,
		}
	}

	eng, err := Open(ctx, Config{
		DBPath:      dbPath,
		RawRegistry: rawReg,
		Bindings:    hostBindings,
		Policy:      &pol,
		Principal:   defaultPrincipal,
		Clock:       clk,
		CrashHook:   faults,
		Executors:   &ExecutorMap{ByTarget: byTarget},
	})
	if err != nil {
		t.Fatalf("Open live maintenance engine: %v", err)
	}
	defer func() { _ = eng.Close() }()

	// Trigger assessment expiry at t0+21600s -> check-assessment:1 starts.
	clk.AdvanceSeconds(21600)
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain expiry: %v", err)
	}
	if s := exec.DrainNewStarts(); len(s) != 1 || s[0] != "check-assessment" {
		t.Fatalf("expected check-assessment start, got %v", s)
	}

	// Complete check-assessment:1 and inject FaultBeforeGraphCommit so apply_prepared
	// is durably committed right before the Vestigium write, then transition it to
	// apply_unknown to exercise operator Resolve(ApplyKey) end-to-end.
	if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
		t.Fatalf("accept check-assessment:1: %v", err)
	}
	faults.ArmOnce(contract.FaultBeforeGraphCommit)
	_, _ = eng.Drain(ctx)
	faults.Reset()

	unresBefore, err := eng.Store().ListUnresolvedApplyIntents(ctx, reg.Namespace, "release")
	if err != nil || len(unresBefore) != 1 {
		t.Fatalf("expected 1 apply_prepared intent after FaultBeforeGraphCommit, got %+v err=%v", unresBefore, err)
	}
	applyKey := unresBefore[0].ApplyKey
	repairKey := unresBefore[0].RepairKey
	if err := eng.Store().UpdateApplyIntent(ctx, applyKey, contract.ApplyOutcome{
		ApplyKey: applyKey,
		Status:   contract.ApplyUnknown,
		Reason:   contract.ReasonApplyUnknown,
	}, clk.Now().UTC()); err != nil {
		t.Fatalf("UpdateApplyIntent(apply_unknown): %v", err)
	}

	// Free-form "applied" MUST be rejected by Applier.ResolveIntent.
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		ApplyKey:      applyKey,
		TargetStatus:  string(contract.ApplyApplied),
		Operator:      defaultPrincipal,
		Justification: "invalid free-form applied",
	}); !contract.IsReason(err, contract.ReasonInvalidTransition) {
		t.Fatalf("expected ReasonInvalidTransition on free-form applied, got %v", err)
	}

	// Valid "postimage_observed" resolution settles apply_intent and marks repair succeeded.
	if err := eng.Resolve(ctx, contract.OperatorResolution{
		ApplyKey:      applyKey,
		TargetStatus:  string(contract.ApplyPostimageObserved),
		Operator:      defaultPrincipal,
		Justification: "verified postimage revision on disk",
	}); err != nil {
		t.Fatalf("Resolve(ApplyPostimageObserved): %v", err)
	}
	unres, err := eng.Store().ListUnresolvedApplyIntents(ctx, reg.Namespace, "release")
	if err != nil || len(unres) != 0 {
		t.Fatalf("expected 0 unresolved apply intents after Resolve, got %+v err=%v", unres, err)
	}
	afterRepairs, _ := eng.Store().ListRepairs(ctx, reg.Namespace, "release", 1)
	foundSucceeded := false
	for _, r := range afterRepairs {
		if r.RepairKey == repairKey && r.Status == maintenance.RepairSucceeded {
			foundSucceeded = true
		}
	}
	if !foundSucceeded {
		t.Fatalf("expected repair %s marked RepairSucceeded after ApplyPostimageObserved, got %+v", repairKey, afterRepairs)
	}
}

func TestDeadLetterRedriveDryRunMonotonicGenAndNoAutoRedriveC08(t *testing.T) {
	ctx := context.Background()
	rawReg, reg := makeSingleStepRegistry(t, contract.DefaultLimits(), 1)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	dbPath := filepath.Join(t.TempDir(), "dl-redrive.db")
	pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)

	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "dl1", t0)); err != nil {
		t.Fatalf("publish dl1: %v", err)
	}
	if _, err := exec.Fail("lint:1", contract.ErrKindPermanent, contract.ReasonFailed); err != nil {
		t.Fatalf("fail lint:1: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("drain permanent fail: %v", err)
	}
	dls, err := eng.ListDeadLetters(ctx, "demo", 10)
	if err != nil || len(dls) != 1 {
		t.Fatalf("expected 1 dead letter, got %d err=%v", len(dls), err)
	}
	dl := dls[0]

	// Restart MUST NOT auto-redrive dead letters (C08).
	_ = eng.Close()
	eng2, err := Open(ctx, Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            defaultPrincipal,
		Clock:                clk,
		Executors:            &ExecutorMap{ByTarget: map[string]contract.Executor{"lint": exec}},
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = eng2.Close() }()
	if _, err := eng2.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if len(exec.AllStarts()) != 1 {
		t.Fatalf("restart must NEVER auto-redrive dead letters, got %d starts", len(exec.AllStarts()))
	}

	// Dry-run writes zero new instances or audit entries.
	instsBefore, _ := eng2.Store().ListInstances(ctx, "demo", "", 100)
	auditsBefore, _ := eng2.Store().ListAudit(ctx, "demo", 0, 100)
	dryRes, err := eng2.Redrive(ctx, contract.RedriveRequest{
		Operator:      defaultPrincipal,
		Justification: "dry-run inspection",
		Key:           dl.DeadLetterKey,
		DryRun:        true,
	})
	if err != nil || !dryRes.DryRun || dryRes.MatchedCount != 1 || len(dryRes.RedrivenKeys) != 0 {
		t.Fatalf("unexpected dry-run result: %+v err=%v", dryRes, err)
	}
	instsAfterDry, _ := eng2.Store().ListInstances(ctx, "demo", "", 100)
	auditsAfterDry, _ := eng2.Store().ListAudit(ctx, "demo", 0, 100)
	if len(instsAfterDry) != len(instsBefore) || len(auditsAfterDry) != len(auditsBefore) {
		t.Fatalf("dry-run mutated instances or audit log")
	}

	// Live redrive with secret token in justification MUST sanitize audit and increment generation monotonically.
	clk.AdvanceSeconds(10)
	res1, err := eng2.Redrive(ctx, contract.RedriveRequest{
		Operator:      defaultPrincipal,
		Justification: "operator retry after fix token=super_secret_987",
		Key:           dl.DeadLetterKey,
		DryRun:        false,
	})
	if err != nil || res1.Generation != 2 || len(res1.RedrivenKeys) != 1 {
		t.Fatalf("expected gen=2 with 1 redriven key, got %+v err=%v", res1, err)
	}
	auditsAfter, _ := eng2.Store().ListAudit(ctx, "demo", 0, 100)
	foundRedriveAudit := false
	for _, a := range auditsAfter {
		if strings.Contains(a.Detail, "super_secret_987") {
			t.Fatalf("audit detail leaked raw secret: %q", a.Detail)
		}
		if a.Action == "redrive" {
			foundRedriveAudit = true
		}
	}
	if !foundRedriveAudit {
		t.Fatalf("expected redrive audit record")
	}

	// Second redrive on same dead letter increments generation monotonically to 3.
	clk.AdvanceSeconds(10)
	res2, err := eng2.Redrive(ctx, contract.RedriveRequest{
		Operator:      defaultPrincipal,
		Justification: "second explicit redrive",
		Key:           dl.DeadLetterKey,
		DryRun:        false,
	})
	if err != nil || res2.Generation != 3 || res2.RedrivenKeys[0] == res1.RedrivenKeys[0] {
		t.Fatalf("expected monotonic gen=3 and distinct run key, got %+v err=%v", res2, err)
	}
}

func TestOverloadDiskAndJournalThresholdsPreserveCompletionHeadroomC14C15(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	t.Run("max_journal_bytes_blocks_new_ingress_while_completing_inflight", func(t *testing.T) {
		rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
		reg, _ := contract.DecodeRegistry(rawReg)
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)

		ev1 := testkit.BuildAcceptedEvent("demo", "jlim-1", t0)
		ev1Bytes, _ := contract.CanonicalizeValue(ev1)
		// Allow exactly 1 external event (plus small cushion < 2 events).
		maxJournal := int64(len(ev1Bytes)) + 32

		eng, err := Open(ctx, Config{
			DBPath:               filepath.Join(t.TempDir(), "jlim.db"),
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            defaultPrincipal,
			Clock:                clk,
			MaxJournalBytes:      maxJournal,
			Executors: &ExecutorMap{ByTarget: map[string]contract.Executor{
				"lint": exec, "test": exec, "report": exec,
			}},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() { _ = eng.Close() }()

		// 1. First event fits and launches lint:1 + test:1.
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, ev1); err != nil {
			t.Fatalf("PublishEvent ev1: %v", err)
		}
		// 2. Second NEW external event exceeds MaxJournalBytes -> rejected with ReasonOverloaded!
		ev2 := testkit.BuildAcceptedEvent("demo", "jlim-2", t0)
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, ev2); !contract.IsReason(err, contract.ReasonOverloaded) {
			t.Fatalf("expected ReasonOverloaded on full journal external ingress, got %v", err)
		}
		// 3. Idempotent duplicate of ev1 STILL succeeds when full (C01+C14).
		dupRes, err := eng.PublishEvent(ctx, defaultPrincipal, ev1)
		if err != nil || !dupRes.Ingress.Duplicate {
			t.Fatalf("expected idempotent duplicate to succeed on full journal, got res=%+v err=%v", dupRes, err)
		}
		// 4. In-flight completions & internal derived events MUST still complete to WorkflowSucceeded (completion headroom!).
		_, _ = exec.Accept("lint:1")
		_, _ = exec.Accept("test:1")
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain lint+test under full journal: %v", err)
		}
		_, _ = exec.Accept("report:1")
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("drain report under full journal: %v", err)
		}
		insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
		if len(insts) != 1 || insts[0].Status != contract.WorkflowSucceeded {
			t.Fatalf("expected in-flight workflow to finish WorkflowSucceeded despite full journal, got %+v", insts)
		}
		jBytes, err := eng.JournalBytes(ctx)
		if err != nil || jBytes <= maxJournal {
			t.Fatalf("expected internal derived events to exceed external cap via completion headroom, got jBytes=%d max=%d err=%v", jBytes, maxJournal, err)
		}
	})

	t.Run("min_disk_free_blocks_ingress_and_starts_while_allowing_completions_cancellations_and_admin", func(t *testing.T) {
		rawReg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
		reg, _ := contract.DecodeRegistry(rawReg)
		clk := testkit.NewFakeClock(t0)
		execCfg := testkit.IdempotentExecutorConfig()
		execCfg.CancelGuarantee = true
		exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
		pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)

		var freeBytes atomic.Uint64
		freeBytes.Store(500 << 20)

		eng, err := Open(ctx, Config{
			DBPath:               filepath.Join(t.TempDir(), "disklim.db"),
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            defaultPrincipal,
			Clock:                clk,
			MinDiskFreeBytes:     100 << 20,
			DiskFreeFn: func(string) (uint64, error) {
				return freeBytes.Load(), nil
			},
			Executors: &ExecutorMap{ByTarget: map[string]contract.Executor{
				"lint": exec, "test": exec, "report": exec,
			}},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() { _ = eng.Close() }()

		// Publish ev1 while disk healthy -> lint:1 and test:1 start.
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "dlim-1", t0)); err != nil {
			t.Fatalf("publish dlim-1: %v", err)
		}
		if s := exec.DrainNewStarts(); len(s) != 2 {
			t.Fatalf("expected 2 initial starts, got %v", s)
		}

		// Drop simulated disk free bytes below 100MiB headroom threshold.
		freeBytes.Store(10 << 20)

		// New external ingress MUST fail closed with ReasonDiskFull.
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "dlim-2", t0)); !contract.IsReason(err, contract.ReasonDiskFull) {
			t.Fatalf("expected ReasonDiskFull rejecting new ingress on low disk, got %v", err)
		}

		// Complete BOTH lint:1 and test:1 -> Drain MUST reconcile completions (headroom preserved)
		// AND halt with ReasonDiskFull WITHOUT starting report:1!
		_, _ = exec.Accept("lint:1")
		_, _ = exec.Accept("test:1")
		dr, err := eng.Drain(ctx)
		if err != nil {
			t.Fatalf("Drain during low disk: %v", err)
		}
		if !dr.Halted || dr.HaltReason != contract.ReasonDiskFull {
			t.Fatalf("expected Halted=true HaltReason=disk_full during low disk, got %+v", dr)
		}
		if dr.Accepted != 2 || dr.Starts != 0 || len(exec.DrainNewStarts()) != 0 {
			t.Fatalf("expected 2 in-flight completions accepted and 0 new starts on low disk, got dr=%+v", dr)
		}

		// Admin CancelRun, Status, and Pause MUST still succeed on low disk!
		insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
		if len(insts) != 1 {
			t.Fatalf("expected 1 instance, got %d", len(insts))
		}
		if err := eng.CancelRun(ctx, insts[0].RunKey, defaultPrincipal, "operator cancel under disk pressure"); err != nil {
			t.Fatalf("CancelRun under disk pressure failed: %v", err)
		}
		exp, _ := eng.Explain(ctx, insts[0].RunKey)
		if exp.Status != contract.WorkflowCancelled {
			t.Fatalf("expected WorkflowCancelled under disk pressure, got %s", exp.Status)
		}
		st, err := eng.Status(ctx)
		if err != nil {
			t.Fatalf("Status under disk pressure: %v", err)
		}
		if st.DiskFreeBytes != 10<<20 || st.Capabilities["disk_guard"] != "enabled" || st.ActiveSlots != 0 {
			t.Fatalf("unexpected Status under disk pressure: %+v", st)
		}
		if err := eng.Pause(ctx, defaultPrincipal, "pause under disk pressure"); err != nil {
			t.Fatalf("Pause under disk pressure: %v", err)
		}
	})
}

func TestEnrichedStatusTelemetryLastSweepAndMaxStaleAge(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	suite, _ := contract.DecodeScenarios(rawCases)
	t0, _ := contract.ParseUTC(suite.At)

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "status-telemetry.db")
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	claims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
	if err := claims.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}

	eng := openMaintTestEngine(t, dbPath, rawReg, clk, nil, exec, claims, filepath.Join(tmp, "release.fake"))
	defer func() { _ = eng.Close() }()

	// Expire assessment by 120 seconds past its 21600s TTL and run Sweep.
	clk.AdvanceSeconds(21720)
	if _, _, err := eng.Sweep(ctx, "release"); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	st, err := eng.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.LastSweepAt == nil || !st.LastSweepAt.Equal(t0.Add(21720*time.Second)) {
		t.Fatalf("expected LastSweepAt=%v, got %v", t0.Add(21720*time.Second), st.LastSweepAt)
	}
	if st.MaxStaleAgeS != 120 {
		t.Fatalf("expected MaxStaleAgeS=120, got %d", st.MaxStaleAgeS)
	}
	if st.Capabilities["maintenance"] != "enabled" {
		t.Fatalf("expected maintenance=enabled capability, got %+v", st.Capabilities)
	}
}

func TestSocketPathLengthValidationAndJournalBytesRPC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rawReg, _ := makeSingleStepRegistry(t, contract.DefaultLimits(), 1)
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	dbPath := filepath.Join(t.TempDir(), "socklen.db")
	eng := openTestEngine(t, dbPath, rawReg, clk, nil, exec, nil)
	defer func() { _ = eng.Close() }()

	// Overly long Unix socket path (> 103 bytes) MUST fail cleanly with ErrKindInvalid / ReasonInvalidID.
	longSock := filepath.Join(t.TempDir(), strings.Repeat("a", 120), "ops.sock")
	if _, err := ListenUnix(eng, longSock); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected ErrKindInvalid/ReasonInvalidID on overly long socket path, got %v", err)
	}

	// Publish one event and confirm Client.JournalBytes over a short socket returns exact live bytes > 0.
	if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "jb-1", t0)); err != nil {
		t.Fatalf("PublishEvent: %v", err)
	}
	wantJB, err := eng.JournalBytes(ctx)
	if err != nil || wantJB <= 0 {
		t.Fatalf("Engine.JournalBytes: got %d err=%v", wantJB, err)
	}

	sockBase, err := os.MkdirTemp("", "evjb-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockBase) })
	sockPath := filepath.Join(sockBase, "s", "jb.sock")
	srv, err := ListenUnix(eng, sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	cli, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	gotJB, err := cli.JournalBytes(ctx)
	if err != nil || gotJB != wantJB {
		t.Fatalf("Client.JournalBytes mismatch: got=%d want=%d err=%v", gotJB, wantJB, err)
	}
	if err := cli.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	<-srv.Done()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve exit: %v", err)
	}
}

func TestFailClosedOnCorruptQuarantineAndRedriveState(t *testing.T) {
	ctx := context.Background()
	rawReg, rawCases := loadExampleFiles(t)
	reg, _ := contract.DecodeRegistry(rawReg)
	suite, _ := contract.DecodeScenarios(rawCases)
	t0, _ := contract.ParseUTC(suite.At)

	t.Run("corrupt_apply_quarantine_fails_closed", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "corrupt-q.db")
		graphPath := filepath.Join(tmp, "release.json")
		if err := InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
			t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
		}
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		byTarget := make(map[string]contract.Executor, len(reg.Targets))
		for _, tgt := range reg.Targets {
			byTarget[tgt.ID] = exec
		}
		pol := LocalOperatorPolicyForRegistry(reg, defaultPrincipal, reg.Namespace)
		execCaps, _ := exec.Capabilities(ctx)
		claimCaps, _ := observe.New(observe.Config{}).Capabilities(ctx)
		claimCaps.WriterLock = true
		claimCaps.ConditionalApply = true
		hostBindings := &registry.HostBindings{
			Pipelines: make(map[string]registry.PipelineBinding, len(reg.Targets)),
			Graphs:    map[string]registry.GraphBinding{"release-local": {ResolvedPath: graphPath, Capabilities: claimCaps}},
		}
		for _, tgt := range reg.Targets {
			dig, _ := contract.CanonicalDigest(map[string]string{"target": tgt.ID, "pipeline": tgt.Pipeline})
			hostBindings.Pipelines[tgt.Pipeline] = registry.PipelineBinding{Adapter: "testkit", ContentDigest: dig, Capabilities: execCaps}
		}
		eng, err := Open(ctx, Config{
			DBPath:      dbPath,
			RawRegistry: rawReg,
			Bindings:    hostBindings,
			Policy:      &pol,
			Principal:   defaultPrincipal,
			Clock:       clk,
			Executors:   &ExecutorMap{ByTarget: byTarget},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() { _ = eng.Close() }()

		// Corrupt apply_quarantine runtime_state marker for an observed claim.
		if err := eng.Store().SetRuntimeState(ctx, runtimeKeyApplyQuarantinePf+reg.Namespace+":release:assessment", "{corrupt-json", t0); err != nil {
			t.Fatalf("SetRuntimeState corrupt quarantine: %v", err)
		}
		fakeApplyKey, _ := contract.HashCanonical("missing-apply-key")
		if err := eng.Resolve(ctx, contract.OperatorResolution{
			ApplyKey:      fakeApplyKey,
			TargetStatus:  string(contract.ApplyObsolete),
			Operator:      defaultPrincipal,
			Justification: "should fail closed on corrupt quarantine marker",
		}); !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("expected ReasonCorruptState on corrupt apply_quarantine JSON, got %v", err)
		}
	})

	t.Run("corrupt_redrive_gen_and_missing_origins_fail_closed", func(t *testing.T) {
		rawSingle, _ := makeSingleStepRegistry(t, contract.DefaultLimits(), 1)
		clk := testkit.NewFakeClock(t0)
		exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		dbPath := filepath.Join(t.TempDir(), "corrupt-redrive.db")
		eng := openTestEngine(t, dbPath, rawSingle, clk, nil, exec, nil)
		defer func() { _ = eng.Close() }()

		// Create a real dead-lettered effect and corrupt its redrive_gen:* runtime state.
		if _, err := eng.PublishEvent(ctx, defaultPrincipal, testkit.BuildAcceptedEvent("demo", "cr-1", t0)); err != nil {
			t.Fatalf("PublishEvent: %v", err)
		}
		if _, err := exec.Fail("lint:1", contract.ErrKindPermanent, contract.ReasonFailed); err != nil {
			t.Fatalf("Fail lint:1: %v", err)
		}
		if _, err := eng.Drain(ctx); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		dls, _ := eng.ListDeadLetters(ctx, "demo", 10)
		if len(dls) != 1 {
			t.Fatalf("expected 1 dead letter, got %d", len(dls))
		}
		dl := dls[0]
		if err := eng.Store().SetRuntimeState(ctx, "redrive_gen:"+string(dl.DeadLetterKey), "not-a-uint", t0); err != nil {
			t.Fatalf("corrupt redrive_gen: %v", err)
		}
		if _, err := eng.Redrive(ctx, contract.RedriveRequest{
			Operator:      defaultPrincipal,
			Justification: "corrupt gen check",
			Key:           dl.DeadLetterKey,
			DryRun:        false,
		}); !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("expected ReasonCorruptState on corrupt redrive_gen, got %v", err)
		}

		// Insert a dead letter referencing a nonexistent effect -> MUST fail closed with ReasonNotFound (not nil).
		missingKey, _ := contract.HashCanonical("missing-origin-effect")
		missingDLKey, _ := contract.HashCanonical("missing-dl-effect")
		if err := eng.Store().InsertDeadLetter(ctx, contract.DeadLetterRecord{
			DeadLetterKey: missingDLKey,
			Namespace:     "demo",
			Kind:          "effect",
			OriginKey:     missingKey,
			Generation:    1,
			Reason:        contract.ReasonFailed,
			ErrorKind:     contract.ErrKindPermanent,
			CreatedAt:     t0,
		}); err != nil {
			t.Fatalf("InsertDeadLetter(effect): %v", err)
		}
		if _, err := eng.Redrive(ctx, contract.RedriveRequest{
			Operator:      defaultPrincipal,
			Justification: "missing origin effect check",
			Key:           missingDLKey,
			DryRun:        false,
		}); !contract.IsReason(err, contract.ReasonNotFound) {
			t.Fatalf("expected ReasonNotFound on missing dead-letter origin effect, got %v", err)
		}

		// Insert a dead letter referencing a nonexistent delivery -> MUST fail closed with ReasonNotFound.
		missingDelKey, _ := contract.HashCanonical("missing-origin-delivery")
		missingDelDLKey, _ := contract.HashCanonical("missing-dl-delivery")
		if err := eng.Store().InsertDeadLetter(ctx, contract.DeadLetterRecord{
			DeadLetterKey: missingDelDLKey,
			Namespace:     "demo",
			Kind:          "delivery",
			OriginKey:     missingDelKey,
			Generation:    1,
			Reason:        contract.ReasonInvalidJSON,
			ErrorKind:     contract.ErrKindPermanent,
			CreatedAt:     t0,
		}); err != nil {
			t.Fatalf("InsertDeadLetter(delivery): %v", err)
		}
		if _, err := eng.Redrive(ctx, contract.RedriveRequest{
			Operator:      defaultPrincipal,
			Justification: "missing origin delivery check",
			Key:           missingDelDLKey,
			DryRun:        false,
		}); !contract.IsReason(err, contract.ReasonNotFound) {
			t.Fatalf("expected ReasonNotFound on missing dead-letter origin delivery, got %v", err)
		}
	})
}

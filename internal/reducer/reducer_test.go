package reducer

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func loadExampleWorkflow(t *testing.T, id string) (contract.Registry, contract.WorkflowSpec, map[string]contract.TargetSpec) {
	t.Helper()
	reg, _, err := testkit.LoadExampleSuite(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("LoadExampleSuite: %v", err)
	}
	targets := make(map[string]contract.TargetSpec, len(reg.Targets))
	for _, tg := range reg.Targets {
		targets[tg.ID] = tg
	}
	for _, wf := range reg.Workflows {
		if wf.ID == id {
			return reg, wf, targets
		}
	}
	t.Fatalf("workflow %q not found in examples/registry.json", id)
	return contract.Registry{}, contract.WorkflowSpec{}, nil
}

func makeTriggerJournal(seq uint64, ev contract.Event) *contract.JournalRecord {
	ek, _ := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
	dig, _ := contract.EventContentDigest(ev)
	recAt, _ := contract.ParseUTC(ev.OccurredAt)
	return &contract.JournalRecord{
		Seq:           seq,
		Kind:          contract.JournalFact,
		EventKey:      ek,
		ContentDigest: dig,
		Event:         ev,
		RecordedAt:    recAt,
		Principal:     "ci-runner",
		PolicyDigest:  contract.FixtureEvidenceDigest("policy", 1),
	}
}

func toCommand(cmd contract.EffectCommand, policyDig contract.Digest) contract.Command {
	return contract.Command{
		EffectKey:        cmd.EffectKey,
		RunKey:           cmd.RunKey,
		Namespace:        cmd.Namespace,
		StepID:           cmd.StepID,
		Iteration:        cmd.Iteration,
		MemberID:         cmd.MemberID,
		Attempt:          cmd.Attempt,
		Target:           cmd.Target,
		Inputs:           cmd.Inputs,
		PredecessorRefs:  cmd.PredecessorRefs,
		ClaimPins:        cmd.ClaimPins,
		DeadlineAt:       cmd.DeadlineAt,
		PolicyDigest:     policyDig,
		LeaseEpoch:       1,
		InputFingerprint: cmd.Target.ContentDigest,
	}
}

func TestWorkflowReducer_JoinIsolationAndPinChecks_C04(t *testing.T) {
	ctx := context.Background()
	_, auditWF, targets := loadExampleWorkflow(t, "audit")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	// Trigger concurrent build 42 and build 43.
	ev42 := testkit.BuildAcceptedEvent("demo", "b42", t0)
	ev43 := testkit.BuildAcceptedEvent("demo", "b43", t0)

	dec42, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(1, ev42),
	})
	if err != nil {
		t.Fatalf("Reduce trigger b42: %v", err)
	}
	state42 := dec42.NextState
	if state42.Status != contract.WorkflowReady || len(dec42.Commands) != 2 {
		t.Fatalf("b42 state=%s cmds=%d, want ready/2", state42.Status, len(dec42.Commands))
	}

	dec43, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(2, ev43),
	})
	if err != nil {
		t.Fatalf("Reduce trigger b43: %v", err)
	}
	state43 := dec43.NextState
	if state42.RunKey == state43.RunKey {
		t.Fatal("distinct builds collided on RunKey")
	}

	// Start lint and test for both builds.
	handles42 := map[string]contract.Handle{}
	cmds42 := map[string]contract.EffectCommand{}
	for _, c := range dec42.Commands {
		h, err := exec.Start(ctx, toCommand(c, polDig))
		if err != nil {
			t.Fatalf("Start b42 %s: %v", c.StepID, err)
		}
		handles42[c.StepID] = h
		cmds42[c.StepID] = c
		obsRun := contract.Observation{Handle: h, EffectKey: c.EffectKey, Status: contract.EffectRunning, ObservedAt: clk.Now()}
		dRun, err := red.Reduce(state42, contract.ReducerInput{
			Kind:         contract.InputEffectObservation,
			Now:          clk.Now(),
			PolicyDigest: polDig,
			Definition:   auditWF,
			Targets:      targets,
			StepID:       c.StepID,
			Attempt:      1,
			EffectKey:    c.EffectKey,
			Observation:  &obsRun,
		})
		if err != nil {
			t.Fatalf("Reduce running %s: %v", c.StepID, err)
		}
		state42 = dRun.NextState
	}

	handles43 := map[string]contract.Handle{}
	cmds43 := map[string]contract.EffectCommand{}
	for _, c := range dec43.Commands {
		h, err := exec.Start(ctx, toCommand(c, polDig))
		if err != nil {
			t.Fatalf("Start b43 %s: %v", c.StepID, err)
		}
		handles43[c.StepID] = h
		cmds43[c.StepID] = c
	}

	// Accept build 43 lint and attempt to inject its receipt into build 42 -> MUST be ignored (no cross-build join)!
	obs43Lint, _ := exec.Accept(handles43["lint"])
	ev43Lint, err := exec.Verify(ctx, testkit.PinsForCommand(toCommand(cmds43["lint"], polDig), handles43["lint"]), obs43Lint)
	if err != nil {
		t.Fatalf("Verify b43 lint: %v", err)
	}
	crossDec, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Evidence:     &ev43Lint,
	})
	if err != nil {
		t.Fatalf("Reduce cross-build: %v", err)
	}
	if !crossDec.Ignored || crossDec.Reason != contract.ReasonReceiptMismatch {
		t.Fatalf("cross-build receipt should be ignored with ReasonReceiptMismatch, got ignored=%v reason=%s", crossDec.Ignored, crossDec.Reason)
	}
	state42 = crossDec.NextState

	// Unverified EffectCompleted observation MUST NOT unlock summarize or promote member to accepted.
	obsComp42Lint, _ := exec.Accept(handles42["lint"])
	dComp, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Observation:  &obsComp42Lint,
	})
	if err != nil {
		t.Fatalf("Reduce EffectCompleted: %v", err)
	}
	if dComp.NextState.Members["lint"].Status != contract.EffectCompleted || len(dComp.Commands) != 0 {
		t.Fatalf("EffectCompleted should stay completed without unlocking sink, got status=%s cmds=%d", dComp.NextState.Members["lint"].Status, len(dComp.Commands))
	}
	state42 = dComp.NextState

	// Spoofed EffectAccepted observation without InputEffectEvidence MUST be ignored (ReasonProofMissing).
	spoofObs := obsComp42Lint
	spoofObs.Status = contract.EffectAccepted
	dSpoof, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Observation:  &spoofObs,
	})
	if err != nil || !dSpoof.Ignored || dSpoof.Reason != contract.ReasonProofMissing {
		t.Fatalf("unverified EffectAccepted observation must fail closed, got ignored=%v reason=%s err=%v", dSpoof.Ignored, dSpoof.Reason, err)
	}
	state42 = dSpoof.NextState

	// Downgraded VerifyCompleted Evidence on VerifyAccepted target MUST be rejected.
	verified42Lint, err := exec.Verify(ctx, testkit.PinsForCommand(toCommand(cmds42["lint"], polDig), handles42["lint"]), obsComp42Lint)
	if err != nil {
		t.Fatalf("Verify b42 lint: %v", err)
	}
	downgradedEv := verified42Lint
	downgradedEv.Level = contract.VerifyCompleted
	dLow, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Evidence:     &downgradedEv,
	})
	if err != nil || !dLow.Ignored || dLow.Reason != contract.ReasonVerifyLevelLow {
		t.Fatalf("downgraded VerifyCompleted must be ignored, got ignored=%v reason=%s err=%v", dLow.Ignored, dLow.Reason, err)
	}
	state42 = dLow.NextState

	// Wrong attempt pin MUST be ignored.
	dStaleAtt, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      2,
		EffectKey:    cmds42["lint"].EffectKey,
		Evidence:     &verified42Lint,
	})
	if err != nil || !dStaleAtt.Ignored || dStaleAtt.Reason != contract.ReasonReceiptMismatch {
		t.Fatalf("wrong attempt receipt must be ignored, got ignored=%v reason=%s err=%v", dStaleAtt.Ignored, dStaleAtt.Reason, err)
	}
	state42 = dStaleAtt.NextState

	// Accept valid lint:1 -> summarize still waits on test:1.
	dLintAcc, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Evidence:     &verified42Lint,
	})
	if err != nil || len(dLintAcc.Commands) != 0 {
		t.Fatalf("lint acceptance alone must not start summarize: cmds=%d err=%v", len(dLintAcc.Commands), err)
	}
	state42 = dLintAcc.NextState

	// Duplicate lint:1 receipt must be ignored cleanly.
	dDupLint, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    cmds42["lint"].EffectKey,
		Evidence:     &verified42Lint,
	})
	if err != nil || !dDupLint.Ignored || dDupLint.Reason != contract.ReasonDuplicateEvent {
		t.Fatalf("duplicate lint receipt: ignored=%v reason=%s err=%v", dDupLint.Ignored, dDupLint.Reason, err)
	}
	state42 = dDupLint.NextState

	// Accept test:1 -> join unlocks summarize ONCE with both predecessor ArtifactRefs!
	obs42Test, _ := exec.Accept(handles42["test"])
	verified42Test, err := exec.Verify(ctx, testkit.PinsForCommand(toCommand(cmds42["test"], polDig), handles42["test"]), obs42Test)
	if err != nil {
		t.Fatalf("Verify b42 test: %v", err)
	}
	dTestAcc, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "test",
		Attempt:      1,
		EffectKey:    cmds42["test"].EffectKey,
		Evidence:     &verified42Test,
	})
	if err != nil || len(dTestAcc.Commands) != 1 || dTestAcc.Commands[0].StepID != "summarize" {
		t.Fatalf("expected summarize unlocked after both lint & test accepted: cmds=%+v err=%v", dTestAcc.Commands, err)
	}
	sumCmd := dTestAcc.Commands[0]
	if sumCmd.PredecessorRefs["lint"].Digest != verified42Lint.OutputDigest || sumCmd.PredecessorRefs["test"].Digest != verified42Test.OutputDigest {
		t.Fatalf("summarize predecessor refs mismatch: %+v", sumCmd.PredecessorRefs)
	}
	state42 = dTestAcc.NextState

	// Accept summarize -> workflow succeeds with 1 workflow.succeeded derived event!
	hSum, _ := exec.Start(ctx, toCommand(sumCmd, polDig))
	obsSum, _ := exec.Accept(hSum)
	verSum, _ := exec.Verify(ctx, testkit.PinsForCommand(toCommand(sumCmd, polDig), hSum), obsSum)
	dDone, err := red.Reduce(state42, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          clk.Now(),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "summarize",
		Attempt:      1,
		EffectKey:    sumCmd.EffectKey,
		Evidence:     &verSum,
	})
	if err != nil {
		t.Fatalf("Reduce summarize accept: %v", err)
	}
	if dDone.NextState.Status != contract.WorkflowSucceeded {
		t.Fatalf("final status = %s, want succeeded", dDone.NextState.Status)
	}
	var hasWfSucc bool
	for _, ev := range dDone.DerivedEvents {
		if ev.Type == contract.TopicWorkflowSucceeded {
			hasWfSucc = true
		}
	}
	if !hasWfSucc {
		t.Fatal("missing workflow.succeeded derived event")
	}
}

func TestWorkflowReducer_RejectedMemberNeverUnlocksSink_C04(t *testing.T) {
	_, auditWF, targets := loadExampleWorkflow(t, "audit")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	ev := testkit.BuildAcceptedEvent("demo", "b42", t0)
	dec0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(1, ev),
	})
	if err != nil {
		t.Fatalf("trigger: %v", err)
	}
	st := dec0.NextState
	lintCmd := dec0.Commands[0]
	testCmd := dec0.Commands[1]
	if lintCmd.StepID != "lint" {
		lintCmd, testCmd = testCmd, lintCmd
	}

	// Mark test running with handle test:1, then reject lint:1.
	decRun, err := red.Reduce(st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "test",
		Attempt:      1,
		EffectKey:    testCmd.EffectKey,
		Observation:  &contract.Observation{Handle: "test:1", EffectKey: testCmd.EffectKey, Status: contract.EffectRunning, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil {
		t.Fatalf("test running: %v", err)
	}
	st = decRun.NextState

	decRej, err := red.Reduce(st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(2 * time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    lintCmd.EffectKey,
		Observation:  &contract.Observation{Handle: "lint:1", EffectKey: lintCmd.EffectKey, Status: contract.EffectRejected, ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonRejected, ObservedAt: t0.Add(2 * time.Second)},
	})
	if err != nil {
		t.Fatalf("lint reject: %v", err)
	}
	if decRej.NextState.Status != contract.WorkflowFailed {
		t.Fatalf("status after required member rejection = %s, want failed", decRej.NextState.Status)
	}
	if len(decRej.Commands) != 0 {
		t.Fatalf("summarize or any command must not unlock on rejection: %+v", decRej.Commands)
	}
	if len(decRej.Cancellations) != 1 || decRej.Cancellations[0].Handle != "test:1" {
		t.Fatalf("expected best-effort cancel for active sibling test:1, got %+v", decRej.Cancellations)
	}
	if len(decRej.DeadLetters) != 1 || decRej.DeadLetters[0].Reason != contract.ReasonRejected {
		t.Fatalf("expected dead letter for rejected member, got %+v", decRej.DeadLetters)
	}

	// Subsequent acceptance of test:1 on terminal failed workflow MUST be ignored and NEVER unlock summarize.
	lateEv := contract.Evidence{
		Verified:     true,
		Level:        contract.VerifyAccepted,
		ReceiptRef:   "testkit:test:1:att1",
		Handle:       "test:1",
		EffectKey:    testCmd.EffectKey,
		RunKey:       st.RunKey,
		OutputDigest: contract.FixtureEvidenceDigest("out", 1),
		CompletedAt:  t0.Add(3 * time.Second),
		VerifiedAt:   t0.Add(3 * time.Second),
		PolicyDigest: polDig,
	}
	decLate, err := red.Reduce(decRej.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          t0.Add(3 * time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "test",
		Attempt:      1,
		EffectKey:    testCmd.EffectKey,
		Evidence:     &lateEv,
	})
	if err != nil {
		t.Fatalf("late evidence: %v", err)
	}
	if !decLate.Ignored || decLate.NextState.Status != contract.WorkflowFailed || len(decLate.Commands) != 0 {
		t.Fatalf("late evidence mutated terminal workflow or unlocked sink: %+v", decLate)
	}
	if len(decLate.NextState.UnresolvedHandles) != 0 {
		t.Fatalf("late terminal evidence should remove settled handle from UnresolvedHandles: %v", decLate.NextState.UnresolvedHandles)
	}
}

func TestWorkflowReducer_RetriesDeadlinesCancellationUnknownAndPermanentErrors_C08(t *testing.T) {
	_, auditWF, targets := loadExampleWorkflow(t, "audit")
	// Configure lint with 3 attempts and default retry delays (1, 2, 4s).
	wfRetry := auditWF
	wfRetry.Steps = slices.Clone(auditWF.Steps)
	for i := range wfRetry.Steps {
		if wfRetry.Steps[i].ID == "lint" {
			wfRetry.Steps[i].Attempts = 3
		}
	}

	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	ev := testkit.BuildAcceptedEvent("demo", "b42", t0)
	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   wfRetry,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(1, ev),
	})
	if err != nil {
		t.Fatalf("trigger: %v", err)
	}
	st := d0.NextState
	lintEff1 := st.Members["lint"].EffectKey

	// Transient failure #1 -> retry attempt 2 scheduled at +1s.
	dR1, err := red.Reduce(st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(5 * time.Second),
		PolicyDigest: polDig,
		Definition:   wfRetry,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    lintEff1,
		Observation:  &contract.Observation{Handle: "lint:1", EffectKey: lintEff1, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(5 * time.Second)},
	})
	if err != nil {
		t.Fatalf("transient fail 1: %v", err)
	}
	st = dR1.NextState
	if st.Members["lint"].Attempt != 2 || len(dR1.Commands) != 1 || !dR1.Commands[0].NotBefore.Equal(t0.Add(6*time.Second)) {
		t.Fatalf("expected attempt 2 at +1s, got m=%+v cmds=%+v", st.Members["lint"], dR1.Commands)
	}
	lintEff2 := st.Members["lint"].EffectKey

	// Transient failure #2 -> retry attempt 3 scheduled at +2s.
	dR2, err := red.Reduce(st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(7 * time.Second),
		PolicyDigest: polDig,
		Definition:   wfRetry,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      2,
		EffectKey:    lintEff2,
		Observation:  &contract.Observation{Handle: "lint:2", EffectKey: lintEff2, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(7 * time.Second)},
	})
	if err != nil {
		t.Fatalf("transient fail 2: %v", err)
	}
	st = dR2.NextState
	if st.Members["lint"].Attempt != 3 || !dR2.Commands[0].NotBefore.Equal(t0.Add(9*time.Second)) {
		t.Fatalf("expected attempt 3 at +2s, got m=%+v cmds=%+v", st.Members["lint"], dR2.Commands)
	}
	lintEff3 := st.Members["lint"].EffectKey

	// Transient failure #3 (exhausts MaxAttempts=3) -> dead letter + WorkflowFailed.
	dR3, err := red.Reduce(st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(10 * time.Second),
		PolicyDigest: polDig,
		Definition:   wfRetry,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      3,
		EffectKey:    lintEff3,
		Observation:  &contract.Observation{Handle: "lint:3", EffectKey: lintEff3, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(10 * time.Second)},
	})
	if err != nil {
		t.Fatalf("transient fail 3: %v", err)
	}
	if dR3.NextState.Status != contract.WorkflowFailed || len(dR3.DeadLetters) != 1 || dR3.DeadLetters[0].Reason != contract.ReasonRetriesExhausted {
		t.Fatalf("expected WorkflowFailed + ReasonRetriesExhausted dead letter, got status=%s dl=%+v", dR3.NextState.Status, dR3.DeadLetters)
	}

	// Permanent input error (path traversal / missing allowlisted field) -> dead letter + failed, no raw payload in Diagnostic.
	badEv := contract.Event{
		Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
		ID: "b-bad", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
		Data: map[string]any{"artifact_ref": "../secret/token"},
	}
	dBadInput, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(2, badEv),
	})
	if err != nil {
		t.Fatalf("permanent input error trigger: %v", err)
	}
	if dBadInput.NextState.Status != contract.WorkflowFailed || len(dBadInput.DeadLetters) != 1 || len(dBadInput.Commands) != 0 {
		t.Fatalf("expected WorkflowFailed + dead letter + 0 starts on path traversal input, got status=%s dl=%+v cmds=%d", dBadInput.NextState.Status, dBadInput.DeadLetters, len(dBadInput.Commands))
	}
	if strings.Contains(dBadInput.DeadLetters[0].Diagnostic, "secret") {
		t.Fatalf("dead letter leaked raw input payload: %q", dBadInput.DeadLetters[0].Diagnostic)
	}

	// Unknown external outcome -> WorkflowUncertain -> operator resolve with and without Evidence.
	dUnkStart, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(3, testkit.BuildAcceptedEvent("demo", "b-unk", t0)),
	})
	stU := dUnkStart.NextState
	lintU := stU.Members["lint"].EffectKey
	dUnk, err := red.Reduce(stU, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    lintU,
		Observation:  &contract.Observation{Handle: "lint:9", EffectKey: lintU, Status: contract.EffectUnknown, Reason: contract.ReasonDispatchUnknown, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dUnk.NextState.Status != contract.WorkflowUncertain {
		t.Fatalf("expected WorkflowUncertain, got status=%s err=%v", dUnk.NextState.Status, err)
	}
	// Operator resolve to accepted WITHOUT verified Evidence must fail closed!
	if _, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind:               contract.InputOperatorResolve,
		Now:                t0.Add(2 * time.Second),
		PolicyDigest:       polDig,
		Definition:         auditWF,
		Targets:            targets,
		EffectKey:          lintU,
		OperatorResolution: &contract.OperatorResolution{Operator: "operator", Justification: "manual", EffectKey: lintU, TargetStatus: "accepted", ResolvedAt: t0.Add(2 * time.Second)},
	}); !contract.IsReason(err, contract.ReasonProofMissing) {
		t.Fatalf("expected ReasonProofMissing when resolving accepted without Evidence, got %v", err)
	}
	// Operator resolve to failed closes workflow with audit record.
	dResFail, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind:               contract.InputOperatorResolve,
		Now:                t0.Add(2 * time.Second),
		PolicyDigest:       polDig,
		Definition:         auditWF,
		Targets:            targets,
		EffectKey:          lintU,
		OperatorResolution: &contract.OperatorResolution{Operator: "operator", Justification: "confirmed not started", EffectKey: lintU, TargetStatus: "failed", ResolvedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || dResFail.NextState.Status != contract.WorkflowFailed || len(dResFail.AuditRecords) == 0 {
		t.Fatalf("expected WorkflowFailed + audit on operator fail resolve, got status=%s err=%v", dResFail.NextState.Status, err)
	}

	// Cancellation preserves unresolved handles and makes terminal state immutable.
	dCanStart, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		TriggerEvent: makeTriggerJournal(4, testkit.BuildAcceptedEvent("demo", "b-can", t0)),
	})
	stC := dCanStart.NextState
	dCRun, _ := red.Reduce(stC, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		StepID:       "lint",
		Attempt:      1,
		EffectKey:    stC.Members["lint"].EffectKey,
		Observation:  &contract.Observation{Handle: "lint:10", EffectKey: stC.Members["lint"].EffectKey, Status: contract.EffectRunning, ObservedAt: t0.Add(time.Second)},
	})
	dCan, err := red.Reduce(dCRun.NextState, contract.ReducerInput{
		Kind:         contract.InputCancel,
		Now:          t0.Add(2 * time.Second),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		Reason:       contract.ReasonCancelled,
	})
	if err != nil || dCan.NextState.Status != contract.WorkflowCancelled || len(dCan.NextState.UnresolvedHandles) != 1 {
		t.Fatalf("expected WorkflowCancelled with 1 unresolved handle, got status=%s handles=%v err=%v", dCan.NextState.Status, dCan.NextState.UnresolvedHandles, err)
	}
	// Workflow deadline timer firing after cancellation is ignored and cannot mutate Cancelled -> TimedOut!
	dLateTimer, err := red.Reduce(dCan.NextState, contract.ReducerInput{
		Kind:         contract.InputTimer,
		Now:          t0.Add(time.Hour),
		PolicyDigest: polDig,
		Definition:   auditWF,
		Targets:      targets,
		Timer:        &contract.TimerFiring{Kind: contract.TimerWorkflowEnd, OwnerKey: string(dCan.RunKey), Generation: 1, DueAt: dCan.NextState.DeadlineAt, FiredAt: t0.Add(time.Hour)},
	})
	if err != nil || !dLateTimer.Ignored || dLateTimer.NextState.Status != contract.WorkflowCancelled {
		t.Fatalf("late timer altered terminal cancelled state: %+v, err=%v", dLateTimer, err)
	}
}

func TestWorkflowReducer_GuardWaitAllowAndBlock(t *testing.T) {
	_, dailyWF, targets := loadExampleWorkflow(t, "daily")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	occKey, _ := contract.OccurrenceKey("demo", "daily", 1, t0)
	red := New()

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   dailyWF,
		Targets:      targets,
		Occurrence:   &contract.ScheduledOccurrence{OccurrenceKey: occKey, Namespace: "demo", ScheduleID: "daily", Version: 1, NominalUTC: t0, FiredAt: t0},
	})
	if err != nil || d0.NextState.Status != contract.WorkflowWaiting || len(d0.Commands) != 0 {
		t.Fatalf("daily guarded workflow should start waiting with 0 commands: status=%s cmds=%d err=%v", d0.NextState.Status, len(d0.Commands), err)
	}

	// GuardWait attaches RepairRequest and keeps waiting.
	repKey, _ := contract.RepairKey("demo", "release", 1, "assessment", contract.FixtureEvidenceDigest("fp", 1), contract.FixtureEvidenceDigest("b", 1), 0)
	dWait, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind:         contract.InputGuardEvaluation,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   dailyWF,
		Targets:      targets,
		StepID:       "snapshot",
		GuardResult: &contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        contract.GuardWait,
			Reason:         contract.ReasonClaimStale,
			GraphID:        "release",
			GraphEpoch:     1,
			StaleClaims:    []string{"assessment"},
			RepairRequests: []contract.RepairRequest{{Namespace: "demo", GraphID: "release", ClaimID: "assessment", RunKey: d0.RunKey, StepID: "snapshot"}},
			EvaluatedAt:    t0,
		},
	})
	_ = repKey
	if err != nil || dWait.NextState.Status != contract.WorkflowWaiting || len(dWait.RepairRequests) != 1 || len(dWait.Commands) != 0 {
		t.Fatalf("GuardWait mismatch: status=%s repairs=%d cmds=%d err=%v", dWait.NextState.Status, len(dWait.RepairRequests), len(dWait.Commands), err)
	}

	// GuardAllow unlocks snapshot with ClaimPins.
	pin := contract.ClaimPin{GraphID: "release", GraphEpoch: 1, ClaimID: "assessment", Revision: 2, EvidenceSHA256: contract.FixtureEvidenceDigest("assessment", 2), Expiry: t0.Add(6 * time.Hour), Fingerprint: contract.FixtureEvidenceDigest("fp", 2)}
	dAllow, err := red.Reduce(dWait.NextState, contract.ReducerInput{
		Kind:         contract.InputGuardEvaluation,
		Now:          t0.Add(5 * time.Second),
		PolicyDigest: polDig,
		Definition:   dailyWF,
		Targets:      targets,
		StepID:       "snapshot",
		GuardResult: &contract.GuardEvaluation{
			Fresh:          true,
			Outcome:        contract.GuardAllow,
			GraphID:        "release",
			GraphEpoch:     1,
			SnapshotDigest: pin.Fingerprint,
			ClaimPins:      map[string]contract.ClaimPin{"assessment": pin},
			EvaluatedAt:    t0.Add(5 * time.Second),
		},
	})
	if err != nil || dAllow.NextState.Status != contract.WorkflowReady || len(dAllow.Commands) != 1 || dAllow.Commands[0].ClaimPins["assessment"].Revision != 2 {
		t.Fatalf("GuardAllow mismatch: status=%s cmds=%+v err=%v", dAllow.NextState.Status, dAllow.Commands, err)
	}

	// GuardBlocked transitions waiting workflow to WorkflowBlocked.
	dBlk, err := red.Reduce(dWait.NextState, contract.ReducerInput{
		Kind:         contract.InputGuardEvaluation,
		Now:          t0.Add(5 * time.Second),
		PolicyDigest: polDig,
		Definition:   dailyWF,
		Targets:      targets,
		StepID:       "snapshot",
		GuardResult: &contract.GuardEvaluation{
			Fresh:         false,
			Outcome:       contract.GuardBlocked,
			Reason:        contract.ReasonClaimRevoked,
			GraphID:       "release",
			GraphEpoch:    1,
			RevokedClaims: []string{"source"},
			EvaluatedAt:   t0.Add(5 * time.Second),
		},
	})
	if err != nil || dBlk.NextState.Status != contract.WorkflowBlocked || dBlk.NextState.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("GuardBlocked mismatch: status=%s reason=%s err=%v", dBlk.NextState.Status, dBlk.NextState.Reason, err)
	}
}

func TestWorkflowReducer_PropertyReplayEquality_C03_C04(t *testing.T) {
	_, auditWF, targets := loadExampleWorkflow(t, "audit")
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	for seed := int64(1); seed <= 40; seed++ {
		gen := testkit.NewGenerator(seed)
		t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

		wf := auditWF
		wf.Steps = slices.Clone(auditWF.Steps)
		for i := range wf.Steps {
			if wf.Steps[i].ID == "lint" || wf.Steps[i].ID == "test" {
				wf.Steps[i].Attempts = 2
			}
		}

		var inputs []contract.ReducerInput
		var st contract.WorkflowState

		// Step 0: trigger.
		ev := testkit.BuildAcceptedEvent("demo", fmt.Sprintf("b-%d", seed), t0)
		in0 := contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          t0,
			PolicyDigest: polDig,
			Definition:   wf,
			Targets:      targets,
			TriggerEvent: makeTriggerJournal(uint64(seed), ev),
		}
		d0, err := red.Reduce(st, in0)
		if err != nil {
			t.Fatalf("seed %d trigger: %v", seed, err)
		}
		inputs = append(inputs, in0)
		st = d0.NextState

		// Randomly advance steps up to 12 events.
		now := t0
		for step := 1; step <= 12; step++ {
			now = now.Add(time.Duration(gen.IntN(5)+1) * time.Second)
			var nextIn contract.ReducerInput

			// Collect active pending/running members deterministically.
			var activeSteps []string
			for _, sid := range []string{"lint", "summarize", "test"} {
				m := st.Members[sid]
				if m.Attempt > 0 && !m.Status.IsTerminal() {
					activeSteps = append(activeSteps, sid)
				}
			}

			if len(activeSteps) == 0 || gen.IntN(10) == 0 {
				if gen.IntN(2) == 0 {
					nextIn = contract.ReducerInput{
						Kind:         contract.InputCancel,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						Reason:       contract.ReasonCancelled,
					}
				} else {
					nextIn = contract.ReducerInput{
						Kind:         contract.InputTimer,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						Timer:        &contract.TimerFiring{Kind: contract.TimerWorkflowEnd, OwnerKey: string(st.RunKey), Generation: 1, DueAt: st.DeadlineAt, FiredAt: now},
					}
				}
			} else {
				sid := activeSteps[gen.IntN(len(activeSteps))]
				m := st.Members[sid]
				switch gen.IntN(4) {
				case 0: // Evidence accepted
					nextIn = contract.ReducerInput{
						Kind:         contract.InputEffectEvidence,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						StepID:       sid,
						Attempt:      m.Attempt,
						EffectKey:    m.EffectKey,
						Evidence: &contract.Evidence{
							Verified:     true,
							Level:        contract.VerifyAccepted,
							ReceiptRef:   fmt.Sprintf("rcpt:%s:%d:%d", sid, seed, m.Attempt),
							Handle:       contract.Handle(fmt.Sprintf("%s:%d", sid, m.Attempt)),
							EffectKey:    m.EffectKey,
							RunKey:       st.RunKey,
							OutputDigest: contract.FixtureEvidenceDigest(sid, uint64(seed)+uint64(m.Attempt)),
							CompletedAt:  now,
							VerifiedAt:   now,
							PolicyDigest: polDig,
						},
					}
				case 1: // Transient failure
					nextIn = contract.ReducerInput{
						Kind:         contract.InputEffectObservation,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						StepID:       sid,
						Attempt:      m.Attempt,
						EffectKey:    m.EffectKey,
						Observation:  &contract.Observation{Handle: contract.Handle(fmt.Sprintf("%s:%d", sid, m.Attempt)), EffectKey: m.EffectKey, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: now},
					}
				case 2: // Running observation
					nextIn = contract.ReducerInput{
						Kind:         contract.InputEffectObservation,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						StepID:       sid,
						Attempt:      m.Attempt,
						EffectKey:    m.EffectKey,
						Observation:  &contract.Observation{Handle: contract.Handle(fmt.Sprintf("%s:%d", sid, m.Attempt)), EffectKey: m.EffectKey, Status: contract.EffectRunning, ObservedAt: now},
					}
				case 3: // Reject
					nextIn = contract.ReducerInput{
						Kind:         contract.InputEffectObservation,
						Now:          now,
						PolicyDigest: polDig,
						Definition:   wf,
						Targets:      targets,
						StepID:       sid,
						Attempt:      m.Attempt,
						EffectKey:    m.EffectKey,
						Observation:  &contract.Observation{Handle: contract.Handle(fmt.Sprintf("%s:%d", sid, m.Attempt)), EffectKey: m.EffectKey, Status: contract.EffectRejected, ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonRejected, ObservedAt: now},
					}
				}
			}

			dec, err := red.Reduce(st, nextIn)
			if err != nil {
				t.Fatalf("seed %d step %d reduce: %v", seed, step, err)
			}
			inputs = append(inputs, nextIn)
			st = dec.NextState
		}

		// Replay the exact input sequence from zero state and assert identical decision digests.
		var replaySt contract.WorkflowState
		for idx, in := range inputs {
			origDec, _ := red.Reduce(func() contract.WorkflowState {
				s := contract.WorkflowState{}
				for k := 0; k < idx; k++ {
					d, _ := red.Reduce(s, inputs[k])
					s = d.NextState
				}
				return s
			}(), in)
			repDec, err := red.Reduce(replaySt, in)
			if err != nil {
				t.Fatalf("seed %d replay step %d: %v", seed, idx, err)
			}
			if repDec.InputDigest != origDec.InputDigest || repDec.StateDigest != origDec.StateDigest || repDec.IntentsDigest != origDec.IntentsDigest {
				t.Fatalf("seed %d step %d replay digest mismatch: orig=(%s,%s,%s) rep=(%s,%s,%s)",
					seed, idx, origDec.InputDigest, origDec.StateDigest, origDec.IntentsDigest,
					repDec.InputDigest, repDec.StateDigest, repDec.IntentsDigest)
			}
			replaySt = repDec.NextState
		}
	}
}

func TestWorkflowReducer_OptionalMembersCompletionOnlyJoinAndGuardTimeout(t *testing.T) {
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	// 1. Completion-only target cannot satisfy a join predecessor.
	compTargets := map[string]contract.TargetSpec{
		"comp": {ID: "comp", Pipeline: "comp-v1", Verify: contract.VerifyCompleted},
		"sink": {ID: "sink", Pipeline: "sink-v1", Verify: contract.VerifyAccepted},
	}
	compWF := contract.WorkflowSpec{
		ID:        "comp-join",
		Version:   1,
		DeadlineS: 600,
		On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "pre", Target: "comp", Input: []string{}, After: []string{}},
			{ID: "final", Target: "sink", Input: []string{}, After: []string{"pre"}},
		},
	}
	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   compWF,
		Targets:      compTargets,
		TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "b-comp", t0)),
	})
	if err != nil {
		t.Fatalf("comp-join trigger: %v", err)
	}
	preEff := d0.NextState.Members["pre"].EffectKey
	dCompAcc, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   compWF,
		Targets:      compTargets,
		StepID:       "pre",
		Attempt:      1,
		EffectKey:    preEff,
		Evidence: &contract.Evidence{
			Verified:     true,
			Level:        contract.VerifyCompleted,
			ReceiptRef:   "comp:1",
			Handle:       "comp:1",
			EffectKey:    preEff,
			RunKey:       d0.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("comp", 1),
			CompletedAt:  t0.Add(time.Second),
			VerifiedAt:   t0.Add(time.Second),
			PolicyDigest: polDig,
		},
	})
	if err != nil {
		t.Fatalf("comp evidence: %v", err)
	}
	if len(dCompAcc.Commands) != 0 || dCompAcc.NextState.Status == contract.WorkflowSucceeded {
		t.Fatalf("completion-only predecessor must not unlock join sink or succeed workflow: cmds=%d status=%s", len(dCompAcc.Commands), dCompAcc.NextState.Status)
	}

	// 2. Optional leaf fails while required step succeeds -> workflow succeeds.
	optTargets := map[string]contract.TargetSpec{
		"req": {ID: "req", Pipeline: "req-v1", Verify: contract.VerifyAccepted},
		"opt": {ID: "opt", Pipeline: "opt-v1", Verify: contract.VerifyAccepted},
	}
	optWF := contract.WorkflowSpec{
		ID:        "opt-leaf",
		Version:   1,
		DeadlineS: 600,
		On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "required", Target: "req", Input: []string{}, After: []string{}},
			{ID: "advisory", Target: "opt", Input: []string{}, After: []string{}, Optional: true},
		},
	}
	dOpt0, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   optWF,
		Targets:      optTargets,
		TriggerEvent: makeTriggerJournal(2, testkit.BuildAcceptedEvent("demo", "b-opt", t0)),
	})
	dOptFail, err := red.Reduce(dOpt0.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   optWF,
		Targets:      optTargets,
		StepID:       "advisory",
		Attempt:      1,
		EffectKey:    dOpt0.NextState.Members["advisory"].EffectKey,
		Observation:  &contract.Observation{Handle: "opt:1", EffectKey: dOpt0.NextState.Members["advisory"].EffectKey, Status: contract.EffectFailed, ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonFailed, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dOptFail.NextState.Status.IsTerminal() {
		t.Fatalf("optional leaf failure should not prematurely terminate workflow: status=%s err=%v", dOptFail.NextState.Status, err)
	}
	reqEff := dOptFail.NextState.Members["required"].EffectKey
	dOptDone, err := red.Reduce(dOptFail.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectEvidence,
		Now:          t0.Add(2 * time.Second),
		PolicyDigest: polDig,
		Definition:   optWF,
		Targets:      optTargets,
		StepID:       "required",
		Attempt:      1,
		EffectKey:    reqEff,
		Evidence: &contract.Evidence{
			Verified:     true,
			Level:        contract.VerifyAccepted,
			ReceiptRef:   "req:1",
			Handle:       "req:1",
			EffectKey:    reqEff,
			RunKey:       dOpt0.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("req", 1),
			CompletedAt:  t0.Add(2 * time.Second),
			VerifiedAt:   t0.Add(2 * time.Second),
			PolicyDigest: polDig,
		},
	})
	if err != nil || dOptDone.NextState.Status != contract.WorkflowSucceeded {
		t.Fatalf("workflow with optional leaf failure should succeed once required step accepted: status=%s err=%v", dOptDone.NextState.Status, err)
	}

	// 3. Optional predecessor of a required step fails -> workflow fails (cannot wait forever).
	optPredWF := contract.WorkflowSpec{
		ID:        "opt-pred",
		Version:   1,
		DeadlineS: 600,
		On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "advisory", Target: "opt", Input: []string{}, After: []string{}, Optional: true},
			{ID: "required", Target: "req", Input: []string{}, After: []string{"advisory"}},
		},
	}
	dOP0, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   optPredWF,
		Targets:      optTargets,
		TriggerEvent: makeTriggerJournal(3, testkit.BuildAcceptedEvent("demo", "b-op", t0)),
	})
	dOPFail, err := red.Reduce(dOP0.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   optPredWF,
		Targets:      optTargets,
		StepID:       "advisory",
		Attempt:      1,
		EffectKey:    dOP0.NextState.Members["advisory"].EffectKey,
		Observation:  &contract.Observation{Handle: "opt:2", EffectKey: dOP0.NextState.Members["advisory"].EffectKey, Status: contract.EffectRejected, ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonRejected, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dOPFail.NextState.Status != contract.WorkflowFailed {
		t.Fatalf("failed optional predecessor blocking required step should fail workflow: status=%s err=%v", dOPFail.NextState.Status, err)
	}

	// 4. Retry bounded by step deadline -> ReasonDeadlineExceeded.
	tightWF := contract.WorkflowSpec{
		ID:        "tight-retry",
		Version:   1,
		DeadlineS: 60,
		On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "s1", Target: "req", Input: []string{}, After: []string{}, Attempts: 3, RetryDelaysS: []int64{10}, DeadlineS: 5},
		},
	}
	dTight0, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          t0,
		PolicyDigest: polDig,
		Definition:   tightWF,
		Targets:      optTargets,
		TriggerEvent: makeTriggerJournal(4, testkit.BuildAcceptedEvent("demo", "b-tight", t0)),
	})
	dTightFail, err := red.Reduce(dTight0.NextState, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          t0.Add(time.Second),
		PolicyDigest: polDig,
		Definition:   tightWF,
		Targets:      optTargets,
		StepID:       "s1",
		Attempt:      1,
		EffectKey:    dTight0.NextState.Members["s1"].EffectKey,
		Observation:  &contract.Observation{Handle: "req:2", EffectKey: dTight0.NextState.Members["s1"].EffectKey, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dTightFail.NextState.Status != contract.WorkflowFailed || dTightFail.NextState.Reason != contract.ReasonDeadlineExceeded {
		t.Fatalf("retry exceeding step deadline should fail with ReasonDeadlineExceeded: status=%s reason=%s err=%v", dTightFail.NextState.Status, dTightFail.NextState.Reason, err)
	}
}

func TestWorkflowReducer_UncertainRecoveryUnblocksDownstreamSteps(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 4, 1, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	wf := contract.WorkflowSpec{
		ID:        "uncertain-recovery",
		Version:   1,
		DeadlineS: 300,
		On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "req", Input: []string{}, After: []string{}},
			{ID: "b", Target: "opt", Input: []string{}, After: []string{}, Optional: true},
			{ID: "c", Target: "req", Input: []string{}, After: []string{"a"}},
		},
	}
	targets := map[string]contract.TargetSpec{
		"req": {ID: "req", Pipeline: "req-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeIrreversible},
		"opt": {ID: "opt", Pipeline: "opt-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}

	setupUncertainAExecuted := func(t *testing.T, clk *testkit.FakeClock, exec *testkit.ScriptedExecutor) contract.WorkflowState {
		t.Helper()
		ev := testkit.BuildAcceptedEvent("demo", "b-unc", clk.Now())
		d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
			Kind: contract.InputTrigger, Now: clk.Now(), PolicyDigest: polDig,
			Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, ev),
		})
		if err != nil || len(d0.Commands) != 2 {
			t.Fatalf("trigger = (%+v, err=%v)", d0, err)
		}
		var stA, stB contract.EffectCommand
		for _, c := range d0.Commands {
			if c.StepID == "a" {
				stA = c
			} else if c.StepID == "b" {
				stB = c
			}
		}
		hA, _ := exec.Start(ctx, toCommand(stA, polDig))
		hB, _ := exec.Start(ctx, toCommand(stB, polDig))
		obsA, _ := exec.Inspect(ctx, hA)
		obsB, _ := exec.Inspect(ctx, hB)

		dRunA, err := red.Reduce(d0.NextState, contract.ReducerInput{
			Kind: contract.InputEffectObservation, Now: clk.Now(), PolicyDigest: polDig,
			Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: stA.EffectKey, Observation: &obsA,
		})
		if err != nil {
			t.Fatalf("obsA running: %v", err)
		}
		dRunB, err := red.Reduce(dRunA.NextState, contract.ReducerInput{
			Kind: contract.InputEffectObservation, Now: clk.Now(), PolicyDigest: polDig,
			Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: stB.EffectKey, Observation: &obsB,
		})
		if err != nil {
			t.Fatalf("obsB running: %v", err)
		}
		obsUnk, _ := exec.MarkUnknown(hB, contract.ReasonDispatchUnknown)
		dUnk, err := red.Reduce(dRunB.NextState, contract.ReducerInput{
			Kind: contract.InputEffectObservation, Now: clk.Now(), PolicyDigest: polDig,
			Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: stB.EffectKey, Observation: &obsUnk,
		})
		if err != nil || dUnk.NextState.Status != contract.WorkflowUncertain {
			t.Fatalf("expected WorkflowUncertain, got status=%s err=%v", dUnk.NextState.Status, err)
		}

		// Accept 'a' while 'b' is unknown -> 'c' MUST wait until uncertainty resolves.
		obsAccA, _ := exec.Accept(hA)
		evidA, err := exec.Verify(ctx, testkit.PinsForCommand(toCommand(stA, polDig), hA), obsAccA)
		if err != nil {
			t.Fatalf("Verify(a): %v", err)
		}
		dAccA, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
			Kind: contract.InputEffectEvidence, Now: clk.Now(), PolicyDigest: polDig,
			Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: stA.EffectKey, Evidence: &evidA,
		})
		if err != nil || len(dAccA.Commands) != 0 || dAccA.NextState.Members["c"].Attempt != 0 {
			t.Fatalf("c must defer during WorkflowUncertain: memberC=%+v cmds=%d err=%v", dAccA.NextState.Members["c"], len(dAccA.Commands), err)
		}
		return dAccA.NextState
	}

	for _, resolution := range []string{"failed", "obsolete", "cancelled"} {
		t.Run("OperatorResolve_"+resolution, func(t *testing.T) {
			clk := testkit.NewFakeClock(t0)
			exec := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
			state := setupUncertainAExecuted(t, clk, exec)
			mB := state.Members["b"]
			dRes, err := red.Reduce(state, contract.ReducerInput{
				Kind: contract.InputOperatorResolve, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
				Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
				OperatorResolution: &contract.OperatorResolution{
					Operator: "op", Justification: "operator recovery check",
					EffectKey: mB.EffectKey, TargetStatus: resolution, ResolvedAt: t0.Add(2 * time.Second),
				},
			})
			if err != nil {
				t.Fatalf("OperatorResolve(%s): %v", resolution, err)
			}
			if dRes.NextState.Status != contract.WorkflowRunning && dRes.NextState.Status != contract.WorkflowReady {
				t.Fatalf("OperatorResolve(%s) stuck in status=%s, want running/ready", resolution, dRes.NextState.Status)
			}
			if len(dRes.Commands) != 1 || dRes.Commands[0].StepID != "c" || dRes.NextState.Members["c"].Status != contract.EffectPending {
				t.Fatalf("OperatorResolve(%s) failed to enqueue sink c: cmds=%+v memberC=%+v", resolution, dRes.Commands, dRes.NextState.Members["c"])
			}
		})
	}

	for _, obsStatus := range []contract.EffectStatus{
		contract.EffectRunning,
		contract.EffectCompleted,
		contract.EffectRejected,
		contract.EffectFailed,
		contract.EffectCancelled,
	} {
		t.Run("Observation_"+string(obsStatus), func(t *testing.T) {
			clk := testkit.NewFakeClock(t0)
			exec := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
			state := setupUncertainAExecuted(t, clk, exec)
			mB := state.Members["b"]
			dObs, err := red.Reduce(state, contract.ReducerInput{
				Kind: contract.InputEffectObservation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
				Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
				Observation: &contract.Observation{
					Handle: mB.Handle, EffectKey: mB.EffectKey, Status: obsStatus,
					ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonFailed, ObservedAt: t0.Add(2 * time.Second),
				},
			})
			if err != nil {
				t.Fatalf("Observation(%s): %v", obsStatus, err)
			}
			if dObs.NextState.Status == contract.WorkflowUncertain {
				t.Fatalf("Observation(%s) left workflow stuck in WorkflowUncertain", obsStatus)
			}
			if len(dObs.Commands) != 1 || dObs.Commands[0].StepID != "c" || dObs.NextState.Members["c"].Status != contract.EffectPending {
				t.Fatalf("Observation(%s) failed to enqueue sink c: cmds=%+v memberC=%+v", obsStatus, dObs.Commands, dObs.NextState.Members["c"])
			}
		})
	}
}

func TestWorkflowReducer_AtomicEnqueueRollbackAndDistinctDeadLetters(t *testing.T) {
	t0 := time.Date(2031, 4, 2, 10, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}

	// 1. Root 'a' valid + root 'b' invalid mapping -> failWorkflow with ZERO EffectCommands & rolled back 'a'.
	wfFail := contract.WorkflowSpec{
		ID: "atomic-rollback", Version: 1, DeadlineS: 120,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "t", Input: []string{"artifact_ref"}, After: []string{}},
			{ID: "b", Target: "t", Input: []string{"missing_required_field"}, After: []string{}},
		},
	}
	dFail, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wfFail, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "rb1", t0)),
	})
	if err != nil {
		t.Fatalf("Reduce failed workflow: %v", err)
	}
	if dFail.NextState.Status != contract.WorkflowFailed || len(dFail.Commands) != 0 {
		t.Fatalf("expected WorkflowFailed with 0 emitted commands, got status=%s cmds=%d", dFail.NextState.Status, len(dFail.Commands))
	}
	if dFail.NextState.Members["a"].Attempt != 0 || dFail.NextState.Members["b"].Status != contract.EffectFailed {
		t.Fatalf("expected a rolled back (attempt=0), b=failed, got a=%+v b=%s", dFail.NextState.Members["a"], dFail.NextState.Members["b"].Status)
	}
	if len(dFail.DeadLetters) != 1 {
		t.Fatalf("expected 1 dead letter, got %d", len(dFail.DeadLetters))
	}

	// 2. Two optional steps failing mapping in one pass produce strictly distinct DeadLetterKeys.
	wfOpt := contract.WorkflowSpec{
		ID: "opt-dlq", Version: 1, DeadlineS: 120,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "t", Input: []string{"artifact_ref"}, After: []string{}},
			{ID: "opt1", Target: "t", Input: []string{"missing_1"}, After: []string{}, Optional: true},
			{ID: "opt2", Target: "t", Input: []string{"missing_2"}, After: []string{}, Optional: true},
		},
	}
	dOpt, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wfOpt, Targets: targets, TriggerEvent: makeTriggerJournal(2, testkit.BuildAcceptedEvent("demo", "rb2", t0)),
	})
	if err != nil {
		t.Fatalf("Reduce optional failures: %v", err)
	}
	if dOpt.NextState.Status == contract.WorkflowFailed || len(dOpt.Commands) != 1 || dOpt.Commands[0].StepID != "a" {
		t.Fatalf("expected 'a' enqueued while optional failures dead-lettered, status=%s cmds=%+v", dOpt.NextState.Status, dOpt.Commands)
	}
	if len(dOpt.DeadLetters) != 2 || dOpt.DeadLetters[0].DeadLetterKey == dOpt.DeadLetters[1].DeadLetterKey {
		t.Fatalf("expected 2 distinct dead letter keys, got %+v", dOpt.DeadLetters)
	}

	// 3. GuardAllow mapping failure rolls back partial batch cleanly.
	wfGuard := contract.WorkflowSpec{
		ID: "guard-rollback", Version: 1, DeadlineS: 120,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "g1", Target: "t", Input: []string{"artifact_ref"}, After: []string{}, RequiresFresh: &contract.GuardSpec{Graph: "release", Claims: []string{"c1"}, OnStale: contract.GuardRevalidateAndResume, WaitDeadlineS: 60}},
			{ID: "g2", Target: "t", Input: []string{"missing_guard_input"}, After: []string{}, RequiresFresh: &contract.GuardSpec{Graph: "release", Claims: []string{"c1"}, OnStale: contract.GuardRevalidateAndResume, WaitDeadlineS: 60}},
		},
	}
	dG0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wfGuard, Targets: targets, TriggerEvent: makeTriggerJournal(3, testkit.BuildAcceptedEvent("demo", "rb3", t0)),
	})
	if err != nil {
		t.Fatalf("guard trigger: %v", err)
	}
	dGFail, err := red.Reduce(dG0.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wfGuard, Targets: targets,
		GuardResult: &contract.GuardEvaluation{
			GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true,
			SnapshotDigest: contract.FixtureEvidenceDigest("snap", 1), EvaluatedAt: t0.Add(time.Second),
		},
	})
	if err != nil {
		t.Fatalf("GuardAllow rollback: %v", err)
	}
	if dGFail.NextState.Status != contract.WorkflowFailed || len(dGFail.Commands) != 0 || dGFail.NextState.Members["g1"].Attempt != 0 {
		t.Fatalf("expected GuardAllow permanent input error to fail with 0 commands & rolled back g1, got status=%s cmds=%d g1=%+v",
			dGFail.NextState.Status, len(dGFail.Commands), dGFail.NextState.Members["g1"])
	}
}

func TestWorkflowReducer_RejectsEmptyEvidencePins(t *testing.T) {
	t0 := time.Date(2031, 4, 3, 10, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	_, auditWF, targets := loadExampleWorkflow(t, "audit")

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "pin1", t0)),
	})
	if err != nil || len(d0.Commands) == 0 {
		t.Fatalf("trigger = (%+v, err=%v)", d0, err)
	}
	cmd := d0.Commands[0]
	dRun, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: cmd.StepID, Attempt: 1, EffectKey: cmd.EffectKey,
		Observation: &contract.Observation{Handle: "h-expected", EffectKey: cmd.EffectKey, Status: contract.EffectRunning, ObservedAt: t0},
	})
	if err != nil {
		t.Fatalf("running obs: %v", err)
	}

	// Empty handle when m.Handle != "" must be ignored/audited with ReasonReceiptMismatch.
	dBadH, err := red.Reduce(dRun.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: cmd.StepID, Attempt: 1, EffectKey: cmd.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r1",
			Handle: "", EffectKey: cmd.EffectKey, RunKey: dRun.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("out", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || !dBadH.Ignored || dBadH.Reason != contract.ReasonReceiptMismatch || len(dBadH.AuditRecords) != 1 {
		t.Fatalf("expected ignored ReasonReceiptMismatch for empty evidence handle, got ignored=%v reason=%s audits=%d err=%v",
			dBadH.Ignored, dBadH.Reason, len(dBadH.AuditRecords), err)
	}

	// Empty policy_digest when policyDigest != "" must be ignored/audited with ReasonReceiptMismatch.
	dBadP, err := red.Reduce(dRun.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: cmd.StepID, Attempt: 1, EffectKey: cmd.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r1",
			Handle: "h-expected", EffectKey: cmd.EffectKey, RunKey: dRun.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("out", 1), PolicyDigest: "",
		},
	})
	if err != nil || !dBadP.Ignored || dBadP.Reason != contract.ReasonReceiptMismatch || len(dBadP.AuditRecords) != 1 {
		t.Fatalf("expected ignored ReasonReceiptMismatch for empty evidence policy_digest, got ignored=%v reason=%s audits=%d err=%v",
			dBadP.Ignored, dBadP.Reason, len(dBadP.AuditRecords), err)
	}
}

func TestWorkflowReducer_UnstartedMemberBypassRejected(t *testing.T) {
	t0 := time.Date(2031, 4, 4, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	_, dailyWF, targets := loadExampleWorkflow(t, "daily")
	_, auditWF, _ := loadExampleWorkflow(t, "audit")

	// 1. Guarded workflow step "snapshot" has Attempt=0, EffectKey="" waiting on RequiresFresh.
	dDaily0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "unstarted-guard", t0)),
	})
	if err != nil || dDaily0.NextState.Members["snapshot"].Attempt != 0 {
		t.Fatalf("daily trigger = (%+v, err=%v)", dDaily0.NextState, err)
	}

	dBypassEv, err := red.Reduce(dDaily0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets, StepID: "snapshot", Attempt: 0, EffectKey: "",
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "forged-ref",
			RunKey: dDaily0.NextState.RunKey, EffectKey: "", OutputDigest: contract.FixtureEvidenceDigest("out", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || !dBypassEv.Ignored || dBypassEv.Reason != contract.ReasonReceiptMismatch || dBypassEv.NextState.Status == contract.WorkflowSucceeded {
		t.Fatalf("unstarted guard evidence bypass not rejected: ignored=%v reason=%s status=%s err=%v",
			dBypassEv.Ignored, dBypassEv.Reason, dBypassEv.NextState.Status, err)
	}

	dBypassObs, err := red.Reduce(dDaily0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets, StepID: "snapshot", Attempt: 0, EffectKey: "",
		Observation: &contract.Observation{
			EffectKey: "", Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient,
			Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(time.Second),
		},
	})
	if err != nil || !dBypassObs.Ignored || dBypassObs.Reason != contract.ReasonReceiptMismatch || len(dBypassObs.Commands) != 0 {
		t.Fatalf("unstarted guard observation bypass not rejected: ignored=%v reason=%s cmds=%d err=%v",
			dBypassObs.Ignored, dBypassObs.Reason, len(dBypassObs.Commands), err)
	}

	// 2. Unstarted join sink "summarize" in audit workflow (Attempt=0, EffectKey="") must also be rejected.
	dAudit0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, TriggerEvent: makeTriggerJournal(2, testkit.BuildAcceptedEvent("demo", "unstarted-join", t0)),
	})
	if err != nil || dAudit0.NextState.Members["summarize"].Attempt != 0 {
		t.Fatalf("audit trigger = (%+v, err=%v)", dAudit0.NextState, err)
	}
	dBypassJoin, err := red.Reduce(dAudit0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "summarize", Attempt: 0, EffectKey: "",
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "forged-join",
			RunKey: dAudit0.NextState.RunKey, EffectKey: "", OutputDigest: contract.FixtureEvidenceDigest("out", 2), PolicyDigest: polDig,
		},
	})
	if err != nil || !dBypassJoin.Ignored || dBypassJoin.Reason != contract.ReasonReceiptMismatch || dBypassJoin.NextState.Members["summarize"].Status == contract.EffectAccepted {
		t.Fatalf("unstarted join evidence bypass not rejected: ignored=%v reason=%s status=%s err=%v",
			dBypassJoin.Ignored, dBypassJoin.Reason, dBypassJoin.NextState.Members["summarize"].Status, err)
	}
}

func TestMapStepInputs_RejectsUntrustedArtifactRefs(t *testing.T) {
	step := contract.StepSpec{ID: "sink", Target: "report", Input: []string{}, After: []string{"pred"}}
	validDig := contract.FixtureEvidenceDigest("art", 1)

	badRefs := []struct {
		name string
		ref  string
		aud  string
		exp  string
	}{
		{"traversal", "../../secret/path", "demo", "demo"},
		{"abs_path", "/etc/passwd", "demo", "demo"},
		{"backslash", `foo\bar`, "demo", "demo"},
		{"whitespace", "   ", "demo", "demo"},
		{"control_char", "art\x00ref", "demo", "demo"},
		{"empty_expected_aud", "art-ok", "demo", ""},
		{"mismatch_aud", "art-ok", "other", "demo"},
	}
	for _, tc := range badRefs {
		preds := map[string]contract.ArtifactRef{
			"pred": {Ref: tc.ref, Digest: validDig, Audience: tc.aud},
		}
		if _, _, err := MapStepInputs(step, map[string]any{}, preds, tc.exp); err == nil {
			t.Fatalf("%s: expected rejection for ref=%q aud=%q exp=%q", tc.name, tc.ref, tc.aud, tc.exp)
		}
	}
}

func TestWorkflowReducer_LateOperatorResolveTerminalIgnored(t *testing.T) {
	t0 := time.Date(2031, 4, 5, 10, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()

	wf := contract.WorkflowSpec{
		ID: "op-terminal", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "req", Target: "t", Input: []string{}, After: []string{}},
			{ID: "opt", Target: "t", Input: []string{}, After: []string{}, Optional: true},
		},
	}
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "op-term", t0)),
	})
	if err != nil {
		t.Fatalf("trigger: %v", err)
	}
	mOpt := d0.NextState.Members["opt"]
	dOptFail, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "opt", Attempt: 1, EffectKey: mOpt.EffectKey,
		Observation: &contract.Observation{
			Handle: "h-opt", EffectKey: mOpt.EffectKey, Status: contract.EffectFailed,
			ErrorKind: contract.ErrKindPermanent, Reason: contract.ReasonFailed, ObservedAt: t0.Add(time.Second),
		},
	})
	if err != nil || dOptFail.NextState.Members["opt"].Status != contract.EffectFailed {
		t.Fatalf("opt fail = (%+v, err=%v)", dOptFail.NextState.Members["opt"], err)
	}

	// Late operator resolution on already-terminal optional member must be ignored cleanly.
	dLateOp, err := red.Reduce(dOptFail.NextState, contract.ReducerInput{
		Kind: contract.InputOperatorResolve, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "opt", Attempt: 1, EffectKey: mOpt.EffectKey,
		OperatorResolution: &contract.OperatorResolution{
			Operator: "op", Justification: "late override attempt",
			EffectKey: mOpt.EffectKey, TargetStatus: "accepted", ResolvedAt: t0.Add(2 * time.Second),
			Evidence: &contract.Evidence{
				Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "art-opt",
				Handle: "h-opt", EffectKey: mOpt.EffectKey, RunKey: dOptFail.NextState.RunKey,
				OutputDigest: contract.FixtureEvidenceDigest("opt", 1), PolicyDigest: polDig,
			},
		},
	})
	if err != nil || !dLateOp.Ignored || dLateOp.Reason != contract.ReasonLateAfterTerminal || dLateOp.NextState.Members["opt"].Status != contract.EffectFailed || len(dLateOp.DerivedEvents) != 0 {
		t.Fatalf("expected ignored ReasonLateAfterTerminal without mutation, got ignored=%v reason=%s status=%s derived=%d err=%v",
			dLateOp.Ignored, dLateOp.Reason, dLateOp.NextState.Members["opt"].Status, len(dLateOp.DerivedEvents), err)
	}
}

func TestWorkflowReducer_RepeatableNonTerminalUniqueDerivedEvents(t *testing.T) {
	t0 := time.Date(2031, 4, 6, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	_, auditWF, targets := loadExampleWorkflow(t, "audit")

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "rep-1", t0)),
	})
	if err != nil || len(d0.Commands) != 2 {
		t.Fatalf("trigger = (%+v, err=%v)", d0, err)
	}
	lintCmd := d0.NextState.Members["lint"]
	testCmd := d0.NextState.Members["test"]

	// Deliver EffectCompleted twice at t1 < t2 before EffectEvidence: second call emits zero duplicate derived events.
	dC1, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "lint", Attempt: 1, EffectKey: lintCmd.EffectKey,
		Observation: &contract.Observation{Handle: "h-lint", EffectKey: lintCmd.EffectKey, Status: contract.EffectCompleted, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || len(dC1.DerivedEvents) != 1 || dC1.DerivedEvents[0].Type != contract.TopicEffectCompleted {
		t.Fatalf("first EffectCompleted = (%+v, err=%v)", dC1.DerivedEvents, err)
	}
	dC2, err := red.Reduce(dC1.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "lint", Attempt: 1, EffectKey: lintCmd.EffectKey,
		Observation: &contract.Observation{Handle: "h-lint", EffectKey: lintCmd.EffectKey, Status: contract.EffectCompleted, ObservedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || len(dC2.DerivedEvents) != 0 {
		t.Fatalf("repeat EffectCompleted should emit 0 duplicate events, got (%+v, err=%v)", dC2.DerivedEvents, err)
	}

	// Parallel steps lint + test enter EffectUnknown at t3 < t4 -> second does not collide on workflow.uncertain ID.
	dU1, err := red.Reduce(dC2.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "lint", Attempt: 1, EffectKey: lintCmd.EffectKey,
		Observation: &contract.Observation{Handle: "h-lint", EffectKey: lintCmd.EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(3 * time.Second)},
	})
	if err != nil || len(dU1.DerivedEvents) != 2 {
		t.Fatalf("first EffectUnknown expected 2 derived events (effect.unknown + workflow.uncertain), got (%+v, err=%v)", dU1.DerivedEvents, err)
	}
	dU2, err := red.Reduce(dU1.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(4 * time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "test", Attempt: 1, EffectKey: testCmd.EffectKey,
		Observation: &contract.Observation{Handle: "h-test", EffectKey: testCmd.EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(4 * time.Second)},
	})
	if err != nil || len(dU2.DerivedEvents) != 1 || dU2.DerivedEvents[0].Type != contract.TopicEffectUnknown {
		t.Fatalf("second parallel EffectUnknown expected only effect.unknown without duplicate workflow.uncertain, got (%+v, err=%v)", dU2.DerivedEvents, err)
	}
}

func TestWorkflowReducer_TransientRetryOnUncertainFailureStripsCommands(t *testing.T) {
	t0 := time.Date(2031, 4, 7, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}
	wf := contract.WorkflowSpec{
		ID: "uncertain-retry-fail", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "t", Input: []string{}, After: []string{}},
			{ID: "b", Target: "t", Input: []string{}, After: []string{}, Attempts: 2, RetryDelaysS: []int64{1}},
			{ID: "c", Target: "t", Input: []string{"missing_field"}, After: []string{"a"}},
		},
	}

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "urf-1", t0)),
	})
	if err != nil || len(d0.Commands) != 2 {
		t.Fatalf("trigger = (%+v, err=%v)", d0, err)
	}
	mA := d0.NextState.Members["a"]
	mB := d0.NextState.Members["b"]

	// b enters EffectUnknown -> WorkflowUncertain.
	dUnk, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
		Observation: &contract.Observation{Handle: "h-b1", EffectKey: mB.EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dUnk.NextState.Status != contract.WorkflowUncertain {
		t.Fatalf("expected WorkflowUncertain, got status=%s err=%v", dUnk.NextState.Status, err)
	}

	// a accepted -> c held back by WorkflowUncertain.
	dAccA, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: mA.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r-a",
			EffectKey: mA.EffectKey, RunKey: dUnk.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("a", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || len(dAccA.Commands) != 0 {
		t.Fatalf("expected c deferred on WorkflowUncertain, cmds=%d err=%v", len(dAccA.Commands), err)
	}

	// b receives retryable transient failure -> unblocks c -> c fails input mapping -> workflow fails!
	// Terminal WorkflowFailed Decision MUST emit 0 start EffectCommands, 0 "arm" timers, and b must not be EffectPending.
	dFail, err := red.Reduce(dAccA.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
		Observation: &contract.Observation{Handle: "h-b1", EffectKey: mB.EffectKey, Status: contract.EffectFailed, ErrorKind: contract.ErrKindTransient, ObservedAt: t0.Add(3 * time.Second)},
	})
	if err != nil {
		t.Fatalf("transient retry failure: %v", err)
	}
	if dFail.NextState.Status != contract.WorkflowFailed || len(dFail.Commands) != 0 {
		t.Fatalf("expected terminal WorkflowFailed with 0 commands, got status=%s cmds=%d", dFail.NextState.Status, len(dFail.Commands))
	}
	for _, tc := range dFail.Timers {
		if tc.Op == "arm" {
			t.Fatalf("terminal WorkflowFailed must not arm timers, got %+v", dFail.Timers)
		}
	}
	if dFail.NextState.Members["b"].Status == contract.EffectPending {
		t.Fatalf("terminal WorkflowFailed left retry member b pending: %+v", dFail.NextState.Members["b"])
	}
}

func TestWorkflowReducer_BlockedAndUncertainSuppressDispatchAndGuards(t *testing.T) {
	t0 := time.Date(2031, 4, 8, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}
	wf := contract.WorkflowSpec{
		ID: "blocked-suppression", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "root", Target: "t", Input: []string{}, After: []string{}},
			{ID: "guarded", Target: "t", Input: []string{}, After: []string{}, RequiresFresh: &contract.GuardSpec{Graph: "release", Claims: []string{"c1"}, OnStale: contract.GuardRevalidateAndResume, WaitDeadlineS: 60}},
		},
	}

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "blk-1", t0)),
	})
	if err != nil {
		t.Fatalf("trigger: %v", err)
	}

	// Block workflow via GuardBlocked.
	dBlk, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "guarded",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardBlocked, Fresh: false, Reason: contract.ReasonClaimRevoked, EvaluatedAt: t0.Add(time.Second)},
	})
	if err != nil || dBlk.NextState.Status != contract.WorkflowBlocked {
		t.Fatalf("expected WorkflowBlocked, got status=%s err=%v", dBlk.NextState.Status, err)
	}

	// GuardAllow while WorkflowBlocked MUST be suppressed with 0 commands.
	dAllowBlk, err := red.Reduce(dBlk.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "guarded",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true, SnapshotDigest: contract.FixtureEvidenceDigest("s", 1), EvaluatedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || !dAllowBlk.Ignored || len(dAllowBlk.Commands) != 0 || dAllowBlk.NextState.Status != contract.WorkflowBlocked {
		t.Fatalf("expected suppressed GuardAllow while blocked, got ignored=%v cmds=%d status=%s err=%v",
			dAllowBlk.Ignored, len(dAllowBlk.Commands), dAllowBlk.NextState.Status, err)
	}

	// Accepting root sibling while WorkflowBlocked must NEVER promote WorkflowBlocked -> WorkflowSucceeded.
	mRoot := dBlk.NextState.Members["root"]
	dAccRoot, err := red.Reduce(dBlk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "root", Attempt: 1, EffectKey: mRoot.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r-root",
			EffectKey: mRoot.EffectKey, RunKey: dBlk.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("root", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || dAccRoot.NextState.Status != contract.WorkflowBlocked || len(dAccRoot.Commands) != 0 {
		t.Fatalf("accepted sibling under WorkflowBlocked must stay WorkflowBlocked with 0 cmds, got status=%s cmds=%d err=%v",
			dAccRoot.NextState.Status, len(dAccRoot.Commands), err)
	}

	// GuardAllow while WorkflowUncertain MUST also be suppressed.
	dUnk, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "root", Attempt: 1, EffectKey: d0.NextState.Members["root"].EffectKey,
		Observation: &contract.Observation{Handle: "h-root", EffectKey: d0.NextState.Members["root"].EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || dUnk.NextState.Status != contract.WorkflowUncertain {
		t.Fatalf("expected WorkflowUncertain, got status=%s err=%v", dUnk.NextState.Status, err)
	}
	dAllowUnk, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "guarded",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true, SnapshotDigest: contract.FixtureEvidenceDigest("s", 1), EvaluatedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || !dAllowUnk.Ignored || len(dAllowUnk.Commands) != 0 {
		t.Fatalf("expected suppressed GuardAllow while uncertain, got ignored=%v cmds=%d err=%v", dAllowUnk.Ignored, len(dAllowUnk.Commands), err)
	}

	// GuardAllow targeting wrong GraphID with explicit StepID returns Ignored=true / ReasonNotFound.
	dWrongGraph, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "guarded",
		GuardResult: &contract.GuardEvaluation{GraphID: "wrong-graph", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true, SnapshotDigest: contract.FixtureEvidenceDigest("s", 1), EvaluatedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || !dWrongGraph.Ignored || dWrongGraph.Reason != contract.ReasonNotFound || len(dWrongGraph.Commands) != 0 {
		t.Fatalf("expected ignored ReasonNotFound for mismatched GraphID on explicit StepID, got ignored=%v reason=%s cmds=%d err=%v",
			dWrongGraph.Ignored, dWrongGraph.Reason, len(dWrongGraph.Commands), err)
	}
}

func TestWorkflowReducer_TimerValidationAndHardeningChecks(t *testing.T) {
	t0 := time.Date(2031, 4, 9, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	_, dailyWF, targets := loadExampleWorkflow(t, "daily")
	_, auditWF, _ := loadExampleWorkflow(t, "audit")

	dDaily, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "tmr-1", t0)),
	})

	// Foreign OwnerKey on TimerWorkflowEnd must be ignored (ReasonReceiptMismatch).
	dForeignTimer, err := red.Reduce(dDaily.NextState, contract.ReducerInput{
		Kind: contract.InputTimer, Now: t0.Add(time.Minute), PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets,
		Timer: &contract.TimerFiring{Kind: contract.TimerWorkflowEnd, OwnerKey: "foreign-run", Generation: 1, DueAt: t0.Add(time.Minute), FiredAt: t0.Add(time.Minute)},
	})
	if err != nil || !dForeignTimer.Ignored || dForeignTimer.Reason != contract.ReasonReceiptMismatch || dForeignTimer.NextState.Status.IsTerminal() {
		t.Fatalf("expected ignored ReasonReceiptMismatch for foreign workflow timer, got ignored=%v reason=%s status=%s err=%v",
			dForeignTimer.Ignored, dForeignTimer.Reason, dForeignTimer.NextState.Status, err)
	}

	// After GuardAllow starts guarded step (Attempt=1), stale TimerGuardEnd MUST be ignored (ReasonLateAfterTerminal).
	dAllowed, _ := red.Reduce(dDaily.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets, StepID: "snapshot",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true, SnapshotDigest: contract.FixtureEvidenceDigest("s", 1), EvaluatedAt: t0.Add(time.Second)},
	})
	dStaleGuardTmr, err := red.Reduce(dAllowed.NextState, contract.ReducerInput{
		Kind: contract.InputTimer, Now: t0.Add(time.Minute), PolicyDigest: polDig,
		Definition: dailyWF, Targets: targets,
		Timer: &contract.TimerFiring{Kind: contract.TimerGuardEnd, OwnerKey: guardOwnerKey(dAllowed.RunKey, "snapshot"), Generation: 1, DueAt: t0.Add(time.Minute), FiredAt: t0.Add(time.Minute)},
	})
	if err != nil || !dStaleGuardTmr.Ignored || dStaleGuardTmr.Reason != contract.ReasonLateAfterTerminal || dStaleGuardTmr.NextState.Status.IsTerminal() {
		t.Fatalf("expected ignored ReasonLateAfterTerminal for stale guard timer after attempt>0, got ignored=%v reason=%s status=%s err=%v",
			dStaleGuardTmr.Ignored, dStaleGuardTmr.Reason, dStaleGuardTmr.NextState.Status, err)
	}

	// matchMemberForInput with StepID == "" rejects mismatched Iteration or mismatched input.EffectKey.
	dAudit, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, TriggerEvent: makeTriggerJournal(2, testkit.BuildAcceptedEvent("demo", "hm-1", t0)),
	})
	lintKey := dAudit.NextState.Members["lint"].EffectKey
	testKey := dAudit.NextState.Members["test"].EffectKey
	dBadIter, err := red.Reduce(dAudit.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "", Iteration: 99, EffectKey: lintKey,
		Observation: &contract.Observation{EffectKey: lintKey, Status: contract.EffectRunning, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || !dBadIter.Ignored || dBadIter.Reason != contract.ReasonReceiptMismatch {
		t.Fatalf("expected ignored ReasonReceiptMismatch for empty-StepID iteration mismatch, got ignored=%v reason=%s err=%v",
			dBadIter.Ignored, dBadIter.Reason, err)
	}
	dMismatchInKey, err := red.Reduce(dAudit.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: auditWF, Targets: targets, StepID: "", Iteration: 0, EffectKey: testKey,
		Observation: &contract.Observation{EffectKey: lintKey, Status: contract.EffectRunning, ObservedAt: t0.Add(time.Second)},
	})
	if err != nil || !dMismatchInKey.Ignored || dMismatchInKey.Reason != contract.ReasonReceiptMismatch {
		t.Fatalf("expected ignored ReasonReceiptMismatch for empty-StepID input.EffectKey mismatch, got ignored=%v reason=%s err=%v",
			dMismatchInKey.Ignored, dMismatchInKey.Reason, err)
	}

	// verifyEvidencePins rejects invalid VerifyLevel even on VerifyCompleted target.
	compMember := dAudit.NextState.Members["lint"]
	compMember.RequiredLevel = contract.VerifyCompleted
	if err := verifyEvidencePins(dAudit.NextState, compMember, contract.Evidence{
		Verified: true, Level: contract.VerifyLevel("bogus"), ReceiptRef: "r",
		EffectKey: compMember.EffectKey, RunKey: dAudit.NextState.RunKey,
		OutputDigest: contract.FixtureEvidenceDigest("out", 1), PolicyDigest: polDig,
	}, polDig); !contract.IsReason(err, contract.ReasonVerifyLevelLow) {
		t.Fatalf("expected ReasonVerifyLevelLow for invalid VerifyLevel, got %v", err)
	}
}

func TestWorkflowReducer_UncertainOptionalRetrySuccumbsCleanly(t *testing.T) {
	t0 := time.Date(2031, 4, 10, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}
	wf := contract.WorkflowSpec{
		ID: "unc-opt-succeed", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "t", Input: []string{}, After: []string{}},
			{ID: "b", Target: "t", Input: []string{}, After: []string{}, Optional: true, Attempts: 2, RetryDelaysS: []int64{1}},
		},
	}

	d0, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "uos-1", t0)),
	})
	mA := d0.NextState.Members["a"]
	mB := d0.NextState.Members["b"]

	// b enters EffectUnknown -> WorkflowUncertain.
	dUnk, _ := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
		Observation: &contract.Observation{Handle: "h-b", EffectKey: mB.EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(time.Second)},
	})
	// a accepted -> settlement held back while b is unknown.
	dAccA, _ := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: mA.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r-a",
			EffectKey: mA.EffectKey, RunKey: dUnk.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("a", 1), PolicyDigest: polDig,
		},
	})
	if dAccA.NextState.Status != contract.WorkflowUncertain {
		t.Fatalf("expected WorkflowUncertain, got %s", dAccA.NextState.Status)
	}

	// b receives transient EffectFailed: resolves uncertainty AND transitions workflow to WorkflowSucceeded!
	// Terminal WorkflowSucceeded MUST emit 0 commands, 0 "arm" timers, and keep b at Attempt=1, Status=EffectFailed.
	dDone, err := red.Reduce(dAccA.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
		Observation: &contract.Observation{
			Handle: "h-b", EffectKey: mB.EffectKey, Status: contract.EffectFailed,
			ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(3 * time.Second),
		},
	})
	if err != nil || dDone.NextState.Status != contract.WorkflowSucceeded {
		t.Fatalf("expected WorkflowSucceeded, got status=%s err=%v", dDone.NextState.Status, err)
	}
	if len(dDone.Commands) != 0 {
		t.Fatalf("terminal WorkflowSucceeded leaked %d EffectCommands: %+v", len(dDone.Commands), dDone.Commands)
	}
	for _, tc := range dDone.Timers {
		if tc.Op == "arm" {
			t.Fatalf("terminal WorkflowSucceeded leaked arm timer: %+v", tc)
		}
	}
	gotB := dDone.NextState.Members["b"]
	if gotB.Attempt != 1 || gotB.EffectKey != mB.EffectKey || gotB.Status != contract.EffectFailed || gotB.NextRetryAt != nil || gotB.Reason != contract.ReasonOverloaded {
		t.Fatalf("member b leaked retry attempt-2 or lost failure metadata: %+v", gotB)
	}

	// Nearby case: when a is still running, b's transient failure DOES schedule retry attempt 2 normally.
	dStillRun, err := red.Reduce(dUnk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "b", Attempt: 1, EffectKey: mB.EffectKey,
		Observation: &contract.Observation{
			Handle: "h-b", EffectKey: mB.EffectKey, Status: contract.EffectFailed,
			ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(2 * time.Second),
		},
	})
	if err != nil || dStillRun.NextState.Status != contract.WorkflowRunning || len(dStillRun.Commands) != 1 || dStillRun.NextState.Members["b"].Attempt != 2 {
		t.Fatalf("nearby non-terminal transient retry failed: status=%s cmds=%d b=%+v err=%v",
			dStillRun.NextState.Status, len(dStillRun.Commands), dStillRun.NextState.Members["b"], err)
	}
}

func TestWorkflowReducer_BlockedPreservedOverUnknownAndRetry(t *testing.T) {
	t0 := time.Date(2031, 4, 11, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, EffectMode: contract.EffectModeReadOnly},
	}
	wf := contract.WorkflowSpec{
		ID: "blocked-unknown-retry", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "a", Target: "t", Input: []string{}, After: []string{}, Attempts: 2, RetryDelaysS: []int64{1}},
			{ID: "c", Target: "t", Input: []string{}, After: []string{"a"}},
			{ID: "g", Target: "t", Input: []string{}, After: []string{}, RequiresFresh: &contract.GuardSpec{Graph: "release", Claims: []string{"source"}, OnStale: contract.GuardRevalidateAndResume, WaitDeadlineS: 60}},
		},
	}

	d0, _ := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "bur-1", t0)),
	})
	dBlk, _ := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "g",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardBlocked, Reason: contract.ReasonClaimRevoked, EvaluatedAt: t0.Add(time.Second)},
	})
	if dBlk.NextState.Status != contract.WorkflowBlocked {
		t.Fatalf("expected WorkflowBlocked, got %s", dBlk.NextState.Status)
	}

	mA := dBlk.NextState.Members["a"]
	// Sibling a becomes EffectUnknown while WorkflowBlocked -> MUST preserve WorkflowBlocked and not emit workflow.uncertain.
	dBlkUnk, err := red.Reduce(dBlk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: mA.EffectKey,
		Observation: &contract.Observation{Handle: "h-a", EffectKey: mA.EffectKey, Status: contract.EffectUnknown, ObservedAt: t0.Add(2 * time.Second)},
	})
	if err != nil || dBlkUnk.NextState.Status != contract.WorkflowBlocked || dBlkUnk.NextState.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("EffectUnknown erased WorkflowBlocked: status=%s reason=%s err=%v", dBlkUnk.NextState.Status, dBlkUnk.NextState.Reason, err)
	}
	for _, ev := range dBlkUnk.DerivedEvents {
		if ev.Type == contract.TopicWorkflowUncertain {
			t.Fatalf("unexpected workflow.uncertain emitted while WorkflowBlocked: %+v", ev)
		}
	}

	// Sibling a subsequently accepted -> MUST stay WorkflowBlocked with 0 downstream dispatch.
	dBlkAcc, err := red.Reduce(dBlkUnk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: mA.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r-a",
			EffectKey: mA.EffectKey, RunKey: dBlkUnk.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("a", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || dBlkAcc.NextState.Status != contract.WorkflowBlocked || len(dBlkAcc.Commands) != 0 {
		t.Fatalf("sibling acceptance broke WorkflowBlocked guard: status=%s cmds=%d err=%v",
			dBlkAcc.NextState.Status, len(dBlkAcc.Commands), err)
	}

	// Sibling a receives transient EffectFailed while WorkflowBlocked -> suppress retry command and arm timer.
	dBlkRetry, err := red.Reduce(dBlk.NextState, contract.ReducerInput{
		Kind: contract.InputEffectObservation, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "a", Attempt: 1, EffectKey: mA.EffectKey,
		Observation: &contract.Observation{
			Handle: "h-a", EffectKey: mA.EffectKey, Status: contract.EffectFailed,
			ErrorKind: contract.ErrKindTransient, Reason: contract.ReasonOverloaded, ObservedAt: t0.Add(2 * time.Second),
		},
	})
	if err != nil || len(dBlkRetry.Commands) != 0 {
		t.Fatalf("transient failure while WorkflowBlocked leaked retry command: cmds=%+v err=%v", dBlkRetry.Commands, err)
	}
	for _, tc := range dBlkRetry.Timers {
		if tc.Op == "arm" {
			t.Fatalf("transient failure while WorkflowBlocked leaked arm timer: %+v", tc)
		}
	}
}

func TestWorkflowReducer_DefinitionTargetDriftAndLateGuardIgnored(t *testing.T) {
	t0 := time.Date(2031, 4, 12, 9, 0, 0, 0, time.UTC)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	red := New()
	targets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("tgt", 1), EffectMode: contract.EffectModeReadOnly},
	}
	wf := contract.WorkflowSpec{
		ID: "pin-drift-wf", Version: 1, DeadlineS: 300,
		On: &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "g", Target: "t", Input: []string{}, After: []string{}, RequiresFresh: &contract.GuardSpec{Graph: "release", Claims: []string{"c1"}, OnStale: contract.GuardRevalidateAndResume, WaitDeadlineS: 60}},
			{ID: "sib", Target: "t", Input: []string{}, After: []string{}},
		},
	}

	d0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
		Kind: contract.InputTrigger, Now: t0, PolicyDigest: polDig,
		Definition: wf, Targets: targets, TriggerEvent: makeTriggerJournal(1, testkit.BuildAcceptedEvent("demo", "pin-1", t0)),
	})
	if err != nil {
		t.Fatalf("trigger: %v", err)
	}

	// 1. Definition version drift rejected with ReasonReceiptMismatch.
	driftWFVer := wf
	driftWFVer.Version = 2
	if _, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputCancel, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: driftWFVer, Targets: targets, Reason: contract.ReasonCancelled,
	}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on definition version drift, got %v", err)
	}

	// 2. Definition digest drift (mutated step deadline) rejected with ReasonReceiptMismatch.
	driftWFBody := wf
	driftWFBody.DeadlineS = 999
	if _, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputCancel, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: driftWFBody, Targets: targets, Reason: contract.ReasonCancelled,
	}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on definition_digest drift, got %v", err)
	}

	// 3. Target ContentDigest / Pipeline drift rejected with ReasonReceiptMismatch.
	driftTargets := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v2", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("tgt", 1), EffectMode: contract.EffectModeReadOnly},
	}
	if _, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputCancel, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: driftTargets, Reason: contract.ReasonCancelled,
	}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on target pipeline drift, got %v", err)
	}
	driftTargetsDig := map[string]contract.TargetSpec{
		"t": {ID: "t", Pipeline: "t-v1", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("tgt-evil", 2), EffectMode: contract.EffectModeReadOnly},
	}
	if _, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputCancel, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: driftTargetsDig, Reason: contract.ReasonCancelled,
	}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on target content_digest drift, got %v", err)
	}

	// 4. Settle guarded step 'g' via GuardAllow -> EffectAccepted while sibling 'sib' still running.
	dAllow, err := red.Reduce(d0.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "g",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardAllow, Fresh: true, SnapshotDigest: contract.FixtureEvidenceDigest("s", 1), EvaluatedAt: t0.Add(time.Second)},
	})
	if err != nil {
		t.Fatalf("GuardAllow: %v", err)
	}
	mG := dAllow.NextState.Members["g"]
	dAccG, err := red.Reduce(dAllow.NextState, contract.ReducerInput{
		Kind: contract.InputEffectEvidence, Now: t0.Add(2 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "g", Attempt: 1, EffectKey: mG.EffectKey,
		Evidence: &contract.Evidence{
			Verified: true, Level: contract.VerifyAccepted, ReceiptRef: "r-g",
			EffectKey: mG.EffectKey, RunKey: dAllow.NextState.RunKey,
			OutputDigest: contract.FixtureEvidenceDigest("g", 1), PolicyDigest: polDig,
		},
	})
	if err != nil || dAccG.NextState.Members["g"].Status != contract.EffectAccepted || dAccG.NextState.Status.IsTerminal() {
		t.Fatalf("accept g = (%+v, status=%s, err=%v)", dAccG.NextState.Members["g"], dAccG.NextState.Status, err)
	}

	// Late GuardWait for settled step 'g' MUST be ignored cleanly without emitting RepairRequests or mutating Status.
	dLateWait, err := red.Reduce(dAccG.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(3 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "g",
		GuardResult: &contract.GuardEvaluation{
			GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardWait, Fresh: false,
			RepairRequests: []contract.RepairRequest{{Namespace: "demo", GraphID: "release", ClaimID: "c1"}},
			EvaluatedAt:    t0.Add(3 * time.Second),
		},
	})
	if err != nil || !dLateWait.Ignored || dLateWait.Reason != contract.ReasonLateAfterTerminal || len(dLateWait.RepairRequests) != 0 || dLateWait.NextState.Status != dAccG.NextState.Status {
		t.Fatalf("late GuardWait on settled step g expected Ignored/ReasonLateAfterTerminal with 0 RepairRequests, got ignored=%v reason=%s reqs=%d status=%s err=%v",
			dLateWait.Ignored, dLateWait.Reason, len(dLateWait.RepairRequests), dLateWait.NextState.Status, err)
	}

	// Late GuardBlocked for settled step 'g' MUST be ignored cleanly without marking WorkflowBlocked or cancelling timers.
	dLateBlk, err := red.Reduce(dAccG.NextState, contract.ReducerInput{
		Kind: contract.InputGuardEvaluation, Now: t0.Add(4 * time.Second), PolicyDigest: polDig,
		Definition: wf, Targets: targets, StepID: "g",
		GuardResult: &contract.GuardEvaluation{GraphID: "release", GraphEpoch: 1, Outcome: contract.GuardBlocked, Reason: contract.ReasonClaimRevoked, EvaluatedAt: t0.Add(4 * time.Second)},
	})
	if err != nil || !dLateBlk.Ignored || dLateBlk.Reason != contract.ReasonLateAfterTerminal || dLateBlk.NextState.Status == contract.WorkflowBlocked || len(dLateBlk.DerivedEvents) != 0 {
		t.Fatalf("late GuardBlocked on settled step g expected Ignored/ReasonLateAfterTerminal without blocking, got ignored=%v reason=%s status=%s derived=%d err=%v",
			dLateBlk.Ignored, dLateBlk.Reason, dLateBlk.NextState.Status, len(dLateBlk.DerivedEvents), err)
	}
}

func TestRequiredStepBlockedOver256AfterLinksAndErrorPropagation(t *testing.T) {
	// Blocking 3: >256 after links must chunk accurately without swallowing errors.
	members := make(map[string]contract.MemberState, 270)
	after := make([]string, 260)
	for i := range after {
		pid := fmt.Sprintf("opt-%03d", i)
		after[i] = pid
		st := contract.EffectAccepted
		var rea contract.ReasonCode
		if i == 259 {
			st = contract.EffectFailed
			rea = contract.ReasonFailed
		}
		members[pid] = contract.MemberState{StepID: pid, Optional: true, Status: st, Reason: rea}
	}
	members["req"] = contract.MemberState{StepID: "req", Optional: false, Status: contract.EffectPending}
	stepMap := map[string]contract.StepSpec{"req": {ID: "req", After: after}}
	reason, blocked, err := requiredStepBlockedByPredecessor(members, stepMap, []string{"req"})
	if err != nil || !blocked || reason != contract.ReasonFailed {
		t.Fatalf("expected predecessor failure at index 259 (>256 chunk), got reason=%s blocked=%v err=%v", reason, blocked, err)
	}
	// Error propagation: >128B reason must return an explicit error instead of "not blocked".
	members["opt-000"] = contract.MemberState{StepID: "opt-000", Optional: true, Status: contract.EffectFailed, Reason: contract.ReasonCode(strings.Repeat("x", 129))}
	if _, _, err := requiredStepBlockedByPredecessor(members, stepMap, []string{"req"}); err == nil {
		t.Fatalf("expected explicit error from Fari cap violation, must not silently return not-blocked")
	}
}

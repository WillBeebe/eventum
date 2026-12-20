package testkit

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

func TestFakeClockAdvanceAndRollback(t *testing.T) {
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := NewFakeClock(t0)

	if !clk.Now().Equal(t0) || clk.Regressed() || clk.Skew() != 0 {
		t.Fatalf("unexpected initial clock state: now=%v regressed=%v skew=%v", clk.Now(), clk.Regressed(), clk.Skew())
	}

	t1 := clk.AdvanceSeconds(120)
	if !t1.Equal(t0.Add(2*time.Minute)) || !clk.HighWaterMark().Equal(t1) || clk.Regressed() {
		t.Fatalf("unexpected advanced clock: now=%v hwm=%v regressed=%v", clk.Now(), clk.HighWaterMark(), clk.Regressed())
	}

	// Inject backwards clock jump (C05).
	clk.Rollback(45 * time.Second)
	if !clk.Regressed() {
		t.Fatal("expected Regressed() == true after Rollback")
	}
	if clk.Skew() != 45*time.Second {
		t.Fatalf("Skew = %v, want 45s", clk.Skew())
	}
	if !clk.HighWaterMark().Equal(t1) {
		t.Fatalf("HighWaterMark mutated on rollback: got %v want %v", clk.HighWaterMark(), t1)
	}

	// Advancing partially remains regressed; reaching high-water mark clears it.
	clk.AdvanceSeconds(30)
	if !clk.Regressed() || clk.Skew() != 15*time.Second {
		t.Fatalf("expected still regressed by 15s, got regressed=%v skew=%v", clk.Regressed(), clk.Skew())
	}
	clk.AdvanceSeconds(15)
	if clk.Regressed() || clk.Skew() != 0 {
		t.Fatalf("expected regression cleared at high-water mark, got regressed=%v skew=%v", clk.Regressed(), clk.Skew())
	}
}

func TestGeneratorDeterminismAndC01Variants(t *testing.T) {
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	g1 := NewGenerator(42)
	g2 := NewGenerator(42)
	g3 := NewGenerator(99)

	ev1 := g1.RandomEvent("demo", "builds", "build.accepted", t0)
	ev2 := g2.RandomEvent("demo", "builds", "build.accepted", t0)
	ev3 := g3.RandomEvent("demo", "builds", "build.accepted", t0)

	d1, err := contract.EventContentDigest(ev1)
	if err != nil {
		t.Fatalf("EventContentDigest(ev1): %v", err)
	}
	d2, err := contract.EventContentDigest(ev2)
	if err != nil {
		t.Fatalf("EventContentDigest(ev2): %v", err)
	}
	d3, err := contract.EventContentDigest(ev3)
	if err != nil {
		t.Fatalf("EventContentDigest(ev3): %v", err)
	}
	if d1 != d2 || ev1.ID != ev2.ID {
		t.Fatalf("same seed diverged: (%s,%s) vs (%s,%s)", ev1.ID, d1, ev2.ID, d2)
	}
	if ev1.ID == ev3.ID {
		t.Fatalf("distinct seeds collided on ID %q", ev1.ID)
	}
	_ = d3

	// C01: Reordered JSON keys produce identical EventContentDigest.
	base := BuildAcceptedEvent("demo", "b42", t0)
	baseDig, err := contract.EventContentDigest(base)
	if err != nil {
		t.Fatalf("EventContentDigest(base): %v", err)
	}
	for i := 0; i < 10; i++ {
		raw, err := g1.ReorderedEventJSON(base)
		if err != nil {
			t.Fatalf("ReorderedEventJSON: %v", err)
		}
		decoded, err := contract.DecodeEvent(raw)
		if err != nil {
			t.Fatalf("DecodeEvent(reordered): %v", err)
		}
		dig, err := contract.EventContentDigest(decoded)
		if err != nil {
			t.Fatalf("EventContentDigest(reordered): %v", err)
		}
		if dig != baseDig {
			t.Fatalf("reordered event digest mismatch: got %s want %s", dig, baseDig)
		}
	}

	// C01: Conflicting content under same (namespace,source,id) has same EventKey, different digest.
	conflict := ConflictingEvent(base, "art-tampered")
	kBase, _ := contract.EventKey(base.Namespace, base.Source, base.ID)
	kConf, _ := contract.EventKey(conflict.Namespace, conflict.Source, conflict.ID)
	digConf, _ := contract.EventContentDigest(conflict)
	if kBase != kConf || digConf == baseDig {
		t.Fatalf("expected identical key and different content digest for conflict")
	}

	// C01: Duplicate key envelope rejected strictly.
	dupRaw := DuplicateKeyEventJSON(base)
	if _, err := contract.DecodeEvent(dupRaw); !contract.IsReason(err, contract.ReasonDuplicateKey) {
		t.Fatalf("expected ReasonDuplicateKey on duplicate JSON key, got %v", err)
	}
}

func TestScriptedExecutorDuplicateForeignAndStaleReceipts_C04(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := NewFakeClock(t0)
	exec := NewScriptedExecutor(clk, nil, DefaultExecutorConfig())

	target := contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("lint-v1", 1)}
	cmd, err := CommandFixture("demo", "audit", "lint", target, 1, t0)
	if err != nil {
		t.Fatalf("CommandFixture: %v", err)
	}
	cmd.EvidenceNode = "verify"

	h, err := exec.Start(ctx, cmd)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if h != "lint:1" {
		t.Fatalf("handle = %q, want lint:1", h)
	}
	if starts := exec.DrainNewStarts(); !slices.Equal(starts, []string{"lint"}) {
		t.Fatalf("DrainNewStarts = %v, want [lint]", starts)
	}
	if starts := exec.DrainNewStarts(); len(starts) != 0 {
		t.Fatalf("second DrainNewStarts = %v, want empty", starts)
	}

	// Duplicate Accept returns the exact same trusted receipt (idempotent).
	obs1, err := exec.Accept(h)
	if err != nil {
		t.Fatalf("Accept #1: %v", err)
	}
	clk.AdvanceSeconds(10)
	obs2, err := exec.Accept(h)
	if err != nil {
		t.Fatalf("Accept #2: %v", err)
	}
	pins := PinsForCommand(cmd, h)
	ev1, err := exec.Verify(ctx, pins, obs1)
	if err != nil {
		t.Fatalf("Verify #1: %v", err)
	}
	ev2, err := exec.Verify(ctx, pins, obs2)
	if err != nil {
		t.Fatalf("Verify #2: %v", err)
	}
	if ev1.ReceiptRef != ev2.ReceiptRef || ev1.OutputDigest != ev2.OutputDigest || !ev1.CompletedAt.Equal(ev2.CompletedAt) {
		t.Fatalf("duplicate Accept produced divergent receipts: %+v vs %+v", ev1, ev2)
	}

	// Foreign and stale receipts MUST be rejected by Verify (C04, C12).
	foreignRunKey, _ := contract.RunKey("demo", "audit", 1, cmd.EffectKey)
	foreignEffKey, _ := contract.EffectKey(foreignRunKey, "lint", 0, "lint", 1)

	badCases := []struct {
		name     string
		mutation ReceiptMutation
		pinsMod  func(p contract.Pins) contract.Pins
		reason   contract.ReasonCode
	}{
		{
			name:     "foreign_run_key",
			mutation: ReceiptMutation{ForeignRunKey: foreignRunKey},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "foreign_effect_key",
			mutation: ReceiptMutation{ForeignEffectKey: foreignEffKey},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "foreign_handle",
			mutation: ReceiptMutation{ForeignHandle: "lint:99"},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "stale_attempt",
			mutation: ReceiptMutation{ForeignAttempt: 2},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "wrong_target_content_digest",
			mutation: ReceiptMutation{ForeignTargetDigest: contract.FixtureEvidenceDigest("lint-v2", 1)},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "wrong_evidence_node",
			mutation: ReceiptMutation{ForeignNodeID: "other-node"},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "tampered_output_digest",
			mutation: ReceiptMutation{TamperOutputDigest: contract.FixtureEvidenceDigest("tamper", 1)},
			reason:   contract.ReasonReceiptMismatch,
		},
		{
			name:     "tampered_proof_bytes",
			mutation: ReceiptMutation{TamperProofBytes: true},
			reason:   contract.ReasonProofInvalid,
		},
		{
			name:     "downgraded_verify_level",
			mutation: ReceiptMutation{DowngradeToComplete: true},
			reason:   contract.ReasonVerifyLevelLow,
		},
		{
			name:     "expired_proof_window",
			mutation: ReceiptMutation{},
			pinsMod: func(p contract.Pins) contract.Pins {
				p.NotAfter = t0.Add(5 * time.Second) // clk is at t0+10s
				return p
			},
			reason: contract.ReasonProofExpired,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			forged, err := exec.ForgeObservation(h, tc.mutation)
			if err != nil {
				t.Fatalf("ForgeObservation: %v", err)
			}
			checkPins := pins
			if tc.pinsMod != nil {
				checkPins = tc.pinsMod(checkPins)
			}
			if _, err := exec.Verify(ctx, checkPins, forged); !contract.IsReason(err, tc.reason) {
				t.Fatalf("Verify(%s) error = %v, want reason %q", tc.name, err, tc.reason)
			}
		})
	}
}

func TestScriptedExecutorLossBeforeHandlePersistence_C07(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := NewFakeClock(t0)
	target := contract.TargetSpec{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted}
	cmd, err := CommandFixture("demo", "audit", "summarize", target, 1, t0)
	if err != nil {
		t.Fatalf("CommandFixture: %v", err)
	}

	t.Run("idempotent_mode_recovers_single_start", func(t *testing.T) {
		faults := NewFaultController()
		exec := NewScriptedExecutor(clk, faults, IdempotentExecutorConfig())

		// Crash AFTER executor accepts & allocates report:1, BEFORE caller persists handle.
		faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
		h, err := exec.Start(ctx, cmd)
		if !IsInjectedCrash(err) || h != "" {
			t.Fatalf("expected injected crash with empty handle, got h=%q err=%v", h, err)
		}
		if exec.RunCount() != 1 {
			t.Fatalf("expected 1 external run already allocated, got %d", exec.RunCount())
		}

		// Recovery via Lookup(effectKey) finds report:1 without starting a second run.
		obs, err := exec.Lookup(ctx, cmd.EffectKey)
		if err != nil || obs.Handle != "report:1" {
			t.Fatalf("Lookup failed to recover report:1: obs=%+v err=%v", obs, err)
		}

		// Idempotent Start retry with same EffectKey returns the exact same handle report:1.
		h2, err := exec.Start(ctx, cmd)
		if err != nil || h2 != "report:1" {
			t.Fatalf("idempotent Start retry = (%q, %v), want (report:1, nil)", h2, err)
		}
		if exec.RunCount() != 1 {
			t.Fatalf("idempotent retry created duplicate run: RunCount=%d", exec.RunCount())
		}
		if starts := exec.DrainNewStarts(); !slices.Equal(starts, []string{"report"}) {
			t.Fatalf("starts = %v, want single [report]", starts)
		}
	})

	t.Run("non_idempotent_mode_forbids_lookup_and_exposes_blind_retry", func(t *testing.T) {
		faults := NewFaultController()
		exec := NewScriptedExecutor(clk, faults, DefaultExecutorConfig())

		faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
		if _, err := exec.Start(ctx, cmd); !IsInjectedCrash(err) {
			t.Fatalf("expected injected crash, got %v", err)
		}
		// Lookup must fail closed with ErrKindUnsupported / ReasonCapabilityMissing.
		if _, err := exec.Lookup(ctx, cmd.EffectKey); !contract.IsKind(err, contract.ErrKindUnsupported) || !contract.IsReason(err, contract.ReasonCapabilityMissing) {
			t.Fatalf("expected unsupported/capability_missing on non-idempotent Lookup, got %v", err)
		}
		// If a buggy caller blindly retries Start, ScriptedExecutor allocates report:2
		// and DrainNewStarts exposes the duplicate start ["report", "report"]!
		h2, err := exec.Start(ctx, cmd)
		if err != nil || h2 != "report:2" {
			t.Fatalf("blind retry on non-idempotent executor = (%q, %v), want report:2", h2, err)
		}
		if starts := exec.DrainNewStarts(); !slices.Equal(starts, []string{"report", "report"}) {
			t.Fatalf("expected duplicate starts exposed as [report report], got %v", starts)
		}
	})

	t.Run("crash_before_accept_creates_zero_runs", func(t *testing.T) {
		faults := NewFaultController()
		exec := NewScriptedExecutor(clk, faults, DefaultExecutorConfig())
		faults.ArmOnce(contract.FaultAfterSendingNoHandle)
		if _, err := exec.Start(ctx, cmd); !IsInjectedCrash(err) {
			t.Fatalf("expected injected crash, got %v", err)
		}
		if exec.RunCount() != 0 {
			t.Fatalf("expected 0 external runs when crash fires before acceptance, got %d", exec.RunCount())
		}
	})
}

func TestFakeClaimPortAfterWriteCrashRevocationAndLocks_C11_C12_C13(t *testing.T) {
	ctx := context.Background()
	_, suite, err := LoadExampleSuite(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("LoadExampleSuite: %v", err)
	}
	t0, _ := contract.ParseUTC(suite.At)
	clk := NewFakeClock(t0)
	faults := NewFaultController()
	claims := NewFakeClaimPort(clk, faults, DefaultClaimPortConfig())
	if err := claims.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}

	gref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1}
	snap0, err := claims.Observe(ctx, gref, clk.Now())
	if err != nil {
		t.Fatalf("Observe(t0): %v", err)
	}
	if len(snap0.Queue) != 0 {
		t.Fatalf("expected 0 stale claims at t0, got %+v", snap0.Queue)
	}
	if snap0.Claims["source"].Revision != 7 {
		t.Fatalf("source initial revision = %d, want 7", snap0.Claims["source"].Revision)
	}
	// Earliest future expiry at t0 must be assessment at t0 + 21600s.
	if snap0.EarliestExpiry == nil || !snap0.EarliestExpiry.Equal(t0.Add(21600*time.Second)) {
		t.Fatalf("EarliestExpiry = %v, want %v", snap0.EarliestExpiry, t0.Add(21600*time.Second))
	}

	// Equality expiry check (C10): 21599s fresh, 21600s stale.
	clk.AdvanceSeconds(21599)
	stale, _ := claims.StaleIDs(ctx, "release", clk.Now())
	if len(stale) != 0 {
		t.Fatalf("expected fresh at +21599s, got stale=%v", stale)
	}
	clk.AdvanceSeconds(1)
	stale, _ = claims.StaleIDs(ctx, "release", clk.Now())
	if !slices.Equal(stale, []string{"assessment"}) {
		t.Fatalf("expected [assessment] stale at +21600s, got %v", stale)
	}

	// Build conditional ApplyIntent for assessment -> rev 2.
	snapExp, _ := claims.Observe(ctx, gref, clk.Now())
	writeTime := clk.Now()
	proposedExp := writeTime.Add(21600 * time.Second)
	newEvidence := contract.FixtureEvidenceDigest("assessment", 2)
	predPost, predDig, err := claims.PredictPostimage(gref, "assessment", newEvidence, proposedExp)
	if err != nil {
		t.Fatalf("PredictPostimage: %v", err)
	}
	repairKey, err := contract.RepairKey("demo", "release", 1, "assessment", snapExp.Claims["assessment"].InputFingerprint, contract.FixtureEvidenceDigest("binding", 1), 0)
	if err != nil {
		t.Fatalf("RepairKey: %v", err)
	}
	prePin := contract.ClaimPinEntry{
		ID:             "assessment",
		Revision:       1,
		EvidenceSHA256: string(snapExp.Claims["assessment"].EvidenceSHA256),
		ExpiryUTC:      contract.FormatUTC(snapExp.Claims["assessment"].Expiry),
		Dependencies:   snapExp.Claims["assessment"].Dependencies,
		DependencySnapshots: []contract.DepSnapshotPin{
			{DepID: "build", Revision: 1, EvidenceSHA256: string(snapExp.Claims["build"].EvidenceSHA256)},
			{DepID: "compat", Revision: 1, EvidenceSHA256: string(snapExp.Claims["compat"].EvidenceSHA256)},
		},
	}
	preDig, _ := contract.CanonicalDigest(normalizeClaimPinEntry(prePin))
	applyKey, _ := contract.ApplyKey(repairKey, "assessment", preDig, 1)

	ancPins := make([]contract.ClaimPinEntry, 0, 3)
	for _, aid := range []string{"build", "compat", "source"} {
		cv := snapExp.Claims[aid]
		var ds []contract.DepSnapshotPin
		for _, s := range cv.DependencySnapshots {
			ds = append(ds, s)
		}
		ancPins = append(ancPins, normalizeClaimPinEntry(contract.ClaimPinEntry{
			ID:                  cv.ID,
			Revision:            cv.Revision,
			EvidenceSHA256:      string(cv.EvidenceSHA256),
			ExpiryUTC:           contract.FormatUTC(cv.Expiry),
			Revoked:             cv.Revoked,
			Dependencies:        cv.Dependencies,
			DependencySnapshots: ds,
		}))
	}

	intent := contract.ApplyIntent{
		ApplyKey:                   applyKey,
		RepairKey:                  repairKey,
		Graph:                      gref,
		ClaimID:                    "assessment",
		ExpectedPreimage:           prePin,
		ExpectedAncestors:          ancPins,
		ExpectedFingerprint:        snapExp.Claims["assessment"].InputFingerprint,
		TargetWasExpiredAtDispatch: true,
		ProposedEvidenceSHA256:     newEvidence,
		ProposedAuthor:             "eventum-testkit",
		ProposedExpiry:             proposedExp,
		WriteTime:                  writeTime,
		PredictedPostimage:         predPost,
		PredictedPostimageDigest:   predDig,
		Evidence: contract.Evidence{
			Verified:     true,
			Level:        contract.VerifyAccepted,
			ReceiptRef:   "testkit:check-assessment:1:att1",
			OutputDigest: newEvidence,
			CompletedAt:  writeTime,
			VerifiedAt:   writeTime,
		},
	}

	// C11: Crash BEFORE graph commit leaves graph completely untouched (rev=1).
	faults.ArmOnce(contract.FaultBeforeGraphCommit)
	if _, err := claims.Apply(ctx, intent); !IsInjectedCrash(err) {
		t.Fatalf("expected FaultBeforeGraphCommit crash, got %v", err)
	}
	revs, _ := claims.Revisions("release")
	if revs["assessment"] != 1 {
		t.Fatalf("assessment rev mutated before commit: got %d want 1", revs["assessment"])
	}

	// C11: Crash AFTER graph commit persists rev=2, then restart recovery
	// re-applies the SAME intent and observes ApplyPostimageObserved without
	// incrementing revision to 3!
	faults.ArmOnce(contract.FaultAfterGraphCommit)
	if _, err := claims.Apply(ctx, intent); !IsInjectedCrash(err) {
		t.Fatalf("expected FaultAfterGraphCommit crash, got %v", err)
	}
	revs, _ = claims.Revisions("release")
	if revs["assessment"] != 2 {
		t.Fatalf("assessment rev after FaultAfterGraphCommit = %d, want 2", revs["assessment"])
	}

	recOutcome, err := claims.Apply(ctx, intent)
	if err != nil {
		t.Fatalf("recovery Apply failed: %v", err)
	}
	if recOutcome.Status != contract.ApplyPostimageObserved || recOutcome.NewRevision != 2 {
		t.Fatalf("recovery Apply = (%s, rev=%d), want (postimage_observed, rev=2)", recOutcome.Status, recOutcome.NewRevision)
	}
	revs, _ = claims.Revisions("release")
	if revs["assessment"] != 2 {
		t.Fatalf("recovery Apply incremented revision twice: got %d want 2", revs["assessment"])
	}

	// C11: Conflicting external writer -> ApplySuperseded without overwriting.
	if _, err := claims.ReviseClaim("release", "source", clk.Now()); err != nil {
		t.Fatalf("ReviseClaim(source): %v", err)
	}
	staleIntent := intent
	staleIntent.PredictedPostimage = contract.ClaimPinEntry{}
	supOutcome, err := claims.Apply(ctx, staleIntent)
	if err != nil || supOutcome.Status != contract.ApplySuperseded {
		t.Fatalf("expected ApplySuperseded on stale ancestor, got (%+v, %v)", supOutcome, err)
	}

	// C12: Full revocation quarantines entire downstream branch + blocks GuardPort.
	if err := claims.RevokeClaim("release", "source", "compromised-key", clk.Now()); err != nil {
		t.Fatalf("RevokeClaim: %v", err)
	}
	qIDs, err := claims.QuarantinedIDs(ctx, "release", clk.Now())
	if err != nil || !slices.Equal(qIDs, []string{"assessment", "build", "compat", "source"}) {
		t.Fatalf("QuarantinedIDs = %v (err=%v), want [assessment build compat source]", qIDs, err)
	}
	guard := &FakeGuardPort{Claims: claims}
	gEval, err := guard.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: "demo",
		Guard:     contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardRevalidateAndResume},
		At:        clk.Now(),
		Stage:     contract.GuardStageEligible,
	})
	if err != nil || gEval.Outcome != contract.GuardBlocked || gEval.Reason != contract.ReasonClaimRevoked {
		t.Fatalf("expected GuardBlocked(claim_revoked), got (%+v, %v)", gEval, err)
	}

	// C11: Missing graph stays missing (fail-closed, never creates empty graph).
	claims.RemoveGraph("release")
	if _, err := claims.Observe(ctx, gref, clk.Now()); !contract.IsReason(err, contract.ReasonGraphMissing) {
		t.Fatalf("expected ReasonGraphMissing, got %v", err)
	}
	if out, err := claims.Apply(ctx, intent); !contract.IsReason(err, contract.ReasonGraphMissing) || out.Status != contract.ApplyQuarantined {
		t.Fatalf("expected quarantined missing graph, got (%+v, %v)", out, err)
	}

	// C13: Competing scheduler lock exclusion in both orders.
	lk1, err := claims.AcquireSchedulerLock(ctx, "/tmp/release.json")
	if err != nil {
		t.Fatalf("AcquireSchedulerLock #1: %v", err)
	}
	if _, err := claims.AcquireSchedulerLock(ctx, "/tmp/release.json"); !contract.IsReason(err, contract.ReasonLockHeld) {
		t.Fatalf("expected ReasonLockHeld on competing lock, got %v", err)
	}
	if err := lk1.Release(); err != nil {
		t.Fatalf("Release #1: %v", err)
	}
	lk2, err := claims.AcquireSchedulerLock(ctx, "/tmp/release.json")
	if err != nil {
		t.Fatalf("AcquireSchedulerLock after release: %v", err)
	}
	_ = lk2.Release()
}

// miniPortDriver is a minimal honest ScenarioHarness backed strictly by
// FakeClock, ScriptedExecutor, FakeClaimPort, and FaultController.
// It receives ONLY ScenarioActionInput (never ScenarioStep.Expect) to test
// ScenarioRunner, restart preservation, and mismatch detection end to end.
type miniPortDriver struct {
	clk           *FakeClock
	faults        *FaultController
	exec          *ScriptedExecutor
	claims        *FakeClaimPort
	suite         contract.ScenarioSuite
	reg           contract.Registry
	pendingApply  *contract.ApplyIntent
	lastOutcome   string
	workflowState contract.WorkflowStatus
	restarted     int
}

func (d *miniPortDriver) Reset(_ context.Context, reg contract.Registry, suite contract.ScenarioSuite, _ string) error {
	t0, err := contract.ParseUTC(suite.At)
	if err != nil {
		return err
	}
	d.reg = reg
	d.suite = suite
	d.clk = NewFakeClock(t0)
	d.faults = NewFaultController()
	d.exec = NewScriptedExecutor(d.clk, d.faults, DefaultExecutorConfig())
	d.claims = NewFakeClaimPort(d.clk, d.faults, DefaultClaimPortConfig())
	d.pendingApply = nil
	d.lastOutcome = ""
	d.workflowState = ""
	d.restarted = 0
	return d.claims.InitFromScenario(suite, 1)
}

func (d *miniPortDriver) ExecuteStep(ctx context.Context, action ScenarioActionInput) (ActualStepOutcome, error) {
	d.lastOutcome = ""
	if action.Crash != "" {
		d.faults.ArmOnce(action.Crash)
	}
	gref := contract.GraphRef{Namespace: d.reg.Namespace, GraphID: d.suite.Graph, Epoch: 1}

	switch action.Do {
	case contract.ActionAdvance:
		d.clk.AdvanceSeconds(action.Seconds)
		snap, err := d.claims.Observe(ctx, gref, d.clk.Now())
		if err != nil {
			return ActualStepOutcome{}, err
		}
		for _, item := range snap.Queue {
			if len(item.BlockingDependencies) == 0 && !item.Revoked {
				for _, m := range d.reg.Maintenance {
					if m.Claim == item.ClaimID {
						cmd, _ := CommandFixture(d.reg.Namespace, "maint-"+m.Claim, m.Claim, contract.TargetSpec{ID: m.Target, Pipeline: m.Target, Verify: contract.VerifyAccepted}, 1, d.clk.Now())
						cmd.EvidenceNode = m.Node
						cmd.InputFingerprint = snap.Claims[m.Claim].InputFingerprint
						_, _ = d.exec.Start(ctx, cmd)
					}
				}
			}
		}
	case contract.ActionAccept:
		obs, err := d.exec.AcceptWithOutput(action.Run, contract.FixtureEvidenceDigest("assessment", 2))
		if err != nil {
			return ActualStepOutcome{}, err
		}
		cmd, _ := d.exec.CommandFor(action.Run)
		ev, err := d.exec.Verify(ctx, PinsForCommand(cmd, action.Run), obs)
		if err != nil {
			return ActualStepOutcome{}, err
		}
		snap, _ := d.claims.Observe(ctx, gref, d.clk.Now())
		writeTime := d.clk.Now()
		propExp := writeTime.Add(21600 * time.Second)
		predPost, predDig, _ := d.claims.PredictPostimage(gref, "assessment", ev.OutputDigest, propExp)
		rk, _ := contract.RepairKey(d.reg.Namespace, gref.GraphID, 1, "assessment", snap.Claims["assessment"].InputFingerprint, contract.FixtureEvidenceDigest("b", 1), 0)
		prePin := normalizeClaimPinEntry(contract.ClaimPinEntry{
			ID:             "assessment",
			Revision:       snap.Claims["assessment"].Revision,
			EvidenceSHA256: string(snap.Claims["assessment"].EvidenceSHA256),
			ExpiryUTC:      contract.FormatUTC(snap.Claims["assessment"].Expiry),
			Dependencies:   snap.Claims["assessment"].Dependencies,
			DependencySnapshots: []contract.DepSnapshotPin{
				{DepID: "build", Revision: snap.Claims["build"].Revision, EvidenceSHA256: string(snap.Claims["build"].EvidenceSHA256)},
				{DepID: "compat", Revision: snap.Claims["compat"].Revision, EvidenceSHA256: string(snap.Claims["compat"].EvidenceSHA256)},
			},
		})
		preDig, _ := contract.CanonicalDigest(prePin)
		ak, _ := contract.ApplyKey(rk, "assessment", preDig, 1)
		var ancs []contract.ClaimPinEntry
		for _, aid := range []string{"build", "compat", "source"} {
			cv := snap.Claims[aid]
			var ds []contract.DepSnapshotPin
			for _, s := range cv.DependencySnapshots {
				ds = append(ds, s)
			}
			ancs = append(ancs, normalizeClaimPinEntry(contract.ClaimPinEntry{
				ID: cv.ID, Revision: cv.Revision, EvidenceSHA256: string(cv.EvidenceSHA256),
				ExpiryUTC: contract.FormatUTC(cv.Expiry), Dependencies: cv.Dependencies, DependencySnapshots: ds,
			}))
		}
		intent := contract.ApplyIntent{
			ApplyKey: ak, RepairKey: rk, Graph: gref, ClaimID: "assessment",
			ExpectedPreimage: prePin, ExpectedAncestors: ancs, ExpectedFingerprint: snap.Claims["assessment"].InputFingerprint,
			TargetWasExpiredAtDispatch: true, ProposedEvidenceSHA256: ev.OutputDigest, ProposedAuthor: "mini",
			ProposedExpiry: propExp, WriteTime: writeTime, PredictedPostimage: predPost, PredictedPostimageDigest: predDig, Evidence: ev,
		}
		d.pendingApply = &intent
		out, err := d.claims.Apply(ctx, intent)
		if IsInjectedCrash(err) {
			// Crash stopped before normal ack; pendingApply stays unresolved for restart.
			break
		}
		if err != nil {
			return ActualStepOutcome{}, err
		}
		d.pendingApply = nil
		d.lastOutcome = string(out.Status)
	case contract.ActionRestart:
		d.restarted++
		if d.pendingApply != nil {
			out, err := d.claims.Apply(ctx, *d.pendingApply)
			if err != nil {
				return ActualStepOutcome{}, err
			}
			d.pendingApply = nil
			d.lastOutcome = string(out.Status)
		}
	case contract.ActionRevoke:
		if err := d.claims.RevokeClaim(d.suite.Graph, action.Claim, "revoked", d.clk.Now()); err != nil {
			return ActualStepOutcome{}, err
		}
	case contract.ActionTriggerDaily:
		guard := &FakeGuardPort{Claims: d.claims}
		ev, err := guard.EvaluateGuard(ctx, contract.GuardRequest{
			Namespace: d.reg.Namespace,
			Guard:     contract.GuardSpec{Graph: d.suite.Graph, Claims: []string{"assessment"}, OnStale: contract.GuardRevalidateAndResume},
			At:        d.clk.Now(),
			Stage:     contract.GuardStageEligible,
		})
		if err != nil {
			return ActualStepOutcome{}, err
		}
		if ev.Outcome == contract.GuardBlocked {
			d.workflowState = contract.WorkflowBlocked
		}
	}

	stale, _ := d.claims.StaleIDs(ctx, d.suite.Graph, d.clk.Now())
	quar, _ := d.claims.QuarantinedIDs(ctx, d.suite.Graph, d.clk.Now())
	revs, _ := d.claims.Revisions(d.suite.Graph)
	return ActualStepOutcome{
		Starts:      d.exec.DrainNewStarts(),
		Stale:       stale,
		Quarantined: quar,
		Revisions:   revs,
		Workflow:    d.workflowState,
		Outcome:     d.lastOutcome,
	}, nil
}

func TestScenarioRunnerAndDeliberatelyWrongTraceFailsMatcher(t *testing.T) {
	ctx := context.Background()
	reg, suite, err := LoadExampleSuite(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("LoadExampleSuite: %v", err)
	}

	var afterWriteCase, revocationCase contract.ScenarioCase
	for _, tc := range suite.Cases {
		if tc.ID == "after-write" {
			afterWriteCase = tc
		}
		if tc.ID == "revocation" {
			revocationCase = tc
		}
	}

	runner := ScenarioRunner{}
	driver := &miniPortDriver{}

	// 1. Honest port-backed run of `after-write` (injected crash + restart) passes!
	res, err := runner.RunCase(ctx, reg, suite, afterWriteCase, driver)
	if err != nil {
		t.Fatalf("RunCase(after-write): %v", err)
	}
	if !res.Passed() {
		t.Fatalf("after-write failed unexpectedly:\n%s", FormatStepMismatches(res.Mismatches))
	}
	if driver.restarted != 2 {
		t.Fatalf("expected 2 restarts executed, got %d", driver.restarted)
	}

	// 2. Honest port-backed run of `revocation` passes!
	resRev, err := runner.RunCase(ctx, reg, suite, revocationCase, driver)
	if err != nil {
		t.Fatalf("RunCase(revocation): %v", err)
	}
	if !resRev.Passed() {
		t.Fatalf("revocation failed unexpectedly:\n%s", FormatStepMismatches(resRev.Mismatches))
	}

	// 3. Deliberately wrong expected trace MUST FAIL the matcher (E01 done criterion)!
	wrongCase := afterWriteCase
	wrongCase.Steps = slices.Clone(afterWriteCase.Steps)
	wrongStep := wrongCase.Steps[2]
	wrongStep.Expect.Revisions = map[string]uint64{"assessment": 99}
	wrongStep.Expect.Outcome = "applied"                   // actual is "postimage_observed"
	wrongStep.Expect.Starts = []string{"check-assessment"} // actual is []
	emptyStale := []string{"assessment"}                   // actual is []
	wrongStep.Expect.Stale = &emptyStale
	wrongCase.Steps[2] = wrongStep

	wrongRes, err := runner.RunCase(ctx, reg, suite, wrongCase, driver)
	if err != nil {
		t.Fatalf("RunCase(wrongCase): %v", err)
	}
	if wrongRes.Passed() {
		t.Fatal("deliberately wrong expected trace PASSED — matcher failed to detect mismatch!")
	}
	report := FormatStepMismatches(wrongRes.Mismatches)
	for _, wantField := range []string{"field=starts", "field=stale", "field=revisions.assessment", "field=outcome"} {
		if !strings.Contains(report, wantField) {
			t.Fatalf("expected mismatch report to contain %q, got:\n%s", wantField, report)
		}
	}

	// 4. Direct MatchStep check: explicit empty stale:[] fails when actual has stale claim,
	//    while omitted stale (nil) is unconstrained.
	empty := []string{}
	if mm := MatchStep("x", 0, contract.ActionSweep, contract.ScenarioExpect{Starts: []string{}, Stale: &empty}, ActualStepOutcome{Starts: []string{}, Stale: []string{"build"}}); len(mm) != 1 {
		t.Fatalf("expected 1 mismatch on explicit empty stale:[], got %v", mm)
	}
	if mm := MatchStep("x", 0, contract.ActionSweep, contract.ScenarioExpect{Starts: []string{}, Stale: nil}, ActualStepOutcome{Starts: []string{}, Stale: []string{"build"}}); len(mm) != 0 {
		t.Fatalf("expected 0 mismatches when stale is omitted (nil), got %v", mm)
	}

	// 5. Deliberately wrong TraceDocument fails MatchTrace.
	digA := contract.FixtureEvidenceDigest("a", 1)
	digB := contract.FixtureEvidenceDigest("b", 1)
	wantTrace := contract.TraceDocument{
		Schema:           contract.SchemaTraceV1,
		RegistryDigest:   digA,
		FinalStateDigest: digA,
		Records:          []contract.TraceRecord{{Seq: 1, At: suite.At, Kind: contract.TraceStart, Target: "lint"}},
	}
	gotTrace := contract.TraceDocument{
		Schema:           contract.SchemaTraceV1,
		RegistryDigest:   digA,
		FinalStateDigest: digB,
		Records:          []contract.TraceRecord{{Seq: 1, At: suite.At, Kind: contract.TraceStart, Target: "test"}},
	}
	if mm := MatchTrace(wantTrace, gotTrace); len(mm) != 2 {
		t.Fatalf("expected 2 trace mismatches (final_state_digest + record[0]), got %d: %v", len(mm), mm)
	}
	if mm := MatchTrace(wantTrace, wantTrace); len(mm) != 0 {
		t.Fatalf("identical traces should produce 0 mismatches, got %v", mm)
	}
	// Duplicate start detection in MatchStep.
	if mm := MatchStep("dup", 0, contract.ActionPublish, contract.ScenarioExpect{Starts: []string{"lint"}}, ActualStepOutcome{Starts: []string{"lint", "lint"}}); len(mm) != 1 || mm[0].Field != "starts" {
		t.Fatalf("expected duplicate start mismatch, got %v", mm)
	}
}

func TestScriptedExecutorCancelRejectFailAndCapabilityToggles(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := NewFakeClock(t0)

	// Best-effort cancel (CancelGuarantee=false): records cancel request, run stays active.
	execBestEffort := NewScriptedExecutor(clk, nil, DefaultExecutorConfig())
	target := contract.TargetSpec{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted}
	cmd1, _ := CommandFixture("demo", "audit", "test", target, 1, t0)
	h1, err := execBestEffort.Start(ctx, cmd1)
	if err != nil || h1 != "test:1" {
		t.Fatalf("Start: (%q, %v)", h1, err)
	}
	obs, err := execBestEffort.Cancel(ctx, h1)
	if err != nil || obs.Status != contract.EffectRunning || !execBestEffort.CancelRequested(h1) {
		t.Fatalf("best-effort Cancel = (%+v, %v), cancelReq=%v", obs, err, execBestEffort.CancelRequested(h1))
	}

	// Reject / Fail / MarkUnknown observations cannot pass Verify.
	obsRej, _ := execBestEffort.Reject(h1, contract.ReasonRejected)
	if obsRej.Status != contract.EffectRejected {
		t.Fatalf("expected rejected, got %s", obsRej.Status)
	}
	if _, err := execBestEffort.Verify(ctx, PinsForCommand(cmd1, h1), obsRej); !contract.IsReason(err, contract.ReasonProofMissing) {
		t.Fatalf("expected Verify to reject rejected obs, got %v", err)
	}

	cmd2, _ := CommandFixture("demo", "audit", "test", target, 2, t0)
	h2, _ := execBestEffort.Start(ctx, cmd2)
	if h2 != "test:2" {
		t.Fatalf("ordinal failed to increment: got %q want test:2", h2)
	}
	obsFail, _ := execBestEffort.Fail(h2, contract.ErrKindTransient, contract.ReasonFailed)
	if obsFail.Status != contract.EffectFailed || obsFail.ErrorKind != contract.ErrKindTransient {
		t.Fatalf("unexpected Fail obs: %+v", obsFail)
	}
	obsUnk, _ := execBestEffort.MarkUnknown(h2, contract.ReasonDispatchUnknown)
	if obsUnk.Status != contract.EffectUnknown || obsUnk.ErrorKind != contract.ErrKindUnknown {
		t.Fatalf("unexpected MarkUnknown obs: %+v", obsUnk)
	}

	// Guaranteed cancel (CancelGuarantee=true): transitions running -> cancelled.
	cfgCancel := DefaultExecutorConfig()
	cfgCancel.CancelGuarantee = true
	execHardCancel := NewScriptedExecutor(clk, nil, cfgCancel)
	hc, _ := execHardCancel.Start(ctx, cmd1)
	obsC, err := execHardCancel.Cancel(ctx, hc)
	if err != nil || obsC.Status != contract.EffectCancelled {
		t.Fatalf("guaranteed Cancel = (%+v, %v), want cancelled", obsC, err)
	}

	// FakeClaimPort with Revocation=false fails closed with ReasonCapabilityMissing.
	noRevCfg := DefaultClaimPortConfig()
	noRevCfg.Revocation = false
	noRevClaims := NewFakeClaimPort(clk, nil, noRevCfg)
	caps, _ := noRevClaims.Capabilities(ctx)
	if caps.Revocation || caps.UnavailableReasons["revocation"] == "" {
		t.Fatalf("expected revocation capability unavailable, got %+v", caps)
	}
	if err := noRevClaims.RevokeClaim("release", "source", "test", t0); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when revocation disabled, got %v", err)
	}
}

type hookFunc func(ctx context.Context, point contract.FaultPoint) error

func (fn hookFunc) OnFaultPoint(ctx context.Context, point contract.FaultPoint) error {
	return fn(ctx, point)
}

func TestGen2Hardening_ReentryVerifyLevelsPinsAndValidation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	t.Run("FakeClock_NegativeAdvancePreservesInvariant", func(t *testing.T) {
		clk := NewFakeClock(t0)
		clk.AdvanceSeconds(60)
		before := clk.Now()
		clk.Advance(-10 * time.Second)
		if !clk.Now().Equal(before) || clk.Regressed() || clk.Skew() != 0 {
			t.Fatalf("negative Advance broke clock invariant: now=%v regressed=%v skew=%v", clk.Now(), clk.Regressed(), clk.Skew())
		}
	})

	t.Run("ScriptedExecutor_CompletionOnlyCorePinsAndCompletedAtExpiry", func(t *testing.T) {
		clk := NewFakeClock(t0)
		cfg := DefaultExecutorConfig()
		cfg.VerifyLevels = []contract.VerifyLevel{contract.VerifyCompleted}
		exec := NewScriptedExecutor(clk, nil, cfg)

		targetAcc := contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted}
		cmdAcc, _ := CommandFixture("demo", "audit", "lint", targetAcc, 1, t0)
		h, err := exec.Start(ctx, cmdAcc)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		obs, err := exec.Accept(h)
		if err != nil {
			t.Fatalf("Accept on completion-only executor: %v", err)
		}
		// Must fail Verify when RequiredLevel=accepted on completion-only executor.
		if _, err := exec.Verify(ctx, PinsForCommand(cmdAcc, h), obs); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
			t.Fatalf("expected ReasonCapabilityMissing on accepted Verify against completion-only executor, got %v", err)
		}
		// Must succeed when RequiredLevel=completed.
		pinsComp := PinsForCommand(cmdAcc, h)
		pinsComp.RequiredLevel = contract.VerifyCompleted
		ev, err := exec.Verify(ctx, pinsComp, obs)
		if err != nil || ev.Level != contract.VerifyCompleted {
			t.Fatalf("Verify(completed) = (%+v, %v), want completed", ev, err)
		}

		// Bogus RequiredLevel and empty Pins{} MUST be rejected.
		fullExec := NewScriptedExecutor(clk, nil, DefaultExecutorConfig())
		h2, _ := fullExec.Start(ctx, cmdAcc)
		obs2, _ := fullExec.Accept(h2)
		badLevelPins := PinsForCommand(cmdAcc, h2)
		badLevelPins.RequiredLevel = "bogus"
		if _, err := fullExec.Verify(ctx, badLevelPins, obs2); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid on bogus RequiredLevel, got %v", err)
		}
		if _, err := fullExec.Verify(ctx, contract.Pins{}, obs2); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
			t.Fatalf("expected ReasonReceiptMismatch on empty Pins{}, got %v", err)
		}

		// CompletedAtOverride past NotAfter MUST fail even when clk.Now() <= NotAfter.
		lateComp := t0.Add(30 * time.Second)
		forgedLate, err := fullExec.ForgeObservation(h2, ReceiptMutation{CompletedAtOverride: &lateComp})
		if err != nil {
			t.Fatalf("ForgeObservation: %v", err)
		}
		expPins := PinsForCommand(cmdAcc, h2)
		expPins.NotAfter = t0.Add(10 * time.Second) // clk is still at t0 <= NotAfter!
		if _, err := fullExec.Verify(ctx, expPins, forgedLate); !contract.IsReason(err, contract.ReasonProofExpired) {
			t.Fatalf("expected ReasonProofExpired when CompletedAt > NotAfter, got %v", err)
		}
	})

	t.Run("FakeClaimPort_ZeroTimestampsInvalidDigestAndAncestorSupersession", func(t *testing.T) {
		_, suite, err := LoadExampleSuite(filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("LoadExampleSuite: %v", err)
		}
		st0, _ := contract.ParseUTC(suite.At)
		clk := NewFakeClock(st0)
		claims := NewFakeClaimPort(clk, nil, DefaultClaimPortConfig())
		if err := claims.InitFromScenario(suite, 1); err != nil {
			t.Fatalf("InitFromScenario: %v", err)
		}
		gref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1}

		if _, err := claims.ReviseClaim("release", "source", time.Time{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
			t.Fatalf("expected ReasonInvalidTimestamp on ReviseClaim zero time, got %v", err)
		}
		if err := claims.RevokeClaim("release", "source", "r", time.Time{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
			t.Fatalf("expected ReasonInvalidTimestamp on RevokeClaim zero time, got %v", err)
		}
		if _, _, err := claims.PredictPostimage(gref, "assessment", "bad-digest", st0.Add(time.Hour)); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid on PredictPostimage bad digest, got %v", err)
		}
		if _, _, err := claims.PredictPostimage(gref, "assessment", contract.FixtureEvidenceDigest("a", 2), time.Time{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
			t.Fatalf("expected ReasonInvalidTimestamp on PredictPostimage zero expiry, got %v", err)
		}

		// Zero WriteTime / ProposedExpiry / bad digest in Apply fail with ErrKindInvalid.
		rk, _ := contract.RepairKey("demo", "release", 1, "assessment", contract.FixtureEvidenceDigest("fp", 1), contract.FixtureEvidenceDigest("b", 1), 0)
		ak, _ := contract.ApplyKey(rk, "assessment", contract.FixtureEvidenceDigest("pre", 1), 1)
		baseIntent := contract.ApplyIntent{
			ApplyKey: ak, RepairKey: rk, Graph: gref, ClaimID: "assessment",
			ProposedEvidenceSHA256: contract.FixtureEvidenceDigest("assessment", 2),
			WriteTime:              st0,
			ProposedExpiry:         st0.Add(time.Hour),
			Evidence:               contract.Evidence{Verified: true, Level: contract.VerifyAccepted},
		}
		badDig := baseIntent
		badDig.ProposedEvidenceSHA256 = "not-hex"
		if _, err := claims.Apply(ctx, badDig); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid on bad ProposedEvidenceSHA256, got %v", err)
		}
		zeroWT := baseIntent
		zeroWT.WriteTime = time.Time{}
		if _, err := claims.Apply(ctx, zeroWT); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
			t.Fatalf("expected ReasonInvalidTimestamp on zero WriteTime, got %v", err)
		}
		zeroExp := baseIntent
		zeroExp.ProposedExpiry = time.Time{}
		if _, err := claims.Apply(ctx, zeroExp); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
			t.Fatalf("expected ReasonInvalidTimestamp on zero ProposedExpiry, got %v", err)
		}

		// Explicit ancestor-mismatch supersession: ExpectedPreimage matches current
		// assessment (rev 1) while ancestor `source` moved from rev 7 to rev 8.
		clk.AdvanceSeconds(21600)
		snap, _ := claims.Observe(ctx, gref, clk.Now())
		evDig := contract.FixtureEvidenceDigest("assessment", 2)
		propExp := clk.Now().Add(21600 * time.Second)
		predPost, predDig, _ := claims.PredictPostimage(gref, "assessment", evDig, propExp)
		prePin := normalizeClaimPinEntry(contract.ClaimPinEntry{
			ID:             "assessment",
			Revision:       snap.Claims["assessment"].Revision,
			EvidenceSHA256: string(snap.Claims["assessment"].EvidenceSHA256),
			ExpiryUTC:      contract.FormatUTC(snap.Claims["assessment"].Expiry),
			Dependencies:   snap.Claims["assessment"].Dependencies,
			DependencySnapshots: []contract.DepSnapshotPin{
				{DepID: "build", Revision: snap.Claims["build"].Revision, EvidenceSHA256: string(snap.Claims["build"].EvidenceSHA256)},
				{DepID: "compat", Revision: snap.Claims["compat"].Revision, EvidenceSHA256: string(snap.Claims["compat"].EvidenceSHA256)},
			},
		})
		var ancs []contract.ClaimPinEntry
		for _, aid := range []string{"build", "compat", "source"} {
			cv := snap.Claims[aid]
			var ds []contract.DepSnapshotPin
			for _, s := range cv.DependencySnapshots {
				ds = append(ds, s)
			}
			ancs = append(ancs, normalizeClaimPinEntry(contract.ClaimPinEntry{
				ID: cv.ID, Revision: cv.Revision, EvidenceSHA256: string(cv.EvidenceSHA256),
				ExpiryUTC: contract.FormatUTC(cv.Expiry), Dependencies: cv.Dependencies, DependencySnapshots: ds,
			}))
		}
		ancIntent := contract.ApplyIntent{
			ApplyKey: ak, RepairKey: rk, Graph: gref, ClaimID: "assessment",
			ExpectedPreimage: prePin, ExpectedAncestors: ancs, ExpectedFingerprint: snap.Claims["assessment"].InputFingerprint,
			TargetWasExpiredAtDispatch: true, ProposedEvidenceSHA256: evDig, ProposedAuthor: "test",
			ProposedExpiry: propExp, WriteTime: clk.Now(), PredictedPostimage: predPost, PredictedPostimageDigest: predDig,
			Evidence: contract.Evidence{Verified: true, Level: contract.VerifyAccepted, OutputDigest: evDig, CompletedAt: clk.Now(), VerifiedAt: clk.Now()},
		}
		// Advance ancestor `source` while keeping `assessment` at exact ExpectedPreimage rev 1!
		if _, err := claims.ReviseClaim("release", "source", clk.Now()); err != nil {
			t.Fatalf("ReviseClaim(source): %v", err)
		}
		out, err := claims.Apply(ctx, ancIntent)
		if err != nil || out.Status != contract.ApplySuperseded || !strings.Contains(out.Message, "ancestor") {
			t.Fatalf("expected ancestor-mismatch ApplySuperseded, got (%+v, %v)", out, err)
		}
	})

	t.Run("FakeClaimPort_ApplyReentryRechecksAfterFaultBeforeGraphCommit", func(t *testing.T) {
		_, suite, err := LoadExampleSuite(filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("LoadExampleSuite: %v", err)
		}
		st0, _ := contract.ParseUTC(suite.At)
		gref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1}

		makeIntent := func(claims *FakeClaimPort, clk *FakeClock) contract.ApplyIntent {
			snap, _ := claims.Observe(ctx, gref, clk.Now())
			evDig := contract.FixtureEvidenceDigest("assessment", 2)
			propExp := clk.Now().Add(21600 * time.Second)
			predPost, predDig, _ := claims.PredictPostimage(gref, "assessment", evDig, propExp)
			rk, _ := contract.RepairKey("demo", "release", 1, "assessment", snap.Claims["assessment"].InputFingerprint, contract.FixtureEvidenceDigest("b", 1), 0)
			prePin := normalizeClaimPinEntry(contract.ClaimPinEntry{
				ID:             "assessment",
				Revision:       snap.Claims["assessment"].Revision,
				EvidenceSHA256: string(snap.Claims["assessment"].EvidenceSHA256),
				ExpiryUTC:      contract.FormatUTC(snap.Claims["assessment"].Expiry),
				Dependencies:   snap.Claims["assessment"].Dependencies,
				DependencySnapshots: []contract.DepSnapshotPin{
					{DepID: "build", Revision: snap.Claims["build"].Revision, EvidenceSHA256: string(snap.Claims["build"].EvidenceSHA256)},
					{DepID: "compat", Revision: snap.Claims["compat"].Revision, EvidenceSHA256: string(snap.Claims["compat"].EvidenceSHA256)},
				},
			})
			preDig, _ := contract.CanonicalDigest(prePin)
			ak, _ := contract.ApplyKey(rk, "assessment", preDig, 1)
			var ancs []contract.ClaimPinEntry
			for _, aid := range []string{"build", "compat", "source"} {
				cv := snap.Claims[aid]
				var ds []contract.DepSnapshotPin
				for _, s := range cv.DependencySnapshots {
					ds = append(ds, s)
				}
				ancs = append(ancs, normalizeClaimPinEntry(contract.ClaimPinEntry{
					ID: cv.ID, Revision: cv.Revision, EvidenceSHA256: string(cv.EvidenceSHA256),
					ExpiryUTC: contract.FormatUTC(cv.Expiry), Dependencies: cv.Dependencies, DependencySnapshots: ds,
				}))
			}
			return contract.ApplyIntent{
				ApplyKey: ak, RepairKey: rk, Graph: gref, ClaimID: "assessment",
				ExpectedPreimage: prePin, ExpectedAncestors: ancs, ExpectedFingerprint: snap.Claims["assessment"].InputFingerprint,
				TargetWasExpiredAtDispatch: true, ProposedEvidenceSHA256: evDig, ProposedAuthor: "test",
				ProposedExpiry: propExp, WriteTime: clk.Now(), PredictedPostimage: predPost, PredictedPostimageDigest: predDig,
				Evidence: contract.Evidence{Verified: true, Level: contract.VerifyAccepted, OutputDigest: evDig, CompletedAt: clk.Now(), VerifiedAt: clk.Now()},
			}
		}

		// Subcase A: Interleaved concurrent Apply commits rev 2 during FaultBeforeGraphCommit;
		// re-entry MUST observe ApplyPostimageObserved and never bump to rev 3!
		clkA := NewFakeClock(st0)
		clkA.AdvanceSeconds(21600)
		var claimsA *FakeClaimPort
		var intentA contract.ApplyIntent
		interleaved := false
		claimsA = NewFakeClaimPort(clkA, hookFunc(func(ctx context.Context, pt contract.FaultPoint) error {
			if pt == contract.FaultBeforeGraphCommit && !interleaved {
				interleaved = true
				if out, err := claimsA.Apply(ctx, intentA); err != nil || out.Status != contract.ApplyApplied {
					t.Errorf("interleaved Apply failed: (%+v, %v)", out, err)
				}
			}
			return nil
		}), DefaultClaimPortConfig())
		_ = claimsA.InitFromScenario(suite, 1)
		intentA = makeIntent(claimsA, clkA)
		outA, err := claimsA.Apply(ctx, intentA)
		if err != nil || outA.Status != contract.ApplyPostimageObserved || outA.NewRevision != 2 {
			t.Fatalf("re-entry after concurrent Apply = (%+v, %v), want postimage_observed rev=2", outA, err)
		}
		if revs, _ := claimsA.Revisions("release"); revs["assessment"] != 2 {
			t.Fatalf("assessment rev = %d, want 2 (no double increment)", revs["assessment"])
		}

		// Subcase B: Interleaved RevokeClaim during FaultBeforeGraphCommit -> ApplyQuarantined!
		clkB := NewFakeClock(st0)
		clkB.AdvanceSeconds(21600)
		var claimsB *FakeClaimPort
		claimsB = NewFakeClaimPort(clkB, hookFunc(func(_ context.Context, pt contract.FaultPoint) error {
			if pt == contract.FaultBeforeGraphCommit {
				_ = claimsB.RevokeClaim("release", "source", "mid-flight-revoke", clkB.Now())
			}
			return nil
		}), DefaultClaimPortConfig())
		_ = claimsB.InitFromScenario(suite, 1)
		intentB := makeIntent(claimsB, clkB)
		outB, err := claimsB.Apply(ctx, intentB)
		if err != nil || outB.Status != contract.ApplyQuarantined || outB.Reason != contract.ReasonClaimRevoked {
			t.Fatalf("re-entry after interleaved revoke = (%+v, %v), want quarantined/claim_revoked", outB, err)
		}
		if revs, _ := claimsB.Revisions("release"); revs["assessment"] != 1 {
			t.Fatalf("revoked graph was mutated: rev=%d want 1", revs["assessment"])
		}

		// Subcase C: Interleaved RemoveGraph during FaultBeforeGraphCommit -> quarantined missing graph!
		clkC := NewFakeClock(st0)
		clkC.AdvanceSeconds(21600)
		var claimsC *FakeClaimPort
		claimsC = NewFakeClaimPort(clkC, hookFunc(func(_ context.Context, pt contract.FaultPoint) error {
			if pt == contract.FaultBeforeGraphCommit {
				claimsC.RemoveGraph("release")
			}
			return nil
		}), DefaultClaimPortConfig())
		_ = claimsC.InitFromScenario(suite, 1)
		intentC := makeIntent(claimsC, clkC)
		outC, err := claimsC.Apply(ctx, intentC)
		if !contract.IsReason(err, contract.ReasonGraphMissing) || outC.Status != contract.ApplyQuarantined {
			t.Fatalf("re-entry after interleaved RemoveGraph = (%+v, %v), want quarantined/graph_missing", outC, err)
		}
	})
}

package apply_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/vestigium"
)

var (
	_ contract.ClaimStore      = (*apply.Applier)(nil)
	_ contract.SchedulerLocker = (*apply.Applier)(nil)
)

type staticRevocations struct {
	mu      sync.RWMutex
	revoked map[string]string
}

func (s *staticRevocations) RevokedClaims(_ context.Context, _ contract.GraphRef) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.revoked))
	for k, v := range s.revoked {
		out[k] = v
	}
	return out, nil
}

func (s *staticRevocations) Set(claimID, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked == nil {
		s.revoked = make(map[string]string)
	}
	s.revoked[claimID] = reason
}

type faultHookFunc func(ctx context.Context, point contract.FaultPoint) error

func (f faultHookFunc) OnFaultPoint(ctx context.Context, point contract.FaultPoint) error {
	return f(ctx, point)
}

type rescanRecorder struct {
	mu       sync.Mutex
	outcomes []contract.ApplyOutcome
}

func (r *rescanRecorder) OnRescan(_ context.Context, _ contract.GraphRef, out contract.ApplyOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outcomes = append(r.outcomes, out)
}

func (r *rescanRecorder) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.outcomes)
}

type testEnv struct {
	t         *testing.T
	dir       string
	dbPath    string
	graphPath string
	t0        time.Time
	clock     *testkit.FakeClock
	store     *store.SQLiteStore
	ref       contract.GraphRef
	policyDig contract.Digest
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "eventum.db")
	graphPath := filepath.Join(dir, "release.json")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	// Build the canonical 5-claim release DAG from examples/scenarios.json
	// on a real on-disk Vestigium graph file (source@7, build@1, compat@1,
	// assessment@1, cost@1).
	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "source",
		Statement:      "source claim",
		EvidenceSHA256: string(contract.FixtureEvidenceDigest("source", 1)),
		Author:         "fixture-init",
		Confidence:     1.0,
		Expiry:         t0.Add(604800 * time.Second),
	}, t0); err != nil {
		t.Fatalf("add source: %v", err)
	}
	for rev := uint64(2); rev <= 7; rev++ {
		ev := string(contract.FixtureEvidenceDigest("source", rev))
		exp := t0.Add(604800 * time.Second)
		if _, err := g.Revise(vestigium.ClaimRevision{
			ID:             "source",
			EvidenceSHA256: &ev,
			Expiry:         &exp,
		}, t0); err != nil {
			t.Fatalf("revise source to %d: %v", rev, err)
		}
	}
	mustAdd := func(id string, deps []string, ttlS int64) {
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "claim " + id,
			EvidenceSHA256: string(contract.FixtureEvidenceDigest(id, 1)),
			Author:         "fixture-init",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         t0.Add(time.Duration(ttlS) * time.Second),
		}, t0); err != nil {
			t.Fatalf("add %s: %v", id, err)
		}
	}
	mustAdd("build", []string{"source"}, 86400)
	mustAdd("compat", []string{"source"}, 86400)
	mustAdd("assessment", []string{"build", "compat"}, 21600)
	mustAdd("cost", nil, 604800)

	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("save vestigium graph: %v", err)
	}

	st, err := store.Open(context.Background(), dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ref := contract.GraphRef{
		Namespace:    "demo",
		GraphID:      "release",
		Epoch:        1,
		StorageAlias: "release-local",
		ResolvedPath: graphPath,
	}
	polDig, _ := contract.CanonicalDigest("eventum.policy/v1")

	return &testEnv{
		t:         t,
		dir:       dir,
		dbPath:    dbPath,
		graphPath: graphPath,
		t0:        t0,
		clock:     clk,
		store:     st,
		ref:       ref,
		policyDig: polDig,
	}
}

func (e *testEnv) reopenStore() *store.SQLiteStore {
	e.t.Helper()
	_ = e.store.Close()
	st, err := store.Open(context.Background(), e.dbPath, store.Options{Clock: e.clock})
	if err != nil {
		e.t.Fatalf("reopen sqlite store: %v", err)
	}
	e.store = st
	return st
}

func (e *testEnv) recordObservations(at time.Time) {
	e.t.Helper()
	obs := observe.New(observe.Config{})
	snap, err := obs.Observe(context.Background(), e.ref, at)
	if err != nil {
		e.t.Fatalf("observe for baseline: %v", err)
	}
	for _, cv := range snap.Claims {
		if err := e.store.UpsertObservation(context.Background(), e.ref.Namespace, e.ref.GraphID, e.ref.Epoch, cv, at); err != nil {
			e.t.Fatalf("upsert observation %s: %v", cv.ID, err)
		}
	}
}

func (e *testEnv) reviseOnDisk(claimID string, evidence contract.Digest, ttl time.Duration, at time.Time) uint64 {
	e.t.Helper()
	var newRev uint64
	err := vestigium.Update(e.graphPath, func(g *vestigium.Graph) error {
		evStr := string(evidence)
		exp := at.Add(ttl).UTC()
		res, err := g.Revise(vestigium.ClaimRevision{
			ID:             claimID,
			EvidenceSHA256: &evStr,
			Expiry:         &exp,
		}, at.UTC())
		if err != nil {
			return err
		}
		newRev = res.Claim.Revision
		return nil
	})
	if err != nil {
		e.t.Fatalf("reviseOnDisk(%s): %v", claimID, err)
	}
	return newRev
}

func (e *testEnv) claimOnDisk(claimID string) vestigium.Claim {
	e.t.Helper()
	g, err := vestigium.Load(e.graphPath)
	if err != nil {
		e.t.Fatalf("load graph: %v", err)
	}
	c, ok := g.Get(claimID)
	if !ok {
		e.t.Fatalf("claim %q not found on disk", claimID)
	}
	return c
}

func (e *testEnv) snapshotPins(claimID string, at time.Time) (contract.ClaimPinEntry, []contract.ClaimPinEntry, contract.Digest) {
	e.t.Helper()
	g, err := vestigium.Load(e.graphPath)
	if err != nil {
		e.t.Fatalf("load graph: %v", err)
	}
	target, ancs, err := observe.BuildClaimPins(g, claimID, at)
	if err != nil {
		e.t.Fatalf("BuildClaimPins(%s): %v", claimID, err)
	}
	entries := append([]contract.ClaimPinEntry{target}, ancs...)
	fp, err := contract.SnapshotFingerprint(e.ref.GraphID, e.ref.Epoch, claimID, entries)
	if err != nil {
		e.t.Fatalf("SnapshotFingerprint: %v", err)
	}
	return target, ancs, fp
}

func (e *testEnv) makePrepareRequest(claimID, targetID string, ttlS int64, targetWasExpired bool, nextEv contract.Digest, completedAt time.Time) (apply.PrepareRequest, contract.Key, contract.Handle) {
	e.t.Helper()
	targetPin, ancPins, fp := e.snapshotPins(claimID, e.clock.Now().UTC())
	bind := contract.MaintenanceSpec{
		Graph:     e.ref.GraphID,
		Claim:     claimID,
		Target:    targetID,
		Node:      "verify",
		TTLS:      ttlS,
		Attempts:  3,
		DeadlineS: 300,
	}
	bindDig, _ := contract.CanonicalDigest(bind)
	repairKey, err := contract.RepairKey(e.ref.Namespace, e.ref.GraphID, e.ref.Epoch, claimID, fp, bindDig, 0)
	if err != nil {
		e.t.Fatalf("RepairKey: %v", err)
	}
	runKey, _ := contract.RunKey(e.ref.Namespace, "maint-"+claimID, 1, repairKey)
	effKey, _ := contract.EffectKey(runKey, claimID, 0, targetID, 1)
	handle := contract.Handle(targetID + ":1")

	evid := contract.Evidence{
		Verified:         true,
		Level:            contract.VerifyAccepted,
		ReceiptRef:       "receipt://" + string(handle),
		Handle:           handle,
		EffectKey:        effKey,
		RunKey:           runKey,
		NodeID:           "verify",
		TaskID:           "task:1",
		OutputDigest:     nextEv,
		ArtifactRef:      "art:" + claimID,
		CompletedAt:      completedAt.UTC(),
		VerifiedAt:       e.clock.Now().UTC(),
		PolicyVersion:    "v1",
		PolicyDigest:     e.policyDig,
		InputFingerprint: fp,
	}

	return apply.PrepareRequest{
		RepairKey:                  repairKey,
		Attempt:                    1,
		Graph:                      e.ref,
		ClaimID:                    claimID,
		ExpectedPreimage:           targetPin,
		ExpectedAncestors:          ancPins,
		ExpectedFingerprint:        fp,
		TargetWasExpiredAtDispatch: targetWasExpired,
		Evidence:                   evid,
		Binding:                    bind,
		BindingDigest:              bindDig,
		PolicyDigest:               e.policyDig,
		ProposedAuthor:             "eventum-maintainer",
		WriteTime:                  e.clock.Now().UTC(),
	}, effKey, handle
}

func (e *testEnv) seedEffectRecord(effKey, runKey contract.Key, targetID string, handle contract.Handle, outDig contract.Digest, receiptRef string, status contract.EffectStatus) {
	e.t.Helper()
	ctx := context.Background()
	now := e.clock.Now().UTC()
	_, err := e.store.EnqueueEffect(ctx, contract.EffectRecord{
		EffectKey:    effKey,
		RunKey:       runKey,
		Namespace:    e.ref.Namespace,
		StepID:       "repair",
		Iteration:    0,
		MemberID:     targetID,
		Attempt:      1,
		TargetID:     targetID,
		TargetDigest: contract.FixtureEvidenceDigest(targetID, 1),
		NotBefore:    now,
		DeadlineAt:   now.Add(5 * time.Minute),
		CommandJSON:  []byte(`{}`),
		CreatedAt:    now,
	})
	if err != nil {
		e.t.Fatalf("EnqueueEffect: %v", err)
	}
	epoch, err := e.store.ClaimEffectForSend(ctx, effKey, "test-owner", 0, now.Add(time.Minute), contract.DefaultLimits(), "", now.Format("2006-01-02"), now)
	if err != nil {
		e.t.Fatalf("ClaimEffectForSend: %v", err)
	}
	if err := e.store.CommitEffectSent(ctx, effKey, epoch, handle, now); err != nil {
		e.t.Fatalf("CommitEffectSent: %v", err)
	}
	if status != contract.EffectSubmitted {
		release := status.IsTerminal()
		if err := e.store.CommitEffectOutcome(ctx, effKey, epoch, status, "", receiptRef, outDig, release, now); err != nil {
			e.t.Fatalf("CommitEffectOutcome(%s): %v", status, err)
		}
	}
}

func TestCapabilitiesAndNegotiation(t *testing.T) {
	env := newTestEnv(t)
	ap, err := apply.New(apply.Config{Store: env.store, Clock: env.clock})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}
	caps, err := ap.Capabilities(context.Background())
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	if !caps.ReadOnlyPlan || !caps.ConditionalApply || !caps.WriterLock || !caps.SchedulerLockCompat || !caps.Revocation {
		t.Fatalf("expected live conditional apply + revocation capabilities on Unix, got %+v", caps)
	}
	if err := observe.NegotiateActivation(contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "a"}, true, caps); err != nil {
		t.Fatalf("NegotiateActivation without revocation failed: %v", err)
	}
	if err := observe.NegotiateActivation(contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "a", RequireRevocation: true}, true, caps); err != nil {
		t.Fatalf("NegotiateActivation with RequireRevocation failed on %s: %v", observe.PinnedVestigiumVersion, err)
	}
	noRevCaps := caps
	noRevCaps.Revocation = false
	noRevCaps.UnavailableReasons = map[string]string{"revocation": "disabled in synthetic capability check"}
	if err := observe.NegotiateActivation(contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "a", RequireRevocation: true}, true, noRevCaps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("NegotiateActivation with Revocation=false expected ReasonCapabilityMissing, got %v", err)
	}
}

func TestVerifyAndApply_FullFourStepProtocol_C09_C12(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	env.recordObservations(env.t0)

	// Revise source 7 -> 8 so build, compat, assessment become stale.
	env.clock.Advance(10 * time.Second)
	env.reviseOnDisk("source", contract.FixtureEvidenceDigest("source", 8), 604800*time.Second, env.clock.Now().UTC())
	env.recordObservations(env.clock.Now().UTC())

	rescan := &rescanRecorder{}
	ap, err := apply.New(apply.Config{
		Store:                 env.store,
		Clock:                 env.clock,
		OnRescan:              rescan.OnRescan,
		RequireRecordedEffect: true,
	})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}

	targetPin, ancPins, fp := env.snapshotPins("build", env.clock.Now().UTC())
	bind := contract.MaintenanceSpec{
		Graph:     env.ref.GraphID,
		Claim:     "build",
		Target:    "check-build",
		Node:      "verify",
		TTLS:      86400,
		Attempts:  3,
		DeadlineS: 300,
	}
	bindDig, _ := contract.CanonicalDigest(bind)
	repairKey, _ := contract.RepairKey(env.ref.Namespace, env.ref.GraphID, env.ref.Epoch, "build", fp, bindDig, 0)
	runKey, _ := contract.RunKey(env.ref.Namespace, "maint-build", 1, repairKey)
	effKey, _ := contract.EffectKey(runKey, "build", 0, "check-build", 1)

	exec := testkit.NewScriptedExecutor(env.clock, nil, testkit.DefaultExecutorConfig())
	targetSpec := contract.TargetSpec{
		ID:            "check-build",
		Pipeline:      "build-check-v1",
		ContentDigest: contract.FixtureEvidenceDigest("build-check-v1", 1),
		Verify:        contract.VerifyAccepted,
		EffectMode:    contract.EffectModeReadOnly,
	}
	cmd := contract.Command{
		EffectKey:        effKey,
		RunKey:           runKey,
		Namespace:        env.ref.Namespace,
		StepID:           "build",
		Iteration:        0,
		MemberID:         "check-build",
		Attempt:          1,
		Target:           targetSpec,
		EvidenceNode:     "verify",
		InputFingerprint: fp,
		DeadlineAt:       env.clock.Now().UTC().Add(5 * time.Minute),
		PolicyDigest:     env.policyDig,
		LeaseEpoch:       1,
	}
	handle, err := exec.Start(ctx, cmd)
	if err != nil {
		t.Fatalf("exec.Start: %v", err)
	}
	newEv := contract.FixtureEvidenceDigest("build", 2)
	obs, err := exec.AcceptWithOutput(handle, newEv)
	if err != nil {
		t.Fatalf("AcceptWithOutput: %v", err)
	}
	// Seed trusted recorded effect handle in SQLite.
	env.seedEffectRecord(effKey, runKey, "check-build", handle, "", "", contract.EffectSubmitted)

	// Advance clock by 30s before apply to verify TTL runs from CompletedAt (not apply time!).
	completedAt := env.clock.Now().UTC()
	env.clock.Advance(30 * time.Second)
	applyAt := env.clock.Now().UTC()

	pins := contract.Pins{
		Namespace:           env.ref.Namespace,
		RunKey:              runKey,
		EffectKey:           effKey,
		StepID:              "build",
		Iteration:           0,
		Attempt:             1,
		Handle:              handle,
		TargetID:            targetSpec.ID,
		Pipeline:            targetSpec.Pipeline,
		TargetContentDigest: targetSpec.ContentDigest,
		EvidenceNode:        "verify",
		RequiredLevel:       contract.VerifyAccepted,
		InputFingerprint:    fp,
		PolicyDigest:        env.policyDig,
		NotAfter:            applyAt.Add(time.Minute),
	}

	// VerifyAndApply MUST reject tampered output digest, wrong node, and downgraded level via live Executor.Verify.
	forgedDig, _ := exec.ForgeObservation(handle, testkit.ReceiptMutation{TamperOutputDigest: contract.FixtureEvidenceDigest("evil", 9)})
	if _, err := ap.VerifyAndApply(ctx, apply.ApplyRequest{
		Executor: exec, Pins: pins, Observation: forgedDig, RecordedHandle: handle,
		RepairKey: repairKey, Attempt: 1, Graph: env.ref, ClaimID: "build",
		ExpectedPreimage: targetPin, ExpectedAncestors: ancPins, ExpectedFingerprint: fp,
		Binding: bind, BindingDigest: bindDig, PolicyDigest: env.policyDig, WriteTime: applyAt,
	}); err == nil {
		t.Fatal("VerifyAndApply accepted tampered output digest")
	}
	forgedNode, _ := exec.ForgeObservation(handle, testkit.ReceiptMutation{ForeignNodeID: "wrong-node"})
	if _, err := ap.VerifyAndApply(ctx, apply.ApplyRequest{
		Executor: exec, Pins: pins, Observation: forgedNode, RecordedHandle: handle,
		RepairKey: repairKey, Attempt: 1, Graph: env.ref, ClaimID: "build",
		ExpectedPreimage: targetPin, ExpectedAncestors: ancPins, ExpectedFingerprint: fp,
		Binding: bind, BindingDigest: bindDig, PolicyDigest: env.policyDig, WriteTime: applyAt,
	}); err == nil {
		t.Fatal("VerifyAndApply accepted wrong evidence node")
	}
	if env.claimOnDisk("build").Revision != 1 {
		t.Fatalf("forged evidence mutated build revision")
	}

	res, err := ap.VerifyAndApply(ctx, apply.ApplyRequest{
		Executor:                   exec,
		Pins:                       pins,
		Observation:                obs,
		RecordedHandle:             handle,
		RepairKey:                  repairKey,
		Attempt:                    1,
		Graph:                      env.ref,
		ClaimID:                    "build",
		ExpectedPreimage:           targetPin,
		ExpectedAncestors:          ancPins,
		ExpectedFingerprint:        fp,
		TargetWasExpiredAtDispatch: false,
		Binding:                    bind,
		BindingDigest:              bindDig,
		PolicyDigest:               env.policyDig,
		ProposedAuthor:             "eventum-maintainer",
		WriteTime:                  applyAt,
	})
	if err != nil {
		t.Fatalf("VerifyAndApply: %v", err)
	}
	if res.Outcome.Status != contract.ApplyApplied || res.Outcome.NewRevision != 2 {
		t.Fatalf("unexpected outcome: %+v", res.Outcome)
	}
	if rescan.Len() != 1 {
		t.Fatalf("expected 1 rescan callback, got %d", rescan.Len())
	}

	// Verify disk state: build@2 with expiry = completedAt + 86400s (NOT applyAt + 86400s!).
	gotBuild := env.claimOnDisk("build")
	if gotBuild.Revision != 2 || gotBuild.EvidenceSHA256 != string(newEv) {
		t.Fatalf("unexpected build claim on disk: %+v", gotBuild)
	}
	wantExpiry := completedAt.Add(86400 * time.Second).UTC()
	if !gotBuild.Expiry.UTC().Equal(wantExpiry) {
		t.Fatalf("build expiry = %s, want %s (from CompletedAt, not applyAt)", gotBuild.Expiry, wantExpiry)
	}
	if gotBuild.DependencySnapshots["source"].Revision != 8 {
		t.Fatalf("expected build dep snapshot source@8, got %+v", gotBuild.DependencySnapshots)
	}
	// Refreshing build MUST NEVER implicitly refresh descendant assessment!
	gotAssess := env.claimOnDisk("assessment")
	if gotAssess.Revision != 1 {
		t.Fatalf("descendant assessment revision mutated to %d, want 1", gotAssess.Revision)
	}

	// Duplicate Apply of the exact same intent MUST be idempotent and never increment revision again.
	dupOut, err := ap.Apply(ctx, *res.Intent)
	if err != nil || dupOut.Status != contract.ApplyApplied || dupOut.NewRevision != 2 {
		t.Fatalf("duplicate Apply = (%+v, err=%v), want idempotent ApplyApplied rev 2", dupOut, err)
	}
	if env.claimOnDisk("build").Revision != 2 {
		t.Fatalf("duplicate Apply incremented build revision to %d", env.claimOnDisk("build").Revision)
	}
}

func TestEvidenceGateAndAuthzRejections_C12(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	authorizer, err := authz.NewMatrixAuthorizer(authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:    "denied-principal",
				Capabilities: []contract.Capability{contract.CapReadEvidence}, // lacks CapMutateClaim
				Namespaces:   []string{"demo"},
				Graphs:       []string{"release"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	apDenied, err := apply.New(apply.Config{
		Store:      env.store,
		Clock:      env.clock,
		Authorizer: authorizer,
		Principal:  "denied-principal",
	})
	if err != nil {
		t.Fatalf("apply.New denied: %v", err)
	}
	req, _, _ := env.makePrepareRequest("build", "check-build", 86400, false, contract.FixtureEvidenceDigest("build", 2), env.t0)
	if _, err := apDenied.PrepareIntent(ctx, req); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("missing CapMutateClaim expected ErrKindDenied, got %v", err)
	}

	ap, err := apply.New(apply.Config{
		Store:                 env.store,
		Clock:                 env.clock,
		RequireRecordedEffect: true,
	})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}

	// 1. VerifyAndApply with nil Executor MUST reject (no caller-provided verified:true bypass).
	if _, err := ap.VerifyAndApply(ctx, apply.ApplyRequest{RecordedHandle: "check-build:1"}); !contract.IsReason(err, contract.ReasonProofMissing) {
		t.Fatalf("nil executor expected ReasonProofMissing, got %v", err)
	}

	// 2. Completion-only evidence level rejected.
	badLevel := req
	badLevel.Evidence.Level = contract.VerifyCompleted
	if _, err := ap.PrepareIntent(ctx, badLevel); !contract.IsReason(err, contract.ReasonVerifyLevelLow) {
		t.Fatalf("VerifyCompleted expected ReasonVerifyLevelLow, got %v", err)
	}

	// 3. Forged Verified:true with missing receipt_ref rejected.
	noReceipt := req
	noReceipt.Evidence.ReceiptRef = ""
	if _, err := ap.PrepareIntent(ctx, noReceipt); !contract.IsReason(err, contract.ReasonProofMissing) {
		t.Fatalf("empty receipt_ref expected ReasonProofMissing, got %v", err)
	}

	// 4. Unrecognized effect_key rejected when RequireRecordedEffect=true.
	if _, err := ap.PrepareIntent(ctx, req); !contract.IsReason(err, contract.ReasonExternalHandleMissing) {
		t.Fatalf("unrecognized effect expected ReasonExternalHandleMissing, got %v", err)
	}

	// 5. Cancelled recorded effect rejected.
	env.seedEffectRecord(req.Evidence.EffectKey, req.Evidence.RunKey, "check-build", req.Evidence.Handle, "", "", contract.EffectCancelled)
	if _, err := ap.PrepareIntent(ctx, req); !contract.IsReason(err, contract.ReasonCancelled) {
		t.Fatalf("cancelled effect expected ReasonCancelled, got %v", err)
	}

	// 6. Mismatched handle vs recorded effect handle rejected.
	req2, _, _ := env.makePrepareRequest("compat", "check-compat", 86400, false, contract.FixtureEvidenceDigest("compat", 2), env.t0)
	env.seedEffectRecord(req2.Evidence.EffectKey, req2.Evidence.RunKey, "check-compat", "check-compat:99", "", "", contract.EffectSubmitted)
	if _, err := ap.PrepareIntent(ctx, req2); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("mismatched recorded handle expected ReasonReceiptMismatch, got %v", err)
	}

	// 7. Missing Evidence.NodeID when Binding.Node is required MUST fail closed (C12).
	apOpen, _ := apply.New(apply.Config{Store: env.store, Clock: env.clock})
	missingNodeReq, _, _ := env.makePrepareRequest("cost", "check-cost", 604800, false, contract.FixtureEvidenceDigest("cost", 2), env.t0)
	missingNodeReq.Evidence.NodeID = ""
	if _, err := apOpen.PrepareIntent(ctx, missingNodeReq); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("empty Evidence.NodeID with Binding.Node expected ReasonReceiptMismatch, got %v", err)
	}

	// 8. Missing Evidence.InputFingerprint when ExpectedFingerprint is set MUST fail closed
	//    in both PrepareIntent and direct Apply (C12).
	missingFPReq, _, _ := env.makePrepareRequest("cost", "check-cost", 604800, false, contract.FixtureEvidenceDigest("cost", 2), env.t0)
	validIntentForFP, err := apOpen.PrepareIntent(ctx, missingFPReq)
	if err != nil {
		t.Fatalf("PrepareIntent(valid): %v", err)
	}
	missingFPReq.Evidence.InputFingerprint = ""
	if _, err := apOpen.PrepareIntent(ctx, missingFPReq); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("PrepareIntent with empty Evidence.InputFingerprint expected ReasonReceiptMismatch, got %v", err)
	}
	badFPIntent := validIntentForFP
	badFPIntent.Evidence.InputFingerprint = ""
	if _, err := apOpen.Apply(ctx, badFPIntent); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("Apply with empty Evidence.InputFingerprint expected ReasonReceiptMismatch, got %v", err)
	}

	// 9. TTL already elapsed from verified CompletedAt rejected before mutation!
	reqTTL, _, _ := env.makePrepareRequest("cost", "check-cost", 60, false, contract.FixtureEvidenceDigest("cost", 2), env.t0)
	env.clock.Advance(60 * time.Second) // equality: now == CompletedAt + TTL -> elapsed!
	if _, err := apOpen.PrepareIntent(ctx, reqTTL); !contract.IsReason(err, contract.ReasonClaimExpired) {
		t.Fatalf("elapsed TTL expected ReasonClaimExpired, got %v", err)
	}
	if env.claimOnDisk("cost").Revision != 1 {
		t.Fatalf("graph mutated despite elapsed TTL")
	}
}

func TestPreconditions_UnrelatedMovingInputAndExpiryCrossings_C09_C12(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	rescan := &rescanRecorder{}
	ap, err := apply.New(apply.Config{Store: env.store, Clock: env.clock, OnRescan: rescan.OnRescan})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}

	// 1. Unrelated claim revision (cost 1 -> 2) MUST NOT supersede build apply (C09).
	reqBuild, _, _ := env.makePrepareRequest("build", "check-build", 86400, false, contract.FixtureEvidenceDigest("build", 2), env.t0)
	intentBuild, err := ap.PrepareIntent(ctx, reqBuild)
	if err != nil {
		t.Fatalf("PrepareIntent(build): %v", err)
	}
	env.reviseOnDisk("cost", contract.FixtureEvidenceDigest("cost", 2), 604800*time.Second, env.t0)
	outBuild, err := ap.Apply(ctx, intentBuild)
	if err != nil || outBuild.Status != contract.ApplyApplied || outBuild.NewRevision != 2 {
		t.Fatalf("unrelated cost revision superseded build: (%+v, err=%v)", outBuild, err)
	}

	// 2. Moving ancestor (source 7 -> 8) between Prepare and Apply MUST supersede compat (C09 moving-input).
	reqCompat, _, _ := env.makePrepareRequest("compat", "check-compat", 86400, false, contract.FixtureEvidenceDigest("compat", 2), env.t0)
	intentCompat, err := ap.PrepareIntent(ctx, reqCompat)
	if err != nil {
		t.Fatalf("PrepareIntent(compat): %v", err)
	}
	env.reviseOnDisk("source", contract.FixtureEvidenceDigest("source", 8), 604800*time.Second, env.t0)
	outCompat, err := ap.Apply(ctx, intentCompat)
	if err != nil || outCompat.Status != contract.ApplySuperseded || outCompat.Reason != contract.ReasonSuperseded {
		t.Fatalf("moving ancestor expected ApplySuperseded, got (%+v, err=%v)", outCompat, err)
	}
	if env.claimOnDisk("compat").Revision != 1 {
		t.Fatalf("superseded compat mutated revision to %d", env.claimOnDisk("compat").Revision)
	}

	// 3. Target expiry crossing mid-flight when TargetWasExpiredAtDispatch=false MUST supersede (C12).
	// Bring build and compat fresh against source@8 first.
	env.reviseOnDisk("build", contract.FixtureEvidenceDigest("build", 3), 86400*time.Second, env.t0)
	env.reviseOnDisk("compat", contract.FixtureEvidenceDigest("compat", 2), 86400*time.Second, env.t0)

	reqAssessMid, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, false, contract.FixtureEvidenceDigest("assessment", 2), env.t0.Add(21500*time.Second))
	intentAssessMid, err := ap.PrepareIntent(ctx, reqAssessMid)
	if err != nil {
		t.Fatalf("PrepareIntent(assessment mid): %v", err)
	}
	// Advance clock to exactly 21600s -> assessment crossed expiry mid-flight!
	env.clock.Advance(21600 * time.Second)
	outAssessMid, err := ap.Apply(ctx, intentAssessMid)
	if err != nil || outAssessMid.Status != contract.ApplySuperseded {
		t.Fatalf("mid-flight target expiry crossing expected ApplySuperseded, got (%+v, err=%v)", outAssessMid, err)
	}
	if env.claimOnDisk("assessment").Revision != 1 {
		t.Fatalf("expired-mid-flight assessment mutated revision")
	}

	// 4. Target ALREADY expired at dispatch (TargetWasExpiredAtDispatch=true) on the
	//    next attempt (fresh repair attempt after expiry transition) MUST apply cleanly!
	reqAssessExp, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
	reqAssessExp.Attempt = 2
	intentAssessExp, err := ap.PrepareIntent(ctx, reqAssessExp)
	if err != nil {
		t.Fatalf("PrepareIntent(assessment already expired): %v", err)
	}
	outAssessExp, err := ap.Apply(ctx, intentAssessExp)
	if err != nil || outAssessExp.Status != contract.ApplyApplied || outAssessExp.NewRevision != 2 {
		t.Fatalf("already-expired target apply failed: (%+v, err=%v)", outAssessExp, err)
	}

	// 5. Ancestor crossing expiry mid-flight before Apply MUST supersede!
	// Advance to 86390s (10s before build/compat expire at 86400s).
	env.clock.Set(env.t0.Add(86390 * time.Second))
	reqAssessAncExp, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 3), env.clock.Now().UTC())
	intentAncExp, err := ap.PrepareIntent(ctx, reqAssessAncExp)
	if err != nil {
		t.Fatalf("PrepareIntent(assessment anc exp): %v", err)
	}
	env.clock.Advance(10 * time.Second) // now == 86400s -> build & compat expired!
	outAncExp, err := ap.Apply(ctx, intentAncExp)
	if err != nil || outAncExp.Status != contract.ApplySuperseded {
		t.Fatalf("ancestor expiry crossing expected ApplySuperseded, got (%+v, err=%v)", outAncExp, err)
	}
	if env.claimOnDisk("assessment").Revision != 2 {
		t.Fatalf("assessment mutated despite expired ancestor")
	}
}

func TestPerTargetLane_CancelAndBindingRetirement(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// 1. Cancel BEFORE apply_prepared blocks apply cleanly.
	ap, err := apply.New(apply.Config{Store: env.store, Clock: env.clock})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}
	req1, _, _ := env.makePrepareRequest("build", "check-build", 86400, false, contract.FixtureEvidenceDigest("build", 2), env.t0)
	intent1, err := ap.PrepareIntent(ctx, req1)
	if err != nil {
		t.Fatalf("PrepareIntent(1): %v", err)
	}
	cres, err := ap.CancelTarget(ctx, env.ref, "build", intent1.RepairKey, contract.ReasonCancelled)
	if err != nil || !cres.Cancelled || cres.TooLate {
		t.Fatalf("CancelTarget before prepare = (%+v, err=%v)", cres, err)
	}
	out1, err := ap.Apply(ctx, intent1)
	if err != nil || out1.Status != contract.ApplySuperseded || out1.Reason != contract.ReasonCancelled {
		t.Fatalf("Apply after pre-prepare cancel = (%+v, err=%v)", out1, err)
	}
	if env.claimOnDisk("build").Revision != 1 {
		t.Fatalf("cancelled apply mutated graph")
	}

	// 2. RetireBinding BEFORE apply_prepared blocks apply for that binding.
	req2, _, _ := env.makePrepareRequest("compat", "check-compat", 86400, false, contract.FixtureEvidenceDigest("compat", 2), env.t0)
	intent2, err := ap.PrepareIntent(ctx, req2)
	if err != nil {
		t.Fatalf("PrepareIntent(2): %v", err)
	}
	if err := ap.RetireBinding(ctx, env.ref, "compat", intent2.BindingDigest, contract.ReasonAliasChanged); err != nil {
		t.Fatalf("RetireBinding before prepare: %v", err)
	}
	out2, err := ap.Apply(ctx, intent2)
	if err != nil || out2.Status != contract.ApplySuperseded || out2.Reason != contract.ReasonAliasChanged {
		t.Fatalf("Apply after binding retirement = (%+v, err=%v)", out2, err)
	}

	// 3. Once apply_prepared is committed (fault before graph commit):
	//    - CancelTarget records TooLate (ReasonApplyTooLateCancel) and does NOT retract!
	//    - RetireBinding and another binding's Apply are blocked until resolved!
	errCrash := errors.New("simulated crash before graph commit")
	apCrash, _ := apply.New(apply.Config{
		Store: env.store,
		Clock: env.clock,
		Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
			if pt == contract.FaultBeforeGraphCommit {
				return errCrash
			}
			return nil
		}),
	})
	req3, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.t0)
	intent3, err := apCrash.PrepareIntent(ctx, req3)
	if err != nil {
		t.Fatalf("PrepareIntent(3): %v", err)
	}
	if _, err := apCrash.Apply(ctx, intent3); !errors.Is(err, errCrash) {
		t.Fatalf("expected simulated crash, got %v", err)
	}

	// CancelTarget on the prepared repair MUST report TooLate (ReasonApplyTooLateCancel).
	lateCancel, err := ap.CancelTarget(ctx, env.ref, "assessment", intent3.RepairKey, contract.ReasonCancelled)
	if err != nil || lateCancel.Cancelled || !lateCancel.TooLate || lateCancel.Reason != contract.ReasonApplyTooLateCancel {
		t.Fatalf("CancelTarget after apply_prepared = (%+v, err=%v), want TooLate/ReasonApplyTooLateCancel", lateCancel, err)
	}

	// RetireBinding MUST be rejected while apply_prepared is unresolved.
	if err := ap.RetireBinding(ctx, env.ref, "assessment", intent3.BindingDigest, contract.ReasonAliasChanged); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("RetireBinding during unresolved intent expected ReasonVersionConflict, got %v", err)
	}

	// Another binding attempting to write to assessment MUST be rejected until intent3 is resolved.
	reqOther := req3
	reqOther.Binding.Target = "check-assessment-alt"
	reqOther.BindingDigest, _ = contract.CanonicalDigest(reqOther.Binding)
	reqOther.RepairKey, _ = contract.RepairKey(env.ref.Namespace, env.ref.GraphID, env.ref.Epoch, "assessment", req3.ExpectedFingerprint, reqOther.BindingDigest, 0)
	intentOther, err := ap.PrepareIntent(ctx, reqOther)
	if err != nil {
		t.Fatalf("PrepareIntent(other): %v", err)
	}
	if _, err := ap.Apply(ctx, intentOther); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("second binding Apply during unresolved intent expected ReasonVersionConflict, got %v", err)
	}

	// Recover resolves intent3 by retrying the exact same conditional intent -> succeeds!
	recs, err := ap.Recover(ctx, env.ref, apply.RecoveryOptions{})
	if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyApplied || !recs[0].Retried {
		t.Fatalf("Recover after late cancel = (%+v, err=%v), want Retried ApplyApplied", recs, err)
	}
	if env.claimOnDisk("assessment").Revision != 2 {
		t.Fatalf("expected assessment rev 2 after recovery retry, got %d", env.claimOnDisk("assessment").Revision)
	}

	// CancelTarget AFTER apply_prepared settled to applied MUST STILL report
	// TooLate=true (ReasonApplyTooLateCancel) and NEVER falsely claim Cancelled=true!
	postAppliedCancel, err := ap.CancelTarget(ctx, env.ref, "assessment", intent3.RepairKey, contract.ReasonCancelled)
	if err != nil || postAppliedCancel.Cancelled || !postAppliedCancel.TooLate || postAppliedCancel.ApplyKey != intent3.ApplyKey || postAppliedCancel.Reason != contract.ReasonApplyTooLateCancel {
		t.Fatalf("CancelTarget after settled applied = (%+v, err=%v), want TooLate/ReasonApplyTooLateCancel", postAppliedCancel, err)
	}

	// Also verify normal (non-crashed) Apply followed by CancelTarget reports TooLate=true.
	reqCost, _, _ := env.makePrepareRequest("cost", "check-cost", 604800, false, contract.FixtureEvidenceDigest("cost", 2), env.t0)
	intentCost, err := ap.PrepareIntent(ctx, reqCost)
	if err != nil {
		t.Fatalf("PrepareIntent(cost): %v", err)
	}
	if outCost, err := ap.Apply(ctx, intentCost); err != nil || outCost.Status != contract.ApplyApplied {
		t.Fatalf("Apply(cost) = (%+v, err=%v)", outCost, err)
	}
	postNormalCancel, err := ap.CancelTarget(ctx, env.ref, "cost", intentCost.RepairKey, contract.ReasonCancelled)
	if err != nil || postNormalCancel.Cancelled || !postNormalCancel.TooLate || postNormalCancel.ApplyKey != intentCost.ApplyKey || postNormalCancel.Reason != contract.ReasonApplyTooLateCancel {
		t.Fatalf("CancelTarget after normal Apply = (%+v, err=%v), want TooLate/ReasonApplyTooLateCancel", postNormalCancel, err)
	}
}

func TestCrashRecovery_AllBoundaries_C11(t *testing.T) {
	ctx := context.Background()
	errCrash := errors.New("injected crash")

	t.Run("crash_before_graph_commit_retries_exact_intent", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultBeforeGraphCommit {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected FaultBeforeGraphCommit crash, got %v", err)
		}
		if env.claimOnDisk("assessment").Revision != 1 {
			t.Fatalf("graph unexpectedly mutated before crash")
		}

		// Simulate process restart: reopen SQLite, advance clock slightly (still within TTL).
		st := env.reopenStore()
		env.clock.Advance(15 * time.Second)
		rescan := &rescanRecorder{}
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock, OnRescan: rescan.OnRescan})

		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || !recs[0].Retried || recs[0].Outcome.Status != contract.ApplyApplied || recs[0].Outcome.NewRevision != 2 {
			t.Fatalf("Recover = (%+v, err=%v), want retried ApplyApplied rev 2", recs, err)
		}
		got := env.claimOnDisk("assessment")
		if got.Revision != 2 || !got.UpdatedAt.UTC().Equal(intent.WriteTime.UTC()) || !got.Expiry.UTC().Equal(intent.ProposedExpiry.UTC()) {
			t.Fatalf("recovered claim did not preserve exact deterministic write_time/expiry: %+v vs intent (%s, %s)", got, intent.WriteTime, intent.ProposedExpiry)
		}
		if rescan.Len() != 1 {
			t.Fatalf("expected 1 rescan, got %d", rescan.Len())
		}
	})

	t.Run("crash_after_graph_commit_postimage_observed_even_with_subsequent_upstream_change", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultAfterGraphCommit {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected FaultAfterGraphCommit crash, got %v", err)
		}
		// Disk already has assessment@2, SQLite still has apply_prepared.
		if env.claimOnDisk("assessment").Revision != 2 {
			t.Fatalf("expected assessment@2 on disk after FaultAfterGraphCommit")
		}

		// Even if an upstream ancestor subsequently advances AND time passes past TTL,
		// exact expected target postimage & dependency snapshots are present -> MUST
		// reconcile as postimage_observed (never increment revision to 3!) and rescan.
		env.reviseOnDisk("build", contract.FixtureEvidenceDigest("build", 2), 86400*time.Second, env.clock.Now().UTC())
		env.clock.Advance(30000 * time.Second)

		st := env.reopenStore()
		rescan := &rescanRecorder{}
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock, OnRescan: rescan.OnRescan})

		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Retried || recs[0].Outcome.Status != contract.ApplyPostimageObserved || recs[0].Outcome.Reason != contract.ReasonPostimageObserved {
			t.Fatalf("Recover = (%+v, err=%v), want ApplyPostimageObserved", recs, err)
		}
		if env.claimOnDisk("assessment").Revision != 2 {
			t.Fatalf("Recover incremented assessment revision to %d, want 2", env.claimOnDisk("assessment").Revision)
		}
		if rescan.Len() != 1 {
			t.Fatalf("expected rescan after postimage_observed")
		}

		// Second restart: zero unresolved intents, revision remains 2.
		st2 := env.reopenStore()
		apRec2, _ := apply.New(apply.Config{Store: st2, Clock: env.clock})
		recs2, err := apRec2.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs2) != 0 {
			t.Fatalf("second restart Recover = (%+v, err=%v), want empty", recs2, err)
		}
		if env.claimOnDisk("assessment").Revision != 2 {
			t.Fatalf("second restart mutated revision")
		}
	})

	t.Run("crash_after_apply_recorded_is_clean_noop", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultAfterApplyRecorded {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if out, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) || out.Status != contract.ApplyApplied {
			t.Fatalf("expected FaultAfterApplyRecorded with ApplyApplied, got (%+v, %v)", out, err)
		}
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 0 {
			t.Fatalf("Recover after FaultAfterApplyRecorded = (%+v, err=%v), want empty", recs, err)
		}
		if env.claimOnDisk("assessment").Revision != 2 {
			t.Fatalf("revision mismatch after FaultAfterApplyRecorded")
		}
	})

	t.Run("divergent_external_target_write_marks_apply_unknown_and_requires_resolution", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultBeforeGraphCommit {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash, got %v", err)
		}

		// External writer commits DIFFERENT evidence to assessment@2 before recovery!
		externalEv := contract.FixtureEvidenceDigest("external-override", 99)
		env.reviseOnDisk("assessment", externalEv, 21600*time.Second, env.clock.Now().UTC())

		st := env.reopenStore()
		rescan := &rescanRecorder{}
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock, OnRescan: rescan.OnRescan})

		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyUnknown || recs[0].Outcome.Reason != contract.ReasonApplyUnknown {
			t.Fatalf("Recover on divergent target = (%+v, err=%v), want ApplyUnknown", recs, err)
		}
		// External writer's evidence MUST NOT be overwritten!
		got := env.claimOnDisk("assessment")
		if got.Revision != 2 || got.EvidenceSHA256 != string(externalEv) {
			t.Fatalf("external writer evidence overwritten: %+v", got)
		}
		if rescan.Len() != 1 {
			t.Fatalf("expected rescan after apply_unknown")
		}

		// Operator resolves apply_unknown cleanly, unblocking the target lane.
		resolved, err := apRec.ResolveIntent(ctx, env.ref, "assessment", apply.OperatorResolveRequest{
			ApplyKey:      intent.ApplyKey,
			Operator:      "sre-alice",
			TargetStatus:  contract.ApplyObsolete,
			Justification: "verified external writer committed newer assessment",
		})
		if err != nil || resolved.Status != contract.ApplyObsolete {
			t.Fatalf("ResolveIntent = (%+v, err=%v)", resolved, err)
		}
		unresolved, _ := st.ListUnresolvedApplyIntents(ctx, env.ref.Namespace, env.ref.GraphID)
		if len(unresolved) != 0 {
			t.Fatalf("expected 0 unresolved intents after ResolveIntent, got %d", len(unresolved))
		}
	})

	t.Run("ancestor_advanced_or_policy_ttl_invalidated_marks_obsolete_on_intact_preimage", func(t *testing.T) {
		cases := []struct {
			name       string
			mutate     func(env *testEnv) apply.RecoveryOptions
			wantReason contract.ReasonCode
		}{
			{
				name: "ancestor_moved",
				mutate: func(env *testEnv) apply.RecoveryOptions {
					env.reviseOnDisk("build", contract.FixtureEvidenceDigest("build", 2), 86400*time.Second, env.clock.Now().UTC())
					return apply.RecoveryOptions{}
				},
				wantReason: contract.ReasonApplyObsolete,
			},
			{
				name: "ttl_elapsed",
				mutate: func(env *testEnv) apply.RecoveryOptions {
					env.clock.Advance(21600 * time.Second)
					return apply.RecoveryOptions{}
				},
				wantReason: contract.ReasonClaimExpired,
			},
			{
				name: "policy_changed",
				mutate: func(env *testEnv) apply.RecoveryOptions {
					newPol, _ := contract.CanonicalDigest("eventum.policy/v2")
					return apply.RecoveryOptions{CurrentPolicyDigest: newPol}
				},
				wantReason: contract.ReasonApplyObsolete,
			},
			{
				name: "proof_expired",
				mutate: func(env *testEnv) apply.RecoveryOptions {
					return apply.RecoveryOptions{ProofNotAfter: env.clock.Now().UTC().Add(-time.Second)}
				},
				wantReason: contract.ReasonProofExpired,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newTestEnv(t)
				env.clock.Advance(21600 * time.Second)
				apCrash, _ := apply.New(apply.Config{
					Store: env.store,
					Clock: env.clock,
					Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
						if pt == contract.FaultBeforeGraphCommit {
							return errCrash
						}
						return nil
					}),
				})
				req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
				intent, err := apCrash.PrepareIntent(ctx, req)
				if err != nil {
					t.Fatalf("PrepareIntent: %v", err)
				}
				if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
					t.Fatalf("expected crash, got %v", err)
				}

				opts := tc.mutate(env)
				st := env.reopenStore()
				apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
				recs, err := apRec.Recover(ctx, env.ref, opts)
				if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyObsolete || recs[0].Outcome.Reason != tc.wantReason {
					t.Fatalf("%s: Recover = (%+v, err=%v), want ApplyObsolete/%s", tc.name, recs, err, tc.wantReason)
				}
				if env.claimOnDisk("assessment").Revision != 1 {
					t.Fatalf("%s: graph mutated despite obsolete recovery", tc.name)
				}
			})
		}
	})
}

func TestCrashRecovery_QuarantineMissingCorruptSymlinkRollbackRevoked_C11_C12(t *testing.T) {
	ctx := context.Background()
	errCrash := errors.New("injected crash")

	prepareCrashed := func(t *testing.T) (*testEnv, contract.ApplyIntent) {
		t.Helper()
		env := newTestEnv(t)
		env.recordObservations(env.t0)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultBeforeGraphCommit {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash, got %v", err)
		}
		return env, intent
	}

	t.Run("missing_graph_quarantines_and_never_creates_empty_file", func(t *testing.T) {
		env, _ := prepareCrashed(t)
		if err := os.Remove(env.graphPath); err != nil {
			t.Fatalf("remove graph: %v", err)
		}
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonGraphMissing {
			t.Fatalf("missing graph Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphMissing", recs, err)
		}
		// CRITICAL C11 invariant: recovery MUST NEVER create an empty graph file!
		if _, statErr := os.Lstat(env.graphPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("recovery created missing graph file! statErr=%v", statErr)
		}
	})

	t.Run("corrupt_graph_quarantines", func(t *testing.T) {
		env, _ := prepareCrashed(t)
		if err := os.WriteFile(env.graphPath, []byte("{corrupt-json"), 0o600); err != nil {
			t.Fatalf("corrupt graph: %v", err)
		}
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonGraphCorrupt {
			t.Fatalf("corrupt graph Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphCorrupt", recs, err)
		}
	})

	t.Run("symlink_graph_quarantines_without_overwriting", func(t *testing.T) {
		env, _ := prepareCrashed(t)
		realTarget := filepath.Join(env.dir, "real-elsewhere.json")
		if err := os.Rename(env.graphPath, realTarget); err != nil {
			t.Fatalf("rename graph: %v", err)
		}
		if err := os.Symlink(realTarget, env.graphPath); err != nil {
			t.Fatalf("symlink graph: %v", err)
		}
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonGraphSymlink {
			t.Fatalf("symlink Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphSymlink", recs, err)
		}
		// Symlink destination MUST remain untouched (rev 1).
		g, err := vestigium.Load(realTarget)
		if err != nil {
			t.Fatalf("load realTarget: %v", err)
		}
		c, _ := g.Get("assessment")
		if c.Revision != 1 {
			t.Fatalf("symlink destination mutated to rev %d", c.Revision)
		}
	})

	t.Run("rolled_back_graph_and_epoch_mismatch_quarantine", func(t *testing.T) {
		env, _ := prepareCrashed(t)
		// Replace graph with an older backup where source is rev 1 (< observed rev 7)!
		oldG := vestigium.New()
		_, _ = oldG.Add(vestigium.ClaimInput{
			ID: "source", Statement: "old", EvidenceSHA256: string(contract.FixtureEvidenceDigest("source", 1)),
			Author: "old", Confidence: 1.0, Expiry: env.t0.Add(604800 * time.Second),
		}, env.t0)
		_, _ = oldG.Add(vestigium.ClaimInput{
			ID: "build", Statement: "b", EvidenceSHA256: string(contract.FixtureEvidenceDigest("build", 1)),
			Author: "old", Dependencies: []string{"source"}, Confidence: 1.0, Expiry: env.t0.Add(86400 * time.Second),
		}, env.t0)
		_, _ = oldG.Add(vestigium.ClaimInput{
			ID: "compat", Statement: "c", EvidenceSHA256: string(contract.FixtureEvidenceDigest("compat", 1)),
			Author: "old", Dependencies: []string{"source"}, Confidence: 1.0, Expiry: env.t0.Add(86400 * time.Second),
		}, env.t0)
		_, _ = oldG.Add(vestigium.ClaimInput{
			ID: "assessment", Statement: "a", EvidenceSHA256: string(contract.FixtureEvidenceDigest("assessment", 1)),
			Author: "old", Dependencies: []string{"build", "compat"}, Confidence: 1.0, Expiry: env.t0.Add(21600 * time.Second),
		}, env.t0)
		_, _ = oldG.Add(vestigium.ClaimInput{
			ID: "cost", Statement: "k", EvidenceSHA256: string(contract.FixtureEvidenceDigest("cost", 1)),
			Author: "old", Confidence: 1.0, Expiry: env.t0.Add(604800 * time.Second),
		}, env.t0)
		if err := vestigium.Save(env.graphPath, oldG); err != nil {
			t.Fatalf("save rolled back graph: %v", err)
		}

		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonGraphRollback {
			t.Fatalf("rollback Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphRollback", recs, err)
		}

		// Also verify epoch mismatch quarantine directly.
		env2, _ := prepareCrashed(t)
		st2 := env2.reopenStore()
		apEpoch, _ := apply.New(apply.Config{Store: st2, Clock: env2.clock})
		recs2, err := apEpoch.Recover(ctx, env2.ref, apply.RecoveryOptions{ExpectedEpoch: 2})
		if err != nil || len(recs2) != 1 || recs2[0].Outcome.Status != contract.ApplyQuarantined || recs2[0].Outcome.Reason != contract.ReasonGraphRollback {
			t.Fatalf("epoch mismatch Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphRollback", recs2, err)
		}
	})

	t.Run("revoked_ancestor_quarantines_and_blocks_future_applies_until_resolved", func(t *testing.T) {
		env, intent := prepareCrashed(t)
		revs := &staticRevocations{}
		revs.Set("source", "compromised-input")

		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock, Revocations: revs})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonClaimRevoked {
			t.Fatalf("revoked Recover = (%+v, err=%v), want ApplyQuarantined/ReasonClaimRevoked", recs, err)
		}
		if env.claimOnDisk("assessment").Revision != 1 {
			t.Fatalf("revoked branch was mutated")
		}

		// Re-calling Apply on quarantined intent MUST keep failing with ErrKindPermanent.
		if out, err := apRec.Apply(ctx, intent); !contract.IsKind(err, contract.ErrKindPermanent) || out.Status != contract.ApplyQuarantined {
			t.Fatalf("re-Apply on quarantined intent = (%+v, err=%v), want ApplyQuarantined/ErrKindPermanent", out, err)
		}

		// Apply an unrelated claim (cost) cleanly, then verify ResolveIntent on
		// quarantined "assessment" REJECTS cost's foreign ApplyKey and leaves both intact.
		reqCost, _, _ := env.makePrepareRequest("cost", "check-cost", 604800, false, contract.FixtureEvidenceDigest("cost", 2), env.clock.Now().UTC())
		costIntent, err := apRec.PrepareIntent(ctx, reqCost)
		if err != nil {
			t.Fatalf("PrepareIntent(cost): %v", err)
		}
		if outCost, err := apRec.Apply(ctx, costIntent); err != nil || outCost.Status != contract.ApplyApplied {
			t.Fatalf("Apply(cost) = (%+v, err=%v)", outCost, err)
		}
		if _, err := apRec.ResolveIntent(ctx, env.ref, "assessment", apply.OperatorResolveRequest{
			ApplyKey:      costIntent.ApplyKey,
			Operator:      "sre-alice",
			TargetStatus:  contract.ApplyObsolete,
			Justification: "attempting to pass unrelated apply key",
		}); !contract.IsReason(err, contract.ReasonNotFound) {
			t.Fatalf("ResolveIntent with unrelated ApplyKey expected ReasonNotFound, got %v", err)
		}
		// Verify costIntent stayed ApplyApplied and assessment remained quarantined.
		if outCost2, err := apRec.Apply(ctx, costIntent); err != nil || outCost2.Status != contract.ApplyApplied {
			t.Fatalf("costIntent corrupted after rejected ResolveIntent: (%+v, err=%v)", outCost2, err)
		}
		if outQ, err := apRec.Apply(ctx, intent); !contract.IsKind(err, contract.ErrKindPermanent) || outQ.Status != contract.ApplyQuarantined {
			t.Fatalf("assessment quarantine unexpectedly cleared: (%+v, err=%v)", outQ, err)
		}
		// Resolving with the exact quarantined ApplyKey succeeds cleanly.
		if resOut, err := apRec.ResolveIntent(ctx, env.ref, "assessment", apply.OperatorResolveRequest{
			ApplyKey:      intent.ApplyKey,
			Operator:      "sre-alice",
			TargetStatus:  contract.ApplyObsolete,
			Justification: "resolved exact quarantined intent",
		}); err != nil || resOut.Status != contract.ApplyObsolete {
			t.Fatalf("ResolveIntent with exact quarantined ApplyKey = (%+v, err=%v)", resOut, err)
		}
	})

	t.Run("apply_existing_prepared_quarantines_with_non_nil_error", func(t *testing.T) {
		env, intent := prepareCrashed(t)
		if err := os.Remove(env.graphPath); err != nil {
			t.Fatalf("remove graph: %v", err)
		}
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		out, err := apRec.Apply(ctx, intent)
		if !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonGraphMissing) || out.Status != contract.ApplyQuarantined {
			t.Fatalf("Apply on existing apply_prepared with missing graph = (%+v, err=%v), want ApplyQuarantined + ErrKindPermanent/ReasonGraphMissing", out, err)
		}
		if _, statErr := os.Lstat(env.graphPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("Apply created missing graph file! statErr=%v", statErr)
		}
	})

	t.Run("same_revision_ancestor_tamper_quarantines_without_prev_obs", func(t *testing.T) {
		env := newTestEnv(t) // Intentionally do NOT call recordObservations (empty prevObs).
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == contract.FaultBeforeGraphCommit {
					return errCrash
				}
				return nil
			}),
		})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash, got %v", err)
		}

		// Tamper ancestor "build" on disk at unchanged revision 1 with a different evidence digest!
		tamperedG := vestigium.New()
		_, _ = tamperedG.Add(vestigium.ClaimInput{
			ID: "source", Statement: "source claim", EvidenceSHA256: string(contract.FixtureEvidenceDigest("source", 1)),
			Author: "fixture-init", Confidence: 1.0, Expiry: env.t0.Add(604800 * time.Second),
		}, env.t0)
		for rev := uint64(2); rev <= 7; rev++ {
			ev := string(contract.FixtureEvidenceDigest("source", rev))
			exp := env.t0.Add(604800 * time.Second)
			_, _ = tamperedG.Revise(vestigium.ClaimRevision{ID: "source", EvidenceSHA256: &ev, Expiry: &exp}, env.t0)
		}
		_, _ = tamperedG.Add(vestigium.ClaimInput{
			ID: "build", Statement: "claim build", EvidenceSHA256: string(contract.FixtureEvidenceDigest("tampered-build", 99)),
			Author: "fixture-init", Dependencies: []string{"source"}, Confidence: 1.0, Expiry: env.t0.Add(86400 * time.Second),
		}, env.t0)
		_, _ = tamperedG.Add(vestigium.ClaimInput{
			ID: "compat", Statement: "claim compat", EvidenceSHA256: string(contract.FixtureEvidenceDigest("compat", 1)),
			Author: "fixture-init", Dependencies: []string{"source"}, Confidence: 1.0, Expiry: env.t0.Add(86400 * time.Second),
		}, env.t0)
		_, _ = tamperedG.Add(vestigium.ClaimInput{
			ID: "assessment", Statement: "claim assessment", EvidenceSHA256: string(contract.FixtureEvidenceDigest("assessment", 1)),
			Author: "fixture-init", Dependencies: []string{"build", "compat"}, Confidence: 1.0, Expiry: env.t0.Add(21600 * time.Second),
		}, env.t0)
		_, _ = tamperedG.Add(vestigium.ClaimInput{
			ID: "cost", Statement: "claim cost", EvidenceSHA256: string(contract.FixtureEvidenceDigest("cost", 1)),
			Author: "fixture-init", Confidence: 1.0, Expiry: env.t0.Add(604800 * time.Second),
		}, env.t0)
		if err := vestigium.Save(env.graphPath, tamperedG); err != nil {
			t.Fatalf("save tampered graph: %v", err)
		}

		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonGraphRollback {
			t.Fatalf("same-rev ancestor tamper Recover = (%+v, err=%v), want ApplyQuarantined/ReasonGraphRollback", recs, err)
		}
	})
}

func TestConcurrentTargetLaneSerialization_Race(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	ap, err := apply.New(apply.Config{Store: env.store, Clock: env.clock})
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}

	reqBuild, _, _ := env.makePrepareRequest("build", "check-build", 86400, false, contract.FixtureEvidenceDigest("build", 2), env.t0)
	intentBuild, err := ap.PrepareIntent(ctx, reqBuild)
	if err != nil {
		t.Fatalf("PrepareIntent(build): %v", err)
	}
	reqCompat, _, _ := env.makePrepareRequest("compat", "check-compat", 86400, false, contract.FixtureEvidenceDigest("compat", 2), env.t0)
	intentCompat, err := ap.PrepareIntent(ctx, reqCompat)
	if err != nil {
		t.Fatalf("PrepareIntent(compat): %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)

	// Concurrently race identical Apply calls on build, independent Apply on compat,
	// CancelTarget on build, and read-only Observe calls.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := ap.Apply(ctx, intentBuild)
			if err != nil {
				errs <- err
				return
			}
			if out.Status != contract.ApplyApplied && out.Status != contract.ApplySuperseded && out.Status != contract.ApplyPostimageObserved {
				errs <- errors.New("unexpected build apply status: " + string(out.Status))
			}
		}()
	}
	var (
		cancelMu  sync.Mutex
		cancelRes apply.CancelTargetResult
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := ap.CancelTarget(ctx, env.ref, "build", intentBuild.RepairKey, contract.ReasonCancelled)
		if err != nil {
			errs <- err
			return
		}
		cancelMu.Lock()
		cancelRes = res
		cancelMu.Unlock()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		out, err := ap.Apply(ctx, intentCompat)
		if err != nil {
			errs <- err
			return
		}
		if out.Status != contract.ApplyApplied {
			errs <- errors.New("unexpected compat apply status: " + string(out.Status))
		}
	}()
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ap.Observe(ctx, env.ref, env.t0); err != nil {
				errs <- err
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent race error: %v", err)
	}

	// Build revision MUST be 1 (if cancelled before prepare) or 2 (if applied) — NEVER 3+!
	// And CancelTargetResult MUST match the exact serialized outcome (never falsely
	// reporting Cancelled=true when Apply already committed revision 2!).
	bRev := env.claimOnDisk("build").Revision
	switch bRev {
	case 1:
		if !cancelRes.Cancelled || cancelRes.TooLate {
			t.Fatalf("build stayed rev 1 yet CancelTargetResult = %+v, want Cancelled=true, TooLate=false", cancelRes)
		}
	case 2:
		if cancelRes.Cancelled || !cancelRes.TooLate || cancelRes.Reason != contract.ReasonApplyTooLateCancel || cancelRes.ApplyKey != intentBuild.ApplyKey {
			t.Fatalf("build applied rev 2 yet CancelTargetResult = %+v, want Cancelled=false, TooLate=true, ReasonApplyTooLateCancel", cancelRes)
		}
	default:
		t.Fatalf("build revision after concurrent race = %d, want 1 or 2", bRev)
	}
	// Independent compat MUST have applied cleanly to rev 2!
	if cRev := env.claimOnDisk("compat").Revision; cRev != 2 {
		t.Fatalf("compat revision after concurrent race = %d, want 2", cRev)
	}
}

func TestRecoveryClassifiesAllFourMaterDispositions(t *testing.T) {
	ctx := context.Background()
	errCrash := errors.New("injected crash")

	setupCrash := func(t *testing.T, fp contract.FaultPoint) (*testEnv, contract.ApplyIntent) {
		t.Helper()
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, err := apply.New(apply.Config{
			Store: env.store,
			Clock: env.clock,
			Faults: faultHookFunc(func(_ context.Context, pt contract.FaultPoint) error {
				if pt == fp {
					return errCrash
				}
				return nil
			}),
		})
		if err != nil {
			t.Fatalf("apply.New: %v", err)
		}
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if _, err := apCrash.Apply(ctx, intent); !errors.Is(err, errCrash) {
			t.Fatalf("expected crash at %s, got %v", fp, err)
		}
		return env, intent
	}

	t.Run("repair_checkpoint_postimage_observed", func(t *testing.T) {
		env, _ := setupCrash(t, contract.FaultAfterGraphCommit)
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Retried || recs[0].Outcome.Status != contract.ApplyPostimageObserved {
			t.Fatalf("Recover = (%+v, err=%v), want RepairCheckpoint -> ApplyPostimageObserved", recs, err)
		}
		if got := env.claimOnDisk("assessment").Revision; got != 2 {
			t.Fatalf("revision mutated to %d, want 2", got)
		}
	})

	t.Run("retry_extension_reapplies_preimage", func(t *testing.T) {
		env, _ := setupCrash(t, contract.FaultBeforeGraphCommit)
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || !recs[0].Retried || recs[0].Outcome.Status != contract.ApplyApplied || recs[0].Outcome.NewRevision != 2 {
			t.Fatalf("Recover = (%+v, err=%v), want RetryExtension -> retried ApplyApplied", recs, err)
		}
	})

	t.Run("hold_diverged_external_advance", func(t *testing.T) {
		env, _ := setupCrash(t, contract.FaultBeforeGraphCommit)
		extDigest := contract.FixtureEvidenceDigest("external-diverged", 77)
		env.reviseOnDisk("assessment", extDigest, 21600*time.Second, env.clock.Now().UTC())
		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Retried || recs[0].Outcome.Status != contract.ApplyUnknown || recs[0].Outcome.Reason != contract.ReasonApplyUnknown {
			t.Fatalf("Recover = (%+v, err=%v), want HoldDiverged -> ApplyUnknown", recs, err)
		}
		if got := env.claimOnDisk("assessment"); got.Revision != 2 || got.EvidenceSHA256 != string(extDigest) {
			t.Fatalf("diverged claim overwritten: %+v", got)
		}
	})

	t.Run("quarantine_invalid_degenerate_extension", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, _ := apply.New(apply.Config{Store: env.store, Clock: env.clock})
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		// Persist a corrupt extension whose ExpectedHead == NextHead via ClaimID/Preimage == Postimage.
		preDig, _ := contract.CanonicalDigest(intent.ExpectedPreimage)
		invalid := intent
		invalid.ApplyKey = contract.Key(string(intent.ApplyKey) + ":invalid")
		invalid.PredictedPostimage = intent.ExpectedPreimage
		invalid.PredictedPostimageDigest = preDig
		if ins, err := env.store.PrepareApplyIntent(ctx, invalid, env.clock.Now().UTC()); err != nil || !ins {
			t.Fatalf("PrepareApplyIntent(invalid): ins=%v err=%v", ins, err)
		}

		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Retried || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonCorruptState {
			t.Fatalf("Recover = (%+v, err=%v), want QuarantineInvalid -> ApplyQuarantined/ReasonCorruptState", recs, err)
		}
		if got := env.claimOnDisk("assessment").Revision; got != 1 {
			t.Fatalf("invalid extension mutated graph revision to %d, want 1", got)
		}
	})
}

func TestNativeVestigiumRevocationQuarantinesApplyAndRecover(t *testing.T) {
	ctx := context.Background()

	t.Run("verify_and_apply_quarantines_native_ancestor_revocation", func(t *testing.T) {
		env := newTestEnv(t)
		env.recordObservations(env.t0)

		env.clock.Advance(21600 * time.Second)
		newEv := contract.FixtureEvidenceDigest("assessment", 2)
		req, effKey, handle := env.makePrepareRequest("assessment", "check-assessment", 21600, true, newEv, env.clock.Now().UTC())

		exec := testkit.NewScriptedExecutor(env.clock, nil, testkit.DefaultExecutorConfig())
		targetSpec := contract.TargetSpec{
			ID:            "check-assessment",
			Pipeline:      "assess-check-v1",
			ContentDigest: contract.FixtureEvidenceDigest("assess-check-v1", 1),
			Verify:        contract.VerifyAccepted,
			EffectMode:    contract.EffectModeReadOnly,
		}
		startedHandle, err := exec.Start(ctx, contract.Command{
			EffectKey:        effKey,
			RunKey:           req.Evidence.RunKey,
			Namespace:        env.ref.Namespace,
			StepID:           "assessment",
			Iteration:        0,
			MemberID:         "check-assessment",
			Attempt:          1,
			Target:           targetSpec,
			EvidenceNode:     "verify",
			InputFingerprint: req.ExpectedFingerprint,
			DeadlineAt:       env.clock.Now().UTC().Add(5 * time.Minute),
			PolicyDigest:     env.policyDig,
			LeaseEpoch:       1,
		})
		if err != nil {
			t.Fatalf("exec.Start: %v", err)
		}
		obs, err := exec.AcceptWithOutput(startedHandle, newEv)
		if err != nil {
			t.Fatalf("AcceptWithOutput: %v", err)
		}
		_ = handle
		env.seedEffectRecord(effKey, req.Evidence.RunKey, "check-assessment", startedHandle, "", "", contract.EffectSubmitted)

		if err := vestigium.Update(env.graphPath, func(g *vestigium.Graph) error {
			_, err := g.RevokeClaim("source", "native revocation", "rev-native-1", env.clock.Now().UTC())
			return err
		}); err != nil {
			t.Fatalf("RevokeClaim(source): %v", err)
		}

		ap, err := apply.New(apply.Config{Store: env.store, Clock: env.clock})
		if err != nil {
			t.Fatalf("apply.New: %v", err)
		}
		completedAt := env.clock.Now().UTC()
		res, verr := ap.VerifyAndApply(ctx, apply.ApplyRequest{
			Executor:                   exec,
			Pins:                       contract.Pins{Namespace: env.ref.Namespace, RunKey: req.Evidence.RunKey, EffectKey: effKey, StepID: "assessment", Iteration: 0, Attempt: 1, Handle: startedHandle, TargetID: targetSpec.ID, Pipeline: targetSpec.Pipeline, TargetContentDigest: targetSpec.ContentDigest, PolicyDigest: env.policyDig, InputFingerprint: req.ExpectedFingerprint, EvidenceNode: "verify", RequiredLevel: contract.VerifyAccepted},
			Observation:                obs,
			RecordedHandle:             startedHandle,
			RepairKey:                  req.RepairKey,
			Attempt:                    1,
			Graph:                      env.ref,
			ClaimID:                    "assessment",
			ExpectedPreimage:           req.ExpectedPreimage,
			ExpectedAncestors:          req.ExpectedAncestors,
			ExpectedFingerprint:        req.ExpectedFingerprint,
			TargetWasExpiredAtDispatch: true,
			Binding:                    req.Binding,
			BindingDigest:              req.BindingDigest,
			PolicyDigest:               env.policyDig,
			ProposedAuthor:             "eventum-maintainer",
			WriteTime:                  completedAt,
		})
		if !contract.IsReason(verr, contract.ReasonClaimRevoked) || res.Outcome.Status != contract.ApplyQuarantined {
			t.Fatalf("expected ApplyQuarantined/ReasonClaimRevoked on native revocation, got outcome=%+v err=%v", res.Outcome, verr)
		}
	})

	t.Run("recover_quarantines_native_revocation_prepared_intent", func(t *testing.T) {
		env := newTestEnv(t)
		env.clock.Advance(21600 * time.Second)
		apCrash, err := apply.New(apply.Config{Store: env.store, Clock: env.clock})
		if err != nil {
			t.Fatalf("apply.New: %v", err)
		}
		req, _, _ := env.makePrepareRequest("assessment", "check-assessment", 21600, true, contract.FixtureEvidenceDigest("assessment", 2), env.clock.Now().UTC())
		intent, err := apCrash.PrepareIntent(ctx, req)
		if err != nil {
			t.Fatalf("PrepareIntent: %v", err)
		}
		if ins, err := env.store.PrepareApplyIntent(ctx, intent, env.clock.Now().UTC()); err != nil || !ins {
			t.Fatalf("PrepareApplyIntent: ins=%v err=%v", ins, err)
		}
		if err := vestigium.Update(env.graphPath, func(g *vestigium.Graph) error {
			_, err := g.RevokeClaim("assessment", "native target revoked", "rev-native-2", env.clock.Now().UTC())
			return err
		}); err != nil {
			t.Fatalf("RevokeClaim(assessment): %v", err)
		}

		st := env.reopenStore()
		apRec, _ := apply.New(apply.Config{Store: st, Clock: env.clock})
		recs, err := apRec.Recover(ctx, env.ref, apply.RecoveryOptions{})
		if err != nil || len(recs) != 1 || recs[0].Outcome.Status != contract.ApplyQuarantined || recs[0].Outcome.Reason != contract.ReasonClaimRevoked {
			t.Fatalf("Recover = (%+v, err=%v), want ApplyQuarantined/ReasonClaimRevoked", recs, err)
		}
	})
}

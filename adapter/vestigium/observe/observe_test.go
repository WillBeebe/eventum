package observe_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/vestigium"
)

// buildReleaseFixtureGraph writes a real vestigium/v1 graph matching
// examples/scenarios.json (source@7 -> build, compat -> assessment -> report,
// plus unrelated side) at explicit timestamp at.
func buildReleaseFixtureGraph(t *testing.T, path string, at time.Time) *vestigium.Graph {
	t.Helper()
	g := vestigium.New()
	add := func(id string, deps []string, ttlS int64, targetRev uint64) {
		ev1 := string(contract.FixtureEvidenceDigest(id, 1))
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "claim " + id,
			EvidenceSHA256: ev1,
			Author:         "fixture-init",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         at.Add(time.Duration(ttlS) * time.Second),
		}, at); err != nil {
			t.Fatalf("g.Add(%s): %v", id, err)
		}
		for rev := uint64(2); rev <= targetRev; rev++ {
			ev := string(contract.FixtureEvidenceDigest(id, rev))
			exp := at.Add(time.Duration(ttlS) * time.Second)
			if _, err := g.Revise(vestigium.ClaimRevision{
				ID:             id,
				EvidenceSHA256: &ev,
				Expiry:         &exp,
			}, at); err != nil {
				t.Fatalf("g.Revise(%s, %d): %v", id, rev, err)
			}
		}
	}
	add("source", nil, 86400, 7)
	add("side", nil, 86400, 1)
	add("build", []string{"source"}, 86400, 1)
	add("compat", []string{"source"}, 86400, 1)
	add("assessment", []string{"build", "compat"}, 3600, 1)
	add("report", []string{"assessment"}, 3600, 1)

	if err := vestigium.Save(path, g); err != nil {
		t.Fatalf("vestigium.Save: %v", err)
	}
	return g
}

func TestObserveMatchesTestkitFingerprintsAndEarliestExpiry(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "release.json")
	buildReleaseFixtureGraph(t, graphPath, t0)

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{
		Namespace:    "demo",
		GraphID:      "release",
		Epoch:        1,
		StorageAlias: "release-local",
		ResolvedPath: graphPath,
	}

	// Compare live Vestigium observation against testkit.FakeClaimPort loaded from examples/scenarios.json.
	rawScen, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read scenarios.json: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawScen)
	if err != nil {
		t.Fatalf("DecodeScenarios: %v", err)
	}
	fakeClaims := testkit.NewFakeClaimPort(testkit.NewFakeClock(t0), nil, testkit.DefaultClaimPortConfig())
	if err := fakeClaims.InitFromScenario(suite, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}

	// Add unrelated "side" check? Compare shared 5 claims by building identical graph on disk without side.
	sharedPath := filepath.Join(dir, "shared.json")
	sg := vestigium.New()
	for _, sc := range suite.Claims {
		ev1 := string(contract.FixtureEvidenceDigest(sc.ID, 1))
		if _, err := sg.Add(vestigium.ClaimInput{
			ID: sc.ID, Statement: "claim " + sc.ID, EvidenceSHA256: ev1, Author: "fixture-init",
			Dependencies: sc.Deps, Confidence: 1.0, Expiry: t0.Add(time.Duration(sc.TTLS) * time.Second),
		}, t0); err != nil {
			t.Fatalf("add %s: %v", sc.ID, err)
		}
		for rev := uint64(2); rev <= sc.Revision; rev++ {
			ev := string(contract.FixtureEvidenceDigest(sc.ID, rev))
			exp := t0.Add(time.Duration(sc.TTLS) * time.Second)
			if _, err := sg.Revise(vestigium.ClaimRevision{ID: sc.ID, EvidenceSHA256: &ev, Expiry: &exp}, t0); err != nil {
				t.Fatalf("revise %s: %v", sc.ID, err)
			}
		}
	}
	if err := vestigium.Save(sharedPath, sg); err != nil {
		t.Fatalf("save shared.json: %v", err)
	}
	sharedRef := ref
	sharedRef.ResolvedPath = sharedPath

	liveSnap, err := obs.Observe(ctx, sharedRef, t0)
	if err != nil {
		t.Fatalf("Observe(shared): %v", err)
	}
	fakeSnap, err := fakeClaims.Observe(ctx, sharedRef, t0)
	if err != nil {
		t.Fatalf("FakeClaimPort.Observe(shared): %v", err)
	}
	if liveSnap.GraphDigest != fakeSnap.GraphDigest {
		t.Fatalf("GraphDigest mismatch: live=%s fake=%s", liveSnap.GraphDigest, fakeSnap.GraphDigest)
	}
	for id, fc := range fakeSnap.Claims {
		lc, ok := liveSnap.Claims[id]
		if !ok {
			t.Fatalf("missing claim %q in live snapshot", id)
		}
		if lc.InputFingerprint != fc.InputFingerprint {
			t.Fatalf("InputFingerprint mismatch for %q: live=%s fake=%s", id, lc.InputFingerprint, fc.InputFingerprint)
		}
	}
	// Verify BuildClaimPins agrees identically with ObserveGraph's InputFingerprint.
	loaded, err := vestigium.Load(sharedPath)
	if err != nil {
		t.Fatalf("vestigium.Load: %v", err)
	}
	targetPin, ancPins, err := observe.BuildClaimPins(loaded, "assessment", t0)
	if err != nil {
		t.Fatalf("BuildClaimPins: %v", err)
	}
	fpViaProv, err := contract.SnapshotFingerprint("release", 1, "assessment", append([]contract.ClaimPinEntry{targetPin}, ancPins...))
	if err != nil {
		t.Fatalf("SnapshotFingerprint: %v", err)
	}
	if fpViaProv != liveSnap.Claims["assessment"].InputFingerprint {
		t.Fatalf("BuildClaimPins fingerprint %s != ObserveGraph %s", fpViaProv, liveSnap.Claims["assessment"].InputFingerprint)
	}

	// InputFingerprint must be invariant to observedAt and unrelated claim ("side") revisions,
	// and MUST change when an upstream ancestor ("source") revises.
	snap1, err := obs.Observe(ctx, ref, t0)
	if err != nil {
		t.Fatalf("Observe(t0): %v", err)
	}
	snapLater, err := obs.Observe(ctx, ref, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("Observe(t0+10m): %v", err)
	}
	if snap1.Claims["assessment"].InputFingerprint != snapLater.Claims["assessment"].InputFingerprint {
		t.Fatal("InputFingerprint changed with observedAt")
	}
	// Revise unrelated claim "side" on disk.
	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		ev := string(contract.FixtureEvidenceDigest("side", 2))
		exp := t0.Add(86400 * time.Second)
		_, err := g.Revise(vestigium.ClaimRevision{ID: "side", EvidenceSHA256: &ev, Expiry: &exp}, t0.Add(time.Minute))
		return err
	}); err != nil {
		t.Fatalf("Update(side): %v", err)
	}
	snapAfterSide, err := obs.Observe(ctx, ref, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Observe(after side): %v", err)
	}
	if snap1.Claims["assessment"].InputFingerprint != snapAfterSide.Claims["assessment"].InputFingerprint {
		t.Fatal("InputFingerprint for assessment changed when unrelated claim 'side' was revised")
	}

	// EarliestExpiry at t0 must be t0+3600s (assessment/report); at exact equality t0+3600s,
	// assessment & report expire (C10 equality trigger), and EarliestExpiry moves strictly forward to t0+86400s!
	if snap1.EarliestExpiry == nil || !snap1.EarliestExpiry.Equal(t0.Add(3600*time.Second)) {
		t.Fatalf("EarliestExpiry(t0) = %v, want %v", snap1.EarliestExpiry, t0.Add(3600*time.Second))
	}
	atExp := t0.Add(3600 * time.Second)
	snapAtExp, err := obs.Observe(ctx, ref, atExp)
	if err != nil {
		t.Fatalf("Observe(atExp): %v", err)
	}
	if !snapAtExp.Claims["assessment"].Expired || !snapAtExp.Claims["assessment"].Stale {
		t.Fatalf("expected assessment expired at exact equality %v", atExp)
	}
	if snapAtExp.EarliestExpiry == nil || !snapAtExp.EarliestExpiry.Equal(t0.Add(86400*time.Second)) {
		t.Fatalf("EarliestExpiry(atExp) = %v, want strictly future %v", snapAtExp.EarliestExpiry, t0.Add(86400*time.Second))
	}

	// Revise upstream "source" -> assessment's InputFingerprint MUST change!
	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		ev := string(contract.FixtureEvidenceDigest("source", 8))
		exp := t0.Add(86400 * time.Second)
		_, err := g.Revise(vestigium.ClaimRevision{ID: "source", EvidenceSHA256: &ev, Expiry: &exp}, t0.Add(2*time.Minute))
		return err
	}); err != nil {
		t.Fatalf("Update(source): %v", err)
	}
	snapAfterSrc, err := obs.Observe(ctx, ref, t0.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Observe(after source): %v", err)
	}
	if snap1.Claims["assessment"].InputFingerprint == snapAfterSrc.Claims["assessment"].InputFingerprint {
		t.Fatal("InputFingerprint for assessment did not change after ancestor 'source' revised")
	}

	// Read-only Provenance returns transitive ancestors and rejects unknown claims cleanly.
	prov, err := obs.Provenance(ctx, ref, "assessment", t0)
	if err != nil {
		t.Fatalf("Observer.Provenance(assessment): %v", err)
	}
	if prov.Claim.ID != "assessment" || len(prov.Ancestors) != 3 || len(prov.Dependents) != 1 || prov.Dependents[0] != "report" {
		t.Fatalf("unexpected Provenance report: claim=%s ancestors=%d dependents=%v", prov.Claim.ID, len(prov.Ancestors), prov.Dependents)
	}
	if _, err := obs.Provenance(ctx, ref, "nonexistent", t0); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference for unknown provenance claim, got %v", err)
	}

	// Read-only Apply MUST fail closed with ReasonCapabilityMissing.
	if _, err := obs.Apply(ctx, contract.ApplyIntent{}); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing on read-only Observer.Apply, got %v", err)
	}
}

func TestCapabilitiesRegistrationRollbackAndFailClosedNegotiation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "release.json")
	buildReleaseFixtureGraph(t, graphPath, t0)

	obs := observe.New(observe.Config{})
	caps, err := obs.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	if !caps.ReadOnlyPlan || !caps.Revocation || caps.ConditionalApply {
		t.Fatalf("unexpected live observer capabilities: %+v", caps)
	}
	if caps.Version != observe.PinnedVestigiumVersion {
		t.Fatalf("Capabilities().Version = %q, want %q", caps.Version, observe.PinnedVestigiumVersion)
	}
	if _, hasRevUnavail := caps.UnavailableReasons["revocation"]; hasRevUnavail {
		t.Fatalf("expected no unavailable reason for revocation, got %+v", caps.UnavailableReasons)
	}
	if runtime.GOOS == "linux" && (!caps.SchedulerLockCompat || !caps.WriterLock) {
		t.Fatalf("expected Unix lock support on linux: %+v", caps)
	}

	// Native revocation satisfies RequireRevocation=true while missing revocation still fails closed.
	specRev := contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "rel", RequireRevocation: true}
	if err := observe.NegotiateActivation(specRev, false, caps); err != nil {
		t.Fatalf("expected NegotiateActivation with RequireRevocation=true to succeed on %s, got %v", observe.PinnedVestigiumVersion, err)
	}
	noRevCaps := caps
	noRevCaps.Revocation = false
	noRevCaps.UnavailableReasons = map[string]string{"revocation": "disabled in synthetic capability check"}
	if err := observe.NegotiateActivation(specRev, false, noRevCaps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when Revocation=false, got %v", err)
	}
	specMaint := contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "rel"}
	if err := observe.NegotiateActivation(specMaint, true, caps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when hasMaintenance=true without ConditionalApply, got %v", err)
	}
	falseVal := false
	noLockObs := observe.New(observe.Config{ConditionalApplySupported: true, LockCompatOverride: &falseVal})
	noLockCaps, _ := noLockObs.Capabilities(ctx)
	if err := observe.NegotiateActivation(specMaint, true, noLockCaps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when SchedulerLockCompat=false, got %v", err)
	}
	if _, err := noLockObs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing on AcquireSchedulerLock when lock compat disabled, got %v", err)
	}

	// GraphRegistry rejects missing files (never creates them!), symlinks, corrupt files, duplicate paths, and rollbacks.
	reg := observe.NewGraphRegistry(obs)
	missingPath := filepath.Join(dir, "does-not-exist.json")
	if _, err := reg.Register(ctx, "demo", specMaint, missingPath, false, nil); !contract.IsReason(err, contract.ReasonGraphMissing) {
		t.Fatalf("expected ReasonGraphMissing, got %v", err)
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatal("Register created a missing graph file")
	}

	symPath := filepath.Join(dir, "sym-release.json")
	if err := os.Symlink(graphPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := reg.Register(ctx, "demo", specMaint, symPath, false, nil); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink, got %v", err)
	}

	corruptPath := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(corruptPath, []byte(`{"schema":"vestigium/v1","claims":[broken`), 0o600)
	if _, err := reg.Register(ctx, "demo", specMaint, corruptPath, false, nil); !contract.IsReason(err, contract.ReasonGraphCorrupt) {
		t.Fatalf("expected ReasonGraphCorrupt, got %v", err)
	}

	// Register valid graph at epoch 1.
	if _, err := reg.Register(ctx, "demo", specMaint, graphPath, false, nil); err != nil {
		t.Fatalf("Register(valid): %v", err)
	}
	// Duplicate physical path under another graph ID rejected.
	if _, err := reg.Register(ctx, "demo", contract.GraphSpec{ID: "release-dup", Epoch: 1, StorageAlias: "rel-dup"}, graphPath, false, nil); !contract.IsReason(err, contract.ReasonDuplicateKey) {
		t.Fatalf("expected ReasonDuplicateKey on duplicate physical file, got %v", err)
	}

	// Observe baseline (source at rev 7), revise source to rev 8, observe rev 8, then silently restore old rev 7 file!
	oldBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read baseline graph: %v", err)
	}
	if _, err := reg.ObserveRegistered(ctx, "demo", "release", t0); err != nil {
		t.Fatalf("ObserveRegistered baseline: %v", err)
	}
	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		ev := string(contract.FixtureEvidenceDigest("source", 8))
		exp := t0.Add(86400 * time.Second)
		_, err := g.Revise(vestigium.ClaimRevision{ID: "source", EvidenceSHA256: &ev, Expiry: &exp}, t0.Add(time.Minute))
		return err
	}); err != nil {
		t.Fatalf("Update source -> rev 8: %v", err)
	}
	if _, err := reg.ObserveRegistered(ctx, "demo", "release", t0.Add(time.Minute)); err != nil {
		t.Fatalf("ObserveRegistered rev 8: %v", err)
	}
	// Silent rollback on disk under the same epoch 1 MUST fail closed with ReasonGraphRollback!
	if err := os.WriteFile(graphPath, oldBytes, 0o600); err != nil {
		t.Fatalf("restore old bytes: %v", err)
	}
	if _, err := reg.ObserveRegistered(ctx, "demo", "release", t0.Add(2*time.Minute)); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback on silent claim revision regression 8->7, got %v", err)
	}

	// Explicit new epoch 2 invalidates old baseline and succeeds!
	specEpoch2 := contract.GraphSpec{ID: "release", Epoch: 2, StorageAlias: "rel"}
	if _, err := reg.Register(ctx, "demo", specEpoch2, graphPath, false, nil); err != nil {
		t.Fatalf("Register(epoch 2): %v", err)
	}
	if _, err := reg.ObserveRegistered(ctx, "demo", "release", t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("ObserveRegistered after explicit epoch 2: %v", err)
	}
	// Rolling registration epoch back 2 -> 1 fails closed.
	if _, err := reg.Register(ctx, "demo", specMaint, graphPath, false, nil); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback registering epoch 1 after 2, got %v", err)
	}
}

func TestOfflinePlanAndRecheckPlanParity(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "parity.json")

	// Build a diamond + unbound-branch graph:
	//   root (fresh, rev 2 after children added so children are stale)
	//   -> build (bound, ready/planned)
	//   -> unbound-dep (UNBOUND -> manual/unbound)
	//   -> assessment (bound, depends on build & unbound-dep -> waiting_dependency / blocked by unbound-dep)
	//   -> report (bound, depends on build ONLY -> waiting_dependency in Eventum frontier / planned in recheck dry-run)
	g := vestigium.New()
	freshExp := now.Add(24 * time.Hour)
	addClaim := func(id string, deps []string) {
		if _, err := g.Add(vestigium.ClaimInput{
			ID: id, Statement: "claim " + id, EvidenceSHA256: string(contract.FixtureEvidenceDigest(id, 1)),
			Author: "fixture", Dependencies: deps, Confidence: 1.0, Expiry: freshExp,
		}, now.Add(-time.Hour)); err != nil {
			t.Fatalf("Add(%s): %v", id, err)
		}
	}
	addClaim("root", nil)
	addClaim("build", []string{"root"})
	addClaim("unbound-dep", []string{"root"})
	addClaim("assessment", []string{"build", "unbound-dep"})
	addClaim("report", []string{"build"})
	// Revise root to rev 2 so build, unbound-dep, assessment, and report are stale via upstream_revised/upstream_stale.
	ev2 := string(contract.FixtureEvidenceDigest("root", 2))
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &ev2, Expiry: &freshExp}, now.Add(-30*time.Minute)); err != nil {
		t.Fatalf("Revise(root): %v", err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("Save: %v", err)
	}

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{Namespace: "demo", GraphID: "parity", Epoch: 1, StorageAlias: "p-local", ResolvedPath: graphPath}
	snap, err := obs.Observe(ctx, ref, now)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}

	maintBindings := map[string]contract.MaintenanceSpec{
		"build":      {Graph: "parity", Claim: "build", Target: "check-build", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 600, Verify: contract.VerifyAccepted},
		"assessment": {Graph: "parity", Claim: "assessment", Target: "check-assess", Node: "decision", TTLS: 3600, Attempts: 1, DeadlineS: 600, Verify: contract.VerifyAccepted},
		"report":     {Graph: "parity", Claim: "report", Target: "check-report", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 600, Verify: contract.VerifyAccepted},
	}
	plan, err := observe.PlanOffline(snap, maintBindings)
	if err != nil {
		t.Fatalf("PlanOffline: %v", err)
	}
	// Ready frontier contains ONLY "build" (unbound-dep is manual; assessment & report have blocking deps).
	if !reflect.DeepEqual(plan.ReadyFrontier, []string{"build"}) || plan.EstimatedStarts != 1 {
		t.Fatalf("unexpected ReadyFrontier/EstimatedStarts: frontier=%v starts=%d", plan.ReadyFrontier, plan.EstimatedStarts)
	}
	if !reflect.DeepEqual(plan.StaleSet, []string{"assessment", "build", "report", "unbound-dep"}) {
		t.Fatalf("unexpected StaleSet: %v", plan.StaleSet)
	}
	statusByID := map[string]string{}
	for _, c := range plan.Claims {
		statusByID[c.ClaimID] = c.Status
	}
	if statusByID["build"] != "ready" || statusByID["unbound-dep"] != "manual" ||
		statusByID["assessment"] != "waiting_dependency" || statusByID["report"] != "waiting_dependency" {
		t.Fatalf("unexpected PlanOffline statuses: %+v", statusByID)
	}

	// ProjectRecheckPlan deterministic parity fixture.
	boundSet := map[string]bool{"build": true, "assessment": true, "report": true}
	projected := observe.ProjectRecheckPlan(snap, boundSet)
	wantParity := []observe.RecheckParityItem{
		{ClaimID: "build", Status: "planned"},
		{ClaimID: "unbound-dep", Status: "unbound"},
		{ClaimID: "assessment", Status: "blocked", BlockedBy: []string{"unbound-dep"}},
		{ClaimID: "report", Status: "planned"},
	}
	if !reflect.DeepEqual(projected, wantParity) {
		t.Fatalf("ProjectRecheckPlan = %+v, want %+v", projected, wantParity)
	}

	// If an explicit or PATH-installed dag-ctl binary exists, also verify exact offline parity against `dag-ctl recheck --plan`.
	dagCtl := os.Getenv("EVENTUM_TEST_DAG_CTL")
	if dagCtl == "" {
		dagCtl, _ = exec.LookPath("dag-ctl")
	}
	if st, err := os.Stat(dagCtl); dagCtl != "" && err == nil && !st.IsDir() {
		bindFile := filepath.Join(dir, "bindings.json")
		bindJSON := `{
			"bindings": {
				"build": {"pipeline_id": "build-v1", "node": "verify", "ttl": "1h"},
				"assessment": {"pipeline_id": "assess-v1", "node": "decision", "ttl": "1h"},
				"report": {"pipeline_id": "report-v1", "node": "verify", "ttl": "1h"}
			}
		}`
		if err := os.WriteFile(bindFile, []byte(bindJSON), 0o600); err != nil {
			t.Fatalf("write bindings.json: %v", err)
		}
		cmd := exec.CommandContext(ctx, dagCtl, "recheck", "--graph", graphPath, "--bindings", bindFile, "--plan")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("dag-ctl recheck --plan failed: %v", err)
		}
		var env struct {
			Result struct {
				Items []struct {
					ClaimID   string   `json:"claim_id"`
					Status    string   `json:"status"`
					BlockedBy []string `json:"blocked_by,omitempty"`
				} `json:"items"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatalf("decode dag-ctl recheck --plan output: %v (raw=%s)", err, string(out))
		}
		gotOracle := make([]observe.RecheckParityItem, 0, len(env.Result.Items))
		for _, it := range env.Result.Items {
			gotOracle = append(gotOracle, observe.RecheckParityItem{
				ClaimID:   it.ClaimID,
				Status:    it.Status,
				BlockedBy: it.BlockedBy,
			})
		}
		if !reflect.DeepEqual(projected, gotOracle) {
			t.Fatalf("offline parity mismatch vs dag-ctl recheck --plan:\n eventum=%+v\n dag-ctl=%+v", projected, gotOracle)
		}
	}
}

func TestObserveNativeRevocationAndPlanQuarantine(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 2, 1, 10, 0, 0, 0, time.UTC)
	tRev := t0.Add(5 * time.Minute)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "revoked.json")

	g := vestigium.New()
	add := func(id string, deps []string, ttl time.Duration) {
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "claim " + id,
			EvidenceSHA256: string(contract.FixtureEvidenceDigest(id, 1)),
			Author:         "ci",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         t0.Add(ttl),
		}, t0); err != nil {
			t.Fatalf("g.Add(%s): %v", id, err)
		}
	}
	add("source", nil, time.Hour)
	add("build", []string{"source"}, 2*time.Hour)
	add("assessment", []string{"build"}, 3*time.Hour)
	add("side", nil, 4*time.Hour)

	if _, err := g.RevokeClaim("source", "source key compromised", "rev-2030-01", tRev); err != nil {
		t.Fatalf("RevokeClaim(source): %v", err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("Save: %v", err)
	}

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "rel", ResolvedPath: graphPath}
	snap, err := obs.Observe(ctx, ref, tRev)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if !snap.Capabilities.Revocation {
		t.Fatalf("expected Snapshot.Capabilities.Revocation=true, got %+v", snap.Capabilities)
	}
	if !snap.Claims["source"].Revoked || snap.Claims["source"].RevokedReason != "source key compromised" {
		t.Fatalf("unexpected source revocation view: %+v", snap.Claims["source"])
	}
	if !snap.Claims["build"].Revoked || !strings.HasPrefix(snap.Claims["build"].RevokedReason, "upstream_revoked:source") {
		t.Fatalf("expected transitive upstream_revoked on build, got %+v", snap.Claims["build"])
	}
	if !snap.Claims["assessment"].Revoked {
		t.Fatalf("expected transitive revocation on assessment, got %+v", snap.Claims["assessment"])
	}
	if snap.Claims["side"].Revoked || snap.Claims["side"].Stale {
		t.Fatalf("expected unrelated claim side unaffected, got %+v", snap.Claims["side"])
	}
	// EarliestExpiry ignores revoked source/build/assessment and selects side (t0+4h).
	if snap.EarliestExpiry == nil || !snap.EarliestExpiry.Equal(t0.Add(4*time.Hour)) {
		t.Fatalf("EarliestExpiry = %v, want %v (side)", snap.EarliestExpiry, t0.Add(4*time.Hour))
	}
	srcClaim, _ := g.Get("source")
	if pin := observe.ClaimPinEntryFromVestigium(srcClaim); !pin.Revoked {
		t.Fatalf("expected ClaimPinEntryFromVestigium.Revoked=true for revoked source, got %+v", pin)
	}

	bindings := map[string]contract.MaintenanceSpec{
		"source":     {Graph: "release", Claim: "source", Target: "check-source", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
		"build":      {Graph: "release", Claim: "build", Target: "check-build", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
		"assessment": {Graph: "release", Claim: "assessment", Target: "check-assess", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
	}
	plan, err := observe.PlanOffline(snap, bindings)
	if err != nil {
		t.Fatalf("PlanOffline: %v", err)
	}
	if plan.EstimatedStarts != 0 || len(plan.ReadyFrontier) != 0 {
		t.Fatalf("revoked branch must not dispatch: starts=%d frontier=%v", plan.EstimatedStarts, plan.ReadyFrontier)
	}
	if !slices.Equal(plan.Quarantined, []string{"assessment", "build", "source"}) {
		t.Fatalf("Quarantined = %v, want [assessment build source]", plan.Quarantined)
	}
}

func TestBuildReproPlanAndSelectiveWiring(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 3, 1, 8, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Minute)
	t2 := t0.Add(30 * time.Minute)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "repro.json")

	g := vestigium.New()
	add := func(id, kind string, deps []string, exp time.Time) {
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "claim " + id,
			EvidenceSHA256: string(contract.FixtureEvidenceDigest(id, 1)),
			Author:         "builder-a",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         exp,
			ComponentKind:  kind,
		}, t0); err != nil {
			t.Fatalf("g.Add(%s): %v", id, err)
		}
	}
	add("svc-a/toolchain", "toolchain", nil, t0.Add(24*time.Hour))
	add("svc-a/model", "model", nil, t2) // expires at t2
	add("svc-a/artifact", "artifact", []string{"svc-a/toolchain", "svc-a/model"}, t0.Add(24*time.Hour))
	add("svc-a/deploy", "deploy", []string{"svc-a/artifact"}, t0.Add(24*time.Hour))
	add("svc-b/toolchain", "toolchain", nil, t0.Add(24*time.Hour))
	add("svc-b/artifact", "artifact", []string{"svc-b/toolchain"}, t0.Add(24*time.Hour))

	// Revise svc-a/toolchain so svc-a/artifact and svc-a/deploy need selective reproduction; svc-b stays fresh.
	newTC := string(contract.FixtureEvidenceDigest("svc-a/toolchain", 2))
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "svc-a/toolchain", EvidenceSHA256: &newTC}, t1); err != nil {
		t.Fatalf("Revise(svc-a/toolchain): %v", err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("Save: %v", err)
	}

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{Namespace: "demo", GraphID: "repro", Epoch: 1, StorageAlias: "repro-local", ResolvedPath: graphPath}

	reproDirect, err := observe.BuildReproPlan(g, t1, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("observe.BuildReproPlan: %v", err)
	}
	reproFile, err := obs.BuildReproPlan(ctx, ref, t1, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("Observer.BuildReproPlan: %v", err)
	}
	if !reflect.DeepEqual(reproDirect, reproFile) {
		t.Fatalf("BuildReproPlan direct vs file mismatch:\n direct=%+v\n file=%+v", reproDirect, reproFile)
	}
	if reproFile.AffectedCount != 2 || len(reproFile.Queue) != 2 ||
		reproFile.Queue[0].ClaimID != "svc-a/artifact" || reproFile.Queue[1].ClaimID != "svc-a/deploy" {
		t.Fatalf("unexpected selective repro queue at t1: %+v", reproFile)
	}
	if !slices.Contains(reproFile.UnaffectedClaims, "svc-b/artifact") {
		t.Fatalf("expected svc-b/artifact unaffected, got %v", reproFile.UnaffectedClaims)
	}

	// ComponentKinds + TargetIDs scoping works cleanly even with slash-separated Speculum IDs.
	scoped, err := observe.BuildReproPlanFile(ctx, nil, ref, t2, vestigium.ReproPlanOptions{
		TargetIDs:      []string{"svc-a/deploy"},
		ComponentKinds: []string{"artifact"},
	})
	if err != nil {
		t.Fatalf("BuildReproPlanFile(scoped): %v", err)
	}
	if len(scoped.Queue) != 1 || scoped.Queue[0].ClaimID != "svc-a/artifact" {
		t.Fatalf("expected scoped artifact queue [svc-a/artifact], got %+v", scoped.Queue)
	}

	// Also verify ProjectReproPlan wiring over an Eventum-ID graph (and native revocation quarantine).
	evGraphPath := filepath.Join(dir, "repro-eventum.json")
	eg := vestigium.New()
	addEv := func(id, kind string, deps []string, exp time.Time) {
		if _, err := eg.Add(vestigium.ClaimInput{
			ID: id, Statement: "claim " + id, EvidenceSHA256: string(contract.FixtureEvidenceDigest(id, 1)),
			Author: "builder-a", Dependencies: deps, Confidence: 1.0, Expiry: exp, ComponentKind: kind,
		}, t0); err != nil {
			t.Fatalf("eg.Add(%s): %v", id, err)
		}
	}
	addEv("svc-a.model", "model", nil, t2)
	addEv("svc-a.artifact", "artifact", []string{"svc-a.model"}, t0.Add(24*time.Hour))
	addEv("svc-a.deploy", "deploy", []string{"svc-a.artifact"}, t0.Add(24*time.Hour))
	addEv("svc-b.artifact", "artifact", nil, t0.Add(24*time.Hour))
	if err := vestigium.Save(evGraphPath, eg); err != nil {
		t.Fatalf("Save(evGraphPath): %v", err)
	}
	if err := vestigium.Update(evGraphPath, func(ug *vestigium.Graph) error {
		_, rerr := ug.RevokeClaim("svc-a.model", "model compromised", "rev-m1", t2)
		return rerr
	}); err != nil {
		t.Fatalf("RevokeClaim(svc-a.model): %v", err)
	}
	evRef := contract.GraphRef{Namespace: "demo", GraphID: "repro", Epoch: 1, StorageAlias: "repro-ev", ResolvedPath: evGraphPath}
	snap2, err := obs.Observe(ctx, evRef, t2)
	if err != nil {
		t.Fatalf("Observe(t2): %v", err)
	}
	repro2, err := obs.BuildReproPlan(ctx, evRef, t2, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan(t2): %v", err)
	}
	bindings := map[string]contract.MaintenanceSpec{
		"svc-a.artifact": {Graph: "repro", Claim: "svc-a.artifact", Target: "rebuild-a", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
		"svc-a.deploy":   {Graph: "repro", Claim: "svc-a.deploy", Target: "deploy-a", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
	}
	projected, err := observe.ProjectReproPlan(snap2, repro2, bindings)
	if err != nil {
		t.Fatalf("ProjectReproPlan: %v", err)
	}
	if projected.EstimatedStarts != 0 || !slices.Equal(projected.Quarantined, []string{"svc-a.artifact", "svc-a.deploy", "svc-a.model"}) {
		t.Fatalf("unexpected ProjectReproPlan quarantined report: %+v", projected)
	}
	if slices.Contains(projected.StaleSet, "svc-b.artifact") {
		t.Fatalf("unaffected svc-b.artifact should not appear in selective StaleSet: %v", projected.StaleSet)
	}

	// Verify ProjectReproPlan also emits ready frontier and RepairKey for non-revoked stale claims.
	readyPath := filepath.Join(dir, "repro-ready.json")
	rg := vestigium.New()
	if _, err := rg.Add(vestigium.ClaimInput{
		ID: "svc-a.model", Statement: "model", EvidenceSHA256: string(contract.FixtureEvidenceDigest("svc-a.model", 1)),
		Author: "builder-a", Confidence: 1.0, Expiry: t2, ComponentKind: "model",
	}, t0); err != nil {
		t.Fatalf("rg.Add(model): %v", err)
	}
	if _, err := rg.Add(vestigium.ClaimInput{
		ID: "svc-a.artifact", Statement: "artifact", EvidenceSHA256: string(contract.FixtureEvidenceDigest("svc-a.artifact", 1)),
		Author: "builder-a", Dependencies: []string{"svc-a.model"}, Confidence: 1.0, Expiry: t0.Add(24 * time.Hour), ComponentKind: "artifact",
	}, t0); err != nil {
		t.Fatalf("rg.Add(artifact): %v", err)
	}
	if _, err := rg.Add(vestigium.ClaimInput{
		ID: "svc-b.artifact", Statement: "b", EvidenceSHA256: string(contract.FixtureEvidenceDigest("svc-b.artifact", 1)),
		Author: "builder-b", Confidence: 1.0, Expiry: t0.Add(24 * time.Hour), ComponentKind: "artifact",
	}, t0); err != nil {
		t.Fatalf("rg.Add(b): %v", err)
	}
	if err := vestigium.Save(readyPath, rg); err != nil {
		t.Fatalf("Save(readyPath): %v", err)
	}
	readyRef := contract.GraphRef{Namespace: "demo", GraphID: "repro", Epoch: 1, StorageAlias: "repro-ready", ResolvedPath: readyPath}
	snapReady, err := obs.Observe(ctx, readyRef, t2)
	if err != nil {
		t.Fatalf("Observe(ready): %v", err)
	}
	reproReady, err := obs.BuildReproPlan(ctx, readyRef, t2, vestigium.ReproPlanOptions{})
	if err != nil {
		t.Fatalf("BuildReproPlan(ready): %v", err)
	}
	readyBindings := map[string]contract.MaintenanceSpec{
		"svc-a.model":    {Graph: "repro", Claim: "svc-a.model", Target: "refresh-model", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
		"svc-a.artifact": {Graph: "repro", Claim: "svc-a.artifact", Target: "rebuild-a", Node: "verify", TTLS: 3600, Attempts: 1, DeadlineS: 300},
	}
	projReady, err := observe.ProjectReproPlan(snapReady, reproReady, readyBindings)
	if err != nil {
		t.Fatalf("ProjectReproPlan(ready): %v", err)
	}
	if projReady.EstimatedStarts != 1 || !slices.Equal(projReady.ReadyFrontier, []string{"svc-a.model"}) || projReady.Claims[0].RepairKey == "" {
		t.Fatalf("unexpected ProjectReproPlan ready frontier: %+v", projReady)
	}

	// Nearest exception / error cases.
	if _, err := observe.BuildReproPlan(nil, t1, vestigium.ReproPlanOptions{}); !contract.IsReason(err, contract.ReasonGraphCorrupt) {
		t.Fatalf("expected ReasonGraphCorrupt for nil graph, got %v", err)
	}
	if _, err := obs.BuildReproPlan(ctx, ref, time.Time{}, vestigium.ReproPlanOptions{}); !contract.IsReason(err, contract.ReasonInvalidTimestamp) {
		t.Fatalf("expected ReasonInvalidTimestamp for zero timestamp, got %v", err)
	}
	if _, err := obs.BuildReproPlan(ctx, ref, t1, vestigium.ReproPlanOptions{TargetIDs: []string{"does-not-exist"}}); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference for unknown TargetID, got %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := obs.BuildReproPlan(canceledCtx, ref, t1, vestigium.ReproPlanOptions{}); !contract.IsReason(err, contract.ReasonCancelled) {
		t.Fatalf("expected ReasonCancelled for canceled context, got %v", err)
	}
	symPath := filepath.Join(dir, "sym-repro.json")
	if err := os.Symlink(graphPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	symRef := ref
	symRef.ResolvedPath = symPath
	if _, err := obs.BuildReproPlan(ctx, symRef, t1, vestigium.ReproPlanOptions{}); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink for symlink graph path, got %v", err)
	}
}

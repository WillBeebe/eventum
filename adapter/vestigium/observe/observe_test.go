package observe_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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
	if !caps.ReadOnlyPlan || caps.Revocation || caps.ConditionalApply {
		t.Fatalf("unexpected live observer capabilities: %+v", caps)
	}
	if caps.UnavailableReasons["revocation"] == "" {
		t.Fatal("expected explicit unavailable reason for revocation")
	}
	if runtime.GOOS == "linux" && (!caps.SchedulerLockCompat || !caps.WriterLock) {
		t.Fatalf("expected Unix lock support on linux: %+v", caps)
	}

	// Missing safety features disable live activation cleanly.
	specRev := contract.GraphSpec{ID: "release", Epoch: 1, StorageAlias: "rel", RequireRevocation: true}
	if err := observe.NegotiateActivation(specRev, false, caps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when RequireRevocation=true on vestigium/v1, got %v", err)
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

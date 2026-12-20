package registry_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/registry"
)

func fullLiveBindings(t *testing.T) registry.HostBindings {
	t.Helper()
	dir := t.TempDir()
	graphFile := filepath.Join(dir, "release.json")
	if err := os.WriteFile(graphFile, []byte(`{"schema":"vestigium/v1","claims":[]}`), 0o600); err != nil {
		t.Fatalf("write temp graph: %v", err)
	}
	capsExec := contract.ExecutorCapabilities{
		Adapter:      "nectere-fake",
		Version:      "1.0.0",
		VerifyLevels: []contract.VerifyLevel{contract.VerifyCompleted, contract.VerifyAccepted},
	}
	capsClaim := contract.ClaimCapabilities{
		Adapter:             "vestigium",
		Version:             "1.0.0",
		ReadOnlyPlan:        true,
		WriterLock:          true,
		SchedulerLockCompat: true,
		ConditionalApply:    true,
		Revocation:          true,
	}
	pipelines := map[string]registry.PipelineBinding{}
	for _, p := range []string{"lint-v1", "test-v1", "report-v1", "build-v1", "compat-v1", "assess-v1"} {
		pipelines[p] = registry.PipelineBinding{
			Adapter:       "nectere-fake",
			ContentDigest: contract.FixtureEvidenceDigest(p, 1),
			Capabilities:  capsExec,
		}
	}
	return registry.HostBindings{
		Pipelines: pipelines,
		Graphs: map[string]registry.GraphBinding{
			"release-local": {
				ResolvedPath: graphFile,
				Identity:     "release",
				Capabilities: capsClaim,
			},
		},
	}
}

func TestGoldenRegistryOfflineAndLiveCompilation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}

	// Offline compilation normalizes deterministically and reports unresolved aliases.
	off1, err := registry.CompileOffline(raw)
	if err != nil {
		t.Fatalf("CompileOffline #1: %v", err)
	}
	off2, err := registry.CompileOffline(raw)
	if err != nil {
		t.Fatalf("CompileOffline #2: %v", err)
	}
	if off1.Normalized.Digest != off2.Normalized.Digest {
		t.Fatalf("non-deterministic digest: %s vs %s", off1.Normalized.Digest, off2.Normalized.Digest)
	}
	rep := off1.ValidateReport()
	if !rep.Valid || !rep.Offline || len(rep.UnresolvedAliases) != 7 {
		t.Fatalf("unexpected offline ValidateReport: %+v", rep)
	}

	// Live compilation resolves all aliases and records immutable pins.
	bindings := fullLiveBindings(t)
	live, err := registry.CompileLive(raw, bindings, nil)
	if err != nil {
		t.Fatalf("CompileLive: %v", err)
	}
	if !live.Live || len(live.Normalized.UnresolvedAliases) != 0 {
		t.Fatalf("expected resolved live registry, got unresolved=%+v", live.Normalized.UnresolvedAliases)
	}
	if len(live.Subscriptions) != 1 || live.Subscriptions[0].Topic != "build.accepted" {
		t.Fatalf("unexpected compiled subscriptions: %+v", live.Subscriptions)
	}

	// Re-compiling with identical pins succeeds; mutating content under pinned alias FAILS!
	if _, err := registry.CompileLive(raw, bindings, live.Pins); err != nil {
		t.Fatalf("CompileLive with identical pins: %v", err)
	}
	mutBindings := bindings
	mutBindings.Pipelines = map[string]registry.PipelineBinding{}
	for k, v := range bindings.Pipelines {
		mutBindings.Pipelines[k] = v
	}
	lintPin := mutBindings.Pipelines["lint-v1"]
	lintPin.ContentDigest = contract.FixtureEvidenceDigest("lint-v1-tampered", 2)
	mutBindings.Pipelines["lint-v1"] = lintPin
	if _, err := registry.CompileLive(raw, mutBindings, live.Pins); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged on mutated pipeline digest, got %v", err)
	}
}

func TestRegistryRejectsSelfWaitsTopicCyclesAndUnsupportedLiveTargets(t *testing.T) {
	// 1. Self-wait: guarded step uses the exact same target that maintains its guarded claim.
	selfWaitJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"check-a","pipeline":"a-v1","verify":"accepted"}],
		"graphs":[{"id":"g","epoch":1,"storage_alias":"g-local"}],
		"workflows":[{
			"id":"w","version":1,"deadline_s":600,
			"on":{"source":"builds","type":"build.accepted"},
			"steps":[{"id":"s1","target":"check-a","input":[],"after":[],
				"requires_fresh":{"graph":"g","claims":["claim-a"],"on_stale":"revalidate_and_resume"}}]
		}],
		"maintenance":[{"graph":"g","claim":"claim-a","target":"check-a","node":"verify","ttl_s":60,"attempts":1,"deadline_s":60}]
	}`)
	if _, err := registry.CompileOffline(selfWaitJSON); !contract.IsReason(err, contract.ReasonSelfWait) {
		t.Fatalf("expected ReasonSelfWait, got %v", err)
	}

	// 2. Cross-definition topic cycle: w1 on a.done emits b.done; w2 on b.done emits a.done.
	topicCycleJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"workflows":[
			{"id":"w1","version":1,"deadline_s":60,"on":{"source":"s","type":"a.done"},"emits":["b.done"],"steps":[{"id":"s1","target":"t","input":[],"after":[]}]},
			{"id":"w2","version":1,"deadline_s":60,"on":{"source":"s","type":"b.done"},"emits":["a.done"],"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}
		]
	}`)
	if _, err := registry.CompileOffline(topicCycleJSON); !contract.IsReason(err, contract.ReasonCycleDetected) {
		t.Fatalf("expected ReasonCycleDetected on topic cycle, got %v", err)
	}

	// 3. Unknown fields rejected strictly.
	if _, err := registry.CompileOffline([]byte(`{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"bogus":1}`)); !contract.IsReason(err, contract.ReasonUnknownField) {
		t.Fatalf("expected ReasonUnknownField, got %v", err)
	}

	// 4. Unsupported live target verify level fails closed.
	raw, _ := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	badVerifyBindings := fullLiveBindings(t)
	lp := badVerifyBindings.Pipelines["lint-v1"]
	lp.Capabilities.VerifyLevels = []contract.VerifyLevel{contract.VerifyCompleted}
	badVerifyBindings.Pipelines["lint-v1"] = lp
	if _, err := registry.CompileLive(raw, badVerifyBindings, nil); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing for completion-only live adapter on verify=accepted target, got %v", err)
	}

	// 5. Missing host alias fails closed in live mode.
	missingAlias := fullLiveBindings(t)
	delete(missingAlias.Pipelines, "report-v1")
	if _, err := registry.CompileLive(raw, missingAlias, nil); !contract.IsReason(err, contract.ReasonUnresolvedAlias) {
		t.Fatalf("expected ReasonUnresolvedAlias, got %v", err)
	}

	// 6. Symlink graph destination rejected in live mode.
	symBindings := fullLiveBindings(t)
	symPath := filepath.Join(t.TempDir(), "sym-release.json")
	_ = os.Symlink(symBindings.Graphs["release-local"].ResolvedPath, symPath)
	gb := symBindings.Graphs["release-local"]
	gb.ResolvedPath = symPath
	symBindings.Graphs["release-local"] = gb
	if _, err := registry.CompileLive(raw, symBindings, nil); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink, got %v", err)
	}

	// 7. Live graph requiring revocation on adapter without revocation fails closed.
	reqRevJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"graphs":[{"id":"g","epoch":1,"storage_alias":"g-local","require_revocation":true}]
	}`)
	dir := t.TempDir()
	gf := filepath.Join(dir, "g.json")
	_ = os.WriteFile(gf, []byte(`{"schema":"vestigium/v1","claims":[]}`), 0o600)
	noRevBindings := registry.HostBindings{
		Pipelines: map[string]registry.PipelineBinding{
			"p": {Adapter: "fake", ContentDigest: contract.FixtureEvidenceDigest("p", 1), Capabilities: contract.ExecutorCapabilities{VerifyLevels: []contract.VerifyLevel{contract.VerifyAccepted}}},
		},
		Graphs: map[string]registry.GraphBinding{
			"g-local": {ResolvedPath: gf, Capabilities: contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true, WriterLock: true, ConditionalApply: true, SchedulerLockCompat: true, Revocation: false}},
		},
	}
	if _, err := registry.CompileLive(reqRevJSON, noRevBindings, nil); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing when require_revocation=true on non-revocation adapter, got %v", err)
	}

	// 8. Irreversible target without destination precondition fails closed.
	irrevJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"deploy","pipeline":"deploy-v1","verify":"accepted","effect_mode":"irreversible"}]
	}`)
	irrevBindings := registry.HostBindings{
		Pipelines: map[string]registry.PipelineBinding{
			"deploy-v1": {Adapter: "dag-ctl", ContentDigest: contract.FixtureEvidenceDigest("deploy", 1), Capabilities: contract.ExecutorCapabilities{VerifyLevels: []contract.VerifyLevel{contract.VerifyAccepted}, SupportsPrecondition: false}},
		},
	}
	if _, err := registry.CompileLive(irrevJSON, irrevBindings, nil); !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("expected ReasonPreconditionRequired for irreversible target without precondition, got %v", err)
	}

	// 9. Policy widening via limits above defaults rejected without explicit opt-in.
	bigLimitsJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"limits":{"active":99,"daily_starts":100,"root_starts":256,"depth":16},
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}]
	}`)
	if _, err := registry.CompileLive(bigLimitsJSON, noRevBindings, nil); !contract.IsReason(err, contract.ReasonPolicyWidening) {
		t.Fatalf("expected ReasonPolicyWidening for unapproved expanded limits, got %v", err)
	}

	// 10. Completion-only target cannot satisfy an acceptance join (docs/operations.md).
	lowJoinJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[
			{"id":"low","pipeline":"low-v1","verify":"completed"},
			{"id":"sink","pipeline":"sink-v1","verify":"accepted"}
		],
		"workflows":[{
			"id":"w","version":1,"deadline_s":60,
			"on":{"source":"builds","type":"build.accepted"},
			"steps":[
				{"id":"s1","target":"low","input":[],"after":[]},
				{"id":"s2","target":"sink","input":[],"after":["s1"]}
			]
		}]
	}`)
	if _, err := registry.CompileOffline(lowJoinJSON); !contract.IsReason(err, contract.ReasonVerifyLevelLow) {
		t.Fatalf("expected ReasonVerifyLevelLow for completion-only join predecessor, got %v", err)
	}

	// 11. Multi-version workflows preserve both versions; filtered workflow.succeeded listener avoids false cycle,
	// while unconstrained workflow.succeeded listener is rejected as a self-cycle.
	multiVerJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"workflows":[
			{"id":"w","version":1,"deadline_s":60,"on":{"source":"builds","type":"build.accepted"},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]},
			{"id":"w","version":2,"deadline_s":60,"on":{"source":"builds","type":"build.accepted"},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]},
			{"id":"audit","version":1,"deadline_s":60,"on":{"source":"eventum.authority","type":"workflow.succeeded","match":{"definition_id":"w"}},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}
		]
	}`)
	mv, err := registry.CompileOffline(multiVerJSON)
	if err != nil {
		t.Fatalf("CompileOffline(multi-version + filtered workflow.succeeded): %v", err)
	}
	if _, ok := mv.LookupWorkflow("w", 1); !ok {
		t.Fatal("missing workflow w@1")
	}
	if _, ok := mv.LookupWorkflow("w", 2); !ok {
		t.Fatal("missing workflow w@2")
	}
	if mv.Workflows["w"].Version != 2 {
		t.Fatalf("expected Workflows[\"w\"] to hold latest version 2, got %d", mv.Workflows["w"].Version)
	}

	unconstrainedSelfLoopJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"workflows":[
			{"id":"loop","version":1,"deadline_s":60,"on":{"source":"eventum.authority","type":"workflow.succeeded"},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}
		]
	}`)
	if _, err := registry.CompileOffline(unconstrainedSelfLoopJSON); !contract.IsReason(err, contract.ReasonCycleDetected) {
		t.Fatalf("expected ReasonCycleDetected for unconstrained workflow.succeeded self-loop, got %v", err)
	}

	// 12. Storage alias pin epoch semantics: same epoch + path change -> ReasonAliasChanged,
	// lower epoch -> ReasonGraphRollback, explicit higher epoch -> replaces pin.
	gf2 := filepath.Join(dir, "g2.json")
	_ = os.WriteFile(gf2, []byte(`{"schema":"vestigium/v1","claims":[]}`), 0o600)
	graphEpoch1JSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"graphs":[{"id":"g","epoch":2,"storage_alias":"g-local","expected_identity":"g-ident"}]
	}`)
	idBindings := registry.HostBindings{
		Pipelines: noRevBindings.Pipelines,
		Graphs: map[string]registry.GraphBinding{
			"g-local": {ResolvedPath: gf, Identity: "", Capabilities: contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true}},
		},
	}
	// Missing binding identity when expected_identity is set MUST fail closed.
	if _, err := registry.CompileLive(graphEpoch1JSON, idBindings, nil); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged when expected_identity set but binding identity empty, got %v", err)
	}
	idBindings.Graphs["g-local"] = registry.GraphBinding{ResolvedPath: gf, Identity: "g-ident", Capabilities: contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true}}
	compiledEpoch2, err := registry.CompileLive(graphEpoch1JSON, idBindings, nil)
	if err != nil {
		t.Fatalf("CompileLive(epoch 2): %v", err)
	}
	// Mutating path at same epoch 2 fails.
	idBindings2 := registry.HostBindings{
		Pipelines: noRevBindings.Pipelines,
		Graphs: map[string]registry.GraphBinding{
			"g-local": {ResolvedPath: gf2, Identity: "g-ident", Capabilities: contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true}},
		},
	}
	if _, err := registry.CompileLive(graphEpoch1JSON, idBindings2, compiledEpoch2.Pins); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged when graph path mutated at same epoch, got %v", err)
	}
	// Rolling back epoch 2 -> 1 fails with ReasonGraphRollback.
	graphEpochRollbackJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"graphs":[{"id":"g","epoch":1,"storage_alias":"g-local","expected_identity":"g-ident"}]
	}`)
	if _, err := registry.CompileLive(graphEpochRollbackJSON, idBindings, compiledEpoch2.Pins); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback on epoch regression 2->1, got %v", err)
	}
	// Advancing to explicit new epoch 3 permits replacing the graph path cleanly.
	graphEpoch3JSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"graphs":[{"id":"g","epoch":3,"storage_alias":"g-local","expected_identity":"g-ident"}]
	}`)
	if _, err := registry.CompileLive(graphEpoch3JSON, idBindings2, compiledEpoch2.Pins); err != nil {
		t.Fatalf("CompileLive(explicit epoch 3 replacement): %v", err)
	}

	// 13. Federation peers fail closed in live mode when AllowFederationPreview is false,
	// and unknown peer allowed_targets fail offline with ReasonMissingReference.
	fedJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"peers":[{"id":"peer-b","audience":"peer-b","export_topics":["build.accepted"],"allowed_targets":["t"]}]
	}`)
	if _, err := registry.CompileLive(fedJSON, noRevBindings, nil); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing for peers when federation preview disabled, got %v", err)
	}
	badPeerTargetJSON := []byte(`{
		"schema":"eventum.registry/v1","namespace":"demo",
		"targets":[{"id":"t","pipeline":"p","verify":"accepted"}],
		"peers":[{"id":"peer-b","audience":"peer-b","export_topics":["build.accepted"],"allowed_targets":["nonexistent"]}]
	}`)
	if _, err := registry.CompileOffline(badPeerTargetJSON); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference for unknown peer allowed_targets, got %v", err)
	}
}

func TestMapStepInputs_AllowlistScalarAndAudienceChecks(t *testing.T) {
	step := contract.StepSpec{
		ID:     "summarize",
		Target: "report",
		Input:  []string{"artifact_ref", "build_num"},
		After:  []string{"lint"},
	}
	data := map[string]any{
		"artifact_ref": "art-42",
		"build_num":    int64(42),
		"secret_token": "should-never-forward",
	}
	preds := map[string]contract.ArtifactRef{
		"lint": {Ref: "art:lint:1", Digest: contract.FixtureEvidenceDigest("lint", 1), Audience: "demo"},
	}

	inputs, refs, err := registry.MapStepInputs(step, data, preds, "demo")
	if err != nil {
		t.Fatalf("MapStepInputs(valid): %v", err)
	}
	if _, leaked := inputs["secret_token"]; leaked {
		t.Fatal("non-allowlisted secret_token leaked into step inputs")
	}
	if inputs["artifact_ref"] != "art-42" || inputs["build_num"] != int64(42) || refs["lint"].Ref != "art:lint:1" {
		t.Fatalf("unexpected mapped outputs: inputs=%+v refs=%+v", inputs, refs)
	}

	// Control-char / prompt injection rejected.
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": "art-42\nINJECT", "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected control-char injection rejection, got %v", err)
	}
	// Non-scalar nested object rejected.
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": map[string]any{"nested": 1}, "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidJSON) {
		t.Fatalf("expected non-scalar input rejection, got %v", err)
	}
	// Oversized string rejected.
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": strings.Repeat("a", registry.MaxScalarInputBytes+1), "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) {
		t.Fatalf("expected oversize scalar rejection, got %v", err)
	}
	// Foreign audience predecessor ref rejected; empty expectedAudience also fails closed.
	if _, _, err := registry.MapStepInputs(step, data, preds, "other-ns"); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch, got %v", err)
	}
	if _, _, err := registry.MapStepInputs(step, data, preds, ""); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch on empty expectedAudience, got %v", err)
	}
	// Float, nil, path traversal, and invalid UTF-8 inputs rejected fail-closed.
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": "art-42", "build_num": 1.5}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidJSON) {
		t.Fatalf("expected float rejection, got %v", err)
	}
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": nil, "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidJSON) {
		t.Fatalf("expected nil rejection, got %v", err)
	}
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": "../etc/passwd", "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected path traversal rejection, got %v", err)
	}
	if _, _, err := registry.MapStepInputs(step, map[string]any{"artifact_ref": "bad\xffutf8", "build_num": int64(42)}, preds, "demo"); !contract.IsReason(err, contract.ReasonInvalidUTF8) {
		t.Fatalf("expected invalid UTF-8 rejection, got %v", err)
	}
}

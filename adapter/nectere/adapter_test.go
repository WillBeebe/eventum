package nectere_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

var _ contract.Executor = (*nectere.Adapter)(nil)

type recordedCall struct {
	Binary string
	Args   []string
}

type scriptRunner struct {
	mu    sync.Mutex
	calls []recordedCall
	fn    func(ctx context.Context, binary string, args []string) ([]byte, error)
}

func (r *scriptRunner) Run(ctx context.Context, binary string, args []string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, recordedCall{Binary: binary, Args: slices.Clone(args)})
	r.mu.Unlock()
	return r.fn(ctx, binary, args)
}

func testCatalog(t *testing.T) (*nectere.TargetCatalog, contract.Digest) {
	t.Helper()
	dig := contract.FixtureEvidenceDigest("lint-v1", 1)
	cat, err := nectere.NewTargetCatalog([]nectere.ApprovedTarget{
		{
			PipelineAlias:       "lint-v1",
			PipelineRef:         "builtin:lint-v1",
			ContentDigest:       dig,
			DefaultEvidenceNode: "verify",
			Workspaces:          []string{"file:///safe/repo"},
		},
		{
			PipelineAlias:       "disabled-v1",
			PipelineRef:         "builtin:disabled-v1",
			ContentDigest:       contract.FixtureEvidenceDigest("disabled-v1", 1),
			DefaultEvidenceNode: "verify",
			Disabled:            true,
		},
	})
	if err != nil {
		t.Fatalf("NewTargetCatalog: %v", err)
	}
	return cat, dig
}

func sampleCommand(dig contract.Digest) contract.Command {
	runKey, _ := contract.RunKey("demo", "audit", 1, contract.Key(contract.FixtureEvidenceDigest("del", 1)))
	effKey, _ := contract.EffectKey(runKey, "lint", 0, "lint", 1)
	return contract.Command{
		EffectKey:        effKey,
		RunKey:           runKey,
		Namespace:        "demo",
		StepID:           "lint",
		Iteration:        0,
		MemberID:         "lint",
		Attempt:          1,
		Target:           contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted, ContentDigest: dig, EffectMode: contract.EffectModeReadOnly},
		EvidenceNode:     "verify",
		Inputs:           map[string]any{"artifact_ref": "art-42", "attempt": int64(1), "strict": true},
		InputFingerprint: contract.FixtureEvidenceDigest("fp", 1),
		DeadlineAt:       time.Date(2031, 6, 1, 12, 0, 0, 0, time.UTC),
		PolicyDigest:     contract.FixtureEvidenceDigest("policy", 1),
		LeaseEpoch:       1,
	}
}

func TestCapabilitiesAndTargetResolution_C12(t *testing.T) {
	ctx := context.Background()
	cat, dig := testCatalog(t)

	// 1. Adapter without handoff verifier refuses verify=accepted (never equates completion with acceptance).
	cliOnly, err := nectere.New(nectere.Config{
		BinaryPath: "dag-ctl",
		Catalog:    cat,
		Runner: &scriptRunner{fn: func(context.Context, string, []string) ([]byte, error) {
			t.Fatal("runner called on capability failure")
			return nil, nil
		}},
	})
	if err != nil {
		t.Fatalf("nectere.New: %v", err)
	}
	caps, err := cliOnly.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	if caps.IdempotentStart || caps.LookupByKey || caps.CancelGuarantee || caps.SupportsPrecondition {
		t.Fatalf("unexpected optimistic capabilities in CLI-only mode: %+v", caps)
	}
	if caps.SupportsVerifyLevel(contract.VerifyAccepted) || !caps.SupportsVerifyLevel(contract.VerifyCompleted) {
		t.Fatalf("expected only VerifyCompleted without verifier, got %+v", caps.VerifyLevels)
	}
	if caps.UnavailableReasons["idempotent_start"] == "" || caps.UnavailableReasons["verify_accepted"] == "" {
		t.Fatalf("expected documented UnavailableReasons, got %+v", caps.UnavailableReasons)
	}

	cmd := sampleCommand(dig)
	if _, err := cliOnly.Start(ctx, cmd); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing for verify=accepted without verifier, got %v", err)
	}

	// 2. Irreversible target without SupportsPrecondition MUST fail closed with ReasonPreconditionRequired.
	verifier, err := nectere.NewHMACProofVerifier([]byte("test-handoff-secret-32-bytes-min"), "v1")
	if err != nil {
		t.Fatalf("NewHMACProofVerifier: %v", err)
	}
	ad, err := nectere.New(nectere.Config{BinaryPath: "dag-ctl", Catalog: cat, Verifier: verifier})
	if err != nil {
		t.Fatalf("nectere.New with verifier: %v", err)
	}
	verCaps, _ := ad.Capabilities(ctx)

	irrevTarget := cmd.Target
	irrevTarget.EffectMode = contract.EffectModeIrreversible
	if _, err := cat.Resolve(irrevTarget, verCaps); !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("expected ReasonPreconditionRequired for irreversible target, got %v", err)
	}

	// 3. Unresolved, disabled, digest-changed, and adapter-changed targets fail closed.
	unknown := cmd.Target
	unknown.Pipeline = "rogue-pipeline"
	if _, err := cat.Resolve(unknown, verCaps); !contract.IsReason(err, contract.ReasonUnresolvedAlias) {
		t.Fatalf("expected ReasonUnresolvedAlias, got %v", err)
	}
	disabled := cmd.Target
	disabled.Pipeline = "disabled-v1"
	disabled.ContentDigest = ""
	if _, err := cat.Resolve(disabled, verCaps); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing for disabled pipeline, got %v", err)
	}
	wrongDig := cmd.Target
	wrongDig.ContentDigest = contract.FixtureEvidenceDigest("other", 9)
	if _, err := cat.Resolve(wrongDig, verCaps); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged on digest mismatch, got %v", err)
	}
	wrongAdapter := cmd.Target
	wrongAdapter.Adapter = "other-exec"
	if _, err := cat.Resolve(wrongAdapter, verCaps); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged on adapter mismatch, got %v", err)
	}
}

func TestStartInspectLookupAndCancel_C07_C08(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 6, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	cat, dig := testCatalog(t)
	verifier, _ := nectere.NewHMACProofVerifier([]byte("test-handoff-secret-32-bytes-min"), "v1")

	var mode string
	runner := &scriptRunner{fn: func(_ context.Context, _ string, args []string) ([]byte, error) {
		switch mode {
		case "ok":
			if args[0] == "run" {
				return []byte(`{"run":{"run_id":"run-42","status":"submitted"}}`), nil
			}
			if args[0] == "status" {
				return []byte(`{"run":{"run_id":"run-42","status":"completed","nodes":[{"node_id":"verify","task_id":"t-1","status":"completed","output_digest":"` + string(contract.FixtureEvidenceDigest("out", 1)) + `","output_ref":"art-out"}]}}`), nil
			}
			if args[0] == "cancel" {
				return []byte(`{"ok":true}`), nil
			}
		case "timeout":
			return nil, context.DeadlineExceeded
		case "corrupt_run_json":
			return []byte("not-json-prose"), nil
		case "mismatched_run_id":
			return []byte(`{"run":{"run_id":"run-OTHER","status":"completed"}}`), nil
		case "omitted_run_id":
			return []byte(`{"run":{"status":"completed"}}`), nil
		case "node_failed":
			return []byte(`{"run":{"run_id":"run-42","status":"completed","nodes":[{"node_id":"verify","task_id":"t-1","status":"failed","output_digest":"` + string(contract.FixtureEvidenceDigest("out", 1)) + `"}]}}`), nil
		case "node_outcome_rejected":
			return []byte(`{"run":{"run_id":"run-42","status":"completed","nodes":[{"node_id":"verify","task_id":"t-1","status":"completed","outcome":"rejected","output_digest":"` + string(contract.FixtureEvidenceDigest("out", 1)) + `"}]}}`), nil
		case "node_running":
			return []byte(`{"run":{"run_id":"run-42","status":"completed","nodes":[{"node_id":"verify","task_id":"t-1","status":"running"}]}}`), nil
		case "node_missing_proof_target":
			return []byte(`{"run":{"run_id":"run-42","status":"completed","raw_proof":{"evidence_node":"missing-node"},"nodes":[{"node_id":"other-node","task_id":"t-1","status":"completed","output_digest":"` + string(contract.FixtureEvidenceDigest("out", 1)) + `"}]}}`), nil
		case "unrecognized_status":
			return []byte(`{"run":{"run_id":"run-42","status":"mystery_state"}}`), nil
		case "cancel_err":
			return nil, errors.New("connection refused")
		}
		return nil, errors.New("unexpected test mode")
	}}

	ad, err := nectere.New(nectere.Config{
		BinaryPath: "dag-ctl",
		Runner:     runner,
		Clock:      clk,
		Catalog:    cat,
		Verifier:   verifier,
	})
	if err != nil {
		t.Fatalf("nectere.New: %v", err)
	}

	// 1. Safe argv construction & exact Handle extraction.
	mode = "ok"
	cmd := sampleCommand(dig)
	h, err := ad.Start(ctx, cmd)
	if err != nil || h != "run-42" {
		t.Fatalf("Start = (%q, %v), want run-42", h, err)
	}
	wantArgs := []string{
		"run", "builtin:lint-v1", "--json",
		"--input", "artifact_ref=art-42",
		"--input", "attempt=1",
		"--input", "strict=true",
		"--workspace", "file:///safe/repo",
	}
	if !slices.Equal(runner.calls[0].Args, wantArgs) {
		t.Fatalf("argv = %#v, want %#v", runner.calls[0].Args, wantArgs)
	}

	// 2. Reject dangerous inputs before invoking runner.
	prevCalls := len(runner.calls)
	badInputs := []map[string]any{
		{"artifact_ref": "../etc/passwd"},
		{"artifact_ref": "line1\nline2"},
		{"bad;key": "val"},
		{"nested": map[string]any{"a": 1}},
		{"flt": 1.5},
		{"big_int": int(1 << 60)},
		{"neg_big_int": -int(1 << 60)},
		{"big_int64": int64(1 << 60)},
	}
	for i, bad := range badInputs {
		badCmd := cmd
		badCmd.Inputs = bad
		_, err := ad.Start(ctx, badCmd)
		if !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("bad input #%d expected ErrKindInvalid, got %v", i, err)
		}
		if i >= 5 && !contract.IsReason(err, contract.ReasonIntOutOfRange) {
			t.Fatalf("bad int input #%d expected ReasonIntOutOfRange, got %v", i, err)
		}
	}
	if len(runner.calls) != prevCalls {
		t.Fatalf("runner was invoked %d extra times on rejected inputs", len(runner.calls)-prevCalls)
	}

	// 3. C07: Timeout or ambiguous stdout after Start launch MUST return ErrKindUnknown (no automatic retry).
	mode = "timeout"
	if _, err := ad.Start(ctx, cmd); !contract.IsKind(err, contract.ErrKindUnknown) || !contract.IsReason(err, contract.ReasonDispatchUnknown) {
		t.Fatalf("post-launch timeout expected ErrKindUnknown/ReasonDispatchUnknown, got %v", err)
	}
	mode = "corrupt_run_json"
	if _, err := ad.Start(ctx, cmd); !contract.IsKind(err, contract.ErrKindUnknown) {
		t.Fatalf("non-JSON start output expected ErrKindUnknown, got %v", err)
	}

	// 4. Pre-canceled context before dispatch returns ErrKindNotStarted without spawning runner.
	preCanceled, cancelFn := context.WithCancel(ctx)
	cancelFn()
	if _, err := ad.Start(preCanceled, cmd); !contract.IsKind(err, contract.ErrKindNotStarted) {
		t.Fatalf("pre-canceled Start expected ErrKindNotStarted, got %v", err)
	}

	// 5. Lookup fails closed without LookupByKey support.
	if _, err := ad.Lookup(ctx, cmd.EffectKey); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("Lookup expected ReasonCapabilityMissing, got %v", err)
	}

	// 6. Inspect returns EffectCompleted (NEVER EffectAccepted) and validates run_id & status.
	mode = "ok"
	obs, err := ad.Inspect(ctx, "run-42")
	if err != nil || obs.Status != contract.EffectCompleted || obs.NodeID != "verify" {
		t.Fatalf("Inspect = (%+v, err=%v), want EffectCompleted on node verify", obs, err)
	}
	mode = "mismatched_run_id"
	if _, err := ad.Inspect(ctx, "run-42"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on foreign run_id, got %v", err)
	}
	mode = "omitted_run_id"
	if _, err := ad.Inspect(ctx, "run-42"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on omitted run_id, got %v", err)
	}
	mode = "node_missing_proof_target"
	if _, err := ad.Inspect(ctx, "run-42"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch when evidence_node absent from run nodes, got %v", err)
	}
	mode = "node_failed"
	obsFailed, err := ad.Inspect(ctx, "run-42")
	if err != nil || obsFailed.Status != contract.EffectFailed {
		t.Fatalf("node_failed Inspect = (%+v, err=%v), want EffectFailed", obsFailed, err)
	}
	verifyCompPins := contract.Pins{
		Namespace:     cmd.Namespace,
		RunKey:        cmd.RunKey,
		EffectKey:     cmd.EffectKey,
		StepID:        cmd.StepID,
		Attempt:       cmd.Attempt,
		Handle:        "run-42",
		TargetID:      cmd.Target.ID,
		Pipeline:      cmd.Target.Pipeline,
		EvidenceNode:  "verify",
		RequiredLevel: contract.VerifyCompleted,
		PolicyDigest:  cmd.PolicyDigest,
	}
	if _, err := ad.Verify(ctx, verifyCompPins, obsFailed); err == nil {
		t.Fatal("Verify(VerifyCompleted) unexpectedly accepted a failed node")
	}
	mode = "node_outcome_rejected"
	obsRej, err := ad.Inspect(ctx, "run-42")
	if err != nil || obsRej.Status != contract.EffectRejected {
		t.Fatalf("node_outcome_rejected Inspect = (%+v, err=%v), want EffectRejected", obsRej, err)
	}
	if _, err := ad.Verify(ctx, verifyCompPins, obsRej); err == nil {
		t.Fatal("Verify(VerifyCompleted) unexpectedly accepted a rejected node outcome")
	}
	mode = "node_running"
	obsRun, err := ad.Inspect(ctx, "run-42")
	if err != nil || obsRun.Status != contract.EffectRunning {
		t.Fatalf("node_running Inspect = (%+v, err=%v), want EffectRunning", obsRun, err)
	}
	mode = "unrecognized_status"
	if _, err := ad.Inspect(ctx, "run-42"); !contract.IsKind(err, contract.ErrKindUnknown) {
		t.Fatalf("expected ErrKindUnknown on unrecognized status, got %v", err)
	}

	// 7. Cancel invokes best-effort cancel + inspect, failing uncertainly on transport error.
	mode = "ok"
	if cobs, err := ad.Cancel(ctx, "run-42"); err != nil || cobs.Handle != "run-42" {
		t.Fatalf("Cancel ok = (%+v, err=%v)", cobs, err)
	}
	mode = "cancel_err"
	if _, err := ad.Cancel(ctx, "run-42"); !contract.IsKind(err, contract.ErrKindUnknown) {
		t.Fatalf("Cancel transport error expected ErrKindUnknown, got %v", err)
	}
}

func TestVerifyStrictPinsAndSignedFixture_C04_C08_C12(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 6, 2, 11, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	cat, dig := testCatalog(t)
	secret := []byte("nectere-local-verifier-secret-key")
	verifier, err := nectere.NewHMACProofVerifier(secret, "nectere-handoff/v1")
	if err != nil {
		t.Fatalf("NewHMACProofVerifier: %v", err)
	}

	cmd := sampleCommand(dig)
	h := contract.Handle("run-fixture-1")
	pins := contract.Pins{
		Namespace:           cmd.Namespace,
		RunKey:              cmd.RunKey,
		EffectKey:           cmd.EffectKey,
		StepID:              cmd.StepID,
		Iteration:           cmd.Iteration,
		Attempt:             cmd.Attempt,
		Handle:              h,
		TargetID:            cmd.Target.ID,
		Pipeline:            cmd.Target.Pipeline,
		TargetContentDigest: dig,
		EvidenceNode:        "verify",
		RequiredLevel:       contract.VerifyAccepted,
		InputFingerprint:    cmd.InputFingerprint,
		PolicyDigest:        cmd.PolicyDigest,
		NotAfter:            t0.Add(time.Minute),
	}

	outDig := contract.FixtureEvidenceDigest("output", 1)
	resHash := contract.FixtureEvidenceDigest("result", 1)
	baseProof := nectere.HandoffProof{
		Schema:              nectere.SchemaHandoffProofV1,
		Namespace:           pins.Namespace,
		RunKey:              pins.RunKey,
		EffectKey:           pins.EffectKey,
		Handle:              pins.Handle,
		StepID:              pins.StepID,
		Iteration:           pins.Iteration,
		Attempt:             pins.Attempt,
		TargetID:            pins.TargetID,
		Pipeline:            pins.Pipeline,
		TargetContentDigest: dig,
		EvidenceNode:        "verify",
		TaskID:              "task:1",
		Level:               contract.VerifyAccepted,
		ReceiptRef:          "nexum://swarm-1/receipt-1",
		ResultHash:          resHash,
		OutputDigest:        outDig,
		ArtifactRef:         "art:run-fixture-1",
		PolicyDigest:        pins.PolicyDigest,
		InputFingerprint:    pins.InputFingerprint,
		CompletedAt:         contract.FormatUTC(t0),
	}
	rawProof, err := nectere.SignProof(secret, baseProof)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}

	statusJSON := fmt.Sprintf(
		`{"run":{"run_id":%q,"status":"completed","effect_key":%q,"raw_proof":%s,"nodes":[{"node_id":"verify","task_id":"task:1","status":"completed","output_digest":%q,"output_ref":"art:run-fixture-1","result_hash":%q,"handoff_digest":%q}]}}`,
		h, pins.EffectKey, string(rawProof), outDig, resHash, resHash,
	)

	// 1. CLI-only adapter without ProofVerifier MUST reject VerifyAccepted (completion != acceptance).
	cliOnly, _ := nectere.New(nectere.Config{
		BinaryPath: "dag-ctl",
		Catalog:    cat,
		Clock:      clk,
		Runner:     &scriptRunner{fn: func(context.Context, string, []string) ([]byte, error) { return []byte(statusJSON), nil }},
	})
	obsCLI, err := cliOnly.Inspect(ctx, h)
	if err != nil || obsCLI.Status != contract.EffectCompleted {
		t.Fatalf("cliOnly.Inspect = (%+v, err=%v)", obsCLI, err)
	}
	if _, err := cliOnly.Verify(ctx, pins, obsCLI); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("completion-only adapter promoting VerifyAccepted expected ReasonCapabilityMissing, got %v", err)
	}
	// VerifyCompleted succeeds when caller explicitly requests VerifyCompleted.
	compPins := pins
	compPins.RequiredLevel = contract.VerifyCompleted
	compEvid, err := cliOnly.Verify(ctx, compPins, obsCLI)
	if err != nil || compEvid.Level != contract.VerifyCompleted {
		t.Fatalf("VerifyCompleted = (%+v, err=%v)", compEvid, err)
	}

	// 2. Verifier-enabled adapter verifies valid signed handoff fixture cleanly.
	ad, _ := nectere.New(nectere.Config{
		BinaryPath: "dag-ctl",
		Catalog:    cat,
		Clock:      clk,
		Verifier:   verifier,
		Runner:     &scriptRunner{fn: func(context.Context, string, []string) ([]byte, error) { return []byte(statusJSON), nil }},
	})
	obs, err := ad.Inspect(ctx, h)
	if err != nil {
		t.Fatalf("ad.Inspect: %v", err)
	}
	evid, err := ad.Verify(ctx, pins, obs)
	if err != nil || !evid.Verified || evid.Level != contract.VerifyAccepted || evid.NodeID != "verify" || evid.OutputDigest != outDig {
		t.Fatalf("Verify valid fixture = (%+v, err=%v)", evid, err)
	}

	// 3. Reject every mismatch, tamper, downgrade, and expiry case.
	resignObs := func(mut func(*nectere.HandoffProof, *contract.Observation)) contract.Observation {
		p := baseProof
		o := obs
		mut(&p, &o)
		signed, merr := nectere.SignProof(secret, p)
		if merr != nil {
			t.Fatalf("resign: %v", merr)
		}
		o.RawProof = signed
		return o
	}

	mismatchCases := []struct {
		name   string
		obs    contract.Observation
		reason contract.ReasonCode
	}{
		{"missing_proof", func() contract.Observation { o := obs; o.RawProof = nil; return o }(), contract.ReasonProofMissing},
		{"tampered_mac", func() contract.Observation {
			o := obs
			b := slices.Clone(obs.RawProof)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			m["receipt_ref"] = "tampered"
			o.RawProof, _ = json.Marshal(m)
			return o
		}(), contract.ReasonProofInvalid},
		{"wrong_run_key", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.RunKey = contract.Key(contract.FixtureEvidenceDigest("other-run", 1))
		}), contract.ReasonReceiptMismatch},
		{"wrong_node_in_proof", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.EvidenceNode = "wrong-node"
		}), contract.ReasonReceiptMismatch},
		{"wrong_node_in_obs", func() contract.Observation { o := obs; o.NodeID = "other-node"; return o }(), contract.ReasonReceiptMismatch},
		{"wrong_attempt", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.Attempt = 2
		}), contract.ReasonReceiptMismatch},
		{"wrong_digest", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.OutputDigest = contract.FixtureEvidenceDigest("evil-out", 9)
		}), contract.ReasonReceiptMismatch},
		{"downgraded_level", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.Level = contract.VerifyCompleted
		}), contract.ReasonVerifyLevelLow},
		{"expired_proof", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.CompletedAt = contract.FormatUTC(t0.Add(2 * time.Minute))
		}), contract.ReasonProofExpired},
		{"unknown_field_in_raw_proof", func() contract.Observation {
			o := obs
			var m map[string]any
			_ = json.Unmarshal(obs.RawProof, &m)
			m["extra_unauthenticated"] = "evil"
			o.RawProof, _ = json.Marshal(m)
			return o
		}(), contract.ReasonProofInvalid},
		{"wrong_task_id_vs_obs", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.TaskID = "task:other"
		}), contract.ReasonReceiptMismatch},
		{"wrong_artifact_ref_vs_obs", resignObs(func(p *nectere.HandoffProof, _ *contract.Observation) {
			p.ArtifactRef = "art:other"
		}), contract.ReasonReceiptMismatch},
		{"traversal_artifact_ref", resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
			p.ArtifactRef = "../escape"
			o.OutputRef = "../escape"
		}), contract.ReasonProofInvalid},
		{"slash_artifact_ref", resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
			p.ArtifactRef = "/etc/passwd"
			o.OutputRef = "/etc/passwd"
		}), contract.ReasonProofInvalid},
		{"backslash_artifact_ref", resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
			p.ArtifactRef = `dir\escape`
			o.OutputRef = `dir\escape`
		}), contract.ReasonProofInvalid},
		{"control_char_artifact_ref", resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
			p.ArtifactRef = "art\ninject"
			o.OutputRef = "art\ninject"
		}), contract.ReasonProofInvalid},
		{"wrong_result_hash_vs_obs", resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
			o.HandoffDigest = ""
			p.ResultHash = contract.FixtureEvidenceDigest("other-result", 7)
		}), contract.ReasonReceiptMismatch},
	}

	for _, tc := range mismatchCases {
		if _, err := ad.Verify(ctx, pins, tc.obs); !contract.IsReason(err, tc.reason) {
			t.Fatalf("%s: expected reason %s, got %v", tc.name, tc.reason, err)
		}
	}

	// 4. Even when expected.EvidenceNode is omitted, VerifyAccepted MUST require a non-empty
	//    proof evidence_node matching obs.NodeID.
	pinsNoNode := pins
	pinsNoNode.EvidenceNode = ""
	emptyNodeObs := resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
		p.EvidenceNode = ""
		o.NodeID = ""
	})
	if _, err := ad.Verify(ctx, pinsNoNode, emptyNodeObs); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("empty proof evidence_node with empty expected.EvidenceNode expected ReasonProofInvalid, got %v", err)
	}
	mismatchNodeNoExpected := resignObs(func(p *nectere.HandoffProof, o *contract.Observation) {
		p.EvidenceNode = "node-a"
		o.NodeID = "node-b"
	})
	if _, err := ad.Verify(ctx, pinsNoNode, mismatchNodeNoExpected); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("proof/obs node mismatch with empty expected.EvidenceNode expected ReasonReceiptMismatch, got %v", err)
	}

	// 5. VerifyCompleted also rejects traversal/slash in OutputRef.
	badCompObs := obsCLI
	badCompObs.OutputRef = "../bad-output"
	if _, err := cliOnly.Verify(ctx, compPins, badCompObs); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("VerifyCompleted with traversal output_ref expected ReasonProofInvalid, got %v", err)
	}
}

func TestNectereSubprocessFixtureHelper(t *testing.T) {
	if os.Getenv("GO_WANT_NECTERE_HELPER") != "1" {
		return
	}
	// Fail loudly if ambient credentials/secrets leaked into the subprocess!
	if os.Getenv("EVENTUM_AMBIENT_SECRET") != "" {
		_, _ = os.Stderr.WriteString("AMBIENT_SECRET_LEAKED")
		os.Exit(99)
	}
	var subArgs []string
	for i, a := range os.Args {
		if a == "--" {
			subArgs = os.Args[i+1:]
			break
		}
	}
	if len(subArgs) == 0 {
		os.Exit(2)
	}
	stateDir := os.Getenv("EVENTUM_FAKE_DAGCTL_STATE")
	switch subArgs[0] {
	case "run":
		if len(subArgs) < 2 {
			os.Exit(2)
		}
		switch subArgs[1] {
		case "builtin:flood-v1":
			_, _ = os.Stdout.WriteString(strings.Repeat("x", 4096))
			os.Exit(0)
		case "builtin:missing-v1":
			_, _ = os.Stderr.WriteString(`error: HTTP 400: {"error":"pipeline \"builtin:missing-v1\" not found"}`)
			os.Exit(1)
		case "builtin:lint-v1":
			_, _ = os.Stdout.WriteString(`{"run":{"run_id":"sub-run-1","status":"submitted"}}`)
			os.Exit(0)
		default:
			_, _ = os.Stderr.WriteString("unexpected pipeline: " + subArgs[1])
			os.Exit(2)
		}
	case "status":
		if len(subArgs) < 2 {
			os.Exit(2)
		}
		data, err := os.ReadFile(filepath.Join(stateDir, "status.json"))
		if err != nil {
			_, _ = os.Stderr.WriteString("run not found")
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)
	case "cancel":
		if len(subArgs) < 2 {
			os.Exit(2)
		}
		cancelJSON := fmt.Sprintf(`{"run":{"run_id":%q,"status":"cancelled"}}`, subArgs[1])
		_ = os.WriteFile(filepath.Join(stateDir, "status.json"), []byte(cancelJSON), 0o600)
		_, _ = os.Stdout.WriteString(`{"ok":true}`)
		os.Exit(0)
	default:
		os.Exit(2)
	}
}

func TestAdapter_RealSubprocessEndToEndAndMinimalEnv(t *testing.T) {
	// Ensure ambient secrets are NOT inherited when ExecRunner.Env is nil.
	t.Setenv("EVENTUM_AMBIENT_SECRET", "must-not-leak-to-subprocess")

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}

	shQuote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
	}
	wrapperPath := filepath.Join(dir, "fake-dag-ctl")
	wrapperScript := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_NECTERE_HELPER=1\nexport EVENTUM_FAKE_DAGCTL_STATE=%s\nexec %s -test.run='^TestNectereSubprocessFixtureHelper$' -- \"$@\"\n",
		shQuote(stateDir), shQuote(self))
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o700); err != nil {
		t.Fatalf("write wrapper: %v", err)
	}

	t0 := time.Date(2031, 6, 3, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	secret := []byte("end-to-end-subprocess-verifier-key")
	verifier, err := nectere.NewHMACProofVerifier(secret, "nectere-handoff/v1")
	if err != nil {
		t.Fatalf("NewHMACProofVerifier: %v", err)
	}

	lintDig := contract.FixtureEvidenceDigest("lint-v1", 1)
	missingDig := contract.FixtureEvidenceDigest("missing-v1", 1)
	floodDig := contract.FixtureEvidenceDigest("flood-v1", 1)
	cat, err := nectere.NewTargetCatalog([]nectere.ApprovedTarget{
		{
			PipelineAlias:       "lint-v1",
			PipelineRef:         "builtin:lint-v1",
			ContentDigest:       lintDig,
			DefaultEvidenceNode: "verify",
			Workspaces:          []string{"file:///safe/repo"},
		},
		{
			PipelineAlias:       "missing-v1",
			PipelineRef:         "builtin:missing-v1",
			ContentDigest:       missingDig,
			DefaultEvidenceNode: "verify",
		},
		{
			PipelineAlias:       "flood-v1",
			PipelineRef:         "builtin:flood-v1",
			ContentDigest:       floodDig,
			DefaultEvidenceNode: "verify",
		},
	})
	if err != nil {
		t.Fatalf("NewTargetCatalog: %v", err)
	}

	// Default ExecRunner with Env: nil MUST use minimal filtered env (never ambient secrets).
	ad, err := nectere.New(nectere.Config{
		BinaryPath: wrapperPath,
		Runner:     nectere.ExecRunner{MaxOutputBytes: 2048},
		Clock:      clk,
		Catalog:    cat,
		Verifier:   verifier,
	})
	if err != nil {
		t.Fatalf("nectere.New: %v", err)
	}

	ctx := context.Background()
	cmd := sampleCommand(lintDig)

	// 1. Start through real subprocess fixture.
	handle, err := ad.Start(ctx, cmd)
	if err != nil || handle != "sub-run-1" {
		t.Fatalf("Start subprocess = (%q, %v), want sub-run-1", handle, err)
	}

	// 2. Write signed status payload for Inspect + Verify.
	outDig := contract.FixtureEvidenceDigest("sub-out", 1)
	resHash := contract.FixtureEvidenceDigest("sub-res", 1)
	proof := nectere.HandoffProof{
		Schema:              nectere.SchemaHandoffProofV1,
		Namespace:           cmd.Namespace,
		RunKey:              cmd.RunKey,
		EffectKey:           cmd.EffectKey,
		Handle:              handle,
		StepID:              cmd.StepID,
		Iteration:           cmd.Iteration,
		Attempt:             cmd.Attempt,
		TargetID:            cmd.Target.ID,
		Pipeline:            cmd.Target.Pipeline,
		TargetContentDigest: lintDig,
		EvidenceNode:        "verify",
		TaskID:              "task:sub-1",
		Level:               contract.VerifyAccepted,
		ReceiptRef:          "nexum://swarm-sub/receipt-1",
		ResultHash:          resHash,
		OutputDigest:        outDig,
		ArtifactRef:         "art:sub-run-1",
		PolicyDigest:        cmd.PolicyDigest,
		InputFingerprint:    cmd.InputFingerprint,
		CompletedAt:         contract.FormatUTC(t0),
	}
	rawProof, err := nectere.SignProof(secret, proof)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}
	statusPayload := fmt.Sprintf(
		`{"run":{"run_id":%q,"status":"completed","effect_key":%q,"raw_proof":%s,"nodes":[{"node_id":"verify","task_id":"task:sub-1","status":"completed","outcome":"accepted","output_digest":%q,"output_ref":"art:sub-run-1","result_hash":%q,"handoff_digest":%q}]}}`,
		handle, cmd.EffectKey, string(rawProof), outDig, resHash, resHash,
	)
	if err := os.WriteFile(filepath.Join(stateDir, "status.json"), []byte(statusPayload), 0o600); err != nil {
		t.Fatalf("write status.json: %v", err)
	}

	obs, err := ad.Inspect(ctx, handle)
	if err != nil || obs.Status != contract.EffectCompleted || obs.NodeID != "verify" {
		t.Fatalf("Inspect subprocess = (%+v, err=%v)", obs, err)
	}

	pins := contract.Pins{
		Namespace:           cmd.Namespace,
		RunKey:              cmd.RunKey,
		EffectKey:           cmd.EffectKey,
		StepID:              cmd.StepID,
		Iteration:           cmd.Iteration,
		Attempt:             cmd.Attempt,
		Handle:              handle,
		TargetID:            cmd.Target.ID,
		Pipeline:            cmd.Target.Pipeline,
		TargetContentDigest: lintDig,
		EvidenceNode:        "verify",
		RequiredLevel:       contract.VerifyAccepted,
		InputFingerprint:    cmd.InputFingerprint,
		PolicyDigest:        cmd.PolicyDigest,
		NotAfter:            t0.Add(time.Minute),
	}
	evid, err := ad.Verify(ctx, pins, obs)
	if err != nil || !evid.Verified || evid.Level != contract.VerifyAccepted || evid.OutputDigest != outDig {
		t.Fatalf("Verify subprocess = (%+v, err=%v)", evid, err)
	}

	// 3. Cancel through real subprocess fixture.
	cobs, err := ad.Cancel(ctx, handle)
	if err != nil || cobs.Status != contract.EffectCancelled {
		t.Fatalf("Cancel subprocess = (%+v, err=%v), want EffectCancelled", cobs, err)
	}

	// 4. pipeline-missing error from real subprocess classifies as ErrKindInvalid / ReasonUnresolvedAlias.
	missingCmd := cmd
	missingCmd.Target = contract.TargetSpec{ID: "missing", Pipeline: "missing-v1", Verify: contract.VerifyAccepted, ContentDigest: missingDig, EffectMode: contract.EffectModeReadOnly}
	if _, err := ad.Start(ctx, missingCmd); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonUnresolvedAlias) {
		t.Fatalf("pipeline-missing subprocess expected ErrKindInvalid/ReasonUnresolvedAlias, got %v", err)
	}

	// 5. Flood output from real subprocess fails closed with ReasonEnvelopeTooLarge.
	floodCmd := cmd
	floodCmd.Target = contract.TargetSpec{ID: "flood", Pipeline: "flood-v1", Verify: contract.VerifyAccepted, ContentDigest: floodDig, EffectMode: contract.EffectModeReadOnly}
	if _, err := ad.Start(ctx, floodCmd); !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) {
		t.Fatalf("flood subprocess expected ReasonEnvelopeTooLarge, got %v", err)
	}

	// 6. Missing binary returns ErrKindNotStarted.
	missingBinAd, _ := nectere.New(nectere.Config{
		BinaryPath: filepathMissing(),
		Catalog:    cat,
		Verifier:   verifier,
	})
	if _, err := missingBinAd.Start(ctx, cmd); !contract.IsKind(err, contract.ErrKindNotStarted) {
		t.Fatalf("missing binary expected ErrKindNotStarted, got %v", err)
	}
}

func filepathMissing() string {
	return "/nonexistent-eventum-binary-path/dag-ctl"
}

func TestAdapter_ConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	cat, dig := testCatalog(t)
	secret := []byte("concurrent-nectere-secret-bytes")
	verifier, _ := nectere.NewHMACProofVerifier(secret, "v1")
	ad, _ := nectere.New(nectere.Config{
		BinaryPath: "dag-ctl",
		Catalog:    cat,
		Verifier:   verifier,
		Runner: &scriptRunner{fn: func(_ context.Context, _ string, args []string) ([]byte, error) {
			if args[0] == "run" {
				return []byte(`{"run":{"run_id":"run-race-1","status":"submitted"}}`), nil
			}
			return []byte(`{"run":{"run_id":"run-race-1","status":"running"}}`), nil
		}},
	})

	cmd := sampleCommand(dig)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := ad.Start(ctx, cmd)
			if err != nil {
				errs <- err
				return
			}
			if _, err := ad.Inspect(ctx, h); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent adapter error: %v", err)
	}
}

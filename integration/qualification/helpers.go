package qualification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

const qualPrincipal = "qual.operator"

func loadExamples(t *testing.T) ([]byte, contract.Registry, []byte, contract.ScenarioSuite, time.Time) {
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
	t0, err := contract.ParseUTC(suite.At)
	if err != nil {
		t.Fatalf("parse suite.At: %v", err)
	}
	return rawReg, reg, rawCases, suite, t0
}

func makeDemoRegistry(t *testing.T, limits contract.LimitsSpec, attempts int, retryDelays []int64, withSchedule bool) ([]byte, contract.Registry) {
	t.Helper()
	wfs := []contract.WorkflowSpec{
		{
			ID:        "build",
			Version:   1,
			DeadlineS: 1800,
			On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
			Steps: []contract.StepSpec{
				{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: attempts, RetryDelaysS: retryDelays},
				{ID: "test", Target: "test", Input: []string{"artifact_ref"}, After: []string{}, Attempts: attempts, RetryDelaysS: retryDelays},
				{ID: "report", Target: "report", Input: []string{"artifact_ref"}, After: []string{"lint", "test"}, Attempts: 1},
			},
			Emits: []string{"workflow.succeeded"},
		},
	}
	if withSchedule {
		wfs = append(wfs, contract.WorkflowSpec{
			ID:        "daily",
			Version:   1,
			DeadlineS: 1800,
			Schedule: &contract.ScheduleSpec{
				Cron:         "0 9 * * *",
				Misfire:      contract.MisfireCatchUp,
				CatchUpLimit: 5,
			},
			Steps: []contract.StepSpec{
				{ID: "snapshot", Target: "report", Input: []string{}, After: []string{}, Attempts: 1},
			},
		})
	}
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &limits,
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
			{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
			{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: wfs,
	}
	raw, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("canonicalize demo registry: %v", err)
	}
	return raw, reg
}

func makeLiveBindings(t *testing.T, ctx context.Context, reg contract.Registry, graphPath string, exec contract.Executor) *registry.HostBindings {
	t.Helper()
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

	pipelines := make(map[string]registry.PipelineBinding, len(reg.Targets))
	for _, tgt := range reg.Targets {
		dig, derr := contract.CanonicalDigest(map[string]string{
			"adapter":  execCaps.Adapter,
			"pipeline": tgt.Pipeline,
		})
		if derr != nil {
			t.Fatalf("digest pipeline %s: %v", tgt.Pipeline, derr)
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

func allTargetExecMap(reg contract.Registry, exec contract.Executor) *engine.ExecutorMap {
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	return &engine.ExecutorMap{ByTarget: byTarget}
}

// verifyPrefixReplayEquivalence verifies isolated Replay(ThroughSeq: seq) matches
// BuildTraceDocument(ThroughSeq: seq) for EVERY journal sequence 1..latestSeq
// plus full replay (ThroughSeq: 0) with zero external calls (C02, C03).
func verifyPrefixReplayEquivalence(t *testing.T, ctx context.Context, dbPath string, caseID string) contract.TraceDocument {
	t.Helper()
	st, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("open read-only store for prefix replay: %v", err)
	}
	defer func() { _ = st.Close() }()

	latestSeq, err := st.LatestSeq(ctx)
	if err != nil {
		t.Fatalf("LatestSeq: %v", err)
	}
	regDigStr, _, err := st.GetRuntimeState(ctx, "registry_digest")
	if err != nil {
		t.Fatalf("GetRuntimeState(registry_digest): %v", err)
	}
	regDig := contract.Digest(regDigStr)

	for seq := uint64(1); seq <= latestSeq; seq++ {
		livePrefix, err := engine.BuildTraceDocument(ctx, st, engine.TraceOptions{
			CaseID:         caseID,
			ThroughSeq:     seq,
			RegistryDigest: regDig,
		})
		if err != nil {
			t.Fatalf("BuildTraceDocument(through=%d): %v", seq, err)
		}
		repPrefix, err := engine.Replay(ctx, engine.ReplayOptions{
			SourceDBPath:   dbPath,
			ThroughSeq:     seq,
			CaseID:         caseID,
			RegistryDigest: regDig,
		})
		if err != nil {
			t.Fatalf("Replay(through=%d): %v", seq, err)
		}
		if mm := testkit.MatchTrace(livePrefix, repPrefix); len(mm) > 0 {
			t.Fatalf("prefix replay mismatch at seq=%d:\n%v", seq, mm)
		}
	}

	liveFull, err := engine.BuildTraceDocument(ctx, st, engine.TraceOptions{
		CaseID:         caseID,
		RegistryDigest: regDig,
	})
	if err != nil {
		t.Fatalf("BuildTraceDocument(full): %v", err)
	}
	repFull, err := engine.Replay(ctx, engine.ReplayOptions{
		SourceDBPath:   dbPath,
		CaseID:         caseID,
		RegistryDigest: regDig,
	})
	if err != nil {
		t.Fatalf("Replay(full): %v", err)
	}
	if mm := testkit.MatchTrace(liveFull, repFull); len(mm) > 0 {
		t.Fatalf("full replay mismatch:\n%v", mm)
	}
	return repFull
}

// fileBackedExecutor is a deterministic cross-process Executor persisting external
// handles and proofs to an atomic JSON file so real SIGKILLed subprocesses leave
// authentic remote-side state for the recovering parent process (C02, C07, C11).
type fileBackedExecutor struct {
	mu          sync.Mutex
	statePath   string
	clock       contract.Clock
	crashHook   contract.CrashHook
	lookupByKey bool
	idempotent  bool
	cancelGuar  bool
}

type fileExecRun struct {
	Handle       contract.Handle       `json:"handle"`
	Cmd          contract.Command      `json:"cmd"`
	Status       contract.EffectStatus `json:"status"`
	OutputDigest contract.Digest       `json:"output_digest,omitempty"`
	ReceiptRef   string                `json:"receipt_ref,omitempty"`
	CompletedAt  *time.Time            `json:"completed_at,omitempty"`
	Reason       contract.ReasonCode   `json:"reason,omitempty"`
	ErrKind      contract.ErrorKind    `json:"err_kind,omitempty"`
	Proof        []byte                `json:"proof,omitempty"`
}

type fileExecState struct {
	Ordinals map[string]int                   `json:"ordinals"`
	Runs     map[contract.Handle]*fileExecRun `json:"runs"`
	ByKey    map[contract.Key]contract.Handle `json:"by_key"`
	Starts   []string                         `json:"starts"`
}

type fileExecProof struct {
	Handle           contract.Handle `json:"handle"`
	EffectKey        contract.Key    `json:"effect_key"`
	RunKey           contract.Key    `json:"run_key"`
	StepID           string          `json:"step_id"`
	Iteration        int             `json:"iteration"`
	Attempt          int             `json:"attempt"`
	TargetID         string          `json:"target_id"`
	Pipeline         string          `json:"pipeline"`
	EvidenceNode     string          `json:"evidence_node,omitempty"`
	InputFingerprint contract.Digest `json:"input_fingerprint,omitempty"`
	OutputDigest     contract.Digest `json:"output_digest"`
	PolicyDigest     contract.Digest `json:"policy_digest"`
	ReceiptRef       string          `json:"receipt_ref"`
	CompletedAt      time.Time       `json:"completed_at"`
}

func newFileBackedExecutor(statePath string, clk contract.Clock, hook contract.CrashHook, idempotent, lookupByKey, cancelGuar bool) *fileBackedExecutor {
	return &fileBackedExecutor{
		statePath:   statePath,
		clock:       clk,
		crashHook:   hook,
		idempotent:  idempotent,
		lookupByKey: lookupByKey,
		cancelGuar:  cancelGuar,
	}
}

func (e *fileBackedExecutor) loadLocked() (*fileExecState, error) {
	st := &fileExecState{
		Ordinals: make(map[string]int),
		Runs:     make(map[contract.Handle]*fileExecRun),
		ByKey:    make(map[contract.Key]contract.Handle),
	}
	b, err := os.ReadFile(e.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Ordinals == nil {
		st.Ordinals = make(map[string]int)
	}
	if st.Runs == nil {
		st.Runs = make(map[contract.Handle]*fileExecRun)
	}
	if st.ByKey == nil {
		st.ByKey = make(map[contract.Key]contract.Handle)
	}
	return st, nil
}

func (e *fileBackedExecutor) saveLocked(st *fileExecState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(e.statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".exec-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, e.statePath)
}

func (e *fileBackedExecutor) Capabilities(_ context.Context) (contract.ExecutorCapabilities, error) {
	return contract.ExecutorCapabilities{
		Adapter:         "qual-file-exec",
		IdempotentStart: e.idempotent,
		LookupByKey:     e.lookupByKey,
		CancelGuarantee: e.cancelGuar,
		VerifyLevels:    []contract.VerifyLevel{contract.VerifyAccepted},
	}, nil
}

func (e *fileBackedExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if e.crashHook != nil {
		if err := e.crashHook.OnFaultPoint(ctx, contract.FaultAfterSendingNoHandle); err != nil {
			return "", err
		}
	}
	e.mu.Lock()
	st, err := e.loadLocked()
	if err != nil {
		e.mu.Unlock()
		return "", err
	}
	var handle contract.Handle
	if e.idempotent {
		if existing, ok := st.ByKey[cmd.EffectKey]; ok {
			handle = existing
		}
	}
	if handle == "" {
		st.Ordinals[cmd.Target.ID]++
		handle = contract.Handle(fmt.Sprintf("%s:%d", cmd.Target.ID, st.Ordinals[cmd.Target.ID]))
		st.Runs[handle] = &fileExecRun{
			Handle: handle,
			Cmd:    cmd,
			Status: contract.EffectSubmitted,
		}
		st.ByKey[cmd.EffectKey] = handle
		st.Starts = append(st.Starts, cmd.Target.ID)
		if err := e.saveLocked(st); err != nil {
			e.mu.Unlock()
			return "", err
		}
	}
	e.mu.Unlock()

	if e.crashHook != nil {
		if err := e.crashHook.OnFaultPoint(ctx, contract.FaultAfterAcceptNoHandle); err != nil {
			return "", err
		}
	}
	return handle, nil
}

func (e *fileBackedExecutor) Lookup(_ context.Context, key contract.Key) (contract.Observation, error) {
	if !e.lookupByKey {
		return contract.Observation{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "lookup_by_key unsupported")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return contract.Observation{}, err
	}
	h, ok := st.ByKey[key]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "no external run for key")
	}
	return e.obsFor(st.Runs[h]), nil
}

func (e *fileBackedExecutor) Inspect(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return contract.Observation{}, err
	}
	run, ok := st.Runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	return e.obsFor(run), nil
}

func (e *fileBackedExecutor) Cancel(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return contract.Observation{}, err
	}
	run, ok := st.Runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	if !run.Status.IsTerminal() && e.cancelGuar {
		run.Status = contract.EffectCancelled
		run.Reason = contract.ReasonCancelled
		if err := e.saveLocked(st); err != nil {
			return contract.Observation{}, err
		}
	}
	return e.obsFor(run), nil
}

func (e *fileBackedExecutor) Verify(_ context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	if len(obs.RawProof) == 0 {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing, "missing proof")
	}
	var p fileExecProof
	if err := json.Unmarshal(obs.RawProof, &p); err != nil {
		return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "decode proof", err)
	}
	if expected.EffectKey != "" && p.EffectKey != expected.EffectKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "effect_key mismatch")
	}
	if expected.RunKey != "" && p.RunKey != expected.RunKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "run_key mismatch")
	}
	if expected.Handle != "" && p.Handle != expected.Handle {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "handle mismatch")
	}
	if expected.EvidenceNode != "" && p.EvidenceNode != expected.EvidenceNode {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "evidence_node mismatch")
	}
	if expected.InputFingerprint != "" && p.InputFingerprint != expected.InputFingerprint {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "input_fingerprint mismatch")
	}
	return contract.Evidence{
		Handle:           p.Handle,
		EffectKey:        p.EffectKey,
		RunKey:           p.RunKey,
		NodeID:           p.EvidenceNode,
		Level:            contract.VerifyAccepted,
		ReceiptRef:       p.ReceiptRef,
		OutputDigest:     p.OutputDigest,
		InputFingerprint: p.InputFingerprint,
		PolicyVersion:    "v1",
		PolicyDigest:     expected.PolicyDigest,
		CompletedAt:      p.CompletedAt.UTC(),
		VerifiedAt:       e.clock.Now().UTC(),
		Verified:         true,
	}, nil
}

func (e *fileBackedExecutor) AcceptWithOutput(h contract.Handle, outDig contract.Digest) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return "", err
	}
	run, ok := st.Runs[h]
	if !ok {
		return "", fmt.Errorf("handle %q not found in fileBackedExecutor", h)
	}
	if run.Status == contract.EffectCompleted && len(run.Proof) > 0 {
		return run.ReceiptRef, nil
	}
	now := e.clock.Now().UTC()
	if outDig == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", run.Handle, run.Cmd.EffectKey, run.Cmd.Attempt)))
		outDig = contract.Digest(hex.EncodeToString(sum[:]))
	}
	run.CompletedAt = &now
	run.Status = contract.EffectCompleted
	run.OutputDigest = outDig
	run.ReceiptRef = fmt.Sprintf("qual:%s:att%d", run.Handle, run.Cmd.Attempt)
	p := fileExecProof{
		Handle:           run.Handle,
		EffectKey:        run.Cmd.EffectKey,
		RunKey:           run.Cmd.RunKey,
		StepID:           run.Cmd.StepID,
		Iteration:        run.Cmd.Iteration,
		Attempt:          run.Cmd.Attempt,
		TargetID:         run.Cmd.Target.ID,
		Pipeline:         run.Cmd.Target.Pipeline,
		EvidenceNode:     run.Cmd.EvidenceNode,
		InputFingerprint: run.Cmd.InputFingerprint,
		OutputDigest:     outDig,
		PolicyDigest:     run.Cmd.PolicyDigest,
		ReceiptRef:       run.ReceiptRef,
		CompletedAt:      now,
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	run.Proof = raw
	if err := e.saveLocked(st); err != nil {
		return "", err
	}
	return run.ReceiptRef, nil
}

func (e *fileBackedExecutor) AllStarts() ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return nil, err
	}
	return slices.Clone(st.Starts), nil
}

func (e *fileBackedExecutor) Handles() ([]contract.Handle, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadLocked()
	if err != nil {
		return nil, err
	}
	out := make([]contract.Handle, 0, len(st.Runs))
	for h := range st.Runs {
		out = append(out, h)
	}
	slices.Sort(out)
	return out, nil
}

func (e *fileBackedExecutor) obsFor(r *fileExecRun) contract.Observation {
	return contract.Observation{
		EffectKey:    r.Cmd.EffectKey,
		Handle:       r.Handle,
		Status:       r.Status,
		ErrorKind:    r.ErrKind,
		Reason:       r.Reason,
		OutputDigest: r.OutputDigest,
		RawProof:     slices.Clone(r.Proof),
		ObservedAt:   e.clock.Now().UTC(),
		CompletedAt:  r.CompletedAt,
	}
}

package testkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// ExecutorConfig configures a ScriptedExecutor's advertised capabilities and
// failure/idempotency semantics.
type ExecutorConfig struct {
	Adapter              string
	Version              string
	IdempotentStart      bool
	LookupByKey          bool
	CancelGuarantee      bool
	SupportsPrecondition bool
	VerifyLevels         []contract.VerifyLevel
	UnavailableReasons   map[string]string
}

// DefaultExecutorConfig returns a deterministic fake executor supporting full
// accepted verification without receiver-side idempotency (matching live
// Nectere's non-idempotent Start contract unless explicitly enabled for C07).
func DefaultExecutorConfig() ExecutorConfig {
	return ExecutorConfig{
		Adapter:         "testkit-fake",
		Version:         "1.0.0",
		IdempotentStart: false,
		LookupByKey:     false,
		CancelGuarantee: false,
		VerifyLevels:    []contract.VerifyLevel{contract.VerifyCompleted, contract.VerifyAccepted},
	}
}

// IdempotentExecutorConfig returns an ExecutorConfig with receiver-side
// durable idempotent Start and LookupByKey enabled (for C07 dual-mode tests).
func IdempotentExecutorConfig() ExecutorConfig {
	cfg := DefaultExecutorConfig()
	cfg.IdempotentStart = true
	cfg.LookupByKey = true
	return cfg
}

type proofEnvelope struct {
	Namespace           string               `json:"namespace"`
	RunKey              contract.Key         `json:"run_key"`
	EffectKey           contract.Key         `json:"effect_key"`
	StepID              string               `json:"step_id"`
	Iteration           int                  `json:"iteration"`
	Attempt             int                  `json:"attempt"`
	Handle              contract.Handle      `json:"handle"`
	TargetID            string               `json:"target_id"`
	Pipeline            string               `json:"pipeline"`
	TargetContentDigest contract.Digest      `json:"target_content_digest,omitempty"`
	EvidenceNode        string               `json:"evidence_node,omitempty"`
	Level               contract.VerifyLevel `json:"level"`
	OutputDigest        contract.Digest      `json:"output_digest"`
	ResultHash          contract.Digest      `json:"result_hash"`
	InputFingerprint    contract.Digest      `json:"input_fingerprint,omitempty"`
	PolicyDigest        contract.Digest      `json:"policy_digest"`
	CompletedAt         string               `json:"completed_at"`
	ReceiptRef          string               `json:"receipt_ref"`
	MAC                 string               `json:"mac"`
}

type scriptedRun struct {
	handle       contract.Handle
	cmd          contract.Command
	status       contract.EffectStatus
	startedAt    time.Time
	completedAt  *time.Time
	cancelReq    bool
	errKind      contract.ErrorKind
	reason       contract.ReasonCode
	message      string
	outputDigest contract.Digest
	resultHash   contract.Digest
	receiptRef   string
	level        contract.VerifyLevel
	proof        []byte
}

// ScriptedExecutor implements contract.Executor deterministically in memory.
// It allocates handles as target:ordinal starting at 1 per target, preserves
// external state across simulated restarts, supports both idempotent and
// non-idempotent Start modes, enforces strict Verify pin checks, and supports
// deterministic crash injection before/after handle persistence (C04, C07).
type ScriptedExecutor struct {
	mu          sync.Mutex
	cfg         ExecutorConfig
	clock       contract.Clock
	faults      contract.CrashHook
	secret      string
	ordinals    map[string]int
	runs        map[contract.Handle]*scriptedRun
	byEffectKey map[contract.Key]contract.Handle
	allStarts   []string
	newStarts   []string
}

// NewScriptedExecutor constructs a ScriptedExecutor driven by clock and optional faults.
func NewScriptedExecutor(clock contract.Clock, faults contract.CrashHook, cfg ExecutorConfig) *ScriptedExecutor {
	if clock == nil {
		clock = contract.SystemClock{}
	}
	if cfg.Adapter == "" {
		cfg.Adapter = "testkit-fake"
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}
	if len(cfg.VerifyLevels) == 0 {
		cfg.VerifyLevels = []contract.VerifyLevel{contract.VerifyCompleted, contract.VerifyAccepted}
	}
	return &ScriptedExecutor{
		cfg:         cfg,
		clock:       clock,
		faults:      faults,
		secret:      "testkit-deterministic-proof-key-v1",
		ordinals:    make(map[string]int),
		runs:        make(map[contract.Handle]*scriptedRun),
		byEffectKey: make(map[contract.Key]contract.Handle),
	}
}

// Capabilities reports the configured ExecutorCapabilities.
func (e *ScriptedExecutor) Capabilities(_ context.Context) (contract.ExecutorCapabilities, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	unavail := make(map[string]string, len(e.cfg.UnavailableReasons))
	for k, v := range e.cfg.UnavailableReasons {
		unavail[k] = v
	}
	if !e.cfg.IdempotentStart {
		if _, exists := unavail["idempotent_start"]; !exists {
			unavail["idempotent_start"] = "executor does not support receiver-side request dedup"
		}
	}
	if !e.cfg.LookupByKey {
		if _, exists := unavail["lookup_by_key"]; !exists {
			unavail["lookup_by_key"] = "executor does not support lookup by effect key"
		}
	}
	return contract.ExecutorCapabilities{
		Adapter:              e.cfg.Adapter,
		Version:              e.cfg.Version,
		IdempotentStart:      e.cfg.IdempotentStart,
		LookupByKey:          e.cfg.LookupByKey,
		CancelGuarantee:      e.cfg.CancelGuarantee,
		VerifyLevels:         slices.Clone(e.cfg.VerifyLevels),
		SupportsPrecondition: e.cfg.SupportsPrecondition,
		UnavailableReasons:   unavail,
	}, nil
}

// Start allocates or deduplicates a deterministic target:ordinal handle.
// FaultAfterSendingNoHandle fires after entering Start and before allocating a
// handle (no external run created when fired). FaultAfterAcceptNoHandle fires
// AFTER creating and recording the external run and BEFORE returning the handle
// to the caller — testing loss before handle persistence (C07).
func (e *ScriptedExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if err := contract.ValidateKey(cmd.EffectKey); err != nil {
		return "", err
	}
	if err := contract.ValidateID(cmd.Target.ID); err != nil {
		return "", err
	}

	// Fault window: after sending commit, before external acceptance.
	if e.faults != nil {
		if err := e.faults.OnFaultPoint(ctx, contract.FaultAfterSendingNoHandle); err != nil {
			return "", err
		}
	}

	e.mu.Lock()
	var handle contract.Handle
	if e.cfg.IdempotentStart {
		if existing, ok := e.byEffectKey[cmd.EffectKey]; ok {
			handle = existing
			e.mu.Unlock()
			return handle, nil
		}
	}

	e.ordinals[cmd.Target.ID]++
	ord := e.ordinals[cmd.Target.ID]
	handle = contract.Handle(fmt.Sprintf("%s:%d", cmd.Target.ID, ord))

	run := &scriptedRun{
		handle:    handle,
		cmd:       cmd,
		status:    contract.EffectRunning,
		startedAt: e.clock.Now().UTC(),
	}
	e.runs[handle] = run
	if _, exists := e.byEffectKey[cmd.EffectKey]; !exists {
		e.byEffectKey[cmd.EffectKey] = handle
	}
	e.allStarts = append(e.allStarts, cmd.Target.ID)
	e.newStarts = append(e.newStarts, cmd.Target.ID)
	e.mu.Unlock()

	// Fault window: external run IS accepted and recorded, then crash happens
	// before caller can persist handle (C07).
	if e.faults != nil {
		if err := e.faults.OnFaultPoint(ctx, contract.FaultAfterAcceptNoHandle); err != nil {
			return "", err
		}
	}
	return handle, nil
}

// Lookup looks up an external run by stable EffectKey when LookupByKey is true.
// When unsupported, returns ErrKindUnsupported / ReasonCapabilityMissing.
func (e *ScriptedExecutor) Lookup(_ context.Context, key contract.Key) (contract.Observation, error) {
	if err := contract.ValidateKey(key); err != nil {
		return contract.Observation{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.cfg.LookupByKey {
		return contract.Observation{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "executor does not support lookup by effect key")
	}
	h, ok := e.byEffectKey[key]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, fmt.Sprintf("no run found for effect key %s", key))
	}
	return e.observationLocked(e.runs[h]), nil
}

// Inspect returns the current observation for an existing handle.
func (e *ScriptedExecutor) Inspect(_ context.Context, h contract.Handle) (contract.Observation, error) {
	if err := contract.ValidateHandle(h); err != nil {
		return contract.Observation{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	return e.observationLocked(run), nil
}

// Cancel records cancellation against handle h. If CancelGuarantee is true and
// the run is non-terminal, it transitions immediately to EffectCancelled; when
// false, cancel is best-effort and the run keeps its state so late completions
// can still be exercised (C08).
func (e *ScriptedExecutor) Cancel(_ context.Context, h contract.Handle) (contract.Observation, error) {
	if err := contract.ValidateHandle(h); err != nil {
		return contract.Observation{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	run.cancelReq = true
	if e.cfg.CancelGuarantee && !run.status.IsTerminal() && run.status != contract.EffectCompleted {
		run.status = contract.EffectCancelled
		run.reason = contract.ReasonCancelled
	}
	return e.observationLocked(run), nil
}

// Accept transitions handle h to completed with a cryptographically bound
// fixture proof. Repeating Accept(h) is strictly idempotent and returns the
// exact same Observation and ReceiptRef (docs/conformance.md).
func (e *ScriptedExecutor) Accept(h contract.Handle) (contract.Observation, error) {
	return e.AcceptWithOutput(h, "")
}

// AcceptWithOutput behaves like Accept while permitting a caller-specified
// deterministic output digest (for example FixtureEvidenceDigest(claim, rev)).
func (e *ScriptedExecutor) AcceptWithOutput(h contract.Handle, outputDigest contract.Digest) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	// Repeat Accept returns the exact same trusted receipt (docs/conformance.md).
	if run.status == contract.EffectCompleted && len(run.proof) > 0 {
		return e.observationLocked(run), nil
	}
	now := e.clock.Now().UTC()
	run.completedAt = &now
	run.status = contract.EffectCompleted
	if outputDigest == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", run.handle, run.cmd.EffectKey, run.cmd.Attempt)))
		outputDigest = contract.Digest(hex.EncodeToString(sum[:]))
	}
	resSum := sha256.Sum256([]byte(fmt.Sprintf("result|%s|%s", run.handle, outputDigest)))
	run.outputDigest = outputDigest
	run.resultHash = contract.Digest(hex.EncodeToString(resSum[:]))
	run.receiptRef = fmt.Sprintf("testkit:%s:att%d", run.handle, run.cmd.Attempt)
	level := run.cmd.Target.Verify
	if level == "" {
		level = contract.VerifyAccepted
	}
	if !e.supportsVerifyLevelLocked(level) {
		if e.supportsVerifyLevelLocked(contract.VerifyCompleted) {
			level = contract.VerifyCompleted
		} else {
			return contract.Observation{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("executor does not support verify level %q", level))
		}
	}
	run.level = level
	env := e.buildProofEnvelope(run, level)
	raw, err := json.Marshal(env)
	if err != nil {
		return contract.Observation{}, err
	}
	run.proof = raw
	return e.observationLocked(run), nil
}

// Reject marks handle h as rejected by verification.
func (e *ScriptedExecutor) Reject(h contract.Handle, reason contract.ReasonCode) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	if reason == "" {
		reason = contract.ReasonRejected
	}
	run.status = contract.EffectRejected
	run.errKind = contract.ErrKindPermanent
	run.reason = reason
	return e.observationLocked(run), nil
}

// Fail marks handle h as failed with the given ErrorKind and ReasonCode.
func (e *ScriptedExecutor) Fail(h contract.Handle, kind contract.ErrorKind, reason contract.ReasonCode) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	if !kind.Valid() {
		kind = contract.ErrKindTransient
	}
	if reason == "" {
		reason = contract.ReasonFailed
	}
	run.status = contract.EffectFailed
	run.errKind = kind
	run.reason = reason
	return e.observationLocked(run), nil
}

// MarkUnknown marks handle h as having an ambiguous external outcome.
func (e *ScriptedExecutor) MarkUnknown(h contract.Handle, reason contract.ReasonCode) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing, fmt.Sprintf("unknown handle %q", h))
	}
	if reason == "" {
		reason = contract.ReasonDispatchUnknown
	}
	run.status = contract.EffectUnknown
	run.errKind = contract.ErrKindUnknown
	run.reason = reason
	return e.observationLocked(run), nil
}

// ReceiptMutation customizes an adversarial receipt for testing Verify rejections.
type ReceiptMutation struct {
	ForeignRunKey       contract.Key
	ForeignEffectKey    contract.Key
	ForeignHandle       contract.Handle
	ForeignNodeID       string
	ForeignTargetDigest contract.Digest
	ForeignAttempt      int
	TamperOutputDigest  contract.Digest
	TamperProofBytes    bool
	DowngradeToComplete bool
	CompletedAtOverride *time.Time
}

// ForgeObservation creates a modified Observation based on handle h so tests can
// verify that Executor.Verify rejects foreign, stale, expired, downgraded, or
// tampered receipts (C04, C12).
func (e *ScriptedExecutor) ForgeObservation(h contract.Handle, m ReceiptMutation) (contract.Observation, error) {
	obs, err := e.Inspect(context.Background(), h)
	if err != nil {
		return contract.Observation{}, err
	}
	if len(obs.RawProof) == 0 {
		obs, err = e.Accept(h)
		if err != nil {
			return contract.Observation{}, err
		}
	}
	var env proofEnvelope
	if err := json.Unmarshal(obs.RawProof, &env); err != nil {
		return contract.Observation{}, err
	}
	if m.ForeignRunKey != "" {
		env.RunKey = m.ForeignRunKey
	}
	if m.ForeignEffectKey != "" {
		env.EffectKey = m.ForeignEffectKey
		obs.EffectKey = m.ForeignEffectKey
	}
	if m.ForeignHandle != "" {
		env.Handle = m.ForeignHandle
		obs.Handle = m.ForeignHandle
	}
	if m.ForeignNodeID != "" {
		env.EvidenceNode = m.ForeignNodeID
		obs.NodeID = m.ForeignNodeID
	}
	if m.ForeignTargetDigest != "" {
		env.TargetContentDigest = m.ForeignTargetDigest
	}
	if m.ForeignAttempt > 0 {
		env.Attempt = m.ForeignAttempt
	}
	if m.DowngradeToComplete {
		env.Level = contract.VerifyCompleted
	}
	if m.CompletedAtOverride != nil {
		u := m.CompletedAtOverride.UTC()
		env.CompletedAt = contract.FormatUTC(u)
		obs.CompletedAt = &u
	}
	// Re-sign the forged envelope cleanly unless testing a tampered MAC/digest.
	env.MAC = e.signProof(env)
	if m.TamperOutputDigest != "" {
		obs.OutputDigest = m.TamperOutputDigest
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return contract.Observation{}, err
	}
	if m.TamperProofBytes && len(raw) > 2 {
		raw[len(raw)-2] ^= 0x01
	}
	obs.RawProof = raw
	return obs, nil
}

// Verify strictly validates obs against every pin in expected and promotes a
// completed observation to verified Evidence only when proof integrity, core
// pins, advertised executor capability, evidence level, and freshness window
// all pass (C04, C12).
func (e *ScriptedExecutor) Verify(_ context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	reqLevel := expected.RequiredLevel
	if reqLevel == "" {
		reqLevel = contract.VerifyAccepted
	}
	if !reqLevel.Valid() {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("invalid required verify level %q", reqLevel))
	}
	e.mu.Lock()
	supported := e.supportsVerifyLevelLocked(reqLevel)
	e.mu.Unlock()
	if !supported {
		return contract.Evidence{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, fmt.Sprintf("executor does not support required verify level %q", reqLevel))
	}

	// Enforce non-empty core verification pins so callers cannot bypass pin checks.
	if expected.Namespace == "" || expected.RunKey == "" || expected.EffectKey == "" ||
		expected.StepID == "" || expected.Attempt < 1 || expected.Handle == "" ||
		expected.TargetID == "" || expected.Pipeline == "" || expected.PolicyDigest == "" {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch, "incomplete verification pins: namespace, run_key, effect_key, step_id, attempt>=1, handle, target_id, pipeline, and policy_digest are required")
	}

	if obs.Status != contract.EffectCompleted && obs.Status != contract.EffectAccepted {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing, fmt.Sprintf("cannot verify non-completed observation status %q", obs.Status))
	}
	if len(obs.RawProof) == 0 {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing, "observation lacks verification proof payload")
	}
	var env proofEnvelope
	if err := json.Unmarshal(obs.RawProof, &env); err != nil {
		return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "malformed proof payload", err)
	}
	if env.MAC != e.signProof(env) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "proof authenticity check failed")
	}

	// Verify exact pin equality across every field.
	if obs.Handle != expected.Handle || env.Handle != expected.Handle {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("handle mismatch: obs=%q proof=%q want=%q", obs.Handle, env.Handle, expected.Handle))
	}
	if env.Namespace != expected.Namespace {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("namespace mismatch: proof=%q want=%q", env.Namespace, expected.Namespace))
	}
	if env.RunKey != expected.RunKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("run_key mismatch: proof=%q want=%q", env.RunKey, expected.RunKey))
	}
	if obs.EffectKey != expected.EffectKey || env.EffectKey != expected.EffectKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("effect_key mismatch: proof=%q want=%q", env.EffectKey, expected.EffectKey))
	}
	if env.StepID != expected.StepID {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("step_id mismatch: proof=%q want=%q", env.StepID, expected.StepID))
	}
	if env.Iteration != expected.Iteration {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("iteration mismatch: proof=%d want=%d", env.Iteration, expected.Iteration))
	}
	if env.Attempt != expected.Attempt {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("attempt mismatch: proof=%d want=%d", env.Attempt, expected.Attempt))
	}
	if env.TargetID != expected.TargetID {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("target_id mismatch: proof=%q want=%q", env.TargetID, expected.TargetID))
	}
	if env.Pipeline != expected.Pipeline {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("pipeline mismatch: proof=%q want=%q", env.Pipeline, expected.Pipeline))
	}
	if expected.TargetContentDigest != "" && env.TargetContentDigest != expected.TargetContentDigest {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("target_content_digest mismatch: proof=%q want=%q", env.TargetContentDigest, expected.TargetContentDigest))
	}
	if expected.EvidenceNode != "" && (obs.NodeID != expected.EvidenceNode || env.EvidenceNode != expected.EvidenceNode) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("evidence_node mismatch: obs=%q proof=%q want=%q", obs.NodeID, env.EvidenceNode, expected.EvidenceNode))
	}
	if expected.InputFingerprint != "" && env.InputFingerprint != expected.InputFingerprint {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("input_fingerprint mismatch: proof=%q want=%q", env.InputFingerprint, expected.InputFingerprint))
	}
	if env.PolicyDigest != expected.PolicyDigest {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("policy_digest mismatch: proof=%q want=%q", env.PolicyDigest, expected.PolicyDigest))
	}
	if obs.OutputDigest != env.OutputDigest {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, fmt.Sprintf("output_digest mismatch: obs=%q proof=%q", obs.OutputDigest, env.OutputDigest))
	}

	if reqLevel == contract.VerifyAccepted && env.Level != contract.VerifyAccepted {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonVerifyLevelLow, fmt.Sprintf("proof verify level %q insufficient for required %q", env.Level, reqLevel))
	}

	completedAt, err := contract.ParseUTC(env.CompletedAt)
	if err != nil {
		return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid proof completed_at", err)
	}
	if !expected.NotAfter.IsZero() {
		notAfter := expected.NotAfter.UTC()
		if completedAt.After(notAfter) || e.clock.Now().UTC().After(notAfter) {
			return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofExpired, "proof verification window expired")
		}
	}

	return contract.Evidence{
		Verified:         true,
		Level:            env.Level,
		ReceiptRef:       env.ReceiptRef,
		Handle:           env.Handle,
		EffectKey:        env.EffectKey,
		RunKey:           env.RunKey,
		NodeID:           env.EvidenceNode,
		TaskID:           fmt.Sprintf("task:%s", env.Handle),
		ResultHash:       env.ResultHash,
		OutputDigest:     env.OutputDigest,
		ArtifactRef:      fmt.Sprintf("art:%s", env.Handle),
		CompletedAt:      completedAt,
		VerifiedAt:       e.clock.Now().UTC(),
		PolicyVersion:    e.cfg.Version,
		PolicyDigest:     env.PolicyDigest,
		InputFingerprint: env.InputFingerprint,
	}, nil
}

// DrainNewStarts returns the sorted multiset of target IDs started since the
// previous call to DrainNewStarts (including unexpected duplicates).
func (e *ScriptedExecutor) DrainNewStarts() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := slices.Clone(e.newStarts)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	e.newStarts = nil
	return out
}

// AllStarts returns all external starts recorded across the executor's lifetime
// in chronological order.
func (e *ScriptedExecutor) AllStarts() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.allStarts)
}

// RunCount returns the total number of distinct external handles ever allocated.
func (e *ScriptedExecutor) RunCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.runs)
}

// CommandFor returns the original Command recorded for handle h.
func (e *ScriptedExecutor) CommandFor(h contract.Handle) (contract.Command, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	if !ok {
		return contract.Command{}, false
	}
	return run.cmd, true
}

// CancelRequested reports whether Cancel was invoked on handle h.
func (e *ScriptedExecutor) CancelRequested(h contract.Handle) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	run, ok := e.runs[h]
	return ok && run.cancelReq
}

func (e *ScriptedExecutor) supportsVerifyLevelLocked(level contract.VerifyLevel) bool {
	for _, v := range e.cfg.VerifyLevels {
		if v == level {
			return true
		}
	}
	return false
}

func (e *ScriptedExecutor) observationLocked(run *scriptedRun) contract.Observation {
	var comp *time.Time
	if run.completedAt != nil {
		u := *run.completedAt
		comp = &u
	}
	return contract.Observation{
		Handle:        run.handle,
		EffectKey:     run.cmd.EffectKey,
		Status:        run.status,
		ObservedAt:    e.clock.Now().UTC(),
		CompletedAt:   comp,
		NodeID:        run.cmd.EvidenceNode,
		TaskID:        fmt.Sprintf("task:%s", run.handle),
		ResultHash:    run.resultHash,
		OutputDigest:  run.outputDigest,
		OutputRef:     fmt.Sprintf("art:%s", run.handle),
		HandoffDigest: run.outputDigest,
		RawProof:      slices.Clone(run.proof),
		ErrorKind:     run.errKind,
		Reason:        run.reason,
		Message:       run.message,
	}
}

func (e *ScriptedExecutor) buildProofEnvelope(run *scriptedRun, level contract.VerifyLevel) proofEnvelope {
	env := proofEnvelope{
		Namespace:           run.cmd.Namespace,
		RunKey:              run.cmd.RunKey,
		EffectKey:           run.cmd.EffectKey,
		StepID:              run.cmd.StepID,
		Iteration:           run.cmd.Iteration,
		Attempt:             run.cmd.Attempt,
		Handle:              run.handle,
		TargetID:            run.cmd.Target.ID,
		Pipeline:            run.cmd.Target.Pipeline,
		TargetContentDigest: run.cmd.Target.ContentDigest,
		EvidenceNode:        run.cmd.EvidenceNode,
		Level:               level,
		OutputDigest:        run.outputDigest,
		ResultHash:          run.resultHash,
		InputFingerprint:    run.cmd.InputFingerprint,
		PolicyDigest:        run.cmd.PolicyDigest,
		CompletedAt:         contract.FormatUTC(*run.completedAt),
		ReceiptRef:          run.receiptRef,
	}
	env.MAC = e.signProof(env)
	return env
}

func (e *ScriptedExecutor) signProof(env proofEnvelope) string {
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		e.secret, env.Namespace, env.RunKey, env.EffectKey, env.StepID,
		env.Iteration, env.Attempt, env.Handle, env.TargetID, env.Pipeline,
		env.TargetContentDigest, env.EvidenceNode, env.Level, env.OutputDigest,
		env.ResultHash, env.InputFingerprint, env.PolicyDigest, env.CompletedAt, env.ReceiptRef,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

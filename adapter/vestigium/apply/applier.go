package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/vestigium"
)

// Compile-time port conformance checks.
var (
	_ contract.ClaimStore      = (*Applier)(nil)
	_ contract.SchedulerLocker = (*Applier)(nil)
)

// Applier implements Eventum's four-step two-store conditional evidence apply
// protocol, per-target serialized lane coordination, and startup recovery over
// SQLite and real Vestigium graph files.
type Applier struct {
	store                 Store
	effects               EffectLookup
	observer              *observe.Observer
	clock                 contract.Clock
	authz                 contract.Authorizer
	principal             string
	faults                contract.CrashHook
	revocations           RevocationChecker
	onRescan              RescanFunc
	requireRecordedEffect bool
	expectedEpochFn       func(namespace, graphID string) (uint64, bool)

	lanesMu sync.Mutex
	lanes   map[string]*sync.Mutex
}

// New constructs an Applier with fail-closed defaults.
func New(cfg Config) (*Applier, error) {
	if cfg.Store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "vestigium applier requires non-nil Store")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	principal := cfg.Principal
	if principal == "" {
		principal = AuthorityPrincipal
	}
	obs := observe.New(observe.Config{
		ConditionalApplySupported: true,
		LockCompatOverride:        cfg.LockCompatOverride,
	})
	var effLookup EffectLookup
	if el, ok := cfg.Store.(EffectLookup); ok {
		effLookup = el
	}
	if cfg.RequireRecordedEffect && effLookup == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			"RequireRecordedEffect enabled but Store does not implement EffectLookup")
	}
	return &Applier{
		store:                 cfg.Store,
		effects:               effLookup,
		observer:              obs,
		clock:                 clk,
		authz:                 cfg.Authorizer,
		principal:             principal,
		faults:                cfg.Faults,
		revocations:           cfg.Revocations,
		onRescan:              cfg.OnRescan,
		requireRecordedEffect: cfg.RequireRecordedEffect,
		expectedEpochFn:       cfg.ExpectedEpochFn,
		lanes:                 make(map[string]*sync.Mutex),
	}, nil
}

// Capabilities reports the verified live capabilities of the pinned Vestigium
// adapter with conditional apply enabled and honest revocation=false reporting.
func (a *Applier) Capabilities(ctx context.Context) (contract.ClaimCapabilities, error) {
	return a.observer.Capabilities(ctx)
}

// Observe performs a strictly read-only explicit-time evaluation of g at at.
func (a *Applier) Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
	return a.observer.Observe(ctx, g, at)
}

// AcquireSchedulerLock acquires the exclusive cross-process `<graph>.recheck.lock`.
func (a *Applier) AcquireSchedulerLock(ctx context.Context, graphPath string) (contract.SchedulerLock, error) {
	return a.observer.AcquireSchedulerLock(ctx, graphPath)
}

func (a *Applier) targetLane(namespace, graphID, claimID string) *sync.Mutex {
	key := namespace + "\x00" + graphID + "\x00" + claimID
	a.lanesMu.Lock()
	defer a.lanesMu.Unlock()
	m := a.lanes[key]
	if m == nil {
		m = &sync.Mutex{}
		a.lanes[key] = m
	}
	return m
}

// VerifyAndApply executes the complete four-step two-store apply protocol:
// Step 1 invokes req.Executor.Verify directly (never trusting a caller-provided
// verified: true flag) and binds the verified receipt to req.RecordedHandle and
// original repair pins; Step 2 computes the predicted postimage on an isolated
// graph copy (with TTL running strictly from verified completion time) and
// commits apply_prepared in SQLite; Step 3 rechecks all preconditions under
// vestigium.Update's writer lock and revises; Step 4 settles SQLite and triggers
// rescan.
func (a *Applier) VerifyAndApply(ctx context.Context, req ApplyRequest) (ApplyResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return ApplyResult{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "verify and apply canceled", err)
		}
	}
	if req.Executor == nil {
		return ApplyResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonProofMissing,
			"VerifyAndApply requires a non-nil Executor to verify evidence (caller-supplied verified flags are insufficient)")
	}
	if err := contract.ValidateHandle(req.RecordedHandle); err != nil {
		return ApplyResult{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonExternalHandleMissing,
			"recorded execution handle required to bind apply receipt", err)
	}
	if req.Pins.Handle != "" && req.Pins.Handle != req.RecordedHandle {
		return ApplyResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("pins handle %q mismatches recorded handle %q", req.Pins.Handle, req.RecordedHandle))
	}
	if req.Observation.Handle != req.RecordedHandle {
		return ApplyResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("observation handle %q mismatches recorded handle %q", req.Observation.Handle, req.RecordedHandle))
	}
	if req.Observation.Status == contract.EffectCancelled {
		return ApplyResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCancelled,
			"late cancelled work cannot be applied")
	}

	pins := req.Pins
	pins.Handle = req.RecordedHandle
	pins.RequiredLevel = contract.VerifyAccepted
	if pins.Namespace == "" {
		pins.Namespace = req.Graph.Namespace
	}
	if pins.PolicyDigest == "" {
		pins.PolicyDigest = req.PolicyDigest
	}
	if pins.InputFingerprint == "" {
		pins.InputFingerprint = req.ExpectedFingerprint
	}
	if req.Binding.Target != "" && pins.TargetID != "" && pins.TargetID != req.Binding.Target {
		return ApplyResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("pins target_id %q mismatches binding target %q", pins.TargetID, req.Binding.Target))
	}
	if req.Binding.Node != "" {
		if pins.EvidenceNode != "" && pins.EvidenceNode != req.Binding.Node {
			return ApplyResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("pins evidence_node %q mismatches binding node %q", pins.EvidenceNode, req.Binding.Node))
		}
		pins.EvidenceNode = req.Binding.Node
	}

	// Step 1: Live verification through the trusted Executor adapter.
	evid, err := req.Executor.Verify(ctx, pins, req.Observation)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := verifyEvidenceMatchesPins(evid, pins, req.RecordedHandle, a.clock.Now().UTC()); err != nil {
		return ApplyResult{}, err
	}

	// Step 2a: Build and validate ApplyIntent on an isolated copy of the graph.
	intent, earlyOutcome, err := a.prepareIntentInternal(ctx, PrepareRequest{
		RepairKey:                  req.RepairKey,
		Attempt:                    req.Attempt,
		Graph:                      req.Graph,
		ClaimID:                    req.ClaimID,
		ExpectedPreimage:           req.ExpectedPreimage,
		ExpectedAncestors:          req.ExpectedAncestors,
		ExpectedFingerprint:        req.ExpectedFingerprint,
		TargetWasExpiredAtDispatch: req.TargetWasExpiredAtDispatch,
		Evidence:                   evid,
		Binding:                    req.Binding,
		BindingDigest:              req.BindingDigest,
		PolicyDigest:               req.PolicyDigest,
		ProposedStatement:          req.ProposedStatement,
		ProposedAuthor:             req.ProposedAuthor,
		ProposedConfidence:         req.ProposedConfidence,
		WriteTime:                  req.WriteTime,
		ProofNotAfter:              pins.NotAfter,
	})
	if err != nil {
		if earlyOutcome != nil {
			return ApplyResult{Evidence: &evid, Outcome: *earlyOutcome}, err
		}
		return ApplyResult{Evidence: &evid}, err
	}
	if earlyOutcome != nil {
		return ApplyResult{Evidence: &evid, Outcome: *earlyOutcome}, nil
	}

	// Steps 2b-4: Durable apply_prepared -> writer-locked Update -> settle & rescan.
	outcome, err := a.Apply(ctx, intent)
	return ApplyResult{
		Intent:   &intent,
		Evidence: &evid,
		Outcome:  outcome,
	}, err
}

// PrepareIntent validates verified evidence, computes TTL strictly from
// verified completion time (rejecting already-elapsed TTLs), and predicts the
// exact ClaimRevision postimage on an isolated copy of the Vestigium graph
// without modifying the persisted file or acquiring SQLite locks across I/O.
func (a *Applier) PrepareIntent(ctx context.Context, req PrepareRequest) (contract.ApplyIntent, error) {
	intent, earlyOutcome, err := a.prepareIntentInternal(ctx, req)
	if err != nil {
		return contract.ApplyIntent{}, err
	}
	if earlyOutcome != nil {
		kind := contract.ErrKindConflict
		if earlyOutcome.Status == contract.ApplyQuarantined {
			kind = contract.ErrKindPermanent
		}
		return contract.ApplyIntent{}, contract.NewError(kind, earlyOutcome.Reason, earlyOutcome.Message)
	}
	return intent, nil
}

func (a *Applier) prepareIntentInternal(ctx context.Context, req PrepareRequest) (contract.ApplyIntent, *contract.ApplyOutcome, error) {
	if err := contract.ValidateKey(req.RepairKey); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if req.Attempt < 1 {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "apply attempt must be >= 1")
	}
	if err := contract.ValidateID(req.Graph.Namespace); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := contract.ValidateID(req.Graph.GraphID); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if req.Graph.Epoch == 0 {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "graph epoch must be >= 1")
	}
	if err := contract.ValidateID(req.ClaimID); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := contract.ValidateDigest(req.BindingDigest); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := contract.ValidateDigest(req.PolicyDigest); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if req.Binding.TTLS <= 0 {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration, "maintenance binding ttl_s must be >= 1")
	}
	if req.Binding.Graph != "" && req.Binding.Graph != req.Graph.GraphID {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("binding graph %q mismatches target graph %q", req.Binding.Graph, req.Graph.GraphID))
	}
	if req.Binding.Claim != "" && req.Binding.Claim != req.ClaimID {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("binding claim %q mismatches target claim %q", req.Binding.Claim, req.ClaimID))
	}
	if req.Binding.Node != "" && req.Evidence.NodeID != req.Binding.Node {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence node_id %q mismatches binding node %q", req.Evidence.NodeID, req.Binding.Node))
	}

	now := a.clock.Now().UTC()
	if err := validateEvidenceGate(req.Evidence, req.Evidence.OutputDigest, req.PolicyDigest, req.ExpectedFingerprint, req.ProofNotAfter, now); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := a.authorizeApply(ctx, req.Graph, req.PolicyDigest); err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := a.validateRecordedEffect(ctx, req.Evidence); err != nil {
		return contract.ApplyIntent{}, nil, err
	}

	// TTL runs strictly from verified completion time, NEVER from a later retry (docs/vestigium.md step 2).
	proposedExpiry := req.Evidence.CompletedAt.UTC().Add(time.Duration(req.Binding.TTLS) * time.Second).UTC()
	if !now.Before(proposedExpiry) {
		out := &contract.ApplyOutcome{
			Status:  contract.ApplySuperseded,
			Reason:  contract.ReasonClaimExpired,
			Message: "TTL from verified completion already elapsed before prepare",
		}
		_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_prepare_expired", string(req.RepairKey), contract.ReasonClaimExpired,
			fmt.Sprintf("graph=%s claim=%s completed_at=%s proposed_expiry=%s", req.Graph.GraphID, req.ClaimID, contract.FormatUTC(req.Evidence.CompletedAt), contract.FormatUTC(proposedExpiry)))
		a.triggerRescan(ctx, req.Graph, *out)
		return contract.ApplyIntent{}, out, nil
	}

	normPre, err := normalizeClaimPin(req.ExpectedPreimage)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if normPre.ID != req.ClaimID {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("expected_preimage.id %q mismatches claim_id %q", normPre.ID, req.ClaimID))
	}
	normAncs, err := normalizeAncestorPins(req.ExpectedAncestors)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	entries := make([]contract.ClaimPinEntry, 0, len(normAncs)+1)
	entries = append(entries, normPre)
	entries = append(entries, normAncs...)
	wantFP, err := contract.SnapshotFingerprint(req.Graph.GraphID, req.Graph.Epoch, req.ClaimID, entries)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if req.ExpectedFingerprint != "" && req.ExpectedFingerprint != wantFP {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("expected_fingerprint %s mismatches computed snapshot fingerprint %s", req.ExpectedFingerprint, wantFP))
	}

	preDig, err := contract.CanonicalDigest(normPre)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	applyKey, err := contract.ApplyKey(req.RepairKey, req.ClaimID, preDig, req.Attempt)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}

	// Validate graph path and load an isolated copy to predict the exact postimage.
	canonicalPath, err := observe.ValidateGraphPath(req.Graph.ResolvedPath)
	if err != nil {
		out := &contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(err),
			Message:  err.Error(),
		}
		return contract.ApplyIntent{}, out, err
	}
	vg, err := vestigium.Load(canonicalPath)
	if err != nil {
		mapped := mapVestigiumError(err, "load graph for postimage prediction")
		out := &contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(mapped),
			Message:  mapped.Error(),
		}
		return contract.ApplyIntent{}, out, mapped
	}
	if vg.Len() == 0 {
		err := contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, "graph file contains zero claims")
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphMissing, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}

	if expectedEpoch, ok := a.expectedEpoch(req.Graph.Namespace, req.Graph.GraphID); ok && expectedEpoch != req.Graph.Epoch {
		err := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %q epoch mismatch: intent=%d active=%d", req.Graph.GraphID, req.Graph.Epoch, expectedEpoch))
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphRollback, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}

	revokedMap, err := a.loadRevoked(ctx, req.Graph)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	prevObs, err := a.store.ListObservations(ctx, req.Graph.Namespace, req.Graph.GraphID, req.Graph.Epoch)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if err := checkGraphRollbackAgainstObservations(req.Graph.GraphID, req.Graph.Epoch, prevObs, vg); err != nil {
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphRollback, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}

	// Verify target & ancestors on the loaded copy BEFORE predicting postimage so
	// we never predict a postimage against moved/mismatched ancestors.
	targetClaim, ok := vg.Get(req.ClaimID)
	if !ok {
		err := contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("target claim %q missing from graph", req.ClaimID))
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphMissing, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}
	if targetClaim.Revision < normPre.Revision {
		err := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("claim %q revision rolled back %d -> %d", req.ClaimID, normPre.Revision, targetClaim.Revision))
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphRollback, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}
	curTargetPin, curAncPins, err := observe.BuildClaimPins(vg, req.ClaimID, now)
	if err != nil {
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonOf(err), Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}
	if reason, revokedID, isRevoked := checkRevokedBranch(req.ClaimID, curAncPins, revokedMap); isRevoked {
		err := contract.NewError(contract.ErrKindDenied, contract.ReasonClaimRevoked,
			fmt.Sprintf("claim %q revoked (%s)", revokedID, reason))
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonClaimRevoked, Message: err.Error()}
		return contract.ApplyIntent{}, out, err
	}
	if err := checkAncestorRollbackOrTamper(vg, normAncs); err != nil {
		out := &contract.ApplyOutcome{ApplyKey: applyKey, Status: contract.ApplyQuarantined, Reason: contract.ReasonGraphRollback, Message: err.Error()}
		_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_quarantined", string(applyKey), contract.ReasonGraphRollback,
			fmt.Sprintf("graph=%s claim=%s stage=prepare_ancestor_rollback", req.Graph.GraphID, req.ClaimID))
		return contract.ApplyIntent{}, out, err
	}

	curTargetDig, err := contract.CanonicalDigest(curTargetPin)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}
	if curTargetDig != preDig {
		if targetClaim.Revision == normPre.Revision {
			qErr := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("target claim %q mutated content at unchanged revision %d", req.ClaimID, targetClaim.Revision))
			out := &contract.ApplyOutcome{
				ApplyKey: applyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphRollback,
				Message:  qErr.Error(),
			}
			_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_quarantined", string(applyKey), contract.ReasonGraphRollback,
				fmt.Sprintf("graph=%s claim=%s stage=prepare_same_rev_mutation", req.Graph.GraphID, req.ClaimID))
			return contract.ApplyIntent{}, out, qErr
		}
		out := &contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "target preimage changed before prepare",
		}
		_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_superseded", string(applyKey), contract.ReasonSuperseded,
			fmt.Sprintf("graph=%s claim=%s stage=prepare_target_changed", req.Graph.GraphID, req.ClaimID))
		a.triggerRescan(ctx, req.Graph, *out)
		return contract.ApplyIntent{}, out, nil
	}
	if !req.TargetWasExpiredAtDispatch && !now.Before(targetClaim.Expiry.UTC()) {
		out := &contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "target crossed expiry mid-flight before prepare",
		}
		_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_superseded", string(applyKey), contract.ReasonSuperseded,
			fmt.Sprintf("graph=%s claim=%s stage=prepare_target_expired", req.Graph.GraphID, req.ClaimID))
		a.triggerRescan(ctx, req.Graph, *out)
		return contract.ApplyIntent{}, out, nil
	}
	if match, msg := ancestorsMatchAndFresh(vg, req.ClaimID, normAncs, curAncPins, now); !match {
		out := &contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  msg,
		}
		_ = a.recordAudit(ctx, req.Graph.Namespace, "apply_superseded", string(applyKey), contract.ReasonSuperseded,
			fmt.Sprintf("graph=%s claim=%s stage=prepare_ancestor_mismatch", req.Graph.GraphID, req.ClaimID))
		a.triggerRescan(ctx, req.Graph, *out)
		return contract.ApplyIntent{}, out, nil
	}

	writeTime := req.WriteTime.UTC()
	if writeTime.IsZero() {
		writeTime = now
	}
	if writeTime.Before(targetClaim.CreatedAt.UTC()) {
		return contract.ApplyIntent{}, nil, contract.NewError(contract.ErrKindConflict, contract.ReasonClockRegression,
			fmt.Sprintf("deterministic write_time %s precedes claim %q created_at %s",
				contract.FormatUTC(writeTime), req.ClaimID, contract.FormatUTC(targetClaim.CreatedAt)))
	}

	// Predict exact postimage on an isolated clone using Vestigium's public Revise API.
	clone := vg.Clone()
	rev := buildClaimRevision(req.ClaimID, req.ProposedStatement, req.Evidence.OutputDigest, req.ProposedAuthor, req.ProposedConfidence, proposedExpiry)
	revRes, err := clone.Revise(rev, writeTime)
	if err != nil {
		return contract.ApplyIntent{}, nil, mapVestigiumError(err, "predict postimage via clone.Revise")
	}
	predPost := observe.ClaimPinEntryFromVestigium(revRes.Claim)
	predPostDig, err := contract.CanonicalDigest(predPost)
	if err != nil {
		return contract.ApplyIntent{}, nil, err
	}

	ref := req.Graph
	ref.ResolvedPath = canonicalPath
	return contract.ApplyIntent{
		ApplyKey:                   applyKey,
		RepairKey:                  req.RepairKey,
		Graph:                      ref,
		ClaimID:                    req.ClaimID,
		ExpectedPreimage:           normPre,
		ExpectedAncestors:          normAncs,
		ExpectedFingerprint:        wantFP,
		TargetWasExpiredAtDispatch: req.TargetWasExpiredAtDispatch,
		ProposedStatement:          cloneStringPtr(req.ProposedStatement),
		ProposedEvidenceSHA256:     req.Evidence.OutputDigest,
		ProposedAuthor:             req.ProposedAuthor,
		ProposedConfidence:         cloneFloatPtr(req.ProposedConfidence),
		ProposedExpiry:             proposedExpiry,
		WriteTime:                  writeTime,
		PredictedPostimage:         predPost,
		PredictedPostimageDigest:   predPostDig,
		Evidence:                   req.Evidence,
		BindingDigest:              req.BindingDigest,
		PolicyDigest:               req.PolicyDigest,
	}, nil, nil
}

// Apply executes Steps 1–4 of the two-store conditional apply protocol for a
// prepared ApplyIntent, implementing contract.ClaimStore.Apply.
func (a *Applier) Apply(ctx context.Context, intent contract.ApplyIntent) (contract.ApplyOutcome, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return contract.ApplyOutcome{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "apply canceled", err)
		}
	}
	normIntent, preDig, err := a.validateApplyIntent(ctx, intent)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}

	// Step 2: Serialize apply, cancellation, and binding retirement per target.
	lane := a.targetLane(normIntent.Graph.Namespace, normIntent.Graph.GraphID, normIntent.ClaimID)
	lane.Lock()
	defer lane.Unlock()

	now := a.clock.Now().UTC()

	// Check if this exact ApplyKey already settled previously (idempotent replay).
	if prev, ok, err := a.loadSettledOutcome(ctx, normIntent.ApplyKey); err != nil {
		return contract.ApplyOutcome{}, err
	} else if ok {
		if prev.Status == contract.ApplyQuarantined {
			return prev, contract.NewError(contract.ErrKindPermanent, prev.Reason, prev.Message)
		}
		return prev, nil
	}

	// Check quarantine state for this target (requires explicit operator resolution).
	if qm, quarantined, err := a.isTargetQuarantined(ctx, normIntent.Graph.Namespace, normIntent.Graph.GraphID, normIntent.ClaimID); err != nil {
		return contract.ApplyOutcome{}, err
	} else if quarantined {
		qReason := qm.Reason
		if qReason == "" {
			qReason = contract.ReasonApplyQuarantined
		}
		out := contract.ApplyOutcome{
			ApplyKey: normIntent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   qReason,
			Message:  fmt.Sprintf("target %s/%s/%s is quarantined awaiting operator resolution", normIntent.Graph.Namespace, normIntent.Graph.GraphID, normIntent.ClaimID),
		}
		return out, contract.NewError(contract.ErrKindPermanent, qReason, out.Message)
	}

	// Ensure no OTHER unresolved intent blocks this target ("resolve the intent
	// before another binding can write", docs/vestigium.md step 2).
	unresolved, err := a.store.ListUnresolvedApplyIntents(ctx, normIntent.Graph.Namespace, normIntent.Graph.GraphID)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	var existingSame *store.ApplyIntentRow
	for i := range unresolved {
		row := unresolved[i]
		if row.ClaimID != normIntent.ClaimID {
			continue
		}
		if row.ApplyKey == normIntent.ApplyKey {
			cp := row
			existingSame = &cp
			continue
		}
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("unresolved apply intent %s (%s) for claim %q must be resolved before another apply or binding can write",
				row.ApplyKey, row.Status, normIntent.ClaimID))
	}

	if existingSame != nil {
		if existingSame.Status == contract.ApplyUnknown {
			out := contract.ApplyOutcome{
				ApplyKey: existingSame.ApplyKey,
				Status:   contract.ApplyUnknown,
				Reason:   contract.ReasonApplyUnknown,
				Message:  "apply intent is in apply_unknown awaiting operator review",
			}
			if existingSame.Outcome != nil {
				out = *existingSame.Outcome
			}
			return out, nil
		}
		// Existing unresolved apply_prepared intent: reconcile via recovery table
		// so an already-committed postimage never increments revision twice.
		rec, rerr := a.recoverIntentLocked(ctx, *existingSame, normIntent.Graph, RecoveryOptions{Now: now})
		if rerr == nil && rec.Outcome.Status == contract.ApplyQuarantined {
			return rec.Outcome, contract.NewError(contract.ErrKindPermanent, rec.Outcome.Reason, rec.Outcome.Message)
		}
		return rec.Outcome, rerr
	}

	// Pre-prepare cancellation / binding-retirement checks (BEFORE apply_prepared).
	if cancelled, cReason, err := a.isRepairCancelled(ctx, normIntent.RepairKey); err != nil {
		return contract.ApplyOutcome{}, err
	} else if cancelled {
		if cReason == "" {
			cReason = contract.ReasonCancelled
		}
		out := contract.ApplyOutcome{
			ApplyKey: normIntent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   cReason,
			Message:  "repair cancelled before apply_prepared commit",
		}
		_ = a.recordAudit(ctx, normIntent.Graph.Namespace, "apply_cancelled_before_prepare", string(normIntent.ApplyKey), cReason,
			fmt.Sprintf("graph=%s claim=%s repair=%s", normIntent.Graph.GraphID, normIntent.ClaimID, normIntent.RepairKey))
		a.triggerRescan(ctx, normIntent.Graph, out)
		return out, nil
	}

	if retired, err := a.isBindingRetired(ctx, normIntent.Graph.Namespace, normIntent.Graph.GraphID, normIntent.ClaimID, normIntent.BindingDigest); err != nil {
		return contract.ApplyOutcome{}, err
	} else if retired {
		out := contract.ApplyOutcome{
			ApplyKey: normIntent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonAliasChanged,
			Message:  "binding retired before apply_prepared commit",
		}
		_ = a.recordAudit(ctx, normIntent.Graph.Namespace, "apply_retired_binding", string(normIntent.ApplyKey), contract.ReasonAliasChanged,
			fmt.Sprintf("graph=%s claim=%s binding=%s", normIntent.Graph.GraphID, normIntent.ClaimID, normIntent.BindingDigest))
		a.triggerRescan(ctx, normIntent.Graph, out)
		return out, nil
	}

	// Reject already-elapsed TTL before committing apply_prepared.
	if !now.Before(normIntent.ProposedExpiry.UTC()) {
		out := contract.ApplyOutcome{
			ApplyKey: normIntent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonClaimExpired,
			Message:  "proposed expiry from verified completion already elapsed before apply",
		}
		_ = a.recordAudit(ctx, normIntent.Graph.Namespace, "apply_ttl_elapsed", string(normIntent.ApplyKey), contract.ReasonClaimExpired,
			fmt.Sprintf("graph=%s claim=%s proposed_expiry=%s", normIntent.Graph.GraphID, normIntent.ClaimID, contract.FormatUTC(normIntent.ProposedExpiry)))
		a.triggerRescan(ctx, normIntent.Graph, out)
		return out, nil
	}

	// Step 2 commit: Write durable apply_prepared intent in SQLite.
	// The SQLite transaction finishes and releases BEFORE Step 3 graph I/O!
	inserted, err := a.store.PrepareApplyIntent(ctx, normIntent, now)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	if !inserted {
		// Row existed in a terminal state without runtime_state cache; never re-apply.
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindConflict, contract.ReasonDuplicateEvent,
			fmt.Sprintf("apply intent %s already settled", normIntent.ApplyKey))
	}

	return a.executePreparedIntentLocked(ctx, normIntent, preDig, false, time.Time{})
}

// CancelTarget serializes cancellation against apply on the per-target lane.
// Before apply_prepared is committed, cancellation prevents the repair from
// preparing/applying. Once apply_prepared is committed, cancellation is
// recorded as too late to retract that mutation (ReasonApplyTooLateCancel).
func (a *Applier) CancelTarget(ctx context.Context, ref contract.GraphRef, claimID string, repairKey contract.Key, reason contract.ReasonCode) (CancelTargetResult, error) {
	if err := contract.ValidateID(ref.Namespace); err != nil {
		return CancelTargetResult{}, err
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return CancelTargetResult{}, err
	}
	if err := contract.ValidateID(claimID); err != nil {
		return CancelTargetResult{}, err
	}
	if err := contract.ValidateKey(repairKey); err != nil {
		return CancelTargetResult{}, err
	}
	if reason == "" {
		reason = contract.ReasonCancelled
	}

	lane := a.targetLane(ref.Namespace, ref.GraphID, claimID)
	lane.Lock()
	defer lane.Unlock()

	unresolved, err := a.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
	if err != nil {
		return CancelTargetResult{}, err
	}
	for _, row := range unresolved {
		if row.ClaimID == claimID && row.RepairKey == repairKey {
			_ = a.recordAudit(ctx, ref.Namespace, "apply_cancel_too_late", string(row.ApplyKey), contract.ReasonApplyTooLateCancel,
				fmt.Sprintf("graph=%s claim=%s repair=%s status=%s", ref.GraphID, claimID, repairKey, row.Status))
			return CancelTargetResult{
				Cancelled: false,
				TooLate:   true,
				ApplyKey:  row.ApplyKey,
				Reason:    contract.ReasonApplyTooLateCancel,
			}, nil
		}
	}
	if appliedKey, applied, err := a.appliedRepairKey(ctx, repairKey); err != nil {
		return CancelTargetResult{}, err
	} else if applied {
		_ = a.recordAudit(ctx, ref.Namespace, "apply_cancel_too_late", string(appliedKey), contract.ReasonApplyTooLateCancel,
			fmt.Sprintf("graph=%s claim=%s repair=%s status=applied", ref.GraphID, claimID, repairKey))
		return CancelTargetResult{
			Cancelled: false,
			TooLate:   true,
			ApplyKey:  appliedKey,
			Reason:    contract.ReasonApplyTooLateCancel,
		}, nil
	}

	now := a.clock.Now().UTC()
	if err := a.store.SetRuntimeState(ctx, cancelStateKey(repairKey), string(reason), now); err != nil {
		return CancelTargetResult{}, err
	}
	_ = a.recordAudit(ctx, ref.Namespace, "apply_target_cancelled", string(repairKey), reason,
		fmt.Sprintf("graph=%s claim=%s", ref.GraphID, claimID))
	return CancelTargetResult{
		Cancelled: true,
		TooLate:   false,
		Reason:    reason,
	}, nil
}

// RetireBinding serializes binding retirement against apply on the per-target
// lane. If an unresolved apply_prepared or apply_unknown intent exists for this
// claim, retirement is rejected with ErrKindConflict / ReasonVersionConflict
// until the unresolved intent is resolved (docs/vestigium.md step 2).
func (a *Applier) RetireBinding(ctx context.Context, ref contract.GraphRef, claimID string, bindingDigest contract.Digest, reason contract.ReasonCode) error {
	if err := contract.ValidateID(ref.Namespace); err != nil {
		return err
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return err
	}
	if err := contract.ValidateID(claimID); err != nil {
		return err
	}
	if err := contract.ValidateDigest(bindingDigest); err != nil {
		return err
	}
	if reason == "" {
		reason = contract.ReasonAliasChanged
	}

	lane := a.targetLane(ref.Namespace, ref.GraphID, claimID)
	lane.Lock()
	defer lane.Unlock()

	unresolved, err := a.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
	if err != nil {
		return err
	}
	for _, row := range unresolved {
		if row.ClaimID == claimID {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
				fmt.Sprintf("cannot retire binding for claim %q while apply intent %s (%s) is unresolved", claimID, row.ApplyKey, row.Status))
		}
	}

	now := a.clock.Now().UTC()
	if err := a.store.SetRuntimeState(ctx, retiredBindingStateKey(ref.Namespace, ref.GraphID, claimID, bindingDigest), string(reason), now); err != nil {
		return err
	}
	_ = a.recordAudit(ctx, ref.Namespace, "apply_binding_retired", string(bindingDigest), reason,
		fmt.Sprintf("graph=%s claim=%s", ref.GraphID, claimID))
	return nil
}

// ResolveIntent allows an authorized operator to explicitly resolve an
// apply_unknown or quarantined intent and clear target quarantine so future
// repairs may proceed (docs/vestigium.md recovery table).
func (a *Applier) ResolveIntent(ctx context.Context, ref contract.GraphRef, claimID string, req OperatorResolveRequest) (contract.ApplyOutcome, error) {
	if err := contract.ValidateID(ref.Namespace); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if err := contract.ValidateID(claimID); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if err := contract.ValidateKey(req.ApplyKey); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if strings.TrimSpace(req.Operator) == "" || strings.TrimSpace(req.Justification) == "" {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnauthorized,
			"operator resolution requires non-empty operator identity and justification")
	}
	if req.TargetStatus != contract.ApplyObsolete && req.TargetStatus != contract.ApplyPostimageObserved {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
			fmt.Sprintf("operator resolution status %q must be obsolete or postimage_observed (never free-form applied)", req.TargetStatus))
	}
	if a.authz != nil {
		if err := a.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:  req.Operator,
			Capability: contract.CapAdminister,
			Namespace:  ref.Namespace,
			GraphID:    ref.GraphID,
		}); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	lane := a.targetLane(ref.Namespace, ref.GraphID, claimID)
	lane.Lock()
	defer lane.Unlock()

	unresolved, err := a.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	var targetRow *store.ApplyIntentRow
	for i := range unresolved {
		if unresolved[i].ApplyKey == req.ApplyKey && unresolved[i].ClaimID == claimID {
			cp := unresolved[i]
			targetRow = &cp
			break
		}
	}
	var repairKey contract.Key
	if targetRow != nil {
		repairKey = targetRow.RepairKey
	} else {
		// Permit clearing a quarantine marker ONLY for the exact quarantined ApplyKey
		// recorded on this target claim (never an unrelated or already-applied key).
		qm, quarantined, qerr := a.isTargetQuarantined(ctx, ref.Namespace, ref.GraphID, claimID)
		if qerr != nil {
			return contract.ApplyOutcome{}, qerr
		}
		if !quarantined || qm.ApplyKey != req.ApplyKey {
			return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
				fmt.Sprintf("unresolved or quarantined apply intent %s not found for claim %q", req.ApplyKey, claimID))
		}
		repairKey = qm.RepairKey
	}

	now := a.clock.Now().UTC()
	out := contract.ApplyOutcome{
		ApplyKey:  req.ApplyKey,
		Status:    req.TargetStatus,
		Reason:    contract.ReasonOperatorResolution,
		AppliedAt: now,
		Message:   fmt.Sprintf("resolved by %s: %s", req.Operator, req.Justification),
	}
	if req.TargetStatus == contract.ApplyPostimageObserved && repairKey != "" {
		if err := a.store.SetRuntimeState(ctx, repairAppliedStateKey(repairKey), string(req.ApplyKey), now); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}
	if err := a.store.UpdateApplyIntent(ctx, req.ApplyKey, out, now); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if err := a.saveSettledOutcome(ctx, req.ApplyKey, out, now); err != nil {
		return contract.ApplyOutcome{}, err
	}
	// Clear target quarantine marker on explicit operator resolution.
	if err := a.store.SetRuntimeState(ctx, quarantineStateKey(ref.Namespace, ref.GraphID, claimID), "", now); err != nil {
		return contract.ApplyOutcome{}, err
	}
	_ = a.recordAudit(ctx, ref.Namespace, "apply_operator_resolved", string(req.ApplyKey), contract.ReasonOperatorResolution,
		fmt.Sprintf("operator=%s graph=%s claim=%s status=%s receipt=%s", req.Operator, ref.GraphID, claimID, req.TargetStatus, req.ReceiptRef))
	a.triggerRescan(ctx, ref, out)
	return out, nil
}

func (a *Applier) validateApplyIntent(ctx context.Context, intent contract.ApplyIntent) (contract.ApplyIntent, contract.Digest, error) {
	if err := contract.ValidateKey(intent.ApplyKey); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := contract.ValidateKey(intent.RepairKey); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := contract.ValidateID(intent.Graph.Namespace); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := contract.ValidateID(intent.Graph.GraphID); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if intent.Graph.Epoch == 0 {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "apply intent graph epoch must be >= 1")
	}
	if err := contract.ValidateID(intent.ClaimID); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := contract.ValidateDigest(intent.ProposedEvidenceSHA256); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if intent.WriteTime.IsZero() {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "apply intent requires non-zero write_time")
	}
	if intent.ProposedExpiry.IsZero() {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "apply intent requires non-zero proposed_expiry")
	}
	if err := contract.ValidateDigest(intent.BindingDigest); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := contract.ValidateDigest(intent.PolicyDigest); err != nil {
		return contract.ApplyIntent{}, "", err
	}

	normPre, err := normalizeClaimPin(intent.ExpectedPreimage)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if normPre.ID != intent.ClaimID {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("expected_preimage.id %q mismatches claim_id %q", normPre.ID, intent.ClaimID))
	}
	normAncs, err := normalizeAncestorPins(intent.ExpectedAncestors)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}
	entries := make([]contract.ClaimPinEntry, 0, len(normAncs)+1)
	entries = append(entries, normPre)
	entries = append(entries, normAncs...)
	wantFP, err := contract.SnapshotFingerprint(intent.Graph.GraphID, intent.Graph.Epoch, intent.ClaimID, entries)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if intent.ExpectedFingerprint != "" && intent.ExpectedFingerprint != wantFP {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			fmt.Sprintf("expected_fingerprint %s mismatches computed %s", intent.ExpectedFingerprint, wantFP))
	}

	normPost, err := normalizeClaimPin(intent.PredictedPostimage)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if normPost.ID != intent.ClaimID || normPost.Revision != normPre.Revision+1 {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonCorruptState,
			fmt.Sprintf("predicted_postimage (%s rev %d) inconsistent with preimage (%s rev %d)", normPost.ID, normPost.Revision, normPre.ID, normPre.Revision))
	}
	if normPost.EvidenceSHA256 != string(intent.ProposedEvidenceSHA256) {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			"predicted_postimage.evidence_sha256 mismatches proposed_evidence_sha256")
	}
	if normPost.ExpiryUTC != contract.FormatUTC(intent.ProposedExpiry.UTC()) {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			"predicted_postimage.expiry_utc mismatches proposed_expiry")
	}
	if !slices.Equal(normPost.Dependencies, normPre.Dependencies) {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonCorruptState,
			"predicted_postimage must preserve target claim dependencies")
	}
	postDig, err := contract.CanonicalDigest(normPost)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if intent.PredictedPostimageDigest != "" && intent.PredictedPostimageDigest != postDig {
		return contract.ApplyIntent{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonCorruptState,
			fmt.Sprintf("predicted_postimage_digest %s mismatches canonical %s", intent.PredictedPostimageDigest, postDig))
	}

	now := a.clock.Now().UTC()
	if err := validateEvidenceGate(intent.Evidence, intent.ProposedEvidenceSHA256, intent.PolicyDigest, wantFP, time.Time{}, now); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := a.authorizeApply(ctx, intent.Graph, intent.PolicyDigest); err != nil {
		return contract.ApplyIntent{}, "", err
	}
	if err := a.validateRecordedEffect(ctx, intent.Evidence); err != nil {
		return contract.ApplyIntent{}, "", err
	}

	preDig, err := contract.CanonicalDigest(normPre)
	if err != nil {
		return contract.ApplyIntent{}, "", err
	}

	norm := intent
	norm.ExpectedPreimage = normPre
	norm.ExpectedAncestors = normAncs
	norm.ExpectedFingerprint = wantFP
	norm.PredictedPostimage = normPost
	norm.PredictedPostimageDigest = postDig
	norm.WriteTime = intent.WriteTime.UTC()
	norm.ProposedExpiry = intent.ProposedExpiry.UTC()
	return norm, preDig, nil
}

func verifyEvidenceMatchesPins(evid contract.Evidence, pins contract.Pins, recordedHandle contract.Handle, now time.Time) error {
	if err := validateEvidenceGate(evid, evid.OutputDigest, pins.PolicyDigest, pins.InputFingerprint, pins.NotAfter, now); err != nil {
		return err
	}
	if evid.Handle != recordedHandle {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("verified evidence handle %q mismatches recorded handle %q", evid.Handle, recordedHandle))
	}
	if pins.EffectKey != "" && evid.EffectKey != pins.EffectKey {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("verified evidence effect_key %q mismatches pins %q", evid.EffectKey, pins.EffectKey))
	}
	if pins.RunKey != "" && evid.RunKey != pins.RunKey {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("verified evidence run_key %q mismatches pins %q", evid.RunKey, pins.RunKey))
	}
	if pins.EvidenceNode != "" && evid.NodeID != pins.EvidenceNode {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("verified evidence node_id %q mismatches required evidence_node %q", evid.NodeID, pins.EvidenceNode))
	}
	return nil
}

func validateEvidenceGate(evid contract.Evidence, expectedOutput, expectedPolicy, expectedFP contract.Digest, notAfter, now time.Time) error {
	if !evid.Verified {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing,
			"apply requires cryptographically verified evidence")
	}
	if evid.Level != contract.VerifyAccepted {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow,
			fmt.Sprintf("apply requires verify_level=%q, got %q", contract.VerifyAccepted, evid.Level))
	}
	if strings.TrimSpace(evid.ReceiptRef) == "" || !utf8.ValidString(evid.ReceiptRef) || hasControlChars(evid.ReceiptRef) {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing,
			"apply evidence requires valid non-empty receipt_ref")
	}
	if strings.TrimSpace(evid.PolicyVersion) == "" {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing,
			"apply evidence requires non-empty policy_version")
	}
	if err := contract.ValidateHandle(evid.Handle); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonExternalHandleMissing, "invalid evidence handle", err)
	}
	if err := contract.ValidateKey(evid.EffectKey); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "invalid evidence effect_key", err)
	}
	if err := contract.ValidateKey(evid.RunKey); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "invalid evidence run_key", err)
	}
	if err := contract.ValidateDigest(evid.OutputDigest); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid evidence output_digest", err)
	}
	if expectedOutput != "" && evid.OutputDigest != expectedOutput {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence output_digest %s mismatches proposed %s", evid.OutputDigest, expectedOutput))
	}
	if err := contract.ValidateDigest(evid.PolicyDigest); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid evidence policy_digest", err)
	}
	if expectedPolicy != "" && evid.PolicyDigest != expectedPolicy {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence policy_digest %s mismatches expected %s", evid.PolicyDigest, expectedPolicy))
	}
	if expectedFP != "" && evid.InputFingerprint != expectedFP {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence input_fingerprint %s mismatches expected %s", evid.InputFingerprint, expectedFP))
	}
	if evid.CompletedAt.IsZero() {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"apply evidence requires non-zero completed_at timestamp")
	}
	if evid.VerifiedAt.IsZero() {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"apply evidence requires non-zero verified_at timestamp")
	}
	if !notAfter.IsZero() {
		na := notAfter.UTC()
		if evid.CompletedAt.UTC().After(na) || (!now.IsZero() && now.UTC().After(na)) {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofExpired,
				"verified evidence exceeded freshness window")
		}
	}
	return nil
}

func (a *Applier) authorizeApply(ctx context.Context, ref contract.GraphRef, policyDigest contract.Digest) error {
	if a.authz == nil {
		return nil
	}
	return a.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    a.principal,
		Capability:   contract.CapMutateClaim,
		Namespace:    ref.Namespace,
		GraphID:      ref.GraphID,
		PolicyDigest: policyDigest,
	})
}

func (a *Applier) validateRecordedEffect(ctx context.Context, evid contract.Evidence) error {
	if a.effects == nil {
		return nil
	}
	rec, found, err := a.effects.GetEffect(ctx, evid.EffectKey)
	if err != nil {
		return err
	}
	if !found {
		if a.requireRecordedEffect {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonExternalHandleMissing,
				fmt.Sprintf("unrecognized effect_key %s (no durable effect record)", evid.EffectKey))
		}
		return nil
	}
	if rec.CancelReq || rec.Status == contract.EffectCancelled {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCancelled,
			fmt.Sprintf("effect %s was cancelled; refusing late apply", evid.EffectKey))
	}
	if rec.Status == contract.EffectPending || rec.Status == contract.EffectSending || rec.Status == contract.EffectUnknown ||
		rec.Status == contract.EffectFailed || rec.Status == contract.EffectRejected || rec.Status == contract.EffectSuperseded {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("effect %s is in non-applicable status %q", evid.EffectKey, rec.Status))
	}
	if rec.Handle == "" || rec.Handle != evid.Handle {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence handle %q mismatches recorded effect handle %q", evid.Handle, rec.Handle))
	}
	if rec.RunKey != "" && rec.RunKey != evid.RunKey {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence run_key %q mismatches recorded effect run_key %q", evid.RunKey, rec.RunKey))
	}
	if rec.OutputDigest != "" && rec.OutputDigest != evid.OutputDigest {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence output_digest %s mismatches recorded effect digest %s", evid.OutputDigest, rec.OutputDigest))
	}
	if rec.ReceiptRef != "" && rec.ReceiptRef != evid.ReceiptRef {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("evidence receipt_ref %q mismatches recorded effect receipt_ref %q", evid.ReceiptRef, rec.ReceiptRef))
	}
	return nil
}

func (a *Applier) expectedEpoch(namespace, graphID string) (uint64, bool) {
	if a.expectedEpochFn == nil {
		return 0, false
	}
	return a.expectedEpochFn(namespace, graphID)
}

func (a *Applier) loadRevoked(ctx context.Context, ref contract.GraphRef) (map[string]string, error) {
	if a.revocations == nil {
		return nil, nil
	}
	return a.revocations.RevokedClaims(ctx, ref)
}

func (a *Applier) recordAudit(ctx context.Context, namespace, action, subjectKey string, reason contract.ReasonCode, detail string) error {
	return a.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  namespace,
		Principal:  a.principal,
		Action:     action,
		SubjectKey: subjectKey,
		Reason:     reason,
		Detail:     detail,
		RecordedAt: a.clock.Now().UTC(),
	})
}

func (a *Applier) triggerRescan(ctx context.Context, ref contract.GraphRef, outcome contract.ApplyOutcome) {
	if a.onRescan != nil {
		a.onRescan(ctx, ref, outcome)
	}
}

func (a *Applier) loadSettledOutcome(ctx context.Context, applyKey contract.Key) (contract.ApplyOutcome, bool, error) {
	raw, ok, err := a.store.GetRuntimeState(ctx, outcomeStateKey(applyKey))
	if err != nil || !ok || raw == "" {
		return contract.ApplyOutcome{}, false, err
	}
	var out contract.ApplyOutcome
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return contract.ApplyOutcome{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode cached apply outcome", err)
	}
	return out, true, nil
}

func (a *Applier) saveSettledOutcome(ctx context.Context, applyKey contract.Key, out contract.ApplyOutcome, now time.Time) error {
	b, err := json.Marshal(out)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal settled apply outcome", err)
	}
	return a.store.SetRuntimeState(ctx, outcomeStateKey(applyKey), string(b), now)
}

func (a *Applier) isRepairCancelled(ctx context.Context, repairKey contract.Key) (bool, contract.ReasonCode, error) {
	v, ok, err := a.store.GetRuntimeState(ctx, cancelStateKey(repairKey))
	if err != nil || !ok || v == "" {
		return false, "", err
	}
	return true, contract.ReasonCode(v), nil
}

func (a *Applier) isBindingRetired(ctx context.Context, namespace, graphID, claimID string, bindingDigest contract.Digest) (bool, error) {
	v, ok, err := a.store.GetRuntimeState(ctx, retiredBindingStateKey(namespace, graphID, claimID, bindingDigest))
	if err != nil || !ok || v == "" {
		return false, err
	}
	return true, nil
}

type quarantineMarker struct {
	ApplyKey  contract.Key        `json:"apply_key"`
	RepairKey contract.Key        `json:"repair_key,omitempty"`
	Reason    contract.ReasonCode `json:"reason"`
}

func (a *Applier) appliedRepairKey(ctx context.Context, repairKey contract.Key) (contract.Key, bool, error) {
	v, ok, err := a.store.GetRuntimeState(ctx, repairAppliedStateKey(repairKey))
	if err != nil || !ok || v == "" {
		return "", false, err
	}
	return contract.Key(v), true, nil
}

func (a *Applier) isTargetQuarantined(ctx context.Context, namespace, graphID, claimID string) (quarantineMarker, bool, error) {
	v, ok, err := a.store.GetRuntimeState(ctx, quarantineStateKey(namespace, graphID, claimID))
	if err != nil || !ok || v == "" {
		return quarantineMarker{}, false, err
	}
	var qm quarantineMarker
	if err := json.Unmarshal([]byte(v), &qm); err != nil {
		// Backwards-compatible fallback for plain-string reason markers.
		return quarantineMarker{Reason: contract.ReasonCode(v)}, true, nil
	}
	return qm, true, nil
}

func (a *Applier) saveTargetQuarantine(ctx context.Context, namespace, graphID, claimID string, qm quarantineMarker, now time.Time) error {
	b, err := json.Marshal(qm)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal quarantine marker", err)
	}
	return a.store.SetRuntimeState(ctx, quarantineStateKey(namespace, graphID, claimID), string(b), now)
}

func outcomeStateKey(applyKey contract.Key) string {
	return runtimeKeyOutcomePrefix + string(applyKey)
}

func cancelStateKey(repairKey contract.Key) string {
	return runtimeKeyCancelPrefix + string(repairKey)
}

func repairAppliedStateKey(repairKey contract.Key) string {
	return runtimeKeyRepairAppliedPrefix + string(repairKey)
}

func retiredBindingStateKey(namespace, graphID, claimID string, bindingDigest contract.Digest) string {
	return runtimeKeyRetiredPrefix + namespace + ":" + graphID + ":" + claimID + ":" + string(bindingDigest)
}

func quarantineStateKey(namespace, graphID, claimID string) string {
	return runtimeKeyQuarantinePrefix + namespace + ":" + graphID + ":" + claimID
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func buildClaimRevision(claimID string, statement *string, evidenceSHA contract.Digest, author string, confidence *float64, expiry time.Time) vestigium.ClaimRevision {
	evStr := string(evidenceSHA)
	expUTC := expiry.UTC()
	rev := vestigium.ClaimRevision{
		ID:             claimID,
		Statement:      cloneStringPtr(statement),
		EvidenceSHA256: &evStr,
		Dependencies:   nil, // ALWAYS nil: preserve claim identity and dependencies (docs/vestigium.md step 3)
		Confidence:     cloneFloatPtr(confidence),
		Expiry:         &expUTC,
	}
	if author != "" {
		a := author
		rev.Author = &a
	}
	return rev
}

func mapVestigiumError(err error, op string) error {
	if err == nil {
		return nil
	}
	var ce *contract.Error
	if errors.As(err, &ce) {
		return err
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphMissing, op, err)
	case errors.Is(err, vestigium.ErrInvalidTime):
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, op, err)
	case errors.Is(err, vestigium.ErrClaimNotFound), errors.Is(err, vestigium.ErrMissingReference):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphMissing, op, err)
	case errors.Is(err, vestigium.ErrCycle), errors.Is(err, vestigium.ErrUnsupportedSchema), errors.Is(err, vestigium.ErrCorruptGraph):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, op, err)
	case errors.Is(err, vestigium.ErrInvalidInput):
		if strings.Contains(strings.ToLower(err.Error()), "symlink") {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, op, err)
		}
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, op, err)
	default:
		return contract.WrapError(contract.ErrKindUnknown, contract.ReasonApplyUnknown, op, err)
	}
}

package guards

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Compile-time check that *Evaluator implements contract.GuardPort.
var _ contract.GuardPort = (*Evaluator)(nil)

// Evaluator implements contract.GuardPort and read-only output fencing over a
// single authoritative Vestigium snapshot per evaluation.
type Evaluator struct {
	observer             ClaimObserver
	graphs               GraphResolver
	repairs              RepairCoordinator
	store                StateStore
	scheduler            WaitTimerScheduler
	capabilities         CapabilityProvider
	authz                contract.Authorizer
	clock                contract.Clock
	principal            string
	policyDigest         contract.Digest
	defaultWaitDeadlineS int64
	maxWaitDeadlineS     int64

	waitMu          sync.Mutex
	waitDeadlines   map[string]time.Time
	waitGenerations map[string]uint64
}

// New constructs a fail-closed freshness guard Evaluator.
func New(cfg Config) (*Evaluator, error) {
	if cfg.Observer == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "guards evaluator requires non-nil Observer")
	}
	if cfg.Graphs == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "guards evaluator requires non-nil GraphResolver")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	principal := cfg.Principal
	if principal == "" {
		principal = AuthorityPrincipal
	}
	maxWait := cfg.MaxWaitDeadlineS
	if maxWait <= 0 {
		maxWait = DefaultMaxWaitDeadlineS
	}
	defWait := cfg.DefaultWaitDeadlineS
	if defWait <= 0 {
		defWait = DefaultWaitDeadlineS
	}
	if defWait > maxWait {
		defWait = maxWait
	}
	return &Evaluator{
		observer:             cfg.Observer,
		graphs:               cfg.Graphs,
		repairs:              cfg.Repairs,
		store:                cfg.Store,
		scheduler:            cfg.Scheduler,
		capabilities:         cfg.Capabilities,
		authz:                cfg.Authorizer,
		clock:                clk,
		principal:            principal,
		policyDigest:         cfg.PolicyDigest,
		defaultWaitDeadlineS: defWait,
		maxWaitDeadlineS:     maxWait,
		waitDeadlines:        make(map[string]time.Time),
		waitGenerations:      make(map[string]uint64),
	}, nil
}

// ValidateStepGuard checks static activation-time guard invariants: valid
// GuardSpec fields, capped wait deadline, no obvious direct self-wait on a
// claim produced by the same guarded step, and destination commit precondition
// enforcement for irreversible targets (docs/vestigium.md).
func ValidateStepGuard(step contract.StepSpec, target contract.TargetSpec, bindings map[string]contract.MaintenanceSpec, caps *contract.ExecutorCapabilities, maxWaitDeadlineS int64) error {
	if step.RequiresFresh == nil {
		return nil
	}
	g := *step.RequiresFresh
	if err := validateGuardSpec(g); err != nil {
		return err
	}
	if maxWaitDeadlineS > 0 && g.WaitDeadlineS > maxWaitDeadlineS {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration,
			fmt.Sprintf("step %q wait_deadline_s %d exceeds cap %d", step.ID, g.WaitDeadlineS, maxWaitDeadlineS))
	}
	// Reject obvious self-wait: step cannot wait on a claim maintained by its own target.
	targetID := target.ID
	if targetID == "" {
		targetID = step.Target
	}
	for _, cid := range g.Claims {
		if b, ok := bindings[cid]; ok && (b.Graph == "" || b.Graph == g.Graph) && b.Target == targetID && targetID != "" {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonSelfWait,
				fmt.Sprintf("step %q target %q cannot auto-wait on claim %q produced by the same target", step.ID, targetID, cid))
		}
	}
	if target.EffectMode != "" && !target.EffectMode.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("target %q has invalid effect_mode %q", targetID, target.EffectMode))
	}
	if target.Verify != "" && !target.Verify.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("target %q has invalid verify level %q", targetID, target.Verify))
	}
	// Irreversible targets MUST prove destination commit precondition support.
	if target.EffectMode == contract.EffectModeIrreversible || target.RequiresPrecondition {
		if caps == nil || !caps.SupportsPrecondition {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
				fmt.Sprintf("irreversible target %q requires destination commit precondition unsupported by executor", targetID))
		}
	}
	if caps != nil && target.Verify != "" && !caps.SupportsVerifyLevel(target.Verify) {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("target %q requires verify=%q unsupported by adapter %q", targetID, target.Verify, caps.Adapter))
	}
	return nil
}

// EvaluateGuard implements contract.GuardPort. It evaluates all claims in
// req.Guard.Claims and their full transitive provenance on a single current
// Vestigium snapshot at req.At (both at GuardStageEligible and immediately
// before dispatch at GuardStagePreDispatch).
func (e *Evaluator) EvaluateGuard(ctx context.Context, req contract.GuardRequest) (contract.GuardEvaluation, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return contract.GuardEvaluation{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "evaluate guard canceled", err)
		}
	}
	if err := validateGuardRequest(req); err != nil {
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardBlocked,
			Reason:      contract.ReasonOf(err),
			GraphID:     req.Guard.Graph,
			EvaluatedAt: req.At.UTC(),
		}, err
	}

	atUTC := req.At.UTC()
	claims := normalizeClaimList(req.Guard.Claims)

	// 1. Check live CapReadEvidence authorization if an Authorizer is configured.
	if e.authz != nil {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    e.principal,
			Capability:   contract.CapReadEvidence,
			Namespace:    req.Namespace,
			GraphID:      req.Guard.Graph,
			TargetID:     req.Target.ID,
			PolicyDigest: e.policyDigest,
		}); err != nil {
			reason := contract.ReasonOf(err)
			if reason == "" {
				reason = contract.ReasonUnauthorized
			}
			_ = e.recordAudit(ctx, req.Namespace, "guard_authz_denied", string(req.RunKey), reason,
				fmt.Sprintf("step=%s graph=%s stage=%s", req.StepID, req.Guard.Graph, req.Stage), atUTC)
			return contract.GuardEvaluation{
				Fresh:       false,
				Outcome:     contract.GuardBlocked,
				Reason:      reason,
				GraphID:     req.Guard.Graph,
				EvaluatedAt: atUTC,
			}, err
		}
	}

	// 2. Refuse irreversible target bindings lacking destination commit precondition
	//    (and unsupported verify levels) BEFORE observing or admitting work.
	if err := e.checkTargetPreconditionAndVerify(ctx, req.Target); err != nil {
		reason := contract.ReasonOf(err)
		_ = e.recordAudit(ctx, req.Namespace, "guard_target_refused", string(req.RunKey), reason,
			fmt.Sprintf("step=%s target=%s mode=%s stage=%s", req.StepID, req.Target.ID, req.Target.EffectMode, req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardBlocked,
			Reason:      reason,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: atUTC,
		}, err
	}

	// 3. Resolve registered graph configuration (fail closed on missing/mismatched graph).
	gcfg, ok, err := e.graphs.ResolveGraph(ctx, req.Namespace, req.Guard.Graph)
	if err != nil {
		reason := contract.ReasonOf(err)
		if reason == "" {
			reason = contract.ReasonGraphCorrupt
		}
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      reason,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: atUTC,
		}, err
	}
	if !ok {
		err := contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
			fmt.Sprintf("graph %s/%s is not registered", req.Namespace, req.Guard.Graph))
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonGraphMissing,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: atUTC,
		}, err
	}
	if gcfg.Ref.Namespace != "" && gcfg.Ref.Namespace != req.Namespace {
		err := contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied,
			fmt.Sprintf("graph %q namespace %q does not match request namespace %q", gcfg.Ref.GraphID, gcfg.Ref.Namespace, req.Namespace))
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonNamespaceDenied,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: atUTC,
		}, err
	}
	if gcfg.Ref.GraphID != req.Guard.Graph {
		err := contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("resolved graph_id %q does not match guard graph %q", gcfg.Ref.GraphID, req.Guard.Graph))
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonMissingReference,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: atUTC,
		}, err
	}
	if gcfg.Ref.Epoch == 0 {
		gcfg.Ref.Epoch = 1
	}

	// 4. Reject direct self-wait BEFORE loading snapshot.
	if req.Target.ID != "" {
		for _, cid := range claims {
			if isSelfWaitBinding(gcfg.Bindings, req.Guard.Graph, cid, req.Target.ID) {
				err := contract.NewError(contract.ErrKindInvalid, contract.ReasonSelfWait,
					fmt.Sprintf("step %q target %q cannot guard claim %q produced by the same target", req.StepID, req.Target.ID, cid))
				_ = e.recordAudit(ctx, req.Namespace, "guard_self_wait_rejected", string(req.RunKey), contract.ReasonSelfWait,
					fmt.Sprintf("step=%s target=%s claim=%s", req.StepID, req.Target.ID, cid), atUTC)
				return contract.GuardEvaluation{
					Fresh:       false,
					Outcome:     contract.GuardBlocked,
					Reason:      contract.ReasonSelfWait,
					GraphID:     gcfg.Ref.GraphID,
					GraphEpoch:  gcfg.Ref.Epoch,
					EvaluatedAt: atUTC,
				}, err
			}
		}
	}

	// 5. Observe ONE authoritative current graph snapshot at atUTC (never cached).
	snap, err := e.observer.Observe(ctx, gcfg.Ref, atUTC)
	if err != nil {
		reason := contract.ReasonOf(err)
		if reason == "" {
			reason = contract.ReasonGraphCorrupt
		}
		_ = e.recordAudit(ctx, req.Namespace, "guard_observe_failed", string(req.RunKey), reason,
			fmt.Sprintf("step=%s graph=%s stage=%s", req.StepID, gcfg.Ref.GraphID, req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      reason,
			GraphID:     gcfg.Ref.GraphID,
			GraphEpoch:  gcfg.Ref.Epoch,
			EvaluatedAt: atUTC,
		}, err
	}

	// 6. Verify adapter capabilities, graph epoch, and rollback safety.
	if err := e.validateSnapshotHealth(ctx, gcfg, snap); err != nil {
		reason := contract.ReasonOf(err)
		_ = e.recordAudit(ctx, req.Namespace, "guard_snapshot_quarantined", string(req.RunKey), reason,
			fmt.Sprintf("step=%s graph=%s epoch=%d stage=%s", req.StepID, gcfg.Ref.GraphID, gcfg.Ref.Epoch, req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      reason,
			GraphID:     gcfg.Ref.GraphID,
			GraphEpoch:  gcfg.Ref.Epoch,
			EvaluatedAt: atUTC,
		}, err
	}

	// 7. Collect full transitive provenance for every guarded claim on this single snapshot.
	subgraph, err := collectGuardedSubgraph(snap, claims)
	if err != nil {
		reason := contract.ReasonOf(err)
		_ = e.recordAudit(ctx, req.Namespace, "guard_subgraph_invalid", string(req.RunKey), reason,
			fmt.Sprintf("step=%s graph=%s stage=%s", req.StepID, gcfg.Ref.GraphID, req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      reason,
			GraphID:     gcfg.Ref.GraphID,
			GraphEpoch:  gcfg.Ref.Epoch,
			EvaluatedAt: atUTC,
		}, err
	}

	// 8. Reject transitive self-wait (guarded claim depends on an ancestor maintained by req.Target.ID).
	if req.Target.ID != "" {
		for _, cid := range subgraph.orderedIDs {
			if isSelfWaitBinding(gcfg.Bindings, gcfg.Ref.GraphID, cid, req.Target.ID) {
				err := contract.NewError(contract.ErrKindInvalid, contract.ReasonSelfWait,
					fmt.Sprintf("step %q target %q cannot guard claim chain containing %q maintained by the same target", req.StepID, req.Target.ID, cid))
				_ = e.recordAudit(ctx, req.Namespace, "guard_self_wait_rejected", string(req.RunKey), contract.ReasonSelfWait,
					fmt.Sprintf("step=%s target=%s ancestor=%s", req.StepID, req.Target.ID, cid), atUTC)
				return contract.GuardEvaluation{
					Fresh:       false,
					Outcome:     contract.GuardBlocked,
					Reason:      contract.ReasonSelfWait,
					GraphID:     gcfg.Ref.GraphID,
					GraphEpoch:  gcfg.Ref.Epoch,
					EvaluatedAt: atUTC,
				}, err
			}
		}
	}

	pins, snapDig, err := buildGuardedPins(gcfg.Ref, snap, claims)
	if err != nil {
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonOf(err),
			GraphID:     gcfg.Ref.GraphID,
			GraphEpoch:  gcfg.Ref.Epoch,
			EvaluatedAt: atUTC,
		}, err
	}

	// 9. Revocation check (strict precedence over staleness — never wait or repair a revoked branch).
	revokedSet := collectRevokedInSubgraph(snap, subgraph.orderedIDs)
	if len(revokedSet) > 0 {
		_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
		_ = e.recordAudit(ctx, req.Namespace, "guard_quarantined_revoked", string(req.RunKey), contract.ReasonClaimRevoked,
			fmt.Sprintf("step=%s graph=%s revoked=%s stage=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(revokedSet, ","), req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        contract.GuardQuarantine,
			Reason:         contract.ReasonClaimRevoked,
			GraphID:        gcfg.Ref.GraphID,
			GraphEpoch:     gcfg.Ref.Epoch,
			SnapshotDigest: snapDig,
			RevokedClaims:  revokedSet,
			EvaluatedAt:    atUTC,
		}, nil
	}

	// 10. Evaluate freshness across all guarded claims and transitive ancestors at explicit atUTC.
	staleIDs, anyExpired := collectStaleInSubgraph(snap, subgraph.orderedIDs, atUTC)
	if len(staleIDs) == 0 {
		// All guarded claims and every transitive ancestor are fresh and unrevoked!
		_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
		return contract.GuardEvaluation{
			Fresh:          true,
			Outcome:        contract.GuardAllow,
			GraphID:        gcfg.Ref.GraphID,
			GraphEpoch:     gcfg.Ref.Epoch,
			SnapshotDigest: snapDig,
			ClaimPins:      pins,
			EvaluatedAt:    atUTC,
		}, nil
	}

	staleReason := contract.ReasonClaimStale
	if anyExpired {
		staleReason = contract.ReasonClaimExpired
	}

	// 11. Stale handling: on_stale=block skips automatic repair immediately.
	if req.Guard.OnStale == contract.GuardBlock {
		_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
		_ = e.recordAudit(ctx, req.Namespace, "guard_blocked_stale", string(req.RunKey), staleReason,
			fmt.Sprintf("step=%s graph=%s stale=%s stage=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(staleIDs, ","), req.Stage), atUTC)
		return contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        contract.GuardBlocked,
			Reason:         staleReason,
			GraphID:        gcfg.Ref.GraphID,
			GraphEpoch:     gcfg.Ref.Epoch,
			SnapshotDigest: snapDig,
			StaleClaims:    staleIDs,
			EvaluatedAt:    atUTC,
		}, nil
	}

	// 12. on_stale=revalidate_and_resume: enforce capped, non-sliding wait deadline
	//     and coalesce waiter onto shared maintenance repairs.
	//     Check whether an existing wait deadline is already exceeded BEFORE
	//     requesting repairs so expired waits never start new repair work, and
	//     arm any new wait timer ONLY after shared repair coordination succeeds.
	if req.RunKey != "" && req.StepID != "" {
		exceeded, err := e.checkWaitDeadlineExceeded(ctx, req.RunKey, req.StepID, atUTC)
		if err != nil {
			return contract.GuardEvaluation{
				Fresh:       false,
				Outcome:     contract.GuardQuarantine,
				Reason:      contract.ReasonOf(err),
				GraphID:     gcfg.Ref.GraphID,
				GraphEpoch:  gcfg.Ref.Epoch,
				EvaluatedAt: atUTC,
			}, err
		}
		if exceeded {
			_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
			_ = e.recordAudit(ctx, req.Namespace, "guard_wait_deadline_exceeded", string(req.RunKey), contract.ReasonDeadlineExceeded,
				fmt.Sprintf("step=%s graph=%s stale=%s stage=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(staleIDs, ","), req.Stage), atUTC)
			return contract.GuardEvaluation{
				Fresh:          false,
				Outcome:        contract.GuardBlocked,
				Reason:         contract.ReasonDeadlineExceeded,
				GraphID:        gcfg.Ref.GraphID,
				GraphEpoch:     gcfg.Ref.Epoch,
				SnapshotDigest: snapDig,
				StaleClaims:    staleIDs,
				EvaluatedAt:    atUTC,
			}, nil
		}
	}

	// Attach this waiter to shared repairs for every bound stale claim in the
	// guarded subgraph (upstream-first order so frontier claims repair first).
	repairReqs, quarantinedRevoked, err := e.attachSharedRepairs(ctx, req, gcfg, snap, staleIDs, atUTC)
	if err != nil {
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonOf(err),
			GraphID:     gcfg.Ref.GraphID,
			GraphEpoch:  gcfg.Ref.Epoch,
			EvaluatedAt: atUTC,
		}, err
	}
	if len(quarantinedRevoked) > 0 {
		_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
		return contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        contract.GuardQuarantine,
			Reason:         contract.ReasonClaimRevoked,
			GraphID:        gcfg.Ref.GraphID,
			GraphEpoch:     gcfg.Ref.Epoch,
			SnapshotDigest: snapDig,
			RevokedClaims:  quarantinedRevoked,
			EvaluatedAt:    atUTC,
		}, nil
	}

	if req.RunKey != "" && req.StepID != "" {
		exceeded, err := e.ensureWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, req.Guard.WaitDeadlineS, atUTC)
		if err != nil {
			return contract.GuardEvaluation{
				Fresh:       false,
				Outcome:     contract.GuardQuarantine,
				Reason:      contract.ReasonOf(err),
				GraphID:     gcfg.Ref.GraphID,
				GraphEpoch:  gcfg.Ref.Epoch,
				EvaluatedAt: atUTC,
			}, err
		}
		if exceeded {
			_ = e.clearWaitDeadline(ctx, req.Namespace, req.RunKey, req.StepID, atUTC)
			_ = e.recordAudit(ctx, req.Namespace, "guard_wait_deadline_exceeded", string(req.RunKey), contract.ReasonDeadlineExceeded,
				fmt.Sprintf("step=%s graph=%s stale=%s stage=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(staleIDs, ","), req.Stage), atUTC)
			return contract.GuardEvaluation{
				Fresh:          false,
				Outcome:        contract.GuardBlocked,
				Reason:         contract.ReasonDeadlineExceeded,
				GraphID:        gcfg.Ref.GraphID,
				GraphEpoch:     gcfg.Ref.Epoch,
				SnapshotDigest: snapDig,
				StaleClaims:    staleIDs,
				EvaluatedAt:    atUTC,
			}, nil
		}
	}

	return contract.GuardEvaluation{
		Fresh:          false,
		Outcome:        contract.GuardWait,
		Reason:         staleReason,
		GraphID:        gcfg.Ref.GraphID,
		GraphEpoch:     gcfg.Ref.Epoch,
		SnapshotDigest: snapDig,
		StaleClaims:    staleIDs,
		RepairRequests: repairReqs,
		EvaluatedAt:    atUTC,
	}, nil
}

// FenceOutput verifies that an eventual output of a read-only or repeatable
// guarded step has not been invalidated by mid-flight changes, expiry crossings,
// revocations, or graph rollbacks since the pins recorded at dispatch
// (docs/vestigium.md). Unrelated claim changes outside the guarded subgraph
// never spuriously fence the output.
func (e *Evaluator) FenceOutput(ctx context.Context, req FenceRequest) (FenceResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return FenceResult{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "fence output canceled", err)
		}
	}
	if err := contract.ValidateID(req.Namespace); err != nil {
		return FenceResult{}, err
	}
	if err := validateGuardSpec(req.Guard); err != nil {
		return FenceResult{}, err
	}
	if req.At.IsZero() {
		return FenceResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "fence output requires non-zero explicit UTC timestamp")
	}
	atUTC := req.At.UTC()
	claims := normalizeClaimList(req.Guard.Claims)

	// Enforce live CapReadEvidence authorization if an Authorizer is configured.
	if e.authz != nil {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    e.principal,
			Capability:   contract.CapReadEvidence,
			Namespace:    req.Namespace,
			GraphID:      req.Guard.Graph,
			TargetID:     req.Target.ID,
			PolicyDigest: e.policyDigest,
		}); err != nil {
			reason := contract.ReasonOf(err)
			if reason == "" {
				reason = contract.ReasonUnauthorized
			}
			_ = e.recordAudit(ctx, req.Namespace, "guard_fence_authz_denied", string(req.RunKey), reason,
				fmt.Sprintf("step=%s graph=%s", req.StepID, req.Guard.Graph), atUTC)
			return FenceResult{
				Allowed:     false,
				Reason:      reason,
				EvaluatedAt: atUTC,
				Message:     err.Error(),
			}, err
		}
	}

	// Irreversible targets cannot rely on post-hoc fencing; they must have a
	// destination commit precondition enforced at the destination boundary.
	if err := e.checkTargetPreconditionAndVerify(ctx, req.Target); err != nil {
		return FenceResult{
			Allowed:     false,
			Reason:      contract.ReasonOf(err),
			EvaluatedAt: atUTC,
			Message:     err.Error(),
		}, err
	}

	gcfg, ok, err := e.graphs.ResolveGraph(ctx, req.Namespace, req.Guard.Graph)
	if err != nil {
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonOf(err), EvaluatedAt: atUTC, Message: err.Error()}, err
	}
	if !ok {
		err := contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing, fmt.Sprintf("graph %s/%s is not registered", req.Namespace, req.Guard.Graph))
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonGraphMissing, EvaluatedAt: atUTC, Message: err.Error()}, err
	}
	if gcfg.Ref.Namespace != "" && gcfg.Ref.Namespace != req.Namespace {
		err := contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied,
			fmt.Sprintf("graph %q namespace %q does not match request namespace %q", gcfg.Ref.GraphID, gcfg.Ref.Namespace, req.Namespace))
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonNamespaceDenied, EvaluatedAt: atUTC, Message: err.Error()}, err
	}
	if gcfg.Ref.GraphID != req.Guard.Graph {
		err := contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("resolved graph_id %q does not match guard graph %q", gcfg.Ref.GraphID, req.Guard.Graph))
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonMissingReference, EvaluatedAt: atUTC, Message: err.Error()}, err
	}
	if gcfg.Ref.Epoch == 0 {
		gcfg.Ref.Epoch = 1
	}
	if req.GraphEpoch > 0 && req.GraphEpoch != gcfg.Ref.Epoch {
		err := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %q epoch changed %d -> %d since dispatch", gcfg.Ref.GraphID, req.GraphEpoch, gcfg.Ref.Epoch))
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonGraphRollback, EvaluatedAt: atUTC, Message: err.Error()}, err
	}

	snap, err := e.observer.Observe(ctx, gcfg.Ref, atUTC)
	if err != nil {
		reason := contract.ReasonOf(err)
		if reason == "" {
			reason = contract.ReasonGraphCorrupt
		}
		return FenceResult{Allowed: false, Quarantined: true, Reason: reason, EvaluatedAt: atUTC, Message: err.Error()}, err
	}
	if err := e.validateSnapshotHealth(ctx, gcfg, snap); err != nil {
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonOf(err), EvaluatedAt: atUTC, Message: err.Error()}, err
	}

	subgraph, err := collectGuardedSubgraph(snap, claims)
	if err != nil {
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonOf(err), EvaluatedAt: atUTC, Message: err.Error()}, err
	}

	curPins, curDig, err := buildGuardedPins(gcfg.Ref, snap, claims)
	if err != nil {
		return FenceResult{Allowed: false, Quarantined: true, Reason: contract.ReasonOf(err), EvaluatedAt: atUTC, Message: err.Error()}, err
	}

	revoked := collectRevokedInSubgraph(snap, subgraph.orderedIDs)
	if len(revoked) > 0 {
		_ = e.recordAudit(ctx, req.Namespace, "guard_output_fenced_revoked", string(req.RunKey), contract.ReasonClaimRevoked,
			fmt.Sprintf("step=%s graph=%s revoked=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(revoked, ",")), atUTC)
		return FenceResult{
			Allowed:               false,
			Fresh:                 false,
			Quarantined:           true,
			Reason:                contract.ReasonClaimRevoked,
			RevokedClaims:         revoked,
			CurrentPins:           curPins,
			CurrentSnapshotDigest: curDig,
			EvaluatedAt:           atUTC,
			Message:               "guarded claim or ancestor revoked mid-flight",
		}, nil
	}

	// Verify exact pin equality for every guarded claim (covering transitive
	// ancestors via ClaimPin.Fingerprint) and snapshot digest equality.
	// Detect direct revision rollbacks or same-revision content tampering first
	// so they quarantine even when persistent observations were not primed.
	var rolledBack []string
	var changed []string
	for _, cid := range claims {
		disp, hasDisp := req.DispatchedPins[cid]
		cur := curPins[cid]
		if !hasDisp {
			changed = append(changed, cid)
			continue
		}
		if (disp.GraphEpoch > 0 && disp.GraphEpoch != cur.GraphEpoch) ||
			cur.Revision < disp.Revision ||
			(cur.Revision == disp.Revision && (cur.EvidenceSHA256 != disp.EvidenceSHA256 || !cur.Expiry.UTC().Equal(disp.Expiry.UTC()))) {
			rolledBack = append(rolledBack, cid)
			continue
		}
		if disp.GraphID != cur.GraphID ||
			disp.GraphEpoch != cur.GraphEpoch ||
			disp.ClaimID != cur.ClaimID ||
			disp.Revision != cur.Revision ||
			disp.EvidenceSHA256 != cur.EvidenceSHA256 ||
			!disp.Expiry.UTC().Equal(cur.Expiry.UTC()) ||
			disp.Fingerprint != cur.Fingerprint {
			changed = append(changed, cid)
		}
	}
	if len(rolledBack) > 0 {
		slices.Sort(rolledBack)
		_ = e.recordAudit(ctx, req.Namespace, "guard_output_fenced_rollback", string(req.RunKey), contract.ReasonGraphRollback,
			fmt.Sprintf("step=%s graph=%s rolled_back=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(rolledBack, ",")), atUTC)
		return FenceResult{
			Allowed:               false,
			Fresh:                 false,
			Quarantined:           true,
			Reason:                contract.ReasonGraphRollback,
			ChangedClaims:         rolledBack,
			CurrentPins:           curPins,
			CurrentSnapshotDigest: curDig,
			EvaluatedAt:           atUTC,
			Message:               "guarded claim rolled back or mutated at unchanged revision mid-flight",
		}, nil
	}
	if len(changed) > 0 || (req.DispatchedSnapshotDigest != "" && req.DispatchedSnapshotDigest != curDig) {
		slices.Sort(changed)
		_ = e.recordAudit(ctx, req.Namespace, "guard_output_fenced_drift", string(req.RunKey), contract.ReasonSuperseded,
			fmt.Sprintf("step=%s graph=%s changed=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(changed, ",")), atUTC)
		return FenceResult{
			Allowed:               false,
			Fresh:                 false,
			Superseded:            true,
			Reason:                contract.ReasonSuperseded,
			ChangedClaims:         changed,
			CurrentPins:           curPins,
			CurrentSnapshotDigest: curDig,
			EvaluatedAt:           atUTC,
			Message:               "guarded claims or ancestors changed mid-flight",
		}, nil
	}

	// Even with matching pins, re-evaluate freshness & expiry crossings at atUTC!
	staleIDs, anyExpired := collectStaleInSubgraph(snap, subgraph.orderedIDs, atUTC)
	if len(staleIDs) > 0 {
		reason := contract.ReasonSuperseded
		if anyExpired {
			reason = contract.ReasonClaimExpired
		}
		_ = e.recordAudit(ctx, req.Namespace, "guard_output_fenced_stale", string(req.RunKey), reason,
			fmt.Sprintf("step=%s graph=%s stale=%s", req.StepID, gcfg.Ref.GraphID, strings.Join(staleIDs, ",")), atUTC)
		return FenceResult{
			Allowed:               false,
			Fresh:                 false,
			Superseded:            true,
			Reason:                reason,
			ChangedClaims:         staleIDs,
			CurrentPins:           curPins,
			CurrentSnapshotDigest: curDig,
			EvaluatedAt:           atUTC,
			Message:               "guarded claim or ancestor expired or became stale before output acceptance",
		}, nil
	}

	return FenceResult{
		Allowed:               true,
		Fresh:                 true,
		CurrentPins:           curPins,
		CurrentSnapshotDigest: curDig,
		EvaluatedAt:           atUTC,
	}, nil
}

// ClearWaitDeadline clears any persisted or cached guard wait deadline and
// cancels any armed TimerGuardEnd for (runKey, stepID).
func (e *Evaluator) ClearWaitDeadline(ctx context.Context, namespace string, runKey contract.Key, stepID string, now time.Time) error {
	if now.IsZero() {
		now = e.clock.Now().UTC()
	}
	return e.clearWaitDeadline(ctx, namespace, runKey, stepID, now.UTC())
}

func (e *Evaluator) checkTargetPreconditionAndVerify(ctx context.Context, target contract.TargetSpec) error {
	if target.EffectMode != "" && !target.EffectMode.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("target %q has invalid effect_mode %q", target.ID, target.EffectMode))
	}
	if target.Verify != "" && !target.Verify.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("target %q has invalid verify level %q", target.ID, target.Verify))
	}
	needsPrecond := target.EffectMode == contract.EffectModeIrreversible || target.RequiresPrecondition
	if needsPrecond {
		if e.capabilities == nil {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
				fmt.Sprintf("irreversible target %q requires destination commit precondition capability check (CapabilityProvider not configured)", target.ID))
		}
		if target.ID == "" {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
				"irreversible target binding requires non-empty target ID to verify destination commit precondition")
		}
	}
	if e.capabilities == nil || target.ID == "" {
		return nil
	}
	caps, err := e.capabilities.TargetCapabilities(ctx, target)
	if err != nil {
		return err
	}
	if needsPrecond && !caps.SupportsPrecondition {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
			fmt.Sprintf("irreversible target %q requires destination commit precondition unsupported by adapter %q", target.ID, caps.Adapter))
	}
	if target.Verify != "" && !caps.SupportsVerifyLevel(target.Verify) {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("target %q requires verify=%q unsupported by adapter %q", target.ID, target.Verify, caps.Adapter))
	}
	return nil
}

func (e *Evaluator) validateSnapshotHealth(ctx context.Context, gcfg GraphConfig, snap contract.Snapshot) error {
	if !snap.Capabilities.ReadOnlyPlan {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("graph %q adapter %q lacks read_only_plan capability", gcfg.Ref.GraphID, snap.Capabilities.Adapter))
	}
	if gcfg.RequireRevocation && !snap.Capabilities.Revocation {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("graph %q requires claim revocation unsupported by adapter %q", gcfg.Ref.GraphID, snap.Capabilities.Adapter))
	}
	if gcfg.Ref.Epoch > 0 && snap.Graph.Epoch > 0 && snap.Graph.Epoch != gcfg.Ref.Epoch {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %q epoch mismatch: observed=%d expected=%d", gcfg.Ref.GraphID, snap.Graph.Epoch, gcfg.Ref.Epoch))
	}
	if e.store != nil {
		prevObs, err := e.store.ListObservations(ctx, gcfg.Ref.Namespace, gcfg.Ref.GraphID, gcfg.Ref.Epoch)
		if err != nil {
			return err
		}
		if err := checkPersistedRollback(gcfg.Ref, prevObs, snap); err != nil {
			return err
		}
	}
	return nil
}

func (e *Evaluator) attachSharedRepairs(
	ctx context.Context,
	req contract.GuardRequest,
	gcfg GraphConfig,
	snap contract.Snapshot,
	staleIDs []string,
	atUTC time.Time,
) ([]contract.RepairRequest, []string, error) {
	// Order stale claims upstream-first (depth ASC, then ID ASC) and request
	// shared repairs ONLY for ready-frontier claims (stale claims with no stale
	// transitive ancestor) per docs/vestigium.md ("Only ready frontier nodes may
	// run; topological sort alone is not a completion barrier").
	staleSet := make(map[string]bool, len(staleIDs))
	for _, cid := range staleIDs {
		staleSet[cid] = true
	}
	ordered := slices.Clone(staleIDs)
	slices.SortFunc(ordered, func(a, b string) int {
		da := snap.Claims[a].Depth
		db := snap.Claims[b].Depth
		if da != db {
			return da - db
		}
		return strings.Compare(a, b)
	})

	var requests []contract.RepairRequest
	var revoked []string

	for _, cid := range ordered {
		if hasStaleAncestor(snap, cid, staleSet) {
			// Downstream claim is waiting_dependency on a stale ancestor; do not
			// request a premature repair with pre-repair ancestor pins.
			continue
		}
		binding, hasBinding := gcfg.Bindings[cid]
		if !hasBinding || (binding.Graph != "" && binding.Graph != gcfg.Ref.GraphID) {
			// Unbound claim is manual maintenance; do not fabricate a repair request.
			continue
		}
		rr := contract.RepairRequest{
			Namespace: req.Namespace,
			GraphID:   gcfg.Ref.GraphID,
			ClaimID:   cid,
			RunKey:    req.RunKey,
			StepID:    req.StepID,
		}
		if e.repairs != nil {
			if _, err := e.repairs.RequestRepair(ctx, rr, gcfg.Ref, binding, atUTC); err != nil {
				if contract.IsReason(err, contract.ReasonClaimRevoked) {
					revoked = append(revoked, cid)
					continue
				}
				return nil, nil, err
			}
		}
		requests = append(requests, rr)
	}
	if len(revoked) > 0 {
		slices.Sort(revoked)
		return nil, revoked, nil
	}
	return requests, nil, nil
}

func (e *Evaluator) checkWaitDeadlineExceeded(ctx context.Context, runKey contract.Key, stepID string, atUTC time.Time) (bool, error) {
	ownerKey := guardWaitOwnerKey(runKey, stepID)
	dueStateKey := runtimeKeyWaitDuePrefix + ownerKey

	e.waitMu.Lock()
	defer e.waitMu.Unlock()

	if cached, ok := e.waitDeadlines[ownerKey]; ok && !cached.IsZero() {
		return !atUTC.Before(cached), nil
	}
	if e.store != nil {
		raw, ok, gerr := e.store.GetRuntimeState(ctx, dueStateKey)
		if gerr != nil {
			return false, gerr
		}
		if ok && raw != "" {
			parsed, perr := contract.ParseUTC(raw)
			if perr != nil {
				return false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "corrupt guard wait deadline", perr)
			}
			dueAt := parsed.UTC()
			e.waitDeadlines[ownerKey] = dueAt
			return !atUTC.Before(dueAt), nil
		}
	}
	return false, nil
}

func (e *Evaluator) ensureWaitDeadline(ctx context.Context, namespace string, runKey contract.Key, stepID string, requestedWaitS int64, atUTC time.Time) (exceeded bool, err error) {
	ownerKey := guardWaitOwnerKey(runKey, stepID)
	dueStateKey := runtimeKeyWaitDuePrefix + ownerKey
	genStateKey := runtimeKeyWaitGenPrefix + ownerKey

	waitS := requestedWaitS
	if waitS <= 0 {
		waitS = e.defaultWaitDeadlineS
	}
	if waitS > e.maxWaitDeadlineS {
		waitS = e.maxWaitDeadlineS
	}

	e.waitMu.Lock()
	defer e.waitMu.Unlock()

	if cached, ok := e.waitDeadlines[ownerKey]; ok && !cached.IsZero() {
		return !atUTC.Before(cached), nil
	}

	if e.store != nil {
		raw, ok, gerr := e.store.GetRuntimeState(ctx, dueStateKey)
		if gerr != nil {
			return false, gerr
		}
		if ok && raw != "" {
			parsed, perr := contract.ParseUTC(raw)
			if perr != nil {
				return false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "corrupt guard wait deadline", perr)
			}
			dueAt := parsed.UTC()
			e.waitDeadlines[ownerKey] = dueAt
			return !atUTC.Before(dueAt), nil
		}
	}

	// New wait episode: allocate monotonic generation >= 2 (avoiding collision
	// with Reducer's gen=1 and ensuring subsequent wait episodes after
	// clearWaitDeadline always arm a fresh TimerGuardEnd row in SQLite).
	prevGen := e.waitGenerations[ownerKey]
	if prevGen == 0 && e.store != nil {
		rawGen, ok, gerr := e.store.GetRuntimeState(ctx, genStateKey)
		if gerr != nil {
			return false, gerr
		}
		if ok && rawGen != "" {
			parsedGen, perr := strconv.ParseUint(rawGen, 10, 64)
			if perr != nil {
				return false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "corrupt guard wait generation", perr)
			}
			prevGen = parsedGen
		}
	}
	if prevGen < 1 {
		prevGen = 1
	}
	nextGen := prevGen + 1
	dueAt := atUTC.Add(time.Duration(waitS) * time.Second).UTC()

	// Visibility invariant: persist monotonic generation first, arm durable
	// TimerGuardEnd BEFORE recording dueStateKey so an ArmOneShot failure never
	// leaves a persisted dueAt without an armed timer; update memory last.
	if e.store != nil {
		if serr := e.store.SetRuntimeState(ctx, genStateKey, strconv.FormatUint(nextGen, 10), atUTC); serr != nil {
			return false, serr
		}
	}
	e.waitGenerations[ownerKey] = nextGen
	if e.scheduler != nil {
		if _, aerr := e.scheduler.ArmOneShot(ctx, namespace, contract.TimerGuardEnd, ownerKey, nextGen, dueAt, "guard_wait:"+ownerKey); aerr != nil {
			return false, aerr
		}
	}
	if e.store != nil {
		if serr := e.store.SetRuntimeState(ctx, dueStateKey, contract.FormatUTC(dueAt), atUTC); serr != nil {
			return false, serr
		}
	}
	e.waitDeadlines[ownerKey] = dueAt
	return false, nil
}

func (e *Evaluator) clearWaitDeadline(ctx context.Context, namespace string, runKey contract.Key, stepID string, now time.Time) error {
	if runKey == "" || stepID == "" {
		return nil
	}
	ownerKey := guardWaitOwnerKey(runKey, stepID)
	dueStateKey := runtimeKeyWaitDuePrefix + ownerKey

	e.waitMu.Lock()
	defer e.waitMu.Unlock()

	// Cancel durable timer BEFORE clearing dueStateKey so a CancelOwner failure
	// cannot leave an active timer behind an erased deadline record.
	if e.scheduler != nil {
		if err := e.scheduler.CancelOwner(ctx, namespace, contract.TimerGuardEnd, ownerKey); err != nil {
			return err
		}
	}
	if e.store != nil {
		if raw, ok, err := e.store.GetRuntimeState(ctx, dueStateKey); err == nil && ok && raw != "" {
			if serr := e.store.SetRuntimeState(ctx, dueStateKey, "", now); serr != nil {
				return serr
			}
		}
	}
	delete(e.waitDeadlines, ownerKey)
	return nil
}

func (e *Evaluator) recordAudit(ctx context.Context, namespace, action, subjectKey string, reason contract.ReasonCode, detail string, at time.Time) error {
	if e.store == nil {
		return nil
	}
	return e.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  namespace,
		Principal:  e.principal,
		Action:     action,
		SubjectKey: subjectKey,
		Reason:     reason,
		Detail:     detail,
		RecordedAt: at,
	})
}

type guardedSubgraph struct {
	orderedIDs []string
}

func collectGuardedSubgraph(snap contract.Snapshot, requestedClaims []string) (guardedSubgraph, error) {
	seen := make(map[string]bool)
	visiting := make(map[string]bool)
	var ordered []string

	var walk func(id string, required bool) error
	walk = func(id string, required bool) error {
		if visiting[id] {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt,
				fmt.Sprintf("cycle detected while walking provenance of claim %q", id))
		}
		if seen[id] {
			return nil
		}
		cv, ok := snap.Claims[id]
		if !ok {
			if required {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
					fmt.Sprintf("guarded claim %q missing from graph %q", id, snap.Graph.GraphID))
			}
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt,
				fmt.Sprintf("ancestor dependency %q missing from graph %q", id, snap.Graph.GraphID))
		}
		visiting[id] = true
		deps := slices.Clone(cv.Dependencies)
		slices.Sort(deps)
		for _, dep := range deps {
			if err := walk(dep, false); err != nil {
				return err
			}
		}
		delete(visiting, id)
		seen[id] = true
		ordered = append(ordered, id)
		return nil
	}

	for _, cid := range requestedClaims {
		if err := walk(cid, true); err != nil {
			return guardedSubgraph{}, err
		}
	}
	slices.Sort(ordered)
	return guardedSubgraph{orderedIDs: ordered}, nil
}

func collectRevokedInSubgraph(snap contract.Snapshot, subgraphIDs []string) []string {
	revokedByQueue := make(map[string]bool)
	for _, entry := range snap.Queue {
		if entry.Revoked {
			revokedByQueue[entry.ClaimID] = true
		}
	}
	var out []string
	for _, id := range subgraphIDs {
		cv := snap.Claims[id]
		if cv.Revoked || revokedByQueue[id] {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func collectStaleInSubgraph(snap contract.Snapshot, subgraphIDs []string, atUTC time.Time) ([]string, bool) {
	var stale []string
	anyExpired := false
	for _, id := range subgraphIDs {
		cv := snap.Claims[id]
		expiredAt := cv.Expired || (!cv.Expiry.IsZero() && !atUTC.Before(cv.Expiry.UTC()))
		if expiredAt {
			anyExpired = true
		}
		if cv.Stale || expiredAt {
			stale = append(stale, id)
		}
	}
	slices.Sort(stale)
	return stale, anyExpired
}

func buildGuardedPins(ref contract.GraphRef, snap contract.Snapshot, requestedClaims []string) (map[string]contract.ClaimPin, contract.Digest, error) {
	pins := make(map[string]contract.ClaimPin, len(requestedClaims))
	orderedPins := make([]contract.ClaimPin, 0, len(requestedClaims))
	epoch := ref.Epoch
	if epoch == 0 {
		epoch = snap.Graph.Epoch
	}
	if epoch == 0 {
		epoch = 1
	}
	for _, cid := range requestedClaims {
		cv := snap.Claims[cid]
		fp := cv.InputFingerprint
		if fp == "" {
			computed, ferr := computeClaimFingerprint(ref.GraphID, epoch, cid, snap)
			if ferr != nil {
				return nil, "", ferr
			}
			fp = computed
		}
		pin := contract.ClaimPin{
			GraphID:        ref.GraphID,
			GraphEpoch:     epoch,
			ClaimID:        cv.ID,
			Revision:       cv.Revision,
			EvidenceSHA256: cv.EvidenceSHA256,
			Expiry:         cv.Expiry.UTC(),
			Fingerprint:    fp,
		}
		pins[cid] = pin
		orderedPins = append(orderedPins, pin)
	}
	type canonicalPin struct {
		GraphID        string `json:"graph_id"`
		GraphEpoch     uint64 `json:"graph_epoch"`
		ClaimID        string `json:"claim_id"`
		Revision       uint64 `json:"revision"`
		EvidenceSHA256 string `json:"evidence_sha256"`
		ExpiryUTC      string `json:"expiry_utc"`
		Fingerprint    string `json:"fingerprint"`
	}
	canon := make([]canonicalPin, 0, len(orderedPins))
	for _, p := range orderedPins {
		canon = append(canon, canonicalPin{
			GraphID:        p.GraphID,
			GraphEpoch:     p.GraphEpoch,
			ClaimID:        p.ClaimID,
			Revision:       p.Revision,
			EvidenceSHA256: string(p.EvidenceSHA256),
			ExpiryUTC:      contract.FormatUTC(p.Expiry),
			Fingerprint:    string(p.Fingerprint),
		})
	}
	dig, err := contract.CanonicalDigest(map[string]any{
		"graph_id":    ref.GraphID,
		"graph_epoch": epoch,
		"pins":        canon,
	})
	if err != nil {
		return nil, "", err
	}
	return pins, dig, nil
}

func checkPersistedRollback(ref contract.GraphRef, prevObs map[string]contract.ClaimView, snap contract.Snapshot) error {
	if len(prevObs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(prevObs))
	for cid := range prevObs {
		ids = append(ids, cid)
	}
	slices.Sort(ids)
	for _, cid := range ids {
		pClaim := prevObs[cid]
		cClaim, ok := snap.Claims[cid]
		if !ok {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q disappeared at epoch %d without explicit new epoch", ref.GraphID, cid, ref.Epoch))
		}
		if cClaim.Revision < pClaim.Revision {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q revision rolled back %d -> %d at epoch %d",
					ref.GraphID, cid, pClaim.Revision, cClaim.Revision, ref.Epoch))
		}
		if cClaim.Revision == pClaim.Revision && (cClaim.EvidenceSHA256 != pClaim.EvidenceSHA256 ||
			!cClaim.CreatedAt.UTC().Equal(pClaim.CreatedAt.UTC()) ||
			!cClaim.Expiry.UTC().Equal(pClaim.Expiry.UTC()) ||
			(pClaim.Revoked && !cClaim.Revoked) ||
			!sameSortedStrings(cClaim.Dependencies, pClaim.Dependencies) ||
			!maps.Equal(cClaim.DependencySnapshots, pClaim.DependencySnapshots)) {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q mutated at unchanged revision %d (epoch %d)",
					ref.GraphID, cid, cClaim.Revision, ref.Epoch))
		}
	}
	return nil
}

func validateGuardRequest(req contract.GuardRequest) error {
	if err := contract.ValidateID(req.Namespace); err != nil {
		return err
	}
	if req.StepID != "" {
		if err := contract.ValidateID(req.StepID); err != nil {
			return err
		}
	}
	if req.RunKey != "" {
		if err := contract.ValidateKey(req.RunKey); err != nil {
			return err
		}
	}
	if req.At.IsZero() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "guard evaluation requires non-zero explicit UTC timestamp")
	}
	if req.Stage != contract.GuardStageEligible && req.Stage != contract.GuardStagePreDispatch {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("invalid guard stage %q", req.Stage))
	}
	return validateGuardSpec(req.Guard)
}

func validateGuardSpec(g contract.GuardSpec) error {
	if err := contract.ValidateID(g.Graph); err != nil {
		return err
	}
	if len(g.Claims) == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "requires_fresh guard must list at least one claim")
	}
	for _, cid := range g.Claims {
		if err := contract.ValidateID(cid); err != nil {
			return err
		}
	}
	if !g.OnStale.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, fmt.Sprintf("invalid guard on_stale policy %q", g.OnStale))
	}
	if g.WaitDeadlineS < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration, "guard wait_deadline_s must be >= 0")
	}
	return nil
}

func normalizeClaimList(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func isSelfWaitBinding(bindings map[string]contract.MaintenanceSpec, graphID, claimID, targetID string) bool {
	if targetID == "" || len(bindings) == 0 {
		return false
	}
	b, ok := bindings[claimID]
	if !ok {
		return false
	}
	if b.Graph != "" && b.Graph != graphID {
		return false
	}
	return b.Target == targetID
}

func guardWaitOwnerKey(runKey contract.Key, stepID string) string {
	return string(runKey) + ":" + stepID
}

func hasStaleAncestor(snap contract.Snapshot, claimID string, staleSet map[string]bool) bool {
	visited := make(map[string]bool)
	var walk func(id string) bool
	walk = func(id string) bool {
		cv, ok := snap.Claims[id]
		if !ok {
			return false
		}
		for _, dep := range cv.Dependencies {
			if visited[dep] {
				continue
			}
			visited[dep] = true
			if staleSet[dep] {
				return true
			}
			if walk(dep) {
				return true
			}
		}
		return false
	}
	return walk(claimID)
}

func computeClaimFingerprint(graphID string, epoch uint64, targetID string, snap contract.Snapshot) (contract.Digest, error) {
	sub, err := collectGuardedSubgraph(snap, []string{targetID})
	if err != nil {
		return "", err
	}
	entries := make([]contract.ClaimPinEntry, 0, len(sub.orderedIDs))
	for _, id := range sub.orderedIDs {
		cv := snap.Claims[id]
		deps := slices.Clone(cv.Dependencies)
		slices.Sort(deps)
		depSnaps := make([]contract.DepSnapshotPin, 0, len(cv.DependencySnapshots))
		for _, depID := range deps {
			if ds, ok := cv.DependencySnapshots[depID]; ok {
				depSnaps = append(depSnaps, ds)
			}
		}
		entries = append(entries, contract.ClaimPinEntry{
			ID:                  cv.ID,
			Revision:            cv.Revision,
			EvidenceSHA256:      string(cv.EvidenceSHA256),
			ExpiryUTC:           contract.FormatUTC(cv.Expiry.UTC()),
			Revoked:             cv.Revoked,
			Dependencies:        deps,
			DependencySnapshots: depSnaps,
		})
	}
	return contract.SnapshotFingerprint(graphID, epoch, targetID, entries)
}

func sameSortedStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	return slices.Equal(sa, sb)
}

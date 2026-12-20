package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/store"
)

// repairMeta persists the frozen preimage, transitive ancestors, binding, and
// dispatch-time expiry state needed to enrich executor commands and drive
// two-store conditional Vestigium applies across restarts.
type repairMeta struct {
	RepairKey                  contract.Key             `json:"repair_key"`
	EffectKey                  contract.Key             `json:"effect_key"`
	Attempt                    int                      `json:"attempt"`
	Graph                      contract.GraphRef        `json:"graph"`
	ClaimID                    string                   `json:"claim_id"`
	ExpectedPreimage           contract.ClaimPinEntry   `json:"expected_preimage"`
	ExpectedAncestors          []contract.ClaimPinEntry `json:"expected_ancestors"`
	ExpectedFingerprint        contract.Digest          `json:"expected_fingerprint"`
	TargetWasExpiredAtDispatch bool                     `json:"target_was_expired_at_dispatch"`
	Binding                    contract.MaintenanceSpec `json:"binding"`
	BindingDigest              contract.Digest          `json:"binding_digest"`
	PolicyDigest               contract.Digest          `json:"policy_digest"`
}

// guardDispatchMeta persists the exact ClaimPins evaluated immediately before
// dispatch so read-only guarded workflow outputs can be fenced after restart.
type guardDispatchMeta struct {
	EffectKey      contract.Key                 `json:"effect_key"`
	RunKey         contract.Key                 `json:"run_key"`
	StepID         string                       `json:"step_id"`
	GraphEpoch     uint64                       `json:"graph_epoch"`
	SnapshotDigest contract.Digest              `json:"snapshot_digest,omitempty"`
	ClaimPins      map[string]contract.ClaimPin `json:"claim_pins"`
}

// engineExecutorResolver wraps a user/adapter ExecutorResolver to enrich
// maintenance repair commands with EvidenceNode & InputFingerprint, enforce
// those pins on Verify, and record pre-dispatch ClaimPins for output fencing.
type engineExecutorResolver struct {
	inner dispatch.ExecutorResolver
	store *store.SQLiteStore
	clock contract.Clock
}

func (r *engineExecutorResolver) ResolveExecutor(target contract.TargetSpec) (contract.Executor, error) {
	if r == nil || r.inner == nil {
		return DisabledExecutorResolver{}.ResolveExecutor(target)
	}
	ex, err := r.inner.ResolveExecutor(target)
	if err != nil {
		return nil, err
	}
	return &engineExecutorWrapper{
		inner: ex,
		store: r.store,
		clock: r.clock,
	}, nil
}

type engineExecutorWrapper struct {
	inner contract.Executor
	store *store.SQLiteStore
	clock contract.Clock
}

func (w *engineExecutorWrapper) Capabilities(ctx context.Context) (contract.ExecutorCapabilities, error) {
	return w.inner.Capabilities(ctx)
}

func (w *engineExecutorWrapper) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if w.store != nil && cmd.EffectKey != "" && cmd.Namespace != "" {
		meta, ok, err := loadRepairMeta(ctx, w.store, cmd.Namespace, cmd.EffectKey)
		if err != nil {
			return "", err
		}
		if ok {
			if cmd.EvidenceNode == "" && meta.Binding.Node != "" {
				cmd.EvidenceNode = meta.Binding.Node
			}
			if cmd.InputFingerprint == "" && meta.ExpectedFingerprint != "" {
				cmd.InputFingerprint = meta.ExpectedFingerprint
			}
		}
		if len(cmd.ClaimPins) > 0 {
			var epoch uint64
			for _, p := range cmd.ClaimPins {
				if p.GraphEpoch > 0 {
					epoch = p.GraphEpoch
					break
				}
			}
			now := time.Now().UTC()
			if w.clock != nil {
				now = w.clock.Now().UTC()
			}
			if err := saveGuardDispatchMeta(ctx, w.store, cmd.Namespace, guardDispatchMeta{
				EffectKey:  cmd.EffectKey,
				RunKey:     cmd.RunKey,
				StepID:     cmd.StepID,
				GraphEpoch: epoch,
				ClaimPins:  maps.Clone(cmd.ClaimPins),
			}, now); err != nil {
				return "", err
			}
		}
	}
	return w.inner.Start(ctx, cmd)
}

func (w *engineExecutorWrapper) Lookup(ctx context.Context, key contract.Key) (contract.Observation, error) {
	return w.inner.Lookup(ctx, key)
}

func (w *engineExecutorWrapper) Inspect(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	return w.inner.Inspect(ctx, h)
}

func (w *engineExecutorWrapper) Cancel(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	return w.inner.Cancel(ctx, h)
}

func (w *engineExecutorWrapper) Verify(ctx context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	if w.store != nil && expected.EffectKey != "" && expected.Namespace != "" &&
		(expected.EvidenceNode == "" || expected.InputFingerprint == "") {
		meta, ok, err := loadRepairMeta(ctx, w.store, expected.Namespace, expected.EffectKey)
		if err != nil {
			return contract.Evidence{}, err
		}
		if ok {
			if expected.EvidenceNode == "" && meta.Binding.Node != "" {
				expected.EvidenceNode = meta.Binding.Node
			}
			if expected.InputFingerprint == "" && meta.ExpectedFingerprint != "" {
				expected.InputFingerprint = meta.ExpectedFingerprint
			}
		}
	}
	return w.inner.Verify(ctx, expected, obs)
}

type engineTargetCapabilities struct {
	execs dispatch.ExecutorResolver
}

func (c *engineTargetCapabilities) TargetCapabilities(ctx context.Context, target contract.TargetSpec) (contract.ExecutorCapabilities, error) {
	if c == nil || c.execs == nil {
		return contract.ExecutorCapabilities{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("no executor configured for target %q", target.ID))
	}
	ex, err := c.execs.ResolveExecutor(target)
	if err != nil {
		return contract.ExecutorCapabilities{}, err
	}
	return ex.Capabilities(ctx)
}

func saveRepairMeta(ctx context.Context, st *store.SQLiteStore, meta repairMeta, now time.Time) error {
	payload, err := json.Marshal(meta)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal repair metadata", err)
	}
	dig, err := contract.CanonicalDigest(string(payload))
	if err != nil {
		return err
	}
	return st.SaveDefinition(ctx, store.DefinitionRow{
		Kind:            defKindRepairMeta,
		Namespace:       meta.Graph.Namespace,
		DefID:           string(meta.EffectKey),
		Version:         1,
		Digest:          dig,
		CompilerVersion: contract.CompilerVersionV1,
		PayloadJSON:     payload,
		CreatedAt:       now.UTC(),
	})
}

func loadRepairMeta(ctx context.Context, st *store.SQLiteStore, namespace string, effectKey contract.Key) (repairMeta, bool, error) {
	row, ok, err := st.GetDefinition(ctx, defKindRepairMeta, namespace, string(effectKey), 1)
	if err != nil || !ok {
		return repairMeta{}, false, err
	}
	var meta repairMeta
	if err := unmarshalExactInts(row.PayloadJSON, &meta); err != nil {
		return repairMeta{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode repair metadata", err)
	}
	return meta, true, nil
}

func saveGuardDispatchMeta(ctx context.Context, st *store.SQLiteStore, namespace string, meta guardDispatchMeta, now time.Time) error {
	payload, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	dig, err := contract.CanonicalDigest(string(payload))
	if err != nil {
		return err
	}
	return st.SaveDefinition(ctx, store.DefinitionRow{
		Kind:            defKindGuardPins,
		Namespace:       namespace,
		DefID:           string(meta.EffectKey),
		Version:         1,
		Digest:          dig,
		CompilerVersion: contract.CompilerVersionV1,
		PayloadJSON:     payload,
		CreatedAt:       now.UTC(),
	})
}

func loadGuardDispatchMeta(ctx context.Context, st *store.SQLiteStore, namespace string, effectKey contract.Key) (guardDispatchMeta, bool, error) {
	row, ok, err := st.GetDefinition(ctx, defKindGuardPins, namespace, string(effectKey), 1)
	if err != nil || !ok {
		return guardDispatchMeta{}, false, err
	}
	var meta guardDispatchMeta
	if err := unmarshalExactInts(row.PayloadJSON, &meta); err != nil {
		return guardDispatchMeta{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode guard dispatch metadata", err)
	}
	return meta, true, nil
}

// initMaintenanceAndGuards wires Vestigium graph refs, union activation policy
// validation, capability negotiation, maintenance.Planner, guards.Evaluator,
// and exclusive <graph>.recheck.lock ownership into Engine.
func (e *Engine) initMaintenanceAndGuards(ctx context.Context, cfg Config) error {
	e.graphs = make(map[string]contract.GraphRef)
	e.maintByGraph = make(map[string]map[string]contract.MaintenanceSpec)
	e.graphSpecs = make(map[string]contract.GraphSpec)

	if e.compiled != nil {
		for _, gs := range e.compiled.Normalized.Registry.Graphs {
			e.graphSpecs[gs.ID] = gs
			if ref, ok := e.compiled.ResolvedGraphs[gs.ID]; ok {
				if ref.Namespace == "" {
					ref.Namespace = e.namespace
				}
				if ref.Epoch == 0 {
					ref.Epoch = gs.Epoch
				}
				if ref.Epoch == 0 {
					ref.Epoch = 1
				}
				e.graphs[gs.ID] = ref
			} else {
				ep := gs.Epoch
				if ep == 0 {
					ep = 1
				}
				e.graphs[gs.ID] = contract.GraphRef{
					Namespace:        e.namespace,
					GraphID:          gs.ID,
					Epoch:            ep,
					StorageAlias:     gs.StorageAlias,
					ExpectedIdentity: gs.ExpectedIdentity,
				}
			}
		}
		for _, m := range e.compiled.Normalized.Registry.Maintenance {
			if e.maintByGraph[m.Graph] == nil {
				e.maintByGraph[m.Graph] = make(map[string]contract.MaintenanceSpec)
			}
			e.maintByGraph[m.Graph][m.Claim] = m
		}
	}
	for gid, ref := range cfg.Graphs {
		if ref.Namespace == "" {
			ref.Namespace = e.namespace
		}
		if ref.GraphID == "" {
			ref.GraphID = gid
		}
		if ref.Epoch == 0 {
			if gs, ok := e.graphSpecs[gid]; ok && gs.Epoch > 0 {
				ref.Epoch = gs.Epoch
			} else {
				ref.Epoch = 1
			}
		}
		e.graphs[gid] = ref
	}

	// Auto-wire real Vestigium *apply.Applier when live compiled bindings resolve
	// local graph files and no explicit ClaimPort was injected.
	if e.claims == nil && !cfg.ReadOnly && e.compiled != nil && e.compiled.Live && len(e.compiled.ResolvedGraphs) > 0 {
		ap, err := apply.New(apply.Config{
			Store:                 e.store,
			Clock:                 e.clock,
			Authorizer:            e.authz,
			Principal:             e.principal,
			Faults:                cfg.CrashHook,
			RequireRecordedEffect: true,
			ExpectedEpochFn:       e.expectedGraphEpoch,
		})
		if err != nil {
			return err
		}
		e.claims = ap
		e.applier = ap
	} else if ap, ok := e.claims.(*apply.Applier); ok {
		e.applier = ap
	}

	// Validate union of runtime + claim policy, guard specs, and adapter
	// capabilities BEFORE acquiring locks or starting any work (docs/vestigium.md).
	if err := e.validateActivationUnionLocked(ctx, cfg); err != nil {
		return err
	}

	if e.claims == nil {
		return nil
	}

	// Populate StaticGraphResolver for guards.Evaluator.
	resolver := guards.NewStaticGraphResolver()
	for _, gid := range sortedGraphIDs(e.graphs) {
		ref := e.graphs[gid]
		gs := e.graphSpecs[gid]
		if err := resolver.Register(guards.GraphConfig{
			Ref:               ref,
			RequireRevocation: gs.RequireRevocation || cfg.RequireRevocation,
			Bindings:          e.maintByGraph[gid],
		}); err != nil {
			return err
		}
	}
	e.graphResolver = resolver

	if !cfg.ReadOnly {
		planner, err := maintenance.New(maintenance.Config{
			Store:          e.store,
			Observer:       e.claims,
			Scheduler:      e.scheduler,
			Principal:      e.principal,
			PolicyDigest:   e.policyDigest,
			SweepIntervalS: cfg.SweepIntervalS,
		})
		if err != nil {
			return err
		}
		e.planner = planner
	}

	if e.guard == nil {
		capProv := cfg.TargetCapabilities
		if capProv == nil && cfg.Executors != nil {
			capProv = &engineTargetCapabilities{execs: e.executors}
		}
		eval, err := guards.New(guards.Config{
			Observer:         e.claims,
			Graphs:           e.graphResolver,
			Repairs:          e.planner,
			Store:            e.store,
			Scheduler:        e.scheduler,
			Capabilities:     capProv,
			Authorizer:       e.authz,
			Clock:            e.clock,
			Principal:        e.principal,
			PolicyDigest:     e.policyDigest,
			MaxWaitDeadlineS: cfg.MaxWaitDeadlineS,
		})
		if err != nil {
			return err
		}
		e.guard = eval
		e.guardEval = eval
	} else if eval, ok := e.guard.(*guards.Evaluator); ok {
		e.guardEval = eval
	}

	// Acquire exclusive <graph>.recheck.lock for managed graphs on live activation
	// or when explicitly requested (C13).
	wantLocks := !cfg.ReadOnly && (cfg.AcquireSchedulerLocks || (e.compiled != nil && e.compiled.Live))
	if wantLocks {
		locker, hasLocker := e.claims.(contract.SchedulerLocker)
		for _, gid := range sortedGraphIDs(e.graphs) {
			if len(e.maintByGraph[gid]) == 0 {
				continue
			}
			ref := e.graphs[gid]
			if ref.ResolvedPath == "" {
				continue
			}
			if !hasLocker {
				e.releaseSchedulerLocksLocked()
				return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("graph %q requires exclusive scheduler lock but claim adapter lacks SchedulerLocker", gid))
			}
			lk, err := locker.AcquireSchedulerLock(ctx, ref.ResolvedPath)
			if err != nil {
				e.releaseSchedulerLocksLocked()
				return err
			}
			e.schedLocks = append(e.schedLocks, lk)
		}
	}

	return nil
}

func (e *Engine) expectedGraphEpoch(namespace, graphID string) (uint64, bool) {
	if e.namespace != "" && namespace != "" && namespace != e.namespace {
		return 0, false
	}
	if ref, ok := e.graphs[graphID]; ok && ref.Epoch > 0 {
		return ref.Epoch, true
	}
	return 0, false
}

func (e *Engine) validateActivationUnionLocked(ctx context.Context, cfg Config) error {
	if e.compiled == nil || cfg.ReadOnly {
		return nil
	}
	enforcePolicy := cfg.ValidateUnionPolicy || e.claims != nil
	if !enforcePolicy {
		return nil
	}

	reg := e.compiled.Normalized.Registry
	ns := reg.Namespace
	maxWait := cfg.MaxWaitDeadlineS
	if maxWait <= 0 {
		maxWait = guards.DefaultMaxWaitDeadlineS
	}

	// 1. Negotiate claim adapter capabilities for every declared graph.
	if e.claims != nil {
		caps, err := e.claims.Capabilities(ctx)
		if err != nil {
			return err
		}
		for _, g := range reg.Graphs {
			spec := g
			if cfg.RequireRevocation {
				spec.RequireRevocation = true
			}
			hasMaint := len(e.maintByGraph[g.ID]) > 0
			if err := observe.NegotiateActivation(spec, hasMaint, caps); err != nil {
				return err
			}
		}
	}

	// Resolve target capabilities helper (optional when Executors is nil).
	resolveTargetCaps := func(target contract.TargetSpec) (*contract.ExecutorCapabilities, error) {
		if cfg.TargetCapabilities != nil {
			caps, err := cfg.TargetCapabilities.TargetCapabilities(ctx, target)
			if err != nil {
				return nil, err
			}
			return &caps, nil
		}
		if cfg.Executors != nil {
			ex, err := e.executors.ResolveExecutor(target)
			if err != nil {
				return nil, err
			}
			caps, err := ex.Capabilities(ctx)
			if err != nil {
				return nil, err
			}
			return &caps, nil
		}
		return nil, nil
	}

	// 2. Validate workflow runtime grants + static guard invariants.
	for _, wf := range reg.Workflows {
		if wf.On != nil && e.authz != nil {
			if err := e.authz.Authorize(ctx, contract.AuthzRequest{
				Principal:    e.principal,
				Capability:   contract.CapSubscribe,
				Namespace:    ns,
				Source:       wf.On.Source,
				Topic:        wf.On.Type,
				PolicyDigest: e.policyDigest,
			}); err != nil {
				return err
			}
		}
		for _, step := range wf.Steps {
			target, ok := e.compiled.ResolvedTargets[step.Target]
			if !ok {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
					fmt.Sprintf("workflow %q step %q references unknown target %q", wf.ID, step.ID, step.Target))
			}
			if e.authz != nil {
				if err := e.authz.Authorize(ctx, contract.AuthzRequest{
					Principal:    e.principal,
					Capability:   contract.CapStart,
					Namespace:    ns,
					TargetID:     step.Target,
					PolicyDigest: e.policyDigest,
				}); err != nil {
					return err
				}
			}
			if step.RequiresFresh != nil {
				if e.authz != nil {
					if err := e.authz.Authorize(ctx, contract.AuthzRequest{
						Principal:    e.principal,
						Capability:   contract.CapReadEvidence,
						Namespace:    ns,
						GraphID:      step.RequiresFresh.Graph,
						TargetID:     step.Target,
						PolicyDigest: e.policyDigest,
					}); err != nil {
						return err
					}
				}
				caps, cerr := resolveTargetCaps(target)
				if cerr != nil {
					return cerr
				}
				if err := guards.ValidateStepGuard(step, target, e.maintByGraph[step.RequiresFresh.Graph], caps, maxWait); err != nil {
					return err
				}
			}
		}
	}

	// 3. Validate maintenance bindings union policy: CapStart + CapReadEvidence +
	//    CapMutateClaim + VerifyAccepted support on bound targets.
	for _, m := range reg.Maintenance {
		target, ok := e.compiled.ResolvedTargets[m.Target]
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("maintenance binding (%s/%s) references unknown target %q", m.Graph, m.Claim, m.Target))
		}
		if target.Verify != contract.VerifyAccepted {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonVerifyLevelLow,
				fmt.Sprintf("maintenance target %q must require verify=accepted, got %q", target.ID, target.Verify))
		}
		if e.authz != nil {
			for _, req := range []contract.AuthzRequest{
				{Principal: e.principal, Capability: contract.CapStart, Namespace: ns, TargetID: m.Target, PolicyDigest: e.policyDigest},
				{Principal: e.principal, Capability: contract.CapReadEvidence, Namespace: ns, GraphID: m.Graph, TargetID: m.Target, PolicyDigest: e.policyDigest},
				{Principal: e.principal, Capability: contract.CapMutateClaim, Namespace: ns, GraphID: m.Graph, PolicyDigest: e.policyDigest},
			} {
				if err := e.authz.Authorize(ctx, req); err != nil {
					return err
				}
			}
		}
		caps, cerr := resolveTargetCaps(target)
		if cerr != nil {
			return cerr
		}
		if caps != nil && !caps.SupportsVerifyLevel(contract.VerifyAccepted) {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("maintenance target %q adapter %q lacks verify=accepted capability", target.ID, caps.Adapter))
		}
	}
	return nil
}

func (e *Engine) baselineReconcileFreshGraphsLocked(ctx context.Context) error {
	if e.readOnly || e.planner == nil || len(e.graphs) == 0 {
		return nil
	}
	paused, err := e.isPausedLocked(ctx)
	if err != nil || paused {
		return err
	}
	now := e.clock.Now().UTC()
	for _, gid := range sortedGraphIDs(e.graphs) {
		ref := e.graphs[gid]
		unresolved, err := e.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
		if err != nil {
			return err
		}
		if len(unresolved) > 0 {
			// Unresolved intents exist from a prior crash; defer to RecoverOnStartup.
			continue
		}
		prevObs, err := e.store.ListObservations(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
		if err != nil {
			return err
		}
		if len(prevObs) > 0 {
			// Already initialized previously; RecoverOnStartup drives catch-up.
			continue
		}
		if _, _, err := e.reconcileGraphLocked(ctx, gid, now); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) releaseSchedulerLocksLocked() {
	for i := len(e.schedLocks) - 1; i >= 0; i-- {
		if e.schedLocks[i] != nil {
			_ = e.schedLocks[i].Release()
		}
	}
	e.schedLocks = nil
}

// Planner exposes the maintenance Planner when configured.
func (e *Engine) Planner() *maintenance.Planner { return e.planner }

// Applier exposes the Vestigium conditional Applier when configured.
func (e *Engine) Applier() *apply.Applier { return e.applier }

// GuardEvaluator exposes the freshness Guard Evaluator when configured.
func (e *Engine) GuardEvaluator() *guards.Evaluator { return e.guardEval }

// LookupRepairMeta returns the claim ID and preimage revision for an enqueued
// maintenance repair effect, if effectKey belongs to a claim repair.
func (e *Engine) LookupRepairMeta(ctx context.Context, effectKey contract.Key) (claimID string, preimageRev uint64, ok bool) {
	ctx = ensureContext(ctx)
	if e.store == nil || e.namespace == "" || effectKey == "" {
		return "", 0, false
	}
	meta, found, err := loadRepairMeta(ctx, e.store, e.namespace, effectKey)
	if err != nil || !found {
		return "", 0, false
	}
	return meta.ClaimID, meta.ExpectedPreimage.Revision, true
}

// DrainLastApplyOutcome returns and clears the most recent Vestigium apply or
// crash-recovery outcome status observed by this Engine.
func (e *Engine) DrainLastApplyOutcome() contract.ApplyStatus {
	e.noticeMu.Lock()
	defer e.noticeMu.Unlock()
	out := e.lastApplyOutcome
	e.lastApplyOutcome = ""
	return out
}

func (e *Engine) setLastApplyOutcome(status contract.ApplyStatus) {
	if status == "" {
		return
	}
	e.noticeMu.Lock()
	e.lastApplyOutcome = status
	e.noticeMu.Unlock()
}

// ObserveGraph performs a strictly read-only explicit-time observation of
// graphID without acquiring scheduler locks or mutating any state.
func (e *Engine) ObserveGraph(ctx context.Context, graphID string, at time.Time) (contract.Snapshot, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	claims := e.claims
	ref, ok := e.graphs[graphID]
	clk := e.clock
	e.mu.Unlock()

	if !ok {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
			fmt.Sprintf("graph %q is not registered", graphID))
	}
	if at.IsZero() {
		at = clk.Now().UTC()
	}
	if claims == nil {
		if ref.ResolvedPath == "" {
			return contract.Snapshot{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("graph %q has no claim adapter or resolved path", graphID))
		}
		return observe.New(observe.Config{}).Observe(ctx, ref, at.UTC())
	}
	return claims.Observe(ctx, ref, at.UTC())
}

// Plan computes a strictly read-only contract.PlanReport for graphID at explicit
// UTC time at (defaulting to Engine clock). Never acquires locks, mutates graphs,
// starts agents, or opens network connections (docs/vestigium.md, docs/operations.md).
func (e *Engine) Plan(ctx context.Context, graphID string, at time.Time) (contract.PlanReport, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	ref, ok := e.graphs[graphID]
	bindings := maps.Clone(e.maintByGraph[graphID])
	claims := e.claims
	az := e.authz
	principal := e.principal
	polDig := e.policyDigest
	clk := e.clock
	e.mu.Unlock()

	if !ok {
		return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
			fmt.Sprintf("graph %q is not registered", graphID))
	}
	if az != nil {
		if err := az.Authorize(ctx, contract.AuthzRequest{
			Principal:    principal,
			Capability:   contract.CapReadEvidence,
			Namespace:    ref.Namespace,
			GraphID:      ref.GraphID,
			PolicyDigest: polDig,
		}); err != nil {
			return contract.PlanReport{}, err
		}
	}
	if at.IsZero() {
		at = clk.Now().UTC()
	}
	if claims == nil {
		if ref.ResolvedPath == "" {
			return contract.PlanReport{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("graph %q has no claim adapter or resolved path", graphID))
		}
		return observe.PlanGraphFile(ctx, nil, ref, at.UTC(), bindings)
	}
	snap, err := claims.Observe(ctx, ref, at.UTC())
	if err != nil {
		return contract.PlanReport{}, err
	}
	return observe.PlanOffline(snap, bindings)
}

// PlanOffline computes a strictly read-only contract.PlanReport directly from
// raw registry JSON + local graph file without opening SQLite, acquiring any
// scheduler or writer locks, starting agents, or touching the network.
func PlanOffline(ctx context.Context, opts PlanOptions) (contract.PlanReport, error) {
	ctx = ensureContext(ctx)
	if len(opts.RawRegistry) == 0 {
		return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "plan requires non-empty RawRegistry")
	}
	if opts.At.IsZero() {
		return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "plan requires explicit non-zero UTC --at timestamp")
	}
	_, comp, err := ValidateRegistry(opts.RawRegistry, nil, nil)
	if err != nil {
		return contract.PlanReport{}, err
	}
	reg := comp.Normalized.Registry
	graphID := strings.TrimSpace(opts.GraphID)
	if graphID == "" {
		if len(reg.Graphs) == 1 {
			graphID = reg.Graphs[0].ID
		} else {
			return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--graph is required when registry declares 0 or >1 graphs")
		}
	}
	var gSpec *contract.GraphSpec
	for i := range reg.Graphs {
		if reg.Graphs[i].ID == graphID {
			cp := reg.Graphs[i]
			gSpec = &cp
			break
		}
	}
	if gSpec == nil {
		return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("graph %q not declared in registry", graphID))
	}

	graphPath := strings.TrimSpace(opts.GraphPath)
	if graphPath == "" && opts.Bindings != nil {
		if gb, ok := opts.Bindings.Graphs[gSpec.StorageAlias]; ok {
			graphPath = gb.ResolvedPath
		}
	}
	if graphPath == "" {
		return contract.PlanReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
			fmt.Sprintf("no local graph file resolved for graph %q (storage_alias %q); provide --graph-file or --bindings", graphID, gSpec.StorageAlias))
	}
	epoch := opts.GraphEpoch
	if epoch == 0 {
		epoch = gSpec.Epoch
	}
	if epoch == 0 {
		epoch = 1
	}
	ref := contract.GraphRef{
		Namespace:        reg.Namespace,
		GraphID:          gSpec.ID,
		Epoch:            epoch,
		StorageAlias:     gSpec.StorageAlias,
		ResolvedPath:     graphPath,
		ExpectedIdentity: gSpec.ExpectedIdentity,
	}
	bindings := make(map[string]contract.MaintenanceSpec)
	for _, m := range reg.Maintenance {
		if m.Graph == graphID {
			bindings[m.Claim] = m
		}
	}
	return observe.PlanGraphFile(ctx, opts.Observer, ref, opts.At.UTC(), bindings)
}

// TriggerHint processes a trusted change hint for graphID with concurrent-hint
// coalescing in maintenance.Planner, then enqueues ready-frontier repairs and
// drains if unpaused (C09).
func (e *Engine) TriggerHint(ctx context.Context, graphID string) ([]maintenance.ReconcileResult, bool, DrainSummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	if e.readOnly {
		e.mu.Unlock()
		return nil, false, DrainSummary{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot trigger hint on read-only engine")
	}
	planner := e.planner
	ref, ok := e.graphs[graphID]
	bindings := maps.Clone(e.maintByGraph[graphID])
	clk := e.clock
	e.mu.Unlock()

	if planner == nil {
		return nil, false, DrainSummary{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "maintenance planner not configured")
	}
	if !ok {
		return nil, false, DrainSummary{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing, fmt.Sprintf("graph %q not registered", graphID))
	}

	results, coalesced, err := planner.TriggerHint(ctx, ref, bindings, clk)
	if err != nil {
		return results, coalesced, DrainSummary{}, err
	}
	if coalesced {
		return results, true, DrainSummary{}, nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock.Now().UTC()
	for _, res := range results {
		if _, err := e.applyReconcileResultLocked(ctx, ref, res, now); err != nil {
			return results, false, DrainSummary{}, err
		}
	}
	if len(results) > 0 {
		if err := e.recordSweepAtLocked(ctx, now); err != nil {
			return results, false, DrainSummary{}, err
		}
	}
	dr, derr := e.drainLocked(ctx)
	return results, false, dr, derr
}

// Sweep runs one explicit maintenance reconciliation pass for graphID and drains.
func (e *Engine) Sweep(ctx context.Context, graphID string) (maintenance.ReconcileResult, DrainSummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return maintenance.ReconcileResult{}, DrainSummary{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot sweep read-only engine")
	}
	if e.planner == nil {
		return maintenance.ReconcileResult{}, DrainSummary{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "maintenance planner not configured")
	}
	res, _, err := e.reconcileGraphLocked(ctx, graphID, e.clock.Now().UTC())
	if err != nil {
		return res, DrainSummary{}, err
	}
	dr, derr := e.drainLocked(ctx)
	return res, dr, derr
}

// TriggerScheduleOccurrence injects a unique due occurrence for a scheduled
// workflow without advancing the clock or replacing its armed cron timer,
// triggers the workflow if newly committed, and drains (docs/conformance.md).
func (e *Engine) TriggerScheduleOccurrence(ctx context.Context, scheduleID string, version uint64, nominalUTC time.Time) (contract.ScheduledOccurrence, DrainSummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return contract.ScheduledOccurrence{}, DrainSummary{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot trigger schedule on read-only engine")
	}
	if e.namespace == "" {
		return contract.ScheduledOccurrence{}, DrainSummary{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, "engine has no active namespace")
	}
	if version == 0 && e.compiled != nil {
		if wf, ok := e.compiled.Workflows[scheduleID]; ok {
			version = wf.Version
		}
	}
	if version == 0 {
		version = 1
	}
	wf, err := e.loadWorkflowDefLocked(ctx, e.namespace, scheduleID, version)
	if err != nil {
		return contract.ScheduledOccurrence{}, DrainSummary{}, err
	}
	if wf.Schedule == nil {
		return contract.ScheduledOccurrence{}, DrainSummary{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("workflow %s@%d does not declare a schedule", scheduleID, version))
	}
	if nominalUTC.IsZero() {
		nominalUTC = e.clock.Now().UTC()
	}
	occ, inserted, err := e.scheduler.InjectOccurrenceResult(ctx, e.namespace, wf.ID, wf.Version, nominalUTC.UTC())
	if err != nil {
		return contract.ScheduledOccurrence{}, DrainSummary{}, err
	}
	if inserted {
		targets, err := e.loadCurrentTargetsForWorkflowLocked(ctx, e.namespace, wf)
		if err != nil {
			return occ, DrainSummary{}, err
		}
		if err := e.reduceAndCommitLocked(ctx, contract.WorkflowState{}, contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          occ.FiredAt.UTC(),
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			Occurrence:   &occ,
		}); err != nil {
			return occ, DrainSummary{}, err
		}
	}
	dr, derr := e.drainLocked(ctx)
	return occ, dr, derr
}

func (e *Engine) reconcileAllGraphsLocked(ctx context.Context, now time.Time) (int, error) {
	if e.planner == nil || len(e.graphs) == 0 {
		return 0, nil
	}
	totalActions := 0
	for _, gid := range sortedGraphIDs(e.graphs) {
		_, actions, err := e.reconcileGraphLocked(ctx, gid, now)
		if err != nil {
			return totalActions, err
		}
		totalActions += actions
	}
	return totalActions, nil
}

func (e *Engine) reconcileGraphLocked(ctx context.Context, graphID string, now time.Time) (maintenance.ReconcileResult, int, error) {
	if e.planner == nil {
		return maintenance.ReconcileResult{}, 0, nil
	}
	ref, ok := e.graphs[graphID]
	if !ok {
		return maintenance.ReconcileResult{}, 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
			fmt.Sprintf("graph %q not registered", graphID))
	}
	res, err := e.planner.Reconcile(ctx, ref, e.maintByGraph[graphID], now.UTC())
	if err != nil {
		return res, 0, err
	}
	actions, err := e.applyReconcileResultLocked(ctx, ref, res, now.UTC())
	if err != nil {
		return res, actions, err
	}
	if serr := e.recordSweepAtLocked(ctx, now.UTC()); serr != nil {
		return res, actions, serr
	}
	return res, actions, nil
}

func (e *Engine) applyReconcileResultLocked(ctx context.Context, ref contract.GraphRef, res maintenance.ReconcileResult, now time.Time) (int, error) {
	actions := 0

	// 1. Cancel any still-pending (unsent) effects for superseded desired repairs.
	if len(res.SupersededRepairs) > 0 {
		supSet := make(map[contract.Key]bool, len(res.SupersededRepairs))
		for _, rk := range res.SupersededRepairs {
			supSet[rk] = true
		}
		farFuture := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
		pending, err := e.store.ListEffectsByStatus(ctx, contract.EffectPending, farFuture, 1000)
		if err != nil {
			return actions, err
		}
		for _, rec := range pending {
			if supSet[rec.RunKey] && !rec.CancelReq {
				if err := e.store.CommitEffectOutcome(ctx, rec.EffectKey, 0, contract.EffectSuperseded, contract.ReasonSuperseded, "", "", true, now); err != nil {
					if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
						continue
					}
					return actions, err
				}
				actions++
			}
		}
	}

	// 2. Enqueue ready-frontier repairs idempotently (attempt 1) with frozen pins.
	for _, disp := range res.EligibleDispatches {
		inserted, err := e.enqueueRepairDispatchLocked(ctx, ref, res.Snapshot, disp, 1, now)
		if err != nil {
			return actions, err
		}
		if inserted {
			actions++
		}
	}
	return actions, nil
}

func (e *Engine) enqueueRepairDispatchLocked(
	ctx context.Context,
	ref contract.GraphRef,
	snap contract.Snapshot,
	disp maintenance.RepairDispatch,
	attempt int,
	now time.Time,
) (bool, error) {
	if attempt < 1 {
		attempt = 1
	}
	target, err := e.loadTargetSpecLocked(ctx, ref.Namespace, disp.Binding.Target)
	if err != nil {
		return false, err
	}
	prePin, ancPins, expiredAtDispatch, err := buildClaimPinsFromSnapshot(snap, disp.ClaimID)
	if err != nil {
		return false, err
	}
	effKey, err := contract.EffectKey(disp.RepairKey, disp.ClaimID, 0, disp.Binding.Target, attempt)
	if err != nil {
		return false, err
	}
	deadlineS := disp.Binding.DeadlineS
	if deadlineS <= 0 {
		deadlineS = 900
	}
	deadlineAt := now.UTC().Add(time.Duration(deadlineS) * time.Second).UTC()

	ec := contract.EffectCommand{
		EffectKey:  effKey,
		RunKey:     disp.RepairKey,
		Namespace:  ref.Namespace,
		StepID:     disp.ClaimID,
		Iteration:  0,
		MemberID:   disp.Binding.Target,
		Attempt:    attempt,
		Target:     target,
		NotBefore:  now.UTC(),
		DeadlineAt: deadlineAt,
	}
	cmdJSON, err := json.Marshal(ec)
	if err != nil {
		return false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal maintenance effect command", err)
	}
	meta := repairMeta{
		RepairKey:                  disp.RepairKey,
		EffectKey:                  effKey,
		Attempt:                    attempt,
		Graph:                      ref,
		ClaimID:                    disp.ClaimID,
		ExpectedPreimage:           prePin,
		ExpectedAncestors:          ancPins,
		ExpectedFingerprint:        disp.InputFingerprint,
		TargetWasExpiredAtDispatch: expiredAtDispatch,
		Binding:                    disp.Binding,
		BindingDigest:              disp.BindingDigest,
		PolicyDigest:               e.policyDigest,
	}
	if err := saveRepairMeta(ctx, e.store, meta, now); err != nil {
		return false, err
	}

	return e.store.EnqueueEffect(ctx, contract.EffectRecord{
		EffectKey:    effKey,
		RunKey:       disp.RepairKey,
		Namespace:    ref.Namespace,
		StepID:       disp.ClaimID,
		Iteration:    0,
		MemberID:     disp.Binding.Target,
		Attempt:      attempt,
		TargetID:     target.ID,
		TargetDigest: target.ContentDigest,
		Status:       contract.EffectPending,
		NotBefore:    now.UTC(),
		DeadlineAt:   deadlineAt,
		CommandJSON:  cmdJSON,
		CreatedAt:    now.UTC(),
		UpdatedAt:    now.UTC(),
	})
}

func (e *Engine) loadTargetSpecLocked(ctx context.Context, ns, targetID string) (contract.TargetSpec, error) {
	if e.compiled != nil && e.namespace == ns {
		if tgt, ok := e.compiled.ResolvedTargets[targetID]; ok {
			return tgt, nil
		}
	}
	row, ok, err := e.store.GetDefinition(ctx, defKindTarget, ns, targetID, 1)
	if err != nil {
		return contract.TargetSpec{}, err
	}
	if !ok {
		return contract.TargetSpec{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("target %q not found", targetID))
	}
	var tgt contract.TargetSpec
	if err := json.Unmarshal(row.PayloadJSON, &tgt); err != nil {
		return contract.TargetSpec{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode target definition", err)
	}
	return tgt, nil
}

func (e *Engine) syncRepairStartsLocked(ctx context.Context) (int, error) {
	if e.planner == nil {
		return 0, nil
	}
	unresolved, err := e.store.ListUnresolvedEffects(ctx)
	if err != nil {
		return 0, err
	}
	synced := 0
	for _, rec := range unresolved {
		if rec.Handle == "" || (rec.Status != contract.EffectSubmitted && rec.Status != contract.EffectRunning) {
			continue
		}
		meta, ok, err := loadRepairMeta(ctx, e.store, rec.Namespace, rec.EffectKey)
		if err != nil {
			return synced, err
		}
		if !ok {
			continue
		}
		repairs, err := e.store.ListRepairs(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch)
		if err != nil {
			return synced, err
		}
		for _, r := range repairs {
			if r.RepairKey == meta.RepairKey {
				if r.Status == maintenance.RepairDesired || (r.Handle != rec.Handle && r.Status == maintenance.RepairActive) {
					if _, err := e.planner.RecordRepairStarted(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, rec.EffectKey, rec.Handle, rec.Attempt, rec.UpdatedAt.UTC()); err != nil {
						return synced, err
					}
					synced++
				}
				break
			}
		}
	}
	return synced, nil
}

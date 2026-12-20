package admin

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/store"
)

// CompareOfflinePlans compares Eventum's strictly read-only offline PlanReport
// against Vestigium's `dag-ctl recheck --plan` projection on the exact same
// graph snapshot without acquiring any lock or mutating the graph
// (docs/operations.md §Runbook 1, C13, C15).
func CompareOfflinePlans(
	ctx context.Context,
	rawRegistry []byte,
	bindings *registry.HostBindings,
	graphID, graphPath string,
	epoch uint64,
	at time.Time,
	obs *observe.Observer,
) (PlanParityReport, contract.Snapshot, contract.GraphRef, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if at.IsZero() {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{},
			contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "plan comparison requires explicit non-zero UTC timestamp")
	}
	if len(rawRegistry) == 0 {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{},
			contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "plan comparison requires non-empty registry")
	}
	if obs == nil {
		obs = observe.New(observe.Config{})
	}

	_, comp, err := engine.ValidateRegistry(rawRegistry, nil, nil)
	if err != nil {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{}, err
	}
	reg := comp.Normalized.Registry
	gid := strings.TrimSpace(graphID)
	if gid == "" {
		if len(reg.Graphs) == 1 {
			gid = reg.Graphs[0].ID
		} else {
			return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{},
				contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "graph_id is required when registry declares 0 or >1 graphs")
		}
	}
	var gSpec *contract.GraphSpec
	for i := range reg.Graphs {
		if reg.Graphs[i].ID == gid {
			cp := reg.Graphs[i]
			gSpec = &cp
			break
		}
	}
	if gSpec == nil {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{},
			contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("graph %q not declared in registry", gid))
	}

	resolvedPath := strings.TrimSpace(graphPath)
	if resolvedPath == "" && bindings != nil {
		if gb, ok := bindings.Graphs[gSpec.StorageAlias]; ok {
			resolvedPath = gb.ResolvedPath
		}
	}
	if resolvedPath == "" {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{},
			contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing,
				fmt.Sprintf("no local graph file resolved for graph %q (alias %q)", gid, gSpec.StorageAlias))
	}
	canonPath, err := observe.ValidateGraphPath(resolvedPath)
	if err != nil {
		return PlanParityReport{}, contract.Snapshot{}, contract.GraphRef{}, err
	}

	ep := epoch
	if ep == 0 {
		ep = gSpec.Epoch
	}
	if ep == 0 {
		ep = 1
	}
	ref := contract.GraphRef{
		Namespace:        reg.Namespace,
		GraphID:          gid,
		Epoch:            ep,
		StorageAlias:     gSpec.StorageAlias,
		ResolvedPath:     canonPath,
		ExpectedIdentity: gSpec.ExpectedIdentity,
	}

	maintBindings := make(map[string]contract.MaintenanceSpec)
	boundClaims := make(map[string]bool)
	for _, m := range reg.Maintenance {
		if m.Graph == gid {
			maintBindings[m.Claim] = m
			boundClaims[m.Claim] = true
		}
	}

	snap, err := obs.Observe(ctx, ref, at.UTC())
	if err != nil {
		return PlanParityReport{}, contract.Snapshot{}, ref, err
	}
	evPlan, err := observe.PlanOffline(snap, maintBindings)
	if err != nil {
		return PlanParityReport{}, snap, ref, err
	}
	recheckItems := observe.ProjectRecheckPlan(snap, boundClaims)

	recheckByClaim := make(map[string]observe.RecheckParityItem, len(recheckItems))
	for _, it := range recheckItems {
		recheckByClaim[it.ClaimID] = it
	}

	var mismatches []string
	if len(evPlan.Claims) != len(recheckItems) {
		mismatches = append(mismatches, fmt.Sprintf("claim count mismatch: eventum=%d recheck=%d", len(evPlan.Claims), len(recheckItems)))
	}
	for i, pc := range evPlan.Claims {
		if i < len(recheckItems) && recheckItems[i].ClaimID != pc.ClaimID {
			mismatches = append(mismatches, fmt.Sprintf("queue order mismatch at index %d: eventum=%q recheck=%q", i, pc.ClaimID, recheckItems[i].ClaimID))
		}
		ri, ok := recheckByClaim[pc.ClaimID]
		if !ok {
			mismatches = append(mismatches, fmt.Sprintf("claim %q missing from recheck projection", pc.ClaimID))
			continue
		}
		switch pc.Status {
		case "ready":
			if ri.Status != "planned" {
				mismatches = append(mismatches, fmt.Sprintf("claim %q ready in eventum but %q in recheck", pc.ClaimID, ri.Status))
			}
		case "manual":
			if ri.Status != "unbound" {
				mismatches = append(mismatches, fmt.Sprintf("claim %q manual in eventum but %q in recheck", pc.ClaimID, ri.Status))
			}
		case "waiting_dependency":
			// Downstream of a bound stale claim is "planned" in static recheck dry-run
			// and "waiting_dependency" in Eventum's frontier-only scheduler; downstream
			// of an unbound/blocked claim is "blocked" in both.
			if ri.Status != "planned" && ri.Status != "blocked" {
				mismatches = append(mismatches, fmt.Sprintf("claim %q waiting_dependency in eventum but %q in recheck", pc.ClaimID, ri.Status))
			}
		case "quarantined":
			// Revoked claims are quarantined in Eventum even when legacy recheck lacks revocation.
		default:
			mismatches = append(mismatches, fmt.Sprintf("claim %q unexpected plan status %q", pc.ClaimID, pc.Status))
		}
	}

	return PlanParityReport{
		GraphID:        gid,
		GraphEpoch:     ep,
		EvaluatedAt:    at.UTC(),
		ParityOK:       len(mismatches) == 0,
		EventumPlan:    evPlan,
		RecheckProject: recheckItems,
		Mismatches:     mismatches,
	}, snap, ref, nil
}

// AdoptWatcher executes the safe forward adoption runbook before enabling live
// Eventum automation: compare offline plans against `dag-ctl recheck --plan`,
// acquire exclusive `<graph>.recheck.lock` (failing closed with ReasonLockHeld
// if the old watcher is still active), inventory any existing unresolved handles,
// and return the held SchedulerLock for zero-gap handover (docs/operations.md §Runbook 1).
func AdoptWatcher(ctx context.Context, opts AdoptOptions) (AdoptReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.At.IsZero() {
		return AdoptReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "watcher adoption requires explicit non-zero UTC timestamp")
	}
	obs := opts.Observer
	if obs == nil {
		obs = observe.New(observe.Config{})
	}

	// Step 1: Strictly read-only offline plan parity comparison BEFORE acquiring any lock.
	parity, _, ref, err := CompareOfflinePlans(ctx, opts.RawRegistry, opts.Bindings, opts.GraphID, opts.GraphPath, opts.GraphEpoch, opts.At.UTC(), obs)
	if err != nil {
		return AdoptReport{}, err
	}
	ns := opts.Namespace
	if ns == "" {
		ns = ref.Namespace
	}
	if opts.Authorizer != nil {
		op := strings.TrimSpace(opts.Operator)
		if op == "" {
			return AdoptReport{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "watcher adoption requires non-empty operator identity")
		}
		if err := opts.Authorizer.Authorize(ctx, contract.AuthzRequest{
			Principal:    op,
			Capability:   contract.CapAdminister,
			Namespace:    ns,
			GraphID:      ref.GraphID,
			PolicyDigest: opts.PolicyDigest,
		}); err != nil {
			return AdoptReport{}, err
		}
	}
	if !parity.ParityOK {
		return AdoptReport{Parity: parity, GraphRef: ref}, contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidRegistry,
			fmt.Sprintf("offline plan parity check failed before adoption: %s", strings.Join(parity.Mismatches, "; ")))
	}

	// Step 2: Acquire exclusive <graph>.recheck.lock (never run two writers).
	lock, err := obs.AcquireSchedulerLock(ctx, ref.ResolvedPath)
	if err != nil {
		return AdoptReport{Parity: parity, GraphRef: ref}, err
	}

	// Step 3: Re-observe graph once exclusive ownership is secured to capture authoritative digest.
	snap, err := obs.Observe(ctx, ref, opts.At.UTC())
	if err != nil {
		_ = lock.Release()
		return AdoptReport{}, err
	}

	// Step 4: Inventory existing unresolved handles if an Eventum store exists.
	var inv *HandleInventory
	st := opts.Store
	ownsStore := false
	if st == nil && strings.TrimSpace(opts.DBPath) != "" {
		opened, oerr := store.Open(ctx, opts.DBPath, store.Options{ReadOnly: true})
		if oerr != nil {
			_ = lock.Release()
			return AdoptReport{}, oerr
		}
		st = opened
		ownsStore = true
	}
	if st != nil {
		graphs := map[string]contract.GraphRef{ref.GraphID: ref}
		exported, eerr := ExportUnresolvedHandles(ctx, st, ns, graphs, opts.At.UTC())
		if ownsStore {
			_ = st.Close()
		}
		if eerr != nil {
			_ = lock.Release()
			return AdoptReport{}, eerr
		}
		inv = &exported
	}

	return AdoptReport{
		Parity:      parity,
		GraphRef:    ref,
		GraphDigest: snap.GraphDigest,
		LockPath:    lock.Path(),
		Lock:        lock,
		Inventory:   inv,
		ObservedAt:  opts.At.UTC(),
	}, nil
}

// RollbackToWatcher executes the safe rollback runbook to hand exclusive graph
// ownership back to the previous watcher without dual dispatch or lost handles:
// pause admissions -> optionally drain cancellations/completions -> export
// unresolved handles inventory -> audit -> close Engine (releasing
// `<graph>.recheck.lock` LAST) -> optionally verify lock is free (docs/operations.md §Runbook 1, C13, C15).
func RollbackToWatcher(ctx context.Context, eng *engine.Engine, opts RollbackOptions) (RollbackReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if eng == nil {
		return RollbackReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "rollback requires non-nil Engine")
	}
	op := strings.TrimSpace(opts.Operator)
	just := strings.TrimSpace(opts.Justification)
	if op == "" || just == "" {
		return RollbackReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "rollback requires non-empty operator and justification")
	}

	// Step 1: Pause Engine (authorizes CapAdminister and halts all new starts).
	if err := eng.Pause(ctx, op, SanitizeDiagnostic(just, 180)); err != nil {
		return RollbackReport{}, err
	}

	// Step 2: Drain urgent cancellations and active handle reconciliation while paused.
	if opts.DrainBeforeClose {
		if _, err := eng.Drain(ctx); err != nil {
			return RollbackReport{}, err
		}
	}

	now := time.Now().UTC()
	if clk := eng.Clock(); clk != nil {
		now = clk.Now().UTC()
	}

	// Step 3: Export exact unresolved external handle inventory prior to releasing ownership.
	graphs := eng.ManagedGraphs()
	inv, err := ExportUnresolvedHandles(ctx, eng.Store(), eng.Namespace(), graphs, now)
	if err != nil {
		return RollbackReport{}, err
	}
	var invPath string
	if strings.TrimSpace(opts.InventoryOutPath) != "" {
		if err := writeJSONAtomicPrivate(opts.InventoryOutPath, inv); err != nil {
			return RollbackReport{}, err
		}
		invPath = opts.InventoryOutPath
	}

	// Step 4: Persist durable handover audit before closing SQLite.
	released := make([]string, 0, len(graphs))
	for gid := range graphs {
		released = append(released, gid)
	}
	slices.Sort(released)
	if err := eng.Store().AppendAudit(ctx, contract.AuditRecord{
		Namespace:  eng.Namespace(),
		Principal:  op,
		Action:     "watcher_rollback_handover",
		Reason:     contract.ReasonPaused,
		Detail:     fmt.Sprintf("graphs=%d unresolved=%d justification=%s", len(released), inv.TotalUnresolved, SanitizeDiagnostic(just, 140)),
		RecordedAt: now,
	}); err != nil {
		return RollbackReport{}, err
	}

	// Step 5: Close Engine (flushes store, leaves remote handles intact, releases <graph>.recheck.lock LAST).
	if err := eng.Close(); err != nil {
		return RollbackReport{}, err
	}

	// Step 6: Optionally verify previous watcher can immediately acquire every graph lock.
	verifiedFree := false
	if opts.VerifyLockFree && len(released) > 0 {
		obs := opts.Observer
		if obs == nil {
			obs = observe.New(observe.Config{})
		}
		for _, gid := range released {
			ref := graphs[gid]
			if ref.ResolvedPath == "" {
				continue
			}
			l, lerr := obs.AcquireSchedulerLock(ctx, ref.ResolvedPath)
			if lerr != nil {
				return RollbackReport{
					Paused:         true,
					Inventory:      inv,
					InventoryPath:  invPath,
					ReleasedGraphs: released,
					HandedBackAt:   now,
				}, lerr
			}
			if rerr := l.Release(); rerr != nil {
				return RollbackReport{}, rerr
			}
		}
		verifiedFree = true
	}

	return RollbackReport{
		Paused:           true,
		Inventory:        inv,
		InventoryPath:    invPath,
		ReleasedGraphs:   released,
		LockVerifiedFree: verifiedFree,
		HandedBackAt:     now,
	}, nil
}

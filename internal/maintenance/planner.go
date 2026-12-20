package maintenance

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

// Planner performs selective Vestigium claim maintenance reconciliation,
// frontier planning, shared repair coalescing, and expiry timer management.
type Planner struct {
	store          Store
	observer       ClaimObserver
	scheduler      ExpiryScheduler
	principal      string
	policyDigest   contract.Digest
	sweepIntervalS int

	mu    sync.Mutex
	hints map[string]*hintCoalescer
}

type hintCoalescer struct {
	execMu  sync.Mutex
	running bool
	dirty   bool
}

// New constructs a selective maintenance Planner.
func New(cfg Config) (*Planner, error) {
	if cfg.Store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "maintenance planner requires non-nil Store")
	}
	if cfg.Observer == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "maintenance planner requires non-nil Observer")
	}
	principal := cfg.Principal
	if principal == "" {
		principal = AuthorityPrincipal
	}
	polDig := cfg.PolicyDigest
	if polDig == "" {
		d, err := contract.CanonicalDigest("eventum.maintenance/v1")
		if err != nil {
			return nil, err
		}
		polDig = d
	}
	sweepS := cfg.SweepIntervalS
	if sweepS <= 0 {
		sweepS = DefaultSweepIntervalS
	}
	return &Planner{
		store:          cfg.Store,
		observer:       cfg.Observer,
		scheduler:      cfg.Scheduler,
		principal:      principal,
		policyDigest:   polDig,
		sweepIntervalS: sweepS,
		hints:          make(map[string]*hintCoalescer),
	}, nil
}

func (p *Planner) getHintState(ref contract.GraphRef) *hintCoalescer {
	gKey := graphHintKey(ref)
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.hints[gKey]
	if h == nil {
		h = &hintCoalescer{}
		p.hints[gKey] = h
	}
	return h
}

// TriggerHint processes a change hint for ref, coalescing concurrent hints per
// graph cleanly: if a pass is already running, it marks dirty and returns
// coalesced=true so the active scanner runs another pass before exiting (C09).
func (p *Planner) TriggerHint(ctx context.Context, ref contract.GraphRef, bindings map[string]contract.MaintenanceSpec, clk contract.Clock) ([]ReconcileResult, bool, error) {
	if clk == nil {
		clk = contract.SystemClock{}
	}
	h := p.getHintState(ref)

	p.mu.Lock()
	if h.running {
		h.dirty = true
		p.mu.Unlock()
		return nil, true, nil
	}
	h.running = true
	h.dirty = false
	p.mu.Unlock()

	completedCleanly := false
	defer func() {
		if !completedCleanly {
			p.mu.Lock()
			h.running = false
			p.mu.Unlock()
		}
	}()

	var results []ReconcileResult
	for {
		res, err := p.Reconcile(ctx, ref, bindings, clk.Now().UTC())
		if err != nil {
			return results, false, err
		}
		results = append(results, res)

		p.mu.Lock()
		if !h.dirty {
			h.running = false
			completedCleanly = true
			p.mu.Unlock()
			return results, false, nil
		}
		h.dirty = false
		p.mu.Unlock()
	}
}

// Reconcile executes one complete explicit-time selective maintenance pass
// over ref at UTC instant now (docs/vestigium.md §§1-5).
func (p *Planner) Reconcile(ctx context.Context, ref contract.GraphRef, bindings map[string]contract.MaintenanceSpec, now time.Time) (ReconcileResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return ReconcileResult{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "reconcile canceled", err)
		}
	}
	if now.IsZero() {
		return ReconcileResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "reconcile requires non-zero UTC timestamp")
	}
	if err := contract.ValidateID(ref.Namespace); err != nil {
		return ReconcileResult{}, err
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return ReconcileResult{}, err
	}
	if ref.Epoch == 0 {
		ref.Epoch = 1
	}
	nowUTC := now.UTC()

	h := p.getHintState(ref)
	h.execMu.Lock()
	defer h.execMu.Unlock()

	snap, err := p.observer.Observe(ctx, ref, nowUTC)
	if err != nil {
		return ReconcileResult{}, err
	}

	prevObs, err := p.store.ListObservations(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
	if err != nil {
		return ReconcileResult{}, err
	}
	baselineScan := len(prevObs) == 0

	if !baselineScan {
		if err := checkPersistedRollback(ref, prevObs, snap); err != nil {
			return ReconcileResult{}, err
		}
	}

	// Deterministic claim ID traversal for edge emission and persistence.
	claimIDs := make([]string, 0, len(snap.Claims))
	for cid := range snap.Claims {
		claimIDs = append(claimIDs, cid)
	}
	slices.Sort(claimIDs)

	var emitted []contract.JournalRecord
	for _, cid := range claimIDs {
		cv := snap.Claims[cid]
		prev, seen := prevObs[cid]
		recs, err := p.emitEdgeEvents(ctx, ref, cv, prev, seen, nowUTC)
		if err != nil {
			return ReconcileResult{}, err
		}
		emitted = append(emitted, recs...)

		if err := p.store.UpsertObservation(ctx, ref.Namespace, ref.GraphID, ref.Epoch, cv, nowUTC); err != nil {
			return ReconcileResult{}, err
		}
	}

	// Recompute earliest future expiry (skipping already-expired and revoked claims; C10)
	// and arm/replace the low-frequency safety sweep timer cleanly.
	earliest := computeEarliestFutureExpiry(snap, nowUTC)
	var expGen uint64
	var sweepDuePtr *time.Time
	if p.scheduler != nil {
		gen, err := p.nextExpiryGeneration(ctx, ref.Namespace, ref.GraphID, ref.Epoch, nowUTC)
		if err != nil {
			return ReconcileResult{}, err
		}
		expGen = gen
		if _, err := p.scheduler.ArmClaimExpiry(ctx, ref.Namespace, ref.GraphID, gen, earliest, nowUTC); err != nil {
			return ReconcileResult{}, err
		}
		sweepDue := nowUTC.Add(time.Duration(p.sweepIntervalS) * time.Second).UTC()
		if _, err := p.scheduler.ArmOneShot(ctx, ref.Namespace, contract.TimerSafetySweep, ref.GraphID, gen, sweepDue, "safety_sweep:"+ref.GraphID); err != nil {
			return ReconcileResult{}, err
		}
		sweepDuePtr = &sweepDue
	}

	// Load durable repair rows to enforce shared identity, coalescing, supersession,
	// single-outstanding-run-per-target, and durable negative outcomes.
	existingRepairs, err := p.store.ListRepairs(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
	if err != nil {
		return ReconcileResult{}, err
	}

	res := ReconcileResult{
		Snapshot:         snap,
		BaselineScan:     baselineScan,
		EmittedEvents:    emitted,
		ClaimStatuses:    make(map[string]ClaimStatusInfo, len(snap.Claims)),
		ExpiryGeneration: expGen,
		ArmedExpiry:      earliest,
		SafetySweepDue:   sweepDuePtr,
	}

	if err := p.planAndReconcileRepairs(ctx, ref, snap, bindings, existingRepairs, nowUTC, &res); err != nil {
		return ReconcileResult{}, err
	}
	return res, nil
}

// RequestRepair registers or joins a shared repair waiter for (namespace, graphID, claimID)
// so concurrent guarded steps waiting via requires_fresh share one RepairKey.
func (p *Planner) RequestRepair(ctx context.Context, req contract.RepairRequest, ref contract.GraphRef, binding contract.MaintenanceSpec, now time.Time) (store.RepairRow, error) {
	if now.IsZero() {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "RequestRepair requires non-zero UTC timestamp")
	}
	if err := contract.ValidateID(req.Namespace); err != nil {
		return store.RepairRow{}, err
	}
	if err := contract.ValidateID(req.GraphID); err != nil {
		return store.RepairRow{}, err
	}
	if err := contract.ValidateID(req.ClaimID); err != nil {
		return store.RepairRow{}, err
	}
	if ref.Epoch == 0 {
		ref.Epoch = 1
	}
	if req.Namespace != ref.Namespace || req.GraphID != ref.GraphID {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("repair request (%s/%s) does not match graph ref (%s/%s)", req.Namespace, req.GraphID, ref.Namespace, ref.GraphID))
	}

	nowUTC := now.UTC()
	h := p.getHintState(ref)
	h.execMu.Lock()
	defer h.execMu.Unlock()

	snap, err := p.observer.Observe(ctx, ref, nowUTC)
	if err != nil {
		return store.RepairRow{}, err
	}
	cv, ok := snap.Claims[req.ClaimID]
	if !ok {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("claim %q missing from graph %s@%d", req.ClaimID, ref.GraphID, ref.Epoch))
	}
	if cv.Revoked || hasRevokedAncestor(snap.Claims, req.ClaimID) {
		return store.RepairRow{}, contract.NewError(contract.ErrKindConflict, contract.ReasonClaimRevoked,
			fmt.Sprintf("claim %q branch is quarantined/revoked", req.ClaimID))
	}
	if binding.Graph != "" && binding.Graph != ref.GraphID {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("binding graph %q != %q", binding.Graph, ref.GraphID))
	}
	if binding.Claim != "" && binding.Claim != req.ClaimID {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("binding claim %q != %q", binding.Claim, req.ClaimID))
	}
	bDig, err := contract.CanonicalDigest(binding)
	if err != nil {
		return store.RepairRow{}, err
	}
	waiterID := formatWaiterID(req)

	repairs, err := p.store.ListRepairs(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
	if err != nil {
		return store.RepairRow{}, err
	}
	claimRepairs := repairsForClaim(repairs, req.ClaimID)

	redriveGen, err := p.effectiveRedriveGen(ctx, ref, req.ClaimID, bDig, claimRepairs)
	if err != nil {
		return store.RepairRow{}, err
	}
	if existing, found := findRepairByPins(claimRepairs, cv.InputFingerprint, bDig, redriveGen); found {
		if waiterID != "" {
			existing.Waiters = mergeWaiters(existing.Waiters, waiterID)
			existing.UpdatedAt = nowUTC
			if err := p.store.UpsertRepair(ctx, existing); err != nil {
				return store.RepairRow{}, err
			}
		}
		return existing, nil
	}

	rKey, err := contract.RepairKey(ref.Namespace, ref.GraphID, ref.Epoch, req.ClaimID, cv.InputFingerprint, bDig, redriveGen)
	if err != nil {
		return store.RepairRow{}, err
	}
	var waiters []string
	if waiterID != "" {
		waiters = []string{waiterID}
	}
	row := store.RepairRow{
		RepairKey:        rKey,
		Namespace:        ref.Namespace,
		GraphID:          ref.GraphID,
		GraphEpoch:       ref.Epoch,
		ClaimID:          req.ClaimID,
		InputFingerprint: cv.InputFingerprint,
		BindingDigest:    bDig,
		RedriveGen:       redriveGen,
		Status:           RepairDesired,
		Waiters:          waiters,
		CreatedAt:        nowUTC,
		UpdatedAt:        nowUTC,
	}
	if err := p.store.UpsertRepair(ctx, row); err != nil {
		return store.RepairRow{}, err
	}
	return row, nil
}

// RecordRepairStarted transitions a desired RepairRow to active once external
// dispatch commits an EffectKey/Handle.
func (p *Planner) RecordRepairStarted(ctx context.Context, namespace, graphID string, epoch uint64, repairKey, effectKey contract.Key, handle contract.Handle, attempt int, now time.Time) (store.RepairRow, error) {
	if now.IsZero() {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "RecordRepairStarted requires non-zero explicit UTC timestamp")
	}
	if epoch == 0 {
		epoch = 1
	}
	h := p.getHintState(contract.GraphRef{Namespace: namespace, GraphID: graphID, Epoch: epoch})
	h.execMu.Lock()
	defer h.execMu.Unlock()

	repairs, err := p.store.ListRepairs(ctx, namespace, graphID, epoch)
	if err != nil {
		return store.RepairRow{}, err
	}
	for _, r := range repairs {
		if r.RepairKey == repairKey {
			r.Status = RepairActive
			r.EffectKey = effectKey
			r.Handle = handle
			r.Attempt = attempt
			r.UpdatedAt = now.UTC()
			if err := p.store.UpsertRepair(ctx, r); err != nil {
				return store.RepairRow{}, err
			}
			return r, nil
		}
	}
	return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
		fmt.Sprintf("repair %q not found", repairKey))
}

// RecordRepairOutcome settles a repair to succeeded, failed, rejected, exhausted,
// or superseded, freeing the target's active run slot.
func (p *Planner) RecordRepairOutcome(ctx context.Context, namespace, graphID string, epoch uint64, repairKey contract.Key, status string, reason contract.ReasonCode, now time.Time) (store.RepairRow, error) {
	switch status {
	case RepairSucceeded, RepairFailed, RepairRejected, RepairExhausted, RepairSuperseded:
	default:
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
			fmt.Sprintf("invalid repair outcome status %q", status))
	}
	if now.IsZero() {
		return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "RecordRepairOutcome requires non-zero explicit UTC timestamp")
	}
	if epoch == 0 {
		epoch = 1
	}
	h := p.getHintState(contract.GraphRef{Namespace: namespace, GraphID: graphID, Epoch: epoch})
	h.execMu.Lock()
	defer h.execMu.Unlock()

	repairs, err := p.store.ListRepairs(ctx, namespace, graphID, epoch)
	if err != nil {
		return store.RepairRow{}, err
	}
	for _, r := range repairs {
		if r.RepairKey == repairKey {
			r.Status = status
			r.Reason = reason
			r.UpdatedAt = now.UTC()
			if err := p.store.UpsertRepair(ctx, r); err != nil {
				return store.RepairRow{}, err
			}
			return r, nil
		}
	}
	return store.RepairRow{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
		fmt.Sprintf("repair %q not found", repairKey))
}

// RedriveRepair explicitly increments RedriveGen for claimID to authorize one
// bounded retry of a negative-outcome repair, recording a durable audit entry.
func (p *Planner) RedriveRepair(ctx context.Context, operator, justification, namespace, graphID string, epoch uint64, claimID string, binding contract.MaintenanceSpec, now time.Time) (uint64, error) {
	if operator == "" || justification == "" {
		return 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "redrive requires operator and justification")
	}
	if now.IsZero() {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "redrive requires explicit UTC timestamp")
	}
	if epoch == 0 {
		epoch = 1
	}
	bDig, err := contract.CanonicalDigest(binding)
	if err != nil {
		return 0, err
	}
	ref := contract.GraphRef{Namespace: namespace, GraphID: graphID, Epoch: epoch}
	h := p.getHintState(ref)
	h.execMu.Lock()
	defer h.execMu.Unlock()

	repairs, err := p.store.ListRepairs(ctx, namespace, graphID, epoch)
	if err != nil {
		return 0, err
	}
	claimRepairs := repairsForClaim(repairs, claimID)
	curGen, err := p.effectiveRedriveGen(ctx, ref, claimID, bDig, claimRepairs)
	if err != nil {
		return 0, err
	}
	var latestNonSuperseded *store.RepairRow
	for i := range claimRepairs {
		r := claimRepairs[i]
		if r.BindingDigest != bDig {
			continue
		}
		if isInFlightRepairStatus(r.Status) {
			return 0, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
				fmt.Sprintf("cannot redrive claim %q while repair %q is %s", claimID, r.RepairKey, r.Status))
		}
		if r.Status == RepairSuperseded {
			continue
		}
		if latestNonSuperseded == nil || r.RedriveGen > latestNonSuperseded.RedriveGen ||
			(r.RedriveGen == latestNonSuperseded.RedriveGen && !r.UpdatedAt.Before(latestNonSuperseded.UpdatedAt)) {
			cp := r
			latestNonSuperseded = &cp
		}
	}
	if latestNonSuperseded == nil || !isTerminalNegativeRepairStatus(latestNonSuperseded.Status) {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("no active negative-outcome repair eligible for redrive on claim %q", claimID))
	}
	nextGen := curGen + 1
	genKey := fmt.Sprintf("maintenance_redrive_gen:%s:%s:%d:%s:%s", namespace, graphID, epoch, claimID, string(bDig))
	if err := p.store.SetRuntimeState(ctx, genKey, strconv.FormatUint(nextGen, 10), now.UTC()); err != nil {
		return 0, err
	}
	if err := p.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  namespace,
		Principal:  operator,
		Action:     "maintenance_redrive",
		SubjectKey: fmt.Sprintf("%s@%d/%s", graphID, epoch, claimID),
		Reason:     contract.ReasonOperatorResolution,
		Detail:     fmt.Sprintf("redrive_gen=%d justification=%s", nextGen, justification),
		RecordedAt: now.UTC(),
	}); err != nil {
		return 0, err
	}
	return nextGen, nil
}

func (p *Planner) planAndReconcileRepairs(
	ctx context.Context,
	ref contract.GraphRef,
	snap contract.Snapshot,
	bindings map[string]contract.MaintenanceSpec,
	existingRepairs []store.RepairRow,
	now time.Time,
	res *ReconcileResult,
) error {
	quarantinedSet := computeQuarantinedSet(snap.Claims, snap.Queue)
	staleSet := make([]string, 0, len(snap.Queue))
	quarantinedList := make([]string, 0, len(quarantinedSet))
	readyFrontier := make([]string, 0)
	plannedClaims := make([]contract.PlannedClaim, 0, len(snap.Queue))

	// Populate fresh baseline info for non-queue claims.
	for cid := range snap.Claims {
		if quarantinedSet[cid] {
			res.ClaimStatuses[cid] = ClaimStatusInfo{ClaimID: cid, Status: "quarantined", Reason: contract.ReasonClaimRevoked}
			continue
		}
		res.ClaimStatuses[cid] = ClaimStatusInfo{ClaimID: cid, Status: "fresh"}
	}

	seenInQueue := make(map[string]bool, len(snap.Queue))
	frontierHandled := make(map[string]bool, len(snap.Queue))
	for _, entry := range snap.Queue {
		seenInQueue[entry.ClaimID] = true
		staleSet = append(staleSet, entry.ClaimID)
		cv := snap.Claims[entry.ClaimID]

		pc := contract.PlannedClaim{
			ClaimID:              entry.ClaimID,
			Depth:                entry.Depth,
			Revision:             entry.Revision,
			BlockingDependencies: slices.Clone(entry.BlockingDependencies),
			InputFingerprint:     cv.InputFingerprint,
		}

		binding, hasBinding := bindings[entry.ClaimID]
		if hasBinding && binding.Graph != "" && binding.Graph != ref.GraphID {
			hasBinding = false
		}

		switch {
		case quarantinedSet[entry.ClaimID] || entry.Revoked:
			pc.Status = "quarantined"
			pc.Reason = contract.ReasonClaimRevoked
			quarantinedList = append(quarantinedList, entry.ClaimID)
			res.ClaimStatuses[entry.ClaimID] = ClaimStatusInfo{
				ClaimID:              entry.ClaimID,
				Status:               "quarantined",
				Reason:               contract.ReasonClaimRevoked,
				BlockingDependencies: slices.Clone(entry.BlockingDependencies),
			}

		case len(entry.BlockingDependencies) > 0:
			pc.Status = "waiting_dependency"
			pc.Reason = contract.ReasonWaitingDependency
			if hasBinding {
				pc.Target = binding.Target
			}
			res.ClaimStatuses[entry.ClaimID] = ClaimStatusInfo{
				ClaimID:              entry.ClaimID,
				Status:               "waiting_dependency",
				Reason:               contract.ReasonWaitingDependency,
				BlockingDependencies: slices.Clone(entry.BlockingDependencies),
				TargetID:             pc.Target,
			}

		case !hasBinding:
			pc.Status = "manual"
			pc.Reason = contract.ReasonManualMaintenance
			res.ClaimStatuses[entry.ClaimID] = ClaimStatusInfo{
				ClaimID: entry.ClaimID,
				Status:  "manual",
				Reason:  contract.ReasonManualMaintenance,
			}

		default:
			bDig, err := contract.CanonicalDigest(binding)
			if err != nil {
				return err
			}
			claimRepairs := repairsForClaim(existingRepairs, entry.ClaimID)
			redriveGen, err := p.effectiveRedriveGen(ctx, ref, entry.ClaimID, bDig, claimRepairs)
			if err != nil {
				return err
			}
			rKey, err := contract.RepairKey(ref.Namespace, ref.GraphID, ref.Epoch, entry.ClaimID, cv.InputFingerprint, bDig, redriveGen)
			if err != nil {
				return err
			}

			pc.Status = "ready"
			pc.Target = binding.Target
			pc.RepairKey = rKey
			readyFrontier = append(readyFrontier, entry.ClaimID)

			statusInfo, dispatchItem, journalEv, err := p.reconcileFrontierClaim(ctx, ref, cv, binding, bDig, redriveGen, rKey, claimRepairs, now, res)
			if err != nil {
				return err
			}
			frontierHandled[entry.ClaimID] = true
			res.ClaimStatuses[entry.ClaimID] = statusInfo
			if dispatchItem != nil {
				res.EligibleDispatches = append(res.EligibleDispatches, *dispatchItem)
			}
			if journalEv != nil {
				res.EmittedEvents = append(res.EmittedEvents, *journalEv)
			}
		}

		plannedClaims = append(plannedClaims, pc)
	}

	// Also mark any quarantined descendants not explicitly present in snap.Queue,
	// and supersede/mark supersedable repairs for every non-frontier claim
	// (waiting_dependency, quarantined, manual, or externally refreshed fresh).
	for cid := range quarantinedSet {
		if !seenInQueue[cid] {
			quarantinedList = append(quarantinedList, cid)
		}
	}
	for _, old := range existingRepairs {
		if frontierHandled[old.ClaimID] {
			continue
		}
		claimStatus := res.ClaimStatuses[old.ClaimID].Status
		reason := contract.ReasonSuperseded
		if claimStatus == "quarantined" {
			reason = contract.ReasonClaimRevoked
		}
		switch old.Status {
		case RepairDesired:
			old.Status = RepairSuperseded
			old.Reason = reason
			old.UpdatedAt = now
			if claimStatus == "fresh" {
				// Settled fresh claims no longer need queued waiters carried forward.
				old.Waiters = nil
			}
			if err := p.store.UpsertRepair(ctx, old); err != nil {
				return err
			}
			res.SupersededRepairs = append(res.SupersededRepairs, old.RepairKey)
		case RepairActive:
			old.Status = RepairSupersedable
			old.Reason = reason
			old.UpdatedAt = now
			if claimStatus == "fresh" {
				old.Waiters = nil
			}
			if err := p.store.UpsertRepair(ctx, old); err != nil {
				return err
			}
		case RepairSupersedable, RepairSuperseded:
			if claimStatus == "fresh" && len(old.Waiters) > 0 {
				old.Waiters = nil
				old.UpdatedAt = now
				if err := p.store.UpsertRepair(ctx, old); err != nil {
					return err
				}
			}
		}
	}

	slices.SortFunc(staleSet, strings.Compare)
	slices.SortFunc(quarantinedList, strings.Compare)
	res.Plan = contract.PlanReport{
		Namespace:       ref.Namespace,
		GraphID:         ref.GraphID,
		GraphEpoch:      ref.Epoch,
		EvaluatedAt:     now,
		StaleSet:        staleSet,
		ReadyFrontier:   readyFrontier,
		Quarantined:     quarantinedList,
		Claims:          plannedClaims,
		EstimatedStarts: len(res.EligibleDispatches),
		EarliestExpiry:  res.ArmedExpiry,
	}
	return nil
}

func (p *Planner) reconcileFrontierClaim(
	ctx context.Context,
	ref contract.GraphRef,
	cv contract.ClaimView,
	binding contract.MaintenanceSpec,
	bDig contract.Digest,
	redriveGen uint64,
	rKey contract.Key,
	claimRepairs []store.RepairRow,
	now time.Time,
	res *ReconcileResult,
) (ClaimStatusInfo, *RepairDispatch, *contract.JournalRecord, error) {
	info := ClaimStatusInfo{
		ClaimID:   cv.ID,
		Status:    "ready",
		RepairKey: rKey,
		TargetID:  binding.Target,
	}

	// 1. Check whether an in-flight active/supersedable repair exists on another key
	//    (or exact same key), mark obsolete old desired/in-flight repairs on fingerprint drift,
	//    and carry forward any pending waiters from superseded/supersedable repairs.
	var hasInFlightOther bool
	var carriedWaiters []string
	for _, old := range claimRepairs {
		if old.RepairKey == rKey {
			continue
		}
		switch old.Status {
		case RepairDesired:
			old.Status = RepairSuperseded
			old.Reason = contract.ReasonSuperseded
			old.UpdatedAt = now
			carriedWaiters = mergeWaiters(carriedWaiters, old.Waiters...)
			old.Waiters = nil
			if err := p.store.UpsertRepair(ctx, old); err != nil {
				return info, nil, nil, err
			}
			res.SupersededRepairs = append(res.SupersededRepairs, old.RepairKey)
		case RepairActive:
			// In-flight work becomes supersedable, holding slot until settlement.
			old.Status = RepairSupersedable
			old.Reason = contract.ReasonSuperseded
			old.UpdatedAt = now
			carriedWaiters = mergeWaiters(carriedWaiters, old.Waiters...)
			old.Waiters = nil
			if err := p.store.UpsertRepair(ctx, old); err != nil {
				return info, nil, nil, err
			}
			hasInFlightOther = true
		case RepairSupersedable:
			if len(old.Waiters) > 0 {
				carriedWaiters = mergeWaiters(carriedWaiters, old.Waiters...)
				old.Waiters = nil
				old.UpdatedAt = now
				if err := p.store.UpsertRepair(ctx, old); err != nil {
					return info, nil, nil, err
				}
			}
			hasInFlightOther = true
		case RepairSuperseded:
			if len(old.Waiters) > 0 {
				carriedWaiters = mergeWaiters(carriedWaiters, old.Waiters...)
				old.Waiters = nil
				old.UpdatedAt = now
				if err := p.store.UpsertRepair(ctx, old); err != nil {
					return info, nil, nil, err
				}
			}
		}
	}

	// 2. Check existing repair matching exact (InputFingerprint, BindingDigest, RedriveGen).
	occurredAt := now
	if cur, found := findRepairByPins(claimRepairs, cv.InputFingerprint, bDig, redriveGen); found {
		if !cur.CreatedAt.IsZero() {
			occurredAt = cur.CreatedAt
		}
		if len(carriedWaiters) > 0 {
			cur.Waiters = mergeWaiters(cur.Waiters, carriedWaiters...)
			cur.UpdatedAt = now
			if err := p.store.UpsertRepair(ctx, cur); err != nil {
				return info, nil, nil, err
			}
		}

		switch {
		case isTerminalNegativeRepairStatus(cur.Status):
			// Negative outcome stays stale until upstream fingerprint changes or explicit Redrive;
			// restarts MUST NOT reset budget or re-dispatch automatically (docs/vestigium.md).
			info.Status = cur.Status
			info.Reason = cur.Reason
			res.HeldByNegative = append(res.HeldByNegative, cv.ID)
			return info, nil, nil, nil

		case isInFlightRepairStatus(cur.Status):
			res.CoalescedClaims = append(res.CoalescedClaims, cv.ID)
			res.HeldByInFlight = append(res.HeldByInFlight, cv.ID)
			info.Status = cur.Status
			return info, nil, nil, nil

		case cur.Status == RepairSucceeded:
			res.CoalescedClaims = append(res.CoalescedClaims, cv.ID)
			info.Status = cur.Status
			return info, nil, nil, nil

		case cur.Status == RepairDesired:
			// Also ensure RequestRepair-created desired rows have emitted vestigium.revalidation.required idempotently.
			rec, dup, err := p.appendRevalidationEvent(ctx, ref, cv, binding, rKey, occurredAt, now)
			if err != nil {
				return info, nil, nil, err
			}
			var evPtr *contract.JournalRecord
			if !dup {
				evPtr = &rec
			}
			res.CoalescedClaims = append(res.CoalescedClaims, cv.ID)
			if hasInFlightOther {
				res.HeldByInFlight = append(res.HeldByInFlight, cv.ID)
				return info, nil, evPtr, nil
			}
			return info, &RepairDispatch{
				ClaimID:          cv.ID,
				RepairKey:        cur.RepairKey,
				Binding:          binding,
				InputFingerprint: cv.InputFingerprint,
				BindingDigest:    bDig,
				RedriveGen:       redriveGen,
				Waiters:          slices.Clone(cur.Waiters),
			}, evPtr, nil

		case cur.Status == RepairSuperseded:
			carriedWaiters = mergeWaiters(carriedWaiters, cur.Waiters...)
		}
	}

	// 3. Create (or reactivate) ONE durable desired repair row and emit vestigium.revalidation.required
	//    using occurredAt (matching SQLite's immutable created_at on conflict so reactivation and
	//    FaultAfterAppend recovery never diverge in EventContentDigest).
	row := store.RepairRow{
		RepairKey:        rKey,
		Namespace:        ref.Namespace,
		GraphID:          ref.GraphID,
		GraphEpoch:       ref.Epoch,
		ClaimID:          cv.ID,
		InputFingerprint: cv.InputFingerprint,
		BindingDigest:    bDig,
		RedriveGen:       redriveGen,
		Status:           RepairDesired,
		Waiters:          carriedWaiters,
		CreatedAt:        occurredAt,
		UpdatedAt:        now,
	}
	if err := p.store.UpsertRepair(ctx, row); err != nil {
		return info, nil, nil, err
	}

	rec, dup, err := p.appendRevalidationEvent(ctx, ref, cv, binding, rKey, occurredAt, now)
	if err != nil {
		return info, nil, nil, err
	}
	var evPtr *contract.JournalRecord
	if !dup {
		evPtr = &rec
	}

	if hasInFlightOther {
		res.HeldByInFlight = append(res.HeldByInFlight, cv.ID)
		return info, nil, evPtr, nil
	}
	return info, &RepairDispatch{
		ClaimID:          cv.ID,
		RepairKey:        rKey,
		Binding:          binding,
		InputFingerprint: cv.InputFingerprint,
		BindingDigest:    bDig,
		RedriveGen:       redriveGen,
		Waiters:          slices.Clone(carriedWaiters),
	}, evPtr, nil
}

func (p *Planner) appendRevalidationEvent(ctx context.Context, ref contract.GraphRef, cv contract.ClaimView, binding contract.MaintenanceSpec, rKey contract.Key, occurredAt, recordedAt time.Time) (contract.JournalRecord, bool, error) {
	if occurredAt.IsZero() {
		occurredAt = recordedAt
	}
	evID, err := contract.HashCanonical("reval_event", string(rKey), string(cv.ReasonFingerprint))
	if err != nil {
		return contract.JournalRecord{}, false, err
	}
	ev := contract.Event{
		Schema:     contract.SchemaEventV1,
		Namespace:  ref.Namespace,
		Source:     AuthorityPrincipal,
		ID:         string(evID),
		Type:       contract.TopicVestigiumRevalidationReq,
		Subject:    cv.ID,
		OccurredAt: contract.FormatUTC(occurredAt),
		Data: map[string]any{
			"graph_id":           ref.GraphID,
			"graph_epoch":        int64(ref.Epoch),
			"claim_id":           cv.ID,
			"target":             binding.Target,
			"repair_key":         string(rKey),
			"input_fingerprint":  string(cv.InputFingerprint),
			"reason_fingerprint": string(cv.ReasonFingerprint),
		},
	}
	return p.store.AppendEvent(ctx, ev, p.principal, p.policyDigest, contract.EventLineage{}, true, recordedAt)
}

func (p *Planner) emitEdgeEvents(ctx context.Context, ref contract.GraphRef, cv, prev contract.ClaimView, seen bool, now time.Time) ([]contract.JournalRecord, error) {
	var topics []string
	if cv.Revoked && (!seen || !prev.Revoked) {
		topics = append(topics, contract.TopicVestigiumClaimRevoked)
	}
	if seen && cv.Revision > prev.Revision {
		topics = append(topics, contract.TopicVestigiumClaimRevised)
	}
	if seen && prev.Stale && !cv.Stale && !cv.Expired && !cv.Revoked {
		topics = append(topics, contract.TopicVestigiumClaimRefreshed)
	}
	if cv.Expired && (!seen || !prev.Expired) {
		topics = append(topics, contract.TopicVestigiumClaimExpired)
	}
	if cv.Stale && !cv.Revoked && (!seen || !prev.Stale || cv.ReasonFingerprint != prev.ReasonFingerprint) {
		topics = append(topics, contract.TopicVestigiumClaimStale)
	}

	var out []contract.JournalRecord
	for _, topic := range topics {
		evID, err := contract.HashCanonical(
			"vestigium_edge",
			ref.Namespace, ref.GraphID, ref.Epoch, cv.ID,
			cv.Revision, topic, string(cv.InputFingerprint), string(cv.ReasonFingerprint),
			cv.Expired, cv.Revoked, seen, prev.Revision, prev.Stale, prev.Expired, prev.Revoked,
		)
		if err != nil {
			return nil, err
		}
		evTime := deterministicEdgeTime(topic, cv, now)
		ev := contract.Event{
			Schema:     contract.SchemaEventV1,
			Namespace:  ref.Namespace,
			Source:     AuthorityPrincipal,
			ID:         string(evID),
			Type:       topic,
			Subject:    cv.ID,
			OccurredAt: contract.FormatUTC(evTime),
			Data: map[string]any{
				"graph_id":           ref.GraphID,
				"graph_epoch":        int64(ref.Epoch),
				"claim_id":           cv.ID,
				"revision":           int64(cv.Revision),
				"stale":              cv.Stale,
				"expired":            cv.Expired,
				"revoked":            cv.Revoked,
				"input_fingerprint":  string(cv.InputFingerprint),
				"reason_fingerprint": string(cv.ReasonFingerprint),
			},
		}
		rec, dup, err := p.store.AppendEvent(ctx, ev, p.principal, p.policyDigest, contract.EventLineage{}, true, now)
		if err != nil {
			return nil, err
		}
		if !dup {
			out = append(out, rec)
		}
	}
	return out, nil
}

func deterministicEdgeTime(topic string, cv contract.ClaimView, fallback time.Time) time.Time {
	if topic == contract.TopicVestigiumClaimExpired && !cv.Expiry.IsZero() {
		return cv.Expiry.UTC()
	}
	if !cv.UpdatedAt.IsZero() {
		return cv.UpdatedAt.UTC()
	}
	if !cv.CreatedAt.IsZero() {
		return cv.CreatedAt.UTC()
	}
	if !cv.Expiry.IsZero() {
		return cv.Expiry.UTC()
	}
	return fallback.UTC()
}

func (p *Planner) nextExpiryGeneration(ctx context.Context, namespace, graphID string, epoch uint64, now time.Time) (uint64, error) {
	key := fmt.Sprintf("maintenance_expiry_gen:%s:%s:%d", namespace, graphID, epoch)
	raw, ok, err := p.store.GetRuntimeState(ctx, key)
	if err != nil {
		return 0, err
	}
	var gen uint64
	if ok && raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "corrupt maintenance_expiry_gen", err)
		}
		gen = parsed
	}
	gen++
	if err := p.store.SetRuntimeState(ctx, key, strconv.FormatUint(gen, 10), now); err != nil {
		return 0, err
	}
	return gen, nil
}

func (p *Planner) effectiveRedriveGen(ctx context.Context, ref contract.GraphRef, claimID string, bDig contract.Digest, claimRepairs []store.RepairRow) (uint64, error) {
	var gen uint64
	for _, r := range claimRepairs {
		if r.BindingDigest == bDig && r.RedriveGen > gen {
			gen = r.RedriveGen
		}
	}
	genKey := fmt.Sprintf("maintenance_redrive_gen:%s:%s:%d:%s:%s", ref.Namespace, ref.GraphID, ref.Epoch, claimID, string(bDig))
	raw, ok, err := p.store.GetRuntimeState(ctx, genKey)
	if err != nil {
		return 0, err
	}
	if ok && raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err == nil && parsed > gen {
			gen = parsed
		}
	}
	return gen, nil
}

func checkPersistedRollback(ref contract.GraphRef, prevObs map[string]contract.ClaimView, snap contract.Snapshot) error {
	prevIDs := make([]string, 0, len(prevObs))
	for cid := range prevObs {
		prevIDs = append(prevIDs, cid)
	}
	slices.Sort(prevIDs)
	for _, cid := range prevIDs {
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
			!cClaim.CreatedAt.Equal(pClaim.CreatedAt) ||
			!cClaim.Expiry.Equal(pClaim.Expiry) ||
			!slices.Equal(cClaim.Dependencies, pClaim.Dependencies)) {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q mutated at unchanged revision %d (epoch %d)",
					ref.GraphID, cid, cClaim.Revision, ref.Epoch))
		}
	}
	return nil
}

func computeEarliestFutureExpiry(snap contract.Snapshot, now time.Time) *time.Time {
	var earliest *time.Time
	for _, cv := range snap.Claims {
		if cv.Revoked || cv.Expired || cv.Expiry.IsZero() {
			continue
		}
		exp := cv.Expiry.UTC()
		if !exp.After(now) {
			continue
		}
		if earliest == nil || exp.Before(*earliest) {
			e := exp
			earliest = &e
		}
	}
	return earliest
}

func computeQuarantinedSet(claims map[string]contract.ClaimView, queue []contract.RevalidationEntry) map[string]bool {
	q := make(map[string]bool)
	for cid, cv := range claims {
		if cv.Revoked {
			q[cid] = true
		}
	}
	for _, entry := range queue {
		if entry.Revoked {
			q[entry.ClaimID] = true
		}
	}
	// Propagate quarantine downstream to every transitive dependent.
	for {
		changed := false
		for cid, cv := range claims {
			if q[cid] {
				continue
			}
			for _, dep := range cv.Dependencies {
				if q[dep] {
					q[cid] = true
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return q
}

func hasRevokedAncestor(claims map[string]contract.ClaimView, claimID string) bool {
	visited := make(map[string]bool)
	var walk func(string) bool
	walk = func(id string) bool {
		if visited[id] {
			return false
		}
		visited[id] = true
		cv, ok := claims[id]
		if !ok {
			return false
		}
		if cv.Revoked {
			return true
		}
		for _, dep := range cv.Dependencies {
			if walk(dep) {
				return true
			}
		}
		return false
	}
	return walk(claimID)
}

func repairsForClaim(repairs []store.RepairRow, claimID string) []store.RepairRow {
	var out []store.RepairRow
	for _, r := range repairs {
		if r.ClaimID == claimID {
			out = append(out, r)
		}
	}
	return out
}

func findRepairByPins(repairs []store.RepairRow, inputFP, bindDig contract.Digest, redriveGen uint64) (store.RepairRow, bool) {
	for _, r := range repairs {
		if r.InputFingerprint == inputFP && r.BindingDigest == bindDig && r.RedriveGen == redriveGen {
			return r, true
		}
	}
	return store.RepairRow{}, false
}

func mergeWaiters(existing []string, add ...string) []string {
	set := make(map[string]struct{}, len(existing)+len(add))
	for _, w := range existing {
		if w != "" {
			set[w] = struct{}{}
		}
	}
	for _, w := range add {
		if w != "" {
			set[w] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for w := range set {
		out = append(out, w)
	}
	slices.Sort(out)
	return out
}

func formatWaiterID(req contract.RepairRequest) string {
	if req.RunKey == "" && req.StepID == "" {
		return ""
	}
	if req.StepID == "" {
		return string(req.RunKey)
	}
	return string(req.RunKey) + ":" + req.StepID
}

func graphHintKey(ref contract.GraphRef) string {
	ep := ref.Epoch
	if ep == 0 {
		ep = 1
	}
	return fmt.Sprintf("%s\x00%s\x00%d", ref.Namespace, ref.GraphID, ep)
}

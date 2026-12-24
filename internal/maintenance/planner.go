package maintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	rmpfari "github.com/WillBeebe/eventum/internal/fari5wave4/rmp"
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
	revAnc, err := hasRevokedAncestor(snap.Claims, req.ClaimID)
	if err != nil {
		return store.RepairRow{}, err
	}
	if cv.Revoked || revAnc {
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
			mergedWaiters, err := mergeWaiters(existing.Waiters, waiterID)
			if err != nil {
				return store.RepairRow{}, err
			}
			existing.Waiters = mergedWaiters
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
	sts, bds, gens, usecs, unsecs := make([]string, len(claimRepairs)), make([]string, len(claimRepairs)), make([]uint64, len(claimRepairs)), make([]int64, len(claimRepairs)), make([]int64, len(claimRepairs))
	for i, r := range claimRepairs {
		u := r.UpdatedAt.UTC()
		sts[i], bds[i], gens[i], usecs[i], unsecs[i] = r.Status, string(r.BindingDigest), r.RedriveGen, u.Unix(), int64(u.Nanosecond())
	}
	var chk rmpfari.RedriveCheckOut
	if len(sts) <= 4095 {
		chk, err = rmpfari.TryCheckRedriveEligible(sts, bds, gens, usecs, unsecs, string(bDig))
	} else {
		var st rmpfari.RedriveScanState
		for off := 0; off < len(sts); off += 4095 {
			end := off + 4095
			if end > len(sts) {
				end = len(sts)
			}
			st, err = rmpfari.TryScanRedriveChunk(sts[off:end], bds[off:end], gens[off:end], usecs[off:end], unsecs[off:end], string(bDig), st)
			if err != nil {
				break
			}
		}
		if err == nil {
			chk, err = rmpfari.TryFinishRedriveCheck(st)
		}
	}
	if err != nil {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, err.Error())
	}
	if !chk.Ok {
		return 0, contract.NewError(contract.ErrorKind(chk.Kind), contract.ReasonCode(chk.Reason), chk.Message)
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
	quarantinedSet, err := computeQuarantinedSet(snap.Claims, snap.Queue)
	if err != nil {
		return err
	}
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
		act, err := rmpfari.TryClassifyNonFrontierRepair(old.Status, res.ClaimStatuses[old.ClaimID].Status, len(old.Waiters) > 0)
		if err != nil {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
		}
		if !act.Update {
			continue
		}
		old.Status = act.NewStatus
		if act.Reason != "" {
			old.Reason = contract.ReasonCode(act.Reason)
		}
		if act.ClearWaiters {
			old.Waiters = nil
		}
		old.UpdatedAt = now
		if err := p.store.UpsertRepair(ctx, old); err != nil {
			return err
		}
		if act.RecordSuperseded {
			res.SupersededRepairs = append(res.SupersededRepairs, old.RepairKey)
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
	//    (or exact same key), prepare obsolete/superseded updates in memory, and
	//    merge all carried waiters before persisting any old rows.
	var hasInFlightOther bool
	var carriedWaiters []string
	type pendingOldSave struct {
		row        store.RepairRow
		superseded bool
	}
	var pendingSaves []pendingOldSave
	for _, old := range claimRepairs {
		if old.RepairKey == rKey {
			continue
		}
		switch old.Status {
		case RepairDesired:
			old.Status = RepairSuperseded
			old.Reason = contract.ReasonSuperseded
			old.UpdatedAt = now
			merged, err := mergeWaiters(carriedWaiters, old.Waiters...)
			if err != nil {
				return info, nil, nil, err
			}
			carriedWaiters = merged
			old.Waiters = nil
			pendingSaves = append(pendingSaves, pendingOldSave{row: old, superseded: true})
		case RepairActive:
			old.Status = RepairSupersedable
			old.Reason = contract.ReasonSuperseded
			old.UpdatedAt = now
			merged, err := mergeWaiters(carriedWaiters, old.Waiters...)
			if err != nil {
				return info, nil, nil, err
			}
			carriedWaiters = merged
			old.Waiters = nil
			pendingSaves = append(pendingSaves, pendingOldSave{row: old})
			hasInFlightOther = true
		case RepairSupersedable:
			if len(old.Waiters) > 0 {
				merged, err := mergeWaiters(carriedWaiters, old.Waiters...)
				if err != nil {
					return info, nil, nil, err
				}
				carriedWaiters = merged
				old.Waiters = nil
				old.UpdatedAt = now
				pendingSaves = append(pendingSaves, pendingOldSave{row: old})
			}
			hasInFlightOther = true
		case RepairSuperseded:
			if len(old.Waiters) > 0 {
				merged, err := mergeWaiters(carriedWaiters, old.Waiters...)
				if err != nil {
					return info, nil, nil, err
				}
				carriedWaiters = merged
				old.Waiters = nil
				old.UpdatedAt = now
				pendingSaves = append(pendingSaves, pendingOldSave{row: old})
			}
		}
	}
	for _, ps := range pendingSaves {
		if err := p.store.UpsertRepair(ctx, ps.row); err != nil {
			return info, nil, nil, err
		}
		if ps.superseded {
			res.SupersededRepairs = append(res.SupersededRepairs, ps.row.RepairKey)
		}
	}

	// 2. Check existing repair matching exact (InputFingerprint, BindingDigest, RedriveGen).
	occurredAt := now
	if cur, found := findRepairByPins(claimRepairs, cv.InputFingerprint, bDig, redriveGen); found {
		if !cur.CreatedAt.IsZero() {
			occurredAt = cur.CreatedAt
		}
		if len(carriedWaiters) > 0 {
			merged, err := mergeWaiters(cur.Waiters, carriedWaiters...)
			if err != nil {
				return info, nil, nil, err
			}
			cur.Waiters = merged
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
			merged, err := mergeWaiters(carriedWaiters, cur.Waiters...)
			if err != nil {
				return info, nil, nil, err
			}
			carriedWaiters = merged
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
	topics, err := rmpfari.TryComputeEdgeTopics(seen, cv.Revoked, int64(cv.Revision), cv.Stale, cv.Expired, string(cv.ReasonFingerprint), prev.Revoked, int64(prev.Revision), prev.Stale, prev.Expired, string(prev.ReasonFingerprint))
	if err != nil {
		return nil, err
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

func toClaimSnapItems(m map[string]contract.ClaimView) []rmpfari.ClaimSnapItem {
	ids := make([]string, 0, len(m))
	for cid := range m {
		ids = append(ids, cid)
	}
	slices.Sort(ids)
	out := make([]rmpfari.ClaimSnapItem, len(ids))
	for i, cid := range ids {
		c := m[cid]
		cr, ex := c.CreatedAt.UTC(), c.Expiry.UTC()
		depSum := sha256.Sum256([]byte(strings.Join(c.Dependencies, "\x00")))
		out[i] = rmpfari.ClaimSnapItem{
			Id: cid, Revision: int64(c.Revision), EvidenceSha: string(c.EvidenceSHA256),
			CreatedSec: cr.Unix(), CreatedNsec: int64(cr.Nanosecond()),
			ExpirySec: ex.Unix(), ExpiryNsec: int64(ex.Nanosecond()),
			DepsSha: hex.EncodeToString(depSum[:]),
		}
	}
	return out
}

func checkPersistedRollback(ref contract.GraphRef, prevObs map[string]contract.ClaimView, snap contract.Snapshot) error {
	res, err := rmpfari.TryCheckPersistedRollback(toClaimSnapItems(prevObs), toClaimSnapItems(snap.Claims))
	if err != nil {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback, err.Error())
	}
	if !res.Ok {
		return contract.NewError(contract.ErrorKind(res.Kind), contract.ReasonCode(res.Reason), fmt.Sprintf("graph %q (epoch %d): %s", ref.GraphID, ref.Epoch, res.Message))
	}
	return nil
}

func computeEarliestFutureExpiry(snap contract.Snapshot, now time.Time) *time.Time {
	n := len(snap.Claims)
	revs, exps, hasE, es, ens := make([]bool, 0, n), make([]bool, 0, n), make([]bool, 0, n), make([]int64, 0, n), make([]int64, 0, n)
	for _, cv := range snap.Claims {
		revs, exps, hasE = append(revs, cv.Revoked), append(exps, cv.Expired), append(hasE, !cv.Expiry.IsZero())
		u := cv.Expiry.UTC()
		es, ens = append(es, u.Unix()), append(ens, int64(u.Nanosecond()))
	}
	nu := now.UTC()
	res, err := rmpfari.TryComputeEarliestFutureExpiry(revs, exps, hasE, es, ens, nu.Unix(), int64(nu.Nanosecond()))
	if err != nil || !res.F0 {
		return nil
	}
	t := time.Unix(res.F1, res.F2).UTC()
	return &t
}

func computeQuarantinedSet(claims map[string]contract.ClaimView, queue []contract.RevalidationEntry) (map[string]bool, error) {
	ids, revs := make([]string, 0, len(claims)), make([]bool, 0, len(claims))
	var dSrc, dDst, qRevs []string
	for cid, cv := range claims {
		ids, revs = append(ids, cid), append(revs, cv.Revoked)
		for _, dep := range cv.Dependencies {
			dSrc, dDst = append(dSrc, cid), append(dDst, dep)
		}
	}
	for _, entry := range queue {
		if entry.Revoked {
			qRevs = append(qRevs, entry.ClaimID)
		}
	}
	list, err := rmpfari.TryComputeQuarantinedSet(ids, revs, dSrc, dDst, qRevs)
	if err != nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("compute quarantined set: %v", err))
	}
	q := make(map[string]bool, len(list))
	for _, cid := range list {
		q[cid] = true
	}
	return q, nil
}

func hasRevokedAncestor(claims map[string]contract.ClaimView, claimID string) (bool, error) {
	q, err := computeQuarantinedSet(claims, nil)
	if err != nil {
		return false, err
	}
	return q[claimID], nil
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

func mergeWaiters(existing []string, add ...string) ([]string, error) {
	out, err := rmpfari.TryMergeWaiters(existing, add)
	if err != nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("merge waiters: %v", err))
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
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

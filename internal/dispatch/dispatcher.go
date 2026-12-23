package dispatch

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/mater/effect"
)

const (
	defaultLeaseDuration = 60 * time.Second
	defaultBatchLimit    = 64
	defaultOwnerID       = "eventum-dispatcher"
	defaultPrincipal     = "eventum.authority"
)

var farFutureUTC = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// Dispatcher coordinates transactional capacity admission, fair scheduling,
// guard & authorization enforcement, fenced lease dispatch, crash/unknown
// recovery, and urgent cancellations.
type Dispatcher struct {
	mu           sync.Mutex
	store        Store
	executors    ExecutorResolver
	authz        contract.Authorizer
	guard        contract.GuardPort
	guardLookup  GuardLookup
	limitsFn     LimitsProvider
	clock        contract.Clock
	principal    string
	policyDigest contract.Digest
	ownerID      string
	leaseDur     time.Duration
	batchLimit   int
	retryDelaysS []int64
	onOutcome    OutcomeHandler
	shadow       *recoveryShadowVerifier
}

// New constructs a validated Dispatcher. Store and Executors are required.
func New(cfg Config) (*Dispatcher, error) {
	if cfg.Store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "dispatcher requires non-nil Store")
	}
	if cfg.Executors == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "dispatcher requires non-nil ExecutorResolver")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	owner := cfg.OwnerID
	if owner == "" {
		owner = defaultOwnerID
	}
	principal := cfg.Principal
	if principal == "" {
		principal = defaultPrincipal
	}
	leaseDur := cfg.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = defaultLeaseDuration
	}
	batchLimit := cfg.BatchLimit
	if batchLimit <= 0 {
		batchLimit = defaultBatchLimit
	}
	limitsFn := cfg.Limits
	if limitsFn == nil {
		limitsFn = func(string) contract.LimitsSpec { return contract.DefaultLimits() }
	}
	var retryDelays []int64
	if len(cfg.RetryDelaysS) > 0 {
		retryDelays = append([]int64(nil), cfg.RetryDelaysS...)
	} else {
		retryDelays = append([]int64(nil), DefaultRetryDelaysS...)
	}
	return &Dispatcher{
		store:        cfg.Store,
		executors:    cfg.Executors,
		authz:        cfg.Authorizer,
		guard:        cfg.Guard,
		guardLookup:  cfg.GuardLookup,
		limitsFn:     limitsFn,
		clock:        clk,
		principal:    principal,
		policyDigest: cfg.PolicyDigest,
		ownerID:      owner,
		leaseDur:     leaseDur,
		batchLimit:   batchLimit,
		retryDelaysS: retryDelays,
		onOutcome:    cfg.OutcomeHandler,
		shadow:       newRecoveryShadowVerifier(),
	}, nil
}

// checkClock enforces monotonic trusted UTC progression (C05). On detected
// clock regression, guarded and new admissions halt until trusted time catches
// up; cancellations and handle reconciliation still run.
func (d *Dispatcher) checkClock(ctx context.Context, now time.Time) (regressed bool, skew time.Duration) {
	nowUTC := now.UTC()
	raw, ok, err := d.store.GetRuntimeState(ctx, runtimeKeyClockHWM)
	if err == nil && ok && raw != "" {
		if hwm, perr := contract.ParseUTC(raw); perr == nil {
			if nowUTC.Before(hwm) {
				return true, hwm.Sub(nowUTC)
			}
		}
	}
	_ = d.store.SetRuntimeState(ctx, runtimeKeyClockHWM, nowUTC.Format("2006-01-02T15:04:05.000000000Z"), nowUTC)
	return false, 0
}

func (d *Dispatcher) isPaused(ctx context.Context) bool {
	val, ok, err := d.store.GetRuntimeState(ctx, runtimeKeyPaused)
	return err == nil && ok && val == "true"
}

// Tick executes one full deterministic dispatch cycle in strict priority order:
//  1. Urgent cancellations (never queued behind starts, even when paused or at capacity).
//  2. Active handle inspection & expired sending-lease reconciliation.
//  3. Fair round-robin admission & fenced dispatch (only when unpaused and clock is monotonic).
func (d *Dispatcher) Tick(ctx context.Context) (TickReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.clock.Now().UTC()
	rep := TickReport{EvaluatedAt: now}
	regressed, skew := d.checkClock(ctx, now)
	rep.ClockSkew = skew

	cancelRep, err := d.processCancellationsLocked(ctx, now)
	rep.Cancel = cancelRep
	if err != nil {
		return rep, err
	}

	recRep, err := d.reconcileUnresolvedLocked(ctx, now, false)
	rep.Recovery = recRep
	if err != nil {
		return rep, err
	}

	if regressed {
		rep.Halted = true
		rep.HaltReason = contract.ReasonClockRegression
		rep.Dispatch.Halted = true
		rep.Dispatch.HaltReason = contract.ReasonClockRegression
		return rep, nil
	}

	dispRep, err := d.dispatchDueLocked(ctx, now)
	rep.Dispatch = dispRep
	return rep, err
}

// RecoverOnStartup reconciles all persisted sending/submitted/running/unknown
// effects BEFORE enabling new admissions after a process start or crash (C07,
// docs/operations.md Runbook §2). Every orphaned `sending` lease from a prior
// run is immediately fenced via ReclaimEffectLease, inspected via LookupByKey
// (if supported) or safely resubmitted ONLY with IdempotentStart, or else
// marked `unknown` while retaining its active slot. Existing `unknown` effects
// are NEVER automatically redriven as fresh starts.
func (d *Dispatcher) RecoverOnStartup(ctx context.Context) (RecoveryReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.clock.Now().UTC()
	_, _ = d.checkClock(ctx, now)
	if _, err := d.processCancellationsLocked(ctx, now); err != nil {
		return RecoveryReport{}, err
	}
	return d.reconcileUnresolvedLocked(ctx, now, true)
}

// ProcessCancellations handles urgent cancellations without waiting behind
// pending starts or capacity limits (docs/runtime.md §4).
func (d *Dispatcher) ProcessCancellations(ctx context.Context) (CancelReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.processCancellationsLocked(ctx, d.clock.Now().UTC())
}

func (d *Dispatcher) listAllPendingEffects(ctx context.Context) ([]contract.EffectRecord, error) {
	limit := d.batchLimit * 4
	if limit < 256 {
		limit = 256
	}
	const maxScanLimit = 1 << 20
	for {
		pending, err := d.store.ListEffectsByStatus(ctx, contract.EffectPending, farFutureUTC, limit)
		if err != nil {
			return nil, err
		}
		if len(pending) < limit || limit >= maxScanLimit {
			return pending, nil
		}
		limit *= 2
		if limit > maxScanLimit {
			limit = maxScanLimit
		}
	}
}

func (d *Dispatcher) processCancellationsLocked(ctx context.Context, now time.Time) (CancelReport, error) {
	var rep CancelReport

	// 1. Cancel any pending (unsent) effects immediately — even if NotBefore is
	// in the future or queued behind >batchLimit*4 starts (docs/runtime.md §4).
	pending, err := d.listAllPendingEffects(ctx)
	if err != nil {
		return rep, err
	}
	for _, rec := range pending {
		if !rec.CancelReq {
			continue
		}
		ok, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, now, nil, nil, nil, true)
		if cerr != nil {
			rep.Errors = append(rep.Errors, cerr)
			continue
		}
		if ok {
			rep.PendingCancelled++
		}
	}

	// 2. Request best-effort remote cancellation for active effects with saved handles.
	unresolved, err := d.store.ListUnresolvedEffects(ctx)
	if err != nil {
		return rep, err
	}
	for _, rec := range unresolved {
		if !rec.CancelReq {
			continue
		}
		if rec.Handle == "" || (rec.Status != contract.EffectSubmitted && rec.Status != contract.EffectRunning) {
			rep.UnresolvedActive++
			continue
		}
		ec, err := decodeEffectCommand(rec)
		if err != nil {
			rep.Errors = append(rep.Errors, err)
			continue
		}
		execAdapter, err := d.executors.ResolveExecutor(ec.Target)
		if err != nil {
			rep.Errors = append(rep.Errors, err)
			continue
		}
		caps, err := execAdapter.Capabilities(ctx)
		if err != nil {
			rep.Errors = append(rep.Errors, err)
			continue
		}

		// Reclaim lease if expired so we hold a valid fencing epoch for settlement.
		epoch := rec.LeaseEpoch
		if epoch == 0 || rec.LeaseUntil == nil || !now.Before(*rec.LeaseUntil) {
			newEp, rerr := d.store.ReclaimEffectLease(ctx, rec.EffectKey, rec.LeaseEpoch, d.ownerID, now.Add(d.leaseDur), now)
			if rerr != nil {
				if !contract.IsReason(rerr, contract.ReasonLateAfterTerminal) {
					rep.Errors = append(rep.Errors, rerr)
				}
				continue
			}
			epoch = newEp
		}

		obs, cerr := execAdapter.Cancel(ctx, rec.Handle)
		rep.CancelRequested++
		if cerr != nil {
			rep.UnresolvedActive++
			continue
		}
		if obs.Status == contract.EffectCancelled || caps.CancelGuarantee {
			if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, now); err != nil {
				if !contract.IsReason(err, contract.ReasonLateAfterTerminal) {
					rep.Errors = append(rep.Errors, err)
				}
				continue
			}
			rep.ActiveCancelled++
			obsCopy := obs
			d.notify(ctx, OutcomeNotice{
				EffectKey:    rec.EffectKey,
				RunKey:       rec.RunKey,
				Namespace:    rec.Namespace,
				StepID:       rec.StepID,
				Iteration:    rec.Iteration,
				Attempt:      rec.Attempt,
				Handle:       rec.Handle,
				Status:       contract.EffectCancelled,
				Reason:       contract.ReasonCancelled,
				Observation:  &obsCopy,
				ObservedAt:   now,
				WasCancelled: true,
			})
		} else {
			// Best-effort cancel without remote confirmation: keep accounting
			// for the outstanding work and hold its active slot until settled.
			rep.UnresolvedActive++
		}
	}
	return rep, nil
}

// ReconcileActive inspects saved handles and recovers expired `sending` leases.
func (d *Dispatcher) ReconcileActive(ctx context.Context) (RecoveryReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reconcileUnresolvedLocked(ctx, d.clock.Now().UTC(), false)
}

func (d *Dispatcher) reconcileUnresolvedLocked(ctx context.Context, now time.Time, forceOnStartup bool) (RecoveryReport, error) {
	var rep RecoveryReport
	unresolved, err := d.store.ListUnresolvedEffects(ctx)
	if err != nil {
		return rep, err
	}
	for _, rec := range unresolved {
		switch rec.Status {
		case contract.EffectSending:
			leaseExpired := rec.LeaseUntil == nil || !now.Before(*rec.LeaseUntil)
			if !forceOnStartup && !leaseExpired {
				rep.StillActive++
				continue
			}
			d.recoverSendingEffect(ctx, rec, now, &rep)

		case contract.EffectSubmitted, contract.EffectRunning:
			d.inspectActiveHandle(ctx, rec, now, forceOnStartup, &rep)

		case contract.EffectUnknown:
			// Unknown effects NEVER auto-redrive as fresh starts (C07).
			// Only inspect if we already have an authenticated handle recorded.
			if rec.Handle != "" {
				d.inspectActiveHandle(ctx, rec, now, forceOnStartup, &rep)
			} else {
				rep.StillUnknown++
			}
		}
	}
	return rep, nil
}

func (d *Dispatcher) recoverSendingEffect(ctx context.Context, rec contract.EffectRecord, now time.Time, rep *RecoveryReport) {
	ec, err := decodeEffectCommand(rec)
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return
	}
	execAdapter, err := d.executors.ResolveExecutor(ec.Target)
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return
	}
	caps, err := execAdapter.Capabilities(ctx)
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return
	}

	// Fence out any late previous owner BEFORE probing or touching external state (C07).
	newEpoch, err := d.store.ReclaimEffectLease(ctx, rec.EffectKey, rec.LeaseEpoch, d.ownerID, now.Add(d.leaseDur), now)
	if err != nil {
		if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
			rep.LateIgnored++
			return
		}
		rep.Errors = append(rep.Errors, err)
		return
	}
	rec.LeaseEpoch = newEpoch

	// If a handle was somehow already stored, inspect it — never start again.
	if rec.Handle != "" {
		d.inspectActiveHandle(ctx, rec, now, true, rep)
		return
	}

	// Failure Window: After `sending`, before handle saved (docs/operations.md).
	// 1. Query by stable EffectKey if supported by the adapter.
	var (
		hasLookup bool
		obs       contract.Observation
		lerr      error
	)
	if caps.LookupByKey {
		hasLookup = true
		obs, lerr = execAdapter.Lookup(ctx, rec.EffectKey)
	}

	gateOpen := !rec.CancelReq && (rec.DeadlineAt.IsZero() || now.Before(rec.DeadlineAt))

	if hasLookup && lerr == nil && obs.Handle != "" {
		disp, matched := d.classifySendingRecovery(true, obs, nil, gateOpen, false, "dispatch_lookup_handle")
		if err := d.store.CommitEffectSent(ctx, rec.EffectKey, newEpoch, obs.Handle, now); err != nil {
			if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
				rep.LateIgnored++
				return
			}
			rep.Errors = append(rep.Errors, err)
			return
		}
		rep.HandlesRecovered++
		rec.Handle = obs.Handle
		rec.Status = contract.EffectSubmitted
		if !matched {
			d.markUnknownHoldingSlot(ctx, rec, newEpoch, contract.ReasonDispatchUnknown, rep, now)
			return
		}
		// If cancellation was requested while handle was missing, issue remote Cancel immediately.
		if rec.CancelReq {
			if cobs, cerr := execAdapter.Cancel(ctx, obs.Handle); cerr == nil && (cobs.Status == contract.EffectCancelled || caps.CancelGuarantee) {
				obsCopy := cobs
				ok, late, oerr := d.commitTerminalAndNotify(ctx, rec, newEpoch, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, now, &obsCopy, nil, nil, true)
				if oerr != nil {
					rep.Errors = append(rep.Errors, oerr)
					return
				}
				if late {
					rep.LateIgnored++
					return
				}
				if ok {
					rep.Cancelled++
				}
				return
			}
		}
		// Immediately inspect/settle if the remote reached a terminal/completed/unknown state.
		if disp != effect.Observe {
			d.settleObservation(ctx, rec, ec, execAdapter, newEpoch, obs, now, rep)
		}
		return
	}

	if hasLookup && lerr != nil && contract.IsKind(lerr, contract.ErrKindNotStarted) {
		// Definitive proof remote never started this key; route via Mater effect.Recover.
		disp, matched := d.classifySendingRecovery(true, obs, lerr, gateOpen, caps.IdempotentStart, "dispatch_proven_absent")
		if !matched {
			d.markUnknownHoldingSlot(ctx, rec, newEpoch, contract.ReasonDispatchUnknown, rep, now)
			return
		}
		if disp == effect.RetrySame {
			// Schedule deadline-bounded retry backoff (1s, 2s, 4s) on the same effect_key.
			d.requeueRecoveredEffect(ctx, rec, newEpoch, now, rep)
			return
		}
		status := contract.EffectCancelled
		reason := contract.ReasonCancelled
		wasCancel := true
		if !rec.CancelReq {
			status = contract.EffectFailed
			reason = contract.ReasonDeadlineExceeded
			wasCancel = false
		}
		ok, late, cerr := d.commitTerminalAndNotify(ctx, rec, newEpoch, status, reason, "", "", true, now, nil, nil, nil, wasCancel)
		if cerr != nil {
			rep.Errors = append(rep.Errors, cerr)
			return
		}
		if late {
			rep.LateIgnored++
			return
		}
		if ok {
			if status == contract.EffectCancelled {
				rep.Cancelled++
			} else {
				rep.Failed++
			}
		}
		return
	}

	// 2. Uncertain remote outcome (no LookupByKey, ambiguous lookup error, or empty handle):
	// evaluate current authz/guard gate if idempotent retry could apply, then route via Mater.
	gateCurrent := gateOpen
	holdReason := contract.ReasonDispatchUnknown
	var pins map[string]contract.ClaimPin
	if caps.IdempotentStart && gateCurrent {
		if err := d.authorizeStart(ctx, rec.Namespace, ec.Target.ID); err != nil {
			gateCurrent = false
			holdReason = contract.ReasonOf(err)
		} else {
			var guardAllow bool
			var gerr error
			pins, guardAllow, _, gerr = d.evaluateGuardIfRequired(ctx, rec, ec, now)
			if gerr != nil || !guardAllow {
				// Cannot safely resubmit while guard is stale/revoked; hold slot as unknown
				// because the prior send may already have started on the receiver.
				gateCurrent = false
				if gerr != nil {
					holdReason = contract.ReasonOf(gerr)
				}
			}
		}
	}

	disp, matched := d.classifySendingRecovery(hasLookup, obs, lerr, gateCurrent, caps.IdempotentStart, "dispatch_uncertain")
	if matched && disp == effect.RetrySame {
		cmd := buildExecutorCommand(rec, ec, pins, newEpoch, d.policyDigest)
		handle, serr := execAdapter.Start(ctx, cmd)
		if serr == nil && handle != "" {
			if err := d.store.CommitEffectSent(ctx, rec.EffectKey, newEpoch, handle, now); err != nil {
				if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
					rep.LateIgnored++
					return
				}
				rep.Errors = append(rep.Errors, err)
				return
			}
			d.clearRetryState(ctx, rec.EffectKey, now)
			rep.Resubmitted++
			rep.HandlesRecovered++
			return
		}
		if serr != nil && contract.IsKind(serr, contract.ErrKindNotStarted) {
			d.requeueRecoveredEffect(ctx, rec, newEpoch, now, rep)
			return
		}
		holdReason = contract.ReasonDispatchUnknown
	}

	// 3. No LookupByKey match and no safe RetrySame -> MUST enter `unknown` and HOLD active slot (C07).
	d.markUnknownHoldingSlot(ctx, rec, newEpoch, holdReason, rep, now)
}

func (d *Dispatcher) requeueRecoveredEffect(ctx context.Context, rec contract.EffectRecord, epoch uint64, now time.Time, rep *RecoveryReport) {
	requeued, failed, late, cerr := d.requeueWithBackoff(ctx, rec, epoch, now)
	if cerr != nil {
		rep.Errors = append(rep.Errors, cerr)
	} else if late {
		rep.LateIgnored++
	} else if requeued {
		rep.Resubmitted++
	} else if failed {
		rep.Failed++
	}
}

func (d *Dispatcher) markUnknownHoldingSlot(ctx context.Context, rec contract.EffectRecord, epoch uint64, reason contract.ReasonCode, rep *RecoveryReport, now time.Time) {
	if reason == "" {
		reason = contract.ReasonDispatchUnknown
	}
	if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, contract.EffectUnknown, reason, "", "", false, now); err != nil {
		if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
			rep.LateIgnored++
			return
		}
		rep.Errors = append(rep.Errors, err)
		return
	}
	_ = d.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  rec.Namespace,
		Principal:  d.principal,
		Action:     "effect_unknown",
		SubjectKey: string(rec.EffectKey),
		Reason:     reason,
		Detail:     "ambiguous send outcome; holding active slot pending operator reconciliation",
		RecordedAt: now,
	})
	rep.MarkedUnknown++
	d.notify(ctx, OutcomeNotice{
		EffectKey:  rec.EffectKey,
		RunKey:     rec.RunKey,
		Namespace:  rec.Namespace,
		StepID:     rec.StepID,
		Iteration:  rec.Iteration,
		Attempt:    rec.Attempt,
		Handle:     rec.Handle,
		Status:     contract.EffectUnknown,
		Reason:     reason,
		ObservedAt: now,
	})
}

func (d *Dispatcher) inspectActiveHandle(ctx context.Context, rec contract.EffectRecord, now time.Time, reclaimExpired bool, rep *RecoveryReport) {
	if rec.Handle == "" {
		rep.StillUnknown++
		return
	}
	ec, err := decodeEffectCommand(rec)
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return
	}
	execAdapter, err := d.executors.ResolveExecutor(ec.Target)
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return
	}

	epoch := rec.LeaseEpoch
	leaseExpired := rec.LeaseUntil == nil || !now.Before(*rec.LeaseUntil)
	if (reclaimExpired || leaseExpired) && rec.Status != contract.EffectUnknown {
		newEp, rerr := d.store.ReclaimEffectLease(ctx, rec.EffectKey, rec.LeaseEpoch, d.ownerID, now.Add(d.leaseDur), now)
		if rerr != nil {
			if contract.IsReason(rerr, contract.ReasonLateAfterTerminal) || contract.IsReason(rerr, contract.ReasonStaleEpoch) {
				rep.LateIgnored++
				return
			}
			rep.Errors = append(rep.Errors, rerr)
			return
		}
		epoch = newEp
	}
	if rec.Status == contract.EffectUnknown {
		epoch = 0 // store permits epoch=0 for EffectUnknown reconciliation
	}

	obs, ierr := execAdapter.Inspect(ctx, rec.Handle)
	if ierr != nil {
		if rec.Status == contract.EffectUnknown {
			rep.StillUnknown++
		} else {
			rep.StillActive++
		}
		return
	}
	d.settleObservation(ctx, rec, ec, execAdapter, epoch, obs, now, rep)
}

func (d *Dispatcher) settleObservation(ctx context.Context, rec contract.EffectRecord, ec contract.EffectCommand, execAdapter contract.Executor, epoch uint64, obs contract.Observation, now time.Time, rep *RecoveryReport) {
	switch obs.Status {
	case contract.EffectSubmitted, contract.EffectRunning:
		if rec.Status == contract.EffectUnknown {
			rep.StillUnknown++
		} else {
			rep.StillActive++
		}
		return

	case contract.EffectCompleted, contract.EffectAccepted:
		// Never accept late output into an effect whose cancellation was already requested (docs/operations.md, C08).
		if rec.CancelReq {
			if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, now); err != nil {
				if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
					rep.LateIgnored++
					return
				}
				rep.Errors = append(rep.Errors, err)
				return
			}
			_ = d.store.AppendAudit(ctx, contract.AuditRecord{
				Namespace:  rec.Namespace,
				Principal:  d.principal,
				Action:     "late_output_rejected_cancelled",
				SubjectKey: string(rec.EffectKey),
				Reason:     contract.ReasonCancelled,
				Detail:     "discarded late completion for cancelled effect and released active slot",
				RecordedAt: now,
			})
			rep.Cancelled++
			obsCopy := obs
			d.notify(ctx, OutcomeNotice{
				EffectKey:    rec.EffectKey,
				RunKey:       rec.RunKey,
				Namespace:    rec.Namespace,
				StepID:       rec.StepID,
				Iteration:    rec.Iteration,
				Attempt:      rec.Attempt,
				Handle:       rec.Handle,
				Status:       contract.EffectCancelled,
				Reason:       contract.ReasonCancelled,
				Observation:  &obsCopy,
				ObservedAt:   now,
				WasCancelled: true,
			})
			return
		}

		// Only Executor.Verify may promote completion to EffectAccepted (docs/operations.md).
		// Defense-in-depth: independently enforce VerifyLevel, EffectKey, RunKey,
		// Handle, PolicyDigest, and OutputDigest pins even if an adapter misbehaves.
		pins := buildVerifyPins(rec, ec, rec.Handle, d.policyDigest)
		ev, verr := execAdapter.Verify(ctx, pins, obs)
		pinErr := validateVerifiedEvidence(pins, ev)
		if verr != nil || pinErr != nil {
			reason := contract.ReasonReceiptMismatch
			if verr != nil && contract.ReasonOf(verr) != "" {
				reason = contract.ReasonOf(verr)
			} else if pinErr != nil && contract.ReasonOf(pinErr) != "" {
				reason = contract.ReasonOf(pinErr)
			}
			if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, contract.EffectRejected, reason, "", "", true, now); err != nil {
				if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
					rep.LateIgnored++
					return
				}
				rep.Errors = append(rep.Errors, err)
				return
			}
			rep.Rejected++
			obsCopy := obs
			d.notify(ctx, OutcomeNotice{
				EffectKey:   rec.EffectKey,
				RunKey:      rec.RunKey,
				Namespace:   rec.Namespace,
				StepID:      rec.StepID,
				Iteration:   rec.Iteration,
				Attempt:     rec.Attempt,
				Handle:      rec.Handle,
				Status:      contract.EffectRejected,
				Reason:      reason,
				Observation: &obsCopy,
				ObservedAt:  now,
			})
			return
		}

		finalStatus := contract.EffectAccepted
		if pins.RequiredLevel == contract.VerifyCompleted && ev.Level == contract.VerifyCompleted {
			finalStatus = contract.EffectCompleted
		}
		if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, finalStatus, "", ev.ReceiptRef, ev.OutputDigest, true, now); err != nil {
			if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
				rep.LateIgnored++
				return
			}
			rep.Errors = append(rep.Errors, err)
			return
		}
		if finalStatus == contract.EffectAccepted {
			rep.Accepted++
		} else {
			rep.Completed++
		}
		obsCopy := obs
		evCopy := ev
		d.notify(ctx, OutcomeNotice{
			EffectKey:   rec.EffectKey,
			RunKey:      rec.RunKey,
			Namespace:   rec.Namespace,
			StepID:      rec.StepID,
			Iteration:   rec.Iteration,
			Attempt:     rec.Attempt,
			Handle:      rec.Handle,
			Status:      finalStatus,
			Observation: &obsCopy,
			Evidence:    &evCopy,
			ObservedAt:  now,
		})

	case contract.EffectRejected, contract.EffectFailed, contract.EffectCancelled:
		reason := obs.Reason
		if reason == "" {
			switch obs.Status {
			case contract.EffectRejected:
				reason = contract.ReasonRejected
			case contract.EffectCancelled:
				reason = contract.ReasonCancelled
			default:
				reason = contract.ReasonFailed
			}
		}
		if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, obs.Status, reason, "", "", true, now); err != nil {
			if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
				rep.LateIgnored++
				return
			}
			rep.Errors = append(rep.Errors, err)
			return
		}
		switch obs.Status {
		case contract.EffectRejected:
			rep.Rejected++
		case contract.EffectCancelled:
			rep.Cancelled++
		default:
			rep.Failed++
		}
		obsCopy := obs
		d.notify(ctx, OutcomeNotice{
			EffectKey:   rec.EffectKey,
			RunKey:      rec.RunKey,
			Namespace:   rec.Namespace,
			StepID:      rec.StepID,
			Iteration:   rec.Iteration,
			Attempt:     rec.Attempt,
			Handle:      rec.Handle,
			Status:      obs.Status,
			Reason:      reason,
			Observation: &obsCopy,
			ObservedAt:  now,
		})

	default:
		// EffectUnknown: retain active slot!
		if rec.Status != contract.EffectUnknown {
			d.markUnknownHoldingSlot(ctx, rec, epoch, contract.ReasonDispatchUnknown, rep, now)
		} else {
			rep.StillUnknown++
		}
	}
}

// DispatchDue admits and dispatches due pending effects in persisted fair
// round-robin namespace order, enforcing authorization, mandatory guards,
// deadlines, transactional capacity reservations, and fenced sending commits.
func (d *Dispatcher) DispatchDue(ctx context.Context) (DispatchReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock.Now().UTC()
	if regressed, _ := d.checkClock(ctx, now); regressed {
		return DispatchReport{Halted: true, HaltReason: contract.ReasonClockRegression}, nil
	}
	return d.dispatchDueLocked(ctx, now)
}

func (d *Dispatcher) dispatchDueLocked(ctx context.Context, now time.Time) (DispatchReport, error) {
	var rep DispatchReport
	if d.isPaused(ctx) {
		rep.Paused = true
		return rep, nil
	}

	scanLimit := d.batchLimit * 16
	if scanLimit < 1024 {
		scanLimit = 1024
	}
	pending, err := d.store.ListEffectsByStatus(ctx, contract.EffectPending, now, scanLimit)
	if err != nil {
		return rep, err
	}
	if len(pending) == 0 {
		return rep, nil
	}

	lastNS, _, _ := d.store.GetRuntimeState(ctx, runtimeKeyRRLastNS)
	ordered := orderFairRoundRobin(pending, lastNS)
	utcDay := now.Format("2006-01-02")
	nsQuotaBlocked := make(map[string]bool)

	for _, rec := range ordered {
		if rep.Started >= d.batchLimit {
			break
		}
		if rec.CancelReq {
			continue
		}
		// 1. Check deadline before charging quota or calling any adapter (C08).
		if !rec.DeadlineAt.IsZero() && !now.Before(rec.DeadlineAt) {
			ok, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, contract.ReasonDeadlineExceeded, "", "", true, now, nil, nil, nil, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
				continue
			}
			if ok {
				rep.ExpiredPending++
			}
			continue
		}
		// Enforce persisted transport retry backoff due time (1s, 2s, 4s bounded by deadline).
		if _, retryAt := d.loadRetryState(ctx, rec.EffectKey); !retryAt.IsZero() && now.Before(retryAt) {
			rep.DeferredRetry++
			continue
		}
		if nsQuotaBlocked[rec.Namespace] {
			rep.DeferredQuota++
			continue
		}

		ec, err := decodeEffectCommand(rec)
		if err != nil {
			rep.Errors = append(rep.Errors, err)
			continue
		}

		// 2. Recheck live authorization at dispatch (C12, C14).
		if err := d.authorizeStart(ctx, rec.Namespace, ec.Target.ID); err != nil {
			reason := contract.ReasonOf(err)
			if reason == "" {
				reason = contract.ReasonUnauthorized
			}
			ok, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, reason, "", "", true, now, nil, nil, nil, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
				continue
			}
			if ok {
				_ = d.store.AppendAudit(ctx, contract.AuditRecord{
					Namespace:  rec.Namespace,
					Principal:  d.principal,
					Action:     "dispatch_authz_denied",
					SubjectKey: string(rec.EffectKey),
					Reason:     reason,
					Detail:     "live dispatch authorization check failed closed",
					RecordedAt: now,
				})
				rep.DeniedAuthz++
			}
			continue
		}

		// 3. Enforce namespace causation depth limit before guard/executor I/O (C14).
		limits := d.limitsFn(rec.Namespace)
		maxDepth := limits.Depth
		if maxDepth <= 0 {
			maxDepth = contract.DefaultMaxDepth
		}
		rootID := string(rec.RunKey)
		if inst, ok, gerr := d.store.GetInstance(ctx, rec.RunKey); gerr == nil && ok {
			if inst.RootID != "" {
				rootID = inst.RootID
			}
			if inst.Depth < 0 || inst.Depth > maxDepth {
				committed, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, contract.ReasonDepthExceeded, "", "", true, now, nil, nil, nil, false)
				if cerr != nil {
					rep.Errors = append(rep.Errors, cerr)
					continue
				}
				if committed {
					_ = d.store.AppendAudit(ctx, contract.AuditRecord{
						Namespace:  rec.Namespace,
						Principal:  d.principal,
						Action:     "dispatch_depth_exceeded",
						SubjectKey: string(rec.EffectKey),
						Reason:     contract.ReasonDepthExceeded,
						Detail:     fmt.Sprintf("instance depth %d exceeds namespace limit %d", inst.Depth, maxDepth),
						RecordedAt: now,
					})
					rep.DeniedDepth++
				}
				continue
			}
		}

		// 4. Evaluate mandatory GuardPort immediately before dispatch (NEVER bypass!).
		claimPins, allowed, guardEval, gerr := d.evaluateGuardIfRequired(ctx, rec, ec, now)
		if gerr != nil {
			reason := contract.ReasonOf(gerr)
			if reason == "" {
				reason = contract.ReasonCapabilityMissing
			}
			ok, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, reason, "", "", true, now, nil, nil, guardEval, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
				continue
			}
			if ok {
				rep.BlockedGuard++
			}
			continue
		}
		if !allowed {
			if guardEval != nil && guardEval.Outcome == contract.GuardWait {
				rep.DeferredGuard++
				rep.RepairRequests = append(rep.RepairRequests, guardEval.RepairRequests...)
				d.notify(ctx, OutcomeNotice{
					EffectKey:   rec.EffectKey,
					RunKey:      rec.RunKey,
					Namespace:   rec.Namespace,
					StepID:      rec.StepID,
					Iteration:   rec.Iteration,
					Attempt:     rec.Attempt,
					Status:      contract.EffectPending,
					Reason:      guardEval.Reason,
					GuardResult: guardEval,
					ObservedAt:  now,
				})
			} else {
				reason := contract.ReasonClaimRevoked
				if guardEval != nil && guardEval.Reason != "" {
					reason = guardEval.Reason
				}
				ok, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, reason, "", "", true, now, nil, nil, guardEval, false)
				if cerr != nil {
					rep.Errors = append(rep.Errors, cerr)
					continue
				}
				if ok {
					rep.BlockedGuard++
				}
			}
			continue
		}

		// 5. Resolve executor & verify capability BEFORE reserving slots.
		execAdapter, err := d.executors.ResolveExecutor(ec.Target)
		if err != nil {
			reason := contract.ReasonOf(err)
			if reason == "" {
				reason = contract.ReasonCapabilityMissing
			}
			_, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, reason, "", "", true, now, nil, nil, nil, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
			}
			rep.Errors = append(rep.Errors, err)
			continue
		}
		caps, err := execAdapter.Capabilities(ctx)
		if err != nil {
			rep.Errors = append(rep.Errors, err)
			continue
		}
		if !caps.SupportsVerifyLevel(ec.Target.Verify) {
			capErr := contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("executor %q does not support verify level %q for target %q", caps.Adapter, ec.Target.Verify, ec.Target.ID))
			_, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, contract.ReasonCapabilityMissing, "", "", true, now, nil, nil, nil, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
			}
			rep.Errors = append(rep.Errors, capErr)
			continue
		}
		if (ec.Target.EffectMode == contract.EffectModeIrreversible || ec.Target.RequiresPrecondition) && !caps.SupportsPrecondition {
			preErr := contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
				fmt.Sprintf("irreversible target %q requires destination commit precondition", ec.Target.ID))
			_, _, cerr := d.commitTerminalAndNotify(ctx, rec, 0, contract.EffectFailed, contract.ReasonPreconditionRequired, "", "", true, now, nil, nil, nil, false)
			if cerr != nil {
				rep.Errors = append(rep.Errors, cerr)
			}
			rep.Errors = append(rep.Errors, preErr)
			continue
		}

		// 6. Atomically reserve capacity + commit `sending` BEFORE any adapter I/O!
		leaseEpoch, cerr := d.store.ClaimEffectForSend(ctx, rec.EffectKey, d.ownerID, rec.LeaseEpoch, now.Add(d.leaseDur), limits, rootID, utcDay, now)
		if cerr != nil {
			switch contract.ReasonOf(cerr) {
			case contract.ReasonCapacityExhausted:
				rep.DeferredQuota++
				nsQuotaBlocked[rec.Namespace] = true
				win := d.activeSaturationWindow(ctx, rec.Namespace)
				d.emitAdmissionDeferredOnce(ctx, rec.Namespace, "active", win, contract.ReasonCapacityExhausted, now)
			case contract.ReasonDailyQuotaExhausted:
				rep.DeferredQuota++
				nsQuotaBlocked[rec.Namespace] = true
				d.emitAdmissionDeferredOnce(ctx, rec.Namespace, "daily", utcDay, contract.ReasonDailyQuotaExhausted, now)
			case contract.ReasonRootBudgetExceeded:
				rep.DeferredQuota++
				d.emitAdmissionDeferredOnce(ctx, rec.Namespace, "root", rootID, contract.ReasonRootBudgetExceeded, now)
			default:
				rep.Errors = append(rep.Errors, cerr)
			}
			continue
		}

		// Persist fair round-robin progress & advance active saturation window.
		_ = d.store.SetRuntimeState(ctx, runtimeKeyRRLastNS, rec.Namespace, now)
		d.advanceActiveSaturationWindow(ctx, rec.Namespace, now)

		// 7. Execute Start OUTSIDE SQLite transaction!
		cmd := buildExecutorCommand(rec, ec, claimPins, leaseEpoch, d.policyDigest)
		handle, serr := execAdapter.Start(ctx, cmd)
		if serr == nil {
			if err := d.store.CommitEffectSent(ctx, rec.EffectKey, leaseEpoch, handle, now); err != nil {
				if contract.IsReason(err, contract.ReasonStaleEpoch) || contract.IsReason(err, contract.ReasonLateAfterTerminal) {
					_ = d.store.AppendAudit(ctx, contract.AuditRecord{
						Namespace:  rec.Namespace,
						Principal:  d.principal,
						Action:     "late_send_fenced",
						SubjectKey: string(rec.EffectKey),
						Reason:     contract.ReasonOf(err),
						Detail:     "late handle commit rejected by lease epoch fence",
						RecordedAt: now,
					})
					continue
				}
				rep.Errors = append(rep.Errors, err)
				continue
			}
			d.clearRetryState(ctx, rec.EffectKey, now)
			rep.Started++
			continue
		}

		// 8. Handle Start failure strictly per Failure Window table (docs/operations.md, C07).
		if contract.IsKind(serr, contract.ErrKindNotStarted) {
			// Definitive proof nothing started on remote: release active slot and schedule
			// deadline-bounded retry backoff (1s, 2s, 4s) on the same effect_key.
			requeued, failed, _, rerr := d.requeueWithBackoff(ctx, rec, leaseEpoch, now)
			if rerr != nil {
				rep.Errors = append(rep.Errors, rerr)
			} else if requeued {
				rep.NotStarted++
			} else if failed {
				rep.ExpiredPending++
			}
			continue
		}
		if contract.IsKind(serr, contract.ErrKindInvalid) || contract.IsKind(serr, contract.ErrKindDenied) || contract.IsKind(serr, contract.ErrKindUnsupported) {
			reason := contract.ReasonOf(serr)
			if reason == "" {
				reason = contract.ReasonFailed
			}
			_, _, oerr := d.commitTerminalAndNotify(ctx, rec, leaseEpoch, contract.EffectFailed, reason, "", "", true, now, nil, nil, nil, false)
			if oerr != nil {
				rep.Errors = append(rep.Errors, oerr)
			}
			rep.Errors = append(rep.Errors, serr)
			continue
		}

		// Ambiguous error after possible send (timeout, crash before reply, unknown, transient I/O):
		// NEVER blind-retry; probe LookupByKey if supported, or perform ONE bounded
		// idempotent retry ONLY when receiver-side IdempotentStart is supported;
		// otherwise mark unknown holding active slot!
		if caps.LookupByKey {
			if obs, lerr := execAdapter.Lookup(ctx, rec.EffectKey); lerr == nil && obs.Handle != "" {
				if err := d.store.CommitEffectSent(ctx, rec.EffectKey, leaseEpoch, obs.Handle, now); err == nil {
					d.clearRetryState(ctx, rec.EffectKey, now)
					rep.Started++
					continue
				}
			} else if lerr != nil && contract.IsKind(lerr, contract.ErrKindNotStarted) {
				requeued, failed, _, rerr := d.requeueWithBackoff(ctx, rec, leaseEpoch, now)
				if rerr != nil {
					rep.Errors = append(rep.Errors, rerr)
				} else if requeued {
					rep.NotStarted++
				} else if failed {
					rep.ExpiredPending++
				}
				continue
			}
		} else if caps.IdempotentStart {
			if handle2, serr2 := execAdapter.Start(ctx, cmd); serr2 == nil && handle2 != "" {
				if err := d.store.CommitEffectSent(ctx, rec.EffectKey, leaseEpoch, handle2, now); err == nil {
					d.clearRetryState(ctx, rec.EffectKey, now)
					rep.Started++
					continue
				}
			} else if serr2 != nil && contract.IsKind(serr2, contract.ErrKindNotStarted) {
				requeued, failed, _, rerr := d.requeueWithBackoff(ctx, rec, leaseEpoch, now)
				if rerr != nil {
					rep.Errors = append(rep.Errors, rerr)
				} else if requeued {
					rep.NotStarted++
				} else if failed {
					rep.ExpiredPending++
				}
				continue
			}
		}

		var tmpRec RecoveryReport
		d.markUnknownHoldingSlot(ctx, rec, leaseEpoch, contract.ReasonDispatchUnknown, &tmpRec, now)
		rep.MarkedUnknown += tmpRec.MarkedUnknown
		rep.Errors = append(rep.Errors, tmpRec.Errors...)
	}
	return rep, nil
}

// ResolveUnknown reconciles an EffectUnknown effect using explicit operator
// resolution (docs/operations.md, C07). It enforces CapAdminister authorization
// and forbids free-form success overrides: settling to EffectAccepted requires
// trusted verified Evidence matching the effect's exact pins.
func (d *Dispatcher) ResolveUnknown(ctx context.Context, res contract.OperatorResolution) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := contract.ValidateKey(res.EffectKey); err != nil {
		return err
	}
	if res.Operator == "" || res.Justification == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "operator resolution requires non-empty operator and justification")
	}
	now := res.ResolvedAt
	if now.IsZero() {
		now = d.clock.Now().UTC()
	} else {
		now = now.UTC()
	}

	rec, ok, err := d.store.GetEffect(ctx, res.EffectKey)
	if err != nil {
		return err
	}
	if !ok {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", res.EffectKey))
	}
	if d.authz == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "dispatcher authorizer is not configured")
	}
	if err := d.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    res.Operator,
		Capability:   contract.CapAdminister,
		Namespace:    rec.Namespace,
		PolicyDigest: d.policyDigest,
	}); err != nil {
		return err
	}
	if rec.Status.IsTerminal() {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
			fmt.Sprintf("effect %s is already in immutable terminal state %q", rec.EffectKey, rec.Status))
	}
	if rec.Status != contract.EffectUnknown {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
			fmt.Sprintf("ResolveUnknown applies only to unknown effects, got status %q", rec.Status))
	}

	targetStatus := contract.EffectStatus(res.TargetStatus)
	var receiptRef string
	var outDigest contract.Digest
	switch targetStatus {
	case contract.EffectAccepted:
		ev := res.Evidence
		if ev == nil || !ev.Verified || ev.Level != contract.VerifyAccepted || ev.ReceiptRef == "" {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing,
				"cannot resolve unknown effect to accepted without trusted verified evidence (free-form success override forbidden)")
		}
		if ev.EffectKey != rec.EffectKey || ev.RunKey != rec.RunKey {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
				"operator resolution evidence effect/run key mismatch")
		}
		if rec.Handle != "" && ev.Handle != rec.Handle {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
				"operator resolution evidence handle mismatch")
		}
		if d.policyDigest != "" && ev.PolicyDigest != d.policyDigest {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
				"operator resolution evidence policy_digest mismatch")
		}
		if ev.CompletedAt.IsZero() {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp,
				"operator resolution evidence requires non-zero completed_at")
		}
		if err := contract.ValidateDigest(ev.OutputDigest); err != nil {
			return err
		}
		receiptRef = ev.ReceiptRef
		outDigest = ev.OutputDigest

	case contract.EffectFailed, contract.EffectCancelled, contract.EffectRejected:
		// Allowed audited terminal closure.
	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
			fmt.Sprintf("unsupported resolution target_status %q", res.TargetStatus))
	}

	if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, 0, targetStatus, contract.ReasonOperatorResolution, receiptRef, outDigest, true, now); err != nil {
		return err
	}
	if err := d.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  rec.Namespace,
		Principal:  res.Operator,
		Action:     "resolve_unknown_effect",
		SubjectKey: string(rec.EffectKey),
		Reason:     contract.ReasonOperatorResolution,
		Detail:     fmt.Sprintf("resolved unknown -> %s: %s", targetStatus, res.Justification),
		RecordedAt: now,
	}); err != nil {
		return err
	}

	d.notify(ctx, OutcomeNotice{
		EffectKey:  rec.EffectKey,
		RunKey:     rec.RunKey,
		Namespace:  rec.Namespace,
		StepID:     rec.StepID,
		Iteration:  rec.Iteration,
		Attempt:    rec.Attempt,
		Handle:     rec.Handle,
		Status:     targetStatus,
		Reason:     contract.ReasonOperatorResolution,
		Evidence:   res.Evidence,
		ObservedAt: now,
	})
	return nil
}

func (d *Dispatcher) authorizeStart(ctx context.Context, namespace, targetID string) error {
	if d.authz == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "dispatcher authorizer is not configured")
	}
	return d.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    d.principal,
		Capability:   contract.CapStart,
		Namespace:    namespace,
		TargetID:     targetID,
		PolicyDigest: d.policyDigest,
	})
}

func (d *Dispatcher) evaluateGuardIfRequired(ctx context.Context, rec contract.EffectRecord, ec contract.EffectCommand, now time.Time) (map[string]contract.ClaimPin, bool, *contract.GuardEvaluation, error) {
	if d.guardLookup == nil {
		return nil, true, nil, nil
	}
	spec, err := d.guardLookup(ctx, rec, ec)
	if err != nil {
		return nil, false, nil, err
	}
	if spec == nil {
		return nil, true, nil, nil
	}
	// NEVER bypass a required guard!
	if d.guard == nil {
		return nil, false, nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("step %q requires fresh guard on graph %q but GuardPort is nil", rec.StepID, spec.Graph))
	}
	eval, err := d.guard.EvaluateGuard(ctx, contract.GuardRequest{
		Namespace: rec.Namespace,
		RunKey:    rec.RunKey,
		StepID:    rec.StepID,
		Guard:     *spec,
		Target:    ec.Target,
		At:        now,
		Stage:     contract.GuardStagePreDispatch,
	})
	if err != nil {
		return nil, false, &eval, err
	}
	if eval.Fresh && eval.Outcome == contract.GuardAllow {
		return eval.ClaimPins, true, &eval, nil
	}
	return nil, false, &eval, nil
}

func (d *Dispatcher) commitTerminalAndNotify(
	ctx context.Context,
	rec contract.EffectRecord,
	epoch uint64,
	status contract.EffectStatus,
	reason contract.ReasonCode,
	receiptRef string,
	outDigest contract.Digest,
	releaseSlot bool,
	now time.Time,
	obs *contract.Observation,
	ev *contract.Evidence,
	guardEval *contract.GuardEvaluation,
	wasCancelled bool,
) (committed bool, lateIgnored bool, err error) {
	if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, status, reason, receiptRef, outDigest, releaseSlot, now); err != nil {
		if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
			return false, true, nil
		}
		return false, false, err
	}
	if status.IsTerminal() {
		d.clearRetryState(ctx, rec.EffectKey, now)
	}
	d.notify(ctx, OutcomeNotice{
		EffectKey:    rec.EffectKey,
		RunKey:       rec.RunKey,
		Namespace:    rec.Namespace,
		StepID:       rec.StepID,
		Iteration:    rec.Iteration,
		Attempt:      rec.Attempt,
		Handle:       rec.Handle,
		Status:       status,
		Reason:       reason,
		Observation:  obs,
		Evidence:     ev,
		GuardResult:  guardEval,
		ObservedAt:   now,
		WasCancelled: wasCancelled,
	})
	return true, false, nil
}

// requeueWithBackoff handles definitive ErrKindNotStarted outcomes by computing
// the next deadline-bounded backoff instant (1s, 2s, 4s). If the next retry
// instant would reach or exceed rec.DeadlineAt, it settles the effect terminally
// as EffectFailed / ReasonDeadlineExceeded and notifies OutcomeHandler.
func (d *Dispatcher) requeueWithBackoff(ctx context.Context, rec contract.EffectRecord, epoch uint64, now time.Time) (requeued bool, failed bool, lateIgnored bool, err error) {
	attempts, _ := d.loadRetryState(ctx, rec.EffectKey)
	nextAt, ok := NextRetryAt(now, rec.DeadlineAt, attempts, d.retryDelaysS)
	if !ok {
		committed, late, cerr := d.commitTerminalAndNotify(ctx, rec, epoch, contract.EffectFailed, contract.ReasonDeadlineExceeded, "", "", true, now, nil, nil, nil, false)
		return false, committed, late, cerr
	}
	if err := d.store.CommitEffectOutcome(ctx, rec.EffectKey, epoch, contract.EffectPending, contract.ReasonNotStarted, "", "", true, now); err != nil {
		if contract.IsReason(err, contract.ReasonLateAfterTerminal) || contract.IsReason(err, contract.ReasonStaleEpoch) {
			return false, false, true, nil
		}
		return false, false, false, err
	}
	if err := d.saveRetryState(ctx, rec.EffectKey, attempts+1, nextAt, now); err != nil {
		return false, false, false, err
	}
	return true, false, false, nil
}

func (d *Dispatcher) notify(ctx context.Context, notice OutcomeNotice) {
	if d.onOutcome != nil {
		_ = d.onOutcome(ctx, notice)
	}
}

func validateVerifiedEvidence(pins contract.Pins, ev contract.Evidence) error {
	if !ev.Verified {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid, "executor evidence not verified")
	}
	if pins.RequiredLevel == contract.VerifyAccepted && ev.Level != contract.VerifyAccepted {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow,
			fmt.Sprintf("evidence level %q insufficient for required level %q", ev.Level, pins.RequiredLevel))
	}
	if ev.EffectKey != pins.EffectKey || ev.RunKey != pins.RunKey || ev.Handle != pins.Handle {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "verified evidence identity pin mismatch")
	}
	if pins.PolicyDigest != "" && ev.PolicyDigest != pins.PolicyDigest {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "verified evidence policy digest mismatch")
	}
	if pins.RequiredLevel == contract.VerifyAccepted {
		if err := contract.ValidateDigest(ev.OutputDigest); err != nil {
			return contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid, "invalid evidence output digest", err)
		}
	}
	return nil
}

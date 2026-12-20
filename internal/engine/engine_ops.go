package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/timers"
)

// Explain inspects durable workflow state for runKey cleanly without mutations.
func (e *Engine) Explain(ctx context.Context, runKey contract.Key) (contract.ExplainReport, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := contract.ValidateKey(runKey); err != nil {
		return contract.ExplainReport{}, err
	}
	st, ok, err := e.store.GetInstance(ctx, runKey)
	if err != nil {
		return contract.ExplainReport{}, err
	}
	if !ok {
		return contract.ExplainReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("workflow run %s not found", runKey))
	}
	dig, err := contract.CanonicalDigest(st)
	if err != nil {
		return contract.ExplainReport{}, err
	}

	keys := make([]string, 0, len(st.Members))
	for k := range st.Members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	members := make([]contract.MemberState, 0, len(keys))
	for _, k := range keys {
		members = append(members, st.Members[k])
	}

	return contract.ExplainReport{
		RunKey:            st.RunKey,
		Namespace:         st.Namespace,
		DefinitionID:      st.DefinitionID,
		DefinitionVersion: st.DefinitionVersion,
		Status:            st.Status,
		Reason:            st.Reason,
		TriggerKey:        st.TriggerKey,
		TriggerSeq:        st.TriggerSeq,
		CreatedAt:         st.CreatedAt,
		DeadlineAt:        st.DeadlineAt,
		Members:           members,
		UnresolvedHandles: append([]contract.Handle(nil), st.UnresolvedHandles...),
		StateDigest:       dig,
	}, nil
}

// ListDeadLetters returns dead letters scoped to namespace (or engine default).
func (e *Engine) ListDeadLetters(ctx context.Context, namespace string, limit int) ([]contract.DeadLetterRecord, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if namespace == "" {
		namespace = e.namespace
	}
	if limit <= 0 {
		limit = 100
	}
	return e.store.ListDeadLetters(ctx, namespace, limit)
}

// Backfill delegates authorized bounded backfill to Router and drains deliveries unless dry-run.
func (e *Engine) Backfill(ctx context.Context, req router.BackfillRequest) (router.BackfillResult, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return router.BackfillResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot backfill on read-only engine")
	}
	res, err := e.router.Backfill(ctx, req)
	if err != nil {
		return res, err
	}
	if !req.DryRun && res.MatchedCount > 0 {
		if _, derr := e.drainLocked(ctx); derr != nil {
			return res, derr
		}
	}
	return res, nil
}

func (e *Engine) isPausedLocked(ctx context.Context) (bool, error) {
	val, ok, err := e.store.GetRuntimeState(ctx, runtimeKeyPaused)
	if err != nil {
		return false, err
	}
	return ok && val == "true", nil
}

func (e *Engine) enqueueFiring(f contract.TimerFiring) {
	e.noticeMu.Lock()
	e.pendingFirings = append(e.pendingFirings, f)
	e.noticeMu.Unlock()
}

func (e *Engine) clearPendingFirings() {
	e.noticeMu.Lock()
	e.pendingFirings = nil
	e.noticeMu.Unlock()
}

func (e *Engine) enqueueNotice(n dispatch.OutcomeNotice) {
	e.noticeMu.Lock()
	if c := e.skipNoticeKeys[n.EffectKey]; c > 0 {
		if c == 1 {
			delete(e.skipNoticeKeys, n.EffectKey)
		} else {
			e.skipNoticeKeys[n.EffectKey] = c - 1
		}
		e.noticeMu.Unlock()
		return
	}
	e.pendingNotices = append(e.pendingNotices, n)
	e.noticeMu.Unlock()
}

func (e *Engine) suppressNextNotice(effectKey contract.Key) {
	e.noticeMu.Lock()
	e.skipNoticeKeys[effectKey]++
	e.noticeMu.Unlock()
}

func (e *Engine) clearSuppressedNotice(effectKey contract.Key) {
	e.noticeMu.Lock()
	if c := e.skipNoticeKeys[effectKey]; c <= 1 {
		delete(e.skipNoticeKeys, effectKey)
	} else {
		e.skipNoticeKeys[effectKey] = c - 1
	}
	e.noticeMu.Unlock()
}

func (e *Engine) processFiringsLocked(ctx context.Context) error {
	e.noticeMu.Lock()
	firings := e.pendingFirings
	e.pendingFirings = nil
	occs := e.pendingOccs
	e.pendingOccs = make(map[contract.Key]contract.ScheduledOccurrence)
	e.noticeMu.Unlock()

	for _, tf := range firings {
		if tf.Kind == contract.TimerSchedule {
			if err := e.fireScheduledWorkflowLocked(ctx, tf, occs); err != nil {
				return err
			}
			continue
		}
		if tf.Kind == contract.TimerClaimExpiry || tf.Kind == contract.TimerSafetySweep {
			if e.planner != nil {
				if _, ok := e.graphs[tf.OwnerKey]; ok {
					// Planner.Reconcile atomically arms gen+1 (or cancels TimerClaimExpiry
					// when no future expiry remains); do NOT call MarkTimerFired afterward
					// or it would cancel the newly armed gen+1 timer.
					if _, _, err := e.reconcileGraphLocked(ctx, tf.OwnerKey, tf.FiredAt); err != nil {
						return err
					}
					continue
				}
			}
			if merr := e.timerStore.MarkTimerFired(ctx, tf.TimerKey); merr != nil {
				return merr
			}
			continue
		}
		runKey, stepID, err := e.resolveTimerOwnerLocked(ctx, tf)
		if err != nil {
			return err
		}
		if runKey == "" {
			if merr := e.timerStore.MarkTimerFired(ctx, tf.TimerKey); merr != nil {
				return merr
			}
			continue
		}
		st, ok, err := e.store.GetInstance(ctx, runKey)
		if err != nil {
			return err
		}
		if !ok {
			if merr := e.timerStore.MarkTimerFired(ctx, tf.TimerKey); merr != nil {
				return merr
			}
			continue
		}
		wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, st)
		if err != nil {
			return err
		}
		if err := e.reduceAndCommitLocked(ctx, st, contract.ReducerInput{
			Kind:         contract.InputTimer,
			Now:          tf.FiredAt,
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			StepID:       stepID,
			Timer:        &tf,
		}); err != nil {
			return err
		}
		if merr := e.timerStore.MarkTimerFired(ctx, tf.TimerKey); merr != nil {
			return merr
		}
	}
	return nil
}

func (e *Engine) fireScheduledWorkflowLocked(ctx context.Context, tf contract.TimerFiring, occs map[contract.Key]contract.ScheduledOccurrence) error {
	wfID, wfVer, ok := parseScheduleOwnerKey(tf.OwnerKey)
	if !ok {
		return nil
	}
	wf, err := e.loadWorkflowDefLocked(ctx, e.namespace, wfID, wfVer)
	if err != nil {
		return err
	}
	occKey, err := contract.OccurrenceKey(e.namespace, wfID, wfVer, tf.DueAt.UTC())
	if err != nil {
		return err
	}
	occ, found := occs[occKey]
	if !found {
		occ = contract.ScheduledOccurrence{
			OccurrenceKey: occKey,
			Namespace:     e.namespace,
			ScheduleID:    wfID,
			Version:       wfVer,
			NominalUTC:    tf.DueAt.UTC(),
			FiredAt:       tf.FiredAt.UTC(),
		}
	}
	targets, err := e.loadCurrentTargetsForWorkflowLocked(ctx, e.namespace, wf)
	if err != nil {
		return err
	}
	return e.reduceAndCommitLocked(ctx, contract.WorkflowState{}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          tf.FiredAt.UTC(),
		PolicyDigest: e.policyDigest,
		Definition:   wf,
		Targets:      targets,
		Occurrence:   &occ,
	})
}

func (e *Engine) resolveTimerOwnerLocked(ctx context.Context, tf contract.TimerFiring) (contract.Key, string, error) {
	switch tf.Kind {
	case contract.TimerWorkflowEnd:
		return contract.Key(tf.OwnerKey), "", nil
	case contract.TimerGuardEnd:
		if runStr, stepID, ok := strings.Cut(tf.OwnerKey, ":"); ok && contract.ValidateKey(contract.Key(runStr)) == nil {
			return contract.Key(runStr), stepID, nil
		}
		return "", "", nil
	case contract.TimerStepEnd, contract.TimerRetry:
		rec, ok, err := e.store.GetEffect(ctx, contract.Key(tf.OwnerKey))
		if err != nil {
			return "", "", err
		}
		if ok {
			return rec.RunKey, rec.StepID, nil
		}
		if runStr, stepID, ok := strings.Cut(tf.OwnerKey, ":"); ok && contract.ValidateKey(contract.Key(runStr)) == nil {
			return contract.Key(runStr), stepID, nil
		}
		return "", "", nil
	default:
		return "", "", nil
	}
}

func (e *Engine) processPendingDeliveriesLocked(ctx context.Context, now time.Time) (done int, deadLettered int, err error) {
	limit := e.limits.Active * 8
	if limit < 64 {
		limit = 64
	}
	deliveries, err := e.router.ListPendingDeliveries(ctx, limit)
	if err != nil {
		return 0, 0, err
	}
	if len(deliveries) == 0 {
		return 0, 0, nil
	}
	subs, err := e.store.ListSubscriptions(ctx, e.namespace)
	if err != nil {
		return 0, 0, err
	}
	subMap := make(map[string]contract.SubscriptionSpec, len(subs))
	for _, s := range subs {
		subMap[fmt.Sprintf("%s@%d", s.SubscriptionID, s.Version)] = s
	}

	for _, deliv := range deliveries {
		sub, ok := subMap[fmt.Sprintf("%s@%d", deliv.SubscriptionID, deliv.Version)]
		if !ok || sub.Disabled {
			continue
		}
		wf, err := e.loadWorkflowDefLocked(ctx, deliv.Namespace, sub.DefinitionID, sub.Version)
		if err != nil {
			_, _ = e.router.DeadLetterDelivery(ctx, router.DeadLetterRequest{
				DeliveryKey: deliv.DeliveryKey,
				Namespace:   deliv.Namespace,
				Generation:  uint64(deliv.Attempts + 1),
				Reason:      contract.ReasonMissingReference,
				ErrorKind:   contract.ErrKindPermanent,
				Diagnostic:  err.Error(),
			})
			deadLettered++
			continue
		}
		targets, err := e.loadCurrentTargetsForWorkflowLocked(ctx, deliv.Namespace, wf)
		if err != nil {
			return done, deadLettered, err
		}

		// Read exact triggering journal record by seq.
		var afterSeq uint64
		if deliv.EventSeq > 0 {
			afterSeq = deliv.EventSeq - 1
		}
		recs, rerr := e.store.ReadJournal(ctx, afterSeq, 1)
		if rerr != nil {
			return done, deadLettered, rerr
		}
		if len(recs) == 0 || recs[0].Seq != deliv.EventSeq {
			_, _ = e.router.DeadLetterDelivery(ctx, router.DeadLetterRequest{
				DeliveryKey: deliv.DeliveryKey,
				Namespace:   deliv.Namespace,
				Generation:  uint64(deliv.Attempts + 1),
				Reason:      contract.ReasonNotFound,
				ErrorKind:   contract.ErrKindPermanent,
				Diagnostic:  fmt.Sprintf("journal seq %d missing for delivery %s", deliv.EventSeq, deliv.DeliveryKey),
			})
			deadLettered++
			continue
		}
		jrec := recs[0]
		runKey, err := contract.RunKey(deliv.Namespace, wf.ID, wf.Version, deliv.DeliveryKey)
		if err != nil {
			return done, deadLettered, err
		}
		existing, exists, err := e.store.GetInstance(ctx, runKey)
		if err != nil {
			return done, deadLettered, err
		}
		if !exists {
			existing = contract.WorkflowState{TriggerKey: deliv.DeliveryKey}
		}

		err = e.reduceAndCommitLocked(ctx, existing, contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          now,
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			TriggerEvent: &jrec,
		})
		if err != nil {
			if contract.IsKind(err, contract.ErrKindInvalid) || contract.IsKind(err, contract.ErrKindPermanent) {
				_, _ = e.router.DeadLetterDelivery(ctx, router.DeadLetterRequest{
					DeliveryKey: deliv.DeliveryKey,
					Namespace:   deliv.Namespace,
					Generation:  uint64(deliv.Attempts + 1),
					Reason:      contract.ReasonOf(err),
					ErrorKind:   contract.ErrKindPermanent,
					Diagnostic:  err.Error(),
				})
				deadLettered++
				continue
			}
			return done, deadLettered, err
		}
		if cerr := e.router.ConsumeDelivery(ctx, deliv.DeliveryKey); cerr != nil {
			return done, deadLettered, cerr
		}
		done++
	}
	return done, deadLettered, nil
}

func (e *Engine) evaluatePendingGuardsLocked(ctx context.Context, now time.Time) (int, error) {
	evaluated := 0
	var active []contract.WorkflowState
	for _, st := range []contract.WorkflowStatus{contract.WorkflowWaiting, contract.WorkflowReady, contract.WorkflowRunning} {
		list, err := e.store.ListInstances(ctx, e.namespace, st, 500)
		if err != nil {
			return evaluated, err
		}
		active = append(active, list...)
	}
	sort.Slice(active, func(i, j int) bool {
		return active[i].RunKey < active[j].RunKey
	})

	for _, inst := range active {
		wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, inst)
		if err != nil {
			return evaluated, err
		}
		stepIDs := make([]string, 0, len(wf.Steps))
		stepByID := make(map[string]contract.StepSpec, len(wf.Steps))
		for _, s := range wf.Steps {
			if s.RequiresFresh != nil {
				stepIDs = append(stepIDs, s.ID)
				stepByID[s.ID] = s
			}
		}
		if len(stepIDs) == 0 {
			continue
		}
		slices.Sort(stepIDs)

		cur := inst
		for _, sid := range stepIDs {
			if cur.Status.IsTerminal() || cur.Status == contract.WorkflowBlocked || cur.Status == contract.WorkflowUncertain {
				break
			}
			m, ok := cur.Members[sid]
			if !ok || m.Attempt > 0 || m.Status.IsTerminal() {
				continue
			}
			if m.GuardState != "pending_evaluation" && m.GuardState != "waiting" {
				continue
			}
			spec := stepByID[sid]
			predsReady := true
			for _, dep := range spec.After {
				dm, dok := cur.Members[dep]
				if !dok || dm.Status != contract.EffectAccepted {
					predsReady = false
					break
				}
			}
			if !predsReady {
				continue
			}

			var eval contract.GuardEvaluation
			if e.guard == nil {
				eval = contract.GuardEvaluation{
					Fresh:       false,
					Outcome:     contract.GuardQuarantine,
					Reason:      contract.ReasonCapabilityMissing,
					GraphID:     spec.RequiresFresh.Graph,
					EvaluatedAt: now,
				}
			} else {
				var gerr error
				eval, gerr = e.guard.EvaluateGuard(ctx, contract.GuardRequest{
					Namespace: cur.Namespace,
					RunKey:    cur.RunKey,
					StepID:    sid,
					Guard:     *spec.RequiresFresh,
					Target:    targets[spec.Target],
					At:        now,
					Stage:     contract.GuardStageEligible,
				})
				if gerr != nil && eval.Outcome != contract.GuardBlocked && eval.Outcome != contract.GuardQuarantine {
					reason := contract.ReasonOf(gerr)
					if reason == "" {
						reason = contract.ReasonCapabilityMissing
					}
					eval = contract.GuardEvaluation{
						Fresh:       false,
						Outcome:     contract.GuardQuarantine,
						Reason:      reason,
						GraphID:     spec.RequiresFresh.Graph,
						EvaluatedAt: now,
					}
				}
			}
			if eval.Outcome == contract.GuardWait && m.GuardState == "waiting" && m.GuardSnapshotDigest == eval.SnapshotDigest {
				continue
			}
			if err := e.reduceAndCommitLocked(ctx, cur, contract.ReducerInput{
				Kind:         contract.InputGuardEvaluation,
				Now:          now,
				PolicyDigest: e.policyDigest,
				Definition:   wf,
				Targets:      targets,
				StepID:       sid,
				GuardResult:  &eval,
			}); err != nil {
				return evaluated, err
			}
			evaluated++
			if eval.Outcome == contract.GuardWait && len(eval.RepairRequests) > 0 && e.planner != nil {
				if _, _, rerr := e.reconcileGraphLocked(ctx, eval.GraphID, now); rerr != nil {
					return evaluated, rerr
				}
			}
			updated, uok, uerr := e.store.GetInstance(ctx, cur.RunKey)
			if uerr != nil {
				return evaluated, uerr
			}
			if !uok {
				break
			}
			cur = updated
		}
	}
	return evaluated, nil
}

func (e *Engine) syncSubmittedHandlesLocked(ctx context.Context) (int, error) {
	unresolved, err := e.store.ListUnresolvedEffects(ctx)
	if err != nil {
		return 0, err
	}
	synced := 0
	for _, rec := range unresolved {
		if rec.Handle == "" || (rec.Status != contract.EffectSubmitted && rec.Status != contract.EffectRunning) {
			continue
		}
		st, ok, err := e.store.GetInstance(ctx, rec.RunKey)
		if err != nil {
			return synced, err
		}
		if !ok || st.Status.IsTerminal() {
			continue
		}
		m, mOk := memberForEffect(st, rec)
		if !mOk || m.Status.IsTerminal() {
			continue
		}
		if m.Handle == rec.Handle && m.Status == rec.Status {
			continue
		}
		wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, st)
		if err != nil {
			return synced, err
		}
		if err := e.reduceAndCommitLocked(ctx, st, contract.ReducerInput{
			Kind:         contract.InputEffectObservation,
			Now:          rec.UpdatedAt.UTC(),
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			EffectKey:    rec.EffectKey,
			StepID:       rec.StepID,
			Iteration:    rec.Iteration,
			Attempt:      rec.Attempt,
			Observation: &contract.Observation{
				EffectKey:  rec.EffectKey,
				Handle:     rec.Handle,
				Status:     rec.Status,
				ObservedAt: rec.UpdatedAt.UTC(),
			},
		}); err != nil {
			return synced, err
		}
		synced++
	}
	return synced, nil
}

func (e *Engine) flushNoticesLocked(ctx context.Context) error {
	_, _, err := e.flushNoticesCountLocked(ctx)
	return err
}

func (e *Engine) flushNoticesCountLocked(ctx context.Context) (int, int, error) {
	e.noticeMu.Lock()
	notices := e.pendingNotices
	e.pendingNotices = nil
	e.noticeMu.Unlock()

	applied := 0
	mutated := 0
	for _, notice := range notices {
		didMutate, err := e.applyOutcomeNoticeLocked(ctx, notice)
		if err != nil {
			return applied, mutated, err
		}
		applied++
		if didMutate {
			mutated++
		}
	}
	return applied, mutated, nil
}

func (e *Engine) applyOutcomeNoticeLocked(ctx context.Context, notice dispatch.OutcomeNotice) (bool, error) {
	st, ok, err := e.store.GetInstance(ctx, notice.RunKey)
	if err != nil {
		return false, err
	}
	if !ok {
		meta, isRepair, merr := loadRepairMeta(ctx, e.store, notice.Namespace, notice.EffectKey)
		if merr != nil {
			return false, merr
		}
		if isRepair {
			return e.applyMaintenanceOutcomeLocked(ctx, notice, meta)
		}
		return false, nil
	}
	wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, st)
	if err != nil {
		return false, err
	}
	now := notice.ObservedAt.UTC()
	if now.IsZero() {
		now = e.clock.Now().UTC()
	}

	// 1. Guard evaluations (wait, blocked, quarantine). Non-guard errors with
	// empty/unset GuardOutcome fall through to EffectFailed observation handling.
	if notice.GuardResult != nil &&
		(notice.GuardResult.Outcome == contract.GuardWait ||
			notice.GuardResult.Outcome == contract.GuardBlocked ||
			notice.GuardResult.Outcome == contract.GuardQuarantine) {
		ge := *notice.GuardResult
		if ge.Outcome == contract.GuardWait {
			for _, mv := range st.Members {
				if mv.StepID == notice.StepID && mv.GuardState == "waiting" && mv.GuardSnapshotDigest == ge.SnapshotDigest {
					return false, nil
				}
			}
		}
		if err := e.reduceAndCommitLocked(ctx, st, contract.ReducerInput{
			Kind:         contract.InputGuardEvaluation,
			Now:          now,
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			StepID:       notice.StepID,
			EffectKey:    notice.EffectKey,
			Iteration:    notice.Iteration,
			Attempt:      notice.Attempt,
			GuardResult:  &ge,
		}); err != nil {
			return false, err
		}
		if ge.Outcome == contract.GuardWait && len(ge.RepairRequests) > 0 && e.planner != nil {
			if _, _, rerr := e.reconcileGraphLocked(ctx, ge.GraphID, now); rerr != nil {
				return false, rerr
			}
		}
		return false, nil
	}

	// 2. Verified completion evidence promotes to EffectAccepted (after read-only output fencing if guarded).
	if notice.Evidence != nil && (notice.Status == contract.EffectAccepted || notice.Status == contract.EffectCompleted) {
		allowed, fenceReason, ferr := e.fenceGuardedWorkflowOutputLocked(ctx, st, wf, targets, notice, now)
		if ferr != nil {
			return false, ferr
		}
		if allowed {
			evCopy := *notice.Evidence
			return false, e.reduceAndCommitLocked(ctx, st, contract.ReducerInput{
				Kind:         contract.InputEffectEvidence,
				Now:          now,
				PolicyDigest: e.policyDigest,
				Definition:   wf,
				Targets:      targets,
				StepID:       notice.StepID,
				EffectKey:    notice.EffectKey,
				Iteration:    notice.Iteration,
				Attempt:      notice.Attempt,
				Evidence:     &evCopy,
			})
		}
		// Fenced out due to mid-flight evidence drift/expiry/revocation: never accept stale output (C12).
		notice.Status = contract.EffectRejected
		notice.Reason = fenceReason
	}

	// 3. Observation (failed, rejected, cancelled, unknown, running, completed without verify).
	var obs contract.Observation
	if notice.Observation != nil {
		obs = *notice.Observation
	}
	obs.EffectKey = notice.EffectKey
	if notice.Handle != "" {
		obs.Handle = notice.Handle
	}
	obs.Status = notice.Status
	if notice.Reason != "" {
		obs.Reason = notice.Reason
	}
	if obs.ObservedAt.IsZero() {
		obs.ObservedAt = now
	}
	return false, e.reduceAndCommitLocked(ctx, st, contract.ReducerInput{
		Kind:         contract.InputEffectObservation,
		Now:          now,
		PolicyDigest: e.policyDigest,
		Definition:   wf,
		Targets:      targets,
		StepID:       notice.StepID,
		EffectKey:    notice.EffectKey,
		Iteration:    notice.Iteration,
		Attempt:      notice.Attempt,
		Observation:  &obs,
	})
}

func (e *Engine) reduceAndCommitLocked(ctx context.Context, state contract.WorkflowState, input contract.ReducerInput) error {
	dec, err := e.reducer.Reduce(state, input)
	if err != nil {
		return err
	}
	// If duplicate trigger on already-existing instance, ignored decision preserves state safely without overwriting.
	if input.Kind == contract.InputTrigger && dec.Ignored && state.StateVersion > 0 {
		return nil
	}

	preSeq, err := e.store.LatestSeq(ctx)
	if err != nil {
		return err
	}
	inBytes, err := json.Marshal(input)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal reducer input", err)
	}
	inDefID := fmt.Sprintf("%s@%d:%s", dec.RunKey, dec.ToVersion, dec.InputDigest)
	if err := e.store.SaveDefinition(ctx, store.DefinitionRow{
		Kind:            defKindReducerIn,
		Namespace:       dec.NextState.Namespace,
		DefID:           inDefID,
		Version:         1,
		Digest:          dec.InputDigest,
		CompilerVersion: e.reducer.Version(),
		PayloadJSON:     inBytes,
		ActiveFromSeq:   preSeq,
		CreatedAt:       input.Now.UTC(),
	}); err != nil {
		return err
	}
	_, err = e.store.Commit(ctx, state.StateVersion, dec)
	return err
}

func (e *Engine) lookupFreshnessGuard(ctx context.Context, rec contract.EffectRecord, _ contract.EffectCommand) (*contract.GuardSpec, error) {
	st, ok, err := e.store.GetInstance(ctx, rec.RunKey)
	if err != nil || !ok {
		return nil, err
	}
	wf, err := e.loadWorkflowDefLocked(ctx, st.Namespace, st.DefinitionID, st.DefinitionVersion)
	if err != nil {
		return nil, err
	}
	for _, step := range wf.Steps {
		if step.ID == rec.StepID {
			return step.RequiresFresh, nil
		}
	}
	return nil, nil
}

func (e *Engine) persistCompiledRegistry(ctx context.Context, comp *registry.CompiledRegistry) error {
	now := e.clock.Now().UTC()
	ns := comp.Normalized.Registry.Namespace
	if err := e.store.SetRuntimeState(ctx, runtimeKeyNS, ns, now); err != nil {
		return err
	}
	if err := e.store.SetRuntimeState(ctx, runtimeKeyRegDig, string(comp.Normalized.Digest), now); err != nil {
		return err
	}
	regPayload, err := contract.CanonicalizeValue(comp)
	if err != nil {
		return err
	}
	if err := e.store.SaveDefinition(ctx, store.DefinitionRow{
		Kind:            defKindRegistry,
		Namespace:       ns,
		DefID:           string(comp.Normalized.Digest),
		Version:         1,
		Digest:          comp.Normalized.Digest,
		CompilerVersion: comp.Normalized.CompilerVersion,
		PayloadJSON:     regPayload,
		CreatedAt:       now,
	}); err != nil {
		return err
	}

	// Deterministic order over workflows and targets.
	wfKeys := make([]string, 0, len(comp.WorkflowsByVersion))
	for k := range comp.WorkflowsByVersion {
		wfKeys = append(wfKeys, k)
	}
	slices.Sort(wfKeys)
	for _, k := range wfKeys {
		wf := comp.WorkflowsByVersion[k]
		dig, err := contract.CanonicalDigest(wf)
		if err != nil {
			return err
		}
		payload, err := contract.CanonicalizeValue(wf)
		if err != nil {
			return err
		}
		if err := e.store.SaveDefinition(ctx, store.DefinitionRow{
			Kind:            defKindWorkflow,
			Namespace:       ns,
			DefID:           wf.ID,
			Version:         wf.Version,
			Digest:          dig,
			CompilerVersion: comp.Normalized.CompilerVersion,
			PayloadJSON:     payload,
			CreatedAt:       now,
		}); err != nil {
			return err
		}
	}

	tgtKeys := make([]string, 0, len(comp.ResolvedTargets))
	for k := range comp.ResolvedTargets {
		tgtKeys = append(tgtKeys, k)
	}
	slices.Sort(tgtKeys)
	for _, k := range tgtKeys {
		tgt := comp.ResolvedTargets[k]
		payload, err := contract.CanonicalizeValue(tgt)
		if err != nil {
			return err
		}
		// Persist exact immutable content-addressed pin + id pointer.
		if err := e.store.SaveDefinition(ctx, store.DefinitionRow{
			Kind:            defKindTargetPin,
			Namespace:       ns,
			DefID:           string(tgt.ContentDigest),
			Version:         1,
			Digest:          tgt.ContentDigest,
			CompilerVersion: comp.Normalized.CompilerVersion,
			PayloadJSON:     payload,
			CreatedAt:       now,
		}); err != nil {
			return err
		}
		_ = e.store.SaveDefinition(ctx, store.DefinitionRow{
			Kind:            defKindTarget,
			Namespace:       ns,
			DefID:           tgt.ID,
			Version:         1,
			Digest:          tgt.ContentDigest,
			CompilerVersion: comp.Normalized.CompilerVersion,
			PayloadJSON:     payload,
			CreatedAt:       now,
		})
	}
	return nil
}

func (e *Engine) armCompiledSchedules(ctx context.Context, comp *registry.CompiledRegistry) error {
	now := e.clock.Now().UTC()
	ns := comp.Normalized.Registry.Namespace
	due, err := e.store.ListDueTimers(ctx, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), 1000)
	if err != nil {
		return err
	}
	armedOwners := make(map[string]bool)
	for _, tr := range due {
		if tr.Kind == contract.TimerSchedule {
			armedOwners[tr.OwnerKey] = true
		}
	}

	wfIDs := make([]string, 0, len(comp.Workflows))
	for id := range comp.Workflows {
		wfIDs = append(wfIDs, id)
	}
	slices.Sort(wfIDs)
	for _, id := range wfIDs {
		wf := comp.Workflows[id]
		if wf.Schedule == nil {
			continue
		}
		ownerKey := fmt.Sprintf("%s@%d", wf.ID, wf.Version)
		if armedOwners[ownerKey] {
			continue
		}
		if _, err := e.scheduler.ArmSchedule(ctx, timers.ScheduleActivation{
			Namespace:  ns,
			ScheduleID: wf.ID,
			Version:    wf.Version,
			Spec:       *wf.Schedule,
			Generation: 1,
			After:      now,
		}); err != nil {
			// Ignore obsolete generation when schedule has already progressed on prior run.
			if contract.IsReason(err, contract.ReasonVersionConflict) {
				continue
			}
			return err
		}
	}
	return nil
}

func (e *Engine) loadWorkflowDefLocked(ctx context.Context, ns, id string, version uint64) (contract.WorkflowSpec, error) {
	if e.compiled != nil && e.namespace == ns {
		if wf, ok := e.compiled.LookupWorkflow(id, version); ok {
			return wf, nil
		}
	}
	row, ok, err := e.store.GetDefinition(ctx, defKindWorkflow, ns, id, version)
	if err != nil {
		return contract.WorkflowSpec{}, err
	}
	if !ok {
		return contract.WorkflowSpec{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("pinned workflow %s@%d not found in store", id, version))
	}
	wf, err := decodeWorkflowSpecJSON(row.PayloadJSON)
	if err != nil {
		return contract.WorkflowSpec{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode workflow definition", err)
	}
	return wf, nil
}

func (e *Engine) loadCurrentTargetsForWorkflowLocked(ctx context.Context, ns string, wf contract.WorkflowSpec) (map[string]contract.TargetSpec, error) {
	targets := make(map[string]contract.TargetSpec, len(wf.Steps))
	for _, step := range wf.Steps {
		if _, exists := targets[step.Target]; exists {
			continue
		}
		if e.compiled != nil && e.namespace == ns {
			if tgt, ok := e.compiled.ResolvedTargets[step.Target]; ok {
				targets[step.Target] = tgt
				continue
			}
		}
		row, ok, err := e.store.GetDefinition(ctx, defKindTarget, ns, step.Target, 1)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("target %q not found", step.Target))
		}
		var tgt contract.TargetSpec
		if err := json.Unmarshal(row.PayloadJSON, &tgt); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode target definition", err)
		}
		targets[step.Target] = tgt
	}
	return targets, nil
}

func (e *Engine) loadWorkflowAndTargetsLocked(ctx context.Context, st contract.WorkflowState) (contract.WorkflowSpec, map[string]contract.TargetSpec, error) {
	wf, err := e.loadWorkflowDefLocked(ctx, st.Namespace, st.DefinitionID, st.DefinitionVersion)
	if err != nil {
		return contract.WorkflowSpec{}, nil, err
	}
	targets := make(map[string]contract.TargetSpec, len(wf.Steps))
	for _, m := range st.Members {
		if _, exists := targets[m.TargetID]; exists || m.TargetID == "" {
			continue
		}
		if e.compiled != nil && e.namespace == st.Namespace {
			if tgt, ok := e.compiled.ResolvedTargets[m.TargetID]; ok && tgt.ContentDigest == m.TargetContentDigest {
				targets[m.TargetID] = tgt
				continue
			}
		}
		if m.TargetContentDigest != "" {
			if row, ok, err := e.store.GetDefinition(ctx, defKindTargetPin, st.Namespace, string(m.TargetContentDigest), 1); err == nil && ok {
				var tgt contract.TargetSpec
				if uerr := json.Unmarshal(row.PayloadJSON, &tgt); uerr == nil {
					targets[m.TargetID] = tgt
					continue
				}
			}
		}
	}
	for _, step := range wf.Steps {
		if _, exists := targets[step.Target]; exists {
			continue
		}
		if e.compiled != nil && e.namespace == st.Namespace {
			if tgt, ok := e.compiled.ResolvedTargets[step.Target]; ok {
				targets[step.Target] = tgt
				continue
			}
		}
		if row, ok, err := e.store.GetDefinition(ctx, defKindTarget, st.Namespace, step.Target, 1); err == nil && ok {
			var tgt contract.TargetSpec
			if uerr := json.Unmarshal(row.PayloadJSON, &tgt); uerr == nil {
				targets[step.Target] = tgt
			}
		}
	}
	return wf, targets, nil
}

func loadRegistryFromStore(ctx context.Context, st *store.SQLiteStore) (*registry.CompiledRegistry, error) {
	ns, okNS, err := st.GetRuntimeState(ctx, runtimeKeyNS)
	if err != nil || !okNS || ns == "" {
		return nil, err
	}
	dig, okDig, err := st.GetRuntimeState(ctx, runtimeKeyRegDig)
	if err != nil || !okDig || dig == "" {
		return nil, err
	}
	row, ok, err := st.GetDefinition(ctx, defKindRegistry, ns, dig, 1)
	if err != nil || !ok {
		return nil, err
	}
	comp, err := decodeCompiledRegistryJSON(row.PayloadJSON)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode persisted registry", err)
	}
	return comp, nil
}

func memberForEffect(st contract.WorkflowState, rec contract.EffectRecord) (contract.MemberState, bool) {
	for _, m := range st.Members {
		if m.EffectKey == rec.EffectKey {
			return m, true
		}
	}
	m, ok := st.Members[rec.StepID]
	return m, ok
}

func parseScheduleOwnerKey(owner string) (string, uint64, bool) {
	id, verStr, ok := strings.Cut(owner, "@")
	if !ok || id == "" || verStr == "" {
		return "", 0, false
	}
	var ver uint64
	if _, err := fmt.Sscanf(verStr, "%d", &ver); err != nil || ver == 0 {
		return "", 0, false
	}
	return id, ver, true
}

func firstFatalDispatchError(rep dispatch.TickReport) error {
	all := make([]error, 0, len(rep.Cancel.Errors)+len(rep.Recovery.Errors)+len(rep.Dispatch.Errors))
	all = append(all, rep.Cancel.Errors...)
	all = append(all, rep.Recovery.Errors...)
	all = append(all, rep.Dispatch.Errors...)
	for _, err := range all {
		if err == nil {
			continue
		}
		// Per-effect rejection/authz/depth/capability denials are settled durably onto
		// EffectFailed/Blocked and notified to WorkflowReducer without aborting sibling runs.
		if contract.IsKind(err, contract.ErrKindInvalid) || contract.IsKind(err, contract.ErrKindDenied) || contract.IsKind(err, contract.ErrKindUnsupported) {
			continue
		}
		return err
	}
	return nil
}

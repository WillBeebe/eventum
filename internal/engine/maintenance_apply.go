package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/mater"
)

// applyMaintenanceOutcomeLocked handles Dispatcher outcome notices belonging to
// a Vestigium maintenance repair effect (conditional verify+apply or durable
// negative outcome / bounded retry) followed by an immediate authoritative rescan.
func (e *Engine) applyMaintenanceOutcomeLocked(ctx context.Context, notice dispatch.OutcomeNotice, meta repairMeta) (bool, error) {
	now := notice.ObservedAt.UTC()
	if now.IsZero() {
		now = e.clock.Now().UTC()
	}

	switch notice.Status {
	case contract.EffectAccepted:
		rec, ok, err := e.store.GetEffect(ctx, notice.EffectKey)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, contract.NewError(contract.ErrKindPermanent, contract.ReasonExternalHandleMissing,
				fmt.Sprintf("maintenance effect %s missing from store", notice.EffectKey))
		}
		target, err := e.loadTargetSpecLocked(ctx, rec.Namespace, rec.TargetID)
		if err != nil {
			return false, err
		}
		execAdapter, err := e.executors.ResolveExecutor(target)
		if err != nil {
			return false, err
		}
		var obs contract.Observation
		if notice.Observation != nil {
			obs = *notice.Observation
		} else {
			inspected, ierr := execAdapter.Inspect(ctx, rec.Handle)
			if ierr != nil {
				return false, ierr
			}
			obs = inspected
		}
		pins := contract.Pins{
			Namespace:           rec.Namespace,
			RunKey:              rec.RunKey,
			EffectKey:           rec.EffectKey,
			StepID:              rec.StepID,
			Iteration:           rec.Iteration,
			Attempt:             rec.Attempt,
			Handle:              rec.Handle,
			TargetID:            target.ID,
			Pipeline:            target.Pipeline,
			TargetContentDigest: target.ContentDigest,
			EvidenceNode:        meta.Binding.Node,
			InputFingerprint:    meta.ExpectedFingerprint,
			RequiredLevel:       contract.VerifyAccepted,
			PolicyDigest:        meta.PolicyDigest,
			NotAfter:            rec.DeadlineAt,
		}

		var outcome contract.ApplyOutcome
		var applyErr error
		if e.applier != nil {
			res, err := e.applier.VerifyAndApply(ctx, apply.ApplyRequest{
				Executor:                   execAdapter,
				Pins:                       pins,
				Observation:                obs,
				RecordedHandle:             rec.Handle,
				RepairKey:                  meta.RepairKey,
				Attempt:                    meta.Attempt,
				Graph:                      meta.Graph,
				ClaimID:                    meta.ClaimID,
				ExpectedPreimage:           meta.ExpectedPreimage,
				ExpectedAncestors:          meta.ExpectedAncestors,
				ExpectedFingerprint:        meta.ExpectedFingerprint,
				TargetWasExpiredAtDispatch: meta.TargetWasExpiredAtDispatch,
				Binding:                    meta.Binding,
				BindingDigest:              meta.BindingDigest,
				PolicyDigest:               meta.PolicyDigest,
				WriteTime:                  now,
			})
			outcome = res.Outcome
			applyErr = err
		} else {
			outcome, applyErr = e.verifyAndApplyGenericLocked(ctx, execAdapter, pins, obs, rec.Handle, meta, now)
		}

		if applyErr != nil {
			// Crash windows (FaultBeforeGraphCommit, FaultAfterGraphCommit) leave
			// apply_prepared unresolved and return immediately so startup recovery
			// reconciles via the 4-row table without premature settlement.
			if outcome.Status == "" {
				return false, applyErr
			}
			e.setLastApplyOutcome(outcome.Status)
			if e.planner != nil {
				rStatus, rReason := repairStatusForApplyOutcome(outcome)
				if _, rerr := e.planner.RecordRepairOutcome(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, rStatus, rReason, now); rerr != nil {
					return true, fmt.Errorf("%w (record repair outcome failed: %v)", applyErr, rerr)
				}
			}
			return true, applyErr
		}

		e.setLastApplyOutcome(outcome.Status)
		if e.planner != nil {
			rStatus, rReason := repairStatusForApplyOutcome(outcome)
			if _, err := e.planner.RecordRepairOutcome(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, rStatus, rReason, now); err != nil {
				return true, err
			}
		}
		if _, _, err := e.reconcileGraphLocked(ctx, meta.Graph.GraphID, now); err != nil {
			return true, err
		}
		return true, nil

	case contract.EffectRejected:
		if e.planner != nil {
			reason := notice.Reason
			if reason == "" {
				reason = contract.ReasonRejected
			}
			if _, err := e.planner.RecordRepairOutcome(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, maintenance.RepairRejected, reason, now); err != nil {
				return false, err
			}
			if _, _, err := e.reconcileGraphLocked(ctx, meta.Graph.GraphID, now); err != nil {
				return true, err
			}
		}
		return true, nil

	case contract.EffectCancelled:
		if e.planner != nil {
			reason := notice.Reason
			if reason == "" {
				reason = contract.ReasonCancelled
			}
			if _, err := e.planner.RecordRepairOutcome(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, maintenance.RepairSuperseded, reason, now); err != nil {
				return false, err
			}
			if _, _, err := e.reconcileGraphLocked(ctx, meta.Graph.GraphID, now); err != nil {
				return true, err
			}
		}
		return true, nil

	case contract.EffectFailed:
		reason := notice.Reason
		if reason == "" {
			reason = contract.ReasonFailed
		}
		if meta.Attempt < meta.Binding.Attempts && isRetryableMaintenanceFailure(reason) && e.claims != nil {
			snap, serr := e.claims.Observe(ctx, meta.Graph, now)
			if serr != nil {
				return false, serr
			}
			if cv, exists := snap.Claims[meta.ClaimID]; exists && cv.Stale && !cv.Revoked && cv.InputFingerprint == meta.ExpectedFingerprint {
				disp := maintenance.RepairDispatch{
					ClaimID:          meta.ClaimID,
					RepairKey:        meta.RepairKey,
					Binding:          meta.Binding,
					InputFingerprint: meta.ExpectedFingerprint,
					BindingDigest:    meta.BindingDigest,
				}
				if _, err := e.enqueueRepairDispatchLocked(ctx, meta.Graph, snap, disp, meta.Attempt+1, now); err != nil {
					return false, err
				}
				return true, nil
			}
		}
		if e.planner != nil {
			status := maintenance.RepairFailed
			if meta.Binding.Attempts > 0 && meta.Attempt >= meta.Binding.Attempts {
				status = maintenance.RepairExhausted
			}
			if _, err := e.planner.RecordRepairOutcome(ctx, meta.Graph.Namespace, meta.Graph.GraphID, meta.Graph.Epoch, meta.RepairKey, status, reason, now); err != nil {
				return false, err
			}
			if _, _, err := e.reconcileGraphLocked(ctx, meta.Graph.GraphID, now); err != nil {
				return true, err
			}
		}
		return true, nil

	default:
		return false, nil
	}
}

func (e *Engine) verifyAndApplyGenericLocked(
	ctx context.Context,
	execAdapter contract.Executor,
	pins contract.Pins,
	obs contract.Observation,
	recordedHandle contract.Handle,
	meta repairMeta,
	now time.Time,
) (contract.ApplyOutcome, error) {
	if e.claims == nil {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "no claim store configured")
	}
	if e.authz != nil {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    e.principal,
			Capability:   contract.CapMutateClaim,
			Namespace:    meta.Graph.Namespace,
			GraphID:      meta.Graph.GraphID,
			PolicyDigest: meta.PolicyDigest,
		}); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}
	evid, err := execAdapter.Verify(ctx, pins, obs)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	if !evid.Verified || evid.Level != contract.VerifyAccepted || evid.Handle != recordedHandle || evid.EffectKey != meta.EffectKey {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "verified evidence failed binding checks")
	}

	proposedExpiry := evid.CompletedAt.UTC().Add(time.Duration(meta.Binding.TTLS) * time.Second).UTC()
	if !now.Before(proposedExpiry) {
		return contract.ApplyOutcome{
			Status:  contract.ApplySuperseded,
			Reason:  contract.ReasonClaimExpired,
			Message: "TTL from verified completion already elapsed before prepare",
		}, nil
	}

	preDig, err := contract.CanonicalDigest(meta.ExpectedPreimage)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	applyKey, err := contract.ApplyKey(meta.RepairKey, meta.ClaimID, preDig, meta.Attempt)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}

	var predPost contract.ClaimPinEntry
	var predDig contract.Digest
	if fp, ok := e.claims.(*testkit.FakeClaimPort); ok {
		predPost, predDig, err = fp.PredictPostimage(meta.Graph, meta.ClaimID, evid.OutputDigest, proposedExpiry)
		if err != nil {
			return contract.ApplyOutcome{}, err
		}
	} else {
		snap, serr := e.claims.Observe(ctx, meta.Graph, now)
		if serr != nil {
			return contract.ApplyOutcome{}, serr
		}
		predPost, predDig, err = predictPostimageFromSnapshot(snap, meta.ClaimID, evid.OutputDigest, proposedExpiry)
		if err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	intent := contract.ApplyIntent{
		ApplyKey:                   applyKey,
		RepairKey:                  meta.RepairKey,
		Graph:                      meta.Graph,
		ClaimID:                    meta.ClaimID,
		ExpectedPreimage:           meta.ExpectedPreimage,
		ExpectedAncestors:          meta.ExpectedAncestors,
		ExpectedFingerprint:        meta.ExpectedFingerprint,
		TargetWasExpiredAtDispatch: meta.TargetWasExpiredAtDispatch,
		ProposedEvidenceSHA256:     evid.OutputDigest,
		ProposedExpiry:             proposedExpiry,
		WriteTime:                  now,
		PredictedPostimage:         predPost,
		PredictedPostimageDigest:   predDig,
		Evidence:                   evid,
		BindingDigest:              meta.BindingDigest,
		PolicyDigest:               meta.PolicyDigest,
	}

	// Step 2: Persist apply_prepared in SQLite before graph mutation.
	inserted, err := e.store.PrepareApplyIntent(ctx, intent, now)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	if !inserted {
		// Already prepared or settled earlier; never issue a duplicate mutation.
		return contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonDuplicateEvent,
			Message:  "apply intent already existed in SQLite",
		}, nil
	}

	// Step 3: Conditional mutation on ClaimStore.
	outcome, applyErr := e.claims.Apply(ctx, intent)
	if applyErr != nil {
		if outcome.Status == "" {
			return contract.ApplyOutcome{}, applyErr
		}
		if uerr := e.store.UpdateApplyIntent(ctx, applyKey, outcome, now); uerr != nil {
			return outcome, fmt.Errorf("%w (update apply intent failed: %v)", applyErr, uerr)
		}
		return outcome, applyErr
	}

	// Step 4: Settle apply intent in SQLite.
	if err := e.store.UpdateApplyIntent(ctx, applyKey, outcome, now); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// recoverApplyIntentsLocked reconciles every unresolved apply_prepared /
// apply_unknown intent on startup per docs/vestigium.md's 4-row recovery table
// and settles corresponding maintenance repair rows.
func (e *Engine) recoverApplyIntentsLocked(ctx context.Context) ([]apply.RecoveryOutcome, error) {
	if e.claims == nil || len(e.graphs) == 0 {
		return nil, nil
	}
	now := e.clock.Now().UTC()
	var all []apply.RecoveryOutcome

	for _, gid := range sortedGraphIDs(e.graphs) {
		ref := e.graphs[gid]
		// Snapshot apply_key -> repair_key before recovery settles apply_intents
		// so we settle ONLY the exact repair row that owned each intent (never
		// a sibling RepairDesired row queued for a newer fingerprint).
		unresolvedBefore, uerr := e.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
		if uerr != nil {
			return all, uerr
		}
		repairByApplyKey := make(map[contract.Key]contract.Key, len(unresolvedBefore))
		for _, row := range unresolvedBefore {
			repairByApplyKey[row.ApplyKey] = row.RepairKey
		}

		var outcomes []apply.RecoveryOutcome
		var err error
		if e.applier != nil {
			outcomes, err = e.applier.Recover(ctx, ref, apply.RecoveryOptions{
				Now:                 now,
				ExpectedEpoch:       ref.Epoch,
				CurrentPolicyDigest: e.policyDigest,
			})
		} else {
			outcomes, err = e.recoverGenericApplyIntentsLocked(ctx, ref, now)
		}
		for _, rec := range outcomes {
			all = append(all, rec)
			e.setLastApplyOutcome(rec.Outcome.Status)
			if e.planner != nil {
				if serr := e.settleRepairFromRecoveryLocked(ctx, ref, repairByApplyKey[rec.ApplyKey], rec, now); serr != nil {
					return all, serr
				}
			}
		}
		if err != nil {
			return all, err
		}
	}
	return all, nil
}

func (e *Engine) recoverGenericApplyIntentsLocked(ctx context.Context, ref contract.GraphRef, now time.Time) ([]apply.RecoveryOutcome, error) {
	unresolved, err := e.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
	if err != nil {
		return nil, err
	}
	var outcomes []apply.RecoveryOutcome
	for _, row := range unresolved {
		rec, rerr := e.recoverOneGenericIntentLocked(ctx, ref, row, now)
		if rec.ApplyKey != "" {
			outcomes = append(outcomes, rec)
		}
		if rerr != nil {
			return outcomes, rerr
		}
	}
	return outcomes, nil
}

func (e *Engine) recoverOneGenericIntentLocked(ctx context.Context, ref contract.GraphRef, row store.ApplyIntentRow, now time.Time) (apply.RecoveryOutcome, error) {
	intent := row.Intent
	if intent.Graph.Namespace == "" {
		intent.Graph = ref
	}

	snap, obsErr := e.claims.Observe(ctx, ref, now)
	if obsErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(obsErr),
			Message:  obsErr.Error(),
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	cv, exists := snap.Claims[row.ClaimID]
	if !exists || cv.Revoked {
		reason := contract.ReasonGraphMissing
		if exists && cv.Revoked {
			reason = contract.ReasonClaimRevoked
		}
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   reason,
			Message:  fmt.Sprintf("claim %q missing or revoked during recovery", row.ClaimID),
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	curPin := claimPinEntryFromClaimView(cv)
	curDig, err := contract.CanonicalDigest(curPin)
	if err != nil {
		return apply.RecoveryOutcome{}, err
	}

	switch mater.ClassifyCheckpointRepair(mater.CheckpointExtension{
		IntentID:     string(row.ApplyKey),
		ExpectedHead: string(row.PreimageDigest),
		NextHead:     string(row.PostimageDigest),
		ActualHead:   string(curDig),
	}) {
	case mater.RepairCheckpoint:
		// Row 2: Exact expected postimage present -> postimage_observed (no second increment).
		out := contract.ApplyOutcome{
			ApplyKey:              row.ApplyKey,
			Status:                contract.ApplyPostimageObserved,
			Reason:                contract.ReasonPostimageObserved,
			NewRevision:           cv.Revision,
			ActualPostimage:       &curPin,
			ActualPostimageDigest: curDig,
			AppliedAt:             cv.UpdatedAt.UTC(),
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil

	case mater.RetryExtension:
		// Row 3: Exact preimage remains -> retry the exact same conditional intent.
		if intent.PolicyDigest != e.policyDigest || !now.Before(intent.ProposedExpiry.UTC()) {
			reason := contract.ReasonApplyObsolete
			if !now.Before(intent.ProposedExpiry.UTC()) {
				reason = contract.ReasonClaimExpired
			}
			out := contract.ApplyOutcome{
				ApplyKey: row.ApplyKey,
				Status:   contract.ApplyObsolete,
				Reason:   reason,
				Message:  "policy or TTL invalidated prepared intent while preimage remained intact",
			}
			if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
				return apply.RecoveryOutcome{}, err
			}
			return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
		}
		out, aerr := e.claims.Apply(ctx, intent)
		if aerr != nil {
			if out.Status == "" {
				return apply.RecoveryOutcome{}, aerr
			}
			if uerr := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); uerr != nil {
				return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out, Retried: true},
					fmt.Errorf("%w (update apply intent failed: %v)", aerr, uerr)
			}
			return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out, Retried: true}, aerr
		}
		if out.Status == contract.ApplySuperseded {
			// Preimage was intact -> non-application is known -> mark obsolete.
			out.Status = contract.ApplyObsolete
			if out.Reason == contract.ReasonSuperseded || out.Reason == "" {
				out.Reason = contract.ReasonApplyObsolete
			}
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out, Retried: true}, nil

	case mater.QuarantineInvalid:
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonCorruptState,
			Message:  fmt.Sprintf("invalid checkpoint extension during recovery of claim %q", row.ClaimID),
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil

	case mater.HoldDiverged:
		fallthrough
	default:
		// Row 4: Target advanced differently -> never overwrite; mark apply_unknown.
		out := contract.ApplyOutcome{
			ApplyKey:              row.ApplyKey,
			Status:                contract.ApplyUnknown,
			Reason:                contract.ReasonApplyUnknown,
			NewRevision:           cv.Revision,
			ActualPostimage:       &curPin,
			ActualPostimageDigest: curDig,
			Message:               fmt.Sprintf("claim %q diverged during recovery (rev=%d)", row.ClaimID, cv.Revision),
		}
		if err := e.store.UpdateApplyIntent(ctx, row.ApplyKey, out, now); err != nil {
			return apply.RecoveryOutcome{}, err
		}
		return apply.RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
}

func (e *Engine) settleRepairFromRecoveryLocked(ctx context.Context, ref contract.GraphRef, repairKey contract.Key, rec apply.RecoveryOutcome, now time.Time) error {
	if repairKey == "" {
		return nil
	}
	repairs, err := e.store.ListRepairs(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
	if err != nil {
		return err
	}
	rStatus, rReason := repairStatusForApplyOutcome(rec.Outcome)
	for _, r := range repairs {
		if r.RepairKey != repairKey {
			continue
		}
		if r.Status == maintenance.RepairActive || r.Status == maintenance.RepairSupersedable || r.Status == maintenance.RepairDesired {
			if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, r.RepairKey, rStatus, rReason, now); err != nil {
				return err
			}
		}
		return nil
	}
	return nil
}

func (e *Engine) reconcileTerminalRepairEffectsLocked(ctx context.Context, now time.Time) error {
	if e.planner == nil {
		return nil
	}
	for _, gid := range sortedGraphIDs(e.graphs) {
		ref := e.graphs[gid]
		repairs, err := e.store.ListRepairs(ctx, ref.Namespace, ref.GraphID, ref.Epoch)
		if err != nil {
			return err
		}
		for _, r := range repairs {
			if r.Status != maintenance.RepairActive && r.Status != maintenance.RepairSupersedable {
				continue
			}
			if r.EffectKey == "" {
				continue
			}
			eff, ok, err := e.store.GetEffect(ctx, r.EffectKey)
			if err != nil {
				return err
			}
			if !ok || !eff.Status.IsTerminal() {
				continue
			}
			meta, hasMeta, err := loadRepairMeta(ctx, e.store, ref.Namespace, r.EffectKey)
			if err != nil {
				return err
			}
			if !hasMeta {
				continue
			}
			switch eff.Status {
			case contract.EffectAccepted:
				if e.claims == nil {
					return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
						fmt.Sprintf("cannot reconcile accepted repair %s without claim adapter", r.RepairKey))
				}
				// Check if graph already shows the refreshed evidence (e.g. crash at FaultAfterApplyRecorded).
				// Never swallow Observe errors and fall through to VerifyAndApply, which could hit
				// PrepareApplyIntent inserted=false and overwrite a completed repair as RepairSuperseded.
				snap, serr := e.claims.Observe(ctx, ref, now)
				if serr != nil {
					return serr
				}
				if cv, exists := snap.Claims[meta.ClaimID]; exists && cv.Revision > meta.ExpectedPreimage.Revision && cv.EvidenceSHA256 == eff.OutputDigest {
					if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, r.RepairKey, maintenance.RepairSucceeded, "", now); err != nil {
						return err
					}
					continue
				}
				// Otherwise apply was interrupted before PrepareApplyIntent committed: drive apply now.
				if _, err := e.applyMaintenanceOutcomeLocked(ctx, dispatch.OutcomeNotice{
					EffectKey:  eff.EffectKey,
					RunKey:     eff.RunKey,
					Namespace:  eff.Namespace,
					StepID:     eff.StepID,
					Iteration:  eff.Iteration,
					Attempt:    eff.Attempt,
					Handle:     eff.Handle,
					Status:     contract.EffectAccepted,
					ObservedAt: now,
				}, meta); err != nil {
					return err
				}
			case contract.EffectRejected:
				if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, r.RepairKey, maintenance.RepairRejected, eff.Reason, now); err != nil {
					return err
				}
			case contract.EffectCancelled:
				if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, r.RepairKey, maintenance.RepairSuperseded, eff.Reason, now); err != nil {
					return err
				}
			case contract.EffectFailed:
				status := maintenance.RepairFailed
				if meta.Binding.Attempts > 0 && meta.Attempt >= meta.Binding.Attempts {
					status = maintenance.RepairExhausted
				}
				if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, r.RepairKey, status, eff.Reason, now); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// fenceGuardedWorkflowOutputLocked enforces read-only output fencing (C12) before
// accepting completed evidence on a guarded non-irreversible workflow step.
func (e *Engine) fenceGuardedWorkflowOutputLocked(
	ctx context.Context,
	st contract.WorkflowState,
	wf contract.WorkflowSpec,
	targets map[string]contract.TargetSpec,
	notice dispatch.OutcomeNotice,
	now time.Time,
) (bool, contract.ReasonCode, error) {
	if e.guardEval == nil {
		return true, "", nil
	}
	var stepSpec *contract.StepSpec
	for i := range wf.Steps {
		if wf.Steps[i].ID == notice.StepID {
			cp := wf.Steps[i]
			stepSpec = &cp
			break
		}
	}
	if stepSpec == nil || stepSpec.RequiresFresh == nil {
		return true, "", nil
	}
	target := targets[stepSpec.Target]
	if target.EffectMode == contract.EffectModeIrreversible {
		return true, "", nil
	}

	var dispPins map[string]contract.ClaimPin
	var graphEpoch uint64
	var dispDig contract.Digest
	meta, hasMeta, err := loadGuardDispatchMeta(ctx, e.store, st.Namespace, notice.EffectKey)
	if err != nil {
		reason := contract.ReasonOf(err)
		if reason == "" {
			reason = contract.ReasonCorruptState
		}
		return false, reason, err
	}
	if hasMeta {
		dispPins = meta.ClaimPins
		graphEpoch = meta.GraphEpoch
		dispDig = meta.SnapshotDigest
	}
	if m, ok := st.Members[notice.StepID]; ok && dispDig == "" {
		dispDig = m.GuardSnapshotDigest
	}
	if len(dispPins) == 0 {
		rec, ok, gerr := e.store.GetEffect(ctx, notice.EffectKey)
		if gerr != nil {
			reason := contract.ReasonOf(gerr)
			if reason == "" {
				reason = contract.ReasonCorruptState
			}
			return false, reason, gerr
		}
		if ok && len(rec.CommandJSON) > 0 {
			var ec contract.EffectCommand
			if uerr := unmarshalExactInts(rec.CommandJSON, &ec); uerr != nil {
				cerr := contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
					fmt.Sprintf("decode effect %s command_json for guard fencing", notice.EffectKey), uerr)
				return false, contract.ReasonCorruptState, cerr
			}
			if len(ec.ClaimPins) > 0 {
				dispPins = ec.ClaimPins
				for _, p := range ec.ClaimPins {
					if p.GraphEpoch > 0 {
						graphEpoch = p.GraphEpoch
						break
					}
				}
			}
		}
	}
	if len(dispPins) == 0 {
		return false, contract.ReasonMissingReference, nil
	}

	res, err := e.guardEval.FenceOutput(ctx, guards.FenceRequest{
		Namespace:                st.Namespace,
		RunKey:                   st.RunKey,
		StepID:                   notice.StepID,
		Guard:                    *stepSpec.RequiresFresh,
		Target:                   target,
		GraphEpoch:               graphEpoch,
		DispatchedPins:           dispPins,
		DispatchedSnapshotDigest: dispDig,
		At:                       now.UTC(),
	})
	if err != nil {
		reason := contract.ReasonOf(err)
		if reason == "" {
			reason = contract.ReasonSuperseded
		}
		return false, reason, nil
	}
	if !res.Allowed {
		reason := res.Reason
		if reason == "" {
			reason = contract.ReasonSuperseded
		}
		return false, reason, nil
	}
	return true, "", nil
}

func repairStatusForApplyOutcome(out contract.ApplyOutcome) (string, contract.ReasonCode) {
	switch out.Status {
	case contract.ApplyApplied, contract.ApplyPostimageObserved:
		return maintenance.RepairSucceeded, ""
	case contract.ApplySuperseded, contract.ApplyObsolete:
		reason := out.Reason
		if reason == "" {
			reason = contract.ReasonSuperseded
		}
		return maintenance.RepairSuperseded, reason
	default:
		reason := out.Reason
		if reason == "" {
			reason = contract.ReasonApplyUnknown
		}
		return maintenance.RepairFailed, reason
	}
}

func isRetryableMaintenanceFailure(reason contract.ReasonCode) bool {
	switch reason {
	case contract.ReasonDeadlineExceeded,
		contract.ReasonUnauthorized,
		contract.ReasonNamespaceDenied,
		contract.ReasonCapabilityMissing,
		contract.ReasonGraphRollback,
		contract.ReasonGraphMissing,
		contract.ReasonGraphCorrupt,
		contract.ReasonClaimRevoked,
		contract.ReasonVerifyLevelLow,
		contract.ReasonReceiptMismatch,
		contract.ReasonProofInvalid,
		contract.ReasonProofMissing:
		return false
	default:
		return true
	}
}

func buildClaimPinsFromSnapshot(snap contract.Snapshot, claimID string) (contract.ClaimPinEntry, []contract.ClaimPinEntry, bool, error) {
	cv, ok := snap.Claims[claimID]
	if !ok {
		return contract.ClaimPinEntry{}, nil, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("claim %q missing from snapshot", claimID))
	}
	targetPin := claimPinEntryFromClaimView(cv)

	seen := make(map[string]struct{})
	var walk func(string)
	walk = func(id string) {
		c, exists := snap.Claims[id]
		if !exists {
			return
		}
		for _, dep := range c.Dependencies {
			if _, dup := seen[dep]; !dup {
				seen[dep] = struct{}{}
				walk(dep)
			}
		}
	}
	walk(claimID)
	ancIDs := make([]string, 0, len(seen))
	for id := range seen {
		ancIDs = append(ancIDs, id)
	}
	slices.Sort(ancIDs)
	ancPins := make([]contract.ClaimPinEntry, 0, len(ancIDs))
	for _, aid := range ancIDs {
		ancPins = append(ancPins, claimPinEntryFromClaimView(snap.Claims[aid]))
	}
	return targetPin, ancPins, cv.Expired, nil
}

func claimPinEntryFromClaimView(cv contract.ClaimView) contract.ClaimPinEntry {
	deps := slices.Clone(cv.Dependencies)
	if deps == nil {
		deps = []string{}
	}
	slices.Sort(deps)

	snaps := make([]contract.DepSnapshotPin, 0, len(cv.DependencySnapshots))
	for depID, ds := range cv.DependencySnapshots {
		if ds.DepID == "" {
			ds.DepID = depID
		}
		snaps = append(snaps, ds)
	}
	slices.SortFunc(snaps, func(a, b contract.DepSnapshotPin) int {
		return strings.Compare(a.DepID, b.DepID)
	})
	return contract.ClaimPinEntry{
		ID:                  cv.ID,
		Revision:            cv.Revision,
		EvidenceSHA256:      string(cv.EvidenceSHA256),
		ExpiryUTC:           contract.FormatUTC(cv.Expiry.UTC()),
		Revoked:             cv.Revoked,
		Dependencies:        deps,
		DependencySnapshots: snaps,
	}
}

func predictPostimageFromSnapshot(snap contract.Snapshot, claimID string, evidence contract.Digest, proposedExpiry time.Time) (contract.ClaimPinEntry, contract.Digest, error) {
	cv, ok := snap.Claims[claimID]
	if !ok {
		return contract.ClaimPinEntry{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("claim %q missing from snapshot", claimID))
	}
	deps := slices.Clone(cv.Dependencies)
	if deps == nil {
		deps = []string{}
	}
	slices.Sort(deps)
	snaps := make([]contract.DepSnapshotPin, 0, len(deps))
	for _, depID := range deps {
		dep := snap.Claims[depID]
		snaps = append(snaps, contract.DepSnapshotPin{
			DepID:          depID,
			Revision:       dep.Revision,
			EvidenceSHA256: string(dep.EvidenceSHA256),
		})
	}
	pin := contract.ClaimPinEntry{
		ID:                  cv.ID,
		Revision:            cv.Revision + 1,
		EvidenceSHA256:      string(evidence),
		ExpiryUTC:           contract.FormatUTC(proposedExpiry.UTC()),
		Revoked:             false,
		Dependencies:        deps,
		DependencySnapshots: snaps,
	}
	dig, err := contract.CanonicalDigest(pin)
	if err != nil {
		return contract.ClaimPinEntry{}, "", err
	}
	return pin, dig, nil
}

func sortedGraphIDs(m map[string]contract.GraphRef) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

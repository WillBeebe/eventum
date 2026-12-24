package reviewwatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	rmpfari "github.com/WillBeebe/eventum/internal/fari5wave4/rmp"
	"github.com/WillBeebe/mater/effect"
	"github.com/WillBeebe/nexum/v3/nex"
)

func (r *Reconciler) applyEventToObligation(ob *ReviewObligation, ev nectere.ReviewEvent, now time.Time) {
	if ev.Scope.SwarmID != "" {
		ob.Scope = ev.Scope
	}
	if ev.Slot.SlotID != "" {
		ob.Slot = ev.Slot
	}
	if len(ev.CandidateReplacements) > 0 {
		ob.CandidateReplacements = slices.Clone(ev.CandidateReplacements)
	}

	if isOlderSubject(ob.Subject, ev.Subject) {
		if ev.Verdict != nil {
			r.appendFencedVerdict(ob, *ev.Verdict)
		}
		return
	}
	if ev.Kind == nectere.EventSubjectChanged || subjectSuperseded(ob.Subject, ev.Subject) {
		r.supersedeObligation(ob, ev.Subject, ev.Epoch, now)
	} else {
		mergeSubjectMetadata(&ob.Subject, ev.Subject)
	}

	if ev.Epoch > ob.Epoch {
		ob.Epoch = ev.Epoch
	}
	if ev.Kind == nectere.EventExecutionRecorded && ev.ReasonRef != "" {
		appendUniqueString(&ob.ActualExecutionIDs, ev.ReasonRef)
	}
	if ev.Job != nil {
		ob.ActiveJob = cloneJobPtr(ev.Job)
		if ob.CurrentAssignment != nil && (ob.CurrentAssignment.Job == nil || ob.CurrentAssignment.Job.JobID == ev.Job.JobID) {
			ob.CurrentAssignment.Job = cloneJobPtr(ev.Job)
		}
		if !ev.Job.UpdatedAt.IsZero() {
			updateLastProgress(&ob.LastProgressAt, ev.Job.UpdatedAt)
		}
	}
	if ev.Assignment != nil {
		r.mergeAssignment(ob, ev.Assignment)
	}
	switch ev.Kind {
	case nectere.EventAttemptLost:
		if ob.CurrentAssignment != nil {
			ob.CurrentAssignment.LossConfirmed = true
			ob.CurrentAssignment.State = nectere.AssignmentLost
		}
	case nectere.EventAttemptReleased:
		if ob.CurrentAssignment != nil {
			ob.CurrentAssignment.ReleaseConfirmed = true
			ob.CurrentAssignment.State = nectere.AssignmentReleased
		}
	case nectere.EventAttemptRevoked:
		if ob.CurrentAssignment != nil {
			ob.CurrentAssignment.RevocationConfirmed = true
			ob.CurrentAssignment.State = nectere.AssignmentRevoked
		}
	case nectere.EventStageSettled:
		ob.Subject.Settled = true
		ob.Subject.StageTerminal = true
		if ev.Subject.TerminalOutcome != "" {
			ob.Subject.TerminalOutcome = ev.Subject.TerminalOutcome
		}
	}
	if ev.Verdict != nil {
		r.applyVerdict(ob, ev.Kind, *ev.Verdict, now)
	}
}

func (r *Reconciler) mergeAssignment(ob *ReviewObligation, a *nectere.ReviewAssignment) {
	if a == nil {
		return
	}
	if a.ExecutionID != "" {
		appendUniqueString(&ob.ActualExecutionIDs, a.ExecutionID)
	}
	if a.Job != nil {
		ob.ActiveJob = cloneJobPtr(a.Job)
	}
	if ob.CurrentAssignment != nil && a.Epoch < ob.CurrentAssignment.Epoch {
		return
	}
	if ob.CurrentAssignment == nil || a.AssignmentID != ob.CurrentAssignment.AssignmentID || a.Epoch > ob.CurrentAssignment.Epoch {
		ob.CurrentAssignment = cloneAssignmentPtr(a)
		if ob.ProbedAssignmentID != a.AssignmentID {
			ob.ProbedAssignmentID = a.AssignmentID
			ob.ProbeCount = 0
			ob.LastProbeAt = nil
			ob.NextProbeAt = nil
		}
	} else {
		cur := ob.CurrentAssignment
		cur.State = a.State
		cur.LossConfirmed = cur.LossConfirmed || a.LossConfirmed
		cur.ReleaseConfirmed = cur.ReleaseConfirmed || a.ReleaseConfirmed
		cur.RevocationConfirmed = cur.RevocationConfirmed || a.RevocationConfirmed
		cur.ProcessExitedAfterVerdict = cur.ProcessExitedAfterVerdict || a.ProcessExitedAfterVerdict
		if a.ReasonRef != "" {
			cur.ReasonRef = a.ReasonRef
		}
		if a.LastHeartbeatAt != nil {
			updateLastProgress(&cur.LastHeartbeatAt, *a.LastHeartbeatAt)
			updateLastProgress(&ob.LastProgressAt, *a.LastHeartbeatAt)
		}
		if a.Job != nil {
			cur.Job = cloneJobPtr(a.Job)
		}
	}
	if !a.AssignedAt.IsZero() {
		updateLastProgress(&ob.LastProgressAt, a.AssignedAt)
	}
	if a.LastHeartbeatAt != nil {
		updateLastProgress(&ob.LastProgressAt, *a.LastHeartbeatAt)
	}
}

func (r *Reconciler) applyVerdict(ob *ReviewObligation, kind nectere.ReviewEventKind, v nectere.ReviewVerdict, now time.Time) {
	if v.ExecutionID != "" {
		appendUniqueString(&ob.ActualExecutionIDs, v.ExecutionID)
	}
	if kind == nectere.EventRepeatAttestation || v.IsRepeatAttestation {
		r.recordRepeatAttestation(ob, v)
		return
	}

	sigStatus, sigDetail := r.verifyVerdictSignature(ob.Subject, &v)
	v.SignatureStatus = sigStatus
	if sigStatus != nectere.SignatureUnchecked {
		recordUniqueSignatureCheck(&ob.SignatureChecks, SignatureCheckRecord{
			VerdictID:      v.VerdictID,
			ReviewerID:     v.Reviewer.MemberName,
			ArtifactDigest: v.ArtifactDigest,
			Status:         sigStatus,
			Detail:         sigDetail,
			CheckedAt:      now,
		})
	}

	appendUniqueVerdict(&ob.HistoricalVerdicts, v)

	if sigStatus == nectere.SignatureInvalid {
		ob.State = StateSafetyHold
		ob.SafetyHoldReason = "invalid_cryptographic_review_signature"
		ob.PriorRejectionReason = sigDetail
		ob.BlockedReason = sigDetail
		return
	}

	// Preserve historical verdicts for superseded artifacts without tainting fixed artifacts.
	if v.ArtifactDigest != "" && ob.Subject.ArtifactDigest != "" && v.ArtifactDigest != ob.Subject.ArtifactDigest {
		if kind == nectere.EventVerdictRevoked || v.Decision == nectere.VerdictRevoke {
			appendUniqueVerdict(&ob.Revocations, v)
		}
		return
	}

	curAssignID := ""
	if ob.CurrentAssignment != nil {
		curAssignID = ob.CurrentAssignment.AssignmentID
	}
	if (v.Epoch != 0 && ob.Epoch != 0 && v.Epoch < ob.Epoch) ||
		(v.AssignmentID != "" && curAssignID != "" && v.AssignmentID != curAssignID && v.Epoch <= ob.Epoch) {
		r.appendFencedVerdict(ob, v)
		return
	}

	if kind == nectere.EventVerdictRevoked || v.Decision == nectere.VerdictRevoke {
		appendUniqueVerdict(&ob.Revocations, v)
		if ob.Subject.Settled {
			ob.State = StateIncidentOpened
			appendUniqueIncident(&ob.Incidents, IncidentRecord{
				IncidentID:     "inc_revoke_" + v.VerdictID,
				Kind:           "post_settlement_revocation",
				ReviewerID:     v.Reviewer.MemberName,
				ArtifactDigest: v.ArtifactDigest,
				ReasonRef:      v.ReasonRef,
				Detail:         "verdict revoked after settlement; history preserved",
				RecordedAt:     now,
			})
			return
		}
		ob.State = StateSafetyHold
		ob.SafetyHoldReason = "verdict_revoked_quarantined"
		ob.PriorRejectionReason = firstNonEmpty(v.ReasonSummary, v.ReasonRef, "verdict revoked")
		ob.BlockedReason = ob.PriorRejectionReason
		return
	}

	if kind == nectere.EventDissentRecorded || v.Decision == nectere.VerdictDissent || v.Decision == nectere.VerdictEarlyReject || !v.Approve {
		if ob.Subject.Settled {
			ob.State = StateIncidentOpened
			appendUniqueIncident(&ob.Incidents, IncidentRecord{
				IncidentID:     "inc_dissent_" + v.VerdictID,
				Kind:           "post_settlement_dissent",
				ReviewerID:     v.Reviewer.MemberName,
				ArtifactDigest: v.ArtifactDigest,
				ReasonRef:      v.ReasonRef,
				Detail:         "dissent arrived after settlement; incident opened without rewriting history",
				RecordedAt:     now,
			})
			return
		}
		appendUniqueVerdict(&ob.Verdicts, v)
		ob.State = StateSafetyHold
		ob.SafetyHoldReason = "witness_dissent_or_early_rejection"
		ob.PriorRejectionReason = firstNonEmpty(v.ReasonSummary, v.ReasonRef, "witness dissent recorded")
		ob.BlockedReason = ob.PriorRejectionReason
		return
	}

	appendUniqueVerdict(&ob.Verdicts, v)
	if !v.IssuedAt.IsZero() {
		updateLastProgress(&ob.LastProgressAt, v.IssuedAt)
	}
}

func (r *Reconciler) verifyVerdictSignature(subj nectere.ReviewSubject, v *nectere.ReviewVerdict) (nectere.SignatureCheckStatus, string) {
	if v == nil || v.SignedReview == nil {
		if v != nil && v.SignatureStatus != "" {
			return v.SignatureStatus, ""
		}
		return nectere.SignatureUnchecked, ""
	}
	pub := v.SignerPublicKey
	if len(pub.Signing) == 0 && r.cfg.PinnedKeys != nil {
		pub = r.cfg.PinnedKeys[v.Reviewer.MemberName]
	}
	if len(pub.Signing) == 0 {
		return nectere.SignatureMissingKey, fmt.Sprintf("missing pinned public key for reviewer %q", v.Reviewer.MemberName)
	}
	if err := nex.VerifyGradedReview(pub, *v.SignedReview); err != nil {
		return nectere.SignatureInvalid, fmt.Sprintf("graded review signature verification failed: %v", err)
	}
	if subj.ProtocolID != "" && v.SignedReview.ProtocolID != "" && v.SignedReview.ProtocolID != subj.ProtocolID {
		return nectere.SignatureInvalid, fmt.Sprintf("signed review protocol_id %q != subject %q", v.SignedReview.ProtocolID, subj.ProtocolID)
	}
	if subj.StageID != "" && v.SignedReview.StageID != "" && v.SignedReview.StageID != subj.StageID {
		return nectere.SignatureInvalid, fmt.Sprintf("signed review stage_id %q != subject %q", v.SignedReview.StageID, subj.StageID)
	}
	if subj.ArtifactDigest != "" && v.SignedReview.TargetDigest != "" && v.SignedReview.TargetDigest != subj.ArtifactDigest {
		return nectere.SignatureInvalid, fmt.Sprintf("signed review target_digest %q != subject %q", v.SignedReview.TargetDigest, subj.ArtifactDigest)
	}
	return nectere.SignatureValid, "ed25519 signature valid"
}

func (r *Reconciler) recordRepeatAttestation(ob *ReviewObligation, v nectere.ReviewVerdict) {
	key := firstNonEmpty(v.AttestationID, v.VerdictID)
	for _, existing := range ob.RepeatAttestations {
		if firstNonEmpty(existing.AttestationID, existing.VerdictID) == key {
			return
		}
	}
	ob.RepeatAttestations = append(ob.RepeatAttestations, v)
}

func (r *Reconciler) appendFencedVerdict(ob *ReviewObligation, v nectere.ReviewVerdict) {
	for _, existing := range ob.FencedStaleVerdicts {
		if existing.VerdictID == v.VerdictID {
			return
		}
	}
	ob.FencedStaleVerdicts = append(ob.FencedStaleVerdicts, v)
}

func (r *Reconciler) supersedeObligation(ob *ReviewObligation, newSubj nectere.ReviewSubject, newEpoch uint64, now time.Time) {
	ob.SupersededCount++
	ob.Subject = newSubj
	if newEpoch > ob.Epoch {
		ob.Epoch = newEpoch
	} else {
		ob.Epoch++
	}
	ob.State = StateSuperseded
	ob.Verdicts = nil
	ob.Revocations = nil
	ob.CurrentAssignment = nil
	ob.ActiveJob = nil
	ob.SafetyHoldReason = ""
	ob.PriorRejectionReason = ""
	ob.BlockedReason = ""
	ob.ProbedAssignmentID = ""
	ob.ProbeCount = 0
	ob.LastProbeAt = nil
	ob.NextProbeAt = nil
	ob.PendingEffectKey = ""
	ob.UpdatedAt = now
}

func (r *Reconciler) evaluateSlotLocked(ctx context.Context, ob *ReviewObligation, caps nectere.ReviewPortCapabilities, now time.Time, report *ReconcileReport) (DecisionRecord, error) {
	before := captureObligationPersistSnap(ob)
	if r.cfg.Port != nil && caps.LookupByEffectKey {
		var (
			intent RepairIntent
			ok     bool
			err    error
		)
		if ob.PendingEffectKey != "" {
			intent, ok, err = r.cfg.Store.GetRepairIntent(ctx, ob.PendingEffectKey)
			if err != nil {
				return DecisionRecord{}, err
			}
			if ok && intent.Status != IntentPrepared && intent.Status != IntentSentUnknown {
				ok = false
			}
		}
		if !ok {
			intent, ok, err = r.cfg.Store.FindPendingRepairIntent(ctx, ob.Subject.SwarmID, ob.Subject.TaskName, ob.Slot.SlotID, ob.Epoch)
			if err != nil {
				return DecisionRecord{}, err
			}
			if ok {
				ob.PendingEffectKey = intent.EffectKey
			}
		}
		if ok {
			dec, handled, recErr := r.recoverPendingIntent(ctx, ob, intent, caps, now, report)
			if recErr != nil {
				return dec, recErr
			}
			if handled {
				if err := r.persistEvaluationIfChanged(ctx, before, ob, dec, now, false); err != nil {
					return dec, err
				}
				return dec, nil
			}
		}
	}

	hasSafety := len(ob.Revocations) > 0 || ob.SafetyHoldReason != "" || hasActiveDissent(ob) || quorumRejected(ob, r.cfg.SignedReviewPolicy)
	safetyRC := string(safetyHoldReasonCode(ob))
	termOrSat := ob.Subject.StageTerminal || ob.Subject.Settled || hasSatisfiedQuorum(ob, r.cfg.SignedReviewPolicy)
	followJob := ob.ActiveJob != nil && !ob.ActiveJob.Terminal && !ob.ActiveJob.LossConfirmed && isActiveJobStatus(ob.ActiveJob.Status)
	br, err := rmpfari.TryClassifySlotEvaluation(len(ob.Incidents) > 0, string(ob.State), ob.Subject.RequiresWitness, ob.Subject.RequiresQuorum, hasSafety, safetyRC, termOrSat, followJob, isTerminalAssignmentLoss(ob))
	if err != nil {
		return DecisionRecord{}, fmt.Errorf("classify slot evaluation: %w", err)
	}

	var dec DecisionRecord
	switch br.Branch {
	case "confirmed_loss":
		var err error
		dec, err = r.handleConfirmedAssignmentLoss(ctx, ob, caps, now, report)
		if err != nil {
			return dec, err
		}
	case "silent":
		dec = r.handleSilentAssignment(ctx, ob, now, report)
	default:
		ob.State = ObligationState(br.State)
		if br.Branch == "incident" && len(ob.Incidents) > 0 {
			ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.Incidents[len(ob.Incidents)-1].Detail)
		} else if br.Branch == "safety_hold" {
			ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.PriorRejectionReason, ob.SafetyHoldReason, "safety hold active")
		}
		exp := br.Explanation
		if br.Branch == "follow_job" && ob.ActiveJob != nil {
			exp = fmt.Sprintf("following active BuildBroker job %q (%s) with zero model wakes", ob.ActiveJob.JobID, ob.ActiveJob.Status)
		}
		dec = DecisionRecord{
			SlotKey: ob.SlotKey, Action: br.Action, State: ob.State,
			ReasonCode: contract.ReasonCode(br.ReasonCode), Explanation: exp,
			NeedsAttention: br.NeedsAttention, EvaluatedAt: now,
		}
	}

	if err := r.persistEvaluationIfChanged(ctx, before, ob, dec, now, true); err != nil {
		return dec, err
	}
	return dec, nil
}

func (r *Reconciler) handleConfirmedAssignmentLoss(ctx context.Context, ob *ReviewObligation, caps nectere.ReviewPortCapabilities, now time.Time, report *ReconcileReport) (DecisionRecord, error) {
	var assignID string
	var exitedAfter, relConf, revConf bool
	if ob.CurrentAssignment != nil {
		assignID = strings.TrimSpace(ob.CurrentAssignment.AssignmentID)
		exitedAfter = ob.CurrentAssignment.ProcessExitedAfterVerdict
		relConf = ob.CurrentAssignment.ReleaseConfirmed
		revConf = ob.CurrentAssignment.RevocationConfirmed
	}
	guard, err := rmpfari.TryEvalConfirmedLossGuard(exitedAfter, hasValidApprovalForArtifact(ob), ob.Slot.GuidedPin, strings.TrimSpace(ob.Slot.PinnedReviewer) != "", ob.Slot.PolicyAllowsSubstitution, ob.Epoch, assignID != "", relConf, revConf)
	if err != nil {
		return DecisionRecord{}, fmt.Errorf("eval confirmed loss guard: %w", err)
	}
	if guard.Branch == "return" {
		ob.State = ObligationState(guard.State)
		if guard.NeedsAttention {
			ob.BlockedReason = guard.Explanation
		}
		return DecisionRecord{
			SlotKey: ob.SlotKey, Action: guard.Action, State: ob.State,
			ReasonCode: contract.ReasonCode(guard.ReasonCode), Explanation: guard.Explanation,
			NeedsAttention: guard.NeedsAttention, EvaluatedAt: now,
		}, nil
	}
	reasonCode := guard.RepairReasonCode
	reasonRef := guard.RepairReasonRef

	req, err := nectere.NewRepairPendingSlotRequest("", ob.Subject, ob.Slot, ob.Epoch, assignID, reasonRef)
	if err != nil {
		return DecisionRecord{}, err
	}
	req.ReasonCode = reasonCode
	req.Scope = ob.Scope
	req.RequestedAt = now
	effKey, err := nectere.ComputeRepairEffectKey(req)
	if err != nil {
		return DecisionRecord{}, err
	}
	req.EffectKey = effKey
	canonDig, err := req.CanonicalDigest()
	if err != nil {
		return DecisionRecord{}, err
	}

	if !caps.CanRepair() || r.cfg.Port == nil {
		report.ShadowRecommendations++
		ob.State = StateNeedsAttention
		ob.BlockedReason = "shadow_only_repair_recommended"
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "shadow_recommend_repair",
			State:          StateNeedsAttention,
			ReasonCode:     contract.ReasonCapabilityMissing,
			Explanation:    fmt.Sprintf("shadow mode: would request conditional slot repair (%s) for Nectere replacement selection without invoking port", reasonRef),
			NeedsAttention: true,
			EffectKey:      effKey,
			EvaluatedAt:    now,
		}, nil
	}

	if caps.SnapshotReviews {
		if dec, aborted, snapErr := r.verifyPreRepairSnapshotLocked(ctx, ob, assignID, now); snapErr != nil {
			return DecisionRecord{}, snapErr
		} else if aborted {
			return dec, nil
		}
	}

	intent := RepairIntent{
		EffectKey:       effKey,
		CanonicalDigest: canonDig,
		SlotKey:         ob.SlotKey,
		SwarmID:         ob.Subject.SwarmID,
		Request:         req,
		Status:          IntentPrepared,
		AttemptCount:    1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	ob.PendingEffectKey = effKey
	ob.State = StateRepairPending
	ob.UpdatedAt = now
	if err := r.cfg.Store.SaveRepairIntentAndObligation(ctx, intent, *ob); err != nil {
		return DecisionRecord{}, err
	}
	return r.executeRepairWithIntent(ctx, ob, &intent, now, report)
}

func (r *Reconciler) verifyPreRepairSnapshotLocked(ctx context.Context, ob *ReviewObligation, assignID string, now time.Time) (DecisionRecord, bool, error) {
	snap, snapErr := r.cfg.Port.SnapshotReviews(ctx, ob.Scope)
	if snapErr != nil {
		kind := contract.ErrorKindOf(snapErr)
		if !kind.Valid() || kind == contract.ErrKindUnknown {
			kind = contract.ErrKindTransient
		}
		reason := contract.ReasonOf(snapErr)
		if reason == contract.ReasonNone {
			reason = contract.ReasonDispatchUnknown
		}
		return DecisionRecord{}, false, contract.WrapError(
			kind,
			reason,
			"pre-repair SnapshotReviews re-read failed; deferring repair until fresh state is verified",
			snapErr,
		)
	}
	for _, p := range snap.Slots {
		if SlotKey(p.Subject, p.Slot) != ob.SlotKey || isOlderSubject(ob.Subject, p.Subject) {
			continue
		}
		if len(p.Dissents) > 0 || len(p.Revocations) > 0 || p.Status == nectere.SlotDissentHeld || p.Status == nectere.SlotRevoked {
			r.mergeSnapshotProjectionLocked(ob, p, now)
			ob.State = StateSafetyHold
			ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.PriorRejectionReason, ob.SafetyHoldReason, "destination dissent or revocation observed upon pre-repair re-read")
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "reread_safety_hold",
				State:          StateSafetyHold,
				ReasonCode:     safetyHoldReasonCode(ob),
				Explanation:    "destination dissent or revocation observed upon pre-repair re-read; refusing repair",
				NeedsAttention: true,
				EvaluatedAt:    now,
			}, true, nil
		}
		if p.Subject.Settled || p.Subject.StageTerminal || len(p.SatisfiedVerdicts) > 0 {
			r.mergeSnapshotProjectionLocked(ob, p, now)
			if len(ob.Revocations) > 0 || ob.SafetyHoldReason != "" || hasActiveDissent(ob) || quorumRejected(ob, r.cfg.SignedReviewPolicy) {
				ob.State = StateSafetyHold
				ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.PriorRejectionReason, ob.SafetyHoldReason, "safety hold triggered upon pre-repair re-read")
				return DecisionRecord{
					SlotKey:        ob.SlotKey,
					Action:         "reread_safety_hold",
					State:          StateSafetyHold,
					ReasonCode:     safetyHoldReasonCode(ob),
					Explanation:    "pre-repair re-read verdict triggered safety hold (dissent, revocation, or invalid signature)",
					NeedsAttention: true,
					EvaluatedAt:    now,
				}, true, nil
			}
			ob.State = StateNoOpTerminal
			return DecisionRecord{
				SlotKey:     ob.SlotKey,
				Action:      "reread_already_filled",
				State:       StateNoOpTerminal,
				Explanation: "destination slot already filled or terminal upon pre-repair re-read",
				EvaluatedAt: now,
			}, true, nil
		}
		if subjectSuperseded(ob.Subject, p.Subject) || p.Epoch != ob.Epoch ||
			(assignID != "" && p.CurrentAssignment != nil && p.CurrentAssignment.AssignmentID != assignID) {
			r.mergeSnapshotProjectionLocked(ob, p, now)
			ob.State = StateSuperseded
			return DecisionRecord{
				SlotKey:     ob.SlotKey,
				Action:      "reread_superseded",
				State:       StateSuperseded,
				ReasonCode:  contract.ReasonStaleEpoch,
				Explanation: "destination epoch, assignment, or subject changed upon pre-repair re-read",
				EvaluatedAt: now,
			}, true, nil
		}
	}
	return DecisionRecord{}, false, nil
}

func (r *Reconciler) executeRepairWithIntent(ctx context.Context, ob *ReviewObligation, intent *RepairIntent, now time.Time, report *ReconcileReport) (DecisionRecord, error) {
	report.RepairsAttempted++
	res, err := r.cfg.Port.RepairPendingSlot(ctx, intent.Request)
	if err != nil {
		if contract.IsKind(err, contract.ErrKindUnknown) || contract.IsKind(err, contract.ErrKindTransient) || res.Outcome == nectere.RepairUnknown {
			intent.Status = IntentSentUnknown
			intent.Outcome = nectere.RepairUnknown
			intent.UpdatedAt = now
			ob.State = StateNeedsAttention
			ob.BlockedReason = "repair_reply_ambiguous_lookup_required"
			ob.UpdatedAt = now
			_ = r.cfg.Store.SaveRepairIntentAndObligation(ctx, *intent, *ob)
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "repair_ambiguous_hold",
				State:          StateNeedsAttention,
				ReasonCode:     contract.ReasonDispatchUnknown,
				Explanation:    "ambiguous RepairPendingSlot reply; holding pending LookupRepair(effect_key) proof before any retry",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				RepairOutcome:  nectere.RepairUnknown,
				EvaluatedAt:    now,
			}, nil
		}
		if contract.IsKind(err, contract.ErrKindConflict) {
			intent.Status = IntentResolved
			intent.Outcome = nectere.RepairBlocked
			intent.UpdatedAt = now
			ob.PendingEffectKey = ""
			ob.State = StateSafetyHold
			ob.BlockedReason = err.Error()
			ob.UpdatedAt = now
			_ = r.cfg.Store.SaveRepairIntentAndObligation(ctx, *intent, *ob)
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "repair_conflict_hold",
				State:          StateSafetyHold,
				ReasonCode:     contract.ReasonReceiptMismatch,
				Explanation:    "repair rejected due to canonical request conflict on effect_key",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				EvaluatedAt:    now,
			}, nil
		}
		return DecisionRecord{}, err
	}
	return r.applyRepairResult(ctx, ob, intent, res, now, report)
}

func (r *Reconciler) recoverPendingIntent(ctx context.Context, ob *ReviewObligation, intent RepairIntent, caps nectere.ReviewPortCapabilities, now time.Time, report *ReconcileReport) (DecisionRecord, bool, error) {
	if !caps.LookupByEffectKey {
		return DecisionRecord{}, false, nil
	}
	lookup, err := r.cfg.Port.LookupRepair(ctx, ob.Scope, intent.EffectKey, intent.CanonicalDigest)
	if err != nil {
		gateOpen := !contract.IsKind(err, contract.ErrKindConflict)
		_, _ = r.classifyPendingIntentRecovery(lookup, err, gateOpen, false, "reviewwatch_lookup_error")
		if contract.IsKind(err, contract.ErrKindConflict) {
			intent.Status = IntentResolved
			intent.UpdatedAt = now
			ob.PendingEffectKey = ""
			ob.State = StateSafetyHold
			ob.BlockedReason = err.Error()
			ob.UpdatedAt = now
			_ = r.cfg.Store.SaveRepairIntentAndObligation(ctx, intent, *ob)
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "lookup_repair_conflict",
				State:          StateSafetyHold,
				ReasonCode:     contract.ReasonReceiptMismatch,
				Explanation:    "LookupRepair detected canonical digest mismatch; halting without retry",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				EvaluatedAt:    now,
			}, true, nil
		}
		ob.State = StateNeedsAttention
		ob.BlockedReason = "lookup_repair_failed_holding"
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "lookup_repair_unavailable",
			State:          StateNeedsAttention,
			ReasonCode:     contract.ReasonDispatchUnknown,
			Explanation:    "LookupRepair failed; missing proof forbids starting a replacement repair",
			NeedsAttention: true,
			EffectKey:      intent.EffectKey,
			EvaluatedAt:    now,
		}, true, nil
	}

	if lookup.Found {
		if lookup.Result == nil {
			_, _ = r.classifyPendingIntentRecovery(lookup, nil, false, false, "reviewwatch_lookup_missing_result")
			ob.State = StateNeedsAttention
			ob.BlockedReason = "lookup_repair_failed_holding"
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "lookup_repair_unavailable",
				State:          StateNeedsAttention,
				ReasonCode:     contract.ReasonDispatchUnknown,
				Explanation:    "LookupRepair returned found without result payload; holding without retry",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				EvaluatedAt:    now,
			}, true, nil
		}
		disp, matched := r.classifyPendingIntentRecovery(lookup, nil, false, false, "reviewwatch_lookup_found")
		if !matched {
			ob.State = StateNeedsAttention
			ob.BlockedReason = "lookup_repair_parity_mismatch"
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "lookup_repair_unavailable",
				State:          StateNeedsAttention,
				ReasonCode:     contract.ReasonDispatchUnknown,
				Explanation:    "LookupRepair shadow parity mismatch; holding without mutation",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				EvaluatedAt:    now,
			}, true, nil
		}
		if disp != effect.RecordApplied && disp != effect.RecordRejected {
			ob.State = StateNeedsAttention
			ob.BlockedReason = "lookup_repair_uncertain_outcome"
			return DecisionRecord{
				SlotKey:        ob.SlotKey,
				Action:         "lookup_repair_unavailable",
				State:          StateNeedsAttention,
				ReasonCode:     contract.ReasonDispatchUnknown,
				Explanation:    "LookupRepair returned uncertain outcome; holding intent open without resolution",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				EvaluatedAt:    now,
			}, true, nil
		}
		dec, err := r.applyRepairResult(ctx, ob, &intent, *lookup.Result, now, report)
		return dec, true, err
	}

	supersede := func() {
		intent.Status = IntentSuperseded
		intent.UpdatedAt = now
		ob.PendingEffectKey = ""
		ob.UpdatedAt = now
		_ = r.cfg.Store.SaveRepairIntentAndObligation(ctx, intent, *ob)
	}

	if len(ob.Revocations) > 0 || ob.SafetyHoldReason != "" || hasActiveDissent(ob) || quorumRejected(ob, r.cfg.SignedReviewPolicy) {
		_, _ = r.classifyPendingIntentRecovery(lookup, nil, false, caps.CanRepair(), "reviewwatch_safety_hold")
		ob.State = StateSafetyHold
		ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.PriorRejectionReason, ob.SafetyHoldReason, "safety hold active")
		supersede()
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "intent_superseded_by_safety_hold",
			State:          StateSafetyHold,
			ReasonCode:     safetyHoldReasonCode(ob),
			Explanation:    "dissent, revocation, or invalid signature observed before unexecuted repair ran; intent closed under safety hold",
			NeedsAttention: true,
			EffectKey:      intent.EffectKey,
			EvaluatedAt:    now,
		}, true, nil
	}
	if hasSatisfiedQuorum(ob, r.cfg.SignedReviewPolicy) || ob.Subject.StageTerminal || ob.Subject.Settled {
		_, _ = r.classifyPendingIntentRecovery(lookup, nil, false, caps.CanRepair(), "reviewwatch_terminal_satisfied")
		ob.State = StateNoOpTerminal
		supersede()
		return DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "intent_superseded_by_verdict",
			State:       StateNoOpTerminal,
			Explanation: "slot satisfied before unexecuted repair intent ran; intent closed without repair",
			EffectKey:   intent.EffectKey,
			EvaluatedAt: now,
		}, true, nil
	}
	if !isTerminalAssignmentLoss(ob) {
		_, _ = r.classifyPendingIntentRecovery(lookup, nil, false, caps.CanRepair(), "reviewwatch_not_terminal_loss")
		supersede()
		return DecisionRecord{}, false, nil
	}
	if caps.SnapshotReviews {
		dec, aborted, snapErr := r.verifyPreRepairSnapshotLocked(ctx, ob, intent.Request.ExpectedAssignment, now)
		if snapErr != nil {
			return DecisionRecord{}, true, snapErr
		}
		if aborted {
			_, _ = r.classifyPendingIntentRecovery(lookup, nil, false, caps.CanRepair(), "reviewwatch_snapshot_aborted")
			supersede()
			dec.EffectKey = intent.EffectKey
			return dec, true, nil
		}
	}

	disp, matched := r.classifyPendingIntentRecovery(lookup, nil, true, caps.CanRepair(), "reviewwatch_proven_absent_retry")
	if !matched || disp != effect.RetrySame {
		ob.State = StateNeedsAttention
		ob.BlockedReason = "lookup_repair_parity_mismatch"
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "lookup_repair_unavailable",
			State:          StateNeedsAttention,
			ReasonCode:     contract.ReasonDispatchUnknown,
			Explanation:    "LookupRepair shadow classification failed closed; holding without retry",
			NeedsAttention: true,
			EffectKey:      intent.EffectKey,
			EvaluatedAt:    now,
		}, true, nil
	}

	intent.AttemptCount++
	intent.UpdatedAt = now
	ob.PendingEffectKey = intent.EffectKey
	ob.State = StateRepairPending
	ob.UpdatedAt = now
	if err := r.cfg.Store.SaveRepairIntentAndObligation(ctx, intent, *ob); err != nil {
		return DecisionRecord{}, true, err
	}
	dec, err := r.executeRepairWithIntent(ctx, ob, &intent, now, report)
	return dec, true, err
}

func (r *Reconciler) applyRepairResult(ctx context.Context, ob *ReviewObligation, intent *RepairIntent, res nectere.RepairPendingSlotResult, now time.Time, report *ReconcileReport) (DecisionRecord, error) {
	intent.Status = IntentResolved
	intent.Outcome = res.Outcome
	resCopy := res
	intent.Result = &resCopy
	intent.UpdatedAt = now

	obNext := cloneObligation(*ob)
	obNext.PendingEffectKey = ""
	obNext.UpdatedAt = now

	hasSafety := len(obNext.Revocations) > 0 || obNext.SafetyHoldReason != "" || hasActiveDissent(&obNext) || quorumRejected(&obNext, r.cfg.SignedReviewPolicy)
	hasBlocked := strings.TrimSpace(res.BlockedReason) != ""
	rd, err := rmpfari.TryClassifyRepairOutcome(string(res.Outcome), string(res.SlotStatus), hasSafety, string(safetyHoldReasonCode(&obNext)), hasBlocked, r.cfg.WakeHook != nil)
	if err != nil {
		return DecisionRecord{}, fmt.Errorf("classify repair outcome: %w", err)
	}
	obNext.State = ObligationState(rd.State)
	shouldWake := rd.ModelWake
	exp := rd.Explanation
	if rd.UseCallerExplanation {
		exp = res.BlockedReason
	}
	blockedMsg := rd.BlockedReason
	if rd.UseCallerBlocked {
		blockedMsg = res.BlockedReason
	}
	if rd.Applied {
		obNext.RepairCount++
		if res.Epoch > obNext.Epoch {
			obNext.Epoch = res.Epoch
		}
		obNext.BlockedReason = ""
		obNext.CurrentAssignment = &nectere.ReviewAssignment{
			AssignmentID: res.AssignmentID, Epoch: obNext.Epoch,
			Reviewer: nectere.ReviewerIdentity{MemberName: res.ReviewerID, Eligible: true, Active: true},
			State:    nectere.AssignmentAssigned, AssignedAt: now, ReasonRef: res.ReasonRef,
		}
		obNext.ProbedAssignmentID, obNext.ProbeCount, obNext.LastProbeAt, obNext.NextProbeAt = res.AssignmentID, 0, nil, nil
		updateLastProgress(&obNext.LastProgressAt, now)
		exp = fmt.Sprintf("repaired slot safely to %q (epoch %d)", res.ReviewerID, obNext.Epoch)
	} else if obNext.State == StateSafetyHold {
		obNext.BlockedReason = firstNonEmpty(obNext.BlockedReason, obNext.PriorRejectionReason, obNext.SafetyHoldReason, res.BlockedReason, blockedMsg)
	} else if obNext.State == StateNeedsAttention {
		obNext.BlockedReason = blockedMsg
	} else if obNext.State == StateNoOpTerminal {
		obNext.BlockedReason = ""
	}
	dec := DecisionRecord{
		SlotKey: obNext.SlotKey, Action: rd.Action, State: obNext.State,
		ReasonCode: contract.ReasonCode(rd.ReasonCode), Explanation: exp,
		NeedsAttention: rd.NeedsAttention, ModelWake: shouldWake,
		EffectKey: intent.EffectKey, RepairOutcome: res.Outcome, EvaluatedAt: now,
	}

	if err := r.cfg.Store.SaveRepairIntentAndObligation(ctx, *intent, obNext); err != nil {
		return DecisionRecord{}, err
	}
	*ob = obNext
	if res.Outcome == nectere.RepairApplied {
		report.RepairsApplied++
		if shouldWake {
			report.ModelWakes++
			_ = r.cfg.WakeHook(ctx, *ob)
		}
	}
	return dec, nil
}

func (r *Reconciler) handleSilentAssignment(ctx context.Context, ob *ReviewObligation, now time.Time, report *ReconcileReport) DecisionRecord {
	assignID := ""
	if ob.CurrentAssignment != nil {
		assignID = ob.CurrentAssignment.AssignmentID
	}
	var refTime time.Time
	if ob.LastProgressAt != nil {
		refTime = *ob.LastProgressAt
	} else if ob.CurrentAssignment != nil && !ob.CurrentAssignment.AssignedAt.IsZero() {
		refTime = ob.CurrentAssignment.AssignedAt
	} else {
		refTime = ob.UpdatedAt
	}
	var nextNS int64
	if ob.NextProbeAt != nil {
		nextNS = ob.NextProbeAt.UTC().UnixNano()
	}
	sd, err := rmpfari.TryEvalSilentProbeStep(!refTime.IsZero(), refTime.UTC().UnixNano(), now.UTC().UnixNano(), ob.NextProbeAt != nil, nextNS, int64(r.cfg.ProbeInitialInterval), int64(ob.ProbeCount), int64(r.cfg.MaxProbesPerAssignment), int64(r.cfg.BackoffMultiplier))
	if err != nil {
		ob.State = StateNeedsAttention
		ob.BlockedReason = err.Error()
		return DecisionRecord{SlotKey: ob.SlotKey, Action: "needs_attention_error", State: StateNeedsAttention, ReasonCode: contract.ReasonRejected, Explanation: err.Error(), NeedsAttention: true, EvaluatedAt: now}
	}
	ob.State = ObligationState(sd.State)
	if sd.BlockedReason != "" {
		ob.BlockedReason = sd.BlockedReason
	}
	exp := sd.Explanation
	if sd.SendProbe {
		probeNum := int(sd.NewProbeCount)
		probeID := computeProbeID(ob.SlotKey, ob.Epoch, assignID, probeNum)
		if !slices.Contains(ob.SentProbeIDs, probeID) {
			ob.SentProbeIDs = append(ob.SentProbeIDs, probeID)
			report.ProbesSent++
			if r.cfg.ProbeHook != nil {
				_ = r.cfg.ProbeHook(ctx, *ob, probeID)
			}
		}
		ob.ProbeCount = probeNum
		tNow := now
		ob.LastProbeAt = &tNow
		exp = fmt.Sprintf("sent deduplicated probe %d/%d (%s); elapsed time never authorizes reviewer swap", probeNum, r.cfg.MaxProbesPerAssignment, probeID)
	}
	if sd.SetNextDue {
		t := time.Unix(0, sd.NextDueNs).UTC()
		ob.NextProbeAt = &t
	}
	return DecisionRecord{
		SlotKey: ob.SlotKey, Action: sd.Action, State: ob.State,
		ReasonCode: contract.ReasonCode(sd.ReasonCode), Explanation: exp,
		NeedsAttention: sd.NeedsAttention, EvaluatedAt: now,
	}
}

func isActiveJobStatus(st nectere.BuildBrokerJobStatus) bool {
	ok, err := rmpfari.TryIsActiveJobStatus(string(st))
	return err == nil && ok
}

func isTerminalAssignmentLoss(ob *ReviewObligation) bool {
	var hasA, lC, relC, revC bool
	var st string
	if ob.CurrentAssignment != nil {
		hasA, lC, relC, revC, st = true, ob.CurrentAssignment.LossConfirmed, ob.CurrentAssignment.ReleaseConfirmed, ob.CurrentAssignment.RevocationConfirmed, string(ob.CurrentAssignment.State)
	}
	hasJ := ob.ActiveJob != nil
	jLoss := hasJ && ob.ActiveJob.LossConfirmed
	ok, err := rmpfari.TryIsTerminalAssignmentLoss(hasA, lC, relC, revC, st, hasJ, jLoss)
	return err == nil && ok
}

func hasActiveDissent(ob *ReviewObligation) bool {
	for i := 0; i < len(ob.Verdicts); i += 128 {
		end := min(i+128, len(ob.Verdicts))
		decs, apps := make([]string, end-i), make([]bool, end-i)
		for j, v := range ob.Verdicts[i:end] {
			decs[j], apps[j] = string(v.Decision), v.Approve
		}
		ok, err := rmpfari.TryHasActiveDissent(decs, apps)
		if err != nil || ok {
			return true
		}
	}
	return false
}

func hasValidApprovalForArtifact(ob *ReviewObligation) bool {
	for i := 0; i < len(ob.Verdicts); i += 128 {
		end := min(i+128, len(ob.Verdicts))
		decs, apps, sigs := make([]string, end-i), make([]bool, end-i), make([]string, end-i)
		for j, v := range ob.Verdicts[i:end] {
			decs[j], apps[j], sigs[j] = string(v.Decision), v.Approve, string(v.SignatureStatus)
		}
		ok, err := rmpfari.TryHasValidApproval(decs, apps, sigs)
		if err != nil {
			return false
		}
		if ok {
			return true
		}
	}
	return false
}

func collectGradedReviews(ob *ReviewObligation, policy *nex.GradedReviewPolicy, approveOnly bool) (int64, int64, int64, bool, bool, bool) {
	b, _ := rmpfari.TryReviewQuorumBounds(ob.Subject.RequiresQuorum, int64(ob.Subject.QuorumRequiredM), int64(ob.Subject.QuorumTotalN))
	needed, totalN := max(int(b.F0), 1), max(int(b.F1), max(int(b.F0), 1))
	approvers := make(map[string]struct{})
	var graded []nex.GradedReview
	for _, v := range ob.Verdicts {
		if v.SignatureStatus == nectere.SignatureInvalid || (approveOnly && !v.Approve) {
			continue
		}
		if approveOnly {
			approvers[firstNonEmpty(v.Reviewer.MemberName, v.VerdictID)] = struct{}{}
		}
		if v.SignedReview != nil {
			graded = append(graded, *v.SignedReview)
		}
	}
	evalOK, rej, acc := true, false, false
	if policy != nil && len(graded) > 0 {
		res, err := (nex.WitnessQuorum{RequiredM: needed, TotalN: totalN}).EvaluateQuorumWithContext(graded, *policy, ob.Subject.WorkerModelFamily)
		evalOK = err == nil
		rej = err == nil && res.Status == nex.QuorumRejected
		acc = err == nil && res.Status == nex.QuorumAccepted
	}
	return int64(needed), int64(len(approvers)), int64(len(graded)), evalOK, rej, acc
}

func quorumRejected(ob *ReviewObligation, policy *nex.GradedReviewPolicy) bool {
	if policy == nil {
		return false
	}
	_, _, nGraded, evalOK, rej, _ := collectGradedReviews(ob, policy, false)
	ok, err := rmpfari.TryIsReviewQuorumRejected(true, nGraded, evalOK, rej)
	return err != nil || ok
}

func hasSatisfiedQuorum(ob *ReviewObligation, policy *nex.GradedReviewPolicy) bool {
	needed, nApprovers, nGraded, evalOK, _, acc := collectGradedReviews(ob, policy, true)
	ok, err := rmpfari.TryIsReviewQuorumSatisfied(len(ob.Revocations) > 0, ob.SafetyHoldReason != "", hasActiveDissent(ob), nApprovers, needed, policy != nil, nGraded, evalOK, acc)
	return err == nil && ok
}

func safetyHoldReasonCode(ob *ReviewObligation) contract.ReasonCode {
	if len(ob.Revocations) > 0 {
		rc, err := rmpfari.TrySafetyHoldReasonCode(int64(len(ob.Revocations)), nil)
		if err == nil {
			return contract.ReasonCode(rc)
		}
		return contract.ReasonClaimRevoked
	}
	for i := 0; i < len(ob.SignatureChecks); i += 128 {
		end := min(i+128, len(ob.SignatureChecks))
		sigs := make([]string, end-i)
		for j, sc := range ob.SignatureChecks[i:end] {
			sigs[j] = string(sc.Status)
		}
		rc, err := rmpfari.TrySafetyHoldReasonCode(0, sigs)
		if err != nil {
			return contract.ReasonRejected
		}
		if contract.ReasonCode(rc) == contract.ReasonProofInvalid {
			return contract.ReasonProofInvalid
		}
	}
	return contract.ReasonRejected
}

func buildAttentionRows(obs []ReviewObligation) []OperatorAttentionRow {
	maxGenByStage := maxGenerationByTaskStage(obs)
	var rows []OperatorAttentionRow
	for i := range obs {
		ob := obs[i]
		if ob.State != StateNeedsAttention && ob.State != StateSafetyHold && ob.State != StateIncidentOpened {
			continue
		}
		if supersededByNewerGeneration(&ob, maxGenByStage) > 0 {
			continue
		}
		satisfied := make([]string, 0, len(ob.Verdicts))
		for _, v := range ob.Verdicts {
			if v.Approve {
				satisfied = append(satisfied, fmt.Sprintf("%s:%s", v.SlotID, v.Reviewer.MemberName))
			}
		}
		nextAction, err := rmpfari.TryBuildAttentionNextAction(string(ob.State))
		if err != nil || nextAction == "" {
			nextAction = "inspect_silent_or_blocked_assignment"
		}
		var lp *time.Time
		if ob.LastProgressAt != nil {
			t := *ob.LastProgressAt
			lp = &t
		}
		rows = append(rows, OperatorAttentionRow{
			SwarmID: ob.Subject.SwarmID, TaskName: ob.Subject.TaskName, StageID: ob.Subject.StageID,
			SlotID: ob.Slot.SlotID, Epoch: ob.Epoch, State: ob.State, ExpectedSubject: ob.Subject,
			Pins:           OperatorPinSummary{RequiredFamily: ob.Slot.RequiredFamily, PinnedReviewer: ob.Slot.PinnedReviewer, GuidedPin: ob.Slot.GuidedPin},
			SatisfiedSlots: satisfied, BlockedReason: firstNonEmpty(ob.BlockedReason, ob.SafetyHoldReason, "attention required"),
			LastProgressAt: lp, ActiveJob: cloneJobPtr(ob.ActiveJob), NextSafeAction: nextAction, PriorRejectionReason: ob.PriorRejectionReason,
		})
	}
	return rows
}

func aggregateReportEvidence(report *ReconcileReport, obs []ReviewObligation) error {
	var execIDs, histIDs, repIDs, fenIDs, sigIDs, sigSt []string
	for _, ob := range obs {
		execIDs = append(execIDs, ob.ActualExecutionIDs...)
		for _, v := range ob.HistoricalVerdicts {
			histIDs = append(histIDs, v.VerdictID)
		}
		for _, v := range ob.RepeatAttestations {
			repIDs = append(repIDs, firstNonEmpty(v.AttestationID, v.VerdictID))
		}
		for _, v := range ob.FencedStaleVerdicts {
			fenIDs = append(fenIDs, v.VerdictID)
		}
		for _, sc := range ob.SignatureChecks {
			sigIDs = append(sigIDs, sc.VerdictID)
			sigSt = append(sigSt, string(sc.Status))
		}
	}
	maxLen := max(len(execIDs), len(histIDs), len(repIDs), len(fenIDs), len(sigIDs))
	if maxLen <= 4096 {
		agg, err := rmpfari.TryAggregateEvidenceCounts(execIDs, histIDs, repIDs, fenIDs, sigIDs, sigSt)
		if err != nil {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("aggregate report evidence: %v", err))
		}
		report.ActualExecutions, report.DistinctReviews, report.RepeatAttestations = int(agg.ActualExecutions), int(agg.DistinctReviews), int(agg.RepeatAttestations)
		report.FencedStaleVerdicts, report.SignatureChecksTotal = int(agg.FencedStaleVerdicts), int(agg.SigTotal)
		report.SignatureChecksValid, report.SignatureChecksInvalid = int(agg.SigValid), int(agg.SigInvalid)
		return nil
	}
	type evBucket struct {
		ex, hi, rp, fn, sg, st []string
	}
	nb := (maxLen / 2048) + 2
	buckets := make([]evBucket, nb)
	bucketFor := func(id string) int {
		h := fnv.New64a()
		_, _ = h.Write([]byte(id))
		return int(h.Sum64() % uint64(nb))
	}
	for _, id := range execIDs {
		b := bucketFor(id)
		buckets[b].ex = append(buckets[b].ex, id)
	}
	for _, id := range histIDs {
		b := bucketFor(id)
		buckets[b].hi = append(buckets[b].hi, id)
	}
	for _, id := range repIDs {
		b := bucketFor(id)
		buckets[b].rp = append(buckets[b].rp, id)
	}
	for _, id := range fenIDs {
		b := bucketFor(id)
		buckets[b].fn = append(buckets[b].fn, id)
	}
	for i, id := range sigIDs {
		b := bucketFor(id)
		buckets[b].sg = append(buckets[b].sg, id)
		buckets[b].st = append(buckets[b].st, sigSt[i])
	}
	var exC, hiC, rpC, fnC, sigT, sigV, sigI int
	for _, bk := range buckets {
		if len(bk.ex) == 0 && len(bk.hi) == 0 && len(bk.rp) == 0 && len(bk.fn) == 0 && len(bk.sg) == 0 {
			continue
		}
		agg, err := rmpfari.TryAggregateEvidenceCounts(bk.ex, bk.hi, bk.rp, bk.fn, bk.sg, bk.st)
		if err != nil {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("aggregate report evidence: %v", err))
		}
		exC += int(agg.ActualExecutions)
		hiC += int(agg.DistinctReviews)
		rpC += int(agg.RepeatAttestations)
		fnC += int(agg.FencedStaleVerdicts)
		sigT += int(agg.SigTotal)
		sigV += int(agg.SigValid)
		sigI += int(agg.SigInvalid)
	}
	report.ActualExecutions, report.DistinctReviews, report.RepeatAttestations = exC, hiC, rpC
	report.FencedStaleVerdicts, report.SignatureChecksTotal = fnC, sigT
	report.SignatureChecksValid, report.SignatureChecksInvalid = sigV, sigI
	return nil
}

func depsSHA(refs []string) string {
	sum := sha256.Sum256([]byte(strings.Join(refs, "\x00")))
	return hex.EncodeToString(sum[:])
}

func subjectSuperseded(cur, next nectere.ReviewSubject) bool {
	if cur.SwarmID == "" {
		return false
	}
	ok, err := rmpfari.TrySubjectSuperseded(true, cur.Generation, cur.ArtifactDigest, len(cur.DependencyRefs) > 0, depsSHA(cur.DependencyRefs), next.Generation, next.ArtifactDigest, len(next.DependencyRefs) > 0, depsSHA(next.DependencyRefs))
	if err != nil {
		return true
	}
	return ok
}

func isOlderSubject(cur, next nectere.ReviewSubject) bool {
	return rmpfari.IsOlderSubject(cur.Generation, next.Generation)
}

func mergeSubjectMetadata(dst *nectere.ReviewSubject, src nectere.ReviewSubject) {
	if src.SubjectDigest != "" {
		dst.SubjectDigest = src.SubjectDigest
	}
	if src.ArtifactDigest != "" {
		dst.ArtifactDigest = src.ArtifactDigest
	}
	if src.TargetDigest != "" {
		dst.TargetDigest = src.TargetDigest
	}
	if src.Generation > dst.Generation {
		dst.Generation = src.Generation
	}
	if src.Revision > dst.Revision {
		dst.Revision = src.Revision
	}
	if len(src.DependencyRefs) > 0 {
		dst.DependencyRefs = slices.Clone(src.DependencyRefs)
	}
	if src.RequiresWitness {
		dst.RequiresWitness = true
	}
	if src.RequiresQuorum {
		dst.RequiresQuorum = true
		dst.QuorumRequiredM = src.QuorumRequiredM
		dst.QuorumTotalN = src.QuorumTotalN
	}
	if src.Settled {
		dst.Settled = true
	}
	if src.StageTerminal {
		dst.StageTerminal = true
	}
	if src.TerminalOutcome != "" {
		dst.TerminalOutcome = src.TerminalOutcome
	}
}

func appendUniqueString(dst *[]string, val string) {
	if val == "" || slices.Contains(*dst, val) {
		return
	}
	*dst = append(*dst, val)
}

func appendUniqueVerdict(dst *[]nectere.ReviewVerdict, v nectere.ReviewVerdict) {
	for i := range *dst {
		if (*dst)[i].VerdictID == v.VerdictID {
			(*dst)[i] = v
			return
		}
	}
	*dst = append(*dst, v)
}

func recordUniqueSignatureCheck(dst *[]SignatureCheckRecord, sc SignatureCheckRecord) {
	for i := range *dst {
		if (*dst)[i].VerdictID == sc.VerdictID {
			(*dst)[i] = sc
			return
		}
	}
	*dst = append(*dst, sc)
}

func appendUniqueIncident(dst *[]IncidentRecord, inc IncidentRecord) {
	for _, existing := range *dst {
		if existing.IncidentID == inc.IncidentID {
			return
		}
	}
	*dst = append(*dst, inc)
}

func updateLastProgress(dst **time.Time, t time.Time) {
	if t.IsZero() {
		return
	}
	u := t.UTC()
	if *dst == nil || u.After(**dst) {
		*dst = &u
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

package reviewwatch

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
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

	var dec DecisionRecord
	switch {
	case len(ob.Incidents) > 0 || ob.State == StateIncidentOpened:
		ob.State = StateIncidentOpened
		if len(ob.Incidents) > 0 {
			ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.Incidents[len(ob.Incidents)-1].Detail)
		}
		dec = DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "open_incident",
			State:          StateIncidentOpened,
			ReasonCode:     contract.ReasonLateAfterTerminal,
			Explanation:    "dissent or revocation arrived after stage settlement; incident recorded without rewriting history",
			NeedsAttention: true,
			EvaluatedAt:    now,
		}

	case !ob.Subject.RequiresWitness && !ob.Subject.RequiresQuorum:
		ob.State = StateNoOpUnwitnessed
		dec = DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "noop_unwitnessed",
			State:       StateNoOpUnwitnessed,
			Explanation: "subject does not require witness or quorum",
			EvaluatedAt: now,
		}

	case len(ob.Revocations) > 0 || ob.SafetyHoldReason != "" || hasActiveDissent(ob) || quorumRejected(ob, r.cfg.SignedReviewPolicy):
		ob.State = StateSafetyHold
		ob.BlockedReason = firstNonEmpty(ob.BlockedReason, ob.PriorRejectionReason, ob.SafetyHoldReason, "safety hold active")
		dec = DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "safety_hold",
			State:          StateSafetyHold,
			ReasonCode:     safetyHoldReasonCode(ob),
			Explanation:    "preserved safety hold due to dissent, revocation, quorum rejection, or invalid signature",
			NeedsAttention: true,
			EvaluatedAt:    now,
		}

	case ob.Subject.StageTerminal || ob.Subject.Settled || hasSatisfiedQuorum(ob, r.cfg.SignedReviewPolicy):
		ob.State = StateNoOpTerminal
		dec = DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "noop_terminal",
			State:       StateNoOpTerminal,
			Explanation: "valid verdict or terminal stage state satisfied; no wake or repair permitted",
			EvaluatedAt: now,
		}

	case ob.ActiveJob != nil && !ob.ActiveJob.Terminal && !ob.ActiveJob.LossConfirmed && isActiveJobStatus(ob.ActiveJob.Status):
		ob.State = StateFollowJob
		dec = DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "follow_job",
			State:       StateFollowJob,
			ReasonCode:  contract.ReasonWaitingDependency,
			Explanation: fmt.Sprintf("following active BuildBroker job %q (%s) with zero model wakes", ob.ActiveJob.JobID, ob.ActiveJob.Status),
			EvaluatedAt: now,
		}

	case isTerminalAssignmentLoss(ob):
		var err error
		dec, err = r.handleConfirmedAssignmentLoss(ctx, ob, caps, now, report)
		if err != nil {
			return dec, err
		}

	default:
		dec = r.handleSilentAssignment(ctx, ob, now, report)
	}

	if err := r.persistEvaluationIfChanged(ctx, before, ob, dec, now, true); err != nil {
		return dec, err
	}
	return dec, nil
}

func (r *Reconciler) handleConfirmedAssignmentLoss(ctx context.Context, ob *ReviewObligation, caps nectere.ReviewPortCapabilities, now time.Time, report *ReconcileReport) (DecisionRecord, error) {
	if ob.CurrentAssignment != nil && ob.CurrentAssignment.ProcessExitedAfterVerdict && hasValidApprovalForArtifact(ob) {
		ob.State = StateNoOpTerminal
		return DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "noop_terminal",
			State:       StateNoOpTerminal,
			Explanation: "worker process exited after valid verdict; verdict preserved",
			EvaluatedAt: now,
		}, nil
	}
	if ob.Slot.GuidedPin || ob.Slot.PinnedReviewer != "" || !ob.Slot.PolicyAllowsSubstitution {
		reason := "slot policy forbids automatic substitution (guided or pinned reviewer)"
		ob.State = StateNeedsAttention
		ob.BlockedReason = reason
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "blocked_substitution_policy",
			State:          StateNeedsAttention,
			ReasonCode:     contract.ReasonPolicyWidening,
			Explanation:    reason,
			NeedsAttention: true,
			EvaluatedAt:    now,
		}, nil
	}
	assignID := ""
	if ob.CurrentAssignment != nil {
		assignID = strings.TrimSpace(ob.CurrentAssignment.AssignmentID)
	}
	if ob.Epoch == 0 || assignID == "" {
		reason := "confirmed assignment loss missing mandatory CAS preconditions (expected_epoch and expected_assignment)"
		ob.State = StateNeedsAttention
		ob.BlockedReason = reason
		return DecisionRecord{
			SlotKey:        ob.SlotKey,
			Action:         "blocked_missing_precondition",
			State:          StateNeedsAttention,
			ReasonCode:     contract.ReasonPreconditionRequired,
			Explanation:    reason,
			NeedsAttention: true,
			EvaluatedAt:    now,
		}, nil
	}

	reasonCode := nectere.RepairReasonConfirmedTerminalLoss
	reasonRef := "confirmed_terminal_loss"
	if ob.CurrentAssignment != nil {
		switch {
		case ob.CurrentAssignment.ReleaseConfirmed:
			reasonCode = nectere.RepairReasonExplicitRelease
			reasonRef = "confirmed_explicit_release"
		case ob.CurrentAssignment.RevocationConfirmed:
			reasonCode = nectere.RepairReasonAuthorizedRevocation
			reasonRef = "confirmed_authorized_revocation"
		}
	}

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

	var dec DecisionRecord
	shouldWake := false

	switch res.Outcome {
	case nectere.RepairApplied:
		obNext.RepairCount++
		if res.Epoch > obNext.Epoch {
			obNext.Epoch = res.Epoch
		}
		obNext.State = StateRepairPending
		obNext.BlockedReason = ""
		obNext.CurrentAssignment = &nectere.ReviewAssignment{
			AssignmentID: res.AssignmentID,
			Epoch:        obNext.Epoch,
			Reviewer: nectere.ReviewerIdentity{
				MemberName: res.ReviewerID,
				Eligible:   true,
				Active:     true,
			},
			State:      nectere.AssignmentAssigned,
			AssignedAt: now,
			ReasonRef:  res.ReasonRef,
		}
		obNext.ProbedAssignmentID = res.AssignmentID
		obNext.ProbeCount = 0
		obNext.LastProbeAt = nil
		obNext.NextProbeAt = nil
		updateLastProgress(&obNext.LastProgressAt, now)
		shouldWake = r.cfg.WakeHook != nil
		dec = DecisionRecord{
			SlotKey:       obNext.SlotKey,
			Action:        "repair_applied",
			State:         StateRepairPending,
			Explanation:   fmt.Sprintf("repaired slot safely to %q (epoch %d)", res.ReviewerID, obNext.Epoch),
			ModelWake:     shouldWake,
			EffectKey:     intent.EffectKey,
			RepairOutcome: res.Outcome,
			EvaluatedAt:   now,
		}

	case nectere.RepairAlreadyFilled:
		if len(obNext.Revocations) > 0 || obNext.SafetyHoldReason != "" || hasActiveDissent(&obNext) || quorumRejected(&obNext, r.cfg.SignedReviewPolicy) {
			obNext.State = StateSafetyHold
			obNext.BlockedReason = firstNonEmpty(obNext.BlockedReason, obNext.PriorRejectionReason, obNext.SafetyHoldReason, "safety hold active")
			dec = DecisionRecord{
				SlotKey:        obNext.SlotKey,
				Action:         "safety_hold",
				State:          StateSafetyHold,
				ReasonCode:     safetyHoldReasonCode(&obNext),
				Explanation:    "preserved safety hold after destination reported slot already filled",
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				RepairOutcome:  res.Outcome,
				EvaluatedAt:    now,
			}
		} else {
			obNext.State = StateNoOpTerminal
			obNext.BlockedReason = ""
			dec = DecisionRecord{
				SlotKey:       obNext.SlotKey,
				Action:        "repair_already_filled",
				State:         StateNoOpTerminal,
				Explanation:   "slot already filled cleanly at destination; preserved existing outcome",
				EffectKey:     intent.EffectKey,
				RepairOutcome: res.Outcome,
				EvaluatedAt:   now,
			}
		}

	case nectere.RepairSuperseded:
		obNext.State = StateSuperseded
		dec = DecisionRecord{
			SlotKey:       obNext.SlotKey,
			Action:        "repair_superseded",
			State:         StateSuperseded,
			ReasonCode:    contract.ReasonStaleEpoch,
			Explanation:   firstNonEmpty(res.BlockedReason, "repair superseded by newer epoch or subject"),
			EffectKey:     intent.EffectKey,
			RepairOutcome: res.Outcome,
			EvaluatedAt:   now,
		}

	default:
		if res.SlotStatus == nectere.SlotDissentHeld || res.SlotStatus == nectere.SlotRevoked ||
			len(obNext.Revocations) > 0 || obNext.SafetyHoldReason != "" || hasActiveDissent(&obNext) || quorumRejected(&obNext, r.cfg.SignedReviewPolicy) {
			obNext.State = StateSafetyHold
			obNext.BlockedReason = firstNonEmpty(obNext.BlockedReason, obNext.PriorRejectionReason, obNext.SafetyHoldReason, res.BlockedReason, "safety hold active")
			dec = DecisionRecord{
				SlotKey:        obNext.SlotKey,
				Action:         "safety_hold",
				State:          StateSafetyHold,
				ReasonCode:     safetyHoldReasonCode(&obNext),
				Explanation:    firstNonEmpty(res.BlockedReason, "repair blocked due to active dissent or revocation safety hold"),
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				RepairOutcome:  res.Outcome,
				EvaluatedAt:    now,
			}
		} else {
			obNext.State = StateNeedsAttention
			obNext.BlockedReason = firstNonEmpty(res.BlockedReason, "repair blocked at destination")
			dec = DecisionRecord{
				SlotKey:        obNext.SlotKey,
				Action:         "repair_blocked",
				State:          StateNeedsAttention,
				ReasonCode:     contract.ReasonRejected,
				Explanation:    obNext.BlockedReason,
				NeedsAttention: true,
				EffectKey:      intent.EffectKey,
				RepairOutcome:  res.Outcome,
				EvaluatedAt:    now,
			}
		}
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
	if !refTime.IsZero() && now.Before(refTime) {
		ob.State = StateProbeScheduled
		return DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "clock_regression_hold",
			State:       StateProbeScheduled,
			ReasonCode:  contract.ReasonClockRegression,
			Explanation: "injected clock behind last observed progress; preserving probe budget",
			EvaluatedAt: now,
		}
	}
	dueAt := refTime.Add(r.cfg.ProbeInitialInterval)
	if ob.NextProbeAt != nil {
		dueAt = *ob.NextProbeAt
	}
	if now.Before(dueAt) {
		ob.State = StateProbeScheduled
		if ob.NextProbeAt == nil {
			t := dueAt
			ob.NextProbeAt = &t
		}
		return DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "wait_probe_window",
			State:       StateProbeScheduled,
			Explanation: "awaiting next backoff check without swapping reviewer",
			EvaluatedAt: now,
		}
	}
	if ob.ProbeCount < r.cfg.MaxProbesPerAssignment {
		probeNum := ob.ProbeCount + 1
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
		backoff := r.cfg.ProbeInitialInterval
		for i := 1; i < probeNum; i++ {
			backoff *= time.Duration(r.cfg.BackoffMultiplier)
		}
		nextDue := now.Add(backoff)
		ob.NextProbeAt = &nextDue
		ob.State = StateProbeScheduled
		return DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "probe_sent",
			State:       StateProbeScheduled,
			Explanation: fmt.Sprintf("sent deduplicated probe %d/%d (%s); elapsed time never authorizes reviewer swap", probeNum, r.cfg.MaxProbesPerAssignment, probeID),
			EvaluatedAt: now,
		}
	}
	ob.State = StateNeedsAttention
	ob.BlockedReason = "silent_assignment_probe_budget_exhausted_time_never_authorizes_swap"
	return DecisionRecord{
		SlotKey:        ob.SlotKey,
		Action:         "needs_attention_silence",
		State:          StateNeedsAttention,
		ReasonCode:     contract.ReasonDeadlineExceeded,
		Explanation:    "bounded probe budget exhausted on silent assignment; time alone never swaps reviewers",
		NeedsAttention: true,
		EvaluatedAt:    now,
	}
}

func isActiveJobStatus(st nectere.BuildBrokerJobStatus) bool {
	return st == nectere.JobStatusQueued || st == nectere.JobStatusRunning || st == nectere.JobStatusWaitingDep
}

func isTerminalAssignmentLoss(ob *ReviewObligation) bool {
	if ob.CurrentAssignment != nil {
		a := ob.CurrentAssignment
		if a.LossConfirmed || a.ReleaseConfirmed || a.RevocationConfirmed ||
			a.State == nectere.AssignmentLost || a.State == nectere.AssignmentReleased || a.State == nectere.AssignmentRevoked {
			return true
		}
	}
	return ob.ActiveJob != nil && ob.ActiveJob.LossConfirmed
}

func hasActiveDissent(ob *ReviewObligation) bool {
	for _, v := range ob.Verdicts {
		if v.Decision == nectere.VerdictDissent || v.Decision == nectere.VerdictEarlyReject || !v.Approve {
			return true
		}
	}
	return false
}

func hasValidApprovalForArtifact(ob *ReviewObligation) bool {
	for _, v := range ob.Verdicts {
		if v.Approve && v.Decision != nectere.VerdictDissent && v.Decision != nectere.VerdictRevoke &&
			v.SignatureStatus != nectere.SignatureInvalid {
			return true
		}
	}
	return false
}

func quorumRejected(ob *ReviewObligation, policy *nex.GradedReviewPolicy) bool {
	if policy == nil {
		return false
	}
	var graded []nex.GradedReview
	for _, v := range ob.Verdicts {
		if v.SignedReview != nil && v.SignatureStatus != nectere.SignatureInvalid {
			graded = append(graded, *v.SignedReview)
		}
	}
	if len(graded) == 0 {
		return false
	}
	needed := 1
	if ob.Subject.RequiresQuorum && ob.Subject.QuorumRequiredM > 1 {
		needed = ob.Subject.QuorumRequiredM
	}
	q := nex.WitnessQuorum{RequiredM: needed, TotalN: maxInt(ob.Subject.QuorumTotalN, needed)}
	res, err := q.EvaluateQuorumWithContext(graded, *policy, ob.Subject.WorkerModelFamily)
	return err != nil || res.Status == nex.QuorumRejected
}

func hasSatisfiedQuorum(ob *ReviewObligation, policy *nex.GradedReviewPolicy) bool {
	if len(ob.Revocations) > 0 || ob.SafetyHoldReason != "" || hasActiveDissent(ob) {
		return false
	}
	approvers := make(map[string]struct{})
	var graded []nex.GradedReview
	for _, v := range ob.Verdicts {
		if v.Approve && v.SignatureStatus != nectere.SignatureInvalid {
			name := firstNonEmpty(v.Reviewer.MemberName, v.VerdictID)
			approvers[name] = struct{}{}
			if v.SignedReview != nil {
				graded = append(graded, *v.SignedReview)
			}
		}
	}
	if len(approvers) == 0 {
		return false
	}
	needed := 1
	if ob.Subject.RequiresQuorum && ob.Subject.QuorumRequiredM > 1 {
		needed = ob.Subject.QuorumRequiredM
	}
	if len(approvers) < needed {
		return false
	}
	if policy != nil && len(graded) > 0 {
		q := nex.WitnessQuorum{RequiredM: needed, TotalN: maxInt(ob.Subject.QuorumTotalN, needed)}
		res, err := q.EvaluateQuorumWithContext(graded, *policy, ob.Subject.WorkerModelFamily)
		if err != nil || res.Status != nex.QuorumAccepted {
			return false
		}
	}
	return true
}

func safetyHoldReasonCode(ob *ReviewObligation) contract.ReasonCode {
	if len(ob.Revocations) > 0 {
		return contract.ReasonClaimRevoked
	}
	for _, sc := range ob.SignatureChecks {
		if sc.Status == nectere.SignatureInvalid {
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
		nextAction := "inspect_silent_or_blocked_assignment"
		switch ob.State {
		case StateSafetyHold:
			nextAction = "operator_or_new_fix_required_for_dissent_or_revocation"
		case StateIncidentOpened:
			nextAction = "investigate_post_settlement_dissent_incident"
		}
		var lp *time.Time
		if ob.LastProgressAt != nil {
			t := *ob.LastProgressAt
			lp = &t
		}
		rows = append(rows, OperatorAttentionRow{
			SwarmID:         ob.Subject.SwarmID,
			TaskName:        ob.Subject.TaskName,
			StageID:         ob.Subject.StageID,
			SlotID:          ob.Slot.SlotID,
			Epoch:           ob.Epoch,
			State:           ob.State,
			ExpectedSubject: ob.Subject,
			Pins: OperatorPinSummary{
				RequiredFamily: ob.Slot.RequiredFamily,
				PinnedReviewer: ob.Slot.PinnedReviewer,
				GuidedPin:      ob.Slot.GuidedPin,
			},
			SatisfiedSlots:       satisfied,
			BlockedReason:        firstNonEmpty(ob.BlockedReason, ob.SafetyHoldReason, "attention required"),
			LastProgressAt:       lp,
			ActiveJob:            cloneJobPtr(ob.ActiveJob),
			NextSafeAction:       nextAction,
			PriorRejectionReason: ob.PriorRejectionReason,
		})
	}
	return rows
}

func aggregateReportEvidence(report *ReconcileReport, obs []ReviewObligation) {
	execSeen := make(map[string]struct{})
	reviewSeen := make(map[string]struct{})
	repeatSeen := make(map[string]struct{})
	fencedSeen := make(map[string]struct{})
	sigSeen := make(map[string]SignatureCheckRecord)

	for _, ob := range obs {
		for _, id := range ob.ActualExecutionIDs {
			execSeen[id] = struct{}{}
		}
		for _, v := range ob.HistoricalVerdicts {
			reviewSeen[v.VerdictID] = struct{}{}
		}
		for _, v := range ob.RepeatAttestations {
			repeatSeen[firstNonEmpty(v.AttestationID, v.VerdictID)] = struct{}{}
		}
		for _, v := range ob.FencedStaleVerdicts {
			fencedSeen[v.VerdictID] = struct{}{}
		}
		for _, sc := range ob.SignatureChecks {
			sigSeen[sc.VerdictID] = sc
		}
	}
	report.ActualExecutions = len(execSeen)
	report.DistinctReviews = len(reviewSeen)
	report.RepeatAttestations = len(repeatSeen)
	report.FencedStaleVerdicts = len(fencedSeen)
	report.SignatureChecksTotal = len(sigSeen)
	for _, sc := range sigSeen {
		switch sc.Status {
		case nectere.SignatureValid:
			report.SignatureChecksValid++
		case nectere.SignatureInvalid:
			report.SignatureChecksInvalid++
		}
	}
}

func subjectSuperseded(cur, next nectere.ReviewSubject) bool {
	if cur.SwarmID == "" {
		return false
	}
	if next.Generation > cur.Generation {
		return true
	}
	if cur.ArtifactDigest != "" && next.ArtifactDigest != "" && next.ArtifactDigest != cur.ArtifactDigest && next.Generation >= cur.Generation {
		return true
	}
	if len(cur.DependencyRefs) > 0 && len(next.DependencyRefs) > 0 && !slices.Equal(cur.DependencyRefs, next.DependencyRefs) && next.Generation >= cur.Generation {
		return true
	}
	return false
}

func isOlderSubject(cur, next nectere.ReviewSubject) bool {
	return cur.Generation != 0 && next.Generation != 0 && next.Generation < cur.Generation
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

func maxUint64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

package reviewwatch

import (
	"context"
	"fmt"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
)

type obligationPersistSnap struct {
	state            ObligationState
	epoch            uint64
	probeCount       int
	probedAssignID   string
	nextProbeAt      time.Time
	hasNextProbeAt   bool
	lastProbeAt      time.Time
	hasLastProbeAt   bool
	sentProbes       int
	blockedReason    string
	safetyHoldReason string
	pendingEffectKey string
	supersededCount  int
	repairCount      int
	verdictCount     int
	incidentCount    int
	revocationCount  int
	lastDecision     *DecisionRecord
}

func captureObligationPersistSnap(ob *ReviewObligation) obligationPersistSnap {
	s := obligationPersistSnap{
		state:            ob.State,
		epoch:            ob.Epoch,
		probeCount:       ob.ProbeCount,
		probedAssignID:   ob.ProbedAssignmentID,
		sentProbes:       len(ob.SentProbeIDs),
		blockedReason:    ob.BlockedReason,
		safetyHoldReason: ob.SafetyHoldReason,
		pendingEffectKey: ob.PendingEffectKey,
		supersededCount:  ob.SupersededCount,
		repairCount:      ob.RepairCount,
		verdictCount:     len(ob.Verdicts),
		incidentCount:    len(ob.Incidents),
		revocationCount:  len(ob.Revocations),
	}
	if ob.NextProbeAt != nil {
		s.hasNextProbeAt = true
		s.nextProbeAt = *ob.NextProbeAt
	}
	if ob.LastProbeAt != nil {
		s.hasLastProbeAt = true
		s.lastProbeAt = *ob.LastProbeAt
	}
	if ob.LastDecision != nil {
		d := *ob.LastDecision
		s.lastDecision = &d
	}
	return s
}

func (s obligationPersistSnap) obligationChanged(ob *ReviewObligation) bool {
	if s.state != ob.State ||
		s.epoch != ob.Epoch ||
		s.probeCount != ob.ProbeCount ||
		s.probedAssignID != ob.ProbedAssignmentID ||
		s.sentProbes != len(ob.SentProbeIDs) ||
		s.blockedReason != ob.BlockedReason ||
		s.safetyHoldReason != ob.SafetyHoldReason ||
		s.pendingEffectKey != ob.PendingEffectKey ||
		s.supersededCount != ob.SupersededCount ||
		s.repairCount != ob.RepairCount ||
		s.verdictCount != len(ob.Verdicts) ||
		s.incidentCount != len(ob.Incidents) ||
		s.revocationCount != len(ob.Revocations) {
		return true
	}
	hasNext := ob.NextProbeAt != nil
	if s.hasNextProbeAt != hasNext || (hasNext && !s.nextProbeAt.Equal(*ob.NextProbeAt)) {
		return true
	}
	hasLast := ob.LastProbeAt != nil
	if s.hasLastProbeAt != hasLast || (hasLast && !s.lastProbeAt.Equal(*ob.LastProbeAt)) {
		return true
	}
	return false
}

func sameDecisionOutcome(prev *DecisionRecord, next DecisionRecord) bool {
	if prev == nil {
		return false
	}
	return prev.SlotKey == next.SlotKey &&
		prev.Action == next.Action &&
		prev.State == next.State &&
		prev.ReasonCode == next.ReasonCode &&
		prev.Explanation == next.Explanation &&
		prev.NeedsAttention == next.NeedsAttention &&
		prev.ModelWake == next.ModelWake &&
		prev.EffectKey == next.EffectKey &&
		prev.RepairOutcome == next.RepairOutcome
}

func (r *Reconciler) persistEvaluationIfChanged(
	ctx context.Context,
	before obligationPersistSnap,
	ob *ReviewObligation,
	dec DecisionRecord,
	now time.Time,
	strictDecisionErr bool,
) error {
	decChanged := !sameDecisionOutcome(before.lastDecision, dec)
	obChanged := before.obligationChanged(ob) || decChanged
	if !obChanged {
		return nil
	}
	decCopy := dec
	ob.LastDecision = &decCopy
	ob.UpdatedAt = now
	if err := r.cfg.Store.UpsertObligation(ctx, *ob); err != nil {
		return err
	}
	if decChanged {
		if err := r.cfg.Store.AppendDecisionLog(ctx, dec); err != nil && strictDecisionErr {
			return err
		}
	}
	return nil
}

func taskStageKey(subj nectere.ReviewSubject) string {
	if subj.SwarmID == "" || subj.TaskName == "" {
		return ""
	}
	return subj.SwarmID + "|" + subj.TaskName + "|" + subj.StageID
}

func maxGenerationByTaskStage(obs []ReviewObligation) map[string]uint64 {
	out := make(map[string]uint64)
	for i := range obs {
		gen := obs[i].Subject.Generation
		if gen == 0 {
			continue
		}
		k := taskStageKey(obs[i].Subject)
		if k == "" {
			continue
		}
		if gen > out[k] {
			out[k] = gen
		}
	}
	return out
}

func hasInvalidSignatureHold(ob *ReviewObligation) bool {
	if ob == nil {
		return false
	}
	if ob.SafetyHoldReason == "invalid_cryptographic_review_signature" {
		return true
	}
	for _, sc := range ob.SignatureChecks {
		if sc.Status == nectere.SignatureInvalid {
			return true
		}
	}
	return false
}

// supersededByNewerGeneration returns the newer generation number when ob belongs
// to a strictly older generation of the same (swarm, task, stage) under a different
// ProtocolID/SlotKey and does not carry an open post-settlement incident, pending
// repair intent, or invalid-signature custody hold.
func supersededByNewerGeneration(ob *ReviewObligation, maxGenByStage map[string]uint64) uint64 {
	if ob == nil || ob.Subject.Generation == 0 || ob.PendingEffectKey != "" {
		return 0
	}
	if ob.State == StateIncidentOpened || len(ob.Incidents) > 0 || hasInvalidSignatureHold(ob) {
		return 0
	}
	k := taskStageKey(ob.Subject)
	if k == "" {
		return 0
	}
	maxGen := maxGenByStage[k]
	if maxGen <= ob.Subject.Generation {
		return 0
	}
	return maxGen
}

func (r *Reconciler) evaluateSupersededByNewerGenLocked(ctx context.Context, ob *ReviewObligation, newerGen uint64, now time.Time) (DecisionRecord, error) {
	before := captureObligationPersistSnap(ob)
	if ob.State == StateNoOpTerminal || ob.State == StateNoOpUnwitnessed {
		dec := DecisionRecord{
			SlotKey:     ob.SlotKey,
			Action:      "noop_terminal",
			State:       ob.State,
			Explanation: "valid verdict or terminal stage state satisfied; no wake or repair permitted",
			EvaluatedAt: now,
		}
		if ob.State == StateNoOpUnwitnessed {
			dec.Action = "noop_unwitnessed"
			dec.Explanation = "subject does not require witness or quorum"
		}
		if err := r.persistEvaluationIfChanged(ctx, before, ob, dec, now, true); err != nil {
			return dec, err
		}
		return dec, nil
	}
	ob.State = StateSuperseded
	dec := DecisionRecord{
		SlotKey:     ob.SlotKey,
		Action:      "superseded_by_newer_generation",
		State:       StateSuperseded,
		ReasonCode:  contract.ReasonStaleEpoch,
		Explanation: fmt.Sprintf("superseded by generation %d of task %q", newerGen, ob.Subject.TaskName),
		EvaluatedAt: now,
	}
	if err := r.persistEvaluationIfChanged(ctx, before, ob, dec, now, true); err != nil {
		return dec, err
	}
	return dec, nil
}

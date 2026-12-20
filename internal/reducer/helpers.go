package reducer

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

type decisionArtifacts struct {
	commands       []contract.EffectCommand
	cancellations  []contract.CancelCommand
	timers         []contract.TimerCommand
	derivedEvents  []contract.Event
	repairRequests []contract.RepairRequest
	auditRecords   []contract.AuditRecord
	deadLetters    []contract.DeadLetterRecord
	reason         contract.ReasonCode
	ignored        bool
}

func buildInternalEvent(ns string, stateVersion contract.Version, subjKey contract.Key, topic, defID string, data map[string]any, now time.Time) (contract.Event, error) {
	evID, err := contract.HashCanonical("derived_event", ns, topic, string(subjKey), uint64(stateVersion))
	if err != nil {
		return contract.Event{}, err
	}
	ev := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   ns,
		Source:      AuthorityPrincipal,
		ID:          string(evID),
		Type:        topic,
		Subject:     defID,
		OccurredAt:  contract.FormatUTC(now),
		Correlation: string(subjKey),
		Data:        data,
	}
	if err := contract.ValidateEvent(ev); err != nil {
		return contract.Event{}, err
	}
	return ev, nil
}

func buildDecision(fromVersion contract.Version, next contract.WorkflowState, input contract.ReducerInput, inputDigest contract.Digest, now time.Time, art decisionArtifacts) (contract.Decision, error) {
	sortDecisionArtifacts(&art)

	stateDig, err := contract.CanonicalDigest(next)
	if err != nil {
		return contract.Decision{}, err
	}
	intentsPayload := struct {
		Commands       []contract.EffectCommand    `json:"commands,omitempty"`
		Cancellations  []contract.CancelCommand    `json:"cancellations,omitempty"`
		Timers         []contract.TimerCommand     `json:"timers,omitempty"`
		DerivedEvents  []contract.Event            `json:"derived_events,omitempty"`
		RepairRequests []contract.RepairRequest    `json:"repair_requests,omitempty"`
		AuditRecords   []contract.AuditRecord      `json:"audit_records,omitempty"`
		DeadLetters    []contract.DeadLetterRecord `json:"dead_letters,omitempty"`
		Reason         contract.ReasonCode         `json:"reason,omitempty"`
		Ignored        bool                        `json:"ignored,omitempty"`
	}{
		Commands:       art.commands,
		Cancellations:  art.cancellations,
		Timers:         art.timers,
		DerivedEvents:  art.derivedEvents,
		RepairRequests: art.repairRequests,
		AuditRecords:   art.auditRecords,
		DeadLetters:    art.deadLetters,
		Reason:         art.reason,
		Ignored:        art.ignored,
	}
	intentsDig, err := contract.CanonicalDigest(intentsPayload)
	if err != nil {
		return contract.Decision{}, err
	}

	return contract.Decision{
		RunKey:          next.RunKey,
		FromVersion:     fromVersion,
		ToVersion:       next.StateVersion,
		NextState:       next,
		EvaluatedAt:     now,
		PolicyDigest:    input.PolicyDigest,
		CompilerVersion: VersionV1,
		InputDigest:     inputDigest,
		StateDigest:     stateDig,
		IntentsDigest:   intentsDig,
		Commands:        art.commands,
		Cancellations:   art.cancellations,
		Timers:          art.timers,
		DerivedEvents:   art.derivedEvents,
		RepairRequests:  art.repairRequests,
		AuditRecords:    art.auditRecords,
		DeadLetters:     art.deadLetters,
		Reason:          art.reason,
		Ignored:         art.ignored,
	}, nil
}

func sortDecisionArtifacts(art *decisionArtifacts) {
	slices.SortFunc(art.commands, func(a, b contract.EffectCommand) int {
		return strings.Compare(string(a.EffectKey), string(b.EffectKey))
	})
	slices.SortFunc(art.cancellations, func(a, b contract.CancelCommand) int {
		return strings.Compare(string(a.EffectKey), string(b.EffectKey))
	})
	slices.SortFunc(art.timers, func(a, b contract.TimerCommand) int {
		if c := strings.Compare(a.Op, b.Op); c != 0 {
			return c
		}
		if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
			return c
		}
		return strings.Compare(a.OwnerKey, b.OwnerKey)
	})
	slices.SortFunc(art.derivedEvents, func(a, b contract.Event) int {
		return strings.Compare(a.ID, b.ID)
	})
	slices.SortFunc(art.repairRequests, func(a, b contract.RepairRequest) int {
		if c := strings.Compare(a.GraphID, b.GraphID); c != 0 {
			return c
		}
		return strings.Compare(a.ClaimID, b.ClaimID)
	})
	slices.SortFunc(art.deadLetters, func(a, b contract.DeadLetterRecord) int {
		return strings.Compare(string(a.DeadLetterKey), string(b.DeadLetterKey))
	})
}

func computeInputDigest(input contract.ReducerInput, now time.Time) (contract.Digest, error) {
	norm := input
	norm.Now = now
	return contract.CanonicalDigest(norm)
}

func matchMemberForInput(members map[string]contract.MemberState, stepID string, iteration, attempt int, inputEffectKey, payloadEffectKey contract.Key) (contract.MemberState, string, error) {
	var m contract.MemberState
	var mKey string
	var ok bool
	if stepID != "" {
		m, ok = members[stepID]
		mKey = stepID
		if !ok {
			for k, cand := range members {
				if cand.StepID == stepID && cand.Iteration == iteration {
					m = cand
					mKey = k
					ok = true
					break
				}
			}
		}
		if !ok {
			return contract.MemberState{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("unknown step member %q", stepID))
		}
	} else {
		targetKey := payloadEffectKey
		if targetKey == "" {
			targetKey = inputEffectKey
		}
		if targetKey == "" {
			return contract.MemberState{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch, "missing step_id and effect_key")
		}
		m, mKey, ok = findMemberByEffectKey(members, targetKey)
		if !ok {
			return contract.MemberState{}, "", contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("foreign or unknown effect_key %s", targetKey))
		}
	}
	if err := validateMatchedMember(m, iteration, attempt, inputEffectKey, payloadEffectKey); err != nil {
		return contract.MemberState{}, "", err
	}
	return m, mKey, nil
}

func validateMatchedMember(m contract.MemberState, iteration, attempt int, inputEffectKey, payloadEffectKey contract.Key) error {
	if m.Attempt == 0 || m.EffectKey == "" {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("step %s has no active attempt (attempt=%d)", m.StepID, m.Attempt))
	}
	if iteration != m.Iteration {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("iteration mismatch for step %s: got %d want %d", m.StepID, iteration, m.Iteration))
	}
	if attempt > 0 && attempt != m.Attempt {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("stale attempt for step %s: got %d want %d", m.StepID, attempt, m.Attempt))
	}
	if inputEffectKey != "" && inputEffectKey != m.EffectKey {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("effect_key mismatch for step %s", m.StepID))
	}
	if payloadEffectKey == "" || payloadEffectKey != m.EffectKey {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, fmt.Sprintf("payload effect_key mismatch for step %s", m.StepID))
	}
	return nil
}

func findMemberByEffectKey(members map[string]contract.MemberState, effectKey contract.Key) (contract.MemberState, string, bool) {
	if effectKey == "" {
		return contract.MemberState{}, "", false
	}
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if members[k].EffectKey == effectKey {
			return members[k], k, true
		}
	}
	return contract.MemberState{}, "", false
}

func verifyEvidencePins(state contract.WorkflowState, m contract.MemberState, ev contract.Evidence, policyDigest contract.Digest) error {
	if !ev.Verified {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing, "evidence verified flag is false")
	}
	if m.Attempt == 0 || m.EffectKey == "" {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "cannot accept evidence for unstarted member without effect_key")
	}
	if err := contract.ValidateKey(ev.EffectKey); err != nil {
		return contract.WrapError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "invalid evidence effect_key", err)
	}
	if ev.RunKey != state.RunKey {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "evidence run_key mismatch")
	}
	if ev.EffectKey != m.EffectKey {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "evidence effect_key mismatch")
	}
	if m.Handle != "" && ev.Handle != m.Handle {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "evidence handle mismatch")
	}
	if !ev.Level.Valid() {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow, fmt.Sprintf("invalid evidence verify level %q", ev.Level))
	}
	if m.RequiredLevel == contract.VerifyAccepted && ev.Level != contract.VerifyAccepted {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow, fmt.Sprintf("evidence level %q insufficient for required %q", ev.Level, m.RequiredLevel))
	}
	if policyDigest != "" && ev.PolicyDigest != policyDigest {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "evidence policy_digest mismatch")
	}
	if err := contract.ValidateDigest(ev.OutputDigest); err != nil {
		return err
	}
	if ev.ReceiptRef == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonProofMissing, "evidence receipt_ref must not be empty")
	}
	return nil
}

func allPredecessorsAccepted(members map[string]contract.MemberState, after []string) bool {
	for _, predID := range after {
		pm, ok := members[predID]
		if !ok || pm.Status != contract.EffectAccepted || pm.ArtifactRef == nil {
			return false
		}
		if pm.RequiredLevel != contract.VerifyAccepted {
			return false
		}
	}
	return true
}

func requiredStepBlockedByPredecessor(members map[string]contract.MemberState, stepMap map[string]contract.StepSpec, stepIDs []string) (contract.ReasonCode, bool) {
	for _, sid := range stepIDs {
		st := stepMap[sid]
		m := members[sid]
		if m.Optional {
			continue
		}
		for _, predID := range st.After {
			pm := members[predID]
			if pm.Status == contract.EffectRejected || pm.Status == contract.EffectFailed || pm.Status == contract.EffectCancelled || pm.Status == contract.EffectSuperseded {
				reason := pm.Reason
				if reason == "" {
					reason = contract.ReasonFailed
				}
				return reason, true
			}
		}
	}
	return "", false
}

func hasUnknownMember(members map[string]contract.MemberState) bool {
	for _, m := range members {
		if m.Status == contract.EffectUnknown {
			return true
		}
	}
	return false
}

func retryDelaySeconds(configured []int64, attempt int) int64 {
	delays := configured
	if len(delays) == 0 {
		delays = DefaultRetryDelaysS
	}
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(delays) {
		idx = len(delays) - 1
	}
	d := delays[idx]
	if d <= 0 {
		return 1
	}
	return d
}

func effectiveStepDeadline(createdAt, wfDeadline time.Time, st contract.StepSpec) time.Time {
	if st.DeadlineS > 0 {
		sd := createdAt.Add(time.Duration(st.DeadlineS) * time.Second).UTC()
		if sd.Before(wfDeadline) {
			return sd
		}
	}
	return wfDeadline.UTC()
}

func guardOwnerKey(runKey contract.Key, stepID string) string {
	return string(runKey) + ":" + stepID
}

func deadLetterKey(kind string, originKey contract.Key, generation uint64) (contract.Key, error) {
	return contract.HashCanonical("dead_letter", kind, string(originKey), generation)
}

func addHandle(handles []contract.Handle, h contract.Handle) []contract.Handle {
	if h == "" {
		return handles
	}
	for _, existing := range handles {
		if existing == h {
			return handles
		}
	}
	out := append(slices.Clone(handles), h)
	slices.Sort(out)
	return out
}

func removeHandle(handles []contract.Handle, h contract.Handle) []contract.Handle {
	if h == "" || len(handles) == 0 {
		return handles
	}
	out := make([]contract.Handle, 0, len(handles))
	for _, existing := range handles {
		if existing != h {
			out = append(out, existing)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneWorkflowState(s contract.WorkflowState) contract.WorkflowState {
	cp := s
	cp.CreatedAt = s.CreatedAt.UTC()
	cp.UpdatedAt = s.UpdatedAt.UTC()
	cp.DeadlineAt = s.DeadlineAt.UTC()
	cp.Inputs = cloneAnyMap(s.Inputs)
	cp.UnresolvedHandles = slices.Clone(s.UnresolvedHandles)
	cp.Members = make(map[string]contract.MemberState, len(s.Members))
	for k, m := range s.Members {
		mc := m
		mc.UpdatedAt = m.UpdatedAt.UTC()
		if m.ArtifactRef != nil {
			ar := *m.ArtifactRef
			mc.ArtifactRef = &ar
		}
		if m.NextRetryAt != nil {
			rt := m.NextRetryAt.UTC()
			mc.NextRetryAt = &rt
		}
		cp.Members[k] = mc
	}
	return cp
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneAnyMap(tv)
		case []any:
			out[k] = slices.Clone(tv)
		default:
			out[k] = v
		}
	}
	return out
}

func cloneClaimPins(pins map[string]contract.ClaimPin) map[string]contract.ClaimPin {
	if len(pins) == 0 {
		return nil
	}
	return maps.Clone(pins)
}

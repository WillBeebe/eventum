package reducer

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	rmpfari "github.com/WillBeebe/eventum/internal/fari5wave4/rmp"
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
	res, err := rmpfari.TryValidateMatchedMember(int64(m.Attempt), int64(m.Iteration), string(m.EffectKey), int64(iteration), int64(attempt), string(inputEffectKey), string(payloadEffectKey))
	if err != nil {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, err.Error())
	}
	if !res.Ok {
		return contract.NewError(contract.ErrorKind(res.Kind), contract.ReasonCode(res.Reason), fmt.Sprintf("%s (%s)", res.Message, m.StepID))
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
	effErr := contract.ValidateKey(ev.EffectKey)
	outErr := contract.ValidateDigest(ev.OutputDigest)
	res, err := rmpfari.TryVerifyEvidencePins(ev.Verified, int64(m.Attempt), string(m.EffectKey), effErr == nil, string(ev.RunKey), string(state.RunKey), string(ev.EffectKey), string(m.Handle), string(ev.Handle), string(ev.Level), string(m.RequiredLevel), string(policyDigest), string(ev.PolicyDigest), outErr == nil, ev.ReceiptRef)
	if err != nil {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, err.Error())
	}
	if !res.Ok {
		if outErr != nil && res.Reason == "invalid_digest" {
			return outErr
		}
		return contract.NewError(contract.ErrorKind(res.Kind), contract.ReasonCode(res.Reason), res.Message)
	}
	return nil
}

func allPredecessorsAccepted(members map[string]contract.MemberState, after []string) bool {
	for start := 0; start < len(after); start += 64 {
		end := start + 64
		if end > len(after) {
			end = len(after)
		}
		chunk := after[start:end]
		found, st, hasArt, lvls := make([]bool, len(chunk)), make([]string, len(chunk)), make([]bool, len(chunk)), make([]string, len(chunk))
		for i, pid := range chunk {
			pm, ok := members[pid]
			found[i], st[i], hasArt[i], lvls[i] = ok, string(pm.Status), pm.ArtifactRef != nil, string(pm.RequiredLevel)
		}
		ok, err := rmpfari.TryAllPredecessorsAccepted(found, st, hasArt, lvls)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func requiredStepBlockedByPredecessor(members map[string]contract.MemberState, stepMap map[string]contract.StepSpec, stepIDs []string) (contract.ReasonCode, bool, error) {
	var opts []bool
	var pSt, pRea []string
	for _, sid := range stepIDs {
		st, m := stepMap[sid], members[sid]
		for _, predID := range st.After {
			pm := members[predID]
			opts = append(opts, m.Optional)
			pSt = append(pSt, string(pm.Status))
			pRea = append(pRea, string(pm.Reason))
		}
	}
	for start := 0; start < len(opts); start += 256 {
		end := start + 256
		if end > len(opts) {
			end = len(opts)
		}
		res, err := rmpfari.TryRequiredStepBlocked(opts[start:end], pSt[start:end], pRea[start:end])
		if err != nil {
			return "", false, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, err.Error())
		}
		if res.F0 {
			return contract.ReasonCode(res.F1), true, nil
		}
	}
	return "", false, nil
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
	d, err := rmpfari.TryRetryDelaySeconds(configured, int64(attempt))
	if err != nil {
		return 1
	}
	return d
}

func effectiveStepDeadline(createdAt, wfDeadline time.Time, st contract.StepSpec) time.Time {
	cu, wu := createdAt.UTC(), wfDeadline.UTC()
	res, err := rmpfari.TryEffectiveStepDeadline(cu.Unix(), int64(cu.Nanosecond()), wu.Unix(), int64(wu.Nanosecond()), st.DeadlineS)
	if err != nil {
		return wu
	}
	return time.Unix(res.F0, res.F1).UTC()
}

func guardOwnerKey(runKey contract.Key, stepID string) string {
	return string(runKey) + ":" + stepID
}

func deadLetterKey(kind string, originKey contract.Key, generation uint64) (contract.Key, error) {
	return contract.HashCanonical("dead_letter", kind, string(originKey), generation)
}

func addHandle(handles []contract.Handle, h contract.Handle) []contract.Handle {
	in := make([]string, len(handles))
	for i, x := range handles {
		in[i] = string(x)
	}
	got, err := rmpfari.TryAddHandleSorted(in, string(h))
	if err != nil {
		return handles
	}
	out := make([]contract.Handle, len(got))
	for i, x := range got {
		out[i] = contract.Handle(x)
	}
	return out
}

func removeHandle(handles []contract.Handle, h contract.Handle) []contract.Handle {
	in := make([]string, len(handles))
	for i, x := range handles {
		in[i] = string(x)
	}
	got, err := rmpfari.TryRemoveHandleList(in, string(h))
	if err != nil || len(got) == 0 {
		return nil
	}
	out := make([]contract.Handle, len(got))
	for i, x := range got {
		out[i] = contract.Handle(x)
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

// Package reducer implements Eventum's pure, deterministic workflow state
// machine, acceptance join barrier, receipt pin verification, retry scheduling,
// cancellation handling, and canonical decision digests (docs/runtime.md §3).
//
// Reducers perform zero wall-clock reads, zero I/O, and zero live registry
// lookups; all time, policy, and definitions arrive via contract.ReducerInput.
package reducer

import (
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
	rmpfari "github.com/WillBeebe/eventum/internal/fari5wave4/rmp"
)

// VersionV1 identifies the frozen v1 reducer semantics for replay verification.
const VersionV1 = "eventum.reducer/v1"

// AuthorityPrincipal is the canonical internal principal for reducer events.
const AuthorityPrincipal = "eventum.authority"

// MaxScalarInputBytes caps forwarded scalar string values (docs/operations.md).
const MaxScalarInputBytes = 1024

// DefaultRetryDelaysS specifies the normative v1 transient retry backoff (1, 2, 4s).
var DefaultRetryDelaysS = []int64{1, 2, 4}

func maintErrToContract(me rmpfari.MaintErr) error {
	return contract.NewError(contract.ErrorKind(me.Kind), contract.ReasonCode(me.Reason), me.Message)
}

// MapStepInputs enforces allowlisted scalar forwarding from eventData and
// audience-validated opaque predecessor ArtifactRefs (docs/operations.md).
func MapStepInputs(step contract.StepSpec, eventData map[string]any, predRefs map[string]contract.ArtifactRef, expectedAudience string) (map[string]any, map[string]contract.ArtifactRef, error) {
	inputs := make(map[string]any, len(step.Input))
	for _, field := range step.Input {
		raw, ok := eventData[field]
		if !ok {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("step %q missing required allowlisted input field %q", step.ID, field))
		}
		switch v := raw.(type) {
		case string:
			if !utf8.ValidString(v) {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8,
					fmt.Sprintf("step %q input %q contains invalid UTF-8", step.ID, field))
			}
			if len(v) > MaxScalarInputBytes {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
					fmt.Sprintf("step %q input %q exceeds max scalar length %d", step.ID, field, MaxScalarInputBytes))
			}
			res, err := rmpfari.TryValidateScalarString(v, true)
			if err != nil {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("step %q input %q: %v", step.ID, field, err))
			}
			if !res.Ok {
				return nil, nil, maintErrToContract(res)
			}
			inputs[field] = v
		case int64:
			if v < contract.MinSafeInt || v > contract.MaxSafeInt {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("step %q input %q integer out of safe range", step.ID, field))
			}
			inputs[field] = v
		case int:
			iv := int64(v)
			if iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("step %q input %q integer out of safe range", step.ID, field))
			}
			inputs[field] = iv
		case bool:
			inputs[field] = v
		default:
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON,
				fmt.Sprintf("step %q input %q must be a scalar string, int64, or bool", step.ID, field))
		}
	}

	refs := make(map[string]contract.ArtifactRef, len(step.After))
	for _, predStep := range step.After {
		ref, ok := predRefs[predStep]
		if !ok {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("step %q missing predecessor artifact ref for %q", step.ID, predStep))
		}
		if err := validateArtifactRefAudience(ref, expectedAudience); err != nil {
			return nil, nil, err
		}
		refs[predStep] = ref
	}
	return inputs, refs, nil
}

func validateArtifactRefAudience(ref contract.ArtifactRef, expectedAudience string) error {
	if !utf8.ValidString(ref.Ref) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "artifact_ref.ref contains invalid UTF-8")
	}
	if len(ref.Ref) > 256 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact_ref.ref must be 1..256 chars")
	}
	if err := contract.ValidateDigest(ref.Digest); err != nil {
		return err
	}
	if err := contract.ValidateID(ref.Audience); err != nil {
		return err
	}
	res, err := rmpfari.TryValidateArtifactRefText(ref.Ref, true, ref.Audience, expectedAudience)
	if err != nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
	}
	if !res.Ok {
		return maintErrToContract(res)
	}
	return nil
}

func validateDefinitionForReduce(def contract.WorkflowSpec, targets map[string]contract.TargetSpec) (map[string]contract.StepSpec, []string, error) {
	if err := contract.ValidateID(def.ID); err != nil {
		return nil, nil, err
	}
	stepMap := make(map[string]contract.StepSpec, len(def.Steps))
	stepIDs, stepTargets := make([]string, 0, len(def.Steps)), make([]string, 0, len(def.Steps))
	var afterFrom, afterTo []string
	for _, st := range def.Steps {
		if err := contract.ValidateID(st.ID); err != nil {
			return nil, nil, err
		}
		stepMap[st.ID] = st
		stepIDs, stepTargets = append(stepIDs, st.ID), append(stepTargets, st.Target)
		for _, dep := range st.After {
			afterFrom, afterTo = append(afterFrom, st.ID), append(afterTo, dep)
		}
	}
	validTargets := make([]string, 0, len(targets))
	for tid := range targets {
		validTargets = append(validTargets, tid)
	}
	res, err := rmpfari.TryValidateWorkflowDefDag(uint64(def.Version), def.DeadlineS, stepIDs, stepTargets, validTargets, afterFrom, afterTo)
	if err != nil {
		return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("validate workflow definition: %v", err))
	}
	if !res.Ok {
		return nil, nil, maintErrToContract(res)
	}
	slices.Sort(stepIDs)
	return stepMap, stepIDs, nil
}

func verifyPinnedDefinitionAndTargets(state contract.WorkflowState, def contract.WorkflowSpec, stepIDs []string, stepMap map[string]contract.StepSpec, targets map[string]contract.TargetSpec) error {
	defDig := ""
	if state.DefinitionDigest != "" {
		dig, err := contract.CanonicalDigest(def)
		if err != nil {
			return err
		}
		defDig = string(dig)
	}
	checks := make([]rmpfari.PinnedStepCheckIn, len(stepIDs))
	for i, sid := range stepIDs {
		m, ok := state.Members[sid]
		tgt := targets[stepMap[sid].Target]
		checks[i] = rmpfari.PinnedStepCheckIn{
			StepId: sid, MemberFound: ok, MemberTargetId: m.TargetID, TargetId: tgt.ID,
			MemberTargetVer: m.TargetVersion, TargetPipeline: tgt.Pipeline,
			MemberContentDig: string(m.TargetContentDigest), TargetContentDig: string(tgt.ContentDigest),
		}
	}
	res, err := rmpfari.TryVerifyPinnedDefAndTargets(def.ID, state.DefinitionID, uint64(def.Version), uint64(state.DefinitionVersion), state.DefinitionDigest != "", defDig, string(state.DefinitionDigest), checks)
	if err != nil {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, err.Error())
	}
	if !res.Ok {
		return maintErrToContract(res)
	}
	return nil
}

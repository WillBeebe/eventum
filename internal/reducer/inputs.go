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
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// VersionV1 identifies the frozen v1 reducer semantics for replay verification.
const VersionV1 = "eventum.reducer/v1"

// AuthorityPrincipal is the canonical internal principal for reducer events.
const AuthorityPrincipal = "eventum.authority"

// MaxScalarInputBytes caps forwarded scalar string values (docs/operations.md).
const MaxScalarInputBytes = 1024

// DefaultRetryDelaysS specifies the normative v1 transient retry backoff (1, 2, 4s).
var DefaultRetryDelaysS = []int64{1, 2, 4}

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
			if v == ".." || strings.Contains(v, "../") || strings.Contains(v, `..\`) || strings.HasSuffix(v, "/..") || strings.HasSuffix(v, `\..`) {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
					fmt.Sprintf("step %q input %q contains disallowed path traversal", step.ID, field))
			}
			for _, r := range v {
				if r < 0x20 || r == 0x7f {
					return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
						fmt.Sprintf("step %q input %q contains control character", step.ID, field))
				}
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
	if strings.TrimSpace(ref.Ref) == "" || len(ref.Ref) > 256 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact_ref.ref must be 1..256 chars")
	}
	if strings.HasPrefix(ref.Ref, "/") || strings.Contains(ref.Ref, `\`) || strings.Contains(ref.Ref, "..") {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact_ref.ref contains disallowed path traversal or host path")
	}
	for _, r := range ref.Ref {
		if r < 0x20 || r == 0x7f {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact_ref.ref contains control character")
		}
	}
	if err := contract.ValidateDigest(ref.Digest); err != nil {
		return err
	}
	if err := contract.ValidateID(ref.Audience); err != nil {
		return err
	}
	if expectedAudience == "" || ref.Audience != expectedAudience {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			fmt.Sprintf("artifact_ref audience %q != expected %q", ref.Audience, expectedAudience))
	}
	return nil
}

func validateDefinitionForReduce(def contract.WorkflowSpec, targets map[string]contract.TargetSpec) (map[string]contract.StepSpec, []string, error) {
	if err := contract.ValidateID(def.ID); err != nil {
		return nil, nil, err
	}
	if def.Version == 0 {
		return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "workflow version must be >= 1")
	}
	if def.DeadlineS <= 0 {
		return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration, "workflow deadline_s must be positive")
	}
	if len(def.Steps) == 0 {
		return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "workflow must define at least one step")
	}

	stepMap := make(map[string]contract.StepSpec, len(def.Steps))
	stepIDs := make([]string, 0, len(def.Steps))
	for _, st := range def.Steps {
		if err := contract.ValidateID(st.ID); err != nil {
			return nil, nil, err
		}
		if _, dup := stepMap[st.ID]; dup {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey, fmt.Sprintf("duplicate step id %q", st.ID))
		}
		if _, ok := targets[st.Target]; !ok {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("step %q references unknown target %q", st.ID, st.Target))
		}
		stepMap[st.ID] = st
		stepIDs = append(stepIDs, st.ID)
	}
	slices.Sort(stepIDs)

	// Verify acyclic 'after' edges.
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	visitState := make(map[string]int, len(stepIDs))
	var dfs func(string) error
	dfs = func(id string) error {
		visitState[id] = visiting
		after := slices.Clone(stepMap[id].After)
		slices.Sort(after)
		for _, dep := range after {
			if _, ok := stepMap[dep]; !ok {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("step %q references unknown after step %q", id, dep))
			}
			switch visitState[dep] {
			case visiting:
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonCycleDetected, fmt.Sprintf("step cycle detected at %q -> %q", id, dep))
			case unvisited:
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}
		visitState[id] = visited
		return nil
	}
	for _, id := range stepIDs {
		if visitState[id] == unvisited {
			if err := dfs(id); err != nil {
				return nil, nil, err
			}
		}
	}
	return stepMap, stepIDs, nil
}

func verifyPinnedDefinitionAndTargets(state contract.WorkflowState, def contract.WorkflowSpec, stepIDs []string, stepMap map[string]contract.StepSpec, targets map[string]contract.TargetSpec) error {
	if def.ID != state.DefinitionID || def.Version != state.DefinitionVersion {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("workflow definition %s@%d does not match pinned %s@%d",
				def.ID, def.Version, state.DefinitionID, state.DefinitionVersion))
	}
	if state.DefinitionDigest != "" {
		defDig, err := contract.CanonicalDigest(def)
		if err != nil {
			return err
		}
		if defDig != state.DefinitionDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("workflow definition_digest mismatch: got %s want %s", defDig, state.DefinitionDigest))
		}
	}
	for _, sid := range stepIDs {
		m, ok := state.Members[sid]
		if !ok {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("workflow step %q missing from pinned members", sid))
		}
		st := stepMap[sid]
		tgt := targets[st.Target]
		if m.TargetID != "" && tgt.ID != m.TargetID {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("step %q target_id %q mismatches pinned %q", sid, tgt.ID, m.TargetID))
		}
		if m.TargetVersion != "" && tgt.Pipeline != m.TargetVersion {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("step %q target pipeline %q mismatches pinned %q", sid, tgt.Pipeline, m.TargetVersion))
		}
		if tgt.ContentDigest != m.TargetContentDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("step %q target content_digest %q mismatches pinned %q", sid, tgt.ContentDigest, m.TargetContentDigest))
		}
	}
	return nil
}

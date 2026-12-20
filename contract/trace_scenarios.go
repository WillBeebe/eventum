package contract

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ScenarioAction enumerates deterministic scenario trace commands.
type ScenarioAction string

const (
	ActionPublish      ScenarioAction = "publish"
	ActionAccept       ScenarioAction = "accept"
	ActionReject       ScenarioAction = "reject"
	ActionFail         ScenarioAction = "fail"
	ActionCancel       ScenarioAction = "cancel"
	ActionRestart      ScenarioAction = "restart"
	ActionRevise       ScenarioAction = "revise"
	ActionRevoke       ScenarioAction = "revoke"
	ActionSweep        ScenarioAction = "sweep"
	ActionAdvance      ScenarioAction = "advance"
	ActionTriggerDaily ScenarioAction = "trigger_daily"
	ActionCrash        ScenarioAction = "crash"
)

// ScenarioSuite models eventum.scenarios/v1 (examples/scenarios.json).
type ScenarioSuite struct {
	Schema   string          `json:"schema"`
	Registry string          `json:"registry"`
	At       string          `json:"at"`
	Graph    string          `json:"graph"`
	Claims   []ScenarioClaim `json:"claims"`
	Cases    []ScenarioCase  `json:"cases"`
}

// ScenarioClaim defines one initial claim in a scenario fixture graph.
type ScenarioClaim struct {
	ID       string   `json:"id"`
	Revision uint64   `json:"revision"`
	Deps     []string `json:"deps"`
	TTLS     int64    `json:"ttl_s"`
}

// ScenarioCase defines one named deterministic test trace.
type ScenarioCase struct {
	ID    string         `json:"id"`
	Steps []ScenarioStep `json:"steps"`
}

// ScenarioStep defines one injected action and its observable assertions.
type ScenarioStep struct {
	Do      ScenarioAction `json:"do"`
	ID      string         `json:"id,omitempty"`
	Run     string         `json:"run,omitempty"`
	Claim   string         `json:"claim,omitempty"`
	Seconds int64          `json:"seconds,omitempty"`
	Crash   FaultPoint     `json:"crash,omitempty"`
	Expect  ScenarioExpect `json:"expect"`
}

// ScenarioExpect declares assertions for a ScenarioStep.
// Pointer slices (Stale, Quarantined) preserve the distinction between omitted
// (nil = unconstrained) and explicit empty array (&[]string{} = asserted empty).
type ScenarioExpect struct {
	Starts      []string          `json:"starts"`
	Stale       *[]string         `json:"stale,omitempty"`
	Quarantined *[]string         `json:"quarantined,omitempty"`
	Revisions   map[string]uint64 `json:"revisions,omitempty"`
	Workflow    WorkflowStatus    `json:"workflow,omitempty"`
	Outcome     string            `json:"outcome,omitempty"`
}

// DecodeScenarios strictly decodes and validates an eventum.scenarios/v1 file.
func DecodeScenarios(raw []byte) (ScenarioSuite, error) {
	var suite ScenarioSuite
	val, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), &suite)
	if err != nil {
		return ScenarioSuite{}, err
	}
	if err := validateScenariosJSONAST(val); err != nil {
		return ScenarioSuite{}, err
	}
	if err := ValidateScenarios(suite); err != nil {
		return ScenarioSuite{}, err
	}
	return suite, nil
}

func validateScenariosJSONAST(root jcsValue) error {
	for _, req := range []string{"schema", "registry", "at", "graph", "claims", "cases"} {
		if _, ok := findObjectMember(root, req); !ok {
			return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("scenarios missing required field %q", req))
		}
	}
	if claimsVal, ok := findObjectMember(root, "claims"); ok && claimsVal.Kind == jcsArray {
		for i, cVal := range claimsVal.Array {
			for _, req := range []string{"id", "revision", "deps", "ttl_s"} {
				if _, exists := findObjectMember(cVal, req); !exists {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("claims[%d] missing required field %q", i, req))
				}
			}
		}
	}
	if casesVal, ok := findObjectMember(root, "cases"); ok && casesVal.Kind == jcsArray {
		for i, cVal := range casesVal.Array {
			for _, req := range []string{"id", "steps"} {
				if _, exists := findObjectMember(cVal, req); !exists {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d] missing required field %q", i, req))
				}
			}
			stepsVal, ok := findObjectMember(cVal, "steps")
			if !ok || stepsVal.Kind != jcsArray {
				continue
			}
			for j, sVal := range stepsVal.Array {
				for _, req := range []string{"do", "expect"} {
					if _, exists := findObjectMember(sVal, req); !exists {
						return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d].steps[%d] missing required field %q", i, j, req))
					}
				}
				if err := requireIntMinIfPresent(sVal, "seconds", 1, ReasonInvalidDuration, fmt.Sprintf("cases[%d].steps[%d].seconds", i, j)); err != nil {
					return err
				}
				if fv, exists := findObjectMember(sVal, "crash"); exists && (fv.Kind != jcsString || fv.Str == "") {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d].steps[%d].crash must be non-empty when present", i, j))
				}
				expVal, ok := findObjectMember(sVal, "expect")
				if !ok || expVal.Kind != jcsObject {
					continue
				}
				if _, exists := findObjectMember(expVal, "starts"); !exists {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d].steps[%d].expect missing required field \"starts\"", i, j))
				}
				if fv, exists := findObjectMember(expVal, "workflow"); exists && (fv.Kind != jcsString || fv.Str == "") {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d].steps[%d].expect.workflow must be non-empty when present", i, j))
				}
				if fv, exists := findObjectMember(expVal, "outcome"); exists && (fv.Kind != jcsString || fv.Str == "") {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("cases[%d].steps[%d].expect.outcome must be non-empty when present", i, j))
				}
			}
		}
	}
	return nil
}

// ValidateScenarios checks structural and DAG invariants of a ScenarioSuite.
func ValidateScenarios(s ScenarioSuite) error {
	if s.Schema != SchemaScenariosV1 {
		return NewError(ErrKindInvalid, ReasonUnsupportedSchema, fmt.Sprintf("unsupported scenarios schema %q, want %q", s.Schema, SchemaScenariosV1))
	}
	if strings.TrimSpace(s.Registry) == "" || len(s.Registry) > 256 || strings.Contains(s.Registry, "..") {
		return NewError(ErrKindInvalid, ReasonInvalidScenario, "scenarios registry reference must be 1..256 chars and relative")
	}
	if _, err := ParseUTC(s.At); err != nil {
		return err
	}
	if err := ValidateID(s.Graph); err != nil {
		return err
	}
	if s.Claims == nil {
		return NewError(ErrKindInvalid, ReasonInvalidScenario, "scenarios claims list is required")
	}
	claimMap := make(map[string]ScenarioClaim, len(s.Claims))
	deps := make(map[string][]string, len(s.Claims))
	for _, c := range s.Claims {
		if err := ValidateID(c.ID); err != nil {
			return err
		}
		if _, dup := claimMap[c.ID]; dup {
			return NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate scenario claim %q", c.ID))
		}
		if c.Revision == 0 {
			return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("claim %q revision must be >= 1", c.ID))
		}
		if c.Deps == nil {
			return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("claim %q deps list is required", c.ID))
		}
		if c.TTLS <= 0 {
			return NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("claim %q ttl_s must be positive", c.ID))
		}
		claimMap[c.ID] = c
		deps[c.ID] = c.Deps
	}
	for _, c := range s.Claims {
		seenDep := make(map[string]struct{}, len(c.Deps))
		for _, d := range c.Deps {
			if _, dup := seenDep[d]; dup {
				return NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("claim %q duplicate dep %q", c.ID, d))
			}
			seenDep[d] = struct{}{}
			if _, ok := claimMap[d]; !ok {
				return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("claim %q references unknown dep %q", c.ID, d))
			}
		}
	}
	if err := detectDAGCycle(deps); err != nil {
		return err
	}

	if len(s.Cases) == 0 {
		return NewError(ErrKindInvalid, ReasonInvalidScenario, "scenarios must contain at least one case")
	}
	seenCases := make(map[string]struct{}, len(s.Cases))
	for _, tc := range s.Cases {
		if err := ValidateID(tc.ID); err != nil {
			return err
		}
		if _, dup := seenCases[tc.ID]; dup {
			return NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate scenario case %q", tc.ID))
		}
		seenCases[tc.ID] = struct{}{}
		if len(tc.Steps) == 0 {
			return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q must contain at least one step", tc.ID))
		}
		handles := make(map[string]struct{})
		handleCounts := make(map[string]int)
		for idx, st := range tc.Steps {
			switch st.Do {
			case ActionPublish:
				if err := ValidateID(st.ID); err != nil {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d publish requires valid id", tc.ID, idx))
				}
			case ActionAccept, ActionReject, ActionFail, ActionCancel:
				if err := validateFixtureHandle(st.Run); err != nil {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d %s requires valid run handle", tc.ID, idx, st.Do))
				}
				if _, ok := handles[st.Run]; !ok {
					return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("case %q step %d references unstarted handle %q", tc.ID, idx, st.Run))
				}
			case ActionRevise, ActionRevoke:
				if _, ok := claimMap[st.Claim]; !ok {
					return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("case %q step %d references unknown claim %q", tc.ID, idx, st.Claim))
				}
			case ActionAdvance:
				if st.Seconds <= 0 {
					return NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("case %q step %d advance requires seconds > 0", tc.ID, idx))
				}
			case ActionRestart, ActionSweep, ActionTriggerDaily, ActionCrash:
				// Valid without extra required params.
			default:
				return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d unknown action %q", tc.ID, idx, st.Do))
			}
			if st.Crash != "" {
				if err := ValidateID(string(st.Crash)); err != nil {
					return err
				}
			}

			if st.Expect.Starts == nil {
				return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d expect.starts is required", tc.ID, idx))
			}
			if !slices.IsSorted(st.Expect.Starts) {
				return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d expect.starts must be sorted", tc.ID, idx))
			}
			for _, target := range st.Expect.Starts {
				if err := ValidateID(target); err != nil {
					return err
				}
				handleCounts[target]++
				handles[fmt.Sprintf("%s:%d", target, handleCounts[target])] = struct{}{}
			}
			if st.Expect.Stale != nil {
				if err := validateSortedUniqueClaimSet(*st.Expect.Stale, claimMap, fmt.Sprintf("case %q step %d expect.stale", tc.ID, idx)); err != nil {
					return err
				}
			}
			if st.Expect.Quarantined != nil {
				if err := validateSortedUniqueClaimSet(*st.Expect.Quarantined, claimMap, fmt.Sprintf("case %q step %d expect.quarantined", tc.ID, idx)); err != nil {
					return err
				}
			}
			for cid, rev := range st.Expect.Revisions {
				if _, ok := claimMap[cid]; !ok {
					return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("case %q step %d expect.revisions unknown claim %q", tc.ID, idx, cid))
				}
				if rev == 0 {
					return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d expect.revisions[%q] must be >= 1", tc.ID, idx, cid))
				}
			}
			if st.Expect.Workflow != "" && !st.Expect.Workflow.Valid() {
				return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("case %q step %d invalid expect.workflow %q", tc.ID, idx, st.Expect.Workflow))
			}
			if st.Expect.Outcome != "" {
				if err := ValidateID(st.Expect.Outcome); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateSortedUniqueClaimSet(ids []string, claims map[string]ScenarioClaim, label string) error {
	for i, cid := range ids {
		if _, ok := claims[cid]; !ok {
			return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("%s unknown claim %q", label, cid))
		}
		if i > 0 {
			if ids[i-1] == cid {
				return NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("%s contains duplicate claim %q", label, cid))
			}
			if ids[i-1] > cid {
				return NewError(ErrKindInvalid, ReasonInvalidScenario, fmt.Sprintf("%s must be strictly sorted", label))
			}
		}
	}
	return nil
}

// ValidateScenariosWithRegistry validates cross-references between s and r.
func ValidateScenariosWithRegistry(s ScenarioSuite, r Registry) error {
	if err := ValidateScenarios(s); err != nil {
		return err
	}
	norm, err := NormalizeRegistry(r)
	if err != nil {
		return err
	}
	targets := make(map[string]struct{}, len(norm.Registry.Targets))
	for _, t := range norm.Registry.Targets {
		targets[t.ID] = struct{}{}
	}
	graphs := make(map[string]struct{}, len(norm.Registry.Graphs))
	for _, g := range norm.Registry.Graphs {
		graphs[g.ID] = struct{}{}
	}
	claims := make(map[string]struct{}, len(s.Claims))
	for _, c := range s.Claims {
		claims[c.ID] = struct{}{}
	}
	if _, ok := graphs[s.Graph]; !ok {
		return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("scenario graph %q not registered", s.Graph))
	}
	for _, wf := range norm.Registry.Workflows {
		for _, st := range wf.Steps {
			if st.RequiresFresh != nil && st.RequiresFresh.Graph == s.Graph {
				for _, cid := range st.RequiresFresh.Claims {
					if _, ok := claims[cid]; !ok {
						return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("workflow %q guard claim %q missing from scenarios", wf.ID, cid))
					}
				}
			}
		}
	}
	for _, m := range norm.Registry.Maintenance {
		if m.Graph == s.Graph {
			if _, ok := claims[m.Claim]; !ok {
				return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("maintenance claim %q missing from scenarios", m.Claim))
			}
		}
	}
	for _, tc := range s.Cases {
		for idx, st := range tc.Steps {
			for _, target := range st.Expect.Starts {
				if _, ok := targets[target]; !ok {
					return NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("case %q step %d references unknown target %q", tc.ID, idx, target))
				}
			}
		}
	}
	return nil
}

func validateFixtureHandle(h string) error {
	parts := strings.Split(h, ":")
	if len(parts) != 2 {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("fixture handle %q must match target:ordinal", h))
	}
	if err := ValidateID(parts[0]); err != nil {
		return err
	}
	ord, err := strconv.Atoi(parts[1])
	if err != nil || ord < 1 {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("fixture handle %q ordinal must be positive integer", h))
	}
	return nil
}

// TraceKind categorizes entries in an eventum.trace/v1 conformance trace.
type TraceKind string

const (
	TraceIngress      TraceKind = "ingress"
	TraceDelivery     TraceKind = "delivery"
	TraceDecision     TraceKind = "decision"
	TraceTimer        TraceKind = "timer"
	TraceStart        TraceKind = "start"
	TraceObservation  TraceKind = "observation"
	TraceVerification TraceKind = "verification"
	TraceApply        TraceKind = "apply"
	TraceGuard        TraceKind = "guard"
	TraceCrash        TraceKind = "crash"
	TraceRecovery     TraceKind = "recovery"
	TraceAudit        TraceKind = "audit"
)

// Valid reports whether k is one of the defined TraceKind values.
func (k TraceKind) Valid() bool {
	switch k {
	case TraceIngress, TraceDelivery, TraceDecision, TraceTimer, TraceStart,
		TraceObservation, TraceVerification, TraceApply, TraceGuard,
		TraceCrash, TraceRecovery, TraceAudit:
		return true
	default:
		return false
	}
}

// TraceRecord is one structured observable event in a conformance or replay trace.
type TraceRecord struct {
	Seq         uint64     `json:"seq"`
	StepIndex   int        `json:"step_index,omitempty"`
	At          string     `json:"at"`
	Kind        TraceKind  `json:"kind"`
	Namespace   string     `json:"namespace,omitempty"`
	RunKey      Key        `json:"run_key,omitempty"`
	EffectKey   Key        `json:"effect_key,omitempty"`
	RepairKey   Key        `json:"repair_key,omitempty"`
	Target      string     `json:"target,omitempty"`
	Handle      Handle     `json:"handle,omitempty"`
	Attempt     int        `json:"attempt,omitempty"`
	Outcome     string     `json:"outcome,omitempty"`
	Reason      ReasonCode `json:"reason,omitempty"`
	InputPins   Digest     `json:"input_pins,omitempty"`
	ReceiptRef  string     `json:"receipt_ref,omitempty"`
	StateDigest Digest     `json:"state_digest,omitempty"`
}

// TraceDocument models eventum.trace/v1 for simulation, replay, and crash diffing.
type TraceDocument struct {
	Schema           string        `json:"schema"`
	CaseID           string        `json:"case_id,omitempty"`
	Seed             int64         `json:"seed,omitempty"`
	RegistryDigest   Digest        `json:"registry_digest"`
	Records          []TraceRecord `json:"records"`
	FinalStateDigest Digest        `json:"final_state_digest"`
}

// DecodeTrace strictly decodes and validates an eventum.trace/v1 document.
func DecodeTrace(raw []byte) (TraceDocument, error) {
	var doc TraceDocument
	val, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), &doc)
	if err != nil {
		return TraceDocument{}, err
	}
	if err := validateTraceJSONAST(val); err != nil {
		return TraceDocument{}, err
	}
	if err := ValidateTrace(doc); err != nil {
		return TraceDocument{}, err
	}
	return doc, nil
}

func validateTraceJSONAST(root jcsValue) error {
	for _, req := range []string{"schema", "registry_digest", "records", "final_state_digest"} {
		if _, ok := findObjectMember(root, req); !ok {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("trace missing required field %q", req))
		}
	}
	if fv, exists := findObjectMember(root, "case_id"); exists && (fv.Kind != jcsString || fv.Str == "") {
		return NewError(ErrKindInvalid, ReasonInvalidID, "trace case_id must be non-empty when present")
	}
	if recsVal, ok := findObjectMember(root, "records"); ok && recsVal.Kind == jcsArray {
		for i, rVal := range recsVal.Array {
			for _, req := range []string{"seq", "at", "kind"} {
				if _, exists := findObjectMember(rVal, req); !exists {
					return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("trace records[%d] missing required field %q", i, req))
				}
			}
			if err := requireIntMinIfPresent(rVal, "seq", 0, ReasonInvalidJSON, fmt.Sprintf("records[%d].seq", i)); err != nil {
				return err
			}
			if err := requireIntMinIfPresent(rVal, "step_index", 0, ReasonInvalidJSON, fmt.Sprintf("records[%d].step_index", i)); err != nil {
				return err
			}
			if err := requireIntMinIfPresent(rVal, "attempt", 0, ReasonInvalidJSON, fmt.Sprintf("records[%d].attempt", i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateTrace enforces every field-level invariant of schemas/trace.v1.schema.json.
func ValidateTrace(doc TraceDocument) error {
	if doc.Schema != SchemaTraceV1 {
		return NewError(ErrKindInvalid, ReasonUnsupportedSchema, fmt.Sprintf("unsupported trace schema %q, want %q", doc.Schema, SchemaTraceV1))
	}
	if doc.CaseID != "" {
		if err := ValidateID(doc.CaseID); err != nil {
			return err
		}
	}
	if err := ValidateDigest(doc.RegistryDigest); err != nil {
		return err
	}
	if err := ValidateDigest(doc.FinalStateDigest); err != nil {
		return err
	}
	if doc.Records == nil {
		return NewError(ErrKindInvalid, ReasonInvalidJSON, "trace records list is required")
	}
	for i, rec := range doc.Records {
		if !rec.Kind.Valid() {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("trace record %d has invalid kind %q", i, rec.Kind))
		}
		if _, err := ParseUTC(rec.At); err != nil {
			return WrapError(ErrKindInvalid, ReasonInvalidTimestamp, fmt.Sprintf("trace record %d invalid timestamp", i), err)
		}
		if rec.StepIndex < 0 {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("trace record %d step_index must be >= 0", i))
		}
		if rec.Attempt < 0 {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("trace record %d attempt must be >= 0", i))
		}
		if rec.Namespace != "" {
			if err := ValidateID(rec.Namespace); err != nil {
				return err
			}
		}
		if rec.RunKey != "" {
			if err := ValidateKey(rec.RunKey); err != nil {
				return err
			}
		}
		if rec.EffectKey != "" {
			if err := ValidateKey(rec.EffectKey); err != nil {
				return err
			}
		}
		if rec.RepairKey != "" {
			if err := ValidateKey(rec.RepairKey); err != nil {
				return err
			}
		}
		if rec.Target != "" {
			if err := ValidateID(rec.Target); err != nil {
				return err
			}
		}
		if rec.Handle != "" {
			if err := ValidateHandle(rec.Handle); err != nil {
				return err
			}
		}
		if rec.Outcome != "" {
			if err := ValidateID(rec.Outcome); err != nil {
				return err
			}
		}
		if rec.Reason != "" {
			if err := ValidateID(string(rec.Reason)); err != nil {
				return err
			}
		}
		if rec.InputPins != "" {
			if err := ValidateDigest(rec.InputPins); err != nil {
				return err
			}
		}
		if rec.ReceiptRef != "" {
			if err := validateBoundedRef(rec.ReceiptRef, "receipt_ref"); err != nil {
				return err
			}
		}
		if rec.StateDigest != "" {
			if err := ValidateDigest(rec.StateDigest); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeFederationFrame strictly decodes an opt-in M4 eventum.federation/v1 frame.
func DecodeFederationFrame(raw []byte) (FederationFrame, error) {
	var f FederationFrame
	val, err := decodeStrictJSON(raw, DefaultEventJSONOptions(), &f)
	if err != nil {
		return FederationFrame{}, err
	}
	if err := validateFederationJSONAST(val); err != nil {
		return FederationFrame{}, err
	}
	if payloadVal, ok := findObjectMember(val, "payload"); ok && payloadVal.Kind == jcsObject {
		f.Payload = toNativeValue(payloadVal).(map[string]any)
	}
	if err := ValidateFederationFrame(f); err != nil {
		return FederationFrame{}, err
	}
	return f, nil
}

func validateFederationJSONAST(root jcsValue) error {
	for _, req := range []string{
		"schema", "frame_kind", "origin_authority", "destination_peer",
		"namespace", "source", "seq", "key", "hop_budget",
		"policy_digest", "expires_at", "epoch", "audience",
	} {
		if _, ok := findObjectMember(root, req); !ok {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("federation frame missing required field %q", req))
		}
	}
	if fv, exists := findObjectMember(root, "parent_key"); exists && (fv.Kind != jcsString || fv.Str == "") {
		return NewError(ErrKindInvalid, ReasonInvalidID, "federation parent_key must be non-empty when present")
	}
	return nil
}

// ValidateFederationFrame checks structural invariants of an M4 peer frame.
func ValidateFederationFrame(f FederationFrame) error {
	if f.Schema != SchemaFederationV1 {
		return NewError(ErrKindInvalid, ReasonUnsupportedSchema, fmt.Sprintf("unsupported federation schema %q, want %q", f.Schema, SchemaFederationV1))
	}
	switch f.FrameKind {
	case "dispatch", "event", "ack", "receipt":
	default:
		return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("invalid federation frame_kind %q", f.FrameKind))
	}
	for _, id := range []string{f.OriginAuthority, f.DestinationPeer, f.Namespace, f.Source, f.Audience} {
		if err := ValidateID(id); err != nil {
			return err
		}
	}
	if f.Seq == 0 || f.Epoch == 0 {
		return NewError(ErrKindInvalid, ReasonInvalidID, "federation seq and epoch must be >= 1")
	}
	if err := ValidateKey(f.Key); err != nil {
		return err
	}
	if f.ParentKey != "" {
		if err := ValidateKey(f.ParentKey); err != nil {
			return err
		}
	}
	if f.HopBudget < 0 || f.HopBudget > DefaultMaxDepth {
		return NewError(ErrKindInvalid, ReasonHopBudgetExceeded, fmt.Sprintf("hop_budget %d outside [0, %d]", f.HopBudget, DefaultMaxDepth))
	}
	if err := ValidateDigest(f.PolicyDigest); err != nil {
		return err
	}
	if _, err := ParseUTC(f.ExpiresAt); err != nil {
		return err
	}
	for name, ref := range f.ArtifactRefs {
		if err := ValidateID(name); err != nil {
			return err
		}
		if err := validateBoundedRef(ref.Ref, "artifact ref"); err != nil {
			return err
		}
		if err := ValidateDigest(ref.Digest); err != nil {
			return err
		}
		if err := ValidateID(ref.Audience); err != nil {
			return err
		}
	}
	return nil
}

func validateBoundedRef(ref, label string) error {
	if len(ref) == 0 || len(ref) > 256 {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("%s length %d outside [1, 256]", label, len(ref)))
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("%s contains control character", label))
		}
	}
	return nil
}

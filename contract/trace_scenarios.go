package contract

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract/internal/fariscenarios"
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
	if _, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), "scenarios", &suite); err != nil {
		return ScenarioSuite{}, err
	}
	if err := ValidateScenarios(suite); err != nil {
		return ScenarioSuite{}, err
	}
	return suite, nil
}

// ValidateScenarios checks structural and DAG invariants of a ScenarioSuite.
func ValidateScenarios(s ScenarioSuite) error {
	inp, err := toFariScenarioInput(s)
	if err != nil {
		return err
	}
	res, err := fariscenarios.TryValidateScenarios(inp)
	if err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidScenario, "scenario validation failed", err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
	}
	return nil
}

func toFariScenarioInput(s ScenarioSuite) (fariscenarios.ScenarioSuiteInput, error) {
	if len(s.Claims) > 256 {
		return fariscenarios.ScenarioSuiteInput{}, NewError(ErrKindInvalid, ReasonInvalidScenario, "scenario claims exceed max 256")
	}
	if len(s.Cases) > 128 {
		return fariscenarios.ScenarioSuiteInput{}, NewError(ErrKindInvalid, ReasonInvalidScenario, "scenario cases exceed max 128")
	}
	claims := make([]fariscenarios.ScenarioClaimInput, len(s.Claims))
	for i, c := range s.Claims {
		if len(c.Deps) > 128 {
			return fariscenarios.ScenarioSuiteInput{}, NewError(ErrKindInvalid, ReasonInvalidScenario, "claim deps exceed max 128")
		}
		deps := slices.Clone(c.Deps)
		if deps == nil {
			deps = []string{}
		}
		claims[i] = fariscenarios.ScenarioClaimInput{
			Id:       c.ID,
			Revision: c.Revision,
			HasDeps:  c.Deps != nil,
			Deps:     deps,
			TtlS:     c.TTLS,
		}
	}
	cases := make([]fariscenarios.ScenarioCaseInput, len(s.Cases))
	for i, tc := range s.Cases {
		if len(tc.Steps) > 256 {
			return fariscenarios.ScenarioSuiteInput{}, NewError(ErrKindInvalid, ReasonInvalidScenario, "case steps exceed max 256")
		}
		steps := make([]fariscenarios.ScenarioStepInput, len(tc.Steps))
		for j, st := range tc.Steps {
			var stale, quar []string
			if st.Expect.Stale != nil {
				stale = slices.Clone(*st.Expect.Stale)
			}
			if st.Expect.Quarantined != nil {
				quar = slices.Clone(*st.Expect.Quarantined)
			}
			starts := slices.Clone(st.Expect.Starts)
			if starts == nil {
				starts = []string{}
			}
			revs := make([]fariscenarios.RevisionPairInput, 0, len(st.Expect.Revisions))
			for cid, rev := range st.Expect.Revisions {
				revs = append(revs, fariscenarios.RevisionPairInput{ClaimId: cid, Revision: rev})
			}
			slices.SortFunc(revs, func(a, b fariscenarios.RevisionPairInput) int {
				return strings.Compare(a.ClaimId, b.ClaimId)
			})
			steps[j] = fariscenarios.ScenarioStepInput{
				Action:         string(st.Do),
				Id:             st.ID,
				Run:            st.Run,
				Claim:          st.Claim,
				Seconds:        st.Seconds,
				Crash:          string(st.Crash),
				HasStarts:      st.Expect.Starts != nil,
				Starts:         starts,
				HasStale:       st.Expect.Stale != nil,
				Stale:          stale,
				HasQuarantined: st.Expect.Quarantined != nil,
				Quarantined:    quar,
				Revisions:      revs,
				Workflow:       string(st.Expect.Workflow),
				Outcome:        st.Expect.Outcome,
			}
		}
		cases[i] = fariscenarios.ScenarioCaseInput{Id: tc.ID, Steps: steps}
	}
	return fariscenarios.ScenarioSuiteInput{
		Schema:    s.Schema,
		Registry:  s.Registry,
		At:        s.At,
		Graph:     s.Graph,
		HasClaims: s.Claims != nil,
		Claims:    claims,
		Cases:     cases,
	}, nil
}

// ValidateScenariosWithRegistry validates cross-references between s and r.
func ValidateScenariosWithRegistry(s ScenarioSuite, r Registry) error {
	inp, err := toFariScenarioInput(s)
	if err != nil {
		return err
	}
	norm, err := NormalizeRegistry(r)
	if err != nil {
		return err
	}
	tids := make([]string, len(norm.Registry.Targets))
	for i, t := range norm.Registry.Targets {
		tids[i] = t.ID
	}
	gids := make([]string, len(norm.Registry.Graphs))
	for i, g := range norm.Registry.Graphs {
		gids[i] = g.ID
	}
	var guardClaims, maintClaims []string
	for _, wf := range norm.Registry.Workflows {
		for _, st := range wf.Steps {
			if st.RequiresFresh != nil && st.RequiresFresh.Graph == s.Graph {
				guardClaims = append(guardClaims, st.RequiresFresh.Claims...)
			}
		}
	}
	for _, m := range norm.Registry.Maintenance {
		if m.Graph == s.Graph {
			maintClaims = append(maintClaims, m.Claim)
		}
	}
	res, err := fariscenarios.TryValidateScenariosCrossRefs(inp, fariscenarios.RegistryCrossRefInput{
		TargetIds:           tids,
		GraphIds:            gids,
		RequiredGuardClaims: guardClaims,
		RequiredMaintClaims: maintClaims,
	})
	if err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidScenario, "scenario cross-reference validation failed", err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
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
	s := string(k)
	if !utf8.ValidString(s) || len(s) > 64 {
		return false
	}
	ok, err := fariscenarios.TryTraceKindValid(s)
	return err == nil && ok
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
	if _, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), "trace", &doc); err != nil {
		return TraceDocument{}, err
	}
	if err := ValidateTrace(doc); err != nil {
		return TraceDocument{}, err
	}
	return doc, nil
}

// ValidateTrace enforces every field-level invariant of schemas/trace.v1.schema.json.
func ValidateTrace(doc TraceDocument) error {
	if len(doc.Records) > 2048 {
		return NewError(ErrKindInvalid, ReasonInvalidJSON, "trace records exceed max 2048")
	}
	recs := make([]fariscenarios.TraceRecordInput, len(doc.Records))
	for i, r := range doc.Records {
		recs[i] = fariscenarios.TraceRecordInput{
			Seq:         r.Seq,
			StepIndex:   int64(r.StepIndex),
			At:          r.At,
			Kind:        string(r.Kind),
			Namespace:   r.Namespace,
			RunKey:      string(r.RunKey),
			EffectKey:   string(r.EffectKey),
			RepairKey:   string(r.RepairKey),
			Target:      r.Target,
			Handle:      string(r.Handle),
			Attempt:     int64(r.Attempt),
			Outcome:     r.Outcome,
			Reason:      string(r.Reason),
			InputPins:   string(r.InputPins),
			ReceiptRef:  r.ReceiptRef,
			StateDigest: string(r.StateDigest),
		}
	}
	res, err := fariscenarios.TryValidateTraceDoc(fariscenarios.TraceDocInput{
		Schema:           doc.Schema,
		CaseId:           doc.CaseID,
		RegistryDigest:   string(doc.RegistryDigest),
		HasRecords:       doc.Records != nil,
		Records:          recs,
		FinalStateDigest: string(doc.FinalStateDigest),
	})
	if err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidJSON, "trace validation failed", err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
	}
	return nil
}

// DecodeFederationFrame strictly decodes an opt-in M4 eventum.federation/v1 frame.
func DecodeFederationFrame(raw []byte) (FederationFrame, error) {
	var f FederationFrame
	root, err := decodeStrictJSON(raw, DefaultEventJSONOptions(), "federation", &f)
	if err != nil {
		return FederationFrame{}, err
	}
	if payloadVal, ok := root["payload"]; ok {
		if pm, isMap := payloadVal.(map[string]any); isMap {
			f.Payload = pm
		}
	}
	if err := ValidateFederationFrame(f); err != nil {
		return FederationFrame{}, err
	}
	return f, nil
}

// ValidateFederationFrame checks structural invariants of an M4 peer frame.
func ValidateFederationFrame(f FederationFrame) error {
	if len(f.ArtifactRefs) > 128 {
		return NewError(ErrKindInvalid, ReasonInvalidJSON, "federation artifact_refs exceed max 128")
	}
	refs := make([]fariscenarios.ArtifactRefInput, 0, len(f.ArtifactRefs))
	for name, ref := range f.ArtifactRefs {
		refs = append(refs, fariscenarios.ArtifactRefInput{
			Name:     name,
			Ref:      ref.Ref,
			Digest:   string(ref.Digest),
			Audience: ref.Audience,
		})
	}
	slices.SortFunc(refs, func(a, b fariscenarios.ArtifactRefInput) int {
		return strings.Compare(a.Name, b.Name)
	})
	res, err := fariscenarios.TryValidateFederationFrame(fariscenarios.FederationFrameInput{
		Schema:          f.Schema,
		FrameKind:       f.FrameKind,
		OriginAuthority: f.OriginAuthority,
		DestinationPeer: f.DestinationPeer,
		Namespace:       f.Namespace,
		Source:          f.Source,
		Seq:             f.Seq,
		Key:             string(f.Key),
		ParentKey:       string(f.ParentKey),
		HopBudget:       int64(f.HopBudget),
		PolicyDigest:    string(f.PolicyDigest),
		ExpiresAt:       f.ExpiresAt,
		Epoch:           f.Epoch,
		Audience:        f.Audience,
		ArtifactRefs:    refs,
	})
	if err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidJSON, "federation frame validation failed", err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
	}
	return nil
}

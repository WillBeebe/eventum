package testkit

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/WillBeebe/eventum/contract"
)

// ScenarioActionInput carries ONLY the injected action fields of a scenario step.
// By construction it excludes ScenarioStep.Expect so no SystemUnderTest can ever
// read expected assertions as simulated output (IMPLEMENTATION.md).
type ScenarioActionInput struct {
	CaseID    string
	StepIndex int
	Do        contract.ScenarioAction
	ID        string
	Run       contract.Handle
	Claim     string
	Seconds   int64
	Crash     contract.FaultPoint
}

// ActualStepOutcome captures independently observed runtime state after a step
// drains to quiescence.
type ActualStepOutcome struct {
	Starts      []string
	Stale       []string
	Quarantined []string
	Revisions   map[string]uint64
	Workflow    contract.WorkflowStatus
	Outcome     string
}

// ScenarioHarness is the narrow driver interface implemented by Eventum runtimes
// (E08, E14, E16) to execute eventum.scenarios/v1 traces without access to Expect.
type ScenarioHarness interface {
	Reset(ctx context.Context, reg contract.Registry, suite contract.ScenarioSuite, caseID string) error
	ExecuteStep(ctx context.Context, action ScenarioActionInput) (ActualStepOutcome, error)
}

// StepMismatch describes one failed assertion between ScenarioExpect and
// ActualStepOutcome.
type StepMismatch struct {
	CaseID    string
	StepIndex int
	Action    contract.ScenarioAction
	Field     string
	Want      string
	Got       string
}

func (m StepMismatch) String() string {
	return fmt.Sprintf("case=%s step=%d (%s) field=%s: want %s, got %s",
		m.CaseID, m.StepIndex, m.Action, m.Field, m.Want, m.Got)
}

// CaseRunResult holds the step-by-step actual outcomes and mismatches for one
// scenario case.
type CaseRunResult struct {
	CaseID     string
	Steps      []ActualStepOutcome
	Mismatches []StepMismatch
}

// Passed reports whether the case completed with zero assertion mismatches.
func (r CaseRunResult) Passed() bool {
	return len(r.Mismatches) == 0
}

// ScenarioRunner executes scenario suites against a ScenarioHarness and checks
// each step independently using MatchStep.
type ScenarioRunner struct{}

// RunCase runs a single ScenarioCase from suite against harness.
func (ScenarioRunner) RunCase(ctx context.Context, reg contract.Registry, suite contract.ScenarioSuite, tc contract.ScenarioCase, harness ScenarioHarness) (CaseRunResult, error) {
	if harness == nil {
		return CaseRunResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidScenario, "scenario harness must not be nil")
	}
	if err := harness.Reset(ctx, reg, suite, tc.ID); err != nil {
		return CaseRunResult{CaseID: tc.ID}, err
	}
	res := CaseRunResult{
		CaseID: tc.ID,
		Steps:  make([]ActualStepOutcome, 0, len(tc.Steps)),
	}
	for idx, st := range tc.Steps {
		action := ScenarioActionInput{
			CaseID:    tc.ID,
			StepIndex: idx,
			Do:        st.Do,
			ID:        st.ID,
			Run:       contract.Handle(st.Run),
			Claim:     st.Claim,
			Seconds:   st.Seconds,
			Crash:     st.Crash,
		}
		actual, err := harness.ExecuteStep(ctx, action)
		if err != nil {
			return res, fmt.Errorf("case %s step %d (%s): %w", tc.ID, idx, st.Do, err)
		}
		res.Steps = append(res.Steps, actual)
		mismatches := MatchStep(tc.ID, idx, st.Do, st.Expect, actual)
		res.Mismatches = append(res.Mismatches, mismatches...)
	}
	return res, nil
}

// RunSuite runs every case in suite in order and returns one CaseRunResult per case.
func (r ScenarioRunner) RunSuite(ctx context.Context, reg contract.Registry, suite contract.ScenarioSuite, harness ScenarioHarness) ([]CaseRunResult, error) {
	if err := contract.ValidateScenariosWithRegistry(suite, reg); err != nil {
		return nil, err
	}
	out := make([]CaseRunResult, 0, len(suite.Cases))
	for _, tc := range suite.Cases {
		res, err := r.RunCase(ctx, reg, suite, tc, harness)
		if err != nil {
			return out, err
		}
		out = append(out, res)
	}
	return out, nil
}

// MatchStep compares actual runtime observations against expect following
// docs/conformance.md semantics:
//   - Starts: exact sorted multiset equality (catches unexpected duplicates).
//   - Stale: when non-nil, exact sorted set equality (including explicit empty []).
//   - Quarantined: when non-nil, exact sorted set equality.
//   - Revisions: partial mapping check on every specified claim ID.
//   - Workflow / Outcome: exact match when non-empty.
func MatchStep(caseID string, stepIdx int, action contract.ScenarioAction, expect contract.ScenarioExpect, actual ActualStepOutcome) []StepMismatch {
	var mismatches []StepMismatch

	gotStarts := slices.Clone(actual.Starts)
	if gotStarts == nil {
		gotStarts = []string{}
	}
	slices.Sort(gotStarts)
	wantStarts := expect.Starts
	if wantStarts == nil {
		wantStarts = []string{}
	}
	if !slices.Equal(wantStarts, gotStarts) {
		mismatches = append(mismatches, StepMismatch{
			CaseID:    caseID,
			StepIndex: stepIdx,
			Action:    action,
			Field:     "starts",
			Want:      fmt.Sprintf("%v", wantStarts),
			Got:       fmt.Sprintf("%v", gotStarts),
		})
	}

	if expect.Stale != nil {
		gotStale := slices.Clone(actual.Stale)
		if gotStale == nil {
			gotStale = []string{}
		}
		slices.Sort(gotStale)
		if !slices.Equal(*expect.Stale, gotStale) {
			mismatches = append(mismatches, StepMismatch{
				CaseID:    caseID,
				StepIndex: stepIdx,
				Action:    action,
				Field:     "stale",
				Want:      fmt.Sprintf("%v", *expect.Stale),
				Got:       fmt.Sprintf("%v", gotStale),
			})
		}
	}

	if expect.Quarantined != nil {
		gotQ := slices.Clone(actual.Quarantined)
		if gotQ == nil {
			gotQ = []string{}
		}
		slices.Sort(gotQ)
		if !slices.Equal(*expect.Quarantined, gotQ) {
			mismatches = append(mismatches, StepMismatch{
				CaseID:    caseID,
				StepIndex: stepIdx,
				Action:    action,
				Field:     "quarantined",
				Want:      fmt.Sprintf("%v", *expect.Quarantined),
				Got:       fmt.Sprintf("%v", gotQ),
			})
		}
	}

	if len(expect.Revisions) > 0 {
		keys := make([]string, 0, len(expect.Revisions))
		for k := range expect.Revisions {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, cid := range keys {
			wantRev := expect.Revisions[cid]
			gotRev, ok := actual.Revisions[cid]
			if !ok || gotRev != wantRev {
				gotStr := "<missing>"
				if ok {
					gotStr = fmt.Sprintf("%d", gotRev)
				}
				mismatches = append(mismatches, StepMismatch{
					CaseID:    caseID,
					StepIndex: stepIdx,
					Action:    action,
					Field:     "revisions." + cid,
					Want:      fmt.Sprintf("%d", wantRev),
					Got:       gotStr,
				})
			}
		}
	}

	if expect.Workflow != "" && actual.Workflow != expect.Workflow {
		mismatches = append(mismatches, StepMismatch{
			CaseID:    caseID,
			StepIndex: stepIdx,
			Action:    action,
			Field:     "workflow",
			Want:      string(expect.Workflow),
			Got:       string(actual.Workflow),
		})
	}

	if expect.Outcome != "" && actual.Outcome != expect.Outcome {
		mismatches = append(mismatches, StepMismatch{
			CaseID:    caseID,
			StepIndex: stepIdx,
			Action:    action,
			Field:     "outcome",
			Want:      expect.Outcome,
			Got:       actual.Outcome,
		})
	}

	return mismatches
}

// TraceMismatch describes one divergence between an expected and actual
// eventum.trace/v1 document (C03 replay equivalence, C02 crash prefix replay).
type TraceMismatch struct {
	RecordIndex int // -1 for document-level header/digest mismatch
	Field       string
	Want        string
	Got         string
}

func (m TraceMismatch) String() string {
	if m.RecordIndex < 0 {
		return fmt.Sprintf("trace field=%s: want %s, got %s", m.Field, m.Want, m.Got)
	}
	return fmt.Sprintf("trace record[%d] field=%s: want %s, got %s", m.RecordIndex, m.Field, m.Want, m.Got)
}

// MatchTrace compares two TraceDocuments for deterministic equivalence across
// registry digest, final state digest, and every ordered trace record.
func MatchTrace(want, got contract.TraceDocument) []TraceMismatch {
	var out []TraceMismatch
	if want.RegistryDigest != got.RegistryDigest {
		out = append(out, TraceMismatch{RecordIndex: -1, Field: "registry_digest", Want: string(want.RegistryDigest), Got: string(got.RegistryDigest)})
	}
	if want.FinalStateDigest != got.FinalStateDigest {
		out = append(out, TraceMismatch{RecordIndex: -1, Field: "final_state_digest", Want: string(want.FinalStateDigest), Got: string(got.FinalStateDigest)})
	}
	if len(want.Records) != len(got.Records) {
		out = append(out, TraceMismatch{RecordIndex: -1, Field: "records.len", Want: fmt.Sprintf("%d", len(want.Records)), Got: fmt.Sprintf("%d", len(got.Records))})
	}
	n := min(len(want.Records), len(got.Records))
	for i := 0; i < n; i++ {
		w, g := want.Records[i], got.Records[i]
		if w != g {
			wCanon, _ := contract.CanonicalizeValue(w)
			gCanon, _ := contract.CanonicalizeValue(g)
			out = append(out, TraceMismatch{
				RecordIndex: i,
				Field:       "record",
				Want:        string(wCanon),
				Got:         string(gCanon),
			})
		}
	}
	return out
}

// FormatStepMismatches renders step mismatches into a concise diagnostic report.
func FormatStepMismatches(mismatches []StepMismatch) string {
	if len(mismatches) == 0 {
		return ""
	}
	var b strings.Builder
	for i, m := range mismatches {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(m.String())
	}
	return b.String()
}

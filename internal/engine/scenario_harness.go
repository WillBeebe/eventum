package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/vestigium"
)

// ScenarioActionRecord captures an ordered, independently observed execution
// record and verified proof references for one scenario step (E14).
type ScenarioActionRecord struct {
	CaseID      string                  `json:"case_id"`
	StepIndex   int                     `json:"step_index"`
	Action      contract.ScenarioAction `json:"action"`
	Subject     string                  `json:"subject,omitempty"`
	Crash       contract.FaultPoint     `json:"crash,omitempty"`
	Starts      []string                `json:"starts"`
	Stale       []string                `json:"stale,omitempty"`
	Quarantined []string                `json:"quarantined,omitempty"`
	Revisions   map[string]uint64       `json:"revisions,omitempty"`
	Workflow    contract.WorkflowStatus `json:"workflow,omitempty"`
	Outcome     string                  `json:"outcome,omitempty"`
	ProofRef    string                  `json:"proof_ref,omitempty"`
}

// Simulate runs offline scenario cases against a real temporary SQLite Engine,
// temporary Vestigium graph files (or capable revocation fixture for revocation
// cases), and ScriptedExecutor via testkit.ScenarioRunner.
func Simulate(ctx context.Context, rawReg, rawScenarios []byte, caseIDs ...string) ([]testkit.CaseRunResult, []contract.TraceDocument, error) {
	ctx = ensureContext(ctx)
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		return nil, nil, err
	}
	suite, err := contract.DecodeScenarios(rawScenarios)
	if err != nil {
		return nil, nil, err
	}
	if err := contract.ValidateScenariosWithRegistry(suite, reg); err != nil {
		return nil, nil, err
	}

	selected := suite.Cases
	if len(caseIDs) > 0 {
		want := make(map[string]bool, len(caseIDs))
		for _, id := range caseIDs {
			want[id] = true
		}
		var filtered []contract.ScenarioCase
		for _, c := range suite.Cases {
			if want[c.ID] {
				filtered = append(filtered, c)
			}
		}
		if len(filtered) != len(caseIDs) {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, "requested simulation case ID not found in scenarios")
		}
		selected = filtered
	}

	var results []testkit.CaseRunResult
	var traces []contract.TraceDocument
	runner := testkit.ScenarioRunner{}
	for _, sc := range selected {
		h := NewScenarioHarness(rawReg)
		res, rerr := runner.RunCase(ctx, reg, suite, sc, h)
		tr, _ := h.TraceDocument(ctx, sc.ID)
		_ = h.Close()
		results = append(results, res)
		traces = append(traces, tr)
		if rerr != nil {
			return results, traces, rerr
		}
		if !res.Passed() {
			return results, traces, fmt.Errorf("scenario case %q failed:\n%s", sc.ID, testkit.FormatStepMismatches(res.Mismatches))
		}
	}
	return results, traces, nil
}

// ScenarioHarness implements testkit.ScenarioHarness for the full local Engine
// + real SQLite + real temporary Vestigium graph files (or capable
// testkit.FakeClaimPort for revocation cases / explicit fake mode) +
// ScriptedExecutor conformance suite (C01–C13).
type ScenarioHarness struct {
	// ForceFakeClaims forces testkit.FakeClaimPort even for cases that do not
	// exercise revocation. When false (default), all non-revocation cases execute
	// against real on-disk Vestigium JSON files and adapter/vestigium/apply.
	ForceFakeClaims bool

	rawReg           []byte
	reg              contract.Registry
	suite            contract.ScenarioSuite
	caseID           string
	useRealVestigium bool

	tempDir    string
	dbPath     string
	graphPath  string
	clock      *testkit.FakeClock
	faults     *testkit.FaultController
	exec       *testkit.ScriptedExecutor
	fakeClaims *testkit.FakeClaimPort
	engine     *Engine
	lastRun    contract.Key
	claimTTLs  map[string]time.Duration
	actionLog  []ScenarioActionRecord
}

// NewScenarioHarness creates a ScenarioHarness for rawReg (optional; Reset overrides with reg).
func NewScenarioHarness(rawReg []byte) *ScenarioHarness {
	return &ScenarioHarness{rawReg: rawReg}
}

// Engine returns the currently open underlying Engine.
func (h *ScenarioHarness) Engine() *Engine { return h.engine }

// Executor returns the underlying deterministic ScriptedExecutor.
func (h *ScenarioHarness) Executor() *testkit.ScriptedExecutor { return h.exec }

// Clock returns the FakeClock driving the harness.
func (h *ScenarioHarness) Clock() *testkit.FakeClock { return h.clock }

// GraphPath returns the temporary Vestigium JSON path when running on real Vestigium.
func (h *ScenarioHarness) GraphPath() string { return h.graphPath }

// UsingRealVestigium reports whether the active scenario case is executing
// against a real on-disk Vestigium graph file and adapter/vestigium/apply.
func (h *ScenarioHarness) UsingRealVestigium() bool { return h.useRealVestigium }

// ActionLog returns the ordered step-by-step execution records and proof refs.
func (h *ScenarioHarness) ActionLog() []ScenarioActionRecord {
	return slices.Clone(h.actionLog)
}

// Close closes the open Engine (releasing scheduler locks) and cleans up the
// scenario temp directory.
func (h *ScenarioHarness) Close() error {
	var err error
	if h.engine != nil {
		err = h.engine.Close()
		h.engine = nil
	}
	if h.tempDir != "" {
		_ = os.RemoveAll(h.tempDir)
		h.tempDir = ""
	}
	return err
}

// TraceDocument builds the eventum.trace/v1 trace from the harness SQLite DB.
func (h *ScenarioHarness) TraceDocument(ctx context.Context, caseID string) (contract.TraceDocument, error) {
	if h.engine == nil {
		return contract.TraceDocument{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, "scenario harness engine not initialized")
	}
	return BuildTraceDocument(ctx, h.engine.Store(), TraceOptions{
		CaseID:         caseID,
		RegistryDigest: h.engine.RegistryDigest(),
	})
}

// Reset implements testkit.ScenarioHarness.
func (h *ScenarioHarness) Reset(ctx context.Context, reg contract.Registry, suite contract.ScenarioSuite, caseID string) error {
	_ = h.Close()

	rawReg := h.rawReg
	if len(rawReg) == 0 {
		var err error
		rawReg, err = json.Marshal(reg)
		if err != nil {
			return err
		}
	}
	startAt, err := contract.ParseUTC(suite.At)
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "eventum-sim-*")
	if err != nil {
		return err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}

	h.reg = reg
	h.suite = suite
	h.caseID = caseID
	h.tempDir = tmpDir
	h.dbPath = filepath.Join(tmpDir, "sim.db")
	h.clock = testkit.NewFakeClock(startAt)
	h.faults = testkit.NewFaultController()
	h.exec = testkit.NewScriptedExecutor(h.clock, h.faults, testkit.IdempotentExecutorConfig())
	h.rawReg = rawReg
	h.lastRun = ""
	h.actionLog = nil
	h.claimTTLs = make(map[string]time.Duration, len(suite.Claims))
	for _, sc := range suite.Claims {
		h.claimTTLs[sc.ID] = time.Duration(sc.TTLS) * time.Second
	}

	hasGraph := suite.Graph != "" && len(suite.Claims) > 0
	usesRevocation := caseUsesRevocation(suite, caseID)
	h.useRealVestigium = hasGraph && !h.ForceFakeClaims && !usesRevocation
	h.graphPath = ""
	h.fakeClaims = nil

	if hasGraph {
		if h.useRealVestigium {
			h.graphPath = filepath.Join(tmpDir, suite.Graph+".json")
			if err := InitVestigiumGraphFromScenario(h.graphPath, suite); err != nil {
				_ = os.RemoveAll(tmpDir)
				h.tempDir = ""
				return err
			}
		} else {
			h.fakeClaims = testkit.NewFakeClaimPort(h.clock, h.faults, testkit.DefaultClaimPortConfig())
			if err := h.fakeClaims.InitFromScenario(suite, 1); err != nil {
				_ = os.RemoveAll(tmpDir)
				h.tempDir = ""
				return err
			}
		}
	}

	return h.openEngineLocked(ctx)
}

func (h *ScenarioHarness) openEngineLocked(ctx context.Context) error {
	pol := LocalOperatorPolicyForRegistry(h.reg, defaultPrincipal, h.reg.Namespace)
	byTarget := make(map[string]contract.Executor, len(h.reg.Targets))
	for _, t := range h.reg.Targets {
		byTarget[t.ID] = h.exec
	}

	cfg := Config{
		DBPath:                h.dbPath,
		RawRegistry:           h.rawReg,
		Policy:                &pol,
		Principal:             defaultPrincipal,
		Clock:                 h.clock,
		CrashHook:             h.faults,
		Executors:             &ExecutorMap{ByTarget: byTarget},
		AcquireSchedulerLocks: true,
		ValidateUnionPolicy:   true,
	}

	if h.useRealVestigium {
		execCaps, err := h.exec.Capabilities(ctx)
		if err != nil {
			return err
		}
		liveCaps, err := observe.New(observe.Config{ConditionalApplySupported: true}).Capabilities(ctx)
		if err != nil {
			return err
		}
		pipelines := make(map[string]registry.PipelineBinding, len(h.reg.Targets))
		for _, t := range h.reg.Targets {
			dig, derr := contract.CanonicalDigest(map[string]string{
				"adapter":  execCaps.Adapter,
				"pipeline": t.Pipeline,
			})
			if derr != nil {
				return derr
			}
			pipelines[t.Pipeline] = registry.PipelineBinding{
				Adapter:       execCaps.Adapter,
				ContentDigest: dig,
				Capabilities:  execCaps,
			}
		}
		graphs := make(map[string]registry.GraphBinding, len(h.reg.Graphs))
		for _, g := range h.reg.Graphs {
			graphs[g.StorageAlias] = registry.GraphBinding{
				ResolvedPath: h.graphPath,
				Capabilities: liveCaps,
			}
		}
		cfg.Bindings = &registry.HostBindings{
			Pipelines: pipelines,
			Graphs:    graphs,
		}
	} else {
		cfg.AllowOfflineRegistry = true
		if h.fakeClaims != nil && h.suite.Graph != "" {
			alias := h.suite.Graph + "-local"
			var epoch uint64 = 1
			for _, g := range h.reg.Graphs {
				if g.ID == h.suite.Graph {
					alias = g.StorageAlias
					if g.Epoch > 0 {
						epoch = g.Epoch
					}
					break
				}
			}
			cfg.Claims = h.fakeClaims
			cfg.RequireRevocation = caseUsesRevocation(h.suite, h.caseID)
			cfg.Graphs = map[string]contract.GraphRef{
				h.suite.Graph: {
					Namespace:    h.reg.Namespace,
					GraphID:      h.suite.Graph,
					Epoch:        epoch,
					StorageAlias: alias,
					ResolvedPath: filepath.Join(h.tempDir, h.suite.Graph+".fake"),
				},
			}
		}
	}

	eng, err := Open(ctx, cfg)
	if err != nil {
		return err
	}
	h.engine = eng
	return nil
}

// ExecuteStep implements testkit.ScenarioHarness without reading ScenarioExpect.
func (h *ScenarioHarness) ExecuteStep(ctx context.Context, action testkit.ScenarioActionInput) (testkit.ActualStepOutcome, error) {
	if h.engine != nil {
		_ = h.engine.DrainLastApplyOutcome()
	}
	if action.Crash != "" {
		h.faults.ArmOnce(action.Crash)
	}

	var stepErr error
	var proofRef string
	var subject string

	switch action.Do {
	case contract.ActionPublish:
		subject = action.ID
		ev := testkit.BuildAcceptedEvent(h.reg.Namespace, action.ID, h.clock.Now().UTC())
		if _, stepErr = h.engine.PublishEvent(ctx, defaultPrincipal, ev); stepErr == nil {
			h.refreshLastRun(ctx)
		}

	case contract.ActionAccept:
		subject = string(action.Run)
		var effKey contract.Key
		var err error
		if cmd, ok := h.exec.CommandFor(action.Run); ok {
			effKey = cmd.EffectKey
			if claimID, preRev, isRepair := h.engine.LookupRepairMeta(ctx, cmd.EffectKey); isRepair {
				_, err = h.exec.AcceptWithOutput(action.Run, contract.FixtureEvidenceDigest(claimID, preRev+1))
			} else {
				_, err = h.exec.Accept(action.Run)
			}
		} else {
			_, err = h.exec.Accept(action.Run)
		}
		if err != nil {
			return testkit.ActualStepOutcome{}, err
		}
		_, stepErr = h.engine.Drain(ctx)
		if effKey != "" {
			if rec, ok, gerr := h.engine.Store().GetEffect(ctx, effKey); gerr == nil && ok {
				proofRef = rec.ReceiptRef
			}
		}

	case contract.ActionReject:
		subject = string(action.Run)
		if _, err := h.exec.Reject(action.Run, contract.ReasonRejected); err != nil {
			return testkit.ActualStepOutcome{}, err
		}
		_, stepErr = h.engine.Drain(ctx)

	case contract.ActionFail:
		subject = string(action.Run)
		if _, err := h.exec.Fail(action.Run, contract.ErrKindPermanent, contract.ReasonFailed); err != nil {
			return testkit.ActualStepOutcome{}, err
		}
		_, stepErr = h.engine.Drain(ctx)

	case contract.ActionCancel:
		subject = string(action.Run)
		if cmd, ok := h.exec.CommandFor(action.Run); ok && cmd.RunKey != "" {
			stepErr = h.engine.CancelRun(ctx, cmd.RunKey, defaultPrincipal, "scenario cancel")
		} else if h.lastRun != "" {
			stepErr = h.engine.CancelRun(ctx, h.lastRun, defaultPrincipal, "scenario cancel")
		}

	case contract.ActionAdvance:
		subject = fmt.Sprintf("%ds", action.Seconds)
		h.clock.AdvanceSeconds(action.Seconds)
		_, stepErr = h.engine.Drain(ctx)

	case contract.ActionRevise:
		subject = action.Claim
		now := h.clock.Now().UTC()
		if h.useRealVestigium {
			ttl := h.claimTTLs[action.Claim]
			if ttl <= 0 {
				ttl = 24 * time.Hour
			}
			if _, err := ReviseVestigiumClaim(h.graphPath, action.Claim, ttl, now); err != nil {
				return testkit.ActualStepOutcome{}, err
			}
		} else if h.fakeClaims != nil {
			if _, err := h.fakeClaims.ReviseClaim(h.suite.Graph, action.Claim, now); err != nil {
				return testkit.ActualStepOutcome{}, err
			}
		} else {
			return testkit.ActualStepOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "no claim store configured for revise")
		}
		_, _, _, stepErr = h.engine.TriggerHint(ctx, h.suite.Graph)

	case contract.ActionRevoke:
		subject = action.Claim
		if h.fakeClaims == nil {
			return testkit.ActualStepOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "revocation unsupported by active claim adapter")
		}
		if err := h.fakeClaims.RevokeClaim(h.suite.Graph, action.Claim, "revoked", h.clock.Now().UTC()); err != nil {
			return testkit.ActualStepOutcome{}, err
		}
		_, _, _, stepErr = h.engine.TriggerHint(ctx, h.suite.Graph)

	case contract.ActionSweep:
		subject = h.suite.Graph
		_, _, stepErr = h.engine.Sweep(ctx, h.suite.Graph)

	case contract.ActionTriggerDaily:
		subject = "daily"
		if _, _, stepErr = h.engine.TriggerScheduleOccurrence(ctx, "daily", 1, h.clock.Now().UTC()); stepErr == nil {
			h.refreshLastRun(ctx)
		}

	case contract.ActionRestart, contract.ActionCrash:
		if h.engine != nil {
			_ = h.engine.Close()
			h.engine = nil
		}
		h.faults.Reset()
		if err := h.openEngineLocked(ctx); err != nil {
			return testkit.ActualStepOutcome{}, err
		}
		_, stepErr = h.engine.RecoverOnStartup(ctx)

	default:
		return testkit.ActualStepOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("scenario harness does not support action %q", action.Do))
	}

	if action.Crash != "" && testkit.IsInjectedCrash(stepErr) {
		stepErr = nil
	}
	if stepErr != nil {
		return testkit.ActualStepOutcome{}, stepErr
	}

	h.refreshLastRun(ctx)
	rawStarts := h.exec.DrainNewStarts()
	starts := make([]string, 0, len(rawStarts))
	for _, rawH := range rawStarts {
		targetName := rawH
		if idx := strings.LastIndex(rawH, ":"); idx > 0 {
			targetName = rawH[:idx]
		}
		starts = append(starts, targetName)
	}
	slices.Sort(starts)

	var wfStatus contract.WorkflowStatus
	if h.lastRun != "" {
		if st, ok, gerr := h.engine.Store().GetInstance(ctx, h.lastRun); gerr == nil && ok {
			wfStatus = st.Status
		}
	}

	var stale, quarantined []string
	var revisions map[string]uint64
	if h.suite.Graph != "" && (h.useRealVestigium || h.fakeClaims != nil) {
		snap, oerr := h.engine.ObserveGraph(ctx, h.suite.Graph, h.clock.Now().UTC())
		if oerr == nil {
			stale = []string{}
			quarantined = []string{}
			revisions = make(map[string]uint64, len(snap.Claims))
			for cid, cv := range snap.Claims {
				revisions[cid] = cv.Revision
				if cv.Stale {
					stale = append(stale, cid)
				}
				if cv.Revoked {
					quarantined = append(quarantined, cid)
				}
			}
			slices.Sort(stale)
			slices.Sort(quarantined)
		}
	}

	outcome := string(h.engine.DrainLastApplyOutcome())
	actual := testkit.ActualStepOutcome{
		Starts:      starts,
		Stale:       stale,
		Quarantined: quarantined,
		Revisions:   revisions,
		Workflow:    wfStatus,
		Outcome:     outcome,
	}

	h.actionLog = append(h.actionLog, ScenarioActionRecord{
		CaseID:      action.CaseID,
		StepIndex:   action.StepIndex,
		Action:      action.Do,
		Subject:     subject,
		Crash:       action.Crash,
		Starts:      slices.Clone(starts),
		Stale:       slices.Clone(stale),
		Quarantined: slices.Clone(quarantined),
		Revisions:   cloneRevMap(revisions),
		Workflow:    wfStatus,
		Outcome:     outcome,
		ProofRef:    proofRef,
	})

	return actual, nil
}

func (h *ScenarioHarness) refreshLastRun(ctx context.Context) {
	if h.engine == nil {
		return
	}
	insts, err := h.engine.Store().ListInstances(ctx, h.reg.Namespace, "", 100)
	if err != nil || len(insts) == 0 {
		return
	}
	sort.Slice(insts, func(i, j int) bool {
		if !insts[i].CreatedAt.Equal(insts[j].CreatedAt) {
			return insts[i].CreatedAt.Before(insts[j].CreatedAt)
		}
		return insts[i].RunKey < insts[j].RunKey
	})
	h.lastRun = insts[len(insts)-1].RunKey
}

// InitVestigiumGraphFromScenario initializes a real persisted Vestigium JSON
// graph file at path from suite.Claims at suite.At per docs/conformance.md:
// claims with initial revision > 1 apply revision-1 updates BEFORE any
// descendants are added, TTLs are relative to suite.At, evidence uses
// FixtureEvidenceDigest(id, rev), and all dependency snapshots start current.
func InitVestigiumGraphFromScenario(path string, suite contract.ScenarioSuite) error {
	at, err := contract.ParseUTC(suite.At)
	if err != nil {
		return err
	}
	byID := make(map[string]contract.ScenarioClaim, len(suite.Claims))
	for _, c := range suite.Claims {
		byID[c.ID] = c
	}
	order := make([]string, 0, len(suite.Claims))
	done := make(map[string]bool, len(suite.Claims))
	for len(order) < len(suite.Claims) {
		var ready []string
		for id, c := range byID {
			if done[id] {
				continue
			}
			allDone := true
			for _, dep := range c.Deps {
				if !done[dep] {
					allDone = false
					break
				}
			}
			if allDone {
				ready = append(ready, id)
			}
		}
		if len(ready) == 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonCycleDetected, "scenario claims contain a cycle or missing dependency")
		}
		slices.Sort(ready)
		for _, id := range ready {
			done[id] = true
			order = append(order, id)
		}
	}

	g := vestigium.New()
	for _, id := range order {
		sc := byID[id]
		deps := slices.Clone(sc.Deps)
		slices.Sort(deps)
		ttl := time.Duration(sc.TTLS) * time.Second
		expiry := at.Add(ttl).UTC()
		if _, err := g.Add(vestigium.ClaimInput{
			ID:             sc.ID,
			Statement:      "claim " + sc.ID,
			EvidenceSHA256: string(contract.FixtureEvidenceDigest(sc.ID, 1)),
			Author:         "fixture-init",
			Dependencies:   deps,
			Confidence:     1.0,
			Expiry:         expiry,
		}, at); err != nil {
			return err
		}
		for rev := uint64(2); rev <= sc.Revision; rev++ {
			ev := string(contract.FixtureEvidenceDigest(sc.ID, rev))
			exp := expiry
			if _, err := g.Revise(vestigium.ClaimRevision{
				ID:             sc.ID,
				EvidenceSHA256: &ev,
				Expiry:         &exp,
			}, at); err != nil {
				return err
			}
		}
	}
	return vestigium.Save(path, g)
}

// ReviseVestigiumClaim updates claimID inside the real Vestigium file at path
// under vestigium.Update's writer lock at explicit UTC timestamp at, advancing
// revision by 1 with deterministic FixtureEvidenceDigest(claimID, nextRev).
func ReviseVestigiumClaim(path, claimID string, ttl time.Duration, at time.Time) (uint64, error) {
	if at.IsZero() {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "revise requires non-zero explicit UTC timestamp")
	}
	var newRev uint64
	err := vestigium.Update(path, func(g *vestigium.Graph) error {
		c, ok := g.Get(claimID)
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("unknown claim %q in vestigium graph", claimID))
		}
		nextRev := c.Revision + 1
		ev := string(contract.FixtureEvidenceDigest(claimID, nextRev))
		exp := at.UTC().Add(ttl).UTC()
		res, err := g.Revise(vestigium.ClaimRevision{
			ID:             claimID,
			EvidenceSHA256: &ev,
			Expiry:         &exp,
		}, at.UTC())
		if err != nil {
			return err
		}
		newRev = res.Claim.Revision
		return nil
	})
	return newRev, err
}

func caseUsesRevocation(suite contract.ScenarioSuite, caseID string) bool {
	for _, tc := range suite.Cases {
		if tc.ID != caseID {
			continue
		}
		for _, st := range tc.Steps {
			if st.Do == contract.ActionRevoke {
				return true
			}
		}
	}
	return false
}

func cloneRevMap(m map[string]uint64) map[string]uint64 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

var _ testkit.ScenarioHarness = (*ScenarioHarness)(nil)

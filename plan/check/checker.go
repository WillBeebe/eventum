package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/WillBeebe/eventum/plan/check/policy"
)

var (
	conformanceCheckRE = regexp.MustCompile(`(?m)^\| (C\d+) \|`)
	markdownLinkRE     = regexp.MustCompile(`\]\(([^)]+)\)`)
)

type tasksDoc struct {
	Schema      string    `json:"schema"`
	DefaultStop string    `json:"default_stop"`
	Tasks       []taskRow `json:"tasks"`
}

type taskRow struct {
	ID        string   `json:"id"`
	Milestone string   `json:"milestone"`
	Needs     []string `json:"needs"`
	Owns      []string `json:"owns"`
	Spec      string   `json:"spec"`
	Checks    []string `json:"checks"`
	Done      string   `json:"done"`
}

type scenariosDoc struct {
	Registry string     `json:"registry"`
	Claims   []claimRow `json:"claims"`
	Cases    []caseRow  `json:"cases"`
}

type claimRow struct {
	ID   string   `json:"id"`
	Deps []string `json:"deps"`
}

type caseRow struct {
	ID    string    `json:"id"`
	Steps []stepRow `json:"steps"`
}

type stepRow struct {
	Claim  string        `json:"claim"`
	Run    string        `json:"run"`
	Expect stepExpectRow `json:"expect"`
}

type stepExpectRow struct {
	Stale       []string       `json:"stale"`
	Quarantined []string       `json:"quarantined"`
	Revisions   map[string]int `json:"revisions"`
	Starts      []string       `json:"starts"`
}

type registryDoc struct {
	Targets     []idRow          `json:"targets"`
	Graphs      []idRow          `json:"graphs"`
	Workflows   []workflowRow    `json:"workflows"`
	Maintenance []maintenanceRow `json:"maintenance"`
}

type idRow struct {
	ID string `json:"id"`
}

type workflowRow struct {
	ID       string            `json:"id"`
	On       *json.RawMessage  `json:"on"`
	Schedule *json.RawMessage  `json:"schedule"`
	Steps    []workflowStepRow `json:"steps"`
}

type workflowStepRow struct {
	ID            string         `json:"id"`
	Target        string         `json:"target"`
	After         []string       `json:"after"`
	RequiresFresh *requiresFresh `json:"requires_fresh"`
}

type requiresFresh struct {
	Graph  string   `json:"graph"`
	Claims []string `json:"claims"`
}

type maintenanceRow struct {
	Graph  string `json:"graph"`
	Claim  string `json:"claim"`
	Target string `json:"target"`
}

func resolveRoot(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		tasksPath := filepath.Join(dir, "plan", "tasks.json")
		confPath := filepath.Join(dir, "docs", "conformance.md")
		if isRegularFile(tasksPath) && isRegularFile(confPath) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("cannot locate eventum root containing plan/tasks.json and docs/conformance.md from working directory")
		}
		dir = parent
	}
}

func run(root string, out io.Writer) error {
	if err := checkWork(root, out); err != nil {
		return err
	}
	if err := checkExamples(root, out); err != nil {
		return err
	}
	return checkLinks(root, out)
}

func loadUniqueJSON(filePath string, dst any) error {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	return parseUniqueJSON(raw, dst)
}

func parseUniqueJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := validateUniqueValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing tokens after JSON value")
	}
	return json.Unmarshal(raw, dst)
}

func validateUniqueValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected object key, got %T", keyTok)
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON field %s", key)
			}
			seen[key] = true
			if err := validateUniqueValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return fmt.Errorf("expected }, got %v", endTok)
		}
	case '[':
		for dec.More() {
			if err := validateUniqueValue(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return fmt.Errorf("expected ], got %v", endTok)
		}
	}
	return nil
}

func indexIDs(ids []string) (map[string]int, error) {
	idx := make(map[string]int, len(ids))
	for i, id := range ids {
		if id == "" {
			return nil, errors.New("empty ID")
		}
		if _, exists := idx[id]; exists {
			return nil, fmt.Errorf("duplicate ID %s", id)
		}
		idx[id] = i
	}
	return idx, nil
}

func closure(order []string, depsByID map[string][]string) (map[string]map[string]bool, error) {
	parents := make(map[string]map[string]bool, len(order))
	visiting := make(map[string]bool, len(order))

	var visit func(id string) (map[string]bool, error)
	visit = func(id string) (map[string]bool, error) {
		if p, ok := parents[id]; ok {
			return p, nil
		}
		if visiting[id] {
			return nil, fmt.Errorf("cycle or unknown dependency: %s", id)
		}
		deps, ok := depsByID[id]
		if !ok {
			return nil, fmt.Errorf("cycle or unknown dependency: %s", id)
		}
		visiting[id] = true
		seen := make(map[string]bool)
		for _, dep := range deps {
			if _, exists := depsByID[dep]; !exists || visiting[dep] {
				return nil, fmt.Errorf("cycle or unknown dependency: %s", id)
			}
			seen[dep] = true
			sub, err := visit(dep)
			if err != nil {
				return nil, err
			}
			for ancestor := range sub {
				seen[ancestor] = true
			}
		}
		delete(visiting, id)
		parents[id] = seen
		return seen, nil
	}

	for _, id := range order {
		if _, err := visit(id); err != nil {
			return nil, err
		}
	}
	return parents, nil
}

func pathOverlap(a, b string) bool {
	pa := splitNormPath(a)
	pb := splitNormPath(b)
	n := min(len(pa), len(pb))
	return slices.Equal(pa[:n], pb[:n])
}

func splitNormPath(p string) []string {
	cleaned := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	trimmed := strings.Trim(cleaned, "/")
	if trimmed == "" || trimmed == "." {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func setsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func isRegularFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func checkWork(root string, out io.Writer) error {
	var doc tasksDoc
	if err := loadUniqueJSON(filepath.Join(root, "plan", "tasks.json"), &doc); err != nil {
		return err
	}

	order := make([]string, len(doc.Tasks))
	depsByID := make(map[string][]string, len(doc.Tasks))
	byID := make(map[string]taskRow, len(doc.Tasks))
	core := make(map[string]bool, len(doc.Tasks))
	taskChecks := make(map[string]bool)

	for i, row := range doc.Tasks {
		order[i] = row.ID
		depsByID[row.ID] = row.Needs
		byID[row.ID] = row
		if row.Milestone != "M4" {
			core[row.ID] = true
		}
		for _, c := range row.Checks {
			taskChecks[c] = true
		}
	}
	if _, err := indexIDs(order); err != nil {
		return err
	}
	if _, ok := byID[doc.DefaultStop]; !ok {
		return fmt.Errorf("unknown default_stop: %s", doc.DefaultStop)
	}
	parents, err := closure(order, depsByID)
	if err != nil {
		return err
	}

	stopClosure := make(map[string]bool, len(parents[doc.DefaultStop])+1)
	for p := range parents[doc.DefaultStop] {
		stopClosure[p] = true
	}
	stopClosure[doc.DefaultStop] = true

	confRaw, err := os.ReadFile(filepath.Join(root, "docs", "conformance.md"))
	if err != nil {
		return err
	}
	docChecks := make(map[string]bool)
	for _, m := range conformanceCheckRE.FindAllSubmatch(confRaw, -1) {
		docChecks[string(m[1])] = true
	}

	gateIn, err := policy.NewGateParityInput(
		setsEqual(stopClosure, core),
		len(docChecks) > 0,
		setsEqual(docChecks, taskChecks),
	)
	if err != nil {
		return err
	}
	gateVerdict, err := policy.EvalGateParity(gateIn)
	if err != nil {
		return err
	}
	switch gateVerdict {
	case policy.ValidationVerdictVerdictV1GateMismatch:
		return errors.New("v1 gate misses work or includes preview")
	case policy.ValidationVerdictVerdictCoverageMismatch:
		return errors.New("coverage reference mismatch")
	case policy.ValidationVerdictVerdictPass:
	default:
		return fmt.Errorf("unexpected gate verdict: %d", gateVerdict)
	}

	for _, row := range doc.Tasks {
		taskIn, err := policy.NewTaskEntryInput(
			isRegularFile(filepath.Join(root, filepath.FromSlash(row.Spec))),
			len(row.Owns) > 0,
			len(row.Done) > 0,
		)
		if err != nil {
			return err
		}
		v, err := policy.EvalTaskEntry(taskIn)
		if err != nil {
			return err
		}
		switch v {
		case policy.ValidationVerdictVerdictMissingSpec:
			return fmt.Errorf("missing spec file for %s: %s", row.ID, row.Spec)
		case policy.ValidationVerdictVerdictEmptyOwns:
			return fmt.Errorf("task %s has empty owns", row.ID)
		case policy.ValidationVerdictVerdictEmptyDone:
			return fmt.Errorf("task %s has empty done criteria", row.ID)
		case policy.ValidationVerdictVerdictPass:
		default:
			return fmt.Errorf("unexpected task verdict for %s: %d", row.ID, v)
		}
	}

	for i := 0; i < len(doc.Tasks); i++ {
		a := doc.Tasks[i]
		for j := i + 1; j < len(doc.Tasks); j++ {
			b := doc.Tasks[j]
			ordered := parents[a.ID][b.ID] || parents[b.ID][a.ID]
			overlap := false
			for _, oa := range a.Owns {
				for _, ob := range b.Owns {
					if pathOverlap(oa, ob) {
						overlap = true
						break
					}
				}
				if overlap {
					break
				}
			}
			pairIn, err := policy.NewScopePairInput(ordered, overlap)
			if err != nil {
				return err
			}
			v, err := policy.EvalScopePair(pairIn)
			if err != nil {
				return err
			}
			if v == policy.ValidationVerdictVerdictConcurrentScopeConflict {
				return fmt.Errorf("concurrent scope conflict: %s vs %s", a.ID, b.ID)
			}
		}
	}

	fmt.Fprintf(out, "%d local tickets + %d preview; %d checks; dependency and ownership checks passed\n",
		len(core), len(doc.Tasks)-len(core), len(docChecks))

	pending := make([]string, 0, len(core))
	for id := range core {
		pending = append(pending, id)
	}
	sort.Strings(pending)
	emitted := make(map[string]bool, len(core))
	for len(pending) > 0 {
		var wave []string
		var nextPending []string
		for _, id := range pending {
			ready := true
			for _, need := range byID[id].Needs {
				if !emitted[need] {
					ready = false
					break
				}
			}
			if ready {
				wave = append(wave, id)
			} else {
				nextPending = append(nextPending, id)
			}
		}
		if len(wave) == 0 {
			return errors.New("unable to schedule remaining core tasks")
		}
		fmt.Fprintf(out, "Ready wave: %s\n", strings.Join(wave, " "))
		for _, id := range wave {
			emitted[id] = true
		}
		pending = nextPending
	}
	return nil
}

func checkExamples(root string, out io.Writer) error {
	var traces scenariosDoc
	if err := loadUniqueJSON(filepath.Join(root, "examples", "scenarios.json"), &traces); err != nil {
		return err
	}
	var config registryDoc
	if err := loadUniqueJSON(filepath.Join(root, "examples", filepath.FromSlash(traces.Registry)), &config); err != nil {
		return err
	}

	targets := make(map[string]bool, len(config.Targets))
	targetOrder := make([]string, len(config.Targets))
	for i, t := range config.Targets {
		targetOrder[i] = t.ID
		targets[t.ID] = true
	}
	if _, err := indexIDs(targetOrder); err != nil {
		return err
	}

	graphs := make(map[string]bool, len(config.Graphs))
	graphOrder := make([]string, len(config.Graphs))
	for i, g := range config.Graphs {
		graphOrder[i] = g.ID
		graphs[g.ID] = true
	}
	if _, err := indexIDs(graphOrder); err != nil {
		return err
	}

	claims := make(map[string]bool, len(traces.Claims))
	claimOrder := make([]string, len(traces.Claims))
	claimDeps := make(map[string][]string, len(traces.Claims))
	for i, c := range traces.Claims {
		claimOrder[i] = c.ID
		claims[c.ID] = true
		claimDeps[c.ID] = c.Deps
	}
	if _, err := indexIDs(claimOrder); err != nil {
		return err
	}
	if _, err := closure(claimOrder, claimDeps); err != nil {
		return err
	}

	wfOrder := make([]string, len(config.Workflows))
	for i, wf := range config.Workflows {
		wfOrder[i] = wf.ID
		trigIn, err := policy.NewWorkflowTriggerInput(wf.On != nil, wf.Schedule != nil)
		if err != nil {
			return err
		}
		tv, err := policy.EvalWorkflowTrigger(trigIn)
		if err != nil {
			return err
		}
		if tv != policy.ValidationVerdictVerdictPass {
			return fmt.Errorf("ambiguous trigger on workflow %s", wf.ID)
		}

		stepOrder := make([]string, len(wf.Steps))
		stepDeps := make(map[string][]string, len(wf.Steps))
		for j, st := range wf.Steps {
			stepOrder[j] = st.ID
			stepDeps[st.ID] = st.After
		}
		if _, err := indexIDs(stepOrder); err != nil {
			return err
		}
		if _, err := closure(stepOrder, stepDeps); err != nil {
			return err
		}

		for _, st := range wf.Steps {
			hasGuard := st.RequiresFresh != nil
			guardGraphOK := true
			guardClaimsOK := true
			if hasGuard {
				guardGraphOK = graphs[st.RequiresFresh.Graph]
				for _, c := range st.RequiresFresh.Claims {
					if !claims[c] {
						guardClaimsOK = false
						break
					}
				}
			}
			stepIn, err := policy.NewWorkflowStepInput(targets[st.Target], hasGuard, guardGraphOK, guardClaimsOK)
			if err != nil {
				return err
			}
			sv, err := policy.EvalWorkflowStep(stepIn)
			if err != nil {
				return err
			}
			switch sv {
			case policy.ValidationVerdictVerdictUnknownTarget:
				return fmt.Errorf("unknown target %s in workflow %s", st.Target, wf.ID)
			case policy.ValidationVerdictVerdictUnknownGuardGraph:
				return fmt.Errorf("unknown guard graph %s in workflow %s", st.RequiresFresh.Graph, wf.ID)
			case policy.ValidationVerdictVerdictUnknownGuardClaim:
				return fmt.Errorf("unknown guard claim in workflow %s step %s", wf.ID, st.ID)
			case policy.ValidationVerdictVerdictPass:
			default:
				return fmt.Errorf("unexpected workflow step verdict: %d", sv)
			}
		}
	}
	if _, err := indexIDs(wfOrder); err != nil {
		return err
	}

	type maintKey struct{ graph, claim string }
	seenMaint := make(map[maintKey]bool, len(config.Maintenance))
	for _, m := range config.Maintenance {
		k := maintKey{m.Graph, m.Claim}
		maintIn, err := policy.NewMaintenanceEntryInput(!seenMaint[k], graphs[m.Graph], claims[m.Claim], targets[m.Target])
		if err != nil {
			return err
		}
		seenMaint[k] = true
		mv, err := policy.EvalMaintenanceEntry(maintIn)
		if err != nil {
			return err
		}
		switch mv {
		case policy.ValidationVerdictVerdictDuplicateMaintenance:
			return fmt.Errorf("duplicate maintenance row (%s, %s)", m.Graph, m.Claim)
		case policy.ValidationVerdictVerdictUnknownMaintenanceGraph:
			return fmt.Errorf("unknown maintenance graph %s", m.Graph)
		case policy.ValidationVerdictVerdictUnknownMaintenanceClaim:
			return fmt.Errorf("unknown maintenance claim %s", m.Claim)
		case policy.ValidationVerdictVerdictUnknownMaintenanceTarget:
			return fmt.Errorf("unknown maintenance target %s", m.Target)
		case policy.ValidationVerdictVerdictPass:
		default:
			return fmt.Errorf("unexpected maintenance verdict: %d", mv)
		}
	}

	caseOrder := make([]string, len(traces.Cases))
	for i, c := range traces.Cases {
		caseOrder[i] = c.ID
		handles := make(map[string]bool)
		handleCounts := make(map[string]int)
		for j, st := range c.Steps {
			claimOK := st.Claim == "" || claims[st.Claim]
			runOK := st.Run == "" || handles[st.Run]

			expectClaimsOK := true
			for _, s := range st.Expect.Stale {
				if !claims[s] {
					expectClaimsOK = false
					break
				}
			}
			if expectClaimsOK {
				for _, q := range st.Expect.Quarantined {
					if !claims[q] {
						expectClaimsOK = false
						break
					}
				}
			}
			if expectClaimsOK {
				for r := range st.Expect.Revisions {
					if !claims[r] {
						expectClaimsOK = false
						break
					}
				}
			}

			startsSorted := slices.IsSorted(st.Expect.Starts)
			startsTargetsOK := true
			for _, t := range st.Expect.Starts {
				if !targets[t] {
					startsTargetsOK = false
					break
				}
			}

			stepIn, err := policy.NewScenarioStepInput(claimOK, runOK, expectClaimsOK, startsSorted, startsTargetsOK)
			if err != nil {
				return err
			}
			sv, err := policy.EvalScenarioStep(stepIn)
			if err != nil {
				return err
			}
			switch sv {
			case policy.ValidationVerdictVerdictUnknownStepClaim:
				return fmt.Errorf("case %s step %d: unknown claim %s", c.ID, j, st.Claim)
			case policy.ValidationVerdictVerdictUnknownStepHandle:
				return fmt.Errorf("case %s step %d: unknown handle %s", c.ID, j, st.Run)
			case policy.ValidationVerdictVerdictUnknownExpectClaim:
				return fmt.Errorf("case %s step %d: unknown claim in expect", c.ID, j)
			case policy.ValidationVerdictVerdictUnsortedStarts:
				return fmt.Errorf("case %s step %d: starts not sorted", c.ID, j)
			case policy.ValidationVerdictVerdictUnknownStartTarget:
				return fmt.Errorf("case %s step %d: unknown target in starts", c.ID, j)
			case policy.ValidationVerdictVerdictPass:
			default:
				return fmt.Errorf("unexpected scenario step verdict: %d", sv)
			}

			for _, t := range st.Expect.Starts {
				handleCounts[t]++
				handles[fmt.Sprintf("%s:%d", t, handleCounts[t])] = true
			}
		}
	}
	if _, err := indexIDs(caseOrder); err != nil {
		return err
	}

	fmt.Fprintf(out, "%d scenario references and registry DAGs checked\n", len(traces.Cases))
	return nil
}

func checkLinks(root string, out io.Writer) error {
	docs := []string{
		filepath.Join(root, "DESIGN.md"),
		filepath.Join(root, "IMPLEMENTATION.md"),
	}
	docFiles, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		return err
	}
	sort.Strings(docFiles)
	docs = append(docs, docFiles...)

	for _, docPath := range docs {
		raw, err := os.ReadFile(docPath)
		if err != nil {
			return err
		}
		dir := filepath.Dir(docPath)
		for _, m := range markdownLinkRE.FindAllSubmatch(raw, -1) {
			u := string(m[1])
			isHTTPS := strings.HasPrefix(u, "https://")
			targetFile := !isHTTPS && isRegularFile(filepath.Join(dir, filepath.FromSlash(u)))
			in, err := policy.NewDocLinkInput(isHTTPS, targetFile)
			if err != nil {
				return err
			}
			v, err := policy.EvalDocLink(in)
			if err != nil {
				return err
			}
			if v == policy.ValidationVerdictVerdictBrokenLink {
				return fmt.Errorf("broken link in %s: %s", filepath.Base(docPath), u)
			}
		}
	}

	fmt.Fprintln(out, "Local documentation links checked")
	return nil
}

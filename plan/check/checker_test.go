package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/eventum/plan/check/policy"
)

func TestRunOnRealRepo(t *testing.T) {
	root, err := resolveRoot("")
	if err != nil {
		t.Fatalf("resolveRoot: %v", err)
	}
	var out bytes.Buffer
	if err := run(root, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	got := out.String()
	want := strings.Join([]string{
		"18 local tickets + 1 preview; 16 checks; dependency and ownership checks passed",
		"Ready wave: E00",
		"Ready wave: E01 E02 E03",
		"Ready wave: E04 E05 E06 E09 E10",
		"Ready wave: E07 E11 E12",
		"Ready wave: E08 E13",
		"Ready wave: E14",
		"Ready wave: E15 E16",
		"Ready wave: E17",
		"6 scenario references and registry DAGs checked",
		"Local documentation links checked",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("output mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestParseUniqueJSONRejectsDuplicatesAndTrailing(t *testing.T) {
	var dst map[string]any
	if err := parseUniqueJSON([]byte(`{"a":1,"b":[{"x":1,"x":2}]}`), &dst); err == nil || !strings.Contains(err.Error(), "duplicate JSON field x") {
		t.Fatalf("expected nested duplicate key error, got: %v", err)
	}
	if err := parseUniqueJSON([]byte(`{"a":1} {"b":2}`), &dst); err == nil {
		t.Fatal("expected trailing token error")
	}
	if err := parseUniqueJSON([]byte(`{"a":1,"b":[{"x":1,"y":2}]}`), &dst); err != nil {
		t.Fatalf("unexpected error on unique JSON: %v", err)
	}
}

func TestPathOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"internal/store/", "internal/store/sqlite.go", true},
		{"internal/store/a.go", "internal/store/", true},
		{"go.mod", "go.sum", false},
		{"cmd/", "cmd2/", false},
		{"docs/conformance.md", "docs/conformance.md", true},
	}
	for _, tc := range cases {
		if got, err := pathOverlap(tc.a, tc.b); err != nil || got != tc.want {
			t.Errorf("pathOverlap(%q, %q) = (%v, %v), want (%v, nil)", tc.a, tc.b, got, err, tc.want)
		}
	}
}

func TestClosureRejectsCyclesAndUnknown(t *testing.T) {
	if _, err := closure([]string{"a", "b"}, map[string][]string{"a": {"b"}, "b": {"a"}}); err == nil {
		t.Fatal("expected cycle error")
	}
	if _, err := closure([]string{"a"}, map[string][]string{"a": {"missing"}}); err == nil {
		t.Fatal("expected unknown dependency error")
	}
	p, err := closure([]string{"a", "b", "c"}, map[string][]string{
		"a": nil,
		"b": {"a"},
		"c": {"b"},
	})
	if err != nil {
		t.Fatalf("closure failed: %v", err)
	}
	if !p["c"]["a"] || !p["c"]["b"] || len(p["c"]) != 2 {
		t.Fatalf("unexpected ancestors for c: %v", p["c"])
	}
	id33 := strings.Repeat("a", 33)
	id128 := strings.Repeat("b", 128)
	if _, err := closure([]string{id33, id128}, map[string][]string{id128: {id33}}); err != nil {
		t.Fatalf("closure with 33B and 128B IDs must pass: %v", err)
	}
	id129 := strings.Repeat("c", 129)
	if _, err := closure([]string{id129}, nil); err == nil {
		t.Fatal("closure with 129B ID must return error")
	}
}

func TestCheckWorkNegativePaths(t *testing.T) {
	newFixture := func(t *testing.T, tasks []map[string]any, defaultStop, conf string) string {
		t.Helper()
		dir := t.TempDir()
		for _, sub := range []string{"plan", "docs"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "docs", "spec.md"), []byte("# Spec\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docs", "conformance.md"), []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{
			"schema":       "eventum.work/v1",
			"default_stop": defaultStop,
			"tasks":        tasks,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "plan", "tasks.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	conf := "| C01 | test |\n"

	// Valid baseline passes.
	okDir := newFixture(t, []map[string]any{
		{"id": "T0", "milestone": "M0", "needs": []string{}, "owns": []string{"pkg/a/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
		{"id": "T1", "milestone": "M1", "needs": []string{"T0"}, "owns": []string{"pkg/a/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
	}, "T1", conf)
	var out bytes.Buffer
	if err := checkWork(okDir, &out); err != nil {
		t.Fatalf("expected valid work fixture to pass: %v", err)
	}

	// Concurrent scope conflict rejected.
	conflictDir := newFixture(t, []map[string]any{
		{"id": "T0", "milestone": "M0", "needs": []string{}, "owns": []string{"pkg/a/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
		{"id": "T1", "milestone": "M0", "needs": []string{}, "owns": []string{"pkg/a/sub.go"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
		{"id": "T2", "milestone": "M1", "needs": []string{"T0", "T1"}, "owns": []string{"pkg/b/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
	}, "T2", conf)
	if err := checkWork(conflictDir, &out); err == nil || !strings.Contains(err.Error(), "concurrent scope conflict") {
		t.Fatalf("expected concurrent scope conflict, got: %v", err)
	}

	// V1 gate excluding a core ticket rejected.
	gateDir := newFixture(t, []map[string]any{
		{"id": "T0", "milestone": "M0", "needs": []string{}, "owns": []string{"pkg/a/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
		{"id": "T1", "milestone": "M1", "needs": []string{}, "owns": []string{"pkg/b/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
	}, "T0", conf)
	if err := checkWork(gateDir, &out); err == nil || !strings.Contains(err.Error(), "v1 gate") {
		t.Fatalf("expected v1 gate error, got: %v", err)
	}

	// Coverage mismatch rejected.
	covDir := newFixture(t, []map[string]any{
		{"id": "T0", "milestone": "M0", "needs": []string{}, "owns": []string{"pkg/a/"}, "spec": "docs/spec.md", "checks": []string{"C01"}, "done": "pass"},
	}, "T0", "| C01 | test |\n| C02 | extra |\n")
	if err := checkWork(covDir, &out); err == nil || !strings.Contains(err.Error(), "coverage reference mismatch") {
		t.Fatalf("expected coverage mismatch, got: %v", err)
	}
}

func TestCheckExamplesNegativePaths(t *testing.T) {
	writePair := func(t *testing.T, reg, scen any) string {
		t.Helper()
		dir := t.TempDir()
		ex := filepath.Join(dir, "examples")
		if err := os.MkdirAll(ex, 0o755); err != nil {
			t.Fatal(err)
		}
		regBytes, _ := json.Marshal(reg)
		scenBytes, _ := json.Marshal(scen)
		if err := os.WriteFile(filepath.Join(ex, "registry.json"), regBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ex, "scenarios.json"), scenBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	baseReg := func() map[string]any {
		return map[string]any{
			"targets":     []map[string]any{{"id": "lint"}, {"id": "test"}},
			"graphs":      []map[string]any{{"id": "release"}},
			"workflows":   []map[string]any{{"id": "audit", "on": map[string]any{}, "steps": []map[string]any{{"id": "s1", "target": "lint", "after": []string{}}}}},
			"maintenance": []map[string]any{{"graph": "release", "claim": "src", "target": "lint"}},
		}
	}
	baseScen := func() map[string]any {
		return map[string]any{
			"registry": "registry.json",
			"claims":   []map[string]any{{"id": "src", "deps": []string{}}},
			"cases": []map[string]any{
				{
					"id": "c1",
					"steps": []map[string]any{
						{"do": "start", "expect": map[string]any{"starts": []string{"lint", "test"}}},
						{"do": "accept", "run": "lint:1", "expect": map[string]any{"starts": []string{}}},
					},
				},
			},
		}
	}

	var out bytes.Buffer
	if err := checkExamples(writePair(t, baseReg(), baseScen()), &out); err != nil {
		t.Fatalf("valid example fixture failed: %v", err)
	}

	// Ambiguous workflow trigger (both on and schedule).
	ambig := baseReg()
	ambig["workflows"] = []map[string]any{{
		"id": "audit", "on": map[string]any{}, "schedule": map[string]any{}, "steps": []map[string]any{},
	}}
	if err := checkExamples(writePair(t, ambig, baseScen()), &out); err == nil || !strings.Contains(err.Error(), "ambiguous trigger") {
		t.Fatalf("expected ambiguous trigger error, got: %v", err)
	}

	// Unknown handle.
	badRun := baseScen()
	badRun["cases"].([]map[string]any)[0]["steps"].([]map[string]any)[1]["run"] = "lint:2"
	if err := checkExamples(writePair(t, baseReg(), badRun), &out); err == nil || !strings.Contains(err.Error(), "unknown handle") {
		t.Fatalf("expected unknown handle error, got: %v", err)
	}

	// Unsorted starts.
	unsorted := baseScen()
	unsorted["cases"].([]map[string]any)[0]["steps"].([]map[string]any)[0]["expect"].(map[string]any)["starts"] = []string{"test", "lint"}
	if err := checkExamples(writePair(t, baseReg(), unsorted), &out); err == nil || !strings.Contains(err.Error(), "starts not sorted") {
		t.Fatalf("expected unsorted starts error, got: %v", err)
	}
}

func TestCheckLinksNegativePath(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "DESIGN.md"), []byte("Ok [ext](https://example.com) and [doc](docs/ok.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "IMPLEMENTATION.md"), []byte("Good\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "ok.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := checkLinks(dir, &out); err != nil {
		t.Fatalf("valid links rejected: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "IMPLEMENTATION.md"), []byte("Bad [missing](docs/nope.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLinks(dir, &out); err == nil || !strings.Contains(err.Error(), "broken link") {
		t.Fatalf("expected broken link error, got: %v", err)
	}
}

func TestPolicyDecisionsDirectly(t *testing.T) {
	in, err := policy.NewDocLinkInput(false, false)
	if err != nil {
		t.Fatal(err)
	}
	v, err := policy.EvalDocLink(in)
	if err != nil {
		t.Fatal(err)
	}
	if v != policy.ValidationVerdictVerdictBrokenLink {
		t.Fatalf("got %d, want BrokenLink", v)
	}

	trig, err := policy.NewWorkflowTriggerInput(false, false)
	if err != nil {
		t.Fatal(err)
	}
	tv, err := policy.EvalWorkflowTrigger(trig)
	if err != nil {
		t.Fatal(err)
	}
	if tv != policy.ValidationVerdictVerdictAmbiguousTrigger {
		t.Fatalf("got %d, want AmbiguousTrigger", tv)
	}
}

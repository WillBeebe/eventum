package maintenance_test

import (
	"context"
	"slices"
	"testing"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/testkit"
)

const p4RegistryJSON = `{
  "schema": "eventum.registry/v1",
  "namespace": "p4",
  "limits": {"active": 4, "daily_starts": 100, "root_starts": 256, "depth": 16},
  "targets": [
    {"id":"check-build", "pipeline":"p4-build-v1", "verify":"accepted"},
    {"id":"check-test", "pipeline":"p4-test-v1", "verify":"accepted"},
    {"id":"check-release", "pipeline":"p4-release-v1", "verify":"accepted"},
    {"id":"check-docs", "pipeline":"p4-docs-v1", "verify":"accepted"},
    {"id":"publish-release", "pipeline":"p4-pub-v1", "verify":"accepted"}
  ],
  "graphs": [{"id":"pipeline", "epoch":1, "storage_alias":"pipeline-local"}],
  "workflows": [
    {
      "id":"daily", "version":1, "deadline_s":3600,
      "schedule":{"cron":"0 9 * * *", "zone":"UTC", "misfire":"coalesce"},
      "steps":[{"id":"ship", "target":"publish-release", "input":[], "after":[],
        "requires_fresh":{"graph":"pipeline", "claims":["release"], "on_stale":"revalidate_and_resume"}}]
    }
  ],
  "maintenance":[
    {"graph":"pipeline", "claim":"build", "target":"check-build", "node":"verify", "ttl_s":86400, "attempts":2, "deadline_s":900},
    {"graph":"pipeline", "claim":"test", "target":"check-test", "node":"verify", "ttl_s":14400, "attempts":2, "deadline_s":900},
    {"graph":"pipeline", "claim":"release", "target":"check-release", "node":"decision", "ttl_s":3600, "attempts":1, "deadline_s":1200},
    {"graph":"pipeline", "claim":"docs", "target":"check-docs", "node":"verify", "ttl_s":604800, "attempts":1, "deadline_s":900}
  ]
}`

const p4ScenariosJSON = `{
  "schema": "eventum.scenarios/v1",
  "registry": "registry.json",
  "at": "2030-01-01T09:00:00Z",
  "graph": "pipeline",
  "claims": [
    {"id":"build", "revision":1, "deps":[], "ttl_s":86400},
    {"id":"test", "revision":1, "deps":["build"], "ttl_s":14400},
    {"id":"release", "revision":1, "deps":["test"], "ttl_s":3600},
    {"id":"docs-src", "revision":1, "deps":[], "ttl_s":604800},
    {"id":"docs", "revision":1, "deps":["docs-src"], "ttl_s":604800}
  ],
  "cases": [
    {
      "id": "moving-input-cascade",
      "steps": [
        {"do":"revise", "claim":"build", "expect":{"starts":["check-test"], "stale":["release","test"]}},
        {"do":"revise", "claim":"build", "expect":{"starts":[]}},
        {"do":"accept", "run":"check-test:1", "expect":{"starts":["check-test"], "outcome":"superseded"}},
        {"do":"accept", "run":"check-test:2", "expect":{"starts":["check-release"], "stale":["release"]}},
        {"do":"accept", "run":"check-release:1", "expect":{"starts":[], "stale":[], "revisions":{"build":3,"docs":1,"docs-src":1,"release":2,"test":2}}}
      ]
    },
    {
      "id": "expiry-equality",
      "steps": [
        {"do":"advance", "seconds":3599, "expect":{"starts":[]}},
        {"do":"advance", "seconds":1, "expect":{"starts":["check-release"], "stale":["release"]}},
        {"do":"restart", "expect":{"starts":[]}},
        {"do":"accept", "run":"check-release:1", "expect":{"starts":[], "stale":[], "revisions":{"release":2,"docs":1,"docs-src":1}}}
      ]
    },
    {
      "id": "revocation-quarantine",
      "steps": [
        {"do":"revoke", "claim":"build", "expect":{"starts":[], "quarantined":["build","release","test"]}},
        {"do":"trigger_daily", "expect":{"starts":[], "workflow":"blocked"}}
      ]
    }
  ]
}`

func TestP4_VestigiumBuildTestReleaseAndIndependentDocs(t *testing.T) {
	ctx := context.Background()
	rawReg := []byte(p4RegistryJSON)
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("DecodeRegistry: %v", err)
	}
	suite, err := contract.DecodeScenarios([]byte(p4ScenariosJSON))
	if err != nil {
		t.Fatalf("DecodeScenarios: %v", err)
	}
	if err := contract.ValidateScenariosWithRegistry(suite, reg); err != nil {
		t.Fatalf("ValidateScenariosWithRegistry: %v", err)
	}

	runner := testkit.ScenarioRunner{}
	for _, tc := range suite.Cases {
		tc := tc
		t.Run(tc.ID, func(t *testing.T) {
			h := engine.NewScenarioHarness(rawReg)
			defer func() { _ = h.Close() }()

			res, err := runner.RunCase(ctx, reg, suite, tc, h)
			if err != nil {
				t.Fatalf("RunCase(%s): %v", tc.ID, err)
			}
			if !res.Passed() {
				t.Fatalf("case %s mismatches:\n%s", tc.ID, testkit.FormatStepMismatches(res.Mismatches))
			}

			if tc.ID != "revocation-quarantine" && !h.UsingRealVestigium() {
				t.Fatalf("case %s expected real on-disk Vestigium graph execution", tc.ID)
			}

			for i, step := range h.ActionLog() {
				// Independent docs branch must experience ZERO unrelated executions, stales, or revocations.
				if slices.Contains(step.Starts, "check-docs") || slices.Contains(step.Starts, "docs") {
					t.Fatalf("%s step %d unexpectedly started unrelated docs target: %+v", tc.ID, i, step)
				}
				if slices.Contains(step.Stale, "docs") || slices.Contains(step.Stale, "docs-src") {
					t.Fatalf("%s step %d unexpectedly marked unrelated docs stale: %+v", tc.ID, i, step)
				}
				if slices.Contains(step.Quarantined, "docs") || slices.Contains(step.Quarantined, "docs-src") {
					t.Fatalf("%s step %d unexpectedly quarantined unrelated docs: %+v", tc.ID, i, step)
				}
				if step.Revisions["docs"] != 1 || step.Revisions["docs-src"] != 1 {
					t.Fatalf("%s step %d mutated unrelated docs revisions: %+v", tc.ID, i, step.Revisions)
				}
			}
		})
	}
}

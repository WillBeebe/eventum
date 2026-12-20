package contract

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExamplesDecodeStrictly(t *testing.T) {
	regPath := filepath.Join("..", "examples", "registry.json")
	regRaw, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}
	reg, err := DecodeRegistry(regRaw)
	if err != nil {
		t.Fatalf("DecodeRegistry(examples/registry.json) failed: %v", err)
	}
	norm, err := NormalizeRegistry(reg)
	if err != nil {
		t.Fatalf("NormalizeRegistry failed: %v", err)
	}
	if err := ValidateDigest(norm.Digest); err != nil {
		t.Fatalf("invalid normalized registry digest: %v", err)
	}
	if norm.CompilerVersion != CompilerVersionV1 {
		t.Fatalf("compiler version = %q, want %q", norm.CompilerVersion, CompilerVersionV1)
	}
	// 6 targets (unresolved pipelines) + 1 graph (unresolved storage_alias) = 7 aliases offline.
	if len(norm.UnresolvedAliases) != 7 {
		t.Fatalf("unresolved aliases = %d (%+v), want 7", len(norm.UnresolvedAliases), norm.UnresolvedAliases)
	}

	// Reordering registry entries must produce the exact same normalized digest.
	reordered := reg
	reordered.Targets = []TargetSpec{reg.Targets[5], reg.Targets[3], reg.Targets[1], reg.Targets[4], reg.Targets[2], reg.Targets[0]}
	reordered.Maintenance = []MaintenanceSpec{reg.Maintenance[2], reg.Maintenance[0], reg.Maintenance[1]}
	reordered.Workflows = []WorkflowSpec{reg.Workflows[1], reg.Workflows[0]}
	norm2, err := NormalizeRegistry(reordered)
	if err != nil {
		t.Fatalf("NormalizeRegistry(reordered) failed: %v", err)
	}
	if norm.Digest != norm2.Digest {
		t.Fatalf("reordered registry produced different digest: %s vs %s", norm.Digest, norm2.Digest)
	}

	scenPath := filepath.Join("..", "examples", "scenarios.json")
	scenRaw, err := os.ReadFile(scenPath)
	if err != nil {
		t.Fatalf("read examples/scenarios.json: %v", err)
	}
	suite, err := DecodeScenarios(scenRaw)
	if err != nil {
		t.Fatalf("DecodeScenarios(examples/scenarios.json) failed: %v", err)
	}
	if len(suite.Cases) != 6 {
		t.Fatalf("expected 6 scenario cases, got %d", len(suite.Cases))
	}
	if err := ValidateScenariosWithRegistry(suite, reg); err != nil {
		t.Fatalf("ValidateScenariosWithRegistry failed: %v", err)
	}

	// Verify exact distinction between omitted stale (nil) and explicit "stale":[] (non-nil empty).
	moving := suite.Cases[1]
	if moving.ID != "moving-input" {
		t.Fatalf("expected moving-input case, got %q", moving.ID)
	}
	if moving.Steps[1].Expect.Stale != nil {
		t.Fatalf("step 1 omitted stale should be nil, got %v", *moving.Steps[1].Expect.Stale)
	}
	lastStep := moving.Steps[len(moving.Steps)-1]
	if lastStep.Expect.Stale == nil || len(*lastStep.Expect.Stale) != 0 {
		t.Fatalf("last step explicit stale:[] should be non-nil empty slice, got %v", lastStep.Expect.Stale)
	}
}

func TestDecodeEvent_ValidAndInvalidVariants(t *testing.T) {
	valid := []byte(`{
		"schema":"eventum.event/v1",
		"namespace":"demo",
		"source":"builds",
		"id":"build-42-accepted",
		"type":"build.accepted",
		"subject":"build-42",
		"occurred_at":"2030-01-01T09:00:00Z",
		"correlation":"build-42",
		"data":{"artifact_ref":"art-42","count":42,"ok":true}
	}`)
	ev, err := DecodeEvent(valid)
	if err != nil {
		t.Fatalf("DecodeEvent(valid) failed: %v", err)
	}
	if got, ok := ev.Data["count"].(int64); !ok || got != 42 {
		t.Fatalf("ev.Data[count] = %T(%v), want int64(42)", ev.Data["count"], ev.Data["count"])
	}

	invalids := []struct {
		name   string
		raw    string
		reason ReasonCode
	}{
		{
			name:   "wrong_schema",
			raw:    `{"schema":"eventum.event/v2","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonUnsupportedSchema,
		},
		{
			name:   "unknown_spoofed_seq",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","seq":99}`,
			reason: ReasonUnknownField,
		},
		{
			name:   "wrong_case_field",
			raw:    `{"Schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonUnknownField,
		},
		{
			name:   "duplicate_key",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonDuplicateKey,
		},
		{
			name:   "float_in_data",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","data":{"score":0.5}}`,
			reason: ReasonFloatNotAllowed,
		},
		{
			name:   "non_utc_offset",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00+00:00"}`,
			reason: ReasonInvalidTimestamp,
		},
		{
			name:   "uppercase_topic",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"Build.Accepted","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonInvalidTopic,
		},
		{
			name:   "bad_id_slash",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"../etc/passwd","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "null_subject",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","subject":null,"occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "empty_subject",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","subject":"","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "empty_correlation",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","correlation":"","occurred_at":"2030-01-01T09:00:00Z"}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "trailing_data",
			raw:    `{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"e1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"} {}`,
			reason: ReasonTrailingData,
		},
	}

	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeEvent([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.reason)
			}
			if !IsReason(err, tc.reason) {
				t.Fatalf("expected reason %q, got %q (%v)", tc.reason, ReasonOf(err), err)
			}
		})
	}
}

func TestDecodeRegistry_InvalidVariants(t *testing.T) {
	invalids := []struct {
		name   string
		raw    string
		reason ReasonCode
	}{
		{
			name:   "unknown_field",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"extra":true}`,
			reason: ReasonUnknownField,
		},
		{
			name:   "both_on_and_schedule",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"schedule":{"cron":"0 9 * * *","zone":"UTC","misfire":"skip"},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "step_cycle",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"a","target":"t","input":[],"after":["b"]},{"id":"b","target":"t","input":[],"after":["a"]}]}]}`,
			reason: ReasonCycleDetected,
		},
		{
			name:   "missing_target_ref",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"a","target":"missing","input":[],"after":[]}]}]}`,
			reason: ReasonMissingReference,
		},
		{
			name:   "non_utc_schedule",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"schedule":{"cron":"0 9 * * *","zone":"America/New_York","misfire":"skip"},"steps":[{"id":"a","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidCron,
		},
		{
			name:   "cron_both_dom_and_dow",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"schedule":{"cron":"0 9 1 * 1","zone":"UTC","misfire":"skip"},"steps":[{"id":"a","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidCron,
		},
		{
			name:   "maintenance_completed_verify_rejected",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"completed"}],"graphs":[{"id":"g","epoch":1,"storage_alias":"g-local"}],"maintenance":[{"graph":"g","claim":"c","target":"t","node":"n","ttl_s":60,"attempts":1,"deadline_s":60}]}`,
			reason: ReasonVerifyLevelLow,
		},
		{
			name:   "duplicate_storage_alias",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"graphs":[{"id":"g1","epoch":1,"storage_alias":"same"},{"id":"g2","epoch":1,"storage_alias":"same"}]}`,
			reason: ReasonDuplicateKey,
		},
		{
			name:   "explicit_zero_limit_active",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","limits":{"active":0},"targets":[]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "explicit_zero_limit_max_journal_bytes",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","limits":{"max_journal_bytes":0},"targets":[]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "explicit_zero_graph_sweep_interval",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"graphs":[{"id":"g1","epoch":1,"storage_alias":"a","sweep_interval_s":0}]}`,
			reason: ReasonInvalidDuration,
		},
		{
			name:   "explicit_zero_step_attempts",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"s1","target":"t","input":[],"after":[],"attempts":0}]}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "explicit_zero_step_deadline_s",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"s1","target":"t","input":[],"after":[],"deadline_s":0}]}]}`,
			reason: ReasonInvalidDuration,
		},
		{
			name:   "explicit_zero_guard_wait_deadline_s",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"graphs":[{"id":"g","epoch":1,"storage_alias":"a"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"s1","target":"t","input":[],"after":[],"requires_fresh":{"graph":"g","claims":["c1"],"on_stale":"block","wait_deadline_s":0}}]}]}`,
			reason: ReasonInvalidDuration,
		},
		{
			name:   "explicit_zero_catch_up_limit",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"schedule":{"cron":"0 9 * * *","zone":"UTC","misfire":"catch_up","catch_up_limit":0},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidCron,
		},
		{
			name:   "explicit_zero_maintenance_concurrency",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"graphs":[{"id":"g","epoch":1,"storage_alias":"a"}],"maintenance":[{"graph":"g","claim":"c","target":"t","node":"n","ttl_s":60,"attempts":1,"deadline_s":60,"concurrency":0}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "explicit_zero_peer_max_hops",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"peers":[{"id":"p1","audience":"a1","export_topics":[],"max_hops":0}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "schedule_at_with_misfire",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"schedule":{"at":"2030-01-01T09:00:00Z","zone":"UTC","misfire":"skip"},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidCron,
		},
		{
			name:   "schedule_at_with_catch_up_limit",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"schedule":{"at":"2030-01-01T09:00:00Z","zone":"UTC","catch_up_limit":5},"steps":[{"id":"s1","target":"t","input":[],"after":[]}]}]}`,
			reason: ReasonInvalidCron,
		},
		{
			name:   "omitted_step_input",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"s1","target":"t","after":[]}]}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "omitted_step_after",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"t","pipeline":"p","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"s","type":"a.b"},"steps":[{"id":"s1","target":"t","input":[]}]}]}`,
			reason: ReasonInvalidRegistry,
		},
		{
			name:   "omitted_peer_export_topics",
			raw:    `{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"peers":[{"id":"p1","audience":"a1"}]}`,
			reason: ReasonInvalidRegistry,
		},
	}

	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRegistry([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.reason)
			}
			if !IsReason(err, tc.reason) {
				t.Fatalf("expected reason %q, got %q (%v)", tc.reason, ReasonOf(err), err)
			}
		})
	}
}

func TestDecodeScenarios_InvalidVariants(t *testing.T) {
	invalids := []struct {
		name   string
		raw    string
		reason ReasonCode
	}{
		{
			name:   "unsorted_starts",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"source","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"publish","id":"e1","expect":{"starts":["test","lint"]}}]}]}`,
			reason: ReasonInvalidScenario,
		},
		{
			name:   "unknown_handle",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"source","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"accept","run":"lint:1","expect":{"starts":[]}}]}]}`,
			reason: ReasonMissingReference,
		},
		{
			name:   "claim_cycle",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"deps":["b"],"ttl_s":60},{"id":"b","revision":1,"deps":["a"],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[]}}]}]}`,
			reason: ReasonCycleDetected,
		},
		{
			name:   "null_stale",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[],"stale":null}}]}]}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "omitted_claims",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[]}}]}]}`,
			reason: ReasonInvalidScenario,
		},
		{
			name:   "omitted_claim_deps",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[]}}]}]}`,
			reason: ReasonInvalidScenario,
		},
		{
			name:   "duplicate_in_stale_set",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[],"stale":["a","a"]}}]}]}`,
			reason: ReasonDuplicateKey,
		},
		{
			name:   "duplicate_in_quarantined_set",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","expect":{"starts":[],"quarantined":["a","a"]}}]}]}`,
			reason: ReasonDuplicateKey,
		},
		{
			name:   "explicit_zero_seconds",
			raw:    `{"schema":"eventum.scenarios/v1","registry":"registry.json","at":"2030-01-01T09:00:00Z","graph":"release","claims":[{"id":"a","revision":1,"deps":[],"ttl_s":60}],"cases":[{"id":"c1","steps":[{"do":"sweep","seconds":0,"expect":{"starts":[]}}]}]}`,
			reason: ReasonInvalidDuration,
		},
	}
	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeScenarios([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.reason)
			}
			if !IsReason(err, tc.reason) {
				t.Fatalf("expected reason %q, got %q (%v)", tc.reason, ReasonOf(err), err)
			}
		})
	}
}

func TestReservedTopicsAndTraceAndFederationCodecs(t *testing.T) {
	for _, topic := range []string{
		"eventum.health",
		"vestigium.claim.revised",
		"workflow.succeeded",
		"effect.accepted",
		"timer.fired",
		"admission.deferred",
	} {
		if !IsReservedTopic(topic) {
			t.Fatalf("expected %q to be reserved", topic)
		}
	}
	if IsReservedTopic("build.accepted") {
		t.Fatal("build.accepted must not be reserved")
	}

	traceRaw := []byte(`{
		"schema":"eventum.trace/v1",
		"case_id":"join",
		"seed":42,
		"registry_digest":"` + string(vecSrc7Digest) + `",
		"records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"ingress","namespace":"demo","run_key":"` + string(vecRunKey) + `"}],
		"final_state_digest":"` + string(vecBld1Digest) + `"
	}`)
	if _, err := DecodeTrace(traceRaw); err != nil {
		t.Fatalf("DecodeTrace failed: %v", err)
	}

	fedRaw := []byte(`{
		"schema":"eventum.federation/v1",
		"frame_kind":"dispatch",
		"origin_authority":"peer-a",
		"destination_peer":"peer-b",
		"namespace":"demo",
		"source":"builds",
		"seq":1,
		"key":"` + string(vecEffectKey) + `",
		"hop_budget":2,
		"policy_digest":"` + string(vecBindingDigest) + `",
		"expires_at":"2030-01-01T10:00:00Z",
		"epoch":1,
		"audience":"peer-b",
		"payload":{"artifact_ref":"art-42","attempt":1}
	}`)
	frame, err := DecodeFederationFrame(fedRaw)
	if err != nil {
		t.Fatalf("DecodeFederationFrame failed: %v", err)
	}
	if got, ok := frame.Payload["attempt"].(int64); !ok || got != 1 {
		t.Fatalf("frame.Payload[attempt] = %T(%v), want int64(1)", frame.Payload["attempt"], frame.Payload["attempt"])
	}

	// Verify omitted hop_budget is rejected in federation frame.
	fedMissingHop := []byte(`{
		"schema":"eventum.federation/v1",
		"frame_kind":"dispatch",
		"origin_authority":"peer-a",
		"destination_peer":"peer-b",
		"namespace":"demo",
		"source":"builds",
		"seq":1,
		"key":"` + string(vecEffectKey) + `",
		"policy_digest":"` + string(vecBindingDigest) + `",
		"expires_at":"2030-01-01T10:00:00Z",
		"epoch":1,
		"audience":"peer-b"
	}`)
	if _, err := DecodeFederationFrame(fedMissingHop); !IsReason(err, ReasonInvalidJSON) {
		t.Fatalf("expected omitted hop_budget rejection, got %v", err)
	}
}

func TestDecodeTrace_InvalidVariants(t *testing.T) {
	dig := string(vecSrc7Digest)
	invalids := []struct {
		name   string
		raw    string
		reason ReasonCode
	}{
		{
			name:   "omitted_records",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `"}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "unknown_record_kind",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"bogus"}]}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "empty_record_kind",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":""}]}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "negative_step_index",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"step_index":-1,"at":"2030-01-01T09:00:00Z","kind":"ingress"}]}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "negative_attempt",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"attempt":-2,"at":"2030-01-01T09:00:00Z","kind":"start"}]}`,
			reason: ReasonInvalidJSON,
		},
		{
			name:   "invalid_run_key",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"decision","run_key":"not-hex"}]}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "invalid_state_digest",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"decision","state_digest":"ZZZZ"}]}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "invalid_case_id",
			raw:    `{"schema":"eventum.trace/v1","case_id":"bad/id","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[]}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "invalid_namespace",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"ingress","namespace":"bad/ns"}]}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "invalid_handle",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"seq":1,"at":"2030-01-01T09:00:00Z","kind":"start","handle":"../escape"}]}`,
			reason: ReasonInvalidID,
		},
		{
			name:   "omitted_record_seq",
			raw:    `{"schema":"eventum.trace/v1","registry_digest":"` + dig + `","final_state_digest":"` + dig + `","records":[{"at":"2030-01-01T09:00:00Z","kind":"ingress"}]}`,
			reason: ReasonInvalidJSON,
		},
	}

	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeTrace([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.reason)
			}
			if !IsKind(err, ErrKindInvalid) {
				t.Fatalf("expected ErrKindInvalid, got %q (%v)", ErrorKindOf(err), err)
			}
			if !IsReason(err, tc.reason) {
				t.Fatalf("expected reason %q, got %q (%v)", tc.reason, ReasonOf(err), err)
			}
		})
	}
}

func TestFrozenPortInterfacesCompile(t *testing.T) {
	// Compile-time check that all required frozen port names exist in package contract.
	var (
		_ Reducer
		_ Store
		_ DecisionCommitter
		_ JournalPort
		_ BackupPort
		_ Executor
		_ ClaimStore
		_ ClaimPort
		_ Clock
		_ GuardPort
		_ AdminPort
		_ Authorizer
		_ Authz
		_ SchedulerLock
		_ SchedulerLocker
		_ SchedulerPort
		_ CrashHook
		_ PeerTransport
	)
}

func TestSchemaFilesAreStrictValidJSON(t *testing.T) {
	files := []string{
		"event.v1.schema.json",
		"registry.v1.schema.json",
		"scenarios.v1.schema.json",
		"trace.v1.schema.json",
		"federation.v1.schema.json",
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join("..", "schemas", name))
		if err != nil {
			t.Fatalf("read schemas/%s: %v", name, err)
		}
		if err := ValidateStrictJSON(raw, DefaultDocumentJSONOptions()); err != nil {
			t.Fatalf("schemas/%s failed strict JSON validation: %v", name, err)
		}
	}
}

func FuzzDecodeEvent(f *testing.F) {
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b42","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","data":{"n":1}}`))
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b42","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","seq":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ev, err := DecodeEvent(data)
		if err != nil {
			return
		}
		if _, err := EventContentDigest(ev); err != nil {
			t.Fatalf("validated event failed EventContentDigest: %v", err)
		}
	})
}

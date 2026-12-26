package trigger_test

import (
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/trigger"
)

func TestExperimentFactValidationAndSyntheticParity(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 6, 0, 10, 0, time.UTC)

	// 1. All 5 valid experiment trigger fact envelopes matching T01 fixtures.
	validRawPayloads := []struct {
		topic   string
		rawJSON string
	}{
		{
			topic: trigger.TopicJobSettled,
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "nectere-feed",
				"id": "nectere.seq-101.gen-1",
				"type": "experiment.job_settled",
				"subject": "exp-dual-google-verify-std",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"node_id": "exp-dual-google-verify-std",
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "nectere-completion:seq-101",
					"runtime_epoch": 2,
					"source_kind": "product",
					"source_seq": 101,
					"terminal_gen": 1
				}
			}`,
		},
		{
			topic: trigger.TopicEvidenceImported,
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.import.rev-1.seq-101",
				"type": "experiment.evidence_imported",
				"subject": "exp-dual-google-verify-std",
				"occurred_at": "2026-12-26T06:00:12Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"imported_count": 1,
					"node_id": "exp-dual-google-verify-std",
					"payload_digest": "2222222222222222222222222222222222222222222222222222222222222222",
					"record_ref": "tatrix-cursor:tatrix-synth-v1:101"
				}
			}`,
		},
		{
			topic: trigger.TopicCapacityReturned,
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.capacity.slot-freed-1",
				"type": "experiment.capacity_returned",
				"subject": "queue-slack-first",
				"occurred_at": "2026-12-26T06:00:20Z",
				"correlation": "standalone-queue-policy-v1",
				"data": {
					"available_slots": 1,
					"campaign_id": "standalone-queue-policy-v1",
					"graph_revision": 1,
					"payload_digest": "3333333333333333333333333333333333333333333333333333333333333333",
					"record_ref": "tatrix-op:op-synth-001"
				}
			}`,
		},
		{
			topic: trigger.TopicOperatorStateChanged,
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "operator-cli",
				"id": "operator.pause.rev-1.001",
				"type": "experiment.operator_state_changed",
				"subject": "standalone-queue-policy-v1",
				"occurred_at": "2026-12-26T06:00:30Z",
				"correlation": "standalone-queue-policy-v1",
				"data": {
					"action": "pause",
					"campaign_id": "standalone-queue-policy-v1",
					"graph_revision": 1,
					"paused": true,
					"payload_digest": "4444444444444444444444444444444444444444444444444444444444444444",
					"record_ref": "tatrix-journal:seq-4"
				}
			}`,
		},
		{
			topic: trigger.TopicRetryDue,
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "eventum-local",
				"id": "eventum.retry.op-synth-002.attempt-2",
				"type": "experiment.retry_due",
				"subject": "exp-free-flash-precheck",
				"occurred_at": "2026-12-26T06:01:00Z",
				"correlation": "atlas-verify-1",
				"data": {
					"attempt": 2,
					"campaign_id": "atlas-verify-1",
					"graph_revision": 2,
					"node_id": "exp-free-flash-precheck",
					"payload_digest": "5555555555555555555555555555555555555555555555555555555555555555",
					"record_ref": "tatrix-op:op-synth-002"
				}
			}`,
		},
	}

	seenTopics := make(map[string]bool)
	for _, tc := range validRawPayloads {
		ev, fact, err := trigger.DecodeExperimentFact([]byte(tc.rawJSON))
		if err != nil {
			t.Fatalf("DecodeExperimentFact(%s) unexpected error: %v", tc.topic, err)
		}
		if fact.Topic != tc.topic || ev.Type != tc.topic {
			t.Fatalf("topic mismatch: got (%q, %q), want %q", fact.Topic, ev.Type, tc.topic)
		}
		if fact.CampaignID != ev.Correlation || fact.RecordRef == "" || contract.ValidateDigest(fact.PayloadDigest) != nil {
			t.Fatalf("invalid projected fact: %+v", fact)
		}
		seenTopics[tc.topic] = true
	}
	for _, topic := range trigger.ExperimentFactTopics() {
		if !seenTopics[topic] {
			t.Fatalf("missing test coverage for topic %q", topic)
		}
	}

	// Builder round-trip for ExperimentFact.Event().
	seq := int64(7)
	ev, err := (trigger.ExperimentFact{
		Topic:         trigger.TopicJobSettled,
		Source:        "nectere-feed",
		ID:            "fact.builder-1",
		OccurredAt:    t0,
		CampaignID:    "atlas-verify-1",
		GraphRevision: 3,
		RecordRef:     "tatrix:seq-7",
		PayloadDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		NodeID:        "exp-dual-google-verify-std",
		SourceSeq:     &seq,
	}).Event()
	if err != nil {
		t.Fatalf("ExperimentFact.Event: %v", err)
	}
	if err := trigger.ValidateExperimentFact(ev); err != nil {
		t.Fatalf("ValidateExperimentFact(built): %v", err)
	}

	// Reject invalid envelopes: float, invalid colon ID, raw trial payloads, correlation mismatch, bad digest.
	invalidCases := []struct {
		name       string
		rawJSON    string
		wantReason contract.ReasonCode
	}{
		{
			name: "float_rejected",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "nectere-feed",
				"id": "nectere.bad-float-1",
				"type": "experiment.job_settled",
				"subject": "exp-dual-google-verify-std",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "nectere-completion:seq-101",
					"wtu_consumed_est": 820.5
				}
			}`,
			wantReason: contract.ReasonFloatNotAllowed,
		},
		{
			name: "invalid_id_colon",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "nectere-feed",
				"id": "nectere:colon-not-allowed:1",
				"type": "experiment.job_settled",
				"subject": "exp-dual-google-verify-std",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "nectere-completion:seq-101"
				}
			}`,
			wantReason: contract.ReasonInvalidID,
		},
		{
			name: "raw_trial_data_forbidden",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.raw-leak-1",
				"type": "experiment.evidence_imported",
				"subject": "atlas-verify-1",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "tatrix-cursor:1",
					"meta": {"prompt": "raw user text must not be stored in eventum"}
				}
			}`,
			wantReason: contract.ReasonRejected,
		},
		{
			name: "correlation_mismatch",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.corr-mismatch-1",
				"type": "experiment.capacity_returned",
				"subject": "atlas-verify-1",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "other-campaign",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "tatrix-op:1"
				}
			}`,
			wantReason: contract.ReasonInvalidID,
		},
		{
			name: "unknown_topic",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.bad-topic-1",
				"type": "experiment.unknown_fact",
				"subject": "atlas-verify-1",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "tatrix-op:1"
				}
			}`,
			wantReason: contract.ReasonInvalidTopic,
		},
		{
			name: "oversized_string",
			rawJSON: `{
				"schema": "eventum.event/v1",
				"namespace": "catena-experiments",
				"source": "ada-tatrix",
				"id": "tatrix.big-blob-1",
				"type": "experiment.evidence_imported",
				"subject": "atlas-verify-1",
				"occurred_at": "2026-12-26T06:00:10Z",
				"correlation": "atlas-verify-1",
				"data": {
					"campaign_id": "atlas-verify-1",
					"graph_revision": 1,
					"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
					"record_ref": "tatrix-cursor:1",
					"note": "` + strings.Repeat("x", 1100) + `"
				}
			}`,
			wantReason: contract.ReasonEnvelopeTooLarge,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := trigger.DecodeExperimentFact([]byte(tc.rawJSON))
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.wantReason)
			}
			if !contract.IsReason(err, tc.wantReason) {
				t.Fatalf("expected reason %q, got %v", tc.wantReason, err)
			}
		})
	}

	// Ack receipt round-trip.
	rec := trigger.FormatAckReceipt(42, "batch-done")
	parsedSeq, ok := trigger.ParseAckReceipt(rec)
	if !ok || parsedSeq != 42 {
		t.Fatalf("ParseAckReceipt(%q) = (%d, %v), want (42, true)", rec, parsedSeq, ok)
	}
	if _, ok := trigger.ParseAckReceipt("plain-receipt"); ok {
		t.Fatalf("expected plain receipt not to parse as structured seq ack")
	}
}

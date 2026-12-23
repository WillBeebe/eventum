package contract

import (
	"testing"

	"github.com/WillBeebe/eventum/contract/internal/farijcs"
	"github.com/WillBeebe/eventum/contract/internal/faripolicy"
	"github.com/WillBeebe/eventum/contract/internal/fariregistry"
	"github.com/WillBeebe/eventum/contract/internal/fariscenarios"
)

func TestFariPolicyDecisionsAndTransitions(t *testing.T) {
	// Workflow state machine, including uncertain non-terminal recovery.
	if WorkflowUncertain.IsTerminal() {
		t.Fatalf("WorkflowUncertain must NOT be terminal")
	}
	if !faripolicy.CanTransitionWorkflow(string(WorkflowUncertain), string(WorkflowRunning)) {
		t.Fatalf("uncertain -> running must be permitted")
	}
	if faripolicy.CanTransitionWorkflow(string(WorkflowSucceeded), string(WorkflowRunning)) {
		t.Fatalf("succeeded -> running must be rejected")
	}
	if !faripolicy.CanTransitionEffect(string(EffectCompleted), string(EffectAccepted)) {
		t.Fatalf("completed -> accepted verification promotion must be permitted")
	}
	if !faripolicy.CanTransitionApply(string(ApplyUnknown), string(ApplyQuarantined)) {
		t.Fatalf("apply_unknown -> quarantined must be permitted")
	}

	// Claim freshness, staleness, quarantine, and guard evaluation.
	fresh := faripolicy.EvaluateClaimFreshness(faripolicy.ClaimFreshnessInput{Present: true})
	if !fresh.Fresh || fresh.Stale || fresh.QuarantineRequired {
		t.Fatalf("unexpected fresh claim decision: %+v", fresh)
	}
	revoked := faripolicy.EvaluateClaimFreshness(faripolicy.ClaimFreshnessInput{Present: true, Revoked: true})
	if !revoked.Stale || !revoked.QuarantineRequired || revoked.StaleKind != "revoked" {
		t.Fatalf("unexpected revoked claim decision: %+v", revoked)
	}
	guardWait := faripolicy.EvaluateGuardPolicy(faripolicy.GuardEvalInput{
		Stage:         string(GuardStagePreDispatch),
		OnStale:       string(GuardRevalidateAndResume),
		WaitDeadlineS: 30,
		Claims:        []faripolicy.ClaimFreshnessInput{{Present: true, Expired: true}},
	})
	if guardWait.Outcome != "wait" || guardWait.Reason != string(ReasonClaimStale) {
		t.Fatalf("expected wait(claim_stale), got %+v", guardWait)
	}
	guardQuar := faripolicy.EvaluateGuardPolicy(faripolicy.GuardEvalInput{
		Stage:         string(GuardStageEligible),
		OnStale:       string(GuardRevalidateAndResume),
		WaitDeadlineS: 30,
		Claims:        []faripolicy.ClaimFreshnessInput{{Present: true, Revoked: true}},
	})
	if guardQuar.Outcome != "quarantine" || guardQuar.Reason != string(ReasonClaimRevoked) {
		t.Fatalf("expected quarantine(claim_revoked), got %+v", guardQuar)
	}

	// Event trigger & misfire policy evaluation.
	if !faripolicy.EvaluateEventTrigger(faripolicy.TriggerEvalInput{
		TriggerSource: "ci",
		TriggerType:   "build.finished",
		EventSource:   "ci",
		EventType:     "build.finished",
		MatchKeys:     []string{"branch"},
		MatchVals:     []string{"main"},
		DataKeys:      []string{"branch", "actor"},
		DataVals:      []string{"main", "bot"},
	}) {
		t.Fatalf("expected matching trigger")
	}
	if got := faripolicy.MisfireDispatchCount(string(MisfireCatchUp), 250, 100); got != 100 {
		t.Fatalf("MisfireDispatchCount = %d, want 100", got)
	}

	// Error classification & enum validators.
	ec := faripolicy.ClassifyErrorKind(string(ErrKindUnknown))
	if !ec.ValidKind || ec.Retryable || !ec.UncertainTimeout {
		t.Fatalf("ErrKindUnknown classification mismatch: %+v", ec)
	}
	if got := faripolicy.ClassifyReasonKind(string(ReasonVerifyLevelLow)); got != string(ErrKindInvalid) {
		t.Fatalf("ClassifyReasonKind(verify_level_insufficient) = %q, want invalid", got)
	}
	if got := faripolicy.ClassifyReasonKind(string(ReasonUnauthorized)); got != string(ErrKindDenied) {
		t.Fatalf("ClassifyReasonKind(unauthorized) = %q, want denied", got)
	}
	if !faripolicy.IsValidDeliveryStatus(string(DeliveryConsumed)) ||
		!faripolicy.IsValidTimerKind(string(TimerSafetySweep)) ||
		!faripolicy.IsValidJournalEntryKind(string(JournalAudit)) {
		t.Fatalf("enum validators failed for canonical constants")
	}

	// Verify sibling Fari libs directly.
	if !fariregistry.DagTwoCycleRejected("a", "b") || !fariregistry.DagDiamondOk("a", "b") {
		t.Fatalf("fariregistry DAG cycle invariant check failed")
	}
	if !fariscenarios.TraceKindValid(string(TraceRecovery)) || !fariscenarios.FixtureHandleOk("lint:1") {
		t.Fatalf("fariscenarios validators failed")
	}
	if !farijcs.CanonMatches(`{"b":1,"a":-0}`, `{"a":0,"b":1}`) || !farijcs.Utf16Before("😀", "דּ") {
		t.Fatalf("farijcs canonicalization invariant check failed")
	}
}

func BenchmarkContractEventHotPath(b *testing.B) {
	ev := Event{
		Schema:     SchemaEventV1,
		Namespace:  "scale",
		Source:     "bench",
		ID:         "in-000001",
		Type:       "topic.n0",
		Subject:    "s-000",
		OccurredAt: "2030-01-01T09:00:00Z",
		Data:       map[string]any{"artifact_ref": "art-1", "seq_hint": int64(1)},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := ValidateEvent(ev); err != nil {
			b.Fatal(err)
		}
		if _, err := DeliveryKey("c6a1c4b57f5e17a2652deeeca03dfce76cd3288ba26f44929e4a4da2c24e42ae", "sub-000", 1); err != nil {
			b.Fatal(err)
		}
	}
}


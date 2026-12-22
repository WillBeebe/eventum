package reviewwatch_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestReconciler_DeduplicatesUnchangedDecisionLogsAndPrunesSQLite(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "dedup.db")
	st, err := reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk})
	var probes int
	rec, err := reviewwatch.NewReconciler(reviewwatch.Config{
		Clock: clk,
		Store: st,
		Port:  port,
		ProbeHook: func(context.Context, reviewwatch.ReviewObligation, string) error {
			probes++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	scope := nectere.ReviewScope{SwarmID: "swm-dedup"}
	slot := nectere.ReviewSlotRef{SlotID: "slot-1", Role: "verifier", PolicyAllowsSubstitution: true}
	subjDone := nectere.ReviewSubject{
		SwarmID: "swm-dedup", TaskName: "t-done", ProtocolID: "proto-done", StageID: "work",
		ArtifactDigest: "sha256:done", Generation: 1, RequiresWitness: true, Settled: true, StageTerminal: true,
	}
	subjSilent := nectere.ReviewSubject{
		SwarmID: "swm-dedup", TaskName: "t-silent", ProtocolID: "proto-silent", StageID: "work",
		ArtifactDigest: "sha256:silent", Generation: 1, RequiresWitness: true,
	}

	_, _ = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subjDone, Slot: slot, Epoch: 1,
		Verdict: &nectere.ReviewVerdict{
			VerdictID: "v-done", Decision: nectere.VerdictApprove, Approve: true, SlotID: "slot-1", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "ver-1", Eligible: true, Active: true},
		},
	})
	_, _ = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: subjSilent, Slot: slot, Epoch: 1,
		Assignment: &nectere.ReviewAssignment{
			AssignmentID: "a-silent", Epoch: 1,
			Reviewer:   nectere.ReviewerIdentity{MemberName: "ver-silent", Eligible: true, Active: true},
			State:      nectere.AssignmentAssigned,
			AssignedAt: clk.Now(),
		},
	})

	// Initial reconcile writes 1 noop_terminal + 1 wait_probe_window = 2 decision_logs.
	if _, err := rec.ReconcileScope(ctx, scope); err != nil {
		t.Fatalf("ReconcileScope(0): %v", err)
	}
	logs0, err := st.ListDecisionLogs(ctx, scope.SwarmID)
	if err != nil {
		t.Fatalf("ListDecisionLogs(0): %v", err)
	}
	if len(logs0) != 2 {
		t.Fatalf("expected 2 initial decision logs, got %d (%+v)", len(logs0), logs0)
	}

	// Simulate 40 idle 15-second sweeps across 10 minutes: probes fire 3 times, then
	// needs_attention_silence fires once, and all subsequent sweeps write ZERO duplicate rows.
	for i := 0; i < 40; i++ {
		clk.Advance(15 * time.Second)
		if _, err := rec.ReconcileScope(ctx, scope); err != nil {
			t.Fatalf("ReconcileScope(tick %d): %v", i, err)
		}
	}
	if probes != 3 {
		t.Fatalf("expected exactly 3 probes, got %d", probes)
	}
	logsAfter, err := st.ListDecisionLogs(ctx, scope.SwarmID)
	if err != nil {
		t.Fatalf("ListDecisionLogs(after): %v", err)
	}
	// Expected transitions for t-done: noop_terminal (1).
	// Expected transitions for t-silent: wait_probe_window -> probe 1 -> wait_probe_window -> probe 2 -> wait_probe_window -> probe 3 -> wait_probe_window -> needs_attention_silence (8).
	// Total must stay tiny (<= 10), never ~82 rows!
	if len(logsAfter) > 10 {
		t.Fatalf("expected <=10 deduplicated decision logs across 40 sweeps, got %d", len(logsAfter))
	}

	// Verify PruneDecisionLogs trims strictly older rows while keeping newest N.
	deleted, err := st.PruneDecisionLogs(ctx, 3)
	if err != nil {
		t.Fatalf("PruneDecisionLogs: %v", err)
	}
	if deleted != int64(len(logsAfter)-3) {
		t.Fatalf("expected %d deleted rows, got %d", len(logsAfter)-3, deleted)
	}
	logsPruned, err := st.ListDecisionLogs(ctx, scope.SwarmID)
	if err != nil {
		t.Fatalf("ListDecisionLogs(pruned): %v", err)
	}
	if len(logsPruned) != 3 {
		t.Fatalf("expected 3 retained rows after prune, got %d", len(logsPruned))
	}
}

func TestReconciler_SupersedesPriorGenerationSafetyHoldAcrossProtocolIDs(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC))
	st := reviewwatch.NewMemoryStore(nil)
	port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk})
	rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	scope := nectere.ReviewScope{SwarmID: "swm-rework"}
	slot1 := nectere.ReviewSlotRef{SlotID: "slot-1", Role: "verifier", PolicyAllowsSubstitution: true}
	slot2 := nectere.ReviewSlotRef{SlotID: "slot-2", Role: "verifier", PolicyAllowsSubstitution: true}

	// Gen 1 uses ProtocolID "proto-gen1" and receives a dissent on slot-1.
	subjG1 := nectere.ReviewSubject{
		SwarmID: "swm-rework", TaskName: "t4_replay", ProtocolID: "proto-gen1", StageID: "work",
		ArtifactDigest: "sha256:g1", Generation: 1, RequiresWitness: true,
	}
	_, _ = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventDissentRecorded, Scope: scope, Subject: subjG1, Slot: slot1, Epoch: 1,
		Verdict: &nectere.ReviewVerdict{
			VerdictID: "v-g1-dissent", Decision: nectere.VerdictDissent, Approve: false, SlotID: "slot-1", Epoch: 1,
			Reviewer:      nectere.ReviewerIdentity{MemberName: "ver-anth-1", Eligible: true, Active: true},
			ReasonSummary: "gen-1 defect",
		},
	})

	rep1, err := rec.ReconcileScope(ctx, scope)
	if err != nil {
		t.Fatalf("ReconcileScope(gen1): %v", err)
	}
	if len(rep1.AttentionRows) != 1 || rep1.AttentionRows[0].State != reviewwatch.StateSafetyHold {
		t.Fatalf("expected 1 gen-1 safety_hold attention row, got %+v", rep1.AttentionRows)
	}

	// Gen 2 uses a DIFFERENT ProtocolID "proto-gen2" (distinct SlotKey) and passes both slots.
	subjG2 := nectere.ReviewSubject{
		SwarmID: "swm-rework", TaskName: "t4_replay", ProtocolID: "proto-gen2", StageID: "work",
		ArtifactDigest: "sha256:g2", Generation: 2, RequiresWitness: true, Settled: true, StageTerminal: true,
	}
	_, _ = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subjG2, Slot: slot1, Epoch: 1,
		Verdict: &nectere.ReviewVerdict{
			VerdictID: "v-g2-ok-1", Decision: nectere.VerdictApprove, Approve: true, SlotID: "slot-1", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "ver-anth-1", Eligible: true, Active: true},
		},
	})
	_, _ = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subjG2, Slot: slot2, Epoch: 1,
		Verdict: &nectere.ReviewVerdict{
			VerdictID: "v-g2-ok-2", Decision: nectere.VerdictApprove, Approve: true, SlotID: "slot-2", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "ver-goog-1", Eligible: true, Active: true},
		},
	})

	rep2, err := rec.ReconcileScope(ctx, scope)
	if err != nil {
		t.Fatalf("ReconcileScope(gen2): %v", err)
	}
	if len(rep2.AttentionRows) != 0 {
		t.Fatalf("expected 0 attention rows after gen 2 superseded gen 1, got %+v", rep2.AttentionRows)
	}
	obG1, ok, err := st.GetObligation(ctx, reviewwatch.SlotKey(subjG1, slot1))
	if err != nil || !ok {
		t.Fatalf("GetObligation(g1): ok=%v err=%v", ok, err)
	}
	if obG1.State != reviewwatch.StateSuperseded {
		t.Fatalf("expected gen-1 obligation state=superseded, got %s", obG1.State)
	}
	if len(obG1.HistoricalVerdicts) != 1 || obG1.HistoricalVerdicts[0].VerdictID != "v-g1-dissent" {
		t.Fatalf("expected gen-1 historical verdict preserved, got %+v", obG1.HistoricalVerdicts)
	}

	// Verify OperatorAttention also excludes superseded rows cleanly.
	att, err := rec.OperatorAttention(ctx, scope.SwarmID)
	if err != nil {
		t.Fatalf("OperatorAttention: %v", err)
	}
	if len(att) != 0 {
		t.Fatalf("expected 0 operator attention rows, got %+v", att)
	}

	// Custody invariant: an invalid cryptographic signature hold on gen 1 MUST NOT be cleared by gen 2.
	verFake, _ := nex.NewIdentity()
	verReal, _ := nex.NewIdentity()
	recSig, err := reviewwatch.NewReconciler(reviewwatch.Config{
		Clock: clk,
		Store: reviewwatch.NewMemoryStore(nil),
		Port:  nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk}),
		PinnedKeys: map[string]nex.Public{
			"ver-1": mustPub(t, verReal),
		},
	})
	if err != nil {
		t.Fatalf("NewReconciler(sig): %v", err)
	}
	badDigest := nex.Hash("forged-artifact")
	goodDigest := nex.Hash("good-artifact")
	badSig := mustSignGradedReview(t, verFake, "proto-sig1", "work", badDigest, "google", true, nex.SeverityAdvisory, "forged")
	subjSig1 := nectere.ReviewSubject{
		SwarmID: "swm-sig", TaskName: "t-sig", ProtocolID: "proto-sig1", StageID: "work",
		ArtifactDigest: badDigest, Generation: 1, RequiresWitness: true,
	}
	subjSig2 := nectere.ReviewSubject{
		SwarmID: "swm-sig", TaskName: "t-sig", ProtocolID: "proto-sig2", StageID: "work",
		ArtifactDigest: goodDigest, Generation: 2, RequiresWitness: true, Settled: true, StageTerminal: true,
	}
	repSig, err := recSig.ReplayEvents(ctx, nectere.ReviewScope{SwarmID: "swm-sig"}, []nectere.ReviewEvent{
		{SourceID: "s", Cursor: "1", Kind: nectere.EventVerdictRecorded, Subject: subjSig1, Slot: slot1, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "v-bad", Decision: nectere.VerdictApprove, Approve: true, SlotID: "slot-1", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "ver-1"}, ArtifactDigest: badDigest, SignedReview: &badSig,
		}},
		{SourceID: "s", Cursor: "2", Kind: nectere.EventStageSettled, Subject: subjSig2, Slot: slot1, Epoch: 1},
	})
	if err != nil {
		t.Fatalf("ReplayEvents(sig): %v", err)
	}
	if len(repSig.AttentionRows) != 1 || repSig.AttentionRows[0].State != reviewwatch.StateSafetyHold {
		t.Fatalf("invalid signature hold must NEVER be cleared by newer generation, got %+v", repSig.AttentionRows)
	}
}

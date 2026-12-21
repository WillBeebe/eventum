package reviewwatch_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/nexum/v3/nex"
)

func mustPub(t *testing.T, id nex.Identity) nex.Public {
	t.Helper()
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Identity.Public: %v", err)
	}
	return pub
}

func mustSignGradedReview(t *testing.T, id nex.Identity, protocolID, stageID, targetDigest, family string, approve bool, sev nex.ReviewSeverity, summary string) nex.GradedReview {
	t.Helper()
	score := 0.94
	if !approve {
		score = 0.25
	}
	rev := nex.GradedReview{
		ProtocolID:      protocolID,
		StageID:         stageID,
		TargetDigest:    targetDigest,
		ReviewerID:      mustPub(t, id).ID(),
		ModelFamily:     family,
		Severity:        sev,
		Approve:         approve,
		Score:           score,
		Assessment:      summary,
		ChallengeDigest: nex.Hash(protocolID + ":" + stageID + ":" + targetDigest),
	}
	signed, err := nex.SignGradedReview(id, rev)
	if err != nil {
		t.Fatalf("SignGradedReview: %v", err)
	}
	return signed
}

func TestReplayP1_Incident20261219_ApprovalChurnAndCustody(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2026, 12, 19, 18, 57, 23, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "p1_replay.db")
	st, err := reviewwatch.OpenSQLite(ctx, dbPath, reviewwatch.SQLiteOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	verA, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity(verA): %v", err)
	}
	verG, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity(verG): %v", err)
	}

	var wakeCount, probeCount int
	rec, err := reviewwatch.NewReconciler(reviewwatch.Config{
		Clock: clk,
		Store: st,
		PinnedKeys: map[string]nex.Public{
			"@ver-a": mustPub(t, verA),
			"@ver-g": mustPub(t, verG),
		},
		ProbeHook: func(context.Context, reviewwatch.ReviewObligation, string) error {
			probeCount++
			return nil
		},
		WakeHook: func(context.Context, reviewwatch.ReviewObligation) error {
			wakeCount++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	const swarmID = "swm-20261219-185723-ce2a11bc"
	scope := nectere.ReviewScope{SwarmID: swarmID}
	slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}

	// Pre-fix vs post-fix artifact digests for task 2d05bc00220b (preservation of #940 custody failure + post-fix approvals).
	preFixDigest2d05 := nex.Hash("2d05bc00220b-prefixed-custody")
	fixedDigest2d05 := nex.Hash("2d05bc00220b-fixed-v2")
	digest1c3b := nex.Hash("1c3b71d903ce-v1")

	subj2d05Pre := nectere.ReviewSubject{
		SwarmID: swarmID, TaskName: "2d05bc00220b", ProtocolID: "proto-p1", StageID: "stage-2d05",
		ArtifactDigest: preFixDigest2d05, Generation: 1, RequiresWitness: true,
	}
	subj2d05Fix := nectere.ReviewSubject{
		SwarmID: swarmID, TaskName: "2d05bc00220b", ProtocolID: "proto-p1", StageID: "stage-2d05",
		ArtifactDigest: fixedDigest2d05, Generation: 2, RequiresWitness: true,
	}
	subj1c3b := nectere.ReviewSubject{
		SwarmID: swarmID, TaskName: "1c3b71d903ce", ProtocolID: "proto-p1", StageID: "stage-1c3b",
		ArtifactDigest: digest1c3b, Generation: 1, RequiresWitness: true,
	}

	signed940 := mustSignGradedReview(t, verA, "proto-p1", "stage-2d05", preFixDigest2d05, "anthropic", false, nex.SeverityMajor, "#940 custody failure on earlier artifact")
	signed967 := mustSignGradedReview(t, verA, "proto-p1", "stage-2d05", fixedDigest2d05, "anthropic", true, nex.SeverityAdvisory, "#967 approval on fixed 2d05bc00220b")
	signed990 := mustSignGradedReview(t, verG, "proto-p1", "stage-2d05", fixedDigest2d05, "google", true, nex.SeverityAdvisory, "#990 post-fix review")
	signed1000 := mustSignGradedReview(t, verA, "proto-p1", "stage-2d05", fixedDigest2d05, "anthropic", true, nex.SeverityAdvisory, "#1000 approval")
	signed968 := mustSignGradedReview(t, verA, "proto-p1", "stage-1c3b", digest1c3b, "anthropic", true, nex.SeverityAdvisory, "#968 approval on 1c3b71d903ce")
	signed999 := mustSignGradedReview(t, verG, "proto-p1", "stage-1c3b", digest1c3b, "google", true, nex.SeverityAdvisory, "#999 approval")
	signed1003 := mustSignGradedReview(t, verA, "proto-p1", "stage-1c3b", digest1c3b, "anthropic", true, nex.SeverityAdvisory, "#1003 approval")

	events := []nectere.ReviewEvent{
		// Task 2d05bc00220b: initial execution + earlier custody dissent #940
		{SourceID: swarmID, Cursor: "1", Seq: 1, OccurredAt: clk.Now(), Kind: nectere.EventExecutionRecorded, Subject: subj2d05Pre, Slot: slot, Epoch: 1, ReasonRef: "exec-2d05-1"},
		{SourceID: swarmID, Cursor: "2", Seq: 2, OccurredAt: clk.Now(), Kind: nectere.EventDissentRecorded, Subject: subj2d05Pre, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#940", Decision: nectere.VerdictDissent, Approve: false, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: preFixDigest2d05,
			ReasonRef: "custody-dissent-940", SignedReview: &signed940,
		}},
		// Fix landed as new execution + generation 2 -> #940 preserved in history, #967/#990/#1000 approvals + #972/#996 explicit repeats
		{SourceID: swarmID, Cursor: "3", Seq: 3, OccurredAt: clk.Now(), Kind: nectere.EventSubjectChanged, Subject: subj2d05Fix, Slot: slot, Epoch: 2, ReasonRef: "exec-2d05-2"},
		{SourceID: swarmID, Cursor: "4", Seq: 4, OccurredAt: clk.Now(), Kind: nectere.EventExecutionRecorded, Subject: subj2d05Fix, Slot: slot, Epoch: 2, ReasonRef: "exec-2d05-2"},
		{SourceID: swarmID, Cursor: "5", Seq: 5, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj2d05Fix, Slot: slot, Epoch: 2, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#967", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 2,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: fixedDigest2d05, SignedReview: &signed967,
		}},
		{SourceID: swarmID, Cursor: "6", Seq: 6, OccurredAt: clk.Now(), Kind: nectere.EventRepeatAttestation, Subject: subj2d05Fix, Slot: slot, Epoch: 2, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#972", AttestationID: "#972", IsRepeatAttestation: true, Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 2,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: fixedDigest2d05,
		}},
		{SourceID: swarmID, Cursor: "7", Seq: 7, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj2d05Fix, Slot: slot, Epoch: 2, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#990", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 2,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-g", ModelFamily: "google"}, ArtifactDigest: fixedDigest2d05, SignedReview: &signed990,
		}},
		{SourceID: swarmID, Cursor: "8", Seq: 8, OccurredAt: clk.Now(), Kind: nectere.EventRepeatAttestation, Subject: subj2d05Fix, Slot: slot, Epoch: 2, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#996", AttestationID: "#996", IsRepeatAttestation: true, Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 2,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-g", ModelFamily: "google"}, ArtifactDigest: fixedDigest2d05,
		}},
		{SourceID: swarmID, Cursor: "9", Seq: 9, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj2d05Fix, Slot: slot, Epoch: 2, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#1000", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 2,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: fixedDigest2d05, SignedReview: &signed1000,
		}},

		// Task 1c3b71d903ce: single execution + #968,#999,#1003 approvals + #970,#978,#1005 explicit repeat attestations
		{SourceID: swarmID, Cursor: "10", Seq: 10, OccurredAt: clk.Now(), Kind: nectere.EventExecutionRecorded, Subject: subj1c3b, Slot: slot, Epoch: 1, ReasonRef: "exec-1c3b-1"},
		{SourceID: swarmID, Cursor: "11", Seq: 11, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#968", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: digest1c3b, SignedReview: &signed968,
		}},
		{SourceID: swarmID, Cursor: "12", Seq: 12, OccurredAt: clk.Now(), Kind: nectere.EventRepeatAttestation, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#970", AttestationID: "#970", IsRepeatAttestation: true, Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: digest1c3b,
		}},
		{SourceID: swarmID, Cursor: "13", Seq: 13, OccurredAt: clk.Now(), Kind: nectere.EventRepeatAttestation, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#978", AttestationID: "#978", IsRepeatAttestation: true, Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: digest1c3b,
		}},
		{SourceID: swarmID, Cursor: "14", Seq: 14, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#999", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-g", ModelFamily: "google"}, ArtifactDigest: digest1c3b, SignedReview: &signed999,
		}},
		{SourceID: swarmID, Cursor: "15", Seq: 15, OccurredAt: clk.Now(), Kind: nectere.EventVerdictRecorded, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#1003", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: digest1c3b, SignedReview: &signed1003,
		}},
		{SourceID: swarmID, Cursor: "16", Seq: 16, OccurredAt: clk.Now(), Kind: nectere.EventRepeatAttestation, Subject: subj1c3b, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
			VerdictID: "#1005", AttestationID: "#1005", IsRepeatAttestation: true, Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
			Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "anthropic"}, ArtifactDigest: digest1c3b,
		}},
	}

	report, err := rec.ReplayEvents(ctx, scope, events)
	if err != nil {
		t.Fatalf("ReplayEvents: %v", err)
	}
	if report.ActualExecutions != 3 {
		t.Fatalf("expected 3 actual executions (2 on 2d05bc00220b + 1 on 1c3b71d903ce), got %d", report.ActualExecutions)
	}
	if report.DistinctReviews != 7 {
		t.Fatalf("expected 7 distinct non-repeat reviews (#940 + #967,#990,#1000 + #968,#999,#1003), got %d", report.DistinctReviews)
	}
	if report.RepeatAttestations != 5 {
		t.Fatalf("expected 5 explicit repeat attestations (#972,#996 + #970,#978,#1005), got %d", report.RepeatAttestations)
	}
	if report.SignatureChecksValid != 7 || report.SignatureChecksInvalid != 0 {
		t.Fatalf("expected 7 valid / 0 invalid local signature checks, got valid=%d invalid=%d", report.SignatureChecksValid, report.SignatureChecksInvalid)
	}
	if wakeCount != 0 || probeCount != 0 || report.RepairsAttempted != 0 {
		t.Fatalf("replay of satisfied tasks must trigger 0 wakes/probes/repairs: wakes=%d probes=%d repairs=%d", wakeCount, probeCount, report.RepairsAttempted)
	}
	if len(report.Decisions) != 2 || len(report.AttentionRows) != 0 {
		t.Fatalf("expected 2 terminal decisions and 0 attention rows, got decisions=%d attention=%d", len(report.Decisions), len(report.AttentionRows))
	}
	for _, dec := range report.Decisions {
		if dec.State != reviewwatch.StateNoOpTerminal || dec.Explanation == "" {
			t.Fatalf("expected terminal no-op with explanation, got %+v", dec)
		}
	}
	// Verify historical custody dissent #940 was preserved on 2d05bc00220b while fixed gen-2 settled cleanly.
	var found940 bool
	for _, ob := range report.Obligations {
		for _, hv := range ob.HistoricalVerdicts {
			if hv.VerdictID == "#940" && hv.ArtifactDigest == preFixDigest2d05 {
				found940 = true
			}
		}
	}
	if !found940 {
		t.Fatalf("expected #940 custody failure preserved in HistoricalVerdicts")
	}

	// Replaying duplicate events must be cleanly deduplicated without changing counters.
	dupReport, err := rec.ReplayEvents(ctx, scope, events)
	if err != nil {
		t.Fatalf("ReplayEvents(duplicate): %v", err)
	}
	if dupReport.DeduplicatedEvents != len(events) || dupReport.EventsConsumed != 0 {
		t.Fatalf("expected all %d events deduplicated, got dedup=%d consumed=%d", len(events), dupReport.DeduplicatedEvents, dupReport.EventsConsumed)
	}
}

func TestReplayP1_RealDissent_Unwitnessed_MovingDep_JobFollow_SilentBackoff(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 5, 1, 9, 0, 0, 0, time.UTC))

	t.Run("real_dissent_and_post_settlement_incident", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk, ConditionalRepairEnabled: true})
		rec, err := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st, Port: port})
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}
		scope := nectere.ReviewScope{SwarmID: "swm-dissent"}
		subj := nectere.ReviewSubject{
			SwarmID: "swm-dissent", TaskName: "t-dis", ArtifactDigest: "sha256:art", Generation: 1, RequiresWitness: true,
		}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{{MemberName: "@ver-backup", ModelFamily: "neon", Eligible: true, Active: true}},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "a-1", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true, Active: true},
				State: nectere.AssignmentRunning, AssignedAt: clk.Now(),
			},
		})
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventDissentRecorded, Scope: scope, Subject: subj, Slot: slot, Epoch: 1,
			Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-dissent", Decision: nectere.VerdictDissent, Approve: false, SlotID: "witness:0", Epoch: 1,
				AssignmentID: "a-1", Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true, Active: true},
				ReasonSummary: "safety boundary violated in patch",
			},
		})

		rep, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope: %v", err)
		}
		if rep.RepairsAttempted != 0 || len(rep.AttentionRows) != 1 || rep.AttentionRows[0].State != reviewwatch.StateSafetyHold {
			t.Fatalf("expected 0 repairs and 1 safety_hold attention row, got repairs=%d rows=%+v", rep.RepairsAttempted, rep.AttentionRows)
		}
		if rep.AttentionRows[0].PriorRejectionReason != "safety boundary violated in patch" {
			t.Fatalf("unexpected PriorRejectionReason: %q", rep.AttentionRows[0].PriorRejectionReason)
		}

		// Second slot already settled -> late dissent after settlement opens incident instead of rewriting history.
		subjSettled := nectere.ReviewSubject{
			SwarmID: "swm-dissent", TaskName: "t-settled", ArtifactDigest: "sha256:s1", Generation: 1, RequiresWitness: true, Settled: true, StageTerminal: true,
		}
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventVerdictRecorded, Scope: scope, Subject: subjSettled, Slot: slot, Epoch: 1,
			Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-ok", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-1", Eligible: true, Active: true},
			},
		})
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventDissentRecorded, Scope: scope, Subject: subjSettled, Slot: slot, Epoch: 1,
			Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-late-dis", Decision: nectere.VerdictDissent, Approve: false, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-2", Eligible: true, Active: true}, ReasonRef: "post-settle-concern",
			},
		})
		rep2, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope(settled): %v", err)
		}
		var openedIncident bool
		for _, ob := range rep2.Obligations {
			if ob.Subject.TaskName == "t-settled" && ob.State == reviewwatch.StateIncidentOpened && len(ob.Incidents) == 1 && len(ob.Verdicts) == 1 {
				openedIncident = true
			}
		}
		if !openedIncident {
			t.Fatalf("expected incident opened with original approval preserved on settled task, got %+v", rep2.Obligations)
		}
	})

	t.Run("unwitnessed_task_and_moving_dependency", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		rec, _ := reviewwatch.NewReconciler(reviewwatch.Config{Clock: clk, Store: st})
		scope := nectere.ReviewScope{SwarmID: "swm-mixed"}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness"}

		unwit := nectere.ReviewSubject{SwarmID: "swm-mixed", TaskName: "unwitnessed", Generation: 1, RequiresWitness: false, RequiresQuorum: false}
		depV1 := nectere.ReviewSubject{SwarmID: "swm-mixed", TaskName: "moving", ArtifactDigest: "sha256:v1", Generation: 1, DependencyRefs: []string{"dep@1"}, RequiresWitness: true}
		depV2 := nectere.ReviewSubject{SwarmID: "swm-mixed", TaskName: "moving", ArtifactDigest: "sha256:v2", Generation: 2, DependencyRefs: []string{"dep@2"}, RequiresWitness: true}

		events := []nectere.ReviewEvent{
			{SourceID: "s", Cursor: "1", Kind: nectere.EventSlotOpened, Subject: unwit, Slot: slot, Epoch: 1},
			{SourceID: "s", Cursor: "2", Kind: nectere.EventVerdictRecorded, Subject: depV1, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-old", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", Eligible: true}, ArtifactDigest: "sha256:v1",
			}},
			// Dependency moved -> supersedes gen 1 review and opens gen 2 cleanly.
			{SourceID: "s", Cursor: "3", Kind: nectere.EventSubjectChanged, Subject: depV2, Slot: slot, Epoch: 2, ReasonRef: "dep-moved"},
			// Late verdict for old gen 1 arrives -> must be fenced!
			{SourceID: "s", Cursor: "4", Kind: nectere.EventVerdictRecorded, Subject: depV1, Slot: slot, Epoch: 1, Verdict: &nectere.ReviewVerdict{
				VerdictID: "v-stale", Decision: nectere.VerdictApprove, Approve: true, SlotID: "witness:0", Epoch: 1,
				Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-a", Eligible: true}, ArtifactDigest: "sha256:v1",
			}},
		}
		rep, err := rec.ReplayEvents(ctx, scope, events)
		if err != nil {
			t.Fatalf("ReplayEvents: %v", err)
		}
		if rep.FencedStaleVerdicts != 1 {
			t.Fatalf("expected 1 fenced stale gen-1 verdict, got %d", rep.FencedStaleVerdicts)
		}
		for _, ob := range rep.Obligations {
			switch ob.Subject.TaskName {
			case "unwitnessed":
				if ob.State != reviewwatch.StateNoOpUnwitnessed {
					t.Fatalf("unwitnessed task expected noop_unwitnessed, got %s", ob.State)
				}
			case "moving":
				if ob.Subject.Generation != 2 || ob.SupersededCount != 1 || len(ob.Verdicts) != 0 {
					t.Fatalf("moving dep expected gen=2, superseded=1, 0 active verdicts, got %+v", ob)
				}
			}
		}
	})

	t.Run("buildbroker_job_follow_zero_wakes_and_silent_time_never_swaps", func(t *testing.T) {
		st := reviewwatch.NewMemoryStore(nil)
		port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{Clock: clk, ConditionalRepairEnabled: true})
		var wakes, probes int
		rec, _ := reviewwatch.NewReconciler(reviewwatch.Config{
			Clock:                  clk,
			Store:                  st,
			Port:                   port,
			ProbeInitialInterval:   30 * time.Second,
			MaxProbesPerAssignment: 2,
			BackoffMultiplier:      2,
			WakeHook: func(context.Context, reviewwatch.ReviewObligation) error {
				wakes++
				return nil
			},
			ProbeHook: func(context.Context, reviewwatch.ReviewObligation, string) error {
				probes++
				return nil
			},
		})
		scope := nectere.ReviewScope{SwarmID: "swm-jobs"}
		slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
		jobSubj := nectere.ReviewSubject{SwarmID: "swm-jobs", TaskName: "broker-task", Generation: 1, RequiresWitness: true}
		silentSubj := nectere.ReviewSubject{SwarmID: "swm-jobs", TaskName: "silent-task", Generation: 1, RequiresWitness: true}

		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventJobProgress, Scope: scope, Subject: jobSubj, Slot: slot, Epoch: 1,
			Job: &nectere.BuildBrokerJobRef{JobID: "bb-123", Queue: "linux", Status: nectere.JobStatusQueued, EnqueuedAt: clk.Now(), UpdatedAt: clk.Now()},
		})
		_, _ = port.RecordEvent(nectere.ReviewEvent{
			Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: silentSubj, Slot: slot, Epoch: 1,
			CandidateReplacements: []nectere.ReviewerIdentity{{MemberName: "@ver-backup", Eligible: true, Active: true}},
			Assignment: &nectere.ReviewAssignment{
				AssignmentID: "assign-silent", Epoch: 1, Reviewer: nectere.ReviewerIdentity{MemberName: "@ver-slow", Eligible: true, Active: true},
				State: nectere.AssignmentRunning, AssignedAt: clk.Now(),
			},
		})

		rep1, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope #1: %v", err)
		}
		if wakes != 0 || probes != 0 || rep1.RepairsAttempted != 0 {
			t.Fatalf("expected 0 wakes/probes/repairs at t=0, got wakes=%d probes=%d repairs=%d", wakes, probes, rep1.RepairsAttempted)
		}

		// Advance clock through both probe windows -> bounded probes sent; time NEVER triggers swap!
		clk.Advance(30 * time.Second)
		_, _ = rec.ReconcileScope(ctx, scope)
		clk.Advance(30 * time.Second)
		_, _ = rec.ReconcileScope(ctx, scope)
		clk.Advance(60 * time.Second)
		repFinal, err := rec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope final: %v", err)
		}
		if probes != 2 || wakes != 0 || repFinal.RepairsAttempted != 0 {
			t.Fatalf("expected exact 2 deduplicated probes, 0 wakes, 0 swaps despite silence; got probes=%d wakes=%d repairs=%d", probes, wakes, repFinal.RepairsAttempted)
		}
		for _, ob := range repFinal.Obligations {
			switch ob.Subject.TaskName {
			case "broker-task":
				if ob.State != reviewwatch.StateFollowJob {
					t.Fatalf("broker-task expected StateFollowJob, got %s", ob.State)
				}
			case "silent-task":
				if ob.State != reviewwatch.StateNeedsAttention || ob.CurrentAssignment.Reviewer.MemberName != "@ver-slow" {
					t.Fatalf("silent-task expected StateNeedsAttention with original assignee preserved, got %+v", ob)
				}
			}
		}
		_ = contract.ReasonDeadlineExceeded
	})
}

package nectere_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestReviewPortCapabilitiesSeparateFromLegacyCLI(t *testing.T) {
	legacyExec := nectere.LiveCapabilities("", false)
	if legacyExec.IdempotentStart || legacyExec.LookupByKey || legacyExec.SupportsPrecondition {
		t.Fatalf("legacy ExecutorCapabilities unexpectedly claimed new capabilities: %+v", legacyExec)
	}

	cliReviewCaps := nectere.LegacyCLIReviewCapabilities("")
	if cliReviewCaps.CanObserve() || cliReviewCaps.CanRepair() {
		t.Fatalf("legacy CLI ReviewPortCapabilities must fail closed, got %+v", cliReviewCaps)
	}

	shadowCaps := nectere.LiveReviewCapabilities("", false)
	if !shadowCaps.CanObserve() || shadowCaps.CanRepair() || !shadowCaps.ShadowModeOnly || !shadowCaps.RequiresAuth {
		t.Fatalf("unexpected shadow capabilities: %+v", shadowCaps)
	}

	liveCaps := nectere.LiveReviewCapabilities("", true)
	if !liveCaps.CanObserve() || !liveCaps.CanRepair() || liveCaps.ShadowModeOnly || !liveCaps.RequiresAuth {
		t.Fatalf("unexpected live capabilities: %+v", liveCaps)
	}
}

func TestHTTPReviewPort_AuthObserveSnapshotRepairLookupAndConflict(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC))
	backend := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
		Clock:                    clk,
		ConditionalRepairEnabled: true,
		MaxEventHistory:          3, // small history to exercise cursor gap -> snapshot
	})

	const bearer = "test-review-port-secret-token"
	auth := nectere.ReviewHTTPAuth{
		BearerToken: bearer,
		AllowedPrincipals: map[string][]string{
			"eventum-reconciler": {"swm-1"},
			"wrong-swarm-caller": {"swm-other"},
		},
	}
	srv := httptest.NewServer(nectere.NewReviewPortHandler(backend, auth))
	defer srv.Close()

	// Fail-closed URL & auth checks.
	if _, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: "http://user:pass@127.0.0.1:8080", BearerToken: bearer, CallerPrincipal: "eventum-reconciler",
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for embedded userinfo, got %v", err)
	}
	if _, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: "http://example.com:8080", BearerToken: bearer, CallerPrincipal: "eventum-reconciler",
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for remote insecure HTTP, got %v", err)
	}

	unauthClient, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: srv.URL, BearerToken: "wrong-token", CallerPrincipal: "eventum-reconciler",
	})
	if err != nil {
		t.Fatalf("NewHTTPReviewClient(unauth): %v", err)
	}
	if _, err := unauthClient.ReviewCapabilities(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for bad bearer token, got %v", err)
	}

	wrongScopeClient, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: srv.URL, BearerToken: bearer, CallerPrincipal: "wrong-swarm-caller",
	})
	if err != nil {
		t.Fatalf("NewHTTPReviewClient(wrongScope): %v", err)
	}
	scope := nectere.ReviewScope{SwarmID: "swm-1", TaskName: "task-a"}
	if _, err := wrongScopeClient.SnapshotReviews(ctx, scope); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for wrong swarm scope, got %v", err)
	}

	client, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: srv.URL, BearerToken: bearer, CallerPrincipal: "eventum-reconciler",
	})
	if err != nil {
		t.Fatalf("NewHTTPReviewClient: %v", err)
	}

	caps, err := client.ReviewCapabilities(ctx)
	if err != nil {
		t.Fatalf("ReviewCapabilities: %v", err)
	}
	if !caps.CanObserve() || !caps.CanRepair() || !caps.RequiresAuth {
		t.Fatalf("unexpected remote caps: %+v", caps)
	}

	// Emit 4 events so cursor seq 1 gets evicted from 3-event ring -> triggers gap on ObserveReviews(cursor=0 after seq 1).
	subj := nectere.ReviewSubject{
		SwarmID: "swm-1", TaskName: "task-a", ArtifactDigest: "sha256:art1", Generation: 1, RequiresWitness: true,
	}
	slot := nectere.ReviewSlotRef{SlotID: "witness:0", Role: "witness", PolicyAllowsSubstitution: true}
	cand2 := nectere.ReviewerIdentity{MemberName: "@ver-b", ModelFamily: "neon", Eligible: true, Active: true}
	for i := 1; i <= 4; i++ {
		_, err := backend.RecordEvent(nectere.ReviewEvent{
			Kind:       nectere.EventAssignmentChanged,
			Scope:      scope,
			Subject:    subj,
			Slot:       slot,
			Epoch:      uint64(i),
			SlotStatus: nectere.SlotPending,
			Assignment: &nectere.ReviewAssignment{
				AssignmentID:  "assign-1",
				Epoch:         1,
				Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-a", ModelFamily: "gemini", Eligible: true, Active: true},
				State:         nectere.AssignmentLost,
				LossConfirmed: true,
			},
			CandidateReplacements: []nectere.ReviewerIdentity{cand2},
			ReasonRef:             "loss-confirmed-ref",
		})
		if err != nil {
			t.Fatalf("RecordEvent %d: %v", i, err)
		}
		clk.AdvanceSeconds(1)
	}

	gapObs, err := client.ObserveReviews(ctx, scope, "0")
	if err != nil {
		t.Fatalf("ObserveReviews(gap): %v", err)
	}
	if !gapObs.GapDetected || !gapObs.CursorExpired {
		t.Fatalf("expected GapDetected & CursorExpired after history eviction, got %+v", gapObs)
	}

	snap, err := client.SnapshotReviews(ctx, scope)
	if err != nil {
		t.Fatalf("SnapshotReviews: %v", err)
	}
	if snap.HighWaterCursor != "4" || len(snap.Slots) != 1 || snap.Slots[0].Epoch != 4 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// RepairPendingSlot with matching expected epoch & assignment -> applied + idempotent replay + conflict on mismatch.
	req, err := nectere.NewRepairPendingSlotRequest("", subj, slot, 4, "assign-1", "confirmed-loss-ref")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest: %v", err)
	}
	canonDig, err := req.CanonicalDigest()
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}

	// Inject ambiguous reply after durable commit -> returns ErrKindUnknown + RepairUnknown, then LookupRepair recovers!
	backend.SetInjectAmbiguousReply(true)
	ambigRes, ambigErr := client.RepairPendingSlot(ctx, req)
	if ambigErr == nil || ambigRes.Outcome != nectere.RepairUnknown || !contract.IsKind(ambigErr, contract.ErrKindUnknown) {
		t.Fatalf("expected ambiguous ErrKindUnknown + RepairUnknown, got res=%+v err=%v", ambigRes, ambigErr)
	}

	lookup, err := client.LookupRepair(ctx, scope, req.EffectKey, canonDig)
	if err != nil {
		t.Fatalf("LookupRepair: %v", err)
	}
	if !lookup.Found || lookup.Result == nil || lookup.Result.Outcome != nectere.RepairApplied || lookup.Result.ReviewerID != "@ver-b" || lookup.Result.Epoch != 5 {
		t.Fatalf("expected recovered applied repair for @ver-b at epoch 5, got %+v", lookup)
	}

	// Lookup with conflicting canonical digest -> ErrKindConflict.
	if _, err := client.LookupRepair(ctx, scope, req.EffectKey, "different-digest"); !contract.IsKind(err, contract.ErrKindConflict) {
		t.Fatalf("expected ErrKindConflict on LookupRepair canonical mismatch, got %v", err)
	}

	// Reuse same effect_key with different reason_ref -> ErrKindConflict on RepairPendingSlot.
	mutatedReq := req
	mutatedReq.ReasonRef = "tampered-reason"
	if _, err := client.RepairPendingSlot(ctx, mutatedReq); !contract.IsKind(err, contract.ErrKindConflict) {
		t.Fatalf("expected ErrKindConflict on mutated canonical request with same effect_key, got %v", err)
	}

	// Stale expected_epoch -> superseded outcome.
	staleReq, _ := nectere.NewRepairPendingSlotRequest("", subj, slot, 4, "assign-1", "stale-retry-new-key")
	staleRes, err := client.RepairPendingSlot(ctx, staleReq)
	if err != nil {
		t.Fatalf("RepairPendingSlot(stale): %v", err)
	}
	if staleRes.Outcome != nectere.RepairSuperseded {
		t.Fatalf("expected RepairSuperseded on old epoch, got %+v", staleRes)
	}

	// Redirect server must fail closed cleanly.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/api/review-port/capabilities", http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient, _ := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: redirSrv.URL, BearerToken: bearer, CallerPrincipal: "eventum-reconciler",
	})
	if _, err := redirClient.ReviewCapabilities(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on redirect, got %v", err)
	}
}

func TestRepairPendingSlot_MandatoryCASPreconditionsAndNectereSelection(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 3, 2, 10, 0, 0, 0, time.UTC))
	port := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
		Clock:                    clk,
		ConditionalRepairEnabled: true,
	})

	scope := nectere.ReviewScope{SwarmID: "swm-cas", TaskName: "task-cas"}
	subj := nectere.ReviewSubject{
		SwarmID:         "swm-cas",
		TaskName:        "task-cas",
		SubjectDigest:   nex.Hash("subject-cas-v1"),
		ArtifactDigest:  "sha256:art-cas",
		Generation:      1,
		RequiresWitness: true,
	}
	slotA := nectere.ReviewSlotRef{SlotID: "witness:a", Role: "witness", RequiredFamily: "neon", PolicyAllowsSubstitution: true}
	slotB := nectere.ReviewSlotRef{SlotID: "witness:b", Role: "witness", PolicyAllowsSubstitution: true}

	// 1. Mandatory CAS preconditions: zero ExpectedEpoch or empty ExpectedAssignment must fail closed.
	if _, err := nectere.NewRepairPendingSlotRequest("", subj, slotA, 0, "assign-1", "confirmed_terminal_loss"); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("expected ErrKindInvalid/ReasonPreconditionRequired for ExpectedEpoch=0, got %v", err)
	}
	if _, err := nectere.NewRepairPendingSlotRequest("", subj, slotA, 1, "   ", "confirmed_terminal_loss"); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("expected ErrKindInvalid/ReasonPreconditionRequired for empty ExpectedAssignment, got %v", err)
	}
	badDirect := nectere.RepairPendingSlotRequest{
		EffectKey:          "eff-direct-no-cas",
		Scope:              scope,
		Subject:            subj,
		Slot:               slotA,
		ExpectedEpoch:      0,
		ExpectedAssignment: "",
		ReasonRef:          "confirmed_terminal_loss",
	}
	if _, err := port.RepairPendingSlot(ctx, badDirect); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonPreconditionRequired) {
		t.Fatalf("expected RepairPendingSlot to reject missing CAS preconditions, got %v", err)
	}

	// 2. Seed two sibling slots and a candidate pool containing:
	//    - @ver-sibling (currently assigned to sibling slotB -> must not be picked)
	//    - @ver-empty-fam (empty model family -> must not satisfy RequiredFamily="neon")
	//    - @ver-neon-1 (initially assigned to slotA, then lost -> disqualified)
	//    - @ver-neon-2 (first eligible replacement)
	//    - @ver-neon-3 (second eligible replacement after @ver-neon-2 is lost)
	cands := []nectere.ReviewerIdentity{
		{MemberName: "@ver-sibling", ModelFamily: "neon", Eligible: true, Active: true},
		{MemberName: "@ver-empty-fam", ModelFamily: "", Eligible: true, Active: true},
		{MemberName: "@ver-neon-1", ModelFamily: "neon", Eligible: true, Active: true},
		{MemberName: "@ver-neon-2", ModelFamily: "neon", Eligible: true, Active: true},
		{MemberName: "@ver-neon-3", ModelFamily: "neon", Eligible: true, Active: true},
	}
	_, err := port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAssignmentChanged, Scope: scope, Subject: subj, Slot: slotB, Epoch: 1,
		Assignment: &nectere.ReviewAssignment{
			AssignmentID: "assign-b-1", Epoch: 1,
			Reviewer:   cands[0],
			State:      nectere.AssignmentRunning,
			AssignedAt: clk.Now(),
		},
	})
	if err != nil {
		t.Fatalf("RecordEvent(slotB): %v", err)
	}
	_, err = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAttemptLost, Scope: scope, Subject: subj, Slot: slotA, Epoch: 1,
		CandidateReplacements: cands,
		Assignment: &nectere.ReviewAssignment{
			AssignmentID:  "assign-a-1",
			Epoch:         1,
			Reviewer:      cands[2],
			State:         nectere.AssignmentLost,
			LossConfirmed: true,
			AssignedAt:    clk.Now(),
		},
		ReasonCode: nectere.RepairReasonConfirmedTerminalLoss,
		ReasonRef:  "loss-1",
	})
	if err != nil {
		t.Fatalf("RecordEvent(slotA loss 1): %v", err)
	}

	// Repair #1: port itself selects @ver-neon-2 (skipping sibling @ver-sibling, empty-family @ver-empty-fam, and lost @ver-neon-1).
	req1, err := nectere.NewRepairPendingSlotRequest("", subj, slotA, 1, "assign-a-1", "confirmed_terminal_loss")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest(1): %v", err)
	}
	req1.ReasonCode = nectere.RepairReasonConfirmedTerminalLoss
	req1.EffectKey, err = nectere.ComputeRepairEffectKey(req1)
	if err != nil {
		t.Fatalf("ComputeRepairEffectKey(1): %v", err)
	}

	// Verify ReasonCode and SubjectDigest participate in CanonicalDigest.
	req1DiffCode := req1
	req1DiffCode.ReasonCode = nectere.RepairReasonExplicitRelease
	d1, _ := req1.CanonicalDigest()
	dDiffCode, _ := req1DiffCode.CanonicalDigest()
	if d1 == dDiffCode {
		t.Fatalf("expected ReasonCode change to change CanonicalDigest")
	}
	req1DiffSubj := req1
	req1DiffSubj.SubjectDigest = nex.Hash("subject-cas-v2")
	dDiffSubj, _ := req1DiffSubj.CanonicalDigest()
	if d1 == dDiffSubj {
		t.Fatalf("expected SubjectDigest change to change CanonicalDigest")
	}

	res1, err := port.RepairPendingSlot(ctx, req1)
	if err != nil {
		t.Fatalf("RepairPendingSlot(1): %v", err)
	}
	if res1.Outcome != nectere.RepairApplied || res1.ReviewerID != "@ver-neon-2" || res1.Epoch != 2 {
		t.Fatalf("expected RepairApplied with @ver-neon-2 at epoch 2, got %+v", res1)
	}

	// Loss #2 on @ver-neon-2 -> port must select @ver-neon-3 and NEVER reassign disqualified @ver-neon-1!
	_, err = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAttemptLost, Scope: scope, Subject: subj, Slot: slotA, Epoch: 2,
		CandidateReplacements: cands,
		Assignment: &nectere.ReviewAssignment{
			AssignmentID:  res1.AssignmentID,
			Epoch:         2,
			Reviewer:      cands[3],
			State:         nectere.AssignmentLost,
			LossConfirmed: true,
			AssignedAt:    clk.Now(),
		},
		ReasonCode: nectere.RepairReasonConfirmedTerminalLoss,
		ReasonRef:  "loss-2",
	})
	if err != nil {
		t.Fatalf("RecordEvent(slotA loss 2): %v", err)
	}
	req2, err := nectere.NewRepairPendingSlotRequest("", subj, slotA, 2, res1.AssignmentID, "confirmed_terminal_loss")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest(2): %v", err)
	}
	req2.ReasonCode = nectere.RepairReasonConfirmedTerminalLoss
	req2.EffectKey, _ = nectere.ComputeRepairEffectKey(req2)
	res2, err := port.RepairPendingSlot(ctx, req2)
	if err != nil {
		t.Fatalf("RepairPendingSlot(2): %v", err)
	}
	if res2.Outcome != nectere.RepairApplied || res2.ReviewerID != "@ver-neon-3" || res2.Epoch != 3 {
		t.Fatalf("expected RepairApplied with @ver-neon-3 at epoch 3 (never disqualified @ver-neon-1), got %+v", res2)
	}

	// Loss #3 on @ver-neon-3 -> pool exhausted (only disqualified/sibling/empty-family left) -> RepairBlocked.
	_, err = port.RecordEvent(nectere.ReviewEvent{
		Kind: nectere.EventAttemptLost, Scope: scope, Subject: subj, Slot: slotA, Epoch: 3,
		CandidateReplacements: cands,
		Assignment: &nectere.ReviewAssignment{
			AssignmentID:  res2.AssignmentID,
			Epoch:         3,
			Reviewer:      cands[4],
			State:         nectere.AssignmentLost,
			LossConfirmed: true,
			AssignedAt:    clk.Now(),
		},
	})
	if err != nil {
		t.Fatalf("RecordEvent(slotA loss 3): %v", err)
	}
	req3, err := nectere.NewRepairPendingSlotRequest("", subj, slotA, 3, res2.AssignmentID, "confirmed_terminal_loss")
	if err != nil {
		t.Fatalf("NewRepairPendingSlotRequest(3): %v", err)
	}
	res3, err := port.RepairPendingSlot(ctx, req3)
	if err != nil {
		t.Fatalf("RepairPendingSlot(3): %v", err)
	}
	if res3.Outcome != nectere.RepairBlocked {
		t.Fatalf("expected RepairBlocked when all eligible non-disqualified candidates exhausted, got %+v", res3)
	}
}

func TestHTTPReviewPort_PrincipalAllowlistFailClosedAndUnknownFields(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 3, 3, 10, 0, 0, 0, time.UTC))
	backend := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
		Clock:                    clk,
		ConditionalRepairEnabled: true,
	})
	const bearer = "fail-closed-token"

	// 1. Default empty AllowedPrincipals MUST fail closed with 403 Forbidden (ErrKindDenied).
	closedSrv := httptest.NewServer(nectere.NewReviewPortHandler(backend, nectere.ReviewHTTPAuth{
		BearerToken: bearer,
	}))
	defer closedSrv.Close()

	closedClient, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: closedSrv.URL, BearerToken: bearer, CallerPrincipal: "any-caller",
	})
	if err != nil {
		t.Fatalf("NewHTTPReviewClient(closed): %v", err)
	}
	if _, err := closedClient.ReviewCapabilities(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied when AllowedPrincipals is empty, got %v", err)
	}
	if _, err := closedClient.SnapshotReviews(ctx, nectere.ReviewScope{SwarmID: "swm-1"}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on SnapshotReviews when AllowedPrincipals is empty, got %v", err)
	}

	// Verify exact HTTP 403 status code directly.
	rawReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, closedSrv.URL+"/api/review-port/capabilities", nil)
	rawReq.Header.Set("Authorization", "Bearer "+bearer)
	rawReq.Header.Set(nectere.HeaderReviewPrincipal, "any-caller")
	rawResp, err := http.DefaultClient.Do(rawReq)
	if err != nil {
		t.Fatalf("raw GET capabilities: %v", err)
	}
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden for empty AllowedPrincipals, got %d", rawResp.StatusCode)
	}

	// 2. Explicit AllowAnyPrincipalForTest opt-in permits authenticated calls with empty AllowedPrincipals.
	optInSrv := httptest.NewServer(nectere.NewReviewPortHandler(backend, nectere.ReviewHTTPAuth{
		BearerToken:              bearer,
		AllowAnyPrincipalForTest: true,
	}))
	defer optInSrv.Close()

	optInClient, err := nectere.NewHTTPReviewClient(nectere.HTTPReviewConfig{
		BaseURL: optInSrv.URL, BearerToken: bearer, CallerPrincipal: "test-caller",
	})
	if err != nil {
		t.Fatalf("NewHTTPReviewClient(optIn): %v", err)
	}
	if caps, err := optInClient.ReviewCapabilities(ctx); err != nil || !caps.CanRepair() {
		t.Fatalf("expected opt-in test auth to succeed, got caps=%+v err=%v", caps, err)
	}

	// 3. Unknown field `proposed_replacement` on POST /api/review-port/repairs fails closed with 400 Bad Request.
	badBody := []byte(`{"effect_key":"eff-1","scope":{"swarm_id":"swm-1"},"subject":{"swarm_id":"swm-1"},"slot":{"slot_id":"witness:0"},"expected_epoch":1,"expected_assignment":"assign-1","proposed_replacement":{"member_name":"@ver-b"},"reason_ref":"loss"}`)
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, optInSrv.URL+"/api/review-port/repairs", bytes.NewReader(badBody))
	postReq.Header.Set("Authorization", "Bearer "+bearer)
	postReq.Header.Set(nectere.HeaderReviewPrincipal, "test-caller")
	postReq.Header.Set(nectere.HeaderReviewSwarmID, "swm-1")
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatalf("raw POST repair with proposed_replacement: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Bad Request when proposed_replacement is sent, got %d", postResp.StatusCode)
	}
}

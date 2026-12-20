package router_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

var (
	_ router.Store      = (*store.SQLiteStore)(nil)
	_ router.Authorizer = (*authz.MatrixAuthorizer)(nil)
)

func testPolicy() authz.Policy {
	return authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:    "ci-publisher",
				Capabilities: []contract.Capability{contract.CapPublish, contract.CapSubscribe},
				Namespaces:   []string{"demo", "other"},
				Sources:      []string{"builds", "alerts"},
				Topics:       []string{"build.accepted", "build.ignored", "alert.fired"},
				Audiences:    []string{"demo", "other"},
			},
			{
				Principal: "eventum.authority",
				Capabilities: []contract.Capability{
					contract.CapPublish, contract.CapSubscribe, contract.CapStart,
					contract.CapReadEvidence, contract.CapMutateClaim,
				},
				Namespaces:          []string{"demo", "other"},
				Sources:             []string{"eventum.authority"},
				Topics:              []string{contract.TopicEffectAccepted, contract.TopicWorkflowSucceeded},
				Audiences:           []string{"demo", "other"},
				IsInternalAuthority: true,
			},
			{
				Principal:    "operator",
				Capabilities: []contract.Capability{contract.CapAdminister, contract.CapRedrive},
				Namespaces:   []string{"demo", "other"},
				Audiences:    []string{"demo", "other"},
			},
		},
	}
}

func openTestRouter(t *testing.T, dbPath string, clk contract.Clock, hook contract.CrashHook, limits contract.LimitsSpec, batchSize int, maxBackfill uint64) (*store.SQLiteStore, *router.Router, *authz.MatrixAuthorizer) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath, store.Options{
		Clock:           clk,
		CrashHook:       hook,
		MaxJournalBytes: limits.MaxJournalBytes,
	})
	if err != nil {
		t.Fatalf("store.Open(%q): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = st.Close() })

	auth, err := authz.NewMatrixAuthorizer(testPolicy())
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	r, err := router.New(router.Config{
		Store:           st,
		Authorizer:      auth,
		Clock:           clk,
		Limits:          limits,
		BatchSize:       batchSize,
		MaxBackfillSpan: maxBackfill,
		Audience:        "demo",
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	return st, r, auth
}

func TestC01_IngressIdempotencyConflictAndNamespaceIsolation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "c01.db")

	st, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 50, 100)

	ev := testkit.BuildAcceptedEvent("demo", "evt-c01-1", t0)
	ev.Data = map[string]any{"artifact_ref": "art-1", "attempt": int64(1), "ok": true}

	// Alternate raw JSON key order across 100 deliveries; canonical JCS digest must deduplicate all 100.
	canonicalRaw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	reorderedRaw := []byte(fmt.Sprintf(
		`{"type":%q,"data":{"ok":true,"attempt":1,"artifact_ref":"art-1"},"id":%q,"source":%q,"namespace":%q,"schema":%q,"occurred_at":%q,"subject":%q,"correlation":%q}`,
		ev.Type, ev.ID, ev.Source, ev.Namespace, ev.Schema, ev.OccurredAt, ev.Subject, ev.Correlation,
	))

	first, err := r.IngestRaw(ctx, router.RawIngressRequest{Principal: "ci-publisher", Raw: canonicalRaw})
	if err != nil || first.Duplicate || first.Record.Seq != 1 {
		t.Fatalf("first IngestRaw = (%+v, err=%v), want seq=1 dup=false", first, err)
	}

	for i := 0; i < 100; i++ {
		raw := reorderedRaw
		if i%2 == 0 {
			raw = canonicalRaw
		}
		clk.Advance(time.Second)
		rec, err := r.IngestRaw(ctx, router.RawIngressRequest{Principal: "ci-publisher", Raw: raw})
		if err != nil {
			t.Fatalf("redelivery %d failed: %v", i, err)
		}
		if !rec.Duplicate || rec.Record.Seq != 1 || rec.Record.EventKey != first.Record.EventKey || rec.Record.ContentDigest != first.Record.ContentDigest {
			t.Fatalf("redelivery %d mismatch: got (%+v), want dup=true seq=1 key=%s", i, rec, first.Record.EventKey)
		}
	}

	// Strict JSON rejects duplicate object keys and trailing garbage.
	dupJSON := testkit.DuplicateKeyEventJSON(ev)
	if _, err := r.IngestRaw(ctx, router.RawIngressRequest{Principal: "ci-publisher", Raw: dupJSON}); !contract.IsReason(err, contract.ReasonDuplicateKey) {
		t.Fatalf("expected ReasonDuplicateKey on duplicate key JSON, got %v", err)
	}

	// Conflicting payload under same (namespace, source, id) returns ReasonEventConflict and logs an audit row.
	conflictEv := testkit.ConflictingEvent(ev, "art-tampered")
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: conflictEv}); !contract.IsReason(err, contract.ReasonEventConflict) {
		t.Fatalf("expected ReasonEventConflict, got %v", err)
	}
	audits, err := st.ListAudit(ctx, "demo", 0, 10)
	if err != nil || len(audits) != 1 || audits[0].Reason != contract.ReasonEventConflict {
		t.Fatalf("expected 1 ReasonEventConflict audit row, got (%+v, err=%v)", audits, err)
	}

	// Distinct namespace with identical (source, id) never collides.
	otherEv := ev
	otherEv.Namespace = "other"
	otherRes, err := r.AppendEvent(ctx, router.IngressRequest{
		Principal: "ci-publisher",
		Event:     otherEv,
		Audience:  "other",
	})
	if err != nil || otherRes.Duplicate || otherRes.Record.Seq != 2 || otherRes.Record.EventKey == first.Record.EventKey {
		t.Fatalf("other namespace AppendEvent = (%+v, err=%v)", otherRes, err)
	}
}

func TestExactMatchingAndIndependentCursors(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 2, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "match.db")

	st, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 2, 100)

	// Reject wildcard, regex/path, and non-scalar match specs.
	badSpecs := []contract.SubscriptionSpec{
		{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds.*", Topic: "build.accepted"},
		{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.*"},
		{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.accepted", Match: map[string]any{"nested.key": "v"}},
		{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.accepted", Match: map[string]any{"arr": []string{"a"}}},
		{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.accepted", Match: map[string]any{"flt": 1.25}},
	}
	for i, bad := range badSpecs {
		if err := router.ValidateSubscriptionSpec(bad); err == nil {
			t.Fatalf("bad spec #%d (%+v) unexpectedly validated", i, bad)
		}
	}

	subA, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
		Namespace:      "demo",
		SubscriptionID: "deploy-prod",
		Version:        1,
		DefinitionID:   "deploy-prod",
		Source:         "builds",
		Topic:          "build.accepted",
		Match:          map[string]any{"env": "prod", "attempts": int64(2), "signed": true},
	})
	if err != nil || subA.ActiveFromSeq != 1 {
		t.Fatalf("ActivateSubscription(subA) = (%+v, err=%v)", subA, err)
	}
	subB, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
		Namespace:      "demo",
		SubscriptionID: "all-accepted",
		Version:        1,
		DefinitionID:   "all-accepted",
		Source:         "builds",
		Topic:          "build.accepted",
	})
	if err != nil || subB.ActiveFromSeq != 1 {
		t.Fatalf("ActivateSubscription(subB) = (%+v, err=%v)", subB, err)
	}

	// Emit 3 events: 1 ignored topic, 1 staging build (matches subB only), 1 prod build (matches both).
	ev1 := testkit.BuildAcceptedEvent("demo", "e1", t0)
	ev1.Type = "build.ignored"
	ev2 := testkit.BuildAcceptedEvent("demo", "e2", t0)
	ev2.Data = map[string]any{"env": "staging", "attempts": 2, "signed": true}
	ev3 := testkit.BuildAcceptedEvent("demo", "e3", t0)
	ev3.Data = map[string]any{"env": "prod", "attempts": 2, "signed": true}

	for _, ev := range []contract.Event{ev1, ev2, ev3} {
		if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
			t.Fatalf("AppendEvent(%s): %v", ev.ID, err)
		}
	}

	res, err := r.FanOutAll(ctx, "demo")
	if err != nil {
		t.Fatalf("FanOutAll: %v", err)
	}
	if res.MatchedDeliveries != 3 {
		t.Fatalf("MatchedDeliveries = %d, want 3 (1 for deploy-prod + 2 for all-accepted)", res.MatchedDeliveries)
	}

	// Both independent cursors must have advanced past unmatched row seq=1..3.
	curA, err := st.GetCursor(ctx, "demo", "deploy-prod", 1)
	if err != nil || curA != 3 {
		t.Fatalf("cursor subA = (%d, err=%v), want 3", curA, err)
	}
	curB, err := st.GetCursor(ctx, "demo", "all-accepted", 1)
	if err != nil || curB != 3 {
		t.Fatalf("cursor subB = (%d, err=%v), want 3", curB, err)
	}

	// Emit an unmatched event (wrong topic); cursors must still advance to 4.
	ev4 := testkit.BuildAcceptedEvent("demo", "e4", t0)
	ev4.Type = "build.ignored"
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev4}); err != nil {
		t.Fatalf("AppendEvent(e4): %v", err)
	}
	if _, err := r.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOutAll after unmatched: %v", err)
	}
	if cur, _ := st.GetCursor(ctx, "demo", "deploy-prod", 1); cur != 4 {
		t.Fatalf("unmatched event failed to advance cursor: got %d want 4", cur)
	}
}

func TestC02_CrashRecoveryAcrossAppendAndFanOut(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 3, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	dir := t.TempDir()
	crashDB := filepath.Join(dir, "crash.db")
	refDB := filepath.Join(dir, "ref.db")
	faults := testkit.NewFaultController()

	subSpec := contract.SubscriptionSpec{
		Namespace:      "demo",
		SubscriptionID: "audit",
		Version:        1,
		DefinitionID:   "audit",
		Source:         "builds",
		Topic:          "build.accepted",
	}

	// Build uninterrupted reference database for parity comparison.
	_, refR, _ := openTestRouter(t, refDB, clk, nil, contract.DefaultLimits(), 10, 100)
	if _, err := refR.ActivateSubscription(ctx, subSpec); err != nil {
		t.Fatalf("ref ActivateSubscription: %v", err)
	}
	e1 := testkit.BuildAcceptedEvent("demo", "b1", t0)
	e2 := testkit.BuildAcceptedEvent("demo", "b2", t0)
	for _, ev := range []contract.Event{e1, e2} {
		if _, err := refR.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
			t.Fatalf("ref AppendEvent(%s): %v", ev.ID, err)
		}
	}
	if _, err := refR.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("ref FanOutAll: %v", err)
	}
	refPending, err := refR.ListPendingDeliveries(ctx, 20)
	if err != nil || len(refPending) != 2 {
		t.Fatalf("refPending = (%+v, err=%v), want 2", refPending, err)
	}

	// Crash #1: FaultBeforeAppend -> DB remains empty after reopen.
	st, r, _ := openTestRouter(t, crashDB, clk, faults, contract.DefaultLimits(), 10, 100)
	if _, err := r.ActivateSubscription(ctx, subSpec); err != nil {
		t.Fatalf("ActivateSubscription: %v", err)
	}
	faults.ArmOnce(contract.FaultBeforeAppend)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e1}); !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected injected FaultBeforeAppend, got %v", err)
	}
	_ = st.Close()

	st, r, _ = openTestRouter(t, crashDB, clk, faults, contract.DefaultLimits(), 10, 100)
	if seq, err := st.LatestSeq(ctx); err != nil || seq != 0 {
		t.Fatalf("expected LatestSeq=0 after before-append crash, got (%d, %v)", seq, err)
	}

	// Crash #2: FaultAfterAppend -> reopen sees seq=1 committed; retry deduplicates cleanly.
	faults.ArmOnce(contract.FaultAfterAppend)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e1}); !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected injected FaultAfterAppend, got %v", err)
	}
	_ = st.Close()

	st, r, _ = openTestRouter(t, crashDB, clk, faults, contract.DefaultLimits(), 10, 100)
	rec1, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e1})
	if err != nil || !rec1.Duplicate || rec1.Record.Seq != 1 {
		t.Fatalf("post-FaultAfterAppend retry = (%+v, err=%v), want seq=1 dup=true", rec1, err)
	}

	// Crash #3: FaultBeforeCursorCommit -> deliveries and cursor both roll back cleanly.
	faults.ArmOnce(contract.FaultBeforeCursorCommit)
	if _, err := r.FanOutAll(ctx, "demo"); !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected injected FaultBeforeCursorCommit, got %v", err)
	}
	_ = st.Close()

	st, r, _ = openTestRouter(t, crashDB, clk, faults, contract.DefaultLimits(), 10, 100)
	if cur, _ := st.GetCursor(ctx, "demo", "audit", 1); cur != 0 {
		t.Fatalf("cursor advanced despite FaultBeforeCursorCommit: got %d want 0", cur)
	}
	if pend, _ := r.ListPendingDeliveries(ctx, 10); len(pend) != 0 {
		t.Fatalf("deliveries persisted despite rollback: %+v", pend)
	}
	if res, err := r.FanOutAll(ctx, "demo"); err != nil || res.MatchedDeliveries != 1 {
		t.Fatalf("resumed FanOutAll #1 = (%+v, err=%v), want 1 match", res, err)
	}

	// Crash #4: FaultAfterCursorCommit on e2 -> both cursor and delivery committed; restart emits 0 duplicates.
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e2}); err != nil {
		t.Fatalf("AppendEvent(e2): %v", err)
	}
	faults.ArmOnce(contract.FaultAfterCursorCommit)
	if _, err := r.FanOutAll(ctx, "demo"); !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected injected FaultAfterCursorCommit, got %v", err)
	}
	_ = st.Close()

	st, r, _ = openTestRouter(t, crashDB, clk, nil, contract.DefaultLimits(), 10, 100)
	if cur, _ := st.GetCursor(ctx, "demo", "audit", 1); cur != 2 {
		t.Fatalf("cursor lost after FaultAfterCursorCommit: got %d want 2", cur)
	}
	resAfter, err := r.FanOutAll(ctx, "demo")
	if err != nil || resAfter.EventsScanned != 0 || resAfter.MatchedDeliveries != 0 {
		t.Fatalf("resumed FanOutAll after commit = (%+v, err=%v), want no-op", resAfter, err)
	}

	gotPending, err := r.ListPendingDeliveries(ctx, 20)
	if err != nil || len(gotPending) != len(refPending) {
		t.Fatalf("gotPending=%+v, refPending=%+v, err=%v", gotPending, refPending, err)
	}
	for i := range refPending {
		if gotPending[i].DeliveryKey != refPending[i].DeliveryKey || gotPending[i].EventSeq != refPending[i].EventSeq {
			t.Fatalf("delivery %d mismatch: got %+v want %+v", i, gotPending[i], refPending[i])
		}
	}
}

func TestC03_VersionCutoverDisabledBackfillAndLateReplies(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 4, 8, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "c03.db")

	st, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 10, 50)

	// Activate v1 at seq 1.
	_, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "pipeline", Version: 1,
		DefinitionID: "pipeline", Source: "builds", Topic: "build.accepted",
	})
	if err != nil {
		t.Fatalf("Activate v1: %v", err)
	}
	// Append e1, fan out v1 to seq 1, then append e2 (unscanned before cutover).
	e1 := testkit.BuildAcceptedEvent("demo", "b1", t0)
	e2 := testkit.BuildAcceptedEvent("demo", "b2", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e1}); err != nil {
		t.Fatalf("Append e1: %v", err)
	}
	if _, err := r.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOut e1: %v", err)
	}
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e2}); err != nil {
		t.Fatalf("Append e2: %v", err)
	}

	// Cut over v1 -> v2 at cutoverSeq = LatestSeq + 1 (= 3).
	cutRes, err := r.CutoverSubscription(ctx, "demo", "pipeline", 1, contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "pipeline", Version: 2,
		DefinitionID: "pipeline", Source: "builds", Topic: "build.accepted",
	}, 0)
	if err != nil {
		t.Fatalf("CutoverSubscription: %v", err)
	}
	if cutRes.CutoverSeq != 3 || cutRes.Retired.RetiredAtSeq != 3 || cutRes.Activated.ActiveFromSeq != 3 {
		t.Fatalf("unexpected CutoverResult: %+v", cutRes)
	}

	// Emit e3 (seq 3). Now e2 (seq 2 < 3) MUST route to v1; e3 (seq 3 >= 3) MUST route to v2.
	e3 := testkit.BuildAcceptedEvent("demo", "b3", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e3}); err != nil {
		t.Fatalf("Append e3: %v", err)
	}
	if _, err := r.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOut after cutover: %v", err)
	}
	pend, err := r.ListPendingDeliveries(ctx, 20)
	if err != nil || len(pend) != 3 {
		t.Fatalf("pending = (%+v, err=%v), want 3", pend, err)
	}
	verBySeq := make(map[uint64][]uint64)
	for _, d := range pend {
		verBySeq[d.EventSeq] = append(verBySeq[d.EventSeq], d.Version)
	}
	if len(verBySeq[1]) != 1 || verBySeq[1][0] != 1 || len(verBySeq[2]) != 1 || verBySeq[2][0] != 1 || len(verBySeq[3]) != 1 || verBySeq[3][0] != 2 {
		t.Fatalf("expected clean cutover v1->[1,2], v2->[3], got %+v", verBySeq)
	}

	// Disable v2 and verify no new deliveries are admitted for v2.
	if err := r.SetSubscriptionDisabled(ctx, "demo", "pipeline", 2, true); err != nil {
		t.Fatalf("SetSubscriptionDisabled(v2): %v", err)
	}
	e4 := testkit.BuildAcceptedEvent("demo", "b4", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: e4}); err != nil {
		t.Fatalf("Append e4: %v", err)
	}
	resDisabled, err := r.FanOutAll(ctx, "demo")
	if err != nil || resDisabled.MatchedDeliveries != 0 {
		t.Fatalf("expected 0 deliveries for disabled v2, got (%+v, err=%v)", resDisabled, err)
	}

	// Pinned v1 run & late effect receipt remain routable even when v1 is retired AND disabled.
	if err := r.SetSubscriptionDisabled(ctx, "demo", "pipeline", 1, true); err != nil {
		t.Fatalf("SetSubscriptionDisabled(v1): %v", err)
	}
	runKey, _ := contract.RunKey("demo", "pipeline", 1, pend[0].DeliveryKey)
	effKey, _ := contract.EffectKey(runKey, "lint", 0, "lint", 1)
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	dec := contract.Decision{
		RunKey: runKey, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
		PolicyDigest: polDig, CompilerVersion: contract.CompilerVersionV1,
		InputDigest: polDig, StateDigest: polDig, IntentsDigest: polDig,
		NextState: contract.WorkflowState{
			RunKey: runKey, Namespace: "demo", DefinitionID: "pipeline", DefinitionVersion: 1,
			StateVersion: 1, Status: contract.WorkflowWaiting, TriggerKey: pend[0].DeliveryKey, TriggerSeq: 1,
			CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
			Members: map[string]contract.MemberState{
				"lint": {StepID: "lint", MemberID: "lint", TargetID: "lint", RequiredLevel: contract.VerifyAccepted, Attempt: 1, MaxAttempts: 1, EffectKey: effKey, Status: contract.EffectPending, UpdatedAt: t0},
			},
		},
		Commands: []contract.EffectCommand{
			{EffectKey: effKey, RunKey: runKey, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1, Target: contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted}, NotBefore: t0, DeadlineAt: t0.Add(time.Hour)},
		},
	}
	if _, err := st.Commit(ctx, 0, dec); err != nil {
		t.Fatalf("st.Commit: %v", err)
	}
	owner, err := r.ResolveReplyOwner(ctx, effKey)
	if err != nil || owner.Instance.RunKey != runKey || owner.Instance.DefinitionVersion != 1 || owner.Effect.EffectKey != effKey {
		t.Fatalf("ResolveReplyOwner = (%+v, err=%v), want v1 runKey=%s", owner, err, runKey)
	}

	// Activate compiled subscription from registry package at future barrier (seq 5).
	regRaw := []byte(`{
		"schema": "` + contract.SchemaRegistryV1 + `",
		"namespace": "demo",
		"targets": [{"id": "lint", "pipeline": "lint-v1", "verify": "accepted", "effect_mode": "read_only"}],
		"workflows": [{
			"id": "backfill-wf",
			"version": 1,
			"deadline_s": 3600,
			"on": {"source": "builds", "type": "build.accepted"},
			"steps": [{"id": "lint", "target": "lint", "input": [], "after": []}]
		}]
	}`)
	compiled, err := registry.CompileOffline(regRaw)
	if err != nil {
		t.Fatalf("CompileOffline: %v", err)
	}
	if err := r.ActivateCompiledRegistry(ctx, compiled.Subscriptions, 0); err != nil {
		t.Fatalf("ActivateCompiledRegistry: %v", err)
	}

	// Bounded backfill checks:
	// 1. Unauthorized caller fails.
	if _, err := r.Backfill(ctx, router.BackfillRequest{
		Principal: "ci-publisher", Namespace: "demo", SubscriptionID: "backfill-wf", Version: 1, FromSeq: 1, ToSeq: 4, DryRun: true,
	}); !contract.IsReason(err, contract.ReasonUnauthorized) {
		t.Fatalf("expected ReasonUnauthorized on backfill without CapRedrive, got %v", err)
	}
	// 2. Over-span backfill fails bounded range check.
	if _, err := r.Backfill(ctx, router.BackfillRequest{
		Principal: "operator", Namespace: "demo", SubscriptionID: "backfill-wf", Version: 1, FromSeq: 1, ToSeq: 100, DryRun: true,
	}); !contract.IsReason(err, contract.ReasonOverloaded) {
		t.Fatalf("expected ReasonOverloaded when span > maxBackfill(50), got %v", err)
	}
	// 3. Dry-run returns exact match count with zero mutations.
	dryRes, err := r.Backfill(ctx, router.BackfillRequest{
		Principal: "operator", Namespace: "demo", SubscriptionID: "backfill-wf", Version: 1, FromSeq: 1, ToSeq: 4, DryRun: true,
	})
	if err != nil || !dryRes.DryRun || dryRes.MatchedCount != 4 || len(dryRes.DeliveryKeys) != 4 {
		t.Fatalf("Backfill dry-run = (%+v, err=%v), want 4", dryRes, err)
	}
	afterDryPend, _ := r.ListPendingDeliveries(ctx, 50)
	if len(afterDryPend) != 3 {
		t.Fatalf("dry-run mutated deliveries: got %d want 3", len(afterDryPend))
	}
	// 4. Execution commits idempotently, keeps future cursor at 4, and writes an audit record.
	execRes, err := r.Backfill(ctx, router.BackfillRequest{
		Principal: "operator", Namespace: "demo", SubscriptionID: "backfill-wf", Version: 1, FromSeq: 1, ToSeq: 4, DryRun: false,
	})
	if err != nil || execRes.DryRun || execRes.MatchedCount != 4 {
		t.Fatalf("Backfill exec = (%+v, err=%v)", execRes, err)
	}
	cur, err := st.GetCursor(ctx, "demo", "backfill-wf", 1)
	if err != nil || cur != 4 {
		t.Fatalf("backfill mutated live cursor: got %d want 4 (err=%v)", cur, err)
	}
	afterExecPend, _ := r.ListPendingDeliveries(ctx, 50)
	if len(afterExecPend) != 7 {
		t.Fatalf("expected 7 pending deliveries after backfill (3 + 4), got %d", len(afterExecPend))
	}
	audits, err := st.ListAudit(ctx, "demo", 0, 20)
	if err != nil || len(audits) == 0 || audits[len(audits)-1].Action != "backfill" {
		t.Fatalf("expected backfill audit row, got (%+v, err=%v)", audits, err)
	}
}

func TestC14_AuthzGuardsDeadLetterAndOverloadHeadroom(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 5, 14, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "c14.db")

	limits := contract.DefaultLimits()
	limits.MaxPendingDeliveries = 2
	limits.Depth = 4
	st, r, _ := openTestRouter(t, dbPath, clk, nil, limits, 10, 50)

	if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "s", Version: 1,
		DefinitionID: "s", Source: "builds", Topic: "build.accepted",
	}); err != nil {
		t.Fatalf("ActivateSubscription: %v", err)
	}

	// Security guards: forged internal source, reserved topic, foreign namespace, excessive depth.
	forged := testkit.BuildAcceptedEvent("demo", "forged", t0)
	forged.Source = "eventum.authority"
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: forged, Internal: false}); err == nil {
		t.Fatal("forged internal source unexpectedly accepted")
	}

	reservedTopic := testkit.BuildAcceptedEvent("demo", "res", t0)
	reservedTopic.Type = contract.TopicEffectAccepted
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: reservedTopic, Internal: false}); !contract.IsReason(err, contract.ReasonReservedTopic) {
		t.Fatalf("expected ReasonReservedTopic, got %v", err)
	}

	foreign := testkit.BuildAcceptedEvent("unknown-ns", "for", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: foreign, Audience: "demo"}); !contract.IsReason(err, contract.ReasonNamespaceDenied) {
		t.Fatalf("expected ReasonNamespaceDenied, got %v", err)
	}

	overDepth := testkit.BuildAcceptedEvent("demo", "deep", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{
		Principal: "ci-publisher", Event: overDepth, Depth: 5,
	}); !contract.IsReason(err, contract.ReasonDepthExceeded) {
		t.Fatalf("expected ReasonDepthExceeded, got %v", err)
	}

	// Fill MaxPendingDeliveries = 2.
	for i := 1; i <= 2; i++ {
		ev := testkit.BuildAcceptedEvent("demo", fmt.Sprintf("cap-%d", i), t0)
		if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
			t.Fatalf("Append cap-%d: %v", i, err)
		}
	}
	if _, err := r.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOutAll cap: %v", err)
	}

	// Next external event MUST fail with ReasonOverloaded.
	extRejected := testkit.BuildAcceptedEvent("demo", "cap-3", t0)
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: extRejected}); !contract.IsReason(err, contract.ReasonOverloaded) {
		t.Fatalf("expected ReasonOverloaded at pending cap=2, got %v", err)
	}

	// Internal completion event MUST still succeed while pending == MaxPendingDeliveries (headroom preserved).
	internalEv := contract.Event{
		Schema:     contract.SchemaEventV1,
		Namespace:  "demo",
		Source:     "eventum.authority",
		ID:         "int-1",
		Type:       contract.TopicEffectAccepted,
		OccurredAt: contract.FormatUTC(t0),
		Data:       map[string]any{"effect_key": "k1"},
	}
	if rec, err := r.AppendEvent(ctx, router.IngressRequest{
		Principal: "eventum.authority",
		Event:     internalEv,
		Internal:  true,
	}); err != nil || rec.Record.Seq == 0 {
		t.Fatalf("internal event blocked during overload: (%+v, err=%v)", rec, err)
	}

	// Consume one delivery and dead-letter the other -> drains queue & persists DLQ.
	pend, err := r.ListPendingDeliveries(ctx, 10)
	if err != nil || len(pend) != 2 {
		t.Fatalf("pending = (%+v, err=%v), want 2", pend, err)
	}
	if err := r.ConsumeDelivery(ctx, pend[0].DeliveryKey); err != nil {
		t.Fatalf("ConsumeDelivery: %v", err)
	}
	dl, err := r.DeadLetterDelivery(ctx, router.DeadLetterRequest{
		DeliveryKey: pend[1].DeliveryKey,
		Namespace:   "demo",
		Generation:  1,
		Reason:      contract.ReasonInvalidJSON,
		ErrorKind:   contract.ErrKindPermanent,
		Diagnostic:  "poison delivery",
		Operator:    "operator",
	})
	if err != nil || dl.OriginKey != pend[1].DeliveryKey {
		t.Fatalf("DeadLetterDelivery = (%+v, err=%v)", dl, err)
	}
	dls, err := st.ListDeadLetters(ctx, "demo", 10)
	if err != nil || len(dls) != 1 || dls[0].DeadLetterKey != dl.DeadLetterKey {
		t.Fatalf("ListDeadLetters = (%+v, err=%v), want 1", dls, err)
	}

	// External ingress succeeds again after queue drains below cap.
	if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: extRejected}); err != nil {
		t.Fatalf("external ingress after drain failed: %v", err)
	}
}

func TestRouter_ConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 6, 16, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "race.db")

	_, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 4, 100)
	if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "s", Version: 1,
		DefinitionID: "s", Source: "builds", Topic: "build.accepted",
	}); err != nil {
		t.Fatalf("ActivateSubscription: %v", err)
	}

	const workers = 6
	const perWorker = 5
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker+workers)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ev := testkit.BuildAcceptedEvent("demo", fmt.Sprintf("w-%d-%d", w, i), t0)
				if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AppendEvent error: %v", err)
	}

	if _, err := r.FanOutAll(ctx, "demo"); err != nil {
		t.Fatalf("FanOutAll: %v", err)
	}
	pend, err := r.ListPendingDeliveries(ctx, 100)
	if err != nil || len(pend) != workers*perWorker {
		t.Fatalf("pending = %d (err=%v), want %d", len(pend), err, workers*perWorker)
	}
}

func TestGen2Hardening_RestartCutoverOverloadDedupAndDepthValidation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 3, 7, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	t.Run("ActivateCompiledRegistryRestartIdempotentAndPreservesRetiredDisabled", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "restart.db")
		st, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 10, 100)

		regRaw := []byte(`{
			"schema": "` + contract.SchemaRegistryV1 + `",
			"namespace": "demo",
			"targets": [{"id": "lint", "pipeline": "lint-v1", "verify": "accepted"}],
			"workflows": [{
				"id": "audit", "version": 1, "deadline_s": 3600,
				"on": {"source": "builds", "type": "build.accepted", "match": {"env": "prod"}},
				"steps": [{"id": "lint", "target": "lint", "input": [], "after": []}]
			}]
		}`)
		compiled, err := registry.CompileOffline(regRaw)
		if err != nil {
			t.Fatalf("CompileOffline: %v", err)
		}
		// First boot at LatestSeq=0 activates audit@1 with ActiveFromSeq=1.
		if err := r.ActivateCompiledRegistry(ctx, compiled.Subscriptions, 0); err != nil {
			t.Fatalf("ActivateCompiledRegistry boot #1: %v", err)
		}
		// Events arrive (LatestSeq advances to 3).
		for i := 1; i <= 3; i++ {
			ev := testkit.BuildAcceptedEvent("demo", fmt.Sprintf("r-%d", i), t0)
			if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
				t.Fatalf("AppendEvent(%d): %v", i, err)
			}
		}
		// Disable audit@1 before restart.
		if err := r.SetSubscriptionDisabled(ctx, "demo", "audit", 1, true); err != nil {
			t.Fatalf("SetSubscriptionDisabled: %v", err)
		}
		// Restart: ActivateCompiledRegistry with same compiled.Subscriptions (ActiveFromSeq==0)
		// MUST succeed idempotently AND preserve ActiveFromSeq=1, Disabled=true!
		if err := r.ActivateCompiledRegistry(ctx, compiled.Subscriptions, 0); err != nil {
			t.Fatalf("ActivateCompiledRegistry boot #2 after events failed: %v", err)
		}
		subs, err := st.ListSubscriptions(ctx, "demo")
		if err != nil || len(subs) != 1 || subs[0].ActiveFromSeq != 1 || !subs[0].Disabled {
			t.Fatalf("restart mutated subscription state: (%+v, err=%v)", subs, err)
		}
		// Mutating an immutable field on the same version MUST fail with ReasonAliasChanged.
		mutated := append([]contract.SubscriptionSpec(nil), compiled.Subscriptions...)
		mutated[0].Topic = "alert.fired"
		if err := r.ActivateCompiledRegistry(ctx, mutated, 0); !contract.IsReason(err, contract.ReasonAliasChanged) {
			t.Fatalf("expected ReasonAliasChanged on drifted immutable subscription, got %v", err)
		}
	})

	t.Run("CutoverRejectsCursorOverlapAndPreValidatesBeforeRetiringPrev", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cutover.db")
		st, r, _ := openTestRouter(t, dbPath, clk, nil, contract.DefaultLimits(), 10, 100)

		if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "pipe", Version: 1,
			DefinitionID: "pipe", Source: "builds", Topic: "build.accepted",
		}); err != nil {
			t.Fatalf("Activate v1: %v", err)
		}
		for i := 1; i <= 5; i++ {
			ev := testkit.BuildAcceptedEvent("demo", fmt.Sprintf("c-%d", i), t0)
			if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev}); err != nil {
				t.Fatalf("Append(%d): %v", i, err)
			}
		}
		if _, err := r.FanOutAll(ctx, "demo"); err != nil {
			t.Fatalf("FanOutAll: %v", err)
		}
		// v1 cursor is now 5; attempting cutoverSeq=3 or cutoverSeq=5 MUST fail with ReasonVersionConflict!
		for _, badSeq := range []uint64{3, 5} {
			if _, err := r.CutoverSubscription(ctx, "demo", "pipe", 1, contract.SubscriptionSpec{
				Namespace: "demo", SubscriptionID: "pipe", Version: 2,
				DefinitionID: "pipe", Source: "builds", Topic: "build.accepted",
			}, badSeq); !contract.IsReason(err, contract.ReasonVersionConflict) {
				t.Fatalf("expected ReasonVersionConflict for cutoverSeq=%d <= cursor(5), got %v", badSeq, err)
			}
		}
		// Verify v1 was NOT partially retired!
		subs, _ := st.ListSubscriptions(ctx, "demo")
		if len(subs) != 1 || subs[0].RetiredAtSeq != 0 {
			t.Fatalf("v1 mutated on failed cutover: %+v", subs)
		}

		// Pre-validation: register v3 at [10, 0), then try cutting over v1->v2 at seq=6 (which overlaps v3).
		// Must fail BEFORE retiring v1!
		if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "other-pipe", Version: 1,
			DefinitionID: "other-pipe", Source: "builds", Topic: "build.accepted", ActiveFromSeq: 1, RetiredAtSeq: 10,
		}); err != nil {
			t.Fatalf("Activate other-pipe@1: %v", err)
		}
		if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "other-pipe", Version: 3,
			DefinitionID: "other-pipe", Source: "builds", Topic: "build.accepted", ActiveFromSeq: 10,
		}); err != nil {
			t.Fatalf("Activate other-pipe@3: %v", err)
		}
		// Attempt cutover from other-pipe@1 (retired at 10) -> other-pipe@2 at seq=10 (overlaps v3 [10, 0))!
		if _, err := r.CutoverSubscription(ctx, "demo", "other-pipe", 1, contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "other-pipe", Version: 2,
			DefinitionID: "other-pipe", Source: "builds", Topic: "build.accepted",
		}, 10); !contract.IsReason(err, contract.ReasonVersionConflict) {
			t.Fatalf("expected ReasonVersionConflict overlapping v3, got %v", err)
		}
	})

	t.Run("OverloadStillAllowsRedeliveryAndConflictAudits", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "overload-dedup.db")
		limits := contract.DefaultLimits()
		limits.MaxPendingDeliveries = 1
		st, r, _ := openTestRouter(t, dbPath, clk, nil, limits, 10, 50)

		if _, err := r.ActivateSubscription(ctx, contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "s", Version: 1,
			DefinitionID: "s", Source: "builds", Topic: "build.accepted",
		}); err != nil {
			t.Fatalf("ActivateSubscription: %v", err)
		}
		ev1 := testkit.BuildAcceptedEvent("demo", "cap-1", t0)
		rec1, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev1})
		if err != nil || rec1.Record.Seq != 1 {
			t.Fatalf("Append(cap-1): (%+v, %v)", rec1, err)
		}
		if _, err := r.FanOutAll(ctx, "demo"); err != nil {
			t.Fatalf("FanOutAll: %v", err)
		}
		// Queue is now full (pending=1 == MaxPendingDeliveries=1).
		// 1. Genuinely NEW external event MUST still be rejected with ReasonOverloaded.
		evNew := testkit.BuildAcceptedEvent("demo", "cap-new", t0)
		if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: evNew}); !contract.IsReason(err, contract.ReasonOverloaded) {
			t.Fatalf("expected ReasonOverloaded on new external event, got %v", err)
		}
		// 2. Identical redelivery of already-acknowledged cap-1 MUST succeed with Duplicate=true, Seq=1!
		redel, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: ev1})
		if err != nil || !redel.Duplicate || redel.Record.Seq != 1 {
			t.Fatalf("redelivery under overload = (%+v, err=%v), want (seq=1, dup=true)", redel, err)
		}
		// 3. Conflicting content under cap-1 MUST return ReasonEventConflict and persist an audit row!
		conflictEv := testkit.ConflictingEvent(ev1, "tampered-under-overload")
		if _, err := r.AppendEvent(ctx, router.IngressRequest{Principal: "ci-publisher", Event: conflictEv}); !contract.IsReason(err, contract.ReasonEventConflict) {
			t.Fatalf("expected ReasonEventConflict under overload, got %v", err)
		}
		audits, err := st.ListAudit(ctx, "demo", 0, 10)
		if err != nil || len(audits) != 1 || audits[0].Reason != contract.ReasonEventConflict {
			t.Fatalf("expected conflict audit row under overload, got (%+v, %v)", audits, err)
		}
	})

	t.Run("EffectiveDepthAndStrictSubscriptionValidation", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "depth-sub.db")
		limits := contract.DefaultLimits()
		limits.Depth = 4
		_, r, _ := openTestRouter(t, dbPath, clk, nil, limits, 10, 50)

		ev := testkit.BuildAcceptedEvent("demo", "depth-check", t0)
		// Lineage.HopCount exceeding maxDepth MUST NOT be bypassed by smaller req.Depth!
		if _, err := r.AppendEvent(ctx, router.IngressRequest{
			Principal: "ci-publisher", Event: ev, Depth: 1, Lineage: contract.EventLineage{HopCount: 20},
		}); !contract.IsReason(err, contract.ReasonDepthExceeded) {
			t.Fatalf("expected ReasonDepthExceeded when Lineage.HopCount=20 > 4, got %v", err)
		}
		// Negative req.Depth or negative Lineage.HopCount MUST be rejected!
		if _, err := r.AppendEvent(ctx, router.IngressRequest{
			Principal: "ci-publisher", Event: ev, Depth: -1,
		}); !contract.IsReason(err, contract.ReasonDepthExceeded) {
			t.Fatalf("expected ReasonDepthExceeded on negative Depth, got %v", err)
		}
		if _, err := r.AppendEvent(ctx, router.IngressRequest{
			Principal: "ci-publisher", Event: ev, Depth: 0, Lineage: contract.EventLineage{HopCount: -2},
		}); !contract.IsReason(err, contract.ReasonDepthExceeded) {
			t.Fatalf("expected ReasonDepthExceeded on negative HopCount, got %v", err)
		}

		// Regex source and invalid/control-char match keys MUST be rejected by ValidateSubscriptionSpec.
		badSpecs := []contract.SubscriptionSpec{
			{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "^(builds|ci)$", Topic: "build.accepted"},
			{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.accepted", Match: map[string]any{"bad\nkey": "v"}},
			{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "d1", Source: "builds", Topic: "build.accepted", Match: map[string]any{"regex^key": "v"}},
		}
		for i, bad := range badSpecs {
			if err := router.ValidateSubscriptionSpec(bad); err == nil {
				t.Fatalf("bad subscription #%d (%+v) unexpectedly passed validation", i, bad)
			}
		}
	})
}

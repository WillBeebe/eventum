package store_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/store/storetest"
	_ "modernc.org/sqlite"
)

type testClock struct{ t time.Time }

func (c testClock) Now() time.Time { return c.t }

func TestSQLiteStoreConformanceSuite(t *testing.T) {
	storetest.RunConformanceSuite(t, store.Open)
}

func TestSQLiteStoreOverloadHeadroomDefinitionsTimersAndApplyIntents(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testClock{t: t0}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ops.db")

	// Set tight journal cap to prove C14 overload rejection while preserving internal headroom.
	st, err := store.Open(ctx, dbPath, store.Options{
		Clock:           clk,
		MaxJournalBytes: 300,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	polDig := contract.FixtureEvidenceDigest("policy", 1)
	ev1 := contract.Event{
		Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
		ID: "e1", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
		Data: map[string]any{"artifact_ref": "art-1"},
	}
	if _, _, err := st.AppendEvent(ctx, ev1, "op", polDig, contract.EventLineage{}, false, t0); err != nil {
		t.Fatalf("AppendEvent(e1): %v", err)
	}
	ev2 := ev1
	ev2.ID = "e2"
	// External ingress over cap MUST fail with ReasonOverloaded.
	if _, _, err := st.AppendEvent(ctx, ev2, "op", polDig, contract.EventLineage{}, false, t0); !contract.IsReason(err, contract.ReasonOverloaded) {
		t.Fatalf("expected ReasonOverloaded on external ingress over cap, got %v", err)
	}
	// Internal completion event MUST still succeed (completion headroom preserved).
	evInt := ev2
	evInt.Type = contract.TopicEffectAccepted
	if rec, _, err := st.AppendEvent(ctx, evInt, "eventum.authority", polDig, contract.EventLineage{}, true, t0); err != nil || rec.Seq != 2 {
		t.Fatalf("internal event over external cap failed: (%+v, %v)", rec, err)
	}

	// Immutable definition pin: same digest succeeds, changed digest fails with ReasonAliasChanged.
	def := store.DefinitionRow{
		Kind: "workflow", Namespace: "demo", DefID: "audit", Version: 1,
		Digest: contract.FixtureEvidenceDigest("wf", 1), CompilerVersion: contract.CompilerVersionV1,
		PayloadJSON: []byte(`{"id":"audit"}`), CapabilitiesJSON: []byte(`{}`), ActiveFromSeq: 1,
	}
	if err := st.SaveDefinition(ctx, def); err != nil {
		t.Fatalf("SaveDefinition #1: %v", err)
	}
	if err := st.SaveDefinition(ctx, def); err != nil {
		t.Fatalf("SaveDefinition idempotent repeat: %v", err)
	}
	defMut := def
	defMut.Digest = contract.FixtureEvidenceDigest("wf", 2)
	if err := st.SaveDefinition(ctx, defMut); !contract.IsReason(err, contract.ReasonAliasChanged) {
		t.Fatalf("expected ReasonAliasChanged on mutated immutable pin, got %v", err)
	}

	// Non-overlapping subscription range validation (C03).
	sub1 := contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "audit", Version: 1,
		DefinitionID: "audit", Source: "builds", Topic: "build.accepted",
		ActiveFromSeq: 1, RetiredAtSeq: 10,
	}
	if err := st.UpsertSubscription(ctx, sub1, 1, t0); err != nil {
		t.Fatalf("UpsertSubscription v1: %v", err)
	}
	subOverlap := sub1
	subOverlap.Version = 2
	subOverlap.ActiveFromSeq = 9
	subOverlap.RetiredAtSeq = 0
	if err := st.UpsertSubscription(ctx, subOverlap, 9, t0); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("expected ReasonVersionConflict on overlapping subscription range, got %v", err)
	}
	subClean := sub1
	subClean.Version = 2
	subClean.ActiveFromSeq = 10
	subClean.RetiredAtSeq = 0
	if err := st.UpsertSubscription(ctx, subClean, 10, t0); err != nil {
		t.Fatalf("UpsertSubscription non-overlapping v2: %v", err)
	}

	// Timers: generation replacement & deduplicated CommitOccurrence.
	tk1, _ := contract.TimerKey("demo", contract.TimerSchedule, "daily", 1)
	tk2, _ := contract.TimerKey("demo", contract.TimerSchedule, "daily", 2)
	if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tk1, Namespace: "demo", Kind: contract.TimerSchedule, OwnerKey: "daily", Generation: 1, DueAt: t0}); err != nil {
		t.Fatalf("ArmTimer gen1: %v", err)
	}
	if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tk2, Namespace: "demo", Kind: contract.TimerSchedule, OwnerKey: "daily", Generation: 2, DueAt: t0.Add(time.Minute)}); err != nil {
		t.Fatalf("ArmTimer gen2: %v", err)
	}
	// Older generation 1 must be cancelled; only gen 2 due at t0+1m.
	if due, _ := st.ListDueTimers(ctx, t0, 10); len(due) != 0 {
		t.Fatalf("superseded gen1 timer still due: %+v", due)
	}
	if due, _ := st.ListDueTimers(ctx, t0.Add(time.Minute), 10); len(due) != 1 || due[0].TimerKey != tk2 {
		t.Fatalf("expected only gen2 timer due, got %+v", due)
	}
	occKey, _ := contract.OccurrenceKey("demo", "daily", 1, t0.Add(time.Minute))
	occ := contract.ScheduledOccurrence{OccurrenceKey: occKey, Namespace: "demo", ScheduleID: "daily", Version: 1, NominalUTC: t0.Add(time.Minute), FiredAt: t0.Add(time.Minute)}
	ins1, err := st.CommitOccurrence(ctx, occ, tk2, nil, nil, polDig, t0.Add(time.Minute))
	if err != nil || !ins1 {
		t.Fatalf("CommitOccurrence #1 = (%v, %v)", ins1, err)
	}
	ins2, err := st.CommitOccurrence(ctx, occ, tk2, nil, nil, polDig, t0.Add(time.Minute))
	if err != nil || ins2 {
		t.Fatalf("duplicate CommitOccurrence = (%v, %v), want (false, nil)", ins2, err)
	}

	// Capacity caps: active cap 1, daily cap 2, no double charge on same effect_key.
	ekA, _ := contract.EffectKey(contract.Key(contract.FixtureEvidenceDigest("r", 1)), "s1", 0, "s1", 1)
	ekB, _ := contract.EffectKey(contract.Key(contract.FixtureEvidenceDigest("r", 1)), "s2", 0, "s2", 1)
	_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ekA, RunKey: contract.Key(contract.FixtureEvidenceDigest("r", 1)), Namespace: "demo", StepID: "s1", MemberID: "s1", Attempt: 1, TargetID: "lint", NotBefore: t0, DeadlineAt: t0.Add(time.Hour)})
	_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ekB, RunKey: contract.Key(contract.FixtureEvidenceDigest("r", 1)), Namespace: "demo", StepID: "s2", MemberID: "s2", Attempt: 1, TargetID: "test", NotBefore: t0, DeadlineAt: t0.Add(time.Hour)})
	tightLimits := contract.LimitsSpec{Active: 1, DailyStarts: 2, RootStarts: 10, Depth: 16}
	epA, err := st.ClaimEffectForSend(ctx, ekA, "w1", 0, t0.Add(time.Minute), tightLimits, "root1", "2030-01-01", t0)
	if err != nil || epA != 1 {
		t.Fatalf("ClaimEffectForSend(A): (%d, %v)", epA, err)
	}
	if _, err := st.ClaimEffectForSend(ctx, ekB, "w1", 0, t0.Add(time.Minute), tightLimits, "root1", "2030-01-01", t0); !contract.IsReason(err, contract.ReasonCapacityExhausted) {
		t.Fatalf("expected ReasonCapacityExhausted for B while A holds cap=1, got %v", err)
	}
	// Settling A releases its active slot so B can claim!
	if err := st.CommitEffectOutcome(ctx, ekA, epA, contract.EffectAccepted, "", "ref-a", contract.FixtureEvidenceDigest("out", 1), true, t0); err != nil {
		t.Fatalf("CommitEffectOutcome(A): %v", err)
	}
	if _, err := st.ClaimEffectForSend(ctx, ekB, "w1", 0, t0.Add(time.Minute), tightLimits, "root1", "2030-01-01", t0); err != nil {
		t.Fatalf("ClaimEffectForSend(B) after A released slot: %v", err)
	}
	if daily, _ := st.CountDailyReservations(ctx, "demo", "2030-01-01"); daily != 2 {
		t.Fatalf("daily reservations = %d, want 2", daily)
	}

	// PrepareApplyIntent -> ListUnresolvedApplyIntents -> UpdateApplyIntent (C11).
	rk, _ := contract.RepairKey("demo", "release", 1, "assessment", contract.FixtureEvidenceDigest("fp", 1), contract.FixtureEvidenceDigest("b", 1), 0)
	ak, _ := contract.ApplyKey(rk, "assessment", contract.FixtureEvidenceDigest("pre", 1), 1)
	intent := contract.ApplyIntent{
		ApplyKey: ak, RepairKey: rk,
		Graph:                    contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1},
		ClaimID:                  "assessment",
		ExpectedPreimage:         contract.ClaimPinEntry{ID: "assessment", Revision: 1, EvidenceSHA256: string(contract.FixtureEvidenceDigest("assessment", 1)), ExpiryUTC: contract.FormatUTC(t0)},
		PredictedPostimageDigest: contract.FixtureEvidenceDigest("post", 2),
		WriteTime:                t0,
		ProposedExpiry:           t0.Add(time.Hour),
	}
	if ins, err := st.PrepareApplyIntent(ctx, intent, t0); err != nil || !ins {
		t.Fatalf("PrepareApplyIntent: (%v, %v)", ins, err)
	}
	unres, err := st.ListUnresolvedApplyIntents(ctx, "demo", "release")
	if err != nil || len(unres) != 1 || unres[0].ApplyKey != ak {
		t.Fatalf("ListUnresolvedApplyIntents: (%+v, %v)", unres, err)
	}
	if err := st.UpdateApplyIntent(ctx, ak, contract.ApplyOutcome{ApplyKey: ak, Status: contract.ApplyPostimageObserved, Reason: contract.ReasonPostimageObserved, NewRevision: 2}, t0); err != nil {
		t.Fatalf("UpdateApplyIntent: %v", err)
	}
	if unres2, _ := st.ListUnresolvedApplyIntents(ctx, "demo", "release"); len(unres2) != 0 {
		t.Fatalf("expected 0 unresolved intents after update, got %d", len(unres2))
	}
}

func TestSQLiteStoreReadOnlyAndInterruptedMigrationFailClosed(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// Interrupted migration: Eventum application_id with user_version=0 and partial table.
	brokenPath := filepath.Join(dir, "interrupted.db")
	rawDB, err := sql.Open("sqlite", brokenPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	_, _ = rawDB.Exec(`PRAGMA application_id = 1163285581; PRAGMA user_version = 0; CREATE TABLE partial(x INT);`)
	_ = rawDB.Close()
	if _, err := store.Open(ctx, brokenPath, store.Options{Clock: testClock{t: t0}}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("expected ReasonSchemaIncompatible on interrupted migration, got %v", err)
	}

	// Read-only store rejects writes cleanly.
	roPath := filepath.Join(dir, "ro.db")
	rw, err := store.Open(ctx, roPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open rw: %v", err)
	}
	_ = rw.Close()

	ro, err := store.Open(ctx, roPath, store.Options{Clock: testClock{t: t0}, ReadOnly: true})
	if err != nil {
		t.Fatalf("Open ro: %v", err)
	}
	defer ro.Close()
	if err := ro.SetRuntimeState(ctx, "paused", "true", t0); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied writing to read-only store, got %v", err)
	}

	// Unwritable directory path (disk/permission error) fails safely.
	unwritable := filepath.Join(dir, "no-write")
	_ = os.Mkdir(unwritable, 0o500)
	defer os.Chmod(unwritable, 0o700)
	if _, err := store.Open(ctx, filepath.Join(unwritable, "sub", "eventum.db"), store.Options{Clock: testClock{t: t0}}); err == nil {
		t.Fatal("expected error opening DB inside unwritable directory")
	}

	// Verify foreign keys, cursor regression protection, and exact int64 round-trip.
	fkPath := filepath.Join(dir, "fk.db")
	fkStore, err := store.Open(ctx, fkPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open fk.db: %v", err)
	}
	defer fkStore.Close()

	sub := contract.SubscriptionSpec{
		Namespace: "demo", SubscriptionID: "int-sub", Version: 1,
		DefinitionID: "audit", Source: "builds", Topic: "build.accepted",
		Match: map[string]any{"priority": int64(7)}, ActiveFromSeq: 1,
	}
	if err := fkStore.UpsertSubscription(ctx, sub, 5, t0); err != nil {
		t.Fatalf("UpsertSubscription: %v", err)
	}
	subs, err := fkStore.ListSubscriptions(ctx, "demo")
	if err != nil || len(subs) != 1 {
		t.Fatalf("ListSubscriptions: (%+v, %v)", subs, err)
	}
	if p, ok := subs[0].Match["priority"].(int64); !ok || p != 7 {
		t.Fatalf("subscription Match[priority] = %T(%v), want int64(7)", subs[0].Match["priority"], subs[0].Match["priority"])
	}
	// Cursor regression rejected.
	if err := fkStore.CommitFanOut(ctx, "demo", "int-sub", 1, 5, 4, nil, t0); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("expected ReasonVersionConflict on cursor regression, got %v", err)
	}
	// Foreign key enforced: delivery referencing non-existent journal event_seq=9999 fails.
	fakeEvKey, _ := contract.EventKey("demo", "builds", "ghost")
	fakeDelKey, _ := contract.DeliveryKey(fakeEvKey, "int-sub", 1)
	if err := fkStore.CommitFanOut(ctx, "demo", "int-sub", 1, 5, 6, []contract.DeliveryRecord{{
		DeliveryKey: fakeDelKey, Namespace: "demo", EventKey: fakeEvKey, EventSeq: 9999,
		SubscriptionID: "int-sub", Version: 1, Status: contract.DeliveryPending, DueAt: t0,
	}}, t0); err == nil {
		t.Fatal("expected foreign key violation when inserting delivery for non-existent journal seq")
	}
}

func TestGen2Hardening_TerminalImmutabilityOverloadDedupAndSubscriptions(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testClock{t: t0}
	dir := t.TempDir()
	polDig := contract.FixtureEvidenceDigest("policy", 1)

	t.Run("TerminalEffectImmutabilityAndLeaseEpochFencing", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "effects.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		rk := contract.Key(contract.FixtureEvidenceDigest("run", 1))
		ek1, _ := contract.EffectKey(rk, "lint", 0, "lint", 1)
		ek2, _ := contract.EffectKey(rk, "test", 0, "test", 1)
		_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ek1, RunKey: rk, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1, TargetID: "lint", NotBefore: t0, DeadlineAt: t0.Add(time.Hour)})
		_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ek2, RunKey: rk, Namespace: "demo", StepID: "test", MemberID: "test", Attempt: 1, TargetID: "test", NotBefore: t0, DeadlineAt: t0.Add(time.Hour)})

		ep1, err := st.ClaimEffectForSend(ctx, ek1, "w1", 0, t0.Add(time.Minute), contract.DefaultLimits(), "root1", "2030-01-01", t0)
		if err != nil || ep1 != 1 {
			t.Fatalf("ClaimEffectForSend(ek1): (%d, %v)", ep1, err)
		}
		// leaseEpoch=0 MUST NOT bypass active sending lease.
		if err := st.CommitEffectOutcome(ctx, ek1, 0, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, t0); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch when bypassing active lease with epoch=0, got %v", err)
		}
		// Cancel using matching epoch 1 -> immutable terminal 'cancelled', bumps epoch.
		if err := st.CommitEffectOutcome(ctx, ek1, ep1, contract.EffectCancelled, contract.ReasonCancelled, "", "", true, t0); err != nil {
			t.Fatalf("CommitEffectOutcome(cancelled): %v", err)
		}
		// Late in-flight dispatcher holding epoch 1 MUST NOT overwrite 'cancelled' back to 'submitted'.
		if err := st.CommitEffectSent(ctx, ek1, ep1, "lint:1", t0); !contract.IsReason(err, contract.ReasonLateAfterTerminal) {
			t.Fatalf("expected ReasonLateAfterTerminal on late CommitEffectSent, got %v", err)
		}
		// Late outcome (with epoch 1, epoch 2, or epoch 0) MUST NOT overwrite 'cancelled'.
		for _, ep := range []uint64{0, 1, 2} {
			if err := st.CommitEffectOutcome(ctx, ek1, ep, contract.EffectAccepted, "", "ref", contract.FixtureEvidenceDigest("o", 1), true, t0); !contract.IsReason(err, contract.ReasonLateAfterTerminal) {
				t.Fatalf("expected ReasonLateAfterTerminal on late CommitEffectOutcome(ep=%d), got %v", ep, err)
			}
		}
		got, _, _ := st.GetEffect(ctx, ek1)
		if got.Status != contract.EffectCancelled || got.Handle != "" {
			t.Fatalf("terminal cancelled effect was mutated: %+v", got)
		}

		// Unknown effect CAN be resolved with leaseEpoch=0 and releases active slot.
		ep2, _ := st.ClaimEffectForSend(ctx, ek2, "w1", 0, t0.Add(time.Minute), contract.DefaultLimits(), "root1", "2030-01-01", t0)
		if err := st.CommitEffectOutcome(ctx, ek2, ep2, contract.EffectUnknown, contract.ReasonDispatchUnknown, "", "", false, t0); err != nil {
			t.Fatalf("CommitEffectOutcome(unknown): %v", err)
		}
		if err := st.CommitEffectOutcome(ctx, ek2, 0, contract.EffectFailed, contract.ReasonOperatorResolution, "", "", true, t0); err != nil {
			t.Fatalf("operator resolution of unknown effect failed: %v", err)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 0 {
			t.Fatalf("expected 0 active slots after resolving unknown effect, got %d", active)
		}
	})

	t.Run("IdempotentRedeliverySucceedsAtOrAboveMaxJournalBytes", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "overload.db"), store.Options{Clock: clk, MaxJournalBytes: 300})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		ev1 := contract.Event{
			Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
			ID: "e1", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
			Data: map[string]any{"artifact_ref": "art-1"},
		}
		r1, dup1, err := st.AppendEvent(ctx, ev1, "op", polDig, contract.EventLineage{}, false, t0)
		if err != nil || dup1 || r1.Seq != 1 {
			t.Fatalf("AppendEvent(ev1): (%+v, dup=%v, err=%v)", r1, dup1, err)
		}
		// Internal event pushes journal bytes ABOVE MaxJournalBytes (300).
		evInt := ev1
		evInt.ID = "e-int"
		evInt.Type = contract.TopicEffectAccepted
		if _, _, err := st.AppendEvent(ctx, evInt, "eventum.authority", polDig, contract.EventLineage{}, true, t0); err != nil {
			t.Fatalf("AppendEvent(internal): %v", err)
		}
		// Identical redelivery of already-acknowledged ev1 MUST succeed with dup=true!
		r1Dup, dup2, err := st.AppendEvent(ctx, ev1, "op", polDig, contract.EventLineage{}, false, t0)
		if err != nil || !dup2 || r1Dup.Seq != 1 {
			t.Fatalf("redelivery of ev1 above MaxJournalBytes = (%+v, dup=%v, err=%v), want (seq=1, dup=true, nil)", r1Dup, dup2, err)
		}
		// Genuinely new external event MUST still be rejected with ReasonOverloaded.
		evNew := ev1
		evNew.ID = "e-new"
		if _, _, err := st.AppendEvent(ctx, evNew, "op", polDig, contract.EventLineage{}, false, t0); !contract.IsReason(err, contract.ReasonOverloaded) {
			t.Fatalf("expected ReasonOverloaded for new external event above cap, got %v", err)
		}
	})

	t.Run("UpsertSubscriptionImmutabilityAndListDecisionsExactInt64", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "subs_dec.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// Inverted range rejected.
		invSub := contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "s1", Version: 1,
			DefinitionID: "audit", Source: "builds", Topic: "build.accepted",
			ActiveFromSeq: 10, RetiredAtSeq: 5,
		}
		if err := st.UpsertSubscription(ctx, invSub, 10, t0); !contract.IsReason(err, contract.ReasonInvalidRegistry) {
			t.Fatalf("expected ReasonInvalidRegistry on inverted range, got %v", err)
		}

		validSub := contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "s1", Version: 1,
			DefinitionID: "audit", Source: "builds", Topic: "build.accepted",
			Match: map[string]any{"prio": int64(3)}, ActiveFromSeq: 1,
		}
		if err := st.UpsertSubscription(ctx, validSub, 0, t0); err != nil {
			t.Fatalf("UpsertSubscription(v1): %v", err)
		}
		// Updating only RetiredAtSeq / Disabled succeeds.
		retireSub := validSub
		retireSub.RetiredAtSeq = 20
		retireSub.Disabled = true
		if err := st.UpsertSubscription(ctx, retireSub, 0, t0); err != nil {
			t.Fatalf("UpsertSubscription(retire v1): %v", err)
		}
		// Mutating immutable topic/source/definition_id/match/active_from_seq fails with ReasonAliasChanged.
		mutSub := retireSub
		mutSub.Topic = "other.topic"
		if err := st.UpsertSubscription(ctx, mutSub, 0, t0); !contract.IsReason(err, contract.ReasonAliasChanged) {
			t.Fatalf("expected ReasonAliasChanged mutating immutable subscription topic, got %v", err)
		}

		// ListDecisions preserves exact int64 in NextState.Inputs, Commands[].Inputs, and DerivedEvents[].Data.
		rk := contract.Key(contract.FixtureEvidenceDigest("run-dec", 1))
		ek, _ := contract.EffectKey(rk, "lint", 0, "lint", 1)
		dec := contract.Decision{
			RunKey: rk, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
			PolicyDigest: polDig, CompilerVersion: contract.CompilerVersionV1,
			InputDigest: polDig, StateDigest: polDig, IntentsDigest: polDig,
			NextState: contract.WorkflowState{
				RunKey: rk, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowSucceeded, TriggerKey: rk,
				CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
				Inputs:  map[string]any{"n": int64(42)},
				Members: map[string]contract.MemberState{},
			},
			Commands: []contract.EffectCommand{{
				EffectKey: ek, RunKey: rk, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1,
				Target: contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
				Inputs: map[string]any{"retries": int64(2)}, NotBefore: t0, DeadlineAt: t0.Add(time.Hour),
			}},
			DerivedEvents: []contract.Event{{
				Schema: contract.SchemaEventV1, Namespace: "demo", Source: "eventum",
				ID: "wf-done-1", Type: contract.TopicWorkflowSucceeded, OccurredAt: contract.FormatUTC(t0),
				Data: map[string]any{"steps": int64(3)},
			}},
		}
		if _, err := st.Commit(ctx, 0, dec); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		decs, err := st.ListDecisions(ctx, rk)
		if err != nil || len(decs) != 1 {
			t.Fatalf("ListDecisions: (%+v, %v)", decs, err)
		}
		if v, ok := decs[0].NextState.Inputs["n"].(int64); !ok || v != 42 {
			t.Fatalf("NextState.Inputs[n] = %T(%v), want int64(42)", decs[0].NextState.Inputs["n"], decs[0].NextState.Inputs["n"])
		}
		if v, ok := decs[0].Commands[0].Inputs["retries"].(int64); !ok || v != 2 {
			t.Fatalf("Commands[0].Inputs[retries] = %T(%v), want int64(2)", decs[0].Commands[0].Inputs["retries"], decs[0].Commands[0].Inputs["retries"])
		}
		if v, ok := decs[0].DerivedEvents[0].Data["steps"].(int64); !ok || v != 3 {
			t.Fatalf("DerivedEvents[0].Data[steps] = %T(%v), want int64(3)", decs[0].DerivedEvents[0].Data["steps"], decs[0].DerivedEvents[0].Data["steps"])
		}

		// Terminal workflow status is immutable on Commit.
		badMut := dec
		badMut.FromVersion = 1
		badMut.ToVersion = 2
		badMut.NextState.StateVersion = 2
		badMut.NextState.Status = contract.WorkflowFailed
		badMut.DerivedEvents = nil
		if _, err := st.Commit(ctx, 1, badMut); !contract.IsReason(err, contract.ReasonLateAfterTerminal) {
			t.Fatalf("expected ReasonLateAfterTerminal mutating terminal workflow status, got %v", err)
		}
	})
}

type noopCrashHook struct{}

func (noopCrashHook) OnFaultPoint(context.Context, contract.FaultPoint) error { return nil }

func TestGen3Hardening_TimestampsDerivedEventsRaceTimerAndLeaseGuards(t *testing.T) {
	ctx := context.Background()
	tWhole := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	tHalf := tWhole.Add(500 * time.Millisecond)
	clk := testClock{t: tWhole}
	dir := t.TempDir()
	polDig := contract.FixtureEvidenceDigest("policy", 1)

	t.Run("SubSecondVsWholeSecondTimestampOrdering", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "subsec.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// 1. Timers: whole-second (09:00:00Z) vs sub-second (09:00:00.5Z).
		tkWhole, _ := contract.TimerKey("demo", contract.TimerWorkflowEnd, "run-whole", 1)
		tkHalf, _ := contract.TimerKey("demo", contract.TimerWorkflowEnd, "run-half", 1)
		if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tkHalf, Namespace: "demo", Kind: contract.TimerWorkflowEnd, OwnerKey: "run-half", Generation: 1, DueAt: tHalf}); err != nil {
			t.Fatalf("ArmTimer(half): %v", err)
		}
		if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tkWhole, Namespace: "demo", Kind: contract.TimerWorkflowEnd, OwnerKey: "run-whole", Generation: 1, DueAt: tWhole}); err != nil {
			t.Fatalf("ArmTimer(whole): %v", err)
		}
		// At 09:00:00Z, ONLY tkWhole is due (tkHalf must NOT fire 500ms early).
		dueAtWhole, err := st.ListDueTimers(ctx, tWhole, 10)
		if err != nil || len(dueAtWhole) != 1 || dueAtWhole[0].TimerKey != tkWhole {
			t.Fatalf("ListDueTimers(tWhole) = (%+v, %v), want [tkWhole]", dueAtWhole, err)
		}
		// At 09:00:00.5Z, BOTH tkWhole and tkHalf are due in chronological order [tkWhole, tkHalf].
		dueAtHalf, err := st.ListDueTimers(ctx, tHalf, 10)
		if err != nil || len(dueAtHalf) != 2 || dueAtHalf[0].TimerKey != tkWhole || dueAtHalf[1].TimerKey != tkHalf {
			t.Fatalf("ListDueTimers(tHalf) = (%+v, %v), want [tkWhole, tkHalf]", dueAtHalf, err)
		}

		// 2. Pending deliveries: whole-second vs sub-second boundary.
		ev1 := contract.Event{Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds", ID: "d1", Type: "build.accepted", OccurredAt: contract.FormatUTC(tWhole)}
		ev2 := contract.Event{Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds", ID: "d2", Type: "build.accepted", OccurredAt: contract.FormatUTC(tHalf)}
		r1, _, err := st.AppendEvent(ctx, ev1, "op", polDig, contract.EventLineage{}, false, tWhole)
		if err != nil {
			t.Fatalf("AppendEvent(d1): %v", err)
		}
		r2, _, err := st.AppendEvent(ctx, ev2, "op", polDig, contract.EventLineage{}, false, tHalf)
		if err != nil {
			t.Fatalf("AppendEvent(d2): %v", err)
		}
		sub := contract.SubscriptionSpec{Namespace: "demo", SubscriptionID: "s1", Version: 1, DefinitionID: "audit", Source: "builds", Topic: "build.accepted", ActiveFromSeq: 1}
		if err := st.UpsertSubscription(ctx, sub, 0, tWhole); err != nil {
			t.Fatalf("UpsertSubscription: %v", err)
		}
		dkWhole, _ := contract.DeliveryKey(r1.EventKey, "s1", 1)
		dkHalf, _ := contract.DeliveryKey(r2.EventKey, "s1", 1)
		if err := st.CommitFanOut(ctx, "demo", "s1", 1, 0, 2, []contract.DeliveryRecord{
			{DeliveryKey: dkHalf, Namespace: "demo", EventKey: r2.EventKey, EventSeq: r2.Seq, SubscriptionID: "s1", Version: 1, Status: contract.DeliveryPending, DueAt: tHalf},
			{DeliveryKey: dkWhole, Namespace: "demo", EventKey: r1.EventKey, EventSeq: r1.Seq, SubscriptionID: "s1", Version: 1, Status: contract.DeliveryPending, DueAt: tWhole},
		}, tWhole); err != nil {
			t.Fatalf("CommitFanOut: %v", err)
		}
		delAtWhole, err := st.ListPendingDeliveries(ctx, tWhole, 10)
		if err != nil || len(delAtWhole) != 1 || delAtWhole[0].DeliveryKey != dkWhole {
			t.Fatalf("ListPendingDeliveries(tWhole) = (%+v, %v), want [dkWhole]", delAtWhole, err)
		}
		delAtHalf, err := st.ListPendingDeliveries(ctx, tHalf, 10)
		if err != nil || len(delAtHalf) != 2 || delAtHalf[0].DeliveryKey != dkWhole || delAtHalf[1].DeliveryKey != dkHalf {
			t.Fatalf("ListPendingDeliveries(tHalf) = (%+v, %v), want [dkWhole, dkHalf]", delAtHalf, err)
		}

		// 3. Effects: whole-second vs sub-second NotBefore boundary.
		rk := contract.Key(contract.FixtureEvidenceDigest("run-subsec", 1))
		ekWhole, _ := contract.EffectKey(rk, "s1", 0, "s1", 1)
		ekHalf, _ := contract.EffectKey(rk, "s2", 0, "s2", 1)
		_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ekHalf, RunKey: rk, Namespace: "demo", StepID: "s2", MemberID: "s2", Attempt: 1, TargetID: "lint", NotBefore: tHalf, DeadlineAt: tWhole.Add(time.Hour)})
		_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ekWhole, RunKey: rk, Namespace: "demo", StepID: "s1", MemberID: "s1", Attempt: 1, TargetID: "lint", NotBefore: tWhole, DeadlineAt: tWhole.Add(time.Hour)})
		effAtWhole, err := st.ListEffectsByStatus(ctx, contract.EffectPending, tWhole, 10)
		if err != nil || len(effAtWhole) != 1 || effAtWhole[0].EffectKey != ekWhole {
			t.Fatalf("ListEffectsByStatus(tWhole) = (%+v, %v), want [ekWhole]", effAtWhole, err)
		}
		effAtHalf, err := st.ListEffectsByStatus(ctx, contract.EffectPending, tHalf, 10)
		if err != nil || len(effAtHalf) != 2 || effAtHalf[0].EffectKey != ekWhole || effAtHalf[1].EffectKey != ekHalf {
			t.Fatalf("ListEffectsByStatus(tHalf) = (%+v, %v), want [ekWhole, ekHalf]", effAtHalf, err)
		}
	})

	t.Run("CommitDerivedEventJournalSeqAndConflict", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "derived.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// Seed journal seq=1 with a derived event.
		sharedEv := contract.Event{
			Schema: contract.SchemaEventV1, Namespace: "demo", Source: "eventum.authority",
			ID: "shared-1", Type: contract.TopicWorkflowSucceeded, OccurredAt: contract.FormatUTC(tWhole),
			Data: map[string]any{"ok": true},
		}
		rec1, _, err := st.AppendEvent(ctx, sharedEv, "eventum.authority", polDig, contract.EventLineage{}, true, tWhole)
		if err != nil || rec1.Seq != 1 {
			t.Fatalf("AppendEvent(shared): (%+v, %v)", rec1, err)
		}

		// Commit 3 decisions so decisions.seq reaches 3 while journal.seq stays 1.
		makeDec := func(runNum uint64, devs []contract.Event) contract.Decision {
			rk := contract.Key(contract.FixtureEvidenceDigest("run-d", runNum))
			return contract.Decision{
				RunKey: rk, FromVersion: 0, ToVersion: 1, EvaluatedAt: tWhole,
				PolicyDigest: polDig, CompilerVersion: contract.CompilerVersionV1,
				InputDigest: polDig, StateDigest: polDig, IntentsDigest: polDig,
				NextState: contract.WorkflowState{
					RunKey: rk, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
					StateVersion: 1, Status: contract.WorkflowReady, TriggerKey: rk,
					CreatedAt: tWhole, UpdatedAt: tWhole, DeadlineAt: tWhole.Add(time.Hour),
					Members: map[string]contract.MemberState{},
				},
				DerivedEvents: devs,
			}
		}
		if _, err := st.Commit(ctx, 0, makeDec(1, nil)); err != nil {
			t.Fatalf("Commit #1: %v", err)
		}
		if _, err := st.Commit(ctx, 0, makeDec(2, nil)); err != nil {
			t.Fatalf("Commit #2: %v", err)
		}
		// Decision #3 (decisions.seq=3) re-emits identical sharedEv -> JournalSeq MUST be 1, NOT 3!
		cr3, err := st.Commit(ctx, 0, makeDec(3, []contract.Event{sharedEv}))
		if err != nil {
			t.Fatalf("Commit #3 (duplicate derived event): %v", err)
		}
		if cr3.JournalSeq != 1 {
			t.Fatalf("CommitReceipt.JournalSeq = %d, want 1 (true journal seq, not decisions.seq)", cr3.JournalSeq)
		}

		// Decision #4 re-emits sharedEv with DIFFERENT content -> MUST fail with ReasonEventConflict and roll back!
		conflictEv := sharedEv
		conflictEv.Data = map[string]any{"ok": false}
		dec4 := makeDec(4, []contract.Event{conflictEv})
		if _, err := st.Commit(ctx, 0, dec4); !contract.IsReason(err, contract.ReasonEventConflict) {
			t.Fatalf("expected ReasonEventConflict on conflicting derived event, got %v", err)
		}
		if _, ok, _ := st.GetInstance(ctx, dec4.RunKey); ok {
			t.Fatal("instance persisted despite derived event content conflict")
		}
	})

	t.Run("ConcurrentSetCrashHookNoDataRace", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "race.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; i < 100; i++ {
				if i%2 == 0 {
					st.SetCrashHook(noopCrashHook{})
				} else {
					st.SetCrashHook(nil)
				}
			}
		}()
		for i := 0; i < 30; i++ {
			ev := contract.Event{
				Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
				ID:   "race-" + string(rune('a'+(i%26))) + "-" + string(rune('0'+(i/26))),
				Type: "build.accepted", OccurredAt: contract.FormatUTC(tWhole),
			}
			if _, _, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, tWhole); err != nil {
				t.Fatalf("AppendEvent(%d): %v", i, err)
			}
		}
		<-done
	})

	t.Run("ObsoleteTimerGenStrictTimerOpReclaimGuardsAndRestorePaused", func(t *testing.T) {
		st, err := store.Open(ctx, filepath.Join(dir, "guards.db"), store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// Arm gen 2 first; attempting to arm obsolete gen 1 afterwards MUST be ignored.
		tk2, _ := contract.TimerKey("demo", contract.TimerClaimExpiry, "release:build", 2)
		tk1, _ := contract.TimerKey("demo", contract.TimerClaimExpiry, "release:build", 1)
		if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tk2, Namespace: "demo", Kind: contract.TimerClaimExpiry, OwnerKey: "release:build", Generation: 2, DueAt: tWhole.Add(time.Minute)}); err != nil {
			t.Fatalf("ArmTimer(gen2): %v", err)
		}
		if err := st.ArmTimer(ctx, contract.TimerRecord{TimerKey: tk1, Namespace: "demo", Kind: contract.TimerClaimExpiry, OwnerKey: "release:build", Generation: 1, DueAt: tWhole}); err != nil {
			t.Fatalf("ArmTimer(obsolete gen1): %v", err)
		}
		if due, err := st.ListDueTimers(ctx, tWhole, 10); err != nil || len(due) != 0 {
			t.Fatalf("obsolete gen1 timer was armed and became due: (%+v, %v)", due, err)
		}

		// Unknown TimerCommand.Op in Commit MUST fail closed.
		rkBad := contract.Key(contract.FixtureEvidenceDigest("run-bad-op", 1))
		decBadOp := contract.Decision{
			RunKey: rkBad, FromVersion: 0, ToVersion: 1, EvaluatedAt: tWhole,
			PolicyDigest: polDig, CompilerVersion: contract.CompilerVersionV1,
			InputDigest: polDig, StateDigest: polDig, IntentsDigest: polDig,
			NextState: contract.WorkflowState{
				RunKey: rkBad, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowReady, TriggerKey: rkBad,
				CreatedAt: tWhole, UpdatedAt: tWhole, DeadlineAt: tWhole.Add(time.Hour),
				Members: map[string]contract.MemberState{},
			},
			Timers: []contract.TimerCommand{{
				Op: "bogus", TimerKey: tk1, Namespace: "demo", Kind: contract.TimerWorkflowEnd, OwnerKey: "o", Generation: 1, DueAt: tWhole,
			}},
		}
		if _, err := st.Commit(ctx, 0, decBadOp); !contract.IsReason(err, contract.ReasonInvalidTransition) {
			t.Fatalf("expected ReasonInvalidTransition on unknown timer op, got %v", err)
		}

		// ReclaimEffectLease rejects pending (unleased) and terminal effects.
		ek, _ := contract.EffectKey(rkBad, "lint", 0, "lint", 1)
		_, _ = st.EnqueueEffect(ctx, contract.EffectRecord{EffectKey: ek, RunKey: rkBad, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1, TargetID: "lint", NotBefore: tWhole, DeadlineAt: tWhole.Add(time.Hour)})
		if _, err := st.ReclaimEffectLease(ctx, ek, 0, "w2", tWhole.Add(time.Minute), tWhole); !contract.IsReason(err, contract.ReasonInvalidTransition) {
			t.Fatalf("expected ReasonInvalidTransition reclaiming pending effect, got %v", err)
		}
		ep1, err := st.ClaimEffectForSend(ctx, ek, "w1", 0, tWhole.Add(time.Minute), contract.DefaultLimits(), "r1", "2030-01-01", tWhole)
		if err != nil || ep1 != 1 {
			t.Fatalf("ClaimEffectForSend: (%d, %v)", ep1, err)
		}
		if err := st.CommitEffectOutcome(ctx, ek, ep1, contract.EffectAccepted, "", "ref", polDig, true, tWhole); err != nil {
			t.Fatalf("CommitEffectOutcome(accepted): %v", err)
		}
		if _, err := st.ReclaimEffectLease(ctx, ek, ep1+1, "w2", tWhole.Add(2*time.Minute), tWhole); !contract.IsReason(err, contract.ReasonLateAfterTerminal) {
			t.Fatalf("expected ReasonLateAfterTerminal reclaiming terminal effect, got %v", err)
		}

		// RestorePaused rejects ReadOnly=true upfront without leaving destPath behind.
		bakPath := filepath.Join(dir, "guards.bak")
		manifest, err := st.Backup(ctx, bakPath)
		if err != nil {
			t.Fatalf("Backup: %v", err)
		}
		roDest := filepath.Join(dir, "ro-restore.db")
		if _, err := store.RestorePaused(ctx, bakPath, roDest, manifest.DatabaseSHA256, store.Options{Clock: clk, ReadOnly: true}); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid for RestorePaused(ReadOnly=true), got %v", err)
		}
		if _, err := os.Stat(roDest); !os.IsNotExist(err) {
			t.Fatalf("RestorePaused(ReadOnly=true) left destPath behind: err=%v", err)
		}
	})
}

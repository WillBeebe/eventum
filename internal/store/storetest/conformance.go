// Package storetest publishes reusable on-disk conformance tests for Eventum's
// SQLite persistence layer (C01, C02, C06, C07, C14, C15). Keeping testing
// helpers in a dedicated subpackage avoids importing package testing into
// production binaries.
package storetest

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	_ "modernc.org/sqlite"
)

// OpenFunc constructs a *store.SQLiteStore at dbPath using opts.
type OpenFunc func(ctx context.Context, dbPath string, opts store.Options) (*store.SQLiteStore, error)

type staticClock struct{ t time.Time }

func (c staticClock) Now() time.Time { return c.t }

type oneShotFault struct {
	target contract.FaultPoint
	armed  bool
}

var errCrash = errors.New("storetest: injected crash")

func (f *oneShotFault) OnFaultPoint(_ context.Context, point contract.FaultPoint) error {
	if f.armed && point == f.target {
		f.armed = false
		return errCrash
	}
	return nil
}

// RunConformanceSuite executes reusable C01/C02/C07/C15 store invariants
// against real on-disk SQLite databases in fresh temporary directories.
func RunConformanceSuite(t *testing.T, open OpenFunc) {
	t.Helper()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := staticClock{t: t0}

	t.Run("C01_IdempotencyConflictAndNamespaceIsolation", func(t *testing.T) {
		ctx := context.Background()
		dbPath := filepath.Join(t.TempDir(), "eventum.db")
		st, err := open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		info, err := st.SchemaInfo(ctx)
		if err != nil {
			t.Fatalf("SchemaInfo: %v", err)
		}
		if info.ApplicationID != store.ApplicationID || info.SchemaVersion != store.CurrentSchemaVersion || info.JournalMode != "wal" {
			t.Fatalf("unexpected SchemaInfo: %+v", info)
		}

		ev := contract.Event{
			Schema:      contract.SchemaEventV1,
			Namespace:   "demo",
			Source:      "builds",
			ID:          "b42",
			Type:        "build.accepted",
			Subject:     "b42",
			OccurredAt:  contract.FormatUTC(t0),
			Correlation: "b42",
			Data:        map[string]any{"artifact_ref": "art-42"},
		}
		polDig := contract.FixtureEvidenceDigest("policy", 1)

		rec1, dup1, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, t0)
		if err != nil || dup1 || rec1.Seq != 1 {
			t.Fatalf("first AppendEvent = (%+v, dup=%v, err=%v)", rec1, dup1, err)
		}

		// 100 identical redeliveries return seq=1 with duplicate=true.
		for i := 0; i < 100; i++ {
			r, dup, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, t0)
			if err != nil || !dup || r.Seq != 1 || r.EventKey != rec1.EventKey {
				t.Fatalf("redelivery %d = (%+v, dup=%v, err=%v)", i, r, dup, err)
			}
		}

		// Conflicting content under same (namespace, source, id) fails and audits.
		conflictEv := ev
		conflictEv.Data = map[string]any{"artifact_ref": "art-evil"}
		if _, _, err := st.AppendEvent(ctx, conflictEv, "op", polDig, contract.EventLineage{}, false, t0); !contract.IsReason(err, contract.ReasonEventConflict) {
			t.Fatalf("expected ReasonEventConflict, got %v", err)
		}
		audits, err := st.ListAudit(ctx, "demo", 0, 10)
		if err != nil || len(audits) != 1 || audits[0].Reason != contract.ReasonEventConflict {
			t.Fatalf("expected 1 conflict audit row, got (%+v, %v)", audits, err)
		}

		// Distinct namespace never collides.
		otherEv := ev
		otherEv.Namespace = "other"
		rec2, dup2, err := st.AppendEvent(ctx, otherEv, "op", polDig, contract.EventLineage{}, false, t0)
		if err != nil || dup2 || rec2.Seq != 2 {
			t.Fatalf("other namespace AppendEvent = (%+v, dup=%v, err=%v)", rec2, dup2, err)
		}
	})

	t.Run("C02_ReopenOnDiskAroundCommits", func(t *testing.T) {
		ctx := context.Background()
		dbPath := filepath.Join(t.TempDir(), "crash.db")
		polDig := contract.FixtureEvidenceDigest("policy", 1)
		ev := contract.Event{
			Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
			ID: "b42", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
			Data: map[string]any{"artifact_ref": "art-42"},
		}

		// 1. Crash BEFORE append -> reopen sees empty journal.
		f1 := &oneShotFault{target: contract.FaultBeforeAppend, armed: true}
		st, err := open(ctx, dbPath, store.Options{Clock: clk, CrashHook: f1})
		if err != nil {
			t.Fatalf("Open #1: %v", err)
		}
		if _, _, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, t0); !errors.Is(err, errCrash) {
			t.Fatalf("expected injected FaultBeforeAppend, got %v", err)
		}
		_ = st.Close()

		st, err = open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Reopen #1: %v", err)
		}
		if seq, _ := st.LatestSeq(ctx); seq != 0 {
			t.Fatalf("expected LatestSeq=0 after before-append crash, got %d", seq)
		}

		// 2. Crash AFTER append -> reopen sees committed seq=1, retry is duplicate.
		f2 := &oneShotFault{target: contract.FaultAfterAppend, armed: true}
		st.SetCrashHook(f2)
		if _, _, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, t0); !errors.Is(err, errCrash) {
			t.Fatalf("expected injected FaultAfterAppend, got %v", err)
		}
		_ = st.Close()

		st, err = open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Reopen #2: %v", err)
		}
		rec, dup, err := st.AppendEvent(ctx, ev, "op", polDig, contract.EventLineage{}, false, t0)
		if err != nil || !dup || rec.Seq != 1 {
			t.Fatalf("post-crash idempotent append = (%+v, dup=%v, err=%v)", rec, dup, err)
		}

		// 3. Crash BEFORE & AFTER cursor commit in CommitFanOut.
		sub := contract.SubscriptionSpec{
			Namespace: "demo", SubscriptionID: "audit", Version: 1,
			DefinitionID: "audit", Source: "builds", Topic: "build.accepted", ActiveFromSeq: 1,
		}
		if err := st.UpsertSubscription(ctx, sub, 0, t0); err != nil {
			t.Fatalf("UpsertSubscription: %v", err)
		}
		delKey, _ := contract.DeliveryKey(rec.EventKey, "audit", 1)
		del := contract.DeliveryRecord{
			DeliveryKey: delKey, Namespace: "demo", EventKey: rec.EventKey, EventSeq: rec.Seq,
			SubscriptionID: "audit", Version: 1, Status: contract.DeliveryPending, DueAt: t0,
		}
		f3 := &oneShotFault{target: contract.FaultBeforeCursorCommit, armed: true}
		st.SetCrashHook(f3)
		if err := st.CommitFanOut(ctx, "demo", "audit", 1, 0, 1, []contract.DeliveryRecord{del}, t0); !errors.Is(err, errCrash) {
			t.Fatalf("expected FaultBeforeCursorCommit, got %v", err)
		}
		_ = st.Close()

		st, _ = open(ctx, dbPath, store.Options{Clock: clk})
		if cur, _ := st.GetCursor(ctx, "demo", "audit", 1); cur != 0 {
			t.Fatalf("cursor advanced despite rollback: got %d want 0", cur)
		}
		if pend, _ := st.ListPendingDeliveries(ctx, t0, 10); len(pend) != 0 {
			t.Fatalf("deliveries persisted despite rollback: %+v", pend)
		}

		f4 := &oneShotFault{target: contract.FaultAfterCursorCommit, armed: true}
		st.SetCrashHook(f4)
		if err := st.CommitFanOut(ctx, "demo", "audit", 1, 0, 1, []contract.DeliveryRecord{del}, t0); !errors.Is(err, errCrash) {
			t.Fatalf("expected FaultAfterCursorCommit, got %v", err)
		}
		_ = st.Close()

		st, _ = open(ctx, dbPath, store.Options{Clock: clk})
		if cur, _ := st.GetCursor(ctx, "demo", "audit", 1); cur != 1 {
			t.Fatalf("cursor lost after commit: got %d want 1", cur)
		}
		if pend, _ := st.ListPendingDeliveries(ctx, t0, 10); len(pend) != 1 || pend[0].DeliveryKey != delKey {
			t.Fatalf("expected 1 persisted delivery after commit, got %+v", pend)
		}

		// 4. Crash BEFORE & AFTER reducer Commit + stale expected Version check.
		runKey, _ := contract.RunKey("demo", "audit", 1, delKey)
		effKey, _ := contract.EffectKey(runKey, "lint", 0, "lint", 1)
		dec := contract.Decision{
			RunKey:          runKey,
			FromVersion:     0,
			ToVersion:       1,
			EvaluatedAt:     t0,
			PolicyDigest:    polDig,
			CompilerVersion: contract.CompilerVersionV1,
			InputDigest:     polDig,
			StateDigest:     polDig,
			IntentsDigest:   polDig,
			NextState: contract.WorkflowState{
				RunKey: runKey, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowReady, TriggerKey: delKey, TriggerSeq: 1,
				CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
				Members: map[string]contract.MemberState{
					"lint": {StepID: "lint", MemberID: "lint", TargetID: "lint", RequiredLevel: contract.VerifyAccepted, Attempt: 1, MaxAttempts: 1, EffectKey: effKey, Status: contract.EffectPending, UpdatedAt: t0},
				},
			},
			Commands: []contract.EffectCommand{
				{EffectKey: effKey, RunKey: runKey, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1, Target: contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted}, NotBefore: t0, DeadlineAt: t0.Add(time.Hour)},
			},
		}

		f5 := &oneShotFault{target: contract.FaultBeforeReducerCommit, armed: true}
		st.SetCrashHook(f5)
		if _, err := st.Commit(ctx, 0, dec); !errors.Is(err, errCrash) {
			t.Fatalf("expected FaultBeforeReducerCommit, got %v", err)
		}
		_ = st.Close()

		st, _ = open(ctx, dbPath, store.Options{Clock: clk})
		if _, ok, _ := st.GetInstance(ctx, runKey); ok {
			t.Fatal("instance persisted despite FaultBeforeReducerCommit")
		}
		if _, ok, _ := st.GetEffect(ctx, effKey); ok {
			t.Fatal("effect enqueued despite FaultBeforeReducerCommit")
		}

		if _, err := st.Commit(ctx, 0, dec); err != nil {
			t.Fatalf("Commit(expected=0): %v", err)
		}
		// Stale expected version MUST fail cleanly.
		if _, err := st.Commit(ctx, 0, dec); !contract.IsReason(err, contract.ReasonVersionConflict) {
			t.Fatalf("expected ReasonVersionConflict on stale expected version, got %v", err)
		}
		_ = st.Close()

		// Reopen verifies durable instance, decision log, and outbox effect.
		st, _ = open(ctx, dbPath, store.Options{Clock: clk})
		defer st.Close()
		if inst, ok, err := st.GetInstance(ctx, runKey); err != nil || !ok || inst.StateVersion != 1 {
			t.Fatalf("reopened instance = (%+v, ok=%v, err=%v)", inst, ok, err)
		}
		if eff, ok, err := st.GetEffect(ctx, effKey); err != nil || !ok || eff.Status != contract.EffectPending {
			t.Fatalf("reopened effect = (%+v, ok=%v, err=%v)", eff, ok, err)
		}
	})

	t.Run("C07_StaleLeaseEpochAndUnknownSlotRetention", func(t *testing.T) {
		ctx := context.Background()
		dbPath := filepath.Join(t.TempDir(), "leases.db")
		st, err := open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		evKey, _ := contract.EventKey("demo", "builds", "b1")
		delKey, _ := contract.DeliveryKey(evKey, "audit", 1)
		runKey, _ := contract.RunKey("demo", "audit", 1, delKey)
		effKey, _ := contract.EffectKey(runKey, "lint", 0, "lint", 1)
		if _, err := st.EnqueueEffect(ctx, contract.EffectRecord{
			EffectKey: effKey, RunKey: runKey, Namespace: "demo", StepID: "lint", MemberID: "lint",
			Attempt: 1, TargetID: "lint", NotBefore: t0, DeadlineAt: t0.Add(time.Hour), CreatedAt: t0,
		}); err != nil {
			t.Fatalf("EnqueueEffect: %v", err)
		}

		limits := contract.DefaultLimits()
		ep1, err := st.ClaimEffectForSend(ctx, effKey, "owner-1", 0, t0.Add(time.Minute), limits, "root-1", "2030-01-01", t0)
		if err != nil || ep1 != 1 {
			t.Fatalf("ClaimEffectForSend = (%d, %v), want (1, nil)", ep1, err)
		}
		// Reclaim advances epoch to 2; old epoch 1 is fenced out.
		ep2, err := st.ReclaimEffectLease(ctx, effKey, 1, "owner-2", t0.Add(2*time.Minute), t0.Add(time.Minute))
		if err != nil || ep2 != 2 {
			t.Fatalf("ReclaimEffectLease = (%d, %v), want (2, nil)", ep2, err)
		}
		if err := st.CommitEffectSent(ctx, effKey, 1, "lint:1", t0); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch for old owner, got %v", err)
		}
		// Unknown outcome CANNOT release active slot.
		if err := st.CommitEffectOutcome(ctx, effKey, ep2, contract.EffectUnknown, contract.ReasonDispatchUnknown, "", "", true, t0); !contract.IsReason(err, contract.ReasonDispatchUnknown) {
			t.Fatalf("expected rejection when releasing slot on unknown effect, got %v", err)
		}
		if err := st.CommitEffectOutcome(ctx, effKey, ep2, contract.EffectUnknown, contract.ReasonDispatchUnknown, "", "", false, t0); err != nil {
			t.Fatalf("CommitEffectOutcome(unknown): %v", err)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 1 {
			t.Fatalf("unknown effect dropped active slot: got %d want 1", active)
		}
	})

	t.Run("C15_BackupRestorePausedAndIncompatibleSchemas", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "live.db")
		st, err := open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		ev := contract.Event{
			Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
			ID: "b1", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
		}
		if _, _, err := st.AppendEvent(ctx, ev, "op", contract.FixtureEvidenceDigest("p", 1), contract.EventLineage{}, false, t0); err != nil {
			t.Fatalf("AppendEvent: %v", err)
		}
		backupPath := filepath.Join(dir, "backup.db")
		manifest, err := st.Backup(ctx, backupPath)
		if err != nil {
			t.Fatalf("Backup: %v", err)
		}
		if manifest.JournalWatermark != 1 || !manifest.PausedOnRestore || manifest.DatabaseSHA256 == "" {
			t.Fatalf("unexpected BackupManifest: %+v", manifest)
		}
		_ = st.Close()

		// Tampered checksum rejected on restore.
		restoredPath := filepath.Join(dir, "restored.db")
		if _, err := store.RestorePaused(ctx, backupPath, restoredPath, contract.FixtureEvidenceDigest("bad", 1), store.Options{Clock: clk}); !contract.IsReason(err, contract.ReasonCorruptState) {
			t.Fatalf("expected checksum mismatch on RestorePaused, got %v", err)
		}

		// Valid restore opens paused with journal preserved.
		restored, err := store.RestorePaused(ctx, backupPath, restoredPath, manifest.DatabaseSHA256, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("RestorePaused: %v", err)
		}
		paused, ok, _ := restored.GetRuntimeState(ctx, "paused")
		if !ok || paused != "true" {
			t.Fatalf("expected restored store paused=true, got (%q, ok=%v)", paused, ok)
		}
		if seq, _ := restored.LatestSeq(ctx); seq != 1 {
			t.Fatalf("expected restored LatestSeq=1, got %d", seq)
		}
		_ = restored.Close()

		// Newer schema version MUST fail closed.
		futurePath := filepath.Join(dir, "future.db")
		rawDB, err := sql.Open("sqlite", futurePath)
		if err != nil {
			t.Fatalf("open raw future db: %v", err)
		}
		_, _ = rawDB.Exec(`PRAGMA application_id = 1163285581`)
		_, _ = rawDB.Exec(`PRAGMA user_version = 99`)
		_ = rawDB.Close()
		if _, err := open(ctx, futurePath, store.Options{Clock: clk}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
			t.Fatalf("expected ReasonSchemaIncompatible on future schema v99, got %v", err)
		}

		// Foreign SQLite application_id MUST fail closed.
		foreignPath := filepath.Join(dir, "foreign.db")
		fDB, _ := sql.Open("sqlite", foreignPath)
		_, _ = fDB.Exec(`PRAGMA application_id = 305419896; CREATE TABLE other(id INT);`)
		_ = fDB.Close()
		if _, err := open(ctx, foreignPath, store.Options{Clock: clk}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
			t.Fatalf("expected ReasonSchemaIncompatible on foreign app_id, got %v", err)
		}

		// Corrupt non-SQLite file MUST fail closed.
		corruptPath := filepath.Join(dir, "corrupt.db")
		_ = os.WriteFile(corruptPath, []byte("not a sqlite file at all!!!"), 0o600)
		if _, err := open(ctx, corruptPath, store.Options{Clock: clk}); err == nil {
			t.Fatal("expected error opening corrupt database file")
		}

		// Symlink destination MUST be refused.
		symPath := filepath.Join(dir, "link.db")
		_ = os.Symlink(backupPath, symPath)
		if _, err := open(ctx, symPath, store.Options{Clock: clk}); !contract.IsReason(err, contract.ReasonGraphSymlink) {
			t.Fatalf("expected ReasonGraphSymlink on symlink store path, got %v", err)
		}
	})
}

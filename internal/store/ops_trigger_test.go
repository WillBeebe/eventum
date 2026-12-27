package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

func TestTriggerStorePrimitivesAndRollback(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 2, 1, 10, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "trigger_store.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ev := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   "catena-experiments",
		Source:      "nectere-feed",
		ID:          "fact.seq-1",
		Type:        "experiment.job_settled",
		Subject:     "node-a",
		OccurredAt:  contract.FormatUTC(t0),
		Correlation: "atlas-verify-1",
		Data: map[string]any{
			"campaign_id":    "atlas-verify-1",
			"graph_revision": int64(1),
			"record_ref":     "nectere:seq-1",
			"payload_digest": "1111111111111111111111111111111111111111111111111111111111111111",
		},
	}

	// Hook failure must roll back journal insert and runtime_state together.
	sentinelErr := errors.New("hook abort")
	if _, _, err := st.AppendEventWithRuntimeTx(ctx, ev, "trig", "", contract.EventLineage{}, false, t0, func(rt *store.RuntimeStateTx, rec contract.JournalRecord, dup bool) error {
		if err := rt.Set("trigger.dirty.atlas-verify-1", "1"); err != nil {
			return err
		}
		return sentinelErr
	}); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected hook abort error, got %v", err)
	}
	ek, err := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
	if err != nil {
		t.Fatalf("EventKey: %v", err)
	}
	if _, ok, err := st.GetJournalByEventKey(ctx, ek); err != nil || ok {
		t.Fatalf("rolled-back journal record leaked: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.GetRuntimeState(ctx, "trigger.dirty.atlas-verify-1"); err != nil || ok {
		t.Fatalf("rolled-back runtime_state leaked: ok=%v err=%v", ok, err)
	}

	// Successful commit persists both journal row and runtime_state atomically.
	rec, dup, err := st.AppendEventWithRuntimeTx(ctx, ev, "trig", "", contract.EventLineage{}, false, t0, func(rt *store.RuntimeStateTx, rec contract.JournalRecord, dup bool) error {
		if dup {
			t.Fatalf("unexpected dup on first append")
		}
		return rt.Set("trigger.dirty.atlas-verify-1", "1")
	})
	if err != nil || dup || rec.Seq != 1 {
		t.Fatalf("AppendEventWithRuntimeTx = (%+v, dup=%v, err=%v)", rec, dup, err)
	}

	gotRec, ok, err := st.GetJournalByEventKey(ctx, rec.EventKey)
	if err != nil || !ok || gotRec.Seq != 1 || gotRec.ContentDigest != rec.ContentDigest {
		t.Fatalf("GetJournalByEventKey = (%+v, %v, %v)", gotRec, ok, err)
	}

	// Escaped prefix listing must treat % and _ literally.
	if err := st.SetRuntimeState(ctx, "trigger.dirty.other_a", "2", t0); err != nil {
		t.Fatalf("SetRuntimeState: %v", err)
	}
	if err := st.SetRuntimeState(ctx, "triggerXdirty.fake", "9", t0); err != nil {
		t.Fatalf("SetRuntimeState: %v", err)
	}
	dirtyMap, err := st.ListRuntimeStateByPrefix(ctx, "trigger.dirty.", 10)
	if err != nil {
		t.Fatalf("ListRuntimeStateByPrefix: %v", err)
	}
	if len(dirtyMap) != 2 || dirtyMap["trigger.dirty.atlas-verify-1"] != "1" || dirtyMap["trigger.dirty.other_a"] != "2" {
		t.Fatalf("unexpected ListRuntimeStateByPrefix result: %+v", dirtyMap)
	}

	// Delivery round-trip lookup via GetDelivery + ListDeliveriesByEventKey.
	subSpec := contract.SubscriptionSpec{
		Namespace:      "catena-experiments",
		SubscriptionID: "sub-1",
		Version:        1,
		DefinitionID:   "experiment-wake",
		Source:         "nectere-feed",
		Topic:          "experiment.job_settled",
	}
	if err := st.UpsertSubscription(ctx, subSpec, 0, t0); err != nil {
		t.Fatalf("UpsertSubscription: %v", err)
	}
	dk, err := contract.DeliveryKey(rec.EventKey, subSpec.SubscriptionID, subSpec.Version)
	if err != nil {
		t.Fatalf("DeliveryKey: %v", err)
	}
	delRec := contract.DeliveryRecord{
		DeliveryKey:    dk,
		Namespace:      "catena-experiments",
		EventKey:       rec.EventKey,
		EventSeq:       rec.Seq,
		SubscriptionID: subSpec.SubscriptionID,
		Version:        subSpec.Version,
		Status:         contract.DeliveryPending,
		DueAt:          t0,
		CreatedAt:      t0,
		UpdatedAt:      t0,
	}
	if err := st.CommitFanOut(ctx, "catena-experiments", subSpec.SubscriptionID, subSpec.Version, 0, rec.Seq, []contract.DeliveryRecord{delRec}, t0); err != nil {
		t.Fatalf("CommitFanOut: %v", err)
	}
	gotDel, ok, err := st.GetDelivery(ctx, dk)
	if err != nil || !ok || gotDel.DeliveryKey != dk || gotDel.EventSeq != rec.Seq {
		t.Fatalf("GetDelivery = (%+v, %v, %v)", gotDel, ok, err)
	}
	byEv, err := st.ListDeliveriesByEventKey(ctx, rec.EventKey)
	if err != nil || len(byEv) != 1 || byEv[0].DeliveryKey != dk {
		t.Fatalf("ListDeliveriesByEventKey = (%+v, %v)", byEv, err)
	}

	// Append another fact in a second campaign + another fact for atlas-verify-1,
	// then verify CountCampaignFactsInSeqRange counts strictly inside UpdateRuntimeStateTx.
	evOther := ev
	evOther.ID = "fact.other-1"
	evOther.Correlation = "other-camp"
	evOther.Data = map[string]any{
		"campaign_id":    "other-camp",
		"graph_revision": int64(1),
		"record_ref":     "nectere:other-1",
		"payload_digest": "2222222222222222222222222222222222222222222222222222222222222222",
	}
	rec2, _, err := st.AppendEvent(ctx, evOther, "trig", "", contract.EventLineage{}, false, t0)
	if err != nil {
		t.Fatalf("AppendEvent(evOther): %v", err)
	}
	evAtlas2 := ev
	evAtlas2.ID = "fact.seq-2"
	rec3, _, err := st.AppendEvent(ctx, evAtlas2, "trig", "", contract.EventLineage{}, false, t0)
	if err != nil {
		t.Fatalf("AppendEvent(evAtlas2): %v", err)
	}
	var gotInRange uint64
	err = st.UpdateRuntimeStateTx(ctx, t0, func(rt *store.RuntimeStateTx) error {
		n, cerr := rt.CountCampaignFactsInSeqRange("catena-experiments", "atlas-verify-1", rec.Seq, rec3.Seq, []string{"experiment.job_settled"})
		if cerr != nil {
			return cerr
		}
		gotInRange = n
		return rt.Set("trigger.count_checked", "1")
	})
	if err != nil || gotInRange != 1 || rec2.Seq <= rec.Seq || rec3.Seq <= rec2.Seq {
		t.Fatalf("CountCampaignFactsInSeqRange = (%d, err=%v), seqs=(%d,%d,%d)", gotInRange, err, rec.Seq, rec2.Seq, rec3.Seq)
	}

	if err := st.DeleteRuntimeState(ctx, "trigger.dirty.atlas-verify-1"); err != nil {
		t.Fatalf("DeleteRuntimeState: %v", err)
	}
	if _, ok, err := st.GetRuntimeState(ctx, "trigger.dirty.atlas-verify-1"); err != nil || ok {
		t.Fatalf("deleted runtime_state still present: ok=%v err=%v", ok, err)
	}
}

func TestMigrationV1ToV2BackfillAndCorrelationIndex(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "migrate_v1_v2.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	for i := 1; i <= 3; i++ {
		corr := "scope-rev-a"
		subj := "subj-a"
		if i == 2 {
			corr = "scope-prov-b"
			subj = "subj-b"
		}
		ev := contract.Event{
			Schema:      contract.SchemaEventV1,
			Namespace:   "catena-changes",
			Source:      "nectere-review",
			ID:          fmt.Sprintf("mig.%d", i),
			Type:        "review.changed",
			Subject:     subj,
			Correlation: corr,
			OccurredAt:  contract.FormatUTC(t0.Add(time.Duration(i) * time.Second)),
			Data:        map[string]any{"idx": i},
		}
		if _, _, err := st.AppendEvent(ctx, ev, "trig", "", contract.EventLineage{}, false, t0); err != nil {
			t.Fatalf("AppendEvent(%d): %v", i, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("initial Close: %v", err)
	}

	// Downgrade schema back to v1 shape while retaining v1 migration checksum.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	downgradeSQL := `
		DROP INDEX idx_journal_ns_corr_seq;
		DROP INDEX idx_journal_ns_corr_topic_seq;
		ALTER TABLE journal DROP COLUMN correlation;
		ALTER TABLE journal DROP COLUMN subject;
		DELETE FROM schema_migrations WHERE version = 2;
		PRAGMA user_version = 1;
	`
	if _, err := rawDB.ExecContext(ctx, downgradeSQL); err != nil {
		rawDB.Close()
		t.Fatalf("downgrade v1 SQL: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	// ReadOnly open on un-migrated v1 DB must fail closed.
	if _, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true, Clock: testClock{t: t0}}); contract.ReasonOf(err) != contract.ReasonSchemaIncompatible {
		t.Fatalf("expected schema_incompatible on ReadOnly v1 DB, got %v", err)
	}

	// Writable open migrates v1 -> v2 and backfills correlation/subject columns.
	st2, err := store.Open(ctx, dbPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open v1->v2 upgrade: %v", err)
	}
	scanRes, err := st2.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "scope-rev-a",
		Topics:            []string{"review.changed"},
		AfterSeq:          0,
		ThroughSeq:        100,
		MaxScannedRecords: 10,
	})
	if err != nil {
		t.Fatalf("ScanJournalByCorrelation after backfill: %v", err)
	}
	if len(scanRes.Rows) != 2 || !scanRes.ReachedEnd || scanRes.Rows[0].Seq != 1 || scanRes.Rows[1].Seq != 3 {
		t.Fatalf("unexpected backfilled scan rows: %+v", scanRes)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("st2.Close: %v", err)
	}

	// Verify SQLite planner uses the additive correlation index and post-upgrade ReadOnly open works.
	rawCheck, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(check): %v", err)
	}
	defer rawCheck.Close()
	var ver int
	if err := rawCheck.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil || ver != store.CurrentSchemaVersion {
		t.Fatalf("user_version = (%d, %v), want %d", ver, err, store.CurrentSchemaVersion)
	}
	rows, err := rawCheck.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT seq FROM journal WHERE namespace = ? AND correlation = ? AND topic = ? AND seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?`,
		"catena-changes", "scope-rev-a", "review.changed", 0, 100, 10)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	var planDetails []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			rows.Close()
			t.Fatalf("scan query plan: %v", err)
		}
		planDetails = append(planDetails, detail)
	}
	rows.Close()
	joinedPlan := strings.Join(planDetails, " | ")
	if !strings.Contains(joinedPlan, "idx_journal_ns_corr_topic_seq") && !strings.Contains(joinedPlan, "idx_journal_ns_corr_seq") {
		t.Fatalf("expected correlation index usage in query plan, got %q", joinedPlan)
	}

	roStore, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true, Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("ReadOnly open after migration: %v", err)
	}
	if err := roStore.Close(); err != nil {
		t.Fatalf("roStore.Close: %v", err)
	}
}

func TestScanJournalByCorrelationSparseAndCorruptBlocked(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 3, 2, 10, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "sparse_corrupt.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var targetSeqs []uint64
	var maxSeq uint64
	for i := 0; i < 605; i++ {
		corr := "noise-stream"
		tp := "experiment.job_settled"
		isTarget := i == 5 || i == 150 || i == 300 || i == 450 || i == 604
		if isTarget {
			corr = "sparse-target"
			if len(targetSeqs)%2 == 0 {
				tp = "review.changed"
			} else {
				tp = "provenance.changed"
			}
		}
		ev := contract.Event{
			Schema:      contract.SchemaEventV1,
			Namespace:   "catena-changes",
			Source:      "nectere-feed",
			ID:          fmt.Sprintf("ev.%04d", i),
			Type:        tp,
			Subject:     corr,
			Correlation: corr,
			OccurredAt:  contract.FormatUTC(t0.Add(time.Duration(i) * time.Millisecond)),
			Data:        map[string]any{"i": i},
		}
		rec, _, err := st.AppendEvent(ctx, ev, "trig", "", contract.EventLineage{}, false, t0)
		if err != nil {
			t.Fatalf("AppendEvent(%d): %v", i, err)
		}
		if rec.Seq > maxSeq {
			maxSeq = rec.Seq
		}
		if isTarget {
			targetSeqs = append(targetSeqs, rec.Seq)
		}
	}

	// Sparse indexed pages skip all 600 unrelated rows completely.
	p1, err := st.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "sparse-target",
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxScannedRecords: 2,
	})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	if p1.ScannedRecords != 2 || p1.ReachedEnd || len(p1.Rows) != 2 || p1.Rows[0].Seq != targetSeqs[0] || p1.Rows[1].Seq != targetSeqs[1] {
		t.Fatalf("unexpected sparse page 1: %+v (targets=%v)", p1, targetSeqs)
	}

	p2, err := st.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "sparse-target",
		AfterSeq:          p1.Rows[1].Seq,
		ThroughSeq:        maxSeq,
		MaxScannedRecords: 2,
	})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if p2.ScannedRecords != 2 || p2.ReachedEnd || len(p2.Rows) != 2 || p2.Rows[0].Seq != targetSeqs[2] || p2.Rows[1].Seq != targetSeqs[3] {
		t.Fatalf("unexpected sparse page 2: %+v", p2)
	}

	p3, err := st.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "sparse-target",
		AfterSeq:          p2.Rows[1].Seq,
		ThroughSeq:        maxSeq,
		MaxScannedRecords: 2,
	})
	if err != nil {
		t.Fatalf("page 3: %v", err)
	}
	if p3.ScannedRecords != 1 || !p3.ReachedEnd || len(p3.Rows) != 1 || p3.Rows[0].Seq != targetSeqs[4] {
		t.Fatalf("unexpected sparse page 3: %+v", p3)
	}

	// Topic filter narrows scan without charging unrelated topics to scanned budget.
	revOnly, err := st.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "sparse-target",
		Topics:            []string{"review.changed"},
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxScannedRecords: 3,
	})
	if err != nil || !revOnly.ReachedEnd || len(revOnly.Rows) != 3 || revOnly.ScannedRecords != 3 {
		t.Fatalf("topic-filtered scan = (%+v, err=%v)", revOnly, err)
	}

	// Close, corrupt the 3rd sparse row's envelope_json in SQLite, reopen, and verify fail-closed blocked location.
	if err := st.Close(); err != nil {
		t.Fatalf("Close before corrupt: %v", err)
	}
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(corrupt): %v", err)
	}
	corruptSeq := targetSeqs[2]
	if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET envelope_json = '{corrupt' WHERE seq = ?`, int64(corruptSeq)); err != nil {
		rawDB.Close()
		t.Fatalf("corrupt envelope_json: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	stCorrupt, err := store.Open(ctx, dbPath, store.Options{Clock: testClock{t: t0}})
	if err != nil {
		t.Fatalf("Open after corrupt: %v", err)
	}
	defer stCorrupt.Close()

	badScan, err := stCorrupt.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         "catena-changes",
		Correlation:       "sparse-target",
		AfterSeq:          targetSeqs[1],
		ThroughSeq:        maxSeq,
		MaxScannedRecords: 10,
	})
	if err != nil {
		t.Fatalf("ScanJournalByCorrelation(corrupt): %v", err)
	}
	if len(badScan.Rows) < 1 || badScan.Rows[0].Seq != corruptSeq || badScan.Rows[0].DecodeErr == nil {
		t.Fatalf("expected DecodeErr at corrupt seq %d, got %+v", corruptSeq, badScan.Rows)
	}

	err = stCorrupt.UpdateRuntimeStateTx(ctx, t0, func(rt *store.RuntimeStateTx) error {
		n, emptyErr := rt.CountCorrelationFactsInSeqRange("catena-changes", "sparse-target", 0, maxSeq, nil, nil)
		if emptyErr != nil || n != 0 {
			return fmt.Errorf("expected (0, nil) for empty topics filter, got (%d, %v)", n, emptyErr)
		}
		_, cerr := rt.CountCorrelationFactsInSeqRange("catena-changes", "sparse-target", 0, maxSeq, []string{"review.changed", "provenance.changed"}, nil)
		return cerr
	})
	var be *store.BlockedRecordError
	if !errors.As(err, &be) || be == nil || be.Seq != corruptSeq {
		t.Fatalf("expected BlockedRecordError at seq %d, got %v", corruptSeq, err)
	}
}

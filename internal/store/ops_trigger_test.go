package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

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

package apply_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/contract"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c).UTC() }

func TestOpenSQLitePublicWrapperSatisfiesApplier(t *testing.T) {
	ctx := context.Background()
	clk := fixedClock(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "vestigium-apply.db")

	st, err := apply.OpenSQLite(ctx, dbPath, apply.SQLiteOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	if st.Path() != dbPath {
		t.Fatalf("Path() = %q, want %q", st.Path(), dbPath)
	}
	if _, err := apply.New(apply.Config{Store: st, Clock: clk, RequireRecordedEffect: true}); err != nil {
		t.Fatalf("apply.New with public SQLiteStore: %v", err)
	}

	if err := st.SetRuntimeState(ctx, "k1", "v1", clk.Now().UTC()); err != nil {
		t.Fatalf("SetRuntimeState: %v", err)
	}
	got, ok, err := st.GetRuntimeState(ctx, "k1")
	if err != nil || !ok || got != "v1" {
		t.Fatalf("GetRuntimeState = (%q, %v, %v), want (v1, true, nil)", got, ok, err)
	}
	n, err := st.UnresolvedApplyIntentCount(ctx, "ns", "graph")
	if err != nil || n != 0 {
		t.Fatalf("UnresolvedApplyIntentCount = (%d, %v), want (0, nil)", n, err)
	}
	if err := st.UpsertObservation(ctx, "ns", "graph", 1, contract.ClaimView{
		ID:             "task-a",
		Revision:       1,
		EvidenceSHA256: contract.Digest("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		Expiry:         clk.Now().UTC().Add(time.Hour),
	}, clk.Now().UTC()); err != nil {
		t.Fatalf("UpsertObservation: %v", err)
	}
	obs, err := st.ListObservations(ctx, "ns", "graph", 1)
	if err != nil || len(obs) != 1 || obs["task-a"].Revision != 1 {
		t.Fatalf("ListObservations = (%+v, %v), want 1 observation for task-a", obs, err)
	}
}

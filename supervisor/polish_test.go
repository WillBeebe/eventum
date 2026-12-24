package supervisor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func TestReconciler_ShadowDedupAbsentSwarmAndPollFailureDedup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "polish.db")
	t0 := time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-a", Status: "active"})
	port.UpsertObligation("swm-a", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ReasonCode:    "confirmed_terminal_loss",
		ConfirmedLoss: true,
		ProbeEligible: true,
	})

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: true, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = true
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	decs1, err := st.ListDecisions(ctx, "swm-a", 0, false)
	if err != nil {
		t.Fatalf("ListDecisions 1: %v", err)
	}
	if len(decs1) == 0 {
		t.Fatal("expected initial shadow decision")
	}
	if decs1[0].ReasonCode != "confirmed_terminal_loss" {
		t.Fatalf("expected ob.ReasonCode preserved over capability_missing, got %q", decs1[0].ReasonCode)
	}

	// Repeated ticks with identical shadow emission must be deduplicated.
	clk.Advance(5 * time.Second)
	res2, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if res2.EffectsDeduplicated == 0 {
		t.Fatalf("expected shadow emission dedup on tick 2, got %+v", res2)
	}
	decs2, _ := st.ListDecisions(ctx, "swm-a", 0, false)
	if len(decs2) != len(decs1) {
		t.Fatalf("duplicate shadow decision logged: %d -> %d", len(decs1), len(decs2))
	}

	// Consecutive identical list_swarms failures log once, then reset after recovery.
	port.SetError("list_swarms", contract.NewError(contract.ErrKindUnknown, contract.ReasonDeadlineExceeded, "timeout"))
	for i := 0; i < 3; i++ {
		clk.Advance(5 * time.Second)
		if _, err := rec.Tick(ctx); err == nil {
			t.Fatalf("expected list_swarms error on attempt %d", i)
		}
	}
	ctrlDecs, _ := st.ListDecisions(ctx, ControlSwarmID, 0, false)
	if len(ctrlDecs) != 1 || ctrlDecs[0].ReasonCode != string(contract.ReasonDeadlineExceeded) {
		t.Fatalf("expected 1 deduped deadline_exceeded decision, got %+v", ctrlDecs)
	}

	// Recover and remove swm-a: should transition from active to absent.
	port.SetError("list_swarms", nil)
	port.RemoveSwarm("swm-a")
	clk.Advance(5 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("recovery tick: %v", err)
	}
	rep, err := st.BuildStatusReport(ctx)
	if err != nil {
		t.Fatalf("BuildStatusReport: %v", err)
	}
	if len(rep.Swarms) != 1 || rep.Swarms[0].Status != "absent" {
		t.Fatalf("expected swm-a marked absent, got %+v", rep.Swarms)
	}

	// A new failure after recovery should log again.
	port.SetError("list_swarms", contract.NewError(contract.ErrKindUnknown, contract.ReasonDeadlineExceeded, "timeout2"))
	clk.Advance(5 * time.Second)
	_, _ = rec.Tick(ctx)
	ctrlDecs2, _ := st.ListDecisions(ctx, ControlSwarmID, 0, false)
	if len(ctrlDecs2) != 2 {
		t.Fatalf("expected new failure logged after recovery, got %d", len(ctrlDecs2))
	}
}

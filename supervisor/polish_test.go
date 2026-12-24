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

func TestReconciler_BridgeObligationNotRoutedToDispatchWatch(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t0 := time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-paused", Status: "active", Paused: true})
	port.SetBridgeStatus(nectere.WatchBridgeStatus{Configured: true, State: "connected"})
	port.UpsertObligation("swm-paused", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "bridge",
		Generation:      1,
		Epoch:           1,
		State:           "connected",
		Transport:       "comlink",
		EligibleWorkers: 0,
	})

	st, err := OpenStore(ctx, filepath.Join(tmp, "bridge.db"), StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = false
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	clk.Advance(10 * time.Minute)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if calls := port.ProbeCalls(); len(calls) != 0 {
		t.Fatalf("expected 0 probe calls for bridge obligation, got %+v", calls)
	}
	if calls := port.EscalateCalls(); len(calls) != 0 {
		t.Fatalf("expected 0 escalate calls for bridge obligation, got %+v", calls)
	}
	decs, err := st.ListDecisions(ctx, "swm-paused", 0, false)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	if len(decs) != 0 {
		t.Fatalf("expected 0 dispatchwatch decisions for connected bridge obligation, got %+v", decs)
	}
	if got := classifyObligationWatcher(nectere.WatchObligation{Class: "bridge", State: "connected"}); got != WatcherBridgeWatch {
		t.Fatalf("classifyObligationWatcher(bridge) = %q, want %q", got, WatcherBridgeWatch)
	}
	if got := countReadyUnleased([]nectere.WatchObligation{{Class: "bridge", State: "waiting"}}); got != 0 {
		t.Fatalf("countReadyUnleased(bridge) = %d, want 0", got)
	}
	if got := countActiveLeases([]nectere.WatchObligation{{Class: "bridge", State: "active"}}); got != 0 {
		t.Fatalf("countActiveLeases(bridge) = %d, want 0", got)
	}
}

func TestReconciler_NotFound404TerminalOutboxAndBackfill(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "nf404.db")
	t0 := time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	// Seed a legacy pending 404 row and a pending 429 row; reopen should only backfill 404.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO effect_outbox(effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind, status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at)
		 VALUES ('k404','swm-a',?,1,1,'dispatchwatch','probe_dispatch','probe','pending',1,404,'not_found','{}',?,?),
		        ('k429','swm-a',?,1,1,'reviewwatch','probe_review','probe','pending',1,429,'overloaded','{}',?,?)`,
		testObDispatch, t0.Format(sqliteTimeFormat), t0.Format(sqliteTimeFormat),
		testObReview, t0.Format(sqliteTimeFormat), t0.Format(sqliteTimeFormat)); err != nil {
		t.Fatalf("seed outbox: %v", err)
	}
	_ = st.Close()

	st2, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	defer func() { _ = st2.Close() }()

	rep, err := st2.BuildStatusReport(ctx)
	if err != nil {
		t.Fatalf("BuildStatusReport: %v", err)
	}
	if rep.ActiveOutboxCount != 1 {
		t.Fatalf("expected ActiveOutboxCount=1 after 404 backfill (keeping 429), got %d", rep.ActiveOutboxCount)
	}
	var st404, st429 string
	_ = st2.db.QueryRowContext(ctx, `SELECT status FROM effect_outbox WHERE effect_key = 'k404'`).Scan(&st404)
	_ = st2.db.QueryRowContext(ctx, `SELECT status FROM effect_outbox WHERE effect_key = 'k429'`).Scan(&st429)
	if st404 != string(OutboxNotFound404) || st429 != string(OutboxPending) {
		t.Fatalf("unexpected statuses after backfill: k404=%q k429=%q", st404, st429)
	}

	// Verify live 404 classifies as watchport_not_found_404 and marks latch dead-lettered + outbox not_found_404.
	nfErr := &nectere.WatchPortError{StatusCode: 404, Code: "not_found", Message: "obligation not found"}
	if got := classifyWatchErrorAction(nfErr, "probe_failed"); got != "watchport_not_found_404" {
		t.Fatalf("classifyWatchErrorAction(404) = %q, want watchport_not_found_404", got)
	}
	if _, err := st2.db.ExecContext(ctx,
		`INSERT INTO effect_outbox(effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind, status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at)
		 VALUES ('k404live','swm-b',?,1,1,'dispatchwatch','probe_dispatch','probe','pending',1,0,'','{}',?,?)`,
		testObDispatch, t0.Format(sqliteTimeFormat), t0.Format(sqliteTimeFormat)); err != nil {
		t.Fatalf("seed live outbox: %v", err)
	}
	lt, err := st2.CompleteEffectAttempt(ctx, "k404live", "swm-b", testObDispatch, 1, 1, OutboxNotFound404, 404, "not_found", 3, t0)
	if err != nil {
		t.Fatalf("CompleteEffectAttempt: %v", err)
	}
	if !lt.DeadLettered {
		t.Fatalf("expected DeadLettered=true on OutboxNotFound404, got %+v", lt)
	}
}

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/supervisor"
	_ "modernc.org/sqlite"
)

func TestCLISupervisorSubcommandsAndVerifyLog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("supervisor UDS tests require Unix")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "sup.db")
	sockPath := shortTestSocketPath(t, "sup.sock")
	clk := testkit.NewFakeClock(time.Date(2030, 7, 1, 12, 0, 0, 0, time.UTC))

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-cli-1", Status: "active"})
	port.UpsertObligation("swm-cli-1", nectere.WatchObligation{
		ObligationID:    "4444444444444444444444444444444444444444444444444444444444444444",
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})

	st, err := supervisor.OpenStore(ctx, dbPath, supervisor.StoreOptions{
		Clock:                clk,
		ShadowMode:           true,
		ApplyShadowOnStartup: true,
	})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	cfg := supervisor.DefaultConfig()
	cfg.DBPath = dbPath
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = true
	rec, err := supervisor.NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick: %v", err)
	}

	srv, err := supervisor.ListenUnix(st, sockPath, clk)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx)
	}()

	var out, errBuf bytes.Buffer

	// 1. status
	if code := run(ctx, []string{"supervisor", "status", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor status failed: code=%d stderr=%s", code, errBuf.String())
	}
	var statusRep supervisor.StatusReport
	if err := json.Unmarshal(out.Bytes(), &statusRep); err != nil || !statusRep.ShadowMode || statusRep.TrackedSwarms != 1 {
		t.Fatalf("unexpected supervisor status: %q err=%v", out.String(), err)
	}

	// 2. pause
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "pause", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor pause failed: %s", errBuf.String())
	}
	var ctrl supervisor.ControlState
	if err := json.Unmarshal(out.Bytes(), &ctrl); err != nil || !ctrl.Paused {
		t.Fatalf("expected paused=true, got %q err=%v", out.String(), err)
	}

	// 3. resume
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "resume", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor resume failed: %s", errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &ctrl); err != nil || ctrl.Paused {
		t.Fatalf("expected paused=false, got %q err=%v", out.String(), err)
	}

	// 4. shadow off & shadow on (both flag orders)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "shadow", "off", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor shadow off failed: %s", errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &ctrl); err != nil || ctrl.ShadowMode {
		t.Fatalf("expected shadow_mode=false, got %q err=%v", out.String(), err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "shadow", "--socket", sockPath, "on"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor shadow on failed: %s", errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &ctrl); err != nil || !ctrl.ShadowMode {
		t.Fatalf("expected shadow_mode=true, got %q err=%v", out.String(), err)
	}

	// Invalid shadow argument fails cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "shadow", "maybe", "--socket", sockPath}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("expected invalid shadow argument to fail")
	}

	// 5. explain --swarm swm-cli-1
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"supervisor", "explain", "--socket", sockPath, "--swarm", "swm-cli-1"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor explain failed: %s", errBuf.String())
	}
	var exp supervisor.ExplainReport
	if err := json.Unmarshal(out.Bytes(), &exp); err != nil || exp.SwarmID != "swm-cli-1" || len(exp.RecentDecisions) == 0 {
		t.Fatalf("unexpected supervisor explain: %q err=%v", out.String(), err)
	}

	// Stop server and store cleanly before offline verify-log and tamper check.
	cancel()
	if err := <-srvDone; err != nil {
		t.Fatalf("Serve exit: %v", err)
	}
	_ = st.Close()

	// 6. offline verify-log (valid)
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"supervisor", "verify-log", "--db", dbPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("supervisor verify-log failed: code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var vRep supervisor.VerifyLogReport
	if err := json.Unmarshal(out.Bytes(), &vRep); err != nil || !vRep.Valid || vRep.EntriesChecked == 0 {
		t.Fatalf("unexpected verify-log output: %q err=%v", out.String(), err)
	}

	// 7. Tamper decision_log row -> offline verify-log must return non-zero exit code & Valid=false!
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE decision_log SET action = 'tampered_by_test' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}
	_ = rawDB.Close()

	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"supervisor", "verify-log", "--db", dbPath}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("expected non-zero exit code on tampered decision_log, got stdout=%s", out.String())
	}
	var badRep supervisor.VerifyLogReport
	if err := json.Unmarshal(out.Bytes(), &badRep); err != nil || badRep.Valid {
		t.Fatalf("expected Valid=false on tampered DB, got %q err=%v", out.String(), err)
	}
}

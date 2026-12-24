package supervisor

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	_ "modernc.org/sqlite"
)

func TestStoreSQLiteWALPermissionsAndSymlinkRefusal(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := testkit.NewFakeClock(time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC))

	storeDir := filepath.Join(tmp, "state")
	dbPath := filepath.Join(storeDir, "supervisor.db")

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: true, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(storeDir)
		if err != nil {
			t.Fatalf("Stat storeDir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("storeDir perm = %04o, want 0700", perm)
		}
		for _, fpath := range []string{dbPath, dbPath + ".lock"} {
			finfo, err := os.Stat(fpath)
			if err != nil {
				t.Fatalf("Stat %s: %v", fpath, err)
			}
			if perm := finfo.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s perm = %04o, want 0600", fpath, perm)
			}
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	realTarget := filepath.Join(tmp, "real.db")
	if err := os.WriteFile(realTarget, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile realTarget: %v", err)
	}

	// Refuse symlink at db, -wal, -shm, and .lock paths.
	for _, suffix := range []string{"", "-wal", "-shm", ".lock"} {
		symDir := filepath.Join(tmp, "symcase-"+suffix)
		if err := os.MkdirAll(symDir, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		candidateDB := filepath.Join(symDir, "supervisor.db")
		symPath := candidateDB + suffix
		if err := os.Symlink(realTarget, symPath); err != nil {
			t.Fatalf("Symlink(%s): %v", symPath, err)
		}
		if _, err := OpenStore(ctx, candidateDB, StoreOptions{Clock: clk}); !contract.IsReason(err, contract.ReasonGraphSymlink) {
			t.Fatalf("suffix %q: expected ReasonGraphSymlink, got %v", suffix, err)
		}
	}

	// VerifyLog must also refuse symlinks on db, -wal, -shm.
	symVerify := filepath.Join(tmp, "verify-sym.db")
	if err := os.Symlink(dbPath, symVerify); err != nil {
		t.Fatalf("Symlink verify: %v", err)
	}
	if _, err := VerifyLog(symVerify); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("VerifyLog on symlink: expected ReasonGraphSymlink, got %v", err)
	}
}

func TestStoreExclusiveFlockAndMonotonicLeaseEpoch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("flock requires Unix")
	}
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "supervisor.db")
	clk := testkit.NewFakeClock(time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC))

	st1, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore 1: %v", err)
	}
	if st1.LeaseEpoch() != 1 {
		t.Fatalf("expected initial LeaseEpoch=1, got %d", st1.LeaseEpoch())
	}

	// Second concurrent writer must be rejected cleanly with ReasonLockHeld.
	if _, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk}); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonLockHeld) {
		t.Fatalf("expected ErrKindConflict/ReasonLockHeld on second writer, got %v", err)
	}

	if err := st1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	st2, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore 2 after close: %v", err)
	}
	if st2.LeaseEpoch() != 2 {
		t.Fatalf("expected monotonic LeaseEpoch=2, got %d", st2.LeaseEpoch())
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	st3, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore 3: %v", err)
	}
	if st3.LeaseEpoch() != 3 {
		t.Fatalf("expected monotonic LeaseEpoch=3, got %d", st3.LeaseEpoch())
	}
	_ = st3.Close()
}

func TestDecisionLogHashChainAndOfflineTamperDetection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "chain.db")
	clk := testkit.NewFakeClock(time.Date(2030, 1, 1, 11, 0, 0, 0, time.UTC))

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	// Empty decision log passes offline verification.
	repEmpty, err := VerifyLog(dbPath)
	if err != nil || !repEmpty.Valid || repEmpty.EntriesChecked != 0 || repEmpty.TipHash != GenesisHash {
		t.Fatalf("empty VerifyLog got rep=%+v err=%v", repEmpty, err)
	}

	for i := 0; i < 3; i++ {
		clk.Advance(5 * time.Second)
		_, err := st.AppendDecision(ctx, DecisionLogEntry{
			Tick:         uint64(i + 1),
			SwarmID:      "swm-1",
			ObligationID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Watcher:      WatcherDispatchWatch,
			Action:       "probe_dispatch",
			ReasonCode:   "dispatch_unmatchable",
			Generation:   1,
			Epoch:        uint64(i + 1),
			EffectKey:    "eff-" + string(rune('a'+i)),
			Shadow:       true,
			Dispatched:   false,
			PayloadJSON:  `{"attempt":1}`,
		})
		if err != nil {
			t.Fatalf("AppendDecision %d: %v", i, err)
		}
	}
	_ = st.Close()

	// Reopen across lease epoch 2 and append 2 more entries.
	st2, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	for i := 3; i < 5; i++ {
		clk.Advance(5 * time.Second)
		_, err := st2.AppendDecision(ctx, DecisionLogEntry{
			Tick:       uint64(i + 1),
			SwarmID:    "swm-2",
			Watcher:    WatcherAccordWatch,
			Action:     "escalate_attention",
			ReasonCode: "accord_voter_incapable",
			Shadow:     false,
			Dispatched: true,
		})
		if err != nil {
			t.Fatalf("AppendDecision %d: %v", i, err)
		}
	}
	_ = st2.Close()

	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid || rep.EntriesChecked != 5 || rep.FirstSeq != 1 || rep.LastSeq != 5 {
		t.Fatalf("VerifyLog valid chain failed: rep=%+v err=%v", rep, err)
	}

	// Copy DB bytes into isolated test files for each tamper vector.
	copyDB := func(name string) string {
		dst := filepath.Join(tmp, name)
		raw, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return dst
	}

	// 1. Tamper column value (action) at seq=2.
	tamperActionDB := copyDB("tamper_action.db")
	rawDB, err := sql.Open("sqlite", tamperActionDB)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE decision_log SET action = 'forged_action' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}
	_ = rawDB.Close()
	if repT, err := VerifyLog(tamperActionDB); err == nil || repT.Valid {
		t.Fatalf("expected tamper detection on modified action, got rep=%+v err=%v", repT, err)
	}

	// 2. Delete middle entry (seq=3) -> seq gap & chain break detected.
	tamperDeleteDB := copyDB("tamper_delete.db")
	rawDB2, _ := sql.Open("sqlite", tamperDeleteDB)
	if _, err := rawDB2.Exec(`DELETE FROM decision_log WHERE seq = 3`); err != nil {
		t.Fatalf("tamper DELETE: %v", err)
	}
	_ = rawDB2.Close()
	if repD, err := VerifyLog(tamperDeleteDB); err == nil || repD.Valid {
		t.Fatalf("expected tamper detection on deleted seq=3, got rep=%+v err=%v", repD, err)
	}

	// 3. Corrupt prev_hash on seq=4.
	tamperPrevDB := copyDB("tamper_prev.db")
	rawDB3, _ := sql.Open("sqlite", tamperPrevDB)
	if _, err := rawDB3.Exec(`UPDATE decision_log SET prev_hash = ? WHERE seq = 4`, GenesisHash); err != nil {
		t.Fatalf("tamper prev_hash: %v", err)
	}
	_ = rawDB3.Close()
	if repP, err := VerifyLog(tamperPrevDB); err == nil || repP.Valid {
		t.Fatalf("expected tamper detection on prev_hash mismatch, got rep=%+v err=%v", repP, err)
	}
}

func TestRateLimiterPerSwarm2PerMinAndGlobal6PerMin(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "rate.db")
	t0 := time.Date(2030, 2, 1, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	rl := NewRateLimiter(2, 6, st)

	// Swarm-1 allows 2 burst calls, denies 3rd until +30s.
	for i := 0; i < 2; i++ {
		ok, scope, err := rl.Allow(ctx, "swm-1", clk.Now())
		if err != nil || !ok {
			t.Fatalf("swm-1 call %d: got ok=%v scope=%q err=%v", i, ok, scope, err)
		}
	}
	ok, scope, err := rl.Allow(ctx, "swm-1", clk.Now())
	if err != nil || ok || scope != "swarm" {
		t.Fatalf("swm-1 3rd call: want swarm throttle, got ok=%v scope=%q err=%v", ok, scope, err)
	}

	// Swarm-2 (2 calls) + Swarm-3 (2 calls) exhaust the 6/min global bucket.
	for _, sid := range []string{"swm-2", "swm-2", "swm-3", "swm-3"} {
		ok, scope, err := rl.Allow(ctx, sid, clk.Now())
		if err != nil || !ok {
			t.Fatalf("%s call: got ok=%v scope=%q err=%v", sid, ok, scope, err)
		}
	}

	// Swarm-4 is blocked by global bucket WITHOUT consuming swm-4's per-swarm tokens.
	ok, scope, err = rl.Allow(ctx, "swm-4", clk.Now())
	if err != nil || ok || scope != "global" {
		t.Fatalf("swm-4 at exhausted global bucket: want global throttle, got ok=%v scope=%q err=%v", ok, scope, err)
	}

	// Clock regression must not refill tokens.
	ok, _, _ = rl.Allow(ctx, "swm-4", t0.Add(-15*time.Second))
	if ok {
		t.Fatalf("clock regression must not grant tokens")
	}

	// Close and reopen Store to confirm rate bucket persistence across restarts!
	_ = st.Close()
	st2, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	rl2 := NewRateLimiter(2, 6, st2)

	// At t0+5s global bucket still lacks a full 10s token.
	clk.Advance(5 * time.Second)
	if ok, scope, _ := rl2.Allow(ctx, "swm-4", clk.Now()); ok || scope != "global" {
		t.Fatalf("at +5s after restart: expected global throttle, got ok=%v scope=%q", ok, scope)
	}

	// At t0+10s global refills 1 token and swm-4 succeeds (it didn't waste its swarm token!).
	clk.Advance(5 * time.Second)
	if ok, scope, err := rl2.Allow(ctx, "swm-4", clk.Now()); err != nil || !ok {
		t.Fatalf("at +10s after restart: expected swm-4 allowed, got ok=%v scope=%q err=%v", ok, scope, err)
	}
	// At t0+20s global has refilled 1 token, while swm-1 only has 20s < 30s so it is still swarm-throttled.
	clk.Advance(10 * time.Second)
	if ok, scope, _ := rl2.Allow(ctx, "swm-1", clk.Now()); ok || scope != "swarm" {
		t.Fatalf("at +20s: expected swm-1 still swarm-throttled, got ok=%v scope=%q", ok, scope)
	}
	// At t0+30s swm-1 refills 1 token (30s) and succeeds.
	clk.Advance(10 * time.Second)
	if ok, scope, err := rl2.Allow(ctx, "swm-1", clk.Now()); err != nil || !ok {
		t.Fatalf("at +30s: expected swm-1 allowed, got ok=%v scope=%q err=%v", ok, scope, err)
	}
}

func TestOutboxDedupAndBounded3AttemptsLatch(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "outbox.db")
	clk := testkit.NewFakeClock(time.Date(2030, 3, 1, 8, 0, 0, 0, time.UTC))

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	obID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rec1 := OutboxRecord{
		EffectKey:    "eff-dedup-1",
		SwarmID:      "swm-1",
		ObligationID: obID,
		Generation:   1,
		Epoch:        1,
		Watcher:      WatcherDispatchWatch,
		Action:       "probe_dispatch",
		TargetKind:   TargetProbe,
	}

	// 1. Dispatched effect deduplicates cleanly.
	allowed, _, _, err := st.BeginEffectAttempt(ctx, rec1, 3, clk.Now())
	if err != nil || !allowed {
		t.Fatalf("BeginEffectAttempt 1: allowed=%v err=%v", allowed, err)
	}
	if _, err := st.CompleteEffectAttempt(ctx, rec1.EffectKey, rec1.SwarmID, obID, 1, 1, OutboxDispatched, 200, "", 3, clk.Now()); err != nil {
		t.Fatalf("CompleteEffectAttempt: %v", err)
	}
	eligible, existing, _, err := st.CheckEffectEligibility(ctx, rec1, 3)
	if err != nil || eligible || existing.Status != OutboxDispatched {
		t.Fatalf("expected deduplication after dispatch, got eligible=%v existing=%+v err=%v", eligible, existing, err)
	}

	// 2. Bounded max 3 attempts per (swarm, obligation, gen, epoch) + dead-letter latch.
	obID2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	for attempt := 1; attempt <= 3; attempt++ {
		r := OutboxRecord{
			EffectKey:    "eff-retry-" + string(rune('0'+attempt)),
			SwarmID:      "swm-1",
			ObligationID: obID2,
			Generation:   2,
			Epoch:        5,
			Watcher:      WatcherDispatchWatch,
			Action:       "probe_dispatch",
			TargetKind:   TargetProbe,
		}
		ok, _, _, err := st.BeginEffectAttempt(ctx, r, 3, clk.Now())
		if err != nil || !ok {
			t.Fatalf("attempt %d: expected allowed, got ok=%v err=%v", attempt, ok, err)
		}
		lt, err := st.CompleteEffectAttempt(ctx, r.EffectKey, r.SwarmID, obID2, 2, 5, OutboxPending, 503, "transient_unavailable", 3, clk.Now())
		if err != nil {
			t.Fatalf("CompleteEffectAttempt %d: %v", attempt, err)
		}
		if attempt < 3 && lt.DeadLettered {
			t.Fatalf("attempt %d latched prematurely", attempt)
		}
		if attempt == 3 && !lt.DeadLettered {
			t.Fatalf("attempt 3 must latch dead_lettered=true")
		}
	}

	// 4th attempt for same (swm-1, obID2, gen=2, epoch=5) is blocked!
	rec4 := OutboxRecord{
		EffectKey:    "eff-retry-4",
		SwarmID:      "swm-1",
		ObligationID: obID2,
		Generation:   2,
		Epoch:        5,
		Watcher:      WatcherDispatchWatch,
		Action:       "escalate_attention",
		TargetKind:   TargetEscalate,
	}
	eligible, _, latch, err := st.CheckEffectEligibility(ctx, rec4, 3)
	if err != nil || eligible || !latch.DeadLettered {
		t.Fatalf("expected 4th attempt blocked by dead-letter latch, got eligible=%v latch=%+v err=%v", eligible, latch, err)
	}

	// Advancing epoch=6 unblocks a fresh generation/epoch budget.
	recNewEpoch := rec4
	recNewEpoch.EffectKey = "eff-epoch-6"
	recNewEpoch.Epoch = 6
	eligible, _, _, err = st.CheckEffectEligibility(ctx, recNewEpoch, 3)
	if err != nil || !eligible {
		t.Fatalf("expected epoch=6 to be eligible, got eligible=%v err=%v", eligible, err)
	}
}

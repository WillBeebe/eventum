package admin_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/admin"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	_ "modernc.org/sqlite"
)

func loadExampleRegistryAndSuite(t *testing.T) ([]byte, contract.Registry, contract.ScenarioSuite, time.Time) {
	t.Helper()
	rawReg, err := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read example registry: %v", err)
	}
	reg, err := contract.DecodeRegistry(rawReg)
	if err != nil {
		t.Fatalf("decode example registry: %v", err)
	}
	rawCases, err := os.ReadFile(filepath.Join("..", "..", "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read example scenarios: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode example scenarios: %v", err)
	}
	t0, err := contract.ParseUTC(suite.At)
	if err != nil {
		t.Fatalf("parse suite.At: %v", err)
	}
	return rawReg, reg, suite, t0
}

func makeLiveBindings(t *testing.T, reg contract.Registry, graphPath string, exec contract.Executor) *registry.HostBindings {
	t.Helper()
	execCaps, err := exec.Capabilities(context.Background())
	if err != nil {
		t.Fatalf("exec.Capabilities: %v", err)
	}
	claimCaps, err := observe.New(observe.Config{}).Capabilities(context.Background())
	if err != nil {
		t.Fatalf("observe.Capabilities: %v", err)
	}
	claimCaps.WriterLock = true
	claimCaps.ConditionalApply = true
	b := &registry.HostBindings{
		Pipelines: make(map[string]registry.PipelineBinding, len(reg.Targets)),
		Graphs: map[string]registry.GraphBinding{
			"release-local": {
				ResolvedPath: graphPath,
				Capabilities: claimCaps,
			},
		},
	}
	for _, tgt := range reg.Targets {
		dig, err := contract.CanonicalDigest(map[string]string{
			"target":   tgt.ID,
			"pipeline": tgt.Pipeline,
		})
		if err != nil {
			t.Fatalf("digest target %s: %v", tgt.ID, err)
		}
		b.Pipelines[tgt.Pipeline] = registry.PipelineBinding{
			Adapter:       "testkit",
			ContentDigest: dig,
			Capabilities:  execCaps,
		}
	}
	return b
}

func TestBackupVerifyAndPausedRestoreWithActiveHandlesAndGraphsC15(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, suite, t0 := loadExampleRegistryAndSuite(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "live.db")
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}

	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	pol := engine.LocalOperatorPolicyForRegistry(reg, "op.admin", reg.Namespace)
	az, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	polDig, _ := pol.CanonicalDigest()

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:        dbPath,
		RawRegistry:   rawReg,
		Bindings:      makeLiveBindings(t, reg, graphPath, exec),
		Policy:        &pol,
		Authorizer:    az,
		Principal:     "op.admin",
		Clock:         clk,
		Executors:     &engine.ExecutorMap{ByTarget: byTarget},
		Graphs:        map[string]contract.GraphRef{"release": {Namespace: reg.Namespace, GraphID: "release", Epoch: 1, StorageAlias: "release-local", ResolvedPath: graphPath}},
		MaxDrainIters: 64,
	})
	if err != nil {
		t.Fatalf("engine.Open: %v", err)
	}

	// Publish build event so lint:1 and test:1 are actively running (unresolved handles!).
	if _, err := eng.PublishEvent(ctx, "op.admin", testkit.BuildAcceptedEvent(reg.Namespace, "b-backup-1", t0)); err != nil {
		t.Fatalf("PublishEvent: %v", err)
	}
	if starts := exec.DrainNewStarts(); len(starts) != 2 {
		t.Fatalf("expected 2 active starts (lint, test), got %v", starts)
	}

	// Unauthorized backup MUST fail closed (C14).
	backupDir := filepath.Join(tmp, "backup-v1")
	if _, err := admin.Backup(ctx, admin.BackupOptions{
		Store:        eng.Store(),
		DestDir:      backupDir,
		Graphs:       eng.ManagedGraphs(),
		Operator:     "intruder",
		Authorizer:   az,
		PolicyDigest: polDig,
		Clock:        clk,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on unauthorized backup, got %v", err)
	}

	// Authorized consistent backup with PauseBeforeBackup=true and Vestigium graph snapshot.
	bundle, err := admin.Backup(ctx, admin.BackupOptions{
		Store:             eng.Store(),
		DestDir:           backupDir,
		Graphs:            eng.ManagedGraphs(),
		Operator:          "op.admin",
		Justification:     "pre-upgrade snapshot",
		Authorizer:        az,
		PolicyDigest:      polDig,
		Clock:             clk,
		PauseBeforeBackup: true,
	})
	if err != nil {
		t.Fatalf("admin.Backup: %v", err)
	}
	if bundle.Manifest.Schema != admin.BackupSchemaV1 || !bundle.Manifest.PausedOnRestore {
		t.Fatalf("unexpected manifest header: %+v", bundle.Manifest)
	}
	if bundle.Manifest.UnresolvedCount != 2 || len(bundle.Inventory.Effects) != 2 {
		t.Fatalf("expected 2 unresolved active effects in backup inventory, got manifest=%d inv=%+v",
			bundle.Manifest.UnresolvedCount, bundle.Inventory)
	}
	if bundle.Manifest.RegistryDigest == "" || bundle.Manifest.JournalWatermark == 0 {
		t.Fatalf("expected non-empty registry_digest and journal_watermark, got %+v", bundle.Manifest)
	}
	if bundle.Manifest.GraphEpochs["release"] != 1 || bundle.Manifest.GraphDigests["release"] == "" {
		t.Fatalf("expected release graph epoch=1 and canonical digest, got %+v", bundle.Manifest)
	}
	// Verify private file modes (0700 dir, 0600 files).
	if di, err := os.Stat(backupDir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 backup dir, got %v err=%v", di, err)
	}
	if fi, err := os.Stat(bundle.DatabaseFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 backup db, got %v err=%v", fi, err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("close live engine: %v", err)
	}

	// VerifyBackup succeeds cleanly on untampered bundle.
	if _, err := admin.VerifyBackup(ctx, backupDir); err != nil {
		t.Fatalf("VerifyBackup: %v", err)
	}

	// Refusing overwrite on repeated Backup into same DestDir.
	if _, err := admin.Backup(ctx, admin.BackupOptions{
		DBPath:  dbPath,
		DestDir: backupDir,
		Clock:   clk,
	}); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("expected ReasonVersionConflict clobbering existing backup dir, got %v", err)
	}

	// Symlink backup dir MUST fail closed.
	symDir := filepath.Join(tmp, "sym-backup")
	if err := os.Symlink(backupDir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := admin.VerifyBackup(ctx, symDir); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink on symlink backup dir, got %v", err)
	}

	// Tampering 1 byte in backed-up DB or graph MUST fail closed before creating DestDBPath.
	tamperedDir := filepath.Join(tmp, "tampered-backup")
	copyDirTree(t, backupDir, tamperedDir)
	gBytes, _ := os.ReadFile(filepath.Join(tamperedDir, "graphs", "release.json"))
	gBytes = append(gBytes, ' ')
	_ = os.WriteFile(filepath.Join(tamperedDir, "graphs", "release.json"), gBytes, 0o600)
	neverCreatedDB := filepath.Join(tmp, "never-created.db")
	if _, _, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:  tamperedDir,
		DestDBPath: neverCreatedDB,
		Clock:      clk,
	}); !contract.IsReason(err, contract.ReasonCorruptState) {
		t.Fatalf("expected ReasonCorruptState on tampered graph snapshot, got %v", err)
	}
	if _, err := os.Lstat(neverCreatedDB); !os.IsNotExist(err) {
		t.Fatalf("failed restore must never create destination DB, stat err=%v", err)
	}

	// Tampered manifest paused_on_restore=false MUST fail closed.
	tamperedManDir := filepath.Join(tmp, "tampered-manifest")
	copyDirTree(t, backupDir, tamperedManDir)
	badMan := bundle.Manifest
	badMan.PausedOnRestore = false
	badManBytes, _ := json.Marshal(badMan)
	_ = os.WriteFile(filepath.Join(tamperedManDir, "manifest.json"), badManBytes, 0o600)
	if _, err := admin.VerifyBackup(ctx, tamperedManDir); !contract.IsReason(err, contract.ReasonCorruptState) {
		t.Fatalf("expected ReasonCorruptState when paused_on_restore=false, got %v", err)
	}

	// Isolated paused restore into fresh DB + fresh graph file.
	restoredDB := filepath.Join(tmp, "restored", "eventum.db")
	restoredGraph := filepath.Join(tmp, "restored", "release.json")
	restoredStore, rep, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:     backupDir,
		DestDBPath:    restoredDB,
		RestoreGraphs: map[string]string{"release": restoredGraph},
		Operator:      "op.admin",
		Justification: "isolated recovery drill",
		Authorizer:    az,
		PolicyDigest:  polDig,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("admin.Restore: %v", err)
	}
	if !rep.Paused || rep.Inventory.TotalUnresolved != 2 || len(rep.Inventory.Effects) != 2 {
		t.Fatalf("expected paused restore with 2 unresolved handles, got %+v", rep)
	}
	if rep.RestoredGraphs["release"] != restoredGraph {
		t.Fatalf("expected restored graph path %q, got %+v", restoredGraph, rep.RestoredGraphs)
	}
	if err := restoredStore.Close(); err != nil {
		t.Fatalf("close restored store: %v", err)
	}

	// Reopening restored DB inside Engine with a brand-new executor MUST stay paused
	// and emit ZERO spurious external sends (C15).
	freshExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	freshByTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		freshByTarget[tgt.ID] = freshExec
	}
	engRestored, err := engine.Open(ctx, engine.Config{
		DBPath:     restoredDB,
		Policy:     &pol,
		Authorizer: az,
		Principal:  "op.admin",
		Clock:      clk,
		Executors:  &engine.ExecutorMap{ByTarget: freshByTarget},
	})
	if err != nil {
		t.Fatalf("engine.Open on restored DB: %v", err)
	}
	defer func() { _ = engRestored.Close() }()

	recSum, err := engRestored.RecoverOnStartup(ctx)
	if err != nil {
		t.Fatalf("RecoverOnStartup on restored DB: %v", err)
	}
	if !recSum.Paused {
		t.Fatalf("expected restored engine to remain paused on startup, got %+v", recSum)
	}
	if starts := freshExec.AllStarts(); len(starts) != 0 {
		t.Fatalf("paused restored engine must emit ZERO spurious external starts, got %v", starts)
	}
	// Verify existing dest DB rejection on second restore.
	if _, _, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:  backupDir,
		DestDBPath: restoredDB,
		Clock:      clk,
	}); !contract.IsReason(err, contract.ReasonVersionConflict) {
		t.Fatalf("expected ReasonVersionConflict restoring over existing DB, got %v", err)
	}
}

func TestRestoreRejectsNewerSchemaAndInterruptedMigrationC15(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	// Create a baseline valid Eventum store and backup.
	srcDB := filepath.Join(tmp, "src.db")
	st, err := store.Open(ctx, srcDB, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	baseBackup := filepath.Join(tmp, "base-backup")
	bundle, err := admin.Backup(ctx, admin.BackupOptions{
		Store:   st,
		DestDir: baseBackup,
		Clock:   clk,
	})
	if err != nil {
		t.Fatalf("admin.Backup: %v", err)
	}
	_ = st.Close()

	// Case 1: Newer SQLite user_version (99) with matching SHA-256 and spoofed manifest v1 -> ReasonSchemaIncompatible.
	newerDir := filepath.Join(tmp, "newer-schema-backup")
	copyDirTree(t, baseBackup, newerDir)
	newerDB := filepath.Join(newerDir, "eventum.db")
	rawDB, err := sql.Open("sqlite", newerDB)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA user_version = 99`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("bump user_version: %v", err)
	}
	_ = rawDB.Close()
	updateBackupManifestDBHash(t, newerDir, bundle.Manifest, 1)

	dest1 := filepath.Join(tmp, "dest-newer.db")
	if _, _, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:  newerDir,
		DestDBPath: dest1,
		Clock:      clk,
	}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("expected ReasonSchemaIncompatible on newer SQLite user_version=99, got %v", err)
	}
	if _, err := os.Lstat(dest1); !os.IsNotExist(err) {
		t.Fatalf("incompatible schema restore must not leave destination file, stat err=%v", err)
	}

	// Case 2: Interrupted migration (application_id set, tables present, user_version == 0).
	interruptedDir := filepath.Join(tmp, "interrupted-migration-backup")
	copyDirTree(t, baseBackup, interruptedDir)
	intDB := filepath.Join(interruptedDir, "eventum.db")
	rawDB2, err := sql.Open("sqlite", intDB)
	if err != nil {
		t.Fatalf("open sqlite2: %v", err)
	}
	if _, err := rawDB2.ExecContext(ctx, `PRAGMA user_version = 0`); err != nil {
		_ = rawDB2.Close()
		t.Fatalf("reset user_version=0: %v", err)
	}
	_ = rawDB2.Close()
	updateBackupManifestDBHash(t, interruptedDir, bundle.Manifest, 1)

	dest2 := filepath.Join(tmp, "dest-interrupted.db")
	if _, _, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:  interruptedDir,
		DestDBPath: dest2,
		Clock:      clk,
	}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("expected ReasonSchemaIncompatible on interrupted migration (user_version=0 with tables), got %v", err)
	}
	if _, err := os.Lstat(dest2); !os.IsNotExist(err) {
		t.Fatalf("interrupted migration restore must not leave destination file, stat err=%v", err)
	}

	// Case 3: Corrupt migration checksum in schema_migrations.
	corruptMigDir := filepath.Join(tmp, "corrupt-mig-backup")
	copyDirTree(t, baseBackup, corruptMigDir)
	cmDB := filepath.Join(corruptMigDir, "eventum.db")
	rawDB3, err := sql.Open("sqlite", cmDB)
	if err != nil {
		t.Fatalf("open sqlite3: %v", err)
	}
	if _, err := rawDB3.ExecContext(ctx, `UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1`); err != nil {
		_ = rawDB3.Close()
		t.Fatalf("tamper schema_migrations: %v", err)
	}
	_ = rawDB3.Close()
	updateBackupManifestDBHash(t, corruptMigDir, bundle.Manifest, 1)

	if _, err := admin.VerifyBackup(ctx, corruptMigDir); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("expected ReasonSchemaIncompatible on tampered migration checksum, got %v", err)
	}
}

func TestBoundedTelemetrySanitizationAndAlertsC14(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	// Verify credential & control-char redaction.
	dirty := "failed auth\nAuthorization: Bearer topsecret_token_999 token=abc12345 secret=\"my-secret\" api_key=sk_live_xyz\r\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
	clean := admin.SanitizeDiagnostic(dirty, 240)
	for _, leaked := range []string{"topsecret_token_999", "abc12345", "my-secret", "sk_live_xyz", "MIIE", "\n", "\r"} {
		if strings.Contains(clean, leaked) {
			t.Fatalf("SanitizeDiagnostic leaked %q in %q", leaked, clean)
		}
	}
	if !strings.Contains(clean, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in %q", clean)
	}

	// Verify bounded StatusReport validation rejects dynamic IDs & secret values.
	validRep := contract.StatusReport{
		Paused:           true,
		JournalWatermark: 42,
		UnknownEffects:   2,
		DeadLetters:      1,
		MaxStaleAgeS:     7200,
		TimerLatenessS:   120,
		EvaluatedAt:      t0,
		DiskFreeBytes:    50 << 20,
		EffectsByStatus:  map[string]int{"pending": 3, "unknown": 2},
		Capabilities:     map[string]string{"mode": "local", "verify": "accepted", "disk_guard": "enabled"},
	}
	if err := admin.ValidateBoundedStatus(validRep); err != nil {
		t.Fatalf("ValidateBoundedStatus valid failed: %v", err)
	}

	// Dynamic 64-hex key as metric label MUST be rejected.
	badStatus := validRep
	badStatus.EffectsByStatus = map[string]int{
		strings.Repeat("a", 64): 1,
	}
	if err := admin.ValidateBoundedStatus(badStatus); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected ReasonInvalidID for 64-hex status label, got %v", err)
	}

	badCap := validRep
	badCap.Capabilities = map[string]string{
		"note": "Bearer leaked_secret_token",
	}
	if err := admin.ValidateBoundedStatus(badCap); !contract.IsReason(err, contract.ReasonUnauthorized) {
		t.Fatalf("expected ReasonUnauthorized for secret in capability value, got %v", err)
	}

	// CollectMetrics generates sorted critical-first alerts with bounded fields.
	snap, err := admin.CollectMetrics(ctx, validRep, 2048, admin.MetricsOptions{
		MinDiskFreeBytes:  100 << 20,
		MaxJournalBytes:   1024,
		MaxStaleAgeWarnS:  3600,
		MaxTimerLagWarnS:  60,
		ClockRegressed:    true,
		ClockSkewS:        45,
		DiskFreeThreshold: true,
	})
	if err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}
	gotCodes := make(map[string]string, len(snap.Alerts))
	for _, a := range snap.Alerts {
		gotCodes[a.Code] = a.Severity
	}
	for _, want := range []string{"clock_regression", "disk_low", "journal_full", "unknown_effects", "dead_letters", "runtime_paused", "stale_age_exceeded", "timer_lag"} {
		if _, ok := gotCodes[want]; !ok {
			t.Fatalf("expected alert %q in %+v", want, snap.Alerts)
		}
	}
	if snap.Alerts[0].Severity != "critical" {
		t.Fatalf("expected critical alerts ordered before warnings, got %+v", snap.Alerts)
	}

	// Verify real OS DiskFreeBytes works on temp dir.
	free, err := admin.DiskFreeBytes(t.TempDir())
	if err != nil || free == 0 {
		t.Fatalf("expected positive DiskFreeBytes on temp dir, got free=%d err=%v", free, err)
	}
}

func TestWatcherAdoptionAndRollbackHandoverC13C15(t *testing.T) {
	ctx := context.Background()
	rawReg, reg, suite, t0 := loadExampleRegistryAndSuite(t)
	tmp := t.TempDir()
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}

	obs := observe.New(observe.Config{})
	pol := engine.LocalOperatorPolicyForRegistry(reg, "op.admin", reg.Namespace)
	az, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	polDig, _ := pol.CanonicalDigest()

	// Step 1: Simulate old watcher holding <graph>.recheck.lock.
	oldWatcherLock, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("old watcher AcquireSchedulerLock: %v", err)
	}
	// Forward adoption MUST fail closed with ReasonLockHeld while old watcher holds lock (C13).
	atExpiry := t0.Add(21600 * time.Second)
	if _, err := admin.AdoptWatcher(ctx, admin.AdoptOptions{
		RawRegistry:  rawReg,
		GraphID:      "release",
		GraphPath:    graphPath,
		At:           atExpiry,
		Operator:     "op.admin",
		Authorizer:   az,
		PolicyDigest: polDig,
		Observer:     obs,
	}); !contract.IsReason(err, contract.ReasonLockHeld) {
		_ = oldWatcherLock.Release()
		t.Fatalf("expected ReasonLockHeld while old watcher holds lock, got %v", err)
	}

	// Step 2: Stop old watcher (release lock) -> AdoptWatcher compares offline plans,
	// acquires lock cleanly, and blocks any competing watcher while held.
	if err := oldWatcherLock.Release(); err != nil {
		t.Fatalf("old watcher Release: %v", err)
	}
	adoptRep, err := admin.AdoptWatcher(ctx, admin.AdoptOptions{
		RawRegistry:  rawReg,
		GraphID:      "release",
		GraphPath:    graphPath,
		At:           atExpiry,
		Operator:     "op.admin",
		Authorizer:   az,
		PolicyDigest: polDig,
		Observer:     obs,
	})
	if err != nil {
		t.Fatalf("AdoptWatcher: %v", err)
	}
	if !adoptRep.Parity.ParityOK || adoptRep.GraphDigest == "" || adoptRep.Lock == nil {
		t.Fatalf("unexpected AdoptReport: %+v", adoptRep)
	}
	if _, err := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonLockHeld) {
		_ = adoptRep.Lock.Release()
		t.Fatalf("expected competing watcher blocked while AdoptReport.Lock held, got %v", err)
	}
	if err := adoptRep.Lock.Release(); err != nil {
		t.Fatalf("release adopt lock: %v", err)
	}

	// Step 3: Start Eventum Engine with exclusive scheduler lock + an active external effect in flight.
	dbPath := filepath.Join(tmp, "handover.db")
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	byTarget := make(map[string]contract.Executor, len(reg.Targets))
	for _, tgt := range reg.Targets {
		byTarget[tgt.ID] = exec
	}
	eng, err := engine.Open(ctx, engine.Config{
		DBPath:                dbPath,
		RawRegistry:           rawReg,
		Bindings:              makeLiveBindings(t, reg, graphPath, exec),
		Policy:                &pol,
		Authorizer:            az,
		Principal:             "op.admin",
		Clock:                 clk,
		Executors:             &engine.ExecutorMap{ByTarget: byTarget},
		AcquireSchedulerLocks: true,
	})
	if err != nil {
		t.Fatalf("engine.Open with scheduler lock: %v", err)
	}
	if _, err := eng.PublishEvent(ctx, "op.admin", testkit.BuildAcceptedEvent(reg.Namespace, "b-handover", t0)); err != nil {
		_ = eng.Close()
		t.Fatalf("PublishEvent: %v", err)
	}
	// Confirm old watcher cannot acquire lock while Eventum owns it.
	if _, err := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonLockHeld) {
		_ = eng.Close()
		t.Fatalf("expected ReasonLockHeld while Engine owns graph lock, got %v", err)
	}

	// Unauthorized rollback MUST fail closed without pausing or releasing lock.
	invOut := filepath.Join(tmp, "exported-handles.json")
	if _, err := admin.RollbackToWatcher(ctx, eng, admin.RollbackOptions{
		Operator:         "intruder",
		Justification:    "unauthorized rollback",
		InventoryOutPath: invOut,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		_ = eng.Close()
		t.Fatalf("expected ErrKindDenied on unauthorized rollback, got %v", err)
	}

	// Step 4: Execute safe rollback handover (pause -> drain -> export handles -> close & release lock last -> verify lock free).
	rbRep, err := admin.RollbackToWatcher(ctx, eng, admin.RollbackOptions{
		Operator:         "op.admin",
		Justification:    "rolling back to legacy watcher",
		InventoryOutPath: invOut,
		DrainBeforeClose: true,
		VerifyLockFree:   true,
		Observer:         obs,
	})
	if err != nil {
		t.Fatalf("RollbackToWatcher: %v", err)
	}
	if !rbRep.Paused || !rbRep.LockVerifiedFree || rbRep.Inventory.TotalUnresolved != 2 {
		t.Fatalf("unexpected RollbackReport: %+v", rbRep)
	}
	fi, err := os.Stat(invOut)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 exported handles file, got %v err=%v", fi, err)
	}
	// Verify remote work was NOT cancelled by shutdown/handover and DB is durably paused + audited.
	stRO, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("reopen DB read-only: %v", err)
	}
	defer func() { _ = stRO.Close() }()
	pVal, ok, err := stRO.GetRuntimeState(ctx, "paused")
	if err != nil || !ok || pVal != "true" {
		t.Fatalf("expected durable paused=true after rollback, got ok=%v val=%q err=%v", ok, pVal, err)
	}
	audits, err := stRO.ListAudit(ctx, reg.Namespace, 0, 100)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundAudit := false
	for _, a := range audits {
		if a.Action == "watcher_rollback_handover" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected watcher_rollback_handover audit entry, got %+v", audits)
	}
	// Verify previous watcher can immediately reacquire <graph>.recheck.lock cleanly.
	reacquired, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("previous watcher failed to reacquire lock after rollback: %v", err)
	}
	_ = reacquired.Release()
}

func copyDirTree(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dst, err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("readdir %s: %v", src, err)
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			copyDirTree(t, sp, dp)
			continue
		}
		b, err := os.ReadFile(sp)
		if err != nil {
			t.Fatalf("read %s: %v", sp, err)
		}
		if err := os.WriteFile(dp, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", dp, err)
		}
	}
}

func updateBackupManifestDBHash(t *testing.T, dir string, base contract.BackupManifest, schemaVer int) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "eventum.db"))
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	sum := sha256.Sum256(b)
	base.DatabaseSHA256 = contract.Digest(hex.EncodeToString(sum[:]))
	base.SchemaVersion = schemaVer
	mb, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

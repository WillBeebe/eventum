package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/admin"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func shortTestSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "evcli-*")
	if err != nil {
		t.Fatalf("MkdirTemp socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s", name)
}

func TestCLIValidateAndSimulateJoin(t *testing.T) {
	ctx := context.Background()
	regPath := filepath.Join("..", "..", "examples", "registry.json")
	casesPath := filepath.Join("..", "..", "examples", "scenarios.json")

	var out, errBuf bytes.Buffer
	code := run(ctx, []string{"validate", "--registry", regPath, "--offline"}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("validate failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var valRep contract.ValidateReport
	if err := json.Unmarshal(out.Bytes(), &valRep); err != nil || !valRep.Valid {
		t.Fatalf("expected valid ValidateReport, got %q err=%v", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"simulate", "--registry", regPath, "--cases", casesPath}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("simulate all 6 scenarios failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var simOut struct {
		Results []testkit.CaseRunResult  `json:"results"`
		Traces  []contract.TraceDocument `json:"traces"`
	}
	if err := json.Unmarshal(out.Bytes(), &simOut); err != nil {
		t.Fatalf("decode simulate output: %v", err)
	}
	if len(simOut.Results) != 6 {
		t.Fatalf("expected 6 golden scenario results, got %d", len(simOut.Results))
	}
	for _, r := range simOut.Results {
		if !r.Passed() {
			t.Fatalf("scenario %q failed: %s", r.CaseID, testkit.FormatStepMismatches(r.Mismatches))
		}
	}
}

func TestCLIPlanOfflineAndLiveReadOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	regPath := filepath.Join("..", "..", "examples", "registry.json")
	casesPath := filepath.Join("..", "..", "examples", "scenarios.json")
	rawCases, err := os.ReadFile(casesPath)
	if err != nil {
		t.Fatalf("read scenarios: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("init vestigium graph: %v", err)
	}
	beforeBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read graph before plan: %v", err)
	}

	// Offline `eventum plan` without explicit --at must fail closed with invalid_timestamp.
	var out, errBuf bytes.Buffer
	code := run(ctx, []string{
		"plan",
		"--registry", regPath,
		"--graph", "release",
		"--graph-file", graphPath,
	}, &out, &errBuf, nil)
	if code == 0 {
		t.Fatalf("offline plan without --at must fail closed, got exit 0 stdout=%s", out.String())
	}

	// Offline `eventum plan` at exact assessment expiry (t0 + 21600s = 15:00:00Z).
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{
		"plan",
		"--registry", regPath,
		"--graph", "release",
		"--graph-file", graphPath,
		"--at", "2030-01-01T15:00:00Z",
	}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("offline plan failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep contract.PlanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode PlanReport: %v", err)
	}
	if rep.GraphID != "release" || len(rep.StaleSet) != 1 || rep.StaleSet[0] != "assessment" || len(rep.ReadyFrontier) != 1 || rep.ReadyFrontier[0] != "assessment" || rep.EstimatedStarts != 1 {
		t.Fatalf("unexpected offline PlanReport: %+v", rep)
	}

	// Verify strictly read-only: graph file unchanged and no lock file created.
	afterBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read graph after plan: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("offline plan mutated graph file")
	}
	if _, err := os.Lstat(graphPath + ".recheck.lock"); !os.IsNotExist(err) {
		t.Fatalf("offline plan must never create scheduler lock file, stat err=%v", err)
	}

	// Live `eventum plan --socket ...` over authenticated local Unix socket.
	dbPath := filepath.Join(tmp, "plan.db")
	sockPath := shortTestSocketPath(t, "p.sock")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	execMap := &engine.ExecutorMap{
		ByTarget: map[string]contract.Executor{
			"lint":             exec,
			"test":             exec,
			"report":           exec,
			"check-build":      exec,
			"check-compat":     exec,
			"check-assessment": exec,
		},
	}

	readyCh := make(chan string, 1)
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(ctx, []string{
			"serve",
			"--db", dbPath,
			"--socket", sockPath,
			"--registry", regPath,
			"--offline",
		}, &srvOut, &srvErr, &serveHooks{
			executors: execMap,
			clock:     clk,
			graphs: map[string]contract.GraphRef{
				"release": {
					Namespace:    "demo",
					GraphID:      "release",
					Epoch:        1,
					StorageAlias: "release-local",
					ResolvedPath: graphPath,
				},
			},
			readyCh: readyCh,
		})
	}()

	select {
	case <-readyCh:
	case code := <-srvDone:
		t.Fatalf("serve exited early code=%d stderr=%s", code, srvErr.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{
		"plan",
		"--socket", sockPath,
		"--graph", "release",
		"--at", "2030-01-01T15:00:00Z",
	}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("live socket plan failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var liveRep contract.PlanReport
	if err := json.Unmarshal(out.Bytes(), &liveRep); err != nil {
		t.Fatalf("decode live PlanReport: %v", err)
	}
	if len(liveRep.ReadyFrontier) != 1 || liveRep.ReadyFrontier[0] != "assessment" {
		t.Fatalf("unexpected live PlanReport: %+v", liveRep)
	}

	cancel()
	if code := <-srvDone; code != 0 {
		t.Fatalf("serve exit code=%d stderr=%s", code, srvErr.String())
	}
}

func TestCLIServePublishExplainReplayFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "cli.db")
	sockPath := shortTestSocketPath(t, "e.sock")
	regPath := filepath.Join("..", "..", "examples", "registry.json")
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	execResolver := &engine.ExecutorMap{
		ByTarget: map[string]contract.Executor{
			"lint":   exec,
			"test":   exec,
			"report": exec,
		},
	}

	readyCh := make(chan string, 1)
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(ctx, []string{
			"serve",
			"--db", dbPath,
			"--socket", sockPath,
			"--registry", regPath,
			"--offline",
		}, &srvOut, &srvErr, &serveHooks{
			executors: execResolver,
			clock:     clk,
			readyCh:   readyCh,
		})
	}()

	var boundSock string
	select {
	case boundSock = <-readyCh:
	case code := <-srvDone:
		t.Fatalf("serve exited early code=%d stderr=%s", code, srvErr.String())
	}
	if boundSock != sockPath {
		t.Fatalf("unexpected socket path %q != %q", boundSock, sockPath)
	}

	// Status RPC
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"status", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("status failed: %s", errBuf.String())
	}

	// Publish raw JSON event file via CLI
	evFile := filepath.Join(tmp, "ev.json")
	evBytes, _ := json.Marshal(testkit.BuildAcceptedEvent("demo", "cli-b1", t0))
	if err := os.WriteFile(evFile, evBytes, 0o600); err != nil {
		t.Fatalf("write evFile: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"publish", "--socket", sockPath, "--file", evFile}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("publish failed: %s", errBuf.String())
	}
	var pubRes engine.PublishResult
	if err := json.Unmarshal(out.Bytes(), &pubRes); err != nil || pubRes.Drain.Starts != 2 {
		t.Fatalf("expected 2 initial starts (lint, test), got %q err=%v", out.String(), err)
	}

	// Pause, dead list, resume via CLI
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"pause", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("pause failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"dead", "list", "--socket", sockPath, "--namespace", "demo"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("dead list failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"resume", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("resume failed: %s", errBuf.String())
	}

	// Cleanly stop server before opening read-only replay.
	cancel()
	if code := <-srvDone; code != 0 {
		t.Fatalf("serve exit code=%d stderr=%s", code, srvErr.String())
	}

	// Replay on persisted DB without touching live DB.
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"replay", "--db", dbPath, "--case", "cli-test"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("replay failed: %s", errBuf.String())
	}
	var tr contract.TraceDocument
	if err := json.Unmarshal(out.Bytes(), &tr); err != nil || err != contract.ValidateTrace(tr) {
		t.Fatalf("invalid replay trace output %q err=%v", out.String(), err)
	}
}

func TestCLIAdminBackupRestoreRedriveResolveMetricsC07C08C14C15(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "ops.db")
	sockPath := shortTestSocketPath(t, "o.sock")
	graphPath := filepath.Join(tmp, "release.json")
	regPath := filepath.Join("..", "..", "examples", "registry.json")
	casesPath := filepath.Join("..", "..", "examples", "scenarios.json")

	rawCases, err := os.ReadFile(casesPath)
	if err != nil {
		t.Fatalf("read scenarios: %v", err)
	}
	suite, err := contract.DecodeScenarios(rawCases)
	if err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("init graph: %v", err)
	}

	t0, _ := contract.ParseUTC(suite.At)
	clk := testkit.NewFakeClock(t0)
	faults := testkit.NewFaultController()
	execCfg := testkit.DefaultExecutorConfig() // LookupByKey=false -> EffectUnknown on FaultAfterAcceptNoHandle
	exec := testkit.NewScriptedExecutor(clk, faults, execCfg)
	execMap := &engine.ExecutorMap{
		ByTarget: map[string]contract.Executor{
			"lint":             exec,
			"test":             exec,
			"report":           exec,
			"check-build":      exec,
			"check-compat":     exec,
			"check-assessment": exec,
		},
	}

	readyCh := make(chan string, 1)
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(ctx, []string{
			"serve",
			"--db", dbPath,
			"--socket", sockPath,
			"--registry", regPath,
			"--offline",
		}, &srvOut, &srvErr, &serveHooks{
			executors: execMap,
			clock:     clk,
			graphs: map[string]contract.GraphRef{
				"release": {
					Namespace:    "demo",
					GraphID:      "release",
					Epoch:        1,
					StorageAlias: "release-local",
					ResolvedPath: graphPath,
				},
			},
			readyCh: readyCh,
		})
	}()

	select {
	case <-readyCh:
	case code := <-srvDone:
		t.Fatalf("serve exited early code=%d stderr=%s", code, srvErr.String())
	}

	// Publish event 1 with FaultAfterAcceptNoHandle armed -> leaves lint:1 in sending until recovery,
	// so restart once to trigger EffectUnknown cleanly.
	ev1File := filepath.Join(tmp, "ev1.json")
	ev1Bytes, _ := json.Marshal(testkit.BuildAcceptedEvent("demo", "cli-unk-1", t0))
	_ = os.WriteFile(ev1File, ev1Bytes, 0o600)
	faults.ArmOnce(contract.FaultAfterAcceptNoHandle)
	var out, errBuf bytes.Buffer
	_ = run(ctx, []string{"publish", "--socket", sockPath, "--file", ev1File}, &out, &errBuf, nil)
	faults.Reset()

	// Stop and restart daemon to run RecoverOnStartup -> transitions sending effect to EffectUnknown.
	cancel()
	if code := <-srvDone; code != 0 {
		t.Fatalf("serve1 exit code=%d stderr=%s", code, srvErr.String())
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	readyCh2 := make(chan string, 1)
	srvOut.Reset()
	srvErr.Reset()
	srvDone2 := make(chan int, 1)
	go func() {
		srvDone2 <- run(ctx2, []string{
			"serve",
			"--db", dbPath,
			"--socket", sockPath,
			"--registry", regPath,
			"--offline",
		}, &srvOut, &srvErr, &serveHooks{
			executors: execMap,
			clock:     clk,
			graphs: map[string]contract.GraphRef{
				"release": {
					Namespace:    "demo",
					GraphID:      "release",
					Epoch:        1,
					StorageAlias: "release-local",
					ResolvedPath: graphPath,
				},
			},
			readyCh: readyCh2,
		})
	}()
	select {
	case <-readyCh2:
	case code := <-srvDone2:
		t.Fatalf("serve2 exited early code=%d stderr=%s", code, srvErr.String())
	}

	// 1. `eventum metrics --max-journal-bytes 1` MUST report live JournalBytes > 0
	//    and emit both critical unknown_effects and journal_full alerts.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"metrics", "--socket", sockPath, "--max-journal-bytes", "1"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("metrics failed: %s", errBuf.String())
	}
	var mSnap admin.MetricsSnapshot
	if err := json.Unmarshal(out.Bytes(), &mSnap); err != nil {
		t.Fatalf("decode MetricsSnapshot: %v", err)
	}
	if mSnap.UnknownEffects != 1 || mSnap.JournalBytes <= 0 {
		t.Fatalf("expected 1 unknown effect and live JournalBytes > 0 in metrics, got %+v", mSnap)
	}
	foundUnkAlert := false
	foundJournalAlert := false
	for _, a := range mSnap.Alerts {
		if a.Code == "unknown_effects" && a.Severity == "critical" {
			foundUnkAlert = true
		}
		if a.Code == "journal_full" && a.Severity == "critical" {
			foundJournalAlert = true
		}
	}
	if !foundUnkAlert || !foundJournalAlert {
		t.Fatalf("expected critical unknown_effects and journal_full alerts, got %+v", mSnap.Alerts)
	}

	// Export handles read-only to discover the unknown effect key.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"export-handles", "--db", dbPath, "--namespace", "demo"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("export-handles failed: %s", errBuf.String())
	}
	var inv admin.HandleInventory
	if err := json.Unmarshal(out.Bytes(), &inv); err != nil {
		t.Fatalf("decode HandleInventory: %v", err)
	}
	var unkEff admin.UnresolvedEffectSummary
	for _, e := range inv.Effects {
		if e.Status == contract.EffectUnknown {
			unkEff = e
			break
		}
	}
	unkEffKey := unkEff.EffectKey
	if unkEffKey == "" {
		t.Fatalf("expected EffectUnknown in exported handles, got %+v", inv)
	}

	// 2. `eventum redrive --dry-run=false` WITHOUT --confirm MUST fail closed!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{
		"redrive", "--socket", sockPath, "--key", string(unkEffKey), "--dry-run=false", "--justification", "no confirm",
	}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("redrive without --confirm must fail closed")
	}
	// Even WITH --confirm, redriving an EffectUnknown MUST fail closed!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{
		"redrive", "--socket", sockPath, "--key", string(unkEffKey), "--dry-run=false", "--confirm", "--justification", "bad unknown redrive",
	}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("redrive of EffectUnknown must fail closed")
	}

	// 3. `eventum resolve --effect <unk> --receipt forged` MUST fail closed!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{
		"resolve", "--socket", sockPath, "--effect", string(unkEffKey), "--receipt", "forged-rcpt-001", "--justification", "forged receipt",
	}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("resolve with forged receipt must fail closed")
	}

	// Accept the exact interrupted handle in executor & write Evidence JSON matching handle + receipt -> resolve succeeds!
	unkHandle := contract.Handle(unkEff.TargetID + ":1")
	if _, err := exec.Accept(unkHandle); err != nil {
		t.Fatalf("exec.Accept(%s): %v", unkHandle, err)
	}
	realReceipt := "testkit:" + string(unkHandle) + ":att1"
	evProofFile := filepath.Join(tmp, "proof.json")
	proofBytes, _ := json.Marshal(contract.Evidence{Handle: unkHandle, ReceiptRef: realReceipt, Verified: false})
	_ = os.WriteFile(evProofFile, proofBytes, 0o600)

	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{
		"resolve", "--socket", sockPath,
		"--effect", string(unkEffKey),
		"--receipt", realReceipt,
		"--evidence", evProofFile,
		"--status", "accepted",
		"--justification", "verified live receipt",
	}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("resolve with verified live receipt failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	// 4. Trigger a permanent failure dead-letter and verify dry-run vs confirmed redrive.
	ev2File := filepath.Join(tmp, "ev2.json")
	ev2Bytes, _ := json.Marshal(testkit.BuildAcceptedEvent("demo", "cli-dl-1", t0))
	_ = os.WriteFile(ev2File, ev2Bytes, 0o600)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"publish", "--socket", sockPath, "--file", ev2File}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("publish ev2: %s", errBuf.String())
	}
	failHandle := contract.Handle("lint:2")
	if _, ok := exec.CommandFor(failHandle); !ok {
		failHandle = "lint:1"
	}
	if _, err := exec.Fail(failHandle, contract.ErrKindPermanent, contract.ReasonFailed); err != nil {
		t.Fatalf("fail %s: %v", failHandle, err)
	}
	// Trigger drain via resume (or publish) to record dead letter.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"resume", "--socket", sockPath}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("resume drain: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"dead", "list", "--socket", sockPath, "--namespace", "demo"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("dead list: %s", errBuf.String())
	}
	var dls []contract.DeadLetterRecord
	if err := json.Unmarshal(out.Bytes(), &dls); err != nil || len(dls) != 1 {
		t.Fatalf("expected 1 dead letter, got %q err=%v", out.String(), err)
	}

	// Dry-run redrive succeeds with zero mutations.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{"redrive", "--socket", sockPath, "--key", string(dls[0].DeadLetterKey), "--dry-run=true"}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("redrive dry-run failed: %s", errBuf.String())
	}
	// Confirmed live redrive succeeds!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx2, []string{
		"redrive", "--socket", sockPath,
		"--key", string(dls[0].DeadLetterKey),
		"--dry-run=false",
		"--confirm",
		"--justification", "retrying after operator fix",
	}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("confirmed redrive failed: %s", errBuf.String())
	}

	// 5. Cleanly stop daemon, run offline `eventum backup` and `eventum restore` verifying paused=true!
	cancel2()
	if code := <-srvDone2; code != 0 {
		t.Fatalf("serve2 exit code=%d stderr=%s", code, srvErr.String())
	}

	backupDir := filepath.Join(tmp, "cli-backup")
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"backup", "--db", dbPath, "--dest", backupDir, "--graph", "release=" + graphPath, "--pause",
	}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("cli backup failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	restoredDB := filepath.Join(tmp, "cli-restored", "eventum.db")
	restoredGraph := filepath.Join(tmp, "cli-restored", "release.json")
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"restore", "--from", backupDir, "--db", restoredDB, "--restore-graph", "release=" + restoredGraph,
	}, &out, &errBuf, nil); code != 0 {
		t.Fatalf("cli restore failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var restRep admin.RestoreReport
	if err := json.Unmarshal(out.Bytes(), &restRep); err != nil || !restRep.Paused || restRep.RestoredGraphs["release"] != restoredGraph {
		t.Fatalf("unexpected CLI RestoreReport: %q err=%v", out.String(), err)
	}
}

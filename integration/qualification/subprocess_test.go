package qualification

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/vestigium"
)

const (
	envSubMode      = "EVENTUM_QUAL_SUBPROCESS_MODE"
	envSubDB        = "EVENTUM_QUAL_DB"
	envSubExecState = "EVENTUM_QUAL_EXEC_STATE"
	envSubGraph     = "EVENTUM_QUAL_GRAPH"
	envSubFault     = "EVENTUM_QUAL_FAULT"
	envSubIdem      = "EVENTUM_QUAL_IDEM"
	envSubLookup    = "EVENTUM_QUAL_LOOKUP"
	envSubAt        = "EVENTUM_QUAL_AT"
)

type sigkillCrashHook struct {
	target contract.FaultPoint
	fired  atomic.Bool
}

func (h *sigkillCrashHook) OnFaultPoint(_ context.Context, point contract.FaultPoint) error {
	if point == h.target && h.fired.CompareAndSwap(false, true) {
		hardCrashSelf()
	}
	return nil
}

// TestQualificationSubprocessHelper is the child-process entry point invoked via
// os.Args[0] for real OS SIGKILL crash and cross-process flock contention tests.
// During normal `go test` runs (when EVENTUM_QUAL_SUBPROCESS_MODE is empty), it
// returns immediately with zero side effects.
func TestQualificationSubprocessHelper(t *testing.T) {
	mode := os.Getenv(envSubMode)
	if mode == "" {
		return
	}
	ctx := context.Background()
	switch mode {
	case "crash_workflow":
		runSubprocessCrashWorkflow(ctx, t)
	case "crash_maintenance":
		runSubprocessCrashMaintenance(ctx, t)
	case "hold_lock":
		runSubprocessHoldLock(ctx, t)
	case "try_lock":
		runSubprocessTryLock(ctx, t)
	default:
		t.Fatalf("unknown subprocess mode %q", mode)
	}
}

func runSubprocessCrashWorkflow(ctx context.Context, t *testing.T) {
	t0, err := contract.ParseUTC(os.Getenv(envSubAt))
	if err != nil {
		t.Fatalf("parse at: %v", err)
	}
	clk := testkit.NewFakeClock(t0)
	hook := &sigkillCrashHook{target: contract.FaultPoint(os.Getenv(envSubFault))}
	idem := os.Getenv(envSubIdem) == "1"
	lookup := os.Getenv(envSubLookup) == "1"
	exec := newFileBackedExecutor(os.Getenv(envSubExecState), clk, hook, idem, lookup, true)
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               os.Getenv(envSubDB),
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		CrashHook:            hook,
		Executors:            allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("subprocess Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	_, err = eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "sub-b1", t0))
	if err != nil {
		t.Fatalf("subprocess PublishEvent returned without SIGKILL: %v", err)
	}
	t.Fatalf("subprocess completed without firing fault %q", hook.target)
}

func runSubprocessCrashMaintenance(ctx context.Context, t *testing.T) {
	rawReg, reg, _, suite, t0 := loadExamples(t)
	_ = suite
	clk := testkit.NewFakeClock(t0)
	hook := &sigkillCrashHook{target: contract.FaultPoint(os.Getenv(envSubFault))}
	exec := newFileBackedExecutor(os.Getenv(envSubExecState), clk, hook, true, true, true)
	graphPath := os.Getenv(envSubGraph)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:      os.Getenv(envSubDB),
		RawRegistry: rawReg,
		Bindings:    makeLiveBindings(t, ctx, reg, graphPath, exec),
		Policy:      &pol,
		Principal:   qualPrincipal,
		Clock:       clk,
		CrashHook:   hook,
		Executors:   allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("subprocess maint Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	// Expire assessment (21600s), launch check-assessment:1, accept it with rev-2 digest,
	// then drain so VerifyAndApply hits the armed SIGKILL fault boundary.
	clk.AdvanceSeconds(21600)
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("subprocess drain expiry: %v", err)
	}
	if _, err := exec.AcceptWithOutput("check-assessment:1", contract.FixtureEvidenceDigest("assessment", 2)); err != nil {
		t.Fatalf("subprocess AcceptWithOutput: %v", err)
	}
	if _, err := eng.Drain(ctx); err != nil {
		t.Fatalf("subprocess drain apply returned without SIGKILL: %v", err)
	}
	t.Fatalf("subprocess maintenance completed without firing fault %q", hook.target)
}

func runSubprocessHoldLock(ctx context.Context, t *testing.T) {
	graphPath := os.Getenv(envSubGraph)
	obs := observe.New(observe.Config{})
	lock, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("subprocess hold_lock AcquireSchedulerLock: %v", err)
	}
	// Signal readiness to parent via stdout (zero wall-clock sleeps).
	_, _ = fmt.Fprintln(os.Stdout, "EVENTUM_LOCK_HELD")
	// Block reading stdin until parent closes pipe or sends SIGKILL.
	_, _ = io.ReadAll(os.Stdin)
	_ = lock.Release()
}

func runSubprocessTryLock(ctx context.Context, t *testing.T) {
	graphPath := os.Getenv(envSubGraph)
	obs := observe.New(observe.Config{})
	lock, err := obs.AcquireSchedulerLock(ctx, graphPath)
	res := struct {
		Acquired bool                `json:"acquired"`
		Reason   contract.ReasonCode `json:"reason,omitempty"`
	}{}
	if err != nil {
		res.Acquired = false
		res.Reason = contract.ReasonOf(err)
	} else {
		res.Acquired = true
		_ = lock.Release()
	}
	b, _ := json.Marshal(res)
	_, _ = fmt.Fprintf(os.Stdout, "EVENTUM_TRYLOCK_JSON=%s\n", string(b))
}

func spawnHelperCmd(t *testing.T, extraEnv []string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestQualificationSubprocessHelper$")
	cmd.Env = append(os.Environ(), extraEnv...)
	return cmd
}

func TestSubprocessSIGKILLCrashBoundariesAndPrefixReplayC02C07(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	// Compute uninterrupted golden baseline final state digest.
	baseDir := t.TempDir()
	baseClk := testkit.NewFakeClock(t0)
	baseExec := newFileBackedExecutor(filepath.Join(baseDir, "exec.json"), baseClk, nil, true, true, true)
	baseDB := filepath.Join(baseDir, "base.db")
	baseEng, err := engine.Open(ctx, engine.Config{
		DBPath:               baseDB,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                baseClk,
		Executors:            allTargetExecMap(reg, baseExec),
	})
	if err != nil {
		t.Fatalf("baseline Open: %v", err)
	}
	if _, err := baseEng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "sub-b1", t0)); err != nil {
		t.Fatalf("baseline PublishEvent: %v", err)
	}
	_, _ = baseExec.AcceptWithOutput("lint:1", "")
	_, _ = baseExec.AcceptWithOutput("test:1", "")
	if _, err := baseEng.Drain(ctx); err != nil {
		t.Fatalf("baseline drain 1: %v", err)
	}
	_, _ = baseExec.AcceptWithOutput("report:1", "")
	if _, err := baseEng.Drain(ctx); err != nil {
		t.Fatalf("baseline drain 2: %v", err)
	}
	_ = baseEng.Close()
	baseTrace := verifyPrefixReplayEquivalence(t, ctx, baseDB, "sigkill-base")

	cases := []struct {
		name       string
		fault      contract.FaultPoint
		idempotent bool
		lookup     bool
		expectUnk  bool
	}{
		{"before_append", contract.FaultBeforeAppend, true, true, false},
		{"after_append", contract.FaultAfterAppend, true, true, false},
		{"before_cursor_commit", contract.FaultBeforeCursorCommit, true, true, false},
		{"after_cursor_commit", contract.FaultAfterCursorCommit, true, true, false},
		{"before_reducer_commit", contract.FaultBeforeReducerCommit, true, true, false},
		{"after_reducer_commit", contract.FaultAfterReducerCommit, true, true, false},
		{"after_sending_no_handle_idempotent", contract.FaultAfterSendingNoHandle, true, true, false},
		{"after_accept_no_handle_idempotent_dedup", contract.FaultAfterAcceptNoHandle, true, true, false},
		{"after_accept_no_handle_non_idempotent_unknown", contract.FaultAfterAcceptNoHandle, false, false, true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "crash.db")
			execStatePath := filepath.Join(dir, "exec.json")
			subPol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

			idemVal := "0"
			if tc.idempotent {
				idemVal = "1"
			}
			lookupVal := "0"
			if tc.lookup {
				lookupVal = "1"
			}
			cmd := spawnHelperCmd(t, []string{
				envSubMode + "=crash_workflow",
				envSubDB + "=" + dbPath,
				envSubExecState + "=" + execStatePath,
				envSubFault + "=" + string(tc.fault),
				envSubIdem + "=" + idemVal,
				envSubLookup + "=" + lookupVal,
				envSubAt + "=" + contract.FormatUTC(t0),
			})
			out, runErr := cmd.CombinedOutput()
			if !isExpectedCrashExit(runErr) {
				t.Fatalf("expected child SIGKILL at %s, got err=%v output=%s", tc.fault, runErr, string(out))
			}

			// Reopen actual on-disk SQLite and file-backed executor in parent after real SIGKILL.
			clk := testkit.NewFakeClock(t0)
			exec := newFileBackedExecutor(execStatePath, clk, nil, tc.idempotent, tc.lookup, true)
			eng, err := engine.Open(ctx, engine.Config{
				DBPath:               dbPath,
				RawRegistry:          rawReg,
				AllowOfflineRegistry: true,
				Policy:               &subPol,
				Principal:            qualPrincipal,
				Clock:                clk,
				Executors:            allTargetExecMap(reg, exec),
			})
			if err != nil {
				t.Fatalf("parent reopen after SIGKILL(%s): %v", tc.fault, err)
			}
			if _, err := eng.RecoverOnStartup(ctx); err != nil {
				_ = eng.Close()
				t.Fatalf("RecoverOnStartup after SIGKILL(%s): %v", tc.fault, err)
			}

			// Re-publish same idempotent event (caller retry after lost response).
			if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "sub-b1", t0)); err != nil {
				_ = eng.Close()
				t.Fatalf("caller retry PublishEvent after SIGKILL(%s): %v", tc.fault, err)
			}

			if tc.expectUnk {
				// Non-idempotent crash after accept: MUST hold slot in EffectUnknown, ZERO blind retries (C07).
				st, err := eng.Status(ctx)
				if err != nil {
					_ = eng.Close()
					t.Fatalf("Status: %v", err)
				}
				if st.UnknownEffects != 1 || st.ActiveSlots < 1 {
					_ = eng.Close()
					t.Fatalf("expected 1 EffectUnknown holding slot, got %+v", st)
				}
				unks, err := eng.Store().ListEffectsByStatus(ctx, contract.EffectUnknown, t0.Add(time.Hour), 10)
				if err != nil || len(unks) != 1 {
					_ = eng.Close()
					t.Fatalf("ListEffectsByStatus(unknown): len=%d err=%v", len(unks), err)
				}
				unkEff := unks[0]
				// Redrive MUST fail closed on EffectUnknown.
				if _, rerr := eng.Redrive(ctx, contract.RedriveRequest{
					Operator:      qualPrincipal,
					Justification: "must block unknown",
					Key:           unkEff.EffectKey,
					DryRun:        false,
				}); !contract.IsReason(rerr, contract.ReasonDispatchUnknown) {
					_ = eng.Close()
					t.Fatalf("expected ReasonDispatchUnknown blocking unknown redrive, got %v", rerr)
				}
				// Resolve with verified receipt from the external run that survived SIGKILL.
				unkHandle := contract.Handle(unkEff.TargetID + ":1")
				rcpt, err := exec.AcceptWithOutput(unkHandle, "")
				if err != nil {
					_ = eng.Close()
					t.Fatalf("AcceptWithOutput(%s): %v", unkHandle, err)
				}
				if err := eng.Resolve(ctx, contract.OperatorResolution{
					EffectKey:     unkEff.EffectKey,
					TargetStatus:  string(contract.EffectAccepted),
					Operator:      qualPrincipal,
					Justification: "reconciled post-SIGKILL external receipt",
					Evidence:      &contract.Evidence{Handle: unkHandle, ReceiptRef: rcpt, Verified: false},
				}); err != nil {
					_ = eng.Close()
					t.Fatalf("Resolve post-SIGKILL unknown: %v", err)
				}
			}

			// Complete all remaining handles until workflow settles to WorkflowSucceeded.
			for iter := 0; iter < 10; iter++ {
				hs, err := exec.Handles()
				if err != nil {
					_ = eng.Close()
					t.Fatalf("exec.Handles: %v", err)
				}
				for _, h := range hs {
					_, _ = exec.AcceptWithOutput(h, "")
				}
				dr, err := eng.Drain(ctx)
				if err != nil {
					_ = eng.Close()
					t.Fatalf("Drain iter %d: %v", iter, err)
				}
				insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
				if len(insts) == 1 && insts[0].Status == contract.WorkflowSucceeded {
					break
				}
				// If a not-started sending effect was requeued with deterministic backoff (1s),
				// advance the injected clock so its NotBefore becomes due.
				if dr.Starts == 0 && dr.Accepted == 0 {
					clk.AdvanceSeconds(2)
				}
			}

			insts, err := eng.Store().ListInstances(ctx, "demo", "", 10)
			if err != nil || len(insts) != 1 || insts[0].Status != contract.WorkflowSucceeded {
				_ = eng.Close()
				t.Fatalf("expected single WorkflowSucceeded after SIGKILL(%s) recovery, got %+v err=%v", tc.fault, insts, err)
			}
			starts, err := exec.AllStarts()
			if err != nil {
				_ = eng.Close()
				t.Fatalf("AllStarts: %v", err)
			}
			slices.Sort(starts)
			if !slices.Equal(starts, []string{"lint", "report", "test"}) {
				_ = eng.Close()
				t.Fatalf("expected exact 1 logical start each [lint report test] after SIGKILL(%s), got %v", tc.fault, starts)
			}
			if err := eng.Close(); err != nil {
				t.Fatalf("Close recovered engine: %v", err)
			}

			// Verify isolated prefix replay equivalence across EVERY journal sequence 1..LatestSeq!
			// Note: FaultAfterSendingNoHandle advances the deterministic clock by +2s for the
			// 1s not-started requeue backoff, shifting CompletedAt timestamps relative to the
			// uninterrupted t0 baseline while preserving identical starts and full prefix replay.
			recTrace := verifyPrefixReplayEquivalence(t, ctx, dbPath, "sigkill-"+tc.name)
			if !tc.expectUnk && tc.fault != contract.FaultAfterSendingNoHandle && recTrace.FinalStateDigest != baseTrace.FinalStateDigest {
				t.Fatalf("recovered FinalStateDigest %s differs from uninterrupted baseline %s after SIGKILL(%s)",
					recTrace.FinalStateDigest, baseTrace.FinalStateDigest, tc.fault)
			}
		})
	}
}

func TestSubprocessSIGKILLTwoStoreVestigiumApplyC11(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rawReg, reg, _, suite, t0 := loadExamples(t)

	faults := []contract.FaultPoint{
		contract.FaultBeforeGraphCommit,
		contract.FaultAfterGraphCommit,
		contract.FaultAfterApplyRecorded,
	}

	for _, fp := range faults {
		fp := fp
		t.Run(string(fp), func(t *testing.T) {
			t.Parallel()
			subPol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "maint.db")
			execStatePath := filepath.Join(dir, "exec.json")
			graphPath := filepath.Join(dir, "release.json")
			if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
				t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
			}

			cmd := spawnHelperCmd(t, []string{
				envSubMode + "=crash_maintenance",
				envSubDB + "=" + dbPath,
				envSubExecState + "=" + execStatePath,
				envSubGraph + "=" + graphPath,
				envSubFault + "=" + string(fp),
			})
			out, runErr := cmd.CombinedOutput()
			if !isExpectedCrashExit(runErr) {
				t.Fatalf("expected child SIGKILL at %s, got err=%v output=%s", fp, runErr, string(out))
			}

			// Reopen actual on-disk SQLite + real Vestigium graph file after SIGKILL.
			clk := testkit.NewFakeClock(t0.Add(21600 * time.Second))
			exec := newFileBackedExecutor(execStatePath, clk, nil, true, true, true)
			eng, err := engine.Open(ctx, engine.Config{
				DBPath:      dbPath,
				RawRegistry: rawReg,
				Bindings:    makeLiveBindings(t, ctx, reg, graphPath, exec),
				Policy:      &subPol,
				Principal:   qualPrincipal,
				Clock:       clk,
				Executors:   allTargetExecMap(reg, exec),
			})
			if err != nil {
				t.Fatalf("parent reopen after SIGKILL(%s): %v", fp, err)
			}
			defer func() { _ = eng.Close() }()

			if _, err := eng.RecoverOnStartup(ctx); err != nil {
				t.Fatalf("RecoverOnStartup after SIGKILL(%s): %v", fp, err)
			}
			if _, err := eng.Drain(ctx); err != nil {
				t.Fatalf("Drain after SIGKILL(%s): %v", fp, err)
			}

			// Verify assessment reached EXACTLY revision 2 (never incremented twice!),
			// evidence matches rev 2, and zero unresolved apply intents remain.
			vg, err := vestigium.Load(graphPath)
			if err != nil {
				t.Fatalf("vestigium.Load after recovery: %v", err)
			}
			c, ok := vg.Get("assessment")
			if !ok {
				t.Fatalf("assessment missing from graph")
			}
			if c.Revision != 2 {
				t.Fatalf("expected assessment revision=2 after SIGKILL(%s) recovery, got %d", fp, c.Revision)
			}
			wantEv := string(contract.FixtureEvidenceDigest("assessment", 2))
			if c.EvidenceSHA256 != wantEv {
				t.Fatalf("expected assessment evidence=%s, got %s", wantEv, c.EvidenceSHA256)
			}
			unres, err := eng.Store().ListUnresolvedApplyIntents(ctx, reg.Namespace, "release")
			if err != nil || len(unres) != 0 {
				t.Fatalf("expected 0 unresolved apply intents after SIGKILL(%s) recovery, got %+v err=%v", fp, unres, err)
			}
			starts, err := exec.AllStarts()
			if err != nil {
				t.Fatalf("AllStarts: %v", err)
			}
			if !slices.Equal(starts, []string{"check-assessment"}) {
				t.Fatalf("expected single check-assessment start across SIGKILL(%s), got %v", fp, starts)
			}
			if err := eng.Close(); err != nil {
				t.Fatalf("Close recovered maintenance engine: %v", err)
			}
			verifyPrefixReplayEquivalence(t, ctx, dbPath, "sigkill-maint-"+string(fp))
		})
	}
}

func TestSubprocessLockContentionBothOrdersAndSIGKILLC13(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, _, _, suite, _ := loadExamples(t)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}
	obs := observe.New(observe.Config{})

	// Order 1: Child process acquires <graph>.recheck.lock first -> parent MUST fail closed
	// with ReasonLockHeld -> SIGKILL child -> OS kernel releases flock -> parent reacquires cleanly!
	holdCmd := spawnHelperCmd(t, []string{
		envSubMode + "=hold_lock",
		envSubGraph + "=" + graphPath,
	})
	stdinPipe, err := holdCmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := holdCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	holdCmd.Stderr = &stderrBuf
	if err := holdCmd.Start(); err != nil {
		t.Fatalf("start hold_lock child: %v", err)
	}

	sc := bufio.NewScanner(stdoutPipe)
	ready := false
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "EVENTUM_LOCK_HELD" {
			ready = true
			break
		}
	}
	if !ready {
		_ = stdinPipe.Close()
		_ = holdCmd.Wait()
		t.Fatalf("hold_lock child exited before signaling lock held; stderr=%s", stderrBuf.String())
	}

	if _, err := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonLockHeld) {
		_ = killProcessHard(holdCmd)
		_ = holdCmd.Wait()
		t.Fatalf("expected ReasonLockHeld while child holds flock, got %v", err)
	}

	// Hard-kill child holding lock (SIGKILL) -> OS MUST release flock cleanly on exit.
	if err := killProcessHard(holdCmd); err != nil {
		t.Fatalf("kill hold_lock child: %v", err)
	}
	_ = stdinPipe.Close()
	_ = holdCmd.Wait()

	// Order 2: Parent acquires lock first -> child try_lock MUST fail closed with ReasonLockHeld!
	parentLock, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("parent AcquireSchedulerLock after child SIGKILL: %v", err)
	}
	tryCmd := spawnHelperCmd(t, []string{
		envSubMode + "=try_lock",
		envSubGraph + "=" + graphPath,
	})
	tryOut, err := tryCmd.CombinedOutput()
	if err != nil {
		_ = parentLock.Release()
		t.Fatalf("try_lock child error: %v out=%s", err, string(tryOut))
	}
	res := parseTryLockResult(t, string(tryOut))
	if res.Acquired || res.Reason != contract.ReasonLockHeld {
		_ = parentLock.Release()
		t.Fatalf("expected child try_lock rejected with ReasonLockHeld while parent holds lock, got %+v", res)
	}

	// Parent releases lock -> fresh child try_lock acquires cleanly!
	if err := parentLock.Release(); err != nil {
		t.Fatalf("parentLock.Release: %v", err)
	}
	tryCmd2 := spawnHelperCmd(t, []string{
		envSubMode + "=try_lock",
		envSubGraph + "=" + graphPath,
	})
	tryOut2, err := tryCmd2.CombinedOutput()
	if err != nil {
		t.Fatalf("try_lock2 child error: %v out=%s", err, string(tryOut2))
	}
	res2 := parseTryLockResult(t, string(tryOut2))
	if !res2.Acquired {
		t.Fatalf("expected child try_lock to succeed after parent released lock, got %+v", res2)
	}
}

func parseTryLockResult(t *testing.T, out string) struct {
	Acquired bool                `json:"acquired"`
	Reason   contract.ReasonCode `json:"reason,omitempty"`
} {
	t.Helper()
	const prefix = "EVENTUM_TRYLOCK_JSON="
	for _, line := range strings.Split(out, "\n") {
		if idx := strings.Index(line, prefix); idx >= 0 {
			var res struct {
				Acquired bool                `json:"acquired"`
				Reason   contract.ReasonCode `json:"reason,omitempty"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(line[idx+len(prefix):])), &res); err != nil {
				t.Fatalf("decode try_lock JSON %q: %v", line, err)
			}
			return res
		}
	}
	t.Fatalf("missing %s in subprocess output: %s", prefix, out)
	return struct {
		Acquired bool                `json:"acquired"`
		Reason   contract.ReasonCode `json:"reason,omitempty"`
	}{}
}

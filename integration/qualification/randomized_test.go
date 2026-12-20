package qualification

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func generateRandomizedSchedule(seed int64, steps int) []ScheduleOp {
	gen := testkit.NewGenerator(seed)
	ops := make([]ScheduleOp, 0, steps+4)
	buildCount := 0
	for i := 0; i < steps; i++ {
		r := gen.IntN(100)
		switch {
		case r < 18 && buildCount < 8:
			buildCount++
			ops = append(ops, ScheduleOp{Kind: OpPublish, BuildIndex: buildCount})
		case r < 26 && buildCount > 0:
			ops = append(ops, ScheduleOp{Kind: OpRedeliver, BuildIndex: 1 + gen.IntN(buildCount)})
		case r < 54:
			ops = append(ops, ScheduleOp{Kind: OpAccept, PickIndex: gen.IntN(8)})
		case r < 64:
			ops = append(ops, ScheduleOp{Kind: OpFailTransient, PickIndex: gen.IntN(8)})
		case r < 70:
			ops = append(ops, ScheduleOp{Kind: OpFailPermanent, PickIndex: gen.IntN(8)})
		case r < 75:
			ops = append(ops, ScheduleOp{Kind: OpCancel, PickIndex: gen.IntN(8)})
		case r < 84:
			ops = append(ops, ScheduleOp{Kind: OpAdvanceClock, Seconds: int64(1 + gen.IntN(6))})
		case r < 90:
			ops = append(ops, ScheduleOp{Kind: OpRestart})
		case r < 94:
			ops = append(ops, ScheduleOp{Kind: OpPause})
		case r < 98:
			ops = append(ops, ScheduleOp{Kind: OpResume})
		default:
			ops = append(ops, ScheduleOp{Kind: OpDrain})
		}
	}
	ops = append(ops, ScheduleOp{Kind: OpResume}, ScheduleOp{Kind: OpDrain})
	return ops
}

// runScheduleAndCheckInvariants executes ops against real on-disk SQLite and
// returns "" on full invariant pass, or a non-empty invariant failure reason.
func runScheduleAndCheckInvariants(t *testing.T, ops []ScheduleOp) string {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	limits := contract.LimitsSpec{Active: 3, DailyStarts: 40, RootStarts: 256, Depth: 16}
	rawReg, reg := makeDemoRegistry(t, limits, 2, []int64{3}, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	execCfg := testkit.IdempotentExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	dbPath := filepath.Join(t.TempDir(), "rand.db")

	openEng := func() (*engine.Engine, error) {
		return engine.Open(ctx, engine.Config{
			DBPath:               dbPath,
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            qualPrincipal,
			Clock:                clk,
			Executors:            allTargetExecMap(reg, exec),
		})
	}

	eng, err := openEng()
	if err != nil {
		return fmt.Sprintf("open engine: %v", err)
	}
	defer func() {
		if eng != nil {
			_ = eng.Close()
		}
	}()

	ackedEvents := make(map[string]contract.Key)
	terminalSeen := make(map[contract.Key]contract.WorkflowStatus)
	reportStartsByRun := make(map[contract.Key]int)
	seenReportHandles := make(map[contract.Handle]bool)

	checkInvariants := func(stepIdx int) string {
		st, serr := eng.Status(ctx)
		if serr != nil {
			return fmt.Sprintf("step %d status error: %v", stepIdx, serr)
		}
		if st.ActiveSlots > limits.Active {
			return fmt.Sprintf("step %d active_slots=%d exceeds limit=%d", stepIdx, st.ActiveSlots, limits.Active)
		}
		insts, ierr := eng.Store().ListInstances(ctx, "demo", "", 200)
		if ierr != nil {
			return fmt.Sprintf("step %d ListInstances: %v", stepIdx, ierr)
		}
		for _, in := range insts {
			if prev, ok := terminalSeen[in.RunKey]; ok {
				if in.Status != prev {
					return fmt.Sprintf("step %d terminal workflow %s mutated %s -> %s", stepIdx, in.RunKey, prev, in.Status)
				}
			} else if in.Status.IsTerminal() {
				terminalSeen[in.RunKey] = in.Status
			}
			if m, ok := in.Members["report"]; ok && m.Handle != "" && !seenReportHandles[m.Handle] {
				seenReportHandles[m.Handle] = true
				reportStartsByRun[in.RunKey]++
				if reportStartsByRun[in.RunKey] > 1 {
					return fmt.Sprintf("step %d duplicate report start on run %s", stepIdx, in.RunKey)
				}
			}
		}
		return ""
	}

	for i, op := range ops {
		switch op.Kind {
		case OpPublish, OpRedeliver:
			evID := fmt.Sprintf("rb-%d", op.BuildIndex)
			res, perr := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", evID, t0))
			if perr != nil {
				return fmt.Sprintf("step %d %s failed: %v", i, op, perr)
			}
			if prev, ok := ackedEvents[evID]; ok {
				if !res.Ingress.Duplicate || res.Ingress.Record.EventKey != prev {
					return fmt.Sprintf("step %d %s expected duplicate key=%s, got %+v", i, op, prev, res.Ingress)
				}
			} else {
				ackedEvents[evID] = res.Ingress.Record.EventKey
			}

		case OpAccept, OpFailTransient, OpFailPermanent:
			unres, uerr := eng.Store().ListUnresolvedEffects(ctx)
			if uerr != nil {
				return fmt.Sprintf("step %d ListUnresolvedEffects: %v", i, uerr)
			}
			var active []contract.EffectRecord
			for _, u := range unres {
				if u.Handle != "" && (u.Status == contract.EffectSubmitted || u.Status == contract.EffectRunning) {
					active = append(active, u)
				}
			}
			if len(active) > 0 {
				pick := active[op.PickIndex%len(active)]
				var eerr error
				switch op.Kind {
				case OpAccept:
					_, eerr = exec.Accept(pick.Handle)
				case OpFailTransient:
					_, eerr = exec.Fail(pick.Handle, contract.ErrKindTransient, contract.ReasonFailed)
				case OpFailPermanent:
					_, eerr = exec.Fail(pick.Handle, contract.ErrKindPermanent, contract.ReasonFailed)
				}
				if eerr != nil {
					return fmt.Sprintf("step %d %s(%s): %v", i, op, pick.Handle, eerr)
				}
				if _, derr := eng.Drain(ctx); derr != nil {
					return fmt.Sprintf("step %d %s Drain: %v", i, op, derr)
				}
			}

		case OpCancel:
			insts, ierr := eng.Store().ListInstances(ctx, "demo", "", 200)
			if ierr != nil {
				return fmt.Sprintf("step %d ListInstances before cancel: %v", i, ierr)
			}
			var running []contract.WorkflowState
			for _, in := range insts {
				if !in.Status.IsTerminal() {
					running = append(running, in)
				}
			}
			if len(running) > 0 {
				pick := running[op.PickIndex%len(running)]
				if cerr := eng.CancelRun(ctx, pick.RunKey, qualPrincipal, "rand cancel"); cerr != nil {
					return fmt.Sprintf("step %d CancelRun: %v", i, cerr)
				}
			}

		case OpAdvanceClock:
			clk.AdvanceSeconds(op.Seconds)
			if _, derr := eng.Drain(ctx); derr != nil {
				return fmt.Sprintf("step %d AdvanceClock Drain: %v", i, derr)
			}

		case OpPause:
			if perr := eng.Pause(ctx, qualPrincipal, "rand pause"); perr != nil {
				return fmt.Sprintf("step %d Pause: %v", i, perr)
			}

		case OpResume:
			if _, rerr := eng.Resume(ctx, qualPrincipal, "rand resume"); rerr != nil {
				return fmt.Sprintf("step %d Resume: %v", i, rerr)
			}

		case OpDrain:
			if _, derr := eng.Drain(ctx); derr != nil {
				return fmt.Sprintf("step %d Drain: %v", i, derr)
			}

		case OpRestart:
			if cerr := eng.Close(); cerr != nil {
				return fmt.Sprintf("step %d Close on restart: %v", i, cerr)
			}
			eng = nil
			eng2, oerr := openEng()
			if oerr != nil {
				return fmt.Sprintf("step %d Reopen on restart: %v", i, oerr)
			}
			eng = eng2
			if _, rerr := eng.RecoverOnStartup(ctx); rerr != nil {
				return fmt.Sprintf("step %d RecoverOnStartup: %v", i, rerr)
			}
		}

		if invErr := checkInvariants(i); invErr != "" {
			return invErr
		}
	}

	// Verify zero lost acknowledged inputs and exact isolated replay equivalence.
	insts, err := eng.Store().ListInstances(ctx, "demo", "", 200)
	if err != nil {
		return fmt.Sprintf("final ListInstances: %v", err)
	}
	if len(insts) != len(ackedEvents) {
		return fmt.Sprintf("lost/extra workflow instances: acked_events=%d instances=%d", len(ackedEvents), len(insts))
	}
	regDig := eng.RegistryDigest()
	if err := eng.Close(); err != nil {
		return fmt.Sprintf("final Close: %v", err)
	}
	eng = nil

	roStore, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true})
	if err != nil {
		return fmt.Sprintf("open read-only for replay: %v", err)
	}
	liveTrace, lerr := engine.BuildTraceDocument(ctx, roStore, engine.TraceOptions{CaseID: "rand", RegistryDigest: regDig})
	_ = roStore.Close()
	if lerr != nil {
		return fmt.Sprintf("BuildTraceDocument: %v", lerr)
	}
	repTrace, rerr := engine.Replay(ctx, engine.ReplayOptions{SourceDBPath: dbPath, CaseID: "rand", RegistryDigest: regDig})
	if rerr != nil {
		return fmt.Sprintf("Replay: %v", rerr)
	}
	if mm := testkit.MatchTrace(liveTrace, repTrace); len(mm) > 0 {
		return fmt.Sprintf("replay mismatch: %v", mm)
	}
	return ""
}

func TestRandomizedScheduleInvariantsAndReplay(t *testing.T) {
	t.Parallel()
	seeds := []int64{101, 202, 303, 404}
	for _, seed := range seeds {
		seed := seed
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			ops := generateRandomizedSchedule(seed, 45)
			if failure := runScheduleAndCheckInvariants(t, ops); failure != "" {
				minimal := MinimizeSchedule(ops, func(candidate []ScheduleOp) bool {
					return runScheduleAndCheckInvariants(t, candidate) != ""
				})
				t.Fatalf("randomized schedule invariant failure:\n%s",
					FormatMinimizedReport(seed, len(ops), minimal, failure))
			}
		})
	}
}

func TestDeltaDebuggingMinimizerShrinksFailingTrace(t *testing.T) {
	// Construct a 32-step noisy schedule containing a hidden 3-step ordered bug
	// (OpPublish(3) -> OpRestart -> OpCancel(1)).
	ops := make([]ScheduleOp, 0, 32)
	for i := 0; i < 10; i++ {
		ops = append(ops, ScheduleOp{Kind: OpDrain})
	}
	ops = append(ops, ScheduleOp{Kind: OpPublish, BuildIndex: 3})
	for i := 0; i < 8; i++ {
		ops = append(ops, ScheduleOp{Kind: OpAdvanceClock, Seconds: 1})
	}
	ops = append(ops, ScheduleOp{Kind: OpRestart})
	for i := 0; i < 7; i++ {
		ops = append(ops, ScheduleOp{Kind: OpAccept, PickIndex: i})
	}
	ops = append(ops, ScheduleOp{Kind: OpCancel, PickIndex: 1})
	for i := 0; i < 4; i++ {
		ops = append(ops, ScheduleOp{Kind: OpDrain})
	}

	fails := func(seq []ScheduleOp) bool {
		stage := 0
		for _, op := range seq {
			switch stage {
			case 0:
				if op.Kind == OpPublish && op.BuildIndex == 3 {
					stage = 1
				}
			case 1:
				if op.Kind == OpRestart {
					stage = 2
				}
			case 2:
				if op.Kind == OpCancel && op.PickIndex == 1 {
					return true
				}
			}
		}
		return false
	}

	minimal := MinimizeSchedule(ops, fails)
	want := []ScheduleOp{
		{Kind: OpPublish, BuildIndex: 3},
		{Kind: OpRestart},
		{Kind: OpCancel, PickIndex: 1},
	}
	if !slices.Equal(minimal, want) {
		t.Fatalf("expected minimized trace %v, got %v", want, minimal)
	}
	rep := FormatMinimizedReport(42, len(ops), minimal, "synthetic_bug")
	if len(rep) == 0 {
		t.Fatalf("expected non-empty minimized report")
	}
}

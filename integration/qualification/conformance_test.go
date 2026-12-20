package qualification

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/admin"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/internal/timers"
	_ "modernc.org/sqlite"
)

// TestConformanceC01IngressIdempotencyConflictAndIsolation verifies C01:
// 100 identical redeliveries with shuffled JSON key orders -> 1 receipt,
// conflicting payload -> audited ReasonEventConflict, duplicate JSON key rejected,
// and distinct namespaces never collide.
func TestConformanceC01IngressIdempotencyConflictAndIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	gen := testkit.NewGenerator(1001)
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)
	// Also grant publish on a second isolated namespace "other".
	pol.Grants[0].Namespaces = append(pol.Grants[0].Namespaces, "other")
	pol.Grants[0].Audiences = append(pol.Grants[0].Audiences, "other")

	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	dbPath := filepath.Join(t.TempDir(), "c01.db")
	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		Executors:            allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	ev := testkit.BuildAcceptedEvent("demo", "idemp-100", t0)
	firstRes, err := eng.PublishEvent(ctx, qualPrincipal, ev)
	if err != nil || firstRes.Ingress.Duplicate {
		t.Fatalf("first publish failed: res=%+v err=%v", firstRes, err)
	}
	for i := 0; i < 99; i++ {
		shuffled, serr := gen.ReorderedEventJSON(ev)
		if serr != nil {
			t.Fatalf("ReorderedEventJSON %d: %v", i, serr)
		}
		res, perr := eng.PublishRaw(ctx, qualPrincipal, shuffled)
		if perr != nil {
			t.Fatalf("redelivery %d failed: %v", i, perr)
		}
		if !res.Ingress.Duplicate || res.Ingress.Record.Seq != firstRes.Ingress.Record.Seq || res.Ingress.Record.EventKey != firstRes.Ingress.Record.EventKey {
			t.Fatalf("redelivery %d expected duplicate seq=%d key=%s, got %+v", i, firstRes.Ingress.Record.Seq, firstRes.Ingress.Record.EventKey, res.Ingress)
		}
	}

	// Conflicting content under same (namespace, source, id) -> audited conflict!
	conflictEv := testkit.ConflictingEvent(ev, "art-tampered-conflict")
	if _, err := eng.PublishEvent(ctx, qualPrincipal, conflictEv); !contract.IsReason(err, contract.ReasonEventConflict) {
		t.Fatalf("expected ReasonEventConflict on conflicting content, got %v", err)
	}
	audits, err := eng.Store().ListAudit(ctx, "demo", 0, 50)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundConflict := false
	for _, a := range audits {
		if a.Reason == contract.ReasonEventConflict {
			foundConflict = true
		}
		if strings.Contains(a.Detail, "art-tampered-conflict") {
			t.Fatalf("conflict audit leaked raw payload: %q", a.Detail)
		}
	}
	if !foundConflict {
		t.Fatalf("expected durable ReasonEventConflict audit record")
	}

	// Duplicate object key JSON MUST be rejected fail-closed.
	dupKeyRaw := testkit.DuplicateKeyEventJSON(testkit.BuildAcceptedEvent("demo", "dupkey-1", t0))
	if _, err := eng.PublishRaw(ctx, qualPrincipal, dupKeyRaw); !contract.IsReason(err, contract.ReasonDuplicateKey) {
		t.Fatalf("expected ReasonDuplicateKey on duplicate JSON key, got %v", err)
	}

	// Distinct namespace with identical (source, id) never collides.
	otherEv := testkit.BuildAcceptedEvent("other", "idemp-100", t0)
	otherRec, err := eng.Router().AppendEvent(ctx, router.IngressRequest{
		Principal: qualPrincipal,
		Event:     otherEv,
		Audience:  "other",
	})
	if err != nil || otherRec.Duplicate || otherRec.Record.EventKey == firstRes.Ingress.Record.EventKey {
		t.Fatalf("distinct namespace collided: first=%s other=%+v err=%v", firstRes.Ingress.Record.EventKey, otherRec, err)
	}
}

// TestConformanceC03CutoverBackfillAndIsolatedReplay verifies C03:
// subscription replacement at sequence barrier (no gap/overlap, old pinned runs settle),
// backfill dry-run writes nothing, and isolated Replay matches every prefix digest.
func TestConformanceC03CutoverBackfillAndIsolatedReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)
	dbPath := filepath.Join(t.TempDir(), "c03.db")

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		Executors:            allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("Open v1: %v", err)
	}
	if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "cut-1", t0)); err != nil {
		t.Fatalf("publish cut-1: %v", err)
	}
	cutoverSeq, err := eng.Store().LatestSeq(ctx)
	if err != nil || cutoverSeq == 0 {
		t.Fatalf("LatestSeq: seq=%d err=%v", cutoverSeq, err)
	}
	// Backfill dry-run writes zero new journal/delivery rows.
	seqBefore, _ := eng.Store().LatestSeq(ctx)
	bfDry, err := eng.Backfill(ctx, router.BackfillRequest{
		Principal:      qualPrincipal,
		Namespace:      "demo",
		SubscriptionID: "build",
		Version:        1,
		FromSeq:        1,
		ToSeq:          cutoverSeq,
		DryRun:         true,
	})
	if err != nil || !bfDry.DryRun {
		t.Fatalf("Backfill dry-run: res=%+v err=%v", bfDry, err)
	}
	seqAfterDry, _ := eng.Store().LatestSeq(ctx)
	if seqAfterDry != seqBefore {
		t.Fatalf("backfill dry-run mutated journal: %d -> %d", seqBefore, seqAfterDry)
	}
	_ = eng.Close()

	// Upgrade workflow build v1 -> v2 at cutoverSeq + 1.
	regV2 := reg
	regV2.Workflows = []contract.WorkflowSpec{reg.Workflows[0]}
	regV2.Workflows[0].Version = 2
	rawRegV2, _ := contract.CanonicalizeValue(regV2)

	eng2, err := engine.Open(ctx, engine.Config{
		DBPath:               dbPath,
		RawRegistry:          rawRegV2,
		AllowOfflineRegistry: true,
		CutoverSeq:           cutoverSeq + 1,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		Executors:            allTargetExecMap(regV2, exec),
	})
	if err != nil {
		t.Fatalf("Open v2 at cutover: %v", err)
	}
	// Publish new event after cutover -> MUST run under v2 while pinned v1 instance still settles!
	if _, err := eng2.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "cut-2", t0.Add(time.Second))); err != nil {
		t.Fatalf("publish cut-2: %v", err)
	}
	// Accept all handles across v1 and v2 until both settle.
	for i := 0; i < 6; i++ {
		unres, _ := eng2.Store().ListUnresolvedEffects(ctx)
		if len(unres) == 0 {
			break
		}
		for _, u := range unres {
			if u.Handle != "" {
				_, _ = exec.Accept(u.Handle)
			}
		}
		if _, err := eng2.Drain(ctx); err != nil {
			t.Fatalf("Drain cutover: %v", err)
		}
	}
	insts, err := eng2.Store().ListInstances(ctx, "demo", "", 20)
	if err != nil || len(insts) != 2 {
		t.Fatalf("expected 2 instances (v1 + v2), got %+v err=%v", insts, err)
	}
	verSeen := map[uint64]contract.WorkflowStatus{}
	for _, in := range insts {
		verSeen[in.DefinitionVersion] = in.Status
	}
	if verSeen[1] != contract.WorkflowSucceeded || verSeen[2] != contract.WorkflowSucceeded {
		t.Fatalf("expected both v1 and v2 WorkflowSucceeded without gap/overlap, got %+v", verSeen)
	}
	_ = eng2.Close()

	// Isolated prefix replay across every journal seq with zero external calls.
	verifyPrefixReplayEquivalence(t, ctx, dbPath, "c03")
}

// TestConformanceC04ConcurrentJoinsAndLateAttemptRejection verifies C04:
// concurrent build 42 & 43 never cross-join, one report per accepted build,
// terminal failure never unlocks report.
func TestConformanceC04ConcurrentJoinsAndLateAttemptRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               filepath.Join(t.TempDir(), "c04.db"),
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		Executors:            allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	_, _ = eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "b42", t0))
	_, _ = eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "b43", t0))
	_, _ = eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "b44", t0))

	// Accept lint for b42 and test for b43 -> zero report may start (no cross-run join!).
	_, _ = exec.Accept("lint:1")
	_, _ = exec.Accept("test:2")
	_, _ = eng.Drain(ctx)
	for _, s := range exec.AllStarts() {
		if s == "report" {
			t.Fatalf("cross-run join bug: report started before any single build completed both lint+test")
		}
	}

	// Permanently fail lint:3 (b44) and accept test:3 (b44) -> terminal failure MUST never unlock report!
	_, _ = exec.Fail("lint:3", contract.ErrKindPermanent, contract.ReasonFailed)
	_, _ = exec.Accept("test:3")
	_, _ = eng.Drain(ctx)

	// Now finish test:1 (b42) and lint:2 (b43) -> exactly 2 report runs start (for b42 and b43 only).
	_, _ = exec.Accept("test:1")
	_, _ = exec.Accept("lint:2")
	_, _ = eng.Drain(ctx)
	_, _ = exec.Accept("report:1")
	_, _ = exec.Accept("report:2")
	_, _ = eng.Drain(ctx)

	reportCount := 0
	for _, s := range exec.AllStarts() {
		if s == "report" {
			reportCount++
		}
	}
	if reportCount != 2 {
		t.Fatalf("expected exactly 2 report starts (b42 & b43 only), got %d (starts=%v)", reportCount, exec.AllStarts())
	}
	insts, _ := eng.Store().ListInstances(ctx, "demo", "", 10)
	succeeded, failed := 0, 0
	for _, in := range insts {
		switch in.Status {
		case contract.WorkflowSucceeded:
			succeeded++
		case contract.WorkflowFailed:
			failed++
		}
	}
	if succeeded != 2 || failed != 1 {
		t.Fatalf("expected 2 succeeded and 1 failed, got succeeded=%d failed=%d", succeeded, failed)
	}
}

// TestConformanceC05TimersCronOutageRollbackAndLeapDay verifies C05:
// exact equality firing, leap day 2032-02-29, 250 missed ticks under skip/coalesce/catch_up,
// repeat scan dedup, cancelled generation ignored, and clock rollback halt.
func TestConformanceC05TimersCronOutageRollbackAndLeapDay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	polDig, _ := contract.CanonicalDigest("c05-policy")

	// 1. Outage across 250 missed hourly occurrences under skip (0), coalesce (1), catch_up (100, dropped=150).
	for _, tc := range []struct {
		name        string
		policy      contract.MisfirePolicy
		limit       int
		wantFired   int
		wantDropped int
	}{
		{"skip_250", contract.MisfireSkip, 0, 0, 0},
		{"coalesce_250", contract.MisfireCoalesce, 0, 1, 249},
		{"catch_up_250", contract.MisfireCatchUp, 100, 100, 150},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			clk := testkit.NewFakeClock(t0)
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "c05.db"), store.Options{Clock: clk})
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			defer func() { _ = st.Close() }()

			sched := timers.NewScheduler(st, clk, polDig, timers.WithBatchLimit(200))
			if _, err := sched.ArmSchedule(ctx, timers.ScheduleActivation{
				Namespace:  "demo",
				ScheduleID: "hourly",
				Version:    1,
				Generation: 1,
				Spec: contract.ScheduleSpec{
					Cron:         "0 * * * *",
					Zone:         "UTC",
					Misfire:      tc.policy,
					CatchUpLimit: tc.limit,
				},
				After: t0,
			}); err != nil {
				t.Fatalf("ArmSchedule: %v", err)
			}
			// Advance 250h + 30m so all 250 hourly instants are strictly missed (< now).
			clk.Set(t0.Add(250*time.Hour + 30*time.Minute))
			res, err := sched.Scan(ctx, clk.Now().UTC())
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(res.Occurrences) != tc.wantFired {
				t.Fatalf("%s: expected %d occurrences, got %d", tc.name, tc.wantFired, len(res.Occurrences))
			}
			if tc.wantFired > 0 && res.Occurrences[0].DroppedCount != tc.wantDropped {
				t.Fatalf("%s: expected dropped_count=%d, got %d", tc.name, tc.wantDropped, res.Occurrences[0].DroppedCount)
			}
			// Repeat scan at same instant -> zero duplicate occurrences!
			res2, err := sched.Scan(ctx, clk.Now().UTC())
			if err != nil || len(res2.Occurrences) != 0 {
				t.Fatalf("repeat scan emitted duplicate occurrences: %+v err=%v", res2, err)
			}
		})
	}

	// 2. Leap day 2032-02-29 exact equality firing (no early fire) + clock rollback halt.
	leapStart := time.Date(2032, 2, 28, 23, 59, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(leapStart)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "leap.db"), store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open leap: %v", err)
	}
	defer func() { _ = st.Close() }()
	sched := timers.NewScheduler(st, clk, polDig)
	if _, err := sched.ArmSchedule(ctx, timers.ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "leap-midnight",
		Version:    1,
		Generation: 1,
		Spec: contract.ScheduleSpec{
			Cron:    "0 0 29 2 *",
			Zone:    "UTC",
			Misfire: contract.MisfireCoalesce,
		},
		After: leapStart,
	}); err != nil {
		t.Fatalf("ArmSchedule leap: %v", err)
	}
	// 1 second before leap day midnight -> MUST NOT fire early!
	clk.Set(time.Date(2032, 2, 28, 23, 59, 59, 0, time.UTC))
	early, err := sched.Scan(ctx, clk.Now().UTC())
	if err != nil || len(early.Occurrences) != 0 {
		t.Fatalf("leap timer fired early: %+v err=%v", early, err)
	}
	// Exact equality 2032-02-29T00:00:00Z -> fires once!
	clk.Set(time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC))
	exact, err := sched.Scan(ctx, clk.Now().UTC())
	if err != nil || len(exact.Occurrences) != 1 {
		t.Fatalf("expected leap-day exact firing, got %+v err=%v", exact, err)
	}
	// Roll back wall clock by 5 minutes -> halts with ReasonClockRegression and skew=5m!
	clk.Set(time.Date(2032, 2, 28, 23, 55, 0, 0, time.UTC))
	skewRes, skewErr := sched.Scan(ctx, clk.Now().UTC())
	if !contract.IsReason(skewErr, contract.ReasonClockRegression) || skewRes.Clock.Skew != 5*time.Minute {
		t.Fatalf("expected ReasonClockRegression with 5m skew, got res=%+v err=%v", skewRes, skewErr)
	}

	// 3. Cancelled / replaced generation is ignored and only the newest generation fires.
	genT0 := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)
	genClk := testkit.NewFakeClock(genT0)
	genStore, err := store.Open(ctx, filepath.Join(t.TempDir(), "gen.db"), store.Options{Clock: genClk})
	if err != nil {
		t.Fatalf("store.Open gen: %v", err)
	}
	defer func() { _ = genStore.Close() }()
	genSched := timers.NewScheduler(genStore, genClk, polDig, timers.WithHandler(func(ctx context.Context, tf contract.TimerFiring) error {
		return genStore.CancelTimersForOwner(ctx, "demo", tf.Kind, tf.OwnerKey)
	}))
	if _, err := genSched.ArmOneShot(ctx, "demo", contract.TimerClaimExpiry, "claim-gen-owner", 1, genT0.Add(10*time.Second), ""); err != nil {
		t.Fatalf("ArmOneShot gen 1: %v", err)
	}
	if _, err := genSched.ArmOneShot(ctx, "demo", contract.TimerClaimExpiry, "claim-gen-owner", 2, genT0.Add(20*time.Second), ""); err != nil {
		t.Fatalf("ArmOneShot gen 2: %v", err)
	}
	genClk.Set(genT0.Add(10 * time.Second))
	genScan1, err := genSched.Scan(ctx, genClk.Now().UTC())
	if err != nil || len(genScan1.Firings) != 0 {
		t.Fatalf("C05 obsolete generation 1 fired at +10s: %+v err=%v", genScan1, err)
	}
	genClk.Set(genT0.Add(20 * time.Second))
	genScan2, err := genSched.Scan(ctx, genClk.Now().UTC())
	if err != nil || len(genScan2.Firings) != 1 || genScan2.Firings[0].Generation != 2 {
		t.Fatalf("C05 expected single gen 2 firing at +20s, got %+v err=%v", genScan2, err)
	}
}

// TestConformanceC06C07C08QuotasDeadlinesRetriesAndRedrive verifies C06, C07 (late epoch),
// and C08 (deadline immutability, cancellation race, transient retry -> dead-letter, no auto-redrive).
func TestConformanceC06C07C08QuotasDeadlinesRetriesAndRedrive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 23, 55, 0, 0, time.UTC)

	// C06: active=4, daily=5 across 20 starts + restart + UTC midnight reset + cancel.
	limits := contract.LimitsSpec{Active: 4, DailyStarts: 5, RootStarts: 256, Depth: 16}
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &limits,
		Targets:   []contract.TargetSpec{{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted}},
		Workflows: []contract.WorkflowSpec{{
			ID: "single", Version: 1, DeadlineS: 600,
			On:    &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
			Steps: []contract.StepSpec{{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 2, RetryDelaysS: []int64{5}}},
		}},
	}
	rawReg, _ := contract.CanonicalizeValue(reg)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)
	clk := testkit.NewFakeClock(t0)
	execCfg := testkit.IdempotentExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	dbPath := filepath.Join(t.TempDir(), "c0608.db")

	openEng := func() *engine.Engine {
		e, err := engine.Open(ctx, engine.Config{
			DBPath:               dbPath,
			RawRegistry:          rawReg,
			AllowOfflineRegistry: true,
			Policy:               &pol,
			Principal:            qualPrincipal,
			Clock:                clk,
			Executors:            allTargetExecMap(reg, exec),
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return e
	}

	eng := openEng()
	for i := 1; i <= 20; i++ {
		if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", fmt.Sprintf("c06-%02d", i), t0)); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	st, _ := eng.Status(ctx)
	if st.ActiveSlots != 4 || len(exec.AllStarts()) != 4 {
		t.Fatalf("C06 active cap violated: active=%d starts=%d", st.ActiveSlots, len(exec.AllStarts()))
	}
	// Verify late stale lease epoch cannot commit outcome in SQLite (C07).
	unres, _ := eng.Store().ListUnresolvedEffects(ctx)
	if len(unres) != 4 {
		t.Fatalf("expected 4 unresolved effects, got %d", len(unres))
	}
	if err := eng.Store().CommitEffectOutcome(ctx, unres[0].EffectKey, unres[0].LeaseEpoch+99, contract.EffectFailed, contract.ReasonFailed, "", "", true, t0); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("C07 expected ReasonStaleEpoch on stale epoch commit, got %v", err)
	}

	// Complete 1 -> 5th starts (daily cap 5); complete remaining 4 -> 6th blocked before UTC midnight!
	_, _ = exec.Accept("lint:1")
	_, _ = eng.Drain(ctx)
	for _, h := range []contract.Handle{"lint:2", "lint:3", "lint:4", "lint:5"} {
		_, _ = exec.Accept(h)
	}
	_, _ = eng.Drain(ctx)
	if len(exec.AllStarts()) != 5 {
		t.Fatalf("C06 daily cap 5 violated: starts=%d", len(exec.AllStarts()))
	}
	// Restart before midnight -> daily cap preserved.
	_ = eng.Close()
	eng = openEng()
	_, _ = eng.RecoverOnStartup(ctx)
	if len(exec.AllStarts()) != 5 {
		t.Fatalf("C06 restart bypassed daily cap 5: starts=%d", len(exec.AllStarts()))
	}

	// Advance across UTC midnight -> 4 more start; cancel one -> 5th day-2 start admitted.
	clk.AdvanceSeconds(300) // 2030-01-02T00:00:00Z
	_, _ = eng.Drain(ctx)
	if len(exec.AllStarts()) != 9 {
		t.Fatalf("C06 expected 9 total starts after midnight reset, got %d", len(exec.AllStarts()))
	}
	unres2, _ := eng.Store().ListUnresolvedEffects(ctx)
	if len(unres2) != 4 {
		t.Fatalf("C06 expected 4 active effects after reset, got %d", len(unres2))
	}
	cancelRun := unres2[0].RunKey
	cancelHandle := unres2[0].Handle
	if err := eng.CancelRun(ctx, cancelRun, qualPrincipal, "c06/c08 cancel"); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	// Late acceptance on cancelled run MUST keep terminal WorkflowCancelled immutable (C08).
	_, _ = exec.Accept(cancelHandle)
	_, _ = eng.Drain(ctx)
	exp, _ := eng.Explain(ctx, cancelRun)
	if exp.Status != contract.WorkflowCancelled {
		t.Fatalf("C08 terminal cancelled state mutated to %s", exp.Status)
	}
	if len(exec.AllStarts()) != 10 {
		t.Fatalf("C06 expected 10th start (day-2 cap 5) after cancel freed slot, got %d", len(exec.AllStarts()))
	}
	_ = eng.Close()

	// C08 dedicated subtest: deadline immutability, transient retries -> dead letter, no auto-redrive, confirmed monotonic redrive.
	t.Run("c08_deadline_retries_dead_letter_redrive", func(t *testing.T) {
		c08Lim := contract.DefaultLimits()
		c08Reg := contract.Registry{
			Schema:    contract.SchemaRegistryV1,
			Namespace: "demo",
			Limits:    &c08Lim,
			Targets:   []contract.TargetSpec{{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted}},
			Workflows: []contract.WorkflowSpec{{
				ID: "single", Version: 1, DeadlineS: 60,
				On:    &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
				Steps: []contract.StepSpec{{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 2, RetryDelaysS: []int64{5}}},
			}},
		}
		c08Raw, _ := contract.CanonicalizeValue(c08Reg)
		c08Pol := engine.LocalOperatorPolicyForRegistry(c08Reg, qualPrincipal, c08Reg.Namespace)
		c08Clk := testkit.NewFakeClock(t0)
		c08Exec := testkit.NewScriptedExecutor(c08Clk, nil, execCfg)
		c08DB := filepath.Join(t.TempDir(), "c08.db")

		openC08 := func() *engine.Engine {
			e, err := engine.Open(ctx, engine.Config{
				DBPath:               c08DB,
				RawRegistry:          c08Raw,
				AllowOfflineRegistry: true,
				Policy:               &c08Pol,
				Principal:            qualPrincipal,
				Clock:                c08Clk,
				Executors:            allTargetExecMap(c08Reg, c08Exec),
			})
			if err != nil {
				t.Fatalf("open c08: %v", err)
			}
			return e
		}

		e := openC08()
		// 1. Deadline timeout -> immutable WorkflowTimedOut even on late completion.
		if _, err := e.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "c08-dl-to", t0)); err != nil {
			t.Fatalf("C08 publish deadline event: %v", err)
		}
		insts0, err := e.Store().ListInstances(ctx, "demo", "", 10)
		if err != nil || len(insts0) != 1 {
			t.Fatalf("C08 ListInstances: %+v err=%v", insts0, err)
		}
		toRun := insts0[0].RunKey
		c08Clk.AdvanceSeconds(60)
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain timeout: %v", err)
		}
		if _, err := c08Exec.Accept("lint:1"); err != nil {
			t.Fatalf("C08 late accept: %v", err)
		}
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain after late accept: %v", err)
		}
		toExp, err := e.Explain(ctx, toRun)
		if err != nil || toExp.Status != contract.WorkflowTimedOut {
			t.Fatalf("C08 expected immutable WorkflowTimedOut after deadline + late accept, got %s err=%v", toExp.Status, err)
		}

		// 2. Permanent input/step error -> immediate terminal WorkflowFailed without retry.
		permStartsBefore := len(c08Exec.AllStarts())
		if _, err := e.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "c08-perm", c08Clk.Now().UTC())); err != nil {
			t.Fatalf("C08 publish perm event: %v", err)
		}
		if _, err := c08Exec.Fail("lint:2", contract.ErrKindPermanent, contract.ReasonInvalidID); err != nil {
			t.Fatalf("C08 fail permanent: %v", err)
		}
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain permanent: %v", err)
		}
		c08Clk.AdvanceSeconds(10)
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain post-permanent: %v", err)
		}
		if len(c08Exec.AllStarts()) != permStartsBefore+1 {
			t.Fatalf("C08 permanent error must not retry: starts before=%d after=%d", permStartsBefore, len(c08Exec.AllStarts()))
		}

		// 3. Transient retries through limit (attempt 1 -> 5s backoff -> attempt 2 -> dead letter).
		if _, err := e.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "c08-retry", c08Clk.Now().UTC())); err != nil {
			t.Fatalf("C08 publish retry event: %v", err)
		}
		if _, err := c08Exec.Fail("lint:3", contract.ErrKindTransient, contract.ReasonFailed); err != nil {
			t.Fatalf("C08 fail attempt 1: %v", err)
		}
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain attempt 1: %v", err)
		}
		c08Clk.AdvanceSeconds(5)
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain attempt 2 start: %v", err)
		}
		if _, err := c08Exec.Fail("lint:4", contract.ErrKindTransient, contract.ReasonFailed); err != nil {
			t.Fatalf("C08 fail attempt 2: %v", err)
		}
		if _, err := e.Drain(ctx); err != nil {
			t.Fatalf("C08 drain attempt 2 fail: %v", err)
		}

		dls, err := e.ListDeadLetters(ctx, "demo", 20)
		if err != nil {
			t.Fatalf("C08 ListDeadLetters: %v", err)
		}
		var retryDL *contract.DeadLetterRecord
		for i := range dls {
			if dls[i].Reason == contract.ReasonRetriesExhausted {
				retryDL = &dls[i]
				break
			}
		}
		if retryDL == nil || retryDL.OriginKey == "" {
			t.Fatalf("C08 expected retries_exhausted dead letter with lineage OriginKey, got %+v", dls)
		}
		startsBefore := len(c08Exec.AllStarts())
		if err := e.Close(); err != nil {
			t.Fatalf("C08 close before restart: %v", err)
		}

		// 4. Restart MUST NOT auto-redrive; dry-run writes nothing; live redrive increments generation monotonically.
		e = openC08()
		defer func() { _ = e.Close() }()
		if _, err := e.RecoverOnStartup(ctx); err != nil {
			t.Fatalf("C08 RecoverOnStartup: %v", err)
		}
		if len(c08Exec.AllStarts()) != startsBefore {
			t.Fatalf("C08 restart auto-redrove dead letter")
		}
		dryRes, err := e.Redrive(ctx, contract.RedriveRequest{
			Operator:      qualPrincipal,
			Justification: "c08 dry run",
			Key:           retryDL.DeadLetterKey,
			DryRun:        true,
		})
		if err != nil || !dryRes.DryRun || dryRes.MatchedCount != 1 || len(dryRes.RedrivenKeys) != 0 {
			t.Fatalf("C08 dry-run failed: %+v err=%v", dryRes, err)
		}
		liveRes, err := e.Redrive(ctx, contract.RedriveRequest{
			Operator:      qualPrincipal,
			Justification: "c08 confirmed redrive",
			Key:           retryDL.DeadLetterKey,
			DryRun:        false,
		})
		if err != nil || liveRes.Generation != retryDL.Generation+1 || len(liveRes.RedrivenKeys) != 1 {
			t.Fatalf("C08 live redrive failed: got %+v (want gen=%d), err=%v", liveRes, retryDL.Generation+1, err)
		}
		if len(c08Exec.AllStarts()) != startsBefore+1 {
			t.Fatalf("C08 live redrive expected 1 new start, got %d -> %d", startsBefore, len(c08Exec.AllStarts()))
		}
	})
}

// TestConformanceC09C10C11C12AllSixGoldenScenarios verifies C09, C10, C11, C12
// across all six golden scenarios in examples/scenarios.json through the full
// real engine + SQLite harness.
func TestConformanceC09C10C11C12AllSixGoldenScenarios(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rawReg, _, rawCases, _, _ := loadExamples(t)
	results, traces, err := engine.Simulate(ctx, rawReg, rawCases)
	if err != nil {
		t.Fatalf("engine.Simulate all 6 golden scenarios: %v", err)
	}
	if len(results) != 6 || len(traces) != 6 {
		t.Fatalf("expected 6 results & traces, got %d / %d", len(results), len(traces))
	}
	for i, res := range results {
		if !res.Passed() {
			t.Fatalf("golden scenario %q failed:\n%s", res.CaseID, testkit.FormatStepMismatches(res.Mismatches))
		}
		if err := contract.ValidateTrace(traces[i]); err != nil {
			t.Fatalf("golden scenario %q invalid trace: %v", res.CaseID, err)
		}
	}

	// Verify C13 missing scheduler lock capability blocks live registry compilation fail-closed.
	_, reg, _, suite, _ := loadExamples(t)
	graphPath := filepath.Join(t.TempDir(), "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}
	clk := testkit.NewFakeClock(time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC))
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	badBindings := makeLiveBindings(t, ctx, reg, graphPath, exec)
	gb := badBindings.Graphs["release-local"]
	gb.Capabilities.SchedulerLockCompat = false
	badBindings.Graphs["release-local"] = gb
	if _, err := registry.CompileLive(rawReg, *badBindings, nil); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("C13 expected ReasonCapabilityMissing when SchedulerLockCompat=false, got %v", err)
	}

	// Verify C11 missing/corrupt graph observe fails closed and NEVER creates an empty graph file.
	missingGraph := filepath.Join(t.TempDir(), "does-not-exist.json")
	obs := observe.New(observe.Config{})
	if _, err := obs.Observe(ctx, contract.GraphRef{
		Namespace:    reg.Namespace,
		GraphID:      "release",
		Epoch:        1,
		ResolvedPath: missingGraph,
	}, clk.Now().UTC()); !contract.IsReason(err, contract.ReasonGraphMissing) {
		t.Fatalf("C11 expected ReasonGraphMissing on missing graph, got %v", err)
	}
	if _, statErr := os.Stat(missingGraph); !os.IsNotExist(statErr) {
		t.Fatalf("C11 missing graph observation created file at %s", missingGraph)
	}
	corruptGraph := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corruptGraph, []byte("{broken json"), 0o600); err != nil {
		t.Fatalf("write corrupt graph: %v", err)
	}
	if _, err := obs.Observe(ctx, contract.GraphRef{
		Namespace:    reg.Namespace,
		GraphID:      "release",
		Epoch:        1,
		ResolvedPath: corruptGraph,
	}, clk.Now().UTC()); err == nil {
		t.Fatalf("C11 expected error on corrupt graph JSON, got nil")
	}
}

// TestConformanceC14SecurityInjectionOverloadAndTelemetry verifies C14:
// forged internal topics/sources, foreign namespaces, oversize/deep-nested payloads,
// full journal & low disk thresholds preserving completion headroom, and bounded secret-free telemetry.
func TestConformanceC14SecurityInjectionOverloadAndTelemetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	execCfg := testkit.IdempotentExecutorConfig()
	execCfg.CancelGuarantee = true
	exec := testkit.NewScriptedExecutor(clk, nil, execCfg)
	rawReg, reg := makeDemoRegistry(t, contract.DefaultLimits(), 1, nil, false)
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)

	var freeBytes atomic.Uint64
	freeBytes.Store(500 << 20)

	ev1 := testkit.BuildAcceptedEvent("demo", "c14-ok", t0)
	ev1Bytes, _ := contract.CanonicalizeValue(ev1)
	maxJournal := int64(len(ev1Bytes)) + 48

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               filepath.Join(t.TempDir(), "c14.db"),
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            qualPrincipal,
		Clock:                clk,
		MaxJournalBytes:      maxJournal,
		MinDiskFreeBytes:     100 << 20,
		DiskFreeFn:           func(string) (uint64, error) { return freeBytes.Load(), nil },
		Executors:            allTargetExecMap(reg, exec),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	// 1. Forged reserved internal topic/source rejected fail-closed.
	forgedEv := testkit.BuildAcceptedEvent("demo", "forged-int", t0)
	forgedEv.Type = "effect.accepted"
	if _, err := eng.PublishEvent(ctx, qualPrincipal, forgedEv); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("C14 expected ErrKindDenied for forged internal topic, got %v", err)
	}

	// 2. Foreign namespace rejected fail-closed.
	foreignEv := testkit.BuildAcceptedEvent("foreign", "f-1", t0)
	if _, err := eng.PublishEvent(ctx, qualPrincipal, foreignEv); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("C14 expected ErrKindDenied for foreign namespace, got %v", err)
	}

	// 3. Oversize envelope (>64KiB), path/ID injection, and over-depth loop rejected fail-closed.
	big := make([]byte, contract.DefaultEventJSONOptions().MaxBytes+100)
	for i := range big {
		big[i] = 'x'
	}
	if _, err := eng.PublishRaw(ctx, qualPrincipal, big); !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) {
		t.Fatalf("C14 expected ReasonEnvelopeTooLarge, got %v", err)
	}
	injEv := testkit.BuildAcceptedEvent("demo", "../etc/passwd", t0)
	if _, err := eng.PublishEvent(ctx, qualPrincipal, injEv); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("C14 expected ErrKindInvalid for path-injection event ID, got %v", err)
	}
	if _, err := eng.Router().AppendEvent(ctx, router.IngressRequest{
		Principal: qualPrincipal,
		Event:     testkit.BuildAcceptedEvent("demo", "over-depth", t0),
		Depth:     contract.DefaultLimits().Depth + 5,
		Audience:  "demo",
	}); !contract.IsReason(err, contract.ReasonDepthExceeded) {
		t.Fatalf("C14 expected ReasonDepthExceeded on over-depth event loop, got %v", err)
	}

	// 4. Commit ev1 (launches lint:1 + test:1), hit MaxJournalBytes -> new event rejected,
	//    drop disk below MinDiskFreeBytes -> new event fails with ReasonDiskFull,
	//    while in-flight completions + CancelRun + Status + Pause STILL succeed (completion headroom!).
	if _, err := eng.PublishEvent(ctx, qualPrincipal, ev1); err != nil {
		t.Fatalf("publish ev1: %v", err)
	}
	if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "c14-full", t0)); !contract.IsReason(err, contract.ReasonOverloaded) {
		t.Fatalf("C14 expected ReasonOverloaded on full journal, got %v", err)
	}
	freeBytes.Store(10 << 20)
	if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent("demo", "c14-disk", t0)); !contract.IsReason(err, contract.ReasonDiskFull) {
		t.Fatalf("C14 expected ReasonDiskFull on low disk, got %v", err)
	}
	_, _ = exec.Accept("lint:1")
	dr, err := eng.Drain(ctx)
	if err != nil || !dr.Halted || dr.HaltReason != contract.ReasonDiskFull || dr.Accepted != 1 || dr.Starts != 0 {
		t.Fatalf("C14 expected completion accepted + Halted(disk_full) + 0 new starts, got dr=%+v err=%v", dr, err)
	}

	// 5. Bounded telemetry validation & secret-free audit verification.
	if err := eng.Pause(ctx, qualPrincipal, "pause secret=super_secret_token_c14"); err != nil {
		t.Fatalf("Pause under low disk: %v", err)
	}
	st, err := eng.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if err := admin.ValidateBoundedStatus(st); err != nil {
		t.Fatalf("C14 ValidateBoundedStatus failed: %v", err)
	}
	jb, err := eng.JournalBytes(ctx)
	if err != nil || jb <= 0 {
		t.Fatalf("JournalBytes: %d err=%v", jb, err)
	}
	snap, err := admin.CollectMetrics(ctx, st, jb, admin.MetricsOptions{
		MinDiskFreeBytes:  100 << 20,
		MaxJournalBytes:   maxJournal,
		DiskFreeThreshold: true,
	})
	if err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}
	snapJSON, _ := json.Marshal(snap)
	if strings.Contains(string(snapJSON), "super_secret_token_c14") {
		t.Fatalf("C14 telemetry leaked secret: %s", string(snapJSON))
	}
	audits, _ := eng.Store().ListAudit(ctx, "demo", 0, 100)
	for _, a := range audits {
		if strings.Contains(a.Detail, "super_secret_token_c14") {
			t.Fatalf("C14 audit leaked secret: %q", a.Detail)
		}
	}
}

// TestConformanceC15BackupRestoreIncompatibleSchemaAndWatcherHandover verifies C15:
// consistent offline backup with active handles + graph manifest, newer schema &
// interrupted migration rejection, paused restore with zero spurious sends, and
// safe watcher adoption + rollback handover.
func TestConformanceC15BackupRestoreIncompatibleSchemaAndWatcherHandover(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rawReg, reg, _, suite, t0 := loadExamples(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "c15.db")
	graphPath := filepath.Join(tmp, "release.json")
	if err := engine.InitVestigiumGraphFromScenario(graphPath, suite); err != nil {
		t.Fatalf("InitVestigiumGraphFromScenario: %v", err)
	}

	clk := testkit.NewFakeClock(t0)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	pol := engine.LocalOperatorPolicyForRegistry(reg, qualPrincipal, reg.Namespace)
	az, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	polDig, err := pol.CanonicalDigest()
	if err != nil {
		t.Fatalf("pol.CanonicalDigest: %v", err)
	}

	// Safe watcher adoption checks offline plan parity BEFORE acquiring <graph>.recheck.lock.
	adoptRep, err := admin.AdoptWatcher(ctx, admin.AdoptOptions{
		RawRegistry:  rawReg,
		Bindings:     makeLiveBindings(t, ctx, reg, graphPath, exec),
		GraphID:      "release",
		GraphPath:    graphPath,
		GraphEpoch:   1,
		At:           t0,
		Operator:     qualPrincipal,
		Authorizer:   az,
		PolicyDigest: polDig,
	})
	if err != nil || !adoptRep.Parity.ParityOK || adoptRep.Lock == nil {
		t.Fatalf("C15 AdoptWatcher failed: rep=%+v err=%v", adoptRep, err)
	}
	if err := adoptRep.Lock.Release(); err != nil {
		t.Fatalf("release adopt lock: %v", err)
	}

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:                dbPath,
		RawRegistry:           rawReg,
		Bindings:              makeLiveBindings(t, ctx, reg, graphPath, exec),
		Policy:                &pol,
		Authorizer:            az,
		Principal:             qualPrincipal,
		Clock:                 clk,
		Executors:             allTargetExecMap(reg, exec),
		AcquireSchedulerLocks: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Start active work so unresolved handles exist during backup & rollback handover.
	if _, err := eng.PublishEvent(ctx, qualPrincipal, testkit.BuildAcceptedEvent(reg.Namespace, "c15-b1", t0)); err != nil {
		_ = eng.Close()
		t.Fatalf("PublishEvent: %v", err)
	}

	backupDir := filepath.Join(tmp, "backup")
	bundle, err := admin.Backup(ctx, admin.BackupOptions{
		Store:         eng.Store(),
		DestDir:       backupDir,
		Graphs:        eng.ManagedGraphs(),
		Operator:      qualPrincipal,
		Justification: "c15 qualification backup",
		Authorizer:    az,
		PolicyDigest:  polDig,
		Clock:         clk,
	})
	if err != nil {
		_ = eng.Close()
		t.Fatalf("admin.Backup: %v", err)
	}
	if bundle.Manifest.UnresolvedCount != 2 || !bundle.Manifest.PausedOnRestore {
		_ = eng.Close()
		t.Fatalf("unexpected backup manifest: %+v", bundle.Manifest)
	}

	// Safe rollback handover back to legacy watcher releases <graph>.recheck.lock cleanly.
	rbRep, err := admin.RollbackToWatcher(ctx, eng, admin.RollbackOptions{
		Operator:         qualPrincipal,
		Justification:    "c15 rollback handover",
		InventoryOutPath: filepath.Join(tmp, "handles.json"),
		DrainBeforeClose: true,
		VerifyLockFree:   true,
	})
	if err != nil || !rbRep.Paused || !rbRep.LockVerifiedFree || rbRep.Inventory.TotalUnresolved != 2 {
		t.Fatalf("RollbackToWatcher failed: rep=%+v err=%v", rbRep, err)
	}

	// Verify paused isolated restore emits ZERO spurious sends.
	restDB := filepath.Join(tmp, "restored", "eventum.db")
	restGraph := filepath.Join(tmp, "restored", "release.json")
	st, rep, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:     backupDir,
		DestDBPath:    restDB,
		RestoreGraphs: map[string]string{"release": restGraph},
		Operator:      qualPrincipal,
		Justification: "c15 isolated restore",
		Authorizer:    az,
		PolicyDigest:  polDig,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("admin.Restore: %v", err)
	}
	_ = st.Close()
	if !rep.Paused || rep.Inventory.TotalUnresolved != 2 {
		t.Fatalf("expected paused restore with 2 unresolved handles, got %+v", rep)
	}

	freshExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	engRest, err := engine.Open(ctx, engine.Config{
		DBPath:     restDB,
		Policy:     &pol,
		Authorizer: az,
		Principal:  qualPrincipal,
		Clock:      clk,
		Executors:  allTargetExecMap(reg, freshExec),
	})
	if err != nil {
		t.Fatalf("Open restored: %v", err)
	}
	recSum, err := engRest.RecoverOnStartup(ctx)
	_ = engRest.Close()
	if err != nil || !recSum.Paused || len(freshExec.AllStarts()) != 0 {
		t.Fatalf("restored engine must remain paused with 0 spurious starts, got sum=%+v starts=%v err=%v", recSum, freshExec.AllStarts(), err)
	}

	// Verify newer schema version (user_version=99) fails closed with ReasonSchemaIncompatible.
	badBackupDir := filepath.Join(tmp, "newer-schema")
	if err := os.MkdirAll(badBackupDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rawDBBytes, _ := os.ReadFile(filepath.Join(backupDir, "eventum.db"))
	badDB := filepath.Join(badBackupDir, "eventum.db")
	_ = os.WriteFile(badDB, rawDBBytes, 0o600)
	sqlDB, _ := sql.Open("sqlite", badDB)
	_, _ = sqlDB.ExecContext(ctx, `PRAGMA user_version = 99`)
	_ = sqlDB.Close()
	tamperedBytes, _ := os.ReadFile(badDB)
	sum := sha256.Sum256(tamperedBytes)
	man := bundle.Manifest
	man.DatabaseSHA256 = contract.Digest(hex.EncodeToString(sum[:]))
	man.GraphEpochs = nil
	man.GraphDigests = nil
	manBytes, _ := json.Marshal(man)
	_ = os.WriteFile(filepath.Join(badBackupDir, "manifest.json"), manBytes, 0o600)

	if _, _, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:  badBackupDir,
		DestDBPath: filepath.Join(tmp, "should-not-exist.db"),
		Clock:      clk,
	}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("C15 expected ReasonSchemaIncompatible on newer schema, got %v", err)
	}

	// Verify interrupted migration (tables present with user_version=0) fails closed.
	interruptedDB := filepath.Join(tmp, "interrupted-mig.db")
	migSQL, err := sql.Open("sqlite", interruptedDB)
	if err != nil {
		t.Fatalf("open interrupted db: %v", err)
	}
	if _, err := migSQL.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d; PRAGMA user_version = 0; CREATE TABLE partial_migration(id INT);`, store.ApplicationID)); err != nil {
		_ = migSQL.Close()
		t.Fatalf("seed interrupted migration db: %v", err)
	}
	if err := migSQL.Close(); err != nil {
		t.Fatalf("close interrupted db: %v", err)
	}
	if _, err := store.Open(ctx, interruptedDB, store.Options{Clock: clk}); !contract.IsReason(err, contract.ReasonSchemaIncompatible) {
		t.Fatalf("C15 expected ReasonSchemaIncompatible on interrupted migration DB, got %v", err)
	}
}

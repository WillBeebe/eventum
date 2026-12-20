package timers

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

type plainClock struct {
	t time.Time
}

func (p plainClock) Now() time.Time { return p.t }

type faultInjectingCommitStore struct {
	*MemoryStore
	failOnCommitN int
	commits       int
}

func (f *faultInjectingCommitStore) CommitOccurrence(ctx context.Context, occ contract.ScheduledOccurrence, consumedTimerKey contract.Key, nextTimer *contract.TimerRecord, derivedEvent *contract.Event, policyDigest contract.Digest, now time.Time) (bool, error) {
	f.commits++
	if f.failOnCommitN > 0 && f.commits == f.failOnCommitN {
		return false, errors.New("simulated crash before commit")
	}
	return f.MemoryStore.CommitOccurrence(ctx, occ, consumedTimerKey, nextTimer, derivedEvent, policyDigest, now)
}

func TestScheduler_ExactEqualityNoEarlyExpiryAndDeterministicOrdering(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	sched := NewScheduler(ms, clk, polDig)

	// Cron schedule activates strictly after t0 -> first due is 2030-01-02T09:00:00Z.
	cronTimer, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "daily",
		Version:    1,
		Spec: contract.ScheduleSpec{
			Cron:    "0 9 * * *",
			Zone:    "UTC",
			Misfire: contract.MisfireCoalesce,
		},
		Generation: 1,
		After:      t0,
	})
	if err != nil {
		t.Fatalf("ArmSchedule: %v", err)
	}
	wantFirstDue := time.Date(2030, 1, 2, 9, 0, 0, 0, time.UTC)
	if !cronTimer.DueAt.Equal(wantFirstDue) {
		t.Fatalf("first cron due = %v, want %v", cronTimer.DueAt, wantFirstDue)
	}

	// 1ns before dueAt: must NOT fire.
	clk.Set(wantFirstDue.Add(-time.Nanosecond))
	resBefore, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resBefore.Occurrences) != 0 || len(resBefore.Firings) != 0 {
		t.Fatalf("early firing before dueAt: res=%+v err=%v", resBefore, err)
	}

	// Exact equality now == dueAt: MUST fire once.
	clk.Set(wantFirstDue)
	resEq, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resEq.Occurrences) != 1 {
		t.Fatalf("Scan at exact equality: res=%+v err=%v", resEq, err)
	}
	wantOccKey, _ := contract.OccurrenceKey("demo", "daily", 1, wantFirstDue)
	if resEq.Occurrences[0].OccurrenceKey != wantOccKey {
		t.Fatalf("occurrence key = %s, want %s", resEq.Occurrences[0].OccurrenceKey, wantOccKey)
	}

	// Repeat scan at same instant and 30s later must NOT duplicate occurrences.
	if resDup, err := sched.Scan(ctx, clk.Now()); err != nil || len(resDup.Occurrences) != 0 {
		t.Fatalf("repeat scan refired: %+v, err=%v", resDup, err)
	}
	clk.AdvanceSeconds(30)
	if resDup2, err := sched.Scan(ctx, clk.Now()); err != nil || len(resDup2.Occurrences) != 0 {
		t.Fatalf("repeat scan +30s refired: %+v, err=%v", resDup2, err)
	}

	// Deterministic due ordering: earlier DueAt first, ties broken by TimerKey ASC.
	tieTime := clk.Now().Add(time.Minute)
	earlierTime := clk.Now().Add(30 * time.Second)
	t1, err := sched.ArmOneShot(ctx, "demo", contract.TimerWorkflowEnd, "run-tie-a", 1, tieTime, "")
	if err != nil {
		t.Fatalf("ArmOneShot t1: %v", err)
	}
	t2, err := sched.ArmOneShot(ctx, "demo", contract.TimerStepEnd, "run-tie-b", 1, tieTime, "")
	if err != nil {
		t.Fatalf("ArmOneShot t2: %v", err)
	}
	tEarly, err := sched.ArmOneShot(ctx, "demo", contract.TimerRetry, "run-early", 1, earlierTime, "")
	if err != nil {
		t.Fatalf("ArmOneShot tEarly: %v", err)
	}

	clk.Set(tieTime)
	due, err := sched.ListDue(ctx, clk.Now(), 10)
	if err != nil || len(due) != 3 {
		t.Fatalf("ListDue = (%d, %v), want 3", len(due), err)
	}
	if due[0].TimerKey != tEarly.TimerKey {
		t.Fatalf("due[0] = %s, want earlier timer %s", due[0].TimerKey, tEarly.TimerKey)
	}
	wantTieOrder := []contract.Key{t1.TimerKey, t2.TimerKey}
	if string(t2.TimerKey) < string(t1.TimerKey) {
		wantTieOrder = []contract.Key{t2.TimerKey, t1.TimerKey}
	}
	if due[1].TimerKey != wantTieOrder[0] || due[2].TimerKey != wantTieOrder[1] {
		t.Fatalf("tie-break order = [%s, %s], want [%s, %s]", due[1].TimerKey, due[2].TimerKey, wantTieOrder[0], wantTieOrder[1])
	}
}

func TestScheduler_250MissedTicksAndCrashRecovery_C05(t *testing.T) {
	ctx := context.Background()
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("skip_coalesce_catchup_end_to_end", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			policy      contract.MisfirePolicy
			limit       int
			wantEmitted int
			wantDropped int
		}{
			{"skip", contract.MisfireSkip, 0, 0, 250},
			{"coalesce", contract.MisfireCoalesce, 0, 1, 249},
			{"catch_up_40", contract.MisfireCatchUp, 40, 40, 210},
			{"catch_up_100", contract.MisfireCatchUp, 100, 100, 150},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clk := testkit.NewFakeClock(t0)
				ms := NewMemoryStore()
				sched := NewScheduler(ms, clk, polDig)

				// First due will be 00:05:00Z; 250 ticks is 00:05 .. 20:50.
				if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
					Namespace:  "demo",
					ScheduleID: "job",
					Version:    1,
					Spec: contract.ScheduleSpec{
						Cron:         "*/5 * * * *",
						Zone:         "UTC",
						Misfire:      tc.policy,
						CatchUpLimit: tc.limit,
					},
					Generation: 1,
					After:      t0,
				}); err != nil {
					t.Fatalf("ArmSchedule: %v", err)
				}

				// Advance 250 * 5m + 1m -> 20:51:00Z (all 250 ticks strictly missed).
				clk.Advance(250*5*time.Minute + time.Minute)
				res, err := sched.Scan(ctx, clk.Now())
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if len(res.Occurrences) != tc.wantEmitted || res.DroppedCount != tc.wantDropped {
					t.Fatalf("occurrences=%d dropped=%d, want (%d, %d)", len(res.Occurrences), res.DroppedCount, tc.wantEmitted, tc.wantDropped)
				}
				if len(ms.ListOccurrences()) != tc.wantEmitted || len(ms.Events()) != tc.wantEmitted {
					t.Fatalf("persisted occurrences=%d events=%d, want %d", len(ms.ListOccurrences()), len(ms.Events()), tc.wantEmitted)
				}
				// Verify strict chronological order and uniqueness of OccurrenceKeys.
				seenKeys := make(map[contract.Key]struct{}, len(res.Occurrences))
				for i, occ := range res.Occurrences {
					if _, dup := seenKeys[occ.OccurrenceKey]; dup {
						t.Fatalf("duplicate occurrence key %s", occ.OccurrenceKey)
					}
					seenKeys[occ.OccurrenceKey] = struct{}{}
					if i > 0 && !occ.NominalUTC.After(res.Occurrences[i-1].NominalUTC) {
						t.Fatalf("occurrences not strictly chronological at index %d: %v <= %v", i, occ.NominalUTC, res.Occurrences[i-1].NominalUTC)
					}
				}
				// Repeat scan must emit 0.
				if res2, err := sched.Scan(ctx, clk.Now()); err != nil || len(res2.Occurrences) != 0 {
					t.Fatalf("repeat scan after recovery emitted %d", len(res2.Occurrences))
				}
			})
		}
	})

	t.Run("mid_catch_up_crash_resumes_without_duplicates", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		ms := NewMemoryStore()
		faultStore := &faultInjectingCommitStore{MemoryStore: ms, failOnCommitN: 15}
		sched := NewScheduler(faultStore, clk, polDig)

		if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
			Namespace:  "demo",
			ScheduleID: "job",
			Version:    1,
			Spec: contract.ScheduleSpec{
				Cron:         "*/5 * * * *",
				Zone:         "UTC",
				Misfire:      contract.MisfireCatchUp,
				CatchUpLimit: 40,
			},
			Generation: 1,
			After:      t0,
		}); err != nil {
			t.Fatalf("ArmSchedule: %v", err)
		}

		clk.Advance(250*5*time.Minute + time.Minute)
		if _, err := sched.Scan(ctx, clk.Now()); err == nil {
			t.Fatal("expected simulated mid-catch-up crash on 15th commit")
		}
		if got := len(ms.ListOccurrences()); got != 14 {
			t.Fatalf("persisted occurrences before crash = %d, want 14", got)
		}

		// Restart with clean store wrapper on same durable MemoryStore.
		schedRecovered := NewScheduler(ms, clk, polDig)
		res2, err := schedRecovered.Scan(ctx, clk.Now())
		if err != nil {
			t.Fatalf("recovery Scan: %v", err)
		}
		// Remaining 26 occurrences (14..39) are committed cleanly; total = 40.
		if len(res2.Occurrences) != 26 {
			t.Fatalf("recovered occurrences = %d, want 26", len(res2.Occurrences))
		}
		if total := len(ms.ListOccurrences()); total != 40 {
			t.Fatalf("total persisted occurrences after recovery = %d, want 40", total)
		}
		if totalEv := len(ms.Events()); totalEv != 40 {
			t.Fatalf("total timer.fired events = %d, want 40", totalEv)
		}
	})
}

func TestScheduler_GenerationReplacementCancellationAndClaimExpiry_C05_C10(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	polDig := contract.FixtureEvidenceDigest("policy", 1)

	var handled []contract.TimerFiring
	sched := NewScheduler(ms, clk, polDig, WithHandler(func(_ context.Context, f contract.TimerFiring) error {
		handled = append(handled, f)
		return nil
	}))

	// Arm claim expiry gen 1 at t0 + 21600s, then renew to gen 2 at t0 + 40000s.
	exp1 := t0.Add(21600 * time.Second)
	exp2 := t0.Add(40000 * time.Second)
	t1, err := sched.ArmClaimExpiry(ctx, "demo", "release", 1, &exp1, clk.Now())
	if err != nil || t1 == nil {
		t.Fatalf("ArmClaimExpiry gen1: (%v, %v)", t1, err)
	}
	t2, err := sched.ArmClaimExpiry(ctx, "demo", "release", 2, &exp2, clk.Now())
	if err != nil || t2 == nil {
		t.Fatalf("ArmClaimExpiry gen2: (%v, %v)", t2, err)
	}

	// Obsolete gen 1 cannot be re-armed after gen 2.
	if _, err := sched.ArmClaimExpiry(ctx, "demo", "release", 1, &exp1, clk.Now()); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected ReasonStaleEpoch arming obsolete gen 1, got %v", err)
	}

	// Advance to old expiry exp1: gen 1 was cancelled so NOTHING fires!
	clk.Set(exp1)
	resOld, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resOld.Firings) != 0 {
		t.Fatalf("obsolete gen 1 fired at exp1: res=%+v err=%v", resOld, err)
	}

	// Advance 1s before exp2: still nothing.
	clk.Set(exp2.Add(-time.Second))
	if resPre, _ := sched.Scan(ctx, clk.Now()); len(resPre.Firings) != 0 {
		t.Fatalf("claim expiry fired early at exp2-1s: %+v", resPre)
	}

	// Exact equality at exp2: gen 2 fires once.
	clk.Set(exp2)
	resNew, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resNew.Firings) != 1 || resNew.Firings[0].Generation != 2 {
		t.Fatalf("expected gen 2 firing at exp2, got res=%+v err=%v", resNew, err)
	}
	if len(handled) != 1 || handled[0].TimerKey != t2.TimerKey {
		t.Fatalf("handler firings = %+v, want [%s]", handled, t2.TimerKey)
	}
	// Repeat scan does not re-fire consumed gen 2.
	if resRepeat, _ := sched.Scan(ctx, clk.Now()); len(resRepeat.Firings) != 0 {
		t.Fatalf("consumed claim expiry refired: %+v", resRepeat)
	}

	// Already-expired or nil expiry cancels armed timers without arming immediate timer.
	exp3 := clk.Now().Add(time.Hour)
	if _, err := sched.ArmClaimExpiry(ctx, "demo", "release", 3, &exp3, clk.Now()); err != nil {
		t.Fatalf("ArmClaimExpiry gen3: %v", err)
	}
	past := clk.Now().Add(-time.Second)
	recPast, err := sched.ArmClaimExpiry(ctx, "demo", "release", 4, &past, clk.Now())
	if err != nil || recPast != nil {
		t.Fatalf("expected nil record for already-expired claim, got (%v, %v)", recPast, err)
	}
	if due, _ := sched.ListDue(ctx, clk.Now().Add(2*time.Hour), 10); len(due) != 0 {
		t.Fatalf("expected 0 armed claim_expiry timers after cancellation, got %+v", due)
	}

	// CancelSchedule suppresses firing at dueAt.
	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "temp-sched",
		Version:    1,
		Spec: contract.ScheduleSpec{
			At:   contract.FormatUTC(clk.Now().Add(10 * time.Minute)),
			Zone: "UTC",
		},
		Generation: 1,
	}); err != nil {
		t.Fatalf("ArmSchedule one-shot: %v", err)
	}
	if err := sched.CancelSchedule(ctx, "demo", "temp-sched", 1); err != nil {
		t.Fatalf("CancelSchedule: %v", err)
	}
	clk.Advance(time.Hour)
	if resCan, err := sched.Scan(ctx, clk.Now()); err != nil || len(resCan.Occurrences) != 0 {
		t.Fatalf("cancelled schedule fired: res=%+v err=%v", resCan, err)
	}

	// One-shot UTC schedule (ScheduleSpec.At) and workflow deadline are never skipped even far past due.
	atTarget := clk.Now().Add(time.Minute)
	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "oneshot",
		Version:    1,
		Spec:       contract.ScheduleSpec{At: contract.FormatUTC(atTarget), Zone: "UTC"},
		Generation: 1,
	}); err != nil {
		t.Fatalf("ArmSchedule oneshot: %v", err)
	}
	if _, err := sched.ArmOneShot(ctx, "demo", contract.TimerWorkflowEnd, "run-1", 1, atTarget, ""); err != nil {
		t.Fatalf("ArmOneShot deadline: %v", err)
	}
	clk.Advance(240 * time.Hour) // 10 days late
	resLate, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resLate.Occurrences) != 1 || len(resLate.Firings) != 2 {
		t.Fatalf("late one-shots should never be skipped: res=%+v err=%v", resLate, err)
	}
	// One-shot schedule does not re-arm after firing.
	if resAfter, _ := sched.Scan(ctx, clk.Now().Add(24*time.Hour)); len(resAfter.Occurrences) != 0 {
		t.Fatalf("one-shot schedule re-armed unexpectedly: %+v", resAfter)
	}
}

func TestScheduler_ClockRollbackHaltsReportsSkewAndPreventsRefire_C05(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	sched := NewScheduler(ms, clk, polDig)

	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "minutely",
		Version:    1,
		Spec: contract.ScheduleSpec{
			Cron:    "* * * * *",
			Zone:    "UTC",
			Misfire: contract.MisfireSkip,
		},
		Generation: 1,
		After:      t0,
	}); err != nil {
		t.Fatalf("ArmSchedule: %v", err)
	}

	// Advance through 09:01 and 09:02 -> 2 occurrences committed, HWM = 09:02:00Z.
	clk.Advance(time.Minute)
	if res, err := sched.Scan(ctx, clk.Now()); err != nil || len(res.Occurrences) != 1 {
		t.Fatalf("09:01 scan: (%+v, %v)", res, err)
	}
	clk.Advance(time.Minute)
	if res, err := sched.Scan(ctx, clk.Now()); err != nil || len(res.Occurrences) != 1 {
		t.Fatalf("09:02 scan: (%+v, %v)", res, err)
	}

	// Inject 90s clock rollback -> now = 09:00:30Z (< HWM 09:02:00Z).
	clk.Rollback(90 * time.Second)
	resSkew, err := sched.Scan(ctx, clk.Now())
	if !contract.IsReason(err, contract.ReasonClockRegression) {
		t.Fatalf("expected ReasonClockRegression on rollback, got err=%v", err)
	}
	if !resSkew.Halted || !resSkew.Clock.Regressed || resSkew.Clock.Skew != 90*time.Second || resSkew.Clock.GuardedAllowed {
		t.Fatalf("unexpected rollback status: %+v", resSkew)
	}
	if _, gErr := sched.EnsureGuardedExecution(ctx, clk.Now()); !contract.IsReason(gErr, contract.ReasonClockRegression) {
		t.Fatalf("EnsureGuardedExecution expected ReasonClockRegression, got %v", gErr)
	}

	// Simulated restart with plain contract.Clock still behind persisted HWM (09:01:30Z < 09:02:00Z).
	restarted := NewScheduler(ms, plainClock{t: t0.Add(90 * time.Second)}, polDig)
	resRestart, err := restarted.Scan(ctx, time.Time{})
	if !contract.IsReason(err, contract.ReasonClockRegression) || !resRestart.Halted || resRestart.Clock.Skew != 30*time.Second {
		t.Fatalf("restart below persisted HWM should halt with 30s skew: res=%+v err=%v", resRestart, err)
	}

	// Trusted time catches up to HWM (09:02:00Z): resumes without refiring 09:01 or 09:02.
	clk.Advance(90 * time.Second)
	resCatch, err := sched.Scan(ctx, clk.Now())
	if err != nil {
		t.Fatalf("Scan after catching up to HWM: %v", err)
	}
	if resCatch.Halted || resCatch.Clock.Regressed || resCatch.Clock.Skew != 0 || !resCatch.Clock.GuardedAllowed {
		t.Fatalf("expected regression cleared at HWM, got %+v", resCatch)
	}
	if len(resCatch.Occurrences) != 0 {
		t.Fatalf("already-committed occurrences refired after rollback recovery: %+v", resCatch.Occurrences)
	}

	// Next tick at 09:03:00Z fires normally.
	clk.Advance(time.Minute)
	resNext, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resNext.Occurrences) != 1 || !resNext.Occurrences[0].NominalUTC.Equal(t0.Add(3*time.Minute)) {
		t.Fatalf("09:03 scan after recovery: res=%+v err=%v", resNext, err)
	}
}

func TestScheduler_InjectOccurrenceDeduplicationAndLeapDay_C05(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	polDig := contract.FixtureEvidenceDigest("policy", 1)
	sched := NewScheduler(ms, clk, polDig)

	// SchedulerPort.InjectOccurrence injects unique occurrence without advancing clock.
	occ1, ins1, err := sched.InjectOccurrenceResult(ctx, "demo", "daily", 1, t0)
	if err != nil || !ins1 {
		t.Fatalf("InjectOccurrence #1: (%+v, %v, %v)", occ1, ins1, err)
	}
	occ2, ins2, err := sched.InjectOccurrenceResult(ctx, "demo", "daily", 1, t0)
	if err != nil || ins2 || occ2.OccurrenceKey != occ1.OccurrenceKey {
		t.Fatalf("InjectOccurrence duplicate: (%+v, ins=%v, err=%v)", occ2, ins2, err)
	}
	if len(ms.Events()) != 1 {
		t.Fatalf("expected 1 timer.fired event after duplicate inject, got %d", len(ms.Events()))
	}

	// Leap-day schedule 0 0 29 2 * through Scheduler.
	clk.Set(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	leapTimer, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "leap",
		Version:    1,
		Spec: contract.ScheduleSpec{
			Cron:    "0 0 29 2 *",
			Zone:    "UTC",
			Misfire: contract.MisfireSkip,
		},
		Generation: 1,
	})
	if err != nil {
		t.Fatalf("ArmSchedule leap: %v", err)
	}
	wantLeap := time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC)
	if !leapTimer.DueAt.Equal(wantLeap) {
		t.Fatalf("leap dueAt = %v, want %v", leapTimer.DueAt, wantLeap)
	}
	clk.Set(wantLeap)
	resLeap, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(resLeap.Occurrences) != 1 || !resLeap.Occurrences[0].NominalUTC.Equal(wantLeap) {
		t.Fatalf("leap Scan: res=%+v err=%v", resLeap, err)
	}
	// Next armed generation must point to 2036-02-29T00:00:00Z.
	nextKey, _ := contract.TimerKey("demo", contract.TimerSchedule, ScheduleOwnerKey("leap", 1), 2)
	nextRec, ok := ms.GetTimer(nextKey)
	if !ok || !nextRec.DueAt.Equal(time.Date(2036, 2, 29, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("next leap timer = (%+v, ok=%v)", nextRec, ok)
	}
}

func TestScheduler_ConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	sched := NewScheduler(ms, clk, contract.FixtureEvidenceDigest("policy", 1))

	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "concurrent",
		Version:    1,
		Spec:       contract.ScheduleSpec{Cron: "* * * * *", Zone: "UTC", Misfire: contract.MisfireCoalesce},
		Generation: 1,
		After:      t0,
	}); err != nil {
		t.Fatalf("ArmSchedule: %v", err)
	}

	clk.Advance(10 * time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = sched.Scan(ctx, clk.Now())
			_, _ = sched.ListDue(ctx, clk.Now(), 10)
			_, _ = sched.EnsureGuardedExecution(ctx, clk.Now())
			_, _ = sched.ArmOneShot(ctx, "demo", contract.TimerRetry, fmt.Sprintf("eff-%d", idx), 1, clk.Now().Add(time.Minute), "")
		}(i)
	}
	wg.Wait()

	// Exactly one occurrence (09:10:00Z, coalesce) should be persisted despite 8 concurrent Scans.
	occs := ms.ListOccurrences()
	if len(occs) != 1 || !occs[0].NominalUTC.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("concurrent scans produced unexpected occurrences: %+v", occs)
	}
}

func TestScheduler_UTCDateBoundaryAndSubsecondOrdering(t *testing.T) {
	ctx := context.Background()
	// Start 1 minute before UTC midnight on 2032-02-28 (leap year).
	t0 := time.Date(2032, 2, 28, 23, 59, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	sched := NewScheduler(ms, clk, contract.FixtureEvidenceDigest("policy", 1))

	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "midnight",
		Version:    1,
		Spec: contract.ScheduleSpec{
			Cron:    "0 0 * * *",
			Zone:    "UTC",
			Misfire: contract.MisfireSkip,
		},
		Generation: 1,
		After:      t0,
	}); err != nil {
		t.Fatalf("ArmSchedule: %v", err)
	}

	// Advance 1 minute across UTC date boundary into leap day 2032-02-29T00:00:00Z.
	clk.Advance(time.Minute)
	res, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(res.Occurrences) != 1 {
		t.Fatalf("UTC boundary Scan: res=%+v err=%v", res, err)
	}
	wantLeapMidnight := time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC)
	if !res.Occurrences[0].NominalUTC.Equal(wantLeapMidnight) {
		t.Fatalf("NominalUTC = %v, want %v", res.Occurrences[0].NominalUTC, wantLeapMidnight)
	}

	// Next armed generation must be 2032-03-01T00:00:00Z.
	clk.Set(time.Date(2032, 3, 1, 0, 0, 0, 0, time.UTC))
	res2, err := sched.Scan(ctx, clk.Now())
	if err != nil || len(res2.Occurrences) != 1 || !res2.Occurrences[0].NominalUTC.Equal(time.Date(2032, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("2032-03-01 Scan: res=%+v err=%v", res2, err)
	}

	// Sub-second due timestamps preserve exact ordering without premature firing.
	base := clk.Now()
	tHalf, err := sched.ArmOneShot(ctx, "demo", contract.TimerRetry, "r-half", 1, base.Add(500*time.Millisecond), "")
	if err != nil {
		t.Fatalf("ArmOneShot half: %v", err)
	}
	tFull, err := sched.ArmOneShot(ctx, "demo", contract.TimerRetry, "r-full", 1, base.Add(time.Second), "")
	if err != nil {
		t.Fatalf("ArmOneShot full: %v", err)
	}
	if due, err := sched.ListDue(ctx, base, 10); err != nil || len(due) != 0 {
		t.Fatalf("expected 0 due at base, got %+v (err=%v)", due, err)
	}
	clk.Set(base.Add(500 * time.Millisecond))
	dueHalf, err := sched.ListDue(ctx, clk.Now(), 10)
	if err != nil || len(dueHalf) != 1 || dueHalf[0].TimerKey != tHalf.TimerKey {
		t.Fatalf("expected only tHalf due at +500ms, got %+v (err=%v)", dueHalf, err)
	}
	clk.Set(base.Add(time.Second))
	dueBoth, err := sched.ListDue(ctx, clk.Now(), 10)
	if err != nil || len(dueBoth) != 2 || dueBoth[0].TimerKey != tHalf.TimerKey || dueBoth[1].TimerKey != tFull.TimerKey {
		t.Fatalf("expected [tHalf, tFull] at +1s, got %+v (err=%v)", dueBoth, err)
	}
}

type failingArmCancelStore struct {
	*MemoryStore
	failArm    bool
	failCancel bool
}

func (f *failingArmCancelStore) ArmTimer(ctx context.Context, t contract.TimerRecord) error {
	if f.failArm {
		return contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded, "injected ArmTimer failure")
	}
	return f.MemoryStore.ArmTimer(ctx, t)
}

func (f *failingArmCancelStore) CancelTimersForOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error {
	if f.failCancel {
		return contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded, "injected CancelTimersForOwner failure")
	}
	return f.MemoryStore.CancelTimersForOwner(ctx, namespace, kind, ownerKey)
}

func TestScheduler_FailedGenerationReplacementDoesNotSuppressActiveGen1(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	ms := NewMemoryStore()
	fs := &failingArmCancelStore{MemoryStore: ms}
	sched := NewScheduler(fs, clk, contract.FixtureEvidenceDigest("policy", 1))

	// 1. Arm gen 1 for one-shot, claim expiry, and schedule.
	t1 := t0.Add(10 * time.Minute)
	oneGen1, err := sched.ArmOneShot(ctx, "demo", contract.TimerWorkflowEnd, "run-1", 1, t1, "")
	if err != nil {
		t.Fatalf("ArmOneShot gen1: %v", err)
	}
	exp1 := t0.Add(20 * time.Minute)
	expGen1, err := sched.ArmClaimExpiry(ctx, "demo", "release", 1, &exp1, clk.Now())
	if err != nil || expGen1 == nil {
		t.Fatalf("ArmClaimExpiry gen1: (%v, %v)", expGen1, err)
	}
	schedGen1, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "sched-fail",
		Version:    1,
		Spec:       contract.ScheduleSpec{Cron: "30 9 * * *", Zone: "UTC", Misfire: contract.MisfireSkip},
		Generation: 1,
		After:      t0,
	})
	if err != nil {
		t.Fatalf("ArmSchedule gen1: %v", err)
	}

	// 2. Inject transient store failures on gen 2 replacement attempts.
	fs.failArm = true
	fs.failCancel = true

	if _, err := sched.ArmOneShot(ctx, "demo", contract.TimerWorkflowEnd, "run-1", 2, t1.Add(time.Hour), ""); err == nil {
		t.Fatal("expected ArmOneShot gen2 to fail")
	}
	exp2 := t0.Add(2 * time.Hour)
	if _, err := sched.ArmClaimExpiry(ctx, "demo", "release", 2, &exp2, clk.Now()); err == nil {
		t.Fatal("expected ArmClaimExpiry(future) gen2 to fail")
	}
	if _, err := sched.ArmClaimExpiry(ctx, "demo", "release", 2, nil, clk.Now()); err == nil {
		t.Fatal("expected ArmClaimExpiry(nil/cancel) gen2 to fail")
	}
	if _, err := sched.ArmSchedule(ctx, ScheduleActivation{
		Namespace:  "demo",
		ScheduleID: "sched-fail",
		Version:    1,
		Spec:       contract.ScheduleSpec{Cron: "45 9 * * *", Zone: "UTC", Misfire: contract.MisfireSkip},
		Generation: 2,
		After:      t0,
	}); err == nil {
		t.Fatal("expected ArmSchedule gen2 to fail")
	}

	// Clear store failures and verify all still-armed gen 1 timers remain due and fire cleanly.
	fs.failArm = false
	fs.failCancel = false

	clk.Set(t0.Add(30 * time.Minute))
	due, err := sched.ListDue(ctx, clk.Now(), 10)
	if err != nil {
		t.Fatalf("ListDue: %v", err)
	}
	if len(due) != 3 {
		t.Fatalf("expected all 3 gen-1 timers still due after failed gen-2 replacements, got %d (%+v)", len(due), due)
	}
	if due[0].TimerKey != oneGen1.TimerKey || due[1].TimerKey != expGen1.TimerKey || due[2].TimerKey != schedGen1.TimerKey {
		t.Fatalf("unexpected due timers: %+v", due)
	}

	res, err := sched.Scan(ctx, clk.Now())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.Firings) != 3 || len(res.Occurrences) != 1 {
		t.Fatalf("expected 3 firings and 1 schedule occurrence from gen-1 timers, got firings=%d occs=%d", len(res.Firings), len(res.Occurrences))
	}

	// Retry gen 2 replacement on ArmOneShot and ArmClaimExpiry succeeds after transient failure clears.
	if _, err := sched.ArmOneShot(ctx, "demo", contract.TimerWorkflowEnd, "run-1", 2, clk.Now().Add(time.Minute), ""); err != nil {
		t.Fatalf("retry ArmOneShot gen2 after transient failure: %v", err)
	}
	expRetry := clk.Now().Add(5 * time.Minute)
	if _, err := sched.ArmClaimExpiry(ctx, "demo", "release", 2, &expRetry, clk.Now()); err != nil {
		t.Fatalf("retry ArmClaimExpiry gen2 after transient failure: %v", err)
	}
}

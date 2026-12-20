package timers

import (
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

func TestPlanCronMisfire_ExactEqualityFiresOnceAllPolicies(t *testing.T) {
	cs, err := ParseCron("0 9 * * *")
	if err != nil {
		t.Fatalf("ParseCron: %v", err)
	}
	due := time.Date(2030, 1, 2, 9, 0, 0, 0, time.UTC)
	wantNext := time.Date(2030, 1, 3, 9, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		policy contract.MisfirePolicy
		limit  int
	}{
		{contract.MisfireSkip, 0},
		{contract.MisfireCoalesce, 0},
		{contract.MisfireCatchUp, 10},
	} {
		plan, err := PlanCronMisfire(cs, due, due, tc.policy, tc.limit)
		if err != nil {
			t.Fatalf("PlanCronMisfire(%s): %v", tc.policy, err)
		}
		if len(plan.Emitted) != 1 || !plan.Emitted[0].Equal(due) {
			t.Fatalf("policy %s exact equality emitted = %v, want [%v]", tc.policy, plan.Emitted, due)
		}
		if plan.DroppedCount != 0 {
			t.Fatalf("policy %s exact equality dropped = %d, want 0", tc.policy, plan.DroppedCount)
		}
		if !plan.NextAfter.Equal(wantNext) {
			t.Fatalf("policy %s NextAfter = %v, want %v", tc.policy, plan.NextAfter, wantNext)
		}
	}
}

func TestPlanCronMisfire_250MissedTicks_C05(t *testing.T) {
	// 5-minute cron: 250 missed ticks starting 2030-01-01T00:00:00Z through 2030-01-01T20:45:00Z.
	// Evaluate at 2030-01-01T20:46:00Z (1 minute after the 250th missed tick, before 20:50:00Z).
	cs, err := ParseCron("*/5 * * * *")
	if err != nil {
		t.Fatalf("ParseCron: %v", err)
	}
	due := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	lastMissed := due.Add(249 * 5 * time.Minute) // 20:45:00Z (250th tick: 0..249)
	now := lastMissed.Add(time.Minute)           // 20:46:00Z
	wantNext := lastMissed.Add(5 * time.Minute)  // 20:50:00Z

	// 1. skip: 0 emitted for missed instants, 250 dropped.
	skipPlan, err := PlanCronMisfire(cs, due, now, contract.MisfireSkip, 0)
	if err != nil {
		t.Fatalf("skip: %v", err)
	}
	if len(skipPlan.Emitted) != 0 || skipPlan.DroppedCount != 250 || !skipPlan.NextAfter.Equal(wantNext) {
		t.Fatalf("skip = %+v, want emitted=0 dropped=250 next=%v", skipPlan, wantNext)
	}

	// 2. coalesce: 1 emitted (latest due), 249 dropped.
	coalPlan, err := PlanCronMisfire(cs, due, now, contract.MisfireCoalesce, 0)
	if err != nil {
		t.Fatalf("coalesce: %v", err)
	}
	if len(coalPlan.Emitted) != 1 || !coalPlan.Emitted[0].Equal(lastMissed) || coalPlan.DroppedCount != 249 || !coalPlan.NextAfter.Equal(wantNext) {
		t.Fatalf("coalesce = %+v, want emitted=[%v] dropped=249 next=%v", coalPlan, lastMissed, wantNext)
	}

	// 3. catch_up(N=25): newest 25 in chronological order, 225 dropped.
	cu25, err := PlanCronMisfire(cs, due, now, contract.MisfireCatchUp, 25)
	if err != nil {
		t.Fatalf("catch_up(25): %v", err)
	}
	if len(cu25.Emitted) != 25 || cu25.DroppedCount != 225 || !cu25.NextAfter.Equal(wantNext) {
		t.Fatalf("catch_up(25) len=%d dropped=%d next=%v", len(cu25.Emitted), cu25.DroppedCount, cu25.NextAfter)
	}
	for i, ts := range cu25.Emitted {
		want := lastMissed.Add(-time.Duration(24-i) * 5 * time.Minute)
		if !ts.Equal(want) {
			t.Fatalf("catch_up(25)[%d] = %v, want %v", i, ts, want)
		}
	}

	// 4. catch_up(default 0 -> 100): newest 100 in chronological order, 150 dropped.
	cu100, err := PlanCronMisfire(cs, due, now, contract.MisfireCatchUp, 0)
	if err != nil {
		t.Fatalf("catch_up(100): %v", err)
	}
	if len(cu100.Emitted) != 100 || cu100.DroppedCount != 150 {
		t.Fatalf("catch_up(100) len=%d dropped=%d", len(cu100.Emitted), cu100.DroppedCount)
	}
	if !cu100.Emitted[0].Equal(lastMissed.Add(-99*5*time.Minute)) || !cu100.Emitted[99].Equal(lastMissed) {
		t.Fatalf("catch_up(100) bounds = [%v .. %v]", cu100.Emitted[0], cu100.Emitted[99])
	}
}

func TestPlanCronMisfire_MultiYearOutageAndInvalidLimits(t *testing.T) {
	cs, err := ParseCron("* * * * *")
	if err != nil {
		t.Fatalf("ParseCron: %v", err)
	}
	due := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	// Two full years later (2030 non-leap + 2031 non-leap = 730 days = 1,051,200 minutes + 1).
	now := time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)

	cu, err := PlanCronMisfire(cs, due, now, contract.MisfireCatchUp, 100)
	if err != nil {
		t.Fatalf("PlanCronMisfire multi-year: %v", err)
	}
	if len(cu.Emitted) != 100 {
		t.Fatalf("emitted len = %d, want 100", len(cu.Emitted))
	}
	const wantTotal = 730*1440 + 1
	if cu.DroppedCount != wantTotal-100 {
		t.Fatalf("dropped = %d, want %d", cu.DroppedCount, wantTotal-100)
	}
	if !cu.Emitted[99].Equal(now) {
		t.Fatalf("latest emitted = %v, want %v", cu.Emitted[99], now)
	}

	// Reject N > 100 and catch_up_limit on non-catch_up policies.
	if _, err := PlanCronMisfire(cs, due, now, contract.MisfireCatchUp, 101); !contract.IsReason(err, contract.ReasonInvalidCron) {
		t.Fatalf("expected ReasonInvalidCron for catch_up_limit=101, got %v", err)
	}
	if _, err := PlanCronMisfire(cs, due, now, contract.MisfireCatchUp, -1); !contract.IsReason(err, contract.ReasonInvalidCron) {
		t.Fatalf("expected ReasonInvalidCron for negative catch_up_limit, got %v", err)
	}
	if _, err := PlanCronMisfire(cs, due, now, contract.MisfireSkip, 10); !contract.IsReason(err, contract.ReasonInvalidCron) {
		t.Fatalf("expected ReasonInvalidCron for skip with catch_up_limit, got %v", err)
	}
}

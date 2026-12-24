package timers

import (
	"math"
	"time"

	"github.com/WillBeebe/eventum/contract"
	tadfari "github.com/WillBeebe/eventum/internal/fari5wave4/tad"
)

// MisfirePlan is the deterministic result of evaluating a due cron schedule
// against current trusted UTC time and its configured MisfirePolicy.
type MisfirePlan struct {
	Emitted      []time.Time
	DroppedCount int
	NextAfter    time.Time
}

// ValidateMisfireConfig checks policy and catchUpLimit invariants via Fari 5.
func ValidateMisfireConfig(policy contract.MisfirePolicy, catchUpLimit int) (int, error) {
	res, err := tadfari.TryValidateMisfireConfig(string(policy), int64(catchUpLimit))
	if err != nil {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, err.Error())
	}
	if !res.F0 {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, res.F2)
	}
	return int(res.F1), nil
}

// PlanCronMisfire evaluates a due cron timer starting at dueAt through now via Fari 5.
func PlanCronMisfire(cron *CronSchedule, dueAt, now time.Time, policy contract.MisfirePolicy, catchUpLimit int) (MisfirePlan, error) {
	if cron == nil {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule must not be nil")
	}
	if dueAt.IsZero() || now.IsZero() {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "due and evaluation timestamps must be non-zero")
	}
	dueUTC, nowUTC := dueAt.UTC(), now.UTC()
	out, err := tadfari.TryPlanCronMisfire(cron.spec, dueUTC.Unix(), int64(dueUTC.Nanosecond()), nowUTC.Unix(), int64(nowUTC.Nanosecond()), string(policy), int64(catchUpLimit))
	if err != nil {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, err.Error())
	}
	if !out.Ok {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonCode(out.Reason), out.Message)
	}
	var emitted []time.Time
	if len(out.EmittedSecs) > 0 {
		emitted = make([]time.Time, len(out.EmittedSecs))
		for i, sec := range out.EmittedSecs {
			emitted[i] = time.Unix(sec, 0).UTC()
		}
	}
	nextAfter := time.Unix(out.NextAfterSec, 0).UTC()
	if nowUTC.Before(dueUTC) {
		nextAfter = dueUTC
	}
	dropped := 0
	if out.DroppedCount > 0 {
		if out.DroppedCount > int64(math.MaxInt) {
			dropped = math.MaxInt
		} else {
			dropped = int(out.DroppedCount)
		}
	}
	return MisfirePlan{Emitted: emitted, DroppedCount: dropped, NextAfter: nextAfter}, nil
}

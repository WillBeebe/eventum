package timers

import (
	"fmt"
	"math"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// MisfirePlan is the deterministic result of evaluating a due cron schedule
// against current trusted UTC time and its configured MisfirePolicy.
type MisfirePlan struct {
	Emitted      []time.Time
	DroppedCount int
	NextAfter    time.Time
}

// ValidateMisfireConfig checks policy and catchUpLimit invariants matching
// schemas/registry.v1.schema.json and contract.NormalizeRegistry.
// When policy is MisfireCatchUp and catchUpLimit == 0, it returns the default
// limit contract.MaxCatchUpLimit (100).
func ValidateMisfireConfig(policy contract.MisfirePolicy, catchUpLimit int) (int, error) {
	if !policy.Valid() {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("invalid misfire policy %q", policy))
	}
	if policy == contract.MisfireCatchUp {
		if catchUpLimit == 0 {
			catchUpLimit = contract.MaxCatchUpLimit
		}
		if catchUpLimit < 1 || catchUpLimit > contract.MaxCatchUpLimit {
			return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron,
				fmt.Sprintf("catch_up_limit %d must be in [1, %d]", catchUpLimit, contract.MaxCatchUpLimit))
		}
		return catchUpLimit, nil
	}
	if catchUpLimit != 0 {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron,
			fmt.Sprintf("catch_up_limit %d is only valid for misfire=catch_up", catchUpLimit))
	}
	return 0, nil
}

// PlanCronMisfire evaluates a due cron timer starting at dueAt through now.
//
// Semantics (docs/runtime.md §4):
//   - If now < dueAt, nothing is due and an empty MisfirePlan is returned.
//   - Any due instant strictly before now.Truncate(time.Minute) is a missed minute.
//   - skip: discards all missed minutes (< currentMinute); fires currentMinute if
//     and only if currentMinute matches the cron schedule and !dueAt.After(currentMinute).
//   - coalesce: emits the latest due instant <= currentMinute once and records
//     DroppedCount = totalDue - 1.
//   - catch_up: emits the newest N (N <= 100) due instants <= currentMinute in
//     chronological order and records DroppedCount = totalDue - len(Emitted).
func PlanCronMisfire(cron *CronSchedule, dueAt, now time.Time, policy contract.MisfirePolicy, catchUpLimit int) (MisfirePlan, error) {
	if cron == nil {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule must not be nil")
	}
	if dueAt.IsZero() || now.IsZero() {
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "due and evaluation timestamps must be non-zero")
	}
	limit, err := ValidateMisfireConfig(policy, catchUpLimit)
	if err != nil {
		return MisfirePlan{}, err
	}

	dueUTC := dueAt.UTC()
	nowUTC := now.UTC()
	if nowUTC.Before(dueUTC) {
		return MisfirePlan{NextAfter: dueUTC}, nil
	}

	// Find the actual first matching nominal instant >= dueUTC (handles callers
	// that pass a non-aligned dueAt or resumed cursor).
	firstNom, err := cron.NextOnOrAfter(dueUTC)
	if err != nil {
		return MisfirePlan{}, err
	}
	if firstNom.After(nowUTC) {
		return MisfirePlan{NextAfter: firstNom}, nil
	}

	currentMinute := nowUTC.Truncate(time.Minute)
	nextFuture, err := cron.NextAfter(currentMinute)
	if err != nil {
		return MisfirePlan{}, err
	}

	totalDue, err := cron.CountBetween(firstNom, currentMinute)
	if err != nil {
		return MisfirePlan{}, err
	}
	if totalDue == 0 {
		return MisfirePlan{NextAfter: nextFuture}, nil
	}

	switch policy {
	case contract.MisfireSkip:
		// Discard missed minutes strictly before currentMinute; emit currentMinute
		// only if it matches the schedule and is on or after firstNom.
		if !firstNom.After(currentMinute) && cron.Matches(currentMinute) {
			dropped := clampInt64ToInt(totalDue - 1)
			return MisfirePlan{
				Emitted:      []time.Time{currentMinute},
				DroppedCount: dropped,
				NextAfter:    nextFuture,
			}, nil
		}
		return MisfirePlan{
			Emitted:      nil,
			DroppedCount: clampInt64ToInt(totalDue),
			NextAfter:    nextFuture,
		}, nil

	case contract.MisfireCoalesce:
		latest, err := cron.PrevOnOrBefore(currentMinute)
		if err != nil {
			return MisfirePlan{}, err
		}
		if latest.Before(firstNom) {
			return MisfirePlan{NextAfter: nextFuture}, nil
		}
		return MisfirePlan{
			Emitted:      []time.Time{latest},
			DroppedCount: clampInt64ToInt(totalDue - 1),
			NextAfter:    nextFuture,
		}, nil

	case contract.MisfireCatchUp:
		want := limit
		if int64(want) > totalDue {
			want = int(totalDue)
		}
		rev := make([]time.Time, 0, want)
		cursor := currentMinute
		for len(rev) < want {
			prev, err := cron.PrevOnOrBefore(cursor)
			if err != nil {
				return MisfirePlan{}, err
			}
			if prev.Before(firstNom) {
				break
			}
			rev = append(rev, prev)
			cursor = prev.Add(-time.Minute)
		}
		// Reverse into chronological order.
		emitted := make([]time.Time, len(rev))
		for i := range rev {
			emitted[i] = rev[len(rev)-1-i]
		}
		dropped := clampInt64ToInt(totalDue - int64(len(emitted)))
		return MisfirePlan{
			Emitted:      emitted,
			DroppedCount: dropped,
			NextAfter:    nextFuture,
		}, nil

	default:
		return MisfirePlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("unsupported misfire policy %q", policy))
	}
}

func clampInt64ToInt(v int64) int {
	if v <= 0 {
		return 0
	}
	if v > int64(math.MaxInt) {
		return math.MaxInt
	}
	return int(v)
}

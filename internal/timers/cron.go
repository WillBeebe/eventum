// Package timers implements Eventum's UTC 5-field cron subset, durable timer
// generation management, misfire policies, deterministic due ordering, and
// monotonic clock regression detection (docs/runtime.md §4, C05, C10).
package timers

import (
	"fmt"
	"time"

	"github.com/WillBeebe/eventum/contract"
	tadfari "github.com/WillBeebe/eventum/internal/fari5wave4/tad"
)

// CronSchedule is a compiled, immutable 5-field UTC cron schedule backed by Fari 5.
type CronSchedule struct {
	spec    tadfari.CronSpec
	minutes uint64
}

// ParseCron strictly parses a 5-field UTC cron expression via Fari 5.
func ParseCron(expr string) (*CronSchedule, error) {
	spec, err := tadfari.TryParseCron(expr)
	if err != nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, err.Error())
	}
	if !spec.Ok {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %q: %s", expr, spec.Message))
	}
	return &CronSchedule{spec: spec, minutes: spec.Minutes}, nil
}

// String returns the canonical space-separated 5-field cron expression.
func (c *CronSchedule) String() string {
	if c == nil {
		return ""
	}
	return c.spec.Expr
}

// Matches reports whether t (normalized to UTC) is an exact nominal cron
// boundary instant (second == 0 and nanosecond == 0) matching all 5 fields.
func (c *CronSchedule) Matches(t time.Time) bool {
	if c == nil || t.IsZero() {
		return false
	}
	u := t.UTC()
	ok, err := tadfari.TryCronMatchesExact(c.spec, u.Unix(), int64(u.Nanosecond()))
	return err == nil && ok
}

// MatchesMinute reports whether the UTC minute containing t matches all 5 cron
// fields (ignoring seconds and nanoseconds).
func (c *CronSchedule) MatchesMinute(t time.Time) bool {
	if c == nil || t.IsZero() {
		return false
	}
	ok, err := tadfari.TryCronMatchesMinute(c.spec, t.UTC().Unix())
	return err == nil && ok
}

// NextAfter returns the earliest nominal UTC instant strictly after after.
func (c *CronSchedule) NextAfter(after time.Time) (time.Time, error) {
	if c == nil {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if after.IsZero() {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "cron reference timestamp must be non-zero")
	}
	res, err := tadfari.TryCronNextAfter(c.spec, after.UTC().Unix())
	if err != nil || !res.Ok {
		msg := res.Message
		if err != nil {
			msg = err.Error()
		}
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, msg)
	}
	return time.Unix(res.UnixSec, 0).UTC(), nil
}

// NextOnOrAfter returns the earliest nominal UTC instant at or after at.
func (c *CronSchedule) NextOnOrAfter(at time.Time) (time.Time, error) {
	if c == nil {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if at.IsZero() {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "cron reference timestamp must be non-zero")
	}
	u := at.UTC()
	res, err := tadfari.TryCronNextOnOrAfter(c.spec, u.Unix(), int64(u.Nanosecond()))
	if err != nil || !res.Ok {
		msg := res.Message
		if err != nil {
			msg = err.Error()
		}
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, msg)
	}
	return time.Unix(res.UnixSec, 0).UTC(), nil
}

// PrevOnOrBefore returns the latest nominal UTC instant at or before at.
func (c *CronSchedule) PrevOnOrBefore(at time.Time) (time.Time, error) {
	if c == nil {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if at.IsZero() {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "cron reference timestamp must be non-zero")
	}
	res, err := tadfari.TryCronPrevOnOrBefore(c.spec, at.UTC().Unix())
	if err != nil || !res.Ok {
		msg := res.Message
		if err != nil {
			msg = err.Error()
		}
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, msg)
	}
	return time.Unix(res.UnixSec, 0).UTC(), nil
}

// CountBetween returns the exact number of nominal UTC cron occurrences in the
// inclusive range [startInclusive, endInclusive].
func (c *CronSchedule) CountBetween(startInclusive, endInclusive time.Time) (int64, error) {
	if c == nil {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if startInclusive.IsZero() || endInclusive.IsZero() {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "range timestamps must be non-zero")
	}
	s, e := startInclusive.UTC(), endInclusive.UTC()
	cnt, err := tadfari.TryCronCountBetween(c.spec, s.Unix(), int64(s.Nanosecond()), e.Unix())
	if err != nil {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, err.Error())
	}
	return cnt, nil
}

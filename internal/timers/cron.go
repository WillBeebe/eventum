// Package timers implements Eventum's UTC 5-field cron subset, durable timer
// generation management, misfire policies, deterministic due ordering, and
// monotonic clock regression detection (docs/runtime.md §4, C05, C10).
package timers

import (
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

const maxCronSearchYears = 12

// CronSchedule is a compiled, immutable 5-field UTC cron schedule supporting
// numeric values, '*', lists (','), ranges ('-'), and positive steps ('/') with
// Sunday=0 and strict exclusion of simultaneous constrained day-of-month and
// day-of-week fields.
type CronSchedule struct {
	expr           string
	minutes        uint64 // bits 0..59
	hours          uint32 // bits 0..23
	dom            uint32 // bits 1..31
	months         uint16 // bits 1..12
	dow            uint8  // bits 0..6 (0=Sunday)
	domConstrained bool
	dowConstrained bool
}

var maxMonthDaysLeap = [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

// ParseCron strictly parses a 5-field UTC cron expression.
//
// Supported subset (docs/runtime.md §4):
//   - minute (0-59), hour (0-23), day-of-month (1-31), month (1-12), weekday (0-6, Sunday=0)
//   - numeric values, '*', lists (','), ranges ('a-b'), and positive steps ('*/s' or 'a-b/s')
//   - rejects simultaneous constrained day-of-month and weekday fields
//   - rejects impossible calendar month/day combinations (e.g. Feb 30, Apr 31)
func ParseCron(expr string) (*CronSchedule, error) {
	if expr == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron expression must not be empty")
	}
	for i := 0; i < len(expr); i++ {
		if expr[i] > 0x7f {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %q must contain only ASCII characters", expr))
		}
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %q must have exactly 5 fields", expr))
	}
	if fields[2] != "*" && fields[4] != "*" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %q cannot constrain both day-of-month and weekday", expr))
	}

	mins, err := parseCronField(fields[0], 0, 59, "minute")
	if err != nil {
		return nil, err
	}
	hrs, err := parseCronField(fields[1], 0, 23, "hour")
	if err != nil {
		return nil, err
	}
	dom, err := parseCronField(fields[2], 1, 31, "day-of-month")
	if err != nil {
		return nil, err
	}
	months, err := parseCronField(fields[3], 1, 12, "month")
	if err != nil {
		return nil, err
	}
	dow, err := parseCronField(fields[4], 0, 6, "weekday")
	if err != nil {
		return nil, err
	}

	cs := &CronSchedule{
		expr:           strings.Join(fields, " "),
		minutes:        mins,
		hours:          uint32(hrs),
		dom:            uint32(dom),
		months:         uint16(months),
		dow:            uint8(dow),
		domConstrained: fields[2] != "*",
		dowConstrained: fields[4] != "*",
	}

	if cs.domConstrained && !hasPossibleMonthDay(cs.months, cs.dom) {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %q matches no valid calendar date", expr))
	}
	return cs, nil
}

func hasPossibleMonthDay(months uint16, dom uint32) bool {
	for m := 1; m <= 12; m++ {
		if months&(1<<uint(m)) == 0 {
			continue
		}
		maxDay := maxMonthDaysLeap[m]
		for d := 1; d <= maxDay; d++ {
			if dom&(1<<uint(d)) != 0 {
				return true
			}
		}
	}
	return false
}

func parseCronField(field string, minVal, maxVal int, label string) (uint64, error) {
	if field == "" {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s field is empty", label))
	}
	parts := strings.Split(field, ",")
	var mask uint64
	for _, item := range parts {
		if item == "" {
			return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s field %q contains empty list item", label, field))
		}
		sub := strings.Split(item, "/")
		if len(sub) > 2 {
			return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s item %q has multiple '/' steps", label, item))
		}
		step := 1
		hasStep := len(sub) == 2
		if hasStep {
			s, err := parseASCIINonNegInt(sub[1])
			if err != nil || s < 1 {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s step %q must be a positive integer", label, sub[1]))
			}
			step = s
		}

		base := sub[0]
		var lo, hi int
		switch {
		case base == "*":
			lo, hi = minVal, maxVal
		case strings.Contains(base, "-"):
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s range %q is invalid", label, base))
			}
			a, errA := parseASCIINonNegInt(bounds[0])
			b, errB := parseASCIINonNegInt(bounds[1])
			if errA != nil || errB != nil {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s range %q must use integer bounds", label, base))
			}
			if a < minVal || b > maxVal || a > b {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s range %q outside [%d,%d] or inverted", label, base, minVal, maxVal))
			}
			lo, hi = a, b
		default:
			if hasStep {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s step %q requires '*' or range before '/'", label, item))
			}
			v, err := parseASCIINonNegInt(base)
			if err != nil || v < minVal || v > maxVal {
				return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("cron %s value %q outside [%d,%d]", label, base, minVal, maxVal))
			}
			lo, hi = v, v
		}

		for v := lo; ; {
			mask |= uint64(1) << uint(v)
			if step > hi-v {
				break
			}
			v += step
		}
	}
	return mask, nil
}

func parseASCIINonNegInt(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit %q", s[i])
		}
	}
	return strconv.Atoi(s)
}

// String returns the canonical space-separated 5-field cron expression.
func (c *CronSchedule) String() string {
	if c == nil {
		return ""
	}
	return c.expr
}

// Matches reports whether t (normalized to UTC) is an exact nominal cron
// boundary instant (second == 0 and nanosecond == 0) matching all 5 fields.
func (c *CronSchedule) Matches(t time.Time) bool {
	if c == nil || t.IsZero() {
		return false
	}
	u := t.UTC()
	if u.Second() != 0 || u.Nanosecond() != 0 {
		return false
	}
	return c.MatchesMinute(u)
}

// MatchesMinute reports whether the UTC minute containing t matches all 5 cron
// fields (ignoring seconds and nanoseconds).
func (c *CronSchedule) MatchesMinute(t time.Time) bool {
	if c == nil || t.IsZero() {
		return false
	}
	u := t.UTC()
	if c.minutes&(uint64(1)<<uint(u.Minute())) == 0 {
		return false
	}
	if c.hours&(uint32(1)<<uint(u.Hour())) == 0 {
		return false
	}
	if c.months&(uint16(1)<<uint(u.Month())) == 0 {
		return false
	}
	return c.matchesDay(u)
}

func (c *CronSchedule) matchesDay(u time.Time) bool {
	if c.domConstrained {
		return c.dom&(uint32(1)<<uint(u.Day())) != 0
	}
	if c.dowConstrained {
		return c.dow&(uint8(1)<<uint(u.Weekday())) != 0
	}
	return true
}

// NextAfter returns the earliest nominal UTC instant strictly after after.
func (c *CronSchedule) NextAfter(after time.Time) (time.Time, error) {
	if c == nil {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if after.IsZero() {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "cron reference timestamp must be non-zero")
	}
	start := after.UTC().Truncate(time.Minute).Add(time.Minute)
	return c.findForward(start)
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
	trunc := u.Truncate(time.Minute)
	if !trunc.Equal(u) {
		trunc = trunc.Add(time.Minute)
	}
	return c.findForward(trunc)
}

// PrevOnOrBefore returns the latest nominal UTC instant at or before at.
func (c *CronSchedule) PrevOnOrBefore(at time.Time) (time.Time, error) {
	if c == nil {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, "cron schedule is nil")
	}
	if at.IsZero() {
		return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "cron reference timestamp must be non-zero")
	}
	start := at.UTC().Truncate(time.Minute)
	return c.findBackward(start)
}

func (c *CronSchedule) findForward(start time.Time) (time.Time, error) {
	t := start.UTC()
	maxYear := t.Year() + maxCronSearchYears
	if maxYear > 9999 {
		maxYear = 9999
	}
	for t.Year() <= maxYear {
		m := t.Month()
		if c.months&(uint16(1)<<uint(m)) == 0 {
			nextM := time.Date(t.Year(), m+1, 1, 0, 0, 0, 0, time.UTC)
			if nextM.Year() > maxYear {
				break
			}
			t = nextM
			continue
		}
		if !c.matchesDay(t) {
			t = time.Date(t.Year(), m, t.Day()+1, 0, 0, 0, 0, time.UTC)
			continue
		}
		h := t.Hour()
		if c.hours&(uint32(1)<<uint(h)) == 0 {
			t = time.Date(t.Year(), m, t.Day(), h+1, 0, 0, 0, time.UTC)
			continue
		}
		min := t.Minute()
		if c.minutes&(uint64(1)<<uint(min)) == 0 {
			t = time.Date(t.Year(), m, t.Day(), h, min+1, 0, 0, time.UTC)
			continue
		}
		return t, nil
	}
	return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("no UTC occurrence found for cron %q within %d years of %s", c.expr, maxCronSearchYears, contract.FormatUTC(start)))
}

func (c *CronSchedule) findBackward(start time.Time) (time.Time, error) {
	t := start.UTC()
	minYear := t.Year() - maxCronSearchYears
	if minYear < 1 {
		minYear = 1
	}
	for t.Year() >= minYear {
		m := t.Month()
		if c.months&(uint16(1)<<uint(m)) == 0 {
			// Jump to 23:59 of the last day of the previous month.
			prevM := time.Date(t.Year(), m, 1, 0, 0, 0, 0, time.UTC).Add(-time.Minute)
			if prevM.Year() < minYear {
				break
			}
			t = prevM
			continue
		}
		if !c.matchesDay(t) {
			prevD := time.Date(t.Year(), m, t.Day(), 0, 0, 0, 0, time.UTC).Add(-time.Minute)
			if prevD.Year() < minYear {
				break
			}
			t = prevD
			continue
		}
		h := t.Hour()
		if c.hours&(uint32(1)<<uint(h)) == 0 {
			prevH := time.Date(t.Year(), m, t.Day(), h, 0, 0, 0, time.UTC).Add(-time.Minute)
			if prevH.Year() < minYear {
				break
			}
			t = prevH
			continue
		}
		min := t.Minute()
		if c.minutes&(uint64(1)<<uint(min)) == 0 {
			t = t.Add(-time.Minute)
			continue
		}
		return t, nil
	}
	return time.Time{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("no prior UTC occurrence found for cron %q within %d years of %s", c.expr, maxCronSearchYears, contract.FormatUTC(start)))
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
	s := startInclusive.UTC()
	if trunc := s.Truncate(time.Minute); !trunc.Equal(s) {
		s = trunc.Add(time.Minute)
	}
	e := endInclusive.UTC().Truncate(time.Minute)
	if s.After(e) {
		return 0, nil
	}

	startDay := time.Date(s.Year(), s.Month(), s.Day(), 0, 0, 0, 0, time.UTC)
	endDay := time.Date(e.Year(), e.Month(), e.Day(), 0, 0, 0, 0, time.UTC)

	if startDay.Equal(endDay) {
		return c.countWithinDay(startDay, s.Hour()*60+s.Minute(), e.Hour()*60+e.Minute()), nil
	}

	var total int64
	// Partial first day.
	total += c.countWithinDay(startDay, s.Hour()*60+s.Minute(), 23*60+59)

	// Full intermediate days.
	perFullDay := int64(bits.OnesCount32(c.hours)) * int64(bits.OnesCount64(c.minutes))
	for d := startDay.AddDate(0, 0, 1); d.Before(endDay); {
		if c.months&(uint16(1)<<uint(d.Month())) == 0 {
			nextM := time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, time.UTC)
			d = nextM
			continue
		}
		if c.matchesDay(d) {
			total += perFullDay
		}
		d = d.AddDate(0, 0, 1)
	}

	// Partial last day.
	total += c.countWithinDay(endDay, 0, e.Hour()*60+e.Minute())
	return total, nil
}

func (c *CronSchedule) countWithinDay(day time.Time, minOfDayStart, minOfDayEnd int) int64 {
	if c.months&(uint16(1)<<uint(day.Month())) == 0 || !c.matchesDay(day) {
		return 0
	}
	if minOfDayStart > minOfDayEnd {
		return 0
	}
	startH, startM := minOfDayStart/60, minOfDayStart%60
	endH, endM := minOfDayEnd/60, minOfDayEnd%60
	minsPerHour := int64(bits.OnesCount64(c.minutes))

	var cnt int64
	for h := startH; h <= endH; h++ {
		if c.hours&(uint32(1)<<uint(h)) == 0 {
			continue
		}
		if h > startH && h < endH {
			cnt += minsPerHour
			continue
		}
		lo := 0
		if h == startH {
			lo = startM
		}
		hi := 59
		if h == endH {
			hi = endM
		}
		for m := lo; m <= hi; m++ {
			if c.minutes&(uint64(1)<<uint(m)) != 0 {
				cnt++
			}
		}
	}
	return cnt
}

package timers

import (
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

func TestParseCron_ValidSubsetAndBoundaries(t *testing.T) {
	cases := []struct {
		name  string
		expr  string
		after time.Time
		want  time.Time
	}{
		{
			name:  "daily_0900",
			expr:  "0 9 * * *",
			after: time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC),
			want:  time.Date(2030, 1, 2, 9, 0, 0, 0, time.UTC),
		},
		{
			name:  "every_minute_utc_midnight_rollover",
			expr:  "* * * * *",
			after: time.Date(2030, 1, 1, 23, 59, 0, 0, time.UTC),
			want:  time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "utc_year_end_rollover",
			expr:  "0 0 1 1 *",
			after: time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC),
			want:  time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "non_utc_input_normalized_to_utc",
			expr:  "0 14 * * *",
			after: time.Date(2030, 1, 1, 8, 59, 0, 0, time.FixedZone("EST", -5*3600)), // 13:59 UTC
			want:  time.Date(2030, 1, 1, 14, 0, 0, 0, time.UTC),
		},
		{
			name:  "lists_ranges_positive_steps",
			expr:  "5,10-20/5 8-10/2 * 1,3 *",
			after: time.Date(2030, 1, 1, 8, 16, 0, 0, time.UTC),
			want:  time.Date(2030, 1, 1, 8, 20, 0, 0, time.UTC),
		},
		{
			name:  "sunday_is_zero",
			expr:  "30 10 * * 0",
			after: time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC), // 2030-01-01 is Tuesday
			want:  time.Date(2030, 1, 6, 10, 30, 0, 0, time.UTC),
		},
		{
			name:  "weekday_range_mon_to_fri",
			expr:  "0 9 * * 1-5",
			after: time.Date(2030, 1, 4, 9, 0, 0, 0, time.UTC), // Friday -> skips Sat/Sun -> Monday
			want:  time.Date(2030, 1, 7, 9, 0, 0, 0, time.UTC),
		},
		{
			name:  "leap_day_2032_02_29",
			expr:  "0 0 29 2 *",
			after: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
			want:  time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "leap_day_2032_to_2036",
			expr:  "0 0 29 2 *",
			after: time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC),
			want:  time.Date(2036, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "century_non_leap_2100_skipped",
			expr:  "0 0 29 2 *",
			after: time.Date(2096, 2, 29, 0, 0, 0, 0, time.UTC),
			want:  time.Date(2104, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "non_leap_feb_28_to_mar_01",
			expr:  "0 0 * * *",
			after: time.Date(2031, 2, 28, 12, 0, 0, 0, time.UTC),
			want:  time.Date(2031, 3, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "leap_feb_28_to_feb_29",
			expr:  "0 0 * * *",
			after: time.Date(2032, 2, 28, 12, 0, 0, 0, time.UTC),
			want:  time.Date(2032, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "subsecond_before_exact_tick",
			expr:  "0 9 * * *",
			after: time.Date(2030, 1, 1, 8, 59, 59, 999999999, time.UTC),
			want:  time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC),
		},
		{
			name:  "subsecond_after_exact_tick",
			expr:  "0 9 * * *",
			after: time.Date(2030, 1, 1, 9, 0, 0, 1, time.UTC),
			want:  time.Date(2030, 1, 2, 9, 0, 0, 0, time.UTC),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs, err := ParseCron(tc.expr)
			if err != nil {
				t.Fatalf("ParseCron(%q) unexpected err: %v", tc.expr, err)
			}
			got, err := cs.NextAfter(tc.after)
			if err != nil {
				t.Fatalf("NextAfter(%v): %v", tc.after, err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("NextAfter(%v) = %v, want %v", tc.after, got, tc.want)
			}
			if !cs.Matches(got) {
				t.Fatalf("Matches(%v) = false, want true", got)
			}
			if cs.Matches(got.Add(time.Second)) {
				t.Fatalf("Matches(%v) = true with non-zero second", got.Add(time.Second))
			}
			prev, err := cs.PrevOnOrBefore(got)
			if err != nil || !prev.Equal(got) {
				t.Fatalf("PrevOnOrBefore(%v) = (%v, %v), want %v", got, prev, err, got)
			}
		})
	}
}

func TestParseCron_InvalidRejected(t *testing.T) {
	invalids := []struct {
		name string
		expr string
	}{
		{"empty", ""},
		{"too_few_fields", "0 9 * *"},
		{"too_many_fields", "0 9 * * * *"},
		{"macro", "@daily"},
		{"both_dom_and_dow", "0 9 1 * 1"},
		{"both_dom_step_and_dow", "0 9 */2 * 0"},
		{"both_dom_range_and_dow_star_step", "0 9 1-10 * */2"},
		{"weekday_7_rejected", "0 9 * * 7"},
		{"named_weekday", "0 9 * * SUN"},
		{"named_month", "0 9 * JAN *"},
		{"minute_60", "60 9 * * *"},
		{"hour_24", "0 24 * * *"},
		{"dom_0", "0 9 0 * *"},
		{"dom_32", "0 9 32 * *"},
		{"month_0", "0 9 * 0 *"},
		{"month_13", "0 9 * 13 *"},
		{"inverted_range", "10-5 9 * * *"},
		{"zero_step", "*/0 9 * * *"},
		{"negative_step", "*/-1 9 * * *"},
		{"single_value_step", "5/10 9 * * *"},
		{"plus_prefix", "+5 9 * * *"},
		{"empty_list_item_middle", "1,,2 9 * * *"},
		{"empty_list_item_trailing", "1, 9 * * *"},
		{"empty_list_item_leading", ",1 9 * * *"},
		{"double_slash", "*/2/3 9 * * *"},
		{"impossible_feb_30", "0 0 30 2 *"},
		{"impossible_feb_31", "0 0 31 2 *"},
		{"impossible_apr_31", "0 0 31 4 *"},
		{"non_ascii", "0 9 * * *\u00a0"},
	}

	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCron(tc.expr)
			if err == nil {
				t.Fatalf("ParseCron(%q) succeeded, expected ReasonInvalidCron", tc.expr)
			}
			if !contract.IsReason(err, contract.ReasonInvalidCron) {
				t.Fatalf("ParseCron(%q) error = %v, want ReasonInvalidCron", tc.expr, err)
			}
		})
	}
}

func TestCronCountBetweenAndPrevMatchesBruteForce(t *testing.T) {
	exprs := []string{
		"* * * * *",
		"*/15 * * * *",
		"5,25,45 0,12,23 * * *",
		"0 9 * * 1-5",
		"30 23 28-29 2 *",
	}
	start := time.Date(2032, 2, 27, 22, 10, 0, 0, time.UTC)
	end := time.Date(2032, 3, 2, 3, 45, 0, 0, time.UTC)

	for _, expr := range exprs {
		cs, err := ParseCron(expr)
		if err != nil {
			t.Fatalf("ParseCron(%q): %v", expr, err)
		}
		var brute []time.Time
		for cur := start; !cur.After(end); cur = cur.Add(time.Minute) {
			if cs.Matches(cur) {
				brute = append(brute, cur)
			}
		}
		gotCount, err := cs.CountBetween(start, end)
		if err != nil {
			t.Fatalf("CountBetween(%q): %v", expr, err)
		}
		if gotCount != int64(len(brute)) {
			t.Fatalf("CountBetween(%q) = %d, want %d", expr, gotCount, len(brute))
		}
		if len(brute) > 0 {
			prev, err := cs.PrevOnOrBefore(end)
			if err != nil {
				t.Fatalf("PrevOnOrBefore(%q): %v", expr, err)
			}
			wantLast := brute[len(brute)-1]
			if !prev.Equal(wantLast) {
				t.Fatalf("PrevOnOrBefore(%q) = %v, want %v", expr, prev, wantLast)
			}
		}
	}
}

func TestParseCron_LargeStepNoSignedOverflow(t *testing.T) {
	cases := []struct {
		expr       string
		wantMinute int
	}{
		{"10-20/9223372036854775807 * * * *", 10},
		{"59-59/9223372036854775807 * * * *", 59},
	}

	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			cs, err := ParseCron(tc.expr)
			if err != nil {
				t.Fatalf("ParseCron(%q): %v", tc.expr, err)
			}
			for m := 0; m < 60; m++ {
				got := cs.Matches(base.Add(time.Duration(m) * time.Minute))
				want := m == tc.wantMinute
				if got != want {
					t.Fatalf("expr %q minute %d: Matches=%v, want %v (mask=0x%x)", tc.expr, m, got, want, cs.minutes)
				}
			}
		})
	}
}

func FuzzParseCron(f *testing.F) {
	f.Add("0 9 * * *")
	f.Add("*/5 0-23 * 1,2,12 *")
	f.Add("0 0 29 2 *")
	f.Add("0 9 1 * 1")
	f.Add("invalid cron")

	ref := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, expr string) {
		cs, err := ParseCron(expr)
		if err != nil {
			return
		}
		next, err := cs.NextAfter(ref)
		if err != nil {
			return
		}
		if !next.After(ref) {
			t.Fatalf("NextAfter(%v) returned non-future %v for %q", ref, next, expr)
		}
		if !cs.Matches(next) {
			t.Fatalf("NextAfter returned non-matching time %v for %q", next, expr)
		}
	})
}

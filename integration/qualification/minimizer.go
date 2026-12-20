package qualification

import (
	"fmt"
	"slices"
	"strings"
)

// OpKind enumerates deterministic operations in a randomized qualification schedule.
type OpKind string

const (
	OpPublish       OpKind = "publish"
	OpRedeliver     OpKind = "redeliver"
	OpAccept        OpKind = "accept"
	OpFailTransient OpKind = "fail_transient"
	OpFailPermanent OpKind = "fail_permanent"
	OpCancel        OpKind = "cancel"
	OpAdvanceClock  OpKind = "advance_clock"
	OpDrain         OpKind = "drain"
	OpRestart       OpKind = "restart"
	OpPause         OpKind = "pause"
	OpResume        OpKind = "resume"
)

// ScheduleOp is one reproducible step in a seeded randomized execution schedule.
type ScheduleOp struct {
	Kind       OpKind `json:"kind"`
	BuildIndex int    `json:"build_index,omitempty"`
	PickIndex  int    `json:"pick_index,omitempty"`
	Seconds    int64  `json:"seconds,omitempty"`
}

func (o ScheduleOp) String() string {
	switch o.Kind {
	case OpPublish, OpRedeliver:
		return fmt.Sprintf("%s(build=%d)", o.Kind, o.BuildIndex)
	case OpAccept, OpFailTransient, OpFailPermanent, OpCancel:
		return fmt.Sprintf("%s(pick=%d)", o.Kind, o.PickIndex)
	case OpAdvanceClock:
		return fmt.Sprintf("%s(+%ds)", o.Kind, o.Seconds)
	default:
		return string(o.Kind)
	}
}

// MinimizeSchedule runs deterministic delta-debugging (ddmin) to shrink a failing
// sequence of ScheduleOps into a 1-minimal failing subsequence while preserving
// fails(subsequence) == true (docs/conformance.md §Evidence).
func MinimizeSchedule(ops []ScheduleOp, fails func([]ScheduleOp) bool) []ScheduleOp {
	if len(ops) <= 1 || !fails(ops) {
		return slices.Clone(ops)
	}
	cur := slices.Clone(ops)
	n := 2
	for len(cur) >= 2 {
		if n > len(cur) {
			n = len(cur)
		}
		chunkSize := len(cur) / n
		if chunkSize == 0 {
			chunkSize = 1
		}
		reduced := false

		// 1. Try keeping only one chunk (fast exponential shrink).
		for start := 0; start < len(cur); start += chunkSize {
			end := start + chunkSize
			if end > len(cur) {
				end = len(cur)
			}
			subset := slices.Clone(cur[start:end])
			if len(subset) < len(cur) && len(subset) > 0 && fails(subset) {
				cur = subset
				n = 2
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		// 2. Try removing one chunk (complement).
		for start := 0; start < len(cur); start += chunkSize {
			end := start + chunkSize
			if end > len(cur) {
				end = len(cur)
			}
			comp := make([]ScheduleOp, 0, len(cur)-(end-start))
			comp = append(comp, cur[:start]...)
			comp = append(comp, cur[end:]...)
			if len(comp) > 0 && len(comp) < len(cur) && fails(comp) {
				cur = comp
				if n > 2 {
					n--
				}
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		if n >= len(cur) {
			break
		}
		n *= 2
		if n > len(cur) {
			n = len(cur)
		}
	}
	return cur
}

// FormatMinimizedReport formats a failure diagnostic with exact seed, original
// trace length, minimized failing sequence, and invariant description.
func FormatMinimizedReport(seed int64, origLen int, minimal []ScheduleOp, failure string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "seed=%d original_steps=%d minimized_steps=%d failure=%s\n", seed, origLen, len(minimal), failure)
	for i, op := range minimal {
		fmt.Fprintf(&b, "  [%d] %s\n", i, op.String())
	}
	return b.String()
}

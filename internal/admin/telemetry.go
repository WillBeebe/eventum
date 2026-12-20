package admin

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/eventum/contract"
)

const defaultMaxDiagnosticLen = 240

var allowedEffectStatusLabels = map[string]struct{}{
	string(contract.EffectPending):    {},
	string(contract.EffectSending):    {},
	string(contract.EffectSubmitted):  {},
	string(contract.EffectRunning):    {},
	string(contract.EffectAccepted):   {},
	string(contract.EffectCompleted):  {},
	string(contract.EffectRejected):   {},
	string(contract.EffectFailed):     {},
	string(contract.EffectCancelled):  {},
	string(contract.EffectSuperseded): {},
	string(contract.EffectUnknown):    {},
}

var (
	reHex64          = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reSafeLabel      = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,31}$`)
	reBearerSecret   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reKVSecret       = regexp.MustCompile(`(?i)\b(secret|token|password|passwd|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	rePEMBlock       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reJSONPayloadKey = regexp.MustCompile(`(?i)"(secret|token|password|api_key|prompt|raw_payload|authorization)"\s*:\s*("[^"]*"|[^,}\]]+)`)
)

// SanitizeDiagnostic removes control characters, redacts credential/secret
// patterns, collapses whitespace, and bounds length so raw payloads, prompts,
// and credentials never appear in telemetry, logs, or audit details (C14).
func SanitizeDiagnostic(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = defaultMaxDiagnosticLen
	}
	s := rePEMBlock.ReplaceAllString(raw, "[REDACTED_KEY]")
	s = reBearerSecret.ReplaceAllString(s, "$1 [REDACTED]")
	s = reJSONPayloadKey.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	s = reKVSecret.ReplaceAllString(s, "$1$2[REDACTED]")

	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		out = strings.TrimSpace(out[:maxLen])
	}
	return out
}

// ValidateBoundedStatus verifies that rep contains strictly bounded-cardinality
// metric keys and zero dynamic IDs, secrets, or raw payload fragments (C14).
func ValidateBoundedStatus(rep contract.StatusReport) error {
	if rep.EvaluatedAt.IsZero() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "status report requires non-zero evaluated_at")
	}
	for k := range rep.EffectsByStatus {
		if _, ok := allowedEffectStatusLabels[k]; !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("unbounded or invalid effects_by_status label %q", k))
		}
	}
	for k, v := range rep.Capabilities {
		if reHex64.MatchString(k) || !reSafeLabel.MatchString(k) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("unbounded or invalid capability label %q", k))
		}
		if reHex64.MatchString(v) || len(v) > 64 || strings.ContainsAny(v, "{}\n\r") {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("capability %q value violates bounded telemetry rules", k))
		}
		if SanitizeDiagnostic(v, 64) != strings.TrimSpace(v) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("capability %q value contains disallowed secret/control sequence", k))
		}
	}
	return nil
}

// CollectMetrics validates rep and produces a bounded-cardinality MetricsSnapshot
// with deterministic operational alerts (docs/operations.md §Runbook 4, C14).
func CollectMetrics(_ context.Context, rep contract.StatusReport, journalBytes int64, opts MetricsOptions) (MetricsSnapshot, error) {
	if err := ValidateBoundedStatus(rep); err != nil {
		return MetricsSnapshot{}, err
	}

	byStatus := make(map[string]int, len(rep.EffectsByStatus))
	maps.Copy(byStatus, rep.EffectsByStatus)
	caps := make(map[string]string, len(rep.Capabilities))
	maps.Copy(caps, rep.Capabilities)

	alerts := make([]MetricAlert, 0)
	if rep.UnknownEffects > 0 {
		alerts = append(alerts, MetricAlert{
			Code:     "unknown_effects",
			Severity: "critical",
			Reason:   contract.ReasonDispatchUnknown,
			Summary:  fmt.Sprintf("%d unresolved unknown external effect(s) require operator resolution", rep.UnknownEffects),
		})
	}
	if opts.ClockRegressed {
		alerts = append(alerts, MetricAlert{
			Code:     "clock_regression",
			Severity: "critical",
			Reason:   contract.ReasonClockRegression,
			Summary:  fmt.Sprintf("wall clock regression detected (skew_s=%d); guarded execution halted", opts.ClockSkewS),
		})
	}
	if opts.MinDiskFreeBytes > 0 && rep.DiskFreeBytes > 0 && rep.DiskFreeBytes < opts.MinDiskFreeBytes {
		alerts = append(alerts, MetricAlert{
			Code:     "disk_low",
			Severity: "critical",
			Reason:   contract.ReasonDiskFull,
			Summary:  fmt.Sprintf("disk free bytes %d below minimum headroom %d", rep.DiskFreeBytes, opts.MinDiskFreeBytes),
		})
	} else if opts.DiskFreeThreshold && opts.MinDiskFreeBytes > 0 && rep.DiskFreeBytes < opts.MinDiskFreeBytes {
		alerts = append(alerts, MetricAlert{
			Code:     "disk_low",
			Severity: "critical",
			Reason:   contract.ReasonDiskFull,
			Summary:  fmt.Sprintf("disk free bytes %d below minimum headroom %d", rep.DiskFreeBytes, opts.MinDiskFreeBytes),
		})
	}
	if opts.MaxJournalBytes > 0 && journalBytes >= opts.MaxJournalBytes {
		alerts = append(alerts, MetricAlert{
			Code:     "journal_full",
			Severity: "critical",
			Reason:   contract.ReasonOverloaded,
			Summary:  fmt.Sprintf("journal bytes %d reached threshold %d; external ingress rejected", journalBytes, opts.MaxJournalBytes),
		})
	}
	if opts.MaxStaleAgeWarnS > 0 && rep.MaxStaleAgeS >= opts.MaxStaleAgeWarnS {
		alerts = append(alerts, MetricAlert{
			Code:     "stale_age_exceeded",
			Severity: "warning",
			Reason:   contract.ReasonClaimStale,
			Summary:  fmt.Sprintf("maximum stale claim age %ds exceeded threshold %ds", rep.MaxStaleAgeS, opts.MaxStaleAgeWarnS),
		})
	}
	if opts.MaxTimerLagWarnS > 0 && rep.TimerLatenessS >= opts.MaxTimerLagWarnS {
		alerts = append(alerts, MetricAlert{
			Code:     "timer_lag",
			Severity: "warning",
			Reason:   contract.ReasonDeadlineExceeded,
			Summary:  fmt.Sprintf("timer lateness %ds exceeded threshold %ds", rep.TimerLatenessS, opts.MaxTimerLagWarnS),
		})
	}
	if rep.DeadLetters > 0 {
		alerts = append(alerts, MetricAlert{
			Code:     "dead_letters",
			Severity: "warning",
			Reason:   contract.ReasonFailed,
			Summary:  fmt.Sprintf("%d dead-letter record(s) awaiting operator inspection", rep.DeadLetters),
		})
	}
	if rep.Paused {
		alerts = append(alerts, MetricAlert{
			Code:     "runtime_paused",
			Severity: "warning",
			Reason:   contract.ReasonPaused,
			Summary:  "runtime paused; new starts suspended while completions and cancellations continue",
		})
	}

	slices.SortFunc(alerts, func(a, b MetricAlert) int {
		if a.Severity != b.Severity {
			if a.Severity == "critical" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Code, b.Code)
	})

	var lastSweepCopy *time.Time
	if rep.LastSweepAt != nil {
		u := rep.LastSweepAt.UTC()
		lastSweepCopy = &u
	}

	return MetricsSnapshot{
		EvaluatedAt:        rep.EvaluatedAt.UTC(),
		LastSweepAt:        lastSweepCopy,
		Paused:             rep.Paused,
		JournalWatermark:   rep.JournalWatermark,
		JournalBytes:       journalBytes,
		MaxJournalBytes:    opts.MaxJournalBytes,
		DiskFreeBytes:      rep.DiskFreeBytes,
		MinDiskFreeBytes:   opts.MinDiskFreeBytes,
		PendingDeliveries:  rep.PendingDeliveries,
		OldestDeliveryAgeS: rep.OldestDeliveryAgeS,
		QueueDepth:         rep.QueueDepth,
		ActiveSlots:        rep.ActiveSlots,
		UnknownEffects:     rep.UnknownEffects,
		DeadLetters:        rep.DeadLetters,
		SupersededCount:    rep.SupersededCount,
		MaxStaleAgeS:       rep.MaxStaleAgeS,
		TimerLatenessS:     rep.TimerLatenessS,
		EffectsByStatus:    byStatus,
		Capabilities:       caps,
		Alerts:             alerts,
	}, nil
}

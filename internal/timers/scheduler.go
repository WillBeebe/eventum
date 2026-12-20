package timers

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// TimerSource is the authority source identifier used for internal timer.fired events.
const TimerSource = "eventum.timer"

// ClockStatus captures monotonic UTC clock health and skew telemetry (C05).
type ClockStatus struct {
	Now            time.Time
	HighWaterMark  time.Time
	Regressed      bool
	Skew           time.Duration
	GuardedAllowed bool
	Reason         contract.ReasonCode
}

// ScheduleActivation describes a workflow cron or one-shot UTC schedule to arm.
type ScheduleActivation struct {
	Namespace  string
	ScheduleID string
	Version    uint64
	Spec       contract.ScheduleSpec
	Generation uint64
	After      time.Time
}

// ScanResult summarizes one deterministic timer scan pass at EvaluatedAt.
type ScanResult struct {
	EvaluatedAt  time.Time
	Clock        ClockStatus
	Halted       bool
	Reason       contract.ReasonCode
	Occurrences  []contract.ScheduledOccurrence
	Firings      []contract.TimerFiring
	DroppedCount int
	MaxLateness  time.Duration
}

// TimerHandler is an optional callback invoked in deterministic due order for
// non-schedule timers (and schedule firings if desired by the caller).
type TimerHandler func(ctx context.Context, firing contract.TimerFiring) error

// Option configures a Scheduler instance.
type Option func(*Scheduler)

// WithBatchLimit sets the maximum number of due timers scanned per pass.
func WithBatchLimit(limit int) Option {
	return func(s *Scheduler) {
		if limit > 0 {
			s.batchLimit = limit
		}
	}
}

// WithHandler registers a callback invoked for non-schedule due timers during Scan.
func WithHandler(h TimerHandler) Option {
	return func(s *Scheduler) {
		s.handler = h
	}
}

// WithAutoConsumeNonSchedule controls whether Scan automatically calls
// TimerKeyConsumer.MarkTimerFired after WithHandler succeeds on non-schedule
// timers. Defaults to true when WithHandler is set.
func WithAutoConsumeNonSchedule(enabled bool) Option {
	return func(s *Scheduler) {
		s.autoConsumeSet = true
		s.autoConsume = enabled
	}
}

// Scheduler orchestrates durable UTC cron schedules, one-shot deadlines,
// generation replacement, misfire recovery, and monotonic clock rollback safety.
// It implements contract.SchedulerPort.
type Scheduler struct {
	scanMu         sync.Mutex
	mu             sync.Mutex
	store          TimerStore
	clock          contract.Clock
	policyDigest   contract.Digest
	batchLimit     int
	handler        TimerHandler
	autoConsume    bool
	autoConsumeSet bool

	hwmLoaded bool
	hwm       time.Time
	maxGen    map[ownerKeyTuple]uint64
}

var _ contract.SchedulerPort = (*Scheduler)(nil)

// NewScheduler creates a durable Scheduler backed by store and clock.
func NewScheduler(store TimerStore, clock contract.Clock, policyDigest contract.Digest, opts ...Option) *Scheduler {
	if clock == nil {
		clock = contract.SystemClock{}
	}
	s := &Scheduler{
		store:        store,
		clock:        clock,
		policyDigest: policyDigest,
		batchLimit:   256,
		autoConsume:  true,
		maxGen:       make(map[ownerKeyTuple]uint64),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.handler == nil && !s.autoConsumeSet {
		s.autoConsume = false
	}
	return s
}

// ScheduleOwnerKey returns the stable owner_key isolating generation sequences
// per (schedule_id, version).
func ScheduleOwnerKey(scheduleID string, version uint64) string {
	return scheduleID + "@" + strconv.FormatUint(version, 10)
}

func (s *Scheduler) resolveNow(now time.Time) time.Time {
	if now.IsZero() {
		now = s.clock.Now()
	}
	return now.UTC()
}

// EvaluateClock checks now against the durable clock high-water mark (and any
// SkewClock telemetry), persisting new high-water marks and reporting skew on
// rollback without lowering the high-water mark.
func (s *Scheduler) EvaluateClock(ctx context.Context, now time.Time) (ClockStatus, error) {
	if s.store == nil {
		return ClockStatus{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	nowUTC := s.resolveNow(now)
	if nowUTC.IsZero() {
		return ClockStatus{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "evaluation timestamp must be non-zero")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.hwmLoaded {
		raw, ok, err := s.store.GetRuntimeState(ctx, RuntimeStateClockHWM)
		if err != nil {
			return ClockStatus{}, err
		}
		if ok && raw != "" {
			parsed, perr := contract.ParseUTC(raw)
			if perr != nil {
				return ClockStatus{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "invalid persisted clock high-water mark", perr)
			}
			if parsed.After(s.hwm) {
				s.hwm = parsed
			}
		}
		s.hwmLoaded = true
	}

	hwm := s.hwm
	if sc, ok := s.clock.(SkewClock); ok {
		if scHWM := sc.HighWaterMark().UTC(); scHWM.After(hwm) {
			hwm = scHWM
		}
	}

	if !hwm.IsZero() && nowUTC.Before(hwm) {
		skew := hwm.Sub(nowUTC)
		if hwm.After(s.hwm) {
			if err := s.store.SetRuntimeState(ctx, RuntimeStateClockHWM, contract.FormatUTC(hwm), hwm); err != nil {
				return ClockStatus{}, err
			}
			s.hwm = hwm
		}
		return ClockStatus{
			Now:            nowUTC,
			HighWaterMark:  hwm,
			Regressed:      true,
			Skew:           skew,
			GuardedAllowed: false,
			Reason:         contract.ReasonClockRegression,
		}, nil
	}

	// Trusted time has matched or exceeded the previous high-water mark.
	if nowUTC.After(hwm) {
		hwm = nowUTC
	}
	if hwm.After(s.hwm) {
		if err := s.store.SetRuntimeState(ctx, RuntimeStateClockHWM, contract.FormatUTC(hwm), hwm); err != nil {
			return ClockStatus{}, err
		}
		s.hwm = hwm
	}

	return ClockStatus{
		Now:            nowUTC,
		HighWaterMark:  hwm,
		Regressed:      false,
		Skew:           0,
		GuardedAllowed: true,
	}, nil
}

// EnsureGuardedExecution verifies that the clock has not regressed below its
// high-water mark. When regressed, it returns ReasonClockRegression and skew.
func (s *Scheduler) EnsureGuardedExecution(ctx context.Context, now time.Time) (ClockStatus, error) {
	st, err := s.EvaluateClock(ctx, now)
	if err != nil {
		return st, err
	}
	if st.Regressed {
		return st, clockRegressionError(st)
	}
	return st, nil
}

func clockRegressionError(st ClockStatus) error {
	return contract.NewError(
		contract.ErrKindTransient,
		contract.ReasonClockRegression,
		fmt.Sprintf("clock regressed by %s (now=%s < high_water_mark=%s); guarded execution halted",
			st.Skew, contract.FormatUTC(st.Now), contract.FormatUTC(st.HighWaterMark)),
	)
}

func (s *Scheduler) checkGenerationNotObsolete(ns string, kind contract.TimerKind, ownerKey string, gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tuple := ownerKeyTuple{namespace: ns, kind: kind, ownerKey: ownerKey}
	if cur, ok := s.maxGen[tuple]; ok && gen < cur {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("obsolete timer generation %d < %d for (%s,%s,%s)", gen, cur, ns, kind, ownerKey))
	}
	return nil
}

func (s *Scheduler) isObsoleteGeneration(ns string, kind contract.TimerKind, ownerKey string, gen uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	tuple := ownerKeyTuple{namespace: ns, kind: kind, ownerKey: ownerKey}
	cur, ok := s.maxGen[tuple]
	return ok && gen < cur
}

func (s *Scheduler) updateMaxGeneration(ns string, kind contract.TimerKind, ownerKey string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tuple := ownerKeyTuple{namespace: ns, kind: kind, ownerKey: ownerKey}
	if cur, ok := s.maxGen[tuple]; !ok || gen > cur {
		s.maxGen[tuple] = gen
	}
}

// ArmSchedule validates a workflow ScheduleSpec (5-field UTC cron or one-shot
// UTC instant) and arms the initial timer generation.
// For cron schedules, the initial due instant is strictly after act.After
// (docs/conformance.md).
func (s *Scheduler) ArmSchedule(ctx context.Context, act ScheduleActivation) (contract.TimerRecord, error) {
	if s.store == nil {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	if err := contract.ValidateID(act.Namespace); err != nil {
		return contract.TimerRecord{}, err
	}
	if err := contract.ValidateID(act.ScheduleID); err != nil {
		return contract.TimerRecord{}, err
	}
	if act.Version == 0 {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "schedule version must be >= 1")
	}
	if act.Spec.Zone != "UTC" {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("schedule %q zone must be UTC, got %q", act.ScheduleID, act.Spec.Zone))
	}

	hasCron := act.Spec.Cron != ""
	hasAt := act.Spec.At != ""
	if hasCron == hasAt {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("schedule %q must set exactly one of cron or at", act.ScheduleID))
	}

	ownerKey := ScheduleOwnerKey(act.ScheduleID, act.Version)
	gen := act.Generation
	if gen == 0 {
		gen = 1
	}

	var dueAt time.Time
	var cronExpr string
	var misfire contract.MisfirePolicy
	var catchUpLimit int

	if hasCron {
		cs, err := ParseCron(act.Spec.Cron)
		if err != nil {
			return contract.TimerRecord{}, err
		}
		limit, err := ValidateMisfireConfig(act.Spec.Misfire, act.Spec.CatchUpLimit)
		if err != nil {
			return contract.TimerRecord{}, err
		}
		after := s.resolveNow(act.After)
		dueAt, err = cs.NextAfter(after)
		if err != nil {
			return contract.TimerRecord{}, err
		}
		cronExpr = cs.String()
		misfire = act.Spec.Misfire
		catchUpLimit = limit
	} else {
		if act.Spec.Misfire != "" || act.Spec.CatchUpLimit != 0 {
			return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("one-shot schedule %q must not set misfire or catch_up_limit", act.ScheduleID))
		}
		atTime, err := contract.ParseUTC(act.Spec.At)
		if err != nil {
			return contract.TimerRecord{}, err
		}
		dueAt = atTime
	}

	tk, err := contract.TimerKey(act.Namespace, contract.TimerSchedule, ownerKey, gen)
	if err != nil {
		return contract.TimerRecord{}, err
	}
	if err := s.checkGenerationNotObsolete(act.Namespace, contract.TimerSchedule, ownerKey, gen); err != nil {
		return contract.TimerRecord{}, err
	}

	nom := dueAt
	rec := contract.TimerRecord{
		TimerKey:     tk,
		Namespace:    act.Namespace,
		Kind:         contract.TimerSchedule,
		OwnerKey:     ownerKey,
		Generation:   gen,
		State:        "armed",
		DueAt:        dueAt,
		NominalUTC:   &nom,
		Misfire:      misfire,
		CatchUpLimit: catchUpLimit,
		CronExpr:     cronExpr,
		ScheduleID:   act.ScheduleID,
		ScheduleVer:  act.Version,
	}
	if err := s.store.ArmTimer(ctx, rec); err != nil {
		return contract.TimerRecord{}, err
	}
	s.updateMaxGeneration(act.Namespace, contract.TimerSchedule, ownerKey, gen)
	return rec, nil
}

// CancelSchedule cancels all armed schedule timer generations for (namespace, scheduleID, version).
func (s *Scheduler) CancelSchedule(ctx context.Context, namespace, scheduleID string, version uint64) error {
	if s.store == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	if err := contract.ValidateID(namespace); err != nil {
		return err
	}
	if err := contract.ValidateID(scheduleID); err != nil {
		return err
	}
	if version == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "schedule version must be >= 1")
	}
	return s.CancelOwner(ctx, namespace, contract.TimerSchedule, ScheduleOwnerKey(scheduleID, version))
}

// ArmOneShot arms or replaces a one-shot durable timer (deadline, retry, claim
// expiry, or safety sweep) at dueAt with generation replacement.
func (s *Scheduler) ArmOneShot(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string, generation uint64, dueAt time.Time, summary string) (contract.TimerRecord, error) {
	if s.store == nil {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	if err := contract.ValidateID(namespace); err != nil {
		return contract.TimerRecord{}, err
	}
	if !isValidTimerKind(kind) || kind == contract.TimerSchedule {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("ArmOneShot requires non-schedule TimerKind, got %q", kind))
	}
	if ownerKey == "" {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "timer owner_key must not be empty")
	}
	if dueAt.IsZero() {
		return contract.TimerRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "timer due_at must be non-zero")
	}

	dueUTC := dueAt.UTC()
	tk, err := contract.TimerKey(namespace, kind, ownerKey, generation)
	if err != nil {
		return contract.TimerRecord{}, err
	}
	if err := s.checkGenerationNotObsolete(namespace, kind, ownerKey, generation); err != nil {
		return contract.TimerRecord{}, err
	}

	rec := contract.TimerRecord{
		TimerKey:       tk,
		Namespace:      namespace,
		Kind:           kind,
		OwnerKey:       ownerKey,
		Generation:     generation,
		State:          "armed",
		DueAt:          dueUTC,
		PayloadSummary: summary,
	}
	if err := s.store.ArmTimer(ctx, rec); err != nil {
		return contract.TimerRecord{}, err
	}
	s.updateMaxGeneration(namespace, kind, ownerKey, generation)
	return rec, nil
}

// ArmClaimExpiry arms the earliest future expiry timer for (namespace, graphID)
// keyed to observation generation, cancelling older generations.
// Per docs/vestigium.md, if earliestExpiry is nil or already <= now, any older
// armed expiry timers are cancelled without arming a repeated immediate timer.
func (s *Scheduler) ArmClaimExpiry(ctx context.Context, namespace, graphID string, generation uint64, earliestExpiry *time.Time, now time.Time) (*contract.TimerRecord, error) {
	if s.store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	if err := contract.ValidateID(namespace); err != nil {
		return nil, err
	}
	if err := contract.ValidateID(graphID); err != nil {
		return nil, err
	}
	nowUTC := s.resolveNow(now)
	if err := s.checkGenerationNotObsolete(namespace, contract.TimerClaimExpiry, graphID, generation); err != nil {
		return nil, err
	}

	if earliestExpiry == nil || !earliestExpiry.UTC().After(nowUTC) {
		if err := s.store.CancelTimersForOwner(ctx, namespace, contract.TimerClaimExpiry, graphID); err != nil {
			return nil, err
		}
		s.updateMaxGeneration(namespace, contract.TimerClaimExpiry, graphID, generation)
		return nil, nil
	}

	dueUTC := earliestExpiry.UTC()
	tk, err := contract.TimerKey(namespace, contract.TimerClaimExpiry, graphID, generation)
	if err != nil {
		return nil, err
	}
	rec := contract.TimerRecord{
		TimerKey:   tk,
		Namespace:  namespace,
		Kind:       contract.TimerClaimExpiry,
		OwnerKey:   graphID,
		Generation: generation,
		State:      "armed",
		DueAt:      dueUTC,
	}
	if err := s.store.ArmTimer(ctx, rec); err != nil {
		return nil, err
	}
	s.updateMaxGeneration(namespace, contract.TimerClaimExpiry, graphID, generation)
	return &rec, nil
}

// CancelOwner cancels all armed timers for (namespace, kind, ownerKey).
func (s *Scheduler) CancelOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error {
	if s.store == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	return s.store.CancelTimersForOwner(ctx, namespace, kind, ownerKey)
}

// ListDue returns armed due timers with now >= due_at, sorted deterministically
// by (due_at ASC, timer_key ASC), excluding obsolete superseded generations.
func (s *Scheduler) ListDue(ctx context.Context, now time.Time, limit int) ([]contract.TimerRecord, error) {
	if s.store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	nowUTC := s.resolveNow(now)
	if nowUTC.IsZero() {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "now timestamp must be non-zero")
	}
	if limit <= 0 {
		limit = s.batchLimit
	}

	// Query up to the ceiling whole second when now has nanoseconds so SQLite
	// RFC3339Nano ASCII comparison ('.' < 'Z') never omits whole-second due timers.
	queryAt := nowUTC
	if nowUTC.Nanosecond() > 0 {
		queryAt = nowUTC.Truncate(time.Second).Add(time.Second)
	}
	fetchLimit := limit * 4
	if fetchLimit < 1000 {
		fetchLimit = 1000
	}

	raw, err := s.store.ListDueTimers(ctx, queryAt, fetchLimit)
	if err != nil {
		return nil, err
	}

	highestByOwner := make(map[ownerKeyTuple]uint64)
	for _, tr := range raw {
		if tr.DueAt.After(nowUTC) {
			continue
		}
		t := ownerKeyTuple{namespace: tr.Namespace, kind: tr.Kind, ownerKey: tr.OwnerKey}
		if tr.Generation > highestByOwner[t] {
			highestByOwner[t] = tr.Generation
		}
		s.updateMaxGeneration(tr.Namespace, tr.Kind, tr.OwnerKey, tr.Generation)
	}

	filtered := make([]contract.TimerRecord, 0, len(raw))
	for _, tr := range raw {
		if tr.DueAt.After(nowUTC) {
			continue
		}
		t := ownerKeyTuple{namespace: tr.Namespace, kind: tr.Kind, ownerKey: tr.OwnerKey}
		if tr.Generation < highestByOwner[t] || s.isObsoleteGeneration(tr.Namespace, tr.Kind, tr.OwnerKey, tr.Generation) {
			continue
		}
		filtered = append(filtered, tr)
	}

	sortTimersDeterministic(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered, nil
}

// Scan checks clock monotonicity, then evaluates and commits all due timers at
// now in deterministic (due_at ASC, timer_key ASC) order.
// On clock regression, Scan halts without firing any timers and returns
// ReasonClockRegression alongside ClockStatus skew details.
func (s *Scheduler) Scan(ctx context.Context, now time.Time) (ScanResult, error) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	nowUTC := s.resolveNow(now)
	clkStatus, err := s.EvaluateClock(ctx, nowUTC)
	if err != nil {
		return ScanResult{EvaluatedAt: nowUTC}, err
	}
	if clkStatus.Regressed {
		return ScanResult{
			EvaluatedAt: nowUTC,
			Clock:       clkStatus,
			Halted:      true,
			Reason:      contract.ReasonClockRegression,
		}, clockRegressionError(clkStatus)
	}

	due, err := s.ListDue(ctx, nowUTC, s.batchLimit)
	if err != nil {
		return ScanResult{EvaluatedAt: nowUTC, Clock: clkStatus}, err
	}

	res := ScanResult{
		EvaluatedAt: nowUTC,
		Clock:       clkStatus,
	}
	for _, tr := range due {
		if lateness := nowUTC.Sub(tr.DueAt); lateness > res.MaxLateness {
			res.MaxLateness = lateness
		}
		if tr.Kind == contract.TimerSchedule {
			if err := s.processScheduleTimer(ctx, tr, nowUTC, &res); err != nil {
				return res, err
			}
			continue
		}

		firing := contract.TimerFiring{
			TimerKey:   tr.TimerKey,
			Kind:       tr.Kind,
			OwnerKey:   tr.OwnerKey,
			Generation: tr.Generation,
			DueAt:      tr.DueAt.UTC(),
			FiredAt:    nowUTC,
		}
		if s.handler != nil {
			if err := s.handler(ctx, firing); err != nil {
				return res, err
			}
			if s.autoConsume {
				if consumer, ok := s.store.(TimerKeyConsumer); ok {
					if err := consumer.MarkTimerFired(ctx, tr.TimerKey); err != nil {
						return res, err
					}
				}
			}
		}
		res.Firings = append(res.Firings, firing)
	}

	return res, nil
}

func (s *Scheduler) processScheduleTimer(ctx context.Context, tr contract.TimerRecord, nowUTC time.Time, res *ScanResult) error {
	if err := contract.ValidateID(tr.ScheduleID); err != nil {
		return err
	}
	if tr.ScheduleVer == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidCron, fmt.Sprintf("schedule timer %s missing positive schedule_version", tr.TimerKey))
	}

	// One-shot UTC schedule (ScheduleSpec.At): never skipped.
	if tr.CronExpr == "" {
		nom := tr.DueAt.UTC()
		if tr.NominalUTC != nil {
			nom = tr.NominalUTC.UTC()
		}
		occKey, err := contract.OccurrenceKey(tr.Namespace, tr.ScheduleID, tr.ScheduleVer, nom)
		if err != nil {
			return err
		}
		occ := contract.ScheduledOccurrence{
			OccurrenceKey: occKey,
			Namespace:     tr.Namespace,
			ScheduleID:    tr.ScheduleID,
			Version:       tr.ScheduleVer,
			NominalUTC:    nom,
			FiredAt:       nowUTC,
		}
		ev, err := BuildTimerFiredEvent(occ)
		if err != nil {
			return err
		}
		inserted, err := s.store.CommitOccurrence(ctx, occ, tr.TimerKey, nil, &ev, s.policyDigest, nowUTC)
		if err != nil {
			return err
		}
		if inserted {
			res.Occurrences = append(res.Occurrences, occ)
			firing := contract.TimerFiring{
				TimerKey:   tr.TimerKey,
				Kind:       tr.Kind,
				OwnerKey:   tr.OwnerKey,
				Generation: tr.Generation,
				DueAt:      nom,
				FiredAt:    nowUTC,
			}
			if s.handler != nil {
				if err := s.handler(ctx, firing); err != nil {
					return err
				}
			}
			res.Firings = append(res.Firings, firing)
		}
		return nil
	}

	// Cron schedule: evaluate misfire policy.
	cs, err := ParseCron(tr.CronExpr)
	if err != nil {
		return err
	}
	dueNom := tr.DueAt.UTC()
	if tr.NominalUTC != nil {
		dueNom = tr.NominalUTC.UTC()
	}
	plan, err := PlanCronMisfire(cs, dueNom, nowUTC, tr.Misfire, tr.CatchUpLimit)
	if err != nil {
		return err
	}

	if len(plan.Emitted) == 0 {
		nextGen := tr.Generation + 1
		nextKey, err := contract.TimerKey(tr.Namespace, contract.TimerSchedule, tr.OwnerKey, nextGen)
		if err != nil {
			return err
		}
		nextNom := plan.NextAfter.UTC()
		nextTimer := contract.TimerRecord{
			TimerKey:       nextKey,
			Namespace:      tr.Namespace,
			Kind:           contract.TimerSchedule,
			OwnerKey:       tr.OwnerKey,
			Generation:     nextGen,
			State:          "armed",
			DueAt:          nextNom,
			NominalUTC:     &nextNom,
			Misfire:        tr.Misfire,
			CatchUpLimit:   tr.CatchUpLimit,
			CronExpr:       tr.CronExpr,
			ScheduleID:     tr.ScheduleID,
			ScheduleVer:    tr.ScheduleVer,
			PayloadSummary: tr.PayloadSummary,
		}
		if err := s.store.ArmTimer(ctx, nextTimer); err != nil {
			return err
		}
		s.updateMaxGeneration(tr.Namespace, contract.TimerSchedule, tr.OwnerKey, nextGen)
		res.DroppedCount += plan.DroppedCount
		return nil
	}

	curTimerKey := tr.TimerKey
	for i, nom := range plan.Emitted {
		occKey, err := contract.OccurrenceKey(tr.Namespace, tr.ScheduleID, tr.ScheduleVer, nom)
		if err != nil {
			return err
		}
		dropped := 0
		if i == 0 {
			dropped = plan.DroppedCount
		}
		occ := contract.ScheduledOccurrence{
			OccurrenceKey: occKey,
			Namespace:     tr.Namespace,
			ScheduleID:    tr.ScheduleID,
			Version:       tr.ScheduleVer,
			NominalUTC:    nom,
			FiredAt:       nowUTC,
			DroppedCount:  dropped,
		}
		ev, err := BuildTimerFiredEvent(occ)
		if err != nil {
			return err
		}

		nextNom := plan.NextAfter.UTC()
		if i+1 < len(plan.Emitted) {
			nextNom = plan.Emitted[i+1].UTC()
		}
		nextGen := tr.Generation + uint64(i) + 1
		nextKey, err := contract.TimerKey(tr.Namespace, contract.TimerSchedule, tr.OwnerKey, nextGen)
		if err != nil {
			return err
		}
		nextTimer := contract.TimerRecord{
			TimerKey:       nextKey,
			Namespace:      tr.Namespace,
			Kind:           contract.TimerSchedule,
			OwnerKey:       tr.OwnerKey,
			Generation:     nextGen,
			State:          "armed",
			DueAt:          nextNom,
			NominalUTC:     &nextNom,
			Misfire:        tr.Misfire,
			CatchUpLimit:   tr.CatchUpLimit,
			CronExpr:       tr.CronExpr,
			ScheduleID:     tr.ScheduleID,
			ScheduleVer:    tr.ScheduleVer,
			PayloadSummary: tr.PayloadSummary,
		}

		inserted, err := s.store.CommitOccurrence(ctx, occ, curTimerKey, &nextTimer, &ev, s.policyDigest, nowUTC)
		if err != nil {
			return err
		}
		s.updateMaxGeneration(tr.Namespace, contract.TimerSchedule, tr.OwnerKey, nextGen)
		firedTimerKey := curTimerKey
		curTimerKey = nextKey

		if inserted {
			res.Occurrences = append(res.Occurrences, occ)
			firing := contract.TimerFiring{
				TimerKey:   firedTimerKey,
				Kind:       tr.Kind,
				OwnerKey:   tr.OwnerKey,
				Generation: tr.Generation + uint64(i),
				DueAt:      nom,
				FiredAt:    nowUTC,
			}
			if s.handler != nil {
				if err := s.handler(ctx, firing); err != nil {
					return err
				}
			}
			res.Firings = append(res.Firings, firing)
		}
	}
	res.DroppedCount += plan.DroppedCount
	return nil
}

// InjectOccurrence implements contract.SchedulerPort.InjectOccurrence,
// injecting a unique due occurrence without advancing the clock or replacing
// any future armed schedule timer.
func (s *Scheduler) InjectOccurrence(ctx context.Context, namespace, scheduleID string, version uint64, nominalUTC time.Time) (contract.ScheduledOccurrence, error) {
	occ, _, err := s.InjectOccurrenceResult(ctx, namespace, scheduleID, version, nominalUTC)
	return occ, err
}

// InjectOccurrenceResult injects a scheduled occurrence and also reports whether
// it was newly committed (inserted=true) or deduplicated by OccurrenceKey.
func (s *Scheduler) InjectOccurrenceResult(ctx context.Context, namespace, scheduleID string, version uint64, nominalUTC time.Time) (contract.ScheduledOccurrence, bool, error) {
	if s.store == nil {
		return contract.ScheduledOccurrence{}, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scheduler store must not be nil")
	}
	nowUTC := s.resolveNow(time.Time{})
	clkStatus, err := s.EvaluateClock(ctx, nowUTC)
	if err != nil {
		return contract.ScheduledOccurrence{}, false, err
	}
	if clkStatus.Regressed {
		return contract.ScheduledOccurrence{}, false, clockRegressionError(clkStatus)
	}

	if nominalUTC.IsZero() {
		nominalUTC = nowUTC
	}
	nomUTC := nominalUTC.UTC()
	occKey, err := contract.OccurrenceKey(namespace, scheduleID, version, nomUTC)
	if err != nil {
		return contract.ScheduledOccurrence{}, false, err
	}
	occ := contract.ScheduledOccurrence{
		OccurrenceKey: occKey,
		Namespace:     namespace,
		ScheduleID:    scheduleID,
		Version:       version,
		NominalUTC:    nomUTC,
		FiredAt:       nowUTC,
	}
	ev, err := BuildTimerFiredEvent(occ)
	if err != nil {
		return contract.ScheduledOccurrence{}, false, err
	}
	inserted, err := s.store.CommitOccurrence(ctx, occ, "", nil, &ev, s.policyDigest, nowUTC)
	if err != nil {
		return contract.ScheduledOccurrence{}, false, err
	}
	return occ, inserted, nil
}

// BuildTimerFiredEvent constructs a strictly valid eventum.event/v1 internal
// timer.fired event for a committed ScheduledOccurrence.
func BuildTimerFiredEvent(occ contract.ScheduledOccurrence) (contract.Event, error) {
	if err := contract.ValidateKey(occ.OccurrenceKey); err != nil {
		return contract.Event{}, err
	}
	if err := contract.ValidateID(occ.Namespace); err != nil {
		return contract.Event{}, err
	}
	if err := contract.ValidateID(occ.ScheduleID); err != nil {
		return contract.Event{}, err
	}
	if occ.Version == 0 || occ.Version > uint64(contract.MaxSafeInt) {
		return contract.Event{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, fmt.Sprintf("schedule version %d outside safe range [1, MaxSafeInt]", occ.Version))
	}
	if occ.NominalUTC.IsZero() || occ.FiredAt.IsZero() {
		return contract.Event{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "occurrence timestamps must be non-zero")
	}

	ev := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   occ.Namespace,
		Source:      TimerSource,
		ID:          string(occ.OccurrenceKey),
		Type:        contract.TopicTimerFired,
		Subject:     occ.ScheduleID,
		OccurredAt:  contract.FormatUTC(occ.NominalUTC),
		Correlation: occ.ScheduleID,
		Data: map[string]any{
			"schedule_id":    occ.ScheduleID,
			"version":        int64(occ.Version),
			"occurrence_key": string(occ.OccurrenceKey),
			"nominal_utc":    contract.FormatUTC(occ.NominalUTC),
			"fired_at":       contract.FormatUTC(occ.FiredAt),
			"dropped_count":  int64(occ.DroppedCount),
		},
	}
	if err := contract.ValidateEvent(ev); err != nil {
		return contract.Event{}, err
	}
	return ev, nil
}

func isValidTimerKind(k contract.TimerKind) bool {
	switch k {
	case contract.TimerSchedule, contract.TimerWorkflowEnd, contract.TimerStepEnd,
		contract.TimerGuardEnd, contract.TimerRetry, contract.TimerClaimExpiry, contract.TimerSafetySweep:
		return true
	default:
		return false
	}
}

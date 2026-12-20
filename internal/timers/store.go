package timers

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// RuntimeStateClockHWM is the runtime_state key storing the monotonic UTC
// high-water mark used to detect clock rollbacks across restarts (C05).
const RuntimeStateClockHWM = "clock_high_water_mark"

// TimerStore is the narrow persistence port required by Scheduler.
// *store.SQLiteStore satisfies TimerStore directly without importing internal/store.
type TimerStore interface {
	ArmTimer(ctx context.Context, t contract.TimerRecord) error
	CancelTimersForOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error
	ListDueTimers(ctx context.Context, now time.Time, limit int) ([]contract.TimerRecord, error)
	CommitOccurrence(ctx context.Context, occ contract.ScheduledOccurrence, consumedTimerKey contract.Key, nextTimer *contract.TimerRecord, derivedEvent *contract.Event, policyDigest contract.Digest, now time.Time) (bool, error)
	GetRuntimeState(ctx context.Context, key string) (string, bool, error)
	SetRuntimeState(ctx context.Context, key, value string, now time.Time) error
}

// TimerKeyConsumer is an optional extension implemented by stores that support
// marking a single non-schedule timer generation as fired without cancelling
// newer generations for the same owner.
type TimerKeyConsumer interface {
	MarkTimerFired(ctx context.Context, timerKey contract.Key) error
}

// SkewClock is an optional contract.Clock extension (satisfied by testkit.FakeClock)
// that exposes clock regression state even when a rollback occurred before the
// scheduler observed the previous high-water mark.
type SkewClock interface {
	contract.Clock
	HighWaterMark() time.Time
	Regressed() bool
	Skew() time.Duration
}

type ownerKeyTuple struct {
	namespace string
	kind      contract.TimerKind
	ownerKey  string
}

// MemoryStore is a thread-safe, in-memory TimerStore and TimerKeyConsumer
// suitable for deterministic unit tests and offline simulations.
type MemoryStore struct {
	mu           sync.Mutex
	timers       map[contract.Key]contract.TimerRecord
	maxGen       map[ownerKeyTuple]uint64
	occurrences  map[contract.Key]contract.ScheduledOccurrence
	events       []contract.Event
	eventKeys    map[contract.Key]struct{}
	runtimeState map[string]string
}

var (
	_ TimerStore       = (*MemoryStore)(nil)
	_ TimerKeyConsumer = (*MemoryStore)(nil)
)

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		timers:       make(map[contract.Key]contract.TimerRecord),
		maxGen:       make(map[ownerKeyTuple]uint64),
		occurrences:  make(map[contract.Key]contract.ScheduledOccurrence),
		eventKeys:    make(map[contract.Key]struct{}),
		runtimeState: make(map[string]string),
	}
}

func cloneTimerRecord(t contract.TimerRecord) contract.TimerRecord {
	cp := t
	cp.DueAt = t.DueAt.UTC()
	if t.NominalUTC != nil {
		n := t.NominalUTC.UTC()
		cp.NominalUTC = &n
	}
	if cp.State == "" {
		cp.State = "armed"
	}
	return cp
}

// ArmTimer persists t in "armed" state and atomically cancels any armed older
// generations for the same (namespace, kind, owner_key). Attempting to arm a
// strictly older generation than one already recorded fails with ReasonStaleEpoch.
func (m *MemoryStore) ArmTimer(_ context.Context, t contract.TimerRecord) error {
	if err := contract.ValidateKey(t.TimerKey); err != nil {
		return err
	}
	if err := contract.ValidateID(t.Namespace); err != nil {
		return err
	}
	if t.Kind == "" || t.OwnerKey == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "timer kind and owner_key must not be empty")
	}
	if t.DueAt.IsZero() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "timer due_at must be non-zero")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.armLocked(t)
}

func (m *MemoryStore) armLocked(t contract.TimerRecord) error {
	tuple := ownerKeyTuple{namespace: t.Namespace, kind: t.Kind, ownerKey: t.OwnerKey}
	if maxG, ok := m.maxGen[tuple]; ok && t.Generation < maxG {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("refusing obsolete timer generation %d < %d for (%s,%s,%s)", t.Generation, maxG, t.Namespace, t.Kind, t.OwnerKey))
	}
	if existing, exists := m.timers[t.TimerKey]; exists {
		if existing.DueAt.Equal(t.DueAt.UTC()) && existing.Kind == t.Kind && existing.OwnerKey == t.OwnerKey && existing.CronExpr == t.CronExpr {
			return nil
		}
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("timer key %s already exists with differing spec", t.TimerKey))
	}

	for k, cur := range m.timers {
		if cur.Namespace == t.Namespace && cur.Kind == t.Kind && cur.OwnerKey == t.OwnerKey && cur.Generation < t.Generation && cur.State == "armed" {
			cur.State = "cancelled"
			m.timers[k] = cur
		}
	}

	cp := cloneTimerRecord(t)
	cp.State = "armed"
	m.timers[cp.TimerKey] = cp
	if curMax, ok := m.maxGen[tuple]; !ok || cp.Generation > curMax {
		m.maxGen[tuple] = cp.Generation
	}
	return nil
}

// CancelTimersForOwner transitions all armed timers for (namespace, kind, ownerKey)
// to "cancelled".
func (m *MemoryStore) CancelTimersForOwner(_ context.Context, namespace string, kind contract.TimerKind, ownerKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, cur := range m.timers {
		if cur.Namespace == namespace && cur.Kind == kind && cur.OwnerKey == ownerKey && cur.State == "armed" {
			cur.State = "cancelled"
			m.timers[k] = cur
		}
	}
	return nil
}

// MarkTimerFired marks a single armed timer key as "fired".
func (m *MemoryStore) MarkTimerFired(_ context.Context, timerKey contract.Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.timers[timerKey]
	if ok && cur.State == "armed" {
		cur.State = "fired"
		m.timers[timerKey] = cur
	}
	return nil
}

// ListDueTimers returns armed timers with due_at <= now, ordered deterministically
// by (due_at ASC, timer_key ASC).
func (m *MemoryStore) ListDueTimers(_ context.Context, now time.Time, limit int) ([]contract.TimerRecord, error) {
	if now.IsZero() {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "now timestamp must be non-zero")
	}
	if limit <= 0 {
		limit = 100
	}
	nowUTC := now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]contract.TimerRecord, 0)
	for _, cur := range m.timers {
		if cur.State == "armed" && !cur.DueAt.After(nowUTC) {
			out = append(out, cloneTimerRecord(cur))
		}
	}
	sortTimersDeterministic(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// CommitOccurrence atomically records occ (deduplicated by OccurrenceKey),
// marks consumedTimerKey as "fired", arms nextTimer (if non-nil), and records
// derivedEvent (if inserted && derivedEvent != nil).
func (m *MemoryStore) CommitOccurrence(_ context.Context, occ contract.ScheduledOccurrence, consumedTimerKey contract.Key, nextTimer *contract.TimerRecord, derivedEvent *contract.Event, _ contract.Digest, _ time.Time) (bool, error) {
	if err := contract.ValidateKey(occ.OccurrenceKey); err != nil {
		return false, err
	}
	if derivedEvent != nil {
		if err := contract.ValidateEvent(*derivedEvent); err != nil {
			return false, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if nextTimer != nil {
		if err := contract.ValidateKey(nextTimer.TimerKey); err != nil {
			return false, err
		}
		tuple := ownerKeyTuple{namespace: nextTimer.Namespace, kind: nextTimer.Kind, ownerKey: nextTimer.OwnerKey}
		if maxG, ok := m.maxGen[tuple]; ok && nextTimer.Generation < maxG {
			return false, contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("refusing obsolete next timer generation %d < %d", nextTimer.Generation, maxG))
		}
	}

	_, exists := m.occurrences[occ.OccurrenceKey]
	inserted := !exists
	if inserted {
		cpOcc := occ
		cpOcc.NominalUTC = occ.NominalUTC.UTC()
		cpOcc.FiredAt = occ.FiredAt.UTC()
		m.occurrences[occ.OccurrenceKey] = cpOcc
	}

	if consumedTimerKey != "" {
		if cur, ok := m.timers[consumedTimerKey]; ok && cur.State == "armed" {
			cur.State = "fired"
			m.timers[consumedTimerKey] = cur
		}
	}

	if nextTimer != nil {
		if _, dup := m.timers[nextTimer.TimerKey]; !dup {
			if err := m.armLocked(*nextTimer); err != nil {
				return false, err
			}
		}
	}

	if inserted && derivedEvent != nil {
		evKey, err := contract.EventKey(derivedEvent.Namespace, derivedEvent.Source, derivedEvent.ID)
		if err != nil {
			return false, err
		}
		if _, seen := m.eventKeys[evKey]; !seen {
			m.eventKeys[evKey] = struct{}{}
			m.events = append(m.events, *derivedEvent)
		}
	}

	return inserted, nil
}

// GetRuntimeState retrieves a stored runtime state value.
func (m *MemoryStore) GetRuntimeState(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.runtimeState[key]
	return v, ok, nil
}

// SetRuntimeState sets a runtime state value.
func (m *MemoryStore) SetRuntimeState(_ context.Context, key, value string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runtimeState[key] = value
	return nil
}

// GetTimer returns a copy of the timer record for timerKey, if present.
func (m *MemoryStore) GetTimer(timerKey contract.Key) (contract.TimerRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.timers[timerKey]
	if !ok {
		return contract.TimerRecord{}, false
	}
	return cloneTimerRecord(cur), true
}

// ListTimers returns all timer records sorted by (due_at ASC, timer_key ASC).
func (m *MemoryStore) ListTimers() []contract.TimerRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]contract.TimerRecord, 0, len(m.timers))
	for _, cur := range m.timers {
		out = append(out, cloneTimerRecord(cur))
	}
	sortTimersDeterministic(out)
	return out
}

// ListOccurrences returns all committed ScheduledOccurrence records ordered by
// (fired_at ASC, nominal_utc ASC, occurrence_key ASC).
func (m *MemoryStore) ListOccurrences() []contract.ScheduledOccurrence {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]contract.ScheduledOccurrence, 0, len(m.occurrences))
	for _, occ := range m.occurrences {
		out = append(out, occ)
	}
	slices.SortFunc(out, func(a, b contract.ScheduledOccurrence) int {
		if c := a.FiredAt.Compare(b.FiredAt); c != 0 {
			return c
		}
		if c := a.NominalUTC.Compare(b.NominalUTC); c != 0 {
			return c
		}
		return strings.Compare(string(a.OccurrenceKey), string(b.OccurrenceKey))
	})
	return out
}

// Events returns a copy of all derived timer.fired events persisted via CommitOccurrence.
func (m *MemoryStore) Events() []contract.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.events)
}

func sortTimersDeterministic(timers []contract.TimerRecord) {
	slices.SortFunc(timers, func(a, b contract.TimerRecord) int {
		if c := a.DueAt.Compare(b.DueAt); c != 0 {
			return c
		}
		return strings.Compare(string(a.TimerKey), string(b.TimerKey))
	})
}

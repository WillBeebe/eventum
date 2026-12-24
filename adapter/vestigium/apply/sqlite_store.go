package apply

import (
	"context"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

// SQLiteOptions configures a durable embedded SQLiteStore for the conditional
// Vestigium applier without exposing Eventum's internal store package.
type SQLiteOptions struct {
	Clock           contract.Clock
	CrashHook       contract.CrashHook
	BusyTimeoutMS   int
	MaxJournalBytes int64
	ReadOnly        bool
}

// SQLiteStore wraps Eventum's single-writer WAL SQLite store for external
// callers instantiating an Applier.
type SQLiteStore struct {
	inner *store.SQLiteStore
}

var (
	_ Store        = (*SQLiteStore)(nil)
	_ EffectLookup = (*SQLiteStore)(nil)
)

// OpenSQLite opens (or initializes) a symlink-safe WAL SQLite store at path.
func OpenSQLite(ctx context.Context, path string, opts SQLiteOptions) (*SQLiteStore, error) {
	inner, err := store.Open(ctx, path, store.Options{
		Clock:           opts.Clock,
		CrashHook:       opts.CrashHook,
		BusyTimeoutMS:   opts.BusyTimeoutMS,
		MaxJournalBytes: opts.MaxJournalBytes,
		ReadOnly:        opts.ReadOnly,
	})
	if err != nil {
		return nil, err
	}
	return &SQLiteStore{inner: inner}, nil
}

// Close closes the underlying SQLite connection cleanly.
func (s *SQLiteStore) Close() error {
	if s == nil || s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

// Path returns the filesystem path of the SQLite database.
func (s *SQLiteStore) Path() string {
	if s == nil || s.inner == nil {
		return ""
	}
	return s.inner.Path()
}

// SetCrashHook updates the store's optional CrashHook for fault-injection tests.
func (s *SQLiteStore) SetCrashHook(hook contract.CrashHook) {
	if s == nil || s.inner == nil {
		return
	}
	s.inner.SetCrashHook(hook)
}

func (s *SQLiteStore) PrepareApplyIntent(ctx context.Context, intent contract.ApplyIntent, now time.Time) (bool, error) {
	return s.inner.PrepareApplyIntent(ctx, intent, now)
}

func (s *SQLiteStore) UpdateApplyIntent(ctx context.Context, applyKey contract.Key, outcome contract.ApplyOutcome, now time.Time) error {
	return s.inner.UpdateApplyIntent(ctx, applyKey, outcome, now)
}

func (s *SQLiteStore) ListUnresolvedApplyIntents(ctx context.Context, namespace, graphID string) ([]store.ApplyIntentRow, error) {
	return s.inner.ListUnresolvedApplyIntents(ctx, namespace, graphID)
}

// UnresolvedApplyIntentCount returns the number of unresolved apply_prepared or
// apply_unknown intents persisted for (namespace, graphID).
func (s *SQLiteStore) UnresolvedApplyIntentCount(ctx context.Context, namespace, graphID string) (int, error) {
	rows, err := s.inner.ListUnresolvedApplyIntents(ctx, namespace, graphID)
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}

// UpsertObservation persists the latest observed ClaimView for rollback detection.
func (s *SQLiteStore) UpsertObservation(ctx context.Context, namespace, graphID string, graphEpoch uint64, claim contract.ClaimView, observedAt time.Time) error {
	return s.inner.UpsertObservation(ctx, namespace, graphID, graphEpoch, claim, observedAt)
}

func (s *SQLiteStore) ListObservations(ctx context.Context, namespace, graphID string, graphEpoch uint64) (map[string]contract.ClaimView, error) {
	return s.inner.ListObservations(ctx, namespace, graphID, graphEpoch)
}

func (s *SQLiteStore) GetEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error) {
	return s.inner.GetEffect(ctx, effectKey)
}

func (s *SQLiteStore) AppendAudit(ctx context.Context, rec contract.AuditRecord) error {
	return s.inner.AppendAudit(ctx, rec)
}

func (s *SQLiteStore) GetRuntimeState(ctx context.Context, key string) (string, bool, error) {
	return s.inner.GetRuntimeState(ctx, key)
}

func (s *SQLiteStore) SetRuntimeState(ctx context.Context, key, value string, now time.Time) error {
	return s.inner.SetRuntimeState(ctx, key, value, now)
}

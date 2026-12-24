package supervisor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/reviewwatch"
)

func ensureReviewWatchSchema(ctx context.Context, db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS rw_review_cursors (
	scope_key  TEXT PRIMARY KEY,
	cursor     TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rw_processed_events (
	event_key    TEXT PRIMARY KEY,
	event_digest TEXT NOT NULL,
	processed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rw_review_obligations (
	slot_key     TEXT PRIMARY KEY,
	swarm_id     TEXT NOT NULL,
	state        TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rw_obligations_swarm ON rw_review_obligations(swarm_id);
CREATE TABLE IF NOT EXISTS rw_repair_intents (
	effect_key       TEXT PRIMARY KEY,
	canonical_digest TEXT NOT NULL,
	swarm_id         TEXT NOT NULL,
	slot_key         TEXT NOT NULL,
	status           TEXT NOT NULL,
	payload_json     TEXT NOT NULL,
	updated_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rw_intents_swarm_status ON rw_repair_intents(swarm_id, status);
CREATE TABLE IF NOT EXISTS rw_decision_logs (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	slot_key     TEXT NOT NULL,
	swarm_id     TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	evaluated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rw_decision_logs_swarm ON rw_decision_logs(swarm_id);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "init rw supervisor schema", err)
	}
	return nil
}

const shadowRWPrefix = "shadow:"

type rwSQLiteAdapter struct {
	store  *Store
	prefix string
}

var _ reviewwatch.Store = (*rwSQLiteAdapter)(nil)

func (a *rwSQLiteAdapter) scopedKey(k string) string {
	if a.prefix == "" {
		return k
	}
	return a.prefix + k
}

func (a *rwSQLiteAdapter) prefixWhereClause(col string) (clause string, args []any) {
	if a.prefix != "" {
		return fmt.Sprintf("substr(%s, 1, ?) = ?", col), []any{len(a.prefix), a.prefix}
	}
	return fmt.Sprintf("substr(%s, 1, ?) != ?", col), []any{len(shadowRWPrefix), shadowRWPrefix}
}

func (a *rwSQLiteAdapter) LoadCursor(ctx context.Context, scopeKey string) (nectere.ReviewCursor, bool, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return "", false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	var cur string
	err := a.store.db.QueryRowContext(ctx, `SELECT cursor FROM rw_review_cursors WHERE scope_key = ?`, a.scopedKey(scopeKey)).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return nectere.ReviewCursor(cur), true, nil
}

func (a *rwSQLiteAdapter) SaveCursor(ctx context.Context, scopeKey string, cursor nectere.ReviewCursor, updatedAt time.Time) error {
	return a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO rw_review_cursors(scope_key, cursor, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(scope_key) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at`,
			a.scopedKey(scopeKey), string(cursor), updatedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
}

func (a *rwSQLiteAdapter) MarkEventProcessed(ctx context.Context, sourceID string, cursor nectere.ReviewCursor, eventDigest string, processedAt time.Time) (bool, error) {
	eventKey := a.scopedKey(fmt.Sprintf("%s|%s", sourceID, string(cursor)))
	already := false
	err := a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		var prevDigest string
		err := conn.QueryRowContext(ctx, `SELECT event_digest FROM rw_processed_events WHERE event_key = ?`, eventKey).Scan(&prevDigest)
		if err == nil {
			if prevDigest != "" && eventDigest != "" && prevDigest != eventDigest {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
					fmt.Sprintf("duplicate source cursor %q digest mismatch", eventKey))
			}
			already = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO rw_processed_events(event_key, event_digest, processed_at) VALUES(?, ?, ?)`,
			eventKey, eventDigest, processedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
	return already, err
}

func (a *rwSQLiteAdapter) GetObligation(ctx context.Context, slotKey string) (reviewwatch.ReviewObligation, bool, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return reviewwatch.ReviewObligation{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	var raw string
	err := a.store.db.QueryRowContext(ctx, `SELECT payload_json FROM rw_review_obligations WHERE slot_key = ?`, a.scopedKey(slotKey)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return reviewwatch.ReviewObligation{}, false, nil
	}
	if err != nil {
		return reviewwatch.ReviewObligation{}, false, err
	}
	var ob reviewwatch.ReviewObligation
	if err := json.Unmarshal([]byte(raw), &ob); err != nil {
		return reviewwatch.ReviewObligation{}, false, err
	}
	return ob, true, nil
}

func (a *rwSQLiteAdapter) UpsertObligation(ctx context.Context, ob reviewwatch.ReviewObligation) error {
	raw, err := json.Marshal(ob)
	if err != nil {
		return err
	}
	return a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO rw_review_obligations(slot_key, swarm_id, state, payload_json, updated_at) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT(slot_key) DO UPDATE SET swarm_id = excluded.swarm_id, state = excluded.state, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
			a.scopedKey(ob.SlotKey), a.scopedKey(ob.Subject.SwarmID), string(ob.State), string(raw), ob.UpdatedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
}

func (a *rwSQLiteAdapter) ListObligations(ctx context.Context, swarmID string) ([]reviewwatch.ReviewObligation, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	clause, args := a.prefixWhereClause("slot_key")
	q := `SELECT payload_json FROM rw_review_obligations WHERE ` + clause
	if swarmID != "" {
		q += ` AND swarm_id = ?`
		args = append(args, a.scopedKey(swarmID))
	}
	q += ` ORDER BY slot_key ASC`
	rows, err := a.store.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reviewwatch.ReviewObligation
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var ob reviewwatch.ReviewObligation
		if err := json.Unmarshal([]byte(raw), &ob); err != nil {
			return nil, err
		}
		out = append(out, ob)
	}
	return out, rows.Err()
}

func (a *rwSQLiteAdapter) SaveRepairIntent(ctx context.Context, intent reviewwatch.RepairIntent) error {
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	effKey := a.scopedKey(intent.EffectKey)
	return a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		var prevDigest string
		err := conn.QueryRowContext(ctx, `SELECT canonical_digest FROM rw_repair_intents WHERE effect_key = ?`, effKey).Scan(&prevDigest)
		if err == nil && prevDigest != intent.CanonicalDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "repair intent canonical digest mismatch")
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO rw_repair_intents(effect_key, canonical_digest, swarm_id, slot_key, status, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(effect_key) DO UPDATE SET status = excluded.status, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
			effKey, intent.CanonicalDigest, a.scopedKey(intent.SwarmID), a.scopedKey(intent.SlotKey), string(intent.Status), string(raw), intent.UpdatedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
}

func (a *rwSQLiteAdapter) SaveRepairIntentAndObligation(ctx context.Context, intent reviewwatch.RepairIntent, ob reviewwatch.ReviewObligation) error {
	rawIntent, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	rawOb, err := json.Marshal(ob)
	if err != nil {
		return err
	}
	effKey := a.scopedKey(intent.EffectKey)
	return a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		var prevDigest string
		err := conn.QueryRowContext(ctx, `SELECT canonical_digest FROM rw_repair_intents WHERE effect_key = ?`, effKey).Scan(&prevDigest)
		if err == nil && prevDigest != intent.CanonicalDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "repair intent canonical digest mismatch")
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO rw_repair_intents(effect_key, canonical_digest, swarm_id, slot_key, status, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(effect_key) DO UPDATE SET status = excluded.status, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
			effKey, intent.CanonicalDigest, a.scopedKey(intent.SwarmID), a.scopedKey(intent.SlotKey), string(intent.Status), string(rawIntent), intent.UpdatedAt.UTC().Format(sqliteTimeFormat)); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO rw_review_obligations(slot_key, swarm_id, state, payload_json, updated_at) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT(slot_key) DO UPDATE SET swarm_id = excluded.swarm_id, state = excluded.state, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
			a.scopedKey(ob.SlotKey), a.scopedKey(ob.Subject.SwarmID), string(ob.State), string(rawOb), ob.UpdatedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
}

func (a *rwSQLiteAdapter) GetRepairIntent(ctx context.Context, effectKey string) (reviewwatch.RepairIntent, bool, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return reviewwatch.RepairIntent{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	var raw string
	err := a.store.db.QueryRowContext(ctx, `SELECT payload_json FROM rw_repair_intents WHERE effect_key = ?`, a.scopedKey(effectKey)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return reviewwatch.RepairIntent{}, false, nil
	}
	if err != nil {
		return reviewwatch.RepairIntent{}, false, err
	}
	var intent reviewwatch.RepairIntent
	if err := json.Unmarshal([]byte(raw), &intent); err != nil {
		return reviewwatch.RepairIntent{}, false, err
	}
	return intent, true, nil
}

func (a *rwSQLiteAdapter) FindPendingRepairIntent(ctx context.Context, swarmID, taskName, slotID string, epoch uint64) (reviewwatch.RepairIntent, bool, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return reviewwatch.RepairIntent{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	clause, args := a.prefixWhereClause("effect_key")
	args = append(args, a.scopedKey(swarmID), string(reviewwatch.IntentPrepared), string(reviewwatch.IntentSentUnknown))
	rows, err := a.store.db.QueryContext(ctx,
		`SELECT payload_json FROM rw_repair_intents WHERE `+clause+` AND swarm_id = ? AND status IN (?, ?) ORDER BY updated_at ASC, effect_key ASC`,
		args...)
	if err != nil {
		return reviewwatch.RepairIntent{}, false, err
	}
	defer rows.Close()
	var matches []reviewwatch.RepairIntent
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return reviewwatch.RepairIntent{}, false, err
		}
		var in reviewwatch.RepairIntent
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			return reviewwatch.RepairIntent{}, false, err
		}
		if in.Request.Subject.TaskName == taskName && in.Request.Slot.SlotID == slotID && in.Request.ExpectedEpoch == epoch {
			matches = append(matches, in)
		}
	}
	if err := rows.Err(); err != nil {
		return reviewwatch.RepairIntent{}, false, err
	}
	if len(matches) == 0 {
		return reviewwatch.RepairIntent{}, false, nil
	}
	slices.SortFunc(matches, func(a, b reviewwatch.RepairIntent) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.EffectKey, b.EffectKey)
	})
	return matches[0], true, nil
}

func (a *rwSQLiteAdapter) ListRepairIntents(ctx context.Context, swarmID string) ([]reviewwatch.RepairIntent, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	clause, args := a.prefixWhereClause("effect_key")
	q := `SELECT payload_json FROM rw_repair_intents WHERE ` + clause
	if swarmID != "" {
		q += ` AND swarm_id = ?`
		args = append(args, a.scopedKey(swarmID))
	}
	q += ` ORDER BY effect_key ASC`
	rows, err := a.store.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reviewwatch.RepairIntent
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var in reviewwatch.RepairIntent
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (a *rwSQLiteAdapter) AppendDecisionLog(ctx context.Context, rec reviewwatch.DecisionRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	swarmID, _, _ := strings.Cut(rec.SlotKey, "|")
	return a.store.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO rw_decision_logs(slot_key, swarm_id, payload_json, evaluated_at) VALUES(?, ?, ?, ?)`,
			a.scopedKey(rec.SlotKey), a.scopedKey(swarmID), string(raw), rec.EvaluatedAt.UTC().Format(sqliteTimeFormat))
		return err
	})
}

func (a *rwSQLiteAdapter) ListDecisionLogs(ctx context.Context, swarmID string) ([]reviewwatch.DecisionRecord, error) {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	if a.store.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store closed")
	}
	clause, args := a.prefixWhereClause("slot_key")
	q := `SELECT payload_json FROM rw_decision_logs WHERE ` + clause
	if swarmID != "" {
		q += ` AND swarm_id = ?`
		args = append(args, a.scopedKey(swarmID))
	}
	q += ` ORDER BY id ASC`
	rows, err := a.store.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reviewwatch.DecisionRecord
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rec reviewwatch.DecisionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (a *rwSQLiteAdapter) Close() error {
	// Lifecycle is owned by the parent *Store.
	return nil
}

// rwBufferedStore stages reviewwatch mutations in memory until Commit is called,
// preventing paused or rate-limited ticks from consuming ProbeCount/SentProbeIDs
// or advancing obligation state in durable SQLite storage.
type rwBufferedStore struct {
	base            reviewwatch.Store
	obligationsJSON map[string][]byte
	obligationOrder []string
	decisions       []reviewwatch.DecisionRecord
}

var _ reviewwatch.Store = (*rwBufferedStore)(nil)

func newRWBufferedStore(base reviewwatch.Store) *rwBufferedStore {
	return &rwBufferedStore{
		base:            base,
		obligationsJSON: make(map[string][]byte),
	}
}

func (b *rwBufferedStore) Reset() {
	clear(b.obligationsJSON)
	b.obligationOrder = b.obligationOrder[:0]
	b.decisions = b.decisions[:0]
}

func (b *rwBufferedStore) Commit(ctx context.Context) error {
	for _, slotKey := range b.obligationOrder {
		raw, ok := b.obligationsJSON[slotKey]
		if !ok {
			continue
		}
		var ob reviewwatch.ReviewObligation
		if err := json.Unmarshal(raw, &ob); err != nil {
			return err
		}
		if err := b.base.UpsertObligation(ctx, ob); err != nil {
			return err
		}
	}
	for _, dec := range b.decisions {
		if err := b.base.AppendDecisionLog(ctx, dec); err != nil {
			return err
		}
	}
	b.Reset()
	return nil
}

func (b *rwBufferedStore) LoadCursor(ctx context.Context, scopeKey string) (nectere.ReviewCursor, bool, error) {
	return b.base.LoadCursor(ctx, scopeKey)
}

func (b *rwBufferedStore) SaveCursor(_ context.Context, _ string, _ nectere.ReviewCursor, _ time.Time) error {
	return nil
}

func (b *rwBufferedStore) MarkEventProcessed(_ context.Context, _ string, _ nectere.ReviewCursor, _ string, _ time.Time) (bool, error) {
	return false, nil
}

func (b *rwBufferedStore) GetObligation(ctx context.Context, slotKey string) (reviewwatch.ReviewObligation, bool, error) {
	if raw, ok := b.obligationsJSON[slotKey]; ok {
		var ob reviewwatch.ReviewObligation
		if err := json.Unmarshal(raw, &ob); err != nil {
			return reviewwatch.ReviewObligation{}, false, err
		}
		return ob, true, nil
	}
	return b.base.GetObligation(ctx, slotKey)
}

func (b *rwBufferedStore) UpsertObligation(_ context.Context, ob reviewwatch.ReviewObligation) error {
	raw, err := json.Marshal(ob)
	if err != nil {
		return err
	}
	if _, exists := b.obligationsJSON[ob.SlotKey]; !exists {
		b.obligationOrder = append(b.obligationOrder, ob.SlotKey)
	}
	b.obligationsJSON[ob.SlotKey] = raw
	return nil
}

func (b *rwBufferedStore) ListObligations(ctx context.Context, swarmID string) ([]reviewwatch.ReviewObligation, error) {
	baseObs, err := b.base.ListObligations(ctx, swarmID)
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]reviewwatch.ReviewObligation, len(baseObs)+len(b.obligationsJSON))
	for _, ob := range baseObs {
		byKey[ob.SlotKey] = ob
	}
	for _, raw := range b.obligationsJSON {
		var ob reviewwatch.ReviewObligation
		if err := json.Unmarshal(raw, &ob); err != nil {
			return nil, err
		}
		if swarmID != "" && ob.Subject.SwarmID != swarmID {
			continue
		}
		byKey[ob.SlotKey] = ob
	}
	out := make([]reviewwatch.ReviewObligation, 0, len(byKey))
	for _, ob := range byKey {
		out = append(out, ob)
	}
	slices.SortFunc(out, func(x, y reviewwatch.ReviewObligation) int {
		return strings.Compare(x.SlotKey, y.SlotKey)
	})
	return out, nil
}

func (b *rwBufferedStore) SaveRepairIntent(_ context.Context, _ reviewwatch.RepairIntent) error {
	return nil
}

func (b *rwBufferedStore) SaveRepairIntentAndObligation(_ context.Context, _ reviewwatch.RepairIntent, ob reviewwatch.ReviewObligation) error {
	return b.UpsertObligation(context.Background(), ob)
}

func (b *rwBufferedStore) GetRepairIntent(ctx context.Context, effectKey string) (reviewwatch.RepairIntent, bool, error) {
	return b.base.GetRepairIntent(ctx, effectKey)
}

func (b *rwBufferedStore) FindPendingRepairIntent(ctx context.Context, swarmID, taskName, slotID string, epoch uint64) (reviewwatch.RepairIntent, bool, error) {
	return b.base.FindPendingRepairIntent(ctx, swarmID, taskName, slotID, epoch)
}

func (b *rwBufferedStore) ListRepairIntents(ctx context.Context, swarmID string) ([]reviewwatch.RepairIntent, error) {
	return b.base.ListRepairIntents(ctx, swarmID)
}

func (b *rwBufferedStore) AppendDecisionLog(_ context.Context, rec reviewwatch.DecisionRecord) error {
	b.decisions = append(b.decisions, rec)
	return nil
}

func (b *rwBufferedStore) ListDecisionLogs(ctx context.Context, swarmID string) ([]reviewwatch.DecisionRecord, error) {
	return b.base.ListDecisionLogs(ctx, swarmID)
}

func (b *rwBufferedStore) Close() error {
	return nil
}

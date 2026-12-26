package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// RuntimeStateTx reads and updates durable runtime_state keys inside an active
// SQLite write transaction alongside a journal append or state transition.
type RuntimeStateTx struct {
	ctx  context.Context
	conn *sql.Conn
	now  time.Time
}

// Get reads a runtime_state value inside the active write transaction.
func (t *RuntimeStateTx) Get(key string) (string, bool, error) {
	var val string
	err := t.conn.QueryRowContext(t.ctx, `SELECT value FROM runtime_state WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, mapSQLiteError(err, "get runtime_state in tx")
	}
	return val, true, nil
}

// Set upserts a runtime_state key inside the active write transaction.
func (t *RuntimeStateTx) Set(key, value string) error {
	_, err := t.conn.ExecContext(t.ctx, `
		INSERT INTO runtime_state(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, formatStoreUTC(t.now),
	)
	return mapSQLiteError(err, "set runtime_state in tx")
}

// Delete removes a runtime_state key inside the active write transaction.
func (t *RuntimeStateTx) Delete(key string) error {
	_, err := t.conn.ExecContext(t.ctx, `DELETE FROM runtime_state WHERE key = ?`, key)
	return mapSQLiteError(err, "delete runtime_state in tx")
}

// CountCampaignFactsInSeqRange counts durable journal fact records belonging to
// namespace and campaignID (matching Correlation == campaignID and an allowlisted
// topic) with sequence in (afterSeq, throughSeq] inside the active write tx.
func (t *RuntimeStateTx) CountCampaignFactsInSeqRange(namespace, campaignID string, afterSeq, throughSeq uint64, topics []string) (uint64, error) {
	if throughSeq <= afterSeq || len(topics) == 0 {
		return 0, nil
	}
	allowed := make(map[string]struct{}, len(topics))
	for _, topic := range topics {
		allowed[topic] = struct{}{}
	}
	rows, err := t.conn.QueryContext(t.ctx, `
		SELECT topic, envelope_json FROM journal
		WHERE seq > ? AND seq <= ? AND kind = ? AND namespace = ?
		ORDER BY seq ASC`,
		afterSeq, throughSeq, string(contract.JournalFact), namespace,
	)
	if err != nil {
		return 0, mapSQLiteError(err, "count campaign facts in seq range")
	}
	defer rows.Close()

	var count uint64
	for rows.Next() {
		var topic, envJSON string
		if err := rows.Scan(&topic, &envJSON); err != nil {
			return 0, mapSQLiteError(err, "scan campaign fact row in tx")
		}
		if _, ok := allowed[topic]; !ok {
			continue
		}
		ev, derr := contract.DecodeEvent([]byte(envJSON))
		if derr != nil || ev.Correlation != campaignID {
			continue
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, mapSQLiteError(err, "iterate campaign facts in tx")
	}
	return count, nil
}

// AppendEventWithRuntimeTx appends ev atomically with an optional runtime_state
// callback. If onCommit returns an error, both the journal insert and all
// runtime_state mutations roll back together.
func (s *SQLiteStore) AppendEventWithRuntimeTx(
	ctx context.Context,
	ev contract.Event,
	principal string,
	policyDigest contract.Digest,
	lineage contract.EventLineage,
	internal bool,
	recordedAt time.Time,
	onCommit func(rt *RuntimeStateTx, rec contract.JournalRecord, dup bool) error,
) (contract.JournalRecord, bool, error) {
	prep, err := s.prepareEventForAppend(ev, lineage, recordedAt)
	if err != nil {
		return contract.JournalRecord{}, false, err
	}

	var rec contract.JournalRecord
	var dup bool
	var conflictErr error

	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var txErr error
		rec, dup, conflictErr, txErr = s.appendEventTx(ctx, conn, ev, prep, principal, policyDigest, lineage, internal)
		if txErr != nil {
			return txErr
		}
		if conflictErr != nil {
			return nil
		}
		if onCommit != nil {
			rt := &RuntimeStateTx{ctx: ctx, conn: conn, now: prep.recordedAt}
			if herr := onCommit(rt, rec, dup); herr != nil {
				return herr
			}
		}
		return nil
	})
	if err != nil {
		return contract.JournalRecord{}, false, err
	}
	if conflictErr != nil {
		return contract.JournalRecord{}, false, conflictErr
	}
	if !dup {
		if err := s.fireFault(ctx, contract.FaultAfterAppend); err != nil {
			return rec, false, err
		}
	}
	return rec, dup, nil
}

// UpdateRuntimeStateTx executes a read-modify-write callback against
// runtime_state inside a single BEGIN IMMEDIATE transaction.
func (s *SQLiteStore) UpdateRuntimeStateTx(ctx context.Context, now time.Time, fn func(rt *RuntimeStateTx) error) error {
	if fn == nil {
		return nil
	}
	if now.IsZero() {
		now = s.clock.Now().UTC()
	} else {
		now = now.UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		return fn(&RuntimeStateTx{ctx: ctx, conn: conn, now: now})
	})
}

// DeleteRuntimeState removes one durable authority metadata key.
func (s *SQLiteStore) DeleteRuntimeState(ctx context.Context, key string) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `DELETE FROM runtime_state WHERE key = ?`, key)
		return mapSQLiteError(err, "delete runtime_state")
	})
}

// ListRuntimeStateByPrefix returns up to limit runtime_state entries whose
// key begins with prefix, ordered lexicographically by key.
func (s *SQLiteStore) ListRuntimeStateByPrefix(ctx context.Context, prefix string, limit int) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 200
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix) + "%"
	rows, err := s.db.QueryContext(ctx, `
		SELECT key, value FROM runtime_state
		WHERE key LIKE ? ESCAPE '\'
		ORDER BY key ASC
		LIMIT ?`, escaped, limit)
	if err != nil {
		return nil, mapSQLiteError(err, "list runtime_state by prefix")
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, mapSQLiteError(err, "scan runtime_state row")
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err, "iterate runtime_state rows")
	}
	return out, nil
}

// GetJournalByEventKey fetches one durable journal record by its EventKey.
func (s *SQLiteStore) GetJournalByEventKey(ctx context.Context, eventKey contract.Key) (contract.JournalRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.JournalRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT seq, kind, event_key, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal
		FROM journal WHERE event_key = ?`, string(eventKey))
	rec, err := scanJournalRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.JournalRecord{}, false, nil
	}
	if err != nil {
		return contract.JournalRecord{}, false, mapSQLiteError(err, "get journal by event_key")
	}
	return rec, true, nil
}

func scanDeliveryRow(r rowScanner) (contract.DeliveryRecord, error) {
	var rec contract.DeliveryRecord
	var statusStr, dueStr, reasonStr, createdStr, updatedStr string
	if err := r.Scan(
		&rec.DeliveryKey, &rec.Namespace, &rec.EventKey, &rec.EventSeq,
		&rec.SubscriptionID, &rec.Version, &statusStr, &rec.Attempts,
		&dueStr, &reasonStr, &createdStr, &updatedStr,
	); err != nil {
		return contract.DeliveryRecord{}, err
	}
	rec.Status = contract.DeliveryStatus(statusStr)
	rec.LastReason = contract.ReasonCode(reasonStr)
	if t, err := contract.ParseUTC(dueStr); err == nil {
		rec.DueAt = t
	}
	if t, err := contract.ParseUTC(createdStr); err == nil {
		rec.CreatedAt = t
	}
	if t, err := contract.ParseUTC(updatedStr); err == nil {
		rec.UpdatedAt = t
	}
	return rec, nil
}

// GetDelivery fetches a single durable delivery record by DeliveryKey.
func (s *SQLiteStore) GetDelivery(ctx context.Context, deliveryKey contract.Key) (contract.DeliveryRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.DeliveryRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT delivery_key, namespace, event_key, event_seq, subscription_id, version, status, attempts, due_at, last_reason, created_at, updated_at
		FROM deliveries WHERE delivery_key = ?`, string(deliveryKey))
	rec, err := scanDeliveryRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.DeliveryRecord{}, false, nil
	}
	if err != nil {
		return contract.DeliveryRecord{}, false, mapSQLiteError(err, "get delivery")
	}
	return rec, true, nil
}

// ListDeliveriesByEventKey lists durable delivery records for a journaled EventKey.
func (s *SQLiteStore) ListDeliveriesByEventKey(ctx context.Context, eventKey contract.Key) ([]contract.DeliveryRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT delivery_key, namespace, event_key, event_seq, subscription_id, version, status, attempts, due_at, last_reason, created_at, updated_at
		FROM deliveries WHERE event_key = ? ORDER BY delivery_key ASC`, string(eventKey))
	if err != nil {
		return nil, mapSQLiteError(err, "list deliveries by event_key")
	}
	defer rows.Close()

	var out []contract.DeliveryRecord
	for rows.Next() {
		rec, err := scanDeliveryRow(rows)
		if err != nil {
			return nil, mapSQLiteError(err, "scan delivery row")
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err, "iterate deliveries by event_key")
	}
	return out, nil
}

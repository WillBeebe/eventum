package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

// BlockedRecordError identifies the exact journal sequence and event_key where
// scanning or range validation stopped on a malformed or corrupt record.
type BlockedRecordError struct {
	Seq      uint64
	EventKey contract.Key
	Topic    string
	Err      error
}

func (e *BlockedRecordError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("blocked at journal seq %d (event_key=%s topic=%s): %v", e.Seq, e.EventKey, e.Topic, e.Err)
}

func (e *BlockedRecordError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CountCampaignFactsInSeqRange counts durable journal fact records belonging to
// namespace and campaignID (matching Correlation == campaignID and an allowlisted
// topic) with sequence in (afterSeq, throughSeq] inside the active write tx.
func (t *RuntimeStateTx) CountCampaignFactsInSeqRange(namespace, campaignID string, afterSeq, throughSeq uint64, topics []string) (uint64, error) {
	return t.CountCorrelationFactsInSeqRange(namespace, campaignID, afterSeq, throughSeq, topics, nil)
}

// CountCorrelationFactsInSeqRange counts durable journal fact records belonging
// to (namespace, correlation) with sequence in (afterSeq, throughSeq] using the
// additive journal index. If any matching record fails envelope decoding,
// content-digest verification, or validateFn, it fails closed with *BlockedRecordError.
func (t *RuntimeStateTx) CountCorrelationFactsInSeqRange(
	namespace, correlation string,
	afterSeq, throughSeq uint64,
	topics []string,
	validateFn func(contract.JournalRecord) error,
) (uint64, error) {
	if throughSeq <= afterSeq || len(topics) == 0 || afterSeq >= uint64(math.MaxInt64) {
		return 0, nil
	}
	throughInt := int64(math.MaxInt64)
	if throughSeq <= uint64(math.MaxInt64) {
		throughInt = int64(throughSeq)
	}
	allowed := make(map[string]struct{}, len(topics))
	for _, topic := range topics {
		allowed[topic] = struct{}{}
	}
	rows, err := t.conn.QueryContext(t.ctx, `
		SELECT seq, kind, event_key, topic, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal
		FROM journal
		WHERE namespace = ? AND correlation = ? AND seq > ? AND seq <= ? AND kind = ?
		ORDER BY seq ASC`,
		namespace, correlation, int64(afterSeq), throughInt, string(contract.JournalFact),
	)
	if err != nil {
		return 0, mapSQLiteError(err, "count correlation facts in seq range")
	}
	defer rows.Close()

	var count uint64
	for rows.Next() {
		rawRow, scanErr := scanRawJournalScanRow(rows)
		if scanErr != nil {
			return 0, mapSQLiteError(scanErr, "scan correlation fact row in tx")
		}
		if _, ok := allowed[rawRow.Topic]; !ok {
			continue
		}
		if rawRow.DecodeErr != nil {
			return 0, &BlockedRecordError{Seq: rawRow.Seq, EventKey: rawRow.EventKey, Topic: rawRow.Topic, Err: rawRow.DecodeErr}
		}
		rec := *rawRow.Record
		if dig, derr := contract.EventContentDigest(rec.Event); derr != nil || dig != rec.ContentDigest {
			if derr == nil {
				derr = contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal content_digest mismatch")
			}
			return 0, &BlockedRecordError{Seq: rawRow.Seq, EventKey: rawRow.EventKey, Topic: rawRow.Topic, Err: derr}
		}
		if rec.Event.Correlation != correlation {
			return 0, &BlockedRecordError{
				Seq:      rawRow.Seq,
				EventKey: rawRow.EventKey,
				Topic:    rawRow.Topic,
				Err:      contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal envelope correlation mismatch"),
			}
		}
		if validateFn != nil {
			if verr := validateFn(rec); verr != nil {
				return 0, &BlockedRecordError{Seq: rawRow.Seq, EventKey: rawRow.EventKey, Topic: rawRow.Topic, Err: verr}
			}
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, mapSQLiteError(err, "iterate correlation facts in tx")
	}
	return count, nil
}

// CountCorrelationFactRowsInSeqRange counts durable indexed journal fact rows
// matching (namespace, correlation, topic IN topics) in (afterSeq, throughSeq].
func (t *RuntimeStateTx) CountCorrelationFactRowsInSeqRange(
	namespace, correlation string,
	afterSeq, throughSeq uint64,
	topics []string,
) (uint64, error) {
	return countCorrelationFactRowsQuery(t.ctx, t.conn, namespace, correlation, afterSeq, throughSeq, topics)
}

// CountCorrelationFactRowsInSeqRange counts durable indexed journal fact rows
// matching (namespace, correlation, topic IN topics) in (afterSeq, throughSeq]
// on a read-only or general store handle.
func (s *SQLiteStore) CountCorrelationFactRowsInSeqRange(
	ctx context.Context,
	namespace, correlation string,
	afterSeq, throughSeq uint64,
	topics []string,
) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	return countCorrelationFactRowsQuery(ctx, s.db, namespace, correlation, afterSeq, throughSeq, topics)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func countCorrelationFactRowsQuery(
	ctx context.Context,
	q rowQuerier,
	namespace, correlation string,
	afterSeq, throughSeq uint64,
	topics []string,
) (uint64, error) {
	if throughSeq <= afterSeq || len(topics) == 0 || afterSeq >= uint64(math.MaxInt64) {
		return 0, nil
	}
	throughInt := int64(math.MaxInt64)
	if throughSeq <= uint64(math.MaxInt64) {
		throughInt = int64(throughSeq)
	}
	var query strings.Builder
	args := make([]any, 0, 5+len(topics))
	query.WriteString(`
		SELECT COUNT(*)
		FROM journal
		WHERE namespace = ? AND correlation = ? AND seq > ? AND seq <= ? AND kind = ? AND topic IN (`)
	args = append(args, namespace, correlation, int64(afterSeq), throughInt, string(contract.JournalFact))
	for i, tp := range topics {
		if i > 0 {
			query.WriteByte(',')
		}
		query.WriteByte('?')
		args = append(args, tp)
	}
	query.WriteByte(')')

	var count int64
	if err := q.QueryRowContext(ctx, query.String(), args...).Scan(&count); err != nil {
		return 0, mapSQLiteError(err, "count correlation fact rows in seq range")
	}
	if count < 0 {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "negative journal correlation row count")
	}
	return uint64(count), nil
}

// JournalScanOptions configures an indexed, bounded range scan over journal rows
// belonging to one (namespace, correlation) stream.
type JournalScanOptions struct {
	Namespace         string
	Correlation       string
	Topics            []string
	AfterSeq          uint64
	ThroughSeq        uint64
	MaxScannedRecords int
}

// JournalScanRow represents one scanned journal row, preserving exact seq/key/topic
// metadata even when envelope JSON decoding fails so callers never advance past a
// malformed required record.
type JournalScanRow struct {
	Seq           uint64
	Kind          contract.JournalEntryKind
	EventKey      contract.Key
	Topic         string
	ContentDigest contract.Digest
	EnvelopeBytes int
	Record        *contract.JournalRecord
	DecodeErr     error
}

// JournalScanResult returns one bounded page from ScanJournalByCorrelation.
type JournalScanResult struct {
	Rows           []JournalScanRow
	ScannedRecords int
	ReachedEnd     bool
}

// ScanJournalByCorrelation performs an indexed, bounded scan of journal entries
// for (opts.Namespace, opts.Correlation) strictly in (AfterSeq, ThroughSeq].
func (s *SQLiteStore) ScanJournalByCorrelation(ctx context.Context, opts JournalScanOptions) (JournalScanResult, error) {
	if err := contract.ValidateID(opts.Namespace); err != nil {
		return JournalScanResult{}, err
	}
	if err := contract.ValidateID(opts.Correlation); err != nil {
		return JournalScanResult{}, err
	}
	if opts.MaxScannedRecords <= 0 {
		return JournalScanResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "max_scanned_records must be positive")
	}
	if opts.ThroughSeq < opts.AfterSeq {
		return JournalScanResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "through_seq must be >= after_seq")
	}
	if opts.ThroughSeq == opts.AfterSeq || opts.AfterSeq >= uint64(math.MaxInt64) {
		return JournalScanResult{ReachedEnd: true}, nil
	}
	throughInt := int64(math.MaxInt64)
	if opts.ThroughSeq <= uint64(math.MaxInt64) {
		throughInt = int64(opts.ThroughSeq)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return JournalScanResult{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}

	var query strings.Builder
	args := make([]any, 0, 6+len(opts.Topics))
	query.WriteString(`
		SELECT seq, kind, event_key, topic, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal
		FROM journal
		WHERE namespace = ? AND correlation = ?`)
	args = append(args, opts.Namespace, opts.Correlation)

	if len(opts.Topics) == 1 {
		query.WriteString(` AND topic = ?`)
		args = append(args, opts.Topics[0])
	} else if len(opts.Topics) > 1 {
		query.WriteString(` AND topic IN (`)
		for i, tp := range opts.Topics {
			if i > 0 {
				query.WriteByte(',')
			}
			query.WriteByte('?')
			args = append(args, tp)
		}
		query.WriteByte(')')
	}
	query.WriteString(` AND seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?`)
	args = append(args, int64(opts.AfterSeq), throughInt, opts.MaxScannedRecords+1)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return JournalScanResult{}, mapSQLiteError(err, "scan journal by correlation")
	}
	defer rows.Close()

	var out JournalScanResult
	hasMore := false
	for rows.Next() {
		if len(out.Rows) >= opts.MaxScannedRecords {
			hasMore = true
			break
		}
		row, scanErr := scanRawJournalScanRow(rows)
		if scanErr != nil {
			return JournalScanResult{}, mapSQLiteError(scanErr, "scan journal correlation row")
		}
		out.Rows = append(out.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return JournalScanResult{}, mapSQLiteError(err, "iterate journal correlation rows")
	}
	out.ScannedRecords = len(out.Rows)
	out.ReachedEnd = !hasMore
	return out, nil
}

func scanRawJournalScanRow(r rowScanner) (JournalScanRow, error) {
	var row JournalScanRow
	var kindStr, envJSON, recAtStr, principalStr, polDigStr, linJSON string
	var intFlag int
	if err := r.Scan(
		&row.Seq, &kindStr, &row.EventKey, &row.Topic, &row.ContentDigest,
		&envJSON, &recAtStr, &principalStr, &polDigStr, &linJSON, &intFlag,
	); err != nil {
		return JournalScanRow{}, err
	}
	row.Kind = contract.JournalEntryKind(kindStr)
	row.EnvelopeBytes = len(envJSON)

	parsedEv, derr := contract.DecodeEvent([]byte(envJSON))
	if derr != nil {
		row.DecodeErr = derr
		return row, nil
	}
	if row.Topic != parsedEv.Type {
		row.DecodeErr = contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("journal indexed topic %q mismatches envelope type %q", row.Topic, parsedEv.Type))
		return row, nil
	}
	rec := contract.JournalRecord{
		Seq:           row.Seq,
		Kind:          row.Kind,
		EventKey:      row.EventKey,
		ContentDigest: row.ContentDigest,
		Event:         parsedEv,
		Principal:     principalStr,
		PolicyDigest:  contract.Digest(polDigStr),
		Internal:      intFlag != 0,
	}
	if t, terr := contract.ParseUTC(recAtStr); terr == nil {
		rec.RecordedAt = t
	}
	_ = json.Unmarshal([]byte(linJSON), &rec.Lineage)
	row.Record = &rec
	return row, nil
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

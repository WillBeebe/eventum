package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// DefinitionRow represents one persisted immutable registry/workflow/target definition.
type DefinitionRow struct {
	Kind             string
	Namespace        string
	DefID            string
	Version          uint64
	Digest           contract.Digest
	CompilerVersion  string
	PayloadJSON      []byte
	CapabilitiesJSON []byte
	ActiveFromSeq    uint64
	RetiredAtSeq     uint64
	Disabled         bool
	CreatedAt        time.Time
}

// SaveDefinition persists an immutable definition pin. Re-saving the exact same
// (kind, namespace, def_id, version, digest) is idempotent; attempting to
// overwrite an existing version with a different digest fails with conflict.
func (s *SQLiteStore) SaveDefinition(ctx context.Context, row DefinitionRow) error {
	if row.CreatedAt.IsZero() {
		row.CreatedAt = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var existingDig string
		err := conn.QueryRowContext(ctx, `
			SELECT digest FROM definitions WHERE kind = ? AND namespace = ? AND def_id = ? AND version = ?`,
			row.Kind, row.Namespace, row.DefID, row.Version,
		).Scan(&existingDig)
		if err == nil {
			if existingDig == string(row.Digest) {
				return nil
			}
			return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
				fmt.Sprintf("immutable definition %s/%s@%d digest changed: existing=%s new=%s", row.Kind, row.DefID, row.Version, existingDig, row.Digest))
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return mapSQLiteError(err, "lookup definition")
		}
		dis := 0
		if row.Disabled {
			dis = 1
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO definitions(kind, namespace, def_id, version, digest, compiler_version, payload_json, capabilities_json, active_from_seq, retired_at_seq, disabled, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.Kind, row.Namespace, row.DefID, row.Version, string(row.Digest), row.CompilerVersion,
			string(row.PayloadJSON), string(row.CapabilitiesJSON), row.ActiveFromSeq, row.RetiredAtSeq, dis,
			formatStoreUTC(row.CreatedAt),
		)
		return mapSQLiteError(err, "insert definition")
	})
}

// GetDefinition retrieves a pinned definition by (kind, namespace, defID, version).
func (s *SQLiteStore) GetDefinition(ctx context.Context, kind, namespace, defID string, version uint64) (DefinitionRow, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DefinitionRow{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var out DefinitionRow
	var payload, caps, createdStr string
	var dis int
	err := s.db.QueryRowContext(ctx, `
		SELECT kind, namespace, def_id, version, digest, compiler_version, payload_json, capabilities_json, active_from_seq, retired_at_seq, disabled, created_at
		FROM definitions WHERE kind = ? AND namespace = ? AND def_id = ? AND version = ?`,
		kind, namespace, defID, version,
	).Scan(&out.Kind, &out.Namespace, &out.DefID, &out.Version, &out.Digest, &out.CompilerVersion,
		&payload, &caps, &out.ActiveFromSeq, &out.RetiredAtSeq, &dis, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return DefinitionRow{}, false, nil
	}
	if err != nil {
		return DefinitionRow{}, false, mapSQLiteError(err, "get definition")
	}
	out.PayloadJSON = []byte(payload)
	out.CapabilitiesJSON = []byte(caps)
	out.Disabled = dis != 0
	if t, err := contract.ParseUTC(createdStr); err == nil {
		out.CreatedAt = t
	}
	return out, true, nil
}

// UpsertSubscription activates or updates an immutable subscription version and
// initializes its durable cursor if not yet present, enforcing non-overlapping
// active sequence ranges per (namespace, subscription_id) and rejecting
// mutation of immutable pin fields or inverted ranges (C03).
func (s *SQLiteStore) UpsertSubscription(ctx context.Context, spec contract.SubscriptionSpec, initialCursorSeq uint64, now time.Time) error {
	if spec.RetiredAtSeq > 0 && spec.RetiredAtSeq < spec.ActiveFromSeq {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("subscription %s@%d inverted range: retired_at_seq %d < active_from_seq %d",
				spec.SubscriptionID, spec.Version, spec.RetiredAtSeq, spec.ActiveFromSeq))
	}
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	matchJSON := "{}"
	if len(spec.Match) > 0 {
		b, err := contract.CanonicalizeValue(spec.Match)
		if err != nil {
			return err
		}
		matchJSON = string(b)
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		// Enforce immutability of pinned fields on an existing subscription version.
		var exDef, exSrc, exTopic, exMatch string
		var exActiveFrom uint64
		qErr := conn.QueryRowContext(ctx, `
			SELECT definition_id, source, topic, match_json, active_from_seq
			FROM subscriptions WHERE namespace = ? AND subscription_id = ? AND version = ?`,
			spec.Namespace, spec.SubscriptionID, spec.Version,
		).Scan(&exDef, &exSrc, &exTopic, &exMatch, &exActiveFrom)
		if qErr == nil {
			if exDef != spec.DefinitionID || exSrc != spec.Source || exTopic != spec.Topic || exMatch != matchJSON || exActiveFrom != spec.ActiveFromSeq {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("immutable subscription %s@%d fields changed", spec.SubscriptionID, spec.Version))
			}
		} else if !errors.Is(qErr, sql.ErrNoRows) {
			return mapSQLiteError(qErr, "lookup existing subscription")
		}

		rows, err := conn.QueryContext(ctx, `
			SELECT version, active_from_seq, retired_at_seq FROM subscriptions
			WHERE namespace = ? AND subscription_id = ? AND version != ?`,
			spec.Namespace, spec.SubscriptionID, spec.Version)
		if err != nil {
			return mapSQLiteError(err, "check subscription overlap")
		}
		type rng struct{ ver, start, end uint64 }
		var others []rng
		for rows.Next() {
			var r rng
			if err := rows.Scan(&r.ver, &r.start, &r.end); err != nil {
				rows.Close()
				return mapSQLiteError(err, "scan subscription range")
			}
			others = append(others, r)
		}
		rows.Close()
		for _, o := range others {
			if rangesOverlap(spec.ActiveFromSeq, spec.RetiredAtSeq, o.start, o.end) {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("subscription %s@%d range [%d,%d) overlaps v%d [%d,%d)",
						spec.SubscriptionID, spec.Version, spec.ActiveFromSeq, spec.RetiredAtSeq, o.ver, o.start, o.end))
			}
		}

		dis := 0
		if spec.Disabled {
			dis = 1
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO subscriptions(namespace, subscription_id, version, definition_id, source, topic, match_json, active_from_seq, retired_at_seq, disabled)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(namespace, subscription_id, version) DO UPDATE SET
				retired_at_seq=excluded.retired_at_seq, disabled=excluded.disabled`,
			spec.Namespace, spec.SubscriptionID, spec.Version, spec.DefinitionID,
			spec.Source, spec.Topic, matchJSON, spec.ActiveFromSeq, spec.RetiredAtSeq, dis,
		); err != nil {
			return mapSQLiteError(err, "upsert subscription")
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO cursors(namespace, subscription_id, version, next_seq, updated_at)
			VALUES(?, ?, ?, ?, ?)`,
			spec.Namespace, spec.SubscriptionID, spec.Version, initialCursorSeq, formatStoreUTC(now),
		); err != nil {
			return mapSQLiteError(err, "init cursor")
		}
		return nil
	})
}

func rangesOverlap(aStart, aEnd, bStart, bEnd uint64) bool {
	aBeforeB := aEnd != 0 && aEnd <= bStart
	bBeforeA := bEnd != 0 && bEnd <= aStart
	return !aBeforeB && !bBeforeA
}

// ListSubscriptions lists all registered subscriptions (filtered by namespace when non-empty).
func (s *SQLiteStore) ListSubscriptions(ctx context.Context, namespace string) ([]contract.SubscriptionSpec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var rows *sql.Rows
	var err error
	if namespace != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT namespace, subscription_id, version, definition_id, source, topic, match_json, active_from_seq, retired_at_seq, disabled
			FROM subscriptions WHERE namespace = ? ORDER BY subscription_id ASC, version ASC`, namespace)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT namespace, subscription_id, version, definition_id, source, topic, match_json, active_from_seq, retired_at_seq, disabled
			FROM subscriptions ORDER BY namespace ASC, subscription_id ASC, version ASC`)
	}
	if err != nil {
		return nil, mapSQLiteError(err, "list subscriptions")
	}
	defer rows.Close()

	var out []contract.SubscriptionSpec
	for rows.Next() {
		var sp contract.SubscriptionSpec
		var matchJSON string
		var dis int
		if err := rows.Scan(&sp.Namespace, &sp.SubscriptionID, &sp.Version, &sp.DefinitionID, &sp.Source, &sp.Topic, &matchJSON, &sp.ActiveFromSeq, &sp.RetiredAtSeq, &dis); err != nil {
			return nil, mapSQLiteError(err, "scan subscription")
		}
		sp.Disabled = dis != 0
		if matchJSON != "" && matchJSON != "{}" {
			m, err := decodeExactIntMap(matchJSON)
			if err != nil {
				return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode subscription match_json", err)
			}
			sp.Match = m
		}
		out = append(out, sp)
	}
	return out, mapSQLiteError(rows.Err(), "iterate subscriptions")
}

// GetCursor returns the current next_seq cursor for a subscription version.
func (s *SQLiteStore) GetCursor(ctx context.Context, namespace, subID string, version uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var nextSeq uint64
	err := s.db.QueryRowContext(ctx, `
		SELECT next_seq FROM cursors WHERE namespace = ? AND subscription_id = ? AND version = ?`,
		namespace, subID, version,
	).Scan(&nextSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("cursor missing for %s/%s@%d", namespace, subID, version))
	}
	return nextSeq, mapSQLiteError(err, "get cursor")
}

// CommitFanOut atomically inserts matching deliveries (idempotent on
// delivery_key) and advances the subscription cursor in ONE BEGIN IMMEDIATE
// transaction, firing FaultBeforeCursorCommit and FaultAfterCursorCommit (C02).
func (s *SQLiteStore) CommitFanOut(ctx context.Context, namespace, subID string, version uint64, expectedCursorSeq, newNextSeq uint64, deliveries []contract.DeliveryRecord, now time.Time) error {
	if newNextSeq < expectedCursorSeq {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("cursor %s/%s@%d cannot regress from %d to %d", namespace, subID, version, expectedCursorSeq, newNextSeq))
	}
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		for _, d := range deliveries {
			due := d.DueAt
			if due.IsZero() {
				due = now
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT OR IGNORE INTO deliveries(delivery_key, namespace, event_key, event_seq, subscription_id, version, status, attempts, due_at, last_reason, created_at, updated_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				string(d.DeliveryKey), d.Namespace, string(d.EventKey), d.EventSeq, d.SubscriptionID, d.Version,
				string(contract.DeliveryPending), d.Attempts, formatStoreUTC(due), string(d.LastReason),
				formatStoreUTC(now), formatStoreUTC(now),
			); err != nil {
				return mapSQLiteError(err, "insert delivery")
			}
		}
		res, err := conn.ExecContext(ctx, `
			UPDATE cursors SET next_seq = ?, updated_at = ?
			WHERE namespace = ? AND subscription_id = ? AND version = ? AND next_seq = ?`,
			newNextSeq, formatStoreUTC(now), namespace, subID, version, expectedCursorSeq,
		)
		if err != nil {
			return mapSQLiteError(err, "advance cursor")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
				fmt.Sprintf("cursor %s/%s@%d expected seq %d mismatch", namespace, subID, version, expectedCursorSeq))
		}
		return s.fireFaultLocked(ctx, contract.FaultBeforeCursorCommit)
	})
	if err != nil {
		return err
	}
	return s.fireFault(ctx, contract.FaultAfterCursorCommit)
}

// ListPendingDeliveries returns pending deliveries due on or before dueBefore,
// ordered deterministically by (due_at ASC, delivery_key ASC).
func (s *SQLiteStore) ListPendingDeliveries(ctx context.Context, dueBefore time.Time, limit int) ([]contract.DeliveryRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT delivery_key, namespace, event_key, event_seq, subscription_id, version, status, attempts, due_at, last_reason, created_at, updated_at
		FROM deliveries WHERE status = 'pending' AND due_at <= ? ORDER BY due_at ASC, delivery_key ASC LIMIT ?`,
		formatStoreUTC(dueBefore), limit)
	if err != nil {
		return nil, mapSQLiteError(err, "list pending deliveries")
	}
	defer rows.Close()

	var out []contract.DeliveryRecord
	for rows.Next() {
		var d contract.DeliveryRecord
		var dueStr, createdStr, updatedStr string
		if err := rows.Scan(&d.DeliveryKey, &d.Namespace, &d.EventKey, &d.EventSeq, &d.SubscriptionID, &d.Version,
			&d.Status, &d.Attempts, &dueStr, &d.LastReason, &createdStr, &updatedStr); err != nil {
			return nil, mapSQLiteError(err, "scan delivery")
		}
		if t, err := contract.ParseUTC(dueStr); err == nil {
			d.DueAt = t
		}
		if t, err := contract.ParseUTC(createdStr); err == nil {
			d.CreatedAt = t
		}
		if t, err := contract.ParseUTC(updatedStr); err == nil {
			d.UpdatedAt = t
		}
		out = append(out, d)
	}
	return out, mapSQLiteError(rows.Err(), "iterate deliveries")
}

// MarkDeliveryConsumed transitions a pending delivery to consumed.
func (s *SQLiteStore) MarkDeliveryConsumed(ctx context.Context, deliveryKey contract.Key, now time.Time) error {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			UPDATE deliveries SET status = 'consumed', updated_at = ? WHERE delivery_key = ?`,
			formatStoreUTC(now), string(deliveryKey))
		return mapSQLiteError(err, "mark delivery consumed")
	})
}

// DeadLetterDelivery marks a delivery as dead_letter and records its DeadLetterRecord atomically.
func (s *SQLiteStore) DeadLetterDelivery(ctx context.Context, deliveryKey contract.Key, dl contract.DeadLetterRecord, now time.Time) error {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			UPDATE deliveries SET status = 'dead_letter', last_reason = ?, updated_at = ? WHERE delivery_key = ?`,
			string(dl.Reason), formatStoreUTC(now), string(deliveryKey),
		); err != nil {
			return mapSQLiteError(err, "mark delivery dead_letter")
		}
		_, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO dead_letters(dead_letter_key, namespace, kind, origin_key, generation, reason, error_kind, diagnostic, operator, redrive_link, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(dl.DeadLetterKey), dl.Namespace, dl.Kind, string(dl.OriginKey), dl.Generation,
			string(dl.Reason), string(dl.ErrorKind), dl.Diagnostic, dl.Operator, string(dl.RedriveLink), formatStoreUTC(now),
		)
		return mapSQLiteError(err, "insert delivery dead_letter")
	})
}

// GetInstance loads the durable WorkflowState for runKey.
func (s *SQLiteStore) GetInstance(ctx context.Context, runKey contract.Key) (contract.WorkflowState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.WorkflowState{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var stateJSON string
	err := s.db.QueryRowContext(ctx, `SELECT state_json FROM instances WHERE run_key = ?`, string(runKey)).Scan(&stateJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.WorkflowState{}, false, nil
	}
	if err != nil {
		return contract.WorkflowState{}, false, mapSQLiteError(err, "get instance")
	}
	var st contract.WorkflowState
	if err := unmarshalExactInts([]byte(stateJSON), &st); err != nil {
		return contract.WorkflowState{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode workflow state", err)
	}
	normalizeAnyMapInts(st.Inputs)
	return st, true, nil
}

// ListDecisions returns all recorded Decisions for runKey in ascending version order.
func (s *SQLiteStore) ListDecisions(ctx context.Context, runKey contract.Key) ([]contract.Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT decision_json FROM decisions WHERE run_key = ? ORDER BY to_version ASC`, string(runKey))
	if err != nil {
		return nil, mapSQLiteError(err, "list decisions")
	}
	defer rows.Close()

	var out []contract.Decision
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapSQLiteError(err, "scan decision")
		}
		var dec contract.Decision
		if err := unmarshalExactInts([]byte(raw), &dec); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode decision", err)
		}
		normalizeAnyMapInts(dec.NextState.Inputs)
		for i := range dec.Commands {
			normalizeAnyMapInts(dec.Commands[i].Inputs)
		}
		for i := range dec.DerivedEvents {
			normalizeAnyMapInts(dec.DerivedEvents[i].Data)
		}
		out = append(out, dec)
	}
	return out, mapSQLiteError(rows.Err(), "iterate decisions")
}

// ListInstances returns workflow instances filtered by optional namespace and status.
func (s *SQLiteStore) ListInstances(ctx context.Context, namespace string, status contract.WorkflowStatus, limit int) ([]contract.WorkflowState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT state_json FROM instances WHERE 1=1`
	var args []any
	if namespace != "" {
		query += ` AND namespace = ?`
		args = append(args, namespace)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, string(status))
	}
	query += ` ORDER BY created_at ASC, run_key ASC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLiteError(err, "list instances")
	}
	defer rows.Close()

	var out []contract.WorkflowState
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapSQLiteError(err, "scan instance")
		}
		var st contract.WorkflowState
		if err := unmarshalExactInts([]byte(raw), &st); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode instance", err)
		}
		normalizeAnyMapInts(st.Inputs)
		out = append(out, st)
	}
	return out, mapSQLiteError(rows.Err(), "iterate instances")
}

// armTimerTx arms t inside an active write transaction, ignoring obsolete
// generations strictly lower than any generation already stored for
// (namespace, kind, owner_key) and cancelling armed older generations (C05/C10).
func armTimerTx(ctx context.Context, conn *sql.Conn, t contract.TimerRecord) error {
	var maxGen uint64
	if err := conn.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(generation), 0) FROM timers
		WHERE namespace = ? AND kind = ? AND owner_key = ?`,
		t.Namespace, string(t.Kind), t.OwnerKey,
	).Scan(&maxGen); err != nil {
		return mapSQLiteError(err, "check max timer generation")
	}
	if t.Generation < maxGen {
		// Obsolete generation must never be re-armed once a newer generation exists.
		return nil
	}
	if _, err := conn.ExecContext(ctx, `
		UPDATE timers SET state = 'cancelled'
		WHERE namespace = ? AND kind = ? AND owner_key = ? AND generation < ? AND state = 'armed'`,
		t.Namespace, string(t.Kind), t.OwnerKey, t.Generation,
	); err != nil {
		return mapSQLiteError(err, "cancel superseded timers")
	}
	nomStr := ""
	if t.NominalUTC != nil {
		nomStr = formatStoreUTC(*t.NominalUTC)
	}
	_, err := conn.ExecContext(ctx, `
		INSERT OR IGNORE INTO timers(timer_key, namespace, kind, owner_key, generation, state, due_at, nominal_utc, misfire, catch_up_limit, cron_expr, schedule_id, schedule_version, payload_summary)
		VALUES(?, ?, ?, ?, ?, 'armed', ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(t.TimerKey), t.Namespace, string(t.Kind), t.OwnerKey, t.Generation,
		formatStoreUTC(t.DueAt), nomStr, string(t.Misfire), t.CatchUpLimit,
		t.CronExpr, t.ScheduleID, t.ScheduleVer, t.PayloadSummary,
	)
	return mapSQLiteError(err, "arm timer")
}

// ArmTimer persists a durable timer and cancels any armed older generation for
// the same (namespace, kind, owner_key) in a single transaction (C05, C10).
// Attempting to arm an obsolete generation lower than an existing generation
// is safely ignored.
func (s *SQLiteStore) ArmTimer(ctx context.Context, t contract.TimerRecord) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		return armTimerTx(ctx, conn, t)
	})
}

// CancelTimersForOwner cancels all armed timers for (namespace, kind, ownerKey).
func (s *SQLiteStore) CancelTimersForOwner(ctx context.Context, namespace string, kind contract.TimerKind, ownerKey string) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			UPDATE timers SET state = 'cancelled' WHERE namespace = ? AND kind = ? AND owner_key = ? AND state = 'armed'`,
			namespace, string(kind), ownerKey)
		return mapSQLiteError(err, "cancel owner timers")
	})
}

// ListDueTimers returns armed timers with due_at <= now, ordered deterministically
// by (due_at ASC, timer_key ASC) per docs/runtime.md §4.
func (s *SQLiteStore) ListDueTimers(ctx context.Context, now time.Time, limit int) ([]contract.TimerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT timer_key, namespace, kind, owner_key, generation, state, due_at, nominal_utc, misfire, catch_up_limit, cron_expr, schedule_id, schedule_version, payload_summary
		FROM timers WHERE state = 'armed' AND due_at <= ? ORDER BY due_at ASC, timer_key ASC LIMIT ?`,
		formatStoreUTC(now), limit)
	if err != nil {
		return nil, mapSQLiteError(err, "list due timers")
	}
	defer rows.Close()

	var out []contract.TimerRecord
	for rows.Next() {
		var tr contract.TimerRecord
		var dueStr, nomStr string
		if err := rows.Scan(&tr.TimerKey, &tr.Namespace, &tr.Kind, &tr.OwnerKey, &tr.Generation,
			&tr.State, &dueStr, &nomStr, &tr.Misfire, &tr.CatchUpLimit, &tr.CronExpr, &tr.ScheduleID, &tr.ScheduleVer, &tr.PayloadSummary); err != nil {
			return nil, mapSQLiteError(err, "scan timer")
		}
		if t, err := contract.ParseUTC(dueStr); err == nil {
			tr.DueAt = t
		}
		if nomStr != "" {
			if t, err := contract.ParseUTC(nomStr); err == nil {
				tr.NominalUTC = &t
			}
		}
		out = append(out, tr)
	}
	return out, mapSQLiteError(rows.Err(), "iterate timers")
}

// CommitOccurrence atomically records a unique ScheduledOccurrence, marks its
// triggering timer generation fired, optionally arms the next nominal timer,
// and optionally appends a timer journal event (C05). Returns inserted=false on
// duplicate occurrence_key without refiring.
func (s *SQLiteStore) CommitOccurrence(ctx context.Context, occ contract.ScheduledOccurrence, consumedTimerKey contract.Key, nextTimer *contract.TimerRecord, derivedEvent *contract.Event, policyDigest contract.Digest, now time.Time) (bool, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	var inserted bool
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO occurrences(occurrence_key, namespace, schedule_id, version, nominal_utc, fired_at, dropped_count)
			VALUES(?, ?, ?, ?, ?, ?, ?)`,
			string(occ.OccurrenceKey), occ.Namespace, occ.ScheduleID, occ.Version,
			formatStoreUTC(occ.NominalUTC), formatStoreUTC(occ.FiredAt), occ.DroppedCount,
		)
		if err != nil {
			return mapSQLiteError(err, "insert occurrence")
		}
		n, _ := res.RowsAffected()
		inserted = n > 0

		if consumedTimerKey != "" {
			if _, err := conn.ExecContext(ctx, `UPDATE timers SET state = 'fired' WHERE timer_key = ? AND state = 'armed'`, string(consumedTimerKey)); err != nil {
				return mapSQLiteError(err, "mark timer fired")
			}
		}
		if nextTimer != nil {
			if err := armTimerTx(ctx, conn, *nextTimer); err != nil {
				return err
			}
		}
		if inserted && derivedEvent != nil {
			if err := contract.ValidateEvent(*derivedEvent); err != nil {
				return err
			}
			ek, err := contract.EventKey(derivedEvent.Namespace, derivedEvent.Source, derivedEvent.ID)
			if err != nil {
				return err
			}
			cd, err := contract.EventContentDigest(*derivedEvent)
			if err != nil {
				return err
			}
			var existingDigest string
			qErr := conn.QueryRowContext(ctx, `SELECT content_digest FROM journal WHERE event_key = ?`, string(ek)).Scan(&existingDigest)
			if qErr == nil {
				if existingDigest != string(cd) {
					return contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
						fmt.Sprintf("timer event content conflict for (%s, %s, %s)", derivedEvent.Namespace, derivedEvent.Source, derivedEvent.ID))
				}
				return nil
			}
			if !errors.Is(qErr, sql.ErrNoRows) {
				return mapSQLiteError(qErr, "lookup existing timer event")
			}
			eb, err := contract.CanonicalizeValue(*derivedEvent)
			if err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO journal(kind, event_key, namespace, source, event_id, topic, correlation, subject, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 1)`,
				string(contract.JournalFact), string(ek), derivedEvent.Namespace, derivedEvent.Source,
				derivedEvent.ID, derivedEvent.Type, derivedEvent.Correlation, derivedEvent.Subject,
				string(cd), string(eb), formatStoreUTC(now), "eventum.timer", string(policyDigest),
			); err != nil {
				return mapSQLiteError(err, "append timer event")
			}
		}
		return nil
	})
	return inserted, err
}

func unmarshalExactInts(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
}

func decodeExactIntMap(raw string) (map[string]any, error) {
	var m map[string]any
	if err := unmarshalExactInts([]byte(raw), &m); err != nil {
		return nil, err
	}
	normalizeAnyMapInts(m)
	return m, nil
}

func normalizeAnyMapInts(m map[string]any) {
	for k, v := range m {
		m[k] = normalizeAnyValue(v)
	}
}

func normalizeAnyValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return n
		}
		return x
	case map[string]any:
		normalizeAnyMapInts(x)
		return x
	case []any:
		for i := range x {
			x[i] = normalizeAnyValue(x[i])
		}
		return x
	default:
		return v
	}
}

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// RepairRow represents one persisted Vestigium maintenance repair record.
type RepairRow struct {
	RepairKey        contract.Key
	Namespace        string
	GraphID          string
	GraphEpoch       uint64
	ClaimID          string
	InputFingerprint contract.Digest
	BindingDigest    contract.Digest
	RedriveGen       uint64
	Status           string
	EffectKey        contract.Key
	Handle           contract.Handle
	Attempt          int
	Reason           contract.ReasonCode
	Waiters          []string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// ApplyIntentRow represents one persisted two-store conditional apply intent.
type ApplyIntentRow struct {
	ApplyKey        contract.Key
	RepairKey       contract.Key
	Namespace       string
	GraphID         string
	GraphEpoch      uint64
	ClaimID         string
	Status          contract.ApplyStatus
	PreimageDigest  contract.Digest
	PostimageDigest contract.Digest
	Intent          contract.ApplyIntent
	Outcome         *contract.ApplyOutcome
	Reason          contract.ReasonCode
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// EnqueueEffect inserts a pending external effect idempotently by effect_key.
func (s *SQLiteStore) EnqueueEffect(ctx context.Context, rec contract.EffectRecord) (bool, error) {
	now := rec.CreatedAt
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	nb := rec.NotBefore
	if nb.IsZero() {
		nb = now
	}
	var inserted bool
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO effects(effect_key, run_key, namespace, step_id, iteration, member_id, attempt, target_id, target_digest, status, lease_epoch, not_before, deadline_at, command_json, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(rec.EffectKey), string(rec.RunKey), rec.Namespace, rec.StepID, rec.Iteration, rec.MemberID, rec.Attempt,
			rec.TargetID, string(rec.TargetDigest), string(contract.EffectPending), rec.LeaseEpoch,
			formatStoreUTC(nb), formatStoreUTC(rec.DeadlineAt), string(rec.CommandJSON),
			formatStoreUTC(now), formatStoreUTC(now),
		)
		if err != nil {
			return mapSQLiteError(err, "enqueue effect")
		}
		n, _ := res.RowsAffected()
		inserted = n > 0
		return nil
	})
	return inserted, err
}

// GetEffect fetches an EffectRecord by effect_key.
func (s *SQLiteStore) GetEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.EffectRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT effect_key, run_key, namespace, step_id, iteration, member_id, attempt, target_id, target_digest,
		       status, lease_owner, lease_epoch, lease_until, handle, not_before, deadline_at, cancel_requested,
		       reason, receipt_ref, output_digest, command_json, created_at, updated_at
		FROM effects WHERE effect_key = ?`, string(effectKey))
	rec, err := scanEffectRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return contract.EffectRecord{}, false, nil
	}
	if err != nil {
		return contract.EffectRecord{}, false, mapSQLiteError(err, "get effect")
	}
	return rec, true, nil
}

// ListEffectsByStatus returns effects in status with not_before <= dueBefore,
// ordered deterministically by (not_before ASC, effect_key ASC).
func (s *SQLiteStore) ListEffectsByStatus(ctx context.Context, status contract.EffectStatus, dueBefore time.Time, limit int) ([]contract.EffectRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT effect_key, run_key, namespace, step_id, iteration, member_id, attempt, target_id, target_digest,
		       status, lease_owner, lease_epoch, lease_until, handle, not_before, deadline_at, cancel_requested,
		       reason, receipt_ref, output_digest, command_json, created_at, updated_at
		FROM effects WHERE status = ? AND not_before <= ? ORDER BY not_before ASC, effect_key ASC LIMIT ?`,
		string(status), formatStoreUTC(dueBefore), limit)
	if err != nil {
		return nil, mapSQLiteError(err, "list effects by status")
	}
	defer rows.Close()

	var out []contract.EffectRecord
	for rows.Next() {
		rec, err := scanEffectRow(rows)
		if err != nil {
			return nil, mapSQLiteError(err, "scan effect")
		}
		out = append(out, rec)
	}
	return out, mapSQLiteError(rows.Err(), "iterate effects")
}

// ListUnresolvedEffects returns all effects in sending, submitted, running, or unknown states.
func (s *SQLiteStore) ListUnresolvedEffects(ctx context.Context) ([]contract.EffectRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT effect_key, run_key, namespace, step_id, iteration, member_id, attempt, target_id, target_digest,
		       status, lease_owner, lease_epoch, lease_until, handle, not_before, deadline_at, cancel_requested,
		       reason, receipt_ref, output_digest, command_json, created_at, updated_at
		FROM effects WHERE status IN ('sending', 'submitted', 'running', 'unknown') ORDER BY created_at ASC, effect_key ASC`)
	if err != nil {
		return nil, mapSQLiteError(err, "list unresolved effects")
	}
	defer rows.Close()

	var out []contract.EffectRecord
	for rows.Next() {
		rec, err := scanEffectRow(rows)
		if err != nil {
			return nil, mapSQLiteError(err, "scan unresolved effect")
		}
		out = append(out, rec)
	}
	return out, mapSQLiteError(rows.Err(), "iterate unresolved effects")
}

// ClaimEffectForSend atomically verifies namespace active/daily/root limits,
// records durable reservations, transitions status pending -> sending, and
// increments lease_epoch BEFORE any external adapter I/O (C06, C07).
func (s *SQLiteStore) ClaimEffectForSend(ctx context.Context, effectKey contract.Key, leaseOwner string, expectedEpoch uint64, leaseUntil time.Time, limits contract.LimitsSpec, rootID, utcDay string, now time.Time) (uint64, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	var newEpoch uint64
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var ns, status string
		var curEpoch uint64
		err := conn.QueryRowContext(ctx, `SELECT namespace, status, lease_epoch FROM effects WHERE effect_key = ?`, string(effectKey)).Scan(&ns, &status, &curEpoch)
		if errors.Is(err, sql.ErrNoRows) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", effectKey))
		}
		if err != nil {
			return mapSQLiteError(err, "lookup effect for claim")
		}
		if curEpoch != expectedEpoch {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("effect %s stale lease epoch: expected %d, actual %d", effectKey, expectedEpoch, curEpoch))
		}
		if contract.EffectStatus(status) != contract.EffectPending {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
				fmt.Sprintf("effect %s status %q cannot transition to sending", effectKey, status))
		}

		var hasActive int
		_ = conn.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'active' AND window = 'live' AND effect_key = ? AND released = 0`,
			ns, string(effectKey)).Scan(&hasActive)
		if hasActive == 0 && limits.Active > 0 {
			var activeCnt int
			if err := conn.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'active' AND window = 'live' AND released = 0`,
				ns).Scan(&activeCnt); err != nil {
				return mapSQLiteError(err, "count active slots")
			}
			if activeCnt >= limits.Active {
				return contract.NewError(contract.ErrKindTransient, contract.ReasonCapacityExhausted,
					fmt.Sprintf("namespace %q active cap %d reached", ns, limits.Active))
			}
		}

		if utcDay != "" && limits.DailyStarts > 0 {
			var hasDaily int
			_ = conn.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'daily' AND window = ? AND effect_key = ?`,
				ns, utcDay, string(effectKey)).Scan(&hasDaily)
			if hasDaily == 0 {
				var dailyCnt int
				if err := conn.QueryRowContext(ctx, `
					SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'daily' AND window = ?`,
					ns, utcDay).Scan(&dailyCnt); err != nil {
					return mapSQLiteError(err, "count daily starts")
				}
				if dailyCnt >= limits.DailyStarts {
					return contract.NewError(contract.ErrKindTransient, contract.ReasonDailyQuotaExhausted,
						fmt.Sprintf("namespace %q daily cap %d reached for %s", ns, limits.DailyStarts, utcDay))
				}
			}
		}

		if rootID != "" && limits.RootStarts > 0 {
			var hasRoot int
			_ = conn.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'root' AND window = ? AND effect_key = ?`,
				ns, rootID, string(effectKey)).Scan(&hasRoot)
			if hasRoot == 0 {
				var rootCnt int
				if err := conn.QueryRowContext(ctx, `
					SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'root' AND window = ?`,
					ns, rootID).Scan(&rootCnt); err != nil {
					return mapSQLiteError(err, "count root starts")
				}
				if rootCnt >= limits.RootStarts {
					return contract.NewError(contract.ErrKindDenied, contract.ReasonRootBudgetExceeded,
						fmt.Sprintf("root %q start budget %d reached", rootID, limits.RootStarts))
				}
			}
		}

		nowStr := formatStoreUTC(now)
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO reservations(namespace, scope, window, effect_key, root_id, released, created_at, updated_at)
			VALUES(?, 'active', 'live', ?, ?, 0, ?, ?)
			ON CONFLICT(namespace, scope, window, effect_key) DO UPDATE SET released = 0, updated_at = excluded.updated_at`,
			ns, string(effectKey), rootID, nowStr, nowStr,
		); err != nil {
			return mapSQLiteError(err, "reserve active slot")
		}
		if utcDay != "" {
			if _, err := conn.ExecContext(ctx, `
				INSERT OR IGNORE INTO reservations(namespace, scope, window, effect_key, root_id, released, created_at, updated_at)
				VALUES(?, 'daily', ?, ?, ?, 0, ?, ?)`,
				ns, utcDay, string(effectKey), rootID, nowStr, nowStr,
			); err != nil {
				return mapSQLiteError(err, "reserve daily quota")
			}
		}
		if rootID != "" {
			if _, err := conn.ExecContext(ctx, `
				INSERT OR IGNORE INTO reservations(namespace, scope, window, effect_key, root_id, released, created_at, updated_at)
				VALUES(?, 'root', ?, ?, ?, 0, ?, ?)`,
				ns, rootID, string(effectKey), rootID, nowStr, nowStr,
			); err != nil {
				return mapSQLiteError(err, "reserve root quota")
			}
		}

		newEpoch = expectedEpoch + 1
		res, err := conn.ExecContext(ctx, `
			UPDATE effects SET status = 'sending', lease_owner = ?, lease_epoch = ?, lease_until = ?, updated_at = ?
			WHERE effect_key = ? AND lease_epoch = ?`,
			leaseOwner, newEpoch, formatStoreUTC(leaseUntil), nowStr, string(effectKey), expectedEpoch,
		)
		if err != nil {
			return mapSQLiteError(err, "mark effect sending")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch, "effect lease epoch changed concurrently")
		}
		return nil
	})
	return newEpoch, err
}

// CommitEffectSent records the external handle conditional on leaseEpoch (C07).
// Only an effect in EffectSending at the matching non-zero leaseEpoch may
// transition to EffectSubmitted; terminal states are strictly immutable.
func (s *SQLiteStore) CommitEffectSent(ctx context.Context, effectKey contract.Key, leaseEpoch uint64, handle contract.Handle, now time.Time) error {
	if err := contract.ValidateHandle(handle); err != nil {
		return err
	}
	if leaseEpoch == 0 {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch, "commit effect sent requires non-zero lease_epoch")
	}
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var statusStr string
		var curEpoch uint64
		err := conn.QueryRowContext(ctx, `SELECT status, lease_epoch FROM effects WHERE effect_key = ?`, string(effectKey)).Scan(&statusStr, &curEpoch)
		if errors.Is(err, sql.ErrNoRows) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", effectKey))
		}
		if err != nil {
			return mapSQLiteError(err, "lookup effect for sent commit")
		}
		curStatus := contract.EffectStatus(statusStr)
		if curStatus.IsTerminal() {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
				fmt.Sprintf("effect %s is already in immutable terminal state %q", effectKey, curStatus))
		}
		if curEpoch != leaseEpoch {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale lease epoch %d committing handle for effect %s (current %d)", leaseEpoch, effectKey, curEpoch))
		}
		if curStatus != contract.EffectSending {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
				fmt.Sprintf("effect %s in status %q cannot transition to submitted", effectKey, curStatus))
		}
		res, err := conn.ExecContext(ctx, `
			UPDATE effects SET status = 'submitted', handle = ?, updated_at = ?
			WHERE effect_key = ? AND lease_epoch = ? AND status = 'sending'`,
			string(handle), formatStoreUTC(now), string(effectKey), leaseEpoch,
		)
		if err != nil {
			return mapSQLiteError(err, "commit effect handle")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("concurrent state/epoch change committing handle for effect %s", effectKey))
		}
		return nil
	})
}

// ReclaimEffectLease advances lease_epoch on an active/non-terminal leased
// effect to fence out any late owner (C07). Terminal effects fail closed with
// ReasonLateAfterTerminal, unleased pending effects fail closed with
// ReasonInvalidTransition, and mismatched/zero epochs fail with ReasonStaleEpoch.
// It never clears an existing handle or active reservation.
func (s *SQLiteStore) ReclaimEffectLease(ctx context.Context, effectKey contract.Key, expectedEpoch uint64, newOwner string, leaseUntil time.Time, now time.Time) (uint64, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	var newEpoch uint64
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var statusStr string
		var curEpoch uint64
		err := conn.QueryRowContext(ctx, `SELECT status, lease_epoch FROM effects WHERE effect_key = ?`, string(effectKey)).Scan(&statusStr, &curEpoch)
		if errors.Is(err, sql.ErrNoRows) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", effectKey))
		}
		if err != nil {
			return mapSQLiteError(err, "lookup effect for lease reclaim")
		}
		curStatus := contract.EffectStatus(statusStr)
		if curStatus.IsTerminal() {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
				fmt.Sprintf("effect %s is in immutable terminal state %q; cannot reclaim lease", effectKey, curStatus))
		}
		if curStatus == contract.EffectPending {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
				fmt.Sprintf("effect %s is unleased (status=pending); use ClaimEffectForSend", effectKey))
		}
		if expectedEpoch == 0 || curEpoch != expectedEpoch {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale epoch %d reclaiming effect %s (current %d)", expectedEpoch, effectKey, curEpoch))
		}
		newEpoch = expectedEpoch + 1
		res, err := conn.ExecContext(ctx, `
			UPDATE effects SET lease_owner = ?, lease_epoch = ?, lease_until = ?, updated_at = ?
			WHERE effect_key = ? AND lease_epoch = ? AND status = ?`,
			newOwner, newEpoch, formatStoreUTC(leaseUntil), formatStoreUTC(now), string(effectKey), expectedEpoch, statusStr,
		)
		if err != nil {
			return mapSQLiteError(err, "reclaim effect lease")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale epoch %d reclaiming effect %s", expectedEpoch, effectKey))
		}
		return nil
	})
	return newEpoch, err
}

// CommitEffectOutcome transitions an effect to status conditional on leaseEpoch
// and optionally releases its active slot reservation.
// Terminal effect states are strictly immutable (ReasonLateAfterTerminal).
// Passing leaseEpoch == 0 is only permitted for unleased EffectPending or
// EffectUnknown resolution; active leases (sending/submitted/running) require
// the matching non-zero leaseEpoch. Settling into a terminal state also bumps
// lease_epoch to fence out any late in-flight owners. EffectUnknown is
// forbidden from releasing active slots (C06, C07).
func (s *SQLiteStore) CommitEffectOutcome(ctx context.Context, effectKey contract.Key, leaseEpoch uint64, status contract.EffectStatus, reason contract.ReasonCode, receiptRef string, outputDigest contract.Digest, releaseActiveSlot bool, now time.Time) error {
	if !status.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, fmt.Sprintf("invalid effect status %q", status))
	}
	if status == contract.EffectUnknown && releaseActiveSlot {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonDispatchUnknown, "unknown external effect must retain its active slot until resolved")
	}
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var statusStr string
		var curEpoch uint64
		err := conn.QueryRowContext(ctx, `SELECT status, lease_epoch FROM effects WHERE effect_key = ?`, string(effectKey)).Scan(&statusStr, &curEpoch)
		if errors.Is(err, sql.ErrNoRows) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", effectKey))
		}
		if err != nil {
			return mapSQLiteError(err, "lookup effect for outcome")
		}
		curStatus := contract.EffectStatus(statusStr)
		if curStatus.IsTerminal() {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
				fmt.Sprintf("effect %s is already in immutable terminal state %q", effectKey, curStatus))
		}
		if leaseEpoch > 0 {
			if curEpoch != leaseEpoch {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
					fmt.Sprintf("stale lease epoch %d committing outcome for effect %s (current %d)", leaseEpoch, effectKey, curEpoch))
			}
		} else {
			if curStatus != contract.EffectPending && curStatus != contract.EffectUnknown {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
					fmt.Sprintf("leaseEpoch=0 cannot bypass active lease (status=%q, epoch=%d) on effect %s", curStatus, curEpoch, effectKey))
			}
		}

		nextEpoch := curEpoch
		if status.IsTerminal() {
			nextEpoch = curEpoch + 1
		}
		nowStr := formatStoreUTC(now)
		res, err := conn.ExecContext(ctx, `
			UPDATE effects SET status = ?, lease_epoch = ?, reason = ?, receipt_ref = ?, output_digest = ?, updated_at = ?
			WHERE effect_key = ? AND lease_epoch = ?`,
			string(status), nextEpoch, string(reason), receiptRef, string(outputDigest), nowStr, string(effectKey), curEpoch,
		)
		if err != nil {
			return mapSQLiteError(err, "commit effect outcome")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale lease epoch committing outcome for effect %s", effectKey))
		}
		if releaseActiveSlot {
			if _, err := conn.ExecContext(ctx, `
				UPDATE reservations SET released = 1, updated_at = ?
				WHERE scope = 'active' AND window = 'live' AND effect_key = ?`,
				nowStr, string(effectKey),
			); err != nil {
				return mapSQLiteError(err, "release active slot")
			}
		}
		return nil
	})
}

// CountActiveReservations returns the number of unreleased active slots in namespace.
func (s *SQLiteStore) CountActiveReservations(ctx context.Context, namespace string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'active' AND window = 'live' AND released = 0`, namespace).Scan(&n)
	return n, mapSQLiteError(err, "count active reservations")
}

// CountDailyReservations returns the distinct semantic starts charged for namespace on utcDay.
func (s *SQLiteStore) CountDailyReservations(ctx context.Context, namespace, utcDay string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM reservations WHERE namespace = ? AND scope = 'daily' AND window = ?`, namespace, utcDay).Scan(&n)
	return n, mapSQLiteError(err, "count daily reservations")
}

// UpsertObservation persists the latest observed state of a Vestigium claim.
func (s *SQLiteStore) UpsertObservation(ctx context.Context, namespace, graphID string, graphEpoch uint64, claim contract.ClaimView, observedAt time.Time) error {
	if observedAt.IsZero() {
		observedAt = s.clock.Now().UTC()
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal claim observation", err)
	}
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO observations(namespace, graph_id, graph_epoch, claim_id, revision, stale, expired, revoked, input_fingerprint, reason_fingerprint, observed_at, snapshot_json)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(namespace, graph_id, graph_epoch, claim_id) DO UPDATE SET
				revision=excluded.revision, stale=excluded.stale, expired=excluded.expired, revoked=excluded.revoked,
				input_fingerprint=excluded.input_fingerprint, reason_fingerprint=excluded.reason_fingerprint,
				observed_at=excluded.observed_at, snapshot_json=excluded.snapshot_json`,
			namespace, graphID, graphEpoch, claim.ID, claim.Revision,
			b2i(claim.Stale), b2i(claim.Expired), b2i(claim.Revoked),
			string(claim.InputFingerprint), string(claim.ReasonFingerprint),
			formatStoreUTC(observedAt), string(raw),
		)
		return mapSQLiteError(err, "upsert observation")
	})
}

// ListObservations loads all stored observations for (namespace, graphID, graphEpoch).
func (s *SQLiteStore) ListObservations(ctx context.Context, namespace, graphID string, graphEpoch uint64) (map[string]contract.ClaimView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT claim_id, snapshot_json FROM observations WHERE namespace = ? AND graph_id = ? AND graph_epoch = ? ORDER BY claim_id ASC`,
		namespace, graphID, graphEpoch)
	if err != nil {
		return nil, mapSQLiteError(err, "list observations")
	}
	defer rows.Close()

	out := make(map[string]contract.ClaimView)
	for rows.Next() {
		var cid, raw string
		if err := rows.Scan(&cid, &raw); err != nil {
			return nil, mapSQLiteError(err, "scan observation")
		}
		var cv contract.ClaimView
		if err := json.Unmarshal([]byte(raw), &cv); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode observation", err)
		}
		out[cid] = cv
	}
	return out, mapSQLiteError(rows.Err(), "iterate observations")
}

// UpsertRepair persists or updates a shared Vestigium claim repair row.
func (s *SQLiteStore) UpsertRepair(ctx context.Context, row RepairRow) error {
	now := row.UpdatedAt
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	created := row.CreatedAt
	if created.IsZero() {
		created = now
	}
	waitersJSON, _ := json.Marshal(row.Waiters)
	if len(waitersJSON) == 0 || string(waitersJSON) == "null" {
		waitersJSON = []byte("[]")
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO repairs(repair_key, namespace, graph_id, graph_epoch, claim_id, input_fingerprint, binding_digest, redrive_gen, status, effect_key, handle, attempt, reason, waiters_json, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repair_key) DO UPDATE SET
				status=excluded.status, effect_key=excluded.effect_key, handle=excluded.handle,
				attempt=excluded.attempt, reason=excluded.reason, waiters_json=excluded.waiters_json, updated_at=excluded.updated_at`,
			string(row.RepairKey), row.Namespace, row.GraphID, row.GraphEpoch, row.ClaimID,
			string(row.InputFingerprint), string(row.BindingDigest), row.RedriveGen, row.Status,
			string(row.EffectKey), string(row.Handle), row.Attempt, string(row.Reason),
			string(waitersJSON), formatStoreUTC(created), formatStoreUTC(now),
		)
		return mapSQLiteError(err, "upsert repair")
	})
}

// ListRepairs returns all repair rows for (namespace, graphID, graphEpoch).
func (s *SQLiteStore) ListRepairs(ctx context.Context, namespace, graphID string, graphEpoch uint64) ([]RepairRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT repair_key, namespace, graph_id, graph_epoch, claim_id, input_fingerprint, binding_digest, redrive_gen, status, effect_key, handle, attempt, reason, waiters_json, created_at, updated_at
		FROM repairs WHERE namespace = ? AND graph_id = ? AND graph_epoch = ? ORDER BY created_at ASC, repair_key ASC`,
		namespace, graphID, graphEpoch)
	if err != nil {
		return nil, mapSQLiteError(err, "list repairs")
	}
	defer rows.Close()

	var out []RepairRow
	for rows.Next() {
		var r RepairRow
		var wJSON, cStr, uStr string
		if err := rows.Scan(&r.RepairKey, &r.Namespace, &r.GraphID, &r.GraphEpoch, &r.ClaimID,
			&r.InputFingerprint, &r.BindingDigest, &r.RedriveGen, &r.Status,
			&r.EffectKey, &r.Handle, &r.Attempt, &r.Reason, &wJSON, &cStr, &uStr); err != nil {
			return nil, mapSQLiteError(err, "scan repair")
		}
		_ = json.Unmarshal([]byte(wJSON), &r.Waiters)
		if t, err := contract.ParseUTC(cStr); err == nil {
			r.CreatedAt = t
		}
		if t, err := contract.ParseUTC(uStr); err == nil {
			r.UpdatedAt = t
		}
		out = append(out, r)
	}
	return out, mapSQLiteError(rows.Err(), "iterate repairs")
}

// PrepareApplyIntent durably commits an apply_prepared write-ahead intent BEFORE
// calling Vestigium Update (docs/vestigium.md step 2, C11).
func (s *SQLiteStore) PrepareApplyIntent(ctx context.Context, intent contract.ApplyIntent, now time.Time) (bool, error) {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal apply intent", err)
	}
	preDig, err := contract.CanonicalDigest(intent.ExpectedPreimage)
	if err != nil {
		return false, err
	}
	var inserted bool
	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		nowStr := formatStoreUTC(now)
		res, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO apply_intents(apply_key, repair_key, namespace, graph_id, graph_epoch, claim_id, status, preimage_digest, postimage_digest, intent_json, outcome_json, reason, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?)`,
			string(intent.ApplyKey), string(intent.RepairKey), intent.Graph.Namespace, intent.Graph.GraphID,
			intent.Graph.Epoch, intent.ClaimID, string(contract.ApplyPrepared),
			string(preDig), string(intent.PredictedPostimageDigest), string(raw), nowStr, nowStr,
		)
		if err != nil {
			return mapSQLiteError(err, "prepare apply intent")
		}
		n, _ := res.RowsAffected()
		inserted = n > 0
		return nil
	})
	return inserted, err
}

// UpdateApplyIntent transitions a prepared apply intent to its settled outcome.
func (s *SQLiteStore) UpdateApplyIntent(ctx context.Context, applyKey contract.Key, outcome contract.ApplyOutcome, now time.Time) error {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	outJSON, err := json.Marshal(outcome)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal apply outcome", err)
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE apply_intents SET status = ?, outcome_json = ?, reason = ?, updated_at = ?
			WHERE apply_key = ?`,
			string(outcome.Status), string(outJSON), string(outcome.Reason), formatStoreUTC(now), string(applyKey),
		)
		if err != nil {
			return mapSQLiteError(err, "update apply intent")
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("apply intent %s not found", applyKey))
		}
		return nil
	})
}

// ListUnresolvedApplyIntents returns all apply intents still in apply_prepared
// or apply_unknown state for startup recovery (C11).
func (s *SQLiteStore) ListUnresolvedApplyIntents(ctx context.Context, namespace, graphID string) ([]ApplyIntentRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	query := `SELECT apply_key, repair_key, namespace, graph_id, graph_epoch, claim_id, status, preimage_digest, postimage_digest, intent_json, outcome_json, reason, created_at, updated_at
		FROM apply_intents WHERE status IN ('apply_prepared', 'apply_unknown')`
	var args []any
	if namespace != "" {
		query += ` AND namespace = ?`
		args = append(args, namespace)
	}
	if graphID != "" {
		query += ` AND graph_id = ?`
		args = append(args, graphID)
	}
	query += ` ORDER BY created_at ASC, apply_key ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLiteError(err, "list unresolved apply intents")
	}
	defer rows.Close()

	var out []ApplyIntentRow
	for rows.Next() {
		var r ApplyIntentRow
		var iJSON, oJSON, cStr, uStr string
		if err := rows.Scan(&r.ApplyKey, &r.RepairKey, &r.Namespace, &r.GraphID, &r.GraphEpoch, &r.ClaimID,
			&r.Status, &r.PreimageDigest, &r.PostimageDigest, &iJSON, &oJSON, &r.Reason, &cStr, &uStr); err != nil {
			return nil, mapSQLiteError(err, "scan apply intent")
		}
		if err := json.Unmarshal([]byte(iJSON), &r.Intent); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode apply intent", err)
		}
		if oJSON != "" {
			var oc contract.ApplyOutcome
			if err := json.Unmarshal([]byte(oJSON), &oc); err == nil {
				r.Outcome = &oc
			}
		}
		if t, err := contract.ParseUTC(cStr); err == nil {
			r.CreatedAt = t
		}
		if t, err := contract.ParseUTC(uStr); err == nil {
			r.UpdatedAt = t
		}
		out = append(out, r)
	}
	return out, mapSQLiteError(rows.Err(), "iterate apply intents")
}

// InsertDeadLetter persists a DeadLetterRecord idempotently by dead_letter_key.
func (s *SQLiteStore) InsertDeadLetter(ctx context.Context, dl contract.DeadLetterRecord) error {
	at := dl.CreatedAt
	if at.IsZero() {
		at = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT OR IGNORE INTO dead_letters(dead_letter_key, namespace, kind, origin_key, generation, reason, error_kind, diagnostic, operator, redrive_link, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(dl.DeadLetterKey), dl.Namespace, dl.Kind, string(dl.OriginKey), dl.Generation,
			string(dl.Reason), string(dl.ErrorKind), dl.Diagnostic, dl.Operator, string(dl.RedriveLink), formatStoreUTC(at),
		)
		return mapSQLiteError(err, "insert dead letter")
	})
}

// ListDeadLetters returns dead letters filtered by optional namespace.
func (s *SQLiteStore) ListDeadLetters(ctx context.Context, namespace string, limit int) ([]contract.DeadLetterRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if namespace != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT dead_letter_key, namespace, kind, origin_key, generation, reason, error_kind, diagnostic, operator, redrive_link, created_at
			FROM dead_letters WHERE namespace = ? ORDER BY created_at ASC, dead_letter_key ASC LIMIT ?`, namespace, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT dead_letter_key, namespace, kind, origin_key, generation, reason, error_kind, diagnostic, operator, redrive_link, created_at
			FROM dead_letters ORDER BY created_at ASC, dead_letter_key ASC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, mapSQLiteError(err, "list dead letters")
	}
	defer rows.Close()

	var out []contract.DeadLetterRecord
	for rows.Next() {
		var dl contract.DeadLetterRecord
		var cStr string
		if err := rows.Scan(&dl.DeadLetterKey, &dl.Namespace, &dl.Kind, &dl.OriginKey, &dl.Generation,
			&dl.Reason, &dl.ErrorKind, &dl.Diagnostic, &dl.Operator, &dl.RedriveLink, &cStr); err != nil {
			return nil, mapSQLiteError(err, "scan dead letter")
		}
		if t, err := contract.ParseUTC(cStr); err == nil {
			dl.CreatedAt = t
		}
		out = append(out, dl)
	}
	return out, mapSQLiteError(rows.Err(), "iterate dead letters")
}

// AppendAudit inserts an audit record (never containing raw secret payloads).
func (s *SQLiteStore) AppendAudit(ctx context.Context, rec contract.AuditRecord) error {
	at := rec.RecordedAt
	if at.IsZero() {
		at = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO audit(namespace, principal, action, subject_key, reason, detail, recorded_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)`,
			rec.Namespace, rec.Principal, rec.Action, rec.SubjectKey, string(rec.Reason), rec.Detail, formatStoreUTC(at),
		)
		return mapSQLiteError(err, "append audit")
	})
}

// ListAudit returns audit records strictly after afterSeq.
func (s *SQLiteStore) ListAudit(ctx context.Context, namespace string, afterSeq uint64, limit int) ([]contract.AuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if namespace != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT seq, namespace, principal, action, subject_key, reason, detail, recorded_at
			FROM audit WHERE namespace = ? AND seq > ? ORDER BY seq ASC LIMIT ?`, namespace, afterSeq, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT seq, namespace, principal, action, subject_key, reason, detail, recorded_at
			FROM audit WHERE seq > ? ORDER BY seq ASC LIMIT ?`, afterSeq, limit)
	}
	if err != nil {
		return nil, mapSQLiteError(err, "list audit")
	}
	defer rows.Close()

	var out []contract.AuditRecord
	for rows.Next() {
		var a contract.AuditRecord
		var rStr string
		if err := rows.Scan(&a.Seq, &a.Namespace, &a.Principal, &a.Action, &a.SubjectKey, &a.Reason, &a.Detail, &rStr); err != nil {
			return nil, mapSQLiteError(err, "scan audit")
		}
		if t, err := contract.ParseUTC(rStr); err == nil {
			a.RecordedAt = t
		}
		out = append(out, a)
	}
	return out, mapSQLiteError(rows.Err(), "iterate audit")
}

// GetRuntimeState fetches one durable authority metadata key (e.g. "paused").
func (s *SQLiteStore) GetRuntimeState(ctx context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM runtime_state WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return val, err == nil, mapSQLiteError(err, "get runtime_state")
}

// SetRuntimeState upserts one durable authority metadata key.
func (s *SQLiteStore) SetRuntimeState(ctx context.Context, key, value string, now time.Time) error {
	if now.IsZero() {
		now = s.clock.Now().UTC()
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO runtime_state(key, value, updated_at) VALUES(?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			key, value, formatStoreUTC(now),
		)
		return mapSQLiteError(err, "set runtime_state")
	})
}

// RestorePaused verifies backupPath (and optional expectedDigest), copies it
// atomically into destPath (which must not already exist), opens it with Eventum
// schema/integrity verification, and durably sets runtime_state["paused"]="true"
// before returning so restored databases never auto-dispatch stale work (C15).
func RestorePaused(ctx context.Context, backupPath, destPath string, expectedDigest contract.Digest, opts Options) (*SQLiteStore, error) {
	if opts.ReadOnly {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnauthorized, "RestorePaused requires a writable store (opts.ReadOnly must be false)")
	}
	if err := checkNonSymlinkFile(backupPath, true); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(destPath); err == nil {
		return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict, fmt.Sprintf("restore destination %q already exists", destPath))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat restore destination", err)
	}
	if expectedDigest != "" {
		actual, err := sha256File(backupPath)
		if err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "hash backup source", err)
		}
		if actual != expectedDigest {
			return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("backup checksum mismatch: got %s want %s", actual, expectedDigest))
		}
	}
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create restore dir", err)
	}
	tmp, err := os.CreateTemp(dir, ".eventum-restore-*.tmp")
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create restore temp file", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	src, err := os.Open(backupPath)
	if err != nil {
		_ = tmp.Close()
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonNotFound, "open backup source", err)
	}
	if _, err := io.Copy(tmp, src); err != nil {
		_ = src.Close()
		_ = tmp.Close()
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "copy backup file", err)
	}
	_ = src.Close()
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "sync restored file", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "close restored file", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "chmod restored file", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "rename restored file", err)
	}
	cleanup = false

	st, err := Open(ctx, destPath, opts)
	if err != nil {
		_ = os.Remove(destPath)
		return nil, err
	}
	if err := st.SetRuntimeState(ctx, "paused", "true", st.clock.Now().UTC()); err != nil {
		_ = st.Close()
		_ = os.Remove(destPath)
		_ = os.Remove(destPath + "-wal")
		_ = os.Remove(destPath + "-shm")
		return nil, err
	}
	return st, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEffectRow(r rowScanner) (contract.EffectRecord, error) {
	var rec contract.EffectRecord
	var leaseUntilStr, nbStr, deadStr, cmdJSON, createdStr, updatedStr string
	var cancelFlag int
	if err := r.Scan(
		&rec.EffectKey, &rec.RunKey, &rec.Namespace, &rec.StepID, &rec.Iteration, &rec.MemberID, &rec.Attempt,
		&rec.TargetID, &rec.TargetDigest, &rec.Status, &rec.LeaseOwner, &rec.LeaseEpoch, &leaseUntilStr,
		&rec.Handle, &nbStr, &deadStr, &cancelFlag, &rec.Reason, &rec.ReceiptRef, &rec.OutputDigest,
		&cmdJSON, &createdStr, &updatedStr,
	); err != nil {
		return contract.EffectRecord{}, err
	}
	rec.CancelReq = cancelFlag != 0
	rec.CommandJSON = []byte(cmdJSON)
	if leaseUntilStr != "" {
		if t, err := contract.ParseUTC(leaseUntilStr); err == nil {
			rec.LeaseUntil = &t
		}
	}
	if t, err := contract.ParseUTC(nbStr); err == nil {
		rec.NotBefore = t
	}
	if t, err := contract.ParseUTC(deadStr); err == nil {
		rec.DeadlineAt = t
	}
	if t, err := contract.ParseUTC(createdStr); err == nil {
		rec.CreatedAt = t
	}
	if t, err := contract.ParseUTC(updatedStr); err == nil {
		rec.UpdatedAt = t
	}
	return rec, nil
}

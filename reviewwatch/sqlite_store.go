package reviewwatch

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	_ "modernc.org/sqlite"
)

const sqliteTimeFormat = "2006-01-02T15:04:05.000000000Z"

// SQLiteOptions configures a durable embedded SQLiteStore for reviewwatch.
type SQLiteOptions struct {
	Clock         contract.Clock
	CrashHook     CrashHook
	BusyTimeoutMS int
}

// SQLiteStore persists review cursors, deduplicated processed events,
// obligations (including probe budgets and negative holds), repair intents,
// and operator decisions in a single-writer WAL SQLite database with
// synchronous=FULL. Transactions are strictly scoped to storage reads/writes
// and are NEVER held across Watch & Repair Port I/O.
type SQLiteStore struct {
	mu        sync.Mutex
	path      string
	db        *sql.DB
	clock     contract.Clock
	crashHook CrashHook
	closed    bool
}

// OpenSQLite opens (or creates) a symlink-safe WAL SQLite store at path.
func OpenSQLite(ctx context.Context, path string, opts SQLiteOptions) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "reviewwatch store path must not be empty")
	}
	if err := checkNonSymlink(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create reviewwatch store directory", err)
	}
	busyMS := opts.BusyTimeoutMS
	if busyMS <= 0 {
		busyMS = 5000
	}
	clk := opts.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	dsn := fmt.Sprintf("file:%s?mode=rwc&_pragma=foreign_keys(1)&_pragma=busy_timeout(%d)", absPath, busyMS)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open reviewwatch sqlite", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := configureReviewWatchSQLite(ctx, db, busyMS); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return &SQLiteStore{
		path:      path,
		db:        db,
		clock:     clk,
		crashHook: opts.CrashHook,
	}, nil
}

func checkNonSymlink(path string) error {
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Lstat(candidate)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink store path %q", candidate))
		}
	}
	return nil
}

func configureReviewWatchSQLite(ctx context.Context, db *sql.DB, busyMS int) error {
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable foreign_keys", err)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout = %d`, busyMS)); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set busy_timeout", err)
	}
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable WAL", err)
	}
	if strings.ToLower(mode) != "wal" {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("expected WAL mode, got %q", mode))
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set synchronous=FULL", err)
	}
	const ddl = `
CREATE TABLE IF NOT EXISTS review_cursors (
	scope_key TEXT PRIMARY KEY,
	cursor TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS processed_events (
	event_key TEXT PRIMARY KEY,
	event_digest TEXT NOT NULL,
	processed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_obligations (
	slot_key TEXT PRIMARY KEY,
	swarm_id TEXT NOT NULL,
	state TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_obligations_swarm ON review_obligations(swarm_id);
CREATE TABLE IF NOT EXISTS repair_intents (
	effect_key TEXT PRIMARY KEY,
	canonical_digest TEXT NOT NULL,
	swarm_id TEXT NOT NULL,
	slot_key TEXT NOT NULL,
	status TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_repair_intents_swarm_status ON repair_intents(swarm_id, status);
CREATE TABLE IF NOT EXISTS decision_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	slot_key TEXT NOT NULL,
	swarm_id TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	evaluated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decision_logs_swarm ON decision_logs(swarm_id);
CREATE INDEX IF NOT EXISTS idx_decision_logs_swarm_id ON decision_logs(swarm_id, id);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "init reviewwatch schema", err)
	}
	return nil
}

// SetCrashHook sets or clears crash fault injection dynamically.
func (s *SQLiteStore) SetCrashHook(hook CrashHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.crashHook = hook
}

func (s *SQLiteStore) checkCrash(ctx context.Context, pt CrashPoint, key string) error {
	s.mu.Lock()
	h := s.crashHook
	s.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(ctx, pt, key)
}

func (s *SQLiteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.db.Close()
}

func (s *SQLiteStore) LoadCursor(ctx context.Context, scopeKey string) (nectere.ReviewCursor, bool, error) {
	var cur string
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM review_cursors WHERE scope_key = ?`, scopeKey).Scan(&cur)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "load review cursor", err)
	}
	return nectere.ReviewCursor(cur), true, nil
}

func (s *SQLiteStore) SaveCursor(ctx context.Context, scopeKey string, cursor nectere.ReviewCursor, updatedAt time.Time) error {
	if err := s.checkCrash(ctx, CrashBeforeCursorSave, scopeKey); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO review_cursors(scope_key, cursor, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(scope_key) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at`,
		scopeKey, string(cursor), updatedAt.UTC().Format(sqliteTimeFormat))
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "save review cursor", err)
	}
	return nil
}

func (s *SQLiteStore) MarkEventProcessed(ctx context.Context, sourceID string, cursor nectere.ReviewCursor, eventDigest string, processedAt time.Time) (bool, error) {
	eventKey := fmt.Sprintf("%s|%s", sourceID, string(cursor))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "begin mark processed", err)
	}
	defer func() { _ = tx.Rollback() }()

	var prevDigest string
	err = tx.QueryRowContext(ctx, `SELECT event_digest FROM processed_events WHERE event_key = ?`, eventKey).Scan(&prevDigest)
	if err == nil {
		_ = tx.Commit()
		if prevDigest != "" && eventDigest != "" && prevDigest != eventDigest {
			return false, contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
				fmt.Sprintf("duplicate source cursor %q digest mismatch", eventKey))
		}
		return true, nil
	}
	if err != sql.ErrNoRows {
		return false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query processed event", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO processed_events(event_key, event_digest, processed_at) VALUES(?, ?, ?)`,
		eventKey, eventDigest, processedAt.UTC().Format(sqliteTimeFormat)); err != nil {
		return false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "insert processed event", err)
	}
	if err := tx.Commit(); err != nil {
		return false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "commit processed event", err)
	}
	if err := s.checkCrash(ctx, CrashAfterEventIngest, eventKey); err != nil {
		return false, err
	}
	return false, nil
}

func (s *SQLiteStore) GetObligation(ctx context.Context, slotKey string) (ReviewObligation, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT payload_json FROM review_obligations WHERE slot_key = ?`, slotKey).Scan(&raw)
	if err == sql.ErrNoRows {
		return ReviewObligation{}, false, nil
	}
	if err != nil {
		return ReviewObligation{}, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "get review obligation", err)
	}
	var ob ReviewObligation
	if err := json.Unmarshal([]byte(raw), &ob); err != nil {
		return ReviewObligation{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode review obligation", err)
	}
	return cloneObligation(ob), true, nil
}

func (s *SQLiteStore) UpsertObligation(ctx context.Context, ob ReviewObligation) error {
	raw, err := json.Marshal(ob)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "encode review obligation", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO review_obligations(slot_key, swarm_id, state, payload_json, updated_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(slot_key) DO UPDATE SET swarm_id = excluded.swarm_id, state = excluded.state, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
		ob.SlotKey, ob.Subject.SwarmID, string(ob.State), string(raw), ob.UpdatedAt.UTC().Format(sqliteTimeFormat))
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "upsert review obligation", err)
	}
	return s.checkCrash(ctx, CrashAfterObligationUpsert, ob.SlotKey)
}

func (s *SQLiteStore) ListObligations(ctx context.Context, swarmID string) ([]ReviewObligation, error) {
	query := `SELECT payload_json FROM review_obligations`
	var args []any
	if swarmID != "" {
		query += ` WHERE swarm_id = ?`
		args = append(args, swarmID)
	}
	query += ` ORDER BY slot_key ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "list review obligations", err)
	}
	defer rows.Close()
	var out []ReviewObligation
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "scan review obligation", err)
		}
		var ob ReviewObligation
		if err := json.Unmarshal([]byte(raw), &ob); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode review obligation", err)
		}
		out = append(out, cloneObligation(ob))
	}
	if err := rows.Err(); err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "iterate review obligations", err)
	}
	return out, nil
}

func (s *SQLiteStore) SaveRepairIntent(ctx context.Context, intent RepairIntent) error {
	if intent.Status == IntentResolved || intent.Status == IntentSuperseded {
		if err := s.checkCrash(ctx, CrashBeforeIntentResolve, intent.EffectKey); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "encode repair intent", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "begin save repair intent", err)
	}
	defer func() { _ = tx.Rollback() }()

	var prevDigest string
	err = tx.QueryRowContext(ctx, `SELECT canonical_digest FROM repair_intents WHERE effect_key = ?`, intent.EffectKey).Scan(&prevDigest)
	if err == nil {
		if prevDigest != intent.CanonicalDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("repair intent %q canonical digest mismatch", intent.EffectKey))
		}
	} else if err != sql.ErrNoRows {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query repair intent", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO repair_intents(effect_key, canonical_digest, swarm_id, slot_key, status, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(effect_key) DO UPDATE SET status = excluded.status, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
		intent.EffectKey, intent.CanonicalDigest, intent.SwarmID, intent.SlotKey, string(intent.Status), string(raw), intent.UpdatedAt.UTC().Format(sqliteTimeFormat)); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "upsert repair intent", err)
	}
	if err := tx.Commit(); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "commit repair intent", err)
	}
	if intent.Status == IntentPrepared {
		return s.checkCrash(ctx, CrashAfterIntentSave, intent.EffectKey)
	}
	return nil
}

func (s *SQLiteStore) SaveRepairIntentAndObligation(ctx context.Context, intent RepairIntent, ob ReviewObligation) error {
	if intent.Status == IntentResolved || intent.Status == IntentSuperseded {
		if err := s.checkCrash(ctx, CrashBeforeIntentResolve, intent.EffectKey); err != nil {
			return err
		}
	}
	rawIntent, err := json.Marshal(intent)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "encode repair intent", err)
	}
	rawOb, err := json.Marshal(ob)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "encode review obligation", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "begin save repair intent and obligation", err)
	}
	defer func() { _ = tx.Rollback() }()

	var prevDigest string
	err = tx.QueryRowContext(ctx, `SELECT canonical_digest FROM repair_intents WHERE effect_key = ?`, intent.EffectKey).Scan(&prevDigest)
	if err == nil {
		if prevDigest != intent.CanonicalDigest {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("repair intent %q canonical digest mismatch", intent.EffectKey))
		}
	} else if err != sql.ErrNoRows {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query repair intent", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO repair_intents(effect_key, canonical_digest, swarm_id, slot_key, status, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(effect_key) DO UPDATE SET status = excluded.status, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
		intent.EffectKey, intent.CanonicalDigest, intent.SwarmID, intent.SlotKey, string(intent.Status), string(rawIntent), intent.UpdatedAt.UTC().Format(sqliteTimeFormat)); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "upsert repair intent", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO review_obligations(slot_key, swarm_id, state, payload_json, updated_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(slot_key) DO UPDATE SET swarm_id = excluded.swarm_id, state = excluded.state, payload_json = excluded.payload_json, updated_at = excluded.updated_at`,
		ob.SlotKey, ob.Subject.SwarmID, string(ob.State), string(rawOb), ob.UpdatedAt.UTC().Format(sqliteTimeFormat)); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "upsert review obligation", err)
	}
	if err := tx.Commit(); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "commit repair intent and obligation", err)
	}
	if intent.Status == IntentPrepared {
		return s.checkCrash(ctx, CrashAfterIntentSave, intent.EffectKey)
	}
	return nil
}

func (s *SQLiteStore) GetRepairIntent(ctx context.Context, effectKey string) (RepairIntent, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT payload_json FROM repair_intents WHERE effect_key = ?`, effectKey).Scan(&raw)
	if err == sql.ErrNoRows {
		return RepairIntent{}, false, nil
	}
	if err != nil {
		return RepairIntent{}, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "get repair intent", err)
	}
	var intent RepairIntent
	if err := json.Unmarshal([]byte(raw), &intent); err != nil {
		return RepairIntent{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode repair intent", err)
	}
	return cloneIntent(intent), true, nil
}

func (s *SQLiteStore) FindPendingRepairIntent(ctx context.Context, swarmID, taskName, slotID string, epoch uint64) (RepairIntent, bool, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT payload_json FROM repair_intents WHERE swarm_id = ? AND status IN (?, ?) ORDER BY updated_at ASC, effect_key ASC`,
		swarmID, string(IntentPrepared), string(IntentSentUnknown))
	if err != nil {
		return RepairIntent{}, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "find pending repair intent", err)
	}
	defer rows.Close()

	var matches []RepairIntent
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return RepairIntent{}, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "scan pending repair intent", err)
		}
		var in RepairIntent
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			return RepairIntent{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode pending repair intent", err)
		}
		if in.Request.Subject.TaskName == taskName && in.Request.Slot.SlotID == slotID && in.Request.ExpectedEpoch == epoch {
			matches = append(matches, cloneIntent(in))
		}
	}
	if err := rows.Err(); err != nil {
		return RepairIntent{}, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "iterate pending repair intents", err)
	}
	if len(matches) == 0 {
		return RepairIntent{}, false, nil
	}
	slices.SortFunc(matches, func(a, b RepairIntent) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		if a.EffectKey < b.EffectKey {
			return -1
		}
		if a.EffectKey > b.EffectKey {
			return 1
		}
		return 0
	})
	return matches[0], true, nil
}

func (s *SQLiteStore) ListRepairIntents(ctx context.Context, swarmID string) ([]RepairIntent, error) {
	query := `SELECT payload_json FROM repair_intents`
	var args []any
	if swarmID != "" {
		query += ` WHERE swarm_id = ?`
		args = append(args, swarmID)
	}
	query += ` ORDER BY effect_key ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "list repair intents", err)
	}
	defer rows.Close()
	var out []RepairIntent
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "scan repair intent", err)
		}
		var in RepairIntent
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode repair intent", err)
		}
		out = append(out, cloneIntent(in))
	}
	return out, rows.Err()
}

func (s *SQLiteStore) AppendDecisionLog(ctx context.Context, rec DecisionRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "encode decision record", err)
	}
	swarmID, _, _ := strings.Cut(rec.SlotKey, "|")
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO decision_logs(slot_key, swarm_id, payload_json, evaluated_at) VALUES(?, ?, ?, ?)`,
		rec.SlotKey, swarmID, string(raw), rec.EvaluatedAt.UTC().Format(sqliteTimeFormat))
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "append decision log", err)
	}
	return nil
}

// PruneDecisionLogs retains at most maxPerSwarm newest decision_logs rows per
// swarm (deleting strictly older rows in a bounded pass) and returns the number
// of rows removed. Passing maxPerSwarm <= 0 is a no-op.
func (s *SQLiteStore) PruneDecisionLogs(ctx context.Context, maxPerSwarm int) (int64, error) {
	if maxPerSwarm <= 0 {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT swarm_id, COUNT(*) FROM decision_logs GROUP BY swarm_id HAVING COUNT(*) > ?`, maxPerSwarm)
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query decision_logs counts", err)
	}
	var overs []string
	for rows.Next() {
		var sid string
		var cnt int64
		if err := rows.Scan(&sid, &cnt); err != nil {
			_ = rows.Close()
			return 0, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "scan decision_logs count", err)
		}
		overs = append(overs, sid)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "iterate decision_logs counts", err)
	}
	_ = rows.Close()

	const pruneBatchSize = 50000
	var totalDeleted int64
	for _, sid := range overs {
		var cutoffID int64
		err := s.db.QueryRowContext(ctx,
			`SELECT id FROM decision_logs WHERE swarm_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?`,
			sid, maxPerSwarm-1).Scan(&cutoffID)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return totalDeleted, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "find decision_logs cutoff", err)
		}
		for {
			if ctx.Err() != nil {
				return totalDeleted, contract.WrapError(contract.ErrKindTransient, contract.ReasonDeadlineExceeded, "prune decision_logs cancelled", ctx.Err())
			}
			res, err := s.db.ExecContext(ctx,
				`DELETE FROM decision_logs WHERE id IN (SELECT id FROM decision_logs WHERE swarm_id = ? AND id < ? ORDER BY id ASC LIMIT ?)`,
				sid, cutoffID, pruneBatchSize)
			if err != nil {
				return totalDeleted, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "delete old decision_logs", err)
			}
			n, _ := res.RowsAffected()
			if n <= 0 {
				break
			}
			totalDeleted += n
			if n < pruneBatchSize {
				break
			}
		}
	}
	if totalDeleted >= 10000 && ctx.Err() == nil {
		if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
			return totalDeleted, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "vacuum after pruning decision_logs", err)
		}
	}
	if totalDeleted > 0 && ctx.Err() == nil {
		if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return totalDeleted, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "checkpoint wal after pruning decision_logs", err)
		}
	}
	return totalDeleted, nil
}

func (s *SQLiteStore) ListDecisionLogs(ctx context.Context, swarmID string) ([]DecisionRecord, error) {
	query := `SELECT payload_json FROM decision_logs`
	var args []any
	if swarmID != "" {
		query += ` WHERE swarm_id = ?`
		args = append(args, swarmID)
	}
	query += ` ORDER BY id ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "list decision logs", err)
	}
	defer rows.Close()
	var out []DecisionRecord
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "scan decision log", err)
		}
		var rec DecisionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode decision log", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

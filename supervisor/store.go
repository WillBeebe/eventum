package supervisor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/reviewwatch"
	_ "modernc.org/sqlite"
)

const (
	sqliteTimeFormat        = "2006-01-02T15:04:05.000000000Z"
	supervisorApplicationID = 0x45565453 // "EVTS"
	supervisorSchemaVersion = 1
	defaultRecentLimit      = 25
	defaultExplainLogLimit  = 50
)

// StoreOptions configures Store opening.
type StoreOptions struct {
	Clock                contract.Clock
	BusyTimeoutMS        int
	ShadowMode           bool
	ApplyShadowOnStartup bool
}

// Store is the single-writer WAL SQLite store for Eventumd Supervisor Phase 2.
// It enforces symlink refusal (Lstat + O_NOFOLLOW), exclusive cross-process flock,
// monotonic lease epoch fencing, hash-chained append-only decision_log,
// idempotent EffectKey outbox, bounded attempt latches, and persisted control state.
type Store struct {
	mu         sync.Mutex
	path       string
	lockPath   string
	lock       *flockHandle
	db         *sql.DB
	clock      contract.Clock
	leaseEpoch uint64
	closed     bool
}

// OpenStore opens (or initializes) the single-writer WAL SQLite supervisor store.
func OpenStore(ctx context.Context, path string, opts StoreOptions) (*Store, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(path) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor db path must not be empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve supervisor db path", err)
	}
	dir := filepath.Dir(absPath)
	if err := ensurePrivateDir(dir, "supervisor store directory"); err != nil {
		return nil, err
	}

	lockPath := absPath + ".lock"
	if err := rejectSymlinksAndVerifyFiles(false, absPath, absPath+"-wal", absPath+"-shm", absPath+"-journal", lockPath); err != nil {
		return nil, err
	}

	lk, err := acquireLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	cleanupLock := true
	defer func() {
		if cleanupLock {
			_ = lk.Release()
		}
	}()

	if err := rejectSymlinksAndVerifyFiles(false, absPath, absPath+"-wal", absPath+"-shm", absPath+"-journal"); err != nil {
		return nil, err
	}
	if err := precreatePrivateDBFile(absPath); err != nil {
		return nil, err
	}

	busyMS := opts.BusyTimeoutMS
	if busyMS <= 0 {
		busyMS = 5000
	}
	clk := opts.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}

	dsn := fmt.Sprintf("file:%s?mode=rwc&_pragma=foreign_keys(1)&_pragma=busy_timeout(%d)", absPath, busyMS)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open supervisor sqlite", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := configureSupervisorSQLite(ctx, db, busyMS); err != nil {
		_ = db.Close()
		return nil, err
	}

	nowStr := clk.Now().UTC().Format(sqliteTimeFormat)
	epoch, err := initAndBumpLeaseEpoch(ctx, db, opts, nowStr)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(absPath, 0o600)

	cleanupLock = false
	return &Store{
		path:       absPath,
		lockPath:   lockPath,
		lock:       lk,
		db:         db,
		clock:      clk,
		leaseEpoch: epoch,
	}, nil
}

func configureSupervisorSQLite(ctx context.Context, db *sql.DB, busyMS int) error {
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable foreign_keys", err)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout = %d`, busyMS)); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set busy_timeout", err)
	}
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable WAL mode", err)
	}
	if strings.ToLower(mode) != "wal" {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("expected WAL journal_mode, got %q", mode))
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set synchronous=FULL", err)
	}
	var syncVal int
	if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncVal); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "verify synchronous", err)
	}
	if syncVal != 2 {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("expected synchronous=FULL (2), got %d", syncVal))
	}

	var appID, userVer int
	if err := db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read application_id", err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVer); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read user_version", err)
	}
	if appID != 0 && appID != supervisorApplicationID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("unexpected SQLite application_id 0x%x", appID))
	}
	if userVer > supervisorSchemaVersion {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("unsupported supervisor schema user_version %d > %d", userVer, supervisorSchemaVersion))
	}

	if appID == 0 {
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d`, supervisorApplicationID)); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set application_id", err)
		}
	}

	const ddl = `
CREATE TABLE IF NOT EXISTS lease_meta (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	lease_epoch INTEGER NOT NULL,
	holder_pid  INTEGER NOT NULL,
	acquired_at TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS control_state (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	paused          INTEGER NOT NULL DEFAULT 0,
	shadow_mode     INTEGER NOT NULL DEFAULT 1,
	tick_count      INTEGER NOT NULL DEFAULT 0,
	last_tick_at    TEXT    NOT NULL DEFAULT '',
	last_tick_error TEXT    NOT NULL DEFAULT '',
	updated_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS decision_log (
	seq           INTEGER PRIMARY KEY,
	prev_hash     TEXT    NOT NULL,
	entry_hash    TEXT    NOT NULL,
	recorded_at   TEXT    NOT NULL,
	lease_epoch   INTEGER NOT NULL,
	tick          INTEGER NOT NULL,
	swarm_id      TEXT    NOT NULL,
	obligation_id TEXT    NOT NULL,
	watcher       TEXT    NOT NULL,
	action        TEXT    NOT NULL,
	reason_code   TEXT    NOT NULL,
	generation    INTEGER NOT NULL,
	epoch         INTEGER NOT NULL,
	effect_key    TEXT    NOT NULL,
	shadow        INTEGER NOT NULL,
	dispatched    INTEGER NOT NULL,
	payload_json  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_supervisor_decision_swarm ON decision_log(swarm_id, seq);

CREATE TABLE IF NOT EXISTS effect_outbox (
	effect_key       TEXT    PRIMARY KEY,
	swarm_id         TEXT    NOT NULL,
	obligation_id    TEXT    NOT NULL,
	generation       INTEGER NOT NULL,
	epoch            INTEGER NOT NULL,
	watcher          TEXT    NOT NULL,
	action           TEXT    NOT NULL,
	target_kind      TEXT    NOT NULL,
	status           TEXT    NOT NULL,
	attempt_count    INTEGER NOT NULL DEFAULT 0,
	last_http_status INTEGER NOT NULL DEFAULT 0,
	last_error_code  TEXT    NOT NULL DEFAULT '',
	payload_json     TEXT    NOT NULL,
	created_at       TEXT    NOT NULL,
	updated_at       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_supervisor_outbox_swarm ON effect_outbox(swarm_id, status);

CREATE TABLE IF NOT EXISTS attempt_latches (
	swarm_id         TEXT    NOT NULL,
	obligation_id    TEXT    NOT NULL,
	generation       INTEGER NOT NULL,
	epoch            INTEGER NOT NULL,
	attempt_count    INTEGER NOT NULL DEFAULT 0,
	dead_lettered    INTEGER NOT NULL DEFAULT 0,
	last_http_status INTEGER NOT NULL DEFAULT 0,
	last_error_code  TEXT    NOT NULL DEFAULT '',
	updated_at       TEXT    NOT NULL,
	PRIMARY KEY(swarm_id, obligation_id, generation, epoch)
);

CREATE TABLE IF NOT EXISTS watcher_states (
	scope_key  TEXT PRIMARY KEY,
	watcher    TEXT NOT NULL,
	swarm_id   TEXT NOT NULL,
	state_json TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_supervisor_watcher_swarm ON watcher_states(swarm_id, watcher);

CREATE TABLE IF NOT EXISTS rate_buckets (
	bucket_key     TEXT    PRIMARY KEY,
	credit_ns      INTEGER NOT NULL,
	last_refill_ns INTEGER NOT NULL,
	updated_at     TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_snapshots (
	swarm_id         TEXT    PRIMARY KEY,
	status           TEXT    NOT NULL,
	paused           INTEGER NOT NULL,
	depth            INTEGER NOT NULL,
	parent_swarm_id  TEXT    NOT NULL,
	bridge_state     TEXT    NOT NULL,
	obligation_count INTEGER NOT NULL,
	last_seen_at     TEXT    NOT NULL
);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "init supervisor schema", err)
	}
	if err := ensureReviewWatchSchema(ctx, db); err != nil {
		return err
	}
	if userVer < supervisorSchemaVersion {
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, supervisorSchemaVersion)); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set user_version", err)
		}
	}
	return nil
}

func initAndBumpLeaseEpoch(ctx context.Context, db *sql.DB, opts StoreOptions, nowStr string) (uint64, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "acquire lease init conn", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "begin lease init tx", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	if _, err := conn.ExecContext(ctx,
		`UPDATE effect_outbox SET status = ?, updated_at = ? WHERE status = ? AND last_http_status = 404`,
		string(OutboxNotFound404), nowStr, string(OutboxPending)); err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "backfill 404 outbox rows", err)
	}

	var prevEpoch int64
	err = conn.QueryRowContext(ctx, `SELECT lease_epoch FROM lease_meta WHERE id = 1`).Scan(&prevEpoch)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read lease_epoch", err)
	}
	nextEpoch := uint64(prevEpoch) + 1
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO lease_meta(id, lease_epoch, holder_pid, acquired_at) VALUES(1, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET lease_epoch = excluded.lease_epoch, holder_pid = excluded.holder_pid, acquired_at = excluded.acquired_at`,
		int64(nextEpoch), os.Getpid(), nowStr); err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "update lease_epoch", err)
	}

	var existingPaused, existingShadow int
	var existingTick int64
	var existingLastTickAt, existingLastErr string
	err = conn.QueryRowContext(ctx, `SELECT paused, shadow_mode, tick_count, last_tick_at, last_tick_error FROM control_state WHERE id = 1`).
		Scan(&existingPaused, &existingShadow, &existingTick, &existingLastTickAt, &existingLastErr)
	if errors.Is(err, sql.ErrNoRows) {
		shadowInt := 1
		if !opts.ShadowMode && opts.ApplyShadowOnStartup {
			shadowInt = 0
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO control_state(id, paused, shadow_mode, tick_count, last_tick_at, last_tick_error, updated_at)
			 VALUES(1, 0, ?, 0, '', '', ?)`,
			shadowInt, nowStr); err != nil {
			return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "insert control_state", err)
		}
	} else if err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "query control_state", err)
	} else if opts.ApplyShadowOnStartup {
		shadowInt := 0
		if opts.ShadowMode {
			shadowInt = 1
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE control_state SET shadow_mode = ?, updated_at = ? WHERE id = 1`,
			shadowInt, nowStr); err != nil {
			return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "update control_state shadow_mode", err)
		}
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "commit lease init tx", err)
	}
	committed = true
	return nextEpoch, nil
}

// Path returns the resolved absolute database path.
func (s *Store) Path() string { return s.path }

// LockPath returns the exclusive flock file path.
func (s *Store) LockPath() string { return s.lockPath }

// LeaseEpoch returns the monotonic writer lease epoch acquired on OpenStore.
func (s *Store) LeaseEpoch() uint64 { return s.leaseEpoch }

// Close cleanly closes SQLite and releases the exclusive flock without unlinking the lock file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var dbErr error
	if s.db != nil {
		dbErr = s.db.Close()
	}
	var lockErr error
	if s.lock != nil {
		lockErr = s.lock.Release()
	}
	if dbErr != nil {
		return dbErr
	}
	return lockErr
}

func (s *Store) withWriteTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "acquire sqlite conn", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "begin immediate tx", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var currentEpoch int64
	if err := conn.QueryRowContext(ctx, `SELECT lease_epoch FROM lease_meta WHERE id = 1`).Scan(&currentEpoch); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "verify lease_epoch", err)
	}
	if uint64(currentEpoch) != s.leaseEpoch {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("fenced writer lease epoch %d != active epoch %d", s.leaseEpoch, currentEpoch))
	}

	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "commit tx", err)
	}
	committed = true
	return nil
}

// GetControlState loads the persisted control state and lease epoch.
func (s *Store) GetControlState(ctx context.Context) (ControlState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ControlState{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	var st ControlState
	var paused, shadow int
	var epoch, tick int64
	if err := s.db.QueryRowContext(ctx, `SELECT lease_epoch FROM lease_meta WHERE id = 1`).Scan(&epoch); err != nil {
		return ControlState{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "load lease_epoch", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT paused, shadow_mode, tick_count, last_tick_at, last_tick_error, updated_at FROM control_state WHERE id = 1`).
		Scan(&paused, &shadow, &tick, &st.LastTickAt, &st.LastTickError, &st.UpdatedAt); err != nil {
		return ControlState{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "load control_state", err)
	}
	st.LeaseEpoch = uint64(epoch)
	st.Paused = paused != 0
	st.ShadowMode = shadow != 0
	st.TickCount = uint64(tick)
	return st, nil
}

// SetPaused updates and persists the paused flag.
func (s *Store) SetPaused(ctx context.Context, paused bool, now time.Time) (ControlState, error) {
	nowStr := now.UTC().Format(sqliteTimeFormat)
	val := 0
	if paused {
		val = 1
	}
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE control_state SET paused = ?, updated_at = ? WHERE id = 1`, val, nowStr)
		return err
	})
	if err != nil {
		return ControlState{}, err
	}
	return s.GetControlState(ctx)
}

// SetShadowMode updates and persists the shadow_mode flag.
func (s *Store) SetShadowMode(ctx context.Context, shadow bool, now time.Time) (ControlState, error) {
	nowStr := now.UTC().Format(sqliteTimeFormat)
	val := 0
	if shadow {
		val = 1
	}
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE control_state SET shadow_mode = ?, updated_at = ? WHERE id = 1`, val, nowStr)
		return err
	})
	if err != nil {
		return ControlState{}, err
	}
	return s.GetControlState(ctx)
}

// RecordTickMetadata persists tick counter, last_tick_at, and last_tick_error.
func (s *Store) RecordTickMetadata(ctx context.Context, tick uint64, tickAt time.Time, lastErr string) error {
	nowStr := tickAt.UTC().Format(sqliteTimeFormat)
	if len(lastErr) > 512 {
		lastErr = lastErr[:512]
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`UPDATE control_state SET tick_count = ?, last_tick_at = ?, last_tick_error = ?, updated_at = ? WHERE id = 1`,
			int64(tick), nowStr, lastErr, nowStr)
		return err
	})
}

// AppendDecision atomically appends a SHA-256 hash-chained row into decision_log.
func (s *Store) AppendDecision(ctx context.Context, entry DecisionLogEntry) (DecisionLogEntry, error) {
	if strings.TrimSpace(entry.SwarmID) == "" {
		entry.SwarmID = ControlSwarmID
	}
	if strings.TrimSpace(string(entry.Watcher)) == "" {
		entry.Watcher = WatcherSupervisor
	}
	if strings.TrimSpace(entry.Action) == "" {
		return DecisionLogEntry{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "decision_log entry requires action")
	}
	if strings.TrimSpace(entry.PayloadJSON) == "" {
		entry.PayloadJSON = "{}"
	}
	if entry.RecordedAt == "" {
		entry.RecordedAt = s.clock.Now().UTC().Format(sqliteTimeFormat)
	}

	var saved DecisionLogEntry
	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		var lastSeq int64
		var lastHash string
		err := conn.QueryRowContext(ctx, `SELECT seq, entry_hash FROM decision_log ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &lastHash)
		if errors.Is(err, sql.ErrNoRows) {
			entry.Seq = 1
			entry.PrevHash = GenesisHash
		} else if err != nil {
			return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query decision_log tip", err)
		} else {
			entry.Seq = uint64(lastSeq) + 1
			entry.PrevHash = lastHash
		}
		entry.LeaseEpoch = s.leaseEpoch
		entry.EntryHash = computeDecisionEntryHash(entry)

		shadowInt, dispatchedInt := 0, 0
		if entry.Shadow {
			shadowInt = 1
		}
		if entry.Dispatched {
			dispatchedInt = 1
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO decision_log(
				seq, prev_hash, entry_hash, recorded_at, lease_epoch, tick,
				swarm_id, obligation_id, watcher, action, reason_code,
				generation, epoch, effect_key, shadow, dispatched, payload_json
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			int64(entry.Seq), entry.PrevHash, entry.EntryHash, entry.RecordedAt,
			int64(entry.LeaseEpoch), int64(entry.Tick), entry.SwarmID, entry.ObligationID,
			string(entry.Watcher), entry.Action, entry.ReasonCode,
			int64(entry.Generation), int64(entry.Epoch), entry.EffectKey,
			shadowInt, dispatchedInt, entry.PayloadJSON); err != nil {
			return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "insert decision_log entry", err)
		}
		saved = entry
		return nil
	})
	return saved, err
}

// ListDecisions returns decision_log entries filtered optionally by swarmID (ordered newest or oldest).
func (s *Store) ListDecisions(ctx context.Context, swarmID string, limit int, newestFirst bool) ([]DecisionLogEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	return queryDecisions(ctx, s.db, swarmID, limit, newestFirst)
}

func queryDecisions(ctx context.Context, db *sql.DB, swarmID string, limit int, newestFirst bool) ([]DecisionLogEntry, error) {
	var args []any
	q := `SELECT seq, prev_hash, entry_hash, recorded_at, lease_epoch, tick,
		swarm_id, obligation_id, watcher, action, reason_code,
		generation, epoch, effect_key, shadow, dispatched, payload_json
		FROM decision_log`
	if swarmID != "" {
		q += ` WHERE swarm_id = ?`
		args = append(args, swarmID)
	}
	if newestFirst {
		q += ` ORDER BY seq DESC`
	} else {
		q += ` ORDER BY seq ASC`
	}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "query decision_log", err)
	}
	defer rows.Close()

	var out []DecisionLogEntry
	for rows.Next() {
		rec, err := scanDecisionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "iterate decision_log", err)
	}
	return out, nil
}

func scanDecisionRow(scanner interface{ Scan(dest ...any) error }) (DecisionLogEntry, error) {
	var rec DecisionLogEntry
	var seq, leaseEpoch, tick, gen, epoch int64
	var watcher string
	var shadowInt, dispatchedInt int
	if err := scanner.Scan(
		&seq, &rec.PrevHash, &rec.EntryHash, &rec.RecordedAt, &leaseEpoch, &tick,
		&rec.SwarmID, &rec.ObligationID, &watcher, &rec.Action, &rec.ReasonCode,
		&gen, &epoch, &rec.EffectKey, &shadowInt, &dispatchedInt, &rec.PayloadJSON,
	); err != nil {
		return DecisionLogEntry{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "scan decision_log row", err)
	}
	if seq < 0 || leaseEpoch < 0 || tick < 0 || gen < 0 || epoch < 0 {
		return DecisionLogEntry{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "negative unsigned counter in decision_log")
	}
	rec.Seq = uint64(seq)
	rec.LeaseEpoch = uint64(leaseEpoch)
	rec.Tick = uint64(tick)
	rec.Watcher = WatcherKind(watcher)
	rec.Generation = uint64(gen)
	rec.Epoch = uint64(epoch)
	rec.Shadow = shadowInt != 0
	rec.Dispatched = dispatchedInt != 0
	return rec, nil
}

// computeDecisionEntryHash computes the deterministic domain-separated SHA-256 hash
// over all immutable columns of a decision_log row.
func computeDecisionEntryHash(rec DecisionLogEntry) string {
	h := sha256.New()
	writeHashField(h, "eventum.supervisor.decision_log/v1")
	writeHashField(h, strconv.FormatUint(rec.Seq, 10))
	writeHashField(h, rec.PrevHash)
	writeHashField(h, rec.RecordedAt)
	writeHashField(h, strconv.FormatUint(rec.LeaseEpoch, 10))
	writeHashField(h, strconv.FormatUint(rec.Tick, 10))
	writeHashField(h, rec.SwarmID)
	writeHashField(h, rec.ObligationID)
	writeHashField(h, string(rec.Watcher))
	writeHashField(h, rec.Action)
	writeHashField(h, rec.ReasonCode)
	writeHashField(h, strconv.FormatUint(rec.Generation, 10))
	writeHashField(h, strconv.FormatUint(rec.Epoch, 10))
	writeHashField(h, rec.EffectKey)
	if rec.Shadow {
		writeHashField(h, "1")
	} else {
		writeHashField(h, "0")
	}
	if rec.Dispatched {
		writeHashField(h, "1")
	} else {
		writeHashField(h, "0")
	}
	writeHashField(h, rec.PayloadJSON)
	return hex.EncodeToString(h.Sum(nil))
}

func writeHashField(h interface{ Write([]byte) (int, error) }, val string) {
	_, _ = fmt.Fprintf(h, "%d:%s|", len(val), val)
}

// VerifyLog performs offline read-only verification of the SHA-256 hash chain,
// strictly monotonic sequence numbers, and row integrity in dbPath without
// requiring a running daemon or acquiring an exclusive flock.
func VerifyLog(dbPath string) (VerifyLogReport, error) {
	rep := VerifyLogReport{
		DBPath:      dbPath,
		GenesisHash: GenesisHash,
		TipHash:     GenesisHash,
	}
	if strings.TrimSpace(dbPath) == "" {
		err := contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "db path must not be empty")
		rep.Error = err.Error()
		return rep, err
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		rep.Error = err.Error()
		return rep, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve db path", err)
	}
	rep.DBPath = absPath

	if err := rejectSymlinksAndVerifyFiles(true, absPath, absPath+"-wal", absPath+"-shm", absPath+"-journal"); err != nil {
		rep.Error = err.Error()
		return rep, err
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", absPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		cerr := contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open sqlite for verify-log", err)
		rep.Error = cerr.Error()
		return rep, cerr
	}
	defer func() { _ = db.Close() }()

	ctx := context.Background()
	rows, err := db.QueryContext(ctx,
		`SELECT seq, prev_hash, entry_hash, recorded_at, lease_epoch, tick,
			swarm_id, obligation_id, watcher, action, reason_code,
			generation, epoch, effect_key, shadow, dispatched, payload_json
		FROM decision_log ORDER BY seq ASC`)
	if err != nil {
		cerr := contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "query decision_log for verification", err)
		rep.Error = cerr.Error()
		return rep, cerr
	}
	defer rows.Close()

	expectedSeq := uint64(1)
	expectedPrevHash := GenesisHash

	for rows.Next() {
		rec, err := scanDecisionRow(rows)
		if err != nil {
			rep.Error = err.Error()
			return rep, err
		}
		if rep.EntriesChecked == 0 {
			rep.FirstSeq = rec.Seq
		}
		if rec.Seq != expectedSeq {
			verr := contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("decision_log seq discontinuity at seq=%d (expected %d)", rec.Seq, expectedSeq))
			rep.Error = verr.Error()
			return rep, verr
		}
		if rec.PrevHash != expectedPrevHash {
			verr := contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("decision_log prev_hash mismatch at seq=%d: got %q expected %q", rec.Seq, rec.PrevHash, expectedPrevHash))
			rep.Error = verr.Error()
			return rep, verr
		}
		wantHash := computeDecisionEntryHash(rec)
		if rec.EntryHash != wantHash {
			verr := contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("decision_log entry_hash tamper detected at seq=%d: got %q computed %q", rec.Seq, rec.EntryHash, wantHash))
			rep.Error = verr.Error()
			return rep, verr
		}

		rep.EntriesChecked++
		rep.LastSeq = rec.Seq
		rep.TipHash = rec.EntryHash
		expectedSeq++
		expectedPrevHash = rec.EntryHash
	}
	if err := rows.Err(); err != nil {
		cerr := contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "iterate decision_log for verification", err)
		rep.Error = cerr.Error()
		return rep, cerr
	}

	rep.Valid = true
	return rep, nil
}

// CheckEffectEligibility checks outbox deduplication and (swarm, obligation, gen, epoch)
// dead-letter latches BEFORE consuming rate-limit tokens or recording an attempt.
func (s *Store) CheckEffectEligibility(ctx context.Context, rec OutboxRecord, maxAttempts int) (eligible bool, existing OutboxRecord, latch AttemptLatch, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, OutboxRecord{}, AttemptLatch{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}

	var foundOutbox bool
	existing, foundOutbox, err = getOutboxByKeyLocked(ctx, s.db, rec.EffectKey)
	if err != nil {
		return false, OutboxRecord{}, AttemptLatch{}, err
	}
	if foundOutbox && existing.Status != OutboxPending {
		return false, existing, AttemptLatch{}, nil
	}

	var foundLatch bool
	latch, foundLatch, err = getAttemptLatchLocked(ctx, s.db, rec.SwarmID, rec.ObligationID, rec.Generation, rec.Epoch)
	if err != nil {
		return false, existing, AttemptLatch{}, err
	}
	if foundLatch && (latch.DeadLettered || latch.AttemptCount >= maxAttempts) {
		return false, existing, latch, nil
	}
	return true, existing, latch, nil
}

// BeginEffectAttempt atomically re-verifies deduplication and bounded attempt
// budget in BEGIN IMMEDIATE, increments attempt_count BEFORE external I/O, and
// writes the pending outbox row.
func (s *Store) BeginEffectAttempt(ctx context.Context, rec OutboxRecord, maxAttempts int, now time.Time) (allowed bool, existing OutboxRecord, latch AttemptLatch, err error) {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	nowStr := now.UTC().Format(sqliteTimeFormat)
	if strings.TrimSpace(rec.PayloadJSON) == "" {
		rec.PayloadJSON = "{}"
	}

	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		ex, foundOutbox, qerr := getOutboxByKeyConn(ctx, conn, rec.EffectKey)
		if qerr != nil {
			return qerr
		}
		if foundOutbox && ex.Status != OutboxPending {
			existing = ex
			allowed = false
			return nil
		}

		lt, foundLatch, lerr := getAttemptLatchConn(ctx, conn, rec.SwarmID, rec.ObligationID, rec.Generation, rec.Epoch)
		if lerr != nil {
			return lerr
		}
		if foundLatch && (lt.DeadLettered || lt.AttemptCount >= maxAttempts) {
			if !lt.DeadLettered {
				lt.DeadLettered = true
				lt.UpdatedAt = nowStr
				if uerr := upsertAttemptLatchConn(ctx, conn, lt); uerr != nil {
					return uerr
				}
			}
			latch = lt
			existing = ex
			allowed = false
			return nil
		}

		nextAttempt := lt.AttemptCount + 1
		lt = AttemptLatch{
			SwarmID:        rec.SwarmID,
			ObligationID:   rec.ObligationID,
			Generation:     rec.Generation,
			Epoch:          rec.Epoch,
			AttemptCount:   nextAttempt,
			DeadLettered:   false,
			LastHTTPStatus: lt.LastHTTPStatus,
			LastErrorCode:  lt.LastErrorCode,
			UpdatedAt:      nowStr,
		}
		if uerr := upsertAttemptLatchConn(ctx, conn, lt); uerr != nil {
			return uerr
		}

		createdAt := nowStr
		if foundOutbox && ex.CreatedAt != "" {
			createdAt = ex.CreatedAt
		}
		rec.Status = OutboxPending
		rec.AttemptCount = ex.AttemptCount + 1
		rec.CreatedAt = createdAt
		rec.UpdatedAt = nowStr
		if uerr := upsertOutboxConn(ctx, conn, rec); uerr != nil {
			return uerr
		}

		existing = rec
		latch = lt
		allowed = true
		return nil
	})
	return allowed, existing, latch, err
}

// CompleteEffectAttempt records the terminal or retryable result of a WatchPort
// mutation call, enforcing dead-letter latching after maxAttempts and fail-closed
// 403/409 recording.
func (s *Store) CompleteEffectAttempt(
	ctx context.Context,
	effectKey string,
	swarmID, obligationID string,
	gen, epoch uint64,
	status OutboxStatus,
	httpStatus int,
	errCode string,
	maxAttempts int,
	now time.Time,
) (AttemptLatch, error) {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	nowStr := now.UTC().Format(sqliteTimeFormat)
	var updatedLatch AttemptLatch

	err := s.withWriteTx(ctx, func(conn *sql.Conn) error {
		lt, _, lerr := getAttemptLatchConn(ctx, conn, swarmID, obligationID, gen, epoch)
		if lerr != nil {
			return lerr
		}
		lt.SwarmID = swarmID
		lt.ObligationID = obligationID
		lt.Generation = gen
		lt.Epoch = epoch
		lt.UpdatedAt = nowStr
		if httpStatus > 0 {
			lt.LastHTTPStatus = httpStatus
		}
		if errCode != "" {
			lt.LastErrorCode = errCode
		}
		if status == OutboxDeadLetter || status == OutboxRejected403 || status == OutboxNotFound404 || status == OutboxConflict409 ||
			(status != OutboxDispatched && lt.AttemptCount >= maxAttempts) {
			lt.DeadLettered = true
			if status == OutboxPending && lt.AttemptCount >= maxAttempts {
				status = OutboxDeadLetter
			}
		}
		if err := upsertAttemptLatchConn(ctx, conn, lt); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE effect_outbox SET status = ?, last_http_status = ?, last_error_code = ?, updated_at = ? WHERE effect_key = ?`,
			string(status), httpStatus, errCode, nowStr, effectKey); err != nil {
			return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "update effect_outbox status", err)
		}
		updatedLatch = lt
		return nil
	})
	return updatedLatch, err
}

// LatchDeadLetter marks (swarm, obligation, gen, epoch) dead-lettered when a
// state machine explicitly emits dead_letter_latch / bridge_escalate.
func (s *Store) LatchDeadLetter(ctx context.Context, swarmID, obligationID string, gen, epoch uint64, errCode string, now time.Time) error {
	nowStr := now.UTC().Format(sqliteTimeFormat)
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		lt, _, err := getAttemptLatchConn(ctx, conn, swarmID, obligationID, gen, epoch)
		if err != nil {
			return err
		}
		lt.SwarmID = swarmID
		lt.ObligationID = obligationID
		lt.Generation = gen
		lt.Epoch = epoch
		lt.DeadLettered = true
		if errCode != "" {
			lt.LastErrorCode = errCode
		}
		lt.UpdatedAt = nowStr
		return upsertAttemptLatchConn(ctx, conn, lt)
	})
}

// IsDeadLetterLatched returns whether (swarm, obligation, gen, epoch) is currently latched.
func (s *Store) IsDeadLetterLatched(ctx context.Context, swarmID, obligationID string, gen, epoch uint64) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	lt, ok, err := getAttemptLatchLocked(ctx, s.db, swarmID, obligationID, gen, epoch)
	if err != nil || !ok {
		return false, err
	}
	return lt.DeadLettered, nil
}

// SaveWatcherState persists JSON state for a watcher scope key.
func (s *Store) SaveWatcherState(ctx context.Context, scopeKey string, watcher WatcherKind, swarmID string, stateVal any, now time.Time) error {
	raw, err := json.Marshal(stateVal)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal watcher state", err)
	}
	nowStr := now.UTC().Format(sqliteTimeFormat)
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO watcher_states(scope_key, watcher, swarm_id, state_json, updated_at) VALUES(?, ?, ?, ?, ?)
			 ON CONFLICT(scope_key) DO UPDATE SET watcher = excluded.watcher, swarm_id = excluded.swarm_id, state_json = excluded.state_json, updated_at = excluded.updated_at`,
			scopeKey, string(watcher), swarmID, string(raw), nowStr)
		return err
	})
}

// LoadWatcherState loads JSON state for a watcher scope key.
func (s *Store) LoadWatcherState(ctx context.Context, scopeKey string, dst any) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT state_json FROM watcher_states WHERE scope_key = ?`, scopeKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "load watcher state", err)
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode watcher state", err)
	}
	return true, nil
}

// SaveSwarmSnapshot upserts a swarm's latest observed metadata.
func (s *Store) SaveSwarmSnapshot(ctx context.Context, snap SwarmSummary) error {
	pausedInt := 0
	if snap.Paused {
		pausedInt = 1
	}
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO swarm_snapshots(swarm_id, status, paused, depth, parent_swarm_id, bridge_state, obligation_count, last_seen_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(swarm_id) DO UPDATE SET
			   status = excluded.status, paused = excluded.paused, depth = excluded.depth,
			   parent_swarm_id = excluded.parent_swarm_id, bridge_state = excluded.bridge_state,
			   obligation_count = excluded.obligation_count, last_seen_at = excluded.last_seen_at`,
			snap.SwarmID, snap.Status, pausedInt, snap.Depth, snap.ParentSwarmID, snap.BridgeState, snap.ObligationCount, snap.LastSeenAt)
		return err
	})
}

// MarkAbsentSwarms transitions persisted non-terminal swarm_snapshots rows that are
// no longer returned by ListSwarms to status "absent" so closed swarms do not linger
// as "active" in operator status reports.
func (s *Store) MarkAbsentSwarms(ctx context.Context, activeIDs map[string]bool) error {
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx, `SELECT swarm_id, status FROM swarm_snapshots`)
		if err != nil {
			return err
		}
		var stale []string
		for rows.Next() {
			var id, status string
			if err := rows.Scan(&id, &status); err != nil {
				_ = rows.Close()
				return err
			}
			if !activeIDs[id] && !isTerminalWatchState(status) {
				stale = append(stale, id)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range stale {
			if _, err := conn.ExecContext(ctx, `UPDATE swarm_snapshots SET status = 'absent', obligation_count = 0 WHERE swarm_id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// LoadRateBucket loads persisted token bucket state.
func (s *Store) LoadRateBucket(ctx context.Context, bucketKey string) (creditNS int64, lastRefillNS int64, found bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 0, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	err = s.db.QueryRowContext(ctx, `SELECT credit_ns, last_refill_ns FROM rate_buckets WHERE bucket_key = ?`, bucketKey).Scan(&creditNS, &lastRefillNS)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "load rate_bucket", err)
	}
	return creditNS, lastRefillNS, true, nil
}

// SaveRateBuckets atomically persists updated token bucket snapshots.
func (s *Store) SaveRateBuckets(ctx context.Context, updates []bucketSnapshot, now time.Time) error {
	if len(updates) == 0 {
		return nil
	}
	nowStr := now.UTC().Format(sqliteTimeFormat)
	return s.withWriteTx(ctx, func(conn *sql.Conn) error {
		for _, u := range updates {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO rate_buckets(bucket_key, credit_ns, last_refill_ns, updated_at) VALUES(?, ?, ?, ?)
				 ON CONFLICT(bucket_key) DO UPDATE SET credit_ns = excluded.credit_ns, last_refill_ns = excluded.last_refill_ns, updated_at = excluded.updated_at`,
				u.key, u.creditNS, u.lastRefillNS, nowStr); err != nil {
				return contract.WrapError(contract.ErrKindTransient, contract.ReasonCorruptState, "save rate_bucket", err)
			}
		}
		return nil
	})
}

// BuildStatusReport constructs a complete operator StatusReport from persisted store state.
func (s *Store) BuildStatusReport(ctx context.Context) (StatusReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctrl, err := s.GetControlState(ctx)
	if err != nil {
		return StatusReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return StatusReport{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}

	rep := StatusReport{
		LeaseEpoch:         ctrl.LeaseEpoch,
		Paused:             ctrl.Paused,
		ShadowMode:         ctrl.ShadowMode,
		TickCount:          ctrl.TickCount,
		LastTickAt:         ctrl.LastTickAt,
		LastTickError:      ctrl.LastTickError,
		DecisionLogTipHash: GenesisHash,
	}

	var logCnt int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM decision_log`).Scan(&logCnt); err != nil {
		return StatusReport{}, err
	}
	rep.DecisionLogCount = uint64(logCnt)
	if logCnt > 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT entry_hash FROM decision_log ORDER BY seq DESC LIMIT 1`).Scan(&rep.DecisionLogTipHash); err != nil {
			return StatusReport{}, err
		}
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM effect_outbox WHERE status = ?`, string(OutboxPending)).Scan(&rep.ActiveOutboxCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attempt_latches WHERE dead_lettered = 1`).Scan(&rep.DeadLetterCount)

	swRows, err := s.db.QueryContext(ctx,
		`SELECT swarm_id, status, paused, depth, parent_swarm_id, bridge_state, obligation_count, last_seen_at
		 FROM swarm_snapshots ORDER BY swarm_id ASC`)
	if err != nil {
		return StatusReport{}, err
	}
	defer swRows.Close()
	for swRows.Next() {
		var sw SwarmSummary
		var pausedInt int
		if err := swRows.Scan(&sw.SwarmID, &sw.Status, &pausedInt, &sw.Depth, &sw.ParentSwarmID, &sw.BridgeState, &sw.ObligationCount, &sw.LastSeenAt); err != nil {
			return StatusReport{}, err
		}
		sw.Paused = pausedInt != 0
		rep.Swarms = append(rep.Swarms, sw)
	}
	if err := swRows.Err(); err != nil {
		return StatusReport{}, err
	}
	rep.TrackedSwarms = len(rep.Swarms)

	decs, err := queryDecisions(ctx, s.db, "", defaultRecentLimit, true)
	if err != nil {
		return StatusReport{}, err
	}
	rep.RecentDecisions = decs
	return rep, nil
}

// BuildExplainReport constructs a detailed ExplainReport for swarmID.
func (s *Store) BuildExplainReport(ctx context.Context, swarmID string) (ExplainReport, error) {
	if strings.TrimSpace(swarmID) == "" {
		return ExplainReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "swarm_id is required")
	}
	ctrl, err := s.GetControlState(ctx)
	if err != nil {
		return ExplainReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ExplainReport{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}

	rep := ExplainReport{
		SwarmID:       swarmID,
		LeaseEpoch:    ctrl.LeaseEpoch,
		Paused:        ctrl.Paused,
		ShadowMode:    ctrl.ShadowMode,
		WatcherStates: make(map[string]any),
	}

	var sw SwarmSummary
	var pausedInt int
	err = s.db.QueryRowContext(ctx,
		`SELECT swarm_id, status, paused, depth, parent_swarm_id, bridge_state, obligation_count, last_seen_at
		 FROM swarm_snapshots WHERE swarm_id = ?`, swarmID).
		Scan(&sw.SwarmID, &sw.Status, &pausedInt, &sw.Depth, &sw.ParentSwarmID, &sw.BridgeState, &sw.ObligationCount, &sw.LastSeenAt)
	if err == nil {
		sw.Paused = pausedInt != 0
		rep.Swarm = &sw
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ExplainReport{}, err
	}

	decs, err := queryDecisions(ctx, s.db, swarmID, defaultExplainLogLimit, true)
	if err != nil {
		return ExplainReport{}, err
	}
	rep.RecentDecisions = decs

	outRows, err := s.db.QueryContext(ctx,
		`SELECT effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind,
			status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at
		 FROM effect_outbox WHERE swarm_id = ? ORDER BY updated_at DESC, effect_key ASC`, swarmID)
	if err != nil {
		return ExplainReport{}, err
	}
	defer outRows.Close()
	for outRows.Next() {
		r, serr := scanOutboxRow(outRows)
		if serr != nil {
			return ExplainReport{}, serr
		}
		rep.OutboxEntries = append(rep.OutboxEntries, r)
	}
	if err := outRows.Err(); err != nil {
		return ExplainReport{}, err
	}

	latRows, err := s.db.QueryContext(ctx,
		`SELECT swarm_id, obligation_id, generation, epoch, attempt_count, dead_lettered, last_http_status, last_error_code, updated_at
		 FROM attempt_latches WHERE swarm_id = ? ORDER BY obligation_id ASC, generation DESC, epoch DESC`, swarmID)
	if err != nil {
		return ExplainReport{}, err
	}
	defer latRows.Close()
	for latRows.Next() {
		var lt AttemptLatch
		var g, ep int64
		var dlInt int
		if err := latRows.Scan(&lt.SwarmID, &lt.ObligationID, &g, &ep, &lt.AttemptCount, &dlInt, &lt.LastHTTPStatus, &lt.LastErrorCode, &lt.UpdatedAt); err != nil {
			return ExplainReport{}, err
		}
		lt.Generation = uint64(g)
		lt.Epoch = uint64(ep)
		lt.DeadLettered = dlInt != 0
		rep.AttemptLatches = append(rep.AttemptLatches, lt)
	}
	if err := latRows.Err(); err != nil {
		return ExplainReport{}, err
	}

	wsRows, err := s.db.QueryContext(ctx,
		`SELECT scope_key, state_json FROM watcher_states WHERE swarm_id = ? ORDER BY scope_key ASC`, swarmID)
	if err != nil {
		return ExplainReport{}, err
	}
	defer wsRows.Close()
	for wsRows.Next() {
		var key, raw string
		if err := wsRows.Scan(&key, &raw); err != nil {
			return ExplainReport{}, err
		}
		var val any
		if uerr := json.Unmarshal([]byte(raw), &val); uerr == nil {
			rep.WatcherStates[key] = val
		}
	}
	if err := wsRows.Err(); err != nil {
		return ExplainReport{}, err
	}

	if rep.Swarm == nil && len(rep.RecentDecisions) == 0 && len(rep.OutboxEntries) == 0 && len(rep.WatcherStates) == 0 {
		return ExplainReport{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound,
			fmt.Sprintf("swarm %q not found in supervisor store", swarmID))
	}
	return rep, nil
}

// ListOutboxBySwarm returns all outbox records for swarmID (or all if swarmID == "").
func (s *Store) ListOutboxBySwarm(ctx context.Context, swarmID string) ([]OutboxRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor store is closed")
	}
	q := `SELECT effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind,
		status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at
		FROM effect_outbox`
	var args []any
	if swarmID != "" {
		q += ` WHERE swarm_id = ?`
		args = append(args, swarmID)
	}
	q += ` ORDER BY created_at ASC, effect_key ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxRecord
	for rows.Next() {
		r, serr := scanOutboxRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReviewWatchStore returns the active-mode reviewwatch.Store backed by the same SQLite database.
func (s *Store) ReviewWatchStore() reviewwatch.Store {
	return &rwSQLiteAdapter{store: s}
}

// ShadowReviewWatchStore returns an isolated shadow-mode reviewwatch.Store backed
// by the same SQLite database under a "shadow:" namespace prefix so shadow-mode
// probing never mutates active reviewwatch state.
func (s *Store) ShadowReviewWatchStore() reviewwatch.Store {
	return &rwSQLiteAdapter{store: s, prefix: shadowRWPrefix}
}

func getOutboxByKeyLocked(ctx context.Context, db *sql.DB, key string) (OutboxRecord, bool, error) {
	row := db.QueryRowContext(ctx,
		`SELECT effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind,
			status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at
		 FROM effect_outbox WHERE effect_key = ?`, key)
	r, err := scanOutboxRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, false, nil
	}
	if err != nil {
		return OutboxRecord{}, false, err
	}
	return r, true, nil
}

func getOutboxByKeyConn(ctx context.Context, conn *sql.Conn, key string) (OutboxRecord, bool, error) {
	row := conn.QueryRowContext(ctx,
		`SELECT effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind,
			status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at
		 FROM effect_outbox WHERE effect_key = ?`, key)
	r, err := scanOutboxRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, false, nil
	}
	if err != nil {
		return OutboxRecord{}, false, err
	}
	return r, true, nil
}

func scanOutboxRow(scanner interface{ Scan(dest ...any) error }) (OutboxRecord, error) {
	var r OutboxRecord
	var gen, ep int64
	var watcher, target, status string
	if err := scanner.Scan(
		&r.EffectKey, &r.SwarmID, &r.ObligationID, &gen, &ep, &watcher, &r.Action, &target,
		&status, &r.AttemptCount, &r.LastHTTPStatus, &r.LastErrorCode, &r.PayloadJSON, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return OutboxRecord{}, err
	}
	r.Generation = uint64(gen)
	r.Epoch = uint64(ep)
	r.Watcher = WatcherKind(watcher)
	r.TargetKind = TargetKind(target)
	r.Status = OutboxStatus(status)
	return r, nil
}

func upsertOutboxConn(ctx context.Context, conn *sql.Conn, rec OutboxRecord) error {
	_, err := conn.ExecContext(ctx,
		`INSERT INTO effect_outbox(
			effect_key, swarm_id, obligation_id, generation, epoch, watcher, action, target_kind,
			status, attempt_count, last_http_status, last_error_code, payload_json, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(effect_key) DO UPDATE SET
			status = excluded.status,
			attempt_count = excluded.attempt_count,
			last_http_status = excluded.last_http_status,
			last_error_code = excluded.last_error_code,
			payload_json = excluded.payload_json,
			updated_at = excluded.updated_at`,
		rec.EffectKey, rec.SwarmID, rec.ObligationID, int64(rec.Generation), int64(rec.Epoch),
		string(rec.Watcher), rec.Action, string(rec.TargetKind), string(rec.Status),
		rec.AttemptCount, rec.LastHTTPStatus, rec.LastErrorCode, rec.PayloadJSON, rec.CreatedAt, rec.UpdatedAt)
	return err
}

func getAttemptLatchLocked(ctx context.Context, db *sql.DB, swarmID, obligationID string, gen, epoch uint64) (AttemptLatch, bool, error) {
	var lt AttemptLatch
	var g, ep int64
	var dlInt int
	err := db.QueryRowContext(ctx,
		`SELECT swarm_id, obligation_id, generation, epoch, attempt_count, dead_lettered, last_http_status, last_error_code, updated_at
		 FROM attempt_latches WHERE swarm_id = ? AND obligation_id = ? AND generation = ? AND epoch = ?`,
		swarmID, obligationID, int64(gen), int64(epoch)).
		Scan(&lt.SwarmID, &lt.ObligationID, &g, &ep, &lt.AttemptCount, &dlInt, &lt.LastHTTPStatus, &lt.LastErrorCode, &lt.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AttemptLatch{}, false, nil
	}
	if err != nil {
		return AttemptLatch{}, false, err
	}
	lt.Generation = uint64(g)
	lt.Epoch = uint64(ep)
	lt.DeadLettered = dlInt != 0
	return lt, true, nil
}

func getAttemptLatchConn(ctx context.Context, conn *sql.Conn, swarmID, obligationID string, gen, epoch uint64) (AttemptLatch, bool, error) {
	var lt AttemptLatch
	var g, ep int64
	var dlInt int
	err := conn.QueryRowContext(ctx,
		`SELECT swarm_id, obligation_id, generation, epoch, attempt_count, dead_lettered, last_http_status, last_error_code, updated_at
		 FROM attempt_latches WHERE swarm_id = ? AND obligation_id = ? AND generation = ? AND epoch = ?`,
		swarmID, obligationID, int64(gen), int64(epoch)).
		Scan(&lt.SwarmID, &lt.ObligationID, &g, &ep, &lt.AttemptCount, &dlInt, &lt.LastHTTPStatus, &lt.LastErrorCode, &lt.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AttemptLatch{}, false, nil
	}
	if err != nil {
		return AttemptLatch{}, false, err
	}
	lt.Generation = uint64(g)
	lt.Epoch = uint64(ep)
	lt.DeadLettered = dlInt != 0
	return lt, true, nil
}

func upsertAttemptLatchConn(ctx context.Context, conn *sql.Conn, lt AttemptLatch) error {
	dlInt := 0
	if lt.DeadLettered {
		dlInt = 1
	}
	_, err := conn.ExecContext(ctx,
		`INSERT INTO attempt_latches(
			swarm_id, obligation_id, generation, epoch, attempt_count, dead_lettered, last_http_status, last_error_code, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(swarm_id, obligation_id, generation, epoch) DO UPDATE SET
			attempt_count = excluded.attempt_count,
			dead_lettered = excluded.dead_lettered,
			last_http_status = excluded.last_http_status,
			last_error_code = excluded.last_error_code,
			updated_at = excluded.updated_at`,
		lt.SwarmID, lt.ObligationID, int64(lt.Generation), int64(lt.Epoch),
		lt.AttemptCount, dlInt, lt.LastHTTPStatus, lt.LastErrorCode, lt.UpdatedAt)
	return err
}

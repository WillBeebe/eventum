package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	_ "modernc.org/sqlite"
)

// Compile-time verification that *SQLiteStore satisfies contract.Store.
var _ contract.Store = (*SQLiteStore)(nil)

// Options configures SQLiteStore opening and operational bounds.
type Options struct {
	Clock           contract.Clock
	CrashHook       contract.CrashHook
	BusyTimeoutMS   int
	MaxJournalBytes int64
	ReadOnly        bool
}

// SQLiteStore is Eventum's single-writer embedded SQLite persistence store.
type SQLiteStore struct {
	mu              sync.Mutex
	path            string
	db              *sql.DB
	clock           contract.Clock
	faults          contract.CrashHook
	maxJournalBytes int64
	readOnly        bool
	closed          bool
}

// Open opens (or initializes) a durable local Eventum SQLite database at path.
// It rejects symlinks, configures WAL + synchronous=FULL + foreign_keys=ON +
// bounded busy_timeout, checks ApplicationID and schema version fail-closed,
// and runs pending migrations atomically.
func Open(ctx context.Context, path string, opts Options) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "store path must not be empty")
	}
	if err := checkNonSymlinkFile(path, opts.ReadOnly); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if !opts.ReadOnly {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create store directory", err)
		}
	}

	busyMS := opts.BusyTimeoutMS
	if busyMS <= 0 {
		busyMS = 5000
	}
	clk := opts.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}

	dsn := buildSQLiteDSN(path, busyMS, opts.ReadOnly)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, mapSQLiteError(err, "open sqlite")
	}
	// Single serialized writer connection guarantees uniform PRAGMAs and
	// deterministic immediate transaction serialization.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := configurePragmas(ctx, db, busyMS, opts.ReadOnly); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := checkAndMigrate(ctx, db, opts.ReadOnly, clk.Now().UTC()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !opts.ReadOnly {
		_ = os.Chmod(path, 0o600)
	}

	return &SQLiteStore{
		path:            path,
		db:              db,
		clock:           clk,
		faults:          opts.CrashHook,
		maxJournalBytes: opts.MaxJournalBytes,
		readOnly:        opts.ReadOnly,
	}, nil
}

func buildSQLiteDSN(path string, busyMS int, readOnly bool) string {
	// Use URI syntax so modernc.org/sqlite applies pragmas per connection.
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	mode := "rwc"
	if readOnly {
		mode = "ro"
	}
	return fmt.Sprintf("file:%s?mode=%s&_pragma=foreign_keys(1)&_pragma=busy_timeout(%d)", absPath, mode, busyMS)
}

func configurePragmas(ctx context.Context, db *sql.DB, busyMS int, readOnly bool) error {
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return mapSQLiteError(err, "enable foreign_keys")
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout = %d`, busyMS)); err != nil {
		return mapSQLiteError(err, "set busy_timeout")
	}
	if !readOnly {
		var mode string
		if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
			return mapSQLiteError(err, "enable WAL")
		}
		if strings.ToLower(mode) != "wal" {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("failed to enable WAL mode, got %q", mode))
		}
		if _, err := db.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
			return mapSQLiteError(err, "set synchronous=FULL")
		}
		var syncMode int
		if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil {
			return mapSQLiteError(err, "verify synchronous")
		}
		if syncMode != 2 {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("expected synchronous=FULL (2), got %d", syncMode))
		}
	}
	var fk int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		return mapSQLiteError(err, "verify foreign_keys")
	}
	if fk != 1 {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "failed to enable SQLite foreign_keys")
	}
	return nil
}

func checkNonSymlinkFile(path string, mustExist bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if mustExist {
				return contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, fmt.Sprintf("store file %q does not exist", path))
			}
			return nil
		}
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat store path", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink store path %q", path))
	}
	if !info.Mode().IsRegular() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("store path %q is not a regular file", path))
	}
	return nil
}

// Close closes the underlying SQLite connection cleanly.
func (s *SQLiteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.db.Close()
}

// Path returns the filesystem path of the SQLite database.
func (s *SQLiteStore) Path() string {
	return s.path
}

// SetCrashHook updates the store's optional CrashHook for fault-injection tests.
func (s *SQLiteStore) SetCrashHook(hook contract.CrashHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = hook
}

// withWriteTx executes fn inside a serialized BEGIN IMMEDIATE transaction.
// Never call external adapters inside fn.
func (s *SQLiteStore) withWriteTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if s.readOnly {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "store opened read-only")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return mapSQLiteError(err, "acquire writer conn")
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return mapSQLiteError(err, "begin immediate tx")
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return mapSQLiteError(err, "commit tx")
	}
	committed = true
	return nil
}

// storeTimeFormat uses fixed-width 9-digit fractional seconds in UTC RFC 3339
// so SQLite TEXT <= and ORDER BY comparisons strictly preserve chronological
// ordering across whole-second and sub-second instants (avoiding ASCII '.' < 'Z'
// inversion of RFC3339Nano). Valid for contract.ParseUTC.
const storeTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatStoreUTC(t time.Time) string {
	return t.UTC().Format(storeTimeFormat)
}

func (s *SQLiteStore) fireFaultLocked(ctx context.Context, point contract.FaultPoint) error {
	hook := s.faults
	if hook == nil {
		return nil
	}
	return hook.OnFaultPoint(ctx, point)
}

func (s *SQLiteStore) fireFault(ctx context.Context, point contract.FaultPoint) error {
	s.mu.Lock()
	hook := s.faults
	s.mu.Unlock()
	if hook == nil {
		return nil
	}
	return hook.OnFaultPoint(ctx, point)
}

// SchemaInfo implements contract.BackupPort.SchemaInfo.
func (s *SQLiteStore) SchemaInfo(ctx context.Context) (contract.SchemaInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.SchemaInfo{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var appID uint32
	if err := s.db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil {
		return contract.SchemaInfo{}, mapSQLiteError(err, "read application_id")
	}
	var ver int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		return contract.SchemaInfo{}, mapSQLiteError(err, "read user_version")
	}
	var mode string
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return contract.SchemaInfo{}, mapSQLiteError(err, "read journal_mode")
	}
	return contract.SchemaInfo{
		ApplicationID: appID,
		SchemaVersion: ver,
		JournalMode:   strings.ToLower(mode),
	}, nil
}

// AppendEvent implements contract.JournalPort.AppendEvent.
// Identical redelivery (same namespace/source/id and identical canonical
// content digest) returns the original JournalRecord with duplicate=true.
// Conflicting content under the same (namespace,source,id) writes an audit
// record and returns ErrKindConflict / ReasonEventConflict (C01).
func (s *SQLiteStore) AppendEvent(ctx context.Context, ev contract.Event, principal string, policyDigest contract.Digest, lineage contract.EventLineage, internal bool, recordedAt time.Time) (contract.JournalRecord, bool, error) {
	return s.AppendEventWithRuntimeTx(ctx, ev, principal, policyDigest, lineage, internal, recordedAt, nil)
}

type preparedEvent struct {
	evKey        contract.Key
	contentDig   contract.Digest
	envBytes     []byte
	lineageBytes []byte
	recordedAt   time.Time
}

func (s *SQLiteStore) prepareEventForAppend(ev contract.Event, lineage contract.EventLineage, recordedAt time.Time) (preparedEvent, error) {
	if err := contract.ValidateEvent(ev); err != nil {
		return preparedEvent{}, err
	}
	if recordedAt.IsZero() {
		recordedAt = s.clock.Now().UTC()
	} else {
		recordedAt = recordedAt.UTC()
	}
	evKey, err := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
	if err != nil {
		return preparedEvent{}, err
	}
	contentDig, err := contract.EventContentDigest(ev)
	if err != nil {
		return preparedEvent{}, err
	}
	envBytes, err := contract.CanonicalizeValue(ev)
	if err != nil {
		return preparedEvent{}, err
	}
	lineageBytes, err := json.Marshal(lineage)
	if err != nil {
		return preparedEvent{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal event lineage", err)
	}
	return preparedEvent{
		evKey:        evKey,
		contentDig:   contentDig,
		envBytes:     envBytes,
		lineageBytes: lineageBytes,
		recordedAt:   recordedAt,
	}, nil
}

func scanJournalRow(r rowScanner) (contract.JournalRecord, error) {
	var rec contract.JournalRecord
	var envJSON, linJSON, recAtStr string
	var intFlag int
	if err := r.Scan(&rec.Seq, &rec.Kind, &rec.EventKey, &rec.ContentDigest,
		&envJSON, &recAtStr, &rec.Principal, &rec.PolicyDigest, &linJSON, &intFlag); err != nil {
		return contract.JournalRecord{}, err
	}
	parsedEv, derr := contract.DecodeEvent([]byte(envJSON))
	if derr != nil {
		return contract.JournalRecord{}, derr
	}
	rec.Event = parsedEv
	if t, terr := contract.ParseUTC(recAtStr); terr == nil {
		rec.RecordedAt = t
	}
	_ = json.Unmarshal([]byte(linJSON), &rec.Lineage)
	rec.Internal = intFlag != 0
	return rec, nil
}

func (s *SQLiteStore) appendEventTx(ctx context.Context, conn *sql.Conn, ev contract.Event, prep preparedEvent, principal string, policyDigest contract.Digest, lineage contract.EventLineage, internal bool) (contract.JournalRecord, bool, error, error) {
	// Check existing identity FIRST so idempotent redeliveries and conflict
	// audits work even when the journal is at or above MaxJournalBytes (C01, C14).
	row := conn.QueryRowContext(ctx, `
		SELECT seq, kind, event_key, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal
		FROM journal WHERE event_key = ?`, string(prep.evKey))
	existing, scanErr := scanJournalRow(row)
	if scanErr == nil {
		if existing.ContentDigest == prep.contentDig {
			return existing, true, nil, nil
		}
		// Same (namespace,source,id) with different content: commit durable
		// audit record (without raw secret payload) and return conflict error.
		if _, aerr := conn.ExecContext(ctx, `
			INSERT INTO audit(namespace, principal, action, subject_key, reason, detail, recorded_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)`,
			ev.Namespace, principal, "event_conflict", string(prep.evKey),
			string(contract.ReasonEventConflict), "conflicting content digest for existing event identity",
			formatStoreUTC(prep.recordedAt),
		); aerr != nil {
			return contract.JournalRecord{}, false, nil, mapSQLiteError(aerr, "insert conflict audit")
		}
		conflictErr := contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
			fmt.Sprintf("conflicting event content for (%s, %s, %s)", ev.Namespace, ev.Source, ev.ID))
		return contract.JournalRecord{}, false, conflictErr, nil
	}
	if !errors.Is(scanErr, sql.ErrNoRows) {
		return contract.JournalRecord{}, false, nil, mapSQLiteError(scanErr, "lookup existing event")
	}

	// Enforce MaxJournalBytes only on genuinely NEW external ingress,
	// preserving headroom for internal completions and shutdown (C14).
	if !internal && s.maxJournalBytes > 0 {
		var curBytes int64
		if err := conn.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(envelope_json)), 0) FROM journal`).Scan(&curBytes); err != nil {
			return contract.JournalRecord{}, false, nil, mapSQLiteError(err, "check journal size")
		}
		if curBytes+int64(len(prep.envBytes)) > s.maxJournalBytes {
			return contract.JournalRecord{}, false, nil, contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded, "journal byte limit exceeded; rejecting external ingress")
		}
	}

	if err := s.fireFaultLocked(ctx, contract.FaultBeforeAppend); err != nil {
		return contract.JournalRecord{}, false, nil, err
	}

	intVal := 0
	if internal {
		intVal = 1
	}
	res, err := conn.ExecContext(ctx, `
		INSERT INTO journal(kind, event_key, namespace, source, event_id, topic, correlation, subject, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(contract.JournalFact), string(prep.evKey), ev.Namespace, ev.Source, ev.ID, ev.Type,
		ev.Correlation, ev.Subject,
		string(prep.contentDig), string(prep.envBytes), formatStoreUTC(prep.recordedAt),
		principal, string(policyDigest), string(prep.lineageBytes), intVal,
	)
	if err != nil {
		return contract.JournalRecord{}, false, nil, mapSQLiteError(err, "insert journal event")
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return contract.JournalRecord{}, false, nil, mapSQLiteError(err, "journal last insert id")
	}
	rec := contract.JournalRecord{
		Seq:           uint64(seq),
		Kind:          contract.JournalFact,
		EventKey:      prep.evKey,
		ContentDigest: prep.contentDig,
		Event:         ev,
		RecordedAt:    prep.recordedAt,
		Principal:     principal,
		PolicyDigest:  policyDigest,
		Lineage:       lineage,
		Internal:      internal,
	}
	return rec, false, nil, nil
}

// ReadJournal implements contract.JournalPort.ReadJournal.
func (s *SQLiteStore) ReadJournal(ctx context.Context, afterSeq uint64, limit int) ([]contract.JournalRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, kind, event_key, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal
		FROM journal WHERE seq > ? ORDER BY seq ASC LIMIT ?`, afterSeq, limit)
	if err != nil {
		return nil, mapSQLiteError(err, "read journal")
	}
	defer rows.Close()

	var out []contract.JournalRecord
	for rows.Next() {
		var r contract.JournalRecord
		var envJSON, linJSON, recAtStr string
		var intFlag int
		if err := rows.Scan(&r.Seq, &r.Kind, &r.EventKey, &r.ContentDigest, &envJSON, &recAtStr, &r.Principal, &r.PolicyDigest, &linJSON, &intFlag); err != nil {
			return nil, mapSQLiteError(err, "scan journal row")
		}
		ev, err := contract.DecodeEvent([]byte(envJSON))
		if err != nil {
			return nil, err
		}
		r.Event = ev
		if t, err := contract.ParseUTC(recAtStr); err == nil {
			r.RecordedAt = t
		}
		_ = json.Unmarshal([]byte(linJSON), &r.Lineage)
		r.Internal = intFlag != 0
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err, "iterate journal")
	}
	return out, nil
}

// LatestSeq implements contract.JournalPort.LatestSeq.
func (s *SQLiteStore) LatestSeq(ctx context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	var seq uint64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM journal`).Scan(&seq); err != nil {
		return 0, mapSQLiteError(err, "latest journal seq")
	}
	return seq, nil
}

// Commit implements contract.DecisionCommitter.Commit, atomically persisting
// workflow instance state (conditional on expected Version), member rows,
// decision digest log, enqueued effects, cancellations, timers, derived facts,
// audit records, and dead letters in a single BEGIN IMMEDIATE transaction (C02).
func (s *SQLiteStore) Commit(ctx context.Context, expected contract.Version, decision contract.Decision) (contract.CommitReceipt, error) {
	if err := contract.ValidateKey(decision.RunKey); err != nil {
		return contract.CommitReceipt{}, err
	}
	if decision.FromVersion != expected || decision.ToVersion != expected+1 {
		return contract.CommitReceipt{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("decision versions (%d -> %d) mismatch expected %d", decision.FromVersion, decision.ToVersion, expected))
	}
	if decision.NextState.StateVersion != decision.ToVersion {
		return contract.CommitReceipt{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("decision next_state.state_version %d != to_version %d", decision.NextState.StateVersion, decision.ToVersion))
	}
	evalAt := decision.EvaluatedAt
	if evalAt.IsZero() {
		evalAt = s.clock.Now().UTC()
	} else {
		evalAt = evalAt.UTC()
	}
	stateJSON, err := json.Marshal(decision.NextState)
	if err != nil {
		return contract.CommitReceipt{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal workflow state", err)
	}
	decJSON, err := json.Marshal(decision)
	if err != nil {
		return contract.CommitReceipt{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal decision", err)
	}
	stateDig := decision.StateDigest
	if stateDig == "" {
		sum := sha256.Sum256(stateJSON)
		stateDig = contract.Digest(hex.EncodeToString(sum[:]))
	}

	var receipt contract.CommitReceipt
	err = s.withWriteTx(ctx, func(conn *sql.Conn) error {
		st := decision.NextState
		if expected == 0 {
			var existingVer uint64
			qErr := conn.QueryRowContext(ctx, `SELECT state_version FROM instances WHERE run_key = ?`, string(decision.RunKey)).Scan(&existingVer)
			if qErr == nil {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("instance %s already exists at version %d", decision.RunKey, existingVer))
			}
			if !errors.Is(qErr, sql.ErrNoRows) {
				return mapSQLiteError(qErr, "check existing instance")
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO instances(run_key, namespace, definition_id, definition_version, definition_digest, state_version, status, trigger_key, trigger_seq, root_id, depth, created_at, updated_at, deadline_at, state_json, state_digest, reason)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				string(decision.RunKey), st.Namespace, st.DefinitionID, st.DefinitionVersion, string(st.DefinitionDigest),
				uint64(decision.ToVersion), string(st.Status), string(st.TriggerKey), st.TriggerSeq, st.RootID, st.Depth,
				formatStoreUTC(st.CreatedAt), formatStoreUTC(evalAt), formatStoreUTC(st.DeadlineAt),
				string(stateJSON), string(stateDig), string(st.Reason),
			); err != nil {
				return mapSQLiteError(err, "insert instance")
			}
		} else {
			var curVer uint64
			var curStatusStr string
			qErr := conn.QueryRowContext(ctx, `SELECT state_version, status FROM instances WHERE run_key = ?`, string(decision.RunKey)).Scan(&curVer, &curStatusStr)
			if errors.Is(qErr, sql.ErrNoRows) {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("instance %s not found for expected version %d", decision.RunKey, expected))
			}
			if qErr != nil {
				return mapSQLiteError(qErr, "lookup instance for update")
			}
			if curVer != uint64(expected) {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("instance %s expected version %d mismatch (actual %d)", decision.RunKey, expected, curVer))
			}
			curStatus := contract.WorkflowStatus(curStatusStr)
			if curStatus.IsTerminal() && st.Status != curStatus {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
					fmt.Sprintf("instance %s terminal status %q is immutable (attempted %q)", decision.RunKey, curStatus, st.Status))
			}
			res, err := conn.ExecContext(ctx, `
				UPDATE instances
				SET state_version = ?, status = ?, updated_at = ?, deadline_at = ?, state_json = ?, state_digest = ?, reason = ?
				WHERE run_key = ? AND state_version = ?`,
				uint64(decision.ToVersion), string(st.Status), formatStoreUTC(evalAt), formatStoreUTC(st.DeadlineAt),
				string(stateJSON), string(stateDig), string(st.Reason),
				string(decision.RunKey), uint64(expected),
			)
			if err != nil {
				return mapSQLiteError(err, "update instance")
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("instance %s expected version %d mismatch", decision.RunKey, expected))
			}
		}

		// Upsert frozen members.
		for _, m := range st.Members {
			mJSON, err := json.Marshal(m)
			if err != nil {
				return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal member state", err)
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO members(run_key, step_id, iteration, member_id, attempt, effect_key, target_id, target_digest, status, handle, receipt_ref, output_digest, member_json, updated_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(run_key, step_id, iteration, member_id) DO UPDATE SET
					attempt=excluded.attempt, effect_key=excluded.effect_key, status=excluded.status,
					handle=excluded.handle, receipt_ref=excluded.receipt_ref, output_digest=excluded.output_digest,
					member_json=excluded.member_json, updated_at=excluded.updated_at`,
				string(decision.RunKey), m.StepID, m.Iteration, m.MemberID, m.Attempt,
				string(m.EffectKey), m.TargetID, string(m.TargetContentDigest), string(m.Status),
				string(m.Handle), m.ReceiptRef, string(m.OutputDigest), string(mJSON), formatStoreUTC(evalAt),
			); err != nil {
				return mapSQLiteError(err, "upsert member")
			}
		}

		// Record immutable decision log for isolated replay digest verification.
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO decisions(run_key, from_version, to_version, evaluated_at, policy_digest, compiler_version, input_digest, state_digest, intents_digest, decision_json)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(decision.RunKey), uint64(decision.FromVersion), uint64(decision.ToVersion),
			formatStoreUTC(evalAt), string(decision.PolicyDigest), decision.CompilerVersion,
			string(decision.InputDigest), string(stateDig), string(decision.IntentsDigest), string(decJSON),
		); err != nil {
			return mapSQLiteError(err, "insert decision")
		}

		// Enqueue outbox effects (idempotent on effect_key).
		for _, cmd := range decision.Commands {
			cmdJSON, err := json.Marshal(cmd)
			if err != nil {
				return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal effect command", err)
			}
			nb := cmd.NotBefore
			if nb.IsZero() {
				nb = evalAt
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT OR IGNORE INTO effects(effect_key, run_key, namespace, step_id, iteration, member_id, attempt, target_id, target_digest, status, lease_epoch, not_before, deadline_at, command_json, created_at, updated_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
				string(cmd.EffectKey), string(cmd.RunKey), cmd.Namespace, cmd.StepID, cmd.Iteration, cmd.MemberID, cmd.Attempt,
				cmd.Target.ID, string(cmd.Target.ContentDigest), string(contract.EffectPending),
				formatStoreUTC(nb), formatStoreUTC(cmd.DeadlineAt), string(cmdJSON),
				formatStoreUTC(evalAt), formatStoreUTC(evalAt),
			); err != nil {
				return mapSQLiteError(err, "enqueue effect")
			}
		}

		// Mark cancellations.
		for _, c := range decision.Cancellations {
			if _, err := conn.ExecContext(ctx, `
				UPDATE effects SET cancel_requested = 1, updated_at = ? WHERE effect_key = ?`,
				formatStoreUTC(evalAt), string(c.EffectKey),
			); err != nil {
				return mapSQLiteError(err, "mark effect cancel")
			}
		}

		// Apply durable timers (strict op check + obsolete generation guard).
		for _, tc := range decision.Timers {
			switch tc.Op {
			case "cancel":
				if _, err := conn.ExecContext(ctx, `
					UPDATE timers SET state = 'cancelled' WHERE namespace = ? AND kind = ? AND owner_key = ? AND state = 'armed'`,
					tc.Namespace, string(tc.Kind), tc.OwnerKey,
				); err != nil {
					return mapSQLiteError(err, "cancel timer")
				}
			case "arm":
				if err := armTimerTx(ctx, conn, contract.TimerRecord{
					TimerKey:   tc.TimerKey,
					Namespace:  tc.Namespace,
					Kind:       tc.Kind,
					OwnerKey:   tc.OwnerKey,
					Generation: tc.Generation,
					DueAt:      tc.DueAt,
				}); err != nil {
					return err
				}
			default:
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
					fmt.Sprintf("unknown timer command op %q", tc.Op))
			}
		}

		// Append derived facts atomically (zero publish-before-commit window).
		// Check existing event_key explicitly so idempotent duplicates return the
		// true journal seq (never decisions.seq) and digest conflicts fail closed.
		var lastJournalSeq uint64
		for _, dev := range decision.DerivedEvents {
			if err := contract.ValidateEvent(dev); err != nil {
				return err
			}
			ek, err := contract.EventKey(dev.Namespace, dev.Source, dev.ID)
			if err != nil {
				return err
			}
			cd, err := contract.EventContentDigest(dev)
			if err != nil {
				return err
			}
			var existingSeq uint64
			var existingDigest string
			qErr := conn.QueryRowContext(ctx, `SELECT seq, content_digest FROM journal WHERE event_key = ?`, string(ek)).Scan(&existingSeq, &existingDigest)
			if qErr == nil {
				if existingDigest != string(cd) {
					return contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
						fmt.Sprintf("derived event content conflict for (%s, %s, %s)", dev.Namespace, dev.Source, dev.ID))
				}
				lastJournalSeq = existingSeq
				continue
			}
			if !errors.Is(qErr, sql.ErrNoRows) {
				return mapSQLiteError(qErr, "lookup existing derived event")
			}

			eb, err := contract.CanonicalizeValue(dev)
			if err != nil {
				return err
			}
			lin := contract.EventLineage{
				RootID:            st.RootID,
				HopCount:          st.Depth + 1,
				DefinitionID:      st.DefinitionID,
				DefinitionVersion: st.DefinitionVersion,
			}
			if st.TriggerSeq > 0 {
				lin.ParentSeqs = []uint64{st.TriggerSeq}
			}
			lb, _ := json.Marshal(lin)
			res, err := conn.ExecContext(ctx, `
				INSERT INTO journal(kind, event_key, namespace, source, event_id, topic, correlation, subject, content_digest, envelope_json, recorded_at, principal, policy_digest, lineage_json, internal)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
				string(contract.JournalDecision), string(ek), dev.Namespace, dev.Source, dev.ID, dev.Type,
				dev.Correlation, dev.Subject,
				string(cd), string(eb), formatStoreUTC(evalAt), "eventum.authority",
				string(decision.PolicyDigest), string(lb),
			)
			if err != nil {
				return mapSQLiteError(err, "append derived event")
			}
			if rowsAff, _ := res.RowsAffected(); rowsAff > 0 {
				id, err := res.LastInsertId()
				if err != nil {
					return mapSQLiteError(err, "derived event last insert id")
				}
				if id > 0 {
					lastJournalSeq = uint64(id)
				}
			}
		}

		// Persist audit and dead-letter records.
		for _, ar := range decision.AuditRecords {
			at := ar.RecordedAt
			if at.IsZero() {
				at = evalAt
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO audit(namespace, principal, action, subject_key, reason, detail, recorded_at)
				VALUES(?, ?, ?, ?, ?, ?, ?)`,
				ar.Namespace, ar.Principal, ar.Action, ar.SubjectKey, string(ar.Reason), ar.Detail, formatStoreUTC(at),
			); err != nil {
				return mapSQLiteError(err, "insert decision audit")
			}
		}
		for _, dl := range decision.DeadLetters {
			at := dl.CreatedAt
			if at.IsZero() {
				at = evalAt
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT OR IGNORE INTO dead_letters(dead_letter_key, namespace, kind, origin_key, generation, reason, error_kind, diagnostic, operator, redrive_link, created_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				string(dl.DeadLetterKey), dl.Namespace, dl.Kind, string(dl.OriginKey), dl.Generation,
				string(dl.Reason), string(dl.ErrorKind), dl.Diagnostic, dl.Operator, string(dl.RedriveLink), formatStoreUTC(at),
			); err != nil {
				return mapSQLiteError(err, "insert dead letter")
			}
		}

		if lastJournalSeq == 0 {
			_ = conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM journal`).Scan(&lastJournalSeq)
		}

		if err := s.fireFaultLocked(ctx, contract.FaultBeforeReducerCommit); err != nil {
			return err
		}

		receipt = contract.CommitReceipt{
			RunKey:      decision.RunKey,
			Version:     decision.ToVersion,
			JournalSeq:  lastJournalSeq,
			StateDigest: stateDig,
			CommittedAt: evalAt,
		}
		return nil
	})
	if err != nil {
		return contract.CommitReceipt{}, err
	}
	if err := s.fireFault(ctx, contract.FaultAfterReducerCommit); err != nil {
		return receipt, err
	}
	return receipt, nil
}

// Backup implements contract.BackupPort.Backup using SQLite VACUUM INTO for a
// transactionally consistent snapshot, writing to a private 0600 file via
// atomic rename and recording watermark + unresolved effect count (C15).
func (s *SQLiteStore) Backup(ctx context.Context, destPath string) (contract.BackupManifest, error) {
	if strings.TrimSpace(destPath) == "" {
		return contract.BackupManifest{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "backup destination path must not be empty")
	}
	if err := checkNonSymlinkFile(destPath, false); err != nil {
		return contract.BackupManifest{}, err
	}
	destAbs, err := filepath.Abs(destPath)
	if err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve backup path", err)
	}
	dir := filepath.Dir(destAbs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create backup directory", err)
	}

	tmp, err := os.CreateTemp(dir, ".eventum-backup-*.tmp")
	if err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create temp backup file", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	// SQLite VACUUM INTO requires the destination file to not yet exist.
	_ = os.Remove(tmpPath)
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	var watermark uint64
	var unresolved int
	var schemaVer int

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return contract.BackupManifest{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "store is closed")
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schemaVer); err != nil {
		s.mu.Unlock()
		return contract.BackupManifest{}, mapSQLiteError(err, "backup read user_version")
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM journal`).Scan(&watermark); err != nil {
		s.mu.Unlock()
		return contract.BackupManifest{}, mapSQLiteError(err, "backup read watermark")
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM effects WHERE status IN ('sending', 'submitted', 'running', 'unknown')`).Scan(&unresolved); err != nil {
		s.mu.Unlock()
		return contract.BackupManifest{}, mapSQLiteError(err, "backup count unresolved effects")
	}
	escaped := strings.ReplaceAll(tmpPath, "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		s.mu.Unlock()
		return contract.BackupManifest{}, mapSQLiteError(err, "sqlite VACUUM INTO")
	}
	s.mu.Unlock()

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "chmod backup", err)
	}
	dig, err := sha256File(tmpPath)
	if err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "hash backup file", err)
	}
	if err := os.Rename(tmpPath, destAbs); err != nil {
		return contract.BackupManifest{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "rename backup file", err)
	}
	cleanup = false
	syncParentDir(dir)

	return contract.BackupManifest{
		Schema:           "eventum.backup/v1",
		CreatedAt:        s.clock.Now().UTC(),
		DatabasePath:     destAbs,
		DatabaseSHA256:   dig,
		SchemaVersion:    schemaVer,
		JournalWatermark: watermark,
		UnresolvedCount:  unresolved,
		PausedOnRestore:  true,
	}, nil
}

func syncParentDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

func sha256File(path string) (contract.Digest, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return contract.Digest(hex.EncodeToString(h.Sum(nil))), nil
}

func mapSQLiteError(err error, op string) error {
	if err == nil {
		return nil
	}
	var ce *contract.Error
	if errors.As(err, &ce) {
		return err
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "full") || strings.Contains(msg, "no space left"):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, op, err)
	case strings.Contains(msg, "corrupt") || strings.Contains(msg, "not a database") || strings.Contains(msg, "malformed"):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, op, err)
	case strings.Contains(msg, "busy") || strings.Contains(msg, "locked"):
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonLockHeld, op, err)
	case strings.Contains(msg, "unique constraint") || strings.Contains(msg, "constraint failed"):
		return contract.WrapError(contract.ErrKindConflict, contract.ReasonVersionConflict, op, err)
	case strings.Contains(msg, "readonly") || strings.Contains(msg, "read-only") || strings.Contains(msg, "permission denied"):
		return contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized, op, err)
	default:
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, op, err)
	}
}

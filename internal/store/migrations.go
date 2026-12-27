// Package store implements Eventum's durable embedded SQLite persistence layer
// using modernc.org/sqlite (pure Go, CGO_ENABLED=0 compatible).
//
// All writes execute in short BEGIN IMMEDIATE transactions with WAL mode,
// synchronous=FULL, and foreign_keys=ON. External adapter I/O MUST never occur
// inside any store transaction.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// ApplicationID uniquely identifies Eventum SQLite databases ("EVTM" big-endian).
const ApplicationID uint32 = 0x4556544D

// CurrentSchemaVersion is the highest SQLite user_version understood by this binary.
// Databases with user_version > CurrentSchemaVersion are refused fail-closed (C15).
const CurrentSchemaVersion = 2

type migration struct {
	version int
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		sql: `
CREATE TABLE schema_migrations (
	version    INTEGER PRIMARY KEY,
	checksum   TEXT    NOT NULL,
	applied_at TEXT    NOT NULL
);

CREATE TABLE runtime_state (
	key        TEXT PRIMARY KEY,
	value      TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE journal (
	seq            INTEGER PRIMARY KEY AUTOINCREMENT,
	kind           TEXT    NOT NULL,
	event_key      TEXT    NOT NULL UNIQUE,
	namespace      TEXT    NOT NULL,
	source         TEXT    NOT NULL,
	event_id       TEXT    NOT NULL,
	topic          TEXT    NOT NULL,
	content_digest TEXT    NOT NULL,
	envelope_json  TEXT    NOT NULL,
	recorded_at    TEXT    NOT NULL,
	principal      TEXT    NOT NULL,
	policy_digest  TEXT    NOT NULL,
	lineage_json   TEXT    NOT NULL,
	internal       INTEGER NOT NULL DEFAULT 0,
	UNIQUE(namespace, source, event_id)
);
CREATE INDEX idx_journal_ns_seq ON journal(namespace, seq);
CREATE INDEX idx_journal_topic_seq ON journal(namespace, topic, seq);

CREATE TABLE definitions (
	kind              TEXT    NOT NULL,
	namespace         TEXT    NOT NULL,
	def_id            TEXT    NOT NULL,
	version           INTEGER NOT NULL,
	digest            TEXT    NOT NULL,
	compiler_version  TEXT    NOT NULL,
	payload_json      TEXT    NOT NULL,
	capabilities_json TEXT    NOT NULL,
	active_from_seq   INTEGER NOT NULL,
	retired_at_seq    INTEGER NOT NULL DEFAULT 0,
	disabled          INTEGER NOT NULL DEFAULT 0,
	created_at        TEXT    NOT NULL,
	PRIMARY KEY(kind, namespace, def_id, version),
	UNIQUE(kind, namespace, def_id, digest)
);

CREATE TABLE subscriptions (
	namespace       TEXT    NOT NULL,
	subscription_id TEXT    NOT NULL,
	version         INTEGER NOT NULL,
	definition_id   TEXT    NOT NULL,
	source          TEXT    NOT NULL,
	topic           TEXT    NOT NULL,
	match_json      TEXT    NOT NULL,
	active_from_seq INTEGER NOT NULL,
	retired_at_seq  INTEGER NOT NULL DEFAULT 0,
	disabled        INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(namespace, subscription_id, version)
);

CREATE TABLE cursors (
	namespace       TEXT    NOT NULL,
	subscription_id TEXT    NOT NULL,
	version         INTEGER NOT NULL,
	next_seq        INTEGER NOT NULL,
	updated_at      TEXT    NOT NULL,
	PRIMARY KEY(namespace, subscription_id, version)
);

CREATE TABLE deliveries (
	delivery_key    TEXT    PRIMARY KEY,
	namespace       TEXT    NOT NULL,
	event_key       TEXT    NOT NULL,
	event_seq       INTEGER NOT NULL,
	subscription_id TEXT    NOT NULL,
	version         INTEGER NOT NULL,
	status          TEXT    NOT NULL,
	attempts        INTEGER NOT NULL DEFAULT 0,
	due_at          TEXT    NOT NULL,
	last_reason     TEXT    NOT NULL DEFAULT '',
	created_at      TEXT    NOT NULL,
	updated_at      TEXT    NOT NULL,
	FOREIGN KEY(event_seq) REFERENCES journal(seq)
);
CREATE INDEX idx_deliveries_status_due ON deliveries(status, due_at, delivery_key);
CREATE INDEX idx_deliveries_sub ON deliveries(namespace, subscription_id, version, event_seq);

CREATE TABLE instances (
	run_key            TEXT    PRIMARY KEY,
	namespace          TEXT    NOT NULL,
	definition_id      TEXT    NOT NULL,
	definition_version INTEGER NOT NULL,
	definition_digest  TEXT    NOT NULL DEFAULT '',
	state_version      INTEGER NOT NULL,
	status             TEXT    NOT NULL,
	trigger_key        TEXT    NOT NULL,
	trigger_seq        INTEGER NOT NULL DEFAULT 0,
	root_id            TEXT    NOT NULL DEFAULT '',
	depth              INTEGER NOT NULL DEFAULT 0,
	created_at         TEXT    NOT NULL,
	updated_at         TEXT    NOT NULL,
	deadline_at        TEXT    NOT NULL,
	state_json         TEXT    NOT NULL,
	state_digest       TEXT    NOT NULL,
	reason             TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_instances_ns_status ON instances(namespace, status, run_key);

CREATE TABLE members (
	run_key       TEXT    NOT NULL,
	step_id       TEXT    NOT NULL,
	iteration     INTEGER NOT NULL,
	member_id     TEXT    NOT NULL,
	attempt       INTEGER NOT NULL,
	effect_key    TEXT    NOT NULL DEFAULT '',
	target_id     TEXT    NOT NULL,
	target_digest TEXT    NOT NULL DEFAULT '',
	status        TEXT    NOT NULL,
	handle        TEXT    NOT NULL DEFAULT '',
	receipt_ref   TEXT    NOT NULL DEFAULT '',
	output_digest TEXT    NOT NULL DEFAULT '',
	member_json   TEXT    NOT NULL,
	updated_at    TEXT    NOT NULL,
	PRIMARY KEY(run_key, step_id, iteration, member_id),
	FOREIGN KEY(run_key) REFERENCES instances(run_key)
);

CREATE TABLE decisions (
	seq              INTEGER PRIMARY KEY AUTOINCREMENT,
	run_key          TEXT    NOT NULL,
	from_version     INTEGER NOT NULL,
	to_version       INTEGER NOT NULL,
	evaluated_at     TEXT    NOT NULL,
	policy_digest    TEXT    NOT NULL,
	compiler_version TEXT    NOT NULL,
	input_digest     TEXT    NOT NULL,
	state_digest     TEXT    NOT NULL,
	intents_digest   TEXT    NOT NULL,
	decision_json    TEXT    NOT NULL,
	UNIQUE(run_key, to_version)
);
CREATE INDEX idx_decisions_run ON decisions(run_key, to_version);

CREATE TABLE timers (
	timer_key        TEXT    PRIMARY KEY,
	namespace        TEXT    NOT NULL,
	kind             TEXT    NOT NULL,
	owner_key        TEXT    NOT NULL,
	generation       INTEGER NOT NULL,
	state            TEXT    NOT NULL,
	due_at           TEXT    NOT NULL,
	nominal_utc      TEXT    NOT NULL DEFAULT '',
	misfire          TEXT    NOT NULL DEFAULT '',
	catch_up_limit   INTEGER NOT NULL DEFAULT 0,
	cron_expr        TEXT    NOT NULL DEFAULT '',
	schedule_id      TEXT    NOT NULL DEFAULT '',
	schedule_version INTEGER NOT NULL DEFAULT 0,
	payload_summary  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_timers_state_due ON timers(state, due_at, timer_key);
CREATE INDEX idx_timers_owner ON timers(namespace, kind, owner_key, generation);

CREATE TABLE occurrences (
	occurrence_key TEXT    PRIMARY KEY,
	namespace      TEXT    NOT NULL,
	schedule_id    TEXT    NOT NULL,
	version        INTEGER NOT NULL,
	nominal_utc    TEXT    NOT NULL,
	fired_at       TEXT    NOT NULL,
	dropped_count  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE effects (
	effect_key       TEXT    PRIMARY KEY,
	run_key          TEXT    NOT NULL,
	namespace        TEXT    NOT NULL,
	step_id          TEXT    NOT NULL,
	iteration        INTEGER NOT NULL,
	member_id        TEXT    NOT NULL,
	attempt          INTEGER NOT NULL,
	target_id        TEXT    NOT NULL,
	target_digest    TEXT    NOT NULL DEFAULT '',
	status           TEXT    NOT NULL,
	lease_owner      TEXT    NOT NULL DEFAULT '',
	lease_epoch      INTEGER NOT NULL DEFAULT 0,
	lease_until      TEXT    NOT NULL DEFAULT '',
	handle           TEXT    NOT NULL DEFAULT '',
	not_before       TEXT    NOT NULL,
	deadline_at      TEXT    NOT NULL,
	cancel_requested INTEGER NOT NULL DEFAULT 0,
	reason           TEXT    NOT NULL DEFAULT '',
	receipt_ref      TEXT    NOT NULL DEFAULT '',
	output_digest    TEXT    NOT NULL DEFAULT '',
	command_json     TEXT    NOT NULL,
	created_at       TEXT    NOT NULL,
	updated_at       TEXT    NOT NULL
);
CREATE INDEX idx_effects_status_nb ON effects(status, not_before, effect_key);
CREATE INDEX idx_effects_handle ON effects(handle);
CREATE INDEX idx_effects_run ON effects(run_key, step_id);

CREATE TABLE reservations (
	namespace  TEXT    NOT NULL,
	scope      TEXT    NOT NULL,
	window     TEXT    NOT NULL,
	effect_key TEXT    NOT NULL,
	root_id    TEXT    NOT NULL DEFAULT '',
	released   INTEGER NOT NULL DEFAULT 0,
	created_at TEXT    NOT NULL,
	updated_at TEXT    NOT NULL,
	PRIMARY KEY(namespace, scope, window, effect_key)
);
CREATE INDEX idx_reservations_active ON reservations(namespace, scope, window, released);

CREATE TABLE observations (
	namespace          TEXT    NOT NULL,
	graph_id           TEXT    NOT NULL,
	graph_epoch        INTEGER NOT NULL,
	claim_id           TEXT    NOT NULL,
	revision           INTEGER NOT NULL,
	stale              INTEGER NOT NULL,
	expired            INTEGER NOT NULL,
	revoked            INTEGER NOT NULL,
	input_fingerprint  TEXT    NOT NULL,
	reason_fingerprint TEXT    NOT NULL,
	observed_at        TEXT    NOT NULL,
	snapshot_json      TEXT    NOT NULL,
	PRIMARY KEY(namespace, graph_id, graph_epoch, claim_id)
);

CREATE TABLE repairs (
	repair_key        TEXT    PRIMARY KEY,
	namespace         TEXT    NOT NULL,
	graph_id          TEXT    NOT NULL,
	graph_epoch       INTEGER NOT NULL,
	claim_id          TEXT    NOT NULL,
	input_fingerprint TEXT    NOT NULL,
	binding_digest    TEXT    NOT NULL,
	redrive_gen       INTEGER NOT NULL DEFAULT 0,
	status            TEXT    NOT NULL,
	effect_key        TEXT    NOT NULL DEFAULT '',
	handle            TEXT    NOT NULL DEFAULT '',
	attempt           INTEGER NOT NULL DEFAULT 0,
	reason            TEXT    NOT NULL DEFAULT '',
	waiters_json      TEXT    NOT NULL DEFAULT '[]',
	created_at        TEXT    NOT NULL,
	updated_at        TEXT    NOT NULL
);
CREATE INDEX idx_repairs_claim ON repairs(namespace, graph_id, graph_epoch, claim_id, status);

CREATE TABLE apply_intents (
	apply_key        TEXT    PRIMARY KEY,
	repair_key       TEXT    NOT NULL,
	namespace        TEXT    NOT NULL,
	graph_id         TEXT    NOT NULL,
	graph_epoch      INTEGER NOT NULL,
	claim_id         TEXT    NOT NULL,
	status           TEXT    NOT NULL,
	preimage_digest  TEXT    NOT NULL,
	postimage_digest TEXT    NOT NULL,
	intent_json      TEXT    NOT NULL,
	outcome_json     TEXT    NOT NULL DEFAULT '',
	reason           TEXT    NOT NULL DEFAULT '',
	created_at       TEXT    NOT NULL,
	updated_at       TEXT    NOT NULL
);
CREATE INDEX idx_apply_status ON apply_intents(namespace, graph_id, status);

CREATE TABLE dead_letters (
	dead_letter_key TEXT    PRIMARY KEY,
	namespace       TEXT    NOT NULL,
	kind            TEXT    NOT NULL,
	origin_key      TEXT    NOT NULL,
	generation      INTEGER NOT NULL,
	reason          TEXT    NOT NULL,
	error_kind      TEXT    NOT NULL,
	diagnostic      TEXT    NOT NULL DEFAULT '',
	operator        TEXT    NOT NULL DEFAULT '',
	redrive_link    TEXT    NOT NULL DEFAULT '',
	created_at      TEXT    NOT NULL
);
CREATE INDEX idx_dead_letters_ns ON dead_letters(namespace, created_at, dead_letter_key);

CREATE TABLE audit (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	namespace   TEXT    NOT NULL,
	principal   TEXT    NOT NULL,
	action      TEXT    NOT NULL,
	subject_key TEXT    NOT NULL DEFAULT '',
	reason      TEXT    NOT NULL,
	detail      TEXT    NOT NULL DEFAULT '',
	recorded_at TEXT    NOT NULL
);
CREATE INDEX idx_audit_ns_seq ON audit(namespace, seq);
`,
	},
	{
		version: 2,
		sql: `
ALTER TABLE journal ADD COLUMN correlation TEXT NOT NULL DEFAULT '';
ALTER TABLE journal ADD COLUMN subject TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_journal_ns_corr_seq ON journal(namespace, correlation, seq);
CREATE INDEX idx_journal_ns_corr_topic_seq ON journal(namespace, correlation, topic, seq);
`,
	},
}

func migrationChecksum(sqlText string) string {
	sum := sha256.Sum256([]byte(sqlText))
	return hex.EncodeToString(sum[:])
}

func checkAndMigrate(ctx context.Context, db *sql.DB, readOnly bool, now time.Time) error {
	// Verify SQLite structural integrity before trusting or mutating state.
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&check); err != nil {
		return mapSQLiteError(err, "pragma quick_check")
	}
	if check != "ok" {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("sqlite integrity check failed: %s", check))
	}

	var appID uint32
	if err := db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil {
		return mapSQLiteError(err, "read application_id")
	}
	var userVersion int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVersion); err != nil {
		return mapSQLiteError(err, "read user_version")
	}
	var tableCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&tableCount); err != nil {
		return mapSQLiteError(err, "inspect sqlite_master")
	}

	// Refuse newer database schemas immediately (C15).
	if userVersion > CurrentSchemaVersion {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("database schema version %d is newer than supported version %d", userVersion, CurrentSchemaVersion))
	}

	// Refuse foreign SQLite databases with a mismatched application_id or
	// existing non-Eventum tables.
	isFresh := appID == 0 && userVersion == 0 && tableCount == 0
	if !isFresh {
		if appID != ApplicationID {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
				fmt.Sprintf("database application_id 0x%08x does not match Eventum 0x%08x", appID, ApplicationID))
		}
		if userVersion == 0 && tableCount > 0 {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
				"database has tables at schema version 0 (corrupt or interrupted migration)")
		}
	}

	if userVersion == CurrentSchemaVersion {
		// Verify recorded migration checksums match all known schema versions.
		for _, m := range migrations {
			var storedChecksum string
			err := db.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version = ?`, m.version).Scan(&storedChecksum)
			if err != nil {
				return contract.WrapError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible, fmt.Sprintf("missing schema_migrations record v%d", m.version), err)
			}
			want := migrationChecksum(m.sql)
			if storedChecksum != want {
				return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible, fmt.Sprintf("migration checksum mismatch v%d", m.version))
			}
		}
		return nil
	}

	if readOnly {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("read-only open cannot migrate database from version %d to %d", userVersion, CurrentSchemaVersion))
	}

	for _, m := range migrations {
		if m.version <= userVersion {
			continue
		}
		conn, err := db.Conn(ctx)
		if err != nil {
			return mapSQLiteError(err, "acquire migration conn")
		}
		err = func() error {
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
				return mapSQLiteError(err, "begin migration tx")
			}
			committed := false
			defer func() {
				if !committed {
					_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
				}
			}()
			if _, err := conn.ExecContext(ctx, m.sql); err != nil {
				return mapSQLiteError(err, fmt.Sprintf("apply migration v%d", m.version))
			}
			if m.version == 2 {
				if err := backfillJournalScopeIndexTx(ctx, conn); err != nil {
					return err
				}
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO schema_migrations(version, checksum, applied_at) VALUES(?, ?, ?)`,
				m.version, migrationChecksum(m.sql), formatStoreUTC(now),
			); err != nil {
				return mapSQLiteError(err, fmt.Sprintf("record migration v%d", m.version))
			}
			if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d`, ApplicationID)); err != nil {
				return mapSQLiteError(err, "set application_id")
			}
			if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
				return mapSQLiteError(err, "set user_version")
			}
			if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
				return mapSQLiteError(err, "commit migration tx")
			}
			committed = true
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

func backfillJournalScopeIndexTx(ctx context.Context, conn *sql.Conn) error {
	var afterSeq int64
	type rowMeta struct {
		seq         int64
		correlation string
		subject     string
	}
	for {
		rows, err := conn.QueryContext(ctx, `SELECT seq, envelope_json FROM journal WHERE seq > ? ORDER BY seq ASC LIMIT 512`, afterSeq)
		if err != nil {
			return mapSQLiteError(err, "scan journal for index backfill")
		}
		var batch []rowMeta
		var lastSeq int64
		for rows.Next() {
			var seq int64
			var envJSON string
			if err := rows.Scan(&seq, &envJSON); err != nil {
				rows.Close()
				return mapSQLiteError(err, "scan journal row for index backfill")
			}
			lastSeq = seq
			if ev, derr := contract.DecodeEvent([]byte(envJSON)); derr == nil {
				if ev.Correlation != "" || ev.Subject != "" {
					batch = append(batch, rowMeta{seq: seq, correlation: ev.Correlation, subject: ev.Subject})
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return mapSQLiteError(err, "iterate journal for index backfill")
		}
		rows.Close()
		for _, item := range batch {
			if _, err := conn.ExecContext(ctx, `UPDATE journal SET correlation = ?, subject = ? WHERE seq = ?`,
				item.correlation, item.subject, item.seq); err != nil {
				return mapSQLiteError(err, "backfill journal index columns")
			}
		}
		if lastSeq == 0 || lastSeq == afterSeq {
			break
		}
		afterSeq = lastSeq
	}
	return nil
}

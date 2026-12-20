package comlink

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	_ "modernc.org/sqlite"
)

const (
	fedAppID         uint32 = 0x45564634 // "EVF4" — separate from local v1 store ApplicationID
	fedSchemaVersion int    = 1
	fedTimeFormat           = "2006-01-02T15:04:05.000000000Z"
)

const fedSchemaSQL = `
CREATE TABLE IF NOT EXISTS fed_outbox (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	dest_seq    INTEGER NOT NULL,
	frame_key   TEXT    NOT NULL UNIQUE,
	dest_peer   TEXT    NOT NULL,
	namespace   TEXT    NOT NULL,
	epoch       INTEGER NOT NULL,
	frame_kind  TEXT    NOT NULL,
	frame_json  TEXT    NOT NULL,
	sig_hex     TEXT    NOT NULL,
	signed_json TEXT    NOT NULL DEFAULT '',
	acked       INTEGER NOT NULL DEFAULT 0,
	inbox_seq   INTEGER NOT NULL DEFAULT 0,
	created_at  TEXT    NOT NULL,
	acked_at    TEXT    NOT NULL DEFAULT '',
	UNIQUE(dest_peer, dest_seq)
);
CREATE INDEX IF NOT EXISTS idx_fed_outbox_dest_acked ON fed_outbox(dest_peer, acked, dest_seq);

CREATE TABLE IF NOT EXISTS fed_inbox (
	inbox_seq    INTEGER PRIMARY KEY AUTOINCREMENT,
	origin_peer  TEXT    NOT NULL,
	origin_seq   INTEGER NOT NULL,
	frame_key    TEXT    NOT NULL,
	frame_digest TEXT    NOT NULL,
	namespace    TEXT    NOT NULL,
	epoch        INTEGER NOT NULL,
	frame_kind   TEXT    NOT NULL,
	frame_json   TEXT    NOT NULL,
	sig_hex      TEXT    NOT NULL,
	recorded_at  TEXT    NOT NULL,
	UNIQUE(origin_peer, frame_key)
);
CREATE INDEX IF NOT EXISTS idx_fed_inbox_origin_seq ON fed_inbox(origin_peer, origin_seq);

CREATE TABLE IF NOT EXISTS fed_peer_cursors (
	peer_id              TEXT    PRIMARY KEY,
	last_contiguous_seq  INTEGER NOT NULL DEFAULT 0,
	last_receipt_seq     INTEGER NOT NULL DEFAULT 0,
	updated_at           TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS fed_receipts (
	receipt_seq      INTEGER PRIMARY KEY AUTOINCREMENT,
	effect_key       TEXT    NOT NULL UNIQUE,
	origin_authority TEXT    NOT NULL,
	dest_peer        TEXT    NOT NULL,
	namespace        TEXT    NOT NULL,
	epoch            INTEGER NOT NULL,
	frame_json       TEXT    NOT NULL,
	sig_hex          TEXT    NOT NULL,
	recorded_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS fed_epochs (
	namespace      TEXT    NOT NULL,
	resource_id    TEXT    NOT NULL,
	home_authority TEXT    NOT NULL,
	epoch          INTEGER NOT NULL,
	drained        INTEGER NOT NULL DEFAULT 0,
	updated_at     TEXT    NOT NULL,
	PRIMARY KEY(namespace, resource_id)
);

CREATE TABLE IF NOT EXISTS fed_remote_jobs (
	effect_key            TEXT    PRIMARY KEY,
	run_key               TEXT    NOT NULL,
	origin_peer           TEXT    NOT NULL,
	namespace             TEXT    NOT NULL,
	epoch                 INTEGER NOT NULL,
	target_id             TEXT    NOT NULL,
	pipeline              TEXT    NOT NULL,
	target_content_digest TEXT    NOT NULL DEFAULT '',
	evidence_node         TEXT    NOT NULL DEFAULT '',
	input_fingerprint     TEXT    NOT NULL DEFAULT '',
	verify_level          TEXT    NOT NULL DEFAULT 'accepted',
	step_id               TEXT    NOT NULL,
	iteration             INTEGER NOT NULL,
	attempt               INTEGER NOT NULL,
	handle                TEXT    NOT NULL,
	status                TEXT    NOT NULL,
	policy_dig            TEXT    NOT NULL,
	created_at            TEXT    NOT NULL,
	updated_at            TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS fed_audit (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	namespace   TEXT    NOT NULL,
	principal   TEXT    NOT NULL,
	action      TEXT    NOT NULL,
	subject_key TEXT    NOT NULL,
	reason      TEXT    NOT NULL,
	detail      TEXT    NOT NULL,
	recorded_at TEXT    NOT NULL
);
`

// peerStore is a peer-local durable SQLite WAL persistence store for M4
// outbox, inbox, contiguous cursors, authenticated receipts, epochs, and remote
// jobs. Peers NEVER share a database file.
type peerStore struct {
	mu     sync.Mutex
	path   string
	db     *sql.DB
	closed bool
}

func openPeerStore(ctx context.Context, path string) (*peerStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "federation peer db_path must not be empty")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, "refusing symlink federation db_path")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat federation db_path", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "mkdir federation db dir", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	dsn := fmt.Sprintf("file:%s?mode=rwc&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", abs)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open federation sqlite", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := initPeerDB(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return &peerStore{path: path, db: db}, nil
}

func initPeerDB(ctx context.Context, db *sql.DB) error {
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable WAL", err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set synchronous=FULL", err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "enable foreign_keys", err)
	}
	var appID uint32
	if err := db.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&appID); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read application_id", err)
	}
	var ver int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read user_version", err)
	}
	if ver > fedSchemaVersion {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("federation schema version %d newer than supported %d", ver, fedSchemaVersion))
	}
	if appID != 0 && appID != fedAppID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("federation db application_id 0x%08x mismatch (want 0x%08x)", appID, fedAppID))
	}
	if ver == 0 {
		if _, err := db.ExecContext(ctx, fedSchemaSQL); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "create federation schema", err)
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d`, fedAppID)); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set federation application_id", err)
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, fedSchemaVersion)); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "set federation user_version", err)
		}
	}
	return nil
}

func (s *peerStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.db.Close()
}

func (s *peerStore) withTx(ctx context.Context, fn func(*sql.Conn) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "acquire federation conn", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "begin federation tx", err)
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
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "commit federation tx", err)
	}
	committed = true
	return nil
}

// enqueueOutbox commits an outbound frame durably BEFORE send. Re-enqueuing an
// identical frame_key with matching canonical payload returns the existing
// record idempotently; conflicting content under the same key fails closed.
func (s *peerStore) enqueueOutbox(
	ctx context.Context,
	destPeer string,
	f contract.FederationFrame,
	signFn func(contract.FederationFrame) (SignedFrame, error),
	now time.Time,
) (OutboxRecord, bool, error) {
	var out OutboxRecord
	var dup bool
	err := s.withTx(ctx, func(conn *sql.Conn) error {
		var existingJSON, existingSig, existingSignedJSON, createdStr, ackedStr string
		var seq, epoch, inboxSeq uint64
		var ackedInt int
		var existingDest, existingNS, existingKind string
		err := conn.QueryRowContext(ctx,
			`SELECT dest_seq, dest_peer, namespace, epoch, frame_kind, frame_json, sig_hex, signed_json, acked, inbox_seq, created_at, acked_at
			 FROM fed_outbox WHERE frame_key = ?`, string(f.Key),
		).Scan(&seq, &existingDest, &existingNS, &epoch, &existingKind, &existingJSON, &existingSig, &existingSignedJSON, &ackedInt, &inboxSeq, &createdStr, &ackedStr)
		if err == nil {
			existingFrame, derr := contract.DecodeFederationFrame([]byte(existingJSON))
			if derr != nil {
				return derr
			}
			// Compare content ignoring assigned Seq so caller retries with seq=0 or same seq deduplicate.
			cmpExisting := existingFrame
			cmpExisting.Seq = 1
			cmpIncoming := f
			cmpIncoming.Seq = 1
			digOld, e1 := contract.CanonicalDigest(cmpExisting)
			digNew, e2 := contract.CanonicalDigest(cmpIncoming)
			if e1 != nil || e2 != nil || digOld != digNew {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
					fmt.Sprintf("conflicting outbound federation frame for key %s", f.Key))
			}
			ct, perr := contract.ParseUTC(createdStr)
			if perr != nil {
				return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox created_at", perr)
			}
			sf, serr := decodeOutboxSigned(existingFrame, existingJSON, existingSig, existingSignedJSON)
			if serr != nil {
				return serr
			}
			out = OutboxRecord{
				Seq:       seq,
				FrameKey:  f.Key,
				DestPeer:  existingDest,
				Namespace: existingNS,
				Epoch:     epoch,
				FrameKind: existingKind,
				Frame:     existingFrame,
				RawJSON:   []byte(existingJSON),
				SigHex:    existingSig,
				Signed:    sf,
				Acked:     ackedInt != 0,
				InboxSeq:  inboxSeq,
				CreatedAt: ct,
			}
			if ackedStr != "" {
				at, aerr := contract.ParseUTC(ackedStr)
				if aerr != nil {
					return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox acked_at", aerr)
				}
				out.AckedAt = &at
			}
			dup = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "query fed_outbox", err)
		}

		// Allocate strictly contiguous monotonic sequence number PER destination peer
		// so multi-peer traffic never introduces false gaps in per-peer cursors.
		var maxSeq uint64
		if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(dest_seq), 0) FROM fed_outbox WHERE dest_peer = ?`, destPeer).Scan(&maxSeq); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "max fed_outbox dest_seq", err)
		}
		assignedSeq := maxSeq + 1
		if f.Seq > assignedSeq {
			assignedSeq = f.Seq
		}
		f.Seq = assignedSeq

		signed, serr := signFn(f)
		if serr != nil {
			return serr
		}
		signedBytes, merr := json.Marshal(signed)
		if merr != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "marshal signed outbox frame", merr)
		}
		ts := now.UTC().Format(fedTimeFormat)
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO fed_outbox(dest_seq, frame_key, dest_peer, namespace, epoch, frame_kind, frame_json, sig_hex, signed_json, acked, inbox_seq, created_at, acked_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, '')`,
			assignedSeq, string(f.Key), destPeer, f.Namespace, f.Epoch, f.FrameKind, string(signed.RawJSON), signed.SignatureHex, string(signedBytes), ts,
		); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "insert fed_outbox", err)
		}
		out = OutboxRecord{
			Seq:       assignedSeq,
			FrameKey:  f.Key,
			DestPeer:  destPeer,
			Namespace: f.Namespace,
			Epoch:     f.Epoch,
			FrameKind: f.FrameKind,
			Frame:     signed.Frame,
			RawJSON:   signed.RawJSON,
			SigHex:    signed.SignatureHex,
			Signed:    signed,
			Acked:     false,
			CreatedAt: now.UTC(),
		}
		return nil
	})
	return out, dup, err
}

func (s *peerStore) markOutboxAcked(ctx context.Context, frameKey contract.Key, inboxSeq uint64, now time.Time) error {
	return s.withTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`UPDATE fed_outbox SET acked = 1, inbox_seq = ?, acked_at = ? WHERE frame_key = ?`,
			inboxSeq, now.UTC().Format(fedTimeFormat), string(frameKey),
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "mark outbox acked", err)
		}
		return nil
	})
}

func (s *peerStore) getOutboxByKey(ctx context.Context, frameKey contract.Key) (OutboxRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return OutboxRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var r OutboxRecord
	var keyStr, fJSON, signedJSON, createdStr, ackedStr string
	var ackedInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT dest_seq, frame_key, dest_peer, namespace, epoch, frame_kind, frame_json, sig_hex, signed_json, acked, inbox_seq, created_at, acked_at
		 FROM fed_outbox WHERE frame_key = ?`, string(frameKey),
	).Scan(&r.Seq, &keyStr, &r.DestPeer, &r.Namespace, &r.Epoch, &r.FrameKind, &fJSON, &r.SigHex, &signedJSON, &ackedInt, &r.InboxSeq, &createdStr, &ackedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, false, nil
	}
	if err != nil {
		return OutboxRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "get fed_outbox by key", err)
	}
	f, derr := contract.DecodeFederationFrame([]byte(fJSON))
	if derr != nil {
		return OutboxRecord{}, false, derr
	}
	sf, serr := decodeOutboxSigned(f, fJSON, r.SigHex, signedJSON)
	if serr != nil {
		return OutboxRecord{}, false, serr
	}
	ct, perr := contract.ParseUTC(createdStr)
	if perr != nil {
		return OutboxRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox created_at", perr)
	}
	r.FrameKey = contract.Key(keyStr)
	r.Frame = f
	r.RawJSON = []byte(fJSON)
	r.Signed = sf
	r.Acked = ackedInt != 0
	r.CreatedAt = ct
	if ackedStr != "" {
		at, aerr := contract.ParseUTC(ackedStr)
		if aerr != nil {
			return OutboxRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox acked_at", aerr)
		}
		r.AckedAt = &at
	}
	return r, true, nil
}

func decodeOutboxSigned(f contract.FederationFrame, fJSON, sigHex, signedJSON string) (SignedFrame, error) {
	if strings.TrimSpace(signedJSON) != "" {
		var sf SignedFrame
		if err := json.Unmarshal([]byte(signedJSON), &sf); err != nil {
			return SignedFrame{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode signed outbox frame", err)
		}
		// Restore strictly decoded frames (exact int64 scalars, zero float64) across the proof chain.
		sf.Frame = f
		for cur := sf.OriginProof; cur != nil; cur = cur.OriginProof {
			if len(cur.RawJSON) > 0 {
				pf, perr := contract.DecodeFederationFrame(cur.RawJSON)
				if perr != nil {
					return SignedFrame{}, perr
				}
				cur.Frame = pf
			}
		}
		return sf, nil
	}
	dig, err := contract.CanonicalJSONDigest([]byte(fJSON))
	if err != nil {
		return SignedFrame{}, err
	}
	return SignedFrame{
		Frame:        f,
		FrameDigest:  dig,
		SignatureHex: sigHex,
		RawJSON:      []byte(fJSON),
	}, nil
}

func (s *peerStore) listOutboxForSync(ctx context.Context, destPeer string, afterContiguous uint64, limit int) ([]OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	if limit <= 0 {
		limit = int(DefaultMaxGapSpan)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT dest_seq, frame_key, dest_peer, namespace, epoch, frame_kind, frame_json, sig_hex, signed_json, acked, inbox_seq, created_at, acked_at
		 FROM fed_outbox
		 WHERE dest_peer = ? AND (acked = 0 OR dest_seq > ?)
		 ORDER BY dest_seq ASC LIMIT ?`,
		destPeer, afterContiguous, limit,
	)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "list fed_outbox", err)
	}
	defer rows.Close()

	var out []OutboxRecord
	for rows.Next() {
		var r OutboxRecord
		var keyStr, fJSON, signedJSON, createdStr, ackedStr string
		var ackedInt int
		if err := rows.Scan(&r.Seq, &keyStr, &r.DestPeer, &r.Namespace, &r.Epoch, &r.FrameKind, &fJSON, &r.SigHex, &signedJSON, &ackedInt, &r.InboxSeq, &createdStr, &ackedStr); err != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "scan fed_outbox", err)
		}
		f, derr := contract.DecodeFederationFrame([]byte(fJSON))
		if derr != nil {
			return nil, derr
		}
		sf, serr := decodeOutboxSigned(f, fJSON, r.SigHex, signedJSON)
		if serr != nil {
			return nil, serr
		}
		r.FrameKey = contract.Key(keyStr)
		r.Frame = f
		r.RawJSON = []byte(fJSON)
		r.Signed = sf
		r.Acked = ackedInt != 0
		ct, perr := contract.ParseUTC(createdStr)
		if perr != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox created_at", perr)
		}
		r.CreatedAt = ct
		if ackedStr != "" {
			at, aerr := contract.ParseUTC(ackedStr)
			if aerr != nil {
				return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse outbox acked_at", aerr)
			}
			r.AckedAt = &at
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *peerStore) countUnackedOutboxForNamespace(ctx context.Context, namespace string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var cnt int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fed_outbox WHERE namespace = ? AND acked = 0`, namespace).Scan(&cnt); err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "count unacked outbox", err)
	}
	return cnt, nil
}

// commitInbox persists an authenticated inbound frame uniquely by
// (sender_peer, frame_key) BEFORE returning FederationAck, and advances the
// per-sender contiguous sequence watermark whenever gaps close.
func (s *peerStore) commitInbox(
	ctx context.Context,
	senderPeer string,
	f contract.FederationFrame,
	frameDigest contract.Digest,
	rawJSON []byte,
	sigHex string,
	now time.Time,
) (contract.FederationAck, bool, error) {
	if senderPeer == "" {
		senderPeer = f.OriginAuthority
	}
	var ack contract.FederationAck
	var dup bool
	err := s.withTx(ctx, func(conn *sql.Conn) error {
		var existingSeq uint64
		var existingDigest, recordedStr string
		err := conn.QueryRowContext(ctx,
			`SELECT inbox_seq, frame_digest, recorded_at FROM fed_inbox WHERE origin_peer = ? AND frame_key = ?`,
			senderPeer, string(f.Key),
		).Scan(&existingSeq, &existingDigest, &recordedStr)
		if err == nil {
			if contract.Digest(existingDigest) != frameDigest {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
					fmt.Sprintf("conflicting inbound frame for sender=%s key=%s", senderPeer, f.Key))
			}
			rt, perr := contract.ParseUTC(recordedStr)
			if perr != nil {
				return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse inbox recorded_at", perr)
			}
			ack = contract.FederationAck{
				Key:             f.Key,
				OriginAuthority: f.OriginAuthority,
				DestinationPeer: f.DestinationPeer,
				InboxSeq:        existingSeq,
				Duplicate:       true,
				RecordedAt:      rt,
			}
			dup = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "query fed_inbox", err)
		}

		ts := now.UTC().Format(fedTimeFormat)
		res, err := conn.ExecContext(ctx,
			`INSERT INTO fed_inbox(origin_peer, origin_seq, frame_key, frame_digest, namespace, epoch, frame_kind, frame_json, sig_hex, recorded_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			senderPeer, f.Seq, string(f.Key), string(frameDigest), f.Namespace, f.Epoch, f.FrameKind, string(rawJSON), sigHex, ts,
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "insert fed_inbox", err)
		}
		lid, err := res.LastInsertId()
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "fed_inbox last_insert_id", err)
		}

		// Advance contiguous origin_seq cursor strictly without skipping gaps.
		var cur uint64
		if err := conn.QueryRowContext(ctx,
			`SELECT last_contiguous_seq FROM fed_peer_cursors WHERE peer_id = ?`, senderPeer,
		).Scan(&cur); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read fed_peer_cursors", err)
		}
		rows, err := conn.QueryContext(ctx,
			`SELECT DISTINCT origin_seq FROM fed_inbox WHERE origin_peer = ? AND origin_seq > ? ORDER BY origin_seq ASC`,
			senderPeer, cur,
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "scan origin_seq gaps", err)
		}
		var seqs []uint64
		for rows.Next() {
			var sq uint64
			if err := rows.Scan(&sq); err != nil {
				_ = rows.Close()
				return err
			}
			seqs = append(seqs, sq)
		}
		_ = rows.Close()
		for _, sq := range seqs {
			if sq == cur+1 {
				cur = sq
			} else if sq > cur+1 {
				break
			}
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO fed_peer_cursors(peer_id, last_contiguous_seq, updated_at)
			 VALUES(?, ?, ?)
			 ON CONFLICT(peer_id) DO UPDATE SET last_contiguous_seq = excluded.last_contiguous_seq, updated_at = excluded.updated_at`,
			senderPeer, cur, ts,
		); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "upsert fed_peer_cursors", err)
		}

		ack = contract.FederationAck{
			Key:             f.Key,
			OriginAuthority: f.OriginAuthority,
			DestinationPeer: f.DestinationPeer,
			InboxSeq:        uint64(lid),
			Duplicate:       false,
			RecordedAt:      now.UTC(),
		}
		return nil
	})
	return ack, dup, err
}

func (s *peerStore) getPeerCursorStatus(ctx context.Context, originPeer string) (PeerCursorStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return PeerCursorStatus{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	st := PeerCursorStatus{PeerID: originPeer}
	if err := s.db.QueryRowContext(ctx,
		`SELECT last_contiguous_seq, last_receipt_seq FROM fed_peer_cursors WHERE peer_id = ?`, originPeer,
	).Scan(&st.LastContiguousSeq, &st.PendingReceiptCursor); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PeerCursorStatus{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read peer cursor", err)
	}
	st.HighestObservedSeq = st.LastContiguousSeq
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT origin_seq FROM fed_inbox WHERE origin_peer = ? AND origin_seq > ? ORDER BY origin_seq ASC`,
		originPeer, st.LastContiguousSeq,
	)
	if err != nil {
		return PeerCursorStatus{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read above-cursor seqs", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sq uint64
		if err := rows.Scan(&sq); err != nil {
			return PeerCursorStatus{}, err
		}
		st.ReceivedAboveCursor = append(st.ReceivedAboveCursor, sq)
		if sq > st.HighestObservedSeq {
			st.HighestObservedSeq = sq
		}
	}
	slices.Sort(st.ReceivedAboveCursor)
	return st, rows.Err()
}

func (s *peerStore) getPeerReceiptCursor(ctx context.Context, peerID string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var cur uint64
	err := s.db.QueryRowContext(ctx,
		`SELECT last_receipt_seq FROM fed_peer_cursors WHERE peer_id = ?`, peerID,
	).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read peer receipt cursor", err)
	}
	return cur, nil
}

func (s *peerStore) advancePeerReceiptCursor(ctx context.Context, peerID string, nextSeq uint64, now time.Time) error {
	if nextSeq == 0 {
		return nil
	}
	return s.withTx(ctx, func(conn *sql.Conn) error {
		ts := now.UTC().Format(fedTimeFormat)
		_, err := conn.ExecContext(ctx,
			`INSERT INTO fed_peer_cursors(peer_id, last_contiguous_seq, last_receipt_seq, updated_at)
			 VALUES(?, 0, ?, ?)
			 ON CONFLICT(peer_id) DO UPDATE SET
			   last_receipt_seq = CASE WHEN excluded.last_receipt_seq > fed_peer_cursors.last_receipt_seq THEN excluded.last_receipt_seq ELSE fed_peer_cursors.last_receipt_seq END,
			   updated_at = excluded.updated_at`,
			peerID, nextSeq, ts,
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "advance peer receipt cursor", err)
		}
		return nil
	})
}

func (s *peerStore) advancePeerReceiptCursorIfContiguous(ctx context.Context, peerID string, rseq uint64, now time.Time) error {
	if rseq == 0 {
		return nil
	}
	return s.withTx(ctx, func(conn *sql.Conn) error {
		var cur uint64
		err := conn.QueryRowContext(ctx,
			`SELECT last_receipt_seq FROM fed_peer_cursors WHERE peer_id = ?`, peerID,
		).Scan(&cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read peer receipt cursor", err)
		}
		if rseq != cur+1 {
			return nil
		}
		ts := now.UTC().Format(fedTimeFormat)
		_, err = conn.ExecContext(ctx,
			`INSERT INTO fed_peer_cursors(peer_id, last_contiguous_seq, last_receipt_seq, updated_at)
			 VALUES(?, 0, ?, ?)
			 ON CONFLICT(peer_id) DO UPDATE SET
			   last_receipt_seq = excluded.last_receipt_seq,
			   updated_at = excluded.updated_at`,
			peerID, rseq, ts,
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "advance contiguous receipt cursor", err)
		}
		return nil
	})
}

func (s *peerStore) saveReceipt(ctx context.Context, effectKey contract.Key, sf SignedFrame, now time.Time) (uint64, error) {
	var receiptSeq uint64
	err := s.withTx(ctx, func(conn *sql.Conn) error {
		var existing uint64
		err := conn.QueryRowContext(ctx, `SELECT receipt_seq FROM fed_receipts WHERE effect_key = ?`, string(effectKey)).Scan(&existing)
		if err == nil {
			receiptSeq = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "query fed_receipts", err)
		}
		res, err := conn.ExecContext(ctx,
			`INSERT INTO fed_receipts(effect_key, origin_authority, dest_peer, namespace, epoch, frame_json, sig_hex, recorded_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			string(effectKey), sf.Frame.OriginAuthority, sf.Frame.DestinationPeer, sf.Frame.Namespace, sf.Frame.Epoch,
			string(sf.RawJSON), sf.SignatureHex, now.UTC().Format(fedTimeFormat),
		)
		if err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "insert fed_receipts", err)
		}
		lid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		receiptSeq = uint64(lid)
		return nil
	})
	return receiptSeq, err
}

func (s *peerStore) listReceipts(ctx context.Context, afterSeq uint64, limit int) ([]SignedFrame, error) {
	return s.listReceiptsFiltered(ctx, "", afterSeq, limit)
}

func (s *peerStore) listReceiptsForDest(ctx context.Context, destPeer string, afterSeq uint64, limit int) ([]SignedFrame, error) {
	return s.listReceiptsFiltered(ctx, destPeer, afterSeq, limit)
}

func (s *peerStore) listReceiptsFiltered(ctx context.Context, destPeer string, afterSeq uint64, limit int) ([]SignedFrame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	if limit <= 0 {
		limit = 64
	}
	var rows *sql.Rows
	var err error
	if destPeer != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT receipt_seq, frame_json, sig_hex FROM fed_receipts WHERE dest_peer = ? AND receipt_seq > ? ORDER BY receipt_seq ASC LIMIT ?`,
			destPeer, afterSeq, limit,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT receipt_seq, frame_json, sig_hex FROM fed_receipts WHERE receipt_seq > ? ORDER BY receipt_seq ASC LIMIT ?`,
			afterSeq, limit,
		)
	}
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "list fed_receipts", err)
	}
	defer rows.Close()
	var out []SignedFrame
	for rows.Next() {
		var rseq uint64
		var rawStr, sigHex string
		if err := rows.Scan(&rseq, &rawStr, &sigHex); err != nil {
			return nil, err
		}
		f, derr := contract.DecodeFederationFrame([]byte(rawStr))
		if derr != nil {
			return nil, derr
		}
		dig, cerr := contract.CanonicalJSONDigest([]byte(rawStr))
		if cerr != nil {
			return nil, cerr
		}
		out = append(out, SignedFrame{
			Frame:        f,
			FrameDigest:  dig,
			SignatureHex: sigHex,
			RawJSON:      []byte(rawStr),
			ReceiptSeq:   rseq,
		})
	}
	return out, rows.Err()
}

func (s *peerStore) getReceiptByEffectKey(ctx context.Context, effectKey contract.Key) (SignedFrame, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return SignedFrame{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var rawStr, sigHex string
	err := s.db.QueryRowContext(ctx, `SELECT frame_json, sig_hex FROM fed_receipts WHERE effect_key = ?`, string(effectKey)).Scan(&rawStr, &sigHex)
	if errors.Is(err, sql.ErrNoRows) {
		return SignedFrame{}, false, nil
	}
	if err != nil {
		return SignedFrame{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "get fed_receipt", err)
	}
	f, derr := contract.DecodeFederationFrame([]byte(rawStr))
	if derr != nil {
		return SignedFrame{}, false, derr
	}
	dig, cerr := contract.CanonicalJSONDigest([]byte(rawStr))
	if cerr != nil {
		return SignedFrame{}, false, cerr
	}
	return SignedFrame{Frame: f, FrameDigest: dig, SignatureHex: sigHex, RawJSON: []byte(rawStr)}, true, nil
}

func (s *peerStore) upsertEpoch(ctx context.Context, rec EpochRecord) error {
	return s.withTx(ctx, func(conn *sql.Conn) error {
		drainedInt := 0
		if rec.Drained {
			drainedInt = 1
		}
		_, err := conn.ExecContext(ctx,
			`INSERT INTO fed_epochs(namespace, resource_id, home_authority, epoch, drained, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(namespace, resource_id) DO UPDATE SET
			   home_authority = excluded.home_authority,
			   epoch = excluded.epoch,
			   drained = excluded.drained,
			   updated_at = excluded.updated_at`,
			rec.Namespace, rec.ResourceID, rec.HomeAuthority, rec.Epoch, drainedInt, rec.UpdatedAt.UTC().Format(fedTimeFormat),
		)
		return err
	})
}

func (s *peerStore) getEpoch(ctx context.Context, namespace, resourceID string) (EpochRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return EpochRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var rec EpochRecord
	var drainedInt int
	var updStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT namespace, resource_id, home_authority, epoch, drained, updated_at
		 FROM fed_epochs WHERE namespace = ? AND resource_id = ?`, namespace, resourceID,
	).Scan(&rec.Namespace, &rec.ResourceID, &rec.HomeAuthority, &rec.Epoch, &drainedInt, &updStr)
	if errors.Is(err, sql.ErrNoRows) {
		return EpochRecord{}, false, nil
	}
	if err != nil {
		return EpochRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "get fed_epochs", err)
	}
	rec.Drained = drainedInt != 0
	ut, perr := contract.ParseUTC(updStr)
	if perr != nil {
		return EpochRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse epoch updated_at", perr)
	}
	rec.UpdatedAt = ut
	return rec, true, nil
}

func (s *peerStore) upsertRemoteJob(ctx context.Context, job RemoteJobRecord) (RemoteJobRecord, bool, error) {
	var out RemoteJobRecord
	var existed bool
	err := s.withTx(ctx, func(conn *sql.Conn) error {
		var existing RemoteJobRecord
		var statusStr, vlStr, cStr, uStr string
		err := conn.QueryRowContext(ctx,
			`SELECT effect_key, run_key, origin_peer, namespace, epoch, target_id, pipeline, target_content_digest, evidence_node, input_fingerprint, verify_level, step_id, iteration, attempt, handle, status, policy_dig, created_at, updated_at
			 FROM fed_remote_jobs WHERE effect_key = ?`, string(job.EffectKey),
		).Scan(&existing.EffectKey, &existing.RunKey, &existing.OriginPeer, &existing.Namespace, &existing.Epoch, &existing.TargetID, &existing.Pipeline,
			&existing.TargetContentDigest, &existing.EvidenceNode, &existing.InputFingerprint, &vlStr,
			&existing.StepID, &existing.Iteration, &existing.Attempt, &existing.Handle, &statusStr, &existing.PolicyDig, &cStr, &uStr)
		if err == nil {
			existing.Status = contract.EffectStatus(statusStr)
			existing.VerifyLevel = contract.VerifyLevel(vlStr)
			ct, perr := contract.ParseUTC(cStr)
			if perr != nil {
				return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job created_at", perr)
			}
			ut, uerr := contract.ParseUTC(uStr)
			if uerr != nil {
				return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job updated_at", uerr)
			}
			existing.CreatedAt = ct
			existing.UpdatedAt = ut
			out = existing
			existed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		vl := job.VerifyLevel
		if vl == "" {
			vl = contract.VerifyAccepted
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO fed_remote_jobs(effect_key, run_key, origin_peer, namespace, epoch, target_id, pipeline, target_content_digest, evidence_node, input_fingerprint, verify_level, step_id, iteration, attempt, handle, status, policy_dig, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			string(job.EffectKey), string(job.RunKey), job.OriginPeer, job.Namespace, job.Epoch, job.TargetID, job.Pipeline,
			string(job.TargetContentDigest), job.EvidenceNode, string(job.InputFingerprint), string(vl),
			job.StepID, job.Iteration, job.Attempt, string(job.Handle), string(job.Status), string(job.PolicyDig),
			job.CreatedAt.UTC().Format(fedTimeFormat), job.UpdatedAt.UTC().Format(fedTimeFormat),
		)
		if err != nil {
			return err
		}
		job.VerifyLevel = vl
		out = job
		return nil
	})
	return out, existed, err
}

func (s *peerStore) updateRemoteJobStatus(ctx context.Context, effectKey contract.Key, status contract.EffectStatus, now time.Time) error {
	return s.withTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`UPDATE fed_remote_jobs SET status = ?, updated_at = ? WHERE effect_key = ?`,
			string(status), now.UTC().Format(fedTimeFormat), string(effectKey),
		)
		return err
	})
}

func (s *peerStore) getRemoteJob(ctx context.Context, effectKey contract.Key) (RemoteJobRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return RemoteJobRecord{}, false, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	var r RemoteJobRecord
	var statusStr, vlStr, cStr, uStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT effect_key, run_key, origin_peer, namespace, epoch, target_id, pipeline, target_content_digest, evidence_node, input_fingerprint, verify_level, step_id, iteration, attempt, handle, status, policy_dig, created_at, updated_at
		 FROM fed_remote_jobs WHERE effect_key = ?`, string(effectKey),
	).Scan(&r.EffectKey, &r.RunKey, &r.OriginPeer, &r.Namespace, &r.Epoch, &r.TargetID, &r.Pipeline,
		&r.TargetContentDigest, &r.EvidenceNode, &r.InputFingerprint, &vlStr,
		&r.StepID, &r.Iteration, &r.Attempt, &r.Handle, &statusStr, &r.PolicyDig, &cStr, &uStr)
	if errors.Is(err, sql.ErrNoRows) {
		return RemoteJobRecord{}, false, nil
	}
	if err != nil {
		return RemoteJobRecord{}, false, err
	}
	r.Status = contract.EffectStatus(statusStr)
	r.VerifyLevel = contract.VerifyLevel(vlStr)
	ct, perr := contract.ParseUTC(cStr)
	if perr != nil {
		return RemoteJobRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job created_at", perr)
	}
	ut, uerr := contract.ParseUTC(uStr)
	if uerr != nil {
		return RemoteJobRecord{}, false, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job updated_at", uerr)
	}
	r.CreatedAt = ct
	r.UpdatedAt = ut
	return r, true, nil
}

func (s *peerStore) listRemoteJobs(ctx context.Context) ([]RemoteJobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "federation store closed")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT effect_key, run_key, origin_peer, namespace, epoch, target_id, pipeline, target_content_digest, evidence_node, input_fingerprint, verify_level, step_id, iteration, attempt, handle, status, policy_dig, created_at, updated_at
		 FROM fed_remote_jobs ORDER BY created_at ASC, effect_key ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemoteJobRecord
	for rows.Next() {
		var r RemoteJobRecord
		var statusStr, vlStr, cStr, uStr string
		if err := rows.Scan(&r.EffectKey, &r.RunKey, &r.OriginPeer, &r.Namespace, &r.Epoch, &r.TargetID, &r.Pipeline,
			&r.TargetContentDigest, &r.EvidenceNode, &r.InputFingerprint, &vlStr,
			&r.StepID, &r.Iteration, &r.Attempt, &r.Handle, &statusStr, &r.PolicyDig, &cStr, &uStr); err != nil {
			return nil, err
		}
		r.Status = contract.EffectStatus(statusStr)
		r.VerifyLevel = contract.VerifyLevel(vlStr)
		ct, perr := contract.ParseUTC(cStr)
		if perr != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job created_at", perr)
		}
		ut, uerr := contract.ParseUTC(uStr)
		if uerr != nil {
			return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "parse remote_job updated_at", uerr)
		}
		r.CreatedAt = ct
		r.UpdatedAt = ut
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *peerStore) appendAudit(ctx context.Context, ns, principal, action, subjectKey string, reason contract.ReasonCode, detail string, now time.Time) error {
	return s.withTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO fed_audit(namespace, principal, action, subject_key, reason, detail, recorded_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			ns, principal, action, subjectKey, string(reason), detail, now.UTC().Format(fedTimeFormat),
		)
		return err
	})
}

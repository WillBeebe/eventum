// Package comlink implements Eventum's opt-in M4 two-peer authorized routing
// preview (docs/operations.md §Federation preview, C16).
//
// Federation is strictly disabled by default (Config.Enabled == false) and must
// never be enabled implicitly in local v1 (M0-M3). Every peer owns an isolated
// local SQLite store (no shared database, no multi-primary store), authenticates
// versioned eventum.federation/v1 frames with Ed25519 signatures, commits
// outbox-before-send and inbox-uniqueness-before-ack, and enforces home-authority
// ownership for joins, budgets, and evidence advancement.
package comlink

import (
	"context"
	"crypto/ed25519"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

const (
	// DefaultMaxGapSpan bounds how many missing sequence numbers may be
	// recovered in a single reconnect sync pass.
	DefaultMaxGapSpan uint64 = 64

	// MaxAllowedGapSpan caps operator-configured gap recovery span.
	MaxAllowedGapSpan uint64 = 1000

	// SigningDomainFrame domain-separates Ed25519 signatures over canonical
	// eventum.federation/v1 frames.
	SigningDomainFrame = "eventum.federation.sig/v1\x00"

	// ReceiptKindAccepted and siblings classify signed remote execution receipts.
	ReceiptStatusAccepted  = string(contract.EffectAccepted)
	ReceiptStatusCompleted = string(contract.EffectCompleted)
	ReceiptStatusFailed    = string(contract.EffectFailed)
	ReceiptStatusRejected  = string(contract.EffectRejected)
	ReceiptStatusCancelled = string(contract.EffectCancelled)
)

// PeerCapabilities advertises what a registered federation peer supports.
type PeerCapabilities struct {
	SupportsDispatch        bool                   `json:"supports_dispatch"`
	SupportsEventExport     bool                   `json:"supports_event_export"`
	SupportsVerifiedReceipt bool                   `json:"supports_verified_receipt"`
	VerifyLevels            []contract.VerifyLevel `json:"verify_levels,omitempty"`
}

// SupportsVerifyLevel reports whether c advertises level.
func (c PeerCapabilities) SupportsVerifyLevel(level contract.VerifyLevel) bool {
	for _, v := range c.VerifyLevels {
		if v == level {
			return true
		}
	}
	return false
}

// PeerRegistration pins an explicitly authorized remote peer identity,
// cryptographic public key, pinned audience, allowed namespaces/topics/targets,
// hop limit, and authorization expiry.
type PeerRegistration struct {
	ID                string            `json:"id"`
	Audience          string            `json:"audience"`
	PublicKey         ed25519.PublicKey `json:"-"`
	AllowedNamespaces []string          `json:"allowed_namespaces"`
	ExportTopics      []string          `json:"export_topics,omitempty"`
	AllowedTargets    []string          `json:"allowed_targets,omitempty"`
	MaxHops           int               `json:"max_hops"`
	AuthExpiresAt     time.Time         `json:"auth_expires_at"`
	Capabilities      PeerCapabilities  `json:"capabilities"`
}

// Validate checks static invariants of a PeerRegistration fail-closed.
func (p PeerRegistration) Validate() error {
	if err := contract.ValidateID(p.ID); err != nil {
		return err
	}
	if err := contract.ValidateID(p.Audience); err != nil {
		return err
	}
	if len(p.PublicKey) != ed25519.PublicKeySize {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPeerUnauthorized,
			"peer registration requires a 32-byte Ed25519 public key")
	}
	if len(p.AllowedNamespaces) == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNamespaceDenied,
			"peer registration requires at least one allowed namespace")
	}
	for _, ns := range p.AllowedNamespaces {
		if err := contract.ValidateID(ns); err != nil {
			return err
		}
	}
	for _, topic := range p.ExportTopics {
		if err := contract.ValidateTopic(topic); err != nil {
			return err
		}
	}
	for _, tgt := range p.AllowedTargets {
		if err := contract.ValidateID(tgt); err != nil {
			return err
		}
	}
	if p.MaxHops < 1 || p.MaxHops > contract.DefaultMaxDepth {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonHopBudgetExceeded,
			"peer max_hops must be in [1, 16]")
	}
	if p.AuthExpiresAt.IsZero() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPeerAuthExpired,
			"peer registration requires explicit non-zero UTC auth_expires_at")
	}
	return nil
}

// AllowsNamespace reports whether ns is explicitly allowed for this peer.
func (p PeerRegistration) AllowsNamespace(ns string) bool {
	return slices.Contains(p.AllowedNamespaces, ns)
}

// AllowsTopic reports whether topic is explicitly exported for this peer.
func (p PeerRegistration) AllowsTopic(topic string) bool {
	return slices.Contains(p.ExportTopics, topic)
}

// AllowsTarget reports whether targetID is explicitly permitted on this peer.
func (p PeerRegistration) AllowsTarget(targetID string) bool {
	return slices.Contains(p.AllowedTargets, targetID)
}

// EpochRecord tracks authoritative home ownership and monotonic epoch for one
// (namespace, resource_id) pair. No multi-primary store or clock-based takeover
// is permitted.
type EpochRecord struct {
	Namespace     string    `json:"namespace"`
	ResourceID    string    `json:"resource_id"`
	HomeAuthority string    `json:"home_authority"`
	Epoch         uint64    `json:"epoch"`
	Drained       bool      `json:"drained"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// EpochTransferRequest describes an explicit manual ownership transfer after
// draining the prior home owner.
type EpochTransferRequest struct {
	Namespace        string
	ResourceID       string
	NewHomeAuthority string
	NewEpoch         uint64
	Operator         string
	Justification    string
}

// SignedFrame pairs a canonical eventum.federation/v1 frame with its
// RFC 8785 JCS SHA-256 digest and Ed25519 signature. For direct frames,
// RelayPeer is empty and OriginAuthority signed the frame directly. For
// bounded multi-hop forwarded frames, RelayPeer identifies the forwarding
// intermediary that signed the decremented hop frame and OriginProof carries
// the tamper-evident parent SignedFrame chain back to OriginAuthority.
type SignedFrame struct {
	Frame        contract.FederationFrame `json:"frame"`
	FrameDigest  contract.Digest          `json:"frame_digest"`
	SignatureHex string                   `json:"signature_hex"`
	RawJSON      []byte                   `json:"raw_json,omitempty"`
	RelayPeer    string                   `json:"relay_peer,omitempty"`
	OriginProof  *SignedFrame             `json:"origin_proof,omitempty"`
	ReceiptSeq   uint64                   `json:"receipt_seq,omitempty"`
}

// SenderPeer returns the immediate peer identity that signed sf (RelayPeer when
// forwarded by an intermediary, otherwise Frame.OriginAuthority).
func (s SignedFrame) SenderPeer() string {
	if s.RelayPeer != "" {
		return s.RelayPeer
	}
	return s.Frame.OriginAuthority
}

// OutboxRecord represents one durably committed outbound federation frame.
type OutboxRecord struct {
	Seq       uint64                   `json:"seq"`
	FrameKey  contract.Key             `json:"frame_key"`
	DestPeer  string                   `json:"dest_peer"`
	Namespace string                   `json:"namespace"`
	Epoch     uint64                   `json:"epoch"`
	FrameKind string                   `json:"frame_kind"`
	Frame     contract.FederationFrame `json:"frame"`
	RawJSON   []byte                   `json:"raw_json"`
	SigHex    string                   `json:"sig_hex"`
	Signed    SignedFrame              `json:"signed"`
	Acked     bool                     `json:"acked"`
	InboxSeq  uint64                   `json:"inbox_seq,omitempty"`
	CreatedAt time.Time                `json:"created_at"`
	AckedAt   *time.Time               `json:"acked_at,omitempty"`
}

// InboxRecord represents one durably committed inbound federation frame.
type InboxRecord struct {
	InboxSeq    uint64                   `json:"inbox_seq"`
	OriginPeer  string                   `json:"origin_peer"`
	OriginSeq   uint64                   `json:"origin_seq"`
	FrameKey    contract.Key             `json:"frame_key"`
	FrameDigest contract.Digest          `json:"frame_digest"`
	Namespace   string                   `json:"namespace"`
	Epoch       uint64                   `json:"epoch"`
	FrameKind   string                   `json:"frame_kind"`
	Frame       contract.FederationFrame `json:"frame"`
	SigHex      string                   `json:"sig_hex"`
	RecordedAt  time.Time                `json:"recorded_at"`
}

// PeerCursorStatus reports a destination peer's last contiguous acknowledged
// sequence number for a given origin plus any received out-of-order sequences
// above that watermark.
type PeerCursorStatus struct {
	PeerID               string   `json:"peer_id"`
	LastContiguousSeq    uint64   `json:"last_contiguous_seq"`
	ReceivedAboveCursor  []uint64 `json:"received_above_cursor,omitempty"`
	HighestObservedSeq   uint64   `json:"highest_observed_seq"`
	PendingReceiptCursor uint64   `json:"pending_receipt_cursor,omitempty"`
}

// SyncReport summarizes one bounded reconnect & gap-recovery pass.
type SyncReport struct {
	RemotePeer       string `json:"remote_peer"`
	RemoteContiguous uint64 `json:"remote_contiguous"`
	ResentFrames     int    `json:"resent_frames"`
	AckedFrames      int    `json:"acked_frames"`
	ReceiptsIngested int    `json:"receipts_ingested"`
	RemainingUnacked int    `json:"remaining_unacked"`
	GapSpanTruncated bool   `json:"gap_span_truncated,omitempty"`
}

// RemoteJobRecord tracks one remote-executed effect on a destination peer so
// duplicate/reordered dispatch frames never start a second job.
type RemoteJobRecord struct {
	EffectKey           contract.Key          `json:"effect_key"`
	RunKey              contract.Key          `json:"run_key"`
	OriginPeer          string                `json:"origin_peer"`
	Namespace           string                `json:"namespace"`
	Epoch               uint64                `json:"epoch"`
	TargetID            string                `json:"target_id"`
	Pipeline            string                `json:"pipeline"`
	TargetContentDigest contract.Digest       `json:"target_content_digest,omitempty"`
	EvidenceNode        string                `json:"evidence_node,omitempty"`
	InputFingerprint    contract.Digest       `json:"input_fingerprint,omitempty"`
	VerifyLevel         contract.VerifyLevel  `json:"verify_level,omitempty"`
	StepID              string                `json:"step_id"`
	Iteration           int                   `json:"iteration"`
	Attempt             int                   `json:"attempt"`
	Handle              contract.Handle       `json:"handle"`
	Status              contract.EffectStatus `json:"status"`
	PolicyDig           contract.Digest       `json:"policy_digest"`
	CreatedAt           time.Time             `json:"created_at"`
	UpdatedAt           time.Time             `json:"updated_at"`
}

// WireTransport abstracts the authenticated peer-to-peer frame link.
// In M4 preview, LocalLink connects two local PeerNodes deterministically
// without network sockets or production peer enrollment.
type WireTransport interface {
	Deliver(ctx context.Context, fromPeer, toPeer string, signed SignedFrame) (contract.FederationAck, error)
	QueryCursor(ctx context.Context, fromPeer, toPeer string) (PeerCursorStatus, error)
	FetchReceipts(ctx context.Context, fromPeer, toPeer string, afterSeq uint64, limit int) ([]SignedFrame, error)
}

// Config configures a local M4 federation PeerNode.
// Enabled MUST default to false; federation never activates implicitly.
type Config struct {
	// Enabled opts in to M4 federation preview. Default false (disabled).
	Enabled bool

	LocalPeerID string
	SigningKey  ed25519.PrivateKey
	DBPath      string
	Clock       contract.Clock
	MaxGapSpan  uint64

	// Peers lists explicitly registered remote peers (no auto-enrollment).
	Peers map[string]PeerRegistration

	// InitialEpochs seeds authoritative home ownership per (namespace, resource_id).
	InitialEpochs []EpochRecord

	// LocalExecutors executes incoming authorized dispatch frames on this peer
	// (maps TargetID -> local contract.Executor).
	LocalExecutors map[string]contract.Executor

	// Wire connects this peer to registered remote peers.
	Wire WireTransport
}

func validateNonEmpty(val, field string) error {
	if strings.TrimSpace(val) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, field+" must not be empty")
	}
	return nil
}

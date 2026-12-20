package comlink

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Compile-time check that *PeerNode satisfies contract.PeerTransport.
var _ contract.PeerTransport = (*PeerNode)(nil)

// PeerNode is one opt-in M4 federation peer backed by its own isolated SQLite
// WAL store, explicit peer allowlist, Ed25519 signing/verification keys,
// home-authority epoch ledger, and outbox/inbox durability guarantees.
// All configuration maps are immutable after Open; durable state is serialized
// cleanly by peerStore transactions without holding locks across wire calls
// (preventing cross-peer AB-BA deadlocks). jobStartMu serializes local remote
// job start deduplication only (never held across wire RPCs).
type PeerNode struct {
	jobStartMu     sync.Mutex
	enabled        bool
	localPeerID    string
	signingKey     ed25519.PrivateKey
	publicKey      ed25519.PublicKey
	clock          contract.Clock
	maxGapSpan     uint64
	peers          map[string]PeerRegistration
	localExecutors map[string]contract.Executor
	wire           WireTransport
	store          *peerStore
}

// Open constructs a PeerNode. When cfg.Enabled is false (the default), Open
// returns a cleanly disabled PeerNode that refuses all federation operations
// fail-closed with ReasonCapabilityMissing without opening stores or links.
func Open(ctx context.Context, cfg Config) (*PeerNode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	if !cfg.Enabled {
		return &PeerNode{
			enabled:     false,
			localPeerID: cfg.LocalPeerID,
			clock:       clk,
		}, nil
	}

	if err := contract.ValidateID(cfg.LocalPeerID); err != nil {
		return nil, err
	}
	if len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonPeerUnauthorized,
			"federation peer requires a 64-byte Ed25519 private signing key")
	}
	gapSpan := cfg.MaxGapSpan
	if gapSpan == 0 {
		gapSpan = DefaultMaxGapSpan
	}
	if gapSpan > MaxAllowedGapSpan {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("max_gap_span %d exceeds maximum %d", gapSpan, MaxAllowedGapSpan))
	}

	peers := make(map[string]PeerRegistration, len(cfg.Peers))
	for id, reg := range cfg.Peers {
		if reg.ID == "" {
			reg.ID = id
		}
		if reg.ID != id {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("peer map key %q mismatches registration id %q", id, reg.ID))
		}
		if reg.ID == cfg.LocalPeerID {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				"peer cannot register itself as a remote peer")
		}
		if err := reg.Validate(); err != nil {
			return nil, err
		}
		cp := reg
		cp.AllowedNamespaces = slices.Clone(reg.AllowedNamespaces)
		cp.ExportTopics = slices.Clone(reg.ExportTopics)
		cp.AllowedTargets = slices.Clone(reg.AllowedTargets)
		cp.Capabilities.VerifyLevels = slices.Clone(reg.Capabilities.VerifyLevels)
		cp.PublicKey = slices.Clone(reg.PublicKey)
		peers[id] = cp
	}

	st, err := openPeerStore(ctx, cfg.DBPath)
	if err != nil {
		return nil, err
	}

	now := clk.Now().UTC()
	for _, ep := range cfg.InitialEpochs {
		if err := contract.ValidateID(ep.Namespace); err != nil {
			_ = st.Close()
			return nil, err
		}
		if err := contract.ValidateID(ep.ResourceID); err != nil {
			_ = st.Close()
			return nil, err
		}
		if err := contract.ValidateID(ep.HomeAuthority); err != nil {
			_ = st.Close()
			return nil, err
		}
		if ep.Epoch == 0 {
			_ = st.Close()
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonStaleEpoch, "initial epoch must be >= 1")
		}
		existing, ok, gerr := st.getEpoch(ctx, ep.Namespace, ep.ResourceID)
		if gerr != nil {
			_ = st.Close()
			return nil, gerr
		}
		if !ok {
			if ep.UpdatedAt.IsZero() {
				ep.UpdatedAt = now
			}
			if uerr := st.upsertEpoch(ctx, ep); uerr != nil {
				_ = st.Close()
				return nil, uerr
			}
		} else if ep.Epoch < existing.Epoch {
			_ = st.Close()
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("initial epoch %d for %s/%s regresses below persisted epoch %d", ep.Epoch, ep.Namespace, ep.ResourceID, existing.Epoch))
		}
	}

	execs := make(map[string]contract.Executor, len(cfg.LocalExecutors))
	maps.Copy(execs, cfg.LocalExecutors)

	pub := cfg.SigningKey.Public().(ed25519.PublicKey)
	return &PeerNode{
		enabled:        true,
		localPeerID:    cfg.LocalPeerID,
		signingKey:     slices.Clone(cfg.SigningKey),
		publicKey:      slices.Clone(pub),
		clock:          clk,
		maxGapSpan:     gapSpan,
		peers:          peers,
		localExecutors: execs,
		wire:           cfg.Wire,
		store:          st,
	}, nil
}

// Enabled reports whether opt-in M4 federation preview is enabled on this node.
func (n *PeerNode) Enabled() bool { return n != nil && n.enabled }

// ID returns this peer's local identity.
func (n *PeerNode) ID() string {
	if n == nil {
		return ""
	}
	return n.localPeerID
}

// PublicKey returns a copy of this peer's Ed25519 public key.
func (n *PeerNode) PublicKey() ed25519.PublicKey {
	if n == nil || len(n.publicKey) == 0 {
		return nil
	}
	return slices.Clone(n.publicKey)
}

// Close closes the peer's private SQLite store cleanly.
func (n *PeerNode) Close() error {
	if n == nil || n.store == nil {
		return nil
	}
	return n.store.Close()
}

func (n *PeerNode) requireEnabled() error {
	if n == nil || !n.enabled {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"M4 federation preview is disabled by default; explicit opt-in required")
	}
	return nil
}

func (n *PeerNode) now() time.Time {
	return n.clock.Now().UTC()
}

func (n *PeerNode) peerReg(peerID string) (PeerRegistration, error) {
	reg, ok := n.peers[peerID]
	if !ok {
		return PeerRegistration{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("peer %q is not explicitly registered", peerID))
	}
	return reg, nil
}

// SendFrame commits an authenticated outbound eventum.federation/v1 frame to
// the peer's durable SQLite outbox BEFORE wire transmission and returns the
// remote peer's transport FederationAck. Transport ack confirms inbox
// persistence only — never remote acceptance.
func (n *PeerNode) SendFrame(ctx context.Context, frame contract.FederationFrame) (contract.FederationAck, error) {
	if err := n.requireEnabled(); err != nil {
		return contract.FederationAck{}, err
	}

	now := n.now()
	if frame.Schema == "" {
		frame.Schema = contract.SchemaFederationV1
	}
	if frame.OriginAuthority == "" {
		frame.OriginAuthority = n.localPeerID
	}
	if frame.OriginAuthority != n.localPeerID {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("origin_authority %q does not match local peer %q", frame.OriginAuthority, n.localPeerID))
	}
	reg, err := n.peerReg(frame.DestinationPeer)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if err := n.authorizeOutboundLocked(ctx, reg, frame, now); err != nil {
		return contract.FederationAck{}, err
	}

	// Ensure frame passes structural validation with seq>=1 before outbox allocates monotonic seq.
	if frame.Seq == 0 {
		frame.Seq = 1
	}
	if err := contract.ValidateFederationFrame(frame); err != nil {
		return contract.FederationAck{}, err
	}
	if err := ValidateFrameDisclosure(frame); err != nil {
		return contract.FederationAck{}, err
	}

	// INVARIANT: Commit durable outbox record BEFORE attempting wire send.
	rec, _, err := n.store.enqueueOutbox(ctx, reg.ID, frame, func(assigned contract.FederationFrame) (SignedFrame, error) {
		return SignFrame(assigned, n.signingKey)
	}, now)
	if err != nil {
		return contract.FederationAck{}, err
	}

	return n.deliverOutboxRecordLocked(ctx, rec, now)
}

func (n *PeerNode) authorizeOutboundLocked(ctx context.Context, reg PeerRegistration, frame contract.FederationFrame, now time.Time) error {
	if !now.Before(reg.AuthExpiresAt.UTC()) {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("peer %q authorization expired at %s", reg.ID, contract.FormatUTC(reg.AuthExpiresAt)))
	}
	exp, err := contract.ParseUTC(frame.ExpiresAt)
	if err != nil {
		return err
	}
	if !now.Before(exp) {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("federation frame expired at %s", frame.ExpiresAt))
	}
	if frame.Audience != reg.Audience {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			fmt.Sprintf("frame audience %q does not match pinned peer audience %q", frame.Audience, reg.Audience))
	}
	if !reg.AllowsNamespace(frame.Namespace) {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied,
			fmt.Sprintf("namespace %q not allowed for peer %q", frame.Namespace, reg.ID))
	}
	if frame.HopBudget < 0 || frame.HopBudget > reg.MaxHops {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonHopBudgetExceeded,
			fmt.Sprintf("hop_budget %d exceeds peer max_hops %d", frame.HopBudget, reg.MaxHops))
	}
	// Check authoritative epoch ownership for both namespace and any explicit
	// resource_id/graph_id referenced in Payload.
	if err := n.checkEpochAuthority(ctx, frame, n.localPeerID, true); err != nil {
		return err
	}
	switch frame.FrameKind {
	case "dispatch":
		if !reg.Capabilities.SupportsDispatch {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("peer %q does not support dispatch", reg.ID))
		}
		targetID := payloadString(frame.Payload, "target_id")
		if targetID == "" || !reg.AllowsTarget(targetID) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTargetDenied,
				fmt.Sprintf("target %q not allowed for peer %q", targetID, reg.ID))
		}
	case "event":
		if !reg.Capabilities.SupportsEventExport {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("peer %q does not support event export", reg.ID))
		}
		topic := payloadString(frame.Payload, "topic")
		if topic == "" || !reg.AllowsTopic(topic) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied,
				fmt.Sprintf("topic %q not exported to peer %q", topic, reg.ID))
		}
	}
	return nil
}

func (n *PeerNode) checkEpochAuthority(ctx context.Context, frame contract.FederationFrame, expectedHome string, checkDrained bool) error {
	resourceIDs := []string{frame.Namespace}
	if rid := frameEpochResourceID(frame); rid != "" && rid != frame.Namespace {
		resourceIDs = append(resourceIDs, rid)
	}
	for _, rid := range resourceIDs {
		ep, ok, err := n.store.getEpoch(ctx, frame.Namespace, rid)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if frame.Epoch < ep.Epoch {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("frame epoch %d < active epoch %d for %s/%s", frame.Epoch, ep.Epoch, frame.Namespace, rid))
		}
		if (frame.FrameKind == "dispatch" || frame.FrameKind == "event") && ep.HomeAuthority != expectedHome {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
				fmt.Sprintf("authority %q is not home authority %q for %s/%s", expectedHome, ep.HomeAuthority, frame.Namespace, rid))
		}
		if checkDrained && (frame.FrameKind == "dispatch" || frame.FrameKind == "event") && ep.Drained {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonPaused,
				fmt.Sprintf("%s/%s is drained pending manual epoch transfer", frame.Namespace, rid))
		}
	}
	return nil
}

func frameEpochResourceID(frame contract.FederationFrame) string {
	if rid := payloadString(frame.Payload, "resource_id"); rid != "" {
		return rid
	}
	return payloadString(frame.Payload, "graph_id")
}

func (n *PeerNode) deliverOutboxRecordLocked(ctx context.Context, rec OutboxRecord, now time.Time) (contract.FederationAck, error) {
	if n.wire == nil {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown,
			"federation wire transport not connected")
	}
	sf := rec.Signed
	if sf.SignatureHex == "" {
		dig, err := contract.CanonicalJSONDigest(rec.RawJSON)
		if err != nil {
			return contract.FederationAck{}, err
		}
		sf = SignedFrame{
			Frame:        rec.Frame,
			FrameDigest:  dig,
			SignatureHex: rec.SigHex,
			RawJSON:      rec.RawJSON,
		}
	}
	ack, err := n.wire.Deliver(ctx, n.localPeerID, rec.DestPeer, sf)
	if err != nil {
		// Outbox retains acked=0 so reconnect / retry resends exact same Key.
		return contract.FederationAck{}, err
	}
	if ack.Key != rec.FrameKey || ack.OriginAuthority != rec.Frame.OriginAuthority || ack.DestinationPeer != rec.DestPeer {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
			"transport FederationAck identity mismatch")
	}
	if err := n.store.markOutboxAcked(ctx, rec.FrameKey, ack.InboxSeq, now); err != nil {
		return contract.FederationAck{}, err
	}
	return ack, nil
}

// ForwardFrame forwards an authenticated inbound frame to nextDestPeer with
// strictly decremented hop_budget, preserving the original OriginAuthority and
// tamper-evident OriginProof signature chain while checking both origin and
// next-hop authorization expiry and refusing any widening of namespace,
// audience, target, topic, policy digest, or expiry (docs/operations.md §M4).
func (n *PeerNode) ForwardFrame(ctx context.Context, incoming SignedFrame, nextDestPeer string) (contract.FederationAck, error) {
	if err := n.requireEnabled(); err != nil {
		return contract.FederationAck{}, err
	}

	now := n.now()
	// Verify full incoming signature chain + origin & immediate sender AuthExpiresAt.
	verified, _, _, _, err := VerifyRelayChain(incoming, n.peerReg, now)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if verified.DestinationPeer != n.localPeerID {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("cannot forward frame addressed to %q from local peer %q", verified.DestinationPeer, n.localPeerID))
	}
	if verified.HopBudget <= 0 {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonHopBudgetExceeded,
			"hop_budget exhausted (0); intermediary cannot reset or extend hop_budget")
	}
	nextReg, err := n.peerReg(nextDestPeer)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if !now.Before(nextReg.AuthExpiresAt.UTC()) {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("next peer %q authorization expired", nextDestPeer))
	}
	exp, err := contract.ParseUTC(verified.ExpiresAt)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if !now.Before(exp) {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			"cannot forward expired frame")
	}
	// Intermediary MUST NEVER widen namespace, audience, target, topic, policy digest, or expiry.
	if !nextReg.AllowsNamespace(verified.Namespace) {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
			fmt.Sprintf("forwarding cannot widen namespace %q onto peer %q", verified.Namespace, nextDestPeer))
	}
	if verified.Audience != nextReg.Audience {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			fmt.Sprintf("forwarding cannot cross audience boundary %q -> %q", verified.Audience, nextReg.Audience))
	}
	if verified.FrameKind == "dispatch" {
		if !nextReg.Capabilities.SupportsDispatch {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("next peer %q does not support dispatch", nextDestPeer))
		}
		targetID := payloadString(verified.Payload, "target_id")
		if targetID == "" || !nextReg.AllowsTarget(targetID) {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				fmt.Sprintf("forwarding cannot widen target %q onto peer %q", targetID, nextDestPeer))
		}
	}
	if verified.FrameKind == "event" {
		if !nextReg.Capabilities.SupportsEventExport {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("next peer %q does not support event export", nextDestPeer))
		}
		topic := payloadString(verified.Payload, "topic")
		if topic == "" || !nextReg.AllowsTopic(topic) {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				fmt.Sprintf("forwarding cannot widen topic %q onto peer %q", topic, nextDestPeer))
		}
	}
	if err := n.checkEpochAuthority(ctx, verified, verified.OriginAuthority, false); err != nil {
		return contract.FederationAck{}, err
	}

	nextHop := verified.HopBudget - 1
	if nextHop > nextReg.MaxHops {
		nextHop = nextReg.MaxHops
	}
	// Preserve OriginAuthority, PolicyDigest, ExpiresAt, Namespace, Audience,
	// Key, ParentKey, Epoch, ArtifactRefs, and Payload strictly unchanged.
	fwd := verified
	fwd.DestinationPeer = nextDestPeer
	fwd.HopBudget = nextHop
	fwd.Seq = 1

	rec, _, err := n.store.enqueueOutbox(ctx, nextDestPeer, fwd, func(assigned contract.FederationFrame) (SignedFrame, error) {
		return SignRelayedFrame(assigned, n.localPeerID, incoming, n.signingKey)
	}, now)
	if err != nil {
		return contract.FederationAck{}, err
	}
	return n.deliverOutboxRecordLocked(ctx, rec, now)
}

// ReceiveSignedFrame authenticates an incoming direct or relayed SignedFrame
// (verifying the full Ed25519 proof chain back to OriginAuthority), enforces
// peer/namespace/audience/epoch/expiry/disclosure/allowlist checks, commits
// durable inbox uniqueness BEFORE returning FederationAck, and idempotently
// ensures the remote job or receipt is reconciled (recovering cleanly if a
// prior attempt failed after inbox commit before executor start or receipt save).
func (n *PeerNode) ReceiveSignedFrame(ctx context.Context, signed SignedFrame) (contract.FederationAck, error) {
	if err := n.requireEnabled(); err != nil {
		return contract.FederationAck{}, err
	}

	now := n.now()
	frame, dig, raw, senderID, err := VerifyRelayChain(signed, n.peerReg, now)
	if err != nil {
		auditOrigin := senderID
		if auditOrigin == "" {
			auditOrigin = signed.Frame.OriginAuthority
		}
		_ = n.store.appendAudit(ctx, signed.Frame.Namespace, auditOrigin, "receive_rejected", string(signed.Frame.Key), contract.ReasonOf(err), "signature, relay chain, or expiry check failed", now)
		return contract.FederationAck{}, err
	}
	originReg, err := n.peerReg(frame.OriginAuthority)
	if err != nil {
		return contract.FederationAck{}, err
	}
	senderReg, err := n.peerReg(senderID)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if frame.DestinationPeer != n.localPeerID {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("frame destination %q does not match local peer %q", frame.DestinationPeer, n.localPeerID))
	}
	exp, err := contract.ParseUTC(frame.ExpiresAt)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if !now.Before(exp) {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("inbound frame expired at %s", frame.ExpiresAt))
	}
	if frame.Audience != originReg.Audience || frame.Audience != senderReg.Audience {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			fmt.Sprintf("inbound audience %q != pinned peer audience %q", frame.Audience, originReg.Audience))
	}
	if !originReg.AllowsNamespace(frame.Namespace) || !senderReg.AllowsNamespace(frame.Namespace) {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied,
			fmt.Sprintf("forged or unauthorized namespace %q from peer %q", frame.Namespace, originReg.ID))
	}
	if frame.HopBudget < 0 || frame.HopBudget > originReg.MaxHops || frame.HopBudget > senderReg.MaxHops {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonHopBudgetExceeded,
			fmt.Sprintf("inbound hop_budget %d exceeds max_hops", frame.HopBudget))
	}

	// Enforce authoritative epoch & home authority (reject stale epochs fail-closed;
	// never accept workflow/dispatch authority from a non-home origin).
	if err := n.checkEpochAuthority(ctx, frame, frame.OriginAuthority, false); err != nil {
		return contract.FederationAck{}, err
	}

	// Enforce target/topic allowlist on both origin and immediate sender prior to inbox commit.
	switch frame.FrameKind {
	case "dispatch":
		targetID := payloadString(frame.Payload, "target_id")
		if targetID == "" || !originReg.AllowsTarget(targetID) || !senderReg.AllowsTarget(targetID) {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonTargetDenied,
				fmt.Sprintf("inbound dispatch target %q not allowed for peer %q", targetID, originReg.ID))
		}
	case "event":
		topic := payloadString(frame.Payload, "topic")
		if topic == "" || !originReg.AllowsTopic(topic) || !senderReg.AllowsTopic(topic) {
			return contract.FederationAck{}, contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied,
				fmt.Sprintf("inbound event topic %q not allowed for peer %q", topic, originReg.ID))
		}
	}

	// INVARIANT: Commit durable inbox uniqueness BEFORE returning FederationAck.
	ack, _, err := n.store.commitInbox(ctx, senderID, frame, dig, raw, signed.SignatureHex, now)
	if err != nil {
		return contract.FederationAck{}, err
	}

	// Always run idempotent post-inbox reconciliation (even when dup == true) so
	// a transient exec.Start failure or crash between commitInbox and
	// upsertRemoteJob / saveReceipt recovers cleanly on retry without dropping
	// the job or launching a duplicate!
	switch frame.FrameKind {
	case "dispatch":
		if err := n.startLocalRemoteJobLocked(ctx, frame, now); err != nil {
			return contract.FederationAck{}, err
		}
	case "receipt":
		effectKey := contract.Key(payloadString(frame.Payload, "effect_key"))
		if effectKey == "" {
			effectKey = frame.Key
		}
		if _, err := n.store.saveReceipt(ctx, effectKey, SignedFrame{
			Frame:        frame,
			FrameDigest:  dig,
			SignatureHex: signed.SignatureHex,
			RawJSON:      raw,
			RelayPeer:    signed.RelayPeer,
			OriginProof:  signed.OriginProof,
			ReceiptSeq:   signed.ReceiptSeq,
		}, now); err != nil {
			return contract.FederationAck{}, err
		}
		if signed.ReceiptSeq > 0 {
			if err := n.store.advancePeerReceiptCursorIfContiguous(ctx, frame.OriginAuthority, signed.ReceiptSeq, now); err != nil {
				return contract.FederationAck{}, err
			}
		}
	}
	return ack, nil
}

func (n *PeerNode) startLocalRemoteJobLocked(ctx context.Context, frame contract.FederationFrame, now time.Time) error {
	targetID := payloadString(frame.Payload, "target_id")
	exec, ok := n.localExecutors[targetID]
	if !ok || exec == nil {
		// No local executor registered on this peer (e.g., pure routing/event test).
		return nil
	}
	n.jobStartMu.Lock()
	defer n.jobStartMu.Unlock()

	// Deduplicate by EffectKey so duplicate/reordered/concurrent frames NEVER start a second job.
	if _, exists, err := n.store.getRemoteJob(ctx, frame.Key); err != nil {
		return err
	} else if exists {
		return nil
	}

	runKey := contract.Key(payloadString(frame.Payload, "run_key"))
	if runKey == "" {
		runKey = frame.ParentKey
	}
	stepID := payloadString(frame.Payload, "step_id")
	if stepID == "" {
		stepID = targetID
	}
	pipeline := payloadString(frame.Payload, "pipeline")
	if pipeline == "" {
		pipeline = targetID + "-v1"
	}
	targetDigest := contract.Digest(payloadString(frame.Payload, "target_content_digest"))
	evNode := payloadString(frame.Payload, "evidence_node")
	inpFP := contract.Digest(payloadString(frame.Payload, "input_fingerprint"))
	verifyLevel := contract.VerifyLevel(payloadString(frame.Payload, "verify_level"))
	if verifyLevel == "" {
		verifyLevel = contract.VerifyAccepted
	}
	if !verifyLevel.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid dispatch verify_level %q", verifyLevel))
	}
	iterVal := int(payloadInt64(frame.Payload, "iteration"))
	attVal := int(payloadInt64(frame.Payload, "attempt"))
	if attVal <= 0 {
		attVal = 1
	}
	deadline, err := contract.ParseUTC(frame.ExpiresAt)
	if err != nil {
		deadline = now.Add(time.Hour)
	}
	var inputs map[string]any
	if rawIn, ok := frame.Payload["inputs"].(map[string]any); ok {
		inputs = rawIn
	}

	cmd := contract.Command{
		EffectKey:        frame.Key,
		RunKey:           runKey,
		Namespace:        frame.Namespace,
		StepID:           stepID,
		Iteration:        iterVal,
		MemberID:         stepID,
		Attempt:          attVal,
		Target:           contract.TargetSpec{ID: targetID, Pipeline: pipeline, ContentDigest: targetDigest, Verify: verifyLevel},
		EvidenceNode:     evNode,
		Inputs:           inputs,
		PredecessorRefs:  frame.ArtifactRefs,
		InputFingerprint: inpFP,
		DeadlineAt:       deadline,
		PolicyDigest:     frame.PolicyDigest,
		LeaseEpoch:       frame.Epoch,
	}
	handle, err := exec.Start(ctx, cmd)
	if err != nil {
		return err
	}
	_, _, err = n.store.upsertRemoteJob(ctx, RemoteJobRecord{
		EffectKey:           frame.Key,
		RunKey:              runKey,
		OriginPeer:          frame.OriginAuthority,
		Namespace:           frame.Namespace,
		Epoch:               frame.Epoch,
		TargetID:            targetID,
		Pipeline:            pipeline,
		TargetContentDigest: targetDigest,
		EvidenceNode:        evNode,
		InputFingerprint:    inpFP,
		VerifyLevel:         verifyLevel,
		StepID:              stepID,
		Iteration:           iterVal,
		Attempt:             attVal,
		Handle:              handle,
		Status:              contract.EffectSubmitted,
		PolicyDig:           frame.PolicyDigest,
		CreatedAt:           now,
		UpdatedAt:           now,
	})
	return err
}

// ReconcileRemoteJobs inspects locally started remote jobs on a worker peer,
// verifies terminal completions with the local Executor, signs authenticated
// remote receipt frames, stores them in fed_receipts (replayable via
// PollReceipts), and attempts delivery back to each job's OriginAuthority.
func (n *PeerNode) ReconcileRemoteJobs(ctx context.Context) (int, error) {
	if err := n.requireEnabled(); err != nil {
		return 0, err
	}

	now := n.now()
	jobs, err := n.store.listRemoteJobs(ctx)
	if err != nil {
		return 0, err
	}
	emitted := 0
	for _, job := range jobs {
		if job.Status.IsTerminal() {
			continue
		}
		exec, ok := n.localExecutors[job.TargetID]
		if !ok || exec == nil {
			continue
		}
		obs, err := exec.Inspect(ctx, job.Handle)
		if err != nil {
			return emitted, err
		}
		if obs.Status != contract.EffectCompleted && obs.Status != contract.EffectAccepted &&
			obs.Status != contract.EffectFailed && obs.Status != contract.EffectRejected && obs.Status != contract.EffectCancelled {
			continue
		}

		reg, err := n.peerReg(job.OriginPeer)
		if err != nil {
			return emitted, err
		}

		receiptPayload := map[string]any{
			"effect_key": string(job.EffectKey),
			"run_key":    string(job.RunKey),
			"target_id":  job.TargetID,
			"pipeline":   job.Pipeline,
			"step_id":    job.StepID,
			"iteration":  int64(job.Iteration),
			"attempt":    int64(job.Attempt),
			"handle":     string(job.Handle),
			"status":     string(obs.Status),
		}
		if job.TargetContentDigest != "" {
			receiptPayload["target_content_digest"] = string(job.TargetContentDigest)
		}
		finalStatus := obs.Status

		if obs.Status == contract.EffectCompleted || obs.Status == contract.EffectAccepted {
			reqLevel := job.VerifyLevel
			if reqLevel == "" {
				reqLevel = contract.VerifyAccepted
			}
			pins := contract.Pins{
				Namespace:           job.Namespace,
				RunKey:              job.RunKey,
				EffectKey:           job.EffectKey,
				StepID:              job.StepID,
				Iteration:           job.Iteration,
				Attempt:             job.Attempt,
				Handle:              job.Handle,
				TargetID:            job.TargetID,
				Pipeline:            job.Pipeline,
				TargetContentDigest: job.TargetContentDigest,
				EvidenceNode:        job.EvidenceNode,
				InputFingerprint:    job.InputFingerprint,
				RequiredLevel:       reqLevel,
				PolicyDigest:        job.PolicyDig,
			}
			ev, verr := exec.Verify(ctx, pins, obs)
			if verr != nil {
				finalStatus = contract.EffectRejected
				receiptPayload["status"] = ReceiptStatusRejected
				receiptPayload["reason"] = string(contract.ReasonOf(verr))
			} else {
				verifiedLevel := ev.Level
				if verifiedLevel == "" {
					verifiedLevel = reqLevel
				}
				if verifiedLevel == contract.VerifyCompleted {
					finalStatus = contract.EffectCompleted
					receiptPayload["status"] = ReceiptStatusCompleted
				} else {
					finalStatus = contract.EffectAccepted
					receiptPayload["status"] = ReceiptStatusAccepted
				}
				receiptPayload["verify_level"] = string(verifiedLevel)
				receiptPayload["receipt_ref"] = ev.ReceiptRef
				receiptPayload["output_digest"] = string(ev.OutputDigest)
				receiptPayload["completed_at"] = contract.FormatUTC(ev.CompletedAt)
				receiptPayload["verified_at"] = contract.FormatUTC(ev.VerifiedAt)
				receiptPayload["policy_version"] = ev.PolicyVersion
				evNode := ev.NodeID
				if evNode == "" {
					evNode = job.EvidenceNode
				}
				if evNode != "" {
					receiptPayload["node_id"] = evNode
				}
				inpFP := ev.InputFingerprint
				if inpFP == "" {
					inpFP = job.InputFingerprint
				}
				if inpFP != "" {
					receiptPayload["input_fingerprint"] = string(inpFP)
				}
			}
		} else if obs.Reason != "" {
			receiptPayload["reason"] = string(obs.Reason)
		}

		// Derive deterministic receipt frame key distinct from dispatch key.
		receiptKey, err := contract.HashCanonical("fed_receipt", string(job.EffectKey), string(finalStatus))
		if err != nil {
			return emitted, err
		}
		receiptExp := reg.AuthExpiresAt.UTC()
		if now.Add(time.Hour).Before(receiptExp) {
			receiptExp = now.Add(time.Hour)
		}
		rf := contract.FederationFrame{
			Schema:          contract.SchemaFederationV1,
			FrameKind:       "receipt",
			OriginAuthority: n.localPeerID,
			DestinationPeer: job.OriginPeer,
			Namespace:       job.Namespace,
			Source:          "eventum.federation",
			Seq:             1,
			Key:             receiptKey,
			ParentKey:       job.EffectKey,
			HopBudget:       1,
			PolicyDigest:    job.PolicyDig,
			ExpiresAt:       contract.FormatUTC(receiptExp),
			Epoch:           job.Epoch,
			Audience:        reg.Audience,
			Payload:         receiptPayload,
		}
		// Persist signed receipt locally BEFORE attempting wire delivery so it
		// remains replayable via PollReceipts across partitions/restarts!
		outRec, _, err := n.store.enqueueOutbox(ctx, job.OriginPeer, rf, func(assigned contract.FederationFrame) (SignedFrame, error) {
			return SignFrame(assigned, n.signingKey)
		}, now)
		if err != nil {
			return emitted, err
		}
		dig, err := contract.CanonicalJSONDigest(outRec.RawJSON)
		if err != nil {
			return emitted, err
		}
		sf := SignedFrame{
			Frame:        outRec.Frame,
			FrameDigest:  dig,
			SignatureHex: outRec.SigHex,
			RawJSON:      outRec.RawJSON,
		}
		rseq, err := n.store.saveReceipt(ctx, job.EffectKey, sf, now)
		if err != nil {
			return emitted, err
		}
		if err := n.store.updateRemoteJobStatus(ctx, job.EffectKey, finalStatus, now); err != nil {
			return emitted, err
		}
		emitted++
		// Carry worker-assigned ReceiptSeq outside signed Frame bytes so contiguous
		// live pushes advance Home's receipt pull cursor cleanly without skipping gaps.
		outRec.Signed.ReceiptSeq = rseq
		// Best-effort immediate push; if partitioned, outbox + PollReceipts recover on reconnect.
		_, _ = n.deliverOutboxRecordLocked(ctx, outRec, now)
	}
	return emitted, nil
}

// ReconnectAndSync queries remotePeerID's last contiguous acknowledged cursor,
// performs bounded gap recovery (at most MaxGapSpan frames per pass), and polls
// remote authenticated receipts generated while partitioned.
func (n *PeerNode) ReconnectAndSync(ctx context.Context, remotePeerID string) (SyncReport, error) {
	if err := n.requireEnabled(); err != nil {
		return SyncReport{}, err
	}

	if n.wire == nil {
		return SyncReport{}, contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown,
			"federation wire transport not connected")
	}
	reg, err := n.peerReg(remotePeerID)
	if err != nil {
		return SyncReport{}, err
	}
	now := n.now()
	if !now.Before(reg.AuthExpiresAt.UTC()) {
		return SyncReport{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("peer %q authorization expired", remotePeerID))
	}

	cur, err := n.wire.QueryCursor(ctx, n.localPeerID, remotePeerID)
	if err != nil {
		return SyncReport{}, err
	}
	rep := SyncReport{
		RemotePeer:       remotePeerID,
		RemoteContiguous: cur.LastContiguousSeq,
	}

	// Fetch up to maxGapSpan+1 candidates to detect bounded span truncation cleanly.
	candidates, err := n.store.listOutboxForSync(ctx, remotePeerID, cur.LastContiguousSeq, int(n.maxGapSpan)+1)
	if err != nil {
		return rep, err
	}
	if uint64(len(candidates)) > n.maxGapSpan {
		rep.GapSpanTruncated = true
		candidates = candidates[:n.maxGapSpan]
	}

	for _, rec := range candidates {
		// Skip frames already acknowledged at or below remote contiguous watermark.
		if rec.Acked && rec.Seq <= cur.LastContiguousSeq {
			continue
		}
		rep.ResentFrames++
		if _, derr := n.deliverOutboxRecordLocked(ctx, rec, now); derr != nil {
			rep.RemainingUnacked++
			continue
		}
		rep.AckedFrames++
	}

	// Pull authenticated remote receipts generated during partition strictly
	// after our persisted per-peer receipt cursor, bounded by MaxGapSpan per pass.
	lastReceiptSeq, err := n.store.getPeerReceiptCursor(ctx, remotePeerID)
	if err != nil {
		return rep, err
	}
	remoteReceipts, err := n.wire.FetchReceipts(ctx, n.localPeerID, remotePeerID, lastReceiptSeq, int(n.maxGapSpan)+1)
	if err != nil {
		return rep, err
	}
	if uint64(len(remoteReceipts)) > n.maxGapSpan {
		rep.GapSpanTruncated = true
		remoteReceipts = remoteReceipts[:n.maxGapSpan]
	}

	maxProcessedSeq := lastReceiptSeq
	for _, rsf := range remoteReceipts {
		frame, dig, raw, verr := VerifySignedFrame(rsf, reg.PublicKey)
		if verr != nil {
			return rep, verr
		}
		if rsf.Frame.OriginAuthority != "" && rsf.Frame.OriginAuthority != frame.OriginAuthority {
			return rep, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
				"pulled receipt envelope origin_authority mismatch")
		}
		if frame.FrameKind != "receipt" || frame.OriginAuthority != remotePeerID || frame.DestinationPeer != n.localPeerID {
			if rsf.ReceiptSeq > maxProcessedSeq {
				maxProcessedSeq = rsf.ReceiptSeq
			}
			continue
		}
		exp, eerr := contract.ParseUTC(frame.ExpiresAt)
		if eerr != nil || !now.Before(exp) {
			if rsf.ReceiptSeq > maxProcessedSeq {
				maxProcessedSeq = rsf.ReceiptSeq
			}
			continue
		}
		if !reg.AllowsNamespace(frame.Namespace) || frame.Audience != reg.Audience {
			if rsf.ReceiptSeq > maxProcessedSeq {
				maxProcessedSeq = rsf.ReceiptSeq
			}
			continue
		}
		if epErr := n.checkEpochAuthority(ctx, frame, remotePeerID, false); epErr != nil {
			if rsf.ReceiptSeq > maxProcessedSeq {
				maxProcessedSeq = rsf.ReceiptSeq
			}
			continue
		}
		effKey := contract.Key(payloadString(frame.Payload, "effect_key"))
		if effKey == "" {
			if rsf.ReceiptSeq > maxProcessedSeq {
				maxProcessedSeq = rsf.ReceiptSeq
			}
			continue
		}
		_, ok, gerr := n.store.getReceiptByEffectKey(ctx, effKey)
		if gerr != nil {
			return rep, gerr
		}
		if !ok {
			if _, serr := n.store.saveReceipt(ctx, effKey, SignedFrame{
				Frame:        frame,
				FrameDigest:  dig,
				SignatureHex: rsf.SignatureHex,
				RawJSON:      raw,
				ReceiptSeq:   rsf.ReceiptSeq,
			}, now); serr != nil {
				return rep, serr
			}
			rep.ReceiptsIngested++
		}
		if rsf.ReceiptSeq > maxProcessedSeq {
			maxProcessedSeq = rsf.ReceiptSeq
		}
	}
	if maxProcessedSeq > lastReceiptSeq {
		if err := n.store.advancePeerReceiptCursor(ctx, remotePeerID, maxProcessedSeq, now); err != nil {
			return rep, err
		}
	}

	return rep, nil
}

// PollReceipts returns replayable authenticated receipt frames in deterministic
// receipt_seq order (contract.PeerTransport).
func (n *PeerNode) PollReceipts(ctx context.Context, afterSeq uint64, limit int) ([]contract.FederationFrame, error) {
	if err := n.requireEnabled(); err != nil {
		return nil, err
	}
	signed, err := n.store.listReceipts(ctx, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	out := make([]contract.FederationFrame, 0, len(signed))
	for _, sf := range signed {
		out = append(out, sf.Frame)
	}
	return out, nil
}

// PollSignedReceipts returns replayable Ed25519-signed receipt frames.
func (n *PeerNode) PollSignedReceipts(ctx context.Context, afterSeq uint64, limit int) ([]SignedFrame, error) {
	if err := n.requireEnabled(); err != nil {
		return nil, err
	}
	return n.store.listReceipts(ctx, afterSeq, limit)
}

// PollSignedReceiptsForPeer returns replayable Ed25519-signed receipt frames
// addressed strictly to destPeer (preventing cross-peer receipt disclosure).
func (n *PeerNode) PollSignedReceiptsForPeer(ctx context.Context, destPeer string, afterSeq uint64, limit int) ([]SignedFrame, error) {
	if err := n.requireEnabled(); err != nil {
		return nil, err
	}
	if err := contract.ValidateID(destPeer); err != nil {
		return nil, err
	}
	return n.store.listReceiptsForDest(ctx, destPeer, afterSeq, limit)
}

// CursorStatusForOrigin returns this peer's contiguous sequence cursor for originPeer.
func (n *PeerNode) CursorStatusForOrigin(ctx context.Context, originPeer string) (PeerCursorStatus, error) {
	if err := n.requireEnabled(); err != nil {
		return PeerCursorStatus{}, err
	}
	return n.store.getPeerCursorStatus(ctx, originPeer)
}

// DrainForTransfer marks a home-owned (namespace, resourceID) as drained so no
// new outbound dispatches/events are admitted before an explicit manual epoch
// transfer. Refuses if unacknowledged outbox frames remain.
func (n *PeerNode) DrainForTransfer(ctx context.Context, namespace, resourceID, operator, justification string) (EpochRecord, error) {
	if err := n.requireEnabled(); err != nil {
		return EpochRecord{}, err
	}
	if err := validateNonEmpty(operator, "operator"); err != nil {
		return EpochRecord{}, err
	}
	if err := validateNonEmpty(justification, "justification"); err != nil {
		return EpochRecord{}, err
	}

	ep, ok, err := n.store.getEpoch(ctx, namespace, resourceID)
	if err != nil {
		return EpochRecord{}, err
	}
	if !ok {
		return EpochRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("no epoch record for %s/%s", namespace, resourceID))
	}
	unacked, err := n.store.countUnackedOutboxForNamespace(ctx, namespace)
	if err != nil {
		return EpochRecord{}, err
	}
	if unacked > 0 {
		return EpochRecord{}, contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
			fmt.Sprintf("cannot drain %s/%s: %d unacknowledged outbox frame(s) pending", namespace, resourceID, unacked))
	}
	now := n.now()
	ep.Drained = true
	ep.UpdatedAt = now
	if err := n.store.upsertEpoch(ctx, ep); err != nil {
		return EpochRecord{}, err
	}
	if err := n.store.appendAudit(ctx, namespace, operator, "epoch_drain", resourceID, contract.ReasonOperatorResolution, justification, now); err != nil {
		return EpochRecord{}, err
	}
	return ep, nil
}

// TransferEpoch executes an explicit manual home-authority epoch transfer.
// Clock advancement alone NEVER transfers authority: the prior owner MUST be
// explicitly drained with zero unacked outbox rows, and NewEpoch MUST be
// strictly greater than the current epoch (docs/operations.md §M4).
func (n *PeerNode) TransferEpoch(ctx context.Context, req EpochTransferRequest) (EpochRecord, error) {
	if err := n.requireEnabled(); err != nil {
		return EpochRecord{}, err
	}
	if err := contract.ValidateID(req.Namespace); err != nil {
		return EpochRecord{}, err
	}
	if err := contract.ValidateID(req.ResourceID); err != nil {
		return EpochRecord{}, err
	}
	if err := contract.ValidateID(req.NewHomeAuthority); err != nil {
		return EpochRecord{}, err
	}
	if err := validateNonEmpty(req.Operator, "operator"); err != nil {
		return EpochRecord{}, err
	}
	if err := validateNonEmpty(req.Justification, "justification"); err != nil {
		return EpochRecord{}, err
	}

	cur, ok, err := n.store.getEpoch(ctx, req.Namespace, req.ResourceID)
	if err != nil {
		return EpochRecord{}, err
	}
	if !ok {
		return EpochRecord{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("no epoch record for %s/%s", req.Namespace, req.ResourceID))
	}
	if !cur.Drained {
		return EpochRecord{}, contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
			fmt.Sprintf("manual epoch transfer for %s/%s refused: prior owner %q is not drained", req.Namespace, req.ResourceID, cur.HomeAuthority))
	}
	if req.NewEpoch <= cur.Epoch {
		return EpochRecord{}, contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("new epoch %d must be strictly greater than current epoch %d", req.NewEpoch, cur.Epoch))
	}
	unacked, err := n.store.countUnackedOutboxForNamespace(ctx, req.Namespace)
	if err != nil {
		return EpochRecord{}, err
	}
	if unacked > 0 {
		return EpochRecord{}, contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
			fmt.Sprintf("manual epoch transfer refused: %d unacked outbox frames remain", unacked))
	}

	now := n.now()
	next := EpochRecord{
		Namespace:     req.Namespace,
		ResourceID:    req.ResourceID,
		HomeAuthority: req.NewHomeAuthority,
		Epoch:         req.NewEpoch,
		Drained:       false,
		UpdatedAt:     now,
	}
	if err := n.store.upsertEpoch(ctx, next); err != nil {
		return EpochRecord{}, err
	}
	if err := n.store.appendAudit(ctx, req.Namespace, req.Operator, "epoch_transfer", req.ResourceID,
		contract.ReasonOperatorResolution, fmt.Sprintf("from=%s@%d to=%s@%d justification=%s",
			cur.HomeAuthority, cur.Epoch, next.HomeAuthority, next.Epoch, req.Justification), now); err != nil {
		return EpochRecord{}, err
	}
	return next, nil
}

// CurrentEpoch returns the active EpochRecord for (namespace, resourceID).
func (n *PeerNode) CurrentEpoch(ctx context.Context, namespace, resourceID string) (EpochRecord, bool, error) {
	if err := n.requireEnabled(); err != nil {
		return EpochRecord{}, false, err
	}
	return n.store.getEpoch(ctx, namespace, resourceID)
}

// RemoteJobs returns all remote jobs tracked on this peer.
func (n *PeerNode) RemoteJobs(ctx context.Context) ([]RemoteJobRecord, error) {
	if err := n.requireEnabled(); err != nil {
		return nil, err
	}
	return n.store.listRemoteJobs(ctx)
}

func payloadString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func payloadInt64Strict(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case uint64:
		if x > mathMaxInt64 {
			return 0, false
		}
		return int64(x), true
	default:
		return 0, false
	}
}

const mathMaxInt64 uint64 = (1 << 63) - 1

func payloadInt64(m map[string]any, key string) int64 {
	if n, ok := payloadInt64Strict(m, key); ok {
		return n
	}
	if m == nil {
		return 0
	}
	if s, ok := m[key].(string); ok {
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	}
	return 0
}

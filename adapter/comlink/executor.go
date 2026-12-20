package comlink

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Compile-time check that *RemoteExecutor satisfies contract.Executor.
var _ contract.Executor = (*RemoteExecutor)(nil)

// RemoteExecutor adapts a home PeerNode targeting one pinned RemotePeerID to
// Eventum's standard contract.Executor port so a Home Engine can dispatch a
// remote step while keeping workflow joins, budgets, and verified evidence
// advancement strictly under home authority (docs/operations.md §M4, C16).
type RemoteExecutor struct {
	node         *PeerNode
	remotePeerID string
	namespace    string
	hopBudget    int
}

// NewRemoteExecutor binds a home PeerNode to one explicitly registered
// destination peer. Fails closed if node is disabled or peer is unregistered.
func NewRemoteExecutor(node *PeerNode, remotePeerID, namespace string, hopBudget int) (*RemoteExecutor, error) {
	if node == nil || !node.Enabled() {
		return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"M4 federation preview is disabled; cannot construct RemoteExecutor")
	}
	if _, err := node.peerReg(remotePeerID); err != nil {
		return nil, err
	}
	if err := contract.ValidateID(namespace); err != nil {
		return nil, err
	}
	if hopBudget <= 0 {
		hopBudget = 1
	}
	return &RemoteExecutor{
		node:         node,
		remotePeerID: remotePeerID,
		namespace:    namespace,
		hopBudget:    hopBudget,
	}, nil
}

// Capabilities reports exact remote execution capabilities. Fails closed when
// federation is disabled.
func (e *RemoteExecutor) Capabilities(_ context.Context) (contract.ExecutorCapabilities, error) {
	if err := e.node.requireEnabled(); err != nil {
		return contract.ExecutorCapabilities{}, err
	}
	reg, err := e.node.peerReg(e.remotePeerID)
	if err != nil {
		return contract.ExecutorCapabilities{}, err
	}
	levels := reg.Capabilities.VerifyLevels
	if len(levels) == 0 && reg.Capabilities.SupportsVerifiedReceipt {
		levels = []contract.VerifyLevel{contract.VerifyAccepted}
	}
	return contract.ExecutorCapabilities{
		Adapter:              "eventum-comlink-preview",
		Version:              "m4-preview-v1",
		IdempotentStart:      true,
		LookupByKey:          true,
		CancelGuarantee:      false,
		VerifyLevels:         levels,
		SupportsPrecondition: false,
		UnavailableReasons: map[string]string{
			"cancel_guarantee":      "remote cancellation is best-effort only; home tracks unresolved handle",
			"supports_precondition": "irreversible destination preconditions unsupported in M4 preview",
		},
	}, nil
}

// Start sends an authenticated eventum.federation/v1 dispatch frame via
// outbox-before-send to the pinned remote peer. Transport FederationAck means
// durable remote inbox persistence only — never remote acceptance.
func (e *RemoteExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if err := e.node.requireEnabled(); err != nil {
		return "", err
	}
	reg, err := e.node.peerReg(e.remotePeerID)
	if err != nil {
		return "", err
	}
	if cmd.Namespace != e.namespace {
		return "", contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied,
			fmt.Sprintf("command namespace %q does not match pinned federation namespace %q", cmd.Namespace, e.namespace))
	}
	epoch := uint64(1)
	if ep, ok, err := e.node.CurrentEpoch(ctx, e.namespace, e.namespace); err != nil {
		return "", err
	} else if ok {
		epoch = ep.Epoch
	}

	// Scope authorized workflow-local predecessor ArtifactRefs (empty audience or
	// matching the authorized workflow namespace) to the pinned peer audience;
	// preserve any foreign audience verbatim so ValidateFrameDisclosure rejects
	// cross-audience disclosure fail-closed with ReasonAudienceMismatch.
	refs := make(map[string]contract.ArtifactRef, len(cmd.PredecessorRefs))
	for k, ref := range cmd.PredecessorRefs {
		if ref.Audience == "" || ref.Audience == cmd.Namespace {
			ref.Audience = reg.Audience
		}
		refs[k] = ref
	}

	exp := cmd.DeadlineAt.UTC()
	if exp.IsZero() {
		exp = e.node.now().Add(30 * time.Minute)
	}
	if reg.AuthExpiresAt.UTC().Before(exp) {
		exp = reg.AuthExpiresAt.UTC()
	}

	verifyLevel := cmd.Target.Verify
	if verifyLevel == "" {
		verifyLevel = contract.VerifyAccepted
	}
	payload := map[string]any{
		"target_id":    cmd.Target.ID,
		"pipeline":     cmd.Target.Pipeline,
		"verify_level": string(verifyLevel),
		"run_key":      string(cmd.RunKey),
		"step_id":      cmd.StepID,
		"iteration":    int64(cmd.Iteration),
		"attempt":      int64(cmd.Attempt),
	}
	if cmd.Target.ContentDigest != "" {
		payload["target_content_digest"] = string(cmd.Target.ContentDigest)
	}
	if cmd.EvidenceNode != "" {
		payload["evidence_node"] = cmd.EvidenceNode
	}
	if cmd.InputFingerprint != "" {
		payload["input_fingerprint"] = string(cmd.InputFingerprint)
	}
	if len(cmd.Inputs) > 0 {
		payload["inputs"] = cmd.Inputs
	}

	frame := contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: e.node.ID(),
		DestinationPeer: e.remotePeerID,
		Namespace:       cmd.Namespace,
		Source:          "eventum.federation",
		Seq:             1,
		Key:             cmd.EffectKey,
		ParentKey:       cmd.RunKey,
		HopBudget:       e.hopBudget,
		PolicyDigest:    cmd.PolicyDigest,
		ExpiresAt:       contract.FormatUTC(exp),
		Epoch:           epoch,
		Audience:        reg.Audience,
		ArtifactRefs:    refs,
		Payload:         payload,
	}

	if _, err := e.node.SendFrame(ctx, frame); err != nil {
		// Preserve ErrKindDenied / ErrKindInvalid / ErrKindConflict fail-closed;
		// classify transport/ack ambiguity as ErrKindUnknown so home holds slot safely.
		if contract.IsKind(err, contract.ErrKindDenied) || contract.IsKind(err, contract.ErrKindInvalid) ||
			contract.IsKind(err, contract.ErrKindConflict) || contract.IsKind(err, contract.ErrKindUnsupported) {
			return "", err
		}
		return "", contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"remote peer dispatch ack lost or peer partitioned", err)
	}
	return formatRemoteHandle(e.remotePeerID, cmd.EffectKey), nil
}

// Lookup inspects durable home outbox & receipt state for key (re-syncing if
// connected) so lost acks recover idempotently without launching duplicate work.
func (e *RemoteExecutor) Lookup(ctx context.Context, key contract.Key) (contract.Observation, error) {
	if err := e.node.requireEnabled(); err != nil {
		return contract.Observation{}, err
	}
	_, _ = e.node.ReconnectAndSync(ctx, e.remotePeerID)
	handle := formatRemoteHandle(e.remotePeerID, key)
	obs, found, err := e.observeByEffectKey(ctx, key, handle)
	if err != nil {
		return contract.Observation{}, err
	}
	if found {
		return obs, nil
	}
	// Check whether key was ever committed to our outbox in O(1).
	rec, exists, err := e.node.store.getOutboxByKey(ctx, key)
	if err != nil {
		return contract.Observation{}, err
	}
	if exists && rec.DestPeer == e.remotePeerID {
		if rec.Acked {
			return contract.Observation{
				EffectKey:  key,
				Handle:     handle,
				Status:     contract.EffectRunning,
				ObservedAt: e.node.now(),
			}, nil
		}
		return contract.Observation{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"remote dispatch frame still unacknowledged (partitioned)")
	}
	return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted,
		"remote effect key not found in outbox or receipts")
}

// Inspect checks whether an authenticated remote receipt has arrived for h.
// While disconnected or pending, returns EffectRunning (never fabricates success).
func (e *RemoteExecutor) Inspect(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	if err := e.node.requireEnabled(); err != nil {
		return contract.Observation{}, err
	}
	peerID, key, err := parseRemoteHandle(h)
	if err != nil {
		return contract.Observation{}, err
	}
	if peerID != e.remotePeerID {
		return contract.Observation{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("handle peer %q does not match pinned peer %q", peerID, e.remotePeerID))
	}
	_, _ = e.node.ReconnectAndSync(ctx, e.remotePeerID)
	obs, found, err := e.observeByEffectKey(ctx, key, h)
	if err != nil {
		return contract.Observation{}, err
	}
	if found {
		return obs, nil
	}
	return contract.Observation{
		EffectKey:  key,
		Handle:     h,
		Status:     contract.EffectRunning,
		ObservedAt: e.node.now(),
	}, nil
}

// Cancel records best-effort cancellation without asserting remote completion.
func (e *RemoteExecutor) Cancel(_ context.Context, h contract.Handle) (contract.Observation, error) {
	if err := e.node.requireEnabled(); err != nil {
		return contract.Observation{}, err
	}
	_, key, err := parseRemoteHandle(h)
	if err != nil {
		return contract.Observation{}, err
	}
	return contract.Observation{
		EffectKey:  key,
		Handle:     h,
		Status:     contract.EffectRunning,
		Reason:     contract.ReasonCancelled,
		ObservedAt: e.node.now(),
	}, nil
}

// Verify cryptographically authenticates the remote receipt's Ed25519 signature
// against the pinned remote peer's public key and unconditionally enforces all
// core contract.Pins, capability verify levels, optional pin bindings, valid
// UTC completed_at timestamps, and NotAfter freshness deadlines before allowing
// Home authority to promote the step to EffectAccepted.
func (e *RemoteExecutor) Verify(ctx context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	if err := e.node.requireEnabled(); err != nil {
		return contract.Evidence{}, err
	}
	reqLevel := expected.RequiredLevel
	if reqLevel == "" {
		reqLevel = contract.VerifyAccepted
	}
	if !reqLevel.Valid() {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid required verify level %q", reqLevel))
	}
	caps, err := e.Capabilities(ctx)
	if err != nil {
		return contract.Evidence{}, err
	}
	if !caps.SupportsVerifyLevel(reqLevel) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("remote peer %q does not support required verify level %q", e.remotePeerID, reqLevel))
	}

	// Enforce non-empty core verification pins fail-closed (matches adapter/nectere & testkit).
	if expected.Namespace == "" || expected.RunKey == "" || expected.EffectKey == "" ||
		expected.StepID == "" || expected.Iteration < 0 || expected.Attempt < 1 ||
		expected.Handle == "" || expected.TargetID == "" || expected.Pipeline == "" ||
		expected.PolicyDigest == "" {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			"incomplete verification pins: namespace, run_key, effect_key, step_id, iteration>=0, attempt>=1, handle, target_id, pipeline, and policy_digest are required")
	}

	if obs.Status != contract.EffectCompleted && obs.Status != contract.EffectAccepted {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing,
			fmt.Sprintf("cannot verify non-completed observation status %q", obs.Status))
	}
	if obs.Handle != expected.Handle {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("observation handle mismatch: got %q want %q", obs.Handle, expected.Handle))
	}
	if obs.EffectKey != "" && obs.EffectKey != expected.EffectKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("observation effect_key mismatch: got %q want %q", obs.EffectKey, expected.EffectKey))
	}
	if len(obs.RawProof) == 0 {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing,
			"remote receipt missing signed proof envelope")
	}

	var sf SignedFrame
	if err := json.Unmarshal(obs.RawProof, &sf); err != nil {
		return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"decode signed remote receipt proof", err)
	}
	reg, err := e.node.peerReg(e.remotePeerID)
	if err != nil {
		return contract.Evidence{}, err
	}
	frame, _, _, err := VerifySignedFrame(sf, reg.PublicKey)
	if err != nil {
		return contract.Evidence{}, err
	}
	if sf.Frame.OriginAuthority != "" && sf.Frame.OriginAuthority != frame.OriginAuthority {
		return contract.Evidence{}, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"remote receipt envelope origin_authority does not match signed payload")
	}
	if frame.FrameKind != "receipt" {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			fmt.Sprintf("expected receipt frame_kind, got %q", frame.FrameKind))
	}
	if frame.OriginAuthority != e.remotePeerID || frame.DestinationPeer != e.node.ID() {
		return contract.Evidence{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			"remote receipt origin/destination peer mismatch")
	}
	if frame.Namespace != e.namespace || frame.Audience != reg.Audience {
		return contract.Evidence{}, contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			"remote receipt namespace or audience mismatch")
	}
	if frame.Namespace != expected.Namespace {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("remote receipt namespace mismatch: got %q want %q", frame.Namespace, expected.Namespace))
	}
	if err := e.node.checkEpochAuthority(ctx, frame, e.remotePeerID, false); err != nil {
		return contract.Evidence{}, err
	}

	statusStr := payloadString(frame.Payload, "status")
	if statusStr != ReceiptStatusAccepted && statusStr != ReceiptStatusCompleted {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			fmt.Sprintf("remote receipt status %q is not verifiable completion/acceptance", statusStr))
	}
	proofLevel := contract.VerifyLevel(payloadString(frame.Payload, "verify_level"))
	if proofLevel == "" {
		if statusStr == ReceiptStatusAccepted {
			proofLevel = contract.VerifyAccepted
		} else {
			proofLevel = contract.VerifyCompleted
		}
	}
	if !proofLevel.Valid() {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			fmt.Sprintf("invalid remote receipt verify_level %q", proofLevel))
	}
	if reqLevel == contract.VerifyAccepted && (statusStr != ReceiptStatusAccepted || proofLevel != contract.VerifyAccepted) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonVerifyLevelLow,
			fmt.Sprintf("remote receipt level %q (status %q) insufficient for required %q", proofLevel, statusStr, reqLevel))
	}

	effKey := contract.Key(payloadString(frame.Payload, "effect_key"))
	runKey := contract.Key(payloadString(frame.Payload, "run_key"))
	targetID := payloadString(frame.Payload, "target_id")
	pipeline := payloadString(frame.Payload, "pipeline")
	targetDigest := contract.Digest(payloadString(frame.Payload, "target_content_digest"))
	stepID := payloadString(frame.Payload, "step_id")
	rcptRef := payloadString(frame.Payload, "receipt_ref")
	outDig := contract.Digest(payloadString(frame.Payload, "output_digest"))
	evNode := payloadString(frame.Payload, "node_id")
	inpFP := contract.Digest(payloadString(frame.Payload, "input_fingerprint"))
	iterVal, hasIter := payloadInt64Strict(frame.Payload, "iteration")
	attVal, hasAtt := payloadInt64Strict(frame.Payload, "attempt")
	if !hasIter || !hasAtt {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"remote receipt missing exact integer iteration or attempt")
	}

	if effKey != expected.EffectKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt effect_key mismatch")
	}
	if runKey != expected.RunKey {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt run_key mismatch")
	}
	if targetID != expected.TargetID {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt target_id mismatch")
	}
	if pipeline != expected.Pipeline {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt pipeline mismatch")
	}
	if stepID != expected.StepID {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt step_id mismatch")
	}
	if int(iterVal) != expected.Iteration {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("remote receipt iteration mismatch: got %d want %d", iterVal, expected.Iteration))
	}
	if int(attVal) != expected.Attempt {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("remote receipt attempt mismatch: got %d want %d", attVal, expected.Attempt))
	}
	if frame.PolicyDigest != expected.PolicyDigest {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt policy_digest mismatch")
	}
	if expected.TargetContentDigest != "" && targetDigest != expected.TargetContentDigest {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt target_content_digest mismatch")
	}
	if obs.NodeID != "" && evNode != "" && obs.NodeID != evNode {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt evidence_node mismatch with observation")
	}
	if expected.EvidenceNode != "" && (evNode != expected.EvidenceNode || (obs.NodeID != "" && obs.NodeID != expected.EvidenceNode)) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt evidence_node mismatch")
	}
	if expected.InputFingerprint != "" && inpFP != expected.InputFingerprint {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch, "remote receipt input_fingerprint mismatch")
	}
	if rcptRef == "" || contract.ValidateDigest(outDig) != nil {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "remote receipt missing receipt_ref or valid output_digest")
	}
	if obs.OutputDigest != "" && obs.OutputDigest != outDig {
		return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("remote receipt output_digest mismatch: obs=%q receipt=%q", obs.OutputDigest, outDig))
	}

	compStr := payloadString(frame.Payload, "completed_at")
	completedAt, err := contract.ParseUTC(compStr)
	if err != nil {
		return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"remote receipt missing or invalid completed_at UTC timestamp", err)
	}
	now := e.node.now()
	if !expected.NotAfter.IsZero() {
		notAfter := expected.NotAfter.UTC()
		if completedAt.After(notAfter) || now.After(notAfter) {
			return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofExpired,
				"remote receipt verification window expired")
		}
	}

	polVer := payloadString(frame.Payload, "policy_version")
	if polVer == "" {
		polVer = "v1"
	}

	return contract.Evidence{
		Verified:         true,
		Level:            proofLevel,
		ReceiptRef:       rcptRef,
		Handle:           obs.Handle,
		EffectKey:        effKey,
		RunKey:           runKey,
		NodeID:           evNode,
		OutputDigest:     outDig,
		CompletedAt:      completedAt,
		VerifiedAt:       now,
		PolicyVersion:    polVer,
		PolicyDigest:     frame.PolicyDigest,
		InputFingerprint: inpFP,
	}, nil
}

func (e *RemoteExecutor) observeByEffectKey(ctx context.Context, key contract.Key, handle contract.Handle) (contract.Observation, bool, error) {
	sf, ok, err := e.node.store.getReceiptByEffectKey(ctx, key)
	if err != nil || !ok {
		return contract.Observation{}, ok, err
	}
	rawProof, err := json.Marshal(sf)
	if err != nil {
		return contract.Observation{}, false, err
	}
	st := payloadString(sf.Frame.Payload, "status")
	outDig := contract.Digest(payloadString(sf.Frame.Payload, "output_digest"))
	reason := contract.ReasonCode(payloadString(sf.Frame.Payload, "reason"))
	obsStatus := contract.EffectCompleted
	switch st {
	case ReceiptStatusAccepted, ReceiptStatusCompleted:
		// Return EffectCompleted so Home Dispatcher runs Verify() before promoting to EffectAccepted!
		obsStatus = contract.EffectCompleted
	case ReceiptStatusFailed:
		obsStatus = contract.EffectFailed
	case ReceiptStatusRejected:
		obsStatus = contract.EffectRejected
	case ReceiptStatusCancelled:
		obsStatus = contract.EffectCancelled
	}
	var compPtr *time.Time
	if compStr := payloadString(sf.Frame.Payload, "completed_at"); compStr != "" {
		if t, perr := contract.ParseUTC(compStr); perr == nil {
			compPtr = &t
		}
	}
	return contract.Observation{
		Handle:       handle,
		EffectKey:    key,
		Status:       obsStatus,
		ObservedAt:   e.node.now(),
		CompletedAt:  compPtr,
		NodeID:       payloadString(sf.Frame.Payload, "node_id"),
		OutputDigest: outDig,
		RawProof:     rawProof,
		Reason:       reason,
	}, true, nil
}

func formatRemoteHandle(peerID string, key contract.Key) contract.Handle {
	return contract.Handle("remote:" + peerID + ":" + string(key))
}

func parseRemoteHandle(h contract.Handle) (string, contract.Key, error) {
	parts := strings.Split(string(h), ":")
	if len(parts) != 3 || parts[0] != "remote" {
		return "", "", contract.NewError(contract.ErrKindInvalid, contract.ReasonExternalHandleMissing,
			fmt.Sprintf("invalid remote handle %q", h))
	}
	if err := contract.ValidateID(parts[1]); err != nil {
		return "", "", err
	}
	key := contract.Key(parts[2])
	if err := contract.ValidateKey(key); err != nil {
		return "", "", err
	}
	return parts[1], key, nil
}

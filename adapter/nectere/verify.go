package nectere

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// ProofVerifier validates Observation.RawProof cryptographically and decodes
// its structured handoff proof claims for Verify(..., RequiredLevel: VerifyAccepted).
type ProofVerifier interface {
	VerifyProof(ctx context.Context, now time.Time, obs contract.Observation) (HandoffProof, error)
}

// HandoffProof is the structured, signed handoff proof payload carried in
// Observation.RawProof for accepted-level Nectere execution verification.
type HandoffProof struct {
	Schema              string               `json:"schema"`
	Namespace           string               `json:"namespace"`
	RunKey              contract.Key         `json:"run_key"`
	EffectKey           contract.Key         `json:"effect_key"`
	Handle              contract.Handle      `json:"handle"`
	StepID              string               `json:"step_id"`
	Iteration           int                  `json:"iteration"`
	Attempt             int                  `json:"attempt"`
	TargetID            string               `json:"target_id"`
	Pipeline            string               `json:"pipeline"`
	TargetContentDigest contract.Digest      `json:"target_content_digest,omitempty"`
	EvidenceNode        string               `json:"evidence_node"`
	TaskID              string               `json:"task_id,omitempty"`
	Level               contract.VerifyLevel `json:"level"`
	ReceiptRef          string               `json:"receipt_ref"`
	ResultHash          contract.Digest      `json:"result_hash,omitempty"`
	OutputDigest        contract.Digest      `json:"output_digest"`
	ArtifactRef         string               `json:"artifact_ref,omitempty"`
	PolicyDigest        contract.Digest      `json:"policy_digest"`
	InputFingerprint    contract.Digest      `json:"input_fingerprint,omitempty"`
	CompletedAt         string               `json:"completed_at"`
	MAC                 string               `json:"mac"`
}

// SchemaHandoffProofV1 identifies signed v1 handoff proofs produced by verified
// Nectere runtime receipts or offline fixtures.
const SchemaHandoffProofV1 = "eventum.nectere.handoff/v1"

// HMACProofVerifier verifies HandoffProof envelopes signed by an offline or
// trusted local Nectere verifier key using constant-time HMAC-SHA256 verification.
type HMACProofVerifier struct {
	secret        []byte
	policyVersion string
}

// NewHMACProofVerifier constructs an HMACProofVerifier with a non-empty signing secret.
func NewHMACProofVerifier(secret []byte, policyVersion string) (*HMACProofVerifier, error) {
	if len(secret) == 0 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			"HMACProofVerifier requires non-empty signing secret")
	}
	if policyVersion == "" {
		policyVersion = "nectere-handoff/v1"
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &HMACProofVerifier{secret: cp, policyVersion: policyVersion}, nil
}

// SignProof serializes a HandoffProof with its canonical HMAC-SHA256 tag.
func SignProof(secret []byte, p HandoffProof) ([]byte, error) {
	if len(secret) == 0 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "signing secret must not be empty")
	}
	if p.Schema == "" {
		p.Schema = SchemaHandoffProofV1
	}
	mac, err := computeProofMAC(secret, p)
	if err != nil {
		return nil, err
	}
	p.MAC = mac
	return json.Marshal(p)
}

// VerifyProof enforces strict JSON validity, schema identity, and constant-time
// HMAC authentication before returning decoded HandoffProof fields.
func (v *HMACProofVerifier) VerifyProof(_ context.Context, _ time.Time, obs contract.Observation) (HandoffProof, error) {
	if len(obs.RawProof) == 0 {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing,
			"observation lacks verification proof payload")
	}
	if err := contract.ValidateStrictJSON(obs.RawProof, contract.DefaultDocumentJSONOptions()); err != nil {
		return HandoffProof{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"malformed handoff proof JSON", err)
	}
	trimmed := bytes.TrimSpace(obs.RawProof)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"handoff proof must be a JSON object")
	}
	var p HandoffProof
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return HandoffProof{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"decode handoff proof", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"unexpected trailing data in handoff proof")
	}
	if p.Schema != SchemaHandoffProofV1 {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			fmt.Sprintf("unsupported handoff proof schema %q", p.Schema))
	}
	gotMAC, err := hex.DecodeString(p.MAC)
	if err != nil || len(gotMAC) != sha256.Size {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"invalid handoff proof MAC encoding")
	}
	wantHex, err := computeProofMAC(v.secret, p)
	if err != nil {
		return HandoffProof{}, err
	}
	wantMAC, _ := hex.DecodeString(wantHex)
	if !hmac.Equal(gotMAC, wantMAC) {
		return HandoffProof{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"handoff proof MAC verification failed")
	}
	return p, nil
}

func computeProofMAC(secret []byte, p HandoffProof) (string, error) {
	canonicalBytes, err := contract.CanonicalizeValue([]any{
		p.Schema,
		p.Namespace,
		string(p.RunKey),
		string(p.EffectKey),
		string(p.Handle),
		p.StepID,
		int64(p.Iteration),
		int64(p.Attempt),
		p.TargetID,
		p.Pipeline,
		string(p.TargetContentDigest),
		p.EvidenceNode,
		p.TaskID,
		string(p.Level),
		p.ReceiptRef,
		string(p.ResultHash),
		string(p.OutputDigest),
		p.ArtifactRef,
		string(p.PolicyDigest),
		string(p.InputFingerprint),
		p.CompletedAt,
	})
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "canonicalize proof payload", err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(canonicalBytes)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// Verify checks expected Pins and obs strictly, NEVER promoting an unverified
// process completion to VerifyAccepted. Every core pin mismatch, node mismatch,
// digest mismatch, attempt mismatch, expiry violation, or missing proof fails closed.
func (a *Adapter) Verify(ctx context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	reqLevel := expected.RequiredLevel
	if reqLevel == "" {
		reqLevel = contract.VerifyAccepted
	}
	if !reqLevel.Valid() {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid required verify level %q", reqLevel))
	}
	caps, err := a.Capabilities(ctx)
	if err != nil {
		return contract.Evidence{}, err
	}
	if !caps.SupportsVerifyLevel(reqLevel) {
		return contract.Evidence{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("adapter %q does not support required verify level %q (%s)",
				caps.Adapter, reqLevel, caps.UnavailableReasons["verify_accepted"]))
	}

	if expected.Namespace == "" || expected.RunKey == "" || expected.EffectKey == "" ||
		expected.StepID == "" || expected.Attempt < 1 || expected.Handle == "" ||
		expected.TargetID == "" || expected.Pipeline == "" || expected.PolicyDigest == "" {
		return contract.Evidence{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonReceiptMismatch,
			"incomplete verification pins: namespace, run_key, effect_key, step_id, attempt>=1, handle, target_id, pipeline, and policy_digest are required")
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

	now := a.clock.Now().UTC()

	if reqLevel == contract.VerifyCompleted {
		if err := contract.ValidateDigest(obs.OutputDigest); err != nil {
			return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofMissing,
				"completed observation requires valid SHA-256 output_digest", err)
		}
		if expected.EvidenceNode != "" && obs.NodeID != expected.EvidenceNode {
			return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("observation evidence_node mismatch: got %q want %q", obs.NodeID, expected.EvidenceNode))
		}
		if obs.TaskID != "" {
			if !utf8.ValidString(obs.TaskID) || len(obs.TaskID) > maxInputValueBytes || containsControlOrTraversal(obs.TaskID) {
				return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
					"observation task_id contains invalid characters")
			}
		}
		if obs.OutputRef != "" {
			if err := validateOpaqueArtifactRef(obs.OutputRef); err != nil {
				return contract.Evidence{}, err
			}
		}
		if obs.ResultHash != "" {
			if err := contract.ValidateDigest(obs.ResultHash); err != nil {
				return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
					"invalid observation result_hash", err)
			}
		}
		if obs.HandoffDigest != "" {
			if err := contract.ValidateDigest(obs.HandoffDigest); err != nil {
				return contract.Evidence{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
					"invalid observation handoff_digest", err)
			}
		}
		completedAt := now
		if obs.CompletedAt != nil {
			completedAt = obs.CompletedAt.UTC()
		}
		if !expected.NotAfter.IsZero() && (completedAt.After(expected.NotAfter.UTC()) || now.After(expected.NotAfter.UTC())) {
			return contract.Evidence{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonProofExpired,
				"completed observation exceeded freshness window")
		}
		ref := obs.OutputRef
		if ref == "" {
			ref = fmt.Sprintf("nectere-completed:%s", obs.Handle)
		}
		return contract.Evidence{
			Verified:         true,
			Level:            contract.VerifyCompleted,
			ReceiptRef:       ref,
			Handle:           obs.Handle,
			EffectKey:        expected.EffectKey,
			RunKey:           expected.RunKey,
			NodeID:           obs.NodeID,
			TaskID:           obs.TaskID,
			ResultHash:       obs.ResultHash,
			OutputDigest:     obs.OutputDigest,
			ArtifactRef:      obs.OutputRef,
			CompletedAt:      completedAt,
			VerifiedAt:       now,
			PolicyVersion:    a.version,
			PolicyDigest:     expected.PolicyDigest,
			InputFingerprint: expected.InputFingerprint,
		}, nil
	}

	// VerifyAccepted requires an explicit cryptographic/handoff ProofVerifier
	// and non-empty proof payload; completion status alone is never sufficient.
	if a.verifier == nil {
		return contract.Evidence{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"verify=accepted requires a configured handoff ProofVerifier")
	}
	p, err := a.verifier.VerifyProof(ctx, now, obs)
	if err != nil {
		return contract.Evidence{}, err
	}

	if err := checkProofPins(expected, obs, p, now); err != nil {
		return contract.Evidence{}, err
	}
	completedAt, _ := contract.ParseUTC(p.CompletedAt)

	policyVer := a.version
	if hpv, ok := a.verifier.(*HMACProofVerifier); ok && hpv.policyVersion != "" {
		policyVer = hpv.policyVersion
	}
	return contract.Evidence{
		Verified:         true,
		Level:            p.Level,
		ReceiptRef:       p.ReceiptRef,
		Handle:           p.Handle,
		EffectKey:        p.EffectKey,
		RunKey:           p.RunKey,
		NodeID:           p.EvidenceNode,
		TaskID:           p.TaskID,
		ResultHash:       p.ResultHash,
		OutputDigest:     p.OutputDigest,
		ArtifactRef:      p.ArtifactRef,
		CompletedAt:      completedAt,
		VerifiedAt:       now,
		PolicyVersion:    policyVer,
		PolicyDigest:     p.PolicyDigest,
		InputFingerprint: p.InputFingerprint,
	}, nil
}

func checkProofPins(expected contract.Pins, obs contract.Observation, p HandoffProof, now time.Time) error {
	if p.Namespace != expected.Namespace {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof namespace mismatch: got %q want %q", p.Namespace, expected.Namespace))
	}
	if p.RunKey != expected.RunKey {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof run_key mismatch: got %q want %q", p.RunKey, expected.RunKey))
	}
	if p.EffectKey != expected.EffectKey {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof effect_key mismatch: got %q want %q", p.EffectKey, expected.EffectKey))
	}
	if p.Handle != expected.Handle {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof handle mismatch: got %q want %q", p.Handle, expected.Handle))
	}
	if p.StepID != expected.StepID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof step_id mismatch: got %q want %q", p.StepID, expected.StepID))
	}
	if p.Iteration != expected.Iteration {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof iteration mismatch: got %d want %d", p.Iteration, expected.Iteration))
	}
	if p.Attempt != expected.Attempt {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof attempt mismatch: got %d want %d", p.Attempt, expected.Attempt))
	}
	if p.TargetID != expected.TargetID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof target_id mismatch: got %q want %q", p.TargetID, expected.TargetID))
	}
	if p.Pipeline != expected.Pipeline {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof pipeline mismatch: got %q want %q", p.Pipeline, expected.Pipeline))
	}
	if expected.TargetContentDigest != "" && p.TargetContentDigest != expected.TargetContentDigest {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof target_content_digest mismatch: got %q want %q", p.TargetContentDigest, expected.TargetContentDigest))
	}
	if err := contract.ValidateID(p.EvidenceNode); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			"proof evidence_node must be a valid non-empty ID", err)
	}
	if obs.NodeID != "" && p.EvidenceNode != obs.NodeID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof evidence_node mismatch with observation: obs=%q proof=%q", obs.NodeID, p.EvidenceNode))
	}
	if expected.EvidenceNode != "" {
		if obs.NodeID != expected.EvidenceNode || p.EvidenceNode != expected.EvidenceNode {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("proof evidence_node mismatch: obs=%q proof=%q want=%q", obs.NodeID, p.EvidenceNode, expected.EvidenceNode))
		}
	}
	if p.TaskID != "" {
		if !utf8.ValidString(p.TaskID) || len(p.TaskID) > maxInputValueBytes || containsControlOrTraversal(p.TaskID) {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
				"proof task_id contains invalid characters")
		}
	}
	if obs.TaskID != "" && p.TaskID != obs.TaskID {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof task_id mismatch: obs=%q proof=%q", obs.TaskID, p.TaskID))
	}
	if p.ArtifactRef != "" {
		if err := validateOpaqueArtifactRef(p.ArtifactRef); err != nil {
			return err
		}
	}
	if obs.OutputRef != "" {
		if err := validateOpaqueArtifactRef(obs.OutputRef); err != nil {
			return err
		}
		if p.ArtifactRef != obs.OutputRef {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("proof artifact_ref mismatch: obs=%q proof=%q", obs.OutputRef, p.ArtifactRef))
		}
	}
	if expected.InputFingerprint != "" && p.InputFingerprint != expected.InputFingerprint {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof input_fingerprint mismatch: got %q want %q", p.InputFingerprint, expected.InputFingerprint))
	}
	if p.PolicyDigest != expected.PolicyDigest {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("proof policy_digest mismatch: got %q want %q", p.PolicyDigest, expected.PolicyDigest))
	}
	if err := contract.ValidateDigest(p.OutputDigest); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid proof output_digest", err)
	}
	if obs.OutputDigest != "" && obs.OutputDigest != p.OutputDigest {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("output_digest mismatch: obs=%q proof=%q", obs.OutputDigest, p.OutputDigest))
	}
	if p.ResultHash != "" {
		if err := contract.ValidateDigest(p.ResultHash); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid proof result_hash", err)
		}
	}
	if obs.ResultHash != "" {
		if err := contract.ValidateDigest(obs.ResultHash); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid observation result_hash", err)
		}
		if p.ResultHash != "" && obs.ResultHash != p.ResultHash {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("result_hash mismatch: obs=%q proof=%q", obs.ResultHash, p.ResultHash))
		}
	}
	if obs.HandoffDigest != "" {
		if err := contract.ValidateDigest(obs.HandoffDigest); err != nil {
			return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid observation handoff_digest", err)
		}
		if p.ResultHash != "" && obs.HandoffDigest != p.ResultHash {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
				fmt.Sprintf("handoff_digest mismatch: obs=%q proof=%q", obs.HandoffDigest, p.ResultHash))
		}
	}
	if p.ReceiptRef == "" {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofMissing, "proof receipt_ref must not be empty")
	}
	if !utf8.ValidString(p.ReceiptRef) || len(p.ReceiptRef) > maxInputValueBytes || containsControlOrTraversal(p.ReceiptRef) {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "proof receipt_ref contains invalid characters")
	}
	if p.Level != contract.VerifyAccepted {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonVerifyLevelLow,
			fmt.Sprintf("proof level %q insufficient for required %q", p.Level, contract.VerifyAccepted))
	}
	completedAt, err := contract.ParseUTC(p.CompletedAt)
	if err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "invalid proof completed_at timestamp", err)
	}
	if !expected.NotAfter.IsZero() {
		notAfter := expected.NotAfter.UTC()
		if completedAt.After(notAfter) || now.After(notAfter) {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofExpired, "proof verification window expired")
		}
	}
	return nil
}

func validateOpaqueArtifactRef(ref string) error {
	if !utf8.ValidString(ref) {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "artifact_ref contains invalid UTF-8")
	}
	if len(ref) > 256 {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid, "artifact_ref exceeds 256-byte limit")
	}
	if strings.Contains(ref, "..") || strings.ContainsAny(ref, `/\`) || containsControlOrTraversal(ref) {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
			fmt.Sprintf("artifact_ref %q must be an opaque reference without traversal, path separators, or control chars", ref))
	}
	return nil
}

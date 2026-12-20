package comlink

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// forbiddenPayloadKeys enumerates sensitive credential or raw-graph payload keys
// that M4 federation frames must NEVER carry across peer boundaries
// (docs/operations.md §Federation preview).
var forbiddenPayloadKeys = map[string]struct{}{
	"token":           {},
	"access_token":    {},
	"refresh_token":   {},
	"id_token":        {},
	"secret":          {},
	"client_secret":   {},
	"password":        {},
	"passwd":          {},
	"api_key":         {},
	"apikey":          {},
	"private_key":     {},
	"signing_key":     {},
	"authorization":   {},
	"credential":      {},
	"credentials":     {},
	"cookie":          {},
	"aws_secret":      {},
	"raw_graph":       {},
	"graph_json":      {},
	"graph_file":      {},
	"graph_bytes":     {},
	"claims":          {},
	"db_path":         {},
	"sqlite_path":     {},
	"host_path":       {},
	"workspace_creds": {},
}

// forbiddenValueSubstrings blocks accidental credential or raw-graph leakage
// inside scalar payload string values.
var forbiddenValueSubstrings = []string{
	"bearer ",
	"-----begin ",
	"vestigium/v1",
	"sk-live-",
	"ghp_",
	"xoxb-",
	"/etc/",
	"/proc/",
	"../",
}

// CanonicalFrameBytes validates f structurally and returns its deterministic
// RFC 8785 JCS JSON encoding plus SHA-256 digest.
func CanonicalFrameBytes(f contract.FederationFrame) ([]byte, contract.Digest, error) {
	if err := contract.ValidateFederationFrame(f); err != nil {
		return nil, "", err
	}
	raw, err := contract.CanonicalizeValue(f)
	if err != nil {
		return nil, "", err
	}
	// Round-trip through strict decoder to ensure exact eventum.federation/v1
	// schema conformance (no floats, no duplicate keys, safe int53, strict fields).
	if _, err := contract.DecodeFederationFrame(raw); err != nil {
		return nil, "", err
	}
	dig, err := contract.CanonicalJSONDigest(raw)
	if err != nil {
		return nil, "", err
	}
	return raw, dig, nil
}

// SignFrame canonicalizes, checks disclosure guardrails, and signs f using the
// origin peer's Ed25519 private key.
func SignFrame(f contract.FederationFrame, priv ed25519.PrivateKey) (SignedFrame, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedFrame{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonPeerUnauthorized,
			"signing frame requires a valid Ed25519 private key")
	}
	if err := ValidateFrameDisclosure(f); err != nil {
		return SignedFrame{}, err
	}
	raw, dig, err := CanonicalFrameBytes(f)
	if err != nil {
		return SignedFrame{}, err
	}
	msg := make([]byte, 0, len(SigningDomainFrame)+len(raw))
	msg = append(msg, SigningDomainFrame...)
	msg = append(msg, raw...)
	sig := ed25519.Sign(priv, msg)
	return SignedFrame{
		Frame:        f,
		FrameDigest:  dig,
		SignatureHex: hex.EncodeToString(sig),
		RawJSON:      raw,
	}, nil
}

// SignRelayedFrame signs a hop-decremented forwarded frame with relayPriv while
// attaching parent as tamper-evident OriginProof back to OriginAuthority.
func SignRelayedFrame(f contract.FederationFrame, relayPeer string, parent SignedFrame, relayPriv ed25519.PrivateKey) (SignedFrame, error) {
	if err := contract.ValidateID(relayPeer); err != nil {
		return SignedFrame{}, err
	}
	sf, err := SignFrame(f, relayPriv)
	if err != nil {
		return SignedFrame{}, err
	}
	parentCopy := parent
	sf.RelayPeer = relayPeer
	sf.OriginProof = &parentCopy
	return sf, nil
}

// VerifyRelayChain authenticates sf and (when relayed) its entire parent
// OriginProof chain back to Frame.OriginAuthority, verifying every Ed25519
// signature, peer registration, authorization expiry, strict hop_budget
// decrement, and immutability of origin authority/namespace/audience/policy/
// expiry/epoch/key/payload/artifact_refs across hops.
func VerifyRelayChain(
	sf SignedFrame,
	lookupPeer func(peerID string) (PeerRegistration, error),
	now time.Time,
) (contract.FederationFrame, contract.Digest, []byte, string, error) {
	return verifyRelayChainDepth(sf, lookupPeer, now, 0)
}

func verifyRelayChainDepth(
	sf SignedFrame,
	lookupPeer func(peerID string) (PeerRegistration, error),
	now time.Time,
	depth int,
) (contract.FederationFrame, contract.Digest, []byte, string, error) {
	if depth > contract.DefaultMaxDepth+1 {
		return contract.FederationFrame{}, "", nil, "", contract.NewError(contract.ErrKindDenied, contract.ReasonHopBudgetExceeded,
			"federation relay proof chain exceeds maximum hop depth")
	}

	senderID := sf.RelayPeer
	if senderID == "" {
		if len(sf.RawJSON) > 0 {
			pre, derr := contract.DecodeFederationFrame(sf.RawJSON)
			if derr != nil {
				return contract.FederationFrame{}, "", nil, "", derr
			}
			senderID = pre.OriginAuthority
		} else {
			senderID = sf.Frame.OriginAuthority
		}
	}
	senderReg, err := lookupPeer(senderID)
	if err != nil {
		return contract.FederationFrame{}, "", nil, senderID, err
	}
	if !now.Before(senderReg.AuthExpiresAt.UTC()) {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerAuthExpired,
			fmt.Sprintf("peer %q authorization expired at %s", senderReg.ID, contract.FormatUTC(senderReg.AuthExpiresAt)))
	}

	frame, dig, raw, err := VerifySignedFrame(sf, senderReg.PublicKey)
	if err != nil {
		return contract.FederationFrame{}, "", nil, senderID, err
	}
	if sf.Frame.OriginAuthority != "" && sf.Frame.OriginAuthority != frame.OriginAuthority {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"federation envelope origin_authority does not match signed canonical payload")
	}

	if sf.RelayPeer == "" {
		// Direct root hop MUST be signed by OriginAuthority itself.
		if frame.OriginAuthority != senderID {
			return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
				"direct frame signer does not match origin_authority")
		}
		if sf.OriginProof != nil {
			return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindInvalid, contract.ReasonProofInvalid,
				"direct frame must not carry origin_proof without relay_peer")
		}
		return frame, dig, raw, senderID, nil
	}

	// Relayed hop: forbid self-relay loops and origin-as-relay confusion.
	if sf.RelayPeer == frame.DestinationPeer || sf.RelayPeer == frame.OriginAuthority {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("invalid relay peer %q for origin %q -> destination %q", sf.RelayPeer, frame.OriginAuthority, frame.DestinationPeer))
	}

	// Relayed hop: MUST carry valid parent proof chain back to OriginAuthority.
	if sf.OriginProof == nil {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing,
			fmt.Sprintf("relayed frame from %q missing origin_proof chain", sf.RelayPeer))
	}
	parentFrame, _, _, _, err := verifyRelayChainDepth(*sf.OriginProof, lookupPeer, now, depth+1)
	if err != nil {
		return contract.FederationFrame{}, "", nil, senderID, err
	}
	if parentFrame.DestinationPeer != sf.RelayPeer {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			fmt.Sprintf("relay peer %q does not match parent destination %q", sf.RelayPeer, parentFrame.DestinationPeer))
	}
	if frame.HopBudget >= parentFrame.HopBudget {
		return contract.FederationFrame{}, "", nil, senderID, contract.NewError(contract.ErrKindDenied, contract.ReasonHopBudgetExceeded,
			fmt.Sprintf("relayed hop_budget %d did not strictly decrement from parent %d", frame.HopBudget, parentFrame.HopBudget))
	}
	if err := verifyRelayInvariants(parentFrame, frame); err != nil {
		return contract.FederationFrame{}, "", nil, senderID, err
	}
	return frame, dig, raw, senderID, nil
}

func verifyRelayInvariants(parent, child contract.FederationFrame) error {
	if child.OriginAuthority != parent.OriginAuthority ||
		child.FrameKind != parent.FrameKind ||
		child.Namespace != parent.Namespace ||
		child.Source != parent.Source ||
		child.Audience != parent.Audience ||
		child.PolicyDigest != parent.PolicyDigest ||
		child.ExpiresAt != parent.ExpiresAt ||
		child.Epoch != parent.Epoch ||
		child.Key != parent.Key ||
		child.ParentKey != parent.ParentKey {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
			"intermediary altered immutable origin, policy, expiry, epoch, or key fields during forwarding")
	}
	pRefsDig, err := contract.CanonicalDigest(parent.ArtifactRefs)
	if err != nil {
		return err
	}
	cRefsDig, err := contract.CanonicalDigest(child.ArtifactRefs)
	if err != nil {
		return err
	}
	if pRefsDig != cRefsDig {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
			"intermediary modified artifact_refs during forwarding")
	}
	pPayDig, err := contract.CanonicalDigest(parent.Payload)
	if err != nil {
		return err
	}
	cPayDig, err := contract.CanonicalDigest(child.Payload)
	if err != nil {
		return err
	}
	if pPayDig != cPayDig {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
			"intermediary modified payload during forwarding")
	}
	return nil
}

// VerifySignedFrame strictly re-decodes and verifies a SignedFrame against the
// registered sender's Ed25519 public key and disclosure rules.
func VerifySignedFrame(sf SignedFrame, pub ed25519.PublicKey) (contract.FederationFrame, contract.Digest, []byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return contract.FederationFrame{}, "", nil, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
			"missing or invalid peer Ed25519 public key")
	}
	var raw []byte
	var f contract.FederationFrame
	var err error
	if len(sf.RawJSON) > 0 {
		f, err = contract.DecodeFederationFrame(sf.RawJSON)
		if err != nil {
			return contract.FederationFrame{}, "", nil, err
		}
		raw, err = contract.CanonicalizeValue(f)
		if err != nil {
			return contract.FederationFrame{}, "", nil, err
		}
	} else {
		raw, _, err = CanonicalFrameBytes(sf.Frame)
		if err != nil {
			return contract.FederationFrame{}, "", nil, err
		}
		f, err = contract.DecodeFederationFrame(raw)
		if err != nil {
			return contract.FederationFrame{}, "", nil, err
		}
	}
	dig, err := contract.CanonicalJSONDigest(raw)
	if err != nil {
		return contract.FederationFrame{}, "", nil, err
	}
	if sf.FrameDigest != "" && sf.FrameDigest != dig {
		return contract.FederationFrame{}, "", nil, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"federation frame digest mismatch")
	}
	sig, err := hex.DecodeString(sf.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return contract.FederationFrame{}, "", nil, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"federation frame signature malformed")
	}
	msg := make([]byte, 0, len(SigningDomainFrame)+len(raw))
	msg = append(msg, SigningDomainFrame...)
	msg = append(msg, raw...)
	if !ed25519.Verify(pub, msg, sig) {
		return contract.FederationFrame{}, "", nil, contract.NewError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"federation frame Ed25519 signature verification failed")
	}
	if err := ValidateFrameDisclosure(f); err != nil {
		return contract.FederationFrame{}, "", nil, err
	}
	return f, dig, raw, nil
}

// ValidateFrameDisclosure rejects frames attempting to smuggle credentials,
// raw Vestigium graph files, host filesystem paths, or cross-audience artifact
// references across peer boundaries (docs/operations.md §Federation preview, C16).
func ValidateFrameDisclosure(f contract.FederationFrame) error {
	for name, ref := range f.ArtifactRefs {
		if ref.Audience != f.Audience {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
				fmt.Sprintf("artifact_ref %q audience %q does not match frame audience %q", name, ref.Audience, f.Audience))
		}
		if containsForbiddenValue(ref.Ref) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("artifact_ref %q contains disallowed path or credential pattern", name))
		}
	}
	if f.Payload != nil {
		if err := inspectPayloadMap(f.Payload, 0); err != nil {
			return err
		}
	}
	return nil
}

func inspectPayloadMap(m map[string]any, depth int) error {
	if depth > contract.MaxNestingDepth {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNestingTooDeep, "federation payload nesting too deep")
	}
	for k, v := range m {
		lowerKey := strings.ToLower(strings.TrimSpace(k))
		if _, banned := forbiddenPayloadKeys[lowerKey]; banned {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("federation payload key %q is forbidden (credentials and raw graphs must never be forwarded)", k))
		}
		if err := inspectPayloadValue(k, v, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func inspectPayloadValue(key string, v any, depth int) error {
	if depth > contract.MaxNestingDepth {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNestingTooDeep, "federation payload nesting too deep")
	}
	switch x := v.(type) {
	case string:
		if containsForbiddenValue(x) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("federation payload field %q contains disallowed credential, raw graph, or host path", key))
		}
	case map[string]any:
		return inspectPayloadMap(x, depth)
	case []any:
		for _, elem := range x {
			if err := inspectPayloadValue(key, elem, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func containsForbiddenValue(s string) bool {
	lower := strings.ToLower(s)
	for _, sub := range forbiddenValueSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

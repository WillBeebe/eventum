package treewatch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Typed sentinel errors returned by validation and Reduce.
var (
	ErrURLRejected  = errors.New("treewatch: url not permitted")
	ErrInvalidID    = errors.New("treewatch: invalid opaque identifier")
	ErrInvalidState = errors.New("treewatch: invalid bridge state")
)

// Default thresholds and backoff constants matching treewatch.fari.
const (
	DefaultStallThresholdSec   int64 = 180
	DefaultAdvisoryCooldownSec int64 = 300

	BridgeBackoffSec1       int64 = 30
	BridgeBackoffSec2       int64 = 120
	BridgeBackoffSec3       int64 = 300
	BridgeMaxFailedAttempts int   = 3
)

// EffectKind identifies a strictly typed supervisor effect emitted by Reduce.
type EffectKind string

const (
	EffectChildStallAdvisory EffectKind = "child_stall_advisory"
	EffectBridgeReconnect    EffectKind = "bridge_reconnect"
	EffectBridgeEscalate     EffectKind = "bridge_escalate"
)

// ObligationClass is the bounded enum classifying a stalled child obligation.
type ObligationClass string

const (
	ObligationClassAttention       ObligationClass = "attention"
	ObligationClassDeadLetter      ObligationClass = "dead_letter"
	ObligationClassOpenObligations ObligationClass = "open_obligations"
)

// ReasonCode is the bounded enum explaining why an effect was emitted.
// Zero free-text strings are permitted in emitted effects.
type ReasonCode string

const (
	ReasonUnresolvedAttentionStall ReasonCode = "unresolved_attention_stall"
	ReasonDeadLetterStall          ReasonCode = "dead_letter_stall"
	ReasonCoordinatorZeroProgress  ReasonCode = "coordinator_zero_progress"
	ReasonBridgeUnavailable        ReasonCode = "bridge_unavailable"
	ReasonBridgeZeroOnlinePeers    ReasonCode = "bridge_zero_online_peers"
	ReasonBridgeReconnectExhausted ReasonCode = "bridge_reconnect_exhausted"
)

// BridgeState is the bounded enum for bridge health reported to BridgeWatch.
type BridgeState string

const (
	BridgeStateHealthy     BridgeState = "healthy"
	BridgeStateDegraded    BridgeState = "degraded"
	BridgeStateUnavailable BridgeState = "unavailable"
)

// IsValid reports whether s is a recognized BridgeState.
func (s BridgeState) IsValid() bool {
	switch s {
	case BridgeStateHealthy, BridgeStateDegraded, BridgeStateUnavailable:
		return true
	default:
		return false
	}
}

// ReconnectOutcome reports the terminal result of a previously emitted
// bridge_reconnect effect.
type ReconnectOutcome string

const (
	ReconnectNone      ReconnectOutcome = ""
	ReconnectSucceeded ReconnectOutcome = "succeeded"
	ReconnectFailed    ReconnectOutcome = "failed"
)

// IsValid reports whether o is a recognized ReconnectOutcome.
func (o ReconnectOutcome) IsValid() bool {
	switch o {
	case ReconnectNone, ReconnectSucceeded, ReconnectFailed:
		return true
	default:
		return false
	}
}

// ChildStallAdvisory is the strictly typed payload emitted to a verified
// parent_swarm_id when a depth>=1 child stalls. Zero free-text, zero URLs.
type ChildStallAdvisory struct {
	ParentSwarmID   string          `json:"parent_swarm_id"`
	ChildSwarmID    string          `json:"child_swarm_id"`
	ObligationClass ObligationClass `json:"obligation_class"`
	ReasonCode      ReasonCode      `json:"reason_code"`
	StuckSeconds    int64           `json:"stuck_seconds"`
	BoardSeq        uint64          `json:"board_seq"`
}

// BridgeReconnectEffect instructs the host runtime to attempt a bridge
// reconnect for an opaque bridge_id. Accepts and emits zero URLs.
type BridgeReconnectEffect struct {
	BridgeID       string     `json:"bridge_id"`
	Epoch          uint64     `json:"epoch"`
	Attempt        int        `json:"attempt"`
	BackoffSeconds int64      `json:"backoff_seconds"`
	ReasonCode     ReasonCode `json:"reason_code"`
}

// BridgeEscalateEffect signals that a bridge exhausted all 3 reconnect
// attempts and requires escalation. Accepts and emits zero URLs.
type BridgeEscalateEffect struct {
	BridgeID       string     `json:"bridge_id"`
	Epoch          uint64     `json:"epoch"`
	FailedAttempts int        `json:"failed_attempts"`
	BackoffSeconds int64      `json:"backoff_seconds"`
	ReasonCode     ReasonCode `json:"reason_code"`
}

// Effect is a single deterministic output emitted by Reduce.
// Exactly one payload pointer is non-nil matching Kind.
type Effect struct {
	EffectKey          string                 `json:"effect_key"`
	Kind               EffectKind             `json:"kind"`
	ChildStallAdvisory *ChildStallAdvisory    `json:"child_stall_advisory,omitempty"`
	BridgeReconnect    *BridgeReconnectEffect `json:"bridge_reconnect,omitempty"`
	BridgeEscalate     *BridgeEscalateEffect  `json:"bridge_escalate,omitempty"`
}

// ContainsURL reports whether s contains a URL scheme, host/path syntax, or
// URI delimiter forbidden by treewatch's zero-URL invariant.
func ContainsURL(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "://") {
		return true
	}
	for _, prefix := range []string{"http:", "https:", "ws:", "wss:", "ftp:", "file:", "grpc:", "tcp:", "unix:"} {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, prefix) {
			return true
		}
	}
	return strings.ContainsAny(s, "/\\?#@")
}

// ValidateOpaqueID validates that id is a non-empty bounded opaque identifier
// containing zero URLs, zero whitespace, and only safe ASCII characters
// [A-Za-z0-9._:-] (without URL schemes or host:port-like slashes).
func ValidateOpaqueID(id string) error {
	if id == "" || len(id) > 128 {
		return fmt.Errorf("%w: length %d out of range [1,128]", ErrInvalidID, len(id))
	}
	if ContainsURL(id) {
		return fmt.Errorf("%w: %q", ErrURLRejected, id)
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		isPunct := b == '-' || b == '_' || b == '.'
		if !isAlpha && !isDigit && !isPunct {
			if b == ':' {
				// Reject host:port or scheme-like colons completely in opaque IDs.
				return fmt.Errorf("%w: %q", ErrURLRejected, id)
			}
			return fmt.Errorf("%w: disallowed byte 0x%02x", ErrInvalidID, b)
		}
	}
	return nil
}

// hashKey derives a deterministic, length-prefixed SHA-256 hex key with an
// explicit domain tag so distinct effect types can never collide.
func hashKey(domain string, parts ...string) string {
	h := sha256.New()
	writeLenPrefixed(h, domain)
	for _, p := range parts {
		writeLenPrefixed(h, p)
	}
	return "tw_" + hex.EncodeToString(h.Sum(nil))
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	_, _ = fmt.Fprintf(h, "%d:%s|", len(s), s)
}

// ChildStallAdvisoryEffectKey derives the deterministic EffectKey for a
// child_stall_advisory effect.
func ChildStallAdvisoryEffectKey(
	parentSwarmID string,
	childSwarmID string,
	obligationClass ObligationClass,
	reasonCode ReasonCode,
	boardSeq uint64,
	advisorySeq uint64,
) string {
	return hashKey(
		string(EffectChildStallAdvisory),
		parentSwarmID,
		childSwarmID,
		string(obligationClass),
		string(reasonCode),
		fmt.Sprintf("%d", boardSeq),
		fmt.Sprintf("%d", advisorySeq),
	)
}

// BridgeReconnectEffectKey derives the deterministic EffectKey for a
// bridge_reconnect effect.
func BridgeReconnectEffectKey(bridgeID string, epoch uint64, attempt int) string {
	return hashKey(
		string(EffectBridgeReconnect),
		bridgeID,
		fmt.Sprintf("%d", epoch),
		fmt.Sprintf("%d", attempt),
	)
}

// BridgeEscalateEffectKey derives the deterministic EffectKey for a
// bridge_escalate effect.
func BridgeEscalateEffectKey(bridgeID string, epoch uint64, failedAttempts int) string {
	return hashKey(
		string(EffectBridgeEscalate),
		bridgeID,
		fmt.Sprintf("%d", epoch),
		fmt.Sprintf("%d", failedAttempts),
	)
}

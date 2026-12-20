package contract

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Core v1 runtime bounds from docs/runtime.md.
const (
	MaxEnvelopeBytes     = 64 * 1024            // 64 KiB hard limit on event envelopes
	MaxDocumentBytes     = 4 * 1024 * 1024      // 4 MiB safety bound for registry/scenarios/trace docs
	MaxNestingDepth      = 16                   // Maximum JSON nesting depth
	MaxIDLen             = 128                  // Maximum ASCII bytes for IDs and handles
	MaxTopicLen          = 128                  // Maximum ASCII bytes for dot-delimited topics
	MaxSafeInt           = (int64(1) << 53) - 1 //  9007199254740991 (exact JSON interoperable max)
	MinSafeInt           = -MaxSafeInt          // -9007199254740991 (exact JSON interoperable min)
	DefaultActiveLimit   = 4
	DefaultDailyStarts   = 100
	DefaultRootStarts    = 256
	DefaultMaxDepth      = 16
	DefaultMaxSteps      = 32
	MaxCatchUpLimit      = 100
	DefaultSweepInterval = 300 // seconds
)

// ReservedTopicPrefixes are emitted only by their registered Eventum authority.
var ReservedTopicPrefixes = []string{
	"eventum.",
	"vestigium.",
	"workflow.",
	"effect.",
	"timer.",
}

// Canonical internal event topics emitted by Eventum authorities.
const (
	TopicEffectAccepted           = "effect.accepted"
	TopicEffectCompleted          = "effect.completed"
	TopicEffectRejected           = "effect.rejected"
	TopicEffectFailed             = "effect.failed"
	TopicEffectUnknown            = "effect.unknown"
	TopicWorkflowSucceeded        = "workflow.succeeded"
	TopicWorkflowFailed           = "workflow.failed"
	TopicWorkflowBlocked          = "workflow.blocked"
	TopicWorkflowCancelled        = "workflow.cancelled"
	TopicWorkflowTimedOut         = "workflow.timed_out"
	TopicWorkflowUncertain        = "workflow.uncertain"
	TopicAdmissionDeferred        = "admission.deferred"
	TopicTimerFired               = "timer.fired"
	TopicVestigiumClaimRevised    = "vestigium.claim.revised"
	TopicVestigiumClaimExpired    = "vestigium.claim.expired"
	TopicVestigiumClaimStale      = "vestigium.claim.stale"
	TopicVestigiumClaimRevoked    = "vestigium.claim.revoked"
	TopicVestigiumClaimRefreshed  = "vestigium.claim.refreshed"
	TopicVestigiumRevalidationReq = "vestigium.revalidation.required"
)

// Clock supplies explicit UTC timestamps to all runtime components.
// Reducers MUST NOT call wall clocks directly; they receive time as explicit input.
type Clock interface {
	Now() time.Time
}

// SystemClock implements Clock using the OS clock normalized to UTC.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

// Key is a lowercase 64-character hex SHA-256 stable identifier derived via
// RFC 8785 canonical JSON array hashing.
type Key string

// Digest is a lowercase 64-character hex SHA-256 content or state digest.
type Digest string

// Handle is an opaque adapter-assigned execution handle (for example "lint:1"
// or "dag-20261220-045814-49cd2db1").
type Handle string

// Version is an optimistic concurrency version for workflow instances or
// immutable definitions.
type Version uint64

// ValidateKey ensures k is a canonical 64-character lowercase hex SHA-256 key.
func ValidateKey(k Key) error {
	return validateLowerHexSHA256(string(k), "key")
}

// ValidateDigest ensures d is a canonical 64-character lowercase hex SHA-256 digest.
func ValidateDigest(d Digest) error {
	return validateLowerHexSHA256(string(d), "digest")
}

func validateLowerHexSHA256(raw, label string) error {
	if len(raw) != 64 {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("%s must be 64 lowercase hex chars, got %d", label, len(raw)))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("%s contains non-lowercase-hex char %q", label, c))
		}
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidID, label+" hex decode failed", err)
	}
	return nil
}

// ValidateID enforces docs/runtime.md identifier bounds: 1..128 ASCII letters,
// digits, period, underscore, or hyphen.
func ValidateID(id string) error {
	if len(id) == 0 || len(id) > MaxIDLen {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("id length %d outside [1, %d]", len(id), MaxIDLen))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isPunct := c == '.' || c == '_' || c == '-'
		if !isAlphaNum && !isPunct {
			return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("id %q contains invalid character %q", id, c))
		}
	}
	return nil
}

// ValidateHandle validates an opaque external execution handle. It permits
// ASCII letters, digits, '.', '_', '-', and ':' (for deterministic fixture
// handles like "lint:1"), rejects empty/oversize handles, path traversal "..",
// and control characters.
func ValidateHandle(h Handle) error {
	s := string(h)
	if len(s) == 0 || len(s) > MaxIDLen {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("handle length %d outside [1, %d]", len(s), MaxIDLen))
	}
	if strings.Contains(s, "..") {
		return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("handle %q contains disallowed '..'", s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isPunct := c == '.' || c == '_' || c == '-' || c == ':'
		if i == 0 && !isAlphaNum {
			return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("handle %q must start with ASCII letter or digit", s))
		}
		if !isAlphaNum && !isPunct {
			return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("handle %q contains invalid character %q", s, c))
		}
	}
	return nil
}

// ValidateTopic enforces docs/runtime.md topic rules: 1..128 ASCII bytes of
// dot-separated lowercase identifier segments ([a-z][a-z0-9_-]*).
func ValidateTopic(topic string) error {
	if len(topic) == 0 || len(topic) > MaxTopicLen {
		return NewError(ErrKindInvalid, ReasonInvalidTopic, fmt.Sprintf("topic length %d outside [1, %d]", len(topic), MaxTopicLen))
	}
	segments := strings.Split(topic, ".")
	for _, seg := range segments {
		if len(seg) == 0 {
			return NewError(ErrKindInvalid, ReasonInvalidTopic, fmt.Sprintf("topic %q contains empty segment", topic))
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if i == 0 {
				if c < 'a' || c > 'z' {
					return NewError(ErrKindInvalid, ReasonInvalidTopic, fmt.Sprintf("topic %q segment %q must start with lowercase ASCII letter", topic, seg))
				}
				continue
			}
			isLowerNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
			if !isLowerNum {
				return NewError(ErrKindInvalid, ReasonInvalidTopic, fmt.Sprintf("topic %q contains invalid char %q", topic, c))
			}
		}
	}
	return nil
}

// IsReservedTopic reports whether topic falls under an authority-only internal
// prefix (eventum., vestigium., workflow., effect., timer.) or exact reserved
// system topic (admission.deferred).
func IsReservedTopic(topic string) bool {
	if topic == TopicAdmissionDeferred {
		return true
	}
	for _, prefix := range ReservedTopicPrefixes {
		if strings.HasPrefix(topic, prefix) {
			return true
		}
	}
	return false
}

// FormatUTC formats t in canonical UTC RFC 3339 with up to nanosecond precision.
func FormatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// ParseUTC parses a strict UTC RFC 3339 timestamp with up to 9 fractional
// digits and an explicit trailing 'Z'. Non-UTC offsets are rejected.
func ParseUTC(raw string) (time.Time, error) {
	if len(raw) < 20 || raw[10] != 'T' || raw[len(raw)-1] != 'Z' {
		return time.Time{}, NewError(ErrKindInvalid, ReasonInvalidTimestamp, fmt.Sprintf("timestamp %q must be UTC RFC 3339 with 'T' and trailing 'Z'", raw))
	}
	if dot := strings.IndexByte(raw, '.'); dot >= 0 {
		frac := raw[dot+1 : len(raw)-1]
		if len(frac) == 0 || len(frac) > 9 {
			return time.Time{}, NewError(ErrKindInvalid, ReasonInvalidTimestamp, fmt.Sprintf("timestamp %q fractional seconds must have 1..9 digits", raw))
		}
		for i := 0; i < len(frac); i++ {
			if frac[i] < '0' || frac[i] > '9' {
				return time.Time{}, NewError(ErrKindInvalid, ReasonInvalidTimestamp, fmt.Sprintf("timestamp %q contains non-digit fractional second", raw))
			}
		}
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, WrapError(ErrKindInvalid, ReasonInvalidTimestamp, fmt.Sprintf("invalid UTC RFC 3339 timestamp %q", raw), err)
	}
	return t.UTC(), nil
}

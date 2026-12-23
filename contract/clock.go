package contract

import (
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract/internal/faripolicy"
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

func validatePolicyString(raw string, maxLen int, defaultReason ReasonCode, errLabel string, fn func(string) (faripolicy.ValidationOutcome, error)) error {
	if !utf8.ValidString(raw) || len(raw) > maxLen {
		return NewError(ErrKindInvalid, defaultReason, errLabel+" length outside bounds")
	}
	res, err := fn(raw)
	if err != nil {
		return WrapError(ErrKindInvalid, defaultReason, "invalid "+errLabel, err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
	}
	return nil
}

func validateLowerHexSHA256(raw, label string) error {
	return validatePolicyString(raw, 256, ReasonInvalidID, label, func(s string) (faripolicy.ValidationOutcome, error) {
		return faripolicy.TryValidateLowerHexSha256(s, label)
	})
}

// ValidateID enforces docs/runtime.md identifier bounds: 1..128 ASCII letters,
// digits, period, underscore, or hyphen.
func ValidateID(id string) error {
	return validatePolicyString(id, 256, ReasonInvalidID, "id", faripolicy.TryValidateId)
}

// ValidateHandle validates an opaque external execution handle. It permits
// ASCII letters, digits, '.', '_', '-', and ':' (for deterministic fixture
// handles like "lint:1"), rejects empty/oversize handles, path traversal "..",
// and control characters.
func ValidateHandle(h Handle) error {
	return validatePolicyString(string(h), 256, ReasonInvalidID, "handle", faripolicy.TryValidateHandle)
}

// ValidateTopic enforces docs/runtime.md topic rules: 1..128 ASCII bytes of
// dot-separated lowercase identifier segments ([a-z][a-z0-9_-]*).
func ValidateTopic(topic string) error {
	return validatePolicyString(topic, 256, ReasonInvalidTopic, "topic", faripolicy.TryValidateTopic)
}

// IsReservedTopic reports whether topic falls under an authority-only internal
// prefix (eventum., vestigium., workflow., effect., timer.) or exact reserved
// system topic (admission.deferred).
func IsReservedTopic(topic string) bool {
	if len(topic) > 256 {
		topic = topic[:64]
	}
	if !utf8.ValidString(topic) {
		return false
	}
	res, err := faripolicy.TryIsReservedTopic(topic)
	return err == nil && res
}

// FormatUTC formats t in canonical UTC RFC 3339 with up to nanosecond precision.
func FormatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// ParseUTC parses a strict UTC RFC 3339 timestamp with up to 9 fractional
// digits and an explicit trailing 'Z'. Non-UTC offsets are rejected.
func ParseUTC(raw string) (time.Time, error) {
	if !utf8.ValidString(raw) || len(raw) > 128 {
		return time.Time{}, NewError(ErrKindInvalid, ReasonInvalidTimestamp, "timestamp must be valid UTF-8 UTC RFC 3339 <= 128 bytes")
	}
	res, err := faripolicy.TryParseUtcTimestamp(raw)
	if err != nil {
		return time.Time{}, WrapError(ErrKindInvalid, ReasonInvalidTimestamp, "invalid UTC RFC 3339 timestamp", err)
	}
	if !res.Ok {
		return time.Time{}, NewError(ErrKindInvalid, ReasonInvalidTimestamp, res.Message)
	}
	return time.Unix(res.UnixSecs, res.Nsec).UTC(), nil
}

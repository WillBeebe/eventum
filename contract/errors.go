package contract

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract/internal/faripolicy"
)

// ErrorKind classifies Eventum failures into the canonical v1 taxonomy.
// Every timeout after a possible external send MUST be classified as
// ErrKindUnknown, never automatically ErrKindTransient.
type ErrorKind string

const (
	ErrKindInvalid     ErrorKind = "invalid"
	ErrKindDenied      ErrorKind = "denied"
	ErrKindNotStarted  ErrorKind = "not_started"
	ErrKindTransient   ErrorKind = "transient"
	ErrKindUnknown     ErrorKind = "unknown"
	ErrKindConflict    ErrorKind = "conflict"
	ErrKindUnsupported ErrorKind = "unsupported"
	ErrKindPermanent   ErrorKind = "permanent"
)

// Valid reports whether k is one of the eight canonical ErrorKind values.
func (k ErrorKind) Valid() bool {
	s := string(k)
	if !utf8.ValidString(s) || len(s) > 64 {
		return false
	}
	ok, err := faripolicy.TryIsValidErrorKind(s)
	return err == nil && ok
}

// ReasonCode is a stable, bounded machine-readable code for diagnostics,
// dead letters, audit logs, and telemetry (never embeds dynamic IDs or payloads).
type ReasonCode string

const (
	ReasonNone ReasonCode = ""

	// Codec, validation, and registry reasons.
	ReasonInvalidJSON       ReasonCode = "invalid_json"
	ReasonDuplicateKey      ReasonCode = "duplicate_key"
	ReasonUnknownField      ReasonCode = "unknown_field"
	ReasonInvalidUTF8       ReasonCode = "invalid_utf8"
	ReasonTrailingData      ReasonCode = "trailing_data"
	ReasonFloatNotAllowed   ReasonCode = "float_not_allowed"
	ReasonIntOutOfRange     ReasonCode = "int_out_of_range"
	ReasonEnvelopeTooLarge  ReasonCode = "envelope_too_large"
	ReasonNestingTooDeep    ReasonCode = "nesting_too_deep"
	ReasonUnsupportedSchema ReasonCode = "unsupported_schema"
	ReasonInvalidID         ReasonCode = "invalid_id"
	ReasonInvalidTopic      ReasonCode = "invalid_topic"
	ReasonInvalidTimestamp  ReasonCode = "invalid_timestamp"
	ReasonInvalidDuration   ReasonCode = "invalid_duration"
	ReasonInvalidCron       ReasonCode = "invalid_cron"
	ReasonInvalidRegistry   ReasonCode = "invalid_registry"
	ReasonInvalidScenario   ReasonCode = "invalid_scenario"
	ReasonCycleDetected     ReasonCode = "cycle_detected"
	ReasonSelfWait          ReasonCode = "self_wait"
	ReasonMissingReference  ReasonCode = "missing_reference"
	ReasonAliasChanged      ReasonCode = "alias_changed"
	ReasonUnresolvedAlias   ReasonCode = "unresolved_alias"

	// Authorization, policy, and safety reasons.
	ReasonUnauthorized       ReasonCode = "unauthorized"
	ReasonNamespaceDenied    ReasonCode = "namespace_denied"
	ReasonSourceDenied       ReasonCode = "source_denied"
	ReasonTopicDenied        ReasonCode = "topic_denied"
	ReasonReservedTopic      ReasonCode = "reserved_topic"
	ReasonTargetDenied       ReasonCode = "target_denied"
	ReasonGraphDenied        ReasonCode = "graph_denied"
	ReasonPolicyWidening     ReasonCode = "policy_widening"
	ReasonAudienceMismatch   ReasonCode = "audience_mismatch"
	ReasonDepthExceeded      ReasonCode = "depth_exceeded"
	ReasonRootBudgetExceeded ReasonCode = "root_budget_exceeded"

	// Journal, storage, and concurrency reasons.
	ReasonDuplicateEvent     ReasonCode = "duplicate_event"
	ReasonEventConflict      ReasonCode = "event_conflict"
	ReasonVersionConflict    ReasonCode = "version_conflict"
	ReasonStaleEpoch         ReasonCode = "stale_epoch"
	ReasonSchemaIncompatible ReasonCode = "schema_incompatible"
	ReasonDiskFull           ReasonCode = "disk_full"
	ReasonOverloaded         ReasonCode = "overloaded"
	ReasonCorruptState       ReasonCode = "corrupt_state"
	ReasonLockHeld           ReasonCode = "lock_held"
	ReasonNotFound           ReasonCode = "not_found"

	// Admission, execution, dispatch, and receipt reasons.
	ReasonCapacityExhausted     ReasonCode = "capacity_exhausted"
	ReasonDailyQuotaExhausted   ReasonCode = "daily_quota_exhausted"
	ReasonDispatchUnknown       ReasonCode = "dispatch_unknown"
	ReasonReceiptMismatch       ReasonCode = "receipt_mismatch"
	ReasonProofMissing          ReasonCode = "proof_missing"
	ReasonProofInvalid          ReasonCode = "proof_invalid"
	ReasonProofExpired          ReasonCode = "proof_expired"
	ReasonVerifyLevelLow        ReasonCode = "verify_level_insufficient"
	ReasonPreconditionRequired  ReasonCode = "precondition_required"
	ReasonRetriesExhausted      ReasonCode = "retries_exhausted"
	ReasonDeadlineExceeded      ReasonCode = "deadline_exceeded"
	ReasonCancelled             ReasonCode = "cancelled"
	ReasonLateAfterTerminal     ReasonCode = "late_after_terminal"
	ReasonPaused                ReasonCode = "paused"
	ReasonClockRegression       ReasonCode = "clock_regression"
	ReasonNotStarted            ReasonCode = "not_started"
	ReasonRejected              ReasonCode = "rejected"
	ReasonFailed                ReasonCode = "failed"
	ReasonOperatorResolution    ReasonCode = "operator_resolution"
	ReasonRedriveNotPermitted   ReasonCode = "redrive_not_permitted"
	ReasonInvalidTransition     ReasonCode = "invalid_transition"
	ReasonExternalHandleMissing ReasonCode = "external_handle_missing"

	// Vestigium, maintenance, guards, and two-store apply reasons.
	ReasonCapabilityMissing  ReasonCode = "capability_missing"
	ReasonWaitingDependency  ReasonCode = "waiting_dependency"
	ReasonManualMaintenance  ReasonCode = "manual"
	ReasonClaimStale         ReasonCode = "claim_stale"
	ReasonClaimExpired       ReasonCode = "claim_expired"
	ReasonClaimRevoked       ReasonCode = "claim_revoked"
	ReasonGraphMissing       ReasonCode = "graph_missing"
	ReasonGraphCorrupt       ReasonCode = "graph_corrupt"
	ReasonGraphRollback      ReasonCode = "graph_rollback"
	ReasonGraphSymlink       ReasonCode = "graph_symlink"
	ReasonSuperseded         ReasonCode = "superseded"
	ReasonPostimageObserved  ReasonCode = "postimage_observed"
	ReasonApplyUnknown       ReasonCode = "apply_unknown"
	ReasonApplyQuarantined   ReasonCode = "apply_quarantined"
	ReasonApplyTooLateCancel ReasonCode = "apply_too_late_cancel"
	ReasonApplyObsolete      ReasonCode = "apply_obsolete"

	// Replay and federation preview reasons.
	ReasonReplayDigestMismatch  ReasonCode = "replay_digest_mismatch"
	ReasonMissingReducerVersion ReasonCode = "missing_reducer_version"
	ReasonPeerUnauthorized      ReasonCode = "peer_unauthorized"
	ReasonHopBudgetExceeded     ReasonCode = "hop_budget_exceeded"
	ReasonPeerAuthExpired       ReasonCode = "peer_auth_expired"
)

// Error is the structured Eventum error carrying a canonical ErrorKind and
// stable ReasonCode.
type Error struct {
	Kind   ErrorKind  `json:"kind"`
	Reason ReasonCode `json:"reason"`
	Msg    string     `json:"message"`
	Err    error      `json:"-"`
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err != nil {
		if e.Msg != "" {
			return fmt.Sprintf("%s (%s): %s: %v", e.Kind, e.Reason, e.Msg, e.Err)
		}
		return fmt.Sprintf("%s (%s): %v", e.Kind, e.Reason, e.Err)
	}
	if e.Msg != "" {
		return fmt.Sprintf("%s (%s): %s", e.Kind, e.Reason, e.Msg)
	}
	return fmt.Sprintf("%s (%s)", e.Kind, e.Reason)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// NewError creates a structured Eventum Error.
func NewError(kind ErrorKind, reason ReasonCode, msg string) *Error {
	return &Error{Kind: kind, Reason: reason, Msg: msg}
}

// WrapError wraps an underlying error with a canonical ErrorKind and ReasonCode.
func WrapError(kind ErrorKind, reason ReasonCode, msg string, err error) *Error {
	return &Error{Kind: kind, Reason: reason, Msg: msg, Err: err}
}

// ErrorKindOf extracts the canonical ErrorKind from err, or ErrKindUnknown if
// err is non-nil and not an Eventum *Error.
func ErrorKindOf(err error) ErrorKind {
	if err == nil {
		return ""
	}
	var ce *Error
	if errors.As(err, &ce) && ce.Kind.Valid() {
		return ce.Kind
	}
	return ErrKindUnknown
}

// ReasonOf extracts the stable ReasonCode from err, or ReasonNone if absent.
func ReasonOf(err error) ReasonCode {
	if err == nil {
		return ReasonNone
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ReasonNone
}

// IsKind reports whether err has canonical ErrorKind kind.
func IsKind(err error, kind ErrorKind) bool {
	return err != nil && ErrorKindOf(err) == kind
}

// IsReason reports whether err carries the given ReasonCode.
func IsReason(err error, reason ReasonCode) bool {
	return err != nil && ReasonOf(err) == reason
}

package nectere

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/eventum/contract"
)

const (
	// DefaultWatchPortVersion identifies the Nectere WatchPort protocol version.
	DefaultWatchPortVersion = "2.1.0"

	// DefaultMaxWatchResponseBytes caps HTTP responses read by HTTPWatchPort (4 MiB).
	DefaultMaxWatchResponseBytes = 4 << 20

	maxWatchIDBytes    = 256
	maxWatchCodeBytes  = 128
	maxWatchTokenBytes = 4096
)

// WatchPort is the typed, authenticated WatchPort v2.1 client boundary between
// Eventum and a local Nectere supervisor daemon.
type WatchPort interface {
	ListSwarms(ctx context.Context) (WatchSwarmsSnapshot, error)
	ListObligations(ctx context.Context, swarmID string) (WatchObligationsSnapshot, error)
	ProbeObligation(ctx context.Context, swarmID string, req WatchProbeRequest) (WatchProbeResult, error)
	EscalateSwarm(ctx context.Context, swarmID string, req WatchEscalateRequest) (WatchEscalateResult, error)
	ReconnectBridge(ctx context.Context, req WatchReconnectRequest) (WatchReconnectResult, error)
}

// WatchSwarmSummary describes one active or tracked swarm in GET /api/watch/swarms.
type WatchSwarmSummary struct {
	SwarmID       string   `json:"swarm_id"`
	Status        string   `json:"status"`
	Paused        bool     `json:"paused"`
	Depth         int      `json:"depth"`
	RootSwarmID   string   `json:"root_swarm_id,omitempty"`
	ParentSwarmID string   `json:"parent_swarm_id,omitempty"`
	ChildSwarmIDs []string `json:"child_swarm_ids,omitempty"`
	Lineage       []string `json:"lineage,omitempty"`
}

// Validate enforces bounded redacted identifiers on WatchSwarmSummary.
func (s WatchSwarmSummary) Validate() error {
	if err := ValidateWatchSwarmID(s.SwarmID); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("status", s.Status); err != nil {
		return err
	}
	if s.Depth < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "swarm depth must be >= 0")
	}
	if s.RootSwarmID != "" {
		if err := validateWatchSwarmIDField("root_swarm_id", s.RootSwarmID); err != nil {
			return err
		}
	}
	if s.ParentSwarmID != "" {
		if err := validateWatchSwarmIDField("parent_swarm_id", s.ParentSwarmID); err != nil {
			return err
		}
	}
	for _, cid := range s.ChildSwarmIDs {
		if err := validateWatchSwarmIDField("child_swarm_id", cid); err != nil {
			return err
		}
	}
	for _, lid := range s.Lineage {
		if err := validateWatchSwarmIDField("lineage_swarm_id", lid); err != nil {
			return err
		}
	}
	return nil
}

// WatchLineageEdge records one verified parent-child delegation edge.
type WatchLineageEdge struct {
	RootSwarmID         string `json:"root_swarm_id,omitempty"`
	ParentSwarmID       string `json:"parent_swarm_id"`
	ChildSwarmID        string `json:"child_swarm_id"`
	Depth               int    `json:"depth"`
	DelegationGrantHash string `json:"delegation_grant_hash"`
}

// Validate enforces bounded redacted fields on WatchLineageEdge.
func (e WatchLineageEdge) Validate() error {
	if e.RootSwarmID != "" {
		if err := validateWatchSwarmIDField("root_swarm_id", e.RootSwarmID); err != nil {
			return err
		}
	}
	if err := validateWatchSwarmIDField("parent_swarm_id", e.ParentSwarmID); err != nil {
		return err
	}
	if err := validateWatchSwarmIDField("child_swarm_id", e.ChildSwarmID); err != nil {
		return err
	}
	if e.Depth < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "lineage edge depth must be >= 0")
	}
	if strings.TrimSpace(e.DelegationGrantHash) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "delegation_grant_hash is required")
	}
	return validateWatchRedactedToken("delegation_grant_hash", e.DelegationGrantHash, maxWatchIDBytes)
}

// WatchSwarmsSnapshot is the redacted response payload of GET /api/watch/swarms.
type WatchSwarmsSnapshot struct {
	Swarms       []WatchSwarmSummary `json:"swarms"`
	LineageEdges []WatchLineageEdge  `json:"lineage_edges,omitempty"`
}

// Validate enforces structural bounds and zero sensitive/prose leakage.
func (s WatchSwarmsSnapshot) Validate() error {
	for _, sw := range s.Swarms {
		if err := sw.Validate(); err != nil {
			return err
		}
	}
	for _, edge := range s.LineageEdges {
		if err := edge.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// WatchBridgeStatus summarizes the Comlink bridge status inside GET /api/watch/swarms/{id}/obligations.
type WatchBridgeStatus struct {
	Configured bool   `json:"configured"`
	State      string `json:"state"`
	Attempt    int    `json:"attempt,omitempty"`
	HasError   bool   `json:"has_error,omitempty"`
}

// Validate enforces bounded redacted fields on WatchBridgeStatus.
func (b WatchBridgeStatus) Validate() error {
	if b.Attempt < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "bridge attempt must be >= 0")
	}
	if b.Configured && strings.TrimSpace(b.State) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "bridge state is required when configured")
	}
	if b.State != "" {
		if err := validateWatchCode("bridge.state", b.State); err != nil {
			return err
		}
	}
	return nil
}

// WatchObligation describes one redacted obligation entry in WatchObligationsSnapshot.
type WatchObligation struct {
	ObligationID         string         `json:"obligation_id"`
	Class                string         `json:"class"`
	Generation           uint64         `json:"generation"`
	Epoch                uint64         `json:"epoch"`
	State                string         `json:"state"`
	Transport            string         `json:"transport,omitempty"`
	ReasonCode           string         `json:"reason_code,omitempty"`
	Pinned               bool           `json:"pinned,omitempty"`
	ConfirmedLoss        bool           `json:"confirmed_loss,omitempty"`
	SafetyHold           bool           `json:"safety_hold,omitempty"`
	Orphaned             bool           `json:"orphaned,omitempty"`
	ProbeEligible        bool           `json:"probe_eligible,omitempty"`
	TagMismatch          bool           `json:"tag_mismatch,omitempty"`
	AccordCapable        *bool          `json:"accord_capable,omitempty"`
	EligibleWorkers      int            `json:"eligible_workers"`
	RejectedReasonCounts map[string]int `json:"rejected_reason_counts,omitempty"`
	LeaseActive          bool           `json:"lease_active,omitempty"`
	MemberWorking        bool           `json:"member_working,omitempty"`
	LeasedAtUnix         int64          `json:"leased_at_unix,omitempty"`
	HeldReady            bool           `json:"held_ready,omitempty"`
}

// Validate enforces 64-lower-hex obligation_id, bounded counts, and zero raw prose/secrets.
func (o WatchObligation) Validate() error {
	if err := ValidateWatchObligationID(o.ObligationID); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("class", o.Class); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("state", o.State); err != nil {
		return err
	}
	if o.Transport != "" {
		if err := validateWatchCode("transport", o.Transport); err != nil {
			return err
		}
	}
	if o.ReasonCode != "" {
		if err := validateWatchCode("reason_code", o.ReasonCode); err != nil {
			return err
		}
	}
	if o.EligibleWorkers < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "eligible_workers must be >= 0")
	}
	if o.LeasedAtUnix < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "leased_at_unix must be >= 0")
	}
	for reason, count := range o.RejectedReasonCounts {
		if err := validateWatchRequiredCode("rejected_reason_counts.key", reason); err != nil {
			return err
		}
		if count < 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("rejected_reason_counts[%q] must be >= 0", reason))
		}
	}
	return nil
}

// WatchObligationsSnapshot is the redacted response payload of GET /api/watch/swarms/{id}/obligations.
type WatchObligationsSnapshot struct {
	SwarmID        string            `json:"swarm_id"`
	Status         string            `json:"status"`
	Paused         bool              `json:"paused"`
	Bridge         WatchBridgeStatus `json:"bridge"`
	Obligations    []WatchObligation `json:"obligations"`
	HeldReadyCount int               `json:"held_ready_count,omitempty"`
}

// Validate enforces structural bounds, 64-lower-hex IDs, and redaction on WatchObligationsSnapshot.
func (s WatchObligationsSnapshot) Validate() error {
	if err := ValidateWatchSwarmID(s.SwarmID); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("status", s.Status); err != nil {
		return err
	}
	if s.HeldReadyCount < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "held_ready_count must be >= 0")
	}
	if err := s.Bridge.Validate(); err != nil {
		return err
	}
	for _, ob := range s.Obligations {
		if err := ob.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// WatchProbeRequest is the strict request JSON for POST /api/watch/swarms/{id}/probe.
type WatchProbeRequest struct {
	EffectKey    string  `json:"effect_key"`
	ObligationID string  `json:"obligation_id"`
	Generation   *uint64 `json:"generation,omitempty"`
	Epoch        *uint64 `json:"epoch,omitempty"`
}

// Validate checks required effect_key and 64-lower-hex obligation_id.
func (r WatchProbeRequest) Validate() error {
	if strings.TrimSpace(r.EffectKey) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "effect_key is required")
	}
	if err := validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes); err != nil {
		return err
	}
	return ValidateWatchObligationID(r.ObligationID)
}

// WatchProbeResult is the redacted response payload of POST /api/watch/swarms/{id}/probe.
type WatchProbeResult struct {
	EffectKey    string `json:"effect_key,omitempty"`
	SwarmID      string `json:"swarm_id"`
	ObligationID string `json:"obligation_id"`
	Generation   uint64 `json:"generation"`
	Epoch        uint64 `json:"epoch"`
	Action       string `json:"action"`
	OrphanLease  bool   `json:"orphan_lease,omitempty"`
	QuotaResetAt string `json:"quota_reset_at,omitempty"`
}

// QuotaResetTime parses QuotaResetAt as RFC3339/RFC3339Nano when present.
func (r WatchProbeResult) QuotaResetTime() (time.Time, bool) {
	if strings.TrimSpace(r.QuotaResetAt) == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, r.QuotaResetAt)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Validate enforces redaction, 64-lower-hex obligation_id, and timestamp validity.
func (r WatchProbeResult) Validate() error {
	if r.EffectKey != "" {
		if err := validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes); err != nil {
			return err
		}
	}
	if err := ValidateWatchSwarmID(r.SwarmID); err != nil {
		return err
	}
	if err := ValidateWatchObligationID(r.ObligationID); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("action", r.Action); err != nil {
		return err
	}
	if r.QuotaResetAt != "" {
		if err := validateWatchRedactedToken("quota_reset_at", r.QuotaResetAt, maxWatchCodeBytes); err != nil {
			return err
		}
		if _, err := time.Parse(time.RFC3339Nano, r.QuotaResetAt); err != nil {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp,
				"quota_reset_at must be a valid RFC3339 timestamp", err)
		}
	}
	return nil
}

// WatchEscalateRequest is the strict request JSON for POST /api/watch/swarms/{id}/escalate.
type WatchEscalateRequest struct {
	EffectKey     string  `json:"effect_key"`
	ReasonCode    string  `json:"reason_code"`
	ParentSwarmID string  `json:"parent_swarm_id,omitempty"`
	ObligationID  string  `json:"obligation_id,omitempty"`
	Watcher       string  `json:"watcher,omitempty"`
	Generation    *uint64 `json:"generation,omitempty"`
	Epoch         *uint64 `json:"epoch,omitempty"`
	Attempt       *uint64 `json:"attempt,omitempty"`
}

// IsValidWatchWatcher reports whether watcher is in the canonical WatchPort watcher allowlist.
func IsValidWatchWatcher(watcher string) bool {
	switch watcher {
	case "reviewwatch", "dispatchwatch", "accordwatch", "treewatch", "bridgewatch", "supervisor":
		return true
	default:
		return false
	}
}

// Validate checks required effect_key, redacted reason_code, optional parent_swarm_id,
// and optional escalation metadata (obligation_id, watcher).
func (r WatchEscalateRequest) Validate() error {
	if strings.TrimSpace(r.EffectKey) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "effect_key is required")
	}
	if err := validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes); err != nil {
		return err
	}
	if err := validateWatchRequiredCode("reason_code", r.ReasonCode); err != nil {
		return err
	}
	if r.ParentSwarmID != "" {
		if err := validateWatchSwarmIDField("parent_swarm_id", r.ParentSwarmID); err != nil {
			return err
		}
	}
	if r.ObligationID != "" {
		if err := ValidateWatchObligationID(r.ObligationID); err != nil {
			return err
		}
	}
	if r.Watcher != "" && !IsValidWatchWatcher(r.Watcher) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unsupported watcher %q", r.Watcher))
	}
	return nil
}

// WatchEscalateResult is the redacted response payload of POST /api/watch/swarms/{id}/escalate.
type WatchEscalateResult struct {
	EffectKey           string `json:"effect_key,omitempty"`
	SwarmID             string `json:"swarm_id"`
	ParentSwarmID       string `json:"parent_swarm_id,omitempty"`
	ReasonCode          string `json:"reason_code"`
	AttentionID         string `json:"attention_id"`
	CoordinatorWoken    bool   `json:"coordinator_woken"`
	ParentNotified      bool   `json:"parent_notified,omitempty"`
	VerifiedParentDepth int    `json:"verified_parent_depth,omitempty"`
}

// Validate enforces bounded redacted fields on WatchEscalateResult.
func (r WatchEscalateResult) Validate() error {
	if r.EffectKey != "" {
		if err := validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes); err != nil {
			return err
		}
	}
	if err := ValidateWatchSwarmID(r.SwarmID); err != nil {
		return err
	}
	if r.ParentSwarmID != "" {
		if err := validateWatchSwarmIDField("parent_swarm_id", r.ParentSwarmID); err != nil {
			return err
		}
	}
	if err := validateWatchRequiredCode("reason_code", r.ReasonCode); err != nil {
		return err
	}
	if strings.TrimSpace(r.AttentionID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "attention_id is required")
	}
	if err := validateWatchRedactedToken("attention_id", r.AttentionID, maxWatchIDBytes); err != nil {
		return err
	}
	if r.VerifiedParentDepth < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "verified_parent_depth must be >= 0")
	}
	return nil
}

// WatchReconnectRequest is the strict request JSON for POST /api/watch/bridge/reconnect.
type WatchReconnectRequest struct {
	EffectKey string `json:"effect_key"`
}

// Validate checks required effect_key on WatchReconnectRequest.
func (r WatchReconnectRequest) Validate() error {
	if strings.TrimSpace(r.EffectKey) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "effect_key is required")
	}
	return validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes)
}

// WatchReconnectResult is the redacted response payload of POST /api/watch/bridge/reconnect.
// It accepts the Nectere v2.1 bridge reconnect fields while remaining strictly decoded
// under DisallowUnknownFields.
type WatchReconnectResult struct {
	EffectKey  string `json:"effect_key,omitempty"`
	Triggered  bool   `json:"triggered,omitempty"`
	Status     string `json:"status,omitempty"`
	State      string `json:"state,omitempty"`
	Configured *bool  `json:"configured,omitempty"`
	Attempt    int    `json:"attempt,omitempty"`
	HasError   bool   `json:"has_error,omitempty"`
}

// Validate enforces bounded redacted fields on WatchReconnectResult.
func (r WatchReconnectResult) Validate() error {
	if r.EffectKey != "" {
		if err := validateWatchRedactedToken("effect_key", r.EffectKey, maxWatchIDBytes); err != nil {
			return err
		}
	}
	if r.Status != "" {
		if err := validateWatchCode("status", r.Status); err != nil {
			return err
		}
	}
	if r.State != "" {
		if err := validateWatchCode("state", r.State); err != nil {
			return err
		}
	}
	if r.Attempt < 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "attempt must be >= 0")
	}
	return nil
}

// WatchPortError represents a typed HTTP/protocol error returned by a WatchPort
// endpoint (including 403 Forbidden, 404 Not Found, 409 Conflict, and 429 Too Many Requests).
// It wraps a canonical *contract.Error so contract.ErrorKindOf, contract.IsKind,
// and contract.IsReason work transparently.
type WatchPortError struct {
	StatusCode int
	Code       string
	Message    string
	RetryAfter time.Duration
	Err        *contract.Error
}

// NewWatchPortError constructs a typed WatchPortError wrapping a canonical *contract.Error.
func NewWatchPortError(statusCode int, code string, kind contract.ErrorKind, reason contract.ReasonCode, msg string, retryAfter time.Duration) *WatchPortError {
	if msg == "" {
		msg = fmt.Sprintf("watch port HTTP status %d", statusCode)
	}
	ce := contract.NewError(kind, reason, msg)
	return &WatchPortError{
		StatusCode: statusCode,
		Code:       code,
		Message:    msg,
		RetryAfter: retryAfter,
		Err:        ce,
	}
}

func (e *WatchPortError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err != nil {
		if e.Code != "" {
			return fmt.Sprintf("watch port HTTP %d (%s): %s", e.StatusCode, e.Code, e.Err.Error())
		}
		return fmt.Sprintf("watch port HTTP %d: %s", e.StatusCode, e.Err.Error())
	}
	return fmt.Sprintf("watch port HTTP %d: %s", e.StatusCode, e.Message)
}

func (e *WatchPortError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsWatchForbidden reports whether err is a WatchPort 403 Forbidden error.
func IsWatchForbidden(err error) bool {
	var we *WatchPortError
	return errors.As(err, &we) && we.StatusCode == http.StatusForbidden
}

// IsWatchNotFound reports whether err is a WatchPort 404 Not Found error.
func IsWatchNotFound(err error) bool {
	var we *WatchPortError
	return errors.As(err, &we) && we.StatusCode == http.StatusNotFound
}

// IsWatchConflict reports whether err is a WatchPort 409 Conflict error.
func IsWatchConflict(err error) bool {
	var we *WatchPortError
	return errors.As(err, &we) && we.StatusCode == http.StatusConflict
}

// IsWatchRateLimited reports whether err is a WatchPort 429 Too Many Requests error.
func IsWatchRateLimited(err error) bool {
	var we *WatchPortError
	return errors.As(err, &we) && we.StatusCode == http.StatusTooManyRequests
}

// IsValidWatchObligationID reports whether id is exactly 64 lowercase hexadecimal characters.
func IsValidWatchObligationID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateWatchObligationID validates that id is exactly 64 lowercase hex characters.
func ValidateWatchObligationID(id string) error {
	if !IsValidWatchObligationID(id) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"obligation_id must be exactly 64 lowercase hex characters")
	}
	return nil
}

// ValidateWatchSwarmID validates a WatchPort swarm identifier path/payload token.
func ValidateWatchSwarmID(swarmID string) error {
	return validateWatchSwarmIDField("swarm_id", swarmID)
}

func validateWatchSwarmIDField(field, swarmID string) error {
	if strings.TrimSpace(swarmID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("%s is required", field))
	}
	if err := validateWatchRedactedToken(field, swarmID, maxWatchIDBytes); err != nil {
		return err
	}
	if strings.ContainsAny(swarmID, "/\\?#") {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("%s contains disallowed path or query separator", field))
	}
	return nil
}

var watchSecretMarkers = []string{
	"authorization:",
	"token=",
	"password=",
	"api_key=",
	"x-api-key",
	"private_key",
	"-----begin ",
	"cookie:",
}

func containsWatchSecretMarker(val string) (string, bool) {
	lower := strings.ToLower(val)
	for _, marker := range watchSecretMarkers {
		if strings.Contains(lower, marker) {
			return marker, true
		}
	}
	return "", false
}

var watchDisallowedURLSchemes = []string{
	"http:",
	"https:",
	"file:",
	"ftp:",
	"ftps:",
	"ws:",
	"wss:",
	"data:",
	"javascript:",
	"mailto:",
	"ssh:",
	"gopher:",
}

func containsWatchURL(val string) bool {
	if strings.Contains(val, "://") || strings.Contains(val, "//") || strings.ContainsAny(val, "\\?#") {
		return true
	}
	lower := strings.ToLower(val)
	for _, scheme := range watchDisallowedURLSchemes {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

// validateWatchRedactedToken reuses review_port's token + secret redaction checks
// and additionally rejects raw multi-word prose (whitespace), URLs/schemes, and secret markers.
func validateWatchRedactedToken(field, val string, maxBytes int) error {
	if val == "" {
		return nil
	}
	if err := validateReasonRef(field, val); err != nil {
		return err
	}
	if len(val) > maxBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			fmt.Sprintf("%s exceeds %d bytes", field, maxBytes))
	}
	if containsWatchURL(val) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening,
			fmt.Sprintf("%s must be a redacted token without URL schemes or separators", field))
	}
	if marker, bad := containsWatchSecretMarker(val); bad {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening,
			fmt.Sprintf("%s must be a redacted token without sensitive marker (%q)", field, marker))
	}
	for _, r := range val {
		if unicode.IsSpace(r) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening,
				fmt.Sprintf("%s must be a bounded machine-readable token without raw prose whitespace", field))
		}
	}
	return nil
}

func validateWatchCode(field, val string) error {
	return validateWatchRedactedToken(field, val, maxWatchCodeBytes)
}

func validateWatchRequiredCode(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("%s is required", field))
	}
	return validateWatchCode(field, val)
}

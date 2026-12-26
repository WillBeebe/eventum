package trigger

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

const (
	// DefaultNamespace is the default Eventum namespace for local experiment triggering.
	DefaultNamespace = "catena-experiments"
	// DefaultTargetID is the default registry target bound to the local host executor.
	DefaultTargetID = "experiment-host"
	// DefaultPipeline is the default registry pipeline alias for campaign wakeups.
	DefaultPipeline = "experiment-wake"
	// DefaultWorkflowID is the default single-step wakeup workflow triggered per campaign.
	DefaultWorkflowID = "experiment-wake"
	// DefaultStepID is the step ID within the default wakeup workflow.
	DefaultStepID = "wake"
	// DefaultWakeSource is the default non-reserved internal trigger event source.
	DefaultWakeSource = "eventum-trigger"
	// DefaultPrincipal is the default operator/runtime principal used on local opens.
	DefaultPrincipal = "eventum-trigger"
)

// Experiment fact topics validated under eventum.event/v1 and TopicWakeRequested.
const (
	TopicJobSettled           = "experiment.job_settled"
	TopicEvidenceImported     = "experiment.evidence_imported"
	TopicCapacityReturned     = "experiment.capacity_returned"
	TopicOperatorStateChanged = "experiment.operator_state_changed"
	TopicRetryDue             = "experiment.retry_due"
	TopicWakeRequested        = "experiment.wake_requested"
)

const (
	maxFactStringBytes = 512
	maxDataStringBytes = 1024
	maxDataSliceItems  = 32
)

var experimentFactTopics = []string{
	TopicJobSettled,
	TopicEvidenceImported,
	TopicCapacityReturned,
	TopicOperatorStateChanged,
	TopicRetryDue,
}

var defaultFactSources = []string{
	"nectere-feed",
	"ada-tatrix",
	"operator-cli",
	"eventum-local",
	DefaultWakeSource,
}

var forbiddenRawTrialKeys = map[string]struct{}{
	"artifact_bytes": {},
	"completion":     {},
	"completions":    {},
	"messages":       {},
	"metrics_blob":   {},
	"prompt":         {},
	"prompts":        {},
	"raw_output":     {},
	"raw_payload":    {},
	"raw_trial":      {},
	"raw_trials":     {},
	"response":       {},
	"responses":      {},
	"stderr":         {},
	"stdout":         {},
	"transcript":     {},
	"trial_data":     {},
	"trial_payload":  {},
	"trial_rows":     {},
	"trials":         {},
}

var nonNegativeIntFields = []string{
	"runtime_epoch",
	"source_seq",
	"terminal_gen",
	"imported_count",
	"available_slots",
	"attempt",
}

var optionalScalarStringFields = []string{
	"node_id",
	"source_kind",
	"action",
	"reason",
}

// ExperimentFactTopics returns the five schema-validated experiment trigger fact topics.
func ExperimentFactTopics() []string {
	out := make([]string, len(experimentFactTopics))
	copy(out, experimentFactTopics)
	return out
}

// DefaultFactSources returns the default allowlisted non-reserved experiment fact sources.
func DefaultFactSources() []string {
	out := make([]string, len(defaultFactSources))
	copy(out, defaultFactSources)
	return out
}

// IsExperimentFactTopic reports whether topic is one of the five experiment trigger topics.
func IsExperimentFactTopic(topic string) bool {
	for _, t := range experimentFactTopics {
		if topic == t {
			return true
		}
	}
	return false
}

// ExperimentFact represents the structured domain payload shared by all five
// experiment trigger facts (never carrying raw trial payloads or floats).
type ExperimentFact struct {
	Topic          string          `json:"topic"`
	Namespace      string          `json:"namespace"`
	Source         string          `json:"source"`
	ID             string          `json:"id"`
	Subject        string          `json:"subject,omitempty"`
	OccurredAt     time.Time       `json:"occurred_at"`
	CampaignID     string          `json:"campaign_id"`
	GraphRevision  int64           `json:"graph_revision"`
	RecordRef      string          `json:"record_ref"`
	PayloadDigest  contract.Digest `json:"payload_digest"`
	NodeID         string          `json:"node_id,omitempty"`
	SourceKind     string          `json:"source_kind,omitempty"`
	SourceSeq      *int64          `json:"source_seq,omitempty"`
	RuntimeEpoch   *int64          `json:"runtime_epoch,omitempty"`
	TerminalGen    *int64          `json:"terminal_gen,omitempty"`
	ImportedCount  *int64          `json:"imported_count,omitempty"`
	AvailableSlots *int64          `json:"available_slots,omitempty"`
	Action         string          `json:"action,omitempty"`
	Paused         *bool           `json:"paused,omitempty"`
	Attempt        *int64          `json:"attempt,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	Extra          map[string]any  `json:"extra,omitempty"`
}

// Event converts f into a strict schema-validated contract.Event (eventum.event/v1).
// If f.Namespace is empty, DefaultNamespace is populated automatically.
func (f ExperimentFact) Event() (contract.Event, error) {
	ns := f.Namespace
	if ns == "" {
		ns = DefaultNamespace
	}
	subj := f.Subject
	if subj == "" {
		subj = f.CampaignID
	}
	data := map[string]any{
		"campaign_id":    f.CampaignID,
		"graph_revision": f.GraphRevision,
		"record_ref":     f.RecordRef,
		"payload_digest": string(f.PayloadDigest),
	}
	if f.NodeID != "" {
		data["node_id"] = f.NodeID
	}
	if f.SourceKind != "" {
		data["source_kind"] = f.SourceKind
	}
	if f.SourceSeq != nil {
		data["source_seq"] = *f.SourceSeq
	}
	if f.RuntimeEpoch != nil {
		data["runtime_epoch"] = *f.RuntimeEpoch
	}
	if f.TerminalGen != nil {
		data["terminal_gen"] = *f.TerminalGen
	}
	if f.ImportedCount != nil {
		data["imported_count"] = *f.ImportedCount
	}
	if f.AvailableSlots != nil {
		data["available_slots"] = *f.AvailableSlots
	}
	if f.Action != "" {
		data["action"] = f.Action
	}
	if f.Paused != nil {
		data["paused"] = *f.Paused
	}
	if f.Attempt != nil {
		data["attempt"] = *f.Attempt
	}
	if f.Reason != "" {
		data["reason"] = f.Reason
	}
	for k, v := range f.Extra {
		if _, exists := data[k]; exists {
			return contract.Event{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
				fmt.Sprintf("extra key %q conflicts with standard experiment fact field", k))
		}
		data[k] = v
	}

	ev := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   ns,
		Source:      f.Source,
		ID:          f.ID,
		Type:        f.Topic,
		Subject:     subj,
		OccurredAt:  contract.FormatUTC(f.OccurredAt),
		Correlation: f.CampaignID,
		Data:        data,
	}
	if err := ValidateExperimentFact(ev); err != nil {
		return contract.Event{}, err
	}
	return ev, nil
}

// ValidateExperimentFact validates ev against both contract.ValidateEvent
// (strict eventum.event/v1 rules) and experiment trigger fact invariants.
func ValidateExperimentFact(ev contract.Event) error {
	_, err := ExtractExperimentFact(ev)
	return err
}

// DecodeExperimentFact strictly decodes raw JSON (rejecting floats, unknown
// fields, duplicate keys, and trailing tokens) and validates the experiment fact.
func DecodeExperimentFact(raw []byte) (contract.Event, ExperimentFact, error) {
	ev, err := contract.DecodeEvent(raw)
	if err != nil {
		return contract.Event{}, ExperimentFact{}, err
	}
	fact, err := ExtractExperimentFact(ev)
	if err != nil {
		return contract.Event{}, ExperimentFact{}, err
	}
	return ev, fact, nil
}

// ExtractExperimentFact validates ev and projects it into an ExperimentFact.
func ExtractExperimentFact(ev contract.Event) (ExperimentFact, error) {
	if err := contract.ValidateEvent(ev); err != nil {
		return ExperimentFact{}, err
	}
	if !IsExperimentFactTopic(ev.Type) {
		return ExperimentFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTopic,
			fmt.Sprintf("topic %q is not an experiment trigger fact", ev.Type))
	}
	if len(ev.Data) == 0 {
		return ExperimentFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			"experiment fact data object is required")
	}
	if err := checkFactDataHygiene(ev.Data); err != nil {
		return ExperimentFact{}, err
	}

	campaignID, err := requireBoundedString(ev.Data, "campaign_id", maxFactStringBytes)
	if err != nil {
		return ExperimentFact{}, err
	}
	if err := contract.ValidateID(campaignID); err != nil {
		return ExperimentFact{}, err
	}
	if ev.Correlation == "" || ev.Correlation != campaignID {
		return ExperimentFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("correlation %q must equal data.campaign_id %q", ev.Correlation, campaignID))
	}

	graphRev, err := requireNonNegativeInt(ev.Data, "graph_revision")
	if err != nil {
		return ExperimentFact{}, err
	}
	recordRef, err := requireBoundedString(ev.Data, "record_ref", maxFactStringBytes)
	if err != nil {
		return ExperimentFact{}, err
	}
	digestStr, err := requireBoundedString(ev.Data, "payload_digest", 64)
	if err != nil {
		return ExperimentFact{}, err
	}
	payloadDigest := contract.Digest(digestStr)
	if err := contract.ValidateDigest(payloadDigest); err != nil {
		return ExperimentFact{}, err
	}

	for _, k := range nonNegativeIntFields {
		if raw, exists := ev.Data[k]; exists {
			if _, ok, ierr := parseSafeInt(raw); ierr != nil || !ok {
				return ExperimentFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("data.%s must be a non-negative safe integer", k))
			}
		}
	}
	for _, k := range optionalScalarStringFields {
		if _, exists := ev.Data[k]; exists {
			if _, serr := requireBoundedString(ev.Data, k, maxFactStringBytes); serr != nil {
				return ExperimentFact{}, serr
			}
		}
	}
	if rawPaused, exists := ev.Data["paused"]; exists {
		if _, ok := rawPaused.(bool); !ok {
			return ExperimentFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON,
				"data.paused must be a boolean")
		}
	}

	occAt, err := contract.ParseUTC(ev.OccurredAt)
	if err != nil {
		return ExperimentFact{}, err
	}

	fact := ExperimentFact{
		Topic:          ev.Type,
		Namespace:      ev.Namespace,
		Source:         ev.Source,
		ID:             ev.ID,
		Subject:        ev.Subject,
		OccurredAt:     occAt,
		CampaignID:     campaignID,
		GraphRevision:  graphRev,
		RecordRef:      recordRef,
		PayloadDigest:  payloadDigest,
		NodeID:         optionalString(ev.Data, "node_id"),
		SourceKind:     optionalString(ev.Data, "source_kind"),
		SourceSeq:      optionalInt64Ptr(ev.Data, "source_seq"),
		RuntimeEpoch:   optionalInt64Ptr(ev.Data, "runtime_epoch"),
		TerminalGen:    optionalInt64Ptr(ev.Data, "terminal_gen"),
		ImportedCount:  optionalInt64Ptr(ev.Data, "imported_count"),
		AvailableSlots: optionalInt64Ptr(ev.Data, "available_slots"),
		Action:         optionalString(ev.Data, "action"),
		Paused:         optionalBoolPtr(ev.Data, "paused"),
		Attempt:        optionalInt64Ptr(ev.Data, "attempt"),
		Reason:         optionalString(ev.Data, "reason"),
	}
	extra := collectExtraFields(ev.Data)
	if len(extra) > 0 {
		fact.Extra = extra
	}
	return fact, nil
}

// FormatAckReceipt formats a canonical receipt_ref string carrying the host's
// drained journal watermark so EffectAccepted settlement advances campaign acks.
func FormatAckReceipt(throughSeq uint64, tag string) string {
	base := "eventum-ack-v1:seq=" + strconv.FormatUint(throughSeq, 10)
	if tag = strings.TrimSpace(tag); tag != "" {
		return base + ":tag=" + tag
	}
	return base
}

// ParseAckReceipt extracts an encoded journal sequence watermark formatted by FormatAckReceipt.
func ParseAckReceipt(receiptRef string) (uint64, bool) {
	const prefix = "eventum-ack-v1:seq="
	if !strings.HasPrefix(receiptRef, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(receiptRef, prefix)
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" {
		return 0, false
	}
	seq, err := strconv.ParseUint(rest, 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

func checkFactDataHygiene(v any) error {
	switch tv := v.(type) {
	case map[string]any:
		for k, child := range tv {
			normKey := strings.ToLower(strings.TrimSpace(k))
			if _, forbidden := forbiddenRawTrialKeys[normKey]; forbidden {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonRejected,
					fmt.Sprintf("raw trial payload field %q is forbidden in experiment trigger facts", k))
			}
			if err := checkFactDataHygiene(child); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if len(tv) > maxDataSliceItems {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
				fmt.Sprintf("fact data slice length %d exceeds max %d", len(tv), maxDataSliceItems))
		}
		for _, item := range tv {
			if err := checkFactDataHygiene(item); err != nil {
				return err
			}
		}
		return nil
	case string:
		if !utf8.ValidString(tv) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "fact data contains invalid UTF-8")
		}
		if len(tv) > maxDataStringBytes {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
				fmt.Sprintf("fact data string length %d exceeds max %d", len(tv), maxDataStringBytes))
		}
		return nil
	case float32, float64:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonFloatNotAllowed, "floats are forbidden in experiment trigger facts")
	case json.Number:
		s := tv.String()
		if strings.ContainsAny(s, ".eE") {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonFloatNotAllowed, "floats are forbidden in experiment trigger facts")
		}
		iv, err := strconv.ParseInt(s, 10, 64)
		if err != nil || iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return nil
	case int:
		iv := int64(tv)
		if iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return nil
	case int64:
		if tv < contract.MinSafeInt || tv > contract.MaxSafeInt {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return nil
	case uint64:
		if tv > uint64(contract.MaxSafeInt) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return nil
	case bool, nil:
		return nil
	default:
		return nil
	}
}

func requireBoundedString(data map[string]any, key string, maxBytes int) (string, error) {
	raw, ok := data[key]
	if !ok {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("missing required experiment fact field data.%s", key))
	}
	s, ok := raw.(string)
	if !ok {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON,
			fmt.Sprintf("data.%s must be a string", key))
	}
	if !utf8.ValidString(s) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8,
			fmt.Sprintf("data.%s contains invalid UTF-8", key))
	}
	if s == "" {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("data.%s must be non-empty", key))
	}
	if len(s) > maxBytes {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			fmt.Sprintf("data.%s exceeds max length %d", key, maxBytes))
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("data.%s must not contain control characters", key))
		}
	}
	return s, nil
}

func requireNonNegativeInt(data map[string]any, key string) (int64, error) {
	raw, ok := data[key]
	if !ok {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("missing required experiment fact field data.%s", key))
	}
	iv, nonNeg, err := parseSafeInt(raw)
	if err != nil {
		return 0, err
	}
	if !nonNeg {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
			fmt.Sprintf("data.%s must be non-negative", key))
	}
	return iv, nil
}

func parseSafeInt(raw any) (int64, bool, error) {
	switch tv := raw.(type) {
	case int:
		iv := int64(tv)
		if iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
			return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return iv, iv >= 0, nil
	case int64:
		if tv < contract.MinSafeInt || tv > contract.MaxSafeInt {
			return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return tv, tv >= 0, nil
	case uint64:
		if tv > uint64(contract.MaxSafeInt) {
			return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return int64(tv), true, nil
	case json.Number:
		if strings.ContainsAny(tv.String(), ".eE") {
			return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonFloatNotAllowed, "floats are not allowed")
		}
		iv, err := strconv.ParseInt(tv.String(), 10, 64)
		if err != nil || iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
			return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "integer out of safe range")
		}
		return iv, iv >= 0, nil
	case float32, float64:
		return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonFloatNotAllowed, "floats are not allowed")
	default:
		return 0, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "expected integer value")
	}
}

func optionalString(data map[string]any, key string) string {
	s, _ := data[key].(string)
	return s
}

func optionalInt64Ptr(data map[string]any, key string) *int64 {
	raw, ok := data[key]
	if !ok {
		return nil
	}
	iv, _, err := parseSafeInt(raw)
	if err != nil {
		return nil
	}
	return &iv
}

func optionalBoolPtr(data map[string]any, key string) *bool {
	b, ok := data[key].(bool)
	if !ok {
		return nil
	}
	return &b
}

func collectExtraFields(data map[string]any) map[string]any {
	var extra map[string]any
	for k, v := range data {
		if isStandardFactField(k) {
			continue
		}
		if extra == nil {
			extra = make(map[string]any)
		}
		extra[k] = v
	}
	return extra
}

func isStandardFactField(k string) bool {
	switch k {
	case "campaign_id", "graph_revision", "record_ref", "payload_digest",
		"node_id", "source_kind", "source_seq", "runtime_epoch", "terminal_gen",
		"imported_count", "available_slots", "action", "paused", "attempt", "reason":
		return true
	default:
		return false
	}
}

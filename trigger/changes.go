package trigger

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// Stable topics and defaults for review and provenance change streams under a
// separately registered local wake workflow.
const (
	TopicReviewChanged         = "review.changed"
	TopicProvenanceChanged     = "provenance.changed"
	TopicChangeWakeRequested   = "change.wake_requested"
	TopicReviewWakeRequested   = "review.wake_requested"
	TopicProvenanceWakeRequest = "provenance.wake_requested"

	ConsumerReview     = "review"
	ConsumerProvenance = "provenance"

	ScopeEncodingV1 = "v1"

	DefaultChangeNamespace  = DefaultNamespace
	DefaultChangeTargetID   = "change-consumer-host"
	DefaultChangePipeline   = "change-wake"
	DefaultChangeWorkflowID = "change-wake"
	DefaultChangeStepID     = "wake"
	DefaultChangeWakeSource = "eventum-change-trigger"

	maxScopeFieldBytes = 128
	maxRefBytes        = 512
)

var changeFactTopics = []string{
	TopicReviewChanged,
	TopicProvenanceChanged,
}

var defaultChangeSources = []string{
	"nectere-review",
	"nectere-provenance",
	"nectere-feed",
	"vestigium-feed",
	"eventum-local",
}

var changeForbiddenDataKeys = map[string]struct{}{
	"api_key":           {},
	"ballot":            {},
	"credential":        {},
	"credentials":       {},
	"db_path":           {},
	"diff":              {},
	"file_path":         {},
	"filepath":          {},
	"filesystem_path":   {},
	"local_path":        {},
	"password":          {},
	"private_path":      {},
	"private_rationale": {},
	"raw_record":        {},
	"raw_records":       {},
	"sealed_ballot":     {},
	"secret":            {},
	"secrets":           {},
	"source_diff":       {},
	"token":             {},
}

var changeDisallowedURLSchemes = []string{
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

var changeSecretMarkers = []string{
	"bearer ",
	"prompt:",
	"sealed_ballot",
	"private_rationale",
	"secret=",
	"token=",
	"password=",
	"api_key=",
	"x-api-key",
	"private_key",
	"-----begin ",
	"cookie:",
}

var changeIntFields = []string{
	"generation",
	"revision",
	"source_seq",
}

var changeOptionalTokenFields = []string{
	"purpose",
	"swarm_id",
	"task_name",
	"stage_id",
	"slot_id",
	"graph_id",
	"claim_id",
	"reason_code",
}

// ChangeFactTopics returns the closed set of review/provenance change topics.
func ChangeFactTopics() []string {
	out := make([]string, len(changeFactTopics))
	copy(out, changeFactTopics)
	return out
}

// DefaultChangeSources returns the default allowlisted external sources for change facts.
func DefaultChangeSources() []string {
	out := make([]string, len(defaultChangeSources))
	copy(out, defaultChangeSources)
	return out
}

// IsChangeFactTopic reports whether topic is review.changed or provenance.changed.
func IsChangeFactTopic(topic string) bool {
	return topic == TopicReviewChanged || topic == TopicProvenanceChanged
}

func isChangeWakeTopic(topic string) bool {
	return topic == TopicChangeWakeRequested || topic == TopicReviewWakeRequested || topic == TopicProvenanceWakeRequest
}

// ConsumerScope uniquely identifies one consumer readiness stream across
// tenant, application, subject, workflow, and consumer.
type ConsumerScope struct {
	Tenant      string `json:"tenant"`
	Application string `json:"application"`
	Subject     string `json:"subject"`
	Workflow    string `json:"workflow"`
	Consumer    string `json:"consumer"`
}

// Validate checks that every component of s is bounded, non-empty, valid UTF-8,
// free of control/whitespace/traversal/secret tokens, and that Workflow is a valid ID.
func (s ConsumerScope) Validate() error {
	fields := []struct {
		name string
		val  string
	}{
		{"scope.tenant", s.Tenant},
		{"scope.application", s.Application},
		{"scope.subject", s.Subject},
		{"scope.workflow", s.Workflow},
		{"scope.consumer", s.Consumer},
	}
	for _, f := range fields {
		if err := validateScopeField(f.name, f.val); err != nil {
			return err
		}
	}
	if err := contract.ValidateID(s.Workflow); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "scope.workflow must be a valid Eventum identifier", err)
	}
	return nil
}

// Encode returns the unambiguous length-prefixed versioned encoding of s:
// "v1|<len>:<tenant>|<len>:<application>|<len>:<subject>|<len>:<workflow>|<len>:<consumer>".
func (s ConsumerScope) Encode() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	parts := []string{s.Tenant, s.Application, s.Subject, s.Workflow, s.Consumer}
	var b strings.Builder
	b.WriteString(ScopeEncodingV1)
	for _, p := range parts {
		b.WriteByte('|')
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String(), nil
}

// DecodeConsumerScope parses an unambiguous versioned scope encoding produced by Encode.
func DecodeConsumerScope(encoded string) (ConsumerScope, error) {
	if !strings.HasPrefix(encoded, ScopeEncodingV1+"|") {
		return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "unsupported or invalid scope encoding version")
	}
	rest := encoded[len(ScopeEncodingV1)+1:]
	vals := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "malformed length prefix in encoded scope")
		}
		n, err := strconv.Atoi(rest[:colon])
		if err != nil || n <= 0 || n > maxScopeFieldBytes {
			return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid field length in encoded scope")
		}
		rest = rest[colon+1:]
		if len(rest) < n {
			return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "truncated field in encoded scope")
		}
		vals = append(vals, rest[:n])
		rest = rest[n:]
		if i < 4 {
			if len(rest) == 0 || rest[0] != '|' {
				return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "missing delimiter in encoded scope")
			}
			rest = rest[1:]
		}
	}
	if rest != "" {
		return ConsumerScope{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "trailing data in encoded scope")
	}
	sc := ConsumerScope{
		Tenant:      vals[0],
		Application: vals[1],
		Subject:     vals[2],
		Workflow:    vals[3],
		Consumer:    vals[4],
	}
	if err := sc.Validate(); err != nil {
		return ConsumerScope{}, err
	}
	return sc, nil
}

// CorrelationKey returns a deterministic, versioned, collision-free correlation
// key ("sc1." + 64-hex SHA-256 of canonical scope) valid as an Eventum ID.
func (s ConsumerScope) CorrelationKey() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	k, err := contract.HashCanonical("scope.v1", s.Tenant, s.Application, s.Subject, s.Workflow, s.Consumer)
	if err != nil {
		return "", err
	}
	return "sc1." + string(k), nil
}

// SubjectID returns an Eventum-ID-safe event subject representing s.Subject.
func (s ConsumerScope) SubjectID() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if contract.ValidateID(s.Subject) == nil {
		return s.Subject, nil
	}
	k, err := contract.HashCanonical("scope.subject.v1", s.Subject)
	if err != nil {
		return "", err
	}
	return "subj1." + string(k[:24]), nil
}

// ChangeFact represents the typed domain payload for review.changed and
// provenance.changed events (carrying only identifiers, scope, references,
// timestamps, and digests — never raw transcripts, diffs, prompts, or secrets).
type ChangeFact struct {
	Topic         string          `json:"topic"`
	Namespace     string          `json:"namespace"`
	Source        string          `json:"source"`
	ID            string          `json:"id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	Scope         ConsumerScope   `json:"scope"`
	RecordRef     string          `json:"record_ref"`
	PayloadDigest contract.Digest `json:"payload_digest"`
	Purpose       string          `json:"purpose,omitempty"`
	Generation    *int64          `json:"generation,omitempty"`
	Revision      *int64          `json:"revision,omitempty"`
	SourceSeq     *int64          `json:"source_seq,omitempty"`
	SwarmID       string          `json:"swarm_id,omitempty"`
	TaskName      string          `json:"task_name,omitempty"`
	StageID       string          `json:"stage_id,omitempty"`
	SlotID        string          `json:"slot_id,omitempty"`
	GraphID       string          `json:"graph_id,omitempty"`
	ClaimID       string          `json:"claim_id,omitempty"`
	HeadDigest    contract.Digest `json:"head_digest,omitempty"`
	ReasonCode    string          `json:"reason_code,omitempty"`
	ReasonRef     string          `json:"reason_ref,omitempty"`
	Extra         map[string]any  `json:"extra,omitempty"`
}

// Event converts f into a strict schema-validated contract.Event (eventum.event/v1).
// If f.Namespace is empty, DefaultNamespace is populated automatically.
func (f ChangeFact) Event() (contract.Event, error) {
	ns := f.Namespace
	if ns == "" {
		ns = DefaultNamespace
	}
	corrKey, err := f.Scope.CorrelationKey()
	if err != nil {
		return contract.Event{}, err
	}
	subjID, err := f.Scope.SubjectID()
	if err != nil {
		return contract.Event{}, err
	}
	encScope, err := f.Scope.Encode()
	if err != nil {
		return contract.Event{}, err
	}

	data := map[string]any{
		"scope_version":  ScopeEncodingV1,
		"scope_encoded":  encScope,
		"tenant":         f.Scope.Tenant,
		"application":    f.Scope.Application,
		"subject":        f.Scope.Subject,
		"workflow":       f.Scope.Workflow,
		"consumer":       f.Scope.Consumer,
		"record_ref":     f.RecordRef,
		"payload_digest": string(f.PayloadDigest),
	}
	if f.Purpose != "" {
		data["purpose"] = f.Purpose
	}
	if f.Generation != nil {
		data["generation"] = *f.Generation
	}
	if f.Revision != nil {
		data["revision"] = *f.Revision
	}
	if f.SourceSeq != nil {
		data["source_seq"] = *f.SourceSeq
	}
	if f.SwarmID != "" {
		data["swarm_id"] = f.SwarmID
	}
	if f.TaskName != "" {
		data["task_name"] = f.TaskName
	}
	if f.StageID != "" {
		data["stage_id"] = f.StageID
	}
	if f.SlotID != "" {
		data["slot_id"] = f.SlotID
	}
	if f.GraphID != "" {
		data["graph_id"] = f.GraphID
	}
	if f.ClaimID != "" {
		data["claim_id"] = f.ClaimID
	}
	if f.HeadDigest != "" {
		data["head_digest"] = string(f.HeadDigest)
	}
	if f.ReasonCode != "" {
		data["reason_code"] = f.ReasonCode
	}
	if f.ReasonRef != "" {
		data["reason_ref"] = f.ReasonRef
	}
	for k, v := range f.Extra {
		if _, exists := data[k]; exists {
			return contract.Event{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
				fmt.Sprintf("extra key %q conflicts with standard change fact field", k))
		}
		data[k] = v
	}

	ev := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   ns,
		Source:      f.Source,
		ID:          f.ID,
		Type:        f.Topic,
		Subject:     subjID,
		OccurredAt:  contract.FormatUTC(f.OccurredAt),
		Correlation: corrKey,
		Data:        data,
	}
	if err := ValidateChangeFact(ev); err != nil {
		return contract.Event{}, err
	}
	return ev, nil
}

// ValidateChangeFact validates ev against contract.ValidateEvent and all
// review.changed / provenance.changed adapter invariants.
func ValidateChangeFact(ev contract.Event) error {
	_, err := ExtractChangeFact(ev)
	return err
}

// DecodeChangeFact strictly decodes raw JSON and validates it as a review or provenance change fact.
func DecodeChangeFact(raw []byte) (contract.Event, ChangeFact, error) {
	ev, err := contract.DecodeEvent(raw)
	if err != nil {
		return contract.Event{}, ChangeFact{}, err
	}
	fact, err := ExtractChangeFact(ev)
	if err != nil {
		return contract.Event{}, ChangeFact{}, err
	}
	return ev, fact, nil
}

// ExtractChangeFact validates ev as review.changed or provenance.changed and projects it to ChangeFact.
func ExtractChangeFact(ev contract.Event) (ChangeFact, error) {
	if err := contract.ValidateEvent(ev); err != nil {
		return ChangeFact{}, err
	}
	if !IsChangeFactTopic(ev.Type) {
		return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTopic,
			fmt.Sprintf("topic %q is not a review or provenance change fact", ev.Type))
	}
	if len(ev.Data) == 0 {
		return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			"change fact data object is required")
	}
	if err := checkChangeDataHygiene(ev.Data); err != nil {
		return ChangeFact{}, err
	}

	if ver, hasVer := ev.Data["scope_version"]; hasVer {
		vs, ok := ver.(string)
		if !ok || vs != ScopeEncodingV1 {
			return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnsupportedSchema,
				"data.scope_version must equal v1")
		}
	}

	tenant, err := requireBoundedString(ev.Data, "tenant", maxScopeFieldBytes)
	if err != nil {
		return ChangeFact{}, err
	}
	app, err := requireBoundedString(ev.Data, "application", maxScopeFieldBytes)
	if err != nil {
		return ChangeFact{}, err
	}
	subj, err := requireBoundedString(ev.Data, "subject", maxScopeFieldBytes)
	if err != nil {
		return ChangeFact{}, err
	}
	wf, err := requireBoundedString(ev.Data, "workflow", maxScopeFieldBytes)
	if err != nil {
		return ChangeFact{}, err
	}
	consumer, err := requireBoundedString(ev.Data, "consumer", maxScopeFieldBytes)
	if err != nil {
		return ChangeFact{}, err
	}

	scope := ConsumerScope{
		Tenant:      tenant,
		Application: app,
		Subject:     subj,
		Workflow:    wf,
		Consumer:    consumer,
	}
	if err := scope.Validate(); err != nil {
		return ChangeFact{}, err
	}
	wantEnc, err := scope.Encode()
	if err != nil {
		return ChangeFact{}, err
	}
	if rawEnc, hasEnc := ev.Data["scope_encoded"]; hasEnc {
		es, ok := rawEnc.(string)
		if !ok || es != wantEnc {
			return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				"data.scope_encoded mismatches scope fields")
		}
	}
	wantCorr, err := scope.CorrelationKey()
	if err != nil {
		return ChangeFact{}, err
	}
	if ev.Correlation == "" || ev.Correlation != wantCorr {
		return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("correlation %q must equal scope correlation key %q", ev.Correlation, wantCorr))
	}

	recordRef, err := requireBoundedString(ev.Data, "record_ref", maxRefBytes)
	if err != nil {
		return ChangeFact{}, err
	}
	if err := validateChangeReference("data.record_ref", recordRef); err != nil {
		return ChangeFact{}, err
	}

	digestStr, err := requireBoundedString(ev.Data, "payload_digest", 64)
	if err != nil {
		return ChangeFact{}, err
	}
	payloadDigest := contract.Digest(digestStr)
	if err := contract.ValidateDigest(payloadDigest); err != nil {
		return ChangeFact{}, err
	}

	var headDigest contract.Digest
	if _, exists := ev.Data["head_digest"]; exists {
		hdStr, err := requireBoundedString(ev.Data, "head_digest", 64)
		if err != nil {
			return ChangeFact{}, err
		}
		headDigest = contract.Digest(hdStr)
		if err := contract.ValidateDigest(headDigest); err != nil {
			return ChangeFact{}, err
		}
	}

	var reasonRef string
	if _, exists := ev.Data["reason_ref"]; exists {
		rr, err := requireBoundedString(ev.Data, "reason_ref", maxRefBytes)
		if err != nil {
			return ChangeFact{}, err
		}
		if err := validateChangeReference("data.reason_ref", rr); err != nil {
			return ChangeFact{}, err
		}
		reasonRef = rr
	}

	for _, k := range changeIntFields {
		if raw, exists := ev.Data[k]; exists {
			if _, ok, ierr := parseSafeInt(raw); ierr != nil || !ok {
				return ChangeFact{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("data.%s must be a non-negative safe integer", k))
			}
		}
	}
	for _, k := range changeOptionalTokenFields {
		if _, exists := ev.Data[k]; exists {
			tv, serr := requireBoundedString(ev.Data, k, maxScopeFieldBytes)
			if serr != nil {
				return ChangeFact{}, serr
			}
			if err := validateScopeField("data."+k, tv); err != nil {
				return ChangeFact{}, err
			}
		}
	}

	occAt, err := contract.ParseUTC(ev.OccurredAt)
	if err != nil {
		return ChangeFact{}, err
	}

	fact := ChangeFact{
		Topic:         ev.Type,
		Namespace:     ev.Namespace,
		Source:        ev.Source,
		ID:            ev.ID,
		OccurredAt:    occAt,
		Scope:         scope,
		RecordRef:     recordRef,
		PayloadDigest: payloadDigest,
		Purpose:       optionalString(ev.Data, "purpose"),
		Generation:    optionalInt64Ptr(ev.Data, "generation"),
		Revision:      optionalInt64Ptr(ev.Data, "revision"),
		SourceSeq:     optionalInt64Ptr(ev.Data, "source_seq"),
		SwarmID:       optionalString(ev.Data, "swarm_id"),
		TaskName:      optionalString(ev.Data, "task_name"),
		StageID:       optionalString(ev.Data, "stage_id"),
		SlotID:        optionalString(ev.Data, "slot_id"),
		GraphID:       optionalString(ev.Data, "graph_id"),
		ClaimID:       optionalString(ev.Data, "claim_id"),
		HeadDigest:    headDigest,
		ReasonCode:    optionalString(ev.Data, "reason_code"),
		ReasonRef:     reasonRef,
	}
	extra := collectChangeExtraFields(ev.Data)
	if len(extra) > 0 {
		fact.Extra = extra
	}
	return fact, nil
}

// FormatScopedAckReceipt formats a structured receipt_ref binding scopeKey,
// wake generation, and drained journal sequence.
func FormatScopedAckReceipt(scopeKey string, generation, throughSeq uint64, tag string) string {
	base := fmt.Sprintf("eventum-scoped-ack-v1:scope=%s:gen=%d:seq=%d", scopeKey, generation, throughSeq)
	if tag = strings.TrimSpace(tag); tag != "" {
		return base + ":tag=" + tag
	}
	return base
}

// ParseScopedAckReceipt parses a structured scoped ack receipt formatted by FormatScopedAckReceipt.
func ParseScopedAckReceipt(receiptRef string) (scopeKey string, generation uint64, throughSeq uint64, ok bool) {
	const prefix = "eventum-scoped-ack-v1:"
	if !strings.HasPrefix(receiptRef, prefix) {
		return "", 0, 0, false
	}
	rest := strings.TrimPrefix(receiptRef, prefix)
	parts := strings.Split(rest, ":")
	if len(parts) < 3 {
		return "", 0, 0, false
	}
	if !strings.HasPrefix(parts[0], "scope=") || !strings.HasPrefix(parts[1], "gen=") || !strings.HasPrefix(parts[2], "seq=") {
		return "", 0, 0, false
	}
	scopeKey = strings.TrimPrefix(parts[0], "scope=")
	if scopeKey == "" {
		return "", 0, 0, false
	}
	gen, err := strconv.ParseUint(strings.TrimPrefix(parts[1], "gen="), 10, 64)
	if err != nil || gen == 0 {
		return "", 0, 0, false
	}
	seq, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "seq="), 10, 64)
	if err != nil || seq == 0 {
		return "", 0, 0, false
	}
	return scopeKey, gen, seq, true
}

func validateScopeField(field, val string) error {
	if !utf8.ValidString(val) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, fmt.Sprintf("%s contains invalid UTF-8", field))
	}
	if val == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("%s is required", field))
	}
	if len(val) > maxScopeFieldBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("%s exceeds %d bytes", field, maxScopeFieldBytes))
	}
	if strings.Contains(val, "..") {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("%s must not contain traversal sequence", field))
	}
	for _, r := range val {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("%s must not contain control or whitespace characters", field))
		}
	}
	lower := strings.ToLower(val)
	for _, marker := range changeSecretMarkers {
		if strings.Contains(lower, marker) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening, fmt.Sprintf("%s contains disallowed sensitive marker %q", field, marker))
		}
	}
	return nil
}

func validateChangeReference(field, val string) error {
	if !utf8.ValidString(val) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, fmt.Sprintf("%s contains invalid UTF-8", field))
	}
	if val == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("%s is required", field))
	}
	if len(val) > maxRefBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("%s exceeds %d bytes", field, maxRefBytes))
	}
	for _, r := range val {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("%s must not contain control or whitespace characters", field))
		}
	}
	if strings.HasPrefix(val, "/") || strings.Contains(val, "..") || strings.Contains(val, "//") || strings.ContainsAny(val, `\?#`) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening, fmt.Sprintf("%s must be an opaque reference without filesystem paths or URL separators", field))
	}
	if len(val) >= 2 && ((val[0] >= 'a' && val[0] <= 'z') || (val[0] >= 'A' && val[0] <= 'Z')) && val[1] == ':' && (len(val) == 2 || val[2] == '\\' || val[2] == '/') {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening, fmt.Sprintf("%s must not contain filesystem drive path", field))
	}
	lower := strings.ToLower(val)
	for _, scheme := range changeDisallowedURLSchemes {
		if strings.HasPrefix(lower, scheme) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening, fmt.Sprintf("%s must not use URL scheme %q", field, scheme))
		}
	}
	for _, marker := range changeSecretMarkers {
		if strings.Contains(lower, marker) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonPolicyWidening, fmt.Sprintf("%s must not contain sensitive marker %q", field, marker))
		}
	}
	return nil
}

func checkChangeDataHygiene(v any) error {
	if err := checkFactDataHygiene(v); err != nil {
		return err
	}
	switch tv := v.(type) {
	case map[string]any:
		for k, child := range tv {
			normKey := strings.ToLower(strings.TrimSpace(k))
			if _, forbidden := changeForbiddenDataKeys[normKey]; forbidden {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonRejected,
					fmt.Sprintf("sensitive or raw payload field %q is forbidden in change facts", k))
			}
			if err := checkChangeDataHygiene(child); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range tv {
			if err := checkChangeDataHygiene(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectChangeExtraFields(data map[string]any) map[string]any {
	var extra map[string]any
	for k, v := range data {
		if isStandardChangeFactField(k) {
			continue
		}
		if extra == nil {
			extra = make(map[string]any)
		}
		extra[k] = v
	}
	return extra
}

func isStandardChangeFactField(k string) bool {
	switch k {
	case "scope_version", "scope_encoded", "tenant", "application", "subject", "workflow", "consumer",
		"record_ref", "payload_digest", "purpose", "generation", "revision", "source_seq",
		"swarm_id", "task_name", "stage_id", "slot_id", "graph_id", "claim_id",
		"head_digest", "reason_code", "reason_ref":
		return true
	default:
		return false
	}
}

package trigger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	runtimeScopedWakePrefix  = "trigger.scoped.wake.v1:"
	runtimeScopedDirtyPrefix = "trigger.scoped.dirty.v1:"
)

// WakePort exposes Eventum's bounded, scoped wake, read, and acknowledgment
// interface for review and provenance change consumers.
type WakePort interface {
	RecordChange(ctx context.Context, fact ChangeFact, opts ...PublishOption) (ChangeReceipt, error)
	RecordRawChange(ctx context.Context, raw []byte, principal string, opts ...PublishOption) (ChangeReceipt, error)
	PublishChange(ctx context.Context, fact ChangeFact, opts ...PublishOption) (ChangePublishOutcome, error)
	WakeConsumer(ctx context.Context, scope ConsumerScope) (ScopedWakeReceipt, error)
	StepOnce(ctx context.Context) (StepOutcome, error)
	Drain(ctx context.Context) (DrainOutcome, error)
	Recover(ctx context.Context) (RecoveryOutcome, error)
	ReadChanges(ctx context.Context, req ScopedReadRequest) (ScopedReadResult, error)
	LookupChangeFact(ctx context.Context, namespace, source, eventID string) (ChangeFactLookup, error)
	LookupDelivery(ctx context.Context, deliveryKey contract.Key) (DeliveryLookup, error)
	LookupEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error)
	LookupScopedWake(ctx context.Context, scope ConsumerScope) (ScopedWakeState, bool, error)
	AcknowledgeScoped(ctx context.Context, req ScopedAckRequest) (ScopedAckOutcome, error)
	FenceScopedWriter(ctx context.Context, scope ConsumerScope, expectedGen uint64, writerID string) (ScopedWakeState, error)
	Status(ctx context.Context) (contract.StatusReport, error)
	Explain(ctx context.Context, runKey contract.Key) (contract.ExplainReport, error)
	Pause(ctx context.Context, operator, justification string) error
	Resume(ctx context.Context, operator, justification string) (DrainOutcome, error)
	Close() error
}

var _ WakePort = (*LocalHost)(nil)

// ChangeWorkflowConfig registers an additional scoped local wake workflow.
type ChangeWorkflowConfig struct {
	TargetID   string
	Pipeline   string
	WorkflowID string
	StepID     string
	WakeSource string
	WakeTopic  string
	Match      map[string]any
}

// WakeConfig configures a bounded wake port for review and provenance consumers.
type WakeConfig struct {
	DBPath                    string
	ReadOnly                  bool
	Namespace                 string
	Principal                 string
	OwnerID                   string
	Clock                     contract.Clock
	CrashHook                 contract.CrashHook
	Executor                  contract.Executor
	TargetExecutors           map[string]contract.Executor
	TargetID                  string
	WorkflowID                string
	WakeSource                string
	WakeTopic                 string
	AllowedSources            []string
	AllowedRefPrefixes        []string
	ExtraWorkflows            []ChangeWorkflowConfig
	IncludeExperimentWorkflow bool
	Registry                  *contract.Registry
	RawRegistry               []byte
	Limits                    *contract.LimitsSpec
	AllowExpandedLimits       bool
	LeaseDuration             time.Duration
	BatchLimit                int
	MaxJournalBytes           int64
}

// ChangeReceipt confirms durable journal persistence of one review or provenance change fact.
type ChangeReceipt struct {
	Record        contract.JournalRecord `json:"record"`
	Fact          ChangeFact             `json:"fact"`
	PolicyDigest  contract.Digest        `json:"policy_digest"`
	Duplicate     bool                   `json:"duplicate"`
	WakeTriggered bool                   `json:"wake_triggered"`
	Wake          *ScopedWakeReceipt     `json:"wake,omitempty"`
	WakeState     ScopedWakeState        `json:"wake_state"`
}

// ScopedWakeReceipt identifies a single coalesced consumer wake emitted into Eventum.
type ScopedWakeReceipt struct {
	ScopeKey       string          `json:"scope_key"`
	Scope          ConsumerScope   `json:"scope"`
	Emitted        bool            `json:"emitted"`
	Coalesced      bool            `json:"coalesced"`
	BatchFacts     uint64          `json:"batch_facts"`
	WakeGeneration uint64          `json:"wake_generation"`
	SinceSeq       uint64          `json:"since_seq"`
	ThroughSeq     uint64          `json:"through_seq"`
	EventKey       contract.Key    `json:"event_key,omitempty"`
	EventSeq       uint64          `json:"event_seq,omitempty"`
	DeliveryKey    contract.Key    `json:"delivery_key,omitempty"`
	RunKey         contract.Key    `json:"run_key,omitempty"`
	EffectKey      contract.Key    `json:"effect_key,omitempty"`
	State          ScopedWakeState `json:"state"`
}

// ChangePublishOutcome combines durable change persistence with post-drain execution counts.
type ChangePublishOutcome struct {
	Fact  ChangeReceipt `json:"fact"`
	Drain DrainOutcome  `json:"drain"`
}

// ChangeRecord represents one validated review or provenance change read from the journal.
type ChangeRecord struct {
	Record contract.JournalRecord `json:"record"`
	Fact   ChangeFact             `json:"fact"`
}

// ScopedReadRequest configures a bounded, resumable read after a cursor through a fixed boundary.
type ScopedReadRequest struct {
	Scope             ConsumerScope `json:"scope"`
	Topic             string        `json:"topic,omitempty"`
	AfterSeq          uint64        `json:"after_seq"`
	ThroughSeq        uint64        `json:"through_seq"`
	MaxRows           int           `json:"max_rows"`
	MaxScannedRecords int           `json:"max_scanned_records"`
	MaxBytes          int           `json:"max_bytes"`
	IncludeAllTopics  bool          `json:"include_all_topics,omitempty"`
}

// BlockedLocation identifies the exact journal location where a malformed or
// oversized required record prevented further progress.
type BlockedLocation struct {
	Seq      uint64              `json:"seq"`
	EventKey contract.Key        `json:"event_key,omitempty"`
	Topic    string              `json:"topic,omitempty"`
	Reason   contract.ReasonCode `json:"reason,omitempty"`
	Message  string              `json:"message"`
}

// BlockedRecordError reports a malformed or blocked journal record without advancing cursors.
type BlockedRecordError struct {
	Location BlockedLocation
	Err      error
}

func (e *BlockedRecordError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("blocked at journal seq %d (event_key=%s topic=%s): %s",
		e.Location.Seq, e.Location.EventKey, e.Location.Topic, e.Location.Message)
}

func (e *BlockedRecordError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// BlockedLocationOf extracts the BlockedLocation from err if present.
func BlockedLocationOf(err error) (BlockedLocation, bool) {
	var be *BlockedRecordError
	if errors.As(err, &be) && be != nil {
		return be.Location, true
	}
	return BlockedLocation{}, false
}

// ScopedReadResult returns bounded facts, resumable scan continuation, and measured scan counts.
type ScopedReadResult struct {
	ScopeKey       string           `json:"scope_key"`
	AfterSeq       uint64           `json:"after_seq"`
	ThroughSeq     uint64           `json:"through_seq"`
	ScanCursor     uint64           `json:"scan_cursor"`
	Records        []ChangeRecord   `json:"records,omitempty"`
	ScannedRecords int              `json:"scanned_records"`
	BytesRead      int              `json:"bytes_read"`
	HasMore        bool             `json:"has_more"`
	StoppedBy      string           `json:"stopped_by"`
	Blocked        *BlockedLocation `json:"blocked,omitempty"`
}

// ChangeFactLookup reports the indexed journal and consumer wake state for one change event identity.
type ChangeFactLookup struct {
	Found      bool                      `json:"found"`
	EventKey   contract.Key              `json:"event_key"`
	Record     *contract.JournalRecord   `json:"record,omitempty"`
	Fact       *ChangeFact               `json:"fact,omitempty"`
	Deliveries []contract.DeliveryRecord `json:"deliveries,omitempty"`
	WakeState  *ScopedWakeState          `json:"wake_state,omitempty"`
}

// ScopedWakeState tracks durable per-scope trigger, coalescing, delivered, and ack watermarks.
type ScopedWakeState struct {
	ScopeKey               string              `json:"scope_key"`
	ScopeVersion           string              `json:"scope_version"`
	ScopeEncoded           string              `json:"scope_encoded"`
	Scope                  ConsumerScope       `json:"scope"`
	Namespace              string              `json:"namespace"`
	HighestFactSeq         uint64              `json:"highest_fact_seq"`
	DeliveredThroughSeq    uint64              `json:"delivered_through_seq"`
	AckedThroughSeq        uint64              `json:"acked_through_seq"`
	ActiveGeneration       uint64              `json:"active_generation"`
	LastAckReceipt         string              `json:"last_ack_receipt,omitempty"`
	LastAckedAt            string              `json:"last_acked_at,omitempty"`
	LatestRevision         int64               `json:"latest_revision"`
	FactCount              uint64              `json:"fact_count"`
	DeliveredFactCount     uint64              `json:"delivered_fact_count"`
	AckedFactCount         uint64              `json:"acked_fact_count"`
	PendingFacts           uint64              `json:"pending_facts"`
	SuppressedWakes        uint64              `json:"suppressed_wakes"`
	Dirty                  bool                `json:"dirty"`
	WakeActive             bool                `json:"wake_active"`
	ActiveWakeEventKey     contract.Key        `json:"active_wake_event_key,omitempty"`
	ActiveWakeSeq          uint64              `json:"active_wake_seq,omitempty"`
	ActiveDeliveryKey      contract.Key        `json:"active_delivery_key,omitempty"`
	ActiveRunKey           contract.Key        `json:"active_run_key,omitempty"`
	ActiveEffectKey        contract.Key        `json:"active_effect_key,omitempty"`
	ActiveThroughSeq       uint64              `json:"active_through_seq,omitempty"`
	ActiveBaselineAckedSeq uint64              `json:"active_baseline_acked_seq,omitempty"`
	ActiveBatchFacts       uint64              `json:"active_batch_facts,omitempty"`
	ActiveWriterID         string              `json:"active_writer_id,omitempty"`
	LastFailureReason      contract.ReasonCode `json:"last_failure_reason,omitempty"`
	LastWakeStatus         string              `json:"last_wake_status,omitempty"`
	UpdatedAt              string              `json:"updated_at"`
}

// ScopedAckRequest acknowledges the greatest processed prefix for a scoped consumer.
type ScopedAckRequest struct {
	Scope      ConsumerScope `json:"scope"`
	Generation uint64        `json:"generation"`
	ThroughSeq uint64        `json:"through_seq"`
	ReceiptRef string        `json:"receipt_ref"`
	WriterID   string        `json:"writer_id,omitempty"`
}

// ScopedAckOutcome reports the durable result of AcknowledgeScoped.
type ScopedAckOutcome struct {
	ScopeKey   string          `json:"scope_key"`
	Generation uint64          `json:"generation"`
	ThroughSeq uint64          `json:"through_seq"`
	ReceiptRef string          `json:"receipt_ref"`
	Duplicate  bool            `json:"duplicate"`
	Dirty      bool            `json:"dirty"`
	WakeState  ScopedWakeState `json:"wake_state"`
}

type scopedWorkflowBinding struct {
	workflowID      string
	workflowVersion uint64
	stepID          string
	wakeSource      string
	wakeTopic       string
	match           map[string]any
}

// DefaultChangeWakeRegistry builds a strict eventum.registry/v1 registering
// the local change wake workflow separate from experiment workflows.
func DefaultChangeWakeRegistry(namespace, targetID, workflowID, wakeSource, wakeTopic string, verify contract.VerifyLevel, limits *contract.LimitsSpec) contract.Registry {
	namespace = defaultStr(namespace, DefaultChangeNamespace)
	targetID = defaultStr(targetID, DefaultChangeTargetID)
	workflowID = defaultStr(workflowID, DefaultChangeWorkflowID)
	wakeSource = defaultStr(wakeSource, DefaultChangeWakeSource)
	wakeTopic = defaultStr(wakeTopic, TopicChangeWakeRequested)
	if !verify.Valid() {
		verify = contract.VerifyCompleted
	}
	lim := contract.DefaultLimits()
	if limits != nil {
		lim = *limits
	}
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: namespace,
		Limits:    &lim,
		Targets:   []contract.TargetSpec{},
		Workflows: []contract.WorkflowSpec{},
	}
	return AddChangeWakeWorkflow(reg, ChangeWorkflowConfig{
		TargetID:   targetID,
		Pipeline:   DefaultChangePipeline,
		WorkflowID: workflowID,
		StepID:     DefaultChangeStepID,
		WakeSource: wakeSource,
		WakeTopic:  wakeTopic,
	}, verify)
}

// AddChangeWakeWorkflow appends a separately registered local change wake target
// and workflow onto reg without disturbing existing workflows.
func AddChangeWakeWorkflow(reg contract.Registry, wfCfg ChangeWorkflowConfig, verify contract.VerifyLevel) contract.Registry {
	targetID := defaultStr(wfCfg.TargetID, DefaultChangeTargetID)
	pipeline := defaultStr(wfCfg.Pipeline, DefaultChangePipeline)
	workflowID := defaultStr(wfCfg.WorkflowID, DefaultChangeWorkflowID)
	stepID := defaultStr(wfCfg.StepID, DefaultChangeStepID)
	wakeSource := defaultStr(wfCfg.WakeSource, DefaultChangeWakeSource)
	wakeTopic := defaultStr(wfCfg.WakeTopic, TopicChangeWakeRequested)
	if !verify.Valid() {
		verify = contract.VerifyCompleted
	}

	hasTarget := false
	for _, t := range reg.Targets {
		if t.ID == targetID {
			hasTarget = true
			break
		}
	}
	if !hasTarget {
		reg.Targets = append(reg.Targets, contract.TargetSpec{
			ID:         targetID,
			Pipeline:   pipeline,
			Verify:     verify,
			EffectMode: contract.EffectModeRepeatable,
		})
	}
	reg.Workflows = append(reg.Workflows, contract.WorkflowSpec{
		ID:        workflowID,
		Version:   1,
		DeadlineS: 300,
		On: &contract.EventTriggerSpec{
			Source: wakeSource,
			Type:   wakeTopic,
			Match:  wfCfg.Match,
		},
		Steps: []contract.StepSpec{
			{
				ID:     stepID,
				Target: targetID,
				Input: []string{
					"scope_key", "scope_version", "tenant", "application",
					"subject", "workflow", "consumer",
					"since_seq", "through_seq", "wake_generation", "latest_revision",
				},
				After:    []string{},
				Attempts: 3,
			},
		},
	})
	return reg
}

// OpenWakePort opens (or attaches to) an Eventum SQLite runtime configured with
// a separately registered local workflow for review.changed and provenance.changed.
func OpenWakePort(ctx context.Context, cfg WakeConfig) (*LocalHost, error) {
	return OpenLocal(ctx, LocalConfig{
		DBPath:                    cfg.DBPath,
		ReadOnly:                  cfg.ReadOnly,
		Namespace:                 cfg.Namespace,
		Principal:                 cfg.Principal,
		OwnerID:                   cfg.OwnerID,
		Clock:                     cfg.Clock,
		CrashHook:                 cfg.CrashHook,
		Executor:                  cfg.Executor,
		TargetExecutors:           cfg.TargetExecutors,
		EnableChangeWake:          true,
		IncludeExperimentWorkflow: cfg.IncludeExperimentWorkflow,
		ChangeTargetID:            cfg.TargetID,
		ChangeWorkflowID:          cfg.WorkflowID,
		ChangeWakeSource:          cfg.WakeSource,
		ChangeWakeTopic:           cfg.WakeTopic,
		AllowedChangeSources:      cfg.AllowedSources,
		AllowedRefPrefixes:        cfg.AllowedRefPrefixes,
		ChangeWorkflowSpecs:       cfg.ExtraWorkflows,
		Registry:                  cfg.Registry,
		RawRegistry:               cfg.RawRegistry,
		Limits:                    cfg.Limits,
		AllowExpandedLimits:       cfg.AllowExpandedLimits,
		LeaseDuration:             cfg.LeaseDuration,
		BatchLimit:                cfg.BatchLimit,
		MaxJournalBytes:           cfg.MaxJournalBytes,
	})
}

// RecordChange validates fact, checks source/reference allowlists and registered
// scoped workflow, atomically appends the fact and marks the readiness key dirty
// in one SQLite transaction, and emits at most one pending wake unless WithDeferWake(true).
func (h *LocalHost) RecordChange(ctx context.Context, fact ChangeFact, opts ...PublishOption) (ChangeReceipt, error) {
	ctx = ensureContext(ctx)
	pc := publishConfig{principal: h.principal}
	for _, opt := range opts {
		if opt != nil {
			opt(&pc)
		}
	}
	if pc.principal == "" {
		pc.principal = h.principal
	}
	if err := h.requireWritable(); err != nil {
		return ChangeReceipt{}, err
	}
	if fact.Namespace == "" {
		fact.Namespace = h.namespace
	}

	ev, err := fact.Event()
	if err != nil {
		return ChangeReceipt{}, err
	}
	extracted, err := ExtractChangeFact(ev)
	if err != nil {
		return ChangeReceipt{}, err
	}
	if err := h.validateChangeRegistrationAndPolicy(extracted); err != nil {
		return ChangeReceipt{}, err
	}
	if err := h.authz.AuthorizeEventIngress(ctx, pc.principal, ev, false, 0, h.maxDepth, h.namespace); err != nil {
		return ChangeReceipt{}, err
	}

	scopeKey, err := extracted.Scope.CorrelationKey()
	if err != nil {
		return ChangeReceipt{}, err
	}
	encScope, err := extracted.Scope.Encode()
	if err != nil {
		return ChangeReceipt{}, err
	}

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return ChangeReceipt{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}

	now := h.engine.Clock().Now().UTC()
	var updatedState ScopedWakeState
	var wokeEarlierActive bool

	rec, dup, err := h.store.AppendEventWithRuntimeTx(
		ctx,
		ev,
		pc.principal,
		h.engine.PolicyDigest(),
		contract.EventLineage{RootID: scopeKey},
		false,
		now,
		func(rt *store.RuntimeStateTx, rec contract.JournalRecord, dup bool) error {
			st, err := loadScopedWakeStateTx(rt, h.namespace, scopeKey, extracted.Scope, encScope)
			if err != nil {
				return err
			}
			if !dup {
				if st.ActiveWakeEventKey != "" || pc.deferWake || st.Dirty {
					wokeEarlierActive = true
				}
				if rec.Seq > st.HighestFactSeq {
					st.HighestFactSeq = rec.Seq
				}
				if extracted.Revision != nil && *extracted.Revision > st.LatestRevision {
					st.LatestRevision = *extracted.Revision
				}
				st.FactCount++
				st.Dirty = true
				st.UpdatedAt = contract.FormatUTC(now)
				if err := saveScopedWakeStateTx(rt, st); err != nil {
					return err
				}
				if err := rt.Set(scopedDirtyKey(h.namespace, scopeKey), strconv.FormatUint(st.HighestFactSeq, 10)); err != nil {
					return err
				}
			}
			updatedState = st
			return nil
		},
	)
	if err != nil {
		return ChangeReceipt{}, err
	}

	receipt := ChangeReceipt{
		Record:       rec,
		Fact:         extracted,
		PolicyDigest: h.engine.PolicyDigest(),
		Duplicate:    dup,
		WakeState:    h.finalizeScopedWakeView(updatedState),
	}
	if dup || pc.deferWake {
		return receipt, nil
	}

	wakeRes, stateAfter, err := h.ensureScopedWakeLocked(ctx, extracted.Scope, false)
	if err != nil {
		return ChangeReceipt{}, err
	}
	if !wakeRes.Emitted && wokeEarlierActive {
		stateAfter, err = h.bumpSuppressedScopedWakeLocked(ctx, extracted.Scope)
		if err != nil {
			return ChangeReceipt{}, err
		}
		wakeRes.State = stateAfter
	}
	receipt.WakeState = stateAfter
	if wakeRes.Emitted {
		receipt.WakeTriggered = true
		receipt.Wake = &wakeRes
	}
	return receipt, nil
}

// RecordRawChange strictly decodes raw JSON as review.changed or provenance.changed
// and delegates to RecordChange.
func (h *LocalHost) RecordRawChange(ctx context.Context, raw []byte, principal string, opts ...PublishOption) (ChangeReceipt, error) {
	_, fact, err := DecodeChangeFact(raw)
	if err != nil {
		return ChangeReceipt{}, err
	}
	if principal != "" {
		opts = append(opts, WithPrincipal(principal))
	}
	return h.RecordChange(ctx, fact, opts...)
}

// PublishChange atomically records fact and drains pending wakes to quiescence.
func (h *LocalHost) PublishChange(ctx context.Context, fact ChangeFact, opts ...PublishOption) (ChangePublishOutcome, error) {
	rec, err := h.RecordChange(ctx, fact, opts...)
	if err != nil {
		return ChangePublishOutcome{}, err
	}
	drain, err := h.Drain(ctx)
	if err != nil {
		return ChangePublishOutcome{Fact: rec}, err
	}
	if st, ok, lerr := h.LookupScopedWake(ctx, rec.Fact.Scope); lerr == nil && ok {
		rec.WakeState = st
	}
	return ChangePublishOutcome{Fact: rec, Drain: drain}, nil
}

// WakeConsumer ensures at most one active coalesced wake is queued for scope
// when un-acknowledged facts exist.
func (h *LocalHost) WakeConsumer(ctx context.Context, scope ConsumerScope) (ScopedWakeReceipt, error) {
	ctx = ensureContext(ctx)
	if err := scope.Validate(); err != nil {
		return ScopedWakeReceipt{}, err
	}
	if _, ok := h.scopedWorkflows[scope.Workflow]; !ok {
		return ScopedWakeReceipt{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("workflow %q is not registered as a local change wake workflow", scope.Workflow))
	}
	if err := h.requireWritable(); err != nil {
		return ScopedWakeReceipt{}, err
	}
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return ScopedWakeReceipt{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}
	wakeRes, _, err := h.ensureScopedWakeLocked(ctx, scope, false)
	return wakeRes, err
}

func (h *LocalHost) validateChangeRegistrationAndPolicy(fact ChangeFact) error {
	if _, ok := h.scopedWorkflows[fact.Scope.Workflow]; !ok {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("workflow %q is not registered as a local change wake workflow", fact.Scope.Workflow))
	}
	return h.validateChangePolicy(fact)
}

func (h *LocalHost) validateChangePolicy(fact ChangeFact) error {
	if len(h.allowedChangeSources) > 0 {
		if _, ok := h.allowedChangeSources[fact.Source]; !ok {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied,
				fmt.Sprintf("source %q is not allowlisted for change facts", fact.Source))
		}
	}
	if len(h.allowedRefPrefixes) > 0 {
		if !hasAllowedPrefix(fact.RecordRef, h.allowedRefPrefixes) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonRejected,
				fmt.Sprintf("record_ref %q does not match an allowlisted reference prefix", fact.RecordRef))
		}
		if fact.ReasonRef != "" && !hasAllowedPrefix(fact.ReasonRef, h.allowedRefPrefixes) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonRejected,
				fmt.Sprintf("reason_ref %q does not match an allowlisted reference prefix", fact.ReasonRef))
		}
	}
	return nil
}

func hasAllowedPrefix(val string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(val, p) {
			return true
		}
	}
	return false
}

func (h *LocalHost) reconcileDirtyScopedWakes(ctx context.Context, skipKeys map[string]uint64, allowEmit bool) (int, map[string]uint64, error) {
	if len(h.scopedWorkflows) == 0 {
		return 0, nil, nil
	}
	dirty, err := h.store.ListRuntimeStateByPrefix(ctx, runtimeScopedDirtyPrefix+h.namespace+":", defaultDirtyLimit)
	if err != nil {
		return 0, nil, err
	}
	if len(dirty) == 0 {
		return 0, nil, nil
	}
	scopeKeys := make([]string, 0, len(dirty))
	prefix := runtimeScopedDirtyPrefix + h.namespace + ":"
	for k := range dirty {
		sk := strings.TrimPrefix(k, prefix)
		if sk != "" {
			scopeKeys = append(scopeKeys, sk)
		}
	}
	sort.Strings(scopeKeys)

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return 0, nil, nil
	}

	emitted := 0
	newSkips := make(map[string]uint64)
	for _, sk := range scopeKeys {
		raw, ok, err := h.store.GetRuntimeState(ctx, scopedWakeKey(h.namespace, sk))
		if err != nil {
			return emitted, newSkips, err
		}
		if !ok {
			_ = h.store.DeleteRuntimeState(ctx, scopedDirtyKey(h.namespace, sk))
			continue
		}
		st, err := decodeScopedWakeStateRaw(raw, h.namespace, sk)
		if err != nil {
			return emitted, newSkips, err
		}
		if skipSeq, skip := skipKeys[sk]; skip && st.HighestFactSeq <= skipSeq {
			continue
		}
		wakeRes, holdSeq, err := h.ensureScopedWakeStateLocked(ctx, st, allowEmit)
		if err != nil {
			return emitted, newSkips, err
		}
		if holdSeq > 0 {
			newSkips[sk] = holdSeq
		}
		if wakeRes.Emitted {
			emitted++
		}
	}
	return emitted, newSkips, nil
}

func (h *LocalHost) ensureScopedWakeLocked(ctx context.Context, scope ConsumerScope, forceEmit bool) (ScopedWakeReceipt, ScopedWakeState, error) {
	scopeKey, err := scope.CorrelationKey()
	if err != nil {
		return ScopedWakeReceipt{}, ScopedWakeState{}, err
	}
	encScope, err := scope.Encode()
	if err != nil {
		return ScopedWakeReceipt{}, ScopedWakeState{}, err
	}
	raw, ok, err := h.store.GetRuntimeState(ctx, scopedWakeKey(h.namespace, scopeKey))
	if err != nil {
		return ScopedWakeReceipt{}, ScopedWakeState{}, err
	}
	if !ok {
		_ = h.store.DeleteRuntimeState(ctx, scopedDirtyKey(h.namespace, scopeKey))
		return ScopedWakeReceipt{ScopeKey: scopeKey, Scope: scope}, ScopedWakeState{ScopeKey: scopeKey, ScopeVersion: ScopeEncodingV1, ScopeEncoded: encScope, Scope: scope, Namespace: h.namespace}, nil
	}
	st, err := decodeScopedWakeState(raw, h.namespace, scopeKey, scope, encScope)
	if err != nil {
		return ScopedWakeReceipt{}, ScopedWakeState{}, err
	}
	res, _, err := h.ensureScopedWakeStateLockedWithForce(ctx, st, true, forceEmit)
	if err != nil {
		return ScopedWakeReceipt{}, ScopedWakeState{}, err
	}
	return res, res.State, nil
}

func (h *LocalHost) ensureScopedWakeStateLocked(ctx context.Context, st ScopedWakeState, allowEmit bool) (ScopedWakeReceipt, uint64, error) {
	return h.ensureScopedWakeStateLockedWithForce(ctx, st, allowEmit, false)
}

func (h *LocalHost) ensureScopedWakeStateLockedWithForce(ctx context.Context, st ScopedWakeState, allowEmit bool, forceEmit bool) (ScopedWakeReceipt, uint64, error) {
	prevThrough := st.ActiveThroughSeq
	prevBaseline := st.ActiveBaselineAckedSeq
	hadActive := st.ActiveWakeEventKey != ""

	changed, failedNow, pendingAck, err := h.refreshScopedStateReadOnly(ctx, &st)
	if err != nil {
		return ScopedWakeReceipt{}, 0, err
	}
	if changed {
		now := h.engine.Clock().Now().UTC()
		st.UpdatedAt = contract.FormatUTC(now)
		if pendingAck != nil {
			if err := h.applyAutoAckAndSaveScopedStateLocked(ctx, &st, *pendingAck, now); err != nil {
				return ScopedWakeReceipt{}, 0, err
			}
		} else if err := h.saveScopedStateAndCleanDirtyLocked(ctx, st, now); err != nil {
			return ScopedWakeReceipt{}, 0, err
		}
	}

	if st.AckedThroughSeq >= st.HighestFactSeq && st.ActiveWakeEventKey == "" {
		now := h.engine.Clock().Now().UTC()
		if st.Dirty {
			st.Dirty = false
			st.UpdatedAt = contract.FormatUTC(now)
			if err := h.saveScopedStateAndCleanDirtyLocked(ctx, st, now); err != nil {
				return ScopedWakeReceipt{}, 0, err
			}
		}
		view := h.finalizeScopedWakeView(st)
		return ScopedWakeReceipt{
			ScopeKey:       st.ScopeKey,
			Scope:          st.Scope,
			WakeGeneration: view.ActiveGeneration,
			SinceSeq:       view.AckedThroughSeq,
			ThroughSeq:     view.AckedThroughSeq,
			State:          view,
		}, 0, nil
	}

	if st.ActiveWakeEventKey != "" {
		view := h.finalizeScopedWakeView(st)
		return ScopedWakeReceipt{
			ScopeKey:       st.ScopeKey,
			Scope:          st.Scope,
			Emitted:        false,
			Coalesced:      true,
			BatchFacts:     view.ActiveBatchFacts,
			WakeGeneration: view.ActiveGeneration,
			SinceSeq:       view.AckedThroughSeq,
			ThroughSeq:     view.ActiveThroughSeq,
			EventKey:       view.ActiveWakeEventKey,
			EventSeq:       view.ActiveWakeSeq,
			DeliveryKey:    view.ActiveDeliveryKey,
			RunKey:         view.ActiveRunKey,
			EffectKey:      view.ActiveEffectKey,
			State:          view,
		}, 0, nil
	}

	if failedNow {
		view := h.finalizeScopedWakeView(st)
		return ScopedWakeReceipt{
			ScopeKey:       st.ScopeKey,
			Scope:          st.Scope,
			WakeGeneration: view.ActiveGeneration,
			SinceSeq:       view.AckedThroughSeq,
			ThroughSeq:     view.HighestFactSeq,
			State:          view,
		}, st.HighestFactSeq, nil
	}

	// If a wake just settled cleanly without advancing AckedThroughSeq and no new
	// facts arrived past its covered window, hold re-emission in this drain pass
	// so explicit recovery/ack can settle without spin-looping.
	if hadActive && st.ActiveWakeEventKey == "" && st.AckedThroughSeq == prevBaseline && st.HighestFactSeq <= prevThrough && !forceEmit {
		view := h.finalizeScopedWakeView(st)
		return ScopedWakeReceipt{
			ScopeKey:       st.ScopeKey,
			Scope:          st.Scope,
			WakeGeneration: view.ActiveGeneration,
			SinceSeq:       view.AckedThroughSeq,
			ThroughSeq:     view.HighestFactSeq,
			State:          view,
		}, st.HighestFactSeq, nil
	}

	if !allowEmit || (!forceEmit && st.HighestFactSeq <= st.AckedThroughSeq) {
		view := h.finalizeScopedWakeView(st)
		return ScopedWakeReceipt{
			ScopeKey:       st.ScopeKey,
			Scope:          st.Scope,
			WakeGeneration: view.ActiveGeneration,
			SinceSeq:       view.AckedThroughSeq,
			ThroughSeq:     view.HighestFactSeq,
			State:          view,
		}, 0, nil
	}

	wfBind, ok := h.scopedWorkflows[st.Scope.Workflow]
	if !ok {
		return ScopedWakeReceipt{}, 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("workflow %q is not registered as a local change wake workflow", st.Scope.Workflow))
	}

	now := h.engine.Clock().Now().UTC()
	nextGen := st.ActiveGeneration + 1
	sinceSeq := st.AckedThroughSeq
	throughSeq := st.HighestFactSeq
	batchFacts := st.FactCount - st.AckedFactCount
	if batchFacts == 0 && throughSeq > sinceSeq {
		batchFacts = 1
	}
	subjID, err := st.Scope.SubjectID()
	if err != nil {
		return ScopedWakeReceipt{}, 0, err
	}

	wakeEv := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   h.namespace,
		Source:      wfBind.wakeSource,
		ID:          scopedWakeEventID(st.ScopeKey, nextGen, throughSeq),
		Type:        wfBind.wakeTopic,
		Subject:     subjID,
		OccurredAt:  contract.FormatUTC(now),
		Correlation: st.ScopeKey,
		Data: map[string]any{
			"scope_key":       st.ScopeKey,
			"scope_version":   ScopeEncodingV1,
			"tenant":          st.Scope.Tenant,
			"application":     st.Scope.Application,
			"subject":         st.Scope.Subject,
			"workflow":        st.Scope.Workflow,
			"consumer":        st.Scope.Consumer,
			"since_seq":       int64(sinceSeq),
			"through_seq":     int64(throughSeq),
			"wake_generation": int64(nextGen),
			"latest_revision": st.LatestRevision,
		},
	}

	if err := h.authz.AuthorizeEventIngress(ctx, h.principal, wakeEv, false, 0, h.maxDepth, h.namespace); err != nil {
		return ScopedWakeReceipt{}, 0, err
	}

	var savedState ScopedWakeState
	rec, dup, err := h.store.AppendEventWithRuntimeTx(
		ctx,
		wakeEv,
		h.principal,
		h.engine.PolicyDigest(),
		contract.EventLineage{RootID: st.ScopeKey},
		false,
		now,
		func(rt *store.RuntimeStateTx, wakeRec contract.JournalRecord, _ bool) error {
			curState := st
			curState.ActiveGeneration = nextGen
			if throughSeq > curState.DeliveredThroughSeq {
				curState.DeliveredThroughSeq = throughSeq
			}
			curState.DeliveredFactCount = curState.FactCount
			curState.ActiveWakeEventKey = wakeRec.EventKey
			curState.ActiveWakeSeq = wakeRec.Seq
			curState.ActiveThroughSeq = throughSeq
			curState.ActiveBaselineAckedSeq = sinceSeq
			curState.ActiveBatchFacts = batchFacts
			curState.ActiveWriterID = ""
			if dk, derr := contract.DeliveryKey(wakeRec.EventKey, wfBind.workflowID, wfBind.workflowVersion); derr == nil {
				curState.ActiveDeliveryKey = dk
				if rk, rerr := contract.RunKey(h.namespace, wfBind.workflowID, wfBind.workflowVersion, dk); rerr == nil {
					curState.ActiveRunKey = rk
					if ek, eerr := contract.EffectKey(rk, wfBind.stepID, 0, wfBind.stepID, 1); eerr == nil {
						curState.ActiveEffectKey = ek
					}
				}
			}
			curState.LastFailureReason = contract.ReasonNone
			curState.LastWakeStatus = "queued"
			curState.Dirty = true
			curState.UpdatedAt = contract.FormatUTC(now)
			if err := saveScopedWakeStateTx(rt, curState); err != nil {
				return err
			}
			if err := rt.Set(scopedDirtyKey(h.namespace, st.ScopeKey), strconv.FormatUint(curState.HighestFactSeq, 10)); err != nil {
				return err
			}
			savedState = curState
			return nil
		},
	)
	if err != nil {
		return ScopedWakeReceipt{}, 0, err
	}

	view := h.finalizeScopedWakeView(savedState)
	return ScopedWakeReceipt{
		ScopeKey:       st.ScopeKey,
		Scope:          st.Scope,
		Emitted:        !dup,
		Coalesced:      batchFacts > 1,
		BatchFacts:     batchFacts,
		WakeGeneration: view.ActiveGeneration,
		SinceSeq:       sinceSeq,
		ThroughSeq:     throughSeq,
		EventKey:       rec.EventKey,
		EventSeq:       rec.Seq,
		DeliveryKey:    view.ActiveDeliveryKey,
		RunKey:         view.ActiveRunKey,
		EffectKey:      view.ActiveEffectKey,
		State:          view,
	}, 0, nil
}

func (h *LocalHost) bumpSuppressedScopedWakeLocked(ctx context.Context, scope ConsumerScope) (ScopedWakeState, error) {
	scopeKey, err := scope.CorrelationKey()
	if err != nil {
		return ScopedWakeState{}, err
	}
	encScope, err := scope.Encode()
	if err != nil {
		return ScopedWakeState{}, err
	}
	now := h.engine.Clock().Now().UTC()
	var saved ScopedWakeState
	err = h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		st, err := loadScopedWakeStateTx(rt, h.namespace, scopeKey, scope, encScope)
		if err != nil {
			return err
		}
		st.SuppressedWakes++
		st.UpdatedAt = contract.FormatUTC(now)
		saved = st
		return saveScopedWakeStateTx(rt, st)
	})
	if err != nil {
		return ScopedWakeState{}, err
	}
	return h.finalizeScopedWakeView(saved), nil
}

type scopedAutoAck struct {
	throughSeq uint64
	receiptRef string
}

func applyScopedAutoAck(st *ScopedWakeState, ack scopedAutoAck, counted uint64, now time.Time) {
	st.AckedThroughSeq = ack.throughSeq
	st.LastAckReceipt = ack.receiptRef
	st.LastAckedAt = contract.FormatUTC(now)
	st.AckedFactCount += counted
}

func (h *LocalHost) applyAutoAckAndSaveScopedStateLocked(ctx context.Context, st *ScopedWakeState, ack scopedAutoAck, now time.Time) error {
	next := *st
	err := h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		n, cntErr := h.validateAndReconcileScopedAckTx(rt, next, ack.throughSeq)
		if cntErr != nil {
			return cntErr
		}
		applyScopedAutoAck(&next, ack, n, now)
		next.LastWakeStatus = string(contract.WorkflowSucceeded)
		next.LastFailureReason = contract.ReasonNone
		clearActiveScopedWake(&next)
		if next.AckedThroughSeq >= next.HighestFactSeq {
			next.Dirty = false
		}
		next.UpdatedAt = contract.FormatUTC(now)
		if err := saveScopedWakeStateTx(rt, next); err != nil {
			return err
		}
		if next.AckedThroughSeq >= next.HighestFactSeq && next.ActiveWakeEventKey == "" {
			return rt.Delete(scopedDirtyKey(h.namespace, next.ScopeKey))
		}
		return rt.Set(scopedDirtyKey(h.namespace, next.ScopeKey), strconv.FormatUint(next.HighestFactSeq, 10))
	})
	if err != nil {
		return err
	}
	*st = next
	return nil
}

func (h *LocalHost) saveScopedStateAndCleanDirtyLocked(ctx context.Context, st ScopedWakeState, now time.Time) error {
	return h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		if err := saveScopedWakeStateTx(rt, st); err != nil {
			return err
		}
		if st.AckedThroughSeq >= st.HighestFactSeq && st.ActiveWakeEventKey == "" {
			return rt.Delete(scopedDirtyKey(h.namespace, st.ScopeKey))
		}
		return rt.Set(scopedDirtyKey(h.namespace, st.ScopeKey), strconv.FormatUint(st.HighestFactSeq, 10))
	})
}

func (h *LocalHost) refreshScopedStateReadOnly(ctx context.Context, st *ScopedWakeState) (bool, bool, *scopedAutoAck, error) {
	if st.ActiveWakeEventKey == "" {
		return false, false, nil, nil
	}
	wfBind, hasWF := h.scopedWorkflows[st.Scope.Workflow]

	delKey := st.ActiveDeliveryKey
	if delKey == "" && hasWF {
		if dk, err := contract.DeliveryKey(st.ActiveWakeEventKey, wfBind.workflowID, wfBind.workflowVersion); err == nil {
			delKey = dk
		}
	}
	var del contract.DeliveryRecord
	var delOK bool
	var err error
	if delKey != "" {
		del, delOK, err = h.store.GetDelivery(ctx, delKey)
		if err != nil {
			return false, false, nil, err
		}
	}

	runKey := st.ActiveRunKey
	if runKey == "" && delOK {
		if rk, err := contract.RunKey(del.Namespace, del.SubscriptionID, del.Version, del.DeliveryKey); err == nil {
			runKey = rk
		}
	}

	var inst contract.WorkflowState
	var instOK bool
	if runKey != "" {
		inst, instOK, err = h.store.GetInstance(ctx, runKey)
		if err != nil {
			return false, false, nil, err
		}
	}

	if instOK {
		stepID := DefaultChangeStepID
		if hasWF {
			stepID = wfBind.stepID
		}
		if ek := firstInstanceEffectKey(inst, stepID); ek != "" && ek != st.ActiveEffectKey {
			st.ActiveEffectKey = ek
		}
		if !inst.Status.IsTerminal() {
			if st.LastWakeStatus != string(inst.Status) {
				st.LastWakeStatus = string(inst.Status)
				return true, false, nil, nil
			}
			return false, false, nil, nil
		}

		if inst.Status == contract.WorkflowSucceeded {
			// Do not auto-ack from an un-attributed executor receipt while an
			// explicit writer fence is active for this generation. Return any
			// advancing receipt as pending so callers validate the entire
			// (AckedThroughSeq, rSeq] prefix before advancing or clearing dirty.
			if st.ActiveEffectKey != "" && st.ActiveWriterID == "" {
				if eff, eok, eerr := h.store.GetEffect(ctx, st.ActiveEffectKey); eerr == nil && eok {
					if eff.Status == contract.EffectAccepted || eff.Status == contract.EffectCompleted {
						if rScope, rGen, rSeq, pok := ParseScopedAckReceipt(eff.ReceiptRef); pok &&
							rScope == st.ScopeKey && rGen == st.ActiveGeneration &&
							rSeq <= st.DeliveredThroughSeq && rSeq <= st.HighestFactSeq &&
							rSeq > st.AckedThroughSeq {
							return true, false, &scopedAutoAck{
								throughSeq: rSeq,
								receiptRef: eff.ReceiptRef,
							}, nil
						}
					}
				}
			}
			st.LastWakeStatus = string(contract.WorkflowSucceeded)
			st.LastFailureReason = contract.ReasonNone
			clearActiveScopedWake(st)
			if st.AckedThroughSeq >= st.HighestFactSeq {
				st.Dirty = false
			}
			return true, false, nil, nil
		}

		st.LastWakeStatus = string(inst.Status)
		st.LastFailureReason = inst.Reason
		clearActiveScopedWake(st)
		st.Dirty = true
		return true, true, nil, nil
	}

	if delOK {
		if del.Status == contract.DeliveryDeadLetter {
			st.LastWakeStatus = string(contract.DeliveryDeadLetter)
			st.LastFailureReason = del.LastReason
			clearActiveScopedWake(st)
			st.Dirty = true
			return true, true, nil, nil
		}
		if st.LastWakeStatus != string(del.Status) {
			st.LastWakeStatus = string(del.Status)
			return true, false, nil, nil
		}
		return false, false, nil, nil
	}

	if hasWF {
		curSeq, err := h.store.GetCursor(ctx, h.namespace, wfBind.workflowID, wfBind.workflowVersion)
		if err != nil {
			return false, false, nil, err
		}
		if st.ActiveWakeSeq > 0 && curSeq >= st.ActiveWakeSeq {
			st.LastWakeStatus = "unmatched"
			st.LastFailureReason = contract.ReasonMissingReference
			clearActiveScopedWake(st)
			st.Dirty = true
			return true, true, nil, nil
		}
	}
	return false, false, nil, nil
}

func (h *LocalHost) validateScopedAckPrefixReadOnly(ctx context.Context, scope ConsumerScope, scopeKey string, afterSeq, throughSeq uint64) (uint64, error) {
	if throughSeq <= afterSeq {
		return 0, nil
	}
	var cnt uint64
	cursor := afterSeq
	for cursor < throughSeq {
		scanRes, err := h.store.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
			Namespace:         h.namespace,
			Correlation:       scopeKey,
			Topics:            ChangeFactTopics(),
			AfterSeq:          cursor,
			ThroughSeq:        throughSeq,
			MaxScannedRecords: defaultJournalPage,
		})
		if err != nil {
			return 0, err
		}
		for _, row := range scanRes.Rows {
			cursor = row.Seq
			if row.Kind != contract.JournalFact {
				continue
			}
			if row.DecodeErr != nil {
				return 0, newBlockedRecordError(row.Seq, row.EventKey, row.Topic, row.DecodeErr)
			}
			rec := *row.Record
			if dig, derr := contract.EventContentDigest(rec.Event); derr != nil || dig != rec.ContentDigest {
				if derr == nil {
					derr = contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal content_digest mismatch")
				}
				return 0, newBlockedRecordError(row.Seq, row.EventKey, row.Topic, derr)
			}
			if rec.Event.Correlation != scopeKey {
				return 0, newBlockedRecordError(row.Seq, row.EventKey, row.Topic,
					contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal envelope correlation mismatch"))
			}
			if verr := h.validateScopedJournalRecord(scope, rec); verr != nil {
				return 0, newBlockedRecordError(row.Seq, row.EventKey, row.Topic, verr)
			}
			cnt++
		}
		if scanRes.ReachedEnd || len(scanRes.Rows) == 0 {
			break
		}
	}
	return cnt, nil
}

func (h *LocalHost) finalizeScopedWakeView(st ScopedWakeState) ScopedWakeState {
	if st.Namespace == "" {
		st.Namespace = h.namespace
	}
	if st.AckedThroughSeq >= st.HighestFactSeq || st.AckedFactCount >= st.FactCount {
		st.PendingFacts = 0
	} else {
		st.PendingFacts = st.FactCount - st.AckedFactCount
	}
	st.WakeActive = st.ActiveWakeEventKey != ""
	return st
}

func loadScopedWakeStateTx(rt *store.RuntimeStateTx, namespace, scopeKey string, scope ConsumerScope, encScope string) (ScopedWakeState, error) {
	raw, ok, err := rt.Get(scopedWakeKey(namespace, scopeKey))
	if err != nil {
		return ScopedWakeState{}, err
	}
	if !ok {
		return ScopedWakeState{
			ScopeKey:     scopeKey,
			ScopeVersion: ScopeEncodingV1,
			ScopeEncoded: encScope,
			Scope:        scope,
			Namespace:    namespace,
		}, nil
	}
	return decodeScopedWakeState(raw, namespace, scopeKey, scope, encScope)
}

func saveScopedWakeStateTx(rt *store.RuntimeStateTx, st ScopedWakeState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal scoped wake state", err)
	}
	return rt.Set(scopedWakeKey(st.Namespace, st.ScopeKey), string(b))
}

func decodeScopedWakeStateRaw(raw, namespace, scopeKey string) (ScopedWakeState, error) {
	var st ScopedWakeState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return ScopedWakeState{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode scoped wake state", err)
	}
	if st.Namespace == "" {
		st.Namespace = namespace
	}
	if st.ScopeKey == "" {
		st.ScopeKey = scopeKey
	}
	wantKey, err := st.Scope.CorrelationKey()
	if err != nil || wantKey != scopeKey {
		return ScopedWakeState{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "corrupt scope correlation key in wake state")
	}
	return st, nil
}

func decodeScopedWakeState(raw, namespace, scopeKey string, scope ConsumerScope, encScope string) (ScopedWakeState, error) {
	st, err := decodeScopedWakeStateRaw(raw, namespace, scopeKey)
	if err != nil {
		return ScopedWakeState{}, err
	}
	if st.Scope != scope || (st.ScopeEncoded != "" && st.ScopeEncoded != encScope) {
		return ScopedWakeState{}, contract.NewError(contract.ErrKindConflict, contract.ReasonCorruptState,
			fmt.Sprintf("scope encoding conflict for readiness key %s", scopeKey))
	}
	if st.ScopeVersion == "" {
		st.ScopeVersion = ScopeEncodingV1
	}
	if st.ScopeEncoded == "" {
		st.ScopeEncoded = encScope
	}
	return st, nil
}

func clearActiveScopedWake(st *ScopedWakeState) {
	st.ActiveWakeEventKey = ""
	st.ActiveWakeSeq = 0
	st.ActiveDeliveryKey = ""
	st.ActiveRunKey = ""
	st.ActiveEffectKey = ""
	st.ActiveThroughSeq = 0
	st.ActiveBaselineAckedSeq = 0
	st.ActiveBatchFacts = 0
	// ActiveWriterID remains scoped to ActiveGeneration until
	// ensureScopedWakeStateLockedWithForce advances to nextGen.
}

func scopedWakeEventID(scopeKey string, gen, throughSeq uint64) string {
	d, err := contract.HashCanonical("scoped_wake_id", scopeKey)
	short := "000000000000"
	if err == nil && len(d) >= 12 {
		short = string(d[:12])
	}
	return fmt.Sprintf("cwake.%s.g%d.s%d", short, gen, throughSeq)
}

func scopedWakeKey(namespace, scopeKey string) string {
	return runtimeScopedWakePrefix + namespace + ":" + scopeKey
}

func scopedDirtyKey(namespace, scopeKey string) string {
	return runtimeScopedDirtyPrefix + namespace + ":" + scopeKey
}

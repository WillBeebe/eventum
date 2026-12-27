package trigger

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	runtimeWakePrefix  = "trigger.wake."
	runtimeDirtyPrefix = "trigger.dirty."
	defaultJournalPage = 256
	defaultFactCap     = 10000
	defaultDirtyLimit  = 256
)

// LocalPort defines the public local trigger, coalesced campaign wakeup, and
// durable delivery/ack lookup surface exposed by Eventum.
type LocalPort interface {
	RecordFact(ctx context.Context, ev contract.Event, opts ...PublishOption) (FactReceipt, error)
	RecordRawFact(ctx context.Context, raw []byte, principal string, opts ...PublishOption) (FactReceipt, error)
	PublishFact(ctx context.Context, ev contract.Event, opts ...PublishOption) (PublishOutcome, error)
	WakeCampaign(ctx context.Context, campaignID string) (WakeReceipt, error)
	StepOnce(ctx context.Context) (StepOutcome, error)
	Drain(ctx context.Context) (DrainOutcome, error)
	Recover(ctx context.Context) (RecoveryOutcome, error)
	ReadCampaignFacts(ctx context.Context, campaignID string, afterSeq uint64, limit int) ([]FactRecord, error)
	LookupFact(ctx context.Context, namespace, source, eventID string) (FactLookup, error)
	LookupDelivery(ctx context.Context, deliveryKey contract.Key) (DeliveryLookup, error)
	LookupEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error)
	LookupCampaignWake(ctx context.Context, campaignID string) (CampaignWakeState, bool, error)
	AcknowledgeCampaign(ctx context.Context, campaignID string, throughSeq uint64, receiptRef string) (AckOutcome, error)
	Status(ctx context.Context) (contract.StatusReport, error)
	Explain(ctx context.Context, runKey contract.Key) (contract.ExplainReport, error)
	Pause(ctx context.Context, operator, justification string) error
	Resume(ctx context.Context, operator, justification string) (DrainOutcome, error)
	Close() error
}

// LocalConfig configures a local trigger host backed by SQLiteStore and Engine.
type LocalConfig struct {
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
	AllowedSources            []string
	EnableChangeWake          bool
	IncludeExperimentWorkflow bool
	ChangeTargetID            string
	ChangeWorkflowID          string
	ChangeWakeSource          string
	ChangeWakeTopic           string
	AllowedChangeSources      []string
	AllowedRefPrefixes        []string
	ChangeWorkflowSpecs       []ChangeWorkflowConfig
	Registry                  *contract.Registry
	RawRegistry               []byte
	Limits                    *contract.LimitsSpec
	AllowExpandedLimits       bool
	LeaseDuration             time.Duration
	BatchLimit                int
	MaxJournalBytes           int64
}

// PublishOption configures optional behavior for RecordFact / RecordRawFact / PublishFact.
type PublishOption func(*publishConfig)

type publishConfig struct {
	deferWake bool
	principal string
}

// WithDeferWake controls whether RecordFact suppresses immediate readiness wakeup
// emission while still committing the fact and dirty campaign marker atomically.
func WithDeferWake(deferWake bool) PublishOption {
	return func(c *publishConfig) {
		c.deferWake = deferWake
	}
}

// WithPrincipal overrides the authenticated ingress principal for a single call.
func WithPrincipal(principal string) PublishOption {
	return func(c *publishConfig) {
		c.principal = principal
	}
}

// FactReceipt confirms durable journal persistence of one experiment fact.
type FactReceipt struct {
	Record        contract.JournalRecord `json:"record"`
	Fact          ExperimentFact         `json:"fact"`
	PolicyDigest  contract.Digest        `json:"policy_digest"`
	Duplicate     bool                   `json:"duplicate"`
	WakeTriggered bool                   `json:"wake_triggered"`
	Wake          *WakeReceipt           `json:"wake,omitempty"`
	CampaignState CampaignWakeState      `json:"campaign_state"`
}

// WakeReceipt identifies a single coalesced campaign wakeup emitted into Eventum.
type WakeReceipt struct {
	CampaignID     string            `json:"campaign_id"`
	Emitted        bool              `json:"emitted"`
	Coalesced      bool              `json:"coalesced"`
	BatchFacts     uint64            `json:"batch_facts"`
	WakeGeneration uint64            `json:"wake_generation"`
	SinceSeq       uint64            `json:"since_seq"`
	ThroughSeq     uint64            `json:"through_seq"`
	EventKey       contract.Key      `json:"event_key,omitempty"`
	EventSeq       uint64            `json:"event_seq,omitempty"`
	DeliveryKey    contract.Key      `json:"delivery_key,omitempty"`
	RunKey         contract.Key      `json:"run_key,omitempty"`
	EffectKey      contract.Key      `json:"effect_key,omitempty"`
	State          CampaignWakeState `json:"state"`
}

// FactRecord represents one schema-validated experiment fact read from the journal.
type FactRecord struct {
	Record contract.JournalRecord `json:"record"`
	Fact   ExperimentFact         `json:"fact"`
}

// FactLookup reports the indexed journal and campaign wakeup view for one event identity.
type FactLookup struct {
	Found         bool                      `json:"found"`
	EventKey      contract.Key              `json:"event_key"`
	Record        *contract.JournalRecord   `json:"record,omitempty"`
	Fact          *ExperimentFact           `json:"fact,omitempty"`
	Deliveries    []contract.DeliveryRecord `json:"deliveries,omitempty"`
	CampaignState *CampaignWakeState        `json:"campaign_state,omitempty"`
}

// DeliveryLookup reports the durable delivery, owning workflow state, and latest effect record.
type DeliveryLookup struct {
	Found    bool                     `json:"found"`
	Delivery *contract.DeliveryRecord `json:"delivery,omitempty"`
	Run      *contract.WorkflowState  `json:"run,omitempty"`
	Effect   *contract.EffectRecord   `json:"effect,omitempty"`
}

// CampaignWakeState tracks durable per-campaign trigger, coalescing, and ack watermarks.
type CampaignWakeState struct {
	CampaignID          string              `json:"campaign_id"`
	Namespace           string              `json:"namespace"`
	LatestFactSeq       uint64              `json:"latest_fact_seq"`
	LatestGraphRevision int64               `json:"latest_graph_revision"`
	CoveredThroughSeq   uint64              `json:"covered_through_seq"`
	DrainedThroughSeq   uint64              `json:"drained_through_seq"`
	PendingFacts        uint64              `json:"pending_facts"`
	FactCount           uint64              `json:"fact_count"`
	CoveredFactCount    uint64              `json:"covered_fact_count"`
	DrainedFactCount    uint64              `json:"drained_fact_count"`
	SuppressedWakes     uint64              `json:"suppressed_wakes"`
	WakeGeneration      uint64              `json:"wake_generation"`
	Dirty               bool                `json:"dirty"`
	WakeActive          bool                `json:"wake_active"`
	ActiveWakeEventKey  contract.Key        `json:"active_wake_event_key,omitempty"`
	ActiveWakeSeq       uint64              `json:"active_wake_seq,omitempty"`
	ActiveDeliveryKey   contract.Key        `json:"active_delivery_key,omitempty"`
	ActiveRunKey        contract.Key        `json:"active_run_key,omitempty"`
	ActiveEffectKey     contract.Key        `json:"active_effect_key,omitempty"`
	ActiveThroughSeq    uint64              `json:"active_through_seq,omitempty"`
	ActiveBatchFacts    uint64              `json:"active_batch_facts,omitempty"`
	LastFailureReason   contract.ReasonCode `json:"last_failure_reason,omitempty"`
	LastWakeStatus      string              `json:"last_wake_status,omitempty"`
	LastAckReceipt      string              `json:"last_ack_receipt,omitempty"`
	LastAckedAt         string              `json:"last_acked_at,omitempty"`
	UpdatedAt           string              `json:"updated_at"`
}

// AckOutcome reports the durable result of AcknowledgeCampaign.
type AckOutcome struct {
	CampaignID    string            `json:"campaign_id"`
	ThroughSeq    uint64            `json:"through_seq"`
	ReceiptRef    string            `json:"receipt_ref"`
	Duplicate     bool              `json:"duplicate"`
	Dirty         bool              `json:"dirty"`
	CampaignState CampaignWakeState `json:"campaign_state"`
}

// StepOutcome summarizes one Engine.StepOnce execution pass.
type StepOutcome struct {
	TimersFired    int `json:"timers_fired"`
	FanOutMatched  int `json:"fan_out_matched"`
	DeliveriesDone int `json:"deliveries_done"`
	DeadLettered   int `json:"dead_lettered"`
	Reconciles     int `json:"reconciles"`
	Applied        int `json:"applied"`
	Starts         int `json:"starts"`
	Accepted       int `json:"accepted"`
	Completed      int `json:"completed"`
	Failed         int `json:"failed"`
	Rejected       int `json:"rejected"`
	Cancelled      int `json:"cancelled"`
	MarkedUnknown  int `json:"marked_unknown"`
}

// DrainOutcome accumulates Engine.Drain work across wakeup and reconciliation passes.
type DrainOutcome struct {
	Iterations    int                 `json:"iterations"`
	Deliveries    int                 `json:"deliveries"`
	DeadLettered  int                 `json:"dead_lettered"`
	Reconciles    int                 `json:"reconciles"`
	Starts        int                 `json:"starts"`
	Accepted      int                 `json:"accepted"`
	Completed     int                 `json:"completed"`
	Failed        int                 `json:"failed"`
	Rejected      int                 `json:"rejected"`
	Cancelled     int                 `json:"cancelled"`
	MarkedUnknown int                 `json:"marked_unknown"`
	Paused        bool                `json:"paused"`
	Halted        bool                `json:"halted"`
	HaltReason    contract.ReasonCode `json:"halt_reason,omitempty"`
	WakesEmitted  int                 `json:"wakes_emitted"`
}

// PublishOutcome combines durable fact receipt with post-drain execution counts.
type PublishOutcome struct {
	Fact  FactReceipt  `json:"fact"`
	Drain DrainOutcome `json:"drain"`
}

// RecoveryOutcome summarizes startup recovery and dirty campaign reconciliation.
type RecoveryOutcome struct {
	Paused          bool         `json:"paused"`
	Halted          bool         `json:"halted"`
	EffectsClaimed  int          `json:"effects_claimed"`
	EffectsResolved int          `json:"effects_resolved"`
	Drain           DrainOutcome `json:"drain"`
}

// DefaultExperimentRegistry constructs the minimal strict eventum.registry/v1
// definition wiring TopicWakeRequested to targetID via DefaultPipeline.
func DefaultExperimentRegistry(namespace, targetID, workflowID, wakeSource string, verify contract.VerifyLevel, limits *contract.LimitsSpec) contract.Registry {
	namespace = defaultStr(namespace, DefaultNamespace)
	targetID = defaultStr(targetID, DefaultTargetID)
	workflowID = defaultStr(workflowID, DefaultWorkflowID)
	wakeSource = defaultStr(wakeSource, DefaultWakeSource)
	if !verify.Valid() {
		verify = contract.VerifyCompleted
	}
	lim := contract.DefaultLimits()
	if limits != nil {
		lim = *limits
	}
	return contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: namespace,
		Limits:    &lim,
		Targets: []contract.TargetSpec{
			{
				ID:         targetID,
				Pipeline:   DefaultPipeline,
				Verify:     verify,
				EffectMode: contract.EffectModeRepeatable,
			},
		},
		Workflows: []contract.WorkflowSpec{
			{
				ID:        workflowID,
				Version:   1,
				DeadlineS: 300,
				On: &contract.EventTriggerSpec{
					Source: wakeSource,
					Type:   TopicWakeRequested,
				},
				Steps: []contract.StepSpec{
					{
						ID:       DefaultStepID,
						Target:   targetID,
						Input:    []string{"campaign_id", "since_seq", "through_seq", "latest_graph_revision", "wake_generation"},
						After:    []string{},
						Attempts: 3,
					},
				},
			},
		},
	}
}

// LocalHost implements LocalPort and WakePort on top of Eventum's SQLiteStore,
// MatrixAuthorizer, Router, WorkflowReducer, and Dispatcher without exposing
// internal packages.
type LocalHost struct {
	stateMu              sync.Mutex
	drainMu              sync.Mutex
	closed               bool
	readOnly             bool
	engine               *engine.Engine
	store                *store.SQLiteStore
	authz                *authz.MatrixAuthorizer
	namespace            string
	principal            string
	wakeSource           string
	wakeWorkflowID       string
	wakeWorkflowVersion  uint64
	wakeStepID           string
	maxDepth             int
	scopedWorkflows      map[string]scopedWorkflowBinding
	allowedChangeSources map[string]struct{}
	allowedRefPrefixes   []string
}

var _ LocalPort = (*LocalHost)(nil)

// OpenLocal opens (or attaches to) an Eventum SQLite runtime configured for
// local experiment trigger facts and coalesced campaign wakeups.
func OpenLocal(ctx context.Context, cfg LocalConfig) (*LocalHost, error) {
	ctx = ensureContext(ctx)
	if cfg.DBPath == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, "LocalConfig.DBPath is required")
	}

	principal := defaultStr(cfg.Principal, DefaultPrincipal)
	ownerID := defaultStr(cfg.OwnerID, principal)
	targetID := defaultStr(cfg.TargetID, DefaultTargetID)
	workflowID := defaultStr(cfg.WorkflowID, DefaultWorkflowID)
	wakeSource := defaultStr(cfg.WakeSource, DefaultWakeSource)
	changeTargetID := defaultStr(cfg.ChangeTargetID, DefaultChangeTargetID)
	changeWorkflowID := defaultStr(cfg.ChangeWorkflowID, DefaultChangeWorkflowID)
	changeWakeSource := defaultStr(cfg.ChangeWakeSource, DefaultChangeWakeSource)
	changeWakeTopic := defaultStr(cfg.ChangeWakeTopic, TopicChangeWakeRequested)
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}

	if !cfg.ReadOnly && cfg.Executor == nil && len(cfg.TargetExecutors) == 0 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotStarted,
			"LocalConfig.Executor (or TargetExecutors) is required when ReadOnly is false")
	}

	primaryTarget := targetID
	if cfg.EnableChangeWake && !cfg.IncludeExperimentWorkflow {
		primaryTarget = changeTargetID
	}
	defaultVerify, err := selectDefaultVerifyLevel(ctx, cfg, primaryTarget)
	if err != nil {
		return nil, err
	}

	reg, rawReg, err := resolveRegistry(cfg, targetID, workflowID, wakeSource, changeTargetID, changeWorkflowID, changeWakeSource, changeWakeTopic, defaultVerify)
	if err != nil {
		return nil, err
	}

	scopedWFs := locateChangeWakeWorkflows(reg, changeWorkflowID, changeWakeTopic)
	if cfg.EnableChangeWake && len(scopedWFs) == 0 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("registry missing scoped change wakeup workflow (preferred %q on %q)", changeWorkflowID, changeWakeTopic))
	}

	var wakeWF contract.WorkflowSpec
	var wakeStepID string
	hasExpWF := false
	if !cfg.EnableChangeWake || cfg.IncludeExperimentWorkflow || len(scopedWFs) == 0 {
		wf, sid, werr := locateWakeWorkflow(reg, workflowID, wakeSource)
		if werr != nil {
			if len(scopedWFs) == 0 || cfg.IncludeExperimentWorkflow {
				return nil, werr
			}
		} else {
			wakeWF = wf
			wakeStepID = sid
			hasExpWF = true
		}
	} else {
		if wf, sid, werr := locateWakeWorkflow(reg, workflowID, wakeSource); werr == nil {
			wakeWF = wf
			wakeStepID = sid
			hasExpWF = true
		}
	}

	changeSrcList, allowedChangeSrcMap, err := resolveAllowedChangeSources(cfg, wakeSource, scopedWFs)
	if err != nil {
		return nil, err
	}

	execMap := buildExecutorMap(reg, cfg.Executor, cfg.TargetExecutors)
	bindings, err := buildHostBindings(ctx, reg, execMap, cfg.AllowExpandedLimits || cfg.Limits != nil)
	if err != nil {
		return nil, err
	}

	pol := buildLocalPolicy(reg, principal, wakeSource, cfg.AllowedSources, hasExpWF, scopedWFs, changeSrcList)
	matrixAuth, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		return nil, err
	}

	eng, err := engine.Open(ctx, engine.Config{
		DBPath:          cfg.DBPath,
		ReadOnly:        cfg.ReadOnly,
		RawRegistry:     rawReg,
		Bindings:        bindings,
		Policy:          &pol,
		Authorizer:      matrixAuth,
		Principal:       principal,
		OwnerID:         ownerID,
		Clock:           clk,
		CrashHook:       cfg.CrashHook,
		Executors:       execMap,
		Audience:        reg.Namespace,
		LeaseDuration:   cfg.LeaseDuration,
		BatchLimit:      cfg.BatchLimit,
		MaxJournalBytes: cfg.MaxJournalBytes,
	})
	if err != nil {
		return nil, err
	}

	maxDepth := contract.DefaultMaxDepth
	if reg.Limits != nil && reg.Limits.Depth > 0 {
		maxDepth = reg.Limits.Depth
	}

	var expWakeSrc, expWFID string
	var expWFVer uint64
	if hasExpWF {
		expWakeSrc = wakeWF.On.Source
		expWFID = wakeWF.ID
		expWFVer = wakeWF.Version
	}

	return &LocalHost{
		readOnly:             cfg.ReadOnly,
		engine:               eng,
		store:                eng.Store(),
		authz:                matrixAuth,
		namespace:            reg.Namespace,
		principal:            principal,
		wakeSource:           expWakeSrc,
		wakeWorkflowID:       expWFID,
		wakeWorkflowVersion:  expWFVer,
		wakeStepID:           wakeStepID,
		maxDepth:             maxDepth,
		scopedWorkflows:      scopedWFs,
		allowedChangeSources: allowedChangeSrcMap,
		allowedRefPrefixes:   append([]string(nil), cfg.AllowedRefPrefixes...),
	}, nil
}

// Namespace returns the configured Eventum namespace.
func (h *LocalHost) Namespace() string {
	return h.namespace
}

// RegistryDigest returns the active compiled registry digest.
func (h *LocalHost) RegistryDigest() contract.Digest {
	return h.engine.RegistryDigest()
}

// SetCrashHook replaces the crash-injection hook on the underlying store.
func (h *LocalHost) SetCrashHook(hook contract.CrashHook) {
	h.store.SetCrashHook(hook)
}

// RecordFact strictly validates ev as one of the five experiment fact topics,
// persists it atomically alongside per-campaign wakeup watermarks in SQLite,
// and emits at most one pending wakeup event unless WithDeferWake(true) is set.
func (h *LocalHost) RecordFact(ctx context.Context, ev contract.Event, opts ...PublishOption) (FactReceipt, error) {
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
		return FactReceipt{}, err
	}
	if h.wakeWorkflowID == "" {
		return FactReceipt{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, "no experiment wake workflow configured on trigger host")
	}

	fact, err := ExtractExperimentFact(ev)
	if err != nil {
		return FactReceipt{}, err
	}
	if err := h.authz.AuthorizeEventIngress(ctx, pc.principal, ev, false, 0, h.maxDepth, h.namespace); err != nil {
		return FactReceipt{}, err
	}

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return FactReceipt{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}

	now := h.engine.Clock().Now().UTC()
	var updatedState CampaignWakeState
	var wokeEarlierActive bool
	rec, dup, err := h.store.AppendEventWithRuntimeTx(
		ctx,
		ev,
		pc.principal,
		h.engine.PolicyDigest(),
		contract.EventLineage{RootID: fact.CampaignID},
		false,
		now,
		func(rt *store.RuntimeStateTx, rec contract.JournalRecord, dup bool) error {
			st, err := loadWakeStateTx(rt, fact.CampaignID, h.namespace)
			if err != nil {
				return err
			}
			if !dup {
				if st.ActiveWakeEventKey != "" || pc.deferWake || st.Dirty {
					wokeEarlierActive = true
				}
				if rec.Seq > st.LatestFactSeq {
					st.LatestFactSeq = rec.Seq
					st.LatestGraphRevision = fact.GraphRevision
				} else if fact.GraphRevision > st.LatestGraphRevision {
					st.LatestGraphRevision = fact.GraphRevision
				}
				st.FactCount++
				st.Dirty = true
				st.UpdatedAt = contract.FormatUTC(now)
				if err := saveWakeStateTx(rt, st); err != nil {
					return err
				}
				if err := rt.Set(dirtyKey(fact.CampaignID), strconv.FormatUint(st.LatestFactSeq, 10)); err != nil {
					return err
				}
			}
			updatedState = st
			return nil
		},
	)
	if err != nil {
		return FactReceipt{}, err
	}

	receipt := FactReceipt{
		Record:        rec,
		Fact:          fact,
		PolicyDigest:  h.engine.PolicyDigest(),
		Duplicate:     dup,
		CampaignState: h.finalizeWakeView(updatedState),
	}

	if dup || pc.deferWake {
		return receipt, nil
	}

	wakeRes, stateAfter, err := h.ensureWakeLocked(ctx, fact.CampaignID, false)
	if err != nil {
		return FactReceipt{}, err
	}
	if !wakeRes.Emitted && wokeEarlierActive {
		stateAfter, err = h.bumpSuppressedWakeLocked(ctx, fact.CampaignID)
		if err != nil {
			return FactReceipt{}, err
		}
		wakeRes.State = stateAfter
	}
	receipt.CampaignState = stateAfter
	if wakeRes.Emitted {
		receipt.WakeTriggered = true
		receipt.Wake = &wakeRes
	}
	return receipt, nil
}

// RecordRawFact strictly decodes raw JSON and delegates to RecordFact.
func (h *LocalHost) RecordRawFact(ctx context.Context, raw []byte, principal string, opts ...PublishOption) (FactReceipt, error) {
	ev, _, err := DecodeExperimentFact(raw)
	if err != nil {
		return FactReceipt{}, err
	}
	if principal != "" {
		opts = append(opts, WithPrincipal(principal))
	}
	return h.RecordFact(ctx, ev, opts...)
}

// PublishFact atomically records ev and drains coalesced campaign wakeups to quiescence.
func (h *LocalHost) PublishFact(ctx context.Context, ev contract.Event, opts ...PublishOption) (PublishOutcome, error) {
	rec, err := h.RecordFact(ctx, ev, opts...)
	if err != nil {
		return PublishOutcome{}, err
	}
	drain, err := h.Drain(ctx)
	if err != nil {
		return PublishOutcome{Fact: rec}, err
	}
	if st, ok, lerr := h.LookupCampaignWake(ctx, rec.Fact.CampaignID); lerr == nil && ok {
		rec.CampaignState = st
	}
	return PublishOutcome{Fact: rec, Drain: drain}, nil
}

// WakeCampaign ensures a single coalesced wake is queued for campaignID when
// un-drained facts exist and no wake is currently active.
func (h *LocalHost) WakeCampaign(ctx context.Context, campaignID string) (WakeReceipt, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateID(campaignID); err != nil {
		return WakeReceipt{}, err
	}
	if err := h.requireWritable(); err != nil {
		return WakeReceipt{}, err
	}
	if h.wakeWorkflowID == "" {
		return WakeReceipt{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, "no experiment wake workflow configured on trigger host")
	}
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return WakeReceipt{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}
	wakeRes, _, err := h.ensureWakeLocked(ctx, campaignID, false)
	return wakeRes, err
}

// StepOnce reconciles any ready dirty campaign wakeup, executes one Engine.StepOnce pass,
// and refreshes settled dirty markers without scanning clean campaigns.
func (h *LocalHost) StepOnce(ctx context.Context) (StepOutcome, error) {
	ctx = ensureContext(ctx)
	if err := h.requireWritable(); err != nil {
		return StepOutcome{}, err
	}
	h.drainMu.Lock()
	defer h.drainMu.Unlock()

	if _, _, err := h.reconcileDirtyCampaigns(ctx, nil, true); err != nil {
		return StepOutcome{}, err
	}
	if _, _, err := h.reconcileDirtyScopedWakes(ctx, nil, true); err != nil {
		return StepOutcome{}, err
	}
	sum, err := h.engine.StepOnce(ctx)
	if err != nil {
		return StepOutcome{}, err
	}
	if _, _, rerr := h.reconcileDirtyCampaigns(ctx, nil, false); rerr != nil {
		return StepOutcome{}, rerr
	}
	if _, _, serr := h.reconcileDirtyScopedWakes(ctx, nil, false); serr != nil {
		return StepOutcome{}, serr
	}
	return mapStepOutcome(sum), nil
}

// Drain drives pending wakes and trailing coalesced wakes for dirty campaigns
// until quiescence, paused, halted, or failure.
func (h *LocalHost) Drain(ctx context.Context) (DrainOutcome, error) {
	ctx = ensureContext(ctx)
	if err := h.requireWritable(); err != nil {
		return DrainOutcome{}, err
	}
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	return h.drainWithReconcileLocked(ctx)
}

func (h *LocalHost) drainWithReconcileLocked(ctx context.Context) (DrainOutcome, error) {
	var total DrainOutcome
	triedFailed := make(map[string]bool)
	skipScoped := make(map[string]uint64)

	for {
		wakes, failedCampaigns, err := h.reconcileDirtyCampaigns(ctx, triedFailed, true)
		if err != nil {
			return total, err
		}
		for _, cid := range failedCampaigns {
			triedFailed[cid] = true
		}
		total.WakesEmitted += wakes

		scopedWakes, newSkipScoped, err := h.reconcileDirtyScopedWakes(ctx, skipScoped, true)
		if err != nil {
			return total, err
		}
		for sk, seq := range newSkipScoped {
			skipScoped[sk] = seq
		}
		total.WakesEmitted += scopedWakes

		sum, err := h.engine.Drain(ctx)
		mergeDrainOutcome(&total, sum)
		if err != nil {
			return total, err
		}

		moreWakes, newFailed, rerr := h.reconcileDirtyCampaigns(ctx, triedFailed, true)
		if rerr != nil {
			return total, rerr
		}
		for _, cid := range newFailed {
			triedFailed[cid] = true
		}
		total.WakesEmitted += moreWakes

		moreScopedWakes, newSkipAfter, serr := h.reconcileDirtyScopedWakes(ctx, skipScoped, true)
		if serr != nil {
			return total, serr
		}
		for sk, seq := range newSkipAfter {
			skipScoped[sk] = seq
		}
		total.WakesEmitted += moreScopedWakes

		if (moreWakes == 0 && moreScopedWakes == 0) || sum.Paused || sum.Halted {
			return total, nil
		}
	}
}

// Recover reconciles interrupted effects and dirty campaign markers after a
// process crash or restart and drains pending work to quiescence unless paused.
func (h *LocalHost) Recover(ctx context.Context) (RecoveryOutcome, error) {
	ctx = ensureContext(ctx)
	if err := h.requireWritable(); err != nil {
		return RecoveryOutcome{}, err
	}
	h.drainMu.Lock()
	defer h.drainMu.Unlock()

	recSum, err := h.engine.RecoverOnStartup(ctx)
	if err != nil {
		return RecoveryOutcome{}, err
	}
	out := RecoveryOutcome{
		Paused:          recSum.Paused,
		Halted:          recSum.Halted,
		EffectsClaimed:  recSum.Recovery.HandlesRecovered + recSum.Recovery.Resubmitted,
		EffectsResolved: recSum.Recovery.Accepted + recSum.Recovery.Completed + recSum.Recovery.Failed + recSum.Recovery.Rejected + recSum.Recovery.Cancelled,
	}
	mergeDrainOutcome(&out.Drain, recSum.Drain)
	if recSum.Paused || recSum.Halted {
		return out, nil
	}

	extraDrain, err := h.drainWithReconcileLocked(ctx)
	if err != nil {
		return out, err
	}
	addDrainOutcome(&out.Drain, extraDrain)
	return out, nil
}

// ReadCampaignFacts reads durable schema-validated experiment facts for campaignID
// strictly after journal sequence afterSeq, up to limit records (default 10000).
func (h *LocalHost) ReadCampaignFacts(ctx context.Context, campaignID string, afterSeq uint64, limit int) ([]FactRecord, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateID(campaignID); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultFactCap
	}
	cursor := afterSeq
	var out []FactRecord
	for len(out) < limit {
		scanRes, err := h.store.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
			Namespace:         h.namespace,
			Correlation:       campaignID,
			Topics:            ExperimentFactTopics(),
			AfterSeq:          cursor,
			ThroughSeq:        math.MaxInt64,
			MaxScannedRecords: defaultJournalPage,
		})
		if err != nil {
			return nil, err
		}
		if len(scanRes.Rows) == 0 {
			break
		}
		for _, row := range scanRes.Rows {
			if row.Seq > cursor {
				cursor = row.Seq
			}
			if row.DecodeErr != nil || row.Record == nil {
				continue
			}
			rec := *row.Record
			if rec.Kind != contract.JournalFact || rec.Event.Namespace != h.namespace || rec.Event.Correlation != campaignID {
				continue
			}
			if !IsExperimentFactTopic(rec.Event.Type) {
				continue
			}
			fact, ferr := ExtractExperimentFact(rec.Event)
			if ferr != nil {
				continue
			}
			out = append(out, FactRecord{Record: rec, Fact: fact})
			if len(out) >= limit {
				break
			}
		}
		if scanRes.ReachedEnd {
			break
		}
	}
	return out, nil
}

// LookupFact performs an O(1) indexed lookup of an experiment or wake event by identity.
func (h *LocalHost) LookupFact(ctx context.Context, namespace, source, eventID string) (FactLookup, error) {
	ctx = ensureContext(ctx)
	if namespace == "" {
		namespace = h.namespace
	}
	evKey, err := contract.EventKey(namespace, source, eventID)
	if err != nil {
		return FactLookup{}, err
	}
	rec, ok, err := h.store.GetJournalByEventKey(ctx, evKey)
	if err != nil {
		return FactLookup{}, err
	}
	res := FactLookup{Found: ok, EventKey: evKey}
	if !ok {
		return res, nil
	}
	res.Record = &rec
	if IsExperimentFactTopic(rec.Event.Type) {
		if fact, ferr := ExtractExperimentFact(rec.Event); ferr == nil {
			res.Fact = &fact
		}
	}
	deliveries, err := h.store.ListDeliveriesByEventKey(ctx, evKey)
	if err != nil {
		return FactLookup{}, err
	}
	res.Deliveries = deliveries
	if rec.Event.Correlation != "" {
		if st, found, lerr := h.LookupCampaignWake(ctx, rec.Event.Correlation); lerr == nil && found {
			res.CampaignState = &st
		}
	}
	return res, nil
}

// LookupDelivery performs an O(1) lookup of a delivery record plus its workflow instance and effect state.
func (h *LocalHost) LookupDelivery(ctx context.Context, deliveryKey contract.Key) (DeliveryLookup, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateKey(deliveryKey); err != nil {
		return DeliveryLookup{}, err
	}
	del, ok, err := h.store.GetDelivery(ctx, deliveryKey)
	if err != nil {
		return DeliveryLookup{}, err
	}
	if !ok {
		return DeliveryLookup{Found: false}, nil
	}
	out := DeliveryLookup{Found: true, Delivery: &del}
	if runKey, kerr := contract.RunKey(del.Namespace, del.SubscriptionID, del.Version, del.DeliveryKey); kerr == nil {
		if inst, iok, ierr := h.store.GetInstance(ctx, runKey); ierr == nil && iok {
			out.Run = &inst
			if effKey := firstInstanceEffectKey(inst, h.wakeStepID); effKey != "" {
				if eff, eok, eerr := h.store.GetEffect(ctx, effKey); eerr == nil && eok {
					out.Effect = &eff
				}
			}
		}
	}
	return out, nil
}

// LookupEffect performs an O(1) indexed lookup of an effect outbox record by EffectKey.
func (h *LocalHost) LookupEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateKey(effectKey); err != nil {
		return contract.EffectRecord{}, false, err
	}
	return h.store.GetEffect(ctx, effectKey)
}

// LookupCampaignWake performs an O(1) lookup of a campaign's durable wakeup and drain watermarks.
func (h *LocalHost) LookupCampaignWake(ctx context.Context, campaignID string) (CampaignWakeState, bool, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateID(campaignID); err != nil {
		return CampaignWakeState{}, false, err
	}
	raw, ok, err := h.store.GetRuntimeState(ctx, wakeKey(campaignID))
	if err != nil {
		return CampaignWakeState{}, false, err
	}
	if !ok {
		return CampaignWakeState{}, false, nil
	}
	st, err := decodeWakeState(raw, campaignID, h.namespace)
	if err != nil {
		return CampaignWakeState{}, false, err
	}
	if _, _, err := h.refreshStateReadOnly(ctx, &st); err != nil {
		return CampaignWakeState{}, false, err
	}
	return h.finalizeWakeView(st), true, nil
}

// AcknowledgeCampaign advances campaignID's durable drained watermark to throughSeq
// idempotently on identical receiptRef, rejecting unknown campaigns, out-of-range
// sequences, regressions, or conflicting receipts at an already-acked watermark.
func (h *LocalHost) AcknowledgeCampaign(ctx context.Context, campaignID string, throughSeq uint64, receiptRef string) (AckOutcome, error) {
	ctx = ensureContext(ctx)
	if err := contract.ValidateID(campaignID); err != nil {
		return AckOutcome{}, err
	}
	if strings.TrimSpace(receiptRef) == "" {
		return AckOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			"receipt_ref is required when acknowledging campaign progress")
	}
	if err := h.requireWritable(); err != nil {
		return AckOutcome{}, err
	}

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return AckOutcome{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}

	now := h.engine.Clock().Now().UTC()
	var outcome AckOutcome
	var saved CampaignWakeState

	err := h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		raw, ok, err := rt.Get(wakeKey(campaignID))
		if err != nil {
			return err
		}
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
				fmt.Sprintf("campaign %q has no recorded trigger state", campaignID))
		}
		st, err := decodeWakeState(raw, campaignID, h.namespace)
		if err != nil {
			return err
		}
		if throughSeq > st.LatestFactSeq {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				fmt.Sprintf("ack through_seq %d exceeds latest recorded fact seq %d for campaign %q", throughSeq, st.LatestFactSeq, campaignID))
		}
		if throughSeq < st.DrainedThroughSeq {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale ack through_seq %d < drained_through_seq %d for campaign %q", throughSeq, st.DrainedThroughSeq, campaignID))
		}
		if throughSeq == st.DrainedThroughSeq {
			if st.LastAckReceipt != "" && st.LastAckReceipt != receiptRef {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
					fmt.Sprintf("conflicting ack receipt at seq %d for campaign %q", throughSeq, campaignID))
			}
			if st.LastAckReceipt == "" {
				st.LastAckReceipt = receiptRef
				st.LastAckedAt = contract.FormatUTC(now)
				st.UpdatedAt = st.LastAckedAt
				if err := saveWakeStateTx(rt, st); err != nil {
					return err
				}
			}
			saved = st
			outcome = AckOutcome{
				CampaignID: campaignID,
				ThroughSeq: st.DrainedThroughSeq,
				ReceiptRef: st.LastAckReceipt,
				Duplicate:  true,
				Dirty:      st.Dirty,
			}
			return nil
		}

		prevDrained := st.DrainedThroughSeq
		st.DrainedThroughSeq = throughSeq
		if throughSeq > st.CoveredThroughSeq {
			st.CoveredThroughSeq = throughSeq
		}
		if st.DrainedThroughSeq >= st.LatestFactSeq {
			st.DrainedFactCount = st.FactCount
			st.CoveredFactCount = st.FactCount
		} else {
			n, cntErr := rt.CountCampaignFactsInSeqRange(h.namespace, campaignID, prevDrained, throughSeq, ExperimentFactTopics())
			if cntErr != nil {
				return cntErr
			}
			st.DrainedFactCount += n
			if st.DrainedFactCount > st.FactCount {
				st.DrainedFactCount = st.FactCount
			}
			if st.DrainedFactCount > st.CoveredFactCount {
				st.CoveredFactCount = st.DrainedFactCount
			}
		}
		st.LastAckReceipt = receiptRef
		st.LastAckedAt = contract.FormatUTC(now)
		st.UpdatedAt = st.LastAckedAt

		if st.DrainedThroughSeq >= st.LatestFactSeq && st.ActiveWakeEventKey == "" {
			st.Dirty = false
			if err := rt.Delete(dirtyKey(campaignID)); err != nil {
				return err
			}
		} else if st.DrainedThroughSeq >= st.LatestFactSeq {
			st.Dirty = false
		}
		if err := saveWakeStateTx(rt, st); err != nil {
			return err
		}
		saved = st
		outcome = AckOutcome{
			CampaignID: campaignID,
			ThroughSeq: st.DrainedThroughSeq,
			ReceiptRef: receiptRef,
			Duplicate:  false,
			Dirty:      st.Dirty,
		}
		return nil
	})
	if err != nil {
		return AckOutcome{}, err
	}
	outcome.CampaignState = h.finalizeWakeView(saved)
	return outcome, nil
}

// Status returns bounded runtime metrics for the underlying engine.
func (h *LocalHost) Status(ctx context.Context) (contract.StatusReport, error) {
	return h.engine.Status(ensureContext(ctx))
}

// Explain inspects the persisted workflow state for runKey.
func (h *LocalHost) Explain(ctx context.Context, runKey contract.Key) (contract.ExplainReport, error) {
	return h.engine.Explain(ensureContext(ctx), runKey)
}

// Pause halts new effect dispatches until Resume is called.
func (h *LocalHost) Pause(ctx context.Context, operator, justification string) error {
	return h.engine.Pause(ensureContext(ctx), operator, justification)
}

// Resume lifts pause and drains accumulated work including dirty campaigns.
func (h *LocalHost) Resume(ctx context.Context, operator, justification string) (DrainOutcome, error) {
	ctx = ensureContext(ctx)
	if err := h.requireWritable(); err != nil {
		return DrainOutcome{}, err
	}
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	sum, err := h.engine.Resume(ctx, operator, justification)
	if err != nil {
		return DrainOutcome{}, err
	}
	var out DrainOutcome
	mergeDrainOutcome(&out, sum)
	if !sum.Paused && !sum.Halted {
		extra, derr := h.drainWithReconcileLocked(ctx)
		if derr != nil {
			return out, derr
		}
		addDrainOutcome(&out, extra)
	}
	return out, nil
}

// Close closes the underlying Eventum engine and SQLite store.
func (h *LocalHost) Close() error {
	h.stateMu.Lock()
	h.closed = true
	h.stateMu.Unlock()
	return h.engine.Close()
}

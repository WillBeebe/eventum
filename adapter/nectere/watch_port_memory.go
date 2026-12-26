package nectere

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/eventum/contract"
)

// MemoryWatchPortConfig configures an in-memory WatchPort v2.1 test fake.
type MemoryWatchPortConfig struct {
	Clock  contract.Clock
	Bridge WatchBridgeStatus
}

// RecordedWatchProbe records one ProbeObligation invocation on MemoryWatchPort.
type RecordedWatchProbe struct {
	SwarmID string
	Request WatchProbeRequest
}

// RecordedWatchEscalate records one EscalateSwarm invocation on MemoryWatchPort.
type RecordedWatchEscalate struct {
	SwarmID string
	Request WatchEscalateRequest
}

type storedWatchProbe struct {
	swarmID      string
	obligationID string
	hasGen       bool
	gen          uint64
	hasEpoch     bool
	epoch        uint64
	result       WatchProbeResult
}

type storedWatchEscalate struct {
	swarmID       string
	reasonCode    string
	parentSwarmID string
	obligationID  string
	watcher       string
	hasGen        bool
	gen           uint64
	hasEpoch      bool
	epoch         uint64
	hasAttempt    bool
	attempt       uint64
	result        WatchEscalateResult
}

type storedWatchReconnect struct {
	result WatchReconnectResult
}

// MemoryWatchPort is a deterministic, thread-safe in-memory WatchPort v2.1 fake
// implementing swarm/obligation snapshots, CAS probe checks, effect_key idempotency
// with 409 conflict detection, escalation tracking, bridge reconnects, and fault injection.
type MemoryWatchPort struct {
	mu               sync.Mutex
	clock            contract.Clock
	swarms           map[string]WatchSwarmSummary
	lineageEdges     []WatchLineageEdge
	obligations      map[string]map[string]WatchObligation
	heldReadyCounts  map[string]int
	bridge           WatchBridgeStatus
	probeEffects     map[string]storedWatchProbe
	escalateEffects  map[string]storedWatchEscalate
	reconnectEffects map[string]storedWatchReconnect
	nextAttentionSeq uint64

	opErrors       map[string]error
	onProbe        func(swarmID string, req WatchProbeRequest) (WatchProbeResult, bool, error)
	onEscalate     func(swarmID string, req WatchEscalateRequest) (WatchEscalateResult, bool, error)
	onReconnect    func(req WatchReconnectRequest) (WatchReconnectResult, bool, error)
	probeCalls     []RecordedWatchProbe
	escalateCalls  []RecordedWatchEscalate
	reconnectCalls []WatchReconnectRequest
}

var _ WatchPort = (*MemoryWatchPort)(nil)

// NewMemoryWatchPort constructs an initialized MemoryWatchPort test fake.
func NewMemoryWatchPort(cfg MemoryWatchPortConfig) *MemoryWatchPort {
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	bridge := cfg.Bridge
	if bridge.State == "" {
		if bridge.Configured {
			bridge.State = "connected"
		} else {
			bridge.State = "unconfigured"
		}
	}
	return &MemoryWatchPort{
		clock:            clk,
		swarms:           make(map[string]WatchSwarmSummary),
		obligations:      make(map[string]map[string]WatchObligation),
		heldReadyCounts:  make(map[string]int),
		bridge:           bridge,
		probeEffects:     make(map[string]storedWatchProbe),
		escalateEffects:  make(map[string]storedWatchEscalate),
		reconnectEffects: make(map[string]storedWatchReconnect),
		opErrors:         make(map[string]error),
	}
}

// UpsertSwarm seeds or updates a swarm summary in MemoryWatchPort.
func (m *MemoryWatchPort) UpsertSwarm(summary WatchSwarmSummary) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.swarms[summary.SwarmID] = cloneWatchSwarmSummary(summary)
}

// RemoveSwarm deletes a swarm summary and its obligations from MemoryWatchPort.
func (m *MemoryWatchPort) RemoveSwarm(swarmID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.swarms, swarmID)
	delete(m.obligations, swarmID)
	delete(m.heldReadyCounts, swarmID)
}

// SetHeldReadyCount overrides the swarm-level held_ready_count returned by ListObligations.
func (m *MemoryWatchPort) SetHeldReadyCount(swarmID string, count int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if count <= 0 {
		delete(m.heldReadyCounts, swarmID)
		return
	}
	m.heldReadyCounts[swarmID] = count
}

// SetLineageEdges replaces the verified lineage edges returned by ListSwarms.
func (m *MemoryWatchPort) SetLineageEdges(edges []WatchLineageEdge) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lineageEdges = slices.Clone(edges)
}

// UpsertObligation seeds or updates an obligation for swarmID.
func (m *MemoryWatchPort) UpsertObligation(swarmID string, ob WatchObligation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byID, ok := m.obligations[swarmID]
	if !ok {
		byID = make(map[string]WatchObligation)
		m.obligations[swarmID] = byID
	}
	byID[ob.ObligationID] = cloneWatchObligation(ob)
}

// RemoveObligation deletes a single obligation from swarmID.
func (m *MemoryWatchPort) RemoveObligation(swarmID, obligationID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if byID, ok := m.obligations[swarmID]; ok {
		delete(byID, obligationID)
	}
}

// SetBridgeStatus updates the bridge status reported by ListObligations and ReconnectBridge.
func (m *MemoryWatchPort) SetBridgeStatus(status WatchBridgeStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bridge = status
}

// SetError injects (or clears when err==nil) an error for a specific operation
// ("list_swarms", "list_obligations", "probe", "escalate", "reconnect", or "*" for all).
func (m *MemoryWatchPort) SetError(op string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		delete(m.opErrors, op)
		return
	}
	m.opErrors[op] = err
}

// SetProbeHook installs an optional interception hook for ProbeObligation.
func (m *MemoryWatchPort) SetProbeHook(fn func(swarmID string, req WatchProbeRequest) (WatchProbeResult, bool, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onProbe = fn
}

// SetEscalateHook installs an optional interception hook for EscalateSwarm.
func (m *MemoryWatchPort) SetEscalateHook(fn func(swarmID string, req WatchEscalateRequest) (WatchEscalateResult, bool, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onEscalate = fn
}

// SetReconnectHook installs an optional interception hook for ReconnectBridge.
func (m *MemoryWatchPort) SetReconnectHook(fn func(req WatchReconnectRequest) (WatchReconnectResult, bool, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onReconnect = fn
}

// ProbeCalls returns a defensive copy of recorded ProbeObligation calls.
func (m *MemoryWatchPort) ProbeCalls() []RecordedWatchProbe {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedWatchProbe, len(m.probeCalls))
	for i, c := range m.probeCalls {
		out[i] = RecordedWatchProbe{
			SwarmID: c.SwarmID,
			Request: cloneWatchProbeRequest(c.Request),
		}
	}
	return out
}

// EscalateCalls returns a defensive copy of recorded EscalateSwarm calls.
func (m *MemoryWatchPort) EscalateCalls() []RecordedWatchEscalate {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedWatchEscalate, len(m.escalateCalls))
	for i, c := range m.escalateCalls {
		out[i] = RecordedWatchEscalate{
			SwarmID: c.SwarmID,
			Request: cloneWatchEscalateRequest(c.Request),
		}
	}
	return out
}

// ReconnectCalls returns a defensive copy of recorded ReconnectBridge calls.
func (m *MemoryWatchPort) ReconnectCalls() []WatchReconnectRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.reconnectCalls)
}

func (m *MemoryWatchPort) injectedErrorLocked(op string) error {
	if err, ok := m.opErrors[op]; ok && err != nil {
		return err
	}
	if err, ok := m.opErrors["*"]; ok && err != nil {
		return err
	}
	return nil
}

// ListSwarms returns a deterministic, redacted snapshot of all seeded swarms and lineage edges.
func (m *MemoryWatchPort) ListSwarms(ctx context.Context) (WatchSwarmsSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WatchSwarmsSnapshot{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.injectedErrorLocked("list_swarms"); err != nil {
		return WatchSwarmsSnapshot{}, err
	}
	swarms := make([]WatchSwarmSummary, 0, len(m.swarms))
	for _, sw := range m.swarms {
		swarms = append(swarms, cloneWatchSwarmSummary(sw))
	}
	slices.SortFunc(swarms, func(a, b WatchSwarmSummary) int {
		if a.SwarmID < b.SwarmID {
			return -1
		}
		if a.SwarmID > b.SwarmID {
			return 1
		}
		return 0
	})
	return WatchSwarmsSnapshot{
		Swarms:       swarms,
		LineageEdges: slices.Clone(m.lineageEdges),
	}, nil
}

// ListObligations returns the redacted obligations snapshot for swarmID or 404 if unknown.
func (m *MemoryWatchPort) ListObligations(ctx context.Context, swarmID string) (WatchObligationsSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.injectedErrorLocked("list_obligations"); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	sw, ok := m.swarms[swarmID]
	if !ok {
		return WatchObligationsSnapshot{}, NewWatchPortError(http.StatusNotFound, "swarm_not_found",
			contract.ErrKindPermanent, contract.ReasonNotFound, fmt.Sprintf("swarm %q not found", swarmID), 0)
	}
	byID := m.obligations[swarmID]
	obs := make([]WatchObligation, 0, len(byID))
	for _, ob := range byID {
		obs = append(obs, cloneWatchObligation(ob))
	}
	slices.SortFunc(obs, func(a, b WatchObligation) int {
		if a.ObligationID < b.ObligationID {
			return -1
		}
		if a.ObligationID > b.ObligationID {
			return 1
		}
		return 0
	})
	heldReadyCount := 0
	for _, ob := range obs {
		if ob.HeldReady {
			heldReadyCount++
		}
	}
	if override := m.heldReadyCounts[swarmID]; override > heldReadyCount {
		heldReadyCount = override
	}
	return WatchObligationsSnapshot{
		SwarmID:        sw.SwarmID,
		Status:         sw.Status,
		Paused:         sw.Paused,
		Bridge:         m.bridge,
		Obligations:    obs,
		HeldReadyCount: heldReadyCount,
	}, nil
}

// ProbeObligation validates CAS preconditions and idempotency key and returns a deterministic WatchProbeResult.
func (m *MemoryWatchPort) ProbeObligation(ctx context.Context, swarmID string, req WatchProbeRequest) (WatchProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return WatchProbeResult{}, err
	}
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchProbeResult{}, err
	}
	if err := req.Validate(); err != nil {
		return WatchProbeResult{}, err
	}

	m.mu.Lock()
	if err := m.injectedErrorLocked("probe"); err != nil {
		m.mu.Unlock()
		return WatchProbeResult{}, err
	}
	hook := m.onProbe
	m.mu.Unlock()

	if hook != nil {
		if res, handled, err := hook(swarmID, cloneWatchProbeRequest(req)); handled {
			return res, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	hasGen, gen := derefUint64(req.Generation)
	hasEpoch, epoch := derefUint64(req.Epoch)
	if prev, ok := m.probeEffects[req.EffectKey]; ok {
		if prev.swarmID != swarmID || prev.obligationID != req.ObligationID ||
			prev.hasGen != hasGen || prev.gen != gen ||
			prev.hasEpoch != hasEpoch || prev.epoch != epoch {
			return WatchProbeResult{}, NewWatchPortError(http.StatusConflict, "effect_key_conflict",
				contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("probe effect_key %q reused with conflicting request", req.EffectKey), 0)
		}
		return prev.result, nil
	}

	if _, ok := m.swarms[swarmID]; !ok {
		return WatchProbeResult{}, NewWatchPortError(http.StatusNotFound, "swarm_not_found",
			contract.ErrKindPermanent, contract.ReasonNotFound, fmt.Sprintf("swarm %q not found", swarmID), 0)
	}
	ob, ok := m.obligations[swarmID][req.ObligationID]
	if !ok {
		return WatchProbeResult{}, NewWatchPortError(http.StatusNotFound, "obligation_not_found",
			contract.ErrKindPermanent, contract.ReasonNotFound, "obligation not found", 0)
	}
	if hasGen && gen != ob.Generation {
		return WatchProbeResult{}, NewWatchPortError(http.StatusConflict, "generation_mismatch",
			contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("obligation generation=%d != expected=%d", ob.Generation, gen), 0)
	}
	if hasEpoch && epoch != ob.Epoch {
		return WatchProbeResult{}, NewWatchPortError(http.StatusConflict, "stale_epoch",
			contract.ErrKindConflict, contract.ReasonStaleEpoch,
			fmt.Sprintf("obligation epoch=%d != expected=%d", ob.Epoch, epoch), 0)
	}

	action := "noop"
	switch {
	case ob.SafetyHold:
		action = "safety_hold"
	case ob.Orphaned:
		action = "reclaim_orphan"
	case ob.ProbeEligible:
		action = "probe_dispatched"
	}

	res := WatchProbeResult{
		EffectKey:    req.EffectKey,
		SwarmID:      swarmID,
		ObligationID: ob.ObligationID,
		Generation:   ob.Generation,
		Epoch:        ob.Epoch,
		Action:       action,
		OrphanLease:  ob.Orphaned,
	}
	m.probeEffects[req.EffectKey] = storedWatchProbe{
		swarmID:      swarmID,
		obligationID: req.ObligationID,
		hasGen:       hasGen,
		gen:          gen,
		hasEpoch:     hasEpoch,
		epoch:        epoch,
		result:       res,
	}
	m.probeCalls = append(m.probeCalls, RecordedWatchProbe{
		SwarmID: swarmID,
		Request: cloneWatchProbeRequest(req),
	})
	return res, nil
}

// EscalateSwarm records an idempotent escalation for swarmID, verifying parent lineage when supplied.
func (m *MemoryWatchPort) EscalateSwarm(ctx context.Context, swarmID string, req WatchEscalateRequest) (WatchEscalateResult, error) {
	if err := ctx.Err(); err != nil {
		return WatchEscalateResult{}, err
	}
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchEscalateResult{}, err
	}
	if err := req.Validate(); err != nil {
		return WatchEscalateResult{}, err
	}

	m.mu.Lock()
	if err := m.injectedErrorLocked("escalate"); err != nil {
		m.mu.Unlock()
		return WatchEscalateResult{}, err
	}
	hook := m.onEscalate
	m.mu.Unlock()

	if hook != nil {
		if res, handled, err := hook(swarmID, cloneWatchEscalateRequest(req)); handled {
			return res, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	hasGen, gen := derefUint64(req.Generation)
	hasEpoch, epoch := derefUint64(req.Epoch)
	hasAttempt, attempt := derefUint64(req.Attempt)
	if prev, ok := m.escalateEffects[req.EffectKey]; ok {
		if prev.swarmID != swarmID ||
			prev.reasonCode != req.ReasonCode ||
			prev.parentSwarmID != req.ParentSwarmID ||
			prev.obligationID != req.ObligationID ||
			prev.watcher != req.Watcher ||
			prev.hasGen != hasGen || prev.gen != gen ||
			prev.hasEpoch != hasEpoch || prev.epoch != epoch ||
			prev.hasAttempt != hasAttempt || prev.attempt != attempt {
			return WatchEscalateResult{}, NewWatchPortError(http.StatusConflict, "effect_key_conflict",
				contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("escalate effect_key %q reused with conflicting request", req.EffectKey), 0)
		}
		return prev.result, nil
	}

	sw, ok := m.swarms[swarmID]
	if !ok {
		return WatchEscalateResult{}, NewWatchPortError(http.StatusNotFound, "swarm_not_found",
			contract.ErrKindPermanent, contract.ReasonNotFound, fmt.Sprintf("swarm %q not found", swarmID), 0)
	}
	hasVerifiedParent := func(parentID string) bool {
		if parentID == "" || parentID == swarmID {
			return false
		}
		for _, e := range m.lineageEdges {
			if e.ChildSwarmID == swarmID && e.ParentSwarmID == parentID && strings.TrimSpace(e.DelegationGrantHash) != "" {
				return true
			}
		}
		return false
	}
	if req.ParentSwarmID != "" && !hasVerifiedParent(req.ParentSwarmID) {
		return WatchEscalateResult{}, NewWatchPortError(http.StatusForbidden, "lineage_unverified",
			contract.ErrKindDenied, contract.ReasonPolicyWidening,
			fmt.Sprintf("forged or unverified parent_swarm_id %q for swarm %q", req.ParentSwarmID, swarmID), 0)
	}

	targetParent := req.ParentSwarmID
	if targetParent == "" && hasVerifiedParent(sw.ParentSwarmID) {
		targetParent = sw.ParentSwarmID
	}
	var parentNotified bool
	var verifiedParentDepth int
	if targetParent != "" {
		parentNotified = true
		if parentSw, exists := m.swarms[targetParent]; exists {
			verifiedParentDepth = parentSw.Depth
		} else if sw.Depth > 0 {
			verifiedParentDepth = sw.Depth - 1
		}
	}

	m.nextAttentionSeq++
	res := WatchEscalateResult{
		EffectKey:           req.EffectKey,
		SwarmID:             swarmID,
		ParentSwarmID:       targetParent,
		ReasonCode:          req.ReasonCode,
		AttentionID:         fmt.Sprintf("attn-%d", m.nextAttentionSeq),
		CoordinatorWoken:    !sw.Paused,
		ParentNotified:      parentNotified,
		VerifiedParentDepth: verifiedParentDepth,
	}
	m.escalateEffects[req.EffectKey] = storedWatchEscalate{
		swarmID:       swarmID,
		reasonCode:    req.ReasonCode,
		parentSwarmID: req.ParentSwarmID,
		obligationID:  req.ObligationID,
		watcher:       req.Watcher,
		hasGen:        hasGen,
		gen:           gen,
		hasEpoch:      hasEpoch,
		epoch:         epoch,
		hasAttempt:    hasAttempt,
		attempt:       attempt,
		result:        res,
	}
	m.escalateCalls = append(m.escalateCalls, RecordedWatchEscalate{
		SwarmID: swarmID,
		Request: cloneWatchEscalateRequest(req),
	})
	return res, nil
}

// ReconnectBridge triggers an idempotent Comlink bridge reconnect attempt.
func (m *MemoryWatchPort) ReconnectBridge(ctx context.Context, req WatchReconnectRequest) (WatchReconnectResult, error) {
	if err := ctx.Err(); err != nil {
		return WatchReconnectResult{}, err
	}
	if err := req.Validate(); err != nil {
		return WatchReconnectResult{}, err
	}

	m.mu.Lock()
	if err := m.injectedErrorLocked("reconnect"); err != nil {
		m.mu.Unlock()
		return WatchReconnectResult{}, err
	}
	hook := m.onReconnect
	m.mu.Unlock()

	if hook != nil {
		if res, handled, err := hook(req); handled {
			return res, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.reconnectEffects[req.EffectKey]; ok {
		return prev.result, nil
	}

	configured := m.bridge.Configured
	triggered := configured
	status := "ignored"
	if configured {
		m.bridge.Attempt++
		m.bridge.State = "reconnecting"
		m.bridge.HasError = false
		status = "accepted"
	} else if m.bridge.State == "" {
		m.bridge.State = "unconfigured"
	}

	res := WatchReconnectResult{
		EffectKey:  req.EffectKey,
		Triggered:  triggered,
		Status:     status,
		State:      m.bridge.State,
		Configured: &configured,
		Attempt:    m.bridge.Attempt,
		HasError:   m.bridge.HasError,
	}
	m.reconnectEffects[req.EffectKey] = storedWatchReconnect{result: res}
	m.reconnectCalls = append(m.reconnectCalls, req)
	return res, nil
}

func derefUint64(p *uint64) (bool, uint64) {
	if p == nil {
		return false, 0
	}
	return true, *p
}

func cloneWatchSwarmSummary(s WatchSwarmSummary) WatchSwarmSummary {
	cp := s
	cp.ChildSwarmIDs = slices.Clone(s.ChildSwarmIDs)
	cp.Lineage = slices.Clone(s.Lineage)
	return cp
}

func cloneWatchObligation(o WatchObligation) WatchObligation {
	cp := o
	if o.AccordCapable != nil {
		v := *o.AccordCapable
		cp.AccordCapable = &v
	}
	if o.RejectedReasonCounts != nil {
		cp.RejectedReasonCounts = make(map[string]int, len(o.RejectedReasonCounts))
		maps.Copy(cp.RejectedReasonCounts, o.RejectedReasonCounts)
	}
	return cp
}

func cloneWatchProbeRequest(r WatchProbeRequest) WatchProbeRequest {
	cp := r
	if r.Generation != nil {
		v := *r.Generation
		cp.Generation = &v
	}
	if r.Epoch != nil {
		v := *r.Epoch
		cp.Epoch = &v
	}
	return cp
}

func cloneWatchEscalateRequest(r WatchEscalateRequest) WatchEscalateRequest {
	cp := r
	if r.Generation != nil {
		v := *r.Generation
		cp.Generation = &v
	}
	if r.Epoch != nil {
		v := *r.Epoch
		cp.Epoch = &v
	}
	if r.Attempt != nil {
		v := *r.Attempt
		cp.Attempt = &v
	}
	return cp
}

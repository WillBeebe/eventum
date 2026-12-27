package trigger

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/store"
)

func (h *LocalHost) reconcileDirtyCampaigns(ctx context.Context, skipFailed map[string]bool, emitMissing bool) (int, []string, error) {
	if h.wakeWorkflowID == "" {
		return 0, nil, nil
	}
	dirty, err := h.store.ListRuntimeStateByPrefix(ctx, runtimeDirtyPrefix, defaultDirtyLimit)
	if err != nil {
		return 0, nil, err
	}
	if len(dirty) == 0 {
		return 0, nil, nil
	}
	campaigns := make([]string, 0, len(dirty))
	for k := range dirty {
		cid := strings.TrimPrefix(k, runtimeDirtyPrefix)
		if cid != "" {
			campaigns = append(campaigns, cid)
		}
	}
	sort.Strings(campaigns)

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return 0, nil, nil
	}

	emitted := 0
	var failed []string
	for _, cid := range campaigns {
		if skipFailed[cid] {
			continue
		}
		wakeRes, didFail, err := h.ensureWakeOrClearDirtyLocked(ctx, cid, emitMissing)
		if err != nil {
			return emitted, failed, err
		}
		if didFail {
			failed = append(failed, cid)
		}
		if wakeRes.Emitted {
			emitted++
		}
	}
	return emitted, failed, nil
}

func (h *LocalHost) ensureWakeLocked(ctx context.Context, campaignID string, forceEmit bool) (WakeReceipt, CampaignWakeState, error) {
	res, _, err := h.ensureWakeOrClearDirtyLockedWithForce(ctx, campaignID, true, forceEmit)
	if err != nil {
		return WakeReceipt{}, CampaignWakeState{}, err
	}
	return res, res.State, nil
}

func (h *LocalHost) ensureWakeOrClearDirtyLocked(ctx context.Context, campaignID string, allowEmit bool) (WakeReceipt, bool, error) {
	return h.ensureWakeOrClearDirtyLockedWithForce(ctx, campaignID, allowEmit, false)
}

func (h *LocalHost) ensureWakeOrClearDirtyLockedWithForce(ctx context.Context, campaignID string, allowEmit bool, forceEmit bool) (WakeReceipt, bool, error) {
	raw, ok, err := h.store.GetRuntimeState(ctx, wakeKey(campaignID))
	if err != nil {
		return WakeReceipt{}, false, err
	}
	if !ok {
		_ = h.store.DeleteRuntimeState(ctx, dirtyKey(campaignID))
		return WakeReceipt{CampaignID: campaignID}, false, nil
	}
	st, err := decodeWakeState(raw, campaignID, h.namespace)
	if err != nil {
		return WakeReceipt{}, false, err
	}

	changed, failedNow, err := h.refreshStateReadOnly(ctx, &st)
	if err != nil {
		return WakeReceipt{}, false, err
	}

	if changed {
		now := h.engine.Clock().Now().UTC()
		st.UpdatedAt = contract.FormatUTC(now)
		if err := h.saveStateAndCleanDirtyLocked(ctx, st, now); err != nil {
			return WakeReceipt{}, false, err
		}
	}

	if st.DrainedThroughSeq >= st.LatestFactSeq && st.ActiveWakeEventKey == "" {
		now := h.engine.Clock().Now().UTC()
		if st.Dirty {
			st.Dirty = false
			st.UpdatedAt = contract.FormatUTC(now)
			if err := h.saveStateAndCleanDirtyLocked(ctx, st, now); err != nil {
				return WakeReceipt{}, false, err
			}
		}
		view := h.finalizeWakeView(st)
		return WakeReceipt{
			CampaignID:     campaignID,
			WakeGeneration: view.WakeGeneration,
			SinceSeq:       view.DrainedThroughSeq,
			ThroughSeq:     view.DrainedThroughSeq,
			State:          view,
		}, failedNow, nil
	}

	if st.ActiveWakeEventKey != "" {
		view := h.finalizeWakeView(st)
		return WakeReceipt{
			CampaignID:     campaignID,
			Emitted:        false,
			Coalesced:      true,
			BatchFacts:     view.ActiveBatchFacts,
			WakeGeneration: view.WakeGeneration,
			SinceSeq:       view.DrainedThroughSeq,
			ThroughSeq:     view.ActiveThroughSeq,
			EventKey:       view.ActiveWakeEventKey,
			EventSeq:       view.ActiveWakeSeq,
			DeliveryKey:    view.ActiveDeliveryKey,
			RunKey:         view.ActiveRunKey,
			EffectKey:      view.ActiveEffectKey,
			State:          view,
		}, failedNow, nil
	}

	if !allowEmit || failedNow || (!forceEmit && st.LatestFactSeq <= st.DrainedThroughSeq) {
		view := h.finalizeWakeView(st)
		return WakeReceipt{
			CampaignID:     campaignID,
			WakeGeneration: view.WakeGeneration,
			SinceSeq:       view.DrainedThroughSeq,
			ThroughSeq:     view.LatestFactSeq,
			State:          view,
		}, failedNow, nil
	}

	now := h.engine.Clock().Now().UTC()
	nextGen := st.WakeGeneration + 1
	sinceSeq := st.DrainedThroughSeq
	throughSeq := st.LatestFactSeq
	batchFacts := st.FactCount - st.DrainedFactCount
	if batchFacts == 0 && throughSeq > sinceSeq {
		batchFacts = 1
	}

	wakeEv := contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   h.namespace,
		Source:      h.wakeSource,
		ID:          wakeEventID(campaignID, nextGen, throughSeq),
		Type:        TopicWakeRequested,
		Subject:     campaignID,
		OccurredAt:  contract.FormatUTC(now),
		Correlation: campaignID,
		Data: map[string]any{
			"campaign_id":           campaignID,
			"since_seq":             int64(sinceSeq),
			"through_seq":           int64(throughSeq),
			"latest_graph_revision": st.LatestGraphRevision,
			"wake_generation":       int64(nextGen),
		},
	}

	if err := h.authz.AuthorizeEventIngress(ctx, h.principal, wakeEv, false, 0, h.maxDepth, h.namespace); err != nil {
		return WakeReceipt{}, false, err
	}

	var savedState CampaignWakeState
	rec, dup, err := h.store.AppendEventWithRuntimeTx(
		ctx,
		wakeEv,
		h.principal,
		h.engine.PolicyDigest(),
		contract.EventLineage{RootID: campaignID},
		false,
		now,
		func(rt *store.RuntimeStateTx, wakeRec contract.JournalRecord, _ bool) error {
			curState := st
			curState.WakeGeneration = nextGen
			curState.CoveredThroughSeq = throughSeq
			curState.CoveredFactCount = curState.FactCount
			curState.ActiveWakeEventKey = wakeRec.EventKey
			curState.ActiveWakeSeq = wakeRec.Seq
			curState.ActiveThroughSeq = throughSeq
			curState.ActiveBatchFacts = batchFacts
			if dk, derr := contract.DeliveryKey(wakeRec.EventKey, h.wakeWorkflowID, h.wakeWorkflowVersion); derr == nil {
				curState.ActiveDeliveryKey = dk
				if rk, rerr := contract.RunKey(h.namespace, h.wakeWorkflowID, h.wakeWorkflowVersion, dk); rerr == nil {
					curState.ActiveRunKey = rk
					if ek, eerr := contract.EffectKey(rk, h.wakeStepID, 0, h.wakeStepID, 1); eerr == nil {
						curState.ActiveEffectKey = ek
					}
				}
			}
			curState.LastFailureReason = contract.ReasonNone
			curState.LastWakeStatus = "queued"
			curState.Dirty = true
			curState.UpdatedAt = contract.FormatUTC(now)
			if err := saveWakeStateTx(rt, curState); err != nil {
				return err
			}
			if err := rt.Set(dirtyKey(campaignID), strconv.FormatUint(curState.LatestFactSeq, 10)); err != nil {
				return err
			}
			savedState = curState
			return nil
		},
	)
	if err != nil {
		return WakeReceipt{}, false, err
	}

	view := h.finalizeWakeView(savedState)
	return WakeReceipt{
		CampaignID:     campaignID,
		Emitted:        !dup,
		Coalesced:      batchFacts > 1,
		BatchFacts:     batchFacts,
		WakeGeneration: view.WakeGeneration,
		SinceSeq:       sinceSeq,
		ThroughSeq:     throughSeq,
		EventKey:       rec.EventKey,
		EventSeq:       rec.Seq,
		DeliveryKey:    view.ActiveDeliveryKey,
		RunKey:         view.ActiveRunKey,
		EffectKey:      view.ActiveEffectKey,
		State:          view,
	}, false, nil
}

func (h *LocalHost) bumpSuppressedWakeLocked(ctx context.Context, campaignID string) (CampaignWakeState, error) {
	now := h.engine.Clock().Now().UTC()
	var saved CampaignWakeState
	err := h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		st, err := loadWakeStateTx(rt, campaignID, h.namespace)
		if err != nil {
			return err
		}
		st.SuppressedWakes++
		st.UpdatedAt = contract.FormatUTC(now)
		saved = st
		return saveWakeStateTx(rt, st)
	})
	if err != nil {
		return CampaignWakeState{}, err
	}
	return h.finalizeWakeView(saved), nil
}

func (h *LocalHost) saveStateAndCleanDirtyLocked(ctx context.Context, st CampaignWakeState, now time.Time) error {
	return h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		if err := saveWakeStateTx(rt, st); err != nil {
			return err
		}
		if st.DrainedThroughSeq >= st.LatestFactSeq && st.ActiveWakeEventKey == "" {
			return rt.Delete(dirtyKey(st.CampaignID))
		}
		return rt.Set(dirtyKey(st.CampaignID), strconv.FormatUint(st.LatestFactSeq, 10))
	})
}

func (h *LocalHost) refreshStateReadOnly(ctx context.Context, st *CampaignWakeState) (bool, bool, error) {
	if st.ActiveWakeEventKey == "" {
		return false, false, nil
	}

	delKey := st.ActiveDeliveryKey
	if delKey == "" {
		if dk, err := contract.DeliveryKey(st.ActiveWakeEventKey, h.wakeWorkflowID, h.wakeWorkflowVersion); err == nil {
			delKey = dk
		}
	}
	del, delOK, err := h.store.GetDelivery(ctx, delKey)
	if err != nil {
		return false, false, err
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
			return false, false, err
		}
	}

	if instOK {
		if ek := firstInstanceEffectKey(inst, h.wakeStepID); ek != "" && ek != st.ActiveEffectKey {
			st.ActiveEffectKey = ek
		}
		if !inst.Status.IsTerminal() {
			if st.LastWakeStatus != string(inst.Status) {
				st.LastWakeStatus = string(inst.Status)
				return true, false, nil
			}
			return false, false, nil
		}

		if inst.Status == contract.WorkflowSucceeded {
			drained := st.ActiveThroughSeq
			var effReceipt string
			if st.ActiveEffectKey != "" {
				if eff, eok, eerr := h.store.GetEffect(ctx, st.ActiveEffectKey); eerr == nil && eok {
					if eff.Status == contract.EffectAccepted || eff.Status == contract.EffectCompleted {
						effReceipt = eff.ReceiptRef
						if parsed, pok := ParseAckReceipt(eff.ReceiptRef); pok && parsed > drained {
							drained = parsed
						}
					}
				}
			}
			if drained > st.LatestFactSeq {
				drained = st.LatestFactSeq
			}
			prevDrained := st.DrainedThroughSeq
			if drained > st.DrainedThroughSeq {
				st.DrainedThroughSeq = drained
				st.LastAckReceipt = effReceipt
				if effReceipt != "" {
					st.LastAckedAt = contract.FormatUTC(h.engine.Clock().Now().UTC())
				} else {
					st.LastAckedAt = ""
				}
			} else if drained == st.DrainedThroughSeq && st.LastAckReceipt == "" && effReceipt != "" {
				st.LastAckReceipt = effReceipt
				st.LastAckedAt = contract.FormatUTC(h.engine.Clock().Now().UTC())
			}
			if st.DrainedThroughSeq > st.CoveredThroughSeq {
				st.CoveredThroughSeq = st.DrainedThroughSeq
			}
			if st.DrainedThroughSeq >= st.LatestFactSeq {
				st.DrainedFactCount = st.FactCount
				st.CoveredFactCount = st.FactCount
			} else if st.DrainedThroughSeq > prevDrained {
				n, cntErr := h.countCampaignFactsRange(ctx, st.CampaignID, prevDrained, st.DrainedThroughSeq)
				if cntErr != nil {
					return false, false, cntErr
				}
				st.DrainedFactCount += n
			}
			if st.DrainedFactCount > st.FactCount {
				st.DrainedFactCount = st.FactCount
			}
			if st.DrainedFactCount > st.CoveredFactCount {
				st.CoveredFactCount = st.DrainedFactCount
			}
			st.LastWakeStatus = string(contract.WorkflowSucceeded)
			st.LastFailureReason = contract.ReasonNone
			clearActiveWake(st)
			if st.DrainedThroughSeq >= st.LatestFactSeq {
				st.Dirty = false
			}
			return true, false, nil
		}

		st.LastWakeStatus = string(inst.Status)
		st.LastFailureReason = inst.Reason
		clearActiveWake(st)
		st.Dirty = true
		return true, true, nil
	}

	if delOK {
		if del.Status == contract.DeliveryDeadLetter {
			st.LastWakeStatus = string(contract.DeliveryDeadLetter)
			st.LastFailureReason = del.LastReason
			clearActiveWake(st)
			st.Dirty = true
			return true, true, nil
		}
		if st.LastWakeStatus != string(del.Status) {
			st.LastWakeStatus = string(del.Status)
			return true, false, nil
		}
		return false, false, nil
	}

	curSeq, err := h.store.GetCursor(ctx, h.namespace, h.wakeWorkflowID, h.wakeWorkflowVersion)
	if err != nil {
		return false, false, err
	}
	if st.ActiveWakeSeq > 0 && curSeq >= st.ActiveWakeSeq {
		st.LastWakeStatus = "unmatched"
		st.LastFailureReason = contract.ReasonMissingReference
		clearActiveWake(st)
		st.Dirty = true
		return true, true, nil
	}
	return false, false, nil
}

func (h *LocalHost) countCampaignFactsRange(ctx context.Context, campaignID string, afterSeq, throughSeq uint64) (uint64, error) {
	if throughSeq <= afterSeq {
		return 0, nil
	}
	facts, err := h.ReadCampaignFacts(ctx, campaignID, afterSeq, 0)
	if err != nil {
		return 0, err
	}
	var cnt uint64
	for _, f := range facts {
		if f.Record.Seq <= throughSeq {
			cnt++
		}
	}
	return cnt, nil
}

func (h *LocalHost) finalizeWakeView(st CampaignWakeState) CampaignWakeState {
	if st.Namespace == "" {
		st.Namespace = h.namespace
	}
	if st.DrainedThroughSeq >= st.LatestFactSeq || st.DrainedFactCount >= st.FactCount {
		st.PendingFacts = 0
	} else {
		st.PendingFacts = st.FactCount - st.DrainedFactCount
	}
	st.WakeActive = st.ActiveWakeEventKey != ""
	return st
}

func (h *LocalHost) requireWritable() error {
	if h.readOnly {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "local trigger host is open read-only")
	}
	return nil
}

func selectDefaultVerifyLevel(ctx context.Context, cfg LocalConfig, targetID string) (contract.VerifyLevel, error) {
	exec := cfg.Executor
	if te, ok := cfg.TargetExecutors[targetID]; ok && te != nil {
		exec = te
	}
	if exec == nil {
		return contract.VerifyCompleted, nil
	}
	caps, err := exec.Capabilities(ctx)
	if err != nil {
		return "", err
	}
	if caps.SupportsVerifyLevel(contract.VerifyCompleted) {
		return contract.VerifyCompleted, nil
	}
	if caps.SupportsVerifyLevel(contract.VerifyAccepted) {
		return contract.VerifyAccepted, nil
	}
	return contract.VerifyCompleted, nil
}

func resolveRegistry(
	cfg LocalConfig,
	targetID, workflowID, wakeSource string,
	changeTargetID, changeWorkflowID, changeWakeSource, changeWakeTopic string,
	verify contract.VerifyLevel,
) (contract.Registry, []byte, error) {
	if len(cfg.RawRegistry) > 0 {
		reg, err := contract.DecodeRegistry(cfg.RawRegistry)
		if err != nil {
			return contract.Registry{}, nil, err
		}
		return reg, cfg.RawRegistry, nil
	}
	var reg contract.Registry
	if cfg.Registry != nil {
		reg = *cfg.Registry
	} else if cfg.EnableChangeWake {
		if cfg.IncludeExperimentWorkflow {
			reg = DefaultExperimentRegistry(cfg.Namespace, targetID, workflowID, wakeSource, verify, cfg.Limits)
			reg = AddChangeWakeWorkflow(reg, ChangeWorkflowConfig{
				TargetID:   changeTargetID,
				Pipeline:   DefaultChangePipeline,
				WorkflowID: changeWorkflowID,
				StepID:     DefaultChangeStepID,
				WakeSource: changeWakeSource,
				WakeTopic:  changeWakeTopic,
			}, verify)
		} else {
			reg = DefaultChangeWakeRegistry(cfg.Namespace, changeTargetID, changeWorkflowID, changeWakeSource, changeWakeTopic, verify, cfg.Limits)
		}
		for _, extra := range cfg.ChangeWorkflowSpecs {
			reg = AddChangeWakeWorkflow(reg, extra, verify)
		}
	} else {
		reg = DefaultExperimentRegistry(cfg.Namespace, targetID, workflowID, wakeSource, verify, cfg.Limits)
	}
	norm, err := contract.NormalizeRegistry(reg)
	if err != nil {
		return contract.Registry{}, nil, err
	}
	raw, err := json.Marshal(norm.Registry)
	if err != nil {
		return contract.Registry{}, nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal registry", err)
	}
	return norm.Registry, raw, nil
}

func locateChangeWakeWorkflows(reg contract.Registry, preferredID, customTopic string) map[string]scopedWorkflowBinding {
	out := make(map[string]scopedWorkflowBinding)
	for _, wf := range reg.Workflows {
		if wf.On == nil {
			continue
		}
		if !isChangeWakeTopic(wf.On.Type) && (customTopic == "" || wf.On.Type != customTopic || wf.ID != preferredID) {
			continue
		}
		stepID := DefaultChangeStepID
		if len(wf.Steps) > 0 && wf.Steps[0].ID != "" {
			stepID = wf.Steps[0].ID
		}
		existing, ok := out[wf.ID]
		if !ok || wf.Version > existing.workflowVersion {
			out[wf.ID] = scopedWorkflowBinding{
				workflowID:      wf.ID,
				workflowVersion: wf.Version,
				stepID:          stepID,
				wakeSource:      wf.On.Source,
				wakeTopic:       wf.On.Type,
				match:           wf.On.Match,
			}
		}
	}
	return out
}

func resolveAllowedChangeSources(cfg LocalConfig, expWakeSource string, scopedWFs map[string]scopedWorkflowBinding) ([]string, map[string]struct{}, error) {
	if len(scopedWFs) == 0 && len(cfg.AllowedChangeSources) == 0 && !cfg.EnableChangeWake {
		return nil, nil, nil
	}
	reserved := make(map[string]struct{}, len(authz.ReservedInternalSources)+2)
	for _, rs := range authz.ReservedInternalSources {
		reserved[rs] = struct{}{}
	}
	if expWakeSource != "" {
		reserved[expWakeSource] = struct{}{}
	}
	for _, wf := range scopedWFs {
		if wf.wakeSource != "" {
			reserved[wf.wakeSource] = struct{}{}
		}
	}

	rawSources := cfg.AllowedChangeSources
	if len(rawSources) == 0 {
		rawSources = DefaultChangeSources()
	}
	seen := make(map[string]struct{}, len(rawSources))
	list := make([]string, 0, len(rawSources))
	for _, s := range rawSources {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "allowed change source must not be empty")
		}
		if err := contract.ValidateID(s); err != nil {
			return nil, nil, err
		}
		if _, isRes := reserved[s]; isRes {
			return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied,
				fmt.Sprintf("reserved internal source %q cannot be allowlisted as external change source", s))
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			list = append(list, s)
		}
	}
	return list, seen, nil
}

func locateWakeWorkflow(reg contract.Registry, preferredID, preferredSource string) (contract.WorkflowSpec, string, error) {
	for _, wf := range reg.Workflows {
		if wf.On == nil || wf.On.Type != TopicWakeRequested {
			continue
		}
		if preferredID != "" && wf.ID != preferredID && len(reg.Workflows) > 1 {
			continue
		}
		stepID := DefaultStepID
		if len(wf.Steps) > 0 && wf.Steps[0].ID != "" {
			stepID = wf.Steps[0].ID
		}
		return wf, stepID, nil
	}
	return contract.WorkflowSpec{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
		fmt.Sprintf("registry missing wakeup workflow triggered on topic %q (preferred source %q)", TopicWakeRequested, preferredSource))
}

func buildExecutorMap(reg contract.Registry, defaultExec contract.Executor, byTarget map[string]contract.Executor) *engine.ExecutorMap {
	res := &engine.ExecutorMap{
		ByTarget:   make(map[string]contract.Executor, len(reg.Targets)),
		ByPipeline: make(map[string]contract.Executor, len(reg.Targets)),
	}
	for _, tgt := range reg.Targets {
		exec := defaultExec
		if custom, ok := byTarget[tgt.ID]; ok && custom != nil {
			exec = custom
		}
		if exec != nil {
			res.ByTarget[tgt.ID] = exec
			if tgt.Pipeline != "" {
				res.ByPipeline[tgt.Pipeline] = exec
			}
		}
	}
	return res
}

func buildHostBindings(ctx context.Context, reg contract.Registry, execMap *engine.ExecutorMap, allowExpanded bool) (*registry.HostBindings, error) {
	pipes := make(map[string]registry.PipelineBinding, len(reg.Targets))
	for _, tgt := range reg.Targets {
		if tgt.Pipeline == "" {
			continue
		}
		if _, exists := pipes[tgt.Pipeline]; exists {
			continue
		}
		caps := contract.ExecutorCapabilities{
			Adapter:      tgt.Pipeline,
			Version:      "1",
			VerifyLevels: []contract.VerifyLevel{contract.VerifyAccepted, contract.VerifyCompleted},
		}
		if exec, err := execMap.ResolveExecutor(tgt); err == nil && exec != nil {
			c, cerr := exec.Capabilities(ctx)
			if cerr != nil {
				return nil, cerr
			}
			caps = c
			if caps.Adapter == "" || contract.ValidateID(caps.Adapter) != nil {
				caps.Adapter = tgt.ID
			}
		}
		dig := tgt.ContentDigest
		if dig == "" {
			hk, derr := contract.HashCanonical("pipeline", tgt.Pipeline, caps.Adapter, caps.Version)
			if derr != nil {
				return nil, derr
			}
			dig = contract.Digest(hk)
		}
		pipes[tgt.Pipeline] = registry.PipelineBinding{
			Adapter:       caps.Adapter,
			ContentDigest: dig,
			Capabilities:  caps,
		}
	}
	return &registry.HostBindings{
		Pipelines:           pipes,
		AllowExpandedLimits: allowExpanded,
	}, nil
}

func buildLocalPolicy(
	reg contract.Registry,
	principal, wakeSource string,
	extraSources []string,
	hasExperimentWF bool,
	scopedWFs map[string]scopedWorkflowBinding,
	changeSources []string,
) authz.Policy {
	pol := engine.LocalOperatorPolicyForRegistry(reg, principal, reg.Namespace)
	if len(pol.Grants) == 0 {
		pol.Grants = []authz.PrincipalGrant{{
			Principal:  principal,
			Namespaces: []string{reg.Namespace},
			Audiences:  []string{reg.Namespace},
		}}
	}
	g := &pol.Grants[0]
	g.Capabilities = appendUnique(g.Capabilities, []contract.Capability{
		contract.CapPublish, contract.CapSubscribe, contract.CapStart,
		contract.CapReadEvidence, contract.CapAdminister, contract.CapRedrive,
	})
	g.Namespaces = appendUnique(g.Namespaces, []string{reg.Namespace})
	g.Audiences = appendUnique(g.Audiences, []string{reg.Namespace})
	if hasExperimentWF {
		g.Sources = appendUnique(g.Sources, append(DefaultFactSources(), wakeSource))
		g.Sources = appendUnique(g.Sources, extraSources)
		g.Topics = appendUnique(g.Topics, append(ExperimentFactTopics(), TopicWakeRequested))
	}
	if len(scopedWFs) > 0 {
		g.Sources = appendUnique(g.Sources, changeSources)
		g.Topics = appendUnique(g.Topics, ChangeFactTopics())
		for _, wf := range scopedWFs {
			g.Sources = appendUnique(g.Sources, []string{wf.wakeSource})
			g.Topics = appendUnique(g.Topics, []string{wf.wakeTopic})
		}
	}
	return pol
}

func appendUnique[T comparable](base, extra []T) []T {
	var zero T
	seen := make(map[T]struct{}, len(base)+len(extra))
	var out []T
	for _, item := range base {
		if item == zero {
			continue
		}
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	for _, item := range extra {
		if item == zero {
			continue
		}
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func loadWakeStateTx(rt *store.RuntimeStateTx, campaignID, namespace string) (CampaignWakeState, error) {
	raw, ok, err := rt.Get(wakeKey(campaignID))
	if err != nil {
		return CampaignWakeState{}, err
	}
	if !ok {
		return CampaignWakeState{CampaignID: campaignID, Namespace: namespace}, nil
	}
	return decodeWakeState(raw, campaignID, namespace)
}

func saveWakeStateTx(rt *store.RuntimeStateTx, st CampaignWakeState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal campaign wake state", err)
	}
	return rt.Set(wakeKey(st.CampaignID), string(b))
}

func decodeWakeState(raw, campaignID, namespace string) (CampaignWakeState, error) {
	var st CampaignWakeState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return CampaignWakeState{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode campaign wake state", err)
	}
	if st.CampaignID == "" {
		st.CampaignID = campaignID
	}
	if st.Namespace == "" {
		st.Namespace = namespace
	}
	return st, nil
}

func clearActiveWake(st *CampaignWakeState) {
	st.ActiveWakeEventKey = ""
	st.ActiveWakeSeq = 0
	st.ActiveDeliveryKey = ""
	st.ActiveRunKey = ""
	st.ActiveEffectKey = ""
	st.ActiveThroughSeq = 0
	st.ActiveBatchFacts = 0
}

func firstInstanceEffectKey(inst contract.WorkflowState, preferredStepID string) contract.Key {
	if preferredStepID != "" {
		if m, ok := inst.Members[preferredStepID]; ok && m.EffectKey != "" {
			return m.EffectKey
		}
	}
	keys := make([]string, 0, len(inst.Members))
	for k := range inst.Members {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if ek := inst.Members[k].EffectKey; ek != "" {
			return ek
		}
	}
	return ""
}

func wakeEventID(campaignID string, gen, throughSeq uint64) string {
	d, err := contract.HashCanonical("wake_id", campaignID)
	short := "000000000000"
	if err == nil && len(d) >= 12 {
		short = string(d[:12])
	}
	return fmt.Sprintf("wake.%s.g%d.s%d", short, gen, throughSeq)
}

func wakeKey(campaignID string) string  { return runtimeWakePrefix + campaignID }
func dirtyKey(campaignID string) string { return runtimeDirtyPrefix + campaignID }

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func ensureContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func mapStepOutcome(s engine.StepSummary) StepOutcome {
	return StepOutcome{
		TimersFired:    s.TimersFired,
		FanOutMatched:  s.FanOutMatched,
		DeliveriesDone: s.DeliveriesDone,
		DeadLettered:   s.DeadLettered,
		Reconciles:     s.Reconciles,
		Applied:        s.Applied,
		Starts:         s.Dispatch.Dispatch.Started,
		Accepted:       s.Dispatch.Recovery.Accepted,
		Completed:      s.Dispatch.Recovery.Completed,
		Failed:         s.Dispatch.Recovery.Failed,
		Rejected:       s.Dispatch.Recovery.Rejected,
		Cancelled:      s.Dispatch.Recovery.Cancelled,
		MarkedUnknown:  s.Dispatch.Recovery.MarkedUnknown + s.Dispatch.Dispatch.MarkedUnknown,
	}
}

func mergeDrainOutcome(dst *DrainOutcome, s engine.DrainSummary) {
	dst.Iterations += s.Iterations
	dst.Deliveries += s.Deliveries
	dst.DeadLettered += s.DeadLettered
	dst.Reconciles += s.Reconciles
	dst.Starts += s.Starts
	dst.Accepted += s.Accepted
	dst.Completed += s.Completed
	dst.Failed += s.Failed
	dst.Rejected += s.Rejected
	dst.Cancelled += s.Cancelled
	dst.MarkedUnknown += s.MarkedUnknown
	dst.Paused = s.Paused
	dst.Halted = s.Halted
	dst.HaltReason = s.HaltReason
}

func addDrainOutcome(dst *DrainOutcome, src DrainOutcome) {
	dst.Iterations += src.Iterations
	dst.Deliveries += src.Deliveries
	dst.DeadLettered += src.DeadLettered
	dst.Reconciles += src.Reconciles
	dst.Starts += src.Starts
	dst.Accepted += src.Accepted
	dst.Completed += src.Completed
	dst.Failed += src.Failed
	dst.Rejected += src.Rejected
	dst.Cancelled += src.Cancelled
	dst.MarkedUnknown += src.MarkedUnknown
	dst.WakesEmitted += src.WakesEmitted
	dst.Paused = src.Paused
	dst.Halted = src.Halted
	dst.HaltReason = src.HaltReason
}

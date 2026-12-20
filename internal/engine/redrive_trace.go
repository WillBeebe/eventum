package engine

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

// Redrive inspects or re-triggers dead-lettered effects and deliveries via
// WorkflowReducer into a fresh monotonic generation run (C08).
func (e *Engine) Redrive(ctx context.Context, req contract.RedriveRequest) (contract.RedriveResult, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	req.Operator = strings.TrimSpace(req.Operator)
	req.Justification = sanitizeAuditText(req.Justification, 200)
	if req.Operator == "" || req.Justification == "" {
		return contract.RedriveResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "redrive requires operator and justification")
	}
	if e.namespace == "" {
		return contract.RedriveResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, "engine has no active namespace")
	}
	if e.authz == nil {
		return contract.RedriveResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "engine authorizer is not configured")
	}
	if err := e.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    req.Operator,
		Capability:   contract.CapRedrive,
		Namespace:    e.namespace,
		PolicyDigest: e.policyDigest,
	}); err != nil {
		return contract.RedriveResult{}, err
	}
	// Explicitly block redriving any unknown external effect (C07, C08).
	if req.Key != "" {
		if effRec, ok, gerr := e.store.GetEffect(ctx, req.Key); gerr != nil {
			return contract.RedriveResult{}, gerr
		} else if ok && effRec.Status == contract.EffectUnknown {
			return contract.RedriveResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonDispatchUnknown,
				fmt.Sprintf("cannot redrive unknown external effect %s; reconcile via eventum resolve first", req.Key))
		}
	}
	dls, err := e.store.ListDeadLetters(ctx, e.namespace, 1000)
	if err != nil {
		return contract.RedriveResult{}, err
	}
	var matched []contract.DeadLetterRecord
	for _, dl := range dls {
		if req.Key == "" || dl.DeadLetterKey == req.Key || dl.OriginKey == req.Key {
			matched = append(matched, dl)
		}
	}
	maxCount := req.MaxCount
	if maxCount > 0 && len(matched) > maxCount {
		matched = matched[:maxCount]
	}
	res := contract.RedriveResult{
		DryRun:       req.DryRun,
		MatchedCount: len(matched),
	}
	if req.DryRun || len(matched) == 0 {
		return res, nil
	}
	if e.readOnly {
		return contract.RedriveResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot redrive on read-only engine")
	}
	now := req.RequestedAt
	if now.IsZero() {
		now = e.clock.Now().UTC()
	} else {
		now = now.UTC()
	}
	var redriven []contract.Key
	var maxGen uint64
	for _, dl := range matched {
		var gen uint64
		var runKey contract.Key
		var rerr error
		switch dl.Kind {
		case "effect":
			runKey, gen, rerr = e.redriveEffectLocked(ctx, dl, now)
		case "delivery":
			runKey, gen, rerr = e.redriveDeliveryLocked(ctx, dl, now)
		default:
			continue
		}
		if rerr != nil {
			return contract.RedriveResult{}, rerr
		}
		if runKey != "" {
			redriven = append(redriven, runKey)
			if gen > maxGen {
				maxGen = gen
			}
		}
	}
	if err := e.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  e.namespace,
		Principal:  req.Operator,
		Action:     "redrive",
		SubjectKey: string(req.Key),
		Reason:     contract.ReasonOperatorResolution,
		Detail:     fmt.Sprintf("redriven=%d justification=%s", len(redriven), req.Justification),
		RecordedAt: now,
	}); err != nil {
		return contract.RedriveResult{}, err
	}
	res.RedrivenKeys = redriven
	res.Generation = maxGen
	if len(redriven) > 0 {
		if _, err := e.drainLocked(ctx); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (e *Engine) nextRedriveGenerationLocked(ctx context.Context, dl contract.DeadLetterRecord, now time.Time) (uint64, error) {
	stateKey := "redrive_gen:" + string(dl.DeadLetterKey)
	gen := dl.Generation + 1
	raw, ok, err := e.store.GetRuntimeState(ctx, stateKey)
	if err != nil {
		return 0, err
	}
	if ok && raw != "" {
		prev, perr := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if perr != nil {
			return 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("corrupt redrive generation %q for %s", raw, dl.DeadLetterKey), perr)
		}
		if prev >= gen {
			gen = prev + 1
		}
	}
	if err := e.store.SetRuntimeState(ctx, stateKey, strconv.FormatUint(gen, 10), now); err != nil {
		return 0, err
	}
	return gen, nil
}

func (e *Engine) redriveEffectLocked(ctx context.Context, dl contract.DeadLetterRecord, now time.Time) (contract.Key, uint64, error) {
	effRec, ok, err := e.store.GetEffect(ctx, dl.OriginKey)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		return "", 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("dead-letter origin effect %s not found", dl.OriginKey))
	}
	if effRec.Status == contract.EffectUnknown {
		return "", 0, contract.NewError(contract.ErrKindConflict, contract.ReasonDispatchUnknown,
			fmt.Sprintf("cannot redrive unknown external effect %s; reconcile via eventum resolve first", effRec.EffectKey))
	}
	if effRec.Status != contract.EffectFailed && effRec.Status != contract.EffectRejected && effRec.Status != contract.EffectCancelled {
		return "", 0, contract.NewError(contract.ErrKindConflict, contract.ReasonRedriveNotPermitted,
			fmt.Sprintf("cannot redrive effect %s in status %q", effRec.EffectKey, effRec.Status))
	}
	st, ok, err := e.store.GetInstance(ctx, effRec.RunKey)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		return "", 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("workflow instance %s not found for effect %s", effRec.RunKey, effRec.EffectKey))
	}
	wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, st)
	if err != nil {
		return "", 0, err
	}
	gen, err := e.nextRedriveGenerationLocked(ctx, dl, now)
	if err != nil {
		return "", 0, err
	}
	redriveTriggerKey, err := contract.HashCanonical("redrive", "effect", string(dl.DeadLetterKey), gen)
	if err != nil {
		return "", 0, err
	}
	runKey, err := contract.RunKey(st.Namespace, wf.ID, wf.Version, redriveTriggerKey)
	if err != nil {
		return "", 0, err
	}

	in := contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          now,
		PolicyDigest: e.policyDigest,
		Definition:   wf,
		Targets:      targets,
	}
	if st.TriggerSeq > 0 {
		recs, rerr := e.store.ReadJournal(ctx, st.TriggerSeq-1, 1)
		if rerr != nil {
			return "", 0, rerr
		}
		if len(recs) == 0 || recs[0].Seq != st.TriggerSeq {
			return "", 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
				fmt.Sprintf("trigger seq %d missing for effect redrive %s", st.TriggerSeq, dl.DeadLetterKey))
		}
		jrec := recs[0]
		in.TriggerEvent = &jrec
	} else {
		in.Occurrence = &contract.ScheduledOccurrence{
			OccurrenceKey: redriveTriggerKey,
			Namespace:     st.Namespace,
			ScheduleID:    wf.ID,
			Version:       wf.Version,
			NominalUTC:    st.CreatedAt,
			FiredAt:       now,
		}
	}
	if err := e.reduceAndCommitLocked(ctx, contract.WorkflowState{TriggerKey: redriveTriggerKey}, in); err != nil {
		return "", 0, err
	}
	return runKey, gen, nil
}

func (e *Engine) redriveDeliveryLocked(ctx context.Context, dl contract.DeadLetterRecord, now time.Time) (contract.Key, uint64, error) {
	subs, err := e.store.ListSubscriptions(ctx, dl.Namespace)
	if err != nil {
		return "", 0, err
	}
	var matchedEvent *contract.JournalRecord
	var matchedSub *contract.SubscriptionSpec
	var after uint64
	for matchedEvent == nil {
		batch, rerr := e.store.ReadJournal(ctx, after, 500)
		if rerr != nil {
			return "", 0, rerr
		}
		if len(batch) == 0 {
			break
		}
		for _, rec := range batch {
			after = rec.Seq
			for i := range subs {
				sub := &subs[i]
				dk, derr := contract.DeliveryKey(rec.EventKey, sub.SubscriptionID, sub.Version)
				if derr == nil && dk == dl.OriginKey {
					recCopy := rec
					matchedEvent = &recCopy
					matchedSub = sub
					break
				}
			}
			if matchedEvent != nil {
				break
			}
		}
		if len(batch) < 500 {
			break
		}
	}
	if matchedEvent == nil || matchedSub == nil {
		return "", 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("dead-letter origin delivery %s not found in journal/subscriptions", dl.OriginKey))
	}
	if matchedSub.Disabled {
		return "", 0, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("cannot redrive delivery %s for disabled subscription %s@%d", dl.OriginKey, matchedSub.SubscriptionID, matchedSub.Version))
	}
	wf, err := e.loadWorkflowDefLocked(ctx, matchedSub.Namespace, matchedSub.DefinitionID, matchedSub.Version)
	if err != nil {
		return "", 0, err
	}
	targets, err := e.loadCurrentTargetsForWorkflowLocked(ctx, matchedSub.Namespace, wf)
	if err != nil {
		return "", 0, err
	}
	gen, err := e.nextRedriveGenerationLocked(ctx, dl, now)
	if err != nil {
		return "", 0, err
	}
	redriveTriggerKey, err := contract.HashCanonical("redrive", "delivery", string(dl.DeadLetterKey), gen)
	if err != nil {
		return "", 0, err
	}
	runKey, err := contract.RunKey(matchedSub.Namespace, wf.ID, wf.Version, redriveTriggerKey)
	if err != nil {
		return "", 0, err
	}
	if err := e.reduceAndCommitLocked(ctx, contract.WorkflowState{TriggerKey: redriveTriggerKey}, contract.ReducerInput{
		Kind:         contract.InputTrigger,
		Now:          now,
		PolicyDigest: e.policyDigest,
		Definition:   wf,
		Targets:      targets,
		TriggerEvent: matchedEvent,
	}); err != nil {
		return "", 0, err
	}
	return runKey, gen, nil
}

// BuildTraceDocument builds an eventum.trace/v1 snapshot deterministically from
// durable SQLite records (journal + committed decisions + ordered instances).
func BuildTraceDocument(ctx context.Context, st *store.SQLiteStore, opts TraceOptions) (contract.TraceDocument, error) {
	ctx = ensureContext(ctx)
	ns, _, _ := st.GetRuntimeState(ctx, runtimeKeyNS)
	regDig := opts.RegistryDigest
	if regDig == "" {
		if d, ok, _ := st.GetRuntimeState(ctx, runtimeKeyRegDig); ok && d != "" {
			regDig = contract.Digest(d)
		}
	}
	if regDig == "" {
		regDig, _ = contract.CanonicalDigest(map[string]string{"empty": "registry"})
	}

	limit := opts.ThroughSeq
	var journal []contract.JournalRecord
	var after uint64
	for {
		batch, err := st.ReadJournal(ctx, after, 500)
		if err != nil {
			return contract.TraceDocument{}, err
		}
		if len(batch) == 0 {
			break
		}
		for _, rec := range batch {
			if limit > 0 && rec.Seq > limit {
				break
			}
			journal = append(journal, rec)
			after = rec.Seq
		}
		if (limit > 0 && after >= limit) || len(batch) < 500 {
			break
		}
	}

	instances, err := st.ListInstances(ctx, ns, "", 10000)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	sort.Slice(instances, func(i, j int) bool {
		return instances[i].RunKey < instances[j].RunKey
	})

	type runDecision struct {
		dec contract.Decision
	}
	var allDecs []runDecision
	var activeStates []contract.WorkflowState
	for _, inst := range instances {
		if limit > 0 && inst.TriggerSeq > limit {
			continue
		}
		decs, err := st.ListDecisions(ctx, inst.RunKey)
		if err != nil {
			return contract.TraceDocument{}, err
		}
		var latestIncluded *contract.WorkflowState
		for _, d := range decs {
			if d.Ignored && d.FromVersion > 0 {
				continue
			}
			if limit > 0 {
				inDefID := fmt.Sprintf("%s@%d:%s", d.RunKey, d.ToVersion, d.InputDigest)
				if row, ok, _ := st.GetDefinition(ctx, defKindReducerIn, inst.Namespace, inDefID, 1); ok && !decisionIncludedAtSeq(row.ActiveFromSeq, len(d.DerivedEvents), limit) {
					continue
				}
			}
			allDecs = append(allDecs, runDecision{dec: d})
			stCopy := d.NextState
			latestIncluded = &stCopy
		}
		if latestIncluded != nil {
			activeStates = append(activeStates, *latestIncluded)
		}
	}

	sort.Slice(allDecs, func(i, j int) bool {
		a, b := allDecs[i].dec, allDecs[j].dec
		if !a.EvaluatedAt.Equal(b.EvaluatedAt) {
			return a.EvaluatedAt.Before(b.EvaluatedAt)
		}
		if a.RunKey != b.RunKey {
			return a.RunKey < b.RunKey
		}
		return a.ToVersion < b.ToVersion
	})

	records := make([]contract.TraceRecord, 0, len(journal)+len(allDecs))
	var seq uint64
	for _, jr := range journal {
		seq++
		records = append(records, contract.TraceRecord{
			Seq:       seq,
			At:        contract.FormatUTC(jr.RecordedAt),
			Kind:      contract.TraceIngress,
			Namespace: jr.Event.Namespace,
			Outcome:   jr.Event.Type,
			InputPins: jr.ContentDigest,
		})
	}
	for _, rd := range allDecs {
		d := rd.dec
		seq++
		records = append(records, contract.TraceRecord{
			Seq:         seq,
			At:          contract.FormatUTC(d.EvaluatedAt),
			Kind:        contract.TraceDecision,
			Namespace:   d.NextState.Namespace,
			RunKey:      d.RunKey,
			Outcome:     string(d.NextState.Status),
			Reason:      d.Reason,
			InputPins:   d.InputDigest,
			StateDigest: d.StateDigest,
		})
	}

	finalDig, err := contract.CanonicalDigest(activeStates)
	if err != nil {
		return contract.TraceDocument{}, err
	}

	return contract.TraceDocument{
		Schema:           contract.SchemaTraceV1,
		CaseID:           opts.CaseID,
		Seed:             opts.Seed,
		RegistryDigest:   regDig,
		Records:          records,
		FinalStateDigest: finalDig,
	}, nil
}

package reducer

import (
	"fmt"
	"slices"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// WorkflowReducer is Eventum's pure, deterministic workflow state transition
// engine implementing contract.Reducer.
type WorkflowReducer struct{}

var _ contract.Reducer = WorkflowReducer{}

// New returns a WorkflowReducer instance.
func New() WorkflowReducer {
	return WorkflowReducer{}
}

// Version implements contract.Reducer.Version.
func (WorkflowReducer) Version() string {
	return VersionV1
}

// Reduce folds a single explicit ReducerInput onto state and produces a
// deterministic Decision with RFC 8785 canonical InputDigest, StateDigest, and
// IntentsDigest.
func (r WorkflowReducer) Reduce(state contract.WorkflowState, input contract.ReducerInput) (contract.Decision, error) {
	if input.Now.IsZero() {
		return contract.Decision{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "reducer input now must be non-zero")
	}
	now := input.Now.UTC()
	stepMap, stepIDs, err := validateDefinitionForReduce(input.Definition, input.Targets)
	if err != nil {
		return contract.Decision{}, err
	}

	inputDigest, err := computeInputDigest(input, now)
	if err != nil {
		return contract.Decision{}, err
	}

	if input.Kind == contract.InputTrigger {
		if state.StateVersion != 0 || state.Status != "" {
			// Duplicate or late trigger on an existing instance is ignored without mutating terminal/live state.
			return r.finalizeIgnored(state, input, inputDigest, now, contract.ReasonLateAfterTerminal, "duplicate trigger on existing workflow instance")
		}
		return r.reduceTrigger(state.TriggerKey, input, stepMap, stepIDs, inputDigest, now)
	}

	if state.StateVersion == 0 || state.RunKey == "" {
		return contract.Decision{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, "non-trigger input requires initialized workflow state")
	}
	if err := verifyPinnedDefinitionAndTargets(state, input.Definition, stepIDs, stepMap, input.Targets); err != nil {
		return contract.Decision{}, err
	}

	next := cloneWorkflowState(state)
	next.StateVersion = state.StateVersion + 1
	next.UpdatedAt = now

	if state.Status.IsTerminal() {
		// Terminal states are strictly immutable (docs/runtime.md §3, C08).
		// If a late observation or operator resolution reports that a previously
		// unresolved external handle finished, remove it from UnresolvedHandles
		// while preserving terminal Status, Members, and zero new starts.
		reason := contract.ReasonLateAfterTerminal
		var audits []contract.AuditRecord
		if input.Kind == contract.InputEffectObservation && input.Observation != nil {
			obs := input.Observation
			if obs.Status.IsTerminal() && obs.Handle != "" {
				next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, obs.Handle)
			}
			audits = append(audits, contract.AuditRecord{
				Namespace:  next.Namespace,
				Principal:  AuthorityPrincipal,
				Action:     "late_observation_ignored",
				SubjectKey: string(next.RunKey),
				Reason:     reason,
				Detail:     fmt.Sprintf("ignored %s on terminal workflow %s", obs.Status, next.Status),
				RecordedAt: now,
			})
		} else if input.Kind == contract.InputEffectEvidence && input.Evidence != nil {
			if input.Evidence.Handle != "" {
				next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, input.Evidence.Handle)
			}
			audits = append(audits, contract.AuditRecord{
				Namespace:  next.Namespace,
				Principal:  AuthorityPrincipal,
				Action:     "late_evidence_ignored",
				SubjectKey: string(next.RunKey),
				Reason:     reason,
				Detail:     fmt.Sprintf("ignored late evidence on terminal workflow %s", next.Status),
				RecordedAt: now,
			})
		} else if input.Kind == contract.InputOperatorResolve && input.OperatorResolution != nil {
			res := input.OperatorResolution
			if m, _, ok := findMemberByEffectKey(next.Members, res.EffectKey); ok && m.Handle != "" {
				next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
			}
			audits = append(audits, contract.AuditRecord{
				Namespace:  next.Namespace,
				Principal:  res.Operator,
				Action:     "late_resolution_ignored",
				SubjectKey: string(res.EffectKey),
				Reason:     reason,
				Detail:     fmt.Sprintf("operator %s reconciled handle on terminal workflow %s", res.Operator, next.Status),
				RecordedAt: now,
			})
		} else {
			audits = append(audits, contract.AuditRecord{
				Namespace:  next.Namespace,
				Principal:  AuthorityPrincipal,
				Action:     "late_input_ignored",
				SubjectKey: string(next.RunKey),
				Reason:     reason,
				Detail:     fmt.Sprintf("ignored %s on terminal workflow %s", input.Kind, next.Status),
				RecordedAt: now,
			})
		}
		return buildDecision(state.StateVersion, next, input, inputDigest, now, decisionArtifacts{
			auditRecords: audits,
			reason:       reason,
			ignored:      true,
		})
	}

	var art decisionArtifacts
	switch input.Kind {
	case contract.InputEffectObservation:
		if err := r.reduceEffectObservation(&next, input, stepMap, stepIDs, now, &art); err != nil {
			return contract.Decision{}, err
		}
	case contract.InputEffectEvidence:
		if err := r.reduceEffectEvidence(&next, input, stepMap, stepIDs, now, &art); err != nil {
			return contract.Decision{}, err
		}
	case contract.InputGuardEvaluation:
		if err := r.reduceGuardEvaluation(&next, input, stepMap, stepIDs, now, &art); err != nil {
			return contract.Decision{}, err
		}
	case contract.InputTimer:
		if err := r.reduceTimer(&next, input, stepMap, stepIDs, now, &art); err != nil {
			return contract.Decision{}, err
		}
	case contract.InputCancel:
		reason := input.Reason
		if reason == "" {
			reason = contract.ReasonCancelled
		}
		r.cancelWorkflow(&next, input.Definition, reason, now, &art)
	case contract.InputOperatorResolve:
		if err := r.reduceOperatorResolve(&next, input, stepMap, stepIDs, now, &art); err != nil {
			return contract.Decision{}, err
		}
	default:
		return contract.Decision{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, fmt.Sprintf("unsupported reducer input kind %q", input.Kind))
	}

	return buildDecision(state.StateVersion, next, input, inputDigest, now, art)
}

func (r WorkflowReducer) finalizeIgnored(state contract.WorkflowState, input contract.ReducerInput, inputDigest contract.Digest, now time.Time, reason contract.ReasonCode, detail string) (contract.Decision, error) {
	next := cloneWorkflowState(state)
	next.StateVersion = state.StateVersion + 1
	next.UpdatedAt = now
	return buildDecision(state.StateVersion, next, input, inputDigest, now, decisionArtifacts{
		auditRecords: []contract.AuditRecord{{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "input_ignored",
			SubjectKey: string(next.RunKey),
			Reason:     reason,
			Detail:     detail,
			RecordedAt: now,
		}},
		reason:  reason,
		ignored: true,
	})
}

func (r WorkflowReducer) reduceTrigger(presetTriggerKey contract.Key, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, inputDigest contract.Digest, now time.Time) (contract.Decision, error) {
	hasEv := input.TriggerEvent != nil
	hasOcc := input.Occurrence != nil
	if hasEv == hasOcc {
		return contract.Decision{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "trigger input requires exactly one of trigger_event or occurrence")
	}

	def := input.Definition
	var ns string
	var triggerKey contract.Key
	var triggerSeq uint64
	var rootID string
	var depth int
	var inputs map[string]any

	if hasEv {
		rec := input.TriggerEvent
		if err := contract.ValidateEvent(rec.Event); err != nil {
			return contract.Decision{}, err
		}
		ns = rec.Event.Namespace
		if presetTriggerKey != "" {
			if err := contract.ValidateKey(presetTriggerKey); err != nil {
				return contract.Decision{}, err
			}
			triggerKey = presetTriggerKey
		} else {
			evKey := rec.EventKey
			if evKey == "" {
				var err error
				evKey, err = contract.EventKey(ns, rec.Event.Source, rec.Event.ID)
				if err != nil {
					return contract.Decision{}, err
				}
			}
			dk, err := contract.DeliveryKey(evKey, def.ID, def.Version)
			if err != nil {
				return contract.Decision{}, err
			}
			triggerKey = dk
		}
		triggerSeq = rec.Seq
		rootID = rec.Lineage.RootID
		if rootID == "" {
			rootID = rec.Event.Correlation
		}
		if rootID == "" {
			rootID = string(triggerKey)
		}
		depth = rec.Lineage.HopCount
		inputs = cloneAnyMap(rec.Event.Data)
	} else {
		occ := input.Occurrence
		if err := contract.ValidateID(occ.Namespace); err != nil {
			return contract.Decision{}, err
		}
		if err := contract.ValidateKey(occ.OccurrenceKey); err != nil {
			return contract.Decision{}, err
		}
		ns = occ.Namespace
		triggerKey = occ.OccurrenceKey
		rootID = string(occ.OccurrenceKey)
	}

	runKey, err := contract.RunKey(ns, def.ID, def.Version, triggerKey)
	if err != nil {
		return contract.Decision{}, err
	}
	defDigest, err := contract.CanonicalDigest(def)
	if err != nil {
		return contract.Decision{}, err
	}

	deadlineAt := now.Add(time.Duration(def.DeadlineS) * time.Second).UTC()
	members := make(map[string]contract.MemberState, len(stepIDs))
	for _, sid := range stepIDs {
		st := stepMap[sid]
		tgt := input.Targets[st.Target]
		reqLevel := tgt.Verify
		if reqLevel == "" {
			reqLevel = contract.VerifyAccepted
		}
		maxAtt := st.Attempts
		if maxAtt < 1 {
			maxAtt = 1
		}
		guardState := ""
		if st.RequiresFresh != nil {
			guardState = "pending_evaluation"
		}
		members[sid] = contract.MemberState{
			StepID:              st.ID,
			MemberID:            st.ID,
			TargetID:            tgt.ID,
			TargetVersion:       tgt.Pipeline,
			TargetContentDigest: tgt.ContentDigest,
			RequiredLevel:       reqLevel,
			Optional:            st.Optional,
			Iteration:           0,
			Attempt:             0,
			MaxAttempts:         maxAtt,
			Status:              contract.EffectPending,
			GuardState:          guardState,
			UpdatedAt:           now,
		}
	}

	next := contract.WorkflowState{
		RunKey:            runKey,
		Namespace:         ns,
		DefinitionID:      def.ID,
		DefinitionVersion: def.Version,
		DefinitionDigest:  defDigest,
		StateVersion:      1,
		Status:            contract.WorkflowWaiting,
		TriggerKey:        triggerKey,
		TriggerSeq:        triggerSeq,
		RootID:            rootID,
		Depth:             depth,
		CreatedAt:         now,
		UpdatedAt:         now,
		DeadlineAt:        deadlineAt,
		Inputs:            inputs,
		Members:           members,
	}

	var art decisionArtifacts
	wfTimerKey, err := contract.TimerKey(ns, contract.TimerWorkflowEnd, string(runKey), 1)
	if err != nil {
		return contract.Decision{}, err
	}
	art.timers = append(art.timers, contract.TimerCommand{
		Op:         "arm",
		TimerKey:   wfTimerKey,
		Namespace:  ns,
		Kind:       contract.TimerWorkflowEnd,
		OwnerKey:   string(runKey),
		Generation: 1,
		DueAt:      deadlineAt,
	})

	if err := r.enqueueEligibleSteps(&next, input, stepMap, stepIDs, now, &art); err != nil {
		return contract.Decision{}, err
	}
	if len(art.commands) > 0 && next.Status == contract.WorkflowWaiting {
		next.Status = contract.WorkflowReady
	}

	return buildDecision(0, next, input, inputDigest, now, art)
}

func (r WorkflowReducer) reduceEffectObservation(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	obs := input.Observation
	if obs == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "effect_observation input requires observation")
	}
	m, mKey, err := matchMemberForInput(next.Members, input.StepID, input.Iteration, input.Attempt, input.EffectKey, obs.EffectKey)
	if err != nil {
		art.ignored = true
		art.reason = contract.ReasonOf(err)
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "observation_rejected",
			SubjectKey: string(next.RunKey),
			Reason:     art.reason,
			Detail:     err.Error(),
			RecordedAt: now,
		})
		return nil
	}

	if m.Status.IsTerminal() {
		art.ignored = true
		art.reason = contract.ReasonLateAfterTerminal
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "late_member_observation",
			SubjectKey: string(m.EffectKey),
			Reason:     art.reason,
			Detail:     fmt.Sprintf("step %s already settled as %s", m.StepID, m.Status),
			RecordedAt: now,
		})
		return nil
	}

	if m.Handle != "" && obs.Handle != "" && obs.Handle != m.Handle {
		art.ignored = true
		art.reason = contract.ReasonReceiptMismatch
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "handle_mismatch",
			SubjectKey: string(m.EffectKey),
			Reason:     art.reason,
			Detail:     fmt.Sprintf("step %s handle mismatch", m.StepID),
			RecordedAt: now,
		})
		return nil
	}
	if obs.Handle != "" {
		m.Handle = obs.Handle
	}
	m.UpdatedAt = now
	wasUnknown := m.Status == contract.EffectUnknown
	prevStatus := m.Status
	prevWFStatus := next.Status

	switch obs.Status {
	case contract.EffectSending, contract.EffectSubmitted, contract.EffectRunning:
		m.Status = obs.Status
		if m.Handle != "" {
			next.UnresolvedHandles = addHandle(next.UnresolvedHandles, m.Handle)
		}
		if next.Status == contract.WorkflowWaiting || next.Status == contract.WorkflowReady {
			next.Status = contract.WorkflowRunning
		}
		next.Members[mKey] = m
		if wasUnknown {
			return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)
		}
		return nil

	case contract.EffectCompleted:
		// Only Executor.Verify via InputEffectEvidence may promote to EffectAccepted.
		m.Status = contract.EffectCompleted
		if m.Handle != "" {
			next.UnresolvedHandles = addHandle(next.UnresolvedHandles, m.Handle)
		}
		if next.Status == contract.WorkflowWaiting || next.Status == contract.WorkflowReady {
			next.Status = contract.WorkflowRunning
		}
		next.Members[mKey] = m
		if prevStatus != contract.EffectCompleted {
			ev, derr := buildInternalEvent(next.Namespace, next.StateVersion, m.EffectKey, contract.TopicEffectCompleted, next.DefinitionID, map[string]any{
				"run_key":    string(next.RunKey),
				"effect_key": string(m.EffectKey),
				"step_id":    m.StepID,
				"attempt":    int64(m.Attempt),
			}, now)
			if derr != nil {
				return derr
			}
			art.derivedEvents = append(art.derivedEvents, ev)
		}
		if wasUnknown {
			return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)
		}
		return nil

	case contract.EffectAccepted:
		// Reject unverified EffectAccepted arriving via raw Observation without Evidence.
		art.ignored = true
		art.reason = contract.ReasonProofMissing
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "unverified_acceptance_rejected",
			SubjectKey: string(m.EffectKey),
			Reason:     contract.ReasonProofMissing,
			Detail:     fmt.Sprintf("step %s acceptance requires verified InputEffectEvidence", m.StepID),
			RecordedAt: now,
		})
		return nil

	case contract.EffectUnknown:
		reason := obs.Reason
		if reason == "" {
			reason = contract.ReasonDispatchUnknown
		}
		m.Status = contract.EffectUnknown
		m.Reason = reason
		if m.Handle != "" {
			next.UnresolvedHandles = addHandle(next.UnresolvedHandles, m.Handle)
		}
		next.Members[mKey] = m
		if next.Status != contract.WorkflowBlocked {
			next.Status = contract.WorkflowUncertain
			next.Reason = reason
		}
		if prevStatus != contract.EffectUnknown {
			ev, derr := buildInternalEvent(next.Namespace, next.StateVersion, m.EffectKey, contract.TopicEffectUnknown, next.DefinitionID, map[string]any{
				"run_key":    string(next.RunKey),
				"effect_key": string(m.EffectKey),
				"step_id":    m.StepID,
				"reason":     string(reason),
			}, now)
			if derr != nil {
				return derr
			}
			art.derivedEvents = append(art.derivedEvents, ev)
		}
		if next.Status == contract.WorkflowUncertain && prevWFStatus != contract.WorkflowUncertain {
			wfEv, derr := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowUncertain, next.DefinitionID, map[string]any{
				"run_key": string(next.RunKey),
				"reason":  string(reason),
			}, now)
			if derr != nil {
				return derr
			}
			art.derivedEvents = append(art.derivedEvents, wfEv)
		}
		return nil

	case contract.EffectRejected:
		reason := obs.Reason
		if reason == "" {
			reason = contract.ReasonRejected
		}
		m.Status = contract.EffectRejected
		m.Reason = reason
		m.NextRetryAt = nil
		if m.Handle != "" {
			next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
		}
		next.Members[mKey] = m
		dlKey, err := deadLetterKey("effect", m.EffectKey, uint64(m.Attempt))
		if err != nil {
			return err
		}
		art.deadLetters = append(art.deadLetters, contract.DeadLetterRecord{
			DeadLetterKey: dlKey,
			Namespace:     next.Namespace,
			Kind:          "effect",
			OriginKey:     m.EffectKey,
			Generation:    uint64(m.Attempt),
			Reason:        reason,
			ErrorKind:     contract.ErrKindPermanent,
			Diagnostic:    fmt.Sprintf("step %s rejected", m.StepID),
			CreatedAt:     now,
		})
		ev, derr := buildInternalEvent(next.Namespace, next.StateVersion, m.EffectKey, contract.TopicEffectRejected, next.DefinitionID, map[string]any{
			"run_key":    string(next.RunKey),
			"effect_key": string(m.EffectKey),
			"step_id":    m.StepID,
			"reason":     string(reason),
		}, now)
		if derr != nil {
			return derr
		}
		art.derivedEvents = append(art.derivedEvents, ev)
		if !m.Optional {
			return r.failWorkflow(next, input.Definition, reason, now, art)
		}
		return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)

	case contract.EffectFailed:
		if obs.ErrorKind == contract.ErrKindUnknown {
			obsCopy := *obs
			obsCopy.Status = contract.EffectUnknown
			inputCopy := input
			inputCopy.Observation = &obsCopy
			return r.reduceEffectObservation(next, inputCopy, stepMap, stepIDs, now, art)
		}
		reason := obs.Reason
		if reason == "" {
			reason = contract.ReasonFailed
		}
		if m.Handle != "" {
			next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
		}
		st := stepMap[m.StepID]
		// Only classified transient errors within MaxAttempts, deadline, and non-blocked state may retry.
		if next.Status != contract.WorkflowBlocked && obs.ErrorKind == contract.ErrKindTransient && m.Attempt < m.MaxAttempts {
			delayS := retryDelaySeconds(st.RetryDelaysS, m.Attempt)
			retryAt := now.Add(time.Duration(delayS) * time.Second).UTC()
			stepDeadline := effectiveStepDeadline(next.CreatedAt, next.DeadlineAt, st)
			if retryAt.Before(stepDeadline) {
				origMember := m
				m.Attempt++
				newEffKey, err := contract.EffectKey(next.RunKey, m.StepID, m.Iteration, m.MemberID, m.Attempt)
				if err != nil {
					return err
				}
				m.EffectKey = newEffKey
				m.Handle = ""
				m.Status = contract.EffectPending
				m.Reason = reason
				m.NextRetryAt = &retryAt
				next.Members[mKey] = m

				tgt := input.Targets[st.Target]
				cmd, err := r.buildEffectCommand(*next, st, tgt, m, retryAt, stepDeadline, nil)
				if err != nil {
					return err
				}
				art.commands = append(art.commands, cmd)

				rtk, err := contract.TimerKey(next.Namespace, contract.TimerRetry, string(newEffKey), uint64(m.Attempt))
				if err != nil {
					return err
				}
				art.timers = append(art.timers, contract.TimerCommand{
					Op:         "arm",
					TimerKey:   rtk,
					Namespace:  next.Namespace,
					Kind:       contract.TimerRetry,
					OwnerKey:   string(newEffKey),
					Generation: uint64(m.Attempt),
					DueAt:      retryAt,
				})
				if wasUnknown {
					if err := r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art); err != nil {
						return err
					}
					if next.Status.IsTerminal() {
						// Restore pre-retry attempt-1 member state cleanly as failed;
						// never leak unstarted attempt-2 into terminal MemberState.
						origMember.Status = contract.EffectFailed
						origMember.NextRetryAt = nil
						origMember.Reason = reason
						next.Members[mKey] = origMember
					}
					return nil
				}
				return nil
			}
			reason = contract.ReasonDeadlineExceeded
		} else if next.Status != contract.WorkflowBlocked && obs.ErrorKind == contract.ErrKindTransient && m.Attempt >= m.MaxAttempts {
			reason = contract.ReasonRetriesExhausted
		}

		m.Status = contract.EffectFailed
		m.Reason = reason
		m.NextRetryAt = nil
		next.Members[mKey] = m
		errKind := obs.ErrorKind
		if errKind == "" {
			errKind = contract.ErrKindPermanent
		}
		dlKey, err := deadLetterKey("effect", m.EffectKey, uint64(m.Attempt))
		if err != nil {
			return err
		}
		art.deadLetters = append(art.deadLetters, contract.DeadLetterRecord{
			DeadLetterKey: dlKey,
			Namespace:     next.Namespace,
			Kind:          "effect",
			OriginKey:     m.EffectKey,
			Generation:    uint64(m.Attempt),
			Reason:        reason,
			ErrorKind:     errKind,
			Diagnostic:    fmt.Sprintf("step %s failed after attempt %d", m.StepID, m.Attempt),
			CreatedAt:     now,
		})
		ev, derr := buildInternalEvent(next.Namespace, next.StateVersion, m.EffectKey, contract.TopicEffectFailed, next.DefinitionID, map[string]any{
			"run_key":    string(next.RunKey),
			"effect_key": string(m.EffectKey),
			"step_id":    m.StepID,
			"reason":     string(reason),
		}, now)
		if derr != nil {
			return derr
		}
		art.derivedEvents = append(art.derivedEvents, ev)
		if !m.Optional {
			return r.failWorkflow(next, input.Definition, reason, now, art)
		}
		return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)

	case contract.EffectCancelled:
		reason := obs.Reason
		if reason == "" {
			reason = contract.ReasonCancelled
		}
		m.Status = contract.EffectCancelled
		m.Reason = reason
		m.NextRetryAt = nil
		if m.Handle != "" {
			next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
		}
		next.Members[mKey] = m
		if !m.Optional {
			return r.failWorkflow(next, input.Definition, reason, now, art)
		}
		return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)

	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, fmt.Sprintf("unsupported observation status %q", obs.Status))
	}
}

func (r WorkflowReducer) reduceEffectEvidence(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	ev := input.Evidence
	if ev == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonProofMissing, "effect_evidence input requires evidence")
	}

	m, mKey, err := matchMemberForInput(next.Members, input.StepID, input.Iteration, input.Attempt, input.EffectKey, ev.EffectKey)
	if err != nil {
		art.ignored = true
		art.reason = contract.ReasonOf(err)
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "evidence_pin_rejected",
			SubjectKey: string(next.RunKey),
			Reason:     art.reason,
			Detail:     err.Error(),
			RecordedAt: now,
		})
		return nil
	}

	// Verify receipt pins strictly (docs/runtime.md §3 Join rule, C04).
	if err := verifyEvidencePins(*next, m, *ev, input.PolicyDigest); err != nil {
		art.ignored = true
		art.reason = contract.ReasonOf(err)
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "evidence_pin_rejected",
			SubjectKey: string(m.EffectKey),
			Reason:     art.reason,
			Detail:     err.Error(),
			RecordedAt: now,
		})
		return nil
	}

	if m.Status.IsTerminal() {
		art.ignored = true
		if m.Status == contract.EffectAccepted && m.ReceiptRef == ev.ReceiptRef && m.OutputDigest == ev.OutputDigest {
			art.reason = contract.ReasonDuplicateEvent
		} else {
			art.reason = contract.ReasonLateAfterTerminal
			art.auditRecords = append(art.auditRecords, contract.AuditRecord{
				Namespace:  next.Namespace,
				Principal:  AuthorityPrincipal,
				Action:     "late_evidence_rejected",
				SubjectKey: string(m.EffectKey),
				Reason:     art.reason,
				Detail:     fmt.Sprintf("step %s already settled as %s", m.StepID, m.Status),
				RecordedAt: now,
			})
		}
		return nil
	}

	return r.applyAcceptedMember(next, mKey, m, *ev, input, stepMap, stepIDs, now, art)
}

func (r WorkflowReducer) applyAcceptedMember(next *contract.WorkflowState, mKey string, m contract.MemberState, ev contract.Evidence, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	artRefStr := ev.ArtifactRef
	if artRefStr == "" {
		artRefStr = ev.ReceiptRef
	}
	m.Status = contract.EffectAccepted
	m.Handle = ev.Handle
	m.ReceiptRef = ev.ReceiptRef
	m.OutputDigest = ev.OutputDigest
	m.ArtifactRef = &contract.ArtifactRef{
		Ref:      artRefStr,
		Digest:   ev.OutputDigest,
		Audience: next.Namespace,
	}
	m.NextRetryAt = nil
	m.Reason = contract.ReasonNone
	m.UpdatedAt = now
	next.Members[mKey] = m
	if ev.Handle != "" {
		next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, ev.Handle)
	}

	if next.Status == contract.WorkflowWaiting || next.Status == contract.WorkflowReady {
		next.Status = contract.WorkflowRunning
	}

	accEv, err := buildInternalEvent(next.Namespace, next.StateVersion, m.EffectKey, contract.TopicEffectAccepted, next.DefinitionID, map[string]any{
		"run_key":       string(next.RunKey),
		"effect_key":    string(m.EffectKey),
		"step_id":       m.StepID,
		"attempt":       int64(m.Attempt),
		"receipt_ref":   ev.ReceiptRef,
		"output_digest": string(ev.OutputDigest),
	}, now)
	if err != nil {
		return err
	}
	art.derivedEvents = append(art.derivedEvents, accEv)

	return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)
}

func (r WorkflowReducer) resolveUncertaintyAndSettle(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	if next.Status == contract.WorkflowBlocked {
		return nil
	}
	if next.Status == contract.WorkflowUncertain && !hasUnknownMember(next.Members) {
		next.Status = contract.WorkflowRunning
		next.Reason = contract.ReasonNone
	}
	if next.Status == contract.WorkflowUncertain || next.Status.IsTerminal() {
		return nil
	}
	if err := r.enqueueEligibleSteps(next, input, stepMap, stepIDs, now, art); err != nil {
		return err
	}
	if next.Status.IsTerminal() {
		return nil
	}
	return r.checkWorkflowSettled(next, input.Definition, stepMap, stepIDs, now, art)
}

func (r WorkflowReducer) reduceGuardEvaluation(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	ge := input.GuardResult
	if ge == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "guard_evaluation input requires guard_result")
	}
	if next.Status == contract.WorkflowBlocked || next.Status == contract.WorkflowUncertain {
		art.ignored = true
		art.reason = next.Reason
		if art.reason == "" {
			art.reason = contract.ReasonClaimStale
		}
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  AuthorityPrincipal,
			Action:     "guard_evaluation_suppressed",
			SubjectKey: string(next.RunKey),
			Reason:     art.reason,
			Detail:     fmt.Sprintf("suppressed guard evaluation %s while workflow status=%s", ge.Outcome, next.Status),
			RecordedAt: now,
		})
		return nil
	}

	var targetSteps []string
	if input.StepID != "" {
		st, ok := stepMap[input.StepID]
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("unknown step %q", input.StepID))
		}
		if st.RequiresFresh != nil && st.RequiresFresh.Graph == ge.GraphID {
			targetSteps = []string{input.StepID}
		}
	} else {
		for _, sid := range stepIDs {
			st := stepMap[sid]
			if st.RequiresFresh != nil && st.RequiresFresh.Graph == ge.GraphID {
				targetSteps = append(targetSteps, sid)
			}
		}
	}

	if len(targetSteps) == 0 {
		art.ignored = true
		art.reason = contract.ReasonNotFound
		return nil
	}

	switch ge.Outcome {
	case contract.GuardAllow:
		if !ge.Fresh {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, "guard outcome allow requires fresh=true")
		}
		cmdBase := len(art.commands)
		timerBase := len(art.timers)
		saved := make(map[string]contract.MemberState, len(targetSteps))
		for _, sid := range targetSteps {
			st := stepMap[sid]
			m := next.Members[sid]
			if m.Attempt > 0 || m.Status.IsTerminal() {
				continue
			}
			if !allPredecessorsAccepted(next.Members, st.After) {
				continue
			}
			orig := m
			m.GuardState = "fresh"
			m.GuardSnapshotDigest = ge.SnapshotDigest
			m.Reason = contract.ReasonNone
			m.UpdatedAt = now
			next.Members[sid] = m

			stopped, err := r.tryEnqueueStep(next, input.Definition, st, input.Targets[st.Target], ge.ClaimPins, now, art, saved, orig, cmdBase, timerBase)
			if err != nil {
				return err
			}
			if stopped {
				return nil
			}
			if st.RequiresFresh != nil && next.Members[sid].Status == contract.EffectPending {
				art.timers = append(art.timers, contract.TimerCommand{
					Op:        "cancel",
					Namespace: next.Namespace,
					Kind:      contract.TimerGuardEnd,
					OwnerKey:  guardOwnerKey(next.RunKey, sid),
				})
			}
		}
		if !next.Status.IsTerminal() && len(art.commands) > 0 && next.Status == contract.WorkflowWaiting {
			next.Status = contract.WorkflowReady
		}
		return r.checkWorkflowSettled(next, input.Definition, stepMap, stepIDs, now, art)

	case contract.GuardWait:
		reason := ge.Reason
		if reason == "" {
			reason = contract.ReasonClaimStale
		}
		updated := false
		for _, sid := range targetSteps {
			st := stepMap[sid]
			m := next.Members[sid]
			if m.Attempt > 0 || m.Status.IsTerminal() {
				continue
			}
			updated = true
			wasWaiting := m.GuardState == "waiting"
			m.GuardState = "waiting"
			m.GuardSnapshotDigest = ge.SnapshotDigest
			m.Reason = reason
			m.UpdatedAt = now
			next.Members[sid] = m

			if !wasWaiting && st.RequiresFresh != nil && st.RequiresFresh.WaitDeadlineS > 0 {
				guardDue := now.Add(time.Duration(st.RequiresFresh.WaitDeadlineS) * time.Second).UTC()
				if next.DeadlineAt.Before(guardDue) {
					guardDue = next.DeadlineAt
				}
				gtk, err := contract.TimerKey(next.Namespace, contract.TimerGuardEnd, guardOwnerKey(next.RunKey, sid), 1)
				if err != nil {
					return err
				}
				art.timers = append(art.timers, contract.TimerCommand{
					Op:         "arm",
					TimerKey:   gtk,
					Namespace:  next.Namespace,
					Kind:       contract.TimerGuardEnd,
					OwnerKey:   guardOwnerKey(next.RunKey, sid),
					Generation: 1,
					DueAt:      guardDue,
				})
			}
		}
		if !updated {
			art.ignored = true
			art.reason = contract.ReasonLateAfterTerminal
			return nil
		}
		for _, rr := range ge.RepairRequests {
			art.repairRequests = append(art.repairRequests, rr)
		}
		if next.Status != contract.WorkflowRunning && next.Status != contract.WorkflowUncertain {
			next.Status = contract.WorkflowWaiting
		}
		next.Reason = reason
		return nil

	case contract.GuardBlocked, contract.GuardQuarantine:
		reason := ge.Reason
		if reason == "" {
			if ge.Outcome == contract.GuardQuarantine || len(ge.RevokedClaims) > 0 {
				reason = contract.ReasonClaimRevoked
			} else {
				reason = contract.ReasonClaimStale
			}
		}
		updated := false
		for _, sid := range targetSteps {
			m := next.Members[sid]
			if m.Status.IsTerminal() {
				continue
			}
			updated = true
			if m.Attempt == 0 || m.Status == contract.EffectPending {
				m.GuardState = string(ge.Outcome)
				m.GuardSnapshotDigest = ge.SnapshotDigest
				m.Reason = reason
				m.UpdatedAt = now
				next.Members[sid] = m
			}
		}
		if !updated {
			art.ignored = true
			art.reason = contract.ReasonLateAfterTerminal
			return nil
		}
		next.Status = contract.WorkflowBlocked
		next.Reason = reason
		r.cancelAllTimers(next, input.Definition, art)
		ev, err := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowBlocked, next.DefinitionID, map[string]any{
			"run_key":       string(next.RunKey),
			"definition_id": next.DefinitionID,
			"reason":        string(reason),
		}, now)
		if err != nil {
			return err
		}
		art.derivedEvents = append(art.derivedEvents, ev)
		return nil

	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, fmt.Sprintf("unsupported guard outcome %q", ge.Outcome))
	}
}

func (r WorkflowReducer) reduceTimer(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, _ []string, now time.Time, art *decisionArtifacts) error {
	tf := input.Timer
	if tf == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "timer input requires timer firing")
	}

	switch tf.Kind {
	case contract.TimerWorkflowEnd:
		if tf.OwnerKey != "" && tf.OwnerKey != string(next.RunKey) {
			art.ignored = true
			art.reason = contract.ReasonReceiptMismatch
			return nil
		}
		r.timeoutWorkflow(next, input.Definition, contract.ReasonDeadlineExceeded, now, art)
		return nil

	case contract.TimerGuardEnd:
		if tf.OwnerKey != "" {
			matched := false
			for sid, st := range stepMap {
				if st.RequiresFresh != nil && guardOwnerKey(next.RunKey, sid) == tf.OwnerKey {
					matched = true
					m := next.Members[sid]
					if m.Attempt > 0 || m.Status.IsTerminal() {
						art.ignored = true
						art.reason = contract.ReasonLateAfterTerminal
						return nil
					}
					break
				}
			}
			if !matched {
				art.ignored = true
				art.reason = contract.ReasonReceiptMismatch
				return nil
			}
		}
		r.timeoutWorkflow(next, input.Definition, contract.ReasonDeadlineExceeded, now, art)
		return nil

	case contract.TimerStepEnd:
		if tf.OwnerKey != "" {
			matchedActive := false
			for sid, m := range next.Members {
				if string(m.EffectKey) == tf.OwnerKey || sid == tf.OwnerKey {
					if m.Attempt > 0 && !m.Status.IsTerminal() {
						matchedActive = true
					}
					break
				}
			}
			if !matchedActive {
				art.ignored = true
				art.reason = contract.ReasonLateAfterTerminal
				return nil
			}
		}
		r.timeoutWorkflow(next, input.Definition, contract.ReasonDeadlineExceeded, now, art)
		return nil

	case contract.TimerRetry:
		stepID := input.StepID
		if stepID == "" {
			for sid, m := range next.Members {
				if string(m.EffectKey) == tf.OwnerKey {
					stepID = sid
					break
				}
			}
		}
		m, ok := next.Members[stepID]
		if !ok || m.Status != contract.EffectPending || m.NextRetryAt == nil {
			art.ignored = true
			art.reason = contract.ReasonLateAfterTerminal
			return nil
		}
		m.NextRetryAt = nil
		m.UpdatedAt = now
		next.Members[stepID] = m
		return nil

	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, fmt.Sprintf("unsupported workflow timer kind %q", tf.Kind))
	}
}

func (r WorkflowReducer) reduceOperatorResolve(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	res := input.OperatorResolution
	if res == nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "operator_resolve requires operator_resolution")
	}
	if res.Operator == "" || res.Justification == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonUnauthorized, "operator resolution requires operator and justification")
	}
	m, mKey, err := matchMemberForInput(next.Members, input.StepID, input.Iteration, input.Attempt, res.EffectKey, res.EffectKey)
	if err != nil {
		return err
	}
	if m.Status.IsTerminal() {
		art.ignored = true
		art.reason = contract.ReasonLateAfterTerminal
		art.auditRecords = append(art.auditRecords, contract.AuditRecord{
			Namespace:  next.Namespace,
			Principal:  res.Operator,
			Action:     "late_operator_resolve_rejected",
			SubjectKey: string(m.EffectKey),
			Reason:     art.reason,
			Detail:     fmt.Sprintf("step %s already settled as %s", m.StepID, m.Status),
			RecordedAt: now,
		})
		return nil
	}

	art.auditRecords = append(art.auditRecords, contract.AuditRecord{
		Namespace:  next.Namespace,
		Principal:  res.Operator,
		Action:     "operator_resolve",
		SubjectKey: string(m.EffectKey),
		Reason:     contract.ReasonOperatorResolution,
		Detail:     fmt.Sprintf("target_status=%s justification=%s", res.TargetStatus, res.Justification),
		RecordedAt: now,
	})

	switch res.TargetStatus {
	case "accepted":
		if res.Evidence == nil || !res.Evidence.Verified {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonProofMissing, "operator acceptance resolution requires verified Evidence")
		}
		if err := verifyEvidencePins(*next, m, *res.Evidence, input.PolicyDigest); err != nil {
			return err
		}
		return r.applyAcceptedMember(next, mKey, m, *res.Evidence, input, stepMap, stepIDs, now, art)

	case "failed", "obsolete":
		m.Status = contract.EffectFailed
		m.Reason = contract.ReasonOperatorResolution
		if m.Handle != "" {
			next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
		}
		next.Members[mKey] = m
		if !m.Optional {
			return r.failWorkflow(next, input.Definition, contract.ReasonOperatorResolution, now, art)
		}
		return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)

	case "cancelled":
		m.Status = contract.EffectCancelled
		m.Reason = contract.ReasonOperatorResolution
		if m.Handle != "" {
			next.UnresolvedHandles = removeHandle(next.UnresolvedHandles, m.Handle)
		}
		next.Members[mKey] = m
		if !m.Optional {
			r.cancelWorkflow(next, input.Definition, contract.ReasonOperatorResolution, now, art)
			return nil
		}
		return r.resolveUncertaintyAndSettle(next, input, stepMap, stepIDs, now, art)

	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, fmt.Sprintf("invalid operator target_status %q", res.TargetStatus))
	}
}

func (r WorkflowReducer) enqueueEligibleSteps(next *contract.WorkflowState, input contract.ReducerInput, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	cmdBase := len(art.commands)
	timerBase := len(art.timers)
	saved := make(map[string]contract.MemberState, len(stepIDs))

	for _, sid := range stepIDs {
		st := stepMap[sid]
		m := next.Members[sid]
		if m.Attempt > 0 || m.Status.IsTerminal() {
			continue
		}
		if !allPredecessorsAccepted(next.Members, st.After) {
			continue
		}
		if st.RequiresFresh != nil {
			if m.GuardState == "" {
				m.GuardState = "pending_evaluation"
				m.UpdatedAt = now
				next.Members[sid] = m
			}
			continue
		}
		stopped, err := r.tryEnqueueStep(next, input.Definition, st, input.Targets[st.Target], nil, now, art, saved, m, cmdBase, timerBase)
		if err != nil {
			return err
		}
		if stopped {
			return nil
		}
	}
	return nil
}

func (r WorkflowReducer) tryEnqueueStep(
	next *contract.WorkflowState,
	def contract.WorkflowSpec,
	st contract.StepSpec,
	tgt contract.TargetSpec,
	claimPins map[string]contract.ClaimPin,
	now time.Time,
	art *decisionArtifacts,
	saved map[string]contract.MemberState,
	origMember contract.MemberState,
	cmdBase, timerBase int,
) (bool, error) {
	if err := r.enqueueSingleStep(next, st, tgt, claimPins, now, art); err != nil {
		if contract.IsKind(err, contract.ErrKindInvalid) || contract.IsKind(err, contract.ErrKindDenied) {
			// Permanent input/audience failure -> fail closed with step-distinct dead letter (C08, C14).
			reason := contract.ReasonOf(err)
			if reason == "" {
				reason = contract.ReasonMissingReference
			}
			originKey, kerr := contract.EffectKey(next.RunKey, st.ID, 0, st.ID, 1)
			if kerr != nil {
				originKey = next.RunKey
			}
			dlKey, derr := deadLetterKey("effect", originKey, uint64(next.StateVersion+1))
			if derr != nil {
				return false, derr
			}
			art.deadLetters = append(art.deadLetters, contract.DeadLetterRecord{
				DeadLetterKey: dlKey,
				Namespace:     next.Namespace,
				Kind:          "effect",
				OriginKey:     originKey,
				Generation:    uint64(next.StateVersion + 1),
				Reason:        reason,
				ErrorKind:     contract.ErrorKindOf(err),
				Diagnostic:    fmt.Sprintf("step %s permanent input error", st.ID),
				CreatedAt:     now,
			})

			m := next.Members[st.ID]
			m.Status = contract.EffectFailed
			m.Reason = reason
			m.UpdatedAt = now
			if !m.Optional {
				// Roll back tentative start commands/members from earlier steps in this batch.
				for prevSID, prevMember := range saved {
					next.Members[prevSID] = prevMember
				}
				art.commands = art.commands[:cmdBase]
				art.timers = art.timers[:timerBase]
				next.Members[st.ID] = m
				return true, r.failWorkflow(next, def, reason, now, art)
			}
			next.Members[st.ID] = m
			return false, nil
		}
		return false, err
	}
	saved[st.ID] = origMember
	return false, nil
}

func (r WorkflowReducer) enqueueSingleStep(next *contract.WorkflowState, st contract.StepSpec, tgt contract.TargetSpec, claimPins map[string]contract.ClaimPin, now time.Time, art *decisionArtifacts) error {
	m := next.Members[st.ID]
	predRefs := make(map[string]contract.ArtifactRef, len(st.After))
	for _, predID := range st.After {
		pm, ok := next.Members[predID]
		if !ok || pm.Status != contract.EffectAccepted || pm.ArtifactRef == nil {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("step %q predecessor %q is not accepted", st.ID, predID))
		}
		predRefs[predID] = *pm.ArtifactRef
	}

	mappedInputs, mappedRefs, err := MapStepInputs(st, next.Inputs, predRefs, next.Namespace)
	if err != nil {
		return err
	}

	effKey, err := contract.EffectKey(next.RunKey, st.ID, m.Iteration, m.MemberID, 1)
	if err != nil {
		return err
	}
	m.Attempt = 1
	m.EffectKey = effKey
	m.Status = contract.EffectPending
	m.NextRetryAt = nil
	m.Reason = contract.ReasonNone
	m.UpdatedAt = now
	next.Members[st.ID] = m

	deadline := effectiveStepDeadline(next.CreatedAt, next.DeadlineAt, st)
	cmd := contract.EffectCommand{
		EffectKey:       effKey,
		RunKey:          next.RunKey,
		Namespace:       next.Namespace,
		StepID:          st.ID,
		Iteration:       m.Iteration,
		MemberID:        m.MemberID,
		Attempt:         1,
		Target:          tgt,
		Inputs:          mappedInputs,
		PredecessorRefs: mappedRefs,
		ClaimPins:       cloneClaimPins(claimPins),
		NotBefore:       now,
		DeadlineAt:      deadline,
	}
	art.commands = append(art.commands, cmd)
	return nil
}

func (r WorkflowReducer) buildEffectCommand(state contract.WorkflowState, st contract.StepSpec, tgt contract.TargetSpec, m contract.MemberState, notBefore, deadline time.Time, claimPins map[string]contract.ClaimPin) (contract.EffectCommand, error) {
	predRefs := make(map[string]contract.ArtifactRef, len(st.After))
	for _, predID := range st.After {
		pm := state.Members[predID]
		if pm.ArtifactRef != nil {
			predRefs[predID] = *pm.ArtifactRef
		}
	}
	mappedInputs, mappedRefs, err := MapStepInputs(st, state.Inputs, predRefs, state.Namespace)
	if err != nil {
		return contract.EffectCommand{}, err
	}
	return contract.EffectCommand{
		EffectKey:       m.EffectKey,
		RunKey:          state.RunKey,
		Namespace:       state.Namespace,
		StepID:          st.ID,
		Iteration:       m.Iteration,
		MemberID:        m.MemberID,
		Attempt:         m.Attempt,
		Target:          tgt,
		Inputs:          mappedInputs,
		PredecessorRefs: mappedRefs,
		ClaimPins:       cloneClaimPins(claimPins),
		NotBefore:       notBefore,
		DeadlineAt:      deadline,
	}, nil
}

func (r WorkflowReducer) checkWorkflowSettled(next *contract.WorkflowState, def contract.WorkflowSpec, stepMap map[string]contract.StepSpec, stepIDs []string, now time.Time, art *decisionArtifacts) error {
	reason, blocked, err := requiredStepBlockedByPredecessor(next.Members, stepMap, stepIDs)
	if err != nil {
		return err
	}
	if blocked {
		return r.failWorkflow(next, def, reason, now, art)
	}
	for _, sid := range stepIDs {
		m := next.Members[sid]
		if m.Optional {
			continue
		}
		if m.Status != contract.EffectAccepted {
			return nil
		}
	}

	stripTerminalArtifacts(art)
	next.Status = contract.WorkflowSucceeded
	next.Reason = contract.ReasonNone
	r.cancelAllTimers(next, def, art)

	ev, err := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowSucceeded, next.DefinitionID, map[string]any{
		"run_key":            string(next.RunKey),
		"definition_id":      next.DefinitionID,
		"definition_version": int64(next.DefinitionVersion),
	}, now)
	if err != nil {
		return err
	}
	art.derivedEvents = append(art.derivedEvents, ev)
	return nil
}

func stripTerminalArtifacts(art *decisionArtifacts) {
	art.commands = nil
	if len(art.timers) == 0 {
		return
	}
	kept := art.timers[:0]
	for _, tc := range art.timers {
		if tc.Op != "arm" {
			kept = append(kept, tc)
		}
	}
	art.timers = kept
}

func (r WorkflowReducer) failWorkflow(next *contract.WorkflowState, def contract.WorkflowSpec, reason contract.ReasonCode, now time.Time, art *decisionArtifacts) error {
	stripTerminalArtifacts(art)
	next.Status = contract.WorkflowFailed
	next.Reason = reason
	r.issueBestEffortCancellations(next, reason, art)
	r.cancelAllTimers(next, def, art)

	ev, err := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowFailed, next.DefinitionID, map[string]any{
		"run_key":            string(next.RunKey),
		"definition_id":      next.DefinitionID,
		"definition_version": int64(next.DefinitionVersion),
		"reason":             string(reason),
	}, now)
	if err != nil {
		return err
	}
	art.derivedEvents = append(art.derivedEvents, ev)
	return nil
}

func (r WorkflowReducer) cancelWorkflow(next *contract.WorkflowState, def contract.WorkflowSpec, reason contract.ReasonCode, now time.Time, art *decisionArtifacts) {
	stripTerminalArtifacts(art)
	next.Status = contract.WorkflowCancelled
	next.Reason = reason
	r.issueBestEffortCancellations(next, reason, art)
	r.cancelAllTimers(next, def, art)
	if ev, err := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowCancelled, next.DefinitionID, map[string]any{
		"run_key":       string(next.RunKey),
		"definition_id": next.DefinitionID,
		"reason":        string(reason),
	}, now); err == nil {
		art.derivedEvents = append(art.derivedEvents, ev)
	}
}

func (r WorkflowReducer) timeoutWorkflow(next *contract.WorkflowState, def contract.WorkflowSpec, reason contract.ReasonCode, now time.Time, art *decisionArtifacts) {
	stripTerminalArtifacts(art)
	next.Status = contract.WorkflowTimedOut
	next.Reason = reason
	r.issueBestEffortCancellations(next, reason, art)
	r.cancelAllTimers(next, def, art)
	if ev, err := buildInternalEvent(next.Namespace, next.StateVersion, next.RunKey, contract.TopicWorkflowTimedOut, next.DefinitionID, map[string]any{
		"run_key":       string(next.RunKey),
		"definition_id": next.DefinitionID,
		"reason":        string(reason),
	}, now); err == nil {
		art.derivedEvents = append(art.derivedEvents, ev)
	}
}

func (r WorkflowReducer) issueBestEffortCancellations(next *contract.WorkflowState, reason contract.ReasonCode, art *decisionArtifacts) {
	keys := make([]string, 0, len(next.Members))
	for k := range next.Members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		m := next.Members[k]
		if m.Handle != "" && !m.Status.IsTerminal() {
			art.cancellations = append(art.cancellations, contract.CancelCommand{
				EffectKey: m.EffectKey,
				Handle:    m.Handle,
				TargetID:  m.TargetID,
				Reason:    reason,
			})
			next.UnresolvedHandles = addHandle(next.UnresolvedHandles, m.Handle)
		}
	}
}

func (r WorkflowReducer) cancelAllTimers(next *contract.WorkflowState, def contract.WorkflowSpec, art *decisionArtifacts) {
	art.timers = append(art.timers, contract.TimerCommand{
		Op:        "cancel",
		Namespace: next.Namespace,
		Kind:      contract.TimerWorkflowEnd,
		OwnerKey:  string(next.RunKey),
	})
	stepIDs := make([]string, 0, len(def.Steps))
	for _, st := range def.Steps {
		if st.RequiresFresh != nil {
			stepIDs = append(stepIDs, st.ID)
		}
	}
	slices.Sort(stepIDs)
	for _, sid := range stepIDs {
		art.timers = append(art.timers, contract.TimerCommand{
			Op:        "cancel",
			Namespace: next.Namespace,
			Kind:      contract.TimerGuardEnd,
			OwnerKey:  guardOwnerKey(next.RunKey, sid),
		})
	}
}

package supervisor

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/eventum/treewatch"
)

// Reconciler drives deterministic periodic observation and bounded WatchPort
// remediation across reviewwatch, dispatchwatch, accordwatch, and treewatch.
type Reconciler struct {
	cfg         Config
	store       *Store
	limiter     *RateLimiter
	rw          *reviewwatch.Reconciler
	rwBuf       *rwBufferedStore
	shadowRW    *reviewwatch.Reconciler
	shadowRWBuf *rwBufferedStore

	tickMu      sync.Mutex
	pendingHook sync.Mutex
	rwEmissions []rwEmittedAction
}

type rwEmittedAction struct {
	ob      reviewwatch.ReviewObligation
	probeID string
}

type observedConditionState struct {
	Generation  uint64 `json:"generation"`
	Epoch       uint64 `json:"epoch"`
	State       string `json:"state"`
	HeldReady   bool   `json:"held_ready,omitempty"`
	LeaseActive bool   `json:"lease_active,omitempty"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	ChangedAt   int64  `json:"changed_at"`
	BoardSeq    uint64 `json:"board_seq"`
}

type bridgeOutcomeTrack struct {
	PendingEffectKey string `json:"pending_effect_key,omitempty"`
	LastFailed       bool   `json:"last_failed,omitempty"`
	LastAttemptAt    int64  `json:"last_attempt_at,omitempty"`
}

// NewReconciler constructs a Supervisor Reconciler bound to store and cfg.WatchPort.
func NewReconciler(store *Store, cfg Config) (*Reconciler, error) {
	if store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor reconciler requires non-nil Store")
	}
	if cfg.WatchPort == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor reconciler requires non-nil WatchPort")
	}
	cfg.normalize()

	rec := &Reconciler{
		cfg:     cfg,
		store:   store,
		limiter: NewRateLimiter(cfg.PerSwarmRatePerMin, cfg.GlobalRatePerMin, store),
	}

	newRW := func(rwStore reviewwatch.Store) (*reviewwatch.Reconciler, error) {
		return reviewwatch.NewReconciler(reviewwatch.Config{
			Clock:                  cfg.Clock,
			Store:                  rwStore,
			Port:                   nil, // Never invoke ReviewPort directly; supervisor routes effects over WatchPort.
			ProbeInitialInterval:   cfg.ReviewProbeInitial,
			MaxProbesPerAssignment: cfg.ReviewMaxProbes,
			BackoffMultiplier:      2,
			ProbeHook: func(_ context.Context, ob reviewwatch.ReviewObligation, probeID string) error {
				rec.pendingHook.Lock()
				rec.rwEmissions = append(rec.rwEmissions, rwEmittedAction{ob: ob, probeID: probeID})
				rec.pendingHook.Unlock()
				return nil
			},
		})
	}
	rec.rwBuf = newRWBufferedStore(store.ReviewWatchStore())
	rwRec, err := newRW(rec.rwBuf)
	if err != nil {
		return nil, err
	}
	rec.rw = rwRec

	rec.shadowRWBuf = newRWBufferedStore(store.ShadowReviewWatchStore())
	shadowRWRec, err := newRW(rec.shadowRWBuf)
	if err != nil {
		return nil, err
	}
	rec.shadowRW = shadowRWRec
	return rec, nil
}

// Store returns the reconciler's backing Store.
func (r *Reconciler) Store() *Store {
	return r.store
}

// Run executes Tick repeatedly at cfg.Interval until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := r.Tick(ctx); err != nil && ctx.Err() != nil {
		return nil
	}
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_, _ = r.Tick(ctx)
		}
	}
}

// Tick executes one complete, failure-independent reconciliation pass across all
// watched swarms, obligations, lineage edges, and bridge status.
func (r *Reconciler) Tick(ctx context.Context) (TickResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.tickMu.Lock()
	defer r.tickMu.Unlock()

	now := r.cfg.Clock.Now().UTC()
	ctrl, err := r.store.GetControlState(ctx)
	if err != nil {
		return TickResult{}, err
	}

	tickNum := ctrl.TickCount + 1
	shadow := ctrl.ShadowMode
	paused := ctrl.Paused

	res := TickResult{
		Tick:        tickNum,
		LeaseEpoch:  ctrl.LeaseEpoch,
		ShadowMode:  shadow,
		Paused:      paused,
		SwarmErrors: make(map[string]string),
	}

	swSnap, err := r.cfg.WatchPort.ListSwarms(ctx)
	if err != nil {
		msg := err.Error()
		res.Errors = append(res.Errors, msg)
		act := classifyWatchErrorAction(err, "list_swarms_failed")
		rc := string(contract.ReasonOf(err))
		status := watchHTTPStatus(err)
		errCode := watchErrorCode(err)
		r.logPollFailureIfChanged(ctx, tickNum, "list_swarms", act, rc, status, errCode, shadow, now, &res)
		_ = r.store.RecordTickMetadata(ctx, tickNum, now, msg)
		return res, err
	}
	r.clearPollFailureState(ctx, "list_swarms", now)

	swarms := slices.Clone(swSnap.Swarms)
	slices.SortFunc(swarms, func(a, b nectere.WatchSwarmSummary) int {
		return strings.Compare(a.SwarmID, b.SwarmID)
	})
	res.SwarmsObserved = len(swarms)
	activeIDs := make(map[string]bool, len(swarms))
	for _, sw := range swarms {
		activeIDs[sw.SwarmID] = true
	}
	_ = r.store.MarkAbsentSwarms(ctx, activeIDs)

	var childObs []treewatch.ChildObservation
	var aggBridgeConfigured bool
	var aggBridge nectere.WatchBridgeStatus
	var aggOnlinePeers int
	var aggActiveRemoteTasks int
	var primaryRemoteSwarm string

	for _, sw := range swarms {
		obSnap, obErr := r.cfg.WatchPort.ListObligations(ctx, sw.SwarmID)
		if obErr != nil {
			errMsg := fmt.Sprintf("%s: %v", sw.SwarmID, obErr)
			res.SwarmErrors[sw.SwarmID] = obErr.Error()
			res.Errors = append(res.Errors, errMsg)
			if _, lerr := r.logDecision(ctx, DecisionLogEntry{
				RecordedAt:  now.Format(sqliteTimeFormat),
				Tick:        tickNum,
				SwarmID:     sw.SwarmID,
				Watcher:     WatcherSupervisor,
				Action:      classifyWatchErrorAction(obErr, "list_obligations_failed"),
				ReasonCode:  string(contract.ReasonOf(obErr)),
				Shadow:      shadow,
				Dispatched:  false,
				PayloadJSON: mustPayloadJSON(map[string]any{"http_status": watchHTTPStatus(obErr), "error": watchErrorCode(obErr)}),
			}); lerr == nil {
				res.DecisionsLogged++
			}
			continue
		}

		_ = r.store.SaveSwarmSnapshot(ctx, SwarmSummary{
			SwarmID:         sw.SwarmID,
			Status:          obSnap.Status,
			Paused:          obSnap.Paused,
			Depth:           sw.Depth,
			ParentSwarmID:   sw.ParentSwarmID,
			BridgeState:     obSnap.Bridge.State,
			ObligationCount: len(obSnap.Obligations),
			LastSeenAt:      now.Format(sqliteTimeFormat),
		})

		if obSnap.Bridge.Configured {
			aggBridgeConfigured = true
			aggBridge = mergeBridgeStatus(aggBridge, obSnap.Bridge)
			if strings.EqualFold(obSnap.Bridge.State, "connected") || strings.EqualFold(obSnap.Bridge.State, "healthy") {
				aggOnlinePeers = 1
			}
		}

		readyFrontierCount := countReadyUnleased(obSnap.Obligations)
		activeLeasesCount := countActiveLeases(obSnap.Obligations)

		var hasUnresolvedAttention, hasDeadLetter, hasHeldObligation bool
		var openObsCount int

		swVerified := sw
		swVerified.ParentSwarmID = verifiedParentSwarm(sw.SwarmID, sw.ParentSwarmID, swSnap.LineageEdges)

		for _, ob := range obSnap.Obligations {
			res.ObligationsChecked++
			watcherKind := classifyObligationWatcher(ob)
			if watcherKind == WatcherBridgeWatch {
				// Bridge health is aggregated from obSnap.Bridge and reconciled once via reconcileBridgeWatch.
				continue
			}
			if !isTerminalWatchState(ob.State) {
				openObsCount++
				if ob.Transport == "remote_comlink" || ob.Orphaned {
					aggActiveRemoteTasks++
					if primaryRemoteSwarm == "" {
						primaryRemoteSwarm = sw.SwarmID
					}
				}
			}
			if ob.SafetyHold || strings.EqualFold(ob.State, "escalated") || strings.EqualFold(ob.State, "needs_attention") {
				hasUnresolvedAttention = true
			}
			if strings.EqualFold(ob.State, "dead_letter") {
				hasDeadLetter = true
			}
			if latched, _ := r.store.IsDeadLetterLatched(ctx, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch); latched {
				hasDeadLetter = true
			}

			obsTrack, trackErr := r.updateObservedCondition(ctx, sw.SwarmID, ob, now)
			if trackErr != nil {
				res.SwarmErrors[sw.SwarmID] = trackErr.Error()
				res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, ob.ObligationID, trackErr))
				continue
			}

			switch watcherKind {
			case WatcherReviewWatch:
				r.reconcileReviewObligation(ctx, tickNum, swVerified, obSnap, ob, obsTrack, shadow, paused, now, &res)
			case WatcherAccordWatch:
				r.reconcileAccordObligation(ctx, tickNum, swVerified, ob, obsTrack, shadow, paused, now, &res)
			default:
				if ob.HeldReady {
					hasHeldObligation = true
				}
				r.reconcileDispatchObligation(ctx, tickNum, swVerified, obSnap, ob, obsTrack, readyFrontierCount, activeLeasesCount, shadow, paused, now, &res)
			}
		}

		if obSnap.HeldReadyCount > 0 && !hasHeldObligation {
			synthOb := nectere.WatchObligation{
				ObligationID: obligationIDForKey("held_frontier:" + sw.SwarmID),
				Class:        "held_frontier",
				State:        "waiting_hold",
				HeldReady:    true,
			}
			res.ObligationsChecked++
			openObsCount++
			if latched, _ := r.store.IsDeadLetterLatched(ctx, sw.SwarmID, synthOb.ObligationID, synthOb.Generation, synthOb.Epoch); latched {
				hasDeadLetter = true
			}
			obsTrack, trackErr := r.updateObservedCondition(ctx, sw.SwarmID, synthOb, now)
			if trackErr != nil {
				res.SwarmErrors[sw.SwarmID] = trackErr.Error()
				res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, synthOb.ObligationID, trackErr))
			} else {
				r.reconcileDispatchObligation(ctx, tickNum, swVerified, obSnap, synthOb, obsTrack, readyFrontierCount, activeLeasesCount, shadow, paused, now, &res)
			}
		} else {
			r.resetSyntheticHeldFrontierIfPresent(ctx, sw.SwarmID, shadow, now)
		}

		if sw.Depth >= 1 {
			boardSeq, _ := r.updateSwarmBoardSeq(ctx, sw.SwarmID, obSnap, now)
			childObs = append(childObs, treewatch.ChildObservation{
				ChildSwarmID:           sw.SwarmID,
				ClaimedParentSwarmID:   sw.ParentSwarmID,
				Depth:                  sw.Depth,
				BoardSeq:               boardSeq,
				HasUnresolvedAttention: hasUnresolvedAttention,
				HasDeadLetter:          hasDeadLetter,
				CoordinatorWaiting:     obSnap.Paused || strings.EqualFold(obSnap.Status, "waiting") || strings.EqualFold(obSnap.Status, "stalled"),
				OpenObligations:        openObsCount,
				Terminal:               isTerminalWatchState(obSnap.Status),
			})
		}
	}

	r.reconcileTreeLineage(ctx, tickNum, swSnap.LineageEdges, childObs, shadow, paused, now, &res)
	if aggBridgeConfigured {
		r.reconcileBridgeWatch(ctx, tickNum, aggBridge, aggOnlinePeers, aggActiveRemoteTasks, primaryRemoteSwarm, shadow, paused, now, &res)
	}

	lastErr := ""
	if len(res.Errors) > 0 {
		lastErr = strings.Join(res.Errors, "; ")
	}
	if err := r.store.RecordTickMetadata(ctx, tickNum, now, lastErr); err != nil {
		return res, err
	}
	return res, nil
}

func (r *Reconciler) reconcileReviewObligation(
	ctx context.Context,
	tick uint64,
	sw nectere.WatchSwarmSummary,
	obSnap nectere.WatchObligationsSnapshot,
	ob nectere.WatchObligation,
	obsTrack observedConditionState,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) {
	ev := buildReviewEventFromWatch(sw.SwarmID, obSnap, ob, obsTrack, now)

	rwRec, rwBuf := r.rw, r.rwBuf
	if shadow {
		rwRec, rwBuf = r.shadowRW, r.shadowRWBuf
	}
	rwBuf.Reset()
	defer rwBuf.Reset()

	r.pendingHook.Lock()
	r.rwEmissions = nil
	r.pendingHook.Unlock()

	_, rwDec, err := rwRec.ProcessSingleEvent(ctx, ev)
	r.pendingHook.Lock()
	probed := slices.Clone(r.rwEmissions)
	r.rwEmissions = nil
	r.pendingHook.Unlock()

	if err != nil {
		res.SwarmErrors[sw.SwarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, ob.ObligationID, err))
		return
	}

	blocked := false
	for _, p := range probed {
		effKey := fmt.Sprintf("rw_probe_%s", p.probeID)
		_, rl := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, WatcherReviewWatch,
			"probe_review", string(rwDec.ReasonCode), effKey, TargetProbe, sw.ParentSwarmID,
			map[string]any{"probe_id": p.probeID, "state": string(rwDec.State)},
			shadow, paused, now, res)
		if paused || (!shadow && rl) {
			blocked = true
		}
	}

	switch rwDec.Action {
	case "shadow_recommend_repair":
		effKey := rwDec.EffectKey
		if effKey == "" {
			effKey = fmt.Sprintf("rw_repair_%s_%s_%d_%d", sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch)
		}
		effReason := string(rwDec.ReasonCode)
		if effReason == string(contract.ReasonCapabilityMissing) && ob.ReasonCode != "" {
			effReason = ob.ReasonCode
		}
		var rl bool
		if ob.ProbeEligible || ob.Orphaned || ob.ConfirmedLoss {
			_, rl = r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, WatcherReviewWatch,
				"probe_review_repair", effReason, effKey, TargetProbe, sw.ParentSwarmID,
				map[string]any{"state": string(rwDec.State), "confirmed_loss": ob.ConfirmedLoss, "reviewwatch_reason": string(rwDec.ReasonCode)},
				shadow, paused, now, res)
		} else {
			_, rl = r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, WatcherReviewWatch,
				"escalate_review", effReason, effKey, TargetEscalate, sw.ParentSwarmID,
				map[string]any{"state": string(rwDec.State), "reviewwatch_reason": string(rwDec.ReasonCode)},
				shadow, paused, now, res)
		}
		if paused || (!shadow && rl) {
			blocked = true
		}
	default:
		if rwDec.NeedsAttention && rwDec.State == reviewwatch.StateNeedsAttention && len(probed) == 0 {
			effKey := fmt.Sprintf("rw_esc_%s_%s_%d_%d", sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch)
			_, rl := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, WatcherReviewWatch,
				"escalate_review", string(rwDec.ReasonCode), effKey, TargetEscalate, sw.ParentSwarmID,
				map[string]any{"state": string(rwDec.State)},
				shadow, paused, now, res)
			if paused || (!shadow && rl) {
				blocked = true
			}
		} else if len(probed) == 0 && (rwDec.State == reviewwatch.StateSafetyHold || rwDec.Action == "noop_terminal") {
			r.logStateChangeIfChanged(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
				WatcherReviewWatch, rwDec.Action, string(rwDec.ReasonCode), shadow, now, res)
		}
	}

	if !blocked {
		if cerr := rwBuf.Commit(ctx); cerr != nil {
			res.SwarmErrors[sw.SwarmID] = cerr.Error()
			res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, ob.ObligationID, cerr))
		}
	}
}

func (r *Reconciler) reconcileDispatchObligation(
	ctx context.Context,
	tick uint64,
	sw nectere.WatchSwarmSummary,
	obSnap nectere.WatchObligationsSnapshot,
	ob nectere.WatchObligation,
	obsTrack observedConditionState,
	readyFrontierCount, activeLeasesCount int,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) {
	prefix := "dw|"
	if shadow {
		prefix = "shadow:dw|"
	}
	stateKey := prefix + sw.SwarmID + "|" + ob.ObligationID

	var prev dispatchwatch.State
	_, err := r.store.LoadWatcherState(ctx, stateKey, &prev)
	if err != nil {
		res.SwarmErrors[sw.SwarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, ob.ObligationID, err))
		return
	}

	unleased := !ob.LeaseActive && isUnleasedWatchState(ob.State)
	activeLeases := activeLeasesCount
	if ob.Orphaned || unleased {
		activeLeases = 0
	} else if activeLeases == 0 && !isTerminalWatchState(ob.State) && (strings.EqualFold(ob.State, "running") || ob.LeaseActive) {
		activeLeases = 1
	}

	var heldReadyCount int
	if ob.HeldReady {
		heldReadyCount = max(obSnap.HeldReadyCount, 1)
	}
	var leasedAt time.Time
	if ob.LeasedAtUnix > 0 {
		leasedAt = time.Unix(ob.LeasedAtUnix, 0).UTC()
	}
	observedAt := time.Unix(obsTrack.ChangedAt, 0).UTC()
	if ob.HeldReady && !ob.Orphaned && !ob.LeaseActive {
		// Idle timer for held_frontier_idle starts when the frontier becomes idle, not when the task entered waiting_hold.
		observedAt = now
	}

	in := dispatchwatch.Input{
		SwarmID:             sw.SwarmID,
		ObligationID:        ob.ObligationID,
		Generation:          ob.Generation,
		Epoch:               ob.Epoch,
		Now:                 now,
		CompletedOrTerminal: isTerminalWatchState(ob.State) || ob.SafetyHold || (strings.EqualFold(ob.State, "waiting_hold") && !ob.HeldReady),
		TagMismatch:         ob.TagMismatch,
		EligibleWorkers:     ob.EligibleWorkers,
		DispatcherPaused:    obSnap.Paused,
		ReadyFrontierCount:  max(readyFrontierCount, boolToInt(unleased)),
		ActiveLeases:        activeLeases,
		HeldReadyCount:      heldReadyCount,
		LeaseActive:         ob.LeaseActive,
		MemberWorking:       ob.MemberWorking,
		LeasedAt:            leasedAt,
		RemoteComlinkLease:  ob.Transport == "remote_comlink" || ob.Orphaned,
		ConditionObservedAt: observedAt,
	}
	if ob.Orphaned {
		in.ReconnectedAt = time.Unix(obsTrack.ChangedAt, 0).UTC()
	}

	dec := dispatchwatch.ReduceWithPolicy(prev, in, r.cfg.DispatchPolicy)

	switch dec.Action {
	case dispatchwatch.ActionNoOp:
		if err := r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, dec.NextState, now); err != nil {
			res.SwarmErrors[sw.SwarmID] = err.Error()
			return
		}
		if dec.NextState.Phase != prev.Phase || dec.NextState.ActiveReason != prev.ActiveReason {
			r.logStateChangeIfChanged(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
				WatcherDispatchWatch, string(dec.NextState.Phase), string(dec.Reason), shadow, now, res)
		}
	case dispatchwatch.ActionProbeDispatch:
		dispatched, rateLimited := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
			WatcherDispatchWatch, string(dec.Action), string(dec.Reason), dec.EffectKey, TargetProbe, sw.ParentSwarmID,
			map[string]any{"attempt": dec.Attempt, "phase": string(dec.NextState.Phase)},
			shadow, paused, now, res)
		if !paused && (shadow || !rateLimited) {
			_ = dispatched
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, dec.NextState, now)
		} else {
			// Freeze attempt progression while paused or rate-limited while preserving ConditionSince.
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, preserveDispatchState(prev, dec), now)
		}
	case dispatchwatch.ActionEscalateAttention:
		_, rateLimited := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
			WatcherDispatchWatch, string(dec.Action), string(dec.Reason), dec.EffectKey, TargetEscalate, sw.ParentSwarmID,
			map[string]any{"attempt": dec.Attempt, "phase": string(dec.NextState.Phase)},
			shadow, paused, now, res)
		if !paused && (shadow || !rateLimited) {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, dec.NextState, now)
		} else {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, preserveDispatchState(prev, dec), now)
		}
	case dispatchwatch.ActionDeadLetterLatch:
		if paused {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, preserveDispatchState(prev, dec), now)
			if _, err := r.logDecision(ctx, DecisionLogEntry{
				RecordedAt:   now.Format(sqliteTimeFormat),
				Tick:         tick,
				SwarmID:      sw.SwarmID,
				ObligationID: ob.ObligationID,
				Watcher:      WatcherDispatchWatch,
				Action:       "paused_suppressed:" + string(dec.Action),
				ReasonCode:   string(dec.Reason),
				Generation:   ob.Generation,
				Epoch:        ob.Epoch,
				EffectKey:    dec.EffectKey,
				Shadow:       shadow,
				Dispatched:   false,
				PayloadJSON:  mustPayloadJSON(map[string]any{"attempt": dec.Attempt, "phase": string(dec.NextState.Phase)}),
			}); err == nil {
				res.DecisionsLogged++
			}
			return
		}
		_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, sw.SwarmID, dec.NextState, now)
		if !shadow {
			_ = r.store.LatchDeadLetter(ctx, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, string(dec.Reason), now)
		}
		res.DeadLetteredCount++
		if _, err := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      sw.SwarmID,
			ObligationID: ob.ObligationID,
			Watcher:      WatcherDispatchWatch,
			Action:       string(dec.Action),
			ReasonCode:   string(dec.Reason),
			Generation:   ob.Generation,
			Epoch:        ob.Epoch,
			EffectKey:    dec.EffectKey,
			Shadow:       shadow,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(map[string]any{"attempt": dec.Attempt, "phase": string(dec.NextState.Phase)}),
		}); err == nil {
			res.DecisionsLogged++
		}
	}
}

func (r *Reconciler) reconcileAccordObligation(
	ctx context.Context,
	tick uint64,
	sw nectere.WatchSwarmSummary,
	ob nectere.WatchObligation,
	obsTrack observedConditionState,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) {
	prefix := "aw|"
	if shadow {
		prefix = "shadow:aw|"
	}
	stateKey := prefix + sw.SwarmID + "|" + ob.ObligationID

	var prev accordwatch.State
	_, err := r.store.LoadWatcherState(ctx, stateKey, &prev)
	if err != nil {
		res.SwarmErrors[sw.SwarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", sw.SwarmID, ob.ObligationID, err))
		return
	}

	phase := accordwatch.Phase(ob.State)
	var voters []accordwatch.VoterSnapshot
	if ob.AccordCapable != nil && !*ob.AccordCapable {
		voters = append(voters, accordwatch.VoterSnapshot{
			MemberID:      "voter_0",
			IsRemote:      ob.Transport == "remote_comlink",
			AccordCapable: false,
			HasProposed:   false,
			HasVoted:      false,
		})
	} else if phase.IsOpen() {
		voters = append(voters, accordwatch.VoterSnapshot{
			MemberID:      "local_voter",
			IsRemote:      ob.Transport == "remote_comlink",
			AccordCapable: true,
			HasProposed:   phase != accordwatch.PhaseProposalOpen,
			HasVoted:      phase == accordwatch.PhaseReadyToResolve,
		})
	}

	in := accordwatch.Input{
		SwarmID:          sw.SwarmID,
		GateID:           ob.ObligationID,
		Phase:            phase,
		Generation:       ob.Generation,
		Epoch:            ob.Epoch,
		NowUnix:          now.Unix(),
		PhaseOpenedUnix:  obsTrack.ChangedAt,
		LastActivityUnix: obsTrack.ChangedAt,
		Voters:           voters,
	}

	dec := accordwatch.ReduceWithConfig(prev, in, r.cfg.AccordPolicy)

	switch dec.Action {
	case accordwatch.ActionNoop:
		if err := r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, dec.NextState, now); err != nil {
			res.SwarmErrors[sw.SwarmID] = err.Error()
			return
		}
		if dec.NextState.Phase != prev.Phase {
			r.logStateChangeIfChanged(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
				WatcherAccordWatch, string(dec.NextState.Phase), string(dec.Reason), shadow, now, res)
		}
	case accordwatch.ActionProbeVoter:
		_, rateLimited := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
			WatcherAccordWatch, string(dec.Action), string(dec.Reason), dec.EffectKey, TargetProbe, sw.ParentSwarmID,
			map[string]any{"attempt": dec.AttemptNumber, "target_voter": dec.TargetVoterID, "phase": string(dec.Phase)},
			shadow, paused, now, res)
		if !paused && (shadow || !rateLimited) {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, dec.NextState, now)
		} else {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, preserveAccordState(prev, in), now)
		}
	case accordwatch.ActionEscalateAttention:
		_, rateLimited := r.handleActionEmission(ctx, tick, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch,
			WatcherAccordWatch, string(dec.Action), string(dec.Reason), dec.EffectKey, TargetEscalate, sw.ParentSwarmID,
			map[string]any{"attempt": dec.AttemptNumber, "incapable_voters": dec.IncapableVoters, "phase": string(dec.Phase)},
			shadow, paused, now, res)
		if !paused && (shadow || !rateLimited) {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, dec.NextState, now)
		} else {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, preserveAccordState(prev, in), now)
		}
	case accordwatch.ActionDeadLetterLatch:
		if paused {
			_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, preserveAccordState(prev, in), now)
			if _, err := r.logDecision(ctx, DecisionLogEntry{
				RecordedAt:   now.Format(sqliteTimeFormat),
				Tick:         tick,
				SwarmID:      sw.SwarmID,
				ObligationID: ob.ObligationID,
				Watcher:      WatcherAccordWatch,
				Action:       "paused_suppressed:" + string(dec.Action),
				ReasonCode:   string(dec.Reason),
				Generation:   ob.Generation,
				Epoch:        ob.Epoch,
				EffectKey:    dec.EffectKey,
				Shadow:       shadow,
				Dispatched:   false,
				PayloadJSON:  mustPayloadJSON(map[string]any{"attempt": dec.AttemptNumber, "phase": string(dec.Phase)}),
			}); err == nil {
				res.DecisionsLogged++
			}
			return
		}
		_ = r.store.SaveWatcherState(ctx, stateKey, WatcherAccordWatch, sw.SwarmID, dec.NextState, now)
		if !shadow {
			_ = r.store.LatchDeadLetter(ctx, sw.SwarmID, ob.ObligationID, ob.Generation, ob.Epoch, string(dec.Reason), now)
		}
		res.DeadLetteredCount++
		if _, err := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      sw.SwarmID,
			ObligationID: ob.ObligationID,
			Watcher:      WatcherAccordWatch,
			Action:       string(dec.Action),
			ReasonCode:   string(dec.Reason),
			Generation:   ob.Generation,
			Epoch:        ob.Epoch,
			EffectKey:    dec.EffectKey,
			Shadow:       shadow,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(map[string]any{"attempt": dec.AttemptNumber, "phase": string(dec.Phase)}),
		}); err == nil {
			res.DecisionsLogged++
		}
	}
}

func (r *Reconciler) reconcileTreeLineage(
	ctx context.Context,
	tick uint64,
	rawEdges []nectere.WatchLineageEdge,
	childObs []treewatch.ChildObservation,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) {
	if len(rawEdges) == 0 && len(childObs) == 0 {
		return
	}
	prefix := "tw_lineage"
	if shadow {
		prefix = "shadow:tw_lineage"
	}
	var prev treewatch.LineageState
	_, err := r.store.LoadWatcherState(ctx, prefix, &prev)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("lineage load: %v", err))
		return
	}
	prev.Config = r.cfg.TreePolicy

	edges := make([]treewatch.LineageEdge, 0, len(rawEdges))
	for _, e := range rawEdges {
		if treewatch.ValidateOpaqueID(e.ParentSwarmID) != nil || treewatch.ValidateOpaqueID(e.ChildSwarmID) != nil {
			res.SwarmErrors[e.ChildSwarmID] = "invalid lineage opaque ID"
			continue
		}
		edges = append(edges, treewatch.LineageEdge{
			ParentSwarmID: e.ParentSwarmID,
			ChildSwarmID:  e.ChildSwarmID,
			Depth:         e.Depth,
			Verified:      e.DelegationGrantHash != "" && e.Depth >= 1,
		})
	}
	validObs := make([]treewatch.ChildObservation, 0, len(childObs))
	for _, obs := range childObs {
		if treewatch.ValidateOpaqueID(obs.ChildSwarmID) != nil {
			res.SwarmErrors[obs.ChildSwarmID] = "invalid child swarm opaque ID"
			continue
		}
		if obs.ClaimedParentSwarmID != "" && treewatch.ValidateOpaqueID(obs.ClaimedParentSwarmID) != nil {
			obs.ClaimedParentSwarmID = ""
		}
		validObs = append(validObs, obs)
	}

	out, err := treewatch.ReduceLineage(prev, treewatch.LineageInput{
		NowUnixSec:   now.Unix(),
		Edges:        edges,
		Observations: validObs,
	})
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("lineage reduce: %v", err))
		return
	}
	nextState := out.State.Clone()
	for _, eff := range out.Effects {
		if eff.ChildStallAdvisory == nil {
			continue
		}
		adv := eff.ChildStallAdvisory
		obID := obligationIDForKey("lineage:" + adv.ChildSwarmID)
		_, rateLimited := r.handleActionEmission(ctx, tick, adv.ChildSwarmID, obID, 0, adv.BoardSeq,
			WatcherTreeWatch, string(eff.Kind), string(adv.ReasonCode), eff.EffectKey, TargetEscalate, adv.ParentSwarmID,
			map[string]any{"parent_swarm_id": adv.ParentSwarmID, "obligation_class": string(adv.ObligationClass), "stuck_seconds": adv.StuckSeconds},
			shadow, paused, now, res)
		if paused || (!shadow && rateLimited) {
			// Preserve updated observation timestamps/edges while rolling back
			// advisory emission counters and DeadLetterEscalated latch.
			tr := nextState.Children[adv.ChildSwarmID]
			prevTr := prev.Children[adv.ChildSwarmID]
			tr.AdvisoryCount = prevTr.AdvisoryCount
			tr.HasEmittedAdvisory = prevTr.HasEmittedAdvisory
			tr.LastAdvisoryUnixSec = prevTr.LastAdvisoryUnixSec
			tr.DeadLetterEscalated = prevTr.DeadLetterEscalated
			nextState.Children[adv.ChildSwarmID] = tr
		}
	}
	if err := r.store.SaveWatcherState(ctx, prefix, WatcherTreeWatch, ControlSwarmID, nextState, now); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("lineage save: %v", err))
		return
	}
}

func (r *Reconciler) reconcileBridgeWatch(
	ctx context.Context,
	tick uint64,
	bridge nectere.WatchBridgeStatus,
	onlinePeers, activeRemoteTasks int,
	primarySwarm string,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) {
	prefix := "tw_bridge"
	outcomeKey := "tw_bridge_outcome"
	if shadow {
		prefix = "shadow:tw_bridge"
		outcomeKey = "shadow:tw_bridge_outcome"
	}

	var prev treewatch.BridgeWatchState
	if _, err := r.store.LoadWatcherState(ctx, prefix, &prev); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("bridge load: %v", err))
		return
	}
	var track bridgeOutcomeTrack
	_, _ = r.store.LoadWatcherState(ctx, outcomeKey, &track)

	bState := mapBridgeState(bridge)
	var recOutcome treewatch.ReconnectOutcome
	var recKey string
	if tr, ok := prev.Bridges[GlobalBridgeID]; ok && tr.InFlightEffectKey != "" {
		recKey = tr.InFlightEffectKey
		if !treewatch.BridgeNeedsReconnect(bState, onlinePeers, activeRemoteTasks) {
			recOutcome = treewatch.ReconnectSucceeded
		} else if !paused && !shadow && track.PendingEffectKey == tr.InFlightEffectKey && (track.LastFailed || bridge.HasError || bState == treewatch.BridgeStateUnavailable || now.Unix()-track.LastAttemptAt >= treewatch.BridgeBackoffSec(tr.InFlightAttempt)) {
			recOutcome = treewatch.ReconnectFailed
		} else if !paused && shadow {
			// In shadow mode, progress cleanly through the deterministic backoff schedule on subsequent ticks.
			if now.Unix()-track.LastAttemptAt >= treewatch.BridgeBackoffSec(tr.InFlightAttempt) {
				recOutcome = treewatch.ReconnectFailed
			}
		}
	}

	out, err := treewatch.ReduceBridgeWatch(prev, treewatch.BridgeWatchInput{
		NowUnixSec: now.Unix(),
		Observations: []treewatch.BridgeObservation{
			{
				BridgeID:           GlobalBridgeID,
				State:              bState,
				OnlinePeers:        onlinePeers,
				ActiveRemoteTasks:  activeRemoteTasks,
				ReconnectResult:    recOutcome,
				ReconnectEffectKey: recKey,
			},
		},
	})
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("bridge reduce: %v", err))
		return
	}

	for _, eff := range out.Effects {
		switch eff.Kind {
		case treewatch.EffectBridgeReconnect:
			br := eff.BridgeReconnect
			if paused {
				// Freeze bridge attempt counters and in-flight state while paused.
				if _, lerr := r.logDecision(ctx, DecisionLogEntry{
					RecordedAt:   now.Format(sqliteTimeFormat),
					Tick:         tick,
					SwarmID:      ControlSwarmID,
					ObligationID: BridgeObligationID,
					Watcher:      WatcherBridgeWatch,
					Action:       "paused_suppressed:" + string(eff.Kind),
					ReasonCode:   string(br.ReasonCode),
					Epoch:        br.Epoch,
					EffectKey:    eff.EffectKey,
					Shadow:       shadow,
					Dispatched:   false,
					PayloadJSON:  mustPayloadJSON(map[string]any{"bridge_id": br.BridgeID, "attempt": br.Attempt, "backoff_s": br.BackoffSeconds}),
				}); lerr == nil {
					res.DecisionsLogged++
				}
				continue
			}
			if shadow {
				track = bridgeOutcomeTrack{PendingEffectKey: eff.EffectKey, LastAttemptAt: now.Unix()}
				_ = r.store.SaveWatcherState(ctx, outcomeKey, WatcherBridgeWatch, ControlSwarmID, track, now)
				_ = r.store.SaveWatcherState(ctx, prefix, WatcherBridgeWatch, ControlSwarmID, out.State, now)
				if _, lerr := r.logDecision(ctx, DecisionLogEntry{
					RecordedAt:   now.Format(sqliteTimeFormat),
					Tick:         tick,
					SwarmID:      ControlSwarmID,
					ObligationID: BridgeObligationID,
					Watcher:      WatcherBridgeWatch,
					Action:       string(eff.Kind),
					ReasonCode:   string(br.ReasonCode),
					Epoch:        br.Epoch,
					EffectKey:    eff.EffectKey,
					Shadow:       true,
					Dispatched:   false,
					PayloadJSON:  mustPayloadJSON(map[string]any{"bridge_id": br.BridgeID, "attempt": br.Attempt, "backoff_s": br.BackoffSeconds}),
				}); lerr == nil {
					res.DecisionsLogged++
				}
				continue
			}

			// Active reconnect: check outbox dedup, attempt latch, and global rate limit.
			rec := OutboxRecord{
				EffectKey:    eff.EffectKey,
				SwarmID:      ControlSwarmID,
				ObligationID: BridgeObligationID,
				Generation:   0,
				Epoch:        br.Epoch,
				Watcher:      WatcherBridgeWatch,
				Action:       string(eff.Kind),
				TargetKind:   TargetBridgeReconnect,
				PayloadJSON:  mustPayloadJSON(map[string]any{"bridge_id": br.BridgeID, "attempt": br.Attempt}),
			}
			eligible, existing, _, eerr := r.store.CheckEffectEligibility(ctx, rec, r.cfg.MaxAttempts)
			if eerr != nil {
				res.Errors = append(res.Errors, eerr.Error())
				continue
			}
			if !eligible {
				if existing.EffectKey != "" && existing.Status == OutboxDispatched {
					res.EffectsDeduplicated++
				}
				continue
			}
			allowed, lerr := r.limiter.AllowGlobal(ctx, now)
			if lerr != nil {
				res.Errors = append(res.Errors, lerr.Error())
				continue
			}
			if !allowed {
				res.RateLimitedCount++
				if _, derr := r.logDecision(ctx, DecisionLogEntry{
					RecordedAt:   now.Format(sqliteTimeFormat),
					Tick:         tick,
					SwarmID:      ControlSwarmID,
					ObligationID: BridgeObligationID,
					Watcher:      WatcherBridgeWatch,
					Action:       "rate_limited_global",
					ReasonCode:   string(br.ReasonCode),
					Epoch:        br.Epoch,
					EffectKey:    eff.EffectKey,
					Shadow:       false,
					Dispatched:   false,
					PayloadJSON:  mustPayloadJSON(map[string]any{"suppressed_action": string(eff.Kind)}),
				}); derr == nil {
					res.DecisionsLogged++
				}
				continue
			}

			begun, _, _, berr := r.store.BeginEffectAttempt(ctx, rec, r.cfg.MaxAttempts, now)
			if berr != nil {
				res.Errors = append(res.Errors, berr.Error())
				continue
			}
			if !begun {
				res.EffectsDeduplicated++
				continue
			}

			_ = r.store.SaveWatcherState(ctx, prefix, WatcherBridgeWatch, ControlSwarmID, out.State, now)
			rcRes, rcErr := r.cfg.WatchPort.ReconnectBridge(ctx, nectere.WatchReconnectRequest{EffectKey: normalizeWatchEffectKey(eff.EffectKey)})
			r.finishBridgeReconnectAttempt(ctx, tick, eff, br, rcRes, rcErr, outcomeKey, now, res)
		case treewatch.EffectBridgeEscalate:
			be := eff.BridgeEscalate
			if paused {
				if _, lerr := r.logDecision(ctx, DecisionLogEntry{
					RecordedAt:   now.Format(sqliteTimeFormat),
					Tick:         tick,
					SwarmID:      ControlSwarmID,
					ObligationID: BridgeObligationID,
					Watcher:      WatcherBridgeWatch,
					Action:       "paused_suppressed:" + string(eff.Kind),
					ReasonCode:   string(be.ReasonCode),
					Epoch:        be.Epoch,
					EffectKey:    eff.EffectKey,
					Shadow:       shadow,
					Dispatched:   false,
					PayloadJSON:  mustPayloadJSON(map[string]any{"bridge_id": be.BridgeID, "failed_attempts": be.FailedAttempts}),
				}); lerr == nil {
					res.DecisionsLogged++
				}
				continue
			}
			if !shadow && primarySwarm != "" {
				escKey := fmt.Sprintf("tw_bridge_esc_%s_%d_%d", primarySwarm, be.Epoch, be.FailedAttempts)
				_, rateLimited := r.handleActionEmission(ctx, tick, primarySwarm, BridgeObligationID, 0, be.Epoch,
					WatcherBridgeWatch, string(eff.Kind), string(be.ReasonCode), escKey, TargetEscalate, "",
					map[string]any{"bridge_id": be.BridgeID, "failed_attempts": be.FailedAttempts},
					false, false, now, res)
				if rateLimited {
					continue
				}
			}
			_ = r.store.SaveWatcherState(ctx, prefix, WatcherBridgeWatch, ControlSwarmID, out.State, now)
			res.DeadLetteredCount++
			if !shadow {
				_ = r.store.LatchDeadLetter(ctx, ControlSwarmID, BridgeObligationID, 0, be.Epoch, string(be.ReasonCode), now)
			}
			if _, lerr := r.logDecision(ctx, DecisionLogEntry{
				RecordedAt:   now.Format(sqliteTimeFormat),
				Tick:         tick,
				SwarmID:      ControlSwarmID,
				ObligationID: BridgeObligationID,
				Watcher:      WatcherBridgeWatch,
				Action:       string(eff.Kind),
				ReasonCode:   string(be.ReasonCode),
				Epoch:        be.Epoch,
				EffectKey:    eff.EffectKey,
				Shadow:       shadow,
				Dispatched:   false,
				PayloadJSON:  mustPayloadJSON(map[string]any{"bridge_id": be.BridgeID, "failed_attempts": be.FailedAttempts}),
			}); lerr == nil {
				res.DecisionsLogged++
			}
		}
	}
	if len(out.Effects) == 0 {
		_ = r.store.SaveWatcherState(ctx, prefix, WatcherBridgeWatch, ControlSwarmID, out.State, now)
	}
}

func (r *Reconciler) finishBridgeReconnectAttempt(
	ctx context.Context,
	tick uint64,
	eff treewatch.Effect,
	br *treewatch.BridgeReconnectEffect,
	rcRes nectere.WatchReconnectResult,
	rcErr error,
	outcomeKey string,
	now time.Time,
	res *TickResult,
) {
	if rcErr != nil {
		status := OutboxPending
		httpStatus := watchHTTPStatus(rcErr)
		errCode := watchErrorCode(rcErr)
		action := "bridge_reconnect_failed"
		if nectere.IsWatchForbidden(rcErr) {
			status = OutboxRejected403
			action = "watchport_forbidden_403"
		} else if nectere.IsWatchNotFound(rcErr) {
			status = OutboxNotFound404
			action = "watchport_not_found_404"
		} else if nectere.IsWatchConflict(rcErr) {
			status = OutboxConflict409
			action = "watchport_conflict_409"
		}
		_, _ = r.store.CompleteEffectAttempt(ctx, eff.EffectKey, ControlSwarmID, BridgeObligationID, 0, br.Epoch,
			status, httpStatus, errCode, r.cfg.MaxAttempts, now)
		_ = r.store.SaveWatcherState(ctx, outcomeKey, WatcherBridgeWatch, ControlSwarmID, bridgeOutcomeTrack{
			PendingEffectKey: eff.EffectKey,
			LastFailed:       true,
			LastAttemptAt:    now.Unix(),
		}, now)
		res.Errors = append(res.Errors, rcErr.Error())
		if _, lerr := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      ControlSwarmID,
			ObligationID: BridgeObligationID,
			Watcher:      WatcherBridgeWatch,
			Action:       action,
			ReasonCode:   errCode,
			Epoch:        br.Epoch,
			EffectKey:    eff.EffectKey,
			Shadow:       false,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(map[string]any{"http_status": httpStatus, "error": errCode}),
		}); lerr == nil {
			res.DecisionsLogged++
		}
		return
	}

	failed := rcRes.HasError || !rcRes.Triggered
	_, _ = r.store.CompleteEffectAttempt(ctx, eff.EffectKey, ControlSwarmID, BridgeObligationID, 0, br.Epoch,
		OutboxDispatched, http.StatusOK, "", r.cfg.MaxAttempts, now)
	_ = r.store.SaveWatcherState(ctx, outcomeKey, WatcherBridgeWatch, ControlSwarmID, bridgeOutcomeTrack{
		PendingEffectKey: eff.EffectKey,
		LastFailed:       failed,
		LastAttemptAt:    now.Unix(),
	}, now)
	res.EffectsDispatched++
	if _, lerr := r.logDecision(ctx, DecisionLogEntry{
		RecordedAt:   now.Format(sqliteTimeFormat),
		Tick:         tick,
		SwarmID:      ControlSwarmID,
		ObligationID: BridgeObligationID,
		Watcher:      WatcherBridgeWatch,
		Action:       string(eff.Kind),
		ReasonCode:   string(br.ReasonCode),
		Epoch:        br.Epoch,
		EffectKey:    eff.EffectKey,
		Shadow:       false,
		Dispatched:   true,
		PayloadJSON:  mustPayloadJSON(map[string]any{"status": rcRes.Status, "state": rcRes.State, "attempt": rcRes.Attempt}),
	}); lerr == nil {
		res.DecisionsLogged++
	}
}

func (r *Reconciler) handleActionEmission(
	ctx context.Context,
	tick uint64,
	swarmID, obligationID string,
	gen, epoch uint64,
	watcher WatcherKind,
	action, reasonCode, effectKey string,
	target TargetKind,
	parentSwarmID string,
	meta map[string]any,
	shadow, paused bool,
	now time.Time,
	res *TickResult,
) (dispatched bool, rateLimited bool) {
	if shadow || paused {
		act := action
		if paused {
			act = "paused_suppressed:" + action
		}
		if r.isDuplicateSuppressedEmission(ctx, swarmID, obligationID, watcher, act, reasonCode, effectKey, gen, epoch, shadow) {
			res.EffectsDeduplicated++
			return false, false
		}
		if _, err := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      swarmID,
			ObligationID: obligationID,
			Watcher:      watcher,
			Action:       act,
			ReasonCode:   reasonCode,
			Generation:   gen,
			Epoch:        epoch,
			EffectKey:    effectKey,
			Shadow:       shadow,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(meta),
		}); err == nil {
			res.DecisionsLogged++
			r.recordSuppressedEmission(ctx, swarmID, obligationID, watcher, act, reasonCode, effectKey, gen, epoch, shadow, now)
		}
		return false, false
	}

	rec := OutboxRecord{
		EffectKey:    effectKey,
		SwarmID:      swarmID,
		ObligationID: obligationID,
		Generation:   gen,
		Epoch:        epoch,
		Watcher:      watcher,
		Action:       action,
		TargetKind:   target,
		PayloadJSON:  mustPayloadJSON(meta),
	}

	eligible, existing, latch, err := r.store.CheckEffectEligibility(ctx, rec, r.cfg.MaxAttempts)
	if err != nil {
		res.SwarmErrors[swarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", swarmID, err))
		return false, false
	}
	if !eligible {
		if existing.EffectKey != "" && existing.Status == OutboxDispatched {
			res.EffectsDeduplicated++
		} else if latch.DeadLettered || latch.AttemptCount >= r.cfg.MaxAttempts {
			res.EffectsDeduplicated++
		}
		return false, false
	}

	allowed, scope, err := r.limiter.Allow(ctx, swarmID, now)
	if err != nil {
		res.SwarmErrors[swarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", swarmID, err))
		return false, false
	}
	if !allowed {
		res.RateLimitedCount++
		if _, lerr := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      swarmID,
			ObligationID: obligationID,
			Watcher:      watcher,
			Action:       "rate_limited_" + scope,
			ReasonCode:   reasonCode,
			Generation:   gen,
			Epoch:        epoch,
			EffectKey:    effectKey,
			Shadow:       false,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(map[string]any{"suppressed_action": action, "limit_scope": scope}),
		}); lerr == nil {
			res.DecisionsLogged++
		}
		return false, true
	}

	begun, existing, latch, err := r.store.BeginEffectAttempt(ctx, rec, r.cfg.MaxAttempts, now)
	if err != nil {
		res.SwarmErrors[swarmID] = err.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", swarmID, err))
		return false, false
	}
	if !begun {
		res.EffectsDeduplicated++
		_ = existing
		_ = latch
		return false, false
	}

	wireEffectKey := normalizeWatchEffectKey(effectKey)
	var callErr error
	switch target {
	case TargetProbe:
		gCopy, eCopy := gen, epoch
		_, callErr = r.cfg.WatchPort.ProbeObligation(ctx, swarmID, nectere.WatchProbeRequest{
			EffectKey:    wireEffectKey,
			ObligationID: obligationID,
			Generation:   &gCopy,
			Epoch:        &eCopy,
		})
	case TargetEscalate:
		rc := reasonCode
		if rc == "" {
			rc = "supervisor_escalated"
		}
		escReq := nectere.WatchEscalateRequest{
			EffectKey:     wireEffectKey,
			ReasonCode:    rc,
			ParentSwarmID: parentSwarmID,
			Watcher:       string(rec.Watcher),
		}
		if isLowerHex64(rec.ObligationID) {
			escReq.ObligationID = rec.ObligationID
		}
		gCopy, eCopy := rec.Generation, rec.Epoch
		escReq.Generation = &gCopy
		escReq.Epoch = &eCopy
		if att, ok := extractAttemptFromMeta(meta); ok && att > 0 {
			escReq.Attempt = &att
		}
		_, callErr = r.cfg.WatchPort.EscalateSwarm(ctx, swarmID, escReq)
	default:
		callErr = contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "unsupported outbox target kind")
	}

	if callErr != nil {
		status := OutboxPending
		httpStatus := watchHTTPStatus(callErr)
		errCode := watchErrorCode(callErr)
		logAct := action + "_failed"
		if nectere.IsWatchForbidden(callErr) {
			status = OutboxRejected403
			logAct = "watchport_forbidden_403"
		} else if nectere.IsWatchNotFound(callErr) {
			status = OutboxNotFound404
			logAct = "watchport_not_found_404"
		} else if nectere.IsWatchConflict(callErr) {
			status = OutboxConflict409
			logAct = "watchport_conflict_409"
		}
		updatedLatch, _ := r.store.CompleteEffectAttempt(ctx, effectKey, swarmID, obligationID, gen, epoch,
			status, httpStatus, errCode, r.cfg.MaxAttempts, now)
		if updatedLatch.DeadLettered {
			res.DeadLetteredCount++
		}
		res.SwarmErrors[swarmID] = callErr.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", swarmID, callErr))
		if _, lerr := r.logDecision(ctx, DecisionLogEntry{
			RecordedAt:   now.Format(sqliteTimeFormat),
			Tick:         tick,
			SwarmID:      swarmID,
			ObligationID: obligationID,
			Watcher:      watcher,
			Action:       logAct,
			ReasonCode:   errCode,
			Generation:   gen,
			Epoch:        epoch,
			EffectKey:    effectKey,
			Shadow:       false,
			Dispatched:   false,
			PayloadJSON:  mustPayloadJSON(map[string]any{"http_status": httpStatus, "error": errCode, "attempt": updatedLatch.AttemptCount, "dead_lettered": updatedLatch.DeadLettered}),
		}); lerr == nil {
			res.DecisionsLogged++
		}
		return false, false
	}

	_, _ = r.store.CompleteEffectAttempt(ctx, effectKey, swarmID, obligationID, gen, epoch,
		OutboxDispatched, http.StatusOK, "", r.cfg.MaxAttempts, now)
	res.EffectsDispatched++
	if _, lerr := r.logDecision(ctx, DecisionLogEntry{
		RecordedAt:   now.Format(sqliteTimeFormat),
		Tick:         tick,
		SwarmID:      swarmID,
		ObligationID: obligationID,
		Watcher:      watcher,
		Action:       action,
		ReasonCode:   reasonCode,
		Generation:   gen,
		Epoch:        epoch,
		EffectKey:    effectKey,
		Shadow:       false,
		Dispatched:   true,
		PayloadJSON:  mustPayloadJSON(meta),
	}); lerr == nil {
		res.DecisionsLogged++
	}
	return true, false
}

func (r *Reconciler) logStateChangeIfChanged(
	ctx context.Context,
	tick uint64,
	swarmID, obligationID string,
	gen, epoch uint64,
	watcher WatcherKind,
	action, reasonCode string,
	shadow bool,
	now time.Time,
	res *TickResult,
) {
	keyPrefix := "lastlog|"
	if shadow {
		keyPrefix = "shadow:lastlog|"
	}
	stateKey := keyPrefix + string(watcher) + "|" + swarmID + "|" + obligationID
	type loggedState struct {
		Action     string `json:"action"`
		ReasonCode string `json:"reason_code"`
		Generation uint64 `json:"generation"`
		Epoch      uint64 `json:"epoch"`
	}
	cur := loggedState{Action: action, ReasonCode: reasonCode, Generation: gen, Epoch: epoch}
	var prev loggedState
	if found, err := r.store.LoadWatcherState(ctx, stateKey, &prev); err == nil && found && prev == cur {
		return
	}
	if _, err := r.logDecision(ctx, DecisionLogEntry{
		RecordedAt:   now.Format(sqliteTimeFormat),
		Tick:         tick,
		SwarmID:      swarmID,
		ObligationID: obligationID,
		Watcher:      watcher,
		Action:       action,
		ReasonCode:   reasonCode,
		Generation:   gen,
		Epoch:        epoch,
		Shadow:       shadow,
		Dispatched:   false,
		PayloadJSON:  "{}",
	}); err == nil {
		res.DecisionsLogged++
		_ = r.store.SaveWatcherState(ctx, stateKey, watcher, swarmID, cur, now)
	}
}

func (r *Reconciler) logDecision(ctx context.Context, entry DecisionLogEntry) (DecisionLogEntry, error) {
	return r.store.AppendDecision(ctx, entry)
}

func (r *Reconciler) updateObservedCondition(ctx context.Context, swarmID string, ob nectere.WatchObligation, now time.Time) (observedConditionState, error) {
	key := "obs|" + swarmID + "|" + ob.ObligationID
	var prev observedConditionState
	found, err := r.store.LoadWatcherState(ctx, key, &prev)
	if err != nil {
		return observedConditionState{}, err
	}
	nowUnix := now.Unix()
	if !found || prev.Generation != ob.Generation || prev.Epoch != ob.Epoch || prev.State != ob.State ||
		prev.HeldReady != ob.HeldReady || prev.LeaseActive != ob.LeaseActive {
		next := observedConditionState{
			Generation:  ob.Generation,
			Epoch:       ob.Epoch,
			State:       ob.State,
			HeldReady:   ob.HeldReady,
			LeaseActive: ob.LeaseActive,
			FirstSeen:   nowUnix,
			LastSeen:    nowUnix,
			ChangedAt:   nowUnix,
		}
		if err := r.store.SaveWatcherState(ctx, key, WatcherSupervisor, swarmID, next, now); err != nil {
			return observedConditionState{}, err
		}
		return next, nil
	}
	prev.LastSeen = nowUnix
	if err := r.store.SaveWatcherState(ctx, key, WatcherSupervisor, swarmID, prev, now); err != nil {
		return observedConditionState{}, err
	}
	return prev, nil
}

func (r *Reconciler) updateSwarmBoardSeq(ctx context.Context, swarmID string, snap nectere.WatchObligationsSnapshot, now time.Time) (uint64, error) {
	key := "boardseq|" + swarmID
	type seqTrack struct {
		Seq  uint64 `json:"seq"`
		Hash string `json:"hash"`
	}
	var prev seqTrack
	found, err := r.store.LoadWatcherState(ctx, key, &prev)
	if err != nil {
		return 1, err
	}
	digest, _ := contract.CanonicalDigest(snap)
	h := string(digest)
	if !found {
		cur := seqTrack{Seq: 1, Hash: h}
		_ = r.store.SaveWatcherState(ctx, key, WatcherTreeWatch, swarmID, cur, now)
		return 1, nil
	}
	if prev.Hash != h {
		prev.Seq++
		prev.Hash = h
		_ = r.store.SaveWatcherState(ctx, key, WatcherTreeWatch, swarmID, prev, now)
	}
	return prev.Seq, nil
}

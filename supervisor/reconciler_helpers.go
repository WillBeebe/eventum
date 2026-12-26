package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/treewatch"
)

func buildReviewEventFromWatch(swarmID string, snap nectere.WatchObligationsSnapshot, ob nectere.WatchObligation, obsTrack observedConditionState, now time.Time) nectere.ReviewEvent {
	kind := nectere.EventAssignmentChanged
	settled := isTerminalWatchState(ob.State)
	if settled {
		kind = nectere.EventStageSettled
	} else if ob.ConfirmedLoss {
		kind = nectere.EventAttemptLost
	}

	assignState := nectere.AssignmentRunning
	if ob.ConfirmedLoss {
		assignState = nectere.AssignmentLost
	} else if isUnleasedWatchState(ob.State) {
		assignState = nectere.AssignmentAssigned
	}

	assignedAt := time.Unix(obsTrack.ChangedAt, 0).UTC()
	assign := &nectere.ReviewAssignment{
		AssignmentID:  fmt.Sprintf("%s_%d_%d", ob.ObligationID, ob.Generation, ob.Epoch),
		Epoch:         ob.Epoch,
		State:         assignState,
		LossConfirmed: ob.ConfirmedLoss,
		AssignedAt:    assignedAt,
		ReasonRef:     ob.ReasonCode,
	}

	var activeJob *nectere.BuildBrokerJobRef
	if !settled && !ob.ConfirmedLoss && !ob.SafetyHold && !ob.ProbeEligible && strings.EqualFold(ob.State, "running") {
		activeJob = &nectere.BuildBrokerJobRef{
			JobID:     "watch_job_" + ob.ObligationID,
			Status:    nectere.JobStatusRunning,
			UpdatedAt: now,
		}
	}

	ev := nectere.ReviewEvent{
		SourceID: "watchport:" + swarmID,
		Kind:     kind,
		Epoch:    ob.Epoch,
		Scope: nectere.ReviewScope{
			SwarmID:  swarmID,
			TaskName: ob.ObligationID,
			StageID:  "watch",
		},
		Subject: nectere.ReviewSubject{
			SwarmID:         swarmID,
			TaskName:        ob.ObligationID,
			ProtocolID:      "watchport",
			StageID:         "watch",
			Generation:      ob.Generation,
			RequiresWitness: true,
			Settled:         settled,
			StageTerminal:   settled,
		},
		Slot: nectere.ReviewSlotRef{
			SlotID:                   ob.ObligationID,
			PinnedReviewer:           boolString(ob.Pinned, "pinned_reviewer"),
			PolicyAllowsSubstitution: !ob.Pinned,
		},
		Assignment: assign,
		Job:        activeJob,
		ReasonCode: ob.ReasonCode,
		OccurredAt: now,
	}
	if ob.SafetyHold {
		ev.Kind = nectere.EventDissentRecorded
		ev.Verdict = &nectere.ReviewVerdict{
			VerdictID:    fmt.Sprintf("hold_%s_%d_%d", ob.ObligationID, ob.Generation, ob.Epoch),
			SlotID:       ob.ObligationID,
			AssignmentID: assign.AssignmentID,
			Epoch:        ob.Epoch,
			Decision:     nectere.VerdictDissent,
			Approve:      false,
			ReasonRef:    ob.ReasonCode,
		}
	}
	_ = snap
	return ev
}

func classifyObligationWatcher(ob nectere.WatchObligation) WatcherKind {
	cls := strings.ToLower(ob.Class)
	if cls == "bridge" || strings.Contains(cls, "bridge") {
		return WatcherBridgeWatch
	}
	if cls == "witness_review" || cls == "review" || cls == "review_slot" || strings.Contains(cls, "review") {
		return WatcherReviewWatch
	}
	st := strings.ToLower(ob.State)
	if cls == "accord" || cls == "accord_gate" || cls == "quorum" || strings.Contains(cls, "accord") ||
		accordwatch.Phase(st).IsOpen() {
		return WatcherAccordWatch
	}
	return WatcherDispatchWatch
}

func isTerminalWatchState(state string) bool {
	switch strings.ToLower(state) {
	case "completed", "cancelled", "canceled", "resolved", "settled", "terminal", "closed", "failed", "aborted", "expired", "dead_letter", "absent":
		return true
	default:
		return false
	}
}

func verifiedParentSwarm(childID, claimedParent string, edges []nectere.WatchLineageEdge) string {
	if childID == "" || claimedParent == "" || claimedParent == childID {
		return ""
	}
	if treewatch.ValidateOpaqueID(childID) != nil || treewatch.ValidateOpaqueID(claimedParent) != nil {
		return ""
	}
	for _, e := range edges {
		if e.ChildSwarmID == childID && e.ParentSwarmID == claimedParent && strings.TrimSpace(e.DelegationGrantHash) != "" {
			return claimedParent
		}
	}
	return ""
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func normalizeWatchEffectKey(key string) string {
	if isLowerHex64(key) {
		return key
	}
	sum := sha256.Sum256([]byte("eventum_watch_effect:" + key))
	return hex.EncodeToString(sum[:])
}

func isUnleasedWatchState(state string) bool {
	switch strings.ToLower(state) {
	case "pending", "ready", "waiting", "unleased", "orphaned", "blocked":
		return true
	default:
		return false
	}
}

func countReadyUnleased(obs []nectere.WatchObligation) int {
	n := 0
	for _, ob := range obs {
		if classifyObligationWatcher(ob) == WatcherBridgeWatch {
			continue
		}
		if !ob.LeaseActive && isUnleasedWatchState(ob.State) {
			n++
		}
	}
	return n
}

func countActiveLeases(obs []nectere.WatchObligation) int {
	n := 0
	for _, ob := range obs {
		if classifyObligationWatcher(ob) == WatcherBridgeWatch || isTerminalWatchState(ob.State) {
			continue
		}
		if ob.LeaseActive || strings.EqualFold(ob.State, "running") || strings.EqualFold(ob.State, "active") || strings.EqualFold(ob.State, "leased") {
			n++
		}
	}
	return n
}

func (r *Reconciler) resetSyntheticHeldFrontierIfPresent(ctx context.Context, swarmID string, shadow bool, now time.Time) {
	obID := obligationIDForKey("held_frontier:" + swarmID)
	prefix := "dw|"
	if shadow {
		prefix = "shadow:dw|"
	}
	stateKey := prefix + swarmID + "|" + obID
	var prev dispatchwatch.State
	found, err := r.store.LoadWatcherState(ctx, stateKey, &prev)
	if err != nil || !found || prev.Phase == dispatchwatch.PhaseHealthy || prev.Phase == dispatchwatch.PhaseDeadLetter || prev.DeadLettered {
		return
	}
	dec := dispatchwatch.ReduceWithPolicy(prev, dispatchwatch.Input{
		SwarmID:             swarmID,
		ObligationID:        obID,
		Generation:          prev.Generation,
		Epoch:               prev.Epoch,
		Now:                 now,
		CompletedOrTerminal: true,
	}, r.cfg.DispatchPolicy)
	_ = r.store.SaveWatcherState(ctx, stateKey, WatcherDispatchWatch, swarmID, dec.NextState, now)
}

func mapBridgeState(b nectere.WatchBridgeStatus) treewatch.BridgeState {
	switch strings.ToLower(b.State) {
	case "connected", "healthy":
		if b.HasError {
			return treewatch.BridgeStateDegraded
		}
		return treewatch.BridgeStateHealthy
	case "degraded", "reconnecting":
		return treewatch.BridgeStateDegraded
	case "unavailable", "disconnected", "error":
		return treewatch.BridgeStateUnavailable
	default:
		if b.HasError {
			return treewatch.BridgeStateUnavailable
		}
		return treewatch.BridgeStateDegraded
	}
}

func mergeBridgeStatus(cur, next nectere.WatchBridgeStatus) nectere.WatchBridgeStatus {
	if !cur.Configured {
		return next
	}
	if strings.EqualFold(next.State, "unavailable") || strings.EqualFold(next.State, "disconnected") {
		cur.State = next.State
	} else if strings.EqualFold(next.State, "degraded") && !strings.EqualFold(cur.State, "unavailable") {
		cur.State = next.State
	}
	cur.HasError = cur.HasError || next.HasError
	if next.Attempt > cur.Attempt {
		cur.Attempt = next.Attempt
	}
	return cur
}

func obligationIDForKey(raw string) string {
	d, err := contract.CanonicalDigest(raw)
	if err != nil {
		return BridgeObligationID
	}
	return string(d)
}

func mustPayloadJSON(v any) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func watchHTTPStatus(err error) int {
	var we *nectere.WatchPortError
	if errors.As(err, &we) {
		return we.StatusCode
	}
	return 0
}

func watchErrorCode(err error) string {
	var we *nectere.WatchPortError
	if errors.As(err, &we) && we.Code != "" {
		return we.Code
	}
	r := contract.ReasonOf(err)
	if r != contract.ReasonNone {
		return string(r)
	}
	return "watchport_error"
}

func classifyWatchErrorAction(err error, fallback string) string {
	if nectere.IsWatchForbidden(err) {
		return "watchport_forbidden_403"
	}
	if nectere.IsWatchNotFound(err) {
		return "watchport_not_found_404"
	}
	if nectere.IsWatchConflict(err) {
		return "watchport_conflict_409"
	}
	return fallback
}

func preserveDispatchState(prev dispatchwatch.State, dec dispatchwatch.Decision) dispatchwatch.State {
	keep := prev
	if dec.Superseded || prev.SwarmID == "" {
		keep = dispatchwatch.State{
			SwarmID:         dec.NextState.SwarmID,
			ObligationID:    dec.NextState.ObligationID,
			Generation:      dec.NextState.Generation,
			Epoch:           dec.NextState.Epoch,
			Phase:           dispatchwatch.PhaseObserving,
			SupersededCount: dec.NextState.SupersededCount,
		}
	}
	keep.SwarmID = dec.NextState.SwarmID
	keep.ObligationID = dec.NextState.ObligationID
	keep.Generation = dec.NextState.Generation
	keep.Epoch = dec.NextState.Epoch
	if keep.Phase != dispatchwatch.PhaseProbing && keep.Phase != dispatchwatch.PhaseEscalated {
		keep.Phase = dispatchwatch.PhaseObserving
	}
	keep.ActiveReason = dec.NextState.ActiveReason
	keep.ConditionSince = dec.NextState.ConditionSince
	keep.LastEvaluatedAt = dec.NextState.LastEvaluatedAt
	return keep
}

func preserveAccordState(prev accordwatch.State, in accordwatch.Input) accordwatch.State {
	if (prev.Generation != 0 || prev.Epoch != 0 || prev.Phase != "") &&
		(in.Generation > prev.Generation || in.Epoch > prev.Epoch || (prev.Phase != "" && in.Phase != prev.Phase)) {
		return accordwatch.State{
			SwarmID:    in.SwarmID,
			GateID:     in.GateID,
			Phase:      in.Phase,
			Generation: in.Generation,
			Epoch:      in.Epoch,
		}
	}
	keep := prev
	keep.SwarmID = in.SwarmID
	keep.GateID = in.GateID
	keep.Phase = in.Phase
	keep.Generation = in.Generation
	keep.Epoch = in.Epoch
	return keep
}

func boolString(ok bool, val string) string {
	if ok {
		return val
	}
	return ""
}

func boolToInt(ok bool) int {
	if ok {
		return 1
	}
	return 0
}

func extractAttemptFromMeta(meta map[string]any) (uint64, bool) {
	if meta == nil {
		return 0, false
	}
	raw, ok := meta["attempt"]
	if !ok {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		if v > 0 {
			return uint64(v), true
		}
	case int64:
		if v > 0 {
			return uint64(v), true
		}
	case uint64:
		if v > 0 {
			return v, true
		}
	}
	return 0, false
}

type suppressedEmissionState struct {
	Action     string `json:"action"`
	ReasonCode string `json:"reason_code"`
	EffectKey  string `json:"effect_key"`
	Generation uint64 `json:"generation"`
	Epoch      uint64 `json:"epoch"`
}

func suppressedEmissionKey(swarmID, obligationID string, watcher WatcherKind, shadow bool) string {
	prefix := "paused:lastact|"
	if shadow {
		prefix = "shadow:lastact|"
	}
	return prefix + string(watcher) + "|" + swarmID + "|" + obligationID
}

func (r *Reconciler) isDuplicateSuppressedEmission(ctx context.Context, swarmID, obligationID string, watcher WatcherKind, act, reasonCode, effectKey string, gen, epoch uint64, shadow bool) bool {
	if effectKey == "" {
		return false
	}
	var prev suppressedEmissionState
	found, err := r.store.LoadWatcherState(ctx, suppressedEmissionKey(swarmID, obligationID, watcher, shadow), &prev)
	return err == nil && found && prev == suppressedEmissionState{
		Action: act, ReasonCode: reasonCode, EffectKey: effectKey, Generation: gen, Epoch: epoch,
	}
}

func (r *Reconciler) recordSuppressedEmission(ctx context.Context, swarmID, obligationID string, watcher WatcherKind, act, reasonCode, effectKey string, gen, epoch uint64, shadow bool, now time.Time) {
	if effectKey == "" {
		return
	}
	_ = r.store.SaveWatcherState(ctx, suppressedEmissionKey(swarmID, obligationID, watcher, shadow), watcher, swarmID, suppressedEmissionState{
		Action: act, ReasonCode: reasonCode, EffectKey: effectKey, Generation: gen, Epoch: epoch,
	}, now)
}

type pollFailureState struct {
	Action     string `json:"action"`
	ReasonCode string `json:"reason_code"`
	HTTPStatus int    `json:"http_status"`
	ErrorCode  string `json:"error_code"`
}

func (r *Reconciler) logPollFailureIfChanged(ctx context.Context, tick uint64, scope, act, rc string, status int, errCode string, shadow bool, now time.Time, res *TickResult) {
	key := "pollfail|" + scope
	cur := pollFailureState{Action: act, ReasonCode: rc, HTTPStatus: status, ErrorCode: errCode}
	var prev pollFailureState
	if found, err := r.store.LoadWatcherState(ctx, key, &prev); err == nil && found && prev == cur {
		return
	}
	if _, err := r.logDecision(ctx, DecisionLogEntry{
		RecordedAt:  now.Format(sqliteTimeFormat),
		Tick:        tick,
		SwarmID:     ControlSwarmID,
		Watcher:     WatcherSupervisor,
		Action:      act,
		ReasonCode:  rc,
		Shadow:      shadow,
		Dispatched:  false,
		PayloadJSON: mustPayloadJSON(map[string]any{"http_status": status, "error": errCode}),
	}); err == nil {
		res.DecisionsLogged++
		_ = r.store.SaveWatcherState(ctx, key, WatcherSupervisor, ControlSwarmID, cur, now)
	}
}

func (r *Reconciler) clearPollFailureState(ctx context.Context, scope string, now time.Time) {
	key := "pollfail|" + scope
	var prev pollFailureState
	if found, err := r.store.LoadWatcherState(ctx, key, &prev); err == nil && found && prev.Action != "" {
		_ = r.store.SaveWatcherState(ctx, key, WatcherSupervisor, ControlSwarmID, pollFailureState{}, now)
	}
}

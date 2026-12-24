package treewatch

import (
	"fmt"
	"slices"
	"sort"
)

// BridgeBackoffSec returns the deterministic backoff duration in seconds for
// the given 1-indexed attempt/failure count:
//
//	attempt <= 1 -> 30s
//	attempt == 2 -> 120s
//	attempt >= 3 -> 300s
func BridgeBackoffSec(attempt int) int64 {
	switch {
	case attempt <= 1:
		return BridgeBackoffSec1
	case attempt == 2:
		return BridgeBackoffSec2
	default:
		return BridgeBackoffSec3
	}
}

// BridgeNeedsReconnect reports whether a bridge observation requires a
// reconnect attempt:
//   - bridge state == "unavailable", OR
//   - 0 online peers while remote tasks are active.
func BridgeNeedsReconnect(state BridgeState, onlinePeers, activeRemoteTasks int) bool {
	if state == BridgeStateUnavailable {
		return true
	}
	return onlinePeers <= 0 && activeRemoteTasks > 0
}

// BridgeObservation is a bounded, zero-URL observation of a remote bridge.
type BridgeObservation struct {
	BridgeID           string           `json:"bridge_id"`
	State              BridgeState      `json:"state"`
	OnlinePeers        int              `json:"online_peers"`
	ActiveRemoteTasks  int              `json:"active_remote_tasks"`
	ReconnectResult    ReconnectOutcome `json:"reconnect_result,omitempty"`
	ReconnectEffectKey string           `json:"reconnect_effect_key,omitempty"`
}

// BridgeTrackState holds durable per-bridge reconnect & escalation state.
type BridgeTrackState struct {
	BridgeID           string `json:"bridge_id"`
	Epoch              uint64 `json:"epoch"`
	FailedAttempts     int    `json:"failed_attempts"`
	NextRetryAtUnixSec int64  `json:"next_retry_at_unix_sec,omitempty"`
	InFlightEffectKey  string `json:"in_flight_effect_key,omitempty"`
	InFlightAttempt    int    `json:"in_flight_attempt,omitempty"`
	Escalated          bool   `json:"escalated"`
}

// BridgeWatchState holds the complete immutable-by-convention BridgeWatch state.
type BridgeWatchState struct {
	Bridges map[string]BridgeTrackState `json:"bridges,omitempty"` // keyed by BridgeID
}

// Clone returns a deep copy of BridgeWatchState so Reduce never mutates caller state.
func (s BridgeWatchState) Clone() BridgeWatchState {
	out := BridgeWatchState{
		Bridges: make(map[string]BridgeTrackState, len(s.Bridges)),
	}
	for k, v := range s.Bridges {
		out.Bridges[k] = v
	}
	return out
}

// BridgeWatchInput is the pure input to ReduceBridgeWatch.
type BridgeWatchInput struct {
	NowUnixSec   int64               `json:"now_unix_sec"`
	Observations []BridgeObservation `json:"observations,omitempty"`
}

// BridgeWatchResult is the pure output of ReduceBridgeWatch.
type BridgeWatchResult struct {
	State   BridgeWatchState `json:"state"`
	Effects []Effect         `json:"effects,omitempty"`
}

// ReduceBridgeWatch executes one pure deterministic step of BridgeWatch.
//
// Invariants:
//   - Accepts ZERO URLs (any URL in BridgeID or ReconnectEffectKey returns ErrURLRejected).
//   - Triggers bridge_reconnect when state=="unavailable" or (online_peers==0 && active_remote_tasks>0).
//   - Enforces deterministic backoff schedule 30s -> 120s -> 300s across failures.
//   - Emits ONE bridge_escalate effect after 3 failed attempts and latches until recovery.
//   - Deterministic output order sorted by BridgeID.
func ReduceBridgeWatch(state BridgeWatchState, in BridgeWatchInput) (BridgeWatchResult, error) {
	for _, obs := range in.Observations {
		if err := ValidateOpaqueID(obs.BridgeID); err != nil {
			return BridgeWatchResult{}, err
		}
		if obs.ReconnectEffectKey != "" {
			if err := ValidateOpaqueID(obs.ReconnectEffectKey); err != nil {
				return BridgeWatchResult{}, err
			}
		}
		if !obs.State.IsValid() {
			return BridgeWatchResult{}, fmt.Errorf("%w: %q", ErrInvalidState, obs.State)
		}
		if obs.ReconnectResult != ReconnectNone {
			if ContainsURL(string(obs.ReconnectResult)) {
				return BridgeWatchResult{}, fmt.Errorf("%w: reconnect_result", ErrURLRejected)
			}
			if !obs.ReconnectResult.IsValid() {
				return BridgeWatchResult{}, fmt.Errorf("%w: reconnect_result %q", ErrInvalidState, obs.ReconnectResult)
			}
		}
	}

	next := state.Clone()
	obsList := slices.Clone(in.Observations)
	sort.SliceStable(obsList, func(i, j int) bool {
		return obsList[i].BridgeID < obsList[j].BridgeID
	})

	var effects []Effect
	now := in.NowUnixSec

	for _, obs := range obsList {
		tr := next.Bridges[obs.BridgeID]
		tr.BridgeID = obs.BridgeID
		if tr.Epoch == 0 {
			tr.Epoch = 1
		}

		// 1. Process reconnect outcome if reported for the current in-flight attempt.
		if obs.ReconnectResult != ReconnectNone {
			keyMatches := obs.ReconnectEffectKey == "" || obs.ReconnectEffectKey == tr.InFlightEffectKey
			if keyMatches && tr.InFlightEffectKey != "" {
				switch obs.ReconnectResult {
				case ReconnectSucceeded:
					tr.InFlightEffectKey = ""
					tr.InFlightAttempt = 0
					tr.FailedAttempts = 0
					tr.NextRetryAtUnixSec = 0
					tr.Escalated = false
					tr.Epoch++
				case ReconnectFailed:
					tr.InFlightEffectKey = ""
					tr.InFlightAttempt = 0
					tr.FailedAttempts++
					backoff := BridgeBackoffSec(tr.FailedAttempts)
					tr.NextRetryAtUnixSec = now + backoff
					if tr.FailedAttempts >= BridgeMaxFailedAttempts && !tr.Escalated {
						tr.Escalated = true
						effKey := BridgeEscalateEffectKey(obs.BridgeID, tr.Epoch, tr.FailedAttempts)
						effects = append(effects, Effect{
							EffectKey: effKey,
							Kind:      EffectBridgeEscalate,
							BridgeEscalate: &BridgeEscalateEffect{
								BridgeID:       obs.BridgeID,
								Epoch:          tr.Epoch,
								FailedAttempts: tr.FailedAttempts,
								BackoffSeconds: backoff,
								ReasonCode:     ReasonBridgeReconnectExhausted,
							},
						})
					}
				}
			}
		}

		// 2. Check current bridge health.
		needsReconnect := BridgeNeedsReconnect(obs.State, obs.OnlinePeers, obs.ActiveRemoteTasks)
		if !needsReconnect {
			// Healthy or idle (no active remote tasks): reset outage state if any.
			if tr.FailedAttempts > 0 || tr.Escalated || tr.InFlightEffectKey != "" || tr.NextRetryAtUnixSec > 0 {
				tr.FailedAttempts = 0
				tr.NextRetryAtUnixSec = 0
				tr.InFlightEffectKey = ""
				tr.InFlightAttempt = 0
				tr.Escalated = false
				tr.Epoch++
			}
			next.Bridges[obs.BridgeID] = tr
			continue
		}

		// 3. Still degraded/unavailable: if already escalated or attempt in-flight, wait.
		if tr.Escalated || tr.InFlightEffectKey != "" {
			next.Bridges[obs.BridgeID] = tr
			continue
		}

		// 4. Match treewatch.fari eval_bridge_watch: if already at/above max failed
		// attempts without escalation (e.g. rehydrated tracker), escalate once instead
		// of waiting on backoff or emitting attempt=4.
		if tr.FailedAttempts >= BridgeMaxFailedAttempts && !tr.Escalated {
			tr.Escalated = true
			backoff := BridgeBackoffSec(tr.FailedAttempts)
			effKey := BridgeEscalateEffectKey(obs.BridgeID, tr.Epoch, tr.FailedAttempts)
			next.Bridges[obs.BridgeID] = tr
			effects = append(effects, Effect{
				EffectKey: effKey,
				Kind:      EffectBridgeEscalate,
				BridgeEscalate: &BridgeEscalateEffect{
					BridgeID:       obs.BridgeID,
					Epoch:          tr.Epoch,
					FailedAttempts: tr.FailedAttempts,
					BackoffSeconds: backoff,
					ReasonCode:     ReasonBridgeReconnectExhausted,
				},
			})
			continue
		}

		// 5. Enforce backoff schedule (30s -> 120s -> 300s).
		if tr.NextRetryAtUnixSec > 0 && now < tr.NextRetryAtUnixSec {
			next.Bridges[obs.BridgeID] = tr
			continue
		}

		// 5. Emit bridge_reconnect for next attempt.
		attempt := tr.FailedAttempts + 1
		backoff := BridgeBackoffSec(attempt)
		reason := ReasonBridgeZeroOnlinePeers
		if obs.State == BridgeStateUnavailable {
			reason = ReasonBridgeUnavailable
		}
		effKey := BridgeReconnectEffectKey(obs.BridgeID, tr.Epoch, attempt)
		tr.InFlightEffectKey = effKey
		tr.InFlightAttempt = attempt
		next.Bridges[obs.BridgeID] = tr

		effects = append(effects, Effect{
			EffectKey: effKey,
			Kind:      EffectBridgeReconnect,
			BridgeReconnect: &BridgeReconnectEffect{
				BridgeID:       obs.BridgeID,
				Epoch:          tr.Epoch,
				Attempt:        attempt,
				BackoffSeconds: backoff,
				ReasonCode:     reason,
			},
		})
	}

	return BridgeWatchResult{
		State:   next,
		Effects: effects,
	}, nil
}

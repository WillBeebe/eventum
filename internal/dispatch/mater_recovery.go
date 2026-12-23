package dispatch

import (
	"slices"
	"sync"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/mater/effect"
)

// ShadowParityReport summarizes shadow comparisons between Eventum's native
// recovery disposition and Mater's pure effect.Recover classification.
type ShadowParityReport struct {
	Total         int
	Matches       int
	Disagreements int
	Comparisons   []effect.Comparison
}

const maxShadowComparisons = 256

type recoveryShadowVerifier struct {
	mu            sync.Mutex
	total         int
	matches       int
	disagreements int
	comparisons   []effect.Comparison
	next          int
	full          bool
}

func newRecoveryShadowVerifier() *recoveryShadowVerifier {
	return &recoveryShadowVerifier{}
}

func (v *recoveryShadowVerifier) record(cmp effect.Comparison) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.total++
	if cmp.Match {
		v.matches++
	} else {
		v.disagreements++
	}
	if len(v.comparisons) < maxShadowComparisons {
		v.comparisons = append(v.comparisons, cmp)
		return
	}
	v.comparisons[v.next] = cmp
	v.next = (v.next + 1) % maxShadowComparisons
	v.full = true
}

func (v *recoveryShadowVerifier) report() ShadowParityReport {
	if v == nil {
		return ShadowParityReport{}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	var comps []effect.Comparison
	if !v.full {
		comps = slices.Clone(v.comparisons)
	} else {
		comps = make([]effect.Comparison, maxShadowComparisons)
		n := copy(comps, v.comparisons[v.next:])
		copy(comps[n:], v.comparisons[:v.next])
	}
	return ShadowParityReport{
		Total:         v.total,
		Matches:       v.matches,
		Disagreements: v.disagreements,
		Comparisons:   comps,
	}
}

// RecoveryShadowReport returns an immutable snapshot of all shadow comparisons
// recorded during recoverSendingEffect passes.
func (d *Dispatcher) RecoveryShadowReport() ShadowParityReport {
	if d == nil {
		return ShadowParityReport{}
	}
	return d.shadow.report()
}

// ClassifyRecovery is Eventum's pure Mater recovery classifier for open
// sending effects, suitable for contracttest.Recovery verification (R01-R20).
func ClassifyRecovery(lookup effect.Lookup, replay effect.Replay) effect.Disposition {
	return effect.Recover(lookup, replay)
}

// MapObservationToMaterLookup translates an Executor.Lookup result into Mater's
// verified effect.Lookup taxonomy. Unrecognized or handle-less states fail
// closed to effect.Uncertain.
func MapObservationToMaterLookup(obs contract.Observation, lookupErr error) effect.Lookup {
	if lookupErr != nil {
		if contract.IsKind(lookupErr, contract.ErrKindNotStarted) {
			return effect.ProvenAbsent
		}
		return effect.Uncertain
	}
	if obs.Handle == "" {
		return effect.Uncertain
	}
	switch obs.Status {
	case contract.EffectAccepted, contract.EffectCompleted:
		return effect.Applied
	case contract.EffectRejected, contract.EffectFailed, contract.EffectCancelled:
		return effect.Rejected
	case contract.EffectSubmitted, contract.EffectRunning:
		return effect.Pending
	default:
		return effect.Uncertain
	}
}

// HostDispositionForSending computes Eventum's native recovery disposition for
// an open sending effect from adapter lookup capability, lookup response,
// current gate status, and receiver-side idempotency support.
func HostDispositionForSending(hasLookup bool, obs contract.Observation, lookupErr error, gateCurrent, durableDedup bool) effect.Disposition {
	if !hasLookup {
		if gateCurrent && durableDedup {
			return effect.RetrySame
		}
		return effect.Hold
	}
	if lookupErr != nil {
		if contract.IsKind(lookupErr, contract.ErrKindNotStarted) {
			if gateCurrent {
				return effect.RetrySame
			}
			return effect.Hold
		}
		if gateCurrent && durableDedup {
			return effect.RetrySame
		}
		return effect.Hold
	}
	if obs.Handle == "" {
		if gateCurrent && durableDedup {
			return effect.RetrySame
		}
		return effect.Hold
	}
	switch obs.Status {
	case contract.EffectAccepted, contract.EffectCompleted:
		return effect.RecordApplied
	case contract.EffectRejected, contract.EffectFailed, contract.EffectCancelled:
		return effect.RecordRejected
	case contract.EffectSubmitted, contract.EffectRunning:
		return effect.Observe
	default:
		return effect.Hold
	}
}

// CompareSendingRecoveryParity shadow-compares Eventum's native sending
// recovery disposition against Mater's pure effect.Recover classification.
func CompareSendingRecoveryParity(hasLookup bool, obs contract.Observation, lookupErr error, gateCurrent, durableDedup bool, reason string) effect.Comparison {
	hostDisp := HostDispositionForSending(hasLookup, obs, lookupErr, gateCurrent, durableDedup)
	lookup := effect.Uncertain
	if hasLookup {
		lookup = MapObservationToMaterLookup(obs, lookupErr)
	}
	// When a handle was already recovered, blind Start retry is never allowed.
	effectiveDedup := durableDedup && !(hasLookup && lookupErr == nil && obs.Handle != "")
	materDisp := ClassifyRecovery(lookup, effect.Replay{
		GateCurrent:          gateCurrent,
		DurableDeduplication: effectiveDedup,
	})
	return effect.Compare(hostDisp, materDisp, reason)
}

func (d *Dispatcher) classifySendingRecovery(hasLookup bool, obs contract.Observation, lookupErr error, gateCurrent, durableDedup bool, reason string) (effect.Disposition, bool) {
	lookup := effect.Uncertain
	if hasLookup {
		lookup = MapObservationToMaterLookup(obs, lookupErr)
	}
	effectiveDedup := durableDedup && !(hasLookup && lookupErr == nil && obs.Handle != "")
	materDisp := ClassifyRecovery(lookup, effect.Replay{
		GateCurrent:          gateCurrent,
		DurableDeduplication: effectiveDedup,
	})
	hostDisp := HostDispositionForSending(hasLookup, obs, lookupErr, gateCurrent, durableDedup)
	cmp := effect.Compare(hostDisp, materDisp, reason)
	d.shadow.record(cmp)
	if !cmp.Match {
		// Fail closed on any shadow parity disagreement.
		return effect.Hold, false
	}
	return materDisp, true
}

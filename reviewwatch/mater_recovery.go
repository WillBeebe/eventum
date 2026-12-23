package reviewwatch

import (
	"slices"
	"sync"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/mater/effect"
)

// ShadowParityReport summarizes shadow comparisons between reviewwatch's native
// pending-intent recovery disposition and Mater's pure effect.Recover.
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
// recorded during recoverPendingIntent passes.
func (r *Reconciler) RecoveryShadowReport() ShadowParityReport {
	if r == nil {
		return ShadowParityReport{}
	}
	return r.shadow.report()
}

// ClassifyRecovery is reviewwatch's pure Mater recovery classifier for pending
// repair intents, suitable for contracttest.Recovery verification (R01-R20).
func ClassifyRecovery(lookup effect.Lookup, replay effect.Replay) effect.Disposition {
	return effect.Recover(lookup, replay)
}

// MapRepairLookupToMaterEffect translates a ReviewPort.LookupRepair result
// pair into Mater's verified effect.Lookup taxonomy.
func MapRepairLookupToMaterEffect(res nectere.RepairLookupResult, lookupErr error) effect.Lookup {
	if lookupErr != nil {
		return effect.Uncertain
	}
	if !res.Found {
		return effect.ProvenAbsent
	}
	if res.Result == nil {
		return effect.Uncertain
	}
	switch res.Result.Outcome {
	case nectere.RepairApplied, nectere.RepairAlreadyFilled:
		return effect.Applied
	case nectere.RepairSuperseded, nectere.RepairBlocked:
		return effect.Rejected
	default:
		return effect.Uncertain
	}
}

// HostDispositionForRepairLookup computes reviewwatch's native recovery
// disposition for a LookupRepair observation under current slot gate state.
func HostDispositionForRepairLookup(res nectere.RepairLookupResult, lookupErr error, gateCurrent bool) effect.Disposition {
	if lookupErr != nil {
		return effect.Hold
	}
	if !res.Found {
		if gateCurrent {
			return effect.RetrySame
		}
		return effect.Hold
	}
	if res.Result == nil {
		return effect.Hold
	}
	switch res.Result.Outcome {
	case nectere.RepairApplied, nectere.RepairAlreadyFilled:
		return effect.RecordApplied
	case nectere.RepairSuperseded, nectere.RepairBlocked:
		return effect.RecordRejected
	default:
		return effect.Hold
	}
}

// CompareRepairLookupParity shadow-compares reviewwatch's native lookup
// disposition against Mater's pure effect.Recover classification.
func CompareRepairLookupParity(res nectere.RepairLookupResult, lookupErr error, gateCurrent, durableDedup bool, reason string) effect.Comparison {
	hostDisp := HostDispositionForRepairLookup(res, lookupErr, gateCurrent)
	lookup := MapRepairLookupToMaterEffect(res, lookupErr)
	materDisp := ClassifyRecovery(lookup, effect.Replay{
		GateCurrent:          gateCurrent,
		DurableDeduplication: durableDedup,
	})
	return effect.Compare(hostDisp, materDisp, reason)
}

func (r *Reconciler) classifyPendingIntentRecovery(res nectere.RepairLookupResult, lookupErr error, gateCurrent, durableDedup bool, reason string) (effect.Disposition, bool) {
	lookup := MapRepairLookupToMaterEffect(res, lookupErr)
	materDisp := ClassifyRecovery(lookup, effect.Replay{
		GateCurrent:          gateCurrent,
		DurableDeduplication: durableDedup,
	})
	hostDisp := HostDispositionForRepairLookup(res, lookupErr, gateCurrent)
	cmp := effect.Compare(hostDisp, materDisp, reason)
	r.shadow.record(cmp)
	if !cmp.Match {
		return effect.Hold, false
	}
	return materDisp, true
}

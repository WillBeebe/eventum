package observe

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// PlanOffline builds a deterministic, strictly read-only contract.PlanReport
// from an evaluated Snapshot and operator maintenance bindings (keyed by claim
// ID). It never acquires locks, mutates graphs, or invokes external adapters
// (docs/vestigium.md, docs/operations.md).
func PlanOffline(snap contract.Snapshot, bindings map[string]contract.MaintenanceSpec) (contract.PlanReport, error) {
	staleSet := make([]string, 0, len(snap.Queue))
	readyFrontier := make([]string, 0)
	quarantined := make([]string, 0)
	claims := make([]contract.PlannedClaim, 0, len(snap.Queue))

	for _, entry := range snap.Queue {
		staleSet = append(staleSet, entry.ClaimID)
		cv := snap.Claims[entry.ClaimID]

		pc := contract.PlannedClaim{
			ClaimID:              entry.ClaimID,
			Depth:                entry.Depth,
			Revision:             entry.Revision,
			BlockingDependencies: slices.Clone(entry.BlockingDependencies),
			InputFingerprint:     cv.InputFingerprint,
		}

		binding, hasBinding := bindings[entry.ClaimID]
		if hasBinding && binding.Graph != "" && snap.Graph.GraphID != "" && binding.Graph != snap.Graph.GraphID {
			hasBinding = false
		}
		switch {
		case entry.Revoked:
			pc.Status = "quarantined"
			pc.Reason = contract.ReasonClaimRevoked
			quarantined = append(quarantined, entry.ClaimID)

		case len(entry.BlockingDependencies) > 0:
			pc.Status = "waiting_dependency"
			pc.Reason = contract.ReasonWaitingDependency
			if hasBinding {
				pc.Target = binding.Target
			}

		case !hasBinding:
			pc.Status = "manual"
			pc.Reason = contract.ReasonManualMaintenance

		default:
			pc.Status = "ready"
			pc.Target = binding.Target
			if snap.Graph.Namespace != "" && snap.Graph.Epoch >= 1 && cv.InputFingerprint != "" {
				bDig, err := contract.CanonicalDigest(binding)
				if err != nil {
					return contract.PlanReport{}, err
				}
				rk, err := contract.RepairKey(snap.Graph.Namespace, snap.Graph.GraphID, snap.Graph.Epoch, entry.ClaimID, cv.InputFingerprint, bDig, 0)
				if err != nil {
					return contract.PlanReport{}, err
				}
				pc.RepairKey = rk
			}
			readyFrontier = append(readyFrontier, entry.ClaimID)
		}

		claims = append(claims, pc)
	}

	slices.SortFunc(staleSet, strings.Compare)
	slices.SortFunc(quarantined, strings.Compare)

	var earliestCopy *time.Time
	if snap.EarliestExpiry != nil {
		u := snap.EarliestExpiry.UTC()
		earliestCopy = &u
	}

	return contract.PlanReport{
		Namespace:       snap.Graph.Namespace,
		GraphID:         snap.Graph.GraphID,
		GraphEpoch:      snap.Graph.Epoch,
		EvaluatedAt:     snap.ObservedAt.UTC(),
		StaleSet:        staleSet,
		ReadyFrontier:   readyFrontier,
		Quarantined:     quarantined,
		Claims:          claims,
		EstimatedStarts: len(readyFrontier),
		EarliestExpiry:  earliestCopy,
	}, nil
}

// PlanGraphFile observes ref at explicit UTC time at without acquiring any lock
// and computes its offline PlanReport.
func PlanGraphFile(ctx context.Context, obs *Observer, ref contract.GraphRef, at time.Time, bindings map[string]contract.MaintenanceSpec) (contract.PlanReport, error) {
	if obs == nil {
		obs = New(Config{})
	}
	snap, err := obs.Observe(ctx, ref, at)
	if err != nil {
		return contract.PlanReport{}, err
	}
	return PlanOffline(snap, bindings)
}

// RecheckParityItem mirrors the dry-run item classification produced by
// `dag-ctl recheck --plan` ("planned", "blocked", or "unbound") for offline
// oracle parity verification (docs/vestigium.md, E09).
type RecheckParityItem struct {
	ClaimID   string   `json:"claim_id"`
	Status    string   `json:"status"`
	BlockedBy []string `json:"blocked_by,omitempty"`
}

// ProjectRecheckPlan projects a Snapshot into the exact offline dry-run
// classification used by `dag-ctl recheck --plan`: upstream-first queue order
// where a stale claim is "blocked" iff any blocking dependency was itself not
// planned (i.e. unbound or blocked), "unbound" if it has no binding, and
// "planned" otherwise.
func ProjectRecheckPlan(snap contract.Snapshot, boundClaims map[string]bool) []RecheckParityItem {
	handled := make(map[string]string, len(snap.Queue))
	items := make([]RecheckParityItem, 0, len(snap.Queue))

	for _, entry := range snap.Queue {
		if _, done := handled[entry.ClaimID]; done {
			continue
		}
		var blocked []string
		for _, dep := range entry.BlockingDependencies {
			if handled[dep] != "planned" {
				blocked = append(blocked, dep)
			}
		}
		slices.Sort(blocked)
		item := RecheckParityItem{ClaimID: entry.ClaimID}
		switch {
		case len(blocked) > 0:
			item.Status = "blocked"
			item.BlockedBy = blocked
		case !boundClaims[entry.ClaimID]:
			item.Status = "unbound"
		default:
			item.Status = "planned"
		}
		handled[entry.ClaimID] = item.Status
		items = append(items, item)
	}
	return items
}

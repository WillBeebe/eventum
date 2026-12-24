package observe

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/vestigium"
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
		pc, err := classifyPlannedClaim(snap, entry.ClaimID, entry.Depth, entry.Revision, entry.Revoked, entry.BlockingDependencies, bindings)
		if err != nil {
			return contract.PlanReport{}, err
		}
		switch pc.Status {
		case "quarantined":
			quarantined = append(quarantined, entry.ClaimID)
		case "ready":
			readyFrontier = append(readyFrontier, entry.ClaimID)
		}
		claims = append(claims, pc)
	}

	return buildPlanReport(snap, snap.ObservedAt, staleSet, readyFrontier, quarantined, claims), nil
}

// BuildReproPlan computes a deterministic selective re-reproduction plan from
// an already-loaded *vestigium.Graph at explicit UTC instant at using
// Vestigium's native BuildReproPlan API without acquiring locks or mutating
// persisted graph files.
func BuildReproPlan(vg *vestigium.Graph, at time.Time, opts vestigium.ReproPlanOptions) (vestigium.ReproPlan, error) {
	if vg == nil {
		return vestigium.ReproPlan{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "nil vestigium graph")
	}
	if at.IsZero() {
		return vestigium.ReproPlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "build repro plan requires non-zero explicit UTC timestamp")
	}
	plan, err := vg.BuildReproPlan(at.UTC(), opts)
	if err != nil {
		return vestigium.ReproPlan{}, mapVestigiumError(err, "vestigium BuildReproPlan")
	}
	return plan, nil
}

// BuildReproPlan performs a strictly read-only selective re-reproduction
// planning evaluation of the Vestigium graph file referenced by g.ResolvedPath
// at explicit UTC timestamp at without acquiring locks or mutating the file.
func (o *Observer) BuildReproPlan(ctx context.Context, g contract.GraphRef, at time.Time, opts vestigium.ReproPlanOptions) (vestigium.ReproPlan, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return vestigium.ReproPlan{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "build repro plan canceled", err)
		}
	}
	if at.IsZero() {
		return vestigium.ReproPlan{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "build repro plan requires non-zero explicit UTC timestamp")
	}
	canonicalPath, err := ValidateGraphPath(g.ResolvedPath)
	if err != nil {
		return vestigium.ReproPlan{}, err
	}
	vg, err := loadVestigiumGraph(canonicalPath)
	if err != nil {
		return vestigium.ReproPlan{}, err
	}
	return BuildReproPlan(vg, at.UTC(), opts)
}

// BuildReproPlanFile loads ref at explicit UTC time at without acquiring any
// lock and returns Vestigium's selective re-reproduction plan.
func BuildReproPlanFile(ctx context.Context, obs *Observer, ref contract.GraphRef, at time.Time, opts vestigium.ReproPlanOptions) (vestigium.ReproPlan, error) {
	if obs == nil {
		obs = New(Config{})
	}
	return obs.BuildReproPlan(ctx, ref, at, opts)
}

// ProjectReproPlan projects a Vestigium selective ReproPlan and Snapshot into
// an Eventum contract.PlanReport keyed by operator maintenance bindings, keeping
// unaffected claims outside the selective scope untouched.
func ProjectReproPlan(snap contract.Snapshot, repro vestigium.ReproPlan, bindings map[string]contract.MaintenanceSpec) (contract.PlanReport, error) {
	staleSet := make([]string, 0, len(repro.Queue))
	readyFrontier := make([]string, 0)
	quarantined := make([]string, 0)
	claims := make([]contract.PlannedClaim, 0, len(repro.Queue))

	for _, item := range repro.Queue {
		staleSet = append(staleSet, item.ClaimID)
		revoked := item.Revoked || snap.Claims[item.ClaimID].Revoked
		pc, err := classifyPlannedClaim(snap, item.ClaimID, item.Depth, item.Revision, revoked, item.BlockingDependencies, bindings)
		if err != nil {
			return contract.PlanReport{}, err
		}
		switch pc.Status {
		case "quarantined":
			quarantined = append(quarantined, item.ClaimID)
		case "ready":
			readyFrontier = append(readyFrontier, item.ClaimID)
		}
		claims = append(claims, pc)
	}

	evalAt := snap.ObservedAt
	if evalAt.IsZero() {
		evalAt = repro.EvaluatedAt
	}
	return buildPlanReport(snap, evalAt, staleSet, readyFrontier, quarantined, claims), nil
}

func classifyPlannedClaim(
	snap contract.Snapshot,
	claimID string,
	depth int,
	revision uint64,
	revoked bool,
	blockingDeps []string,
	bindings map[string]contract.MaintenanceSpec,
) (contract.PlannedClaim, error) {
	cv := snap.Claims[claimID]
	pc := contract.PlannedClaim{
		ClaimID:              claimID,
		Depth:                depth,
		Revision:             revision,
		BlockingDependencies: slices.Clone(blockingDeps),
		InputFingerprint:     cv.InputFingerprint,
	}

	binding, hasBinding := bindings[claimID]
	if hasBinding && binding.Graph != "" && snap.Graph.GraphID != "" && binding.Graph != snap.Graph.GraphID {
		hasBinding = false
	}
	switch {
	case revoked:
		pc.Status = "quarantined"
		pc.Reason = contract.ReasonClaimRevoked

	case len(blockingDeps) > 0:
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
				return contract.PlannedClaim{}, err
			}
			rk, err := contract.RepairKey(snap.Graph.Namespace, snap.Graph.GraphID, snap.Graph.Epoch, claimID, cv.InputFingerprint, bDig, 0)
			if err != nil {
				return contract.PlannedClaim{}, err
			}
			pc.RepairKey = rk
		}
	}
	return pc, nil
}

func buildPlanReport(
	snap contract.Snapshot,
	evalAt time.Time,
	staleSet, readyFrontier, quarantined []string,
	claims []contract.PlannedClaim,
) contract.PlanReport {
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
		EvaluatedAt:     evalAt.UTC(),
		StaleSet:        staleSet,
		ReadyFrontier:   readyFrontier,
		Quarantined:     quarantined,
		Claims:          claims,
		EstimatedStarts: len(readyFrontier),
		EarliestExpiry:  earliestCopy,
	}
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

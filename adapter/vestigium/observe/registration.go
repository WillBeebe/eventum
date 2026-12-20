package observe

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// RegisteredGraph captures one validated local Vestigium graph registration
// pinned by (namespace, graph_id, graph_epoch) (docs/vestigium.md).
type RegisteredGraph struct {
	Ref            contract.GraphRef
	Spec           contract.GraphSpec
	HasMaintenance bool
	Capabilities   contract.ClaimCapabilities
	LastSnapshot   *contract.Snapshot
}

// GraphRegistry tracks active managed Vestigium graph registrations, rejecting
// symlinks, missing/corrupt files, duplicate aliases or physical file targets,
// unexpected epoch or claim-revision rollbacks, and unsupported live features.
type GraphRegistry struct {
	mu               sync.Mutex
	observer         *Observer
	byKey            map[string]*RegisteredGraph // namespace + "\x00" + graphID
	byAlias          map[string]string           // namespace + "\x00" + storageAlias -> graphKey
	byPath           map[string]string           // canonicalPath -> graphKey
	afterObserveHook func(contract.Snapshot)
}

// NewGraphRegistry constructs a GraphRegistry backed by obs.
func NewGraphRegistry(obs *Observer) *GraphRegistry {
	if obs == nil {
		obs = New(Config{})
	}
	return &GraphRegistry{
		observer: obs,
		byKey:    make(map[string]*RegisteredGraph),
		byAlias:  make(map[string]string),
		byPath:   make(map[string]string),
	}
}

// Register validates and registers spec under namespace bound to resolvedPath.
// Calling Register for an existing (namespace, graph_id) with a lower epoch
// fails with ReasonGraphRollback; the same epoch with changed path/alias fails
// with ReasonAliasChanged; an explicit higher epoch invalidates prior pins and
// replaces the registration cleanly (docs/vestigium.md).
func (r *GraphRegistry) Register(ctx context.Context, namespace string, spec contract.GraphSpec, resolvedPath string, hasMaintenance bool, capsOverride *contract.ClaimCapabilities) (RegisteredGraph, error) {
	if err := contract.ValidateID(namespace); err != nil {
		return RegisteredGraph{}, err
	}
	if err := contract.ValidateID(spec.ID); err != nil {
		return RegisteredGraph{}, err
	}
	if spec.Epoch == 0 {
		return RegisteredGraph{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("graph %q epoch must be >= 1", spec.ID))
	}
	if err := contract.ValidateID(spec.StorageAlias); err != nil {
		return RegisteredGraph{}, err
	}

	var caps contract.ClaimCapabilities
	if capsOverride != nil {
		caps = *capsOverride
	} else {
		var err error
		caps, err = r.observer.Capabilities(ctx)
		if err != nil {
			return RegisteredGraph{}, err
		}
	}
	if err := NegotiateActivation(spec, hasMaintenance, caps); err != nil {
		return RegisteredGraph{}, err
	}

	canonicalPath, err := ValidateGraphPath(resolvedPath)
	if err != nil {
		return RegisteredGraph{}, err
	}
	// Verify file parses as a valid vestigium/v1 graph without modifying or creating it.
	if _, err := loadVestigiumGraph(canonicalPath); err != nil {
		return RegisteredGraph{}, err
	}

	gKey := namespace + "\x00" + spec.ID
	aliasKey := namespace + "\x00" + spec.StorageAlias

	r.mu.Lock()
	defer r.mu.Unlock()

	if prevKey, dup := r.byAlias[aliasKey]; dup && prevKey != gKey {
		return RegisteredGraph{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
			fmt.Sprintf("storage_alias %q already registered to another graph in namespace %q", spec.StorageAlias, namespace))
	}
	if prevKey, dup := r.byPath[canonicalPath]; dup && prevKey != gKey {
		return RegisteredGraph{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
			fmt.Sprintf("graph file %q is already registered to another graph", canonicalPath))
	}

	if existing, ok := r.byKey[gKey]; ok {
		if spec.Epoch < existing.Spec.Epoch {
			return RegisteredGraph{}, contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q epoch rollback %d -> %d rejected", spec.ID, existing.Spec.Epoch, spec.Epoch))
		}
		if spec.Epoch == existing.Spec.Epoch {
			if existing.Ref.ResolvedPath != canonicalPath || existing.Ref.StorageAlias != spec.StorageAlias ||
				existing.Spec.ExpectedIdentity != spec.ExpectedIdentity {
				return RegisteredGraph{}, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("graph %q mutated path/alias/identity at epoch %d without explicit new epoch", spec.ID, spec.Epoch))
			}
			// Idempotent re-registration at the same epoch preserves LastSnapshot while
			// updating allowed policy fields such as RequireRevocation.
			existing.Spec = spec
			existing.HasMaintenance = hasMaintenance
			existing.Capabilities = caps
			return *existing, nil
		}
		// Explicit new epoch: invalidate prior alias/path pins and baseline snapshot.
		delete(r.byAlias, namespace+"\x00"+existing.Ref.StorageAlias)
		delete(r.byPath, existing.Ref.ResolvedPath)
	}

	reg := &RegisteredGraph{
		Ref: contract.GraphRef{
			Namespace:        namespace,
			GraphID:          spec.ID,
			Epoch:            spec.Epoch,
			StorageAlias:     spec.StorageAlias,
			ResolvedPath:     canonicalPath,
			ExpectedIdentity: spec.ExpectedIdentity,
		},
		Spec:           spec,
		HasMaintenance: hasMaintenance,
		Capabilities:   caps,
	}
	r.byKey[gKey] = reg
	r.byAlias[aliasKey] = gKey
	r.byPath[canonicalPath] = gKey
	return *reg, nil
}

// Get returns the current RegisteredGraph for (namespace, graphID).
func (r *GraphRegistry) Get(namespace, graphID string) (RegisteredGraph, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, ok := r.byKey[namespace+"\x00"+graphID]
	if !ok {
		return RegisteredGraph{}, false
	}
	return *reg, true
}

// ObserveRegistered performs a read-only observation of (namespace, graphID) at
// explicit time at, verifies no unexpected epoch or claim-revision rollback
// occurred against the last observed snapshot under the same epoch, and records
// the new snapshot as the latest observed baseline.
func (r *GraphRegistry) ObserveRegistered(ctx context.Context, namespace, graphID string, at time.Time) (contract.Snapshot, error) {
	r.mu.Lock()
	reg, ok := r.byKey[namespace+"\x00"+graphID]
	if !ok {
		r.mu.Unlock()
		return contract.Snapshot{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("graph %s/%s is not registered", namespace, graphID))
	}
	ref := reg.Ref
	prev := reg.LastSnapshot
	hook := r.afterObserveHook
	r.mu.Unlock()

	snap, err := r.observer.Observe(ctx, ref, at)
	if err != nil {
		return contract.Snapshot{}, err
	}
	if hook != nil {
		hook(snap)
	}
	if prev != nil {
		if err := CheckRollback(*prev, snap); err != nil {
			return contract.Snapshot{}, err
		}
	}

	r.mu.Lock()
	cur, still := r.byKey[namespace+"\x00"+graphID]
	if !still || cur.Ref.Epoch != ref.Epoch {
		r.mu.Unlock()
		return contract.Snapshot{}, contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %s/%s epoch %d invalidated concurrently during observation", namespace, graphID, ref.Epoch))
	}
	if cur.LastSnapshot != nil && cur.LastSnapshot != prev {
		if err := CheckRollback(*cur.LastSnapshot, snap); err != nil {
			r.mu.Unlock()
			return contract.Snapshot{}, err
		}
	}
	snapCopy := snap
	cur.LastSnapshot = &snapCopy
	r.mu.Unlock()
	return snap, nil
}

// CheckRollback detects unexpected graph epoch regression or same-epoch claim
// deletion / claim revision regression (e.g. from restoring an older graph file
// without an explicit new graph epoch) (docs/vestigium.md).
func CheckRollback(prev, cur contract.Snapshot) error {
	if cur.Graph.Epoch < prev.Graph.Epoch {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %q epoch rolled back %d -> %d", cur.Graph.GraphID, prev.Graph.Epoch, cur.Graph.Epoch))
	}
	if cur.Graph.Epoch > prev.Graph.Epoch {
		// Explicit new epoch replaces prior revision baseline.
		return nil
	}
	prevIDs := make([]string, 0, len(prev.Claims))
	for id := range prev.Claims {
		prevIDs = append(prevIDs, id)
	}
	slices.SortFunc(prevIDs, strings.Compare)
	for _, id := range prevIDs {
		pClaim := prev.Claims[id]
		cClaim, ok := cur.Claims[id]
		if !ok {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q disappeared at epoch %d without explicit new epoch", cur.Graph.GraphID, id, cur.Graph.Epoch))
		}
		if cClaim.Revision < pClaim.Revision {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q revision rolled back %d -> %d at epoch %d",
					cur.Graph.GraphID, id, pClaim.Revision, cClaim.Revision, cur.Graph.Epoch))
		}
		if cClaim.Revision == pClaim.Revision && (cClaim.EvidenceSHA256 != pClaim.EvidenceSHA256 ||
			!cClaim.CreatedAt.Equal(pClaim.CreatedAt) ||
			!cClaim.Expiry.Equal(pClaim.Expiry) ||
			!slices.Equal(cClaim.Dependencies, pClaim.Dependencies)) {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q mutated content at unchanged revision %d (epoch %d)",
					cur.Graph.GraphID, id, cClaim.Revision, cur.Graph.Epoch))
		}
	}
	return nil
}

// Package registry compiles, validates, pins, and resolves Eventum v1
// registries (eventum.registry/v1) for offline validation and fail-closed live
// activation (docs/operations.md, docs/runtime.md, docs/vestigium.md).
package registry

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
)

// MaxScalarInputBytes bounds forwarded scalar string values to prevent raw
// payload/blob forwarding through event metadata.
const MaxScalarInputBytes = 1024

// PipelineBinding maps one portable target pipeline alias to its host-local
// adapter, immutable content digest, and advertised ExecutorCapabilities.
type PipelineBinding struct {
	Adapter       string                        `json:"adapter"`
	ContentDigest contract.Digest               `json:"content_digest"`
	Capabilities  contract.ExecutorCapabilities `json:"capabilities"`
	Disabled      bool                          `json:"disabled,omitempty"`
}

// GraphBinding maps one portable graph storage_alias to its host-local regular
// file path and advertised ClaimCapabilities.
type GraphBinding struct {
	ResolvedPath string                     `json:"resolved_path"`
	Identity     string                     `json:"identity,omitempty"`
	Capabilities contract.ClaimCapabilities `json:"capabilities"`
	Disabled     bool                       `json:"disabled,omitempty"`
}

// HostBindings supplies local operator-managed target and graph resolutions
// required for live activation. Portable registries NEVER embed host paths.
type HostBindings struct {
	Pipelines              map[string]PipelineBinding
	Graphs                 map[string]GraphBinding
	AllowFederationPreview bool
	AllowExpandedLimits    bool
}

// PinRecord records an immutable alias resolution previously pinned by the authority.
type PinRecord struct {
	Kind          string          `json:"kind"` // "pipeline" or "storage_alias"
	Alias         string          `json:"alias"`
	ContentDigest contract.Digest `json:"content_digest,omitempty"`
	ResolvedPath  string          `json:"resolved_path,omitempty"`
	Epoch         uint64          `json:"epoch,omitempty"`
}

// PinnedAliases stores previously accepted alias bindings so changing content
// under a pinned alias is rejected as an error rather than an implicit upgrade.
type PinnedAliases struct {
	pins map[string]PinRecord
}

// NewPinnedAliases creates an empty PinnedAliases map.
func NewPinnedAliases() *PinnedAliases {
	return &PinnedAliases{pins: make(map[string]PinRecord)}
}

// Put records or verifies a pin.
//   - For "pipeline" aliases, changing ContentDigest under an already-pinned
//     alias always fails with ReasonAliasChanged.
//   - For "storage_alias" aliases, rolling back Epoch fails with
//     ReasonGraphRollback; changing ResolvedPath under the same Epoch fails
//     with ReasonAliasChanged; an explicit higher Epoch invalidates and
//     replaces the prior pin (docs/vestigium.md).
func (p *PinnedAliases) Put(rec PinRecord) error {
	key := rec.Kind + "\x00" + rec.Alias
	if existing, ok := p.pins[key]; ok {
		if rec.Kind == "storage_alias" {
			if rec.Epoch < existing.Epoch {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
					fmt.Sprintf("pinned storage_alias %q rolled back epoch %d -> %d", rec.Alias, existing.Epoch, rec.Epoch))
			}
			if rec.Epoch > existing.Epoch {
				p.pins[key] = rec
				return nil
			}
			if existing.ResolvedPath != rec.ResolvedPath {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("pinned storage_alias %q mutated path %q->%q without new epoch", rec.Alias, existing.ResolvedPath, rec.ResolvedPath))
			}
			return nil
		}
		if existing.ContentDigest != rec.ContentDigest || existing.ResolvedPath != rec.ResolvedPath {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
				fmt.Sprintf("pinned %s alias %q mutated (digest %q->%q, path %q->%q)",
					rec.Kind, rec.Alias, existing.ContentDigest, rec.ContentDigest, existing.ResolvedPath, rec.ResolvedPath))
		}
		return nil
	}
	p.pins[key] = rec
	return nil
}

// WorkflowKey returns the canonical map key for a versioned workflow definition.
func WorkflowKey(id string, version uint64) string {
	return fmt.Sprintf("%s@%d", id, version)
}

// Clone returns a copy of p so failed live compilations never partially mutate pins.
func (p *PinnedAliases) Clone() *PinnedAliases {
	out := NewPinnedAliases()
	if p != nil {
		out.pins = maps.Clone(p.pins)
	}
	return out
}

// CompiledRegistry is the validated, normalized, and (in live mode) alias-pinned
// orchestration catalog.
type CompiledRegistry struct {
	Normalized         contract.NormalizedRegistry
	Live               bool
	ResolvedTargets    map[string]contract.TargetSpec
	ResolvedGraphs     map[string]contract.GraphRef
	Workflows          map[string]contract.WorkflowSpec // latest version per workflow ID
	WorkflowsByVersion map[string]contract.WorkflowSpec // key: WorkflowKey(id, version)
	Maintenance        map[string]contract.MaintenanceSpec
	Subscriptions      []contract.SubscriptionSpec
	Pins               *PinnedAliases
}

// LookupWorkflow returns the exact pinned workflow version if present.
func (c *CompiledRegistry) LookupWorkflow(id string, version uint64) (contract.WorkflowSpec, bool) {
	if c == nil {
		return contract.WorkflowSpec{}, false
	}
	wf, ok := c.WorkflowsByVersion[WorkflowKey(id, version)]
	return wf, ok
}

// ValidateReport builds the operator-facing contract.ValidateReport for c.
func (c *CompiledRegistry) ValidateReport() contract.ValidateReport {
	return contract.ValidateReport{
		Valid:             true,
		Offline:           !c.Live,
		CompilerVersion:   c.Normalized.CompilerVersion,
		RegistryDigest:    c.Normalized.Digest,
		UnresolvedAliases: slices.Clone(c.Normalized.UnresolvedAliases),
	}
}

// CompileOffline strictly decodes, normalizes, and validates a registry without
// reading local host files, touching adapters, or opening network connections.
// Unresolved external pipeline and graph aliases are reported distinctly.
func CompileOffline(raw []byte) (*CompiledRegistry, error) {
	reg, err := contract.DecodeRegistry(raw)
	if err != nil {
		return nil, err
	}
	return compileNormalized(reg, false, HostBindings{}, nil)
}

// CompileLive performs all offline checks plus host alias resolution, non-symlink
// regular-file graph path validation, immutable pin checking against prevPins,
// and fail-closed adapter/verifier/precondition/revocation capability checks.
func CompileLive(raw []byte, bindings HostBindings, prevPins *PinnedAliases) (*CompiledRegistry, error) {
	reg, err := contract.DecodeRegistry(raw)
	if err != nil {
		return nil, err
	}
	return compileNormalized(reg, true, bindings, prevPins)
}

func compileNormalized(reg contract.Registry, live bool, bindings HostBindings, prevPins *PinnedAliases) (*CompiledRegistry, error) {
	norm, err := contract.NormalizeRegistry(reg)
	if err != nil {
		return nil, err
	}
	r := norm.Registry

	// Enforce default v1 limit ceiling unless explicitly opted in.
	if live && !bindings.AllowExpandedLimits {
		def := contract.DefaultLimits()
		if r.Limits.Active > def.Active || r.Limits.DailyStarts > def.DailyStarts ||
			r.Limits.RootStarts > def.RootStarts || r.Limits.Depth > def.Depth ||
			r.Limits.MaxSteps > def.MaxSteps || r.Limits.MaxPendingDeliveries > def.MaxPendingDeliveries ||
			r.Limits.MaxJournalBytes > def.MaxJournalBytes {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				"registry exceeds default namespace limits without explicit opt-in")
		}
	}

	targetByID := make(map[string]contract.TargetSpec, len(r.Targets))
	for _, t := range r.Targets {
		targetByID[t.ID] = t
	}

	// Build maintenance lookup map and check self-waits, deadlines, and
	// completion-only adapter restrictions (docs/vestigium.md, docs/operations.md).
	maintByKey := make(map[string]contract.MaintenanceSpec, len(r.Maintenance))
	maintByGraph := make(map[string]bool, len(r.Graphs))
	for _, m := range r.Maintenance {
		maintByKey[m.Graph+"\x00"+m.Claim] = m
		maintByGraph[m.Graph] = true
	}
	if err := checkWorkflowStepsAndSelfWaits(r, targetByID, maintByKey); err != nil {
		return nil, err
	}

	// Validate cross-definition topic cycles (docs/runtime.md §3).
	if err := checkCrossWorkflowTopicCycles(r.Workflows); err != nil {
		return nil, err
	}

	// Validate federation peers and target opt-in references.
	if live && len(r.Peers) > 0 && !bindings.AllowFederationPreview {
		return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"registry declares federation peers but M4 federation preview is disabled")
	}
	peerMap := make(map[string]contract.PeerSpec, len(r.Peers))
	for _, p := range r.Peers {
		for _, tid := range p.AllowedTargets {
			if _, ok := targetByID[tid]; !ok {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
					fmt.Sprintf("peer %q allowed_targets references unknown target %q", p.ID, tid))
			}
		}
		peerMap[p.ID] = p
	}
	for _, t := range r.Targets {
		if t.RemotePeer != "" {
			if live && !bindings.AllowFederationPreview {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("target %q routes to remote peer %q but M4 federation preview is disabled", t.ID, t.RemotePeer))
			}
			peer, ok := peerMap[t.RemotePeer]
			if !ok {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
					fmt.Sprintf("target %q references unregistered remote peer %q", t.ID, t.RemotePeer))
			}
			if len(peer.AllowedTargets) > 0 && !slices.Contains(peer.AllowedTargets, t.ID) {
				return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonPeerUnauthorized,
					fmt.Sprintf("target %q is not in peer %q allowed_targets", t.ID, t.RemotePeer))
			}
		}
	}

	resolvedTargets := make(map[string]contract.TargetSpec, len(r.Targets))
	resolvedGraphs := make(map[string]contract.GraphRef, len(r.Graphs))
	pins := prevPins.Clone()

	if !live {
		for _, t := range r.Targets {
			resolvedTargets[t.ID] = t
		}
		for _, g := range r.Graphs {
			resolvedGraphs[g.ID] = contract.GraphRef{
				Namespace:        r.Namespace,
				GraphID:          g.ID,
				Epoch:            g.Epoch,
				StorageAlias:     g.StorageAlias,
				ExpectedIdentity: g.ExpectedIdentity,
			}
		}
	} else {
		// Resolve & pin all targets; fail closed on missing or incapable adapters.
		updatedTargets := make([]contract.TargetSpec, 0, len(r.Targets))
		for _, t := range r.Targets {
			pb, ok := bindings.Pipelines[t.Pipeline]
			if !ok {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias,
					fmt.Sprintf("target %q pipeline alias %q has no host binding", t.ID, t.Pipeline))
			}
			if pb.Disabled {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("target %q pipeline %q adapter is disabled", t.ID, t.Pipeline))
			}
			if pb.Adapter == "" || contract.ValidateID(pb.Adapter) != nil {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
					fmt.Sprintf("target %q pipeline %q host binding requires valid adapter id", t.ID, t.Pipeline))
			}
			if err := contract.ValidateDigest(pb.ContentDigest); err != nil {
				return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
					fmt.Sprintf("target %q pipeline %q requires pinned SHA-256 content_digest", t.ID, t.Pipeline), err)
			}
			if t.ContentDigest != "" && t.ContentDigest != pb.ContentDigest {
				return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("target %q content_digest %s does not match host binding %s", t.ID, t.ContentDigest, pb.ContentDigest))
			}
			if t.Adapter != "" && t.Adapter != pb.Adapter {
				return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("target %q adapter %q does not match host binding %q", t.ID, t.Adapter, pb.Adapter))
			}
			if !pb.Capabilities.SupportsVerifyLevel(t.Verify) {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("target %q requires verify=%q but adapter %q supports %v", t.ID, t.Verify, pb.Adapter, pb.Capabilities.VerifyLevels))
			}
			if (t.EffectMode == contract.EffectModeIrreversible || t.RequiresPrecondition) && !pb.Capabilities.SupportsPrecondition {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
					fmt.Sprintf("irreversible target %q requires destination commit precondition unsupported by adapter %q", t.ID, pb.Adapter))
			}
			if err := pins.Put(PinRecord{Kind: "pipeline", Alias: t.Pipeline, ContentDigest: pb.ContentDigest}); err != nil {
				return nil, err
			}
			t.ContentDigest = pb.ContentDigest
			if t.Adapter == "" {
				t.Adapter = pb.Adapter
			}
			resolvedTargets[t.ID] = t
			updatedTargets = append(updatedTargets, t)
		}

		// Resolve & pin all graphs; reject symlinks, missing files, duplicate
		// physical targets, and missing live capabilities (revocation/locks).
		seenRealPaths := make(map[string]string, len(r.Graphs))
		for _, g := range r.Graphs {
			gb, ok := bindings.Graphs[g.StorageAlias]
			if !ok {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias,
					fmt.Sprintf("graph %q storage_alias %q has no host binding", g.ID, g.StorageAlias))
			}
			if gb.Disabled {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("graph %q adapter is disabled", g.ID))
			}
			canonicalPath, err := validateLocalGraphPath(gb.ResolvedPath)
			if err != nil {
				return nil, err
			}
			if prevGraph, dup := seenRealPaths[canonicalPath]; dup {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
					fmt.Sprintf("graphs %q and %q resolve to the same local file %q", prevGraph, g.ID, canonicalPath))
			}
			seenRealPaths[canonicalPath] = g.ID
			if !gb.Capabilities.ReadOnlyPlan {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("graph %q adapter %q lacks read-only plan capability", g.ID, gb.Capabilities.Adapter))
			}
			if g.ExpectedIdentity != "" && g.ExpectedIdentity != gb.Identity {
				return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
					fmt.Sprintf("graph %q identity mismatch: expected %q got %q", g.ID, g.ExpectedIdentity, gb.Identity))
			}
			if g.RequireRevocation && !gb.Capabilities.Revocation {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
					fmt.Sprintf("graph %q requires claim revocation but adapter %q does not support it", g.ID, gb.Capabilities.Adapter))
			}
			if maintByGraph[g.ID] {
				if !gb.Capabilities.WriterLock || !gb.Capabilities.ConditionalApply || !gb.Capabilities.SchedulerLockCompat {
					return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
						fmt.Sprintf("graph %q has maintenance bindings but adapter %q lacks writer_lock/conditional_apply/scheduler_lock_compat", g.ID, gb.Capabilities.Adapter))
				}
			}
			if err := pins.Put(PinRecord{Kind: "storage_alias", Alias: g.StorageAlias, ResolvedPath: canonicalPath, Epoch: g.Epoch}); err != nil {
				return nil, err
			}
			resolvedGraphs[g.ID] = contract.GraphRef{
				Namespace:        r.Namespace,
				GraphID:          g.ID,
				Epoch:            g.Epoch,
				StorageAlias:     g.StorageAlias,
				ResolvedPath:     canonicalPath,
				ExpectedIdentity: g.ExpectedIdentity,
			}
		}

		// Re-normalize with resolved target digests so live digest pins exact versions.
		r.Targets = updatedTargets
		norm, err = contract.NormalizeRegistry(r)
		if err != nil {
			return nil, err
		}
		norm.UnresolvedAliases = []contract.UnresolvedAlias{}
	}

	workflows := make(map[string]contract.WorkflowSpec, len(norm.Registry.Workflows))
	workflowsByVer := make(map[string]contract.WorkflowSpec, len(norm.Registry.Workflows))
	var subs []contract.SubscriptionSpec
	for _, wf := range norm.Registry.Workflows {
		workflows[wf.ID] = wf // norm.Registry.Workflows is sorted ascending by (ID, Version)
		workflowsByVer[WorkflowKey(wf.ID, wf.Version)] = wf
		if wf.On != nil {
			subs = append(subs, contract.SubscriptionSpec{
				Namespace:      norm.Registry.Namespace,
				SubscriptionID: wf.ID,
				Version:        wf.Version,
				DefinitionID:   wf.ID,
				Source:         wf.On.Source,
				Topic:          wf.On.Type,
				Match:          maps.Clone(wf.On.Match),
			})
		}
	}

	return &CompiledRegistry{
		Normalized:         norm,
		Live:               live,
		ResolvedTargets:    resolvedTargets,
		ResolvedGraphs:     resolvedGraphs,
		Workflows:          workflows,
		WorkflowsByVersion: workflowsByVer,
		Maintenance:        maintByKey,
		Subscriptions:      subs,
		Pins:               pins,
	}, nil
}

func checkWorkflowStepsAndSelfWaits(r contract.Registry, targets map[string]contract.TargetSpec, maint map[string]contract.MaintenanceSpec) error {
	for _, wf := range r.Workflows {
		stepByID := make(map[string]contract.StepSpec, len(wf.Steps))
		for _, st := range wf.Steps {
			stepByID[st.ID] = st
		}
		for _, st := range wf.Steps {
			if st.DeadlineS > 0 && st.DeadlineS > wf.DeadlineS {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration,
					fmt.Sprintf("workflow %q step %q deadline_s %d exceeds workflow deadline_s %d", wf.ID, st.ID, st.DeadlineS, wf.DeadlineS))
			}
			// A completion-only target cannot satisfy an acceptance join (docs/operations.md).
			for _, predID := range st.After {
				pred := stepByID[predID]
				if predTarget, ok := targets[pred.Target]; ok && predTarget.Verify != contract.VerifyAccepted {
					return contract.NewError(contract.ErrKindInvalid, contract.ReasonVerifyLevelLow,
						fmt.Sprintf("workflow %q step %q join predecessor %q uses completion-only target %q; acceptance join requires verify=accepted",
							wf.ID, st.ID, predID, pred.Target))
				}
			}
			if st.RequiresFresh != nil {
				g := st.RequiresFresh
				if g.WaitDeadlineS > 0 && g.WaitDeadlineS > wf.DeadlineS {
					return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration,
						fmt.Sprintf("workflow %q step %q wait_deadline_s %d exceeds workflow deadline_s %d", wf.ID, st.ID, g.WaitDeadlineS, wf.DeadlineS))
				}
				// Reject obvious self-waits: guarded step targeting the same
				// target that maintains one of its guarded claims.
				for _, claimID := range g.Claims {
					if m, ok := maint[g.Graph+"\x00"+claimID]; ok && m.Target == st.Target {
						return contract.NewError(contract.ErrKindInvalid, contract.ReasonSelfWait,
							fmt.Sprintf("workflow %q step %q self-waits on claim (%s,%s) maintained by same target %q",
								wf.ID, st.ID, g.Graph, claimID, st.Target))
					}
				}
			}
		}
	}
	return nil
}

// checkCrossWorkflowTopicCycles rejects direct or transitive trigger-to-emit
// cycles across workflow definitions (docs/runtime.md §3).
func checkCrossWorkflowTopicCycles(wfs []contract.WorkflowSpec) error {
	// Map each subscribed topic -> list of subscriber workflows.
	subscribers := make(map[string][]contract.WorkflowSpec)
	for _, wf := range wfs {
		if wf.On != nil {
			subscribers[wf.On.Type] = append(subscribers[wf.On.Type], wf)
		}
	}
	adj := make(map[string][]string, len(wfs))
	for _, wf := range wfs {
		srcKey := WorkflowKey(wf.ID, wf.Version)
		seenNext := make(map[string]struct{})
		addEdge := func(dst contract.WorkflowSpec) {
			dstKey := WorkflowKey(dst.ID, dst.Version)
			if _, dup := seenNext[dstKey]; !dup {
				seenNext[dstKey] = struct{}{}
				adj[srcKey] = append(adj[srcKey], dstKey)
			}
		}
		for _, topic := range wf.Emits {
			for _, dst := range subscribers[topic] {
				addEdge(dst)
			}
		}
		// Every workflow emits workflow.succeeded / workflow.failed on settlement.
		// If a subscriber pins match["definition_id"], only matching source IDs connect.
		for _, topic := range []string{contract.TopicWorkflowSucceeded, contract.TopicWorkflowFailed} {
			for _, dst := range subscribers[topic] {
				if defFilter, ok := dst.On.Match["definition_id"].(string); ok && defFilter != "" && defFilter != wf.ID {
					continue
				}
				addEdge(dst)
			}
		}
		slices.Sort(adj[srcKey])
	}

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(wfs))
	var dfs func(id string) error
	dfs = func(id string) error {
		state[id] = visiting
		for _, next := range adj[id] {
			switch state[next] {
			case visiting:
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonCycleDetected,
					fmt.Sprintf("cross-definition topic cycle detected involving %q -> %q", id, next))
			case unvisited:
				if err := dfs(next); err != nil {
					return err
				}
			}
		}
		state[id] = visited
		return nil
	}
	for _, wf := range wfs {
		k := WorkflowKey(wf.ID, wf.Version)
		if state[k] == unvisited {
			if err := dfs(k); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateLocalGraphPath ensures host-bound graph paths are absolute, local
// regular files with no symlink destination or path traversal (docs/vestigium.md).
func validateLocalGraphPath(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "graph path contains invalid UTF-8")
	}
	if strings.ContainsRune(raw, 0) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "graph path contains NUL byte")
	}
	if strings.TrimSpace(raw) == "" {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing, "graph resolved_path must not be empty")
	}
	if strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, string(filepath.Separator)) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q must reference a file, not a directory", raw))
	}
	if !filepath.IsAbs(raw) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q must be absolute", raw))
	}
	for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
		if part == ".." {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q contains disallowed '..'", raw))
		}
	}
	info, err := os.Lstat(raw)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("graph file %q does not exist", raw))
		}
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "stat graph path", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink graph destination %q", raw))
	}
	if !info.Mode().IsRegular() {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphCorrupt, fmt.Sprintf("graph path %q is not a regular file", raw))
	}
	dir := filepath.Dir(raw)
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "resolve graph parent dir", err)
	}
	return filepath.Join(resolvedDir, filepath.Base(raw)), nil
}

// MapStepInputs enforces typed, allowlisted scalar input forwarding and
// audience-validated opaque predecessor artifact references (docs/operations.md).
// Unlisted event fields are never forwarded; nested objects, arrays, floats,
// invalid UTF-8, control characters, path traversal sequences, and mismatched
// audiences are rejected fail-closed.
func MapStepInputs(step contract.StepSpec, eventData map[string]any, predRefs map[string]contract.ArtifactRef, expectedAudience string) (map[string]any, map[string]contract.ArtifactRef, error) {
	inputs := make(map[string]any, len(step.Input))
	for _, field := range step.Input {
		raw, ok := eventData[field]
		if !ok {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("step %q missing required allowlisted input field %q", step.ID, field))
		}
		switch v := raw.(type) {
		case string:
			if !utf8.ValidString(v) {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8,
					fmt.Sprintf("step %q input %q contains invalid UTF-8", step.ID, field))
			}
			if len(v) > MaxScalarInputBytes {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
					fmt.Sprintf("step %q input %q exceeds max scalar length %d", step.ID, field, MaxScalarInputBytes))
			}
			if v == ".." || strings.Contains(v, "../") || strings.Contains(v, `..\`) || strings.HasSuffix(v, "/..") || strings.HasSuffix(v, `\..`) {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
					fmt.Sprintf("step %q input %q contains disallowed path traversal", step.ID, field))
			}
			for _, r := range v {
				if r < 0x20 || r == 0x7f {
					return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
						fmt.Sprintf("step %q input %q contains control character", step.ID, field))
				}
			}
			inputs[field] = v
		case int64:
			if v < contract.MinSafeInt || v > contract.MaxSafeInt {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("step %q input %q integer out of safe range", step.ID, field))
			}
			inputs[field] = v
		case int:
			iv := int64(v)
			if iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
				return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange,
					fmt.Sprintf("step %q input %q integer out of safe range", step.ID, field))
			}
			inputs[field] = iv
		case bool:
			inputs[field] = v
		default:
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON,
				fmt.Sprintf("step %q input %q must be a scalar string, int64, or bool", step.ID, field))
		}
	}

	refs := make(map[string]contract.ArtifactRef, len(step.After))
	for _, predStep := range step.After {
		ref, ok := predRefs[predStep]
		if !ok {
			return nil, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("step %q missing predecessor artifact ref for %q", step.ID, predStep))
		}
		if err := authz.ValidateReferenceAudience(ref, expectedAudience); err != nil {
			return nil, nil, err
		}
		refs[predStep] = ref
	}
	return inputs, refs, nil
}

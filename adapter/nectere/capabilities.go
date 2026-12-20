// Package nectere implements Eventum's fail-closed Nectere Executor adapter,
// approved pipeline target resolution, live capability negotiation, and
// strict handoff evidence verification (docs/operations.md, docs/compatibility.md).
package nectere

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// DefaultCLIVersion is the pinned dag-ctl baseline verified at E00 (docs/compatibility.md).
const DefaultCLIVersion = "1.25.0"

// LiveCapabilities constructs the honest ExecutorCapabilities matrix for the
// pinned Nectere `dag-ctl` CLI baseline (docs/compatibility.md §2).
// Setting verifierSupported=true advertises VerifyAccepted only when a
// cryptographic/verified handoff verifier is explicitly attached.
func LiveCapabilities(version string, verifierSupported bool) contract.ExecutorCapabilities {
	if version == "" {
		version = DefaultCLIVersion
	}
	levels := []contract.VerifyLevel{contract.VerifyCompleted}
	unavailable := map[string]string{
		"idempotent_start":      "dag-ctl run accepts no client request_key or effect_key",
		"lookup_by_key":         "dag-ctl exposes no lookup-by-effect-key endpoint",
		"cancel_guarantee":      "dag-ctl cancel sends best-effort cancellation only",
		"supports_precondition": "dag-ctl run exposes no atomic destination version precondition",
	}
	if verifierSupported {
		levels = append(levels, contract.VerifyAccepted)
	} else {
		unavailable["verify_accepted"] = "dag-ctl status --json alone lacks standalone Nexum cryptographic handoff verification"
	}
	return contract.ExecutorCapabilities{
		Adapter:              "nectere",
		Version:              version,
		IdempotentStart:      false,
		LookupByKey:          false,
		CancelGuarantee:      false,
		VerifyLevels:         levels,
		SupportsPrecondition: false,
		UnavailableReasons:   unavailable,
	}
}

// NegotiateTarget checks fail-closed activation constraints for target against
// advertised ExecutorCapabilities before live registration or dispatch.
func NegotiateTarget(target contract.TargetSpec, caps contract.ExecutorCapabilities) error {
	reqLevel := target.Verify
	if reqLevel == "" {
		reqLevel = contract.VerifyAccepted
	}
	if !reqLevel.Valid() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("target %q invalid verify level %q", target.ID, target.Verify))
	}
	if !caps.SupportsVerifyLevel(reqLevel) {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("target %q requires verify=%q unsupported by adapter %q (%s)",
				target.ID, reqLevel, caps.Adapter, caps.UnavailableReasons["verify_accepted"]))
	}
	if (target.EffectMode == contract.EffectModeIrreversible || target.RequiresPrecondition) && !caps.SupportsPrecondition {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonPreconditionRequired,
			fmt.Sprintf("irreversible target %q requires destination commit precondition unsupported by adapter %q",
				target.ID, caps.Adapter))
	}
	return nil
}

// ApprovedTarget binds an operator-approved pipeline alias to a concrete,
// digest-pinned local pipeline reference and allowlisted workspace URIs.
// Event payloads cannot override or inject pipeline paths or workspace URIs.
type ApprovedTarget struct {
	PipelineAlias       string
	PipelineRef         string // approved Nectere pipeline ID or pre-registered file path
	Adapter             string // defaults to "nectere"
	ContentDigest       contract.Digest
	DefaultEvidenceNode string
	Workspaces          []string
	Disabled            bool
}

// ResolvedTarget holds the verified runtime resolution of a TargetSpec.
type ResolvedTarget struct {
	Target       contract.TargetSpec
	Binding      ApprovedTarget
	EvidenceNode string
	Workspaces   []string
}

// TargetCatalog stores operator-approved target/pipeline bindings keyed by
// symbolic pipeline alias.
type TargetCatalog struct {
	bindings map[string]ApprovedTarget
}

// NewTargetCatalog validates and constructs an immutable-copy TargetCatalog.
func NewTargetCatalog(entries []ApprovedTarget) (*TargetCatalog, error) {
	m := make(map[string]ApprovedTarget, len(entries))
	for _, e := range entries {
		if err := contract.ValidateID(e.PipelineAlias); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
				fmt.Sprintf("invalid approved pipeline alias %q", e.PipelineAlias), err)
		}
		if e.PipelineRef == "" || !utf8.ValidString(e.PipelineRef) || strings.HasPrefix(e.PipelineRef, "-") || containsControlOrTraversal(e.PipelineRef) {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
				fmt.Sprintf("invalid pipeline_ref %q for alias %q", e.PipelineRef, e.PipelineAlias))
		}
		if err := contract.ValidateDigest(e.ContentDigest); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
				fmt.Sprintf("approved pipeline %q requires valid SHA-256 content_digest", e.PipelineAlias), err)
		}
		if e.Adapter == "" {
			e.Adapter = "nectere"
		} else if err := contract.ValidateID(e.Adapter); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid approved adapter", err)
		}
		if e.DefaultEvidenceNode != "" {
			if err := contract.ValidateID(e.DefaultEvidenceNode); err != nil {
				return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid default_evidence_node", err)
			}
		}
		for _, ws := range e.Workspaces {
			if ws == "" || !utf8.ValidString(ws) || strings.HasPrefix(ws, "-") || containsControlOrTraversal(ws) {
				return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
					fmt.Sprintf("invalid approved workspace URI %q for pipeline %q", ws, e.PipelineAlias))
			}
		}
		e.Workspaces = slices.Clone(e.Workspaces)
		if _, dup := m[e.PipelineAlias]; dup {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey,
				fmt.Sprintf("duplicate approved pipeline alias %q", e.PipelineAlias))
		}
		m[e.PipelineAlias] = e
	}
	return &TargetCatalog{bindings: m}, nil
}

// Resolve looks up and verifies target against approved operator bindings and
// capabilities, failing closed on missing aliases, disabled pipelines, or
// content_digest/adapter mismatches (docs/operations.md).
func (c *TargetCatalog) Resolve(target contract.TargetSpec, caps contract.ExecutorCapabilities) (ResolvedTarget, error) {
	if c == nil {
		return ResolvedTarget{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias,
			fmt.Sprintf("target %q has no approved target catalog", target.ID))
	}
	if err := contract.ValidateID(target.ID); err != nil {
		return ResolvedTarget{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid target id", err)
	}
	if err := contract.ValidateID(target.Pipeline); err != nil {
		return ResolvedTarget{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias, "invalid pipeline alias", err)
	}
	b, ok := c.bindings[target.Pipeline]
	if !ok {
		return ResolvedTarget{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias,
			fmt.Sprintf("target %q pipeline %q is not approved", target.ID, target.Pipeline))
	}
	if b.Disabled {
		return ResolvedTarget{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("target %q pipeline %q is disabled", target.ID, target.Pipeline))
	}
	if target.Adapter != "" && target.Adapter != b.Adapter {
		return ResolvedTarget{}, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("target %q adapter %q mismatches approved %q", target.ID, target.Adapter, b.Adapter))
	}
	if target.ContentDigest != "" && target.ContentDigest != b.ContentDigest {
		return ResolvedTarget{}, contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("target %q content_digest %s mismatches approved %s", target.ID, target.ContentDigest, b.ContentDigest))
	}
	if err := NegotiateTarget(target, caps); err != nil {
		return ResolvedTarget{}, err
	}
	pinnedTarget := target
	if pinnedTarget.Adapter == "" {
		pinnedTarget.Adapter = b.Adapter
	}
	if pinnedTarget.ContentDigest == "" {
		pinnedTarget.ContentDigest = b.ContentDigest
	}
	evNode := b.DefaultEvidenceNode
	if evNode == "" {
		evNode = target.ID
	}
	return ResolvedTarget{
		Target:       pinnedTarget,
		Binding:      ApprovedTarget{PipelineAlias: b.PipelineAlias, PipelineRef: b.PipelineRef, Adapter: b.Adapter, ContentDigest: b.ContentDigest, DefaultEvidenceNode: b.DefaultEvidenceNode, Workspaces: slices.Clone(b.Workspaces)},
		EvidenceNode: evNode,
		Workspaces:   slices.Clone(b.Workspaces),
	}, nil
}

// CloneBindings returns a defensive copy of all registered bindings.
func (c *TargetCatalog) CloneBindings() map[string]ApprovedTarget {
	if c == nil {
		return nil
	}
	out := make(map[string]ApprovedTarget, len(c.bindings))
	maps.Copy(out, c.bindings)
	return out
}

func containsControlOrTraversal(s string) bool {
	if s == ".." || strings.Contains(s, "../") || strings.Contains(s, `..\`) || strings.HasSuffix(s, "/..") || strings.HasSuffix(s, `\..`) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

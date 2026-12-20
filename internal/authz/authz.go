// Package authz implements Eventum's fail-closed capability matrix, policy
// narrowing checks, reserved-topic enforcement, and ingress/dispatch
// authorization (docs/operations.md, C14).
package authz

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// Compile-time check that *MatrixAuthorizer satisfies contract.Authorizer (contract.Authz).
var _ contract.Authorizer = (*MatrixAuthorizer)(nil)

// ReservedInternalSources are reserved source names that non-internal callers
// may never spoof.
var ReservedInternalSources = []string{
	"eventum",
	"eventum.authority",
	"eventum.timer",
	"vestigium",
	"vestigium.reconciler",
	"workflow",
	"effect",
	"timer",
}

// ValidCapability reports whether c is one of the seven defined v1 capabilities.
func ValidCapability(c contract.Capability) bool {
	switch c {
	case contract.CapPublish, contract.CapSubscribe, contract.CapStart,
		contract.CapReadEvidence, contract.CapMutateClaim,
		contract.CapAdminister, contract.CapRedrive:
		return true
	default:
		return false
	}
}

// PrincipalGrant defines the explicit allowlists granted to one authenticated
// principal. All sets are fail-closed: absence means denied.
type PrincipalGrant struct {
	Principal           string                `json:"principal"`
	Capabilities        []contract.Capability `json:"capabilities"`
	Namespaces          []string              `json:"namespaces"`
	Sources             []string              `json:"sources,omitempty"`
	Topics              []string              `json:"topics,omitempty"`
	Targets             []string              `json:"targets,omitempty"`
	Graphs              []string              `json:"graphs,omitempty"`
	Audiences           []string              `json:"audiences,omitempty"`
	IsInternalAuthority bool                  `json:"is_internal_authority,omitempty"`
}

// Policy holds the complete set of runtime principal grants.
type Policy struct {
	Grants []PrincipalGrant `json:"grants"`
}

// CanonicalDigest returns a deterministic RFC 8785 SHA-256 digest of p after
// sorting principals and allowlist sets.
func (p Policy) CanonicalDigest() (contract.Digest, error) {
	norm := normalizePolicy(p)
	return contract.CanonicalDigest(norm)
}

func normalizePolicy(p Policy) Policy {
	grants := make([]PrincipalGrant, len(p.Grants))
	for i, g := range p.Grants {
		ng := PrincipalGrant{
			Principal:           g.Principal,
			Capabilities:        sortUniqueCaps(g.Capabilities),
			Namespaces:          sortUniqueStrings(g.Namespaces),
			Sources:             sortUniqueStrings(g.Sources),
			Topics:              sortUniqueStrings(g.Topics),
			Targets:             sortUniqueStrings(g.Targets),
			Graphs:              sortUniqueStrings(g.Graphs),
			Audiences:           sortUniqueStrings(g.Audiences),
			IsInternalAuthority: g.IsInternalAuthority,
		}
		grants[i] = ng
	}
	slices.SortFunc(grants, func(a, b PrincipalGrant) int {
		return strings.Compare(a.Principal, b.Principal)
	})
	return Policy{Grants: grants}
}

// NarrowPolicy verifies that overlay strictly narrows (or equals) base runtime
// grants. Any attempt by configuration overlay to add a principal, capability,
// namespace, source, topic, target, graph, audience, or internal authority
// privilege not granted by base fails closed with ReasonPolicyWidening.
func NarrowPolicy(base, overlay Policy) (Policy, error) {
	if err := validatePolicy(base); err != nil {
		return Policy{}, err
	}
	if err := validatePolicy(overlay); err != nil {
		return Policy{}, err
	}
	baseMap := indexGrants(base)
	for _, og := range overlay.Grants {
		bg, ok := baseMap[og.Principal]
		if !ok {
			return Policy{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				fmt.Sprintf("overlay introduces ungranted principal %q", og.Principal))
		}
		if og.IsInternalAuthority && !bg.isInternal {
			return Policy{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				fmt.Sprintf("overlay widens internal authority privilege for %q", og.Principal))
		}
		for _, capName := range og.Capabilities {
			if !bg.caps[capName] {
				return Policy{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
					fmt.Sprintf("overlay widens capability %q for %q", capName, og.Principal))
			}
		}
		if err := checkSubset(og.Namespaces, bg.namespaces, "namespace", og.Principal); err != nil {
			return Policy{}, err
		}
		if err := checkSubset(og.Sources, bg.sources, "source", og.Principal); err != nil {
			return Policy{}, err
		}
		if err := checkSubset(og.Topics, bg.topics, "topic", og.Principal); err != nil {
			return Policy{}, err
		}
		if err := checkSubset(og.Targets, bg.targets, "target", og.Principal); err != nil {
			return Policy{}, err
		}
		if err := checkSubset(og.Graphs, bg.graphs, "graph", og.Principal); err != nil {
			return Policy{}, err
		}
		if err := checkSubset(og.Audiences, bg.audiences, "audience", og.Principal); err != nil {
			return Policy{}, err
		}
	}
	return normalizePolicy(overlay), nil
}

func checkSubset(sub []string, super map[string]bool, label, principal string) error {
	for _, item := range sub {
		if !super[item] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonPolicyWidening,
				fmt.Sprintf("overlay widens %s %q for %q", label, item, principal))
		}
	}
	return nil
}

type indexedGrant struct {
	principal  string
	caps       map[contract.Capability]bool
	namespaces map[string]bool
	sources    map[string]bool
	topics     map[string]bool
	targets    map[string]bool
	graphs     map[string]bool
	audiences  map[string]bool
	isInternal bool
}

func indexGrants(p Policy) map[string]indexedGrant {
	out := make(map[string]indexedGrant, len(p.Grants))
	for _, g := range p.Grants {
		ig := indexedGrant{
			principal:  g.Principal,
			caps:       make(map[contract.Capability]bool, len(g.Capabilities)),
			namespaces: toBoolSet(g.Namespaces),
			sources:    toBoolSet(g.Sources),
			topics:     toBoolSet(g.Topics),
			targets:    toBoolSet(g.Targets),
			graphs:     toBoolSet(g.Graphs),
			audiences:  toBoolSet(g.Audiences),
			isInternal: g.IsInternalAuthority,
		}
		for _, c := range g.Capabilities {
			ig.caps[c] = true
		}
		out[g.Principal] = ig
	}
	return out
}

// MatrixAuthorizer enforces separated capability, namespace, source, topic,
// target, graph, and audience checks fail-closed.
type MatrixAuthorizer struct {
	grants       map[string]indexedGrant
	policyDigest contract.Digest
}

func validatePolicy(p Policy) error {
	seen := make(map[string]struct{}, len(p.Grants))
	for _, g := range p.Grants {
		if err := contract.ValidateID(g.Principal); err != nil {
			return err
		}
		if _, dup := seen[g.Principal]; dup {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey, fmt.Sprintf("duplicate principal %q in policy", g.Principal))
		}
		seen[g.Principal] = struct{}{}
		for _, capName := range g.Capabilities {
			if !ValidCapability(capName) {
				return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("invalid capability %q for principal %q", capName, g.Principal))
			}
		}
		for _, ns := range g.Namespaces {
			if err := contract.ValidateID(ns); err != nil {
				return err
			}
		}
		for _, src := range g.Sources {
			if err := contract.ValidateID(src); err != nil {
				return err
			}
		}
		for _, topic := range g.Topics {
			if err := contract.ValidateTopic(topic); err != nil {
				return err
			}
		}
		for _, tid := range g.Targets {
			if err := contract.ValidateID(tid); err != nil {
				return err
			}
		}
		for _, gid := range g.Graphs {
			if err := contract.ValidateID(gid); err != nil {
				return err
			}
		}
		for _, aud := range g.Audiences {
			if err := contract.ValidateID(aud); err != nil {
				return err
			}
		}
	}
	return nil
}

// NewMatrixAuthorizer validates p and builds a fail-closed MatrixAuthorizer.
func NewMatrixAuthorizer(p Policy) (*MatrixAuthorizer, error) {
	if err := validatePolicy(p); err != nil {
		return nil, err
	}
	dig, err := p.CanonicalDigest()
	if err != nil {
		return nil, err
	}
	return &MatrixAuthorizer{
		grants:       indexGrants(p),
		policyDigest: dig,
	}, nil
}

// PolicyDigest returns the canonical SHA-256 digest of the active policy.
func (a *MatrixAuthorizer) PolicyDigest() contract.Digest {
	return a.policyDigest
}

// Authorize implements contract.Authorizer.
func (a *MatrixAuthorizer) Authorize(_ context.Context, req contract.AuthzRequest) error {
	if a == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "authorizer is not configured")
	}
	if req.Principal == "" || req.Capability == "" || req.Namespace == "" {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "principal, capability, and namespace are required")
	}
	if err := contract.ValidateID(req.Principal); err != nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "invalid principal identifier")
	}
	if err := contract.ValidateID(req.Namespace); err != nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied, "invalid namespace identifier")
	}

	grant, ok := a.grants[req.Principal]
	if !ok {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("unknown principal %q", req.Principal))
	}
	if !grant.caps[req.Capability] {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("principal %q lacks capability %q", req.Principal, req.Capability))
	}
	if !grant.namespaces[req.Namespace] {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonNamespaceDenied, fmt.Sprintf("principal %q denied namespace %q", req.Principal, req.Namespace))
	}

	if req.PolicyDigest != "" && req.PolicyDigest != a.policyDigest {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch, "authorization policy digest mismatch")
	}

	switch req.Capability {
	case contract.CapPublish:
		if req.Source == "" {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, "publish requires source alias")
		}
		if err := contract.ValidateID(req.Source); err != nil {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, "invalid source alias")
		}
		if isReservedSource(req.Source) && !(grant.isInternal && req.Internal) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, fmt.Sprintf("forged reserved internal source %q", req.Source))
		}
		if req.Topic == "" {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, "publish requires topic")
		}
		if err := contract.ValidateTopic(req.Topic); err != nil {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, "invalid topic")
		}
		if contract.IsReservedTopic(req.Topic) && !(grant.isInternal && req.Internal) {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonReservedTopic, fmt.Sprintf("external caller cannot publish reserved topic %q", req.Topic))
		}
		if req.Internal && !grant.isInternal {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("non-internal principal %q cannot assert internal authority", req.Principal))
		}
		if !grant.sources[req.Source] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, fmt.Sprintf("principal %q denied source %q", req.Principal, req.Source))
		}
		if !grant.topics[req.Topic] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, fmt.Sprintf("principal %q denied topic %q", req.Principal, req.Topic))
		}

	case contract.CapSubscribe:
		if req.Internal && !grant.isInternal {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("non-internal principal %q cannot assert internal authority", req.Principal))
		}
		if req.Topic == "" {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, "subscribe requires topic")
		}
		if err := contract.ValidateTopic(req.Topic); err != nil {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, "invalid topic")
		}
		if !grant.topics[req.Topic] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTopicDenied, fmt.Sprintf("principal %q cannot subscribe to topic %q", req.Principal, req.Topic))
		}
		if req.Source != "" {
			if err := contract.ValidateID(req.Source); err != nil {
				return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, "invalid source alias")
			}
			if !grant.sources[req.Source] {
				return contract.NewError(contract.ErrKindDenied, contract.ReasonSourceDenied, fmt.Sprintf("principal %q cannot subscribe to source %q", req.Principal, req.Source))
			}
		}

	case contract.CapStart:
		if req.TargetID == "" || contract.ValidateID(req.TargetID) != nil || !grant.targets[req.TargetID] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonTargetDenied, fmt.Sprintf("principal %q denied target %q", req.Principal, req.TargetID))
		}

	case contract.CapReadEvidence, contract.CapMutateClaim:
		if req.GraphID == "" || contract.ValidateID(req.GraphID) != nil || !grant.graphs[req.GraphID] {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphDenied, fmt.Sprintf("principal %q denied graph %q", req.Principal, req.GraphID))
		}

	case contract.CapAdminister, contract.CapRedrive:
		// Namespace and capability already checked above.
	default:
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("unknown capability %q", req.Capability))
	}

	if req.Audience != "" && !grant.audiences[req.Audience] {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch, fmt.Sprintf("principal %q denied audience %q", req.Principal, req.Audience))
	}
	return nil
}

// AuthorizeEventIngress validates ev structurally (size <= 64 KiB, valid IDs,
// valid topic, valid UTC timestamp), enforces recursion depth <= maxDepth, and
// checks CapPublish permissions for principal without leaking raw event data.
func (a *MatrixAuthorizer) AuthorizeEventIngress(ctx context.Context, principal string, ev contract.Event, internal bool, depth, maxDepth int, audience string) error {
	if err := contract.ValidateEvent(ev); err != nil {
		return err
	}
	if err := CheckDepth(depth, maxDepth); err != nil {
		return err
	}
	return a.Authorize(ctx, contract.AuthzRequest{
		Principal:  principal,
		Capability: contract.CapPublish,
		Namespace:  ev.Namespace,
		Source:     ev.Source,
		Topic:      ev.Type,
		Audience:   audience,
		Internal:   internal,
	})
}

// DecodeAndAuthorizeEventIngress strictly decodes raw JSON into a v1 Event
// (rejecting duplicate keys, unknown fields, floats, invalid UTF-8, trailing
// data, oversize envelopes, and deep nesting) and then authorizes ingress.
func (a *MatrixAuthorizer) DecodeAndAuthorizeEventIngress(ctx context.Context, principal string, raw []byte, internal bool, depth, maxDepth int, audience string) (contract.Event, error) {
	ev, err := contract.DecodeEvent(raw)
	if err != nil {
		return contract.Event{}, err
	}
	if err := a.AuthorizeEventIngress(ctx, principal, ev, internal, depth, maxDepth, audience); err != nil {
		return contract.Event{}, err
	}
	return ev, nil
}

// CheckDepth enforces the runtime causation/hop depth bound (C14).
func CheckDepth(depth, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = contract.DefaultMaxDepth
	}
	if depth < 0 || depth > maxDepth {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonDepthExceeded,
			fmt.Sprintf("causation depth %d exceeds limit %d", depth, maxDepth))
	}
	return nil
}

// ValidateReferenceAudience verifies an opaque ArtifactRef carries a valid
// digest and matches the expected audience on every hop (docs/operations.md).
func ValidateReferenceAudience(ref contract.ArtifactRef, expectedAudience string) error {
	if !utf8.ValidString(ref.Ref) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "artifact reference contains invalid UTF-8")
	}
	if strings.TrimSpace(ref.Ref) == "" || len(ref.Ref) > 256 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact reference must be 1..256 chars")
	}
	if strings.HasPrefix(ref.Ref, "/") || strings.Contains(ref.Ref, "\\") || strings.Contains(ref.Ref, "..") {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact reference contains disallowed path traversal or host path")
	}
	for _, r := range ref.Ref {
		if r < 0x20 || r == 0x7f {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "artifact reference contains control character")
		}
	}
	if err := contract.ValidateDigest(ref.Digest); err != nil {
		return err
	}
	if expectedAudience == "" || ref.Audience != expectedAudience {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch,
			fmt.Sprintf("artifact reference audience %q does not match expected %q", ref.Audience, expectedAudience))
	}
	return nil
}

func isReservedSource(src string) bool {
	if slices.Contains(ReservedInternalSources, src) {
		return true
	}
	for _, prefix := range []string{"eventum.", "vestigium.", "workflow.", "effect.", "timer."} {
		if strings.HasPrefix(src, prefix) {
			return true
		}
	}
	return false
}

func toBoolSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func sortUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func sortUniqueCaps(in []contract.Capability) []contract.Capability {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

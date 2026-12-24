// Package authz implements Eventum's fail-closed capability matrix, policy
// narrowing checks, reserved-topic enforcement, and ingress/dispatch
// authorization (docs/operations.md, C14), backed by Fari 5.
package authz

import (
	"context"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
	tadfari "github.com/WillBeebe/eventum/internal/fari5wave4/tad"
)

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
	ok, err := tadfari.TryValidCapability(string(c))
	return err == nil && ok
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

func toFariGrants(p Policy) []tadfari.GrantItem {
	out := make([]tadfari.GrantItem, len(p.Grants))
	for i, g := range p.Grants {
		caps := make([]string, len(g.Capabilities))
		for j, c := range g.Capabilities {
			caps[j] = string(c)
		}
		out[i] = tadfari.GrantItem{
			Principal: g.Principal, Capabilities: caps, Namespaces: g.Namespaces,
			Sources: g.Sources, Topics: g.Topics, Targets: g.Targets,
			Graphs: g.Graphs, Audiences: g.Audiences, IsInternal: g.IsInternalAuthority,
		}
	}
	return out
}

func nilIfEmpty(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	return xs
}

func fromFariGrants(items []tadfari.GrantItem) Policy {
	grants := make([]PrincipalGrant, len(items))
	for i, g := range items {
		var caps []contract.Capability
		if len(g.Capabilities) > 0 {
			caps = make([]contract.Capability, len(g.Capabilities))
			for j, c := range g.Capabilities {
				caps[j] = contract.Capability(c)
			}
		}
		grants[i] = PrincipalGrant{
			Principal: g.Principal, Capabilities: caps, Namespaces: nilIfEmpty(g.Namespaces),
			Sources: nilIfEmpty(g.Sources), Topics: nilIfEmpty(g.Topics), Targets: nilIfEmpty(g.Targets),
			Graphs: nilIfEmpty(g.Graphs), Audiences: nilIfEmpty(g.Audiences), IsInternalAuthority: g.IsInternal,
		}
	}
	return Policy{Grants: grants}
}

func authzErrToError(e tadfari.AuthzErr) error {
	if e.Ok {
		return nil
	}
	return contract.NewError(contract.ErrorKind(e.Kind), contract.ReasonCode(e.Reason), e.Message)
}

// CanonicalDigest returns a deterministic RFC 8785 SHA-256 digest of p after
// sorting principals and allowlist sets via Fari 5.
func (p Policy) CanonicalDigest() (contract.Digest, error) {
	norm, err := tadfari.TryNormalizeAuthzPolicy(toFariGrants(p))
	if err != nil {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
	}
	return contract.CanonicalDigest(fromFariGrants(norm))
}

// NarrowPolicy verifies that overlay strictly narrows (or equals) base runtime
// grants via Fari 5.
func NarrowPolicy(base, overlay Policy) (Policy, error) {
	res, err := tadfari.TryNarrowAuthzPolicy(toFariGrants(base), toFariGrants(overlay))
	if err != nil {
		return Policy{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
	}
	if !res.Ok {
		return Policy{}, contract.NewError(contract.ErrorKind(res.Kind), contract.ReasonCode(res.Reason), res.Message)
	}
	return fromFariGrants(res.Grants), nil
}

// MatrixAuthorizer enforces separated capability, namespace, source, topic,
// target, graph, and audience checks fail-closed via Fari 5.
type MatrixAuthorizer struct {
	grants       []tadfari.GrantItem
	policyDigest contract.Digest
}

// NewMatrixAuthorizer validates p and builds a fail-closed MatrixAuthorizer.
func NewMatrixAuthorizer(p Policy) (*MatrixAuthorizer, error) {
	fg := toFariGrants(p)
	ve, err := tadfari.TryValidateAuthzPolicy(fg)
	if err != nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
	}
	if !ve.Ok {
		return nil, authzErrToError(ve)
	}
	dig, err := p.CanonicalDigest()
	if err != nil {
		return nil, err
	}
	return &MatrixAuthorizer{grants: fg, policyDigest: dig}, nil
}

// PolicyDigest returns the canonical SHA-256 digest of the active policy.
func (a *MatrixAuthorizer) PolicyDigest() contract.Digest {
	return a.policyDigest
}

// Authorize implements contract.Authorizer via Fari 5.
func (a *MatrixAuthorizer) Authorize(_ context.Context, req contract.AuthzRequest) error {
	if a == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "authorizer is not configured")
	}
	res, err := tadfari.TryAuthorizeRequest(a.grants, string(a.policyDigest), tadfari.AuthzReqIn{
		Principal: req.Principal, Capability: string(req.Capability), Namespace: req.Namespace,
		Source: req.Source, Topic: req.Topic, TargetId: req.TargetID, GraphId: req.GraphID,
		Audience: req.Audience, PolicyDigest: string(req.PolicyDigest), Internal: req.Internal,
	})
	if err != nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, err.Error())
	}
	return authzErrToError(res)
}

// AuthorizeEventIngress validates ev structurally, enforces recursion depth,
// and checks CapPublish permissions.
func (a *MatrixAuthorizer) AuthorizeEventIngress(ctx context.Context, principal string, ev contract.Event, internal bool, depth, maxDepth int, audience string) error {
	if err := contract.ValidateEvent(ev); err != nil {
		return err
	}
	if err := CheckDepth(depth, maxDepth); err != nil {
		return err
	}
	return a.Authorize(ctx, contract.AuthzRequest{
		Principal: principal, Capability: contract.CapPublish, Namespace: ev.Namespace,
		Source: ev.Source, Topic: ev.Type, Audience: audience, Internal: internal,
	})
}

// DecodeAndAuthorizeEventIngress strictly decodes raw JSON into a v1 Event and authorizes ingress.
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

// CheckDepth enforces the runtime causation/hop depth bound (C14) via Fari 5.
func CheckDepth(depth, maxDepth int) error {
	res, err := tadfari.TryCheckDepth(int64(depth), int64(maxDepth))
	if err != nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonDepthExceeded, err.Error())
	}
	return authzErrToError(res)
}

// ValidateReferenceAudience verifies an opaque ArtifactRef carries a valid
// digest and matches the expected audience via Fari 5.
func ValidateReferenceAudience(ref contract.ArtifactRef, expectedAudience string) error {
	digErr := contract.ValidateDigest(ref.Digest)
	validUTF8 := utf8.ValidString(ref.Ref)
	safeRef := ref.Ref
	if !validUTF8 {
		safeRef = ""
	}
	res, err := tadfari.TryValidateRefAudience(safeRef, validUTF8, digErr == nil, ref.Audience, expectedAudience)
	if err != nil {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, err.Error())
	}
	if !res.Ok {
		if digErr != nil && res.Message == "artifact reference digest invalid" {
			return digErr
		}
		return authzErrToError(res)
	}
	return nil
}

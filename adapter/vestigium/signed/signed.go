// Package signed bridges Eventum's conditional Vestigium applier with
// Nexum v3 signed claim-change chains (vestigium/signed), providing real
// cryptographic claim revocation enforcement (apply.RevocationChecker) and
// chained post-state signing after verified applies.
package signed

import (
	"context"
	"fmt"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	nexcontract "github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/vestigium"
	vsigned "github.com/WillBeebe/vestigium/signed"
)

// RevocationChecker implements apply.RevocationChecker backed by a durable
// external vestigium/signed.FileTipStore containing cryptographic tombstones.
type RevocationChecker struct {
	tips *vsigned.FileTipStore
}

var _ apply.RevocationChecker = (*RevocationChecker)(nil)

// NewRevocationChecker wraps tips as an Eventum apply.RevocationChecker.
func NewRevocationChecker(tips *vsigned.FileTipStore) *RevocationChecker {
	return &RevocationChecker{tips: tips}
}

// RevokedClaims returns all cryptographically tombstoned claims for ref.GraphID.
func (r *RevocationChecker) RevokedClaims(ctx context.Context, ref contract.GraphRef) (map[string]string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "revocation check canceled", err)
		}
	}
	if r == nil || r.tips == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "signed revocation checker requires non-nil tip store")
	}
	revoked, err := r.tips.RevokedClaims(ref.GraphID)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "read signed claim revocations", err)
	}
	return revoked, nil
}

// SignedApplyResult combines Eventum's apply.ApplyResult with the signed
// nexum/claim-change/v1 envelope committed for the post-apply claim state.
type SignedApplyResult struct {
	Apply    apply.ApplyResult `json:"apply"`
	Envelope *vsigned.Envelope `json:"envelope,omitempty"`
}

// Bridge coordinates Eventum's apply.Applier with a protected external
// vestigium/signed.FileTipStore.
type Bridge struct {
	applier *apply.Applier
	tips    *vsigned.FileTipStore
}

// NewBridge returns a Bridge enforcing pre-apply signed-tip verification and
// post-apply signed claim-change chaining.
func NewBridge(applier *apply.Applier, tips *vsigned.FileTipStore) (*Bridge, error) {
	if applier == nil || tips == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "signed bridge requires non-nil applier and tip store")
	}
	return &Bridge{applier: applier, tips: tips}, nil
}

// VerifyClaimTip loads the Vestigium graph at graphPath and verifies that
// claimID matches its protected external signed tip (rejecting unsigned,
// tampered, rolled-back, or tombstoned claims).
func (b *Bridge) VerifyClaimTip(graphPath, graphID, claimID string) (vsigned.TipRecord, error) {
	canonicalPath, err := observe.ValidateGraphPath(graphPath)
	if err != nil {
		return vsigned.TipRecord{}, err
	}
	g, err := vestigium.Load(canonicalPath)
	if err != nil {
		return vsigned.TipRecord{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "load vestigium graph", err)
	}
	claim, ok := g.Get(claimID)
	if !ok {
		return vsigned.TipRecord{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("claim %q missing from graph", claimID))
	}
	tip, err := b.tips.VerifyGraphClaim(graphID, claim)
	if err != nil {
		return tip, mapSignedFailure(err)
	}
	return tip, nil
}

// VerifyGraphTips verifies every claim present in graphPath against the
// external FileTipStore, failing closed on any unsigned, tampered, rolled-back,
// or tombstoned claim.
func (b *Bridge) VerifyGraphTips(graphPath, graphID string) (map[string]vsigned.TipRecord, error) {
	canonicalPath, err := observe.ValidateGraphPath(graphPath)
	if err != nil {
		return nil, err
	}
	g, err := vestigium.Load(canonicalPath)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "load vestigium graph", err)
	}
	out := make(map[string]vsigned.TipRecord, g.Len())
	for _, claim := range g.List() {
		tip, err := b.tips.VerifyGraphClaim(graphID, claim)
		if err != nil {
			return nil, mapSignedFailure(err)
		}
		out[claim.ID] = tip
	}
	return out, nil
}

// ApplySigned verifies the target claim's external signed tip before invoking
// Eventum's four-step VerifyAndApply, then signs and commits the chained
// nexum/claim-change/v1 post-state envelope when the mutation succeeds.
func (b *Bridge) ApplySigned(ctx context.Context, req apply.ApplyRequest, signOpts vsigned.SignOptions) (SignedApplyResult, error) {
	if _, err := b.VerifyClaimTip(req.Graph.ResolvedPath, req.Graph.GraphID, req.ClaimID); err != nil {
		return SignedApplyResult{}, err
	}
	res, err := b.applier.VerifyAndApply(ctx, req)
	if err != nil || res.Outcome.Status != contract.ApplyApplied {
		return SignedApplyResult{Apply: res}, err
	}

	canonicalPath, err := observe.ValidateGraphPath(req.Graph.ResolvedPath)
	if err != nil {
		return SignedApplyResult{Apply: res}, err
	}
	g, err := vestigium.Load(canonicalPath)
	if err != nil {
		return SignedApplyResult{Apply: res}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "reload graph after apply", err)
	}
	updated, ok := g.Get(req.ClaimID)
	if !ok {
		return SignedApplyResult{Apply: res}, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("applied claim %q missing after write", req.ClaimID))
	}
	env, err := b.tips.Replace(ctx, req.Graph.GraphID, updated, signOpts)
	if err != nil {
		return SignedApplyResult{Apply: res}, mapSignedFailure(err)
	}
	return SignedApplyResult{
		Apply:    res,
		Envelope: &env,
	}, nil
}

// RevokeClaim signs and persists a terminal tombstone in the external TipStore,
// causing RevocationChecker to block subsequent repairs on that claim branch.
func (b *Bridge) RevokeClaim(ctx context.Context, graphID, claimID string, signOpts vsigned.SignOptions) (vsigned.Envelope, error) {
	env, err := b.tips.Revoke(ctx, graphID, claimID, signOpts)
	if err != nil {
		return vsigned.Envelope{}, mapSignedFailure(err)
	}
	return env, nil
}

func mapSignedFailure(err error) error {
	if err == nil {
		return nil
	}
	if fail, ok := err.(*nexcontract.Failure); ok {
		switch fail.Code {
		case nexcontract.CodeRevoked:
			return contract.WrapError(contract.ErrKindDenied, contract.ReasonClaimRevoked, fail.Error(), err)
		case nexcontract.CodeRollback, nexcontract.CodeDigestMismatch, nexcontract.CodeConflict, nexcontract.CodeFork:
			return contract.WrapError(contract.ErrKindConflict, contract.ReasonGraphRollback, fail.Error(), err)
		case nexcontract.CodeUntrusted, nexcontract.CodeInactiveKey, nexcontract.CodeBadPacket:
			return contract.WrapError(contract.ErrKindDenied, contract.ReasonProofMissing, fail.Error(), err)
		}
	}
	return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, err.Error(), err)
}

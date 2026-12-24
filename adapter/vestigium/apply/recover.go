package apply

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/mater"
	"github.com/WillBeebe/vestigium"
)

// errNoWriteSettled is an internal sentinel returned from the vestigium.Update
// callback when preconditions deterministically settled without mutating the
// graph file (superseded, obsolete, postimage_observed, apply_unknown, or
// quarantined). Because it is non-nil, vestigium.Update never writes the file.
var errNoWriteSettled = errors.New("apply: settled without graph write")

// Recover inspects all unresolved apply_prepared and apply_unknown intents for
// (ref.Namespace, ref.GraphID) in deterministic creation order and reconciles
// each intent per the four-row crash recovery table in docs/vestigium.md:
//
//  1. Missing, rolled back, inaccessible, revoked, or corrupt graph -> quarantine
//     (never creates a graph file, never falls back, never unrevokes).
//  2. Exact expected target postimage and dependency snapshots present ->
//     reconcile as postimage_observed without incrementing revision again; rescan.
//  3. Exact preimage remains and policy, epoch, proof, ancestor, and time checks
//     still pass -> retry the exact same conditional intent under writer lock.
//  4. Target or ancestors advanced differently -> never overwrite; mark obsolete
//     when non-application is known (preimage intact), otherwise apply_unknown;
//     retain audit evidence and rescan.
func (a *Applier) Recover(ctx context.Context, ref contract.GraphRef, opts RecoveryOptions) ([]RecoveryOutcome, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "recover canceled", err)
		}
	}
	if err := contract.ValidateID(ref.Namespace); err != nil {
		return nil, err
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return nil, err
	}

	unresolved, err := a.store.ListUnresolvedApplyIntents(ctx, ref.Namespace, ref.GraphID)
	if err != nil {
		return nil, err
	}
	outcomes := make([]RecoveryOutcome, 0, len(unresolved))
	for _, row := range unresolved {
		lane := a.targetLane(row.Namespace, row.GraphID, row.ClaimID)
		lane.Lock()
		rec, rerr := a.recoverIntentLocked(ctx, row, ref, opts)
		lane.Unlock()
		if rec.ApplyKey != "" {
			outcomes = append(outcomes, rec)
		}
		if rerr != nil {
			return outcomes, rerr
		}
	}
	return outcomes, nil
}

// RecoverIntent reconciles one specific unresolved ApplyIntentRow on its
// serialized target lane.
func (a *Applier) RecoverIntent(ctx context.Context, row store.ApplyIntentRow, ref contract.GraphRef, opts RecoveryOptions) (RecoveryOutcome, error) {
	lane := a.targetLane(row.Namespace, row.GraphID, row.ClaimID)
	lane.Lock()
	defer lane.Unlock()
	return a.recoverIntentLocked(ctx, row, ref, opts)
}

func (a *Applier) recoverIntentLocked(ctx context.Context, row store.ApplyIntentRow, ref contract.GraphRef, opts RecoveryOptions) (RecoveryOutcome, error) {
	now := opts.Now.UTC()
	if now.IsZero() {
		now = a.clock.Now().UTC()
	}

	intent := row.Intent
	if intent.Graph.ResolvedPath == "" && ref.ResolvedPath != "" {
		intent.Graph.ResolvedPath = ref.ResolvedPath
	}
	if intent.Graph.Namespace == "" {
		intent.Graph.Namespace = row.Namespace
	}
	if intent.Graph.GraphID == "" {
		intent.Graph.GraphID = row.GraphID
	}
	if intent.Graph.Epoch == 0 {
		intent.Graph.Epoch = row.GraphEpoch
	}

	normPre, err := normalizeClaimPin(intent.ExpectedPreimage)
	if err != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonCorruptState,
			Message:  fmt.Sprintf("corrupt persisted preimage: %v", err),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	normAncs, err := normalizeAncestorPins(intent.ExpectedAncestors)
	if err != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonCorruptState,
			Message:  fmt.Sprintf("corrupt persisted ancestors: %v", err),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	normPost, err := normalizeClaimPin(intent.PredictedPostimage)
	if err != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonCorruptState,
			Message:  fmt.Sprintf("corrupt persisted postimage: %v", err),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	preDig, err := contract.CanonicalDigest(normPre)
	if err != nil {
		return RecoveryOutcome{}, err
	}
	postDig, err := contract.CanonicalDigest(normPost)
	if err != nil {
		return RecoveryOutcome{}, err
	}
	intent.ExpectedPreimage = normPre
	intent.ExpectedAncestors = normAncs
	intent.PredictedPostimage = normPost
	intent.PredictedPostimageDigest = postDig
	intent.WriteTime = intent.WriteTime.UTC()
	intent.ProposedExpiry = intent.ProposedExpiry.UTC()

	// Row 1: Check graph path safety, epoch, readability, integrity, rollback,
	// and revocations FIRST. Never create a missing graph file.
	expectedEpoch := opts.ExpectedEpoch
	if expectedEpoch == 0 {
		if ep, ok := a.expectedEpoch(intent.Graph.Namespace, intent.Graph.GraphID); ok {
			expectedEpoch = ep
		}
	}
	if expectedEpoch > 0 && expectedEpoch != intent.Graph.Epoch {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  fmt.Sprintf("graph %q epoch mismatch: intent=%d active=%d", intent.Graph.GraphID, intent.Graph.Epoch, expectedEpoch),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	canonicalPath, pathErr := observe.ValidateGraphPath(intent.Graph.ResolvedPath)
	if pathErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(pathErr),
			Message:  pathErr.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	intent.Graph.ResolvedPath = canonicalPath

	vg, loadErr := vestigium.Load(canonicalPath)
	if loadErr != nil {
		mapped := mapVestigiumError(loadErr, "load vestigium graph during recovery")
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(mapped),
			Message:  mapped.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if vg.Len() == 0 {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphMissing,
			Message:  "graph file is empty during recovery",
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	prevObs, err := a.store.ListObservations(ctx, intent.Graph.Namespace, intent.Graph.GraphID, intent.Graph.Epoch)
	if err != nil {
		return RecoveryOutcome{}, err
	}
	if rbErr := checkGraphRollbackAgainstObservations(intent.Graph.GraphID, intent.Graph.Epoch, prevObs, vg); rbErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  rbErr.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	targetClaim, ok := vg.Get(intent.ClaimID)
	if !ok {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphMissing,
			Message:  fmt.Sprintf("target claim %q missing during recovery", intent.ClaimID),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if targetClaim.Revision < normPre.Revision {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  fmt.Sprintf("target claim %q rolled back %d -> %d", intent.ClaimID, normPre.Revision, targetClaim.Revision),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	curTargetPin, curAncPins, pinErr := observe.BuildClaimPins(vg, intent.ClaimID, now)
	if pinErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(pinErr),
			Message:  pinErr.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	revokedMap, err := a.loadRevoked(ctx, intent.Graph)
	if err != nil {
		return RecoveryOutcome{}, err
	}
	if revReason, revID, isRev := checkRevokedBranch(vg, curTargetPin, curAncPins, revokedMap); isRev {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonClaimRevoked,
			Message:  fmt.Sprintf("claim %q revoked (%s)", revID, revReason),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	if rbErr := checkAncestorRollbackOrTamper(vg, normAncs); rbErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  rbErr.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	// If intent was already marked apply_unknown previously, do not overwrite or
	// re-apply; keep apply_unknown awaiting explicit operator resolution.
	if row.Status == contract.ApplyUnknown {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyUnknown,
			Reason:   contract.ReasonApplyUnknown,
			Message:  "unresolved apply_unknown awaiting explicit operator review",
		}
		if row.Outcome != nil {
			out = *row.Outcome
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	curTargetDig, err := contract.CanonicalDigest(curTargetPin)
	if err != nil {
		return RecoveryOutcome{}, err
	}

	// Classify interrupted two-store transition via Mater's 4-way policy before
	// reconciling postimage, holding diverged heads, quarantining invalid
	// extensions, or checking preimage preconditions for retry.
	if out, _, shouldRetry := classifyVestigiumCheckpoint(
		row.ApplyKey,
		intent.ClaimID,
		normPre.Revision,
		preDig,
		postDig,
		curTargetDig,
		curTargetPin,
		targetClaim.Revision,
		targetClaim.UpdatedAt,
		true,
	); !shouldRetry {
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	// Exact preimage remains on target, so non-application is KNOWN if any of
	// policy, proof, binding, TTL/time, target expiry, or ancestor checks fail.
	if opts.CurrentPolicyDigest != "" && opts.CurrentPolicyDigest != intent.PolicyDigest {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonApplyObsolete,
			Message:  fmt.Sprintf("policy digest changed (%s -> %s) before prepared intent applied", intent.PolicyDigest, opts.CurrentPolicyDigest),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if err := validateEvidenceGate(intent.Evidence, intent.ProposedEvidenceSHA256, intent.PolicyDigest, intent.ExpectedFingerprint, opts.ProofNotAfter, now); err != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonOf(err),
			Message:  err.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if opts.VerifyProof != nil {
		if err := opts.VerifyProof(ctx, intent); err != nil {
			reason := contract.ReasonOf(err)
			if reason == contract.ReasonNone {
				reason = contract.ReasonProofInvalid
			}
			out := contract.ApplyOutcome{
				ApplyKey: row.ApplyKey,
				Status:   contract.ApplyObsolete,
				Reason:   reason,
				Message:  err.Error(),
			}
			if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
				return RecoveryOutcome{}, serr
			}
			return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
		}
	}
	if err := a.authorizeApply(ctx, intent.Graph, intent.PolicyDigest); err != nil {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonOf(err),
			Message:  err.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if retired, err := a.isBindingRetired(ctx, intent.Graph.Namespace, intent.Graph.GraphID, intent.ClaimID, intent.BindingDigest); err != nil {
		return RecoveryOutcome{}, err
	} else if retired {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonAliasChanged,
			Message:  "binding retired while preimage remained intact",
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if !now.Before(intent.ProposedExpiry.UTC()) {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonClaimExpired,
			Message:  "TTL from verified completion elapsed before recovery retry",
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if !intent.TargetWasExpiredAtDispatch && !now.Before(targetClaim.Expiry.UTC()) {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonApplyObsolete,
			Message:  "target crossed expiry mid-flight while preimage remained intact",
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}
	if match, msg := ancestorsMatchAndFresh(vg, intent.ClaimID, normAncs, curAncPins, now); !match {
		out := contract.ApplyOutcome{
			ApplyKey: row.ApplyKey,
			Status:   contract.ApplyObsolete,
			Reason:   contract.ReasonApplyObsolete,
			Message:  msg,
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, now); serr != nil {
			return RecoveryOutcome{}, serr
		}
		return RecoveryOutcome{ApplyKey: row.ApplyKey, ClaimID: row.ClaimID, PreviousStatus: row.Status, Outcome: out}, nil
	}

	// Row 3: Exact preimage remains and every policy, epoch, proof, ancestor,
	// and time check passes -> retry the exact same conditional intent!
	out, rerr := a.executePreparedIntentLocked(ctx, intent, preDig, true, opts.Now.UTC())
	return RecoveryOutcome{
		ApplyKey:       row.ApplyKey,
		ClaimID:        row.ClaimID,
		PreviousStatus: row.Status,
		Outcome:        out,
		Retried:        true,
	}, rerr
}

// executePreparedIntentLocked runs Steps 3 and 4 for a durably prepared
// ApplyIntent (with the SQLite prepare transaction already committed and
// closed). No SQLite transaction is held across vestigium.Update, and no
// external I/O, Save, or nested Update ever occurs inside the callback.
func (a *Applier) executePreparedIntentLocked(ctx context.Context, intent contract.ApplyIntent, preDig contract.Digest, recoveryMode bool, nowOverride time.Time) (contract.ApplyOutcome, error) {
	currentNow := func() time.Time {
		if !nowOverride.IsZero() {
			return nowOverride.UTC()
		}
		return a.clock.Now().UTC()
	}
	// Fault injection point BEFORE graph write (SQLite apply_prepared is durable).
	if a.faults != nil {
		if err := a.faults.OnFaultPoint(ctx, contract.FaultBeforeGraphCommit); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	// Load read-only inputs needed inside callback BEFORE acquiring graph writer lock.
	prevObs, err := a.store.ListObservations(ctx, intent.Graph.Namespace, intent.Graph.GraphID, intent.Graph.Epoch)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	revokedMap, err := a.loadRevoked(ctx, intent.Graph)
	if err != nil {
		return contract.ApplyOutcome{}, err
	}
	expectedEpoch, hasExpectedEpoch := a.expectedEpoch(intent.Graph.Namespace, intent.Graph.GraphID)

	// Validate graph path BEFORE vestigium.Update so a missing or symlinked file
	// is quarantined without ever calling OpenOrCreate or touching disk!
	canonicalPath, pathErr := observe.ValidateGraphPath(intent.Graph.ResolvedPath)
	if pathErr != nil {
		out := contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(pathErr),
			Message:  pathErr.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, currentNow()); serr != nil {
			return contract.ApplyOutcome{}, serr
		}
		return out, pathErr
	}

	if hasExpectedEpoch && expectedEpoch != intent.Graph.Epoch {
		err := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
			fmt.Sprintf("graph %q epoch mismatch: intent=%d active=%d", intent.Graph.GraphID, intent.Graph.Epoch, expectedEpoch))
		out := contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  err.Error(),
		}
		if serr := a.settleApplyOutcomeLocked(ctx, intent, out, currentNow()); serr != nil {
			return contract.ApplyOutcome{}, serr
		}
		return out, err
	}

	// Step 3: Writer-locked precondition recheck + Revise + postimage verification.
	// Strictly pure in-memory checks on g inside callback: ZERO Save, ZERO nested
	// Update, ZERO SQLite calls, ZERO external I/O.
	var (
		outcome      contract.ApplyOutcome
		settledNoWrt bool
		quarantined  bool
		cbErr        error
	)

	mismatchStatus := contract.ApplySuperseded
	mismatchReason := contract.ReasonSuperseded
	if recoveryMode {
		mismatchStatus = contract.ApplyObsolete
		mismatchReason = contract.ReasonApplyObsolete
	}

	updateErr := vestigium.Update(canonicalPath, func(g *vestigium.Graph) error {
		now := currentNow()

		// OpenOrCreate returns an empty graph if file disappeared before lock;
		// fail with non-nil error so vestigium.Update NEVER saves an empty file.
		if g == nil || g.Len() == 0 {
			quarantined = true
			cbErr = contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing,
				"managed graph missing or empty under writer lock")
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphMissing,
				Message:  cbErr.Error(),
			}
			return errNoWriteSettled
		}
		if err := g.Validate(); err != nil {
			quarantined = true
			cbErr = mapVestigiumError(err, "validate graph under writer lock")
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphCorrupt,
				Message:  cbErr.Error(),
			}
			return errNoWriteSettled
		}
		if rbErr := checkGraphRollbackAgainstObservations(intent.Graph.GraphID, intent.Graph.Epoch, prevObs, g); rbErr != nil {
			quarantined = true
			cbErr = rbErr
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphRollback,
				Message:  rbErr.Error(),
			}
			return errNoWriteSettled
		}

		targetClaim, ok := g.Get(intent.ClaimID)
		if !ok {
			quarantined = true
			cbErr = contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing,
				fmt.Sprintf("target claim %q missing under writer lock", intent.ClaimID))
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphMissing,
				Message:  cbErr.Error(),
			}
			return errNoWriteSettled
		}
		if targetClaim.Revision < intent.ExpectedPreimage.Revision {
			quarantined = true
			cbErr = contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("target claim %q rolled back %d -> %d under writer lock", intent.ClaimID, intent.ExpectedPreimage.Revision, targetClaim.Revision))
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphRollback,
				Message:  cbErr.Error(),
			}
			return errNoWriteSettled
		}

		curTargetPin, curAncPins, pinErr := observe.BuildClaimPins(g, intent.ClaimID, now)
		if pinErr != nil {
			quarantined = true
			cbErr = pinErr
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonOf(pinErr),
				Message:  pinErr.Error(),
			}
			return errNoWriteSettled
		}
		if revReason, revID, isRev := checkRevokedBranch(g, curTargetPin, curAncPins, revokedMap); isRev {
			quarantined = true
			cbErr = contract.NewError(contract.ErrKindDenied, contract.ReasonClaimRevoked,
				fmt.Sprintf("claim %q revoked (%s)", revID, revReason))
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonClaimRevoked,
				Message:  cbErr.Error(),
			}
			return errNoWriteSettled
		}
		if rbErr := checkAncestorRollbackOrTamper(g, intent.ExpectedAncestors); rbErr != nil {
			quarantined = true
			cbErr = rbErr
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphRollback,
				Message:  rbErr.Error(),
			}
			return errNoWriteSettled
		}

		curTargetDig, err := contract.CanonicalDigest(curTargetPin)
		if err != nil {
			return err
		}

		// Classify preimage/postimage/diverged transition under writer lock via Mater.
		if chkOut, qErr, shouldApply := classifyVestigiumCheckpoint(
			intent.ApplyKey,
			intent.ClaimID,
			intent.ExpectedPreimage.Revision,
			preDig,
			intent.PredictedPostimageDigest,
			curTargetDig,
			curTargetPin,
			targetClaim.Revision,
			targetClaim.UpdatedAt,
			recoveryMode,
		); !shouldApply {
			outcome = chkOut
			if qErr != nil {
				quarantined = true
				cbErr = qErr
			} else {
				settledNoWrt = true
			}
			return errNoWriteSettled
		}

		// Recheck TTL from verified completion at current trusted time.
		if !now.Before(intent.ProposedExpiry.UTC()) {
			settledNoWrt = true
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   mismatchStatus,
				Reason:   contract.ReasonClaimExpired,
				Message:  "proposed expiry elapsed before writer-locked apply",
			}
			return errNoWriteSettled
		}

		// Recheck target mid-flight expiry crossing.
		if !intent.TargetWasExpiredAtDispatch && !now.Before(targetClaim.Expiry.UTC()) {
			settledNoWrt = true
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   mismatchStatus,
				Reason:   mismatchReason,
				Message:  "target crossed expiry mid-flight",
			}
			return errNoWriteSettled
		}

		// Recheck all transitive ancestor pins, snapshot fingerprint, and freshness.
		if match, msg := ancestorsMatchAndFresh(g, intent.ClaimID, intent.ExpectedAncestors, curAncPins, now); !match {
			settledNoWrt = true
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   mismatchStatus,
				Reason:   mismatchReason,
				Message:  msg,
			}
			return errNoWriteSettled
		}
		entries := make([]contract.ClaimPinEntry, 0, len(curAncPins)+1)
		entries = append(entries, curTargetPin)
		entries = append(entries, curAncPins...)
		curFP, err := contract.SnapshotFingerprint(intent.Graph.GraphID, intent.Graph.Epoch, intent.ClaimID, entries)
		if err != nil {
			return err
		}
		if curFP != intent.ExpectedFingerprint {
			settledNoWrt = true
			outcome = contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   mismatchStatus,
				Reason:   mismatchReason,
				Message:  "snapshot fingerprint changed before writer-locked apply",
			}
			return errNoWriteSettled
		}

		// All preconditions verified: execute deterministic Revise preserving claim
		// identity and dependencies (Dependencies: nil).
		rev := buildClaimRevision(
			intent.ClaimID,
			intent.ProposedStatement,
			intent.ProposedEvidenceSHA256,
			intent.ProposedAuthor,
			intent.ProposedConfidence,
			intent.ProposedExpiry,
		)
		revRes, err := g.Revise(rev, intent.WriteTime.UTC())
		if err != nil {
			return mapVestigiumError(err, "vestigium Revise under writer lock")
		}

		// Verify actual postimage strictly matches predicted postimage BEFORE commit!
		actualPin := observe.ClaimPinEntryFromVestigium(revRes.Claim)
		actualDig, err := contract.CanonicalDigest(actualPin)
		if err != nil {
			return err
		}
		if actualDig != intent.PredictedPostimageDigest ||
			revRes.Claim.ID != intent.ClaimID ||
			revRes.Claim.Revision != intent.PredictedPostimage.Revision ||
			!slices.Equal(actualPin.Dependencies, intent.ExpectedPreimage.Dependencies) ||
			!revRes.Claim.Expiry.UTC().Equal(intent.ProposedExpiry.UTC()) ||
			!revRes.Claim.UpdatedAt.UTC().Equal(intent.WriteTime.UTC()) ||
			(intent.ProposedStatement != nil && revRes.Claim.Statement != *intent.ProposedStatement) ||
			(intent.ProposedAuthor != "" && revRes.Claim.Author != intent.ProposedAuthor) ||
			(intent.ProposedConfidence != nil && math.Abs(revRes.Claim.Confidence-*intent.ProposedConfidence) > 1e-12) {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonCorruptState,
				fmt.Sprintf("actual postimage %s mismatches predicted %s; aborting graph write", actualDig, intent.PredictedPostimageDigest))
		}

		outcome = contract.ApplyOutcome{
			ApplyKey:              intent.ApplyKey,
			Status:                contract.ApplyApplied,
			NewRevision:           revRes.Claim.Revision,
			ActualPostimage:       &actualPin,
			ActualPostimageDigest: actualDig,
			AppliedAt:             intent.WriteTime.UTC(),
		}
		return nil
	})

	if updateErr != nil {
		if errors.Is(updateErr, errNoWriteSettled) {
			if serr := a.settleApplyOutcomeLocked(ctx, intent, outcome, currentNow()); serr != nil {
				return contract.ApplyOutcome{}, serr
			}
			if quarantined {
				return outcome, cbErr
			}
			return outcome, nil
		}

		mapped := mapVestigiumError(updateErr, "vestigium.Update")
		// Corrupt / missing / symlink graph or postimage invariant errors settle as quarantined.
		switch contract.ReasonOf(mapped) {
		case contract.ReasonGraphCorrupt, contract.ReasonGraphMissing, contract.ReasonGraphSymlink, contract.ReasonCorruptState:
			qOut := contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonOf(mapped),
				Message:  mapped.Error(),
			}
			if serr := a.settleApplyOutcomeLocked(ctx, intent, qOut, currentNow()); serr != nil {
				return contract.ApplyOutcome{}, serr
			}
			return qOut, mapped
		default:
			// Ambiguous I/O failure: leave apply_prepared unresolved in SQLite so
			// crash recovery reconciles via the 4-row table.
			return contract.ApplyOutcome{}, mapped
		}
	}

	// Fault injection point AFTER graph file atomically committed, BEFORE SQLite
	// settlement (C11 after-write scenario!).
	if !settledNoWrt && outcome.Status == contract.ApplyApplied && a.faults != nil {
		if err := a.faults.OnFaultPoint(ctx, contract.FaultAfterGraphCommit); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	// Step 4: Settle SQLite apply_intents row, cache outcome, append audit,
	// and enqueue/trigger authoritative rescan (outside all graph locks).
	if serr := a.settleApplyOutcomeLocked(ctx, intent, outcome, currentNow()); serr != nil {
		return contract.ApplyOutcome{}, serr
	}

	// Fault injection point AFTER SQLite recorded settlement.
	if a.faults != nil {
		if err := a.faults.OnFaultPoint(ctx, contract.FaultAfterApplyRecorded); err != nil {
			return outcome, err
		}
	}
	return outcome, nil
}

func (a *Applier) settleApplyOutcomeLocked(ctx context.Context, intent contract.ApplyIntent, out contract.ApplyOutcome, now time.Time) error {
	// Persist the applied-repair marker BEFORE UpdateApplyIntent transitions the
	// row out of apply_prepared so concurrent or subsequent CancelTarget calls
	// always observe TooLate=true with zero race window (docs/vestigium.md step 2).
	if out.Status == contract.ApplyApplied || out.Status == contract.ApplyPostimageObserved {
		if err := a.store.SetRuntimeState(ctx, repairAppliedStateKey(intent.RepairKey), string(intent.ApplyKey), now); err != nil {
			return err
		}
	}
	if err := a.store.UpdateApplyIntent(ctx, intent.ApplyKey, out, now); err != nil {
		return err
	}
	if out.Status != contract.ApplyUnknown {
		if err := a.saveSettledOutcome(ctx, intent.ApplyKey, out, now); err != nil {
			return err
		}
	}
	if out.Status == contract.ApplyQuarantined {
		qReason := out.Reason
		if qReason == "" {
			qReason = contract.ReasonApplyQuarantined
		}
		qm := quarantineMarker{
			ApplyKey:  intent.ApplyKey,
			RepairKey: intent.RepairKey,
			Reason:    qReason,
		}
		if err := a.saveTargetQuarantine(ctx, intent.Graph.Namespace, intent.Graph.GraphID, intent.ClaimID, qm, now); err != nil {
			return err
		}
	}
	auditReason := out.Reason
	if auditReason == "" && out.Status == contract.ApplyApplied {
		auditReason = contract.ReasonNone
	}
	_ = a.recordAudit(ctx, intent.Graph.Namespace, "apply_"+string(out.Status), string(intent.ApplyKey), auditReason,
		fmt.Sprintf("graph=%s claim=%s repair=%s handle=%s receipt=%s rev=%d",
			intent.Graph.GraphID, intent.ClaimID, intent.RepairKey, intent.Evidence.Handle, intent.Evidence.ReceiptRef, out.NewRevision))

	// Rescan after every mutation, known conflict, postimage observation, or
	// uncertain apply so claim.refreshed is only emitted after authoritative observation.
	if out.Status != contract.ApplyQuarantined {
		a.triggerRescan(ctx, intent.Graph, out)
	}
	return nil
}

func classifyVestigiumCheckpoint(
	applyKey contract.Key,
	claimID string,
	expectedPreRev uint64,
	preDig, postDig, curDig contract.Digest,
	curPin contract.ClaimPinEntry,
	curRev uint64,
	curUpdated time.Time,
	unknownOnDiverge bool,
) (contract.ApplyOutcome, error, bool) {
	switch mater.ClassifyCheckpointRepair(mater.CheckpointExtension{
		IntentID:     string(applyKey),
		ExpectedHead: string(preDig),
		NextHead:     string(postDig),
		ActualHead:   string(curDig),
	}) {
	case mater.RepairCheckpoint:
		return contract.ApplyOutcome{
			ApplyKey:              applyKey,
			Status:                contract.ApplyPostimageObserved,
			Reason:                contract.ReasonPostimageObserved,
			NewRevision:           curRev,
			ActualPostimage:       &curPin,
			ActualPostimageDigest: curDig,
			AppliedAt:             curUpdated.UTC(),
			Message:               "expected postimage and dependency snapshots observed (not proof of authorship)",
		}, nil, false

	case mater.RetryExtension:
		return contract.ApplyOutcome{}, nil, true

	case mater.HoldDiverged:
		if curRev == expectedPreRev {
			err := contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("target claim %q mutated content at unchanged revision %d", claimID, curRev))
			return contract.ApplyOutcome{
				ApplyKey: applyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonGraphRollback,
				Message:  err.Error(),
			}, err, false
		}
		if unknownOnDiverge {
			return contract.ApplyOutcome{
				ApplyKey:              applyKey,
				Status:                contract.ApplyUnknown,
				Reason:                contract.ReasonApplyUnknown,
				NewRevision:           curRev,
				ActualPostimage:       &curPin,
				ActualPostimageDigest: curDig,
				Message:               fmt.Sprintf("target claim %q diverged to rev %d without matching predicted postimage", claimID, curRev),
			}, nil, false
		}
		return contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "target preimage changed before writer-locked apply",
		}, nil, false

	case mater.QuarantineInvalid:
		err := contract.NewError(contract.ErrKindConflict, contract.ReasonCorruptState,
			fmt.Sprintf("invalid checkpoint extension during recovery of claim %q", claimID))
		return contract.ApplyOutcome{
			ApplyKey: applyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonCorruptState,
			Message:  err.Error(),
		}, err, false

	default:
		return contract.ApplyOutcome{
			ApplyKey:              applyKey,
			Status:                contract.ApplyUnknown,
			Reason:                contract.ReasonApplyUnknown,
			NewRevision:           curRev,
			ActualPostimage:       &curPin,
			ActualPostimageDigest: curDig,
			Message:               fmt.Sprintf("unrecognized checkpoint recovery disposition for claim %q", claimID),
		}, nil, false
	}
}

func normalizeClaimPin(p contract.ClaimPinEntry) (contract.ClaimPinEntry, error) {
	if err := contract.ValidateID(p.ID); err != nil {
		return contract.ClaimPinEntry{}, err
	}
	if p.Revision == 0 {
		return contract.ClaimPinEntry{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("claim %q revision must be >= 1", p.ID))
	}
	if err := contract.ValidateDigest(contract.Digest(p.EvidenceSHA256)); err != nil {
		return contract.ClaimPinEntry{}, err
	}
	exp, err := contract.ParseUTC(p.ExpiryUTC)
	if err != nil {
		return contract.ClaimPinEntry{}, err
	}
	deps := slices.Clone(p.Dependencies)
	if deps == nil {
		deps = []string{}
	}
	slices.SortFunc(deps, strings.Compare)

	snaps := slices.Clone(p.DependencySnapshots)
	if snaps == nil {
		snaps = []contract.DepSnapshotPin{}
	}
	for _, s := range snaps {
		if err := contract.ValidateID(s.DepID); err != nil {
			return contract.ClaimPinEntry{}, err
		}
		if s.Revision == 0 {
			return contract.ClaimPinEntry{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("dependency snapshot %q revision must be >= 1", s.DepID))
		}
		if err := contract.ValidateDigest(contract.Digest(s.EvidenceSHA256)); err != nil {
			return contract.ClaimPinEntry{}, err
		}
	}
	slices.SortFunc(snaps, func(a, b contract.DepSnapshotPin) int {
		return strings.Compare(a.DepID, b.DepID)
	})
	return contract.ClaimPinEntry{
		ID:                  p.ID,
		Revision:            p.Revision,
		EvidenceSHA256:      p.EvidenceSHA256,
		ExpiryUTC:           contract.FormatUTC(exp),
		Revoked:             p.Revoked,
		Dependencies:        deps,
		DependencySnapshots: snaps,
	}, nil
}

func normalizeAncestorPins(in []contract.ClaimPinEntry) ([]contract.ClaimPinEntry, error) {
	out := make([]contract.ClaimPinEntry, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, p := range in {
		np, err := normalizeClaimPin(p)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[np.ID]; dup {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonDuplicateKey, fmt.Sprintf("duplicate ancestor pin %q", np.ID))
		}
		seen[np.ID] = struct{}{}
		out = append(out, np)
	}
	slices.SortFunc(out, func(a, b contract.ClaimPinEntry) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func checkRevokedBranch(vg *vestigium.Graph, target contract.ClaimPinEntry, ancestors []contract.ClaimPinEntry, revoked map[string]string) (string, string, bool) {
	if target.Revoked {
		return nativeRevocationReason(vg, target.ID), target.ID, true
	}
	for _, a := range ancestors {
		if a.Revoked {
			return nativeRevocationReason(vg, a.ID), a.ID, true
		}
	}
	if len(revoked) == 0 {
		return "", "", false
	}
	if reason, ok := revoked[target.ID]; ok {
		return reason, target.ID, true
	}
	for _, a := range ancestors {
		if reason, ok := revoked[a.ID]; ok {
			return reason, a.ID, true
		}
	}
	return "", "", false
}

func nativeRevocationReason(vg *vestigium.Graph, claimID string) string {
	if vg != nil {
		if c, ok := vg.Get(claimID); ok && c.RevocationReason != "" {
			return c.RevocationReason
		}
	}
	return "revoked"
}

func checkAncestorRollbackOrTamper(g *vestigium.Graph, expectedAncs []contract.ClaimPinEntry) error {
	for _, expAnc := range expectedAncs {
		ac, exists := g.Get(expAnc.ID)
		if !exists || ac.Revision < expAnc.Revision {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("ancestor claim %q missing or rolled back below rev %d", expAnc.ID, expAnc.Revision))
		}
		if ac.Revision == expAnc.Revision {
			curPin := observe.ClaimPinEntryFromVestigium(ac)
			curDig, err1 := contract.CanonicalDigest(curPin)
			expDig, err2 := contract.CanonicalDigest(expAnc)
			if err1 != nil || err2 != nil || curDig != expDig {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
					fmt.Sprintf("ancestor claim %q mutated content at unchanged revision %d", expAnc.ID, ac.Revision))
			}
		}
	}
	return nil
}

func checkGraphRollbackAgainstObservations(graphID string, epoch uint64, prevObs map[string]contract.ClaimView, g *vestigium.Graph) error {
	if len(prevObs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(prevObs))
	for id := range prevObs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		prev := prevObs[id]
		cur, ok := g.Get(id)
		if !ok {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q disappeared at epoch %d without explicit new epoch", graphID, id, epoch))
		}
		if cur.Revision < prev.Revision {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
				fmt.Sprintf("graph %q claim %q revision rolled back %d -> %d at epoch %d", graphID, id, prev.Revision, cur.Revision, epoch))
		}
		if cur.Revision == prev.Revision {
			curDeps := slices.Clone(cur.Dependencies)
			slices.Sort(curDeps)
			prevDeps := slices.Clone(prev.Dependencies)
			slices.Sort(prevDeps)
			if contract.Digest(cur.EvidenceSHA256) != prev.EvidenceSHA256 ||
				!cur.CreatedAt.UTC().Equal(prev.CreatedAt.UTC()) ||
				!cur.Expiry.UTC().Equal(prev.Expiry.UTC()) ||
				!slices.Equal(curDeps, prevDeps) {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback,
					fmt.Sprintf("graph %q claim %q mutated content at unchanged revision %d (epoch %d)", graphID, id, cur.Revision, epoch))
			}
		}
	}
	return nil
}

func ancestorsMatchAndFresh(g *vestigium.Graph, claimID string, expectedAncs, curAncs []contract.ClaimPinEntry, now time.Time) (bool, string) {
	if len(expectedAncs) != len(curAncs) {
		return false, fmt.Sprintf("ancestor count changed: got %d want %d", len(curAncs), len(expectedAncs))
	}
	expByID := make(map[string]contract.ClaimPinEntry, len(expectedAncs))
	for _, e := range expectedAncs {
		expByID[e.ID] = e
	}
	for _, cur := range curAncs {
		exp, ok := expByID[cur.ID]
		if !ok {
			return false, fmt.Sprintf("unexpected ancestor %q", cur.ID)
		}
		curDig, err1 := contract.CanonicalDigest(cur)
		expDig, err2 := contract.CanonicalDigest(exp)
		if err1 != nil || err2 != nil || curDig != expDig {
			return false, fmt.Sprintf("ancestor %q pin changed before apply", cur.ID)
		}
	}
	prov, err := g.Provenance(claimID, now.UTC())
	if err != nil {
		return false, fmt.Sprintf("provenance check failed: %v", err)
	}
	for _, anc := range prov.Ancestors {
		if !now.UTC().Before(anc.Expiry.UTC()) {
			return false, fmt.Sprintf("ancestor %q expired at or before apply time", anc.ID)
		}
		if anc.Stale {
			return false, fmt.Sprintf("ancestor %q became stale before apply", anc.ID)
		}
	}
	return true, ""
}

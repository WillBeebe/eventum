package testkit

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// ClaimPortConfig configures capability flags exposed by FakeClaimPort.
type ClaimPortConfig struct {
	Adapter             string
	Version             string
	ReadOnlyPlan        bool
	WriterLock          bool
	SchedulerLockCompat bool
	ConditionalApply    bool
	Revocation          bool
	UnavailableReasons  map[string]string
}

// DefaultClaimPortConfig enables all fake capabilities including full claim
// revocation so CI exercises C09–C13 even while live vestigium/v1 lacks revocation.
func DefaultClaimPortConfig() ClaimPortConfig {
	return ClaimPortConfig{
		Adapter:             "testkit-fake-vestigium",
		Version:             "1.0.0",
		ReadOnlyPlan:        true,
		WriterLock:          true,
		SchedulerLockCompat: true,
		ConditionalApply:    true,
		Revocation:          true,
	}
}

type fakeClaim struct {
	id            string
	statement     string
	revision      uint64
	evidence      contract.Digest
	author        string
	confidence    float64
	ttl           time.Duration
	expiry        time.Time
	createdAt     time.Time
	updatedAt     time.Time
	revoked       bool
	revokedReason string
	deps          []string
	depSnapshots  map[string]contract.DepSnapshotPin
}

func cloneFakeClaim(c *fakeClaim) *fakeClaim {
	out := *c
	out.deps = slices.Clone(c.deps)
	if c.depSnapshots != nil {
		out.depSnapshots = maps.Clone(c.depSnapshots)
	}
	return &out
}

type fakeGraphState struct {
	graphID string
	epoch   uint64
	missing bool
	corrupt bool
	claims  map[string]*fakeClaim
}

// FakeClaimPort implements contract.ClaimStore (contract.ClaimPort) and
// contract.SchedulerLocker deterministically in memory with full revocation
// support, explicit-time evaluation matching Vestigium, and two-store apply
// crash hooks (C09–C13).
type FakeClaimPort struct {
	mu     sync.Mutex
	cfg    ClaimPortConfig
	clock  contract.Clock
	faults contract.CrashHook
	graphs map[string]*fakeGraphState
	locks  map[string]*fakeSchedLock
}

// NewFakeClaimPort constructs a FakeClaimPort driven by clock and optional faults.
func NewFakeClaimPort(clock contract.Clock, faults contract.CrashHook, cfg ClaimPortConfig) *FakeClaimPort {
	if clock == nil {
		clock = contract.SystemClock{}
	}
	if cfg.Adapter == "" {
		cfg.Adapter = "testkit-fake-vestigium"
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}
	return &FakeClaimPort{
		cfg:    cfg,
		clock:  clock,
		faults: faults,
		graphs: make(map[string]*fakeGraphState),
		locks:  make(map[string]*fakeSchedLock),
	}
}

// Capabilities reports the configured ClaimCapabilities.
func (p *FakeClaimPort) Capabilities(_ context.Context) (contract.ClaimCapabilities, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	unavail := make(map[string]string, len(p.cfg.UnavailableReasons))
	for k, v := range p.cfg.UnavailableReasons {
		unavail[k] = v
	}
	if !p.cfg.Revocation {
		if _, ok := unavail["revocation"]; !ok {
			unavail["revocation"] = "claim revocation unavailable in configured adapter"
		}
	}
	if !p.cfg.SchedulerLockCompat {
		if _, ok := unavail["scheduler_lock_compat"]; !ok {
			unavail["scheduler_lock_compat"] = "scheduler lock compatibility unproven"
		}
	}
	return contract.ClaimCapabilities{
		Adapter:             p.cfg.Adapter,
		Version:             p.cfg.Version,
		ReadOnlyPlan:        p.cfg.ReadOnlyPlan,
		WriterLock:          p.cfg.WriterLock,
		SchedulerLockCompat: p.cfg.SchedulerLockCompat,
		ConditionalApply:    p.cfg.ConditionalApply,
		Revocation:          p.cfg.Revocation,
		UnavailableReasons:  unavail,
	}, nil
}

// InitFromScenario initializes a fresh graph from suite at suite.At per
// docs/conformance.md: root claims with revision > 1 reach their initial
// revision by applying revision-1 updates BEFORE adding descendants, TTLs are
// relative to suite.At, evidence uses FixtureEvidenceDigest(claimID, rev), and
// all dependency snapshots start current with no pending work.
func (p *FakeClaimPort) InitFromScenario(suite contract.ScenarioSuite, epoch uint64) error {
	if epoch == 0 {
		epoch = 1
	}
	at, err := contract.ParseUTC(suite.At)
	if err != nil {
		return err
	}
	// Topologically order claims so dependencies exist before dependents.
	byID := make(map[string]contract.ScenarioClaim, len(suite.Claims))
	for _, c := range suite.Claims {
		byID[c.ID] = c
	}
	order := make([]string, 0, len(suite.Claims))
	done := make(map[string]bool, len(suite.Claims))
	for len(order) < len(suite.Claims) {
		var ready []string
		for id, c := range byID {
			if done[id] {
				continue
			}
			allDone := true
			for _, dep := range c.Deps {
				if !done[dep] {
					allDone = false
					break
				}
			}
			if allDone {
				ready = append(ready, id)
			}
		}
		if len(ready) == 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonCycleDetected, "scenario claims contain a cycle or missing dependency")
		}
		slices.Sort(ready)
		for _, id := range ready {
			done[id] = true
			order = append(order, id)
		}
	}

	gs := &fakeGraphState{
		graphID: suite.Graph,
		epoch:   epoch,
		claims:  make(map[string]*fakeClaim, len(suite.Claims)),
	}
	for _, id := range order {
		sc := byID[id]
		deps := slices.Clone(sc.Deps)
		if deps == nil {
			deps = []string{}
		}
		slices.Sort(deps)
		ttl := time.Duration(sc.TTLS) * time.Second
		snaps := make(map[string]contract.DepSnapshotPin, len(deps))
		for _, d := range deps {
			parent := gs.claims[d]
			snaps[d] = contract.DepSnapshotPin{
				DepID:          parent.id,
				Revision:       parent.revision,
				EvidenceSHA256: string(parent.evidence),
			}
		}
		c := &fakeClaim{
			id:           sc.ID,
			statement:    "claim " + sc.ID,
			revision:     1,
			evidence:     contract.FixtureEvidenceDigest(sc.ID, 1),
			author:       "fixture-init",
			confidence:   1.0,
			ttl:          ttl,
			expiry:       at.Add(ttl).UTC(),
			createdAt:    at,
			updatedAt:    at,
			deps:         deps,
			depSnapshots: snaps,
		}
		// Apply sc.Revision-1 revisions before any dependent is added.
		for rev := uint64(2); rev <= sc.Revision; rev++ {
			c.revision = rev
			c.evidence = contract.FixtureEvidenceDigest(sc.ID, rev)
		}
		gs.claims[c.id] = c
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.graphs[suite.Graph] = gs
	return nil
}

// ReviseClaim simulates a trusted fixture writer revising claimID at explicit
// timestamp at, advancing revision by 1 and renewing its evidence digest and TTL.
func (p *FakeClaimPort) ReviseClaim(graphID, claimID string, at time.Time) (uint64, error) {
	if at.IsZero() {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "revise requires non-zero explicit UTC timestamp")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	gs, err := p.graphLocked(graphID)
	if err != nil {
		return 0, err
	}
	c, ok := gs.claims[claimID]
	if !ok {
		return 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("unknown claim %q in graph %q", claimID, graphID))
	}
	u := at.UTC()
	c.revision++
	c.evidence = contract.FixtureEvidenceDigest(claimID, c.revision)
	c.updatedAt = u
	c.expiry = u.Add(c.ttl).UTC()
	c.depSnapshots = snapshotDepsLocked(gs, c.deps)
	return c.revision, nil
}

// ExternalSilentRevise revises claimID directly as an external writer that
// emits no notification hint (for C10 safety-sweep discovery tests).
func (p *FakeClaimPort) ExternalSilentRevise(graphID, claimID string, at time.Time) (uint64, error) {
	return p.ReviseClaim(graphID, claimID, at)
}

// RevokeClaim revokes claimID (requiring ClaimPortConfig.Revocation == true),
// transitively quarantining claimID and all of its descendants (C12).
func (p *FakeClaimPort) RevokeClaim(graphID, claimID, reason string, at time.Time) error {
	if at.IsZero() {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "revoke requires non-zero explicit UTC timestamp")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.Revocation {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "revocation capability disabled on FakeClaimPort")
	}
	gs, err := p.graphLocked(graphID)
	if err != nil {
		return err
	}
	c, ok := gs.claims[claimID]
	if !ok {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("unknown claim %q in graph %q", claimID, graphID))
	}
	c.revoked = true
	if reason == "" {
		reason = "revoked"
	}
	c.revokedReason = reason
	c.updatedAt = at.UTC()
	return nil
}

// RemoveGraph simulates a missing graph file on disk (C11/C15).
func (p *FakeClaimPort) RemoveGraph(graphID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gs, ok := p.graphs[graphID]; ok {
		gs.missing = true
	}
}

// CorruptGraph simulates a corrupt persisted graph file on disk (C11/C15).
func (p *FakeClaimPort) CorruptGraph(graphID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gs, ok := p.graphs[graphID]; ok {
		gs.corrupt = true
	}
}

// RestoreGraph clears missing/corrupt flags on graphID (for test setup).
func (p *FakeClaimPort) RestoreGraph(graphID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gs, ok := p.graphs[graphID]; ok {
		gs.missing = false
		gs.corrupt = false
	}
}

// Observe performs a strictly read-only explicit-time evaluation of graph g at
// timestamp at, computing staleness, revocation quarantine, deterministic
// revalidation queue order, canonical SnapshotFingerprints, and earliest future
// expiry (docs/vestigium.md).
func (p *FakeClaimPort) Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
	if at.IsZero() {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "observe requires non-zero explicit UTC timestamp")
	}
	caps, _ := p.Capabilities(ctx)

	p.mu.Lock()
	defer p.mu.Unlock()
	gs, err := p.graphLocked(g.GraphID)
	if err != nil {
		return contract.Snapshot{}, err
	}
	if g.Epoch > 0 && gs.epoch != g.Epoch {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindConflict, contract.ReasonGraphRollback, fmt.Sprintf("graph %q epoch mismatch: observed=%d expected=%d", g.GraphID, gs.epoch, g.Epoch))
	}
	return p.evaluateSnapshotLocked(gs, g, at.UTC(), caps)
}

// PredictPostimage computes the exact predicted ClaimPinEntry and canonical
// digest on an isolated copy without mutating the graph (docs/vestigium.md).
func (p *FakeClaimPort) PredictPostimage(g contract.GraphRef, claimID string, evidence contract.Digest, proposedExpiry time.Time) (contract.ClaimPinEntry, contract.Digest, error) {
	if err := contract.ValidateDigest(evidence); err != nil {
		return contract.ClaimPinEntry{}, "", err
	}
	if proposedExpiry.IsZero() {
		return contract.ClaimPinEntry{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "predict postimage requires non-zero proposed_expiry")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	gs, err := p.graphLocked(g.GraphID)
	if err != nil {
		return contract.ClaimPinEntry{}, "", err
	}
	c, ok := gs.claims[claimID]
	if !ok {
		return contract.ClaimPinEntry{}, "", contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference, fmt.Sprintf("unknown claim %q", claimID))
	}
	clone := cloneFakeClaim(c)
	clone.revision++
	clone.evidence = evidence
	clone.expiry = proposedExpiry.UTC()
	clone.depSnapshots = snapshotDepsLocked(gs, clone.deps)
	pin := claimPinEntryFromFake(clone)
	dig, err := contract.CanonicalDigest(pin)
	if err != nil {
		return contract.ClaimPinEntry{}, "", err
	}
	return pin, dig, nil
}

// Apply executes the two-store conditional apply protocol with fault injection
// at FaultBeforeGraphCommit, FaultAfterGraphCommit, and FaultAfterApplyRecorded
// (docs/vestigium.md, C11). All preconditions are re-verified under the writer
// lock immediately after any FaultBeforeGraphCommit unlock so concurrent
// mutations or revocations cannot be overwritten.
func (p *FakeClaimPort) Apply(ctx context.Context, intent contract.ApplyIntent) (contract.ApplyOutcome, error) {
	if !p.cfg.ConditionalApply {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "conditional apply disabled on FakeClaimPort")
	}
	if err := contract.ValidateKey(intent.ApplyKey); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if err := contract.ValidateDigest(intent.ProposedEvidenceSHA256); err != nil {
		return contract.ApplyOutcome{}, err
	}
	if intent.WriteTime.IsZero() {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "apply requires non-zero write_time")
	}
	if intent.ProposedExpiry.IsZero() {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "apply requires non-zero proposed_expiry")
	}
	if !intent.Evidence.Verified || intent.Evidence.Level != contract.VerifyAccepted {
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow, "apply requires verified accepted evidence")
	}

	// Pre-fault precondition validation under lock.
	p.mu.Lock()
	_, _, earlyOutcome, err := p.validateApplyLocked(intent, p.clock.Now().UTC())
	p.mu.Unlock()
	if earlyOutcome != nil || err != nil {
		if earlyOutcome != nil {
			return *earlyOutcome, err
		}
		return contract.ApplyOutcome{}, err
	}

	// Fault window: BEFORE committing graph write.
	if p.faults != nil {
		if err := p.faults.OnFaultPoint(ctx, contract.FaultBeforeGraphCommit); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	// Re-acquire writer lock and re-verify EVERY precondition against current
	// graph state & current clock before mutating (docs/vestigium.md step 3).
	p.mu.Lock()
	gs, target, earlyOutcome, err := p.validateApplyLocked(intent, p.clock.Now().UTC())
	if earlyOutcome != nil || err != nil {
		p.mu.Unlock()
		if earlyOutcome != nil {
			return *earlyOutcome, err
		}
		return contract.ApplyOutcome{}, err
	}

	backup := cloneFakeClaim(target)
	target.revision++
	target.evidence = intent.ProposedEvidenceSHA256
	if intent.ProposedStatement != nil {
		target.statement = *intent.ProposedStatement
	}
	if intent.ProposedAuthor != "" {
		target.author = intent.ProposedAuthor
	}
	if intent.ProposedConfidence != nil {
		target.confidence = *intent.ProposedConfidence
	}
	target.expiry = intent.ProposedExpiry.UTC()
	target.updatedAt = intent.WriteTime.UTC()
	target.depSnapshots = snapshotDepsLocked(gs, target.deps)

	actualPost := claimPinEntryFromFake(target)
	actualDig, err := contract.CanonicalDigest(actualPost)
	if err != nil {
		gs.claims[intent.ClaimID] = backup
		p.mu.Unlock()
		return contract.ApplyOutcome{}, err
	}
	if intent.PredictedPostimageDigest != "" && actualDig != intent.PredictedPostimageDigest {
		gs.claims[intent.ClaimID] = backup
		p.mu.Unlock()
		return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindConflict, contract.ReasonCorruptState, fmt.Sprintf("actual postimage digest %s != predicted %s", actualDig, intent.PredictedPostimageDigest))
	}
	newRev := target.revision
	p.mu.Unlock()

	// Fault window: AFTER committing graph write, BEFORE normal acknowledgment (C11).
	if p.faults != nil {
		if err := p.faults.OnFaultPoint(ctx, contract.FaultAfterGraphCommit); err != nil {
			return contract.ApplyOutcome{}, err
		}
	}

	outcome := contract.ApplyOutcome{
		ApplyKey:              intent.ApplyKey,
		Status:                contract.ApplyApplied,
		NewRevision:           newRev,
		ActualPostimage:       &actualPost,
		ActualPostimageDigest: actualDig,
		AppliedAt:             intent.WriteTime.UTC(),
	}
	if p.faults != nil {
		if err := p.faults.OnFaultPoint(ctx, contract.FaultAfterApplyRecorded); err != nil {
			return outcome, err
		}
	}
	return outcome, nil
}

// validateApplyLocked checks graph health, epoch, target existence, revocation,
// predicted postimage recovery, expiry crossings, preimage, and ancestor pins
// while p.mu is held. A non-nil *ApplyOutcome indicates the apply settled early
// (quarantined, postimage_observed, or superseded) without mutating the graph.
func (p *FakeClaimPort) validateApplyLocked(intent contract.ApplyIntent, now time.Time) (*fakeGraphState, *fakeClaim, *contract.ApplyOutcome, error) {
	gs, err := p.graphLocked(intent.Graph.GraphID)
	if err != nil {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonOf(err),
			Message:  err.Error(),
		}
		return nil, nil, out, err
	}
	if intent.Graph.Epoch > 0 && gs.epoch != intent.Graph.Epoch {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphRollback,
			Message:  fmt.Sprintf("graph epoch mismatch: got %d want %d", gs.epoch, intent.Graph.Epoch),
		}
		return nil, nil, out, nil
	}
	target, ok := gs.claims[intent.ClaimID]
	if !ok {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonGraphMissing,
			Message:  fmt.Sprintf("target claim %q missing from graph", intent.ClaimID),
		}
		return nil, nil, out, nil
	}

	ancestors := transitiveAncestorsLocked(gs, intent.ClaimID)
	if target.revoked {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplyQuarantined,
			Reason:   contract.ReasonClaimRevoked,
			Message:  fmt.Sprintf("target claim %q is revoked", intent.ClaimID),
		}
		return nil, nil, out, nil
	}
	for _, aid := range ancestors {
		if gs.claims[aid].revoked {
			out := &contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplyQuarantined,
				Reason:   contract.ReasonClaimRevoked,
				Message:  fmt.Sprintf("ancestor claim %q is revoked", aid),
			}
			return nil, nil, out, nil
		}
	}

	curPin := claimPinEntryFromFake(target)
	curDig, err := contract.CanonicalDigest(curPin)
	if err != nil {
		return nil, nil, nil, err
	}
	if intent.PredictedPostimage.ID != "" {
		predDig, err := contract.CanonicalDigest(normalizeClaimPinEntry(intent.PredictedPostimage))
		if err != nil {
			return nil, nil, nil, err
		}
		if curDig == predDig {
			out := &contract.ApplyOutcome{
				ApplyKey:              intent.ApplyKey,
				Status:                contract.ApplyPostimageObserved,
				Reason:                contract.ReasonPostimageObserved,
				NewRevision:           target.revision,
				ActualPostimage:       &curPin,
				ActualPostimageDigest: curDig,
				AppliedAt:             target.updatedAt,
			}
			return nil, nil, out, nil
		}
	}

	if !now.Before(intent.ProposedExpiry.UTC()) {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonClaimExpired,
			Message:  "proposed expiry already elapsed before apply",
		}
		return nil, nil, out, nil
	}

	preDig, err := contract.CanonicalDigest(normalizeClaimPinEntry(intent.ExpectedPreimage))
	if err != nil {
		return nil, nil, nil, err
	}
	if curDig != preDig {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "target preimage changed before apply",
		}
		return nil, nil, out, nil
	}
	if !intent.TargetWasExpiredAtDispatch && !now.Before(target.expiry) {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "target crossed expiry mid-flight",
		}
		return nil, nil, out, nil
	}

	expectedAncMap := make(map[string]contract.ClaimPinEntry, len(intent.ExpectedAncestors))
	for _, a := range intent.ExpectedAncestors {
		expectedAncMap[a.ID] = a
	}
	if len(expectedAncMap) != len(ancestors) {
		out := &contract.ApplyOutcome{
			ApplyKey: intent.ApplyKey,
			Status:   contract.ApplySuperseded,
			Reason:   contract.ReasonSuperseded,
			Message:  "ancestor set changed before apply",
		}
		return nil, nil, out, nil
	}
	for _, aid := range ancestors {
		ac := gs.claims[aid]
		expA, ok := expectedAncMap[aid]
		if !ok {
			out := &contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplySuperseded,
				Reason:   contract.ReasonSuperseded,
				Message:  fmt.Sprintf("unexpected ancestor %q", aid),
			}
			return nil, nil, out, nil
		}
		if !now.Before(ac.expiry) {
			out := &contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplySuperseded,
				Reason:   contract.ReasonSuperseded,
				Message:  fmt.Sprintf("ancestor %q expired before apply", aid),
			}
			return nil, nil, out, nil
		}
		aPin := claimPinEntryFromFake(ac)
		aDig, err1 := contract.CanonicalDigest(aPin)
		expDig, err2 := contract.CanonicalDigest(normalizeClaimPinEntry(expA))
		if err1 != nil || err2 != nil || aDig != expDig {
			out := &contract.ApplyOutcome{
				ApplyKey: intent.ApplyKey,
				Status:   contract.ApplySuperseded,
				Reason:   contract.ReasonSuperseded,
				Message:  fmt.Sprintf("ancestor %q changed before apply", aid),
			}
			return nil, nil, out, nil
		}
	}
	return gs, target, nil, nil
}

// StaleIDs returns the exact sorted list of currently stale (non-revoked or
// stale) claim IDs in graphID at timestamp at.
func (p *FakeClaimPort) StaleIDs(ctx context.Context, graphID string, at time.Time) ([]string, error) {
	snap, err := p.Observe(ctx, contract.GraphRef{GraphID: graphID}, at)
	if err != nil {
		return nil, err
	}
	var out []string
	for id, c := range snap.Claims {
		if c.Stale {
			out = append(out, id)
		}
	}
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return out, nil
}

// QuarantinedIDs returns the exact sorted list of revoked/quarantined claim IDs
// in graphID at timestamp at.
func (p *FakeClaimPort) QuarantinedIDs(ctx context.Context, graphID string, at time.Time) ([]string, error) {
	snap, err := p.Observe(ctx, contract.GraphRef{GraphID: graphID}, at)
	if err != nil {
		return nil, err
	}
	var out []string
	for id, c := range snap.Claims {
		if c.Revoked {
			out = append(out, id)
		}
	}
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return out, nil
}

// Revisions returns the current claim -> revision map for graphID.
func (p *FakeClaimPort) Revisions(graphID string) (map[string]uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	gs, err := p.graphLocked(graphID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint64, len(gs.claims))
	for id, c := range gs.claims {
		out[id] = c.revision
	}
	return out, nil
}

// AcquireSchedulerLock implements contract.SchedulerLocker for in-memory
// competing-watcher exclusion testing in both acquisition orders (C13).
func (p *FakeClaimPort) AcquireSchedulerLock(_ context.Context, graphPath string) (contract.SchedulerLock, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.SchedulerLockCompat {
		return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "scheduler lock compatibility disabled")
	}
	lockPath := graphPath + ".recheck.lock"
	if existing, held := p.locks[lockPath]; held && !existing.released {
		return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld, fmt.Sprintf("scheduler lock already held on %q", lockPath))
	}
	lk := &fakeSchedLock{port: p, path: lockPath}
	p.locks[lockPath] = lk
	return lk, nil
}

type fakeSchedLock struct {
	port     *FakeClaimPort
	path     string
	released bool
}

func (l *fakeSchedLock) Path() string { return l.path }

func (l *fakeSchedLock) Release() error {
	l.port.mu.Lock()
	defer l.port.mu.Unlock()
	if !l.released {
		l.released = true
		if cur, ok := l.port.locks[l.path]; ok && cur == l {
			delete(l.port.locks, l.path)
		}
	}
	return nil
}

func (p *FakeClaimPort) graphLocked(graphID string) (*fakeGraphState, error) {
	gs, ok := p.graphs[graphID]
	if !ok || gs.missing {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("graph %q is missing", graphID))
	}
	if gs.corrupt {
		return nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, fmt.Sprintf("graph %q is corrupt", graphID))
	}
	return gs, nil
}

func (p *FakeClaimPort) evaluateSnapshotLocked(gs *fakeGraphState, ref contract.GraphRef, at time.Time, caps contract.ClaimCapabilities) (contract.Snapshot, error) {
	// Compute topological order and depths.
	ids := make([]string, 0, len(gs.claims))
	for id := range gs.claims {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	depths := make(map[string]int, len(ids))
	var depthOf func(string) int
	depthOf = func(id string) int {
		if d, ok := depths[id]; ok {
			return d
		}
		maxP := -1
		for _, dep := range gs.claims[id].deps {
			if pd := depthOf(dep); pd > maxP {
				maxP = pd
			}
		}
		depths[id] = maxP + 1
		return maxP + 1
	}
	for _, id := range ids {
		depthOf(id)
	}
	topo := slices.Clone(ids)
	slices.SortFunc(topo, func(a, b string) int {
		if depths[a] != depths[b] {
			return depths[a] - depths[b]
		}
		return strings.Compare(a, b)
	})

	views := make(map[string]contract.ClaimView, len(ids))
	var earliest *time.Time
	var staleIDs []string

	for _, id := range topo {
		c := gs.claims[id]
		expired := !at.Before(c.expiry)
		revoked := c.revoked
		revokedReason := c.revokedReason
		var reasons []contract.ClaimStaleReason
		var blocking []string

		if revoked {
			reasons = append(reasons, contract.ClaimStaleReason{
				Kind:     "revoked",
				SourceID: c.id,
				Detail:   revokedReason,
			})
		}
		if expired {
			reasons = append(reasons, contract.ClaimStaleReason{
				Kind:     "expired",
				SourceID: c.id,
				Detail:   fmt.Sprintf("claim %s expired at %s", c.id, contract.FormatUTC(c.expiry)),
			})
		}
		for _, depID := range c.deps {
			dep := gs.claims[depID]
			depView := views[depID]
			if depView.Revoked {
				revoked = true
				if revokedReason == "" {
					revokedReason = "upstream_revoked:" + depID
				}
				blocking = append(blocking, depID)
				reasons = append(reasons, contract.ClaimStaleReason{
					Kind:     "revoked",
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s revoked", depID),
				})
			}
			snap, ok := c.depSnapshots[depID]
			if !ok || snap.Revision != dep.revision || snap.EvidenceSHA256 != string(dep.evidence) {
				reasons = append(reasons, contract.ClaimStaleReason{
					Kind:     "upstream_revised",
					SourceID: depID,
					ViaID:    depID,
					Detail:   fmt.Sprintf("upstream claim %s revised to rev %d", depID, dep.revision),
				})
			}
			if depView.Stale && !depView.Revoked {
				blocking = append(blocking, depID)
				for _, r := range depView.StaleReasons {
					kind := "upstream_stale"
					if r.Kind == "expired" || r.Kind == "upstream_expired" {
						kind = "upstream_expired"
					}
					reasons = append(reasons, contract.ClaimStaleReason{
						Kind:     kind,
						SourceID: r.SourceID,
						ViaID:    depID,
						Detail:   fmt.Sprintf("upstream claim %s %s via %s", r.SourceID, kind, depID),
					})
				}
			}
		}

		reasons = dedupeAndSortClaimReasons(reasons)
		slices.Sort(blocking)
		blocking = slices.Compact(blocking)
		stale := len(reasons) > 0

		// Compute canonical input fingerprint across target + all transitive ancestors.
		ancIDs := transitiveAncestorsLocked(gs, id)
		pinEntries := make([]contract.ClaimPinEntry, 0, len(ancIDs)+1)
		pinEntries = append(pinEntries, claimPinEntryFromFake(c))
		for _, aid := range ancIDs {
			pinEntries = append(pinEntries, claimPinEntryFromFake(gs.claims[aid]))
		}
		fp, err := contract.SnapshotFingerprint(gs.graphID, gs.epoch, c.id, pinEntries)
		if err != nil {
			return contract.Snapshot{}, err
		}
		reasonFP, err := contract.CanonicalDigest(map[string]any{
			"expired": expired,
			"revoked": revoked,
			"reasons": reasons,
		})
		if err != nil {
			return contract.Snapshot{}, err
		}

		// Track earliest strictly-future expiry across non-revoked claims.
		if !revoked && c.expiry.After(at) {
			if earliest == nil || c.expiry.Before(*earliest) {
				u := c.expiry
				earliest = &u
			}
		}

		views[id] = contract.ClaimView{
			ID:                   c.id,
			Statement:            c.statement,
			Revision:             c.revision,
			EvidenceSHA256:       c.evidence,
			Author:               c.author,
			Confidence:           c.confidence,
			Expiry:               c.expiry,
			CreatedAt:            c.createdAt,
			UpdatedAt:            c.updatedAt,
			Depth:                depths[id],
			Stale:                stale,
			Expired:              expired,
			Revoked:              revoked,
			RevokedReason:        revokedReason,
			Dependencies:         slices.Clone(c.deps),
			DependencySnapshots:  maps.Clone(c.depSnapshots),
			StaleReasons:         reasons,
			BlockingDependencies: blocking,
			InputFingerprint:     fp,
			ReasonFingerprint:    reasonFP,
		}
		if stale {
			staleIDs = append(staleIDs, id)
		}
	}

	// Deterministic queue sort matching vestigium: depth asc, expiry asc, id asc.
	slices.SortFunc(staleIDs, func(a, b string) int {
		va, vb := views[a], views[b]
		if va.Depth != vb.Depth {
			return va.Depth - vb.Depth
		}
		if !va.Expiry.Equal(vb.Expiry) {
			if va.Expiry.Before(vb.Expiry) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})

	queue := make([]contract.RevalidationEntry, 0, len(staleIDs))
	for i, id := range staleIDs {
		v := views[id]
		queue = append(queue, contract.RevalidationEntry{
			Priority:             i + 1,
			ClaimID:              v.ID,
			Depth:                v.Depth,
			Revision:             v.Revision,
			Expiry:               v.Expiry,
			Expired:              v.Expired,
			Revoked:              v.Revoked,
			Reasons:              slices.Clone(v.StaleReasons),
			BlockingDependencies: slices.Clone(v.BlockingDependencies),
		})
	}

	// Deterministic graph digest over sorted ClaimPinEntries.
	allPins := make([]contract.ClaimPinEntry, 0, len(ids))
	for _, id := range ids {
		allPins = append(allPins, claimPinEntryFromFake(gs.claims[id]))
	}
	graphDig, err := contract.CanonicalDigest(allPins)
	if err != nil {
		return contract.Snapshot{}, err
	}

	outRef := ref
	outRef.GraphID = gs.graphID
	outRef.Epoch = gs.epoch
	return contract.Snapshot{
		Graph:          outRef,
		ObservedAt:     at,
		GraphDigest:    graphDig,
		Claims:         views,
		Queue:          queue,
		EarliestExpiry: earliest,
		Capabilities:   caps,
	}, nil
}

func snapshotDepsLocked(gs *fakeGraphState, deps []string) map[string]contract.DepSnapshotPin {
	if len(deps) == 0 {
		return nil
	}
	out := make(map[string]contract.DepSnapshotPin, len(deps))
	for _, d := range deps {
		parent := gs.claims[d]
		out[d] = contract.DepSnapshotPin{
			DepID:          parent.id,
			Revision:       parent.revision,
			EvidenceSHA256: string(parent.evidence),
		}
	}
	return out
}

func transitiveAncestorsLocked(gs *fakeGraphState, claimID string) []string {
	seen := make(map[string]struct{})
	var walk func(string)
	walk = func(id string) {
		c := gs.claims[id]
		if c == nil {
			return
		}
		for _, dep := range c.deps {
			if _, ok := seen[dep]; !ok {
				seen[dep] = struct{}{}
				walk(dep)
			}
		}
	}
	walk(claimID)
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func normalizeClaimPinEntry(e contract.ClaimPinEntry) contract.ClaimPinEntry {
	out := e
	if t, err := contract.ParseUTC(e.ExpiryUTC); err == nil {
		out.ExpiryUTC = contract.FormatUTC(t)
	}
	deps := slices.Clone(e.Dependencies)
	if deps == nil {
		deps = []string{}
	}
	slices.Sort(deps)
	out.Dependencies = deps

	snaps := slices.Clone(e.DependencySnapshots)
	if snaps == nil {
		snaps = []contract.DepSnapshotPin{}
	}
	slices.SortFunc(snaps, func(a, b contract.DepSnapshotPin) int {
		return strings.Compare(a.DepID, b.DepID)
	})
	out.DependencySnapshots = snaps
	return out
}

func claimPinEntryFromFake(c *fakeClaim) contract.ClaimPinEntry {
	deps := slices.Clone(c.deps)
	if deps == nil {
		deps = []string{}
	}
	slices.Sort(deps)
	snaps := make([]contract.DepSnapshotPin, 0, len(c.depSnapshots))
	for _, s := range c.depSnapshots {
		snaps = append(snaps, s)
	}
	slices.SortFunc(snaps, func(a, b contract.DepSnapshotPin) int {
		return strings.Compare(a.DepID, b.DepID)
	})
	return contract.ClaimPinEntry{
		ID:                  c.id,
		Revision:            c.revision,
		EvidenceSHA256:      string(c.evidence),
		ExpiryUTC:           contract.FormatUTC(c.expiry),
		Revoked:             c.revoked,
		Dependencies:        deps,
		DependencySnapshots: snaps,
	}
}

func dedupeAndSortClaimReasons(in []contract.ClaimStaleReason) []contract.ClaimStaleReason {
	if len(in) == 0 {
		return nil
	}
	slices.SortFunc(in, func(a, b contract.ClaimStaleReason) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := strings.Compare(a.SourceID, b.SourceID); c != 0 {
			return c
		}
		return strings.Compare(a.ViaID, b.ViaID)
	})
	out := in[:0]
	for _, r := range in {
		if len(out) > 0 && out[len(out)-1].Kind == r.Kind && out[len(out)-1].SourceID == r.SourceID && out[len(out)-1].ViaID == r.ViaID {
			continue
		}
		out = append(out, r)
	}
	return slices.Clone(out)
}

// FakeGuardPort implements contract.GuardPort backed by a contract.ClaimStore
// (typically FakeClaimPort) for early E07 dispatch testing before E13 exists.
type FakeGuardPort struct {
	Claims contract.ClaimStore
}

// EvaluateGuard evaluates req.Guard against a single snapshot from Claims at req.At.
func (g *FakeGuardPort) EvaluateGuard(ctx context.Context, req contract.GuardRequest) (contract.GuardEvaluation, error) {
	if g == nil || g.Claims == nil {
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonCapabilityMissing,
			GraphID:     req.Guard.Graph,
			EvaluatedAt: req.At.UTC(),
		}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "guard claim store not configured")
	}
	snap, err := g.Claims.Observe(ctx, contract.GraphRef{
		Namespace: req.Namespace,
		GraphID:   req.Guard.Graph,
	}, req.At.UTC())
	if err != nil {
		return contract.GuardEvaluation{
			Fresh:       false,
			Outcome:     contract.GuardQuarantine,
			Reason:      contract.ReasonOf(err),
			GraphID:     req.Guard.Graph,
			EvaluatedAt: req.At.UTC(),
		}, err
	}

	pins := make(map[string]contract.ClaimPin, len(req.Guard.Claims))
	var stale, revoked []string
	var repairs []contract.RepairRequest
	for _, cid := range req.Guard.Claims {
		cv, ok := snap.Claims[cid]
		if !ok {
			return contract.GuardEvaluation{
				Fresh:       false,
				Outcome:     contract.GuardQuarantine,
				Reason:      contract.ReasonMissingReference,
				GraphID:     snap.Graph.GraphID,
				GraphEpoch:  snap.Graph.Epoch,
				EvaluatedAt: req.At.UTC(),
			}, nil
		}
		if cv.Revoked {
			revoked = append(revoked, cid)
			continue
		}
		if cv.Stale {
			stale = append(stale, cid)
			repairs = append(repairs, contract.RepairRequest{
				Namespace: req.Namespace,
				GraphID:   snap.Graph.GraphID,
				ClaimID:   cid,
				RunKey:    req.RunKey,
				StepID:    req.StepID,
			})
			continue
		}
		pins[cid] = contract.ClaimPin{
			GraphID:        snap.Graph.GraphID,
			GraphEpoch:     snap.Graph.Epoch,
			ClaimID:        cv.ID,
			Revision:       cv.Revision,
			EvidenceSHA256: cv.EvidenceSHA256,
			Expiry:         cv.Expiry,
			Fingerprint:    cv.InputFingerprint,
		}
	}
	slices.Sort(revoked)
	slices.Sort(stale)

	if len(revoked) > 0 {
		return contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        contract.GuardBlocked,
			Reason:         contract.ReasonClaimRevoked,
			GraphID:        snap.Graph.GraphID,
			GraphEpoch:     snap.Graph.Epoch,
			SnapshotDigest: snap.GraphDigest,
			RevokedClaims:  revoked,
			StaleClaims:    stale,
			EvaluatedAt:    req.At.UTC(),
		}, nil
	}
	if len(stale) > 0 {
		outcome := contract.GuardWait
		if req.Guard.OnStale == contract.GuardBlock {
			outcome = contract.GuardBlocked
			repairs = nil
		}
		return contract.GuardEvaluation{
			Fresh:          false,
			Outcome:        outcome,
			Reason:         contract.ReasonClaimStale,
			GraphID:        snap.Graph.GraphID,
			GraphEpoch:     snap.Graph.Epoch,
			SnapshotDigest: snap.GraphDigest,
			StaleClaims:    stale,
			RepairRequests: repairs,
			EvaluatedAt:    req.At.UTC(),
		}, nil
	}
	return contract.GuardEvaluation{
		Fresh:          true,
		Outcome:        contract.GuardAllow,
		GraphID:        snap.Graph.GraphID,
		GraphEpoch:     snap.Graph.Epoch,
		SnapshotDigest: snap.GraphDigest,
		ClaimPins:      pins,
		EvaluatedAt:    req.At.UTC(),
	}, nil
}

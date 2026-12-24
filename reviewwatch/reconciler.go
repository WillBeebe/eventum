package reviewwatch

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
)

// Reconciler is the durable, clock-injected, evidence-driven review obligation engine.
type Reconciler struct {
	cfg     Config
	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
	shadow  *recoveryShadowVerifier
}

// NewReconciler constructs a Reconciler bound to cfg.Store and optional cfg.Port.
func NewReconciler(cfg Config) (*Reconciler, error) {
	cfg.normalize()
	if cfg.Store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "reviewwatch requires non-nil Store")
	}
	return &Reconciler{
		cfg:    cfg,
		locks:  make(map[string]*sync.Mutex),
		shadow: newRecoveryShadowVerifier(),
	}, nil
}

func (r *Reconciler) lockSlot(slotKey string) func() {
	r.locksMu.Lock()
	mu, ok := r.locks[slotKey]
	if !ok {
		mu = &sync.Mutex{}
		r.locks[slotKey] = mu
	}
	r.locksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// ReconcileScope synchronizes committed observations (recovering via SnapshotReviews
// when cursor gaps occur), recovers ambiguous pending repairs via LookupRepair,
// evaluates every obligation under the §4 recovery policy, and returns a full report.
func (r *Reconciler) ReconcileScope(ctx context.Context, scope nectere.ReviewScope) (ReconcileReport, error) {
	if err := scope.Validate(); err != nil {
		return ReconcileReport{}, err
	}
	if r.cfg.Port == nil {
		return ReconcileReport{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "reviewwatch requires non-nil ReviewPort for live ReconcileScope")
	}
	now := r.cfg.Clock.Now().UTC()
	report := ReconcileReport{Scope: scope, EvaluatedAt: now}

	caps, err := r.cfg.Port.ReviewCapabilities(ctx)
	if err != nil {
		return report, err
	}
	if !caps.CanObserve() {
		return report, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "ReviewPort lacks ObserveReviews/SnapshotReviews capability")
	}

	scopeKey := ScopeKey(scope)
	cursor, hasCursor, err := r.cfg.Store.LoadCursor(ctx, scopeKey)
	if err != nil {
		return report, err
	}

	if !hasCursor {
		if err := r.syncFromSnapshot(ctx, scope, scopeKey, now, &report); err != nil {
			return report, err
		}
	} else {
		if err := r.consumeIncrementally(ctx, scope, scopeKey, cursor, now, &report); err != nil {
			return report, err
		}
	}

	return r.evaluateAllObligations(ctx, scope, caps, now, report)
}

// ReplayEvents deterministically ingests a slice of ordered events (zero network I/O)
// and evaluates all resulting obligations, reporting executions, reviews, repeat
// attestations, signature checks, attention rows, and explanations separately.
func (r *Reconciler) ReplayEvents(ctx context.Context, scope nectere.ReviewScope, events []nectere.ReviewEvent) (ReconcileReport, error) {
	if err := scope.Validate(); err != nil {
		return ReconcileReport{}, err
	}
	now := r.cfg.Clock.Now().UTC()
	report := ReconcileReport{Scope: scope, EvaluatedAt: now}

	for _, ev := range events {
		if ev.Scope.SwarmID == "" {
			ev.Scope = scope
		}
		consumed, deduped, err := r.ingestSingleEvent(ctx, ev, now)
		if err != nil {
			return report, err
		}
		report.EventsConsumed += consumed
		report.DeduplicatedEvents += deduped
	}

	caps := nectere.LiveReviewCapabilities(nectere.DefaultReviewPortVersion, false)
	if r.cfg.Port != nil {
		c, err := r.cfg.Port.ReviewCapabilities(ctx)
		if err != nil {
			return report, err
		}
		caps = c
	}
	return r.evaluateAllObligations(ctx, scope, caps, now, report)
}

// ProcessSingleEvent ingests and evaluates a single event on its slot under the per-slot lock.
func (r *Reconciler) ProcessSingleEvent(ctx context.Context, ev nectere.ReviewEvent) (ReviewObligation, DecisionRecord, error) {
	now := r.cfg.Clock.Now().UTC()
	slotKey := SlotKey(ev.Subject, ev.Slot)
	unlock := r.lockSlot(slotKey)
	defer unlock()

	if _, _, err := r.ingestSingleEventLocked(ctx, ev, now); err != nil {
		return ReviewObligation{}, DecisionRecord{}, err
	}
	ob, ok, err := r.cfg.Store.GetObligation(ctx, slotKey)
	if err != nil {
		return ReviewObligation{}, DecisionRecord{}, err
	}
	if !ok {
		return ReviewObligation{}, DecisionRecord{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, "obligation missing after ingest")
	}

	caps := nectere.LiveReviewCapabilities(nectere.DefaultReviewPortVersion, r.cfg.Port != nil)
	if r.cfg.Port != nil {
		c, err := r.cfg.Port.ReviewCapabilities(ctx)
		if err != nil {
			return ob, DecisionRecord{}, err
		}
		caps = c
	}
	var report ReconcileReport
	dec, err := r.evaluateSlotLocked(ctx, &ob, caps, now, &report)
	if err != nil {
		return ob, dec, err
	}
	return ob, dec, nil
}

// EvaluateSlot evaluates one existing obligation slot strictly serialized under the per-slot lock.
func (r *Reconciler) EvaluateSlot(ctx context.Context, slotKey string) (ReviewObligation, DecisionRecord, error) {
	now := r.cfg.Clock.Now().UTC()
	unlock := r.lockSlot(slotKey)
	defer unlock()

	ob, ok, err := r.cfg.Store.GetObligation(ctx, slotKey)
	if err != nil {
		return ReviewObligation{}, DecisionRecord{}, err
	}
	if !ok {
		return ReviewObligation{}, DecisionRecord{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, "obligation not found")
	}
	caps := nectere.LiveReviewCapabilities(nectere.DefaultReviewPortVersion, r.cfg.Port != nil)
	if r.cfg.Port != nil {
		c, err := r.cfg.Port.ReviewCapabilities(ctx)
		if err != nil {
			return ob, DecisionRecord{}, err
		}
		caps = c
	}
	var report ReconcileReport
	dec, err := r.evaluateSlotLocked(ctx, &ob, caps, now, &report)
	return ob, dec, err
}

// OperatorAttention returns 1 redacted row per unresolved condition requiring attention or safety hold.
func (r *Reconciler) OperatorAttention(ctx context.Context, swarmID string) ([]OperatorAttentionRow, error) {
	obs, err := r.cfg.Store.ListObligations(ctx, swarmID)
	if err != nil {
		return nil, err
	}
	return buildAttentionRows(obs), nil
}

func (r *Reconciler) syncFromSnapshot(ctx context.Context, scope nectere.ReviewScope, scopeKey string, now time.Time, report *ReconcileReport) error {
	snap, err := r.cfg.Port.SnapshotReviews(ctx, scope)
	if err != nil {
		return err
	}
	report.SnapshotUsed = true
	for _, proj := range snap.Slots {
		if err := r.ingestSnapshotSlot(ctx, scope, proj, now); err != nil {
			return err
		}
	}
	return r.cfg.Store.SaveCursor(ctx, scopeKey, snap.HighWaterCursor, now)
}

func (r *Reconciler) consumeIncrementally(ctx context.Context, scope nectere.ReviewScope, scopeKey string, cursor nectere.ReviewCursor, now time.Time, report *ReconcileReport) error {
	for {
		obsResp, err := r.cfg.Port.ObserveReviews(ctx, scope, cursor)
		if err != nil {
			return err
		}
		if obsResp.GapDetected || obsResp.CursorExpired {
			return r.syncFromSnapshot(ctx, scope, scopeKey, now, report)
		}
		for _, ev := range obsResp.Events {
			consumed, deduped, err := r.ingestSingleEvent(ctx, ev, now)
			if err != nil {
				return err
			}
			report.EventsConsumed += consumed
			report.DeduplicatedEvents += deduped
		}
		nextCursor := obsResp.HighWaterCursor
		if nextCursor != "" && nextCursor != cursor {
			if err := r.cfg.Store.SaveCursor(ctx, scopeKey, nextCursor, now); err != nil {
				return err
			}
			cursor = nextCursor
		}
		if !obsResp.Truncated {
			return nil
		}
	}
}

func (r *Reconciler) ingestSingleEvent(ctx context.Context, ev nectere.ReviewEvent, now time.Time) (int, int, error) {
	slotKey := SlotKey(ev.Subject, ev.Slot)
	unlock := r.lockSlot(slotKey)
	defer unlock()
	return r.ingestSingleEventLocked(ctx, ev, now)
}

func (r *Reconciler) ingestSingleEventLocked(ctx context.Context, ev nectere.ReviewEvent, now time.Time) (int, int, error) {
	if ev.SourceID != "" && ev.Cursor != "" {
		dig := computeEventDigest(ev)
		dup, err := r.cfg.Store.MarkEventProcessed(ctx, ev.SourceID, ev.Cursor, dig, now)
		if err != nil {
			return 0, 0, err
		}
		if dup {
			return 0, 1, nil
		}
	}

	slotKey := SlotKey(ev.Subject, ev.Slot)
	ob, ok, err := r.cfg.Store.GetObligation(ctx, slotKey)
	if err != nil {
		return 0, 0, err
	}
	if !ok {
		ob = ReviewObligation{
			SlotKey:   slotKey,
			Scope:     ev.Scope,
			Subject:   ev.Subject,
			Slot:      ev.Slot,
			Epoch:     max(ev.Epoch, 1),
			State:     StateProbeScheduled,
			UpdatedAt: now,
		}
	}

	r.applyEventToObligation(&ob, ev, now)
	ob.UpdatedAt = now
	if err := r.cfg.Store.UpsertObligation(ctx, ob); err != nil {
		return 0, 0, err
	}
	return 1, 0, nil
}

func (r *Reconciler) ingestSnapshotSlot(ctx context.Context, scope nectere.ReviewScope, proj nectere.ReviewSlotProjection, now time.Time) error {
	slotKey := SlotKey(proj.Subject, proj.Slot)
	unlock := r.lockSlot(slotKey)
	defer unlock()

	ob, ok, err := r.cfg.Store.GetObligation(ctx, slotKey)
	if err != nil {
		return err
	}
	if !ok {
		ob = ReviewObligation{
			SlotKey: slotKey,
			Scope:   scope,
			Subject: proj.Subject,
			Slot:    proj.Slot,
			Epoch:   max(proj.Epoch, 1),
			State:   StateProbeScheduled,
		}
	}

	r.mergeSnapshotProjectionLocked(&ob, proj, now)
	return r.cfg.Store.UpsertObligation(ctx, ob)
}

// mergeSnapshotProjectionLocked merges a destination ReviewSlotProjection into ob
// while the caller already holds the per-slot mutex for ob.SlotKey.
func (r *Reconciler) mergeSnapshotProjectionLocked(ob *ReviewObligation, proj nectere.ReviewSlotProjection, now time.Time) {
	if isOlderSubject(ob.Subject, proj.Subject) {
		return
	}
	if subjectSuperseded(ob.Subject, proj.Subject) {
		r.supersedeObligation(ob, proj.Subject, proj.Epoch, now)
	}
	ob.Subject = proj.Subject
	ob.Slot = proj.Slot
	if proj.Epoch >= ob.Epoch {
		ob.Epoch = proj.Epoch
	}
	if len(proj.CandidateReplacements) > 0 {
		ob.CandidateReplacements = slices.Clone(proj.CandidateReplacements)
	}
	for _, execID := range proj.KnownExecutions {
		appendUniqueString(&ob.ActualExecutionIDs, execID)
	}
	if proj.ActiveJob != nil {
		ob.ActiveJob = cloneJobPtr(proj.ActiveJob)
	}
	if proj.CurrentAssignment != nil && (ob.CurrentAssignment == nil || proj.CurrentAssignment.Epoch >= ob.CurrentAssignment.Epoch) {
		r.mergeAssignment(ob, proj.CurrentAssignment)
	}
	for _, v := range proj.RepeatAttestations {
		r.recordRepeatAttestation(ob, v)
	}
	for _, v := range proj.SatisfiedVerdicts {
		r.applyVerdict(ob, nectere.EventVerdictRecorded, v, now)
	}
	for _, v := range proj.Dissents {
		r.applyVerdict(ob, nectere.EventDissentRecorded, v, now)
	}
	for _, v := range proj.Revocations {
		r.applyVerdict(ob, nectere.EventVerdictRevoked, v, now)
	}
	if proj.BlockedReason != "" && ob.BlockedReason == "" {
		ob.BlockedReason = proj.BlockedReason
	}
	ob.UpdatedAt = now
}

func (r *Reconciler) evaluateAllObligations(ctx context.Context, scope nectere.ReviewScope, caps nectere.ReviewPortCapabilities, now time.Time, report ReconcileReport) (ReconcileReport, error) {
	obs, err := r.cfg.Store.ListObligations(ctx, scope.SwarmID)
	if err != nil {
		return report, err
	}
	maxGenByStage := maxGenerationByTaskStage(obs)
	outObs := make([]ReviewObligation, 0, len(obs))
	for i := range obs {
		if scope.TaskName != "" && obs[i].Subject.TaskName != scope.TaskName {
			continue
		}
		unlock := r.lockSlot(obs[i].SlotKey)
		obCopy := cloneObligation(obs[i])
		var (
			dec DecisionRecord
			err error
		)
		if newerGen := supersededByNewerGeneration(&obCopy, maxGenByStage); newerGen > 0 {
			dec, err = r.evaluateSupersededByNewerGenLocked(ctx, &obCopy, newerGen, now)
		} else {
			dec, err = r.evaluateSlotLocked(ctx, &obCopy, caps, now, &report)
		}
		unlock()
		if err != nil {
			return report, err
		}
		report.Decisions = append(report.Decisions, dec)
		outObs = append(outObs, obCopy)
	}
	report.Obligations = outObs
	report.AttentionRows = buildAttentionRows(outObs)
	if err := aggregateReportEvidence(&report, outObs); err != nil {
		return report, err
	}
	return report, nil
}

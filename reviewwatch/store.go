package reviewwatch

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
)

// CrashPoint enumerates deterministic persistence fault-injection boundaries.
type CrashPoint string

const (
	CrashNone                  CrashPoint = ""
	CrashAfterEventIngest      CrashPoint = "after_event_ingest"
	CrashBeforeCursorSave      CrashPoint = "before_cursor_save"
	CrashAfterIntentSave       CrashPoint = "after_intent_save"
	CrashBeforeIntentResolve   CrashPoint = "before_intent_resolve"
	CrashAfterObligationUpsert CrashPoint = "after_obligation_upsert"
)

// CrashHook interrupts a persistence step with ErrKindTransient/SimulatedCrash.
type CrashHook func(ctx context.Context, point CrashPoint, key string) error

// Store abstracts durable state persistence for reviewwatch (implemented by SQLiteStore and MemoryStore).
type Store interface {
	LoadCursor(ctx context.Context, scopeKey string) (nectere.ReviewCursor, bool, error)
	SaveCursor(ctx context.Context, scopeKey string, cursor nectere.ReviewCursor, updatedAt time.Time) error
	MarkEventProcessed(ctx context.Context, sourceID string, cursor nectere.ReviewCursor, eventDigest string, processedAt time.Time) (alreadyProcessed bool, err error)
	GetObligation(ctx context.Context, slotKey string) (ReviewObligation, bool, error)
	UpsertObligation(ctx context.Context, ob ReviewObligation) error
	ListObligations(ctx context.Context, swarmID string) ([]ReviewObligation, error)
	SaveRepairIntent(ctx context.Context, intent RepairIntent) error
	SaveRepairIntentAndObligation(ctx context.Context, intent RepairIntent, ob ReviewObligation) error
	GetRepairIntent(ctx context.Context, effectKey string) (RepairIntent, bool, error)
	FindPendingRepairIntent(ctx context.Context, swarmID, taskName, slotID string, epoch uint64) (RepairIntent, bool, error)
	ListRepairIntents(ctx context.Context, swarmID string) ([]RepairIntent, error)
	AppendDecisionLog(ctx context.Context, rec DecisionRecord) error
	ListDecisionLogs(ctx context.Context, swarmID string) ([]DecisionRecord, error)
	Close() error
}

// MemoryStore is an in-memory Store with optional CrashHook fault injection
// supporting restart survival tests (by sharing backing state or snapshots across Reconciler instances).
type MemoryStore struct {
	mu          sync.Mutex
	cursors     map[string]nectere.ReviewCursor
	processed   map[string]string
	obligations map[string]ReviewObligation
	intents     map[string]RepairIntent
	decisions   []DecisionRecord
	crashHook   CrashHook
}

func NewMemoryStore(hook CrashHook) *MemoryStore {
	return &MemoryStore{
		cursors:     make(map[string]nectere.ReviewCursor),
		processed:   make(map[string]string),
		obligations: make(map[string]ReviewObligation),
		intents:     make(map[string]RepairIntent),
		crashHook:   hook,
	}
}

// SetCrashHook replaces the crash hook dynamically (nil disables fault injection).
func (s *MemoryStore) SetCrashHook(hook CrashHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.crashHook = hook
}

func (s *MemoryStore) checkCrash(ctx context.Context, pt CrashPoint, key string) error {
	s.mu.Lock()
	h := s.crashHook
	s.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(ctx, pt, key)
}

func (s *MemoryStore) LoadCursor(ctx context.Context, scopeKey string) (nectere.ReviewCursor, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.cursors[scopeKey]
	return cur, ok, nil
}

func (s *MemoryStore) SaveCursor(ctx context.Context, scopeKey string, cursor nectere.ReviewCursor, _ time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkCrash(ctx, CrashBeforeCursorSave, scopeKey); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cursors[scopeKey] = cursor
	return nil
}

func (s *MemoryStore) MarkEventProcessed(ctx context.Context, sourceID string, cursor nectere.ReviewCursor, eventDigest string, _ time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := fmt.Sprintf("%s|%s", sourceID, string(cursor))
	s.mu.Lock()
	if prevDig, ok := s.processed[key]; ok {
		s.mu.Unlock()
		if prevDig != "" && eventDigest != "" && prevDig != eventDigest {
			return false, contract.NewError(contract.ErrKindConflict, contract.ReasonEventConflict,
				fmt.Sprintf("duplicate source cursor %q carries conflicting digest %q != %q", key, eventDigest, prevDig))
		}
		return true, nil
	}
	s.processed[key] = eventDigest
	s.mu.Unlock()
	if err := s.checkCrash(ctx, CrashAfterEventIngest, key); err != nil {
		return false, err
	}
	return false, nil
}

func (s *MemoryStore) GetObligation(ctx context.Context, slotKey string) (ReviewObligation, bool, error) {
	if err := ctx.Err(); err != nil {
		return ReviewObligation{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ob, ok := s.obligations[slotKey]
	if !ok {
		return ReviewObligation{}, false, nil
	}
	return cloneObligation(ob), true, nil
}

func (s *MemoryStore) UpsertObligation(ctx context.Context, ob ReviewObligation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.obligations[ob.SlotKey] = cloneObligation(ob)
	s.mu.Unlock()
	return s.checkCrash(ctx, CrashAfterObligationUpsert, ob.SlotKey)
}

func (s *MemoryStore) ListObligations(ctx context.Context, swarmID string) ([]ReviewObligation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ReviewObligation, 0, len(s.obligations))
	for _, ob := range s.obligations {
		if swarmID != "" && ob.Subject.SwarmID != swarmID {
			continue
		}
		out = append(out, cloneObligation(ob))
	}
	slices.SortFunc(out, func(a, b ReviewObligation) int {
		if a.SlotKey < b.SlotKey {
			return -1
		}
		if a.SlotKey > b.SlotKey {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *MemoryStore) SaveRepairIntent(ctx context.Context, intent RepairIntent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if intent.Status == IntentResolved || intent.Status == IntentSuperseded {
		if err := s.checkCrash(ctx, CrashBeforeIntentResolve, intent.EffectKey); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if prev, ok := s.intents[intent.EffectKey]; ok {
		if prev.CanonicalDigest != intent.CanonicalDigest {
			s.mu.Unlock()
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("repair intent %q canonical digest mismatch", intent.EffectKey))
		}
	}
	s.intents[intent.EffectKey] = cloneIntent(intent)
	s.mu.Unlock()
	if intent.Status == IntentPrepared {
		return s.checkCrash(ctx, CrashAfterIntentSave, intent.EffectKey)
	}
	return nil
}

func (s *MemoryStore) SaveRepairIntentAndObligation(ctx context.Context, intent RepairIntent, ob ReviewObligation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if intent.Status == IntentResolved || intent.Status == IntentSuperseded {
		if err := s.checkCrash(ctx, CrashBeforeIntentResolve, intent.EffectKey); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if prev, ok := s.intents[intent.EffectKey]; ok {
		if prev.CanonicalDigest != intent.CanonicalDigest {
			s.mu.Unlock()
			return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
				fmt.Sprintf("repair intent %q canonical digest mismatch", intent.EffectKey))
		}
	}
	s.intents[intent.EffectKey] = cloneIntent(intent)
	s.obligations[ob.SlotKey] = cloneObligation(ob)
	s.mu.Unlock()
	if intent.Status == IntentPrepared {
		return s.checkCrash(ctx, CrashAfterIntentSave, intent.EffectKey)
	}
	return nil
}

func (s *MemoryStore) GetRepairIntent(ctx context.Context, effectKey string) (RepairIntent, bool, error) {
	if err := ctx.Err(); err != nil {
		return RepairIntent{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.intents[effectKey]
	if !ok {
		return RepairIntent{}, false, nil
	}
	return cloneIntent(in), true, nil
}

func (s *MemoryStore) FindPendingRepairIntent(ctx context.Context, swarmID, taskName, slotID string, epoch uint64) (RepairIntent, bool, error) {
	if err := ctx.Err(); err != nil {
		return RepairIntent{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var matches []RepairIntent
	for _, in := range s.intents {
		if in.Status != IntentPrepared && in.Status != IntentSentUnknown {
			continue
		}
		if in.SwarmID != swarmID || in.Request.Subject.TaskName != taskName || in.Request.Slot.SlotID != slotID || in.Request.ExpectedEpoch != epoch {
			continue
		}
		matches = append(matches, cloneIntent(in))
	}
	if len(matches) == 0 {
		return RepairIntent{}, false, nil
	}
	slices.SortFunc(matches, func(a, b RepairIntent) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		if a.EffectKey < b.EffectKey {
			return -1
		}
		if a.EffectKey > b.EffectKey {
			return 1
		}
		return 0
	})
	return matches[0], true, nil
}

func (s *MemoryStore) ListRepairIntents(ctx context.Context, swarmID string) ([]RepairIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RepairIntent, 0, len(s.intents))
	for _, in := range s.intents {
		if swarmID != "" && in.SwarmID != swarmID {
			continue
		}
		out = append(out, cloneIntent(in))
	}
	slices.SortFunc(out, func(a, b RepairIntent) int {
		if a.EffectKey < b.EffectKey {
			return -1
		}
		if a.EffectKey > b.EffectKey {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *MemoryStore) AppendDecisionLog(ctx context.Context, rec DecisionRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decisions = append(s.decisions, rec)
	return nil
}

func (s *MemoryStore) ListDecisionLogs(ctx context.Context, swarmID string) ([]DecisionRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DecisionRecord, 0, len(s.decisions))
	for _, d := range s.decisions {
		if swarmID != "" && len(d.SlotKey) > 0 {
			// SlotKey starts with swarmID|
			if len(d.SlotKey) <= len(swarmID) || d.SlotKey[:len(swarmID)] != swarmID || d.SlotKey[len(swarmID)] != '|' {
				continue
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *MemoryStore) Close() error { return nil }

func cloneAssignmentPtr(a *nectere.ReviewAssignment) *nectere.ReviewAssignment {
	if a == nil {
		return nil
	}
	cp := *a
	if a.LastHeartbeatAt != nil {
		t := *a.LastHeartbeatAt
		cp.LastHeartbeatAt = &t
	}
	if a.Job != nil {
		j := cloneJobPtr(a.Job)
		cp.Job = j
	}
	return &cp
}

func cloneJobPtr(j *nectere.BuildBrokerJobRef) *nectere.BuildBrokerJobRef {
	if j == nil {
		return nil
	}
	cp := *j
	if j.StartedAt != nil {
		t := *j.StartedAt
		cp.StartedAt = &t
	}
	if j.CompletedAt != nil {
		t := *j.CompletedAt
		cp.CompletedAt = &t
	}
	return &cp
}

func cloneVerdictSlice(in []nectere.ReviewVerdict) []nectere.ReviewVerdict {
	if len(in) == 0 {
		return nil
	}
	out := make([]nectere.ReviewVerdict, len(in))
	for i, v := range in {
		cp := v
		if v.SignedReview != nil {
			sr := *v.SignedReview
			sr.Signature = slices.Clone(v.SignedReview.Signature)
			cp.SignedReview = &sr
		}
		cp.SignerPublicKey.Signing = slices.Clone(v.SignerPublicKey.Signing)
		cp.SignerPublicKey.Encryption = slices.Clone(v.SignerPublicKey.Encryption)
		out[i] = cp
	}
	return out
}

func cloneObligation(ob ReviewObligation) ReviewObligation {
	cp := ob
	cp.Subject.DependencyRefs = slices.Clone(ob.Subject.DependencyRefs)
	cp.CurrentAssignment = cloneAssignmentPtr(ob.CurrentAssignment)
	cp.ActiveJob = cloneJobPtr(ob.ActiveJob)
	cp.CandidateReplacements = slices.Clone(ob.CandidateReplacements)
	cp.ActualExecutionIDs = slices.Clone(ob.ActualExecutionIDs)
	cp.Verdicts = cloneVerdictSlice(ob.Verdicts)
	cp.HistoricalVerdicts = cloneVerdictSlice(ob.HistoricalVerdicts)
	cp.RepeatAttestations = cloneVerdictSlice(ob.RepeatAttestations)
	cp.Revocations = cloneVerdictSlice(ob.Revocations)
	cp.FencedStaleVerdicts = cloneVerdictSlice(ob.FencedStaleVerdicts)
	cp.SignatureChecks = slices.Clone(ob.SignatureChecks)
	cp.Incidents = slices.Clone(ob.Incidents)
	cp.SentProbeIDs = slices.Clone(ob.SentProbeIDs)
	if ob.LastProbeAt != nil {
		t := *ob.LastProbeAt
		cp.LastProbeAt = &t
	}
	if ob.NextProbeAt != nil {
		t := *ob.NextProbeAt
		cp.NextProbeAt = &t
	}
	if ob.LastProgressAt != nil {
		t := *ob.LastProgressAt
		cp.LastProgressAt = &t
	}
	if ob.LastDecision != nil {
		d := *ob.LastDecision
		cp.LastDecision = &d
	}
	return cp
}

func cloneIntent(in RepairIntent) RepairIntent {
	cp := in
	cp.Request.Subject.DependencyRefs = slices.Clone(in.Request.Subject.DependencyRefs)
	if in.Result != nil {
		res := *in.Result
		cp.Result = &res
	}
	return cp
}

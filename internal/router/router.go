package router

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

// CutoverResult reports the updated retired subscription version and newly
// activated subscription version anchored at the exact cutover journal barrier.
type CutoverResult struct {
	CutoverSeq uint64                    `json:"cutover_seq"`
	Retired    contract.SubscriptionSpec `json:"retired"`
	Activated  contract.SubscriptionSpec `json:"activated"`
}

// FanOutResult summarizes one or more fan-out passes across subscriptions.
type FanOutResult struct {
	SubscriptionsScanned int `json:"subscriptions_scanned"`
	EventsScanned        int `json:"events_scanned"`
	MatchedDeliveries    int `json:"matched_deliveries"`
	AdvancedCursors      int `json:"advanced_cursors"`
}

// DeadLetterRequest requests permanent failure transition and dead-letter storage
// for a delivery record.
type DeadLetterRequest struct {
	DeliveryKey contract.Key
	Namespace   string
	Generation  uint64
	Reason      contract.ReasonCode
	ErrorKind   contract.ErrorKind
	Diagnostic  string
	Operator    string
	RedriveLink contract.Key
}

// ReplyOwner identifies the pinned workflow instance owning an in-flight or
// completed effect key across subscription cutovers or disabled versions.
type ReplyOwner struct {
	Effect   contract.EffectRecord
	Instance contract.WorkflowState
}

// BackfillRequest configures an authorized bounded journal replay into
// subscription deliveries, defaulting to future barrier safety unless explicit.
type BackfillRequest struct {
	Principal      string
	Namespace      string
	SubscriptionID string
	Version        uint64
	FromSeq        uint64
	ToSeq          uint64
	DryRun         bool
	Limit          int
}

// BackfillResult reports the matched delivery count (without mutations on DryRun)
// and persisted DeliveryKeys on execution.
type BackfillResult struct {
	DryRun       bool           `json:"dry_run"`
	FromSeq      uint64         `json:"from_seq"`
	ToSeq        uint64         `json:"to_seq"`
	MatchedCount int            `json:"matched_count"`
	DeliveryKeys []contract.Key `json:"delivery_keys,omitempty"`
}

// ValidateSubscriptionSpec enforces deterministic, side-effect-free exact
// matching rules (no regex, templates, code evaluation, or path expressions).
func ValidateSubscriptionSpec(spec contract.SubscriptionSpec) error {
	if err := contract.ValidateID(spec.Namespace); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid subscription namespace", err)
	}
	if err := contract.ValidateID(spec.SubscriptionID); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid subscription_id", err)
	}
	if err := contract.ValidateID(spec.DefinitionID); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid definition_id", err)
	}
	if spec.Version == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "subscription version must be >= 1")
	}
	if err := contract.ValidateID(spec.Source); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("subscription %s@%d invalid source %q (exact identifier only)", spec.SubscriptionID, spec.Version, spec.Source), err)
	}
	if err := contract.ValidateTopic(spec.Topic); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "invalid subscription topic", err)
	}
	if strings.ContainsAny(spec.Topic, "*?[\\") {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
			fmt.Sprintf("subscription %s@%d topic %q must be an exact non-wildcard topic", spec.SubscriptionID, spec.Version, spec.Topic))
	}
	if spec.RetiredAtSeq != 0 && spec.RetiredAtSeq < spec.ActiveFromSeq {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonVersionConflict,
			fmt.Sprintf("subscription %s@%d retired_at_seq %d precedes active_from_seq %d", spec.SubscriptionID, spec.Version, spec.RetiredAtSeq, spec.ActiveFromSeq))
	}
	for k, v := range spec.Match {
		if err := contract.ValidateID(k); err != nil || isDisallowedMatchKey(k) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
				fmt.Sprintf("subscription %s@%d invalid match key %q (exact flat identifier keys only)", spec.SubscriptionID, spec.Version, k))
		}
		if _, ok := normalizeScalar(v); !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry,
				fmt.Sprintf("subscription %s@%d match[%q] must be a safe scalar string, int64, or bool", spec.SubscriptionID, spec.Version, k))
		}
	}
	return nil
}

func isDisallowedMatchKey(k string) bool {
	return strings.ContainsAny(k, ".[]*?\\")
}

// MatchesEvent evaluates whether a journal event satisfies a subscription's
// enabled state, [ActiveFromSeq, RetiredAtSeq) barrier, exact namespace/source/
// topic identity, and conjunctive scalar Match equality.
func MatchesEvent(sub contract.SubscriptionSpec, rec contract.JournalRecord) bool {
	if sub.Disabled {
		return false
	}
	if sub.ActiveFromSeq > 0 && rec.Seq < sub.ActiveFromSeq {
		return false
	}
	if sub.RetiredAtSeq > 0 && rec.Seq >= sub.RetiredAtSeq {
		return false
	}
	return matchesExactFields(sub, rec.Event)
}

func matchesExactFields(sub contract.SubscriptionSpec, ev contract.Event) bool {
	if ev.Namespace != sub.Namespace || ev.Source != sub.Source || ev.Type != sub.Topic {
		return false
	}
	for k, wantRaw := range sub.Match {
		if isDisallowedMatchKey(k) {
			return false
		}
		want, ok := normalizeScalar(wantRaw)
		if !ok {
			return false
		}
		gotRaw, exists := ev.Data[k]
		if !exists {
			return false
		}
		got, ok := normalizeScalar(gotRaw)
		if !ok || got != want {
			return false
		}
	}
	return true
}

func normalizeScalar(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		if !utf8.ValidString(x) {
			return nil, false
		}
		return x, true
	case bool:
		return x, true
	case int:
		iv := int64(x)
		if iv < contract.MinSafeInt || iv > contract.MaxSafeInt {
			return nil, false
		}
		return iv, true
	case int64:
		if x < contract.MinSafeInt || x > contract.MaxSafeInt {
			return nil, false
		}
		return x, true
	default:
		return nil, false
	}
}

// ActivateSubscription validates and durably activates a subscription version.
// When spec.ActiveFromSeq == 0, it defaults to LatestSeq + 1 (future barrier) so
// historical events are ignored unless explicitly backfilled (docs/runtime.md).
func (r *Router) ActivateSubscription(ctx context.Context, spec contract.SubscriptionSpec) (contract.SubscriptionSpec, error) {
	if err := ValidateSubscriptionSpec(spec); err != nil {
		return contract.SubscriptionSpec{}, err
	}
	if spec.ActiveFromSeq == 0 {
		latest, err := r.store.LatestSeq(ctx)
		if err != nil {
			return contract.SubscriptionSpec{}, err
		}
		spec.ActiveFromSeq = latest + 1
	}
	if spec.RetiredAtSeq != 0 && spec.RetiredAtSeq < spec.ActiveFromSeq {
		return contract.SubscriptionSpec{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonVersionConflict,
			fmt.Sprintf("subscription %s@%d retired_at_seq %d precedes active_from_seq %d", spec.SubscriptionID, spec.Version, spec.RetiredAtSeq, spec.ActiveFromSeq))
	}
	initialCursor := spec.ActiveFromSeq - 1
	if err := r.store.UpsertSubscription(ctx, spec, initialCursor, r.now()); err != nil {
		return contract.SubscriptionSpec{}, err
	}
	return spec, nil
}

// CutoverSubscription retires retireVersion at cutoverSeq (default LatestSeq+1)
// and activates nextSpec at ActiveFromSeq = cutoverSeq with zero gap/overlap (C03).
// It validates cursor progress (cutoverSeq > prevCursor) and pre-validates
// nextSpec against all existing versions BEFORE retiring prev so a rejected
// cutover never leaves prev retired without a successor.
func (r *Router) CutoverSubscription(ctx context.Context, namespace, subscriptionID string, retireVersion uint64, nextSpec contract.SubscriptionSpec, cutoverSeq uint64) (CutoverResult, error) {
	if nextSpec.Namespace == "" {
		nextSpec.Namespace = namespace
	}
	if nextSpec.SubscriptionID == "" {
		nextSpec.SubscriptionID = subscriptionID
	}
	if nextSpec.Namespace != namespace || nextSpec.SubscriptionID != subscriptionID {
		return CutoverResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "cutover nextSpec namespace/subscription_id mismatch")
	}
	if nextSpec.Version == retireVersion {
		return CutoverResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict, "cutover next version must differ from retired version")
	}
	if err := ValidateSubscriptionSpec(nextSpec); err != nil {
		return CutoverResult{}, err
	}
	if cutoverSeq == 0 {
		latest, err := r.store.LatestSeq(ctx)
		if err != nil {
			return CutoverResult{}, err
		}
		cutoverSeq = latest + 1
	}

	subs, err := r.store.ListSubscriptions(ctx, namespace)
	if err != nil {
		return CutoverResult{}, err
	}
	var prev contract.SubscriptionSpec
	foundPrev := false
	for _, s := range subs {
		if s.Namespace == namespace && s.SubscriptionID == subscriptionID && s.Version == retireVersion {
			prev = s
			foundPrev = true
			break
		}
	}
	if !foundPrev {
		return CutoverResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("subscription %s/%s@%d not found", namespace, subscriptionID, retireVersion))
	}
	if prev.RetiredAtSeq != 0 && prev.RetiredAtSeq != cutoverSeq {
		return CutoverResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("subscription %s@%d already retired at seq %d", subscriptionID, retireVersion, prev.RetiredAtSeq))
	}
	if cutoverSeq < prev.ActiveFromSeq {
		return CutoverResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("cutover seq %d precedes %s@%d active_from_seq %d", cutoverSeq, subscriptionID, retireVersion, prev.ActiveFromSeq))
	}

	prevCursor, err := r.store.GetCursor(ctx, namespace, subscriptionID, retireVersion)
	if err != nil {
		return CutoverResult{}, err
	}
	if cutoverSeq <= prevCursor {
		return CutoverResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("cutover seq %d <= %s@%d cursor %d would overlap already fanned-out events", cutoverSeq, subscriptionID, retireVersion, prevCursor))
	}

	nextSpec.ActiveFromSeq = cutoverSeq
	nextSpec.RetiredAtSeq = 0

	// Pre-validate nextSpec against every existing version of (namespace, subscriptionID)
	// BEFORE retiring prev so no partial state can be left behind on error.
	for _, other := range subs {
		if other.SubscriptionID != subscriptionID || other.Version == retireVersion {
			continue
		}
		if other.Version == nextSpec.Version {
			if err := verifyImmutableSubMatch(other, nextSpec, true); err != nil {
				return CutoverResult{}, err
			}
			continue
		}
		if seqRangesOverlap(nextSpec.ActiveFromSeq, nextSpec.RetiredAtSeq, other.ActiveFromSeq, other.RetiredAtSeq) {
			return CutoverResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
				fmt.Sprintf("cutover %s@%d range [%d,0) overlaps existing v%d [%d,%d)",
					subscriptionID, nextSpec.Version, nextSpec.ActiveFromSeq, other.Version, other.ActiveFromSeq, other.RetiredAtSeq))
		}
	}

	now := r.now()
	prev.RetiredAtSeq = cutoverSeq
	prevInitCursor := uint64(0)
	if prev.ActiveFromSeq > 0 {
		prevInitCursor = prev.ActiveFromSeq - 1
	}
	if err := r.store.UpsertSubscription(ctx, prev, prevInitCursor, now); err != nil {
		return CutoverResult{}, err
	}

	nextInitCursor := uint64(0)
	if cutoverSeq > 0 {
		nextInitCursor = cutoverSeq - 1
	}
	if err := r.store.UpsertSubscription(ctx, nextSpec, nextInitCursor, now); err != nil {
		return CutoverResult{}, err
	}
	return CutoverResult{
		CutoverSeq: cutoverSeq,
		Retired:    prev,
		Activated:  nextSpec,
	}, nil
}

// SetSubscriptionDisabled enables or disables a subscription version. Disabled
// versions admit no new deliveries/starts while preserving existing pinned work.
func (r *Router) SetSubscriptionDisabled(ctx context.Context, namespace, subscriptionID string, version uint64, disabled bool) error {
	sub, err := r.findSubscription(ctx, namespace, subscriptionID, version)
	if err != nil {
		return err
	}
	sub.Disabled = disabled
	initialCursor := uint64(0)
	if sub.ActiveFromSeq > 0 {
		initialCursor = sub.ActiveFromSeq - 1
	}
	return r.store.UpsertSubscription(ctx, sub, initialCursor, r.now())
}

// ActivateCompiledRegistry registers or cuts over subscriptions emitted by
// registry.CompileOffline / CompileLive against the durable journal barrier.
// Re-activating an already-registered version validates immutable fields
// (failing with ReasonAliasChanged on drift) and preserves its existing
// ActiveFromSeq, RetiredAtSeq, and Disabled state as an idempotent no-op.
func (r *Router) ActivateCompiledRegistry(ctx context.Context, subs []contract.SubscriptionSpec, cutoverSeq uint64) error {
	if cutoverSeq == 0 {
		latest, err := r.store.LatestSeq(ctx)
		if err != nil {
			return err
		}
		cutoverSeq = latest + 1
	}
	for _, spec := range subs {
		if err := ValidateSubscriptionSpec(spec); err != nil {
			return err
		}
		existing, err := r.store.ListSubscriptions(ctx, spec.Namespace)
		if err != nil {
			return err
		}
		var activePrior *contract.SubscriptionSpec
		var matched *contract.SubscriptionSpec
		for i := range existing {
			cur := existing[i]
			if cur.SubscriptionID != spec.SubscriptionID {
				continue
			}
			if cur.Version == spec.Version {
				cp := cur
				matched = &cp
				break
			}
			if cur.RetiredAtSeq == 0 && (activePrior == nil || cur.Version > activePrior.Version) {
				cp := cur
				activePrior = &cp
			}
		}
		if matched != nil {
			// Idempotent restart / re-activation: verify immutable fields match,
			// never overwrite ActiveFromSeq, RetiredAtSeq, or Disabled.
			checkActiveFrom := spec.ActiveFromSeq != 0
			if err := verifyImmutableSubMatch(*matched, spec, checkActiveFrom); err != nil {
				return err
			}
			continue
		}
		if activePrior != nil && spec.Version > activePrior.Version {
			if _, err := r.CutoverSubscription(ctx, spec.Namespace, spec.SubscriptionID, activePrior.Version, spec, cutoverSeq); err != nil {
				return err
			}
			continue
		}
		if spec.ActiveFromSeq == 0 {
			spec.ActiveFromSeq = cutoverSeq
		}
		if _, err := r.ActivateSubscription(ctx, spec); err != nil {
			return err
		}
	}
	return nil
}

func seqRangesOverlap(aStart, aEnd, bStart, bEnd uint64) bool {
	aBeforeB := aEnd != 0 && aEnd <= bStart
	bBeforeA := bEnd != 0 && bEnd <= aStart
	return !aBeforeB && !bBeforeA
}

func verifyImmutableSubMatch(existing, candidate contract.SubscriptionSpec, checkActiveFrom bool) error {
	if existing.DefinitionID != candidate.DefinitionID || existing.Source != candidate.Source || existing.Topic != candidate.Topic {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("immutable subscription %s@%d fields changed", candidate.SubscriptionID, candidate.Version))
	}
	if checkActiveFrom && existing.ActiveFromSeq != candidate.ActiveFromSeq {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("immutable subscription %s@%d active_from_seq changed (%d -> %d)",
				candidate.SubscriptionID, candidate.Version, existing.ActiveFromSeq, candidate.ActiveFromSeq))
	}
	exMatch := "{}"
	if len(existing.Match) > 0 {
		b, err := contract.CanonicalizeValue(existing.Match)
		if err != nil {
			return err
		}
		exMatch = string(b)
	}
	candMatch := "{}"
	if len(candidate.Match) > 0 {
		b, err := contract.CanonicalizeValue(candidate.Match)
		if err != nil {
			return err
		}
		candMatch = string(b)
	}
	if exMatch != candMatch {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonAliasChanged,
			fmt.Sprintf("immutable subscription %s@%d match criteria changed", candidate.SubscriptionID, candidate.Version))
	}
	return nil
}

func (r *Router) findSubscription(ctx context.Context, namespace, subscriptionID string, version uint64) (contract.SubscriptionSpec, error) {
	subs, err := r.store.ListSubscriptions(ctx, namespace)
	if err != nil {
		return contract.SubscriptionSpec{}, err
	}
	for _, s := range subs {
		if s.Namespace == namespace && s.SubscriptionID == subscriptionID && s.Version == version {
			return s, nil
		}
	}
	return contract.SubscriptionSpec{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
		fmt.Sprintf("subscription %s/%s@%d not found", namespace, subscriptionID, version))
}

// FanOutBatch performs one bounded journal scan batch per subscription, emitting
// exact-match pending deliveries and advancing every scanned cursor atomically
// via CommitFanOut even when no events in the batch matched (C02, C03).
func (r *Router) FanOutBatch(ctx context.Context, namespace string) (FanOutResult, error) {
	subs, err := r.store.ListSubscriptions(ctx, namespace)
	if err != nil {
		return FanOutResult{}, err
	}
	var out FanOutResult
	now := r.now()

	for _, sub := range subs {
		if sub.Disabled {
			continue
		}
		cursor, err := r.store.GetCursor(ctx, sub.Namespace, sub.SubscriptionID, sub.Version)
		if err != nil {
			return out, err
		}
		if sub.RetiredAtSeq > 0 && cursor+1 >= sub.RetiredAtSeq {
			continue
		}
		recs, err := r.store.ReadJournal(ctx, cursor, r.batchSize)
		if err != nil {
			return out, err
		}
		if len(recs) == 0 {
			continue
		}

		out.SubscriptionsScanned++
		newNextSeq := cursor
		var deliveries []contract.DeliveryRecord

		for _, rec := range recs {
			if sub.RetiredAtSeq > 0 && rec.Seq >= sub.RetiredAtSeq {
				break
			}
			newNextSeq = rec.Seq
			out.EventsScanned++
			if !MatchesEvent(sub, rec) {
				continue
			}
			delKey, err := contract.DeliveryKey(rec.EventKey, sub.SubscriptionID, sub.Version)
			if err != nil {
				return out, err
			}
			deliveries = append(deliveries, contract.DeliveryRecord{
				DeliveryKey:    delKey,
				Namespace:      rec.Event.Namespace,
				EventKey:       rec.EventKey,
				EventSeq:       rec.Seq,
				SubscriptionID: sub.SubscriptionID,
				Version:        sub.Version,
				Status:         contract.DeliveryPending,
				Attempts:       0,
				DueAt:          now,
			})
		}

		if newNextSeq == cursor {
			continue
		}
		if err := r.store.CommitFanOut(ctx, sub.Namespace, sub.SubscriptionID, sub.Version, cursor, newNextSeq, deliveries, now); err != nil {
			return out, err
		}
		out.AdvancedCursors++
		out.MatchedDeliveries += len(deliveries)
	}
	return out, nil
}

// FanOutAll loops FanOutBatch deterministically until all eligible active and
// pre-retirement subscription cursors catch up to the journal head.
func (r *Router) FanOutAll(ctx context.Context, namespace string) (FanOutResult, error) {
	var total FanOutResult
	for {
		step, err := r.FanOutBatch(ctx, namespace)
		total.SubscriptionsScanned += step.SubscriptionsScanned
		total.EventsScanned += step.EventsScanned
		total.MatchedDeliveries += step.MatchedDeliveries
		total.AdvancedCursors += step.AdvancedCursors
		if err != nil {
			return total, err
		}
		if step.AdvancedCursors == 0 {
			return total, nil
		}
	}
}

// ListPendingDeliveries returns pending deliveries due on or before now.
func (r *Router) ListPendingDeliveries(ctx context.Context, limit int) ([]contract.DeliveryRecord, error) {
	return r.store.ListPendingDeliveries(ctx, r.now(), limit)
}

// ConsumeDelivery marks an existing pending delivery as consumed.
func (r *Router) ConsumeDelivery(ctx context.Context, deliveryKey contract.Key) error {
	return r.store.MarkDeliveryConsumed(ctx, deliveryKey, r.now())
}

// DeadLetterDelivery atomically marks deliveryKey dead_letter and persists a
// canonical DeadLetterRecord without raw secret payloads.
func (r *Router) DeadLetterDelivery(ctx context.Context, req DeadLetterRequest) (contract.DeadLetterRecord, error) {
	if err := contract.ValidateKey(req.DeliveryKey); err != nil {
		return contract.DeadLetterRecord{}, err
	}
	if err := contract.ValidateID(req.Namespace); err != nil {
		return contract.DeadLetterRecord{}, err
	}
	dlKey, err := contract.HashCanonical("dead_letter", "delivery", string(req.DeliveryKey), req.Generation)
	if err != nil {
		return contract.DeadLetterRecord{}, err
	}
	errKind := req.ErrorKind
	if errKind == "" {
		errKind = contract.ErrKindPermanent
	}
	reason := req.Reason
	if reason == "" {
		reason = contract.ReasonFailed
	}
	now := r.now()
	dl := contract.DeadLetterRecord{
		DeadLetterKey: dlKey,
		Namespace:     req.Namespace,
		Kind:          "delivery",
		OriginKey:     req.DeliveryKey,
		Generation:    req.Generation,
		Reason:        reason,
		ErrorKind:     errKind,
		Diagnostic:    req.Diagnostic,
		Operator:      req.Operator,
		RedriveLink:   req.RedriveLink,
		CreatedAt:     now,
	}
	if err := r.store.DeadLetterDelivery(ctx, req.DeliveryKey, dl, now); err != nil {
		return contract.DeadLetterRecord{}, err
	}
	return dl, nil
}

// ListDeadLetters returns dead-letter records for namespace (or all namespaces).
func (r *Router) ListDeadLetters(ctx context.Context, namespace string, limit int) ([]contract.DeadLetterRecord, error) {
	return r.store.ListDeadLetters(ctx, namespace, limit)
}

// ResolveReplyOwner routes an effect completion receipt by EffectKey directly
// to its pinned owning workflow instance, remaining unaffected by subscription
// cutovers or disabled workflow versions (docs/runtime.md §3, C03).
func (r *Router) ResolveReplyOwner(ctx context.Context, effectKey contract.Key) (ReplyOwner, error) {
	if err := contract.ValidateKey(effectKey); err != nil {
		return ReplyOwner{}, err
	}
	eff, ok, err := r.store.GetEffect(ctx, effectKey)
	if err != nil {
		return ReplyOwner{}, err
	}
	if !ok {
		return ReplyOwner{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("effect %q not found", effectKey))
	}
	inst, ok, err := r.store.GetInstance(ctx, eff.RunKey)
	if err != nil {
		return ReplyOwner{}, err
	}
	if !ok {
		return ReplyOwner{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
			fmt.Sprintf("owning instance %q for effect %q not found", eff.RunKey, effectKey))
	}
	return ReplyOwner{Effect: eff, Instance: inst}, nil
}

// Backfill executes an operator-authorized bounded replay over [FromSeq, ToSeq].
// DryRun computes exact counts with zero mutations; execution checks queue
// capacity, persists deliveries idempotently without disturbing the live cursor,
// and appends a durable audit record (docs/runtime.md §4, C03).
func (r *Router) Backfill(ctx context.Context, req BackfillRequest) (BackfillResult, error) {
	if r.auth == nil {
		return BackfillResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "router authorizer is nil")
	}
	if err := r.auth.Authorize(ctx, contract.AuthzRequest{
		Principal:  req.Principal,
		Capability: contract.CapRedrive,
		Namespace:  req.Namespace,
		Audience:   r.audience,
	}); err != nil {
		return BackfillResult{}, err
	}
	if req.FromSeq == 0 || req.ToSeq < req.FromSeq {
		return BackfillResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid backfill range [%d, %d]", req.FromSeq, req.ToSeq))
	}
	span := req.ToSeq - req.FromSeq + 1
	if span > r.maxBackfillSpan {
		return BackfillResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonOverloaded,
			fmt.Sprintf("backfill span %d exceeds max_backfill_span %d", span, r.maxBackfillSpan))
	}

	sub, err := r.findSubscription(ctx, req.Namespace, req.SubscriptionID, req.Version)
	if err != nil {
		return BackfillResult{}, err
	}
	if sub.Disabled {
		return BackfillResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("cannot backfill disabled subscription %s/%s@%d", sub.Namespace, sub.SubscriptionID, sub.Version))
	}
	if sub.RetiredAtSeq > 0 && req.ToSeq >= sub.RetiredAtSeq {
		return BackfillResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
			fmt.Sprintf("backfill to_seq %d reaches retired_at_seq %d for %s@%d", req.ToSeq, sub.RetiredAtSeq, sub.SubscriptionID, sub.Version))
	}

	now := r.now()
	afterSeq := req.FromSeq - 1
	var deliveries []contract.DeliveryRecord
	var keys []contract.Key

	for afterSeq < req.ToSeq {
		recs, err := r.store.ReadJournal(ctx, afterSeq, r.batchSize)
		if err != nil {
			return BackfillResult{}, err
		}
		if len(recs) == 0 {
			break
		}
		progressed := false
		for _, rec := range recs {
			if rec.Seq > req.ToSeq {
				afterSeq = req.ToSeq
				break
			}
			afterSeq = rec.Seq
			progressed = true
			if !matchesExactFields(sub, rec.Event) {
				continue
			}
			if req.Limit > 0 && len(deliveries) >= req.Limit {
				return BackfillResult{}, contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded,
					fmt.Sprintf("backfill matches exceed explicit limit %d", req.Limit))
			}
			delKey, err := contract.DeliveryKey(rec.EventKey, sub.SubscriptionID, sub.Version)
			if err != nil {
				return BackfillResult{}, err
			}
			keys = append(keys, delKey)
			deliveries = append(deliveries, contract.DeliveryRecord{
				DeliveryKey:    delKey,
				Namespace:      rec.Event.Namespace,
				EventKey:       rec.EventKey,
				EventSeq:       rec.Seq,
				SubscriptionID: sub.SubscriptionID,
				Version:        sub.Version,
				Status:         contract.DeliveryPending,
				Attempts:       0,
				DueAt:          now,
			})
		}
		if !progressed {
			break
		}
	}

	res := BackfillResult{
		DryRun:       req.DryRun,
		FromSeq:      req.FromSeq,
		ToSeq:        req.ToSeq,
		MatchedCount: len(deliveries),
		DeliveryKeys: keys,
	}
	if req.DryRun {
		return res, nil
	}

	if err := r.checkDeliveryHeadroom(ctx, len(deliveries)); err != nil {
		return BackfillResult{}, err
	}
	cursor, err := r.store.GetCursor(ctx, sub.Namespace, sub.SubscriptionID, sub.Version)
	if err != nil {
		return BackfillResult{}, err
	}
	if err := r.store.CommitFanOut(ctx, sub.Namespace, sub.SubscriptionID, sub.Version, cursor, cursor, deliveries, now); err != nil {
		return BackfillResult{}, err
	}
	if err := r.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  sub.Namespace,
		Principal:  req.Principal,
		Action:     "backfill",
		SubjectKey: fmt.Sprintf("%s@%d", sub.SubscriptionID, sub.Version),
		Reason:     contract.ReasonNone,
		Detail:     fmt.Sprintf("range=%d..%d matched=%d", req.FromSeq, req.ToSeq, len(deliveries)),
		RecordedAt: now,
	}); err != nil {
		return BackfillResult{}, err
	}
	return res, nil
}

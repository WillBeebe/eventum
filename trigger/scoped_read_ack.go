package trigger

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

// ReadChanges performs an indexed, bounded read for req.Scope strictly in
// (AfterSeq, ThroughSeq] enforcing positive MaxRows, MaxScannedRecords, and MaxBytes.
// Malformed or oversized required records fail closed with BlockedRecordError and
// never advance ScanCursor through the blocked location.
func (h *LocalHost) ReadChanges(ctx context.Context, req ScopedReadRequest) (ScopedReadResult, error) {
	ctx = ensureContext(ctx)
	if err := req.Scope.Validate(); err != nil {
		return ScopedReadResult{}, err
	}
	if req.MaxRows <= 0 {
		return ScopedReadResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "max_rows must be positive")
	}
	if req.MaxScannedRecords <= 0 {
		return ScopedReadResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "max_scanned_records must be positive")
	}
	if req.MaxBytes <= 0 {
		return ScopedReadResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "max_bytes must be positive")
	}
	if req.ThroughSeq < req.AfterSeq {
		return ScopedReadResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "through_seq must be >= after_seq")
	}
	if req.Topic != "" && !IsChangeFactTopic(req.Topic) {
		return ScopedReadResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTopic,
			fmt.Sprintf("topic %q is not a change fact topic", req.Topic))
	}

	scopeKey, err := req.Scope.CorrelationKey()
	if err != nil {
		return ScopedReadResult{}, err
	}

	res := ScopedReadResult{
		ScopeKey:   scopeKey,
		AfterSeq:   req.AfterSeq,
		ThroughSeq: req.ThroughSeq,
		ScanCursor: req.AfterSeq,
		StoppedBy:  "boundary",
	}
	if req.ThroughSeq == req.AfterSeq {
		return res, nil
	}

	var topics []string
	if !req.IncludeAllTopics {
		if req.Topic != "" {
			topics = []string{req.Topic}
		} else {
			topics = ChangeFactTopics()
		}
	}

	scanRes, err := h.store.ScanJournalByCorrelation(ctx, store.JournalScanOptions{
		Namespace:         h.namespace,
		Correlation:       scopeKey,
		Topics:            topics,
		AfterSeq:          req.AfterSeq,
		ThroughSeq:        req.ThroughSeq,
		MaxScannedRecords: req.MaxScannedRecords,
	})
	if err != nil {
		return ScopedReadResult{}, err
	}

	blockedAt := func(seq uint64, evKey contract.Key, topic string, cause error) (ScopedReadResult, error) {
		reason := contract.ReasonOf(cause)
		if reason == "" {
			reason = contract.ReasonCorruptState
		}
		loc := BlockedLocation{
			Seq:      seq,
			EventKey: evKey,
			Topic:    topic,
			Reason:   reason,
			Message:  cause.Error(),
		}
		res.StoppedBy = "blocked"
		res.Blocked = &loc
		return res, &BlockedRecordError{Location: loc, Err: cause}
	}

	for i, row := range scanRes.Rows {
		if len(res.Records) >= req.MaxRows {
			res.HasMore = true
			res.StoppedBy = "max_rows"
			return res, nil
		}

		res.ScannedRecords++
		if row.DecodeErr != nil {
			return blockedAt(row.Seq, row.EventKey, row.Topic, row.DecodeErr)
		}
		rec := *row.Record
		if dig, derr := contract.EventContentDigest(rec.Event); derr != nil || dig != rec.ContentDigest {
			if derr == nil {
				derr = contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal content_digest mismatch")
			}
			return blockedAt(row.Seq, row.EventKey, row.Topic, derr)
		}

		if isChangeWakeTopic(rec.Event.Type) && req.IncludeAllTopics {
			res.ScanCursor = row.Seq
			continue
		}
		if !IsChangeFactTopic(rec.Event.Type) {
			if req.IncludeAllTopics {
				res.ScanCursor = row.Seq
				continue
			}
			return blockedAt(row.Seq, row.EventKey, row.Topic,
				contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTopic,
					fmt.Sprintf("unexpected topic %q under scoped correlation", rec.Event.Type)))
		}
		if req.Topic != "" && rec.Event.Type != req.Topic {
			res.ScanCursor = row.Seq
			continue
		}

		fact, ferr := ExtractChangeFact(rec.Event)
		if ferr != nil {
			return blockedAt(row.Seq, row.EventKey, row.Topic, ferr)
		}
		if fact.Scope != req.Scope {
			return blockedAt(row.Seq, row.EventKey, row.Topic,
				contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal record scope mismatch"))
		}
		if perr := h.validateChangePolicy(fact); perr != nil {
			return blockedAt(row.Seq, row.EventKey, row.Topic, perr)
		}

		if res.BytesRead+row.EnvelopeBytes > req.MaxBytes {
			if len(res.Records) == 0 {
				return blockedAt(row.Seq, row.EventKey, row.Topic,
					contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
						fmt.Sprintf("single record %d bytes exceeds max_bytes %d", row.EnvelopeBytes, req.MaxBytes)))
			}
			// Rewind scan count for the unconsumed row that exceeded MaxBytes.
			res.ScannedRecords--
			res.HasMore = true
			res.StoppedBy = "max_bytes"
			return res, nil
		}

		res.BytesRead += row.EnvelopeBytes
		res.ScanCursor = row.Seq
		res.Records = append(res.Records, ChangeRecord{Record: rec, Fact: fact})

		if len(res.Records) >= req.MaxRows && (i+1 < len(scanRes.Rows) || !scanRes.ReachedEnd) {
			res.HasMore = true
			res.StoppedBy = "max_rows"
			return res, nil
		}
	}

	if !scanRes.ReachedEnd {
		res.HasMore = true
		res.StoppedBy = "max_scanned_records"
		return res, nil
	}
	if req.ThroughSeq > res.ScanCursor {
		res.ScanCursor = req.ThroughSeq
	}
	return res, nil
}

// LookupChangeFact performs an O(1) indexed lookup of a change event by identity.
func (h *LocalHost) LookupChangeFact(ctx context.Context, namespace, source, eventID string) (ChangeFactLookup, error) {
	ctx = ensureContext(ctx)
	if namespace == "" {
		namespace = h.namespace
	}
	evKey, err := contract.EventKey(namespace, source, eventID)
	if err != nil {
		return ChangeFactLookup{}, err
	}
	rec, ok, err := h.store.GetJournalByEventKey(ctx, evKey)
	if err != nil {
		return ChangeFactLookup{}, err
	}
	res := ChangeFactLookup{Found: ok, EventKey: evKey}
	if !ok {
		return res, nil
	}
	res.Record = &rec
	if IsChangeFactTopic(rec.Event.Type) {
		if fact, ferr := ExtractChangeFact(rec.Event); ferr == nil {
			res.Fact = &fact
			if st, found, lerr := h.LookupScopedWake(ctx, fact.Scope); lerr == nil && found {
				res.WakeState = &st
			}
		}
	}
	deliveries, err := h.store.ListDeliveriesByEventKey(ctx, evKey)
	if err != nil {
		return ChangeFactLookup{}, err
	}
	res.Deliveries = deliveries
	return res, nil
}

// LookupScopedWake performs an O(1) lookup of a consumer scope's durable wake and ack watermarks.
func (h *LocalHost) LookupScopedWake(ctx context.Context, scope ConsumerScope) (ScopedWakeState, bool, error) {
	ctx = ensureContext(ctx)
	if err := scope.Validate(); err != nil {
		return ScopedWakeState{}, false, err
	}
	scopeKey, err := scope.CorrelationKey()
	if err != nil {
		return ScopedWakeState{}, false, err
	}
	encScope, err := scope.Encode()
	if err != nil {
		return ScopedWakeState{}, false, err
	}
	raw, ok, err := h.store.GetRuntimeState(ctx, scopedWakeKey(h.namespace, scopeKey))
	if err != nil {
		return ScopedWakeState{}, false, err
	}
	if !ok {
		return ScopedWakeState{}, false, nil
	}
	st, err := decodeScopedWakeState(raw, h.namespace, scopeKey, scope, encScope)
	if err != nil {
		return ScopedWakeState{}, false, err
	}
	changed, _, pendingAck, err := h.refreshScopedStateReadOnly(ctx, &st)
	if err != nil {
		return ScopedWakeState{}, false, err
	}
	if changed && pendingAck != nil {
		n, cntErr := h.validateAndReconcileScopedAckReadOnly(ctx, st, pendingAck.throughSeq)
		if cntErr == nil {
			now := h.engine.Clock().Now().UTC()
			applyScopedAutoAck(&st, *pendingAck, n, now)
			st.LastWakeStatus = string(contract.WorkflowSucceeded)
			st.LastFailureReason = contract.ReasonNone
			clearActiveScopedWake(&st)
			if st.AckedThroughSeq >= st.HighestFactSeq {
				st.Dirty = false
			}
		} else if _, blocked := BlockedLocationOf(cntErr); blocked {
			// Retain durable unadvanced progress and dirty marker when the receipt
			// prefix contains a blocked or malformed row.
			if st.AckedThroughSeq < st.HighestFactSeq {
				st.Dirty = true
			}
		} else {
			return ScopedWakeState{}, false, cntErr
		}
	}
	return h.finalizeScopedWakeView(st), true, nil
}

// FenceScopedWriter pins or advances the active writer fence for scope within expectedGen
// so stale writers in the same or earlier generations are rejected on AcknowledgeScoped.
func (h *LocalHost) FenceScopedWriter(ctx context.Context, scope ConsumerScope, expectedGen uint64, writerID string) (ScopedWakeState, error) {
	ctx = ensureContext(ctx)
	if err := scope.Validate(); err != nil {
		return ScopedWakeState{}, err
	}
	if err := validateScopeField("writer_id", writerID); err != nil {
		return ScopedWakeState{}, err
	}
	if expectedGen == 0 {
		return ScopedWakeState{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition, "expected_gen must be >= 1")
	}
	if err := h.requireWritable(); err != nil {
		return ScopedWakeState{}, err
	}
	scopeKey, err := scope.CorrelationKey()
	if err != nil {
		return ScopedWakeState{}, err
	}
	encScope, err := scope.Encode()
	if err != nil {
		return ScopedWakeState{}, err
	}

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return ScopedWakeState{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}
	now := h.engine.Clock().Now().UTC()
	var saved ScopedWakeState
	err = h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		raw, ok, err := rt.Get(scopedWakeKey(h.namespace, scopeKey))
		if err != nil {
			return err
		}
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, "scoped wake state not found")
		}
		st, err := decodeScopedWakeState(raw, h.namespace, scopeKey, scope, encScope)
		if err != nil {
			return err
		}
		if expectedGen < st.ActiveGeneration {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale generation %d < active generation %d", expectedGen, st.ActiveGeneration))
		}
		if expectedGen > st.ActiveGeneration {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				fmt.Sprintf("future generation %d > active generation %d", expectedGen, st.ActiveGeneration))
		}
		st.ActiveWriterID = writerID
		st.UpdatedAt = contract.FormatUTC(now)
		saved = st
		return saveScopedWakeStateTx(rt, st)
	})
	if err != nil {
		return ScopedWakeState{}, err
	}
	return h.finalizeScopedWakeView(saved), nil
}

// AcknowledgeScoped advances a consumer scope's durable acknowledged boundary to
// req.ThroughSeq using a stable receipt, enforcing strict generation, writer,
// delivered-window, and receipt-consistency checks.
func (h *LocalHost) AcknowledgeScoped(ctx context.Context, req ScopedAckRequest) (ScopedAckOutcome, error) {
	ctx = ensureContext(ctx)
	if err := req.Scope.Validate(); err != nil {
		return ScopedAckOutcome{}, err
	}
	if strings.TrimSpace(req.ReceiptRef) == "" {
		return ScopedAckOutcome{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			"receipt_ref is required when acknowledging scoped progress")
	}
	if err := validateChangeReference("receipt_ref", req.ReceiptRef); err != nil {
		return ScopedAckOutcome{}, err
	}
	if req.WriterID != "" {
		if err := validateScopeField("writer_id", req.WriterID); err != nil {
			return ScopedAckOutcome{}, err
		}
	}
	if err := h.requireWritable(); err != nil {
		return ScopedAckOutcome{}, err
	}

	scopeKey, err := req.Scope.CorrelationKey()
	if err != nil {
		return ScopedAckOutcome{}, err
	}
	encScope, err := req.Scope.Encode()
	if err != nil {
		return ScopedAckOutcome{}, err
	}

	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	if h.closed {
		return ScopedAckOutcome{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "local trigger host is closed")
	}

	now := h.engine.Clock().Now().UTC()
	var outcome ScopedAckOutcome
	var saved ScopedWakeState

	err = h.store.UpdateRuntimeStateTx(ctx, now, func(rt *store.RuntimeStateTx) error {
		raw, ok, err := rt.Get(scopedWakeKey(h.namespace, scopeKey))
		if err != nil {
			return err
		}
		if !ok {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
				fmt.Sprintf("scope %q has no recorded trigger state", scopeKey))
		}
		st, err := decodeScopedWakeState(raw, h.namespace, scopeKey, req.Scope, encScope)
		if err != nil {
			return err
		}
		if st.ActiveGeneration == 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				fmt.Sprintf("cannot acknowledge scope %q before any wake generation is delivered", scopeKey))
		}
		if req.Generation == 0 || req.Generation < st.ActiveGeneration {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale ack generation %d < active generation %d for scope %q", req.Generation, st.ActiveGeneration, scopeKey))
		}
		if req.Generation > st.ActiveGeneration {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				fmt.Sprintf("future ack generation %d > active generation %d for scope %q", req.Generation, st.ActiveGeneration, scopeKey))
		}
		if st.ActiveWriterID != "" && req.WriterID != st.ActiveWriterID {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale writer %q fenced by active writer %q on scope %q", req.WriterID, st.ActiveWriterID, scopeKey))
		}
		if req.ThroughSeq == 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				"ack through_seq must be > 0")
		}
		if req.ThroughSeq > st.DeliveredThroughSeq || req.ThroughSeq > st.HighestFactSeq {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
				fmt.Sprintf("ack through_seq %d outside delivered window [0, %d] (highest %d) for scope %q",
					req.ThroughSeq, st.DeliveredThroughSeq, st.HighestFactSeq, scopeKey))
		}
		if req.ThroughSeq < st.AckedThroughSeq {
			return contract.NewError(contract.ErrKindConflict, contract.ReasonStaleEpoch,
				fmt.Sprintf("stale ack through_seq %d < acked_through_seq %d for scope %q", req.ThroughSeq, st.AckedThroughSeq, scopeKey))
		}
		if req.ThroughSeq == st.AckedThroughSeq {
			if st.LastAckReceipt != "" && st.LastAckReceipt != req.ReceiptRef {
				return contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
					fmt.Sprintf("conflicting ack receipt at seq %d for scope %q", req.ThroughSeq, scopeKey))
			}
			saved = st
			outcome = ScopedAckOutcome{
				ScopeKey:   scopeKey,
				Generation: st.ActiveGeneration,
				ThroughSeq: st.AckedThroughSeq,
				ReceiptRef: st.LastAckReceipt,
				Duplicate:  true,
				Dirty:      st.Dirty,
			}
			return nil
		}

		n, cntErr := h.validateAndReconcileScopedAckTx(rt, st, req.ThroughSeq)
		if cntErr != nil {
			return cntErr
		}

		st.AckedThroughSeq = req.ThroughSeq
		st.AckedFactCount += n
		if req.WriterID != "" && st.ActiveWriterID == "" {
			st.ActiveWriterID = req.WriterID
		}
		st.LastAckReceipt = req.ReceiptRef
		st.LastAckedAt = contract.FormatUTC(now)
		st.UpdatedAt = st.LastAckedAt

		if st.AckedThroughSeq >= st.HighestFactSeq && st.ActiveWakeEventKey == "" {
			st.Dirty = false
			if err := rt.Delete(scopedDirtyKey(h.namespace, scopeKey)); err != nil {
				return err
			}
		} else if st.AckedThroughSeq >= st.HighestFactSeq {
			st.Dirty = false
		}
		if err := saveScopedWakeStateTx(rt, st); err != nil {
			return err
		}
		saved = st
		outcome = ScopedAckOutcome{
			ScopeKey:   scopeKey,
			Generation: st.ActiveGeneration,
			ThroughSeq: st.AckedThroughSeq,
			ReceiptRef: req.ReceiptRef,
			Duplicate:  false,
			Dirty:      st.Dirty,
		}
		return nil
	})
	if err != nil {
		return ScopedAckOutcome{}, err
	}
	outcome.WakeState = h.finalizeScopedWakeView(saved)
	return outcome, nil
}

func (h *LocalHost) validateScopedJournalRecord(scope ConsumerScope, rec contract.JournalRecord) error {
	fact, ferr := ExtractChangeFact(rec.Event)
	if ferr != nil {
		return ferr
	}
	if fact.Scope != scope {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "journal record scope mismatch")
	}
	return h.validateChangePolicy(fact)
}

func newBlockedRecordError(seq uint64, evKey contract.Key, topic string, cause error) *BlockedRecordError {
	reason := contract.ReasonOf(cause)
	if reason == "" {
		reason = contract.ReasonCorruptState
	}
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	return &BlockedRecordError{
		Location: BlockedLocation{
			Seq:      seq,
			EventKey: evKey,
			Topic:    topic,
			Reason:   reason,
			Message:  msg,
		},
		Err: cause,
	}
}

func wrapStoreBlockedError(err error) error {
	var be *store.BlockedRecordError
	if errors.As(err, &be) && be != nil {
		return newBlockedRecordError(be.Seq, be.EventKey, be.Topic, be.Err)
	}
	return err
}

func (h *LocalHost) validateScopedAckPrefixTx(rt *store.RuntimeStateTx, scope ConsumerScope, scopeKey string, afterSeq, throughSeq uint64) (uint64, error) {
	n, err := rt.CountCorrelationFactsInSeqRange(
		h.namespace,
		scopeKey,
		afterSeq,
		throughSeq,
		ChangeFactTopics(),
		func(rec contract.JournalRecord) error {
			return h.validateScopedJournalRecord(scope, rec)
		},
	)
	if err != nil {
		return 0, wrapStoreBlockedError(err)
	}
	return n, nil
}

func checkScopedWakeCountInvariants(st ScopedWakeState, throughSeq uint64) error {
	if st.DeliveredThroughSeq > st.HighestFactSeq ||
		st.AckedFactCount > st.DeliveredFactCount ||
		st.DeliveredFactCount > st.FactCount {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("corrupt scoped wake counters for %q (acked=%d delivered=%d total=%d)",
				st.ScopeKey, st.AckedFactCount, st.DeliveredFactCount, st.FactCount))
	}
	if throughSeq <= st.AckedThroughSeq || throughSeq > st.DeliveredThroughSeq {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("ack through_seq %d outside valid range (%d, %d] for %q",
				throughSeq, st.AckedThroughSeq, st.DeliveredThroughSeq, st.ScopeKey))
	}
	if st.AckedThroughSeq < st.DeliveredThroughSeq && st.AckedFactCount >= st.DeliveredFactCount {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("missing unacked delivered fact count for %q (acked=%d delivered=%d)",
				st.ScopeKey, st.AckedFactCount, st.DeliveredFactCount))
	}
	if st.AckedThroughSeq < st.HighestFactSeq && st.AckedFactCount >= st.FactCount {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("missing unacked fact count for %q (acked=%d total=%d)",
				st.ScopeKey, st.AckedFactCount, st.FactCount))
	}
	if st.HighestFactSeq <= st.DeliveredThroughSeq && st.FactCount != st.DeliveredFactCount {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("delivered fact count %d mismatches total %d at seq %d for %q",
				st.DeliveredFactCount, st.FactCount, st.HighestFactSeq, st.ScopeKey))
	}
	return nil
}

func reconcileScopedOutstandingCounts(st ScopedWakeState, throughSeq, ackedCount, trailingDelivered, beyondDelivered uint64) error {
	expectedDelivered := st.DeliveredFactCount - st.AckedFactCount
	if ackedCount+trailingDelivered != expectedDelivered {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("missing or misindexed facts in delivered window (%d, %d] through %d for %q: counted %d+%d != expected %d",
				st.AckedThroughSeq, st.DeliveredThroughSeq, throughSeq, st.ScopeKey, ackedCount, trailingDelivered, expectedDelivered))
	}
	expectedBeyond := st.FactCount - st.DeliveredFactCount
	if beyondDelivered != expectedBeyond {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("missing or misindexed newer facts in (%d, %d] for %q: counted %d != expected %d",
				st.DeliveredThroughSeq, st.HighestFactSeq, st.ScopeKey, beyondDelivered, expectedBeyond))
	}
	return nil
}

func (h *LocalHost) validateAndReconcileScopedAckTx(rt *store.RuntimeStateTx, st ScopedWakeState, throughSeq uint64) (uint64, error) {
	if err := checkScopedWakeCountInvariants(st, throughSeq); err != nil {
		return 0, err
	}
	ackedCount, err := h.validateScopedAckPrefixTx(rt, st.Scope, st.ScopeKey, st.AckedThroughSeq, throughSeq)
	if err != nil {
		return 0, err
	}
	topics := ChangeFactTopics()
	trailingDelivered, err := rt.CountCorrelationFactRowsInSeqRange(h.namespace, st.ScopeKey, throughSeq, st.DeliveredThroughSeq, topics)
	if err != nil {
		return 0, err
	}
	beyondDelivered, err := rt.CountCorrelationFactRowsInSeqRange(h.namespace, st.ScopeKey, st.DeliveredThroughSeq, st.HighestFactSeq, topics)
	if err != nil {
		return 0, err
	}
	if err := reconcileScopedOutstandingCounts(st, throughSeq, ackedCount, trailingDelivered, beyondDelivered); err != nil {
		return 0, err
	}
	return ackedCount, nil
}

func (h *LocalHost) validateAndReconcileScopedAckReadOnly(ctx context.Context, st ScopedWakeState, throughSeq uint64) (uint64, error) {
	if err := checkScopedWakeCountInvariants(st, throughSeq); err != nil {
		return 0, err
	}
	ackedCount, err := h.validateScopedAckPrefixReadOnly(ctx, st.Scope, st.ScopeKey, st.AckedThroughSeq, throughSeq)
	if err != nil {
		return 0, err
	}
	topics := ChangeFactTopics()
	trailingDelivered, err := h.store.CountCorrelationFactRowsInSeqRange(ctx, h.namespace, st.ScopeKey, throughSeq, st.DeliveredThroughSeq, topics)
	if err != nil {
		return 0, err
	}
	beyondDelivered, err := h.store.CountCorrelationFactRowsInSeqRange(ctx, h.namespace, st.ScopeKey, st.DeliveredThroughSeq, st.HighestFactSeq, topics)
	if err != nil {
		return 0, err
	}
	if err := reconcileScopedOutstandingCounts(st, throughSeq, ackedCount, trailingDelivered, beyondDelivered); err != nil {
		return 0, err
	}
	return ackedCount, nil
}

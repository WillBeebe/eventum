// Package router implements Eventum's fail-closed ingress gateway, exact
// subscription matching, per-subscription durable cursors, sequence-barrier
// version cutovers, atomic fan-out commits, authorized bounded backfills, and
// dead-letter persistence (docs/runtime.md §§1-4).
package router

import (
	"context"
	"fmt"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// MaxDueSentinel bounds full pending-delivery queue checks across future DueAt values.
var MaxDueSentinel = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

const (
	defaultBatchSize       = 100
	defaultMaxBackfillSpan = uint64(1000)
)

// Store captures the SQLite durable persistence operations required by Router.
// *store.SQLiteStore implements every method of this interface.
type Store interface {
	AppendEvent(ctx context.Context, ev contract.Event, principal string, policyDigest contract.Digest, lineage contract.EventLineage, internal bool, recordedAt time.Time) (contract.JournalRecord, bool, error)
	ReadJournal(ctx context.Context, afterSeq uint64, limit int) ([]contract.JournalRecord, error)
	LatestSeq(ctx context.Context) (uint64, error)
	UpsertSubscription(ctx context.Context, spec contract.SubscriptionSpec, initialCursorSeq uint64, now time.Time) error
	ListSubscriptions(ctx context.Context, namespace string) ([]contract.SubscriptionSpec, error)
	GetCursor(ctx context.Context, namespace, subID string, version uint64) (uint64, error)
	CommitFanOut(ctx context.Context, namespace, subID string, version uint64, expectedCursorSeq, newNextSeq uint64, deliveries []contract.DeliveryRecord, now time.Time) error
	ListPendingDeliveries(ctx context.Context, dueBefore time.Time, limit int) ([]contract.DeliveryRecord, error)
	MarkDeliveryConsumed(ctx context.Context, deliveryKey contract.Key, now time.Time) error
	DeadLetterDelivery(ctx context.Context, deliveryKey contract.Key, dl contract.DeadLetterRecord, now time.Time) error
	ListDeadLetters(ctx context.Context, namespace string, limit int) ([]contract.DeadLetterRecord, error)
	AppendAudit(ctx context.Context, rec contract.AuditRecord) error
	GetEffect(ctx context.Context, effectKey contract.Key) (contract.EffectRecord, bool, error)
	GetInstance(ctx context.Context, runKey contract.Key) (contract.WorkflowState, bool, error)
}

// Authorizer enforces separated ingress/operator capabilities and strict JSON
// decoding before any durable mutation. *authz.MatrixAuthorizer implements it.
type Authorizer interface {
	contract.Authorizer
	PolicyDigest() contract.Digest
	AuthorizeEventIngress(ctx context.Context, principal string, ev contract.Event, internal bool, depth, maxDepth int, audience string) error
	DecodeAndAuthorizeEventIngress(ctx context.Context, principal string, raw []byte, internal bool, depth, maxDepth int, audience string) (contract.Event, error)
}

// Config configures a Router instance.
type Config struct {
	Store           Store
	Authorizer      Authorizer
	Clock           contract.Clock
	Limits          contract.LimitsSpec
	BatchSize       int
	MaxBackfillSpan uint64
	Audience        string
}

// Router manages fail-closed ingress, subscription lifecycle, exact fan-out,
// bounded backfill, reply target lookup, and dead-letter routing.
type Router struct {
	store           Store
	auth            Authorizer
	clock           contract.Clock
	limits          contract.LimitsSpec
	batchSize       int
	maxBackfillSpan uint64
	audience        string
}

// New constructs a Router with bounded defaults. Store must be non-nil.
func New(cfg Config) (*Router, error) {
	if cfg.Store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidRegistry, "router requires non-nil Store")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	limits := normalizeLimits(cfg.Limits)
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	maxSpan := cfg.MaxBackfillSpan
	if maxSpan == 0 {
		maxSpan = defaultMaxBackfillSpan
	}
	return &Router{
		store:           cfg.Store,
		auth:            cfg.Authorizer,
		clock:           clk,
		limits:          limits,
		batchSize:       batchSize,
		maxBackfillSpan: maxSpan,
		audience:        cfg.Audience,
	}, nil
}

func normalizeLimits(in contract.LimitsSpec) contract.LimitsSpec {
	out := contract.DefaultLimits()
	if in.Active > 0 {
		out.Active = in.Active
	}
	if in.DailyStarts > 0 {
		out.DailyStarts = in.DailyStarts
	}
	if in.RootStarts > 0 {
		out.RootStarts = in.RootStarts
	}
	if in.Depth > 0 {
		out.Depth = in.Depth
	}
	if in.MaxSteps > 0 {
		out.MaxSteps = in.MaxSteps
	}
	if in.MaxPendingDeliveries > 0 {
		out.MaxPendingDeliveries = in.MaxPendingDeliveries
	}
	if in.MaxJournalBytes > 0 {
		out.MaxJournalBytes = in.MaxJournalBytes
	}
	return out
}

func (r *Router) now() time.Time {
	return r.clock.Now().UTC()
}

// RawIngressRequest describes raw untrusted JSON event ingress.
type RawIngressRequest struct {
	Principal string
	Raw       []byte
	Lineage   contract.EventLineage
	Internal  bool
	Depth     int
	MaxDepth  int
	Audience  string
}

// IngressRequest describes pre-decoded event ingress (still validated and
// authorized via Authorizer before journal append).
type IngressRequest struct {
	Principal string
	Event     contract.Event
	Lineage   contract.EventLineage
	Internal  bool
	Depth     int
	MaxDepth  int
	Audience  string
}

// IngressReceipt summarizes the durable journal acknowledgment.
type IngressReceipt struct {
	Record       contract.JournalRecord `json:"record"`
	Duplicate    bool                   `json:"duplicate"`
	PolicyDigest contract.Digest        `json:"policy_digest"`
}

// IngestRaw validates strict JSON, checks fail-closed ingress authorization,
// enforces pending-delivery overload backpressure for external events, and
// atomically appends the event idempotently to the durable journal (C01, C14).
func (r *Router) IngestRaw(ctx context.Context, req RawIngressRequest) (IngressReceipt, error) {
	if r.auth == nil {
		return IngressReceipt{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "router authorizer is nil")
	}
	depth := effectiveDepth(req.Depth, req.Lineage)
	maxDepth := r.effectiveMaxDepth(req.MaxDepth)
	aud := firstNonEmpty(req.Audience, r.audience)

	ev, err := r.auth.DecodeAndAuthorizeEventIngress(ctx, req.Principal, req.Raw, req.Internal, depth, maxDepth, aud)
	if err != nil {
		return IngressReceipt{}, err
	}
	return r.commitAuthorizedIngress(ctx, ev, req.Principal, req.Lineage, req.Internal)
}

// AppendEvent validates and authorizes an event envelope and commits it
// idempotently to the durable journal, enforcing external overload limits.
func (r *Router) AppendEvent(ctx context.Context, req IngressRequest) (IngressReceipt, error) {
	if r.auth == nil {
		return IngressReceipt{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "router authorizer is nil")
	}
	depth := effectiveDepth(req.Depth, req.Lineage)
	maxDepth := r.effectiveMaxDepth(req.MaxDepth)
	aud := firstNonEmpty(req.Audience, r.audience)

	if err := r.auth.AuthorizeEventIngress(ctx, req.Principal, req.Event, req.Internal, depth, maxDepth, aud); err != nil {
		return IngressReceipt{}, err
	}
	return r.commitAuthorizedIngress(ctx, req.Event, req.Principal, req.Lineage, req.Internal)
}

func (r *Router) commitAuthorizedIngress(ctx context.Context, ev contract.Event, principal string, lineage contract.EventLineage, internal bool) (IngressReceipt, error) {
	if !internal {
		if err := r.checkDeliveryHeadroom(ctx, 0); err != nil {
			if !contract.IsReason(err, contract.ReasonOverloaded) {
				return IngressReceipt{}, err
			}
			// Under overload, only genuinely NEW external ingress is rejected.
			// Already-acknowledged event identities must still return their
			// original receipt (duplicate=true) or audit ReasonEventConflict (C01/C14).
			evKey, kerr := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
			if kerr != nil {
				return IngressReceipt{}, kerr
			}
			exists, lerr := r.journalContainsEventKey(ctx, evKey)
			if lerr != nil {
				return IngressReceipt{}, lerr
			}
			if !exists {
				return IngressReceipt{}, err
			}
		}
	}
	polDig := r.auth.PolicyDigest()
	rec, dup, err := r.store.AppendEvent(ctx, ev, principal, polDig, lineage, internal, r.now())
	if err != nil {
		return IngressReceipt{}, err
	}
	return IngressReceipt{
		Record:       rec,
		Duplicate:    dup,
		PolicyDigest: polDig,
	}, nil
}

func (r *Router) journalContainsEventKey(ctx context.Context, evKey contract.Key) (bool, error) {
	var afterSeq uint64
	scanBatch := r.batchSize
	if scanBatch < 100 {
		scanBatch = 100
	}
	for {
		recs, err := r.store.ReadJournal(ctx, afterSeq, scanBatch)
		if err != nil {
			return false, err
		}
		if len(recs) == 0 {
			return false, nil
		}
		for _, rec := range recs {
			if rec.EventKey == evKey {
				return true, nil
			}
			if rec.Seq > afterSeq {
				afterSeq = rec.Seq
			}
		}
		if len(recs) < scanBatch {
			return false, nil
		}
	}
}

func (r *Router) checkDeliveryHeadroom(ctx context.Context, additional int) error {
	maxPending := r.limits.MaxPendingDeliveries
	if maxPending <= 0 {
		return nil
	}
	pending, err := r.store.ListPendingDeliveries(ctx, MaxDueSentinel, maxPending)
	if err != nil {
		return err
	}
	if len(pending)+additional > maxPending || (additional == 0 && len(pending) >= maxPending) {
		return contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded,
			fmt.Sprintf("pending deliveries (%d + %d) hit cap %d", len(pending), additional, maxPending))
	}
	return nil
}

func (r *Router) effectiveMaxDepth(override int) int {
	if override > 0 {
		return override
	}
	return r.limits.Depth
}

func effectiveDepth(depth int, lineage contract.EventLineage) int {
	if depth < 0 {
		return depth
	}
	if lineage.HopCount < 0 {
		return lineage.HopCount
	}
	if lineage.HopCount > depth {
		return lineage.HopCount
	}
	return depth
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

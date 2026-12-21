package nectere

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/eventum/contract"
)

// MemoryReviewPortConfig configures an in-memory reference Watch & Repair backend
// used for contract verification, shadow mode checks, race schedules, and fault tests.
type MemoryReviewPortConfig struct {
	Clock                    contract.Clock
	SourceID                 string
	Capabilities             *ReviewPortCapabilities
	ConditionalRepairEnabled bool
	MaxEventHistory          int // <= 0 keeps all events; > 0 evicts older events to test gap->snapshot recovery
}

// MemoryReviewPort is a deterministic, thread-safe in-memory ReviewPort backend
// implementing cursor sequencing, gap detection, redacted snapshots, and conditional slot CAS repair.
type MemoryReviewPort struct {
	mu            sync.Mutex
	clock         contract.Clock
	sourceID      string
	caps          ReviewPortCapabilities
	maxHistory    int
	nextSeq       uint64
	lowWaterSeq   uint64 // minimum seq still retained (0 when nothing evicted)
	events        []ReviewEvent
	slots         map[string]*memorySlotRecord
	disqualified  map[string]map[string]bool
	jobs          map[string]BuildBrokerJobRef
	repairs       map[string]storedRepairRecord
	onRepair      func(req RepairPendingSlotRequest) (RepairPendingSlotResult, bool, error)
	injectAmbig   bool
	deliverOnce   bool // internal tracking not needed; clients handle dupes cleanly
	forcedGapNext bool
}

type memorySlotRecord struct {
	proj ReviewSlotProjection
}

type storedRepairRecord struct {
	scope           ReviewScope
	canonicalDigest string
	result          RepairPendingSlotResult
}

func NewMemoryReviewPort(cfg MemoryReviewPortConfig) *MemoryReviewPort {
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	src := cfg.SourceID
	if src == "" {
		src = "nectere.local"
	}
	var caps ReviewPortCapabilities
	if cfg.Capabilities != nil {
		caps = *cfg.Capabilities
	} else {
		caps = LiveReviewCapabilities(DefaultReviewPortVersion, cfg.ConditionalRepairEnabled)
	}
	return &MemoryReviewPort{
		clock:        clk,
		sourceID:     src,
		caps:         caps,
		maxHistory:   cfg.MaxEventHistory,
		slots:        make(map[string]*memorySlotRecord),
		disqualified: make(map[string]map[string]bool),
		jobs:         make(map[string]BuildBrokerJobRef),
		repairs:      make(map[string]storedRepairRecord),
	}
}

func subjectMapKey(subject ReviewSubject) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d|%d",
		subject.SwarmID, subject.TaskName, subject.ProtocolID, subject.StageID,
		subject.Generation, subject.Revision)
}

func (m *MemoryReviewPort) markDisqualifiedLocked(subject ReviewSubject, member string) {
	member = strings.TrimSpace(member)
	if member == "" {
		return
	}
	sk := subjectMapKey(subject)
	set, ok := m.disqualified[sk]
	if !ok {
		set = make(map[string]bool)
		m.disqualified[sk] = set
	}
	set[member] = true
}

func slotMapKey(subject ReviewSubject, slotID string) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d|%d|%s",
		subject.SwarmID, subject.TaskName, subject.ProtocolID, subject.StageID,
		subject.Generation, subject.Revision, slotID)
}

func slotMatchesScope(scope ReviewScope, subj ReviewSubject, slot ReviewSlotRef) bool {
	if scope.SwarmID != "" && subj.SwarmID != scope.SwarmID {
		return false
	}
	if scope.TaskName != "" && subj.TaskName != scope.TaskName {
		return false
	}
	if scope.GoalID != "" && subj.GoalID != scope.GoalID {
		return false
	}
	if scope.ProtocolID != "" && subj.ProtocolID != scope.ProtocolID {
		return false
	}
	if scope.StageID != "" && subj.StageID != scope.StageID {
		return false
	}
	_ = slot
	return true
}

func (m *MemoryReviewPort) SetCapabilities(caps ReviewPortCapabilities) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.caps = caps
}

// SetRepairHook installs an optional interception callback for race/fault tests.
func (m *MemoryReviewPort) SetRepairHook(fn func(req RepairPendingSlotRequest) (RepairPendingSlotResult, bool, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onRepair = fn
}

// ForceNextGap causes the next ObserveReviews call with a non-empty cursor to report GapDetected=true.
func (m *MemoryReviewPort) ForceNextGap() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forcedGapNext = true
}

// CommitVerdict atomically attempts to record a witness verdict on the destination slot
// under CAS serialization against concurrent RepairPendingSlot. Returns fenced=true
// when the verdict carries a stale epoch or superseded assignment ID.
func (m *MemoryReviewPort) CommitVerdict(ctx context.Context, scope ReviewScope, subj ReviewSubject, slot ReviewSlotRef, v ReviewVerdict) (fenced bool, ev ReviewEvent, err error) {
	if err := ctx.Err(); err != nil {
		return false, ReviewEvent{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := slotMapKey(subj, slot.SlotID)
	rec, ok := m.slots[k]
	if ok {
		p := &rec.proj
		if (v.Epoch != 0 && p.Epoch > v.Epoch) ||
			(v.AssignmentID != "" && p.CurrentAssignment != nil && v.AssignmentID != p.CurrentAssignment.AssignmentID && v.Epoch <= p.Epoch) {
			return true, ReviewEvent{}, nil
		}
	}
	kind := EventVerdictRecorded
	status := SlotFilled
	if v.Decision == VerdictDissent || v.Decision == VerdictEarlyReject || !v.Approve {
		kind = EventDissentRecorded
		status = SlotDissentHeld
	}
	ev, err = m.recordEventLocked(ReviewEvent{
		Kind:       kind,
		Scope:      scope,
		Subject:    subj,
		Slot:       slot,
		Epoch:      v.Epoch,
		SlotStatus: status,
		Verdict:    &v,
	})
	return false, ev, err
}

// SetInjectAmbiguousReply causes RepairPendingSlot to apply durably on the server
// while returning an ErrKindUnknown / RepairUnknown response so callers must recover via LookupRepair.
func (m *MemoryReviewPort) SetInjectAmbiguousReply(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.injectAmbig = v
}

// UpsertSlotSeed sets or updates a slot projection directly without emitting a cursor event (useful for baseline snapshot tests).
func (m *MemoryReviewPort) UpsertSlotSeed(proj ReviewSlotProjection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upsertSlotLocked(proj)
}

func (m *MemoryReviewPort) upsertSlotLocked(proj ReviewSlotProjection) {
	k := slotMapKey(proj.Subject, proj.Slot.SlotID)
	copied := cloneSlotProjection(proj)
	m.slots[k] = &memorySlotRecord{proj: copied}
	if copied.ActiveJob != nil {
		j := *copied.ActiveJob
		m.jobs[j.JobID] = j
	}
	if copied.CurrentAssignment != nil {
		if copied.CurrentAssignment.LossConfirmed || copied.CurrentAssignment.RevocationConfirmed ||
			copied.CurrentAssignment.State == AssignmentLost || copied.CurrentAssignment.State == AssignmentRevoked {
			m.markDisqualifiedLocked(copied.Subject, copied.CurrentAssignment.Reviewer.MemberName)
		}
		if copied.CurrentAssignment.Job != nil {
			j := *copied.CurrentAssignment.Job
			m.jobs[j.JobID] = j
		}
	}
}

// RecordEvent commits a review event at the next cursor sequence and updates the consistent slot projection.
func (m *MemoryReviewPort) RecordEvent(ev ReviewEvent) (ReviewEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recordEventLocked(ev)
}

func (m *MemoryReviewPort) recordEventLocked(ev ReviewEvent) (ReviewEvent, error) {
	m.nextSeq++
	ev.Seq = m.nextSeq
	ev.Cursor = FormatReviewCursorSeq(m.nextSeq)
	if ev.SourceID == "" {
		ev.SourceID = m.sourceID
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = m.clock.Now().UTC()
	} else {
		ev.OccurredAt = ev.OccurredAt.UTC()
	}
	if ev.Scope.SwarmID == "" {
		ev.Scope.SwarmID = ev.Subject.SwarmID
	}

	k := slotMapKey(ev.Subject, ev.Slot.SlotID)
	rec, exists := m.slots[k]
	if !exists {
		rec = &memorySlotRecord{
			proj: ReviewSlotProjection{
				Subject: ev.Subject,
				Slot:    ev.Slot,
				Epoch:   ev.Epoch,
				Status:  SlotPending,
			},
		}
		if rec.proj.Epoch == 0 {
			rec.proj.Epoch = 1
		}
		m.slots[k] = rec
	}
	p := &rec.proj
	p.Subject = ev.Subject
	if ev.Slot.SlotID != "" {
		p.Slot = ev.Slot
	}
	if ev.Epoch > p.Epoch {
		p.Epoch = ev.Epoch
	}
	if ev.SlotStatus != "" {
		p.Status = ev.SlotStatus
	}
	if len(ev.CandidateReplacements) > 0 {
		p.CandidateReplacements = slices.Clone(ev.CandidateReplacements)
	}
	if ev.Job != nil {
		j := *ev.Job
		m.jobs[j.JobID] = j
		p.ActiveJob = &j
		if p.CurrentAssignment != nil {
			p.CurrentAssignment.Job = &j
		}
	}
	if ev.Assignment != nil {
		a := cloneAssignment(ev.Assignment)
		p.CurrentAssignment = a
		if a.ExecutionID != "" && !slices.Contains(p.KnownExecutions, a.ExecutionID) {
			p.KnownExecutions = append(p.KnownExecutions, a.ExecutionID)
		}
		if a.LossConfirmed || a.RevocationConfirmed || a.State == AssignmentLost || a.State == AssignmentRevoked {
			m.markDisqualifiedLocked(p.Subject, a.Reviewer.MemberName)
		}
		if a.Job != nil {
			j := *a.Job
			m.jobs[j.JobID] = j
			p.ActiveJob = &j
		}
	}
	if (ev.Kind == EventAttemptLost || ev.Kind == EventAttemptRevoked) && p.CurrentAssignment != nil {
		m.markDisqualifiedLocked(p.Subject, p.CurrentAssignment.Reviewer.MemberName)
	}
	if ev.Verdict != nil {
		v := cloneVerdict(ev.Verdict)
		if v.ExecutionID != "" && !slices.Contains(p.KnownExecutions, v.ExecutionID) {
			p.KnownExecutions = append(p.KnownExecutions, v.ExecutionID)
		}
		staleEpoch := v.Epoch != 0 && p.Epoch > v.Epoch
		staleAssign := v.AssignmentID != "" && p.CurrentAssignment != nil &&
			v.AssignmentID != p.CurrentAssignment.AssignmentID && v.Epoch <= p.Epoch
		switch {
		case ev.Kind == EventRepeatAttestation || v.IsRepeatAttestation:
			appendUniquePortVerdict(&p.RepeatAttestations, v)
		case ev.Kind == EventVerdictRevoked || v.Decision == VerdictRevoke:
			appendUniquePortVerdict(&p.Revocations, v)
			p.Status = SlotRevoked
		case staleEpoch || staleAssign:
			// Destination fences stale epoch or superseded assignment verdicts cleanly.
		case ev.Kind == EventDissentRecorded || v.Decision == VerdictDissent || v.Decision == VerdictEarlyReject || !v.Approve:
			appendUniquePortVerdict(&p.Dissents, v)
			if p.Status == "" || p.Status == SlotPending || p.Status == SlotFilled {
				p.Status = SlotDissentHeld
			}
		case v.Approve:
			appendUniquePortVerdict(&p.SatisfiedVerdicts, v)
			if ev.SlotStatus == "" {
				p.Status = SlotFilled
			}
		}
	}
	switch ev.Kind {
	case EventExecutionRecorded:
		if ev.ReasonRef != "" && !slices.Contains(p.KnownExecutions, ev.ReasonRef) {
			p.KnownExecutions = append(p.KnownExecutions, ev.ReasonRef)
		}
	case EventSubjectChanged:
		p.Status = SlotSuperseded
	case EventStageSettled:
		p.Subject.Settled = true
		p.Subject.StageTerminal = true
		if ev.SlotStatus == "" {
			p.Status = SlotSettled
		}
	}
	p.UpdatedAt = ev.OccurredAt

	m.events = append(m.events, cloneEvent(ev))
	if m.maxHistory > 0 && len(m.events) > m.maxHistory {
		excess := len(m.events) - m.maxHistory
		m.lowWaterSeq = m.events[excess-1].Seq
		m.events = slices.Clone(m.events[excess:])
	}
	return cloneEvent(ev), nil
}

func (m *MemoryReviewPort) ReviewCapabilities(ctx context.Context) (ReviewPortCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return ReviewPortCapabilities{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.caps, nil
}

func (m *MemoryReviewPort) ObserveReviews(ctx context.Context, scope ReviewScope, afterCursor ReviewCursor) (ObserveReviewsResponse, error) {
	if err := ctx.Err(); err != nil {
		return ObserveReviewsResponse{}, err
	}
	if err := scope.Validate(); err != nil {
		return ObserveReviewsResponse{}, err
	}
	afterSeq, err := ParseReviewCursorSeq(afterCursor)
	if err != nil {
		return ObserveReviewsResponse{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.caps.ObserveReviews {
		return ObserveReviewsResponse{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "ObserveReviews unsupported")
	}

	resp := ObserveReviewsResponse{
		Scope:           scope,
		AfterCursor:     afterCursor,
		HighWaterCursor: FormatReviewCursorSeq(m.nextSeq),
		HighWaterSeq:    m.nextSeq,
	}

	if m.forcedGapNext && afterSeq > 0 {
		m.forcedGapNext = false
		resp.GapDetected = true
		resp.CursorExpired = true
		resp.GapReason = "forced cursor gap; caller must resynchronize via SnapshotReviews"
		return resp, nil
	}
	if m.lowWaterSeq > 0 && afterSeq < m.lowWaterSeq {
		resp.GapDetected = true
		resp.CursorExpired = true
		resp.GapReason = fmt.Sprintf("cursor %d older than retained low-water %d", afterSeq, m.lowWaterSeq)
		return resp, nil
	}
	if afterSeq > m.nextSeq {
		resp.GapDetected = true
		resp.GapReason = fmt.Sprintf("cursor %d ahead of high-water %d", afterSeq, m.nextSeq)
		return resp, nil
	}

	limit := m.caps.MaxBatchSize
	if limit <= 0 {
		limit = defaultReviewMaxBatchSize
	}
	for _, ev := range m.events {
		if ev.Seq <= afterSeq {
			continue
		}
		if !slotMatchesScope(scope, ev.Subject, ev.Slot) {
			continue
		}
		resp.Events = append(resp.Events, cloneEvent(ev))
		if len(resp.Events) >= limit {
			resp.Truncated = true
			resp.HighWaterCursor = ev.Cursor
			resp.HighWaterSeq = ev.Seq
			break
		}
	}
	return resp, nil
}

func (m *MemoryReviewPort) SnapshotReviews(ctx context.Context, scope ReviewScope) (ReviewSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return ReviewSnapshot{}, err
	}
	if err := scope.Validate(); err != nil {
		return ReviewSnapshot{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.caps.SnapshotReviews {
		return ReviewSnapshot{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "SnapshotReviews unsupported")
	}

	snap := ReviewSnapshot{
		Schema:          SchemaReviewSnapshotV1,
		Scope:           scope,
		HighWaterCursor: FormatReviewCursorSeq(m.nextSeq),
		HighWaterSeq:    m.nextSeq,
		CapturedAt:      m.clock.Now().UTC(),
		Redacted:        true,
	}
	for _, rec := range m.slots {
		if !slotMatchesScope(scope, rec.proj.Subject, rec.proj.Slot) {
			continue
		}
		snap.Slots = append(snap.Slots, cloneSlotProjection(rec.proj))
	}
	slices.SortFunc(snap.Slots, func(a, b ReviewSlotProjection) int {
		ka := slotMapKey(a.Subject, a.Slot.SlotID)
		kb := slotMapKey(b.Subject, b.Slot.SlotID)
		if ka < kb {
			return -1
		}
		if ka > kb {
			return 1
		}
		return 0
	})
	for _, job := range m.jobs {
		snap.Jobs = append(snap.Jobs, job)
	}
	slices.SortFunc(snap.Jobs, func(a, b BuildBrokerJobRef) int {
		if a.JobID < b.JobID {
			return -1
		}
		if a.JobID > b.JobID {
			return 1
		}
		return 0
	})
	return snap, nil
}

func (m *MemoryReviewPort) RepairPendingSlot(ctx context.Context, req RepairPendingSlotRequest) (RepairPendingSlotResult, error) {
	if err := ctx.Err(); err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, err
	}
	if err := req.Validate(); err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, err
	}
	canonDig, err := req.CanonicalDigest()
	if err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, err
	}

	m.mu.Lock()
	if !m.caps.ConditionalRepair {
		m.mu.Unlock()
		return RepairPendingSlotResult{EffectKey: req.EffectKey, CanonicalDigest: canonDig, Outcome: RepairBlocked, BlockedReason: "conditional repair disabled by ReviewPortCapabilities"},
			contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "conditional slot repair disabled")
	}
	if m.onRepair != nil {
		hook := m.onRepair
		m.mu.Unlock()
		if res, handled, hookErr := hook(req); handled {
			return res, hookErr
		}
		m.mu.Lock()
	}
	defer m.mu.Unlock()

	if prev, ok := m.repairs[req.EffectKey]; ok {
		if prev.canonicalDigest != canonDig || prev.scope.SwarmID != req.Scope.SwarmID {
			return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairBlocked},
				contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
					fmt.Sprintf("repair effect_key %q reused with conflicting canonical request", req.EffectKey))
		}
		if m.injectAmbig {
			m.injectAmbig = false
			return RepairPendingSlotResult{EffectKey: req.EffectKey, CanonicalDigest: canonDig, Outcome: RepairUnknown},
				contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "injected ambiguous repair reply")
		}
		return prev.result, nil
	}

	now := m.clock.Now().UTC()
	k := slotMapKey(req.Subject, req.Slot.SlotID)
	rec, ok := m.slots[k]
	var res RepairPendingSlotResult
	if !ok {
		res = RepairPendingSlotResult{
			EffectKey:       req.EffectKey,
			CanonicalDigest: canonDig,
			Outcome:         RepairSuperseded,
			SlotStatus:      SlotSuperseded,
			BlockedReason:   "slot or subject generation no longer current",
			ReasonRef:       req.ReasonRef,
			RecordedAt:      now,
		}
	} else {
		p := &rec.proj
		switch {
		case p.Subject.StageTerminal || p.Subject.Settled || p.Status == SlotSettled:
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairAlreadyFilled,
				SlotStatus:      p.Status,
				Epoch:           p.Epoch,
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		case len(p.SatisfiedVerdicts) > 0 || p.Status == SlotFilled:
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairAlreadyFilled,
				SlotStatus:      SlotFilled,
				Epoch:           p.Epoch,
				AssignmentID:    assignmentIDOf(p.CurrentAssignment),
				ReviewerID:      reviewerNameOf(p.CurrentAssignment),
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		case len(p.Dissents) > 0 || p.Status == SlotDissentHeld || p.Status == SlotRevoked || len(p.Revocations) > 0:
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairBlocked,
				SlotStatus:      p.Status,
				Epoch:           p.Epoch,
				BlockedReason:   "safety hold active due to dissent or revocation",
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		case strings.TrimSpace(req.SubjectDigest) != "" && p.Subject.SubjectDigest != "" && strings.TrimSpace(req.SubjectDigest) != p.Subject.SubjectDigest:
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairSuperseded,
				SlotStatus:      SlotSuperseded,
				Epoch:           p.Epoch,
				AssignmentID:    assignmentIDOf(p.CurrentAssignment),
				BlockedReason:   fmt.Sprintf("subject_digest=%q != expected=%q", p.Subject.SubjectDigest, req.SubjectDigest),
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		case p.Status == SlotSuperseded || p.Epoch != req.ExpectedEpoch:
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairSuperseded,
				SlotStatus:      p.Status,
				Epoch:           p.Epoch,
				AssignmentID:    assignmentIDOf(p.CurrentAssignment),
				BlockedReason:   fmt.Sprintf("slot epoch=%d != expected=%d", p.Epoch, req.ExpectedEpoch),
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		case assignmentIDOf(p.CurrentAssignment) != strings.TrimSpace(req.ExpectedAssignment):
			res = RepairPendingSlotResult{
				EffectKey:       req.EffectKey,
				CanonicalDigest: canonDig,
				Outcome:         RepairSuperseded,
				SlotStatus:      p.Status,
				Epoch:           p.Epoch,
				AssignmentID:    assignmentIDOf(p.CurrentAssignment),
				BlockedReason:   fmt.Sprintf("assignment=%q != expected=%q", assignmentIDOf(p.CurrentAssignment), req.ExpectedAssignment),
				ReasonRef:       req.ReasonRef,
				RecordedAt:      now,
			}
		default:
			replacement, blockReason := m.selectReplacementLocked(p)
			if blockReason != "" {
				res = RepairPendingSlotResult{
					EffectKey:       req.EffectKey,
					CanonicalDigest: canonDig,
					Outcome:         RepairBlocked,
					SlotStatus:      SlotBlocked,
					Epoch:           p.Epoch,
					BlockedReason:   blockReason,
					ReasonRef:       req.ReasonRef,
					RecordedAt:      now,
				}
				p.Status = SlotBlocked
				p.BlockedReason = blockReason
			} else {
				newEpoch := p.Epoch + 1
				newAssignID := fmt.Sprintf("assign-%s-ep%d", req.Slot.SlotID, newEpoch)
				prevAssignID := assignmentIDOf(p.CurrentAssignment)
				prevReviewer := reviewerNameOf(p.CurrentAssignment)
				reasonCode := strings.TrimSpace(req.ReasonCode)
				if prevReviewer != "" && (reasonCode == "" ||
					reasonCode == RepairReasonConfirmedTerminalLoss ||
					reasonCode == RepairReasonAuthorizedRevocation ||
					(p.CurrentAssignment != nil && (p.CurrentAssignment.LossConfirmed || p.CurrentAssignment.RevocationConfirmed))) {
					m.markDisqualifiedLocked(p.Subject, prevReviewer)
				}
				p.Epoch = newEpoch
				p.Status = SlotPending
				p.BlockedReason = ""
				p.CurrentAssignment = &ReviewAssignment{
					AssignmentID:           newAssignID,
					Epoch:                  newEpoch,
					Reviewer:               replacement,
					State:                  AssignmentAssigned,
					AssignedAt:             now,
					ReasonRef:              req.ReasonRef,
					SupersedesAssignmentID: prevAssignID,
				}
				p.UpdatedAt = now
				receiptDig, _ := contract.CanonicalDigest(map[string]any{
					"effect_key":    req.EffectKey,
					"epoch":         newEpoch,
					"assignment_id": newAssignID,
					"reviewer":      replacement.MemberName,
				})
				res = RepairPendingSlotResult{
					EffectKey:       req.EffectKey,
					CanonicalDigest: canonDig,
					Outcome:         RepairApplied,
					SlotStatus:      SlotPending,
					Epoch:           newEpoch,
					AssignmentID:    newAssignID,
					ReviewerID:      replacement.MemberName,
					ReceiptDigest:   string(receiptDig),
					ReasonRef:       req.ReasonRef,
					RecordedAt:      now,
				}
				_, _ = m.recordEventLocked(ReviewEvent{
					Kind:       EventRepairApplied,
					Scope:      req.Scope,
					Subject:    p.Subject,
					Slot:       p.Slot,
					Epoch:      newEpoch,
					SlotStatus: SlotPending,
					Assignment: p.CurrentAssignment,
					ReasonCode: reasonCode,
					ReasonRef:  req.ReasonRef,
				})
			}
		}
	}

	m.repairs[req.EffectKey] = storedRepairRecord{
		scope:           req.Scope,
		canonicalDigest: canonDig,
		result:          res,
	}
	if m.injectAmbig {
		m.injectAmbig = false
		return RepairPendingSlotResult{EffectKey: req.EffectKey, CanonicalDigest: canonDig, Outcome: RepairUnknown},
			contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "injected ambiguous repair reply after durable commit")
	}
	return res, nil
}

func (m *MemoryReviewPort) selectReplacementLocked(p *ReviewSlotProjection) (ReviewerIdentity, string) {
	if p.Slot.GuidedPin || p.Slot.PinnedReviewer != "" {
		return ReviewerIdentity{}, "slot carries explicit reviewer or guided pin; substitution refused without approval"
	}
	curName := reviewerNameOf(p.CurrentAssignment)
	subKey := subjectMapKey(p.Subject)
	disq := m.disqualified[subKey]
	activeSibling := make(map[string]bool)
	for _, rec := range m.slots {
		if subjectMapKey(rec.proj.Subject) != subKey || rec.proj.Slot.SlotID == p.Slot.SlotID {
			continue
		}
		if name := reviewerNameOf(rec.proj.CurrentAssignment); name != "" {
			activeSibling[name] = true
		}
	}
	for _, cand := range p.CandidateReplacements {
		if !cand.Eligible || !cand.Active || cand.MemberName == "" || cand.MemberName == curName {
			continue
		}
		if disq[cand.MemberName] || activeSibling[cand.MemberName] {
			continue
		}
		if p.Slot.RequiredFamily != "" && cand.ModelFamily != p.Slot.RequiredFamily {
			continue
		}
		return cand, ""
	}
	return ReviewerIdentity{}, "no eligible replacement reviewer satisfies slot constraints"
}

func assignmentIDOf(a *ReviewAssignment) string {
	if a == nil {
		return ""
	}
	return a.AssignmentID
}

func reviewerNameOf(a *ReviewAssignment) string {
	if a == nil {
		return ""
	}
	return a.Reviewer.MemberName
}

func (m *MemoryReviewPort) LookupRepair(ctx context.Context, scope ReviewScope, effectKey string, expectedCanonicalDigest string) (RepairLookupResult, error) {
	if err := ctx.Err(); err != nil {
		return RepairLookupResult{}, err
	}
	if err := scope.Validate(); err != nil {
		return RepairLookupResult{}, err
	}
	if err := validatePortToken("effect_key", effectKey, maxReviewIDBytes); err != nil {
		return RepairLookupResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.caps.LookupByEffectKey {
		return RepairLookupResult{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "LookupRepair unsupported")
	}
	rec, ok := m.repairs[effectKey]
	if !ok {
		return RepairLookupResult{Found: false, EffectKey: effectKey}, nil
	}
	if rec.scope.SwarmID != scope.SwarmID {
		return RepairLookupResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonAudienceMismatch, "repair effect_key belongs to different swarm scope")
	}
	if expectedCanonicalDigest != "" && rec.canonicalDigest != expectedCanonicalDigest {
		return RepairLookupResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("repair %q canonical digest mismatch: stored=%q expected=%q", effectKey, rec.canonicalDigest, expectedCanonicalDigest))
	}
	copied := rec.result
	return RepairLookupResult{
		Found:           true,
		EffectKey:       effectKey,
		CanonicalDigest: rec.canonicalDigest,
		Result:          &copied,
	}, nil
}

func cloneAssignment(a *ReviewAssignment) *ReviewAssignment {
	if a == nil {
		return nil
	}
	cp := *a
	if a.LastHeartbeatAt != nil {
		t := *a.LastHeartbeatAt
		cp.LastHeartbeatAt = &t
	}
	if a.Job != nil {
		j := *a.Job
		cp.Job = &j
	}
	return &cp
}

func cloneVerdict(v *ReviewVerdict) ReviewVerdict {
	if v == nil {
		return ReviewVerdict{}
	}
	cp := *v
	if v.SignedReview != nil {
		sr := *v.SignedReview
		sr.Signature = slices.Clone(v.SignedReview.Signature)
		cp.SignedReview = &sr
	}
	cp.SignerPublicKey.Signing = slices.Clone(v.SignerPublicKey.Signing)
	cp.SignerPublicKey.Encryption = slices.Clone(v.SignerPublicKey.Encryption)
	return cp
}

func cloneEvent(ev ReviewEvent) ReviewEvent {
	cp := ev
	cp.Subject.DependencyRefs = slices.Clone(ev.Subject.DependencyRefs)
	cp.CandidateReplacements = slices.Clone(ev.CandidateReplacements)
	cp.Assignment = cloneAssignment(ev.Assignment)
	if ev.Job != nil {
		j := *ev.Job
		cp.Job = &j
	}
	if ev.Verdict != nil {
		v := cloneVerdict(ev.Verdict)
		cp.Verdict = &v
	}
	return cp
}

func appendUniquePortVerdict(dst *[]ReviewVerdict, v ReviewVerdict) {
	for i := range *dst {
		if (*dst)[i].VerdictID == v.VerdictID {
			(*dst)[i] = v
			return
		}
	}
	*dst = append(*dst, v)
}

func cloneSlotProjection(p ReviewSlotProjection) ReviewSlotProjection {
	cp := p
	cp.Subject.DependencyRefs = slices.Clone(p.Subject.DependencyRefs)
	cp.CurrentAssignment = cloneAssignment(p.CurrentAssignment)
	if p.ActiveJob != nil {
		j := *p.ActiveJob
		cp.ActiveJob = &j
	}
	cp.SatisfiedVerdicts = slices.Clone(p.SatisfiedVerdicts)
	cp.Dissents = slices.Clone(p.Dissents)
	cp.Revocations = slices.Clone(p.Revocations)
	cp.RepeatAttestations = slices.Clone(p.RepeatAttestations)
	cp.CandidateReplacements = slices.Clone(p.CandidateReplacements)
	cp.KnownExecutions = slices.Clone(p.KnownExecutions)
	return cp
}

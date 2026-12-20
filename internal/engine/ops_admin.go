package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/maintenance"
)

const (
	runtimeKeyLastSweepAt       = "last_sweep_at"
	runtimeKeyApplyQuarantinePf = "apply_quarantine:"
)

var (
	reEngineBearer = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reEngineKVSec  = regexp.MustCompile(`(?i)\b(secret|token|password|passwd|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	reEnginePEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
)

func sanitizeAuditText(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 200
	}
	s := reEnginePEM.ReplaceAllString(raw, "[REDACTED_KEY]")
	s = reEngineBearer.ReplaceAllString(s, "$1 [REDACTED]")
	s = reEngineKVSec.ReplaceAllString(s, "$1$2[REDACTED]")
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		out = strings.TrimSpace(out[:maxLen])
	}
	return out
}

// Clock exposes the Engine's injected deterministic clock.
func (e *Engine) Clock() contract.Clock { return e.clock }

// PolicyDigest returns the Engine's pinned authorization policy digest.
func (e *Engine) PolicyDigest() contract.Digest { return e.policyDigest }

// ManagedGraphs returns a defensive copy of the Engine's registered Vestigium graphs.
func (e *Engine) ManagedGraphs() map[string]contract.GraphRef {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]contract.GraphRef, len(e.graphs))
	maps.Copy(out, e.graphs)
	return out
}

// DiskFreeBytes reports available free bytes on the store filesystem using the
// configured DiskFreeFn (or platform statfs).
func (e *Engine) DiskFreeBytes() (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.diskFreeBytesLocked()
}

func (e *Engine) diskFreeBytesLocked() (uint64, error) {
	if e.store == nil {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "engine store is closed")
	}
	fn := e.diskFreeFn
	if fn == nil {
		fn = engineDiskFreeBytes
	}
	return fn(e.store.Path())
}

// JournalBytes computes the exact canonical byte footprint of all committed
// journal envelopes incrementally (matching SQLite's LENGTH(envelope_json)).
func (e *Engine) JournalBytes(ctx context.Context) (int64, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.journalBytesLocked(ctx)
}

func (e *Engine) journalBytesLocked(ctx context.Context) (int64, error) {
	if e.store == nil {
		return 0, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "engine store is closed")
	}
	for {
		batch, err := e.store.ReadJournal(ctx, e.journalBytesSeq, 500)
		if err != nil {
			return 0, err
		}
		if len(batch) == 0 {
			break
		}
		for _, rec := range batch {
			raw, cerr := contract.CanonicalizeValue(rec.Event)
			if cerr != nil {
				return 0, cerr
			}
			e.journalBytesSum += int64(len(raw))
			e.journalBytesSeq = rec.Seq
		}
		if len(batch) < 500 {
			break
		}
	}
	return e.journalBytesSum, nil
}

func (e *Engine) isDiskLowLocked() (bool, uint64, error) {
	if e.minDiskFreeBytes == 0 {
		return false, 0, nil
	}
	free, err := e.diskFreeBytesLocked()
	if err != nil {
		return true, 0, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "disk headroom check failed", err)
	}
	if free < e.minDiskFreeBytes {
		return true, free, nil
	}
	return false, free, nil
}

// checkExternalIngressHeadroomLocked enforces MinDiskFreeBytes and (when using
// an externally supplied store) MaxJournalBytes on genuinely new external
// ingress while preserving completion headroom for internal facts, decisions,
// cancellations, and idempotent duplicates (C14, C15).
func (e *Engine) checkExternalIngressHeadroomLocked(ctx context.Context, payloadBytes int, existingKey contract.Key) error {
	if low, free, err := e.isDiskLowLocked(); err != nil {
		return err
	} else if low {
		return contract.NewError(contract.ErrKindPermanent, contract.ReasonDiskFull,
			fmt.Sprintf("disk free bytes %d below required headroom %d; rejecting new external ingress", free, e.minDiskFreeBytes))
	}
	if e.maxJournalBytes > 0 && !e.ownsStore {
		cur, err := e.journalBytesLocked(ctx)
		if err != nil {
			return err
		}
		if cur+int64(payloadBytes) > e.maxJournalBytes {
			// Permit idempotent duplicate redeliveries & conflict audits even when full (C01, C14).
			if existingKey != "" {
				exists, eerr := e.journalContainsEventKeyLocked(ctx, existingKey)
				if eerr != nil {
					return eerr
				}
				if exists {
					return nil
				}
			}
			return contract.NewError(contract.ErrKindTransient, contract.ReasonOverloaded,
				fmt.Sprintf("journal byte limit %d reached (%d bytes); rejecting external ingress", e.maxJournalBytes, cur))
		}
	}
	return nil
}

func (e *Engine) journalContainsEventKeyLocked(ctx context.Context, evKey contract.Key) (bool, error) {
	var after uint64
	for {
		batch, err := e.store.ReadJournal(ctx, after, 500)
		if err != nil {
			return false, err
		}
		if len(batch) == 0 {
			return false, nil
		}
		for _, rec := range batch {
			if rec.EventKey == evKey {
				return true, nil
			}
			after = rec.Seq
		}
		if len(batch) < 500 {
			return false, nil
		}
	}
}

func (e *Engine) recordSweepAtLocked(ctx context.Context, at time.Time) error {
	u := at.UTC()
	e.lastSweepAt = &u
	if e.readOnly || e.store == nil {
		return nil
	}
	return e.store.SetRuntimeState(ctx, runtimeKeyLastSweepAt, contract.FormatUTC(u), u)
}

func (e *Engine) loadLastSweepAtLocked(ctx context.Context) (*time.Time, error) {
	if e.lastSweepAt != nil {
		u := e.lastSweepAt.UTC()
		return &u, nil
	}
	if e.store == nil {
		return nil, nil
	}
	raw, ok, err := e.store.GetRuntimeState(ctx, runtimeKeyLastSweepAt)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	parsed, perr := contract.ParseUTC(raw)
	if perr != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode last_sweep_at", perr)
	}
	u := parsed.UTC()
	e.lastSweepAt = &u
	return &u, nil
}

// BackupTo creates an authorized, consistent SQLite snapshot at destPath via
// VACUUM INTO and annotates the returned BackupManifest with registry digest
// and registered graph epochs (C15).
func (e *Engine) BackupTo(ctx context.Context, destPath, operator, justification string) (contract.BackupManifest, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.store == nil {
		return contract.BackupManifest{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "engine store is closed")
	}
	op := strings.TrimSpace(operator)
	if op == "" {
		op = e.principal
	}
	if e.authz != nil && e.namespace != "" {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    op,
			Capability:   contract.CapAdminister,
			Namespace:    e.namespace,
			PolicyDigest: e.policyDigest,
		}); err != nil {
			return contract.BackupManifest{}, err
		}
	}

	manifest, err := e.store.Backup(ctx, destPath)
	if err != nil {
		return contract.BackupManifest{}, err
	}
	manifest.RegistryDigest = e.regDigest
	if len(e.graphs) > 0 {
		manifest.GraphEpochs = make(map[string]uint64, len(e.graphs))
		for gid, ref := range e.graphs {
			ep := ref.Epoch
			if ep == 0 {
				ep = 1
			}
			manifest.GraphEpochs[gid] = ep
		}
	}
	if !e.readOnly {
		detail := sanitizeAuditText(justification, 160)
		if detail == "" {
			detail = "sqlite backup created"
		}
		if err := e.store.AppendAudit(ctx, contract.AuditRecord{
			Namespace:  e.namespace,
			Principal:  op,
			Action:     "backup_created",
			SubjectKey: string(manifest.DatabaseSHA256),
			Reason:     contract.ReasonOperatorResolution,
			Detail:     detail,
			RecordedAt: e.clock.Now().UTC(),
		}); err != nil {
			return contract.BackupManifest{}, err
		}
	}
	return manifest, nil
}

// Status returns complete bounded-cardinality operational telemetry with zero
// dynamic IDs, secrets, or raw payloads in metric keys (docs/operations.md §Runbook 4, C14).
func (e *Engine) Status(ctx context.Context) (contract.StatusReport, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.clock.Now().UTC()
	paused, err := e.isPausedLocked(ctx)
	if err != nil {
		return contract.StatusReport{}, err
	}
	seq, err := e.store.LatestSeq(ctx)
	if err != nil {
		return contract.StatusReport{}, err
	}
	pendDelivs, err := e.store.ListPendingDeliveries(ctx, now, 1000)
	if err != nil {
		return contract.StatusReport{}, err
	}
	var oldestDelAge int64
	if len(pendDelivs) > 0 {
		oldest := pendDelivs[0].CreatedAt
		for _, d := range pendDelivs[1:] {
			if !d.CreatedAt.IsZero() && d.CreatedAt.Before(oldest) {
				oldest = d.CreatedAt
			}
		}
		if !oldest.IsZero() && now.After(oldest) {
			oldestDelAge = int64(now.Sub(oldest).Seconds())
		}
	}

	farFuture := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	pendingEffects, err := e.store.ListEffectsByStatus(ctx, contract.EffectPending, farFuture, 10000)
	if err != nil {
		return contract.StatusReport{}, err
	}
	unresolved, err := e.store.ListUnresolvedEffects(ctx)
	if err != nil {
		return contract.StatusReport{}, err
	}
	byStatus := map[string]int{
		string(contract.EffectPending):    len(pendingEffects),
		string(contract.EffectSending):    0,
		string(contract.EffectSubmitted):  0,
		string(contract.EffectRunning):    0,
		string(contract.EffectAccepted):   0,
		string(contract.EffectCompleted):  0,
		string(contract.EffectRejected):   0,
		string(contract.EffectFailed):     0,
		string(contract.EffectCancelled):  0,
		string(contract.EffectSuperseded): 0,
		string(contract.EffectUnknown):    0,
	}
	activeSlots := 0
	unknownCount := 0
	for _, u := range unresolved {
		byStatus[string(u.Status)]++
		activeSlots++
		if u.Status == contract.EffectUnknown {
			unknownCount++
		}
	}
	for _, termSt := range []contract.EffectStatus{
		contract.EffectAccepted,
		contract.EffectCompleted,
		contract.EffectRejected,
		contract.EffectFailed,
		contract.EffectCancelled,
		contract.EffectSuperseded,
	} {
		rows, lerr := e.store.ListEffectsByStatus(ctx, termSt, farFuture, 10000)
		if lerr != nil {
			return contract.StatusReport{}, lerr
		}
		byStatus[string(termSt)] = len(rows)
	}
	supersededCount := byStatus[string(contract.EffectSuperseded)]

	dls, err := e.store.ListDeadLetters(ctx, e.namespace, 10000)
	if err != nil {
		return contract.StatusReport{}, err
	}

	dueTimers, err := e.store.ListDueTimers(ctx, now, 1000)
	if err != nil {
		return contract.StatusReport{}, err
	}
	var timerLateS int64
	for _, dt := range dueTimers {
		if now.After(dt.DueAt) {
			if s := int64(now.Sub(dt.DueAt).Seconds()); s > timerLateS {
				timerLateS = s
			}
		}
	}

	// Compute MaxStaleAgeS and superseded repair counts across registered graphs.
	var maxStaleAgeS int64
	graphIDs := sortedGraphIDs(e.graphs)
	for _, gid := range graphIDs {
		ref := e.graphs[gid]
		ns := ref.Namespace
		if ns == "" {
			ns = e.namespace
		}
		ep := ref.Epoch
		if ep == 0 {
			ep = 1
		}
		obsMap, oerr := e.store.ListObservations(ctx, ns, gid, ep)
		if oerr != nil {
			return contract.StatusReport{}, oerr
		}
		for _, cv := range obsMap {
			if !cv.Stale && !cv.Expired {
				continue
			}
			var ageS int64
			if cv.Expired && !cv.Expiry.IsZero() && now.After(cv.Expiry) {
				ageS = int64(now.Sub(cv.Expiry).Seconds())
			} else if !cv.UpdatedAt.IsZero() && now.After(cv.UpdatedAt) {
				ageS = int64(now.Sub(cv.UpdatedAt).Seconds())
			}
			if ageS > maxStaleAgeS {
				maxStaleAgeS = ageS
			}
		}
		repairs, rerr := e.store.ListRepairs(ctx, ns, gid, ep)
		if rerr != nil {
			return contract.StatusReport{}, rerr
		}
		for _, r := range repairs {
			if r.Status == maintenance.RepairSuperseded {
				supersededCount++
			}
		}
	}

	lastSweep, err := e.loadLastSweepAtLocked(ctx)
	if err != nil {
		return contract.StatusReport{}, err
	}

	diskGuardCap := "disabled"
	if e.minDiskFreeBytes > 0 {
		diskGuardCap = "enabled"
	}
	var diskFree uint64
	if free, derr := e.diskFreeBytesLocked(); derr == nil {
		diskFree = free
	} else if !contract.IsKind(derr, contract.ErrKindUnsupported) {
		diskGuardCap = "degraded"
	}
	journalGuardCap := "disabled"
	if e.maxJournalBytes > 0 {
		journalGuardCap = "enabled"
	}
	maintCap := "disabled"
	if e.planner != nil || len(e.graphs) > 0 {
		maintCap = "enabled"
	}
	caps := map[string]string{
		"verify":        string(contract.VerifyAccepted),
		"mode":          "local",
		"disk_guard":    diskGuardCap,
		"journal_guard": journalGuardCap,
		"maintenance":   maintCap,
	}

	return contract.StatusReport{
		Paused:             paused,
		JournalWatermark:   seq,
		PendingDeliveries:  len(pendDelivs),
		OldestDeliveryAgeS: oldestDelAge,
		QueueDepth:         len(pendingEffects),
		ActiveSlots:        activeSlots,
		UnknownEffects:     unknownCount,
		DeadLetters:        len(dls),
		SupersededCount:    supersededCount,
		MaxStaleAgeS:       maxStaleAgeS,
		TimerLatenessS:     timerLateS,
		LastSweepAt:        lastSweep,
		EvaluatedAt:        now,
		DiskFreeBytes:      diskFree,
		EffectsByStatus:    byStatus,
		Capabilities:       caps,
	}, nil
}

// Resolve reconciles either an EffectUnknown external effect (for workflow steps
// or maintenance repairs) or an apply_unknown / quarantined Vestigium apply
// intent. Never accepts forged or unverified success overrides (C07, C14, docs/operations.md).
func (e *Engine) Resolve(ctx context.Context, res contract.OperatorResolution) error {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot resolve on read-only engine")
	}
	res.Operator = strings.TrimSpace(res.Operator)
	res.Justification = sanitizeAuditText(res.Justification, 200)
	if res.Operator == "" || res.Justification == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "operator resolution requires non-empty operator and justification")
	}
	if res.EffectKey == "" && res.ApplyKey == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "operator resolution requires either effect_key or apply_key")
	}
	if res.EffectKey != "" && res.ApplyKey != "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "operator resolution cannot specify both effect_key and apply_key")
	}

	if res.ApplyKey != "" {
		return e.resolveApplyIntentLocked(ctx, res)
	}
	return e.resolveUnknownEffectLocked(ctx, res)
}

func (e *Engine) resolveApplyIntentLocked(ctx context.Context, res contract.OperatorResolution) error {
	if err := contract.ValidateKey(res.ApplyKey); err != nil {
		return err
	}
	if e.authz == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "engine authorizer is not configured")
	}
	if e.applier == nil {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "apply intent resolution requires configured Vestigium applier")
	}

	ref, claimID, repairKey, err := e.locateApplyIntentTargetLocked(ctx, res.ApplyKey)
	if err != nil {
		return err
	}
	if err := e.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    res.Operator,
		Capability:   contract.CapAdminister,
		Namespace:    ref.Namespace,
		GraphID:      ref.GraphID,
		PolicyDigest: e.policyDigest,
	}); err != nil {
		return err
	}

	var receiptRef string
	if res.Evidence != nil {
		receiptRef = strings.TrimSpace(res.Evidence.ReceiptRef)
	}
	out, err := e.applier.ResolveIntent(ctx, ref, claimID, apply.OperatorResolveRequest{
		ApplyKey:      res.ApplyKey,
		TargetStatus:  contract.ApplyStatus(res.TargetStatus),
		Operator:      res.Operator,
		Justification: res.Justification,
		ReceiptRef:    receiptRef,
	})
	if err != nil {
		return err
	}

	now := res.ResolvedAt
	if now.IsZero() {
		now = e.clock.Now().UTC()
	} else {
		now = now.UTC()
	}
	if repairKey != "" && e.planner != nil {
		repStatus := maintenance.RepairSuperseded
		if out.Status == contract.ApplyPostimageObserved {
			repStatus = maintenance.RepairSucceeded
		}
		if _, err := e.planner.RecordRepairOutcome(ctx, ref.Namespace, ref.GraphID, ref.Epoch, repairKey, repStatus, contract.ReasonOperatorResolution, now); err != nil {
			return err
		}
		if _, _, err := e.reconcileGraphLocked(ctx, ref.GraphID, now); err != nil {
			return err
		}
	}
	_, err = e.drainLocked(ctx)
	return err
}

func (e *Engine) locateApplyIntentTargetLocked(ctx context.Context, applyKey contract.Key) (contract.GraphRef, string, contract.Key, error) {
	unresolved, err := e.store.ListUnresolvedApplyIntents(ctx, e.namespace, "")
	if err != nil {
		return contract.GraphRef{}, "", "", err
	}
	for _, row := range unresolved {
		if row.ApplyKey == applyKey {
			ref, ok := e.graphs[row.GraphID]
			if !ok {
				ref = row.Intent.Graph
			}
			if ref.Namespace == "" {
				ref.Namespace = row.Namespace
			}
			if ref.Epoch == 0 {
				ref.Epoch = row.GraphEpoch
			}
			return ref, row.ClaimID, row.RepairKey, nil
		}
	}

	// Fallback: search quarantined target markers on registered graphs so
	// quarantined apply intents can be resolved cleanly by apply_key.
	for _, gid := range sortedGraphIDs(e.graphs) {
		ref := e.graphs[gid]
		ns := ref.Namespace
		if ns == "" {
			ns = e.namespace
		}
		ep := ref.Epoch
		if ep == 0 {
			ep = 1
		}
		claimIDs := make(map[string]struct{})
		obsMap, oerr := e.store.ListObservations(ctx, ns, gid, ep)
		if oerr != nil {
			return contract.GraphRef{}, "", "", oerr
		}
		for cid := range obsMap {
			claimIDs[cid] = struct{}{}
		}
		repairs, rerr := e.store.ListRepairs(ctx, ns, gid, ep)
		if rerr != nil {
			return contract.GraphRef{}, "", "", rerr
		}
		for _, r := range repairs {
			claimIDs[r.ClaimID] = struct{}{}
		}
		cids := make([]string, 0, len(claimIDs))
		for cid := range claimIDs {
			cids = append(cids, cid)
		}
		slices.Sort(cids)
		for _, cid := range cids {
			raw, ok, serr := e.store.GetRuntimeState(ctx, runtimeKeyApplyQuarantinePf+ns+":"+gid+":"+cid)
			if serr != nil {
				return contract.GraphRef{}, "", "", serr
			}
			if !ok || raw == "" {
				continue
			}
			var marker struct {
				ApplyKey  contract.Key `json:"apply_key"`
				RepairKey contract.Key `json:"repair_key"`
			}
			if jerr := json.Unmarshal([]byte(raw), &marker); jerr != nil {
				return contract.GraphRef{}, "", "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
					fmt.Sprintf("decode apply_quarantine marker for %s/%s", gid, cid), jerr)
			}
			if marker.ApplyKey == applyKey {
				return ref, cid, marker.RepairKey, nil
			}
		}
	}
	return contract.GraphRef{}, "", "", contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
		fmt.Sprintf("unresolved or quarantined apply intent %s not found", applyKey))
}

func (e *Engine) resolveUnknownEffectLocked(ctx context.Context, res contract.OperatorResolution) error {
	if err := contract.ValidateKey(res.EffectKey); err != nil {
		return err
	}
	switch contract.EffectStatus(res.TargetStatus) {
	case contract.EffectAccepted, contract.EffectFailed, contract.EffectCancelled, contract.EffectRejected:
	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTransition,
			fmt.Sprintf("unsupported operator resolution target_status %q", res.TargetStatus))
	}

	rec, ok, err := e.store.GetEffect(ctx, res.EffectKey)
	if err != nil {
		return err
	}
	if !ok {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("effect %s not found", res.EffectKey))
	}
	if e.authz == nil {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "engine authorizer is not configured")
	}
	if err := e.authz.Authorize(ctx, contract.AuthzRequest{
		Principal:    res.Operator,
		Capability:   contract.CapAdminister,
		Namespace:    rec.Namespace,
		PolicyDigest: e.policyDigest,
	}); err != nil {
		return err
	}
	if rec.Status.IsTerminal() {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonLateAfterTerminal,
			fmt.Sprintf("effect %s is already in immutable terminal state %q", rec.EffectKey, rec.Status))
	}
	if rec.Status != contract.EffectUnknown {
		return contract.NewError(contract.ErrKindConflict, contract.ReasonInvalidTransition,
			fmt.Sprintf("resolve applies only to unknown effects, got status %q", rec.Status))
	}

	// Verify ownership (workflow instance OR maintenance repair) BEFORE mutating effects.
	st, hasWF, err := e.store.GetInstance(ctx, rec.RunKey)
	if err != nil {
		return err
	}
	var wf contract.WorkflowSpec
	var targets map[string]contract.TargetSpec
	var meta repairMeta
	var hasRepair bool
	if hasWF {
		wf, targets, err = e.loadWorkflowAndTargetsLocked(ctx, st)
		if err != nil {
			return err
		}
	} else {
		meta, hasRepair, err = loadRepairMeta(ctx, e.store, rec.Namespace, rec.EffectKey)
		if err != nil {
			return err
		}
		if !hasRepair {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound,
				fmt.Sprintf("workflow %s (or maintenance repair) not found for effect %s", rec.RunKey, res.EffectKey))
		}
	}

	// Anti-forgery gate for TargetStatus == accepted: never allow free-form or
	// forged Evidence; verify against the registered executor whenever available.
	var verifiedObs *contract.Observation
	if contract.EffectStatus(res.TargetStatus) == contract.EffectAccepted {
		verifiedEv, obs, verr := e.verifyOperatorAcceptedEvidenceLocked(ctx, rec, res.Evidence)
		if verr != nil {
			return verr
		}
		res.Evidence = verifiedEv
		verifiedObs = obs
	}

	e.suppressNextNotice(res.EffectKey)
	if err := e.dispatcher.ResolveUnknown(ctx, res); err != nil {
		e.clearSuppressedNotice(res.EffectKey)
		return err
	}
	if _, _, ferr := e.flushNoticesCountLocked(ctx); ferr != nil {
		return ferr
	}

	now := res.ResolvedAt
	if now.IsZero() {
		now = e.clock.Now().UTC()
	} else {
		now = now.UTC()
	}

	if hasRepair && !hasWF {
		notice := dispatch.OutcomeNotice{
			EffectKey:   res.EffectKey,
			RunKey:      rec.RunKey,
			Namespace:   rec.Namespace,
			StepID:      rec.StepID,
			Iteration:   rec.Iteration,
			Attempt:     rec.Attempt,
			Handle:      rec.Handle,
			Status:      contract.EffectStatus(res.TargetStatus),
			Reason:      contract.ReasonOperatorResolution,
			Observation: verifiedObs,
			Evidence:    res.Evidence,
			ObservedAt:  now,
		}
		if res.Evidence != nil && notice.Handle == "" {
			notice.Handle = res.Evidence.Handle
		}
		if _, err := e.applyMaintenanceOutcomeLocked(ctx, notice, meta); err != nil {
			return err
		}
		_, err = e.drainLocked(ctx)
		return err
	}

	var in contract.ReducerInput
	if res.TargetStatus == string(contract.EffectRejected) {
		in = contract.ReducerInput{
			Kind:         contract.InputEffectObservation,
			Now:          now,
			PolicyDigest: e.policyDigest,
			Definition:   wf,
			Targets:      targets,
			EffectKey:    res.EffectKey,
			StepID:       rec.StepID,
			Iteration:    rec.Iteration,
			Attempt:      rec.Attempt,
			Observation: &contract.Observation{
				EffectKey:  res.EffectKey,
				Handle:     rec.Handle,
				Status:     contract.EffectRejected,
				Reason:     contract.ReasonOperatorResolution,
				ObservedAt: now,
			},
		}
	} else {
		in = contract.ReducerInput{
			Kind:               contract.InputOperatorResolve,
			Now:                now,
			PolicyDigest:       e.policyDigest,
			Definition:         wf,
			Targets:            targets,
			EffectKey:          res.EffectKey,
			StepID:             rec.StepID,
			Iteration:          rec.Iteration,
			Attempt:            rec.Attempt,
			OperatorResolution: &res,
		}
	}
	if err := e.reduceAndCommitLocked(ctx, st, in); err != nil {
		return err
	}
	if res.TargetStatus == string(contract.EffectRejected) {
		if err := e.store.AppendAudit(ctx, contract.AuditRecord{
			Namespace:  st.Namespace,
			Principal:  res.Operator,
			Action:     "operator_resolve",
			SubjectKey: string(res.EffectKey),
			Reason:     contract.ReasonOperatorResolution,
			Detail:     fmt.Sprintf("target_status=%s justification=%s", res.TargetStatus, res.Justification),
			RecordedAt: now,
		}); err != nil {
			return err
		}
	}
	_, err = e.drainLocked(ctx)
	return err
}

// verifyOperatorAcceptedEvidenceLocked enforces C07/C14:
//   - Rejects nil Evidence or empty ReceiptRef (ReasonProofMissing).
//   - Supports receipt-anchored verification (--receipt <ref>) ONLY when the
//     registered trusted executor confirms a cryptographically verified
//     VerifyAccepted completion with an exact matching ReceiptRef.
//   - Independently cross-checks operator-supplied verified Evidence against the
//     registered executor so forged JSON files claiming verified=true are rejected.
func (e *Engine) verifyOperatorAcceptedEvidenceLocked(ctx context.Context, rec contract.EffectRecord, supplied *contract.Evidence) (*contract.Evidence, *contract.Observation, error) {
	if supplied == nil || strings.TrimSpace(supplied.ReceiptRef) == "" {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing,
			"cannot resolve unknown effect to accepted without trusted verified evidence and receipt_ref")
	}
	if supplied.Verified && supplied.Level != "" && supplied.Level != contract.VerifyAccepted {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow,
			fmt.Sprintf("operator resolution evidence requires verify_level=%q, got %q", contract.VerifyAccepted, supplied.Level))
	}
	wantReceipt := strings.TrimSpace(supplied.ReceiptRef)

	// Load target & resolve trusted executor for live verification cross-check.
	target, err := e.loadTargetSpecLocked(ctx, rec.Namespace, rec.TargetID)
	if err != nil {
		return nil, nil, err
	}
	execAdapter, execErr := e.executors.ResolveExecutor(target)
	if execErr != nil {
		// No trusted executor registered to verify receipt or cross-check proof.
		if !supplied.Verified {
			return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofMissing,
				"cannot verify receipt without registered trusted executor", execErr)
		}
		return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"cannot independently verify operator-supplied evidence without registered executor", execErr)
	}

	// Discover the authoritative external Observation via Lookup or Inspect.
	caps, capErr := execAdapter.Capabilities(ctx)
	if capErr != nil {
		return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"failed reading executor capabilities during resolution verification", capErr)
	}
	var obs contract.Observation
	var gotObs bool
	if rec.Handle != "" {
		o, ierr := execAdapter.Inspect(ctx, rec.Handle)
		if ierr != nil {
			return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid,
				"executor inspect failed during operator resolution", ierr)
		}
		obs = o
		gotObs = true
	} else if caps.LookupByKey {
		o, lerr := execAdapter.Lookup(ctx, rec.EffectKey)
		if lerr == nil && o.Handle != "" {
			obs = o
			gotObs = true
		}
	}
	if !gotObs && supplied.Handle != "" {
		if err := contract.ValidateHandle(supplied.Handle); err != nil {
			return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "invalid evidence handle", err)
		}
		o, ierr := execAdapter.Inspect(ctx, supplied.Handle)
		if ierr != nil {
			return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid,
				"executor inspect for supplied handle failed (rejecting unverified override)", ierr)
		}
		obs = o
		gotObs = true
	}
	if !gotObs {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonProofMissing,
			"no verifiable external handle or lookup record found for receipt; rejecting untrusted override")
	}

	handle := obs.Handle
	if handle == "" {
		handle = rec.Handle
	}
	if handle == "" {
		handle = supplied.Handle
	}
	if rec.Handle != "" && handle != rec.Handle {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
			fmt.Sprintf("observed handle %q mismatches recorded handle %q", handle, rec.Handle))
	}

	pins := contract.Pins{
		Namespace:           rec.Namespace,
		RunKey:              rec.RunKey,
		EffectKey:           rec.EffectKey,
		StepID:              rec.StepID,
		Iteration:           rec.Iteration,
		Attempt:             rec.Attempt,
		Handle:              handle,
		TargetID:            target.ID,
		Pipeline:            target.Pipeline,
		TargetContentDigest: target.ContentDigest,
		RequiredLevel:       contract.VerifyAccepted,
		PolicyDigest:        e.policyDigest,
		NotAfter:            rec.DeadlineAt,
	}
	verifiedEv, verr := execAdapter.Verify(ctx, pins, obs)
	if verr != nil {
		return nil, nil, contract.WrapError(contract.ErrKindDenied, contract.ReasonProofInvalid,
			"executor verification rejected operator resolution proof", verr)
	}
	if !verifiedEv.Verified || verifiedEv.Level != contract.VerifyAccepted || verifiedEv.ReceiptRef == "" {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonVerifyLevelLow,
			"executor did not confirm VerifyAccepted evidence for operator resolution")
	}
	if verifiedEv.ReceiptRef != wantReceipt {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
			fmt.Sprintf("operator receipt %q mismatches verified executor receipt %q", wantReceipt, verifiedEv.ReceiptRef))
	}
	if supplied.EffectKey != "" && supplied.EffectKey != rec.EffectKey {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "evidence effect_key mismatch")
	}
	if supplied.RunKey != "" && supplied.RunKey != rec.RunKey {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "evidence run_key mismatch")
	}
	if supplied.Handle != "" && supplied.Handle != verifiedEv.Handle {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "evidence handle mismatch")
	}
	if supplied.OutputDigest != "" && supplied.OutputDigest != verifiedEv.OutputDigest {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "evidence output_digest mismatch")
	}
	if supplied.PolicyDigest != "" && e.policyDigest != "" && supplied.PolicyDigest != e.policyDigest {
		return nil, nil, contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch, "evidence policy_digest mismatch")
	}
	if verifiedEv.PolicyDigest == "" {
		verifiedEv.PolicyDigest = e.policyDigest
	}
	if verifiedEv.EffectKey == "" {
		verifiedEv.EffectKey = rec.EffectKey
	}
	if verifiedEv.RunKey == "" {
		verifiedEv.RunKey = rec.RunKey
	}
	if verifiedEv.Handle == "" {
		verifiedEv.Handle = handle
	}
	if verifiedEv.CompletedAt.IsZero() {
		verifiedEv.CompletedAt = e.clock.Now().UTC()
	}
	if verifiedEv.VerifiedAt.IsZero() {
		verifiedEv.VerifiedAt = e.clock.Now().UTC()
	}
	return &verifiedEv, &obs, nil
}

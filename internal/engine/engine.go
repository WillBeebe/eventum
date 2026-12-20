package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/reducer"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/timers"
)

// engineTimerStore wraps *store.SQLiteStore to implement timers.TimerKeyConsumer
// for one-shot non-schedule timers so late/ignored firings never re-fire.
type engineTimerStore struct {
	store *store.SQLiteStore

	mu    sync.Mutex
	byKey map[contract.Key]contract.TimerRecord
}

func newEngineTimerStore(s *store.SQLiteStore) *engineTimerStore {
	return &engineTimerStore{
		store: s,
		byKey: make(map[contract.Key]contract.TimerRecord),
	}
}

func (t *engineTimerStore) ArmTimer(ctx context.Context, r contract.TimerRecord) error {
	return t.store.ArmTimer(ctx, r)
}

func (t *engineTimerStore) CancelTimersForOwner(ctx context.Context, ns string, kind contract.TimerKind, ownerKey string) error {
	return t.store.CancelTimersForOwner(ctx, ns, kind, ownerKey)
}

func (t *engineTimerStore) ListDueTimers(ctx context.Context, now time.Time, limit int) ([]contract.TimerRecord, error) {
	due, err := t.store.ListDueTimers(ctx, now, limit)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	for _, tr := range due {
		t.byKey[tr.TimerKey] = tr
	}
	t.mu.Unlock()
	return due, nil
}

func (t *engineTimerStore) CommitOccurrence(ctx context.Context, occ contract.ScheduledOccurrence, consumedKey contract.Key, next *contract.TimerRecord, ev *contract.Event, policyDigest contract.Digest, now time.Time) (bool, error) {
	return t.store.CommitOccurrence(ctx, occ, consumedKey, next, ev, policyDigest, now)
}

func (t *engineTimerStore) GetRuntimeState(ctx context.Context, key string) (string, bool, error) {
	return t.store.GetRuntimeState(ctx, key)
}

func (t *engineTimerStore) SetRuntimeState(ctx context.Context, key, val string, now time.Time) error {
	return t.store.SetRuntimeState(ctx, key, val, now)
}

func (t *engineTimerStore) AppendAudit(ctx context.Context, rec contract.AuditRecord) error {
	return t.store.AppendAudit(ctx, rec)
}

func (t *engineTimerStore) MarkTimerFired(ctx context.Context, timerKey contract.Key) error {
	t.mu.Lock()
	tr, ok := t.byKey[timerKey]
	if ok {
		delete(t.byKey, timerKey)
	}
	t.mu.Unlock()
	if !ok || tr.Kind == contract.TimerSchedule {
		return nil
	}
	return t.store.CancelTimersForOwner(ctx, tr.Namespace, tr.Kind, tr.OwnerKey)
}

// Engine composes SQLiteStore, Router, Scheduler, WorkflowReducer, and Dispatcher
// into Eventum's durable single-host runtime.
type Engine struct {
	mu sync.Mutex

	store      *store.SQLiteStore
	ownsStore  bool
	timerStore *engineTimerStore
	router     *router.Router
	scheduler  *timers.Scheduler
	dispatcher *dispatch.Dispatcher
	reducer    reducer.WorkflowReducer

	authz            *authz.MatrixAuthorizer
	compiled         *registry.CompiledRegistry
	clock            contract.Clock
	executors        dispatch.ExecutorResolver
	guard            contract.GuardPort
	guardEval        *guards.Evaluator
	claims           contract.ClaimPort
	applier          *apply.Applier
	planner          *maintenance.Planner
	graphResolver    *guards.StaticGraphResolver
	graphs           map[string]contract.GraphRef
	graphSpecs       map[string]contract.GraphSpec
	maintByGraph     map[string]map[string]contract.MaintenanceSpec
	schedLocks       []contract.SchedulerLock
	limits           contract.LimitsSpec
	namespace        string
	regDigest        contract.Digest
	policyDigest     contract.Digest
	principal        string
	ownerID          string
	maxDrainIter     int
	readOnly         bool
	maxJournalBytes  int64
	minDiskFreeBytes uint64
	diskFreeFn       func(path string) (uint64, error)
	lastSweepAt      *time.Time
	journalBytesSeq  uint64
	journalBytesSum  int64

	noticeMu         sync.Mutex
	pendingNotices   []dispatch.OutcomeNotice
	pendingFirings   []contract.TimerFiring
	pendingOccs      map[contract.Key]contract.ScheduledOccurrence
	skipNoticeKeys   map[contract.Key]int
	lastApplyOutcome contract.ApplyStatus
}

// Open initializes or recovers a durable local Eventum Engine.
func Open(ctx context.Context, cfg Config) (*Engine, error) {
	ctx = ensureContext(ctx)
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}

	var st *store.SQLiteStore
	var ownsStore bool
	var err error
	if cfg.Store != nil {
		st = cfg.Store
	} else {
		if strings.TrimSpace(cfg.DBPath) == "" {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "engine requires non-empty DBPath or Store")
		}
		st, err = store.Open(ctx, cfg.DBPath, store.Options{
			Clock:           clk,
			CrashHook:       cfg.CrashHook,
			MaxJournalBytes: cfg.MaxJournalBytes,
			ReadOnly:        cfg.ReadOnly,
		})
		if err != nil {
			return nil, err
		}
		ownsStore = true
	}

	closeOnErr := func() {
		if ownsStore && st != nil {
			_ = st.Close()
		}
	}

	principal := validateNonEmptyPrincipal(cfg.Principal)
	ownerID := cfg.OwnerID
	if ownerID == "" {
		ownerID = defaultOwnerID
	}

	var compiled *registry.CompiledRegistry
	if len(cfg.RawRegistry) > 0 {
		var bindings *registry.HostBindings
		if cfg.Bindings != nil {
			bindings = cfg.Bindings
		} else if !cfg.AllowOfflineRegistry {
			bindings = &registry.HostBindings{}
		}
		var prevPins *registry.PinnedAliases
		_, compiled, err = ValidateRegistry(cfg.RawRegistry, bindings, prevPins)
		if err != nil {
			closeOnErr()
			return nil, err
		}
	} else {
		compiled, err = loadRegistryFromStore(ctx, st)
		if err != nil {
			closeOnErr()
			return nil, err
		}
	}

	limits := contract.DefaultLimits()
	if compiled != nil && compiled.Normalized.Registry.Limits != nil {
		limits = *compiled.Normalized.Registry.Limits
	}
	ns := ""
	var regDigest contract.Digest
	if compiled != nil {
		ns = compiled.Normalized.Registry.Namespace
		regDigest = compiled.Normalized.Digest
	}

	az := cfg.Authorizer
	var policyDigest contract.Digest
	if az == nil && cfg.Policy != nil {
		az, err = authz.NewMatrixAuthorizer(*cfg.Policy)
		if err != nil {
			closeOnErr()
			return nil, err
		}
		if d, derr := cfg.Policy.CanonicalDigest(); derr == nil {
			policyDigest = d
		}
	} else if az == nil {
		az, err = authz.NewMatrixAuthorizer(authz.Policy{})
		if err != nil {
			closeOnErr()
			return nil, err
		}
	} else if cfg.Policy != nil {
		if d, derr := cfg.Policy.CanonicalDigest(); derr == nil {
			policyDigest = d
		}
	}

	if policyDigest == "" {
		if pd, derr := (authz.Policy{}).CanonicalDigest(); derr == nil {
			policyDigest = pd
		}
	}

	execs := cfg.Executors
	if execs == nil {
		execs = DisabledExecutorResolver{}
	} else {
		execs = &engineExecutorResolver{inner: execs, store: st, clock: clk}
	}

	batchLim := cfg.BatchLimit
	if batchLim <= 0 {
		batchLim = defaultBatchLim
	}
	maxBackfill := cfg.MaxBackfillSpan
	if maxBackfill == 0 {
		maxBackfill = defaultMaxBackf
	}
	maxDrain := cfg.MaxDrainIters
	if maxDrain <= 0 {
		maxDrain = defaultMaxDrain
	}
	audience := cfg.Audience
	if audience == "" {
		audience = ns
	}

	rtr, err := router.New(router.Config{
		Store:           st,
		Authorizer:      az,
		Clock:           clk,
		Limits:          limits,
		BatchSize:       batchLim,
		MaxBackfillSpan: maxBackfill,
		Audience:        audience,
	})
	if err != nil {
		closeOnErr()
		return nil, err
	}

	eng := &Engine{
		store:            st,
		ownsStore:        ownsStore,
		timerStore:       newEngineTimerStore(st),
		router:           rtr,
		reducer:          reducer.New(),
		authz:            az,
		compiled:         compiled,
		clock:            clk,
		executors:        execs,
		guard:            cfg.Guard,
		claims:           cfg.Claims,
		limits:           limits,
		namespace:        ns,
		regDigest:        regDigest,
		policyDigest:     policyDigest,
		principal:        principal,
		ownerID:          ownerID,
		maxDrainIter:     maxDrain,
		readOnly:         cfg.ReadOnly,
		maxJournalBytes:  cfg.MaxJournalBytes,
		minDiskFreeBytes: cfg.MinDiskFreeBytes,
		diskFreeFn:       cfg.DiskFreeFn,
		pendingOccs:      make(map[contract.Key]contract.ScheduledOccurrence),
		skipNoticeKeys:   make(map[contract.Key]int),
	}

	eng.scheduler = timers.NewScheduler(
		eng.timerStore,
		clk,
		policyDigest,
		timers.WithBatchLimit(batchLim),
		timers.WithAutoConsumeNonSchedule(false),
		timers.WithHandler(func(_ context.Context, firing contract.TimerFiring) error {
			eng.enqueueFiring(firing)
			return nil
		}),
	)

	if err := eng.initMaintenanceAndGuards(ctx, cfg); err != nil {
		eng.releaseSchedulerLocksLocked()
		closeOnErr()
		return nil, err
	}

	leaseDur := cfg.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = defaultLeaseDur
	}
	eng.dispatcher, err = dispatch.New(dispatch.Config{
		Store:         st,
		Executors:     execs,
		Authorizer:    az,
		Guard:         eng.guard,
		GuardLookup:   eng.lookupFreshnessGuard,
		Limits:        func(string) contract.LimitsSpec { return eng.limits },
		Clock:         clk,
		Principal:     principal,
		PolicyDigest:  policyDigest,
		OwnerID:       ownerID,
		LeaseDuration: leaseDur,
		BatchLimit:    batchLim,
		RetryDelaysS:  cfg.RetryDelaysS,
		OutcomeHandler: func(_ context.Context, notice dispatch.OutcomeNotice) error {
			eng.enqueueNotice(notice)
			return nil
		},
	})
	if err != nil {
		eng.releaseSchedulerLocksLocked()
		closeOnErr()
		return nil, err
	}

	if !cfg.ReadOnly && compiled != nil {
		if err := eng.persistCompiledRegistry(ctx, compiled); err != nil {
			eng.releaseSchedulerLocksLocked()
			closeOnErr()
			return nil, err
		}
		if len(compiled.Subscriptions) > 0 {
			if err := eng.router.ActivateCompiledRegistry(ctx, compiled.Subscriptions, cfg.CutoverSeq); err != nil {
				eng.releaseSchedulerLocksLocked()
				closeOnErr()
				return nil, err
			}
		}
		if err := eng.armCompiledSchedules(ctx, compiled); err != nil {
			eng.releaseSchedulerLocksLocked()
			closeOnErr()
			return nil, err
		}
		if err := eng.baselineReconcileFreshGraphsLocked(ctx); err != nil {
			eng.releaseSchedulerLocksLocked()
			closeOnErr()
			return nil, err
		}
	}

	return eng, nil
}

// Close closes the underlying store if owned by Engine and releases exclusive
// scheduler locks last (docs/operations.md). Closing does not imply cancelling
// remote work in flight.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var err error
	if e.ownsStore && e.store != nil {
		err = e.store.Close()
		e.store = nil
	}
	e.releaseSchedulerLocksLocked()
	return err
}

// Store exposes the underlying durable SQLiteStore for advanced diagnostics/tests.
func (e *Engine) Store() *store.SQLiteStore { return e.store }

// Router exposes the underlying Router.
func (e *Engine) Router() *router.Router { return e.router }

// Dispatcher exposes the underlying Dispatcher.
func (e *Engine) Dispatcher() *dispatch.Dispatcher { return e.dispatcher }

// Scheduler exposes the underlying Scheduler.
func (e *Engine) Scheduler() *timers.Scheduler { return e.scheduler }

// Namespace returns the active registry namespace, if known.
func (e *Engine) Namespace() string { return e.namespace }

// RegistryDigest returns the active compiled registry digest.
func (e *Engine) RegistryDigest() contract.Digest { return e.regDigest }

// RecoverOnStartup reconciles orphaned sending/active/unknown effects and drains
// any persisted fan-out or timer catch-up before admitting fresh work (C02, C07).
func (e *Engine) RecoverOnStartup(ctx context.Context) (RecoverySummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	var sum RecoverySummary
	paused, err := e.isPausedLocked(ctx)
	if err != nil {
		return sum, err
	}
	sum.Paused = paused

	rec, err := e.dispatcher.RecoverOnStartup(ctx)
	sum.Recovery = rec
	if err != nil {
		return sum, err
	}
	// Recover unresolved pre-crash apply_prepared/apply_unknown intents BEFORE
	// processing newly completed notices or running rescans.
	applyOutcomes, aerr := e.recoverApplyIntentsLocked(ctx)
	sum.ApplyOutcomes = applyOutcomes
	if aerr != nil {
		return sum, aerr
	}
	if err := e.flushNoticesLocked(ctx); err != nil {
		return sum, err
	}
	if err := e.reconcileTerminalRepairEffectsLocked(ctx, e.clock.Now().UTC()); err != nil {
		return sum, err
	}
	if _, err := e.syncSubmittedHandlesLocked(ctx); err != nil {
		return sum, err
	}
	if _, err := e.syncRepairStartsLocked(ctx); err != nil {
		return sum, err
	}
	if !paused && e.planner != nil {
		if _, rerr := e.reconcileAllGraphsLocked(ctx, e.clock.Now().UTC()); rerr != nil {
			return sum, rerr
		}
	}

	drain, err := e.drainLocked(ctx)
	sum.Drain = drain
	sum.Halted = drain.Halted
	return sum, err
}

// PublishRaw validates, authorizes, and durably records an untrusted JSON event,
// then runs Drain to drive matching workflows forward unless paused.
func (e *Engine) PublishRaw(ctx context.Context, principal string, raw []byte) (PublishResult, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return PublishResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot publish to read-only engine")
	}
	var existingKey contract.Key
	if decEv, derr := contract.DecodeEvent(raw); derr == nil {
		if k, kerr := contract.EventKey(decEv.Namespace, decEv.Source, decEv.ID); kerr == nil {
			existingKey = k
		}
	}
	if err := e.checkExternalIngressHeadroomLocked(ctx, len(raw), existingKey); err != nil {
		return PublishResult{}, err
	}
	ing, err := e.router.IngestRaw(ctx, router.RawIngressRequest{
		Principal: validateNonEmptyPrincipal(principal),
		Raw:       raw,
		MaxDepth:  e.limits.Depth,
		Audience:  e.namespace,
	})
	if err != nil {
		return PublishResult{}, err
	}
	dr, err := e.drainLocked(ctx)
	return PublishResult{Ingress: ing, Drain: dr}, err
}

// PublishEvent validates, authorizes, and records a typed Event, then drains.
func (e *Engine) PublishEvent(ctx context.Context, principal string, ev contract.Event) (PublishResult, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return PublishResult{}, contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot publish to read-only engine")
	}
	var existingKey contract.Key
	if k, kerr := contract.EventKey(ev.Namespace, ev.Source, ev.ID); kerr == nil {
		existingKey = k
	}
	payloadLen := 0
	if cb, cerr := contract.CanonicalizeValue(ev); cerr == nil {
		payloadLen = len(cb)
	}
	if err := e.checkExternalIngressHeadroomLocked(ctx, payloadLen, existingKey); err != nil {
		return PublishResult{}, err
	}
	ing, err := e.router.AppendEvent(ctx, router.IngressRequest{
		Principal: validateNonEmptyPrincipal(principal),
		Event:     ev,
		MaxDepth:  e.limits.Depth,
		Audience:  e.namespace,
	})
	if err != nil {
		return PublishResult{}, err
	}
	dr, err := e.drainLocked(ctx)
	return PublishResult{Ingress: ing, Drain: dr}, err
}

// StepOnce runs one deterministic coordination pass: due timers -> fan-out ->
// pending deliveries -> dispatcher tick -> handle sync -> reducer notices.
func (e *Engine) StepOnce(ctx context.Context) (StepSummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stepOnceLocked(ctx)
}

// Drain repeatedly runs StepOnce until quiescence or halt/error.
func (e *Engine) Drain(ctx context.Context) (DrainSummary, error) {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.drainLocked(ctx)
}

func (e *Engine) drainLocked(ctx context.Context) (DrainSummary, error) {
	var out DrainSummary
	paused, err := e.isPausedLocked(ctx)
	if err != nil {
		return out, err
	}
	out.Paused = paused

	for i := 0; i < e.maxDrainIter; i++ {
		step, err := e.stepOnceLocked(ctx)
		out.Iterations++
		out.TimersFired += step.TimersFired
		out.Deliveries += step.DeliveriesDone
		out.DeadLettered += step.DeadLettered
		out.Reconciles += step.Reconciles
		out.Applied += step.Applied
		out.Notices += step.NoticesApplied
		out.Starts += step.Dispatch.Dispatch.Started
		out.Accepted += step.Dispatch.Recovery.Accepted
		out.Completed += step.Dispatch.Recovery.Completed
		out.Failed += step.Dispatch.Recovery.Failed
		out.Rejected += step.Dispatch.Recovery.Rejected
		out.Cancelled += step.Dispatch.Recovery.Cancelled + step.Dispatch.Cancel.PendingCancelled + step.Dispatch.Cancel.ActiveCancelled
		out.MarkedUnknown += step.Dispatch.Recovery.MarkedUnknown + step.Dispatch.Dispatch.MarkedUnknown
		if step.Dispatch.Halted {
			out.Halted = true
			out.HaltReason = step.Dispatch.HaltReason
		}
		if err != nil {
			return out, err
		}
		if step.Dispatch.Halted {
			return out, nil
		}
		if !step.madeProgress() {
			return out, nil
		}
	}
	return out, nil
}

func (e *Engine) stepOnceLocked(ctx context.Context) (StepSummary, error) {
	var sum StepSummary
	now := e.clock.Now().UTC()
	paused, err := e.isPausedLocked(ctx)
	if err != nil {
		return sum, err
	}

	// 1. Scan due timers (halts cleanly with ReasonClockRegression if skewed).
	clockRegressed := false
	var clockSkew time.Duration
	scanRes, scanErr := e.scheduler.Scan(ctx, now)
	if scanErr != nil {
		if contract.IsReason(scanErr, contract.ReasonClockRegression) {
			clockRegressed = true
			clockSkew = scanRes.Clock.Skew
			sum.Dispatch.Halted = true
			sum.Dispatch.HaltReason = contract.ReasonClockRegression
			e.clearPendingFirings()
		} else {
			return sum, scanErr
		}
	} else {
		sum.TimersFired = len(scanRes.Firings)
		if len(scanRes.Occurrences) > 0 {
			e.noticeMu.Lock()
			for _, occ := range scanRes.Occurrences {
				e.pendingOccs[occ.OccurrenceKey] = occ
			}
			e.noticeMu.Unlock()
		}
		if err := e.processFiringsLocked(ctx); err != nil {
			return sum, err
		}
	}

	// Check disk headroom BEFORE admitting new deliveries/starts while still
	// allowing timers, cancellations, and in-flight completions to settle (C14/C15).
	diskLow, _, diskErr := e.isDiskLowLocked()
	if diskErr != nil {
		diskLow = true
	}

	// 2. Fan out & consume pending deliveries ONLY while unpaused, monotonic, and disk healthy.
	if !paused && !clockRegressed && !diskLow && e.namespace != "" {
		fanRes, ferr := e.router.FanOutAll(ctx, e.namespace)
		sum.FanOutMatched = fanRes.MatchedDeliveries
		if ferr != nil {
			return sum, ferr
		}
		done, dls, derr := e.processPendingDeliveriesLocked(ctx, now)
		sum.DeliveriesDone = done
		sum.DeadLettered = dls
		if derr != nil {
			return sum, derr
		}
	}

	// 2b. Evaluate pending freshness guards for waiting/unstarted steps (GuardStageEligible).
	if !paused && !clockRegressed && !diskLow && e.namespace != "" {
		geCount, gerr := e.evaluatePendingGuardsLocked(ctx, now)
		sum.GuardsEvaluated = geCount
		if gerr != nil {
			return sum, gerr
		}
	}

	// 3. Dispatcher tick: cancellations (always), reconcile active (always), starts (only unpaused + monotonic + disk headroom).
	// When scheduler already detected clock regression or disk headroom is breached,
	// never admit starts via Tick and preserve Halted/HaltReason while preserving completion headroom.
	var tickRep dispatch.TickReport
	if clockRegressed || diskLow {
		cancelRep, cerr := e.dispatcher.ProcessCancellations(ctx)
		if cerr != nil {
			return sum, cerr
		}
		recRep, rerr := e.dispatcher.ReconcileActive(ctx)
		if rerr != nil {
			return sum, rerr
		}
		haltReason := contract.ReasonDiskFull
		if clockRegressed {
			haltReason = contract.ReasonClockRegression
		}
		tickRep = dispatch.TickReport{
			EvaluatedAt: now,
			ClockSkew:   clockSkew,
			Halted:      true,
			HaltReason:  haltReason,
			Cancel:      cancelRep,
			Recovery:    recRep,
			Dispatch: dispatch.DispatchReport{
				Halted:     true,
				HaltReason: haltReason,
			},
		}
		sum.Dispatch = tickRep
	} else {
		var terr error
		tickRep, terr = e.dispatcher.Tick(ctx)
		sum.Dispatch = tickRep
		if terr != nil {
			return sum, terr
		}
	}

	// 4. Reflect newly submitted external handles into workflow & repair state & process outcome notices.
	synced, serr := e.syncSubmittedHandlesLocked(ctx)
	sum.SyncedHandles = synced
	if serr != nil {
		return sum, serr
	}
	repairSynced, rserr := e.syncRepairStartsLocked(ctx)
	sum.SyncedHandles += repairSynced
	if rserr != nil {
		return sum, rserr
	}

	notices, applied, nerr := e.flushNoticesCountLocked(ctx)
	sum.NoticesApplied = notices
	sum.Applied = applied
	if nerr != nil {
		return sum, nerr
	}

	if fatalErr := firstFatalDispatchError(tickRep); fatalErr != nil {
		return sum, fatalErr
	}
	return sum, nil
}

// Pause halts new effect/delivery admissions while preserving urgent cancellations
// and in-flight handle reconciliation (docs/operations.md).
func (e *Engine) Pause(ctx context.Context, operator, justification string) error {
	return e.setPaused(ctx, true, operator, justification)
}

// Resume clears runtime pause, rechecks managed graphs, and runs Drain to catch up eligible work.
func (e *Engine) Resume(ctx context.Context, operator, justification string) (DrainSummary, error) {
	ctx = ensureContext(ctx)
	if err := e.setPaused(ctx, false, operator, justification); err != nil {
		return DrainSummary{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.planner != nil {
		if _, err := e.reconcileAllGraphsLocked(ctx, e.clock.Now().UTC()); err != nil {
			return DrainSummary{}, err
		}
	}
	return e.drainLocked(ctx)
}

func (e *Engine) setPaused(ctx context.Context, pause bool, operator, justification string) error {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.readOnly {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonPaused, "cannot modify pause state on read-only engine")
	}
	if operator == "" {
		operator = e.principal
	}
	if justification == "" {
		justification = "operator toggle"
	}
	if e.authz != nil && e.namespace != "" {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    operator,
			Capability:   contract.CapAdminister,
			Namespace:    e.namespace,
			PolicyDigest: e.policyDigest,
		}); err != nil {
			return err
		}
	}
	now := e.clock.Now().UTC()
	val := "false"
	action := "resume"
	if pause {
		val = "true"
		action = "pause"
	}
	if err := e.store.SetRuntimeState(ctx, runtimeKeyPaused, val, now); err != nil {
		return err
	}
	return e.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  e.namespace,
		Principal:  operator,
		Action:     action,
		SubjectKey: runtimeKeyPaused,
		Reason:     contract.ReasonOperatorResolution,
		Detail:     sanitizeAuditText(justification, 180),
		RecordedAt: now,
	})
}

// CancelRun records an operator cancellation decision for runKey and triggers
// urgent effect cancellations without waiting behind new starts (C08).
func (e *Engine) CancelRun(ctx context.Context, runKey contract.Key, operator, justification string) error {
	ctx = ensureContext(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := contract.ValidateKey(runKey); err != nil {
		return err
	}
	if operator == "" {
		operator = e.principal
	}
	if justification == "" {
		justification = "operator cancel"
	}
	st, ok, err := e.store.GetInstance(ctx, runKey)
	if err != nil {
		return err
	}
	if !ok {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("workflow run %s not found", runKey))
	}
	if e.authz != nil {
		if err := e.authz.Authorize(ctx, contract.AuthzRequest{
			Principal:    operator,
			Capability:   contract.CapAdminister,
			Namespace:    st.Namespace,
			PolicyDigest: e.policyDigest,
		}); err != nil {
			return err
		}
	}
	wf, targets, err := e.loadWorkflowAndTargetsLocked(ctx, st)
	if err != nil {
		return err
	}
	now := e.clock.Now().UTC()
	in := contract.ReducerInput{
		Kind:         contract.InputCancel,
		Now:          now,
		PolicyDigest: e.policyDigest,
		Definition:   wf,
		Targets:      targets,
		Reason:       contract.ReasonCancelled,
	}
	if err := e.reduceAndCommitLocked(ctx, st, in); err != nil {
		return err
	}
	_ = e.store.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  st.Namespace,
		Principal:  operator,
		Action:     "cancel_run",
		SubjectKey: string(runKey),
		Reason:     contract.ReasonCancelled,
		Detail:     sanitizeAuditText(justification, 180),
		RecordedAt: now,
	})
	if _, cerr := e.dispatcher.ProcessCancellations(ctx); cerr != nil {
		return cerr
	}
	if _, _, ferr := e.flushNoticesCountLocked(ctx); ferr != nil {
		return ferr
	}
	_, derr := e.drainLocked(ctx)
	return derr
}

package dispatch_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func newTestAuthorizer(t *testing.T, namespaces, targets []string) *authz.MatrixAuthorizer {
	t.Helper()
	a, err := authz.NewMatrixAuthorizer(authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:           "eventum.authority",
				Capabilities:        []contract.Capability{contract.CapStart, contract.CapPublish, contract.CapReadEvidence},
				Namespaces:          namespaces,
				Sources:             []string{"eventum.authority"},
				Topics:              []string{contract.TopicAdmissionDeferred, contract.TopicEffectAccepted},
				Targets:             targets,
				IsInternalAuthority: true,
			},
			{
				Principal:    "ops-admin",
				Capabilities: []contract.Capability{contract.CapAdminister, contract.CapRedrive},
				Namespaces:   namespaces,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	return a
}

func enqueueTestEffect(t *testing.T, st *store.SQLiteStore, ns, runTag, stepID, targetID string, attempt int, notBefore, deadline time.Time) contract.EffectRecord {
	t.Helper()
	ctx := context.Background()
	evKey, _ := contract.EventKey(ns, "builds", runTag)
	delKey, _ := contract.DeliveryKey(evKey, "audit", 1)
	runKey, _ := contract.RunKey(ns, "audit", 1, delKey)
	effKey, _ := contract.EffectKey(runKey, stepID, 0, stepID, attempt)

	ec := contract.EffectCommand{
		EffectKey: effKey,
		RunKey:    runKey,
		Namespace: ns,
		StepID:    stepID,
		Iteration: 0,
		MemberID:  stepID,
		Attempt:   attempt,
		Target: contract.TargetSpec{
			ID:            targetID,
			Pipeline:      targetID + "-v1",
			Verify:        contract.VerifyAccepted,
			ContentDigest: contract.FixtureEvidenceDigest(targetID, 1),
		},
		Inputs:     map[string]any{"artifact_ref": "art-" + runTag, "num": int64(attempt)},
		NotBefore:  notBefore,
		DeadlineAt: deadline,
	}
	cmdBytes, err := json.Marshal(ec)
	if err != nil {
		t.Fatalf("marshal EffectCommand: %v", err)
	}
	rec := contract.EffectRecord{
		EffectKey:    effKey,
		RunKey:       runKey,
		Namespace:    ns,
		StepID:       stepID,
		Iteration:    0,
		MemberID:     stepID,
		Attempt:      attempt,
		TargetID:     targetID,
		TargetDigest: ec.Target.ContentDigest,
		Status:       contract.EffectPending,
		NotBefore:    notBefore,
		DeadlineAt:   deadline,
		CommandJSON:  cmdBytes,
		CreatedAt:    notBefore,
	}
	if _, err := st.EnqueueEffect(ctx, rec); err != nil {
		t.Fatalf("EnqueueEffect(%s/%s): %v", ns, runTag, err)
	}
	return rec
}

func TestC06_AdmissionCapsFairRoundRobinRestartAndUTCReset(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 23, 50, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "c06.db")

	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
	a := newTestAuthorizer(t, []string{"alpha", "beta"}, []string{"lint"})

	// Enqueue 10 effects in alpha and 10 effects in beta (20 total).
	for i := 0; i < 10; i++ {
		enqueueTestEffect(t, st, "alpha", fmt.Sprintf("a-%02d", i), "lint", "lint", 1, t0, t0.Add(2*time.Hour))
		enqueueTestEffect(t, st, "beta", fmt.Sprintf("b-%02d", i), "lint", "lint", 1, t0, t0.Add(2*time.Hour))
	}

	// Cap: active=4, daily=5 per namespace.
	limitsFn := func(string) contract.LimitsSpec {
		return contract.LimitsSpec{Active: 4, DailyStarts: 5, RootStarts: 256, Depth: 16}
	}
	newDisp := func(s *store.SQLiteStore) *dispatch.Dispatcher {
		d, err := dispatch.New(dispatch.Config{
			Store:        s,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Limits:       limitsFn,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
			BatchLimit:   40,
		})
		if err != nil {
			t.Fatalf("dispatch.New: %v", err)
		}
		return d
	}

	d := newDisp(st)
	rep1, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #1: %v", err)
	}
	// Each namespace has active cap 4 -> 4 in alpha + 4 in beta = 8 started!
	if rep1.Dispatch.Started != 8 {
		t.Fatalf("Tick #1 Started = %d, want 8", rep1.Dispatch.Started)
	}
	if actA, _ := st.CountActiveReservations(ctx, "alpha"); actA != 4 {
		t.Fatalf("alpha active = %d, want 4", actA)
	}
	if actB, _ := st.CountActiveReservations(ctx, "beta"); actB != 4 {
		t.Fatalf("beta active = %d, want 4", actB)
	}
	// Verify fair round-robin started alternating alpha/beta (never starving beta).
	// Tick #2 with full active slots MUST NOT emit duplicate admission.deferred in same saturation window.
	rep2, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #2: %v", err)
	}
	if rep2.Dispatch.Started != 0 {
		t.Fatalf("Tick #2 Started = %d, want 0 (active cap reached)", rep2.Dispatch.Started)
	}
	journalRows, _ := st.ReadJournal(ctx, 0, 100)
	deferredCnt := 0
	for _, jr := range journalRows {
		if jr.Event.Type == contract.TopicAdmissionDeferred {
			deferredCnt++
		}
	}
	if deferredCnt != 2 { // 1 for alpha active saturation, 1 for beta active saturation
		t.Fatalf("expected exactly 2 admission.deferred events (once per namespace window), got %d", deferredCnt)
	}

	// Simulate process RESTART: close & reopen real SQLite store preserving external handles!
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	st, err = store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("store.Open (reopen): %v", err)
	}
	defer st.Close()
	d = newDisp(st)
	if _, err := d.RecoverOnStartup(ctx); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	// Reservations MUST still be 4 active & 4 daily per namespace (no double charge!).
	if actA, _ := st.CountActiveReservations(ctx, "alpha"); actA != 4 {
		t.Fatalf("post-restart alpha active = %d, want 4", actA)
	}
	if dailyA, _ := st.CountDailyReservations(ctx, "alpha", "2030-01-01"); dailyA != 4 {
		t.Fatalf("post-restart alpha daily = %d, want 4", dailyA)
	}

	// Complete & accept all 8 active handles -> active slots drop to 0, daily still 4.
	unres, _ := st.ListUnresolvedEffects(ctx)
	for _, u := range unres {
		if _, err := execFake.Accept(u.Handle); err != nil {
			t.Fatalf("Accept(%s): %v", u.Handle, err)
		}
	}
	rep3, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #3: %v", err)
	}
	// Reconcile accepts 8, then DispatchDue starts 1 more in alpha + 1 more in beta (hitting daily cap 5!).
	if rep3.Recovery.Accepted != 8 || rep3.Dispatch.Started != 2 {
		t.Fatalf("Tick #3 = (accepted=%d, started=%d), want (8, 2)", rep3.Recovery.Accepted, rep3.Dispatch.Started)
	}
	if dailyA, _ := st.CountDailyReservations(ctx, "alpha", "2030-01-01"); dailyA != 5 {
		t.Fatalf("alpha daily = %d, want 5", dailyA)
	}
	// Accept those 2 too -> 0 active, 5 daily -> Tick #4 MUST start 0 (daily cap 5 exhausted!).
	unres2, _ := st.ListUnresolvedEffects(ctx)
	for _, u := range unres2 {
		_, _ = execFake.Accept(u.Handle)
	}
	rep4, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #4: %v", err)
	}
	if rep4.Recovery.Accepted != 2 || rep4.Dispatch.Started != 0 {
		t.Fatalf("Tick #4 = (accepted=%d, started=%d), want (2, 0)", rep4.Recovery.Accepted, rep4.Dispatch.Started)
	}

	// Advance clock across UTC midnight (2030-01-02T00:05:00Z) -> daily quota resets and remaining work resumes!
	clk.Advance(15 * time.Minute)
	rep5, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #5 after UTC reset: %v", err)
	}
	if rep5.Dispatch.Started != 8 { // 4 active in alpha + 4 active in beta on new UTC day!
		t.Fatalf("Tick #5 after UTC midnight Started = %d, want 8", rep5.Dispatch.Started)
	}
}

type oneShotCrashHook struct {
	mu     sync.Mutex
	target contract.FaultPoint
	armed  bool
}

var errInjectedCrash = errors.New("dispatch_test: injected crash")

func (h *oneShotCrashHook) OnFaultPoint(_ context.Context, point contract.FaultPoint) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.armed && point == h.target {
		h.armed = false
		return errInjectedCrash
	}
	return nil
}

func TestC07_CrashBetweenAcceptAndHandlePersist_BothModes(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	t.Run("NonIdempotent_EntersUnknownHoldsSlotAndRequiresVerifiedResolution", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "c07-nonidem.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		fault := &oneShotCrashHook{target: contract.FaultAfterAcceptNoHandle, armed: true}
		execFake := testkit.NewScriptedExecutor(clk, fault, testkit.DefaultExecutorConfig())
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		eff := enqueueTestEffect(t, st, "demo", "b1", "lint", "lint", 1, t0, t0.Add(time.Hour))

		d, _ := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})

		// Dispatch hits FaultAfterAcceptNoHandle: remote created lint:1, dispatcher saw ambiguous crash error!
		rep, err := d.Tick(ctx)
		if err != nil {
			t.Fatalf("Tick: %v", err)
		}
		if rep.Dispatch.MarkedUnknown != 1 {
			t.Fatalf("expected 1 MarkedUnknown on ambiguous non-idempotent send, got %+v", rep.Dispatch)
		}
		if starts := execFake.DrainNewStarts(); len(starts) != 1 || starts[0] != "lint" {
			t.Fatalf("expected exactly 1 remote start, got %v", starts)
		}

		// Close & reopen SQLite store; run RecoverOnStartup + Tick -> ZERO blind retries, slot STILL held!
		_ = st.Close()
		st, err = store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Reopen: %v", err)
		}
		defer st.Close()
		d, _ = dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		recRep, err := d.RecoverOnStartup(ctx)
		if err != nil || recRep.StillUnknown != 1 {
			t.Fatalf("RecoverOnStartup = (%+v, %v), want StillUnknown=1", recRep, err)
		}
		_, _ = d.Tick(ctx)
		if extra := execFake.DrainNewStarts(); len(extra) != 0 {
			t.Fatalf("unknown non-idempotent effect was blindly retried! extra starts=%v", extra)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 1 {
			t.Fatalf("unknown effect failed to retain active slot: got %d want 1", active)
		}

		// Unauthorized principal cannot resolve unknown effects.
		if err := d.ResolveUnknown(ctx, contract.OperatorResolution{
			EffectKey:     eff.EffectKey,
			Operator:      "eventum.authority",
			Justification: "unprivileged attempt",
			TargetStatus:  string(contract.EffectFailed),
			ResolvedAt:    t0.Add(time.Minute),
		}); !contract.IsReason(err, contract.ReasonUnauthorized) {
			t.Fatalf("expected ReasonUnauthorized for non-admin ResolveUnknown, got %v", err)
		}

		// Free-form success override (ResolveUnknown -> accepted WITHOUT verified evidence) MUST fail closed!
		if err := d.ResolveUnknown(ctx, contract.OperatorResolution{
			EffectKey:     eff.EffectKey,
			Operator:      "ops-admin",
			Justification: "trust me it worked",
			TargetStatus:  string(contract.EffectAccepted),
			ResolvedAt:    t0.Add(time.Minute),
		}); !contract.IsReason(err, contract.ReasonProofMissing) {
			t.Fatalf("expected ReasonProofMissing on free-form success override, got %v", err)
		}

		// Audited operator closure to EffectFailed releases active slot and records audit!
		if err := d.ResolveUnknown(ctx, contract.OperatorResolution{
			EffectKey:     eff.EffectKey,
			Operator:      "ops-admin",
			Justification: "verified remote failed out-of-band",
			TargetStatus:  string(contract.EffectFailed),
			ResolvedAt:    t0.Add(2 * time.Minute),
		}); err != nil {
			t.Fatalf("ResolveUnknown(failed): %v", err)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 0 {
			t.Fatalf("expected active slot released after ResolveUnknown, got %d", active)
		}
	})

	t.Run("IdempotentWithLookupByKey_RecoversHandleWithZeroDuplicateStarts", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "c07-idem-lookup.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// Simulate hard crash: effect committed as `sending` epoch=1 in SQLite AND remote already accepted lint:1!
		execFake := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		eff := enqueueTestEffect(t, st, "demo", "b2", "lint", "lint", 1, t0, t0.Add(time.Hour))

		ep1, err := st.ClaimEffectForSend(ctx, eff.EffectKey, "old-owner", 0, t0.Add(time.Minute), contract.DefaultLimits(), "r", "2030-01-01", t0)
		if err != nil || ep1 != 1 {
			t.Fatalf("ClaimEffectForSend: (%d, %v)", ep1, err)
		}
		// Remote accepted handle lint:1, then old-owner crashed before CommitEffectSent!
		handle, err := execFake.Start(ctx, contract.Command{
			EffectKey: eff.EffectKey, RunKey: eff.RunKey, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1,
			Target:       contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("lint", 1)},
			PolicyDigest: a.PolicyDigest(), DeadlineAt: t0.Add(time.Hour),
		})
		if err != nil || handle != "lint:1" {
			t.Fatalf("simulated remote Start: (%s, %v)", handle, err)
		}
		_ = execFake.DrainNewStarts()

		d, _ := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		recRep, err := d.RecoverOnStartup(ctx)
		if err != nil || recRep.HandlesRecovered != 1 {
			t.Fatalf("RecoverOnStartup = (%+v, %v), want HandlesRecovered=1", recRep, err)
		}
		if extra := execFake.DrainNewStarts(); len(extra) != 0 {
			t.Fatalf("expected 0 duplicate starts when recovering handle via LookupByKey, got %v", extra)
		}
		got, _, _ := st.GetEffect(ctx, eff.EffectKey)
		if got.Status != contract.EffectSubmitted || got.Handle != "lint:1" || got.LeaseEpoch != 2 {
			t.Fatalf("recovered effect = %+v, want submitted handle=lint:1 epoch=2", got)
		}
		// Late pre-crash owner with old epoch 1 MUST be fenced out!
		if err := st.CommitEffectSent(ctx, eff.EffectKey, 1, "lint:99", t0); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch for late owner, got %v", err)
		}
	})

	t.Run("IdempotentWithoutLookup_ResubmitsSameKeyWithZeroDuplicateStarts", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "c07-idem-only.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		cfg := testkit.DefaultExecutorConfig()
		cfg.IdempotentStart = true
		cfg.LookupByKey = false
		execFake := testkit.NewScriptedExecutor(clk, nil, cfg)
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		eff := enqueueTestEffect(t, st, "demo", "b3", "lint", "lint", 1, t0, t0.Add(time.Hour))

		_, _ = st.ClaimEffectForSend(ctx, eff.EffectKey, "old-owner", 0, t0.Add(time.Minute), contract.DefaultLimits(), "r", "2030-01-01", t0)
		_, _ = execFake.Start(ctx, contract.Command{
			EffectKey: eff.EffectKey, RunKey: eff.RunKey, Namespace: "demo", StepID: "lint", MemberID: "lint", Attempt: 1,
			Target:       contract.TargetSpec{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted, ContentDigest: contract.FixtureEvidenceDigest("lint", 1)},
			PolicyDigest: a.PolicyDigest(), DeadlineAt: t0.Add(time.Hour),
		})
		_ = execFake.DrainNewStarts()

		d, _ := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		recRep, err := d.RecoverOnStartup(ctx)
		if err != nil || recRep.Resubmitted != 1 || recRep.HandlesRecovered != 1 {
			t.Fatalf("RecoverOnStartup(idem-only) = (%+v, %v)", recRep, err)
		}
		// ScriptedExecutor deduplicated on EffectKey -> zero new starts!
		if extra := execFake.DrainNewStarts(); len(extra) != 0 {
			t.Fatalf("expected 0 duplicate starts on idempotent resubmit, got %v", extra)
		}
		got, _, _ := st.GetEffect(ctx, eff.EffectKey)
		if got.Handle != "lint:1" || got.Status != contract.EffectSubmitted {
			t.Fatalf("unexpected effect after idempotent recovery: %+v", got)
		}
	})

	t.Run("DefinitiveNotStarted_SafeTransportRetryWithoutDoubleDailyCharge", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "c07-notstarted.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		// Wrap ScriptedExecutor so first Start returns ErrKindNotStarted (definitive no-start!).
		execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
		failOnce := true
		wrapped := &notStartedOnceExecutor{Executor: execFake, failOnce: &failOnce}
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		enqueueTestEffect(t, st, "demo", "b4", "lint", "lint", 1, t0, t0.Add(time.Hour))

		d, _ := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return wrapped, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		rep1, _ := d.Tick(ctx)
		if rep1.Dispatch.NotStarted != 1 || rep1.Dispatch.Started != 0 {
			t.Fatalf("Tick #1 = %+v, want NotStarted=1", rep1.Dispatch)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 0 {
			t.Fatalf("active slot not released after definitive not_started: %d", active)
		}
		// Immediately at t0 (before 1s backoff elapses): MUST be deferred, NOT started!
		repEarly, _ := d.Tick(ctx)
		if repEarly.Dispatch.DeferredRetry != 1 || repEarly.Dispatch.Started != 0 {
			t.Fatalf("expected DeferredRetry=1 before 1s backoff elapsed, got %+v", repEarly.Dispatch)
		}
		// Advance clock 1s -> transport retry starts cleanly without double-charging daily quota!
		clk.Advance(time.Second)
		rep2, _ := d.Tick(ctx)
		if rep2.Dispatch.Started != 1 {
			t.Fatalf("Tick #2 = %+v, want Started=1", rep2.Dispatch)
		}
		if daily, _ := st.CountDailyReservations(ctx, "demo", "2030-01-01"); daily != 1 {
			t.Fatalf("daily quota double-charged across transport retry: got %d want 1", daily)
		}
	})
}

type notStartedOnceExecutor struct {
	contract.Executor
	failOnce *bool
}

func (e *notStartedOnceExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if *e.failOnce {
		*e.failOnce = false
		return "", contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "pre-send connection refused before dispatch")
	}
	return e.Executor.Start(ctx, cmd)
}

func TestC08_DeadlineCancellationRaceNoLateAcceptAndPause(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "c08.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Best-effort cancellation (CancelGuarantee=false).
	execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
	a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
	d, _ := dispatch.New(dispatch.Config{
		Store:        st,
		Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
		Authorizer:   a,
		Clock:        clk,
		PolicyDigest: a.PolicyDigest(),
	})

	// 1. Expired pending effect fails without starting.
	expEff := enqueueTestEffect(t, st, "demo", "exp", "lint", "lint", 1, t0, t0) // deadline == now
	// 2. Active effect that gets cancelled while running (CancelGuarantee=false).
	runEff := enqueueTestEffect(t, st, "demo", "run", "lint", "lint", 1, t0, t0.Add(time.Hour))

	rep1, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #1: %v", err)
	}
	if rep1.Dispatch.ExpiredPending != 1 || rep1.Dispatch.Started != 1 {
		t.Fatalf("Tick #1 = %+v, want ExpiredPending=1 Started=1", rep1.Dispatch)
	}
	gotExp, _, _ := st.GetEffect(ctx, expEff.EffectKey)
	if gotExp.Status != contract.EffectFailed || gotExp.Reason != contract.ReasonDeadlineExceeded {
		t.Fatalf("expired effect = %+v", gotExp)
	}

	// Pause the authority AND mark runEff for cancellation!
	_ = st.SetRuntimeState(ctx, "paused", "true", t0)
	// Also enqueue a brand-new effect that MUST NOT start while paused.
	pausedEff := enqueueTestEffect(t, st, "demo", "paused-new", "lint", "lint", 1, t0, t0.Add(time.Hour))
	// Commit a workflow cancellation command marking cancel_requested=1 on runEff.
	rk := runEff.RunKey
	_, _ = st.Commit(ctx, 0, contract.Decision{
		RunKey: rk, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
		PolicyDigest: a.PolicyDigest(), CompilerVersion: contract.CompilerVersionV1,
		InputDigest: a.PolicyDigest(), StateDigest: a.PolicyDigest(), IntentsDigest: a.PolicyDigest(),
		NextState: contract.WorkflowState{
			RunKey: rk, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
			StateVersion: 1, Status: contract.WorkflowCancelled, TriggerKey: rk,
			CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
			Members: map[string]contract.MemberState{},
		},
		Cancellations: []contract.CancelCommand{{EffectKey: runEff.EffectKey, Handle: "lint:1", TargetID: "lint", Reason: contract.ReasonCancelled}},
	})

	// While paused: new starts are suspended, urgent cancel requests remote cancellation,
	// and when remote still finishes later with valid output, dispatcher MUST discard late output!
	rep2, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #2 (paused + cancel): %v", err)
	}
	if !rep2.Dispatch.Paused || rep2.Dispatch.Started != 0 || rep2.Cancel.CancelRequested != 1 {
		t.Fatalf("Tick #2 = %+v", rep2)
	}
	gotPaused, _, _ := st.GetEffect(ctx, pausedEff.EffectKey)
	if gotPaused.Status != contract.EffectPending {
		t.Fatalf("paused effect started during pause: %+v", gotPaused)
	}
	// Remote ignores best-effort cancel and completes anyway!
	if _, err := execFake.Accept("lint:1"); err != nil {
		t.Fatalf("Accept(late): %v", err)
	}
	rep3, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick #3 (late completion after cancel): %v", err)
	}
	if rep3.Recovery.Accepted != 0 || rep3.Recovery.Cancelled != 1 {
		t.Fatalf("late output on cancelled effect was NOT rejected! recovery=%+v", rep3.Recovery)
	}
	gotRun, _, _ := st.GetEffect(ctx, runEff.EffectKey)
	if gotRun.Status != contract.EffectCancelled {
		t.Fatalf("runEff status = %s, want cancelled", gotRun.Status)
	}
	if active, _ := st.CountActiveReservations(ctx, "demo"); active != 0 {
		t.Fatalf("expected 0 active slots after late cancelled settlement, got %d", active)
	}
}

func TestC12C14_GuardPortNeverBypassedAuthzRevokedAndClockRegression(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "c12c14.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
	a := newTestAuthorizer(t, []string{"demo"}, []string{"report"}) // NOTE: "denied-target" not granted!

	guardSpec := &contract.GuardSpec{Graph: "release", Claims: []string{"assessment"}, OnStale: contract.GuardRevalidateAndResume}
	requireGuard := func(_ context.Context, _ contract.EffectRecord, ec contract.EffectCommand) (*contract.GuardSpec, error) {
		if ec.StepID == "guarded" {
			return guardSpec, nil
		}
		return nil, nil
	}

	// 1. Nil GuardPort MUST fail closed and NEVER bypass guard!
	eNoGuard := enqueueTestEffect(t, st, "demo", "g0", "guarded", "report", 1, t0, t0.Add(time.Hour))
	dNoGuard, _ := dispatch.New(dispatch.Config{
		Store:        st,
		Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
		Authorizer:   a,
		Guard:        nil,
		GuardLookup:  requireGuard,
		Clock:        clk,
		PolicyDigest: a.PolicyDigest(),
	})
	rep0, err := dNoGuard.Tick(ctx)
	if err != nil || rep0.Dispatch.BlockedGuard != 1 || rep0.Dispatch.Started != 0 {
		t.Fatalf("nil GuardPort bypassed guard! rep=%+v err=%v", rep0.Dispatch, err)
	}
	if got, _, _ := st.GetEffect(ctx, eNoGuard.EffectKey); got.Reason != contract.ReasonCapabilityMissing {
		t.Fatalf("expected ReasonCapabilityMissing for nil GuardPort, got %+v", got)
	}

	// 2. Real FakeGuardPort + FakeClaimPort: stale claim defers (zero starts, zero daily quota),
	//    then after refresh dispatches cleanly with ClaimPins!
	fakeClaims := testkit.NewFakeClaimPort(clk, nil, testkit.DefaultClaimPortConfig())
	if err := fakeClaims.InitFromScenario(contract.ScenarioSuite{
		Schema: contract.SchemaScenariosV1, Graph: "release", At: contract.FormatUTC(t0),
		Claims: []contract.ScenarioClaim{
			{ID: "source", Revision: 1, Deps: []string{}, TTLS: 3600},
			{ID: "assessment", Revision: 1, Deps: []string{"source"}, TTLS: 3600},
		},
	}, 1); err != nil {
		t.Fatalf("InitFromScenario: %v", err)
	}
	// Make assessment stale by revising source!
	_, _ = fakeClaims.ReviseClaim("release", "source", t0)

	eGuarded := enqueueTestEffect(t, st, "demo", "g1", "guarded", "report", 1, t0, t0.Add(time.Hour))
	// 3. Also enqueue an effect whose target permission was revoked ("denied-target").
	eDenied := enqueueTestEffect(t, st, "demo", "d1", "unauth", "denied-target", 1, t0, t0.Add(time.Hour))

	dGuarded, _ := dispatch.New(dispatch.Config{
		Store:        st,
		Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
		Authorizer:   a,
		Guard:        &testkit.FakeGuardPort{Claims: fakeClaims},
		GuardLookup:  requireGuard,
		Clock:        clk,
		PolicyDigest: a.PolicyDigest(),
	})
	rep1, err := dGuarded.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick (stale guard + denied target): %v", err)
	}
	if rep1.Dispatch.DeferredGuard != 1 || rep1.Dispatch.DeniedAuthz != 1 || rep1.Dispatch.Started != 0 {
		t.Fatalf("unexpected dispatch report: %+v", rep1.Dispatch)
	}
	if len(rep1.Dispatch.RepairRequests) != 1 || rep1.Dispatch.RepairRequests[0].ClaimID != "assessment" {
		t.Fatalf("expected repair request for assessment, got %+v", rep1.Dispatch.RepairRequests)
	}
	if daily, _ := st.CountDailyReservations(ctx, "demo", "2030-01-01"); daily != 0 {
		t.Fatalf("stale/denied effects charged daily quota: %d", daily)
	}
	if gotD, _, _ := st.GetEffect(ctx, eDenied.EffectKey); gotD.Status != contract.EffectFailed || gotD.Reason != contract.ReasonTargetDenied {
		t.Fatalf("denied effect = %+v", gotD)
	}

	// Refresh assessment -> now fresh!
	_, _ = fakeClaims.ReviseClaim("release", "assessment", t0.Add(time.Minute))
	// Inject clock ROLLBACK first (C05) -> Tick MUST halt with ReasonClockRegression!
	clk.Advance(2 * time.Minute)
	_, _ = dGuarded.Tick(ctx) // Wait: eGuarded would start here if fresh! Instead test rollback cleanly:
	// First check eGuarded actually started when clock advanced monotonically!
	if gotG, _, _ := st.GetEffect(ctx, eGuarded.EffectKey); gotG.Status != contract.EffectSubmitted {
		t.Fatalf("expected eGuarded to start once fresh, got %+v", gotG)
	}

	// Now enqueue another effect and inject a clock rollback -> MUST halt with ReasonClockRegression!
	enqueueTestEffect(t, st, "demo", "rb1", "plain", "report", 1, t0, t0.Add(time.Hour))
	clk.Rollback(time.Minute)
	repRB, err := dGuarded.Tick(ctx)
	if err != nil || !repRB.Halted || repRB.HaltReason != contract.ReasonClockRegression || repRB.Dispatch.Started != 0 {
		t.Fatalf("expected clock regression halt, got (%+v, %v)", repRB, err)
	}
	// Advance clock back past HWM -> dispatch resumes!
	clk.Advance(2 * time.Minute)
	repResume, err := dGuarded.Tick(ctx)
	if err != nil || repResume.Halted || repResume.Dispatch.Started != 1 {
		t.Fatalf("expected dispatch resume after clock caught up, got (%+v, %v)", repResume, err)
	}
}

type downgradeVerifyExecutor struct {
	contract.Executor
}

func (e *downgradeVerifyExecutor) Verify(_ context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	return contract.Evidence{
		Verified:     true,
		Level:        contract.VerifyCompleted, // misbehaving: downgraded below VerifyAccepted!
		ReceiptRef:   "bogus-downgraded",
		Handle:       expected.Handle,
		EffectKey:    expected.EffectKey,
		RunKey:       expected.RunKey,
		OutputDigest: obs.OutputDigest,
		PolicyDigest: expected.PolicyDigest,
	}, nil
}

func TestFairnessNoStarvationBehindSaturatedNamespaceAndVerifyDefenseInDepth(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "fair-verify.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Enqueue 80 effects in alpha at t0 (exceeding BatchLimit=16!) and 1 effect in beta at t0+1s.
	for i := 0; i < 80; i++ {
		enqueueTestEffect(t, st, "alpha", fmt.Sprintf("flood-%03d", i), "lint", "lint", 1, t0, t0.Add(time.Hour))
	}
	betaEff := enqueueTestEffect(t, st, "beta", "single", "lint", "lint", 1, t0.Add(time.Second), t0.Add(time.Hour))
	clk.Advance(2 * time.Second)

	execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
	a := newTestAuthorizer(t, []string{"alpha", "beta"}, []string{"lint"})
	d, _ := dispatch.New(dispatch.Config{
		Store:      st,
		Executors:  dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
		Authorizer: a,
		Limits: func(string) contract.LimitsSpec {
			return contract.LimitsSpec{Active: 2, DailyStarts: 10, RootStarts: 100, Depth: 16}
		},
		Clock:        clk,
		PolicyDigest: a.PolicyDigest(),
		BatchLimit:   16,
	})
	rep, err := d.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	// alpha gets its cap of 2 AND beta gets its 1 start (NOT starved behind alpha's 80 queued items!).
	if rep.Dispatch.Started != 3 {
		t.Fatalf("Started = %d, want 3 (2 alpha + 1 beta)", rep.Dispatch.Started)
	}
	gotBeta, _, _ := st.GetEffect(ctx, betaEff.EffectKey)
	if gotBeta.Status != contract.EffectSubmitted {
		t.Fatalf("beta effect starved behind saturated alpha! status=%s", gotBeta.Status)
	}

	// Defense-in-depth: misbehaving adapter returning VerifyCompleted for VerifyAccepted target MUST be rejected!
	if _, err := execFake.Accept(gotBeta.Handle); err != nil {
		t.Fatalf("Accept(beta): %v", err)
	}
	dBuggy, _ := dispatch.New(dispatch.Config{
		Store: st,
		Executors: dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) {
			return &downgradeVerifyExecutor{Executor: execFake}, nil
		}),
		Authorizer:   a,
		Clock:        clk,
		PolicyDigest: a.PolicyDigest(),
	})
	recRep, err := dBuggy.ReconcileActive(ctx)
	if err != nil || recRep.Rejected != 1 || recRep.Accepted != 0 {
		t.Fatalf("downgraded VerifyCompleted was NOT rejected! rep=%+v err=%v", recRep, err)
	}
	gotBetaAfter, _, _ := st.GetEffect(ctx, betaEff.EffectKey)
	if gotBetaAfter.Status != contract.EffectRejected || gotBetaAfter.Reason != contract.ReasonVerifyLevelLow {
		t.Fatalf("expected EffectRejected/ReasonVerifyLevelLow, got %+v", gotBetaAfter)
	}
}

type alwaysNotStartedExecutor struct {
	contract.Executor
}

func (e *alwaysNotStartedExecutor) Start(context.Context, contract.Command) (contract.Handle, error) {
	return "", contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "temporary pre-send refusal")
}

type failingOutcomeStore struct {
	dispatch.Store
}

func (s *failingOutcomeStore) CommitEffectOutcome(context.Context, contract.Key, uint64, contract.EffectStatus, contract.ReasonCode, string, contract.Digest, bool, time.Time) error {
	return contract.NewError(contract.ErrKindPermanent, contract.ReasonDiskFull, "simulated store failure")
}

func TestGen2Hardening_RetryBackoffDepthLimitMultiRootDeferredAndUrgentCancel(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 2, 10, 0, 0, 0, time.UTC)

	t.Run("RetryBackoff1s2s4sBoundedByDeadlineAndDepthLimit", func(t *testing.T) {
		// Direct NextRetryAt verification (1s, 2s, 4s, bounded by deadline).
		dl := t0.Add(6 * time.Second)
		r0, ok0 := dispatch.NextRetryAt(t0, dl, 0, nil)
		r1, ok1 := dispatch.NextRetryAt(r0, dl, 1, nil)
		_, ok2 := dispatch.NextRetryAt(r1, dl, 2, nil) // t0+1+2+4 = t0+7s >= t0+6s -> exhausted!
		if !ok0 || !r0.Equal(t0.Add(1*time.Second)) || !ok1 || !r1.Equal(t0.Add(3*time.Second)) || ok2 {
			t.Fatalf("NextRetryAt progression = (%v/%v, %v/%v, ok2=%v)", r0, ok0, r1, ok1, ok2)
		}

		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "retry-depth.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		execBase := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
		var notices []dispatch.OutcomeNotice

		d, _ := dispatch.New(dispatch.Config{
			Store: st,
			Executors: dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) {
				return &alwaysNotStartedExecutor{Executor: execBase}, nil
			}),
			Authorizer: a,
			Limits: func(string) contract.LimitsSpec {
				return contract.LimitsSpec{Active: 4, DailyStarts: 20, RootStarts: 20, Depth: 3}
			},
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
			OutcomeHandler: func(_ context.Context, n dispatch.OutcomeNotice) error {
				notices = append(notices, n)
				return nil
			},
		})

		// 1. Over-depth instance (Depth=4 > limits.Depth=3) MUST fail closed with ReasonDepthExceeded!
		deepEff := enqueueTestEffect(t, st, "demo", "deep-1", "lint", "lint", 1, t0, t0.Add(time.Hour))
		_, err = st.Commit(ctx, 0, contract.Decision{
			RunKey: deepEff.RunKey, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
			PolicyDigest: a.PolicyDigest(), CompilerVersion: contract.CompilerVersionV1,
			InputDigest: a.PolicyDigest(), StateDigest: a.PolicyDigest(), IntentsDigest: a.PolicyDigest(),
			NextState: contract.WorkflowState{
				RunKey: deepEff.RunKey, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowReady, TriggerKey: deepEff.RunKey,
				RootID: "root-deep", Depth: 4, CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
				Members: map[string]contract.MemberState{},
			},
		})
		if err != nil {
			t.Fatalf("Commit over-depth instance: %v", err)
		}
		repDepth, err := d.Tick(ctx)
		if err != nil || repDepth.Dispatch.DeniedDepth != 1 || repDepth.Dispatch.Started != 0 {
			t.Fatalf("expected DeniedDepth=1, got (%+v, %v)", repDepth.Dispatch, err)
		}
		if got, _, _ := st.GetEffect(ctx, deepEff.EffectKey); got.Status != contract.EffectFailed || got.Reason != contract.ReasonDepthExceeded {
			t.Fatalf("over-depth effect = %+v, want failed/depth_exceeded", got)
		}
		if len(notices) != 1 || notices[0].Reason != contract.ReasonDepthExceeded {
			t.Fatalf("expected OutcomeNotice for ReasonDepthExceeded, got %+v", notices)
		}

		// 2. Retry backoff 1s -> 2s -> 4s bounded by 6s deadline -> 3rd failure exhausts deadline & notifies!
		retryEff := enqueueTestEffect(t, st, "demo", "backoff-1", "lint", "lint", 1, t0, t0.Add(6*time.Second))
		// Attempt 1 at t0: NotStarted -> backoff 1s (due t0+1s).
		if rep, _ := d.Tick(ctx); rep.Dispatch.NotStarted != 1 {
			t.Fatalf("attempt 1 = %+v, want NotStarted=1", rep.Dispatch)
		}
		if rep, _ := d.Tick(ctx); rep.Dispatch.DeferredRetry != 1 {
			t.Fatalf("t0+0s should defer retry, got %+v", rep.Dispatch)
		}
		// Attempt 2 at t0+1s: NotStarted -> backoff 2s (due t0+3s).
		clk.Advance(1 * time.Second)
		if rep, _ := d.Tick(ctx); rep.Dispatch.NotStarted != 1 {
			t.Fatalf("attempt 2 at t0+1s = %+v, want NotStarted=1", rep.Dispatch)
		}
		clk.Advance(1 * time.Second) // t0+2s < t0+3s -> still deferred!
		if rep, _ := d.Tick(ctx); rep.Dispatch.DeferredRetry != 1 {
			t.Fatalf("t0+2s should still defer retry until t0+3s, got %+v", rep.Dispatch)
		}
		// Attempt 3 at t0+3s: next delay 4s -> t0+7s >= deadline(t0+6s) -> terminally fails with ReasonDeadlineExceeded + notifies!
		clk.Advance(1 * time.Second) // t0+3s
		repExh, _ := d.Tick(ctx)
		if repExh.Dispatch.ExpiredPending != 1 {
			t.Fatalf("attempt 3 at t0+3s should exhaust deadline, got %+v", repExh.Dispatch)
		}
		if got, _, _ := st.GetEffect(ctx, retryEff.EffectKey); got.Status != contract.EffectFailed || got.Reason != contract.ReasonDeadlineExceeded {
			t.Fatalf("deadline-exhausted retry effect = %+v", got)
		}
		if len(notices) != 2 || notices[1].EffectKey != retryEff.EffectKey || notices[1].Reason != contract.ReasonDeadlineExceeded {
			t.Fatalf("expected OutcomeNotice on deadline-bounded retry exhaustion, got %+v", notices)
		}
	})

	t.Run("OutcomeHandlerAndNoSwallowedCommitEffectOutcomeErrors", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "notify-err.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})

		// 1. ResolveExecutor failure MUST notify OutcomeHandler when committed.
		eff1 := enqueueTestEffect(t, st, "demo", "noexec", "lint", "lint", 1, t0, t0.Add(time.Hour))
		var notices []dispatch.OutcomeNotice
		d1, _ := dispatch.New(dispatch.Config{
			Store: st,
			Executors: dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) {
				return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing, "no adapter")
			}),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
			OutcomeHandler: func(_ context.Context, n dispatch.OutcomeNotice) error {
				notices = append(notices, n)
				return nil
			},
		})
		_, _ = d1.Tick(ctx)
		if len(notices) != 1 || notices[0].EffectKey != eff1.EffectKey || notices[0].Status != contract.EffectFailed {
			t.Fatalf("expected OutcomeNotice on ResolveExecutor failure, got %+v", notices)
		}

		// 2. When CommitEffectOutcome fails, MUST NOT increment DeniedAuthz or call OutcomeHandler!
		_ = enqueueTestEffect(t, st, "demo", "denied-fail", "s", "ungranted-target", 1, t0, t0.Add(time.Hour))
		var badNotices []dispatch.OutcomeNotice
		dFail, _ := dispatch.New(dispatch.Config{
			Store: &failingOutcomeStore{Store: st},
			Executors: dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) {
				return testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig()), nil
			}),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
			OutcomeHandler: func(_ context.Context, n dispatch.OutcomeNotice) error {
				badNotices = append(badNotices, n)
				return nil
			},
		})
		repFail, _ := dFail.Tick(ctx)
		if repFail.Dispatch.DeniedAuthz != 0 || len(badNotices) != 0 || len(repFail.Dispatch.Errors) == 0 {
			t.Fatalf("swallowed CommitEffectOutcome error! rep=%+v notices=%+v", repFail.Dispatch, badNotices)
		}
	})

	t.Run("MultiRootAdmissionDeferredIsolationAndLongRootIDs", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "multiroot.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())

		// Create 2 roots with >128-char IDs sharing the same 130-char prefix, each with 2 effects and RootStarts=1!
		longPrefix := "root-" + string(make([]byte, 0))
		for len(longPrefix) < 130 {
			longPrefix += "0123456789"
		}
		rootA := longPrefix + "-A"
		rootB := longPrefix + "-B"

		seedRoot := func(tag, rootID string) {
			eff := enqueueTestEffect(t, st, "demo", tag, "lint", "lint", 1, t0, t0.Add(time.Hour))
			_, err := st.Commit(ctx, 0, contract.Decision{
				RunKey: eff.RunKey, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
				PolicyDigest: a.PolicyDigest(), CompilerVersion: contract.CompilerVersionV1,
				InputDigest: a.PolicyDigest(), StateDigest: a.PolicyDigest(), IntentsDigest: a.PolicyDigest(),
				NextState: contract.WorkflowState{
					RunKey: eff.RunKey, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
					StateVersion: 1, Status: contract.WorkflowReady, TriggerKey: eff.RunKey,
					RootID: rootID, CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
					Members: map[string]contract.MemberState{},
				},
			})
			if err != nil {
				t.Fatalf("Commit(%s): %v", tag, err)
			}
		}
		seedRoot("ra-1", rootA)
		seedRoot("ra-2", rootA)
		seedRoot("rb-1", rootB)
		seedRoot("rb-2", rootB)

		d, _ := dispatch.New(dispatch.Config{
			Store:      st,
			Executors:  dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer: a,
			Limits: func(string) contract.LimitsSpec {
				return contract.LimitsSpec{Active: 10, DailyStarts: 20, RootStarts: 1, Depth: 16}
			},
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		// Tick 1 at t0: starts 1 per root, emits 1 admission.deferred per distinct long root!
		if rep, err := d.Tick(ctx); err != nil || rep.Dispatch.Started != 2 || rep.Dispatch.DeferredQuota != 2 {
			t.Fatalf("Tick 1 = (%+v, %v), want Started=2 DeferredQuota=2", rep.Dispatch, err)
		}
		// Ticks 2 & 3 at t0+1s and t0+2s: MUST emit 0 new deferred events AND 0 event_conflict audits!
		clk.Advance(time.Second)
		if _, err := d.Tick(ctx); err != nil {
			t.Fatalf("Tick 2: %v", err)
		}
		clk.Advance(time.Second)
		if _, err := d.Tick(ctx); err != nil {
			t.Fatalf("Tick 3: %v", err)
		}
		jrows, _ := st.ReadJournal(ctx, 0, 50)
		if len(jrows) != 2 {
			t.Fatalf("expected exactly 2 collision-free admission.deferred events (one per long root), got %d", len(jrows))
		}
		audits, _ := st.ListAudit(ctx, "demo", 0, 50)
		for _, au := range audits {
			if au.Reason == contract.ReasonEventConflict {
				t.Fatalf("spurious ReasonEventConflict audit on multi-root deferred tick: %+v", au)
			}
		}
	})

	t.Run("UrgentPendingCancellationNotStarvedBehind300QueuedStarts", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "urgent-cancel.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		execFake := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())

		// Enqueue 300 pending starts at t0 (>> batchLimit*4 = 64).
		for i := 0; i < 300; i++ {
			enqueueTestEffect(t, st, "demo", fmt.Sprintf("q-%03d", i), "lint", "lint", 1, t0, t0.Add(time.Hour))
		}
		// Enqueue 1 cancelled pending effect at t0+1s (position #301!).
		cancelEff := enqueueTestEffect(t, st, "demo", "urgent-cancel-301", "lint", "lint", 1, t0.Add(time.Second), t0.Add(time.Hour))
		_, err = st.Commit(ctx, 0, contract.Decision{
			RunKey: cancelEff.RunKey, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
			PolicyDigest: a.PolicyDigest(), CompilerVersion: contract.CompilerVersionV1,
			InputDigest: a.PolicyDigest(), StateDigest: a.PolicyDigest(), IntentsDigest: a.PolicyDigest(),
			NextState: contract.WorkflowState{
				RunKey: cancelEff.RunKey, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowCancelled, TriggerKey: cancelEff.RunKey,
				CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
				Members: map[string]contract.MemberState{},
			},
			Cancellations: []contract.CancelCommand{{EffectKey: cancelEff.EffectKey, TargetID: "lint", Reason: contract.ReasonCancelled}},
		})
		if err != nil {
			t.Fatalf("Commit cancel mark: %v", err)
		}

		d, _ := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
			BatchLimit:   16,
		})
		cRep, err := d.ProcessCancellations(ctx)
		if err != nil || cRep.PendingCancelled != 1 {
			t.Fatalf("ProcessCancellations starved behind 300 queued starts! rep=%+v err=%v", cRep, err)
		}
		got, _, _ := st.GetEffect(ctx, cancelEff.EffectKey)
		if got.Status != contract.EffectCancelled {
			t.Fatalf("cancelEff status = %s, want cancelled", got.Status)
		}
	})
}

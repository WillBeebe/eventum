package dispatch_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/mater/contracttest"
	"github.com/WillBeebe/mater/effect"
)

func TestDispatchMaterRecoveryContractMatrix(t *testing.T) {
	contracttest.Recovery(t, dispatch.ClassifyRecovery)

	openDedup := effect.Replay{GateCurrent: true, DurableDeduplication: true}
	for _, unknown := range []effect.Lookup{"", "timeout", "canceled", "not_found"} {
		if got := dispatch.ClassifyRecovery(unknown, openDedup); got != effect.Hold {
			t.Fatalf("unknown lookup %q: got %q, want %q", unknown, got, effect.Hold)
		}
	}
}

func TestDispatchMaterShadowParityMatrix(t *testing.T) {
	notStartedErr := contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "not started")
	ambigErr := contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "timeout")

	cases := []struct {
		name         string
		hasLookup    bool
		obs          contract.Observation
		lookupErr    error
		durableDedup bool
	}{
		{name: "no_lookup_capability", hasLookup: false, durableDedup: false},
		{name: "no_lookup_with_idempotent_start", hasLookup: false, durableDedup: true},
		{name: "lookup_accepted", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectAccepted}},
		{name: "lookup_completed", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectCompleted}},
		{name: "lookup_rejected", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectRejected}},
		{name: "lookup_failed", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectFailed}},
		{name: "lookup_cancelled", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectCancelled}},
		{name: "lookup_submitted", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectSubmitted}},
		{name: "lookup_running", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectRunning}},
		{name: "lookup_unknown_with_handle", hasLookup: true, obs: contract.Observation{Handle: "h1", Status: contract.EffectUnknown}, durableDedup: true},
		{name: "lookup_empty_handle", hasLookup: true, obs: contract.Observation{Handle: "", Status: contract.EffectRunning}, durableDedup: true},
		{name: "lookup_proven_absent", hasLookup: true, lookupErr: notStartedErr, durableDedup: true},
		{name: "lookup_ambiguous_error_no_dedup", hasLookup: true, lookupErr: ambigErr, durableDedup: false},
		{name: "lookup_ambiguous_error_with_dedup", hasLookup: true, lookupErr: ambigErr, durableDedup: true},
	}

	for _, tc := range cases {
		for _, gateCurrent := range []bool{false, true} {
			cmp := dispatch.CompareSendingRecoveryParity(
				tc.hasLookup,
				tc.obs,
				tc.lookupErr,
				gateCurrent,
				tc.durableDedup,
				tc.name,
			)
			if !cmp.Match {
				t.Fatalf("shadow parity mismatch for %s (gate=%v): %+v", tc.name, gateCurrent, cmp)
			}
		}
	}

	// Verify effect.Compare catches an unsafe retry on Uncertain without durable dedup.
	mismatch := effect.CompareRecovery(
		effect.RetrySame,
		effect.Uncertain,
		effect.Replay{GateCurrent: true, DurableDeduplication: false},
		"unsafe_retry_without_idempotent_start",
	)
	if mismatch.Match || mismatch.Mater != effect.Hold || mismatch.Host != effect.RetrySame {
		t.Fatalf("expected mismatch against Hold, got %+v", mismatch)
	}
}

type lookupErrorExecutor struct {
	contract.Executor
	lookupErr error
	caps      contract.ExecutorCapabilities
}

func (e *lookupErrorExecutor) Capabilities(context.Context) (contract.ExecutorCapabilities, error) {
	return e.caps, nil
}

func (e *lookupErrorExecutor) Lookup(context.Context, contract.Key) (contract.Observation, error) {
	return contract.Observation{}, e.lookupErr
}

func TestDispatchRecoverSendingEffect_RoutesThroughMaterAndPreservesSemantics(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	t.Run("proven_absent_cancelled_settles_terminal_and_records_shadow", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "rec-absent-cancel.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		execFake := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		eff := enqueueTestEffect(t, st, "demo", "abs-cancel", "lint", "lint", 1, t0, t0.Add(time.Hour))

		if _, err := st.ClaimEffectForSend(ctx, eff.EffectKey, "old-owner", 0, t0.Add(time.Minute), contract.DefaultLimits(), "r", "2030-01-01", t0); err != nil {
			t.Fatalf("ClaimEffectForSend: %v", err)
		}
		// Mark cancel_requested=1 while in EffectSending before recovery runs.
		_, err = st.Commit(ctx, 0, contract.Decision{
			RunKey: eff.RunKey, FromVersion: 0, ToVersion: 1, EvaluatedAt: t0,
			PolicyDigest: a.PolicyDigest(), CompilerVersion: contract.CompilerVersionV1,
			InputDigest: a.PolicyDigest(), StateDigest: a.PolicyDigest(), IntentsDigest: a.PolicyDigest(),
			NextState: contract.WorkflowState{
				RunKey: eff.RunKey, Namespace: "demo", DefinitionID: "audit", DefinitionVersion: 1,
				StateVersion: 1, Status: contract.WorkflowCancelled, TriggerKey: eff.RunKey,
				CreatedAt: t0, UpdatedAt: t0, DeadlineAt: t0.Add(time.Hour),
				Members: map[string]contract.MemberState{},
			},
			Cancellations: []contract.CancelCommand{{EffectKey: eff.EffectKey, TargetID: "lint", Reason: contract.ReasonCancelled}},
		})
		if err != nil {
			t.Fatalf("Commit cancel: %v", err)
		}

		d, err := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return execFake, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		if err != nil {
			t.Fatalf("dispatch.New: %v", err)
		}

		rep, err := d.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if rep.Cancelled != 1 || rep.Resubmitted != 0 {
			t.Fatalf("expected Cancelled=1 Resubmitted=0, got %+v", rep)
		}
		got, _, _ := st.GetEffect(ctx, eff.EffectKey)
		if got.Status != contract.EffectCancelled || got.Reason != contract.ReasonCancelled {
			t.Fatalf("expected EffectCancelled/ReasonCancelled, got %+v", got)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 0 {
			t.Fatalf("expected active slot released on proven_absent+cancel, got %d", active)
		}
		shadow := d.RecoveryShadowReport()
		if shadow.Total != 1 || shadow.Matches != 1 || shadow.Disagreements != 0 {
			t.Fatalf("unexpected shadow report: %+v", shadow)
		}
	})

	t.Run("ambiguous_lookup_non_idempotent_holds_unknown_with_shadow_match", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "rec-ambig-hold.db")
		st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer st.Close()

		baseExec := testkit.NewScriptedExecutor(clk, nil, testkit.DefaultExecutorConfig())
		caps := testkit.DefaultExecutorConfig()
		_ = caps
		wrapped := &lookupErrorExecutor{
			Executor:  baseExec,
			lookupErr: contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "lookup timed out"),
			caps: contract.ExecutorCapabilities{
				Adapter:         "wrapped",
				Version:         "1.0.0",
				LookupByKey:     true,
				IdempotentStart: false,
				VerifyLevels:    []contract.VerifyLevel{contract.VerifyAccepted},
			},
		}
		a := newTestAuthorizer(t, []string{"demo"}, []string{"lint"})
		eff := enqueueTestEffect(t, st, "demo", "ambig-hold", "lint", "lint", 1, t0, t0.Add(time.Hour))
		if _, err := st.ClaimEffectForSend(ctx, eff.EffectKey, "old-owner", 0, t0.Add(time.Minute), contract.DefaultLimits(), "r", "2030-01-01", t0); err != nil {
			t.Fatalf("ClaimEffectForSend: %v", err)
		}

		d, err := dispatch.New(dispatch.Config{
			Store:        st,
			Executors:    dispatch.ExecutorResolverFunc(func(contract.TargetSpec) (contract.Executor, error) { return wrapped, nil }),
			Authorizer:   a,
			Clock:        clk,
			PolicyDigest: a.PolicyDigest(),
		})
		if err != nil {
			t.Fatalf("dispatch.New: %v", err)
		}
		rep, err := d.RecoverOnStartup(ctx)
		if err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		if rep.MarkedUnknown != 1 || rep.Resubmitted != 0 {
			t.Fatalf("expected MarkedUnknown=1, got %+v", rep)
		}
		if active, _ := st.CountActiveReservations(ctx, "demo"); active != 1 {
			t.Fatalf("expected held active slot on uncertain non-idempotent recovery, got %d", active)
		}
		shadow := d.RecoveryShadowReport()
		if shadow.Total != 1 || shadow.Matches != 1 || shadow.Disagreements != 0 {
			t.Fatalf("unexpected shadow report: %+v", shadow)
		}
		if shadow.Comparisons[0].Mater != effect.Hold || shadow.Comparisons[0].Host != effect.Hold {
			t.Fatalf("expected Hold/Hold comparison, got %+v", shadow.Comparisons[0])
		}
	})
}

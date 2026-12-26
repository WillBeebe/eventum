package trigger_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/trigger"
)

type wakeCall struct {
	EffectKey contract.Key
	RunKey    contract.Key
	Campaign  string
	SinceSeq  uint64
	Through   uint64
	Drained   []trigger.FactRecord
}

type fakeHostExecutor struct {
	mu           sync.Mutex
	host         trigger.LocalPort
	ackOnDrain   bool
	encodeAckRef bool
	calls        []wakeCall
	byKey        map[contract.Key]contract.Observation
	byHandle     map[contract.Handle]contract.Observation
	faults       contract.CrashHook
	onStart      func(ctx context.Context, cmd contract.Command)
	failStart    error
	nowFn        func() time.Time
}

func newFakeHostExecutor(nowFn func() time.Time) *fakeHostExecutor {
	return &fakeHostExecutor{
		ackOnDrain:   true,
		encodeAckRef: true,
		byKey:        make(map[contract.Key]contract.Observation),
		byHandle:     make(map[contract.Handle]contract.Observation),
		nowFn:        nowFn,
	}
}

func (e *fakeHostExecutor) Capabilities(context.Context) (contract.ExecutorCapabilities, error) {
	return contract.ExecutorCapabilities{
		Adapter:         "fake-experiment-host",
		Version:         "1",
		IdempotentStart: true,
		LookupByKey:     true,
		VerifyLevels:    []contract.VerifyLevel{contract.VerifyAccepted, contract.VerifyCompleted},
	}, nil
}

func (e *fakeHostExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if e.onStart != nil {
		e.onStart(ctx, cmd)
	}
	if e.failStart != nil {
		return "", e.failStart
	}

	campaignID, _ := cmd.Inputs["campaign_id"].(string)
	sinceSeq := inputUint64(cmd.Inputs["since_seq"])
	throughSeq := inputUint64(cmd.Inputs["through_seq"])

	var drained []trigger.FactRecord
	e.mu.Lock()
	host := e.host
	ackOnDrain := e.ackOnDrain
	encodeAckRef := e.encodeAckRef
	e.mu.Unlock()

	maxSeq := throughSeq
	if host != nil && campaignID != "" {
		facts, err := host.ReadCampaignFacts(ctx, campaignID, sinceSeq, 0)
		if err != nil {
			return "", err
		}
		for _, f := range facts {
			if ackOnDrain || f.Record.Seq <= throughSeq {
				drained = append(drained, f)
				if f.Record.Seq > maxSeq {
					maxSeq = f.Record.Seq
				}
			}
		}
		if ackOnDrain && maxSeq > 0 {
			if _, err := host.AcknowledgeCampaign(ctx, campaignID, maxSeq, fmt.Sprintf("host-ack-s%d", maxSeq)); err != nil {
				return "", err
			}
		}
	}

	handle := contract.Handle("h-" + string(cmd.EffectKey)[:16])
	now := e.nowFn()
	outRef := fmt.Sprintf("wake-done-%d", maxSeq)
	if encodeAckRef && maxSeq > 0 {
		outRef = trigger.FormatAckReceipt(maxSeq, "wake-done")
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d", campaignID, sinceSeq, maxSeq)))
	dig := contract.Digest(hex.EncodeToString(sum[:]))

	obs := contract.Observation{
		Handle:       handle,
		EffectKey:    cmd.EffectKey,
		Status:       contract.EffectCompleted,
		ObservedAt:   now,
		CompletedAt:  &now,
		OutputDigest: dig,
		OutputRef:    outRef,
		ResultHash:   dig,
	}

	e.mu.Lock()
	e.calls = append(e.calls, wakeCall{
		EffectKey: cmd.EffectKey,
		RunKey:    cmd.RunKey,
		Campaign:  campaignID,
		SinceSeq:  sinceSeq,
		Through:   throughSeq,
		Drained:   drained,
	})
	e.byKey[cmd.EffectKey] = obs
	e.byHandle[handle] = obs
	faultHook := e.faults
	e.mu.Unlock()
	if faultHook != nil {
		if ferr := faultHook.OnFaultPoint(ctx, contract.FaultAfterAcceptNoHandle); ferr != nil {
			return "", ferr
		}
	}
	return handle, nil
}

func (e *fakeHostExecutor) Lookup(_ context.Context, key contract.Key) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs, ok := e.byKey[key]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "not started")
	}
	return obs, nil
}

func (e *fakeHostExecutor) Inspect(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs, ok := e.byHandle[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, "handle missing")
	}
	return obs, nil
}

func (e *fakeHostExecutor) Cancel(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs := e.byHandle[h]
	obs.Status = contract.EffectCancelled
	obs.ObservedAt = e.nowFn()
	return obs, nil
}

func (e *fakeHostExecutor) Verify(_ context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	return contract.Evidence{
		Verified:         true,
		Level:            expected.RequiredLevel,
		ReceiptRef:       obs.OutputRef,
		Handle:           obs.Handle,
		EffectKey:        expected.EffectKey,
		RunKey:           expected.RunKey,
		ResultHash:       obs.ResultHash,
		OutputDigest:     obs.OutputDigest,
		CompletedAt:      e.nowFn(),
		VerifiedAt:       e.nowFn(),
		PolicyVersion:    "1",
		PolicyDigest:     expected.PolicyDigest,
		InputFingerprint: expected.InputFingerprint,
	}, nil
}

func (e *fakeHostExecutor) snapshotCalls() []wakeCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]wakeCall, len(e.calls))
	copy(out, e.calls)
	return out
}

func inputUint64(v any) uint64 {
	switch tv := v.(type) {
	case int64:
		if tv > 0 {
			return uint64(tv)
		}
	case int:
		if tv > 0 {
			return uint64(tv)
		}
	case uint64:
		return tv
	}
	return 0
}

func makeFact(t *testing.T, topic, source, id, campaign string, rev int64, digestChar string, occ time.Time) contract.Event {
	t.Helper()
	dig := contract.Digest(strings.Repeat(digestChar, 64))
	ev, err := (trigger.ExperimentFact{
		Topic:         topic,
		Namespace:     trigger.DefaultNamespace,
		Source:        source,
		ID:            id,
		OccurredAt:    occ,
		CampaignID:    campaign,
		GraphRevision: rev,
		RecordRef:     source + ":" + id,
		PayloadDigest: dig,
		NodeID:        "exp-dual-google-verify-std",
	}).Event()
	if err != nil {
		t.Fatalf("build fact (%s): %v", id, err)
	}
	return ev
}

func TestLocalTriggerIdempotencyConflictAndCoalescedDrain(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 6, 10, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "local_coalesce.db")

	exec := newFakeHostExecutor(clk.Now)
	host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	defer host.Close()
	exec.host = host

	// 1. Record first fact -> commits fact seq=1 AND queues wake W1.
	ev1 := makeFact(t, trigger.TopicJobSettled, "nectere-feed", "nectere.seq-101.gen-1", "atlas-verify-1", 1, "1", t0)
	r1, err := host.RecordFact(ctx, ev1)
	if err != nil {
		t.Fatalf("RecordFact(ev1): %v", err)
	}
	if r1.Duplicate || !r1.WakeTriggered || r1.Wake == nil || r1.Wake.WakeGeneration != 1 {
		t.Fatalf("unexpected r1 receipt: %+v", r1)
	}

	// 2. Identical replay -> idempotent duplicate=true, NO new wake or fact increment.
	r1Dup, err := host.RecordFact(ctx, ev1)
	if err != nil {
		t.Fatalf("RecordFact(ev1 dup): %v", err)
	}
	if !r1Dup.Duplicate || r1Dup.Record.Seq != r1.Record.Seq || r1Dup.WakeTriggered {
		t.Fatalf("unexpected idempotent replay receipt: %+v", r1Dup)
	}

	// 3. Same identity with modified payload -> ErrKindConflict / ReasonEventConflict + audit row.
	ev1Conflict := makeFact(t, trigger.TopicJobSettled, "nectere-feed", "nectere.seq-101.gen-1", "atlas-verify-1", 1, "f", t0)
	if _, err := host.RecordFact(ctx, ev1Conflict); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonEventConflict) {
		t.Fatalf("expected ErrKindConflict/ReasonEventConflict, got %v", err)
	}

	// 4. Push 4 more distinct experiment facts for the same campaign while W1 is queued.
	//    All 5 distinct facts must be preserved in journal; redundant wakes suppressed!
	burst := []contract.Event{
		makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "tatrix.import.101", "atlas-verify-1", 1, "2", t0.Add(time.Second)),
		makeFact(t, trigger.TopicCapacityReturned, "ada-tatrix", "tatrix.cap.1", "atlas-verify-1", 1, "3", t0.Add(2*time.Second)),
		makeFact(t, trigger.TopicOperatorStateChanged, "operator-cli", "op.resume.1", "atlas-verify-1", 1, "4", t0.Add(3*time.Second)),
		makeFact(t, trigger.TopicRetryDue, "eventum-local", "retry.node.1", "atlas-verify-1", 2, "5", t0.Add(4*time.Second)),
	}
	for i, bev := range burst {
		rec, err := host.RecordFact(ctx, bev)
		if err != nil {
			t.Fatalf("RecordFact(burst[%d]): %v", i, err)
		}
		if rec.Duplicate || rec.WakeTriggered {
			t.Fatalf("burst[%d] should preserve fact without redundant wake: dup=%v wake=%v", i, rec.Duplicate, rec.WakeTriggered)
		}
	}

	stBeforeDrain, found, err := host.LookupCampaignWake(ctx, "atlas-verify-1")
	if err != nil || !found {
		t.Fatalf("LookupCampaignWake before drain = (%+v, %v, %v)", stBeforeDrain, found, err)
	}
	if stBeforeDrain.FactCount != 5 || stBeforeDrain.WakeGeneration != 1 || stBeforeDrain.SuppressedWakes != 4 || stBeforeDrain.PendingFacts != 5 || !stBeforeDrain.Dirty {
		t.Fatalf("unexpected pre-drain wake state: %+v", stBeforeDrain)
	}

	// 5. Drain runs W1 once and host drains all 5 preserved distinct facts cleanly.
	drain, err := host.Drain(ctx)
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if drain.Completed != 1 || drain.Starts != 1 || drain.WakesEmitted != 0 {
		t.Fatalf("unexpected drain outcome: %+v", drain)
	}
	calls := exec.snapshotCalls()
	if len(calls) != 1 || len(calls[0].Drained) != 5 {
		t.Fatalf("expected 1 coalesced executor call draining 5 facts, got calls=%d drained=%v", len(calls), calls)
	}

	stAfterDrain, found, err := host.LookupCampaignWake(ctx, "atlas-verify-1")
	if err != nil || !found {
		t.Fatalf("LookupCampaignWake after drain = (%+v, %v, %v)", stAfterDrain, found, err)
	}
	if stAfterDrain.Dirty || stAfterDrain.WakeActive || stAfterDrain.PendingFacts != 0 || stAfterDrain.DrainedThroughSeq != stAfterDrain.LatestFactSeq || stAfterDrain.DrainedFactCount != 5 {
		t.Fatalf("unexpected post-drain wake state: %+v", stAfterDrain)
	}

	// 6. Verify O(1) lookups for fact, delivery, effect, Explain, and conflict audit record.
	fl, err := host.LookupFact(ctx, "", "nectere-feed", "nectere.seq-101.gen-1")
	if err != nil || !fl.Found || fl.Fact == nil || fl.Fact.CampaignID != "atlas-verify-1" {
		t.Fatalf("LookupFact = (%+v, %v)", fl, err)
	}
	dl, err := host.LookupDelivery(ctx, r1.Wake.DeliveryKey)
	if err != nil || !dl.Found || dl.Delivery.Status != contract.DeliveryConsumed || dl.Run == nil || dl.Run.Status != contract.WorkflowSucceeded || dl.Effect == nil || (dl.Effect.Status != contract.EffectAccepted && dl.Effect.Status != contract.EffectCompleted) {
		t.Fatalf("LookupDelivery = (%+v, %v)", dl, err)
	}
	eff, eok, err := host.LookupEffect(ctx, r1.Wake.EffectKey)
	if err != nil || !eok || (eff.Status != contract.EffectAccepted && eff.Status != contract.EffectCompleted) {
		t.Fatalf("LookupEffect = (%+v, %v, %v)", eff, eok, err)
	}
	rep, err := host.Explain(ctx, r1.Wake.RunKey)
	if err != nil || rep.Status != contract.WorkflowSucceeded {
		t.Fatalf("Explain = (%+v, %v)", rep, err)
	}

	// Verify durable conflict audit row persisted via store inspection.
	roStore, err := store.Open(ctx, dbPath, store.Options{ReadOnly: true, Clock: clk})
	if err != nil {
		t.Fatalf("open ro store: %v", err)
	}
	defer roStore.Close()
	audits, err := roStore.ListAudit(ctx, trigger.DefaultNamespace, 0, 50)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	foundConflictAudit := false
	for _, a := range audits {
		if a.Reason == contract.ReasonEventConflict && a.Action == "event_conflict" {
			foundConflictAudit = true
		}
	}
	if !foundConflictAudit {
		t.Fatalf("expected event_conflict audit row, got %+v", audits)
	}
}

func TestInFlightCoalescingAndMultiCampaignIsolation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 6, 20, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "inflight_coalesce.db")

	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	var startOnce sync.Once

	exec := newFakeHostExecutor(clk.Now)
	exec.ackOnDrain = false   // Executor only drains up to cmd's ThroughSeq without dynamic higher ack
	exec.encodeAckRef = false // So mid-flight arrivals MUST trigger exactly 1 trailing coalesced wake W2!
	exec.onStart = func(_ context.Context, cmd contract.Command) {
		if inputUint64(cmd.Inputs["wake_generation"]) == 1 && cmd.Inputs["campaign_id"] == "camp-a" {
			startOnce.Do(func() {
				close(inStart)
				<-releaseStart
			})
		}
	}

	host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	defer host.Close()
	exec.host = host

	// Emit F1 for camp-a -> starts W1 concurrently inside Drain goroutine.
	if _, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "ca.1", "camp-a", 1, "1", t0)); err != nil {
		t.Fatalf("RecordFact(ca.1): %v", err)
	}

	drainDone := make(chan error, 1)
	go func() {
		_, derr := host.Drain(ctx)
		drainDone <- derr
	}()

	<-inStart

	// While W1 is in-flight in Start, commit F2..F4 for camp-a AND F1..F2 for camp-b.
	for i := 2; i <= 4; i++ {
		rec, err := host.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", fmt.Sprintf("ca.%d", i), "camp-a", int64(i), fmt.Sprintf("%d", i), t0.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("RecordFact(ca.%d): %v", i, err)
		}
		if rec.WakeTriggered {
			t.Fatalf("camp-a emitted concurrent wake while W1 was active")
		}
	}
	if _, err := host.RecordFact(ctx, makeFact(t, trigger.TopicCapacityReturned, "ada-tatrix", "cb.1", "camp-b", 1, "a", t0.Add(5*time.Second))); err != nil {
		t.Fatalf("RecordFact(cb.1): %v", err)
	}
	if _, err := host.RecordFact(ctx, makeFact(t, trigger.TopicOperatorStateChanged, "operator-cli", "cb.2", "camp-b", 1, "b", t0.Add(6*time.Second))); err != nil {
		t.Fatalf("RecordFact(cb.2): %v", err)
	}

	// Verify multi-campaign PendingFacts accuracy for camp-b before release.
	stB, ok, err := host.LookupCampaignWake(ctx, "camp-b")
	if err != nil || !ok || stB.PendingFacts != 2 {
		t.Fatalf("expected camp-b PendingFacts=2 independent of camp-a, got (%+v, %v, %v)", stB, ok, err)
	}

	close(releaseStart)
	if derr := <-drainDone; derr != nil {
		t.Fatalf("Drain: %v", derr)
	}

	stA, ok, err := host.LookupCampaignWake(ctx, "camp-a")
	if err != nil || !ok {
		t.Fatalf("LookupCampaignWake(camp-a) = (%+v, %v, %v)", stA, ok, err)
	}
	if stA.Dirty || stA.PendingFacts != 0 || stA.WakeGeneration != 2 || stA.DrainedFactCount != 4 {
		t.Fatalf("expected camp-a to coalesce F2..F4 into single W2 (gen=2), got %+v", stA)
	}

	stBAfter, ok, err := host.LookupCampaignWake(ctx, "camp-b")
	if err != nil || !ok || stBAfter.Dirty || stBAfter.PendingFacts != 0 || stBAfter.DrainedFactCount != 2 {
		t.Fatalf("unexpected camp-b final state: (%+v, %v, %v)", stBAfter, ok, err)
	}

	// Confirm every single fact for camp-a reached the executor across W1 + W2.
	var drainedIDs []string
	for _, c := range exec.snapshotCalls() {
		if c.Campaign == "camp-a" {
			for _, f := range c.Drained {
				drainedIDs = append(drainedIDs, f.Fact.ID)
			}
		}
	}
	if len(drainedIDs) != 4 || strings.Join(drainedIDs, ",") != "ca.1,ca.2,ca.3,ca.4" {
		t.Fatalf("unexpected camp-a drained sequence: %v", drainedIDs)
	}
}

func TestCrashRecoveryReplayReachesHost(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 6, 30, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "crash_recovery.db")

	// Persistent shared executor simulating external durable host state across process restart.
	exec := newFakeHostExecutor(clk.Now)

	// Window 1: Process dies right after durable fact append commits (FaultAfterAppend),
	// BEFORE any wake event can be emitted or executed.
	fc := testkit.NewFaultController()
	host1, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:    dbPath,
		Clock:     clk,
		Executor:  exec,
		CrashHook: fc,
	})
	if err != nil {
		t.Fatalf("OpenLocal(host1): %v", err)
	}
	exec.host = host1

	// Fact 1 deferred cleanly; Fact 2 hits FaultAfterAppend AFTER cr.2 + trigger.dirty.<campaign>
	// are durably committed, BEFORE wake emit runs.
	if _, err := host1.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "cr.1", "crash-camp", 1, "1", t0), trigger.WithDeferWake(true)); err != nil {
		t.Fatalf("RecordFact(cr.1): %v", err)
	}
	fc.ArmOnce(contract.FaultAfterAppend)
	_, err = host1.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "cr.2", "crash-camp", 2, "2", t0.Add(time.Second)))
	if err == nil || !testkit.IsInjectedCrash(err) {
		t.Fatalf("expected FaultAfterAppend simulated crash after cr.2 commit, got %v", err)
	}
	_ = host1.Close()

	// Process 2 restarts fresh against the SQLite DB -> Recover MUST reconcile
	// dirty state, emit coalesced wake, and deliver BOTH cr.1 and cr.2 to host!
	host2, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenLocal(host2): %v", err)
	}
	exec.host = host2

	rec1, err := host2.Recover(ctx)
	if err != nil {
		t.Fatalf("Recover(window1): %v", err)
	}
	if rec1.Drain.Completed < 1 {
		t.Fatalf("expected recovery to drive wake completion to executor, got %+v", rec1)
	}
	st1, ok, err := host2.LookupCampaignWake(ctx, "crash-camp")
	if err != nil || !ok || st1.Dirty || st1.PendingFacts != 0 || st1.DrainedFactCount != 2 {
		t.Fatalf("unexpected crash-camp state after window1 recovery: (%+v, %v, %v)", st1, ok, err)
	}

	// Window 2: Process dies right after Executor.Start runs externally BEFORE host ack
	// and BEFORE Dispatcher commits the handle/completion to SQLite (FaultAfterAcceptNoHandle).
	// Recover MUST resolve via Executor.Lookup + Verify WITHOUT re-invoking Executor.Start!
	fcAccept := testkit.NewFaultController()
	fcAccept.ArmOnce(contract.FaultAfterAcceptNoHandle)
	exec.mu.Lock()
	exec.ackOnDrain = false
	exec.faults = fcAccept
	exec.mu.Unlock()
	if _, err := host2.RecordFact(ctx, makeFact(t, trigger.TopicRetryDue, "eventum-local", "cr.3", "crash-camp", 3, "3", t0.Add(2*time.Second))); err != nil {
		t.Fatalf("RecordFact(cr.3): %v", err)
	}
	callsBeforeWindow2 := len(exec.snapshotCalls())
	for step := 0; step < 3 && len(exec.snapshotCalls()) == callsBeforeWindow2; step++ {
		_, _ = host2.StepOnce(ctx)
	}
	callsAfterCrash := len(exec.snapshotCalls())
	if callsAfterCrash != callsBeforeWindow2+1 {
		t.Fatalf("expected Start to have run once before FaultAfterAcceptNoHandle, calls before=%d after=%d", callsBeforeWindow2, callsAfterCrash)
	}
	statusAtCrash, err := host2.Status(ctx)
	if err != nil || statusAtCrash.ActiveSlots == 0 {
		t.Fatalf("expected unresolved active effect held in SQLite before restart, got (%+v, %v)", statusAtCrash, err)
	}
	stAtCrash, ok, err := host2.LookupCampaignWake(ctx, "crash-camp")
	if err != nil || !ok || !stAtCrash.Dirty || stAtCrash.DrainedFactCount != 2 {
		t.Fatalf("expected crash-camp still dirty before restart recovery, got (%+v, %v, %v)", stAtCrash, ok, err)
	}
	_ = host2.Close()

	// Process 3 restarts cleanly -> Recover resolves via Lookup+Verify without calling Start again.
	exec.mu.Lock()
	exec.faults = nil
	exec.mu.Unlock()
	host3, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenLocal(host3): %v", err)
	}
	defer host3.Close()
	exec.host = host3

	rec2, err := host3.Recover(ctx)
	if err != nil {
		t.Fatalf("Recover(window2): %v", err)
	}
	if rec2.EffectsResolved < 1 {
		t.Fatalf("expected Recover to resolve in-flight sending effect via Lookup+Verify, got %+v", rec2)
	}
	if gotCalls := len(exec.snapshotCalls()); gotCalls != callsAfterCrash {
		t.Fatalf("recovery duplicated non-started executor call: got %d, want %d", gotCalls, callsAfterCrash)
	}

	st2, ok, err := host3.LookupCampaignWake(ctx, "crash-camp")
	if err != nil || !ok || st2.Dirty || st2.PendingFacts != 0 || st2.DrainedFactCount != 3 {
		t.Fatalf("unexpected crash-camp state after window2 recovery: (%+v, %v, %v)", st2, ok, err)
	}
	wantReceipt := trigger.FormatAckReceipt(st2.DrainedThroughSeq, "wake-done")
	if st2.LastAckReceipt != wantReceipt {
		t.Fatalf("expected LastAckReceipt %q after Window 2 recovery, got %q", wantReceipt, st2.LastAckReceipt)
	}
	ackCrashDup, err := host3.AcknowledgeCampaign(ctx, "crash-camp", st2.DrainedThroughSeq, wantReceipt)
	if err != nil || !ackCrashDup.Duplicate {
		t.Fatalf("expected idempotent AcknowledgeCampaign on recovered Window 2 receipt, got (%+v, %v)", ackCrashDup, err)
	}
}

func TestAckValidationReadOnlyAndPackageBoundary(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 6, 40, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "ack_ro.db")

	hostExec := newFakeHostExecutor(clk.Now)
	host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: hostExec,
	})
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	hostExec.host = host

	r1, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "ack.1", "ack-camp", 1, "1", t0), trigger.WithDeferWake(true))
	if err != nil {
		t.Fatalf("RecordFact(ack.1): %v", err)
	}
	r2, err := host.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "ack.2", "ack-camp", 2, "2", t0.Add(time.Second)), trigger.WithDeferWake(true))
	if err != nil {
		t.Fatalf("RecordFact(ack.2): %v", err)
	}

	// Empty receipt rejected.
	if _, err := host.AcknowledgeCampaign(ctx, "ack-camp", r1.Record.Seq, " "); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected invalid error on empty receipt, got %v", err)
	}
	// Out-of-range seq rejected.
	if _, err := host.AcknowledgeCampaign(ctx, "ack-camp", r2.Record.Seq+99, "bad"); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected invalid error on out-of-range seq, got %v", err)
	}

	// Advance ack to r2.Record.Seq, verify idempotency and conflict on changed receipt.
	ack1, err := host.AcknowledgeCampaign(ctx, "ack-camp", r2.Record.Seq, "manual-ack-1")
	if err != nil || ack1.Duplicate || ack1.Dirty || ack1.ThroughSeq != r2.Record.Seq {
		t.Fatalf("AcknowledgeCampaign = (%+v, %v)", ack1, err)
	}
	ackDup, err := host.AcknowledgeCampaign(ctx, "ack-camp", r2.Record.Seq, "manual-ack-1")
	if err != nil || !ackDup.Duplicate {
		t.Fatalf("expected duplicate ack, got (%+v, %v)", ackDup, err)
	}
	if _, err := host.AcknowledgeCampaign(ctx, "ack-camp", r2.Record.Seq, "manual-ack-other"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch, got %v", err)
	}
	if _, err := host.AcknowledgeCampaign(ctx, "ack-camp", r1.Record.Seq, "manual-ack-1"); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected ReasonStaleEpoch on regression, got %v", err)
	}
	_ = host.Close()

	// Read-only host can read & lookup, fails closed on mutations.
	roHost, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		ReadOnly: true,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("OpenLocal(ReadOnly): %v", err)
	}
	defer roHost.Close()

	facts, err := roHost.ReadCampaignFacts(ctx, "ack-camp", 0, 10)
	if err != nil || len(facts) != 2 {
		t.Fatalf("ReadCampaignFacts(ro) = (%d, %v)", len(facts), err)
	}
	st, ok, err := roHost.LookupCampaignWake(ctx, "ack-camp")
	if err != nil || !ok || st.DrainedFactCount != 2 {
		t.Fatalf("LookupCampaignWake(ro) = (%+v, %v, %v)", st, ok, err)
	}
	if _, err := roHost.Drain(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on ReadOnly Drain, got %v", err)
	}

	// Verify dependency hygiene: zero Ada imports, zero replace directives.
	goModBytes, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(goModBytes), "\nreplace ") || strings.HasPrefix(string(goModBytes), "replace ") {
		t.Fatalf("go.mod must not contain committed replace directives")
	}

	cmd := exec.Command("go", "list", "-deps", "./trigger/...")
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./trigger/... failed: %v\n%s", err, string(out))
	}
	for _, pkg := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		lp := strings.ToLower(strings.TrimSpace(pkg))
		if lp == "ada" || strings.Contains(lp, "/ada/") || strings.HasSuffix(lp, "/ada") {
			t.Fatalf("trigger package must never depend on ada package %q", pkg)
		}
	}
}

func TestPublishFactPauseResumeAndAuthz(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 6, 50, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "publish_pause_authz.db")

	hostExec := newFakeHostExecutor(clk.Now)
	host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: hostExec,
	})
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	defer host.Close()
	hostExec.host = host

	// Fail-closed authorization on unauthorized source and wrong namespace.
	badSourceEv := makeFact(t, trigger.TopicJobSettled, "untrusted-feed", "bad.src.1", "auth-camp", 1, "1", t0)
	if _, err := host.RecordFact(ctx, badSourceEv); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for untrusted source, got %v", err)
	}
	badNSEv, err := (trigger.ExperimentFact{
		Topic:         trigger.TopicJobSettled,
		Namespace:     "other-namespace",
		Source:        "nectere-feed",
		ID:            "bad.ns.1",
		OccurredAt:    t0,
		CampaignID:    "auth-camp",
		GraphRevision: 1,
		RecordRef:     "nectere:1",
		PayloadDigest: contract.Digest(strings.Repeat("1", 64)),
	}).Event()
	if err != nil {
		t.Fatalf("build badNSEv: %v", err)
	}
	if _, err := host.RecordFact(ctx, badNSEv); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for wrong namespace, got %v", err)
	}

	// PublishFact records fact and drains to quiescence in one call.
	pub, err := host.PublishFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "pub.1", "pub-camp", 1, "2", t0))
	if err != nil {
		t.Fatalf("PublishFact: %v", err)
	}
	if pub.Drain.Completed != 1 || pub.Fact.CampaignState.Dirty || pub.Fact.CampaignState.PendingFacts != 0 {
		t.Fatalf("unexpected PublishFact outcome: %+v", pub)
	}

	// Pause -> RecordRawFact preserves fact dirty -> Resume drains it cleanly.
	if err := host.Pause(ctx, trigger.DefaultPrincipal, "maintenance window"); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	rawFact := []byte(`{
		"schema": "eventum.event/v1",
		"namespace": "catena-experiments",
		"source": "ada-tatrix",
		"id": "pause.raw.1",
		"type": "experiment.evidence_imported",
		"subject": "pub-camp",
		"occurred_at": "2026-12-26T06:50:05Z",
		"correlation": "pub-camp",
		"data": {
			"campaign_id": "pub-camp",
			"graph_revision": 2,
			"imported_count": 1,
			"payload_digest": "3333333333333333333333333333333333333333333333333333333333333333",
			"record_ref": "tatrix:2"
		}
	}`)
	rRaw, err := host.RecordRawFact(ctx, rawFact, "")
	if err != nil {
		t.Fatalf("RecordRawFact while paused: %v", err)
	}
	if !rRaw.WakeTriggered {
		t.Fatalf("expected wake to be queued durably even while paused")
	}
	pausedDrain, err := host.Drain(ctx)
	if err != nil || !pausedDrain.Paused || pausedDrain.Completed != 0 {
		t.Fatalf("expected paused Drain no-op, got (%+v, %v)", pausedDrain, err)
	}
	resumed, err := host.Resume(ctx, trigger.DefaultPrincipal, "resume work")
	if err != nil || resumed.Paused || resumed.Completed != 1 {
		t.Fatalf("expected Resume to drain queued wake, got (%+v, %v)", resumed, err)
	}
	stAfter, ok, err := host.LookupCampaignWake(ctx, "pub-camp")
	if err != nil || !ok || stAfter.Dirty || stAfter.DrainedFactCount != 2 {
		t.Fatalf("unexpected pub-camp state after Resume: (%+v, %v, %v)", stAfter, ok, err)
	}
}

func TestMultiWakeSequentialReceiptAndEmptyReceiptAck(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC)

	t.Run("sequential_formatted_ack_receipts", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		hostExec := newFakeHostExecutor(clk.Now)
		hostExec.ackOnDrain = false
		hostExec.encodeAckRef = true

		host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
			DBPath:   filepath.Join(t.TempDir(), "seq_receipts.db"),
			Clock:    clk,
			Executor: hostExec,
		})
		if err != nil {
			t.Fatalf("OpenLocal: %v", err)
		}
		defer host.Close()
		hostExec.host = host

		r1, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "mw.1", "seq-camp", 1, "1", t0))
		if err != nil {
			t.Fatalf("RecordFact(mw.1): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(wake1): %v", err)
		}
		r2, err := host.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "mw.2", "seq-camp", 2, "2", t0.Add(time.Second)))
		if err != nil {
			t.Fatalf("RecordFact(mw.2): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(wake2): %v", err)
		}

		want2 := trigger.FormatAckReceipt(r2.Record.Seq, "wake-done")
		st, ok, err := host.LookupCampaignWake(ctx, "seq-camp")
		if err != nil || !ok || st.DrainedThroughSeq != r2.Record.Seq || st.LastAckReceipt != want2 {
			t.Fatalf("unexpected state after Wake 2: st=(%+v, %v, %v), r1.Seq=%d, want2=%q", st, ok, err, r1.Record.Seq, want2)
		}
		ackDup, err := host.AcknowledgeCampaign(ctx, "seq-camp", r2.Record.Seq, want2)
		if err != nil || !ackDup.Duplicate || ackDup.ReceiptRef != want2 {
			t.Fatalf("expected idempotent ack on Wake 2 receipt %q, got (%+v, %v)", want2, ackDup, err)
		}
		if _, err := host.AcknowledgeCampaign(ctx, "seq-camp", r2.Record.Seq, "other-receipt"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
			t.Fatalf("expected ReasonReceiptMismatch on conflicting receipt, got %v", err)
		}
	})

	t.Run("plain_receipt_update_and_explicit_ahead_preservation", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		hostExec := newFakeHostExecutor(clk.Now)
		hostExec.ackOnDrain = false
		hostExec.encodeAckRef = false

		host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
			DBPath:   filepath.Join(t.TempDir(), "plain_receipt.db"),
			Clock:    clk,
			Executor: hostExec,
		})
		if err != nil {
			t.Fatalf("OpenLocal: %v", err)
		}
		defer host.Close()
		hostExec.host = host

		// Wake 1 sets plain receipt "wake-done-<seq1>".
		if _, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "pr.1", "plain-camp", 1, "1", t0)); err != nil {
			t.Fatalf("RecordFact(pr.1): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(wake1): %v", err)
		}

		// Wake 2 advances drained seq -> LastAckReceipt must replace Wake 1's plain receipt.
		r2, err := host.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "pr.2", "plain-camp", 2, "2", t0.Add(time.Second)))
		if err != nil {
			t.Fatalf("RecordFact(pr.2): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(wake2): %v", err)
		}
		wantPlain2 := fmt.Sprintf("wake-done-%d", r2.Record.Seq)
		st2, ok, err := host.LookupCampaignWake(ctx, "plain-camp")
		if err != nil || !ok || st2.LastAckReceipt != wantPlain2 {
			t.Fatalf("expected updated plain LastAckReceipt %q, got (%+v, %v, %v)", wantPlain2, st2, ok, err)
		}

		// If explicit AcknowledgeCampaign jumps ahead while Wake 3 is active, later Wake 3 settlement
		// with drained <= DrainedThroughSeq must preserve the explicit receipt.
		r3, err := host.RecordFact(ctx, makeFact(t, trigger.TopicRetryDue, "eventum-local", "pr.3", "plain-camp", 3, "3", t0.Add(2*time.Second)))
		if err != nil {
			t.Fatalf("RecordFact(pr.3): %v", err)
		}
		if _, err := host.AcknowledgeCampaign(ctx, "plain-camp", r3.Record.Seq, "explicit-ahead"); err != nil {
			t.Fatalf("AcknowledgeCampaign(explicit-ahead): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(wake3): %v", err)
		}
		st3, ok, err := host.LookupCampaignWake(ctx, "plain-camp")
		if err != nil || !ok || st3.DrainedThroughSeq != r3.Record.Seq || st3.LastAckReceipt != "explicit-ahead" {
			t.Fatalf("expected explicit-ahead preserved at seq %d, got (%+v, %v, %v)", r3.Record.Seq, st3, ok, err)
		}
	})

	t.Run("empty_receipt_backfill_boundary", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		hostExec := newFakeHostExecutor(clk.Now)
		dbPath := filepath.Join(t.TempDir(), "empty_backfill.db")

		host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: hostExec,
		})
		if err != nil {
			t.Fatalf("OpenLocal: %v", err)
		}
		hostExec.host = host

		// Commit fact with deferred wake, then advance DrainedThroughSeq via state with empty LastAckReceipt.
		r1, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "eb.1", "backfill-camp", 1, "1", t0), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordFact(eb.1): %v", err)
		}
		_ = host.Close()

		rawStore, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		rawVal, ok, err := rawStore.GetRuntimeState(ctx, "trigger.wake.backfill-camp")
		if err != nil || !ok {
			_ = rawStore.Close()
			t.Fatalf("GetRuntimeState = (%v, %v)", ok, err)
		}
		patched := strings.Replace(rawVal, `"drained_through_seq":0`, fmt.Sprintf(`"drained_through_seq":%d`, r1.Record.Seq), 1)
		patched = strings.Replace(patched, `"drained_fact_count":0`, `"drained_fact_count":1`, 1)
		if err := rawStore.SetRuntimeState(ctx, "trigger.wake.backfill-camp", patched, t0); err != nil {
			_ = rawStore.Close()
			t.Fatalf("SetRuntimeState: %v", err)
		}
		_ = rawStore.DeleteRuntimeState(ctx, "trigger.dirty.backfill-camp")
		_ = rawStore.Close()

		host2, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: hostExec,
		})
		if err != nil {
			t.Fatalf("OpenLocal(host2): %v", err)
		}
		defer host2.Close()

		ack1, err := host2.AcknowledgeCampaign(ctx, "backfill-camp", r1.Record.Seq, "first-ack")
		if err != nil || !ack1.Duplicate || ack1.ReceiptRef != "first-ack" {
			t.Fatalf("expected empty-receipt backfill at drained seq, got (%+v, %v)", ack1, err)
		}
		ack2, err := host2.AcknowledgeCampaign(ctx, "backfill-camp", r1.Record.Seq, "first-ack")
		if err != nil || !ack2.Duplicate || ack2.ReceiptRef != "first-ack" {
			t.Fatalf("expected repeat backfill match, got (%+v, %v)", ack2, err)
		}
		if _, err := host2.AcknowledgeCampaign(ctx, "backfill-camp", r1.Record.Seq, "wrong-ack"); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
			t.Fatalf("expected ReasonReceiptMismatch after backfill, got %v", err)
		}
	})
}

func TestPartialAckInFlightAndTrailingFactPendingCount(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 7, 10, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "partial_ack_inflight.db")

	inWake1 := make(chan struct{})
	releaseWake1 := make(chan struct{})
	inWake2 := make(chan struct{})
	releaseWake2 := make(chan struct{})
	var w1Once, w2Once sync.Once

	hostExec := newFakeHostExecutor(clk.Now)
	hostExec.ackOnDrain = false
	hostExec.encodeAckRef = false
	hostExec.onStart = func(_ context.Context, cmd contract.Command) {
		switch inputUint64(cmd.Inputs["wake_generation"]) {
		case 1:
			w1Once.Do(func() {
				close(inWake1)
				<-releaseWake1
			})
		case 2:
			w2Once.Do(func() {
				close(inWake2)
				<-releaseWake2
			})
		}
	}

	host, err := trigger.OpenLocal(ctx, trigger.LocalConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: hostExec,
	})
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	defer host.Close()
	hostExec.host = host

	// Queue Wake 1 covering seq 1..2 (ActiveThroughSeq=r2.Seq, ActiveBatchFacts=2).
	r1, err := host.RecordFact(ctx, makeFact(t, trigger.TopicJobSettled, "nectere-feed", "pa.1", "partial-camp", 1, "1", t0), trigger.WithDeferWake(true))
	if err != nil {
		t.Fatalf("RecordFact(pa.1): %v", err)
	}
	r2, err := host.RecordFact(ctx, makeFact(t, trigger.TopicEvidenceImported, "ada-tatrix", "pa.2", "partial-camp", 2, "2", t0.Add(time.Second)))
	if err != nil {
		t.Fatalf("RecordFact(pa.2): %v", err)
	}
	if !r2.WakeTriggered || r2.Wake.BatchFacts != 2 {
		t.Fatalf("expected Wake 1 covering 2 facts, got %+v", r2.Wake)
	}

	drainDone := make(chan error, 1)
	go func() {
		_, derr := host.Drain(ctx)
		drainDone <- derr
	}()

	// While Wake 1 is running: record Fact 3 and partial-ack Fact 1 (r1.Record.Seq).
	<-inWake1
	r3, err := host.RecordFact(ctx, makeFact(t, trigger.TopicCapacityReturned, "ada-tatrix", "pa.3", "partial-camp", 3, "3", t0.Add(2*time.Second)))
	if err != nil {
		t.Fatalf("RecordFact(pa.3): %v", err)
	}
	ack1, err := host.AcknowledgeCampaign(ctx, "partial-camp", r1.Record.Seq, "partial-ack-1")
	if err != nil || ack1.CampaignState.DrainedFactCount != 1 || ack1.CampaignState.PendingFacts != 2 {
		t.Fatalf("unexpected partial ack state: (%+v, %v)", ack1, err)
	}

	// Release Wake 1 -> Wake 1 settles at r2.Record.Seq < r3.Record.Seq, then Drain emits Wake 2.
	close(releaseWake1)
	<-inWake2

	// Assert intermediate state BEFORE Wake 2 finishes: DrainedFactCount MUST be 2 (not double-counted 3)
	// and PendingFacts MUST be 1 (Fact 3 still pending)!
	stMid, ok, err := host.LookupCampaignWake(ctx, "partial-camp")
	if err != nil || !ok {
		t.Fatalf("LookupCampaignWake(mid) = (%+v, %v, %v)", stMid, ok, err)
	}
	if stMid.DrainedThroughSeq != r2.Record.Seq || stMid.DrainedFactCount != 2 || stMid.PendingFacts != 1 || !stMid.Dirty || stMid.WakeGeneration != 2 {
		t.Fatalf("double-counted DrainedFactCount or wrong PendingFacts after Wake 1 settlement: %+v", stMid)
	}

	close(releaseWake2)
	if derr := <-drainDone; derr != nil {
		t.Fatalf("Drain: %v", derr)
	}

	stEnd, ok, err := host.LookupCampaignWake(ctx, "partial-camp")
	if err != nil || !ok || stEnd.Dirty || stEnd.DrainedThroughSeq != r3.Record.Seq || stEnd.DrainedFactCount != 3 || stEnd.PendingFacts != 0 {
		t.Fatalf("unexpected final state after Wake 2: (%+v, %v, %v)", stEnd, ok, err)
	}
}

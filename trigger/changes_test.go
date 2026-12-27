package trigger_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/trigger"
)

type scopedWakeCall struct {
	EffectKey  contract.Key
	RunKey     contract.Key
	ScopeKey   string
	Scope      trigger.ConsumerScope
	Generation uint64
	SinceSeq   uint64
	ThroughSeq uint64
	Facts      []trigger.ChangeRecord
}

type fakeScopedExecutor struct {
	mu             sync.Mutex
	host           trigger.WakePort
	ackOnDrain     bool
	encodeAckRef   bool
	skipRead       bool
	overrideAckSeq uint64
	activeByKey    map[string]int
	maxInFlight    map[string]int
	calls          []scopedWakeCall
	byKey          map[contract.Key]contract.Observation
	byHandle       map[contract.Handle]contract.Observation
	faults         contract.CrashHook
	onStart        func(ctx context.Context, cmd contract.Command, scope trigger.ConsumerScope, gen uint64)
	nowFn          func() time.Time
}

func newFakeScopedExecutor(nowFn func() time.Time) *fakeScopedExecutor {
	return &fakeScopedExecutor{
		ackOnDrain:   true,
		encodeAckRef: true,
		activeByKey:  make(map[string]int),
		maxInFlight:  make(map[string]int),
		byKey:        make(map[contract.Key]contract.Observation),
		byHandle:     make(map[contract.Handle]contract.Observation),
		nowFn:        nowFn,
	}
}

func (e *fakeScopedExecutor) Capabilities(context.Context) (contract.ExecutorCapabilities, error) {
	return contract.ExecutorCapabilities{
		Adapter:         "fake-scoped-consumer-host",
		Version:         "1",
		IdempotentStart: true,
		LookupByKey:     true,
		VerifyLevels:    []contract.VerifyLevel{contract.VerifyAccepted, contract.VerifyCompleted},
	}, nil
}

func (e *fakeScopedExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	scope := trigger.ConsumerScope{
		Tenant:      inputString(cmd.Inputs["tenant"]),
		Application: inputString(cmd.Inputs["application"]),
		Subject:     inputString(cmd.Inputs["subject"]),
		Workflow:    inputString(cmd.Inputs["workflow"]),
		Consumer:    inputString(cmd.Inputs["consumer"]),
	}
	scopeKey := inputString(cmd.Inputs["scope_key"])
	sinceSeq := inputUint64(cmd.Inputs["since_seq"])
	throughSeq := inputUint64(cmd.Inputs["through_seq"])
	wakeGen := inputUint64(cmd.Inputs["wake_generation"])

	e.mu.Lock()
	e.activeByKey[scopeKey]++
	if e.activeByKey[scopeKey] > e.maxInFlight[scopeKey] {
		e.maxInFlight[scopeKey] = e.activeByKey[scopeKey]
	}
	onStart := e.onStart
	host := e.host
	ackOnDrain := e.ackOnDrain
	encodeAckRef := e.encodeAckRef
	skipRead := e.skipRead
	overrideAckSeq := e.overrideAckSeq
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.activeByKey[scopeKey]--
		e.mu.Unlock()
	}()

	if onStart != nil {
		onStart(ctx, cmd, scope, wakeGen)
	}

	var drained []trigger.ChangeRecord
	cursor := sinceSeq
	maxSeq := sinceSeq
	if !skipRead && host != nil && scope.Consumer != "" && throughSeq > sinceSeq {
		for {
			page, err := host.ReadChanges(ctx, trigger.ScopedReadRequest{
				Scope:             scope,
				AfterSeq:          cursor,
				ThroughSeq:        throughSeq,
				MaxRows:           4,
				MaxScannedRecords: 4,
				MaxBytes:          64 * 1024,
			})
			if err != nil {
				return "", err
			}
			drained = append(drained, page.Records...)
			for _, rec := range page.Records {
				if rec.Record.Seq > maxSeq {
					maxSeq = rec.Record.Seq
				}
			}
			if page.ScanCursor > cursor {
				cursor = page.ScanCursor
			}
			if !page.HasMore || cursor >= throughSeq {
				break
			}
		}
		if maxSeq < throughSeq && cursor >= throughSeq {
			maxSeq = throughSeq
		}
	}

	if overrideAckSeq > 0 {
		maxSeq = overrideAckSeq
	} else if skipRead && maxSeq == sinceSeq {
		maxSeq = throughSeq
	}

	now := e.nowFn()
	outRef := fmt.Sprintf("scoped-plain:gen=%d:seq=%d", wakeGen, maxSeq)
	if encodeAckRef && maxSeq > 0 {
		outRef = trigger.FormatScopedAckReceipt(scopeKey, wakeGen, maxSeq, "executor")
	}
	if ackOnDrain && host != nil && maxSeq > sinceSeq {
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope:      scope,
			Generation: wakeGen,
			ThroughSeq: maxSeq,
			ReceiptRef: outRef,
		}); err != nil {
			return "", err
		}
	}

	handle := contract.Handle("sh-" + string(cmd.EffectKey)[:16])
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%d", scopeKey, wakeGen, sinceSeq, maxSeq)))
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
	e.calls = append(e.calls, scopedWakeCall{
		EffectKey:  cmd.EffectKey,
		RunKey:     cmd.RunKey,
		ScopeKey:   scopeKey,
		Scope:      scope,
		Generation: wakeGen,
		SinceSeq:   sinceSeq,
		ThroughSeq: throughSeq,
		Facts:      drained,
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

func (e *fakeScopedExecutor) Lookup(_ context.Context, key contract.Key) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs, ok := e.byKey[key]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonNotStarted, "not started")
	}
	return obs, nil
}

func (e *fakeScopedExecutor) Inspect(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs, ok := e.byHandle[h]
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, "handle missing")
	}
	return obs, nil
}

func (e *fakeScopedExecutor) Cancel(_ context.Context, h contract.Handle) (contract.Observation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	obs := e.byHandle[h]
	obs.Status = contract.EffectCancelled
	obs.ObservedAt = e.nowFn()
	return obs, nil
}

func (e *fakeScopedExecutor) Verify(_ context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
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

func (e *fakeScopedExecutor) snapshotCalls() []scopedWakeCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]scopedWakeCall, len(e.calls))
	copy(out, e.calls)
	return out
}

func inputString(v any) string {
	s, _ := v.(string)
	return s
}

func makeChangeFact(topic, source, id string, scope trigger.ConsumerScope, occ time.Time, rev int64, digChar string) trigger.ChangeFact {
	return trigger.ChangeFact{
		Topic:         topic,
		Namespace:     trigger.DefaultChangeNamespace,
		Source:        source,
		ID:            id,
		OccurredAt:    occ,
		Scope:         scope,
		RecordRef:     source + ":" + id,
		PayloadDigest: contract.Digest(strings.Repeat(digChar, 64)),
		Revision:      &rev,
		SwarmID:       scope.Subject,
	}
}

func TestConsumerScopeBijectivityAndValidation(t *testing.T) {
	pairs := [][2]trigger.ConsumerScope{
		{
			{Tenant: "t|a", Application: "b", Subject: "swm-1", Workflow: "wf-1", Consumer: "review"},
			{Tenant: "t", Application: "a|b", Subject: "swm-1", Workflow: "wf-1", Consumer: "review"},
		},
		{
			{Tenant: "t:1", Application: "app", Subject: "2:sub", Workflow: "wf-1", Consumer: "review"},
			{Tenant: "t", Application: "1:app:2", Subject: "sub", Workflow: "wf-1", Consumer: "review"},
		},
		{
			{Tenant: "tenant-1", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview},
			{Tenant: "tenant-1", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerProvenance},
		},
	}

	for i, pair := range pairs {
		encA, err := pair[0].Encode()
		if err != nil {
			t.Fatalf("pair[%d][0].Encode: %v", i, err)
		}
		encB, err := pair[1].Encode()
		if err != nil {
			t.Fatalf("pair[%d][1].Encode: %v", i, err)
		}
		if encA == encB {
			t.Fatalf("pair[%d] collided on Encode: %q", i, encA)
		}
		decA, err := trigger.DecodeConsumerScope(encA)
		if err != nil || decA != pair[0] {
			t.Fatalf("pair[%d][0] round-trip = (%+v, %v), want %+v", i, decA, err, pair[0])
		}
		keyA, err := pair[0].CorrelationKey()
		if err != nil {
			t.Fatalf("pair[%d][0].CorrelationKey: %v", i, err)
		}
		keyB, err := pair[1].CorrelationKey()
		if err != nil {
			t.Fatalf("pair[%d][1].CorrelationKey: %v", i, err)
		}
		if keyA == keyB {
			t.Fatalf("pair[%d] collided on CorrelationKey: %q", i, keyA)
		}
		if err := contract.ValidateID(keyA); err != nil {
			t.Fatalf("CorrelationKey %q invalid Eventum ID: %v", keyA, err)
		}
		subjID, err := pair[0].SubjectID()
		if err != nil {
			t.Fatalf("SubjectID: %v", err)
		}
		if err := contract.ValidateID(subjID); err != nil {
			t.Fatalf("SubjectID %q invalid Eventum ID: %v", subjID, err)
		}
	}

	badEncoded := []string{
		"",
		"v2|1:a|1:b|1:c|1:d|1:e",
		"v1|2:a|1:b|1:c|1:d|1:e",
		"v1|1:a|1:b|1:c|1:d|1:e|extra",
		"v1|1:a|1:b|1:c|3:bad/wf|1:e",
	}
	for _, raw := range badEncoded {
		if _, err := trigger.DecodeConsumerScope(raw); err == nil {
			t.Fatalf("DecodeConsumerScope(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestChangeFactValidationHygieneAndClosedExperimentVocabulary(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	scope := trigger.ConsumerScope{
		Tenant:      "tenant-a",
		Application: "nectere",
		Subject:     "swm-01",
		Workflow:    trigger.DefaultChangeWorkflowID,
		Consumer:    trigger.ConsumerReview,
	}

	gen := int64(2)
	rev := int64(7)
	srcSeq := int64(19)
	headDig := contract.Digest(strings.Repeat("a", 64))
	fact := makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", "prov.1", scope, t0, rev, "b")
	fact.Scope.Consumer = trigger.ConsumerProvenance
	fact.Purpose = "witness_check"
	fact.Generation = &gen
	fact.SourceSeq = &srcSeq
	fact.TaskName = "t-verify"
	fact.StageID = "stage-2"
	fact.SlotID = "slot-out"
	fact.GraphID = "graph-1"
	fact.ClaimID = "claim-9"
	fact.HeadDigest = headDig
	fact.ReasonCode = "ok"
	fact.ReasonRef = "vestigium:diff-9"
	fact.Extra = map[string]any{"attempt": int64(1)}

	ev, err := fact.Event()
	if err != nil {
		t.Fatalf("fact.Event: %v", err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal(ev): %v", err)
	}
	decEv, gotFact, err := trigger.DecodeChangeFact(raw)
	if err != nil {
		t.Fatalf("DecodeChangeFact: %v", err)
	}
	if decEv.ID != fact.ID || gotFact.Scope != fact.Scope || gotFact.HeadDigest != headDig ||
		gotFact.Generation == nil || *gotFact.Generation != gen ||
		gotFact.SourceSeq == nil || *gotFact.SourceSeq != srcSeq ||
		gotFact.SlotID != "slot-out" || gotFact.ReasonRef != "vestigium:diff-9" {
		t.Fatalf("unexpected decoded ChangeFact: %+v", gotFact)
	}

	// Closed vocabulary: experiment.job_settled must be rejected as a change fact,
	// and review.changed must be rejected as an ExperimentFact.
	fakeExpEv := makeFact(t, trigger.TopicJobSettled, "nectere-feed", "exp.fake.1", "camp-1", 1, "1", t0)
	if _, err := trigger.ExtractChangeFact(fakeExpEv); err == nil {
		t.Fatalf("ExtractChangeFact accepted experiment event")
	}
	if _, err := trigger.ExtractExperimentFact(ev); err == nil {
		t.Fatalf("ExtractExperimentFact accepted provenance.changed event")
	}

	// Hygiene: reject forbidden keys, URL schemes, and secret markers.
	badRefs := []string{
		"https://internal.example/diff",
		"file:///tmp/secret",
		"nectere:token=abc123",
	}
	for _, badRef := range badRefs {
		bf := fact
		bf.RecordRef = badRef
		if _, err := bf.Event(); err == nil {
			t.Fatalf("expected hygiene failure for record_ref=%q", badRef)
		}
	}
	badExtra := fact
	badExtra.Extra = map[string]any{"diff": "secret patch"}
	if _, err := badExtra.Event(); err == nil {
		t.Fatalf("expected forbidden key 'diff' rejection")
	}

	// Separation between experiment and change workflows: change-only WakePort refuses
	// campaign RecordFact/WakeCampaign when IncludeExperimentWorkflow=false.
	dbOnly := filepath.Join(t.TempDir(), "change_only.db")
	exec := newFakeScopedExecutor(clk.Now)
	portOnly, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
		DBPath:   dbOnly,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenWakePort(change-only): %v", err)
	}
	exec.host = portOnly
	defer portOnly.Close()

	var _ trigger.WakePort = portOnly
	if _, err := portOnly.RecordFact(ctx, fakeExpEv); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference on RecordFact with change-only host, got %v", err)
	}
	if _, err := portOnly.WakeCampaign(ctx, "camp-1"); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference on WakeCampaign with change-only host, got %v", err)
	}

	// Combined host preserves experiment workflow cleanly while keeping workflows distinct.
	dbBoth := filepath.Join(t.TempDir(), "both.db")
	expExec := newFakeHostExecutor(clk.Now)
	bothExec := newFakeScopedExecutor(clk.Now)
	bothHost, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
		DBPath:                    dbBoth,
		Clock:                     clk,
		IncludeExperimentWorkflow: true,
		TargetExecutors: map[string]contract.Executor{
			trigger.DefaultTargetID:       expExec,
			trigger.DefaultChangeTargetID: bothExec,
		},
	})
	if err != nil {
		t.Fatalf("OpenWakePort(combined): %v", err)
	}
	defer bothHost.Close()
	expExec.host = bothHost
	bothExec.host = bothHost

	expOut, err := bothHost.PublishFact(ctx, fakeExpEv)
	if err != nil || expOut.Drain.Completed != 1 {
		t.Fatalf("PublishFact on combined host = (%+v, %v)", expOut, err)
	}
	revFact := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "rev.combined.1", scope, t0, 1, "c")
	chgOut, err := bothHost.PublishChange(ctx, revFact)
	if err != nil || chgOut.Drain.Completed != 1 {
		t.Fatalf("PublishChange on combined host = (%+v, %v)", chgOut, err)
	}
	stCamp, campOK, _ := bothHost.LookupCampaignWake(ctx, "camp-1")
	stScope, scopeOK, _ := bothHost.LookupScopedWake(ctx, scope)
	if !campOK || stCamp.Dirty || !scopeOK || stScope.Dirty {
		t.Fatalf("unexpected combined final states: camp=(%+v,%v) scope=(%+v,%v)", stCamp, campOK, stScope, scopeOK)
	}
}

func TestChangePortMultiTenantBurstDedupeAndCoalescing(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "multi_tenant_burst.db")

	expExec := newFakeHostExecutor(clk.Now)
	scopedExec := newFakeScopedExecutor(clk.Now)

	host, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
		DBPath:                    dbPath,
		Clock:                     clk,
		IncludeExperimentWorkflow: true,
		AllowedSources:            []string{"nectere-review", "nectere-provenance"},
		AllowedRefPrefixes:        []string{"nectere:", "vestigium:"},
		TargetExecutors: map[string]contract.Executor{
			trigger.DefaultTargetID:       expExec,
			trigger.DefaultChangeTargetID: scopedExec,
		},
	})
	if err != nil {
		t.Fatalf("OpenWakePort: %v", err)
	}
	defer host.Close()
	expExec.host = host
	scopedExec.host = host

	// Disallowed source, ref prefix, and unregistered workflow must fail closed.
	baseScope := trigger.ConsumerScope{
		Tenant:      "tenant-alpha",
		Application: "nectere",
		Subject:     "swm-shared",
		Workflow:    trigger.DefaultChangeWorkflowID,
		Consumer:    trigger.ConsumerReview,
	}
	badSrc := makeChangeFact(trigger.TopicReviewChanged, "untrusted-feed", "bad.src.1", baseScope, t0, 1, "1")
	if _, err := host.RecordChange(ctx, badSrc); !contract.IsReason(err, contract.ReasonSourceDenied) {
		t.Fatalf("expected ReasonSourceDenied, got %v", err)
	}
	badRef := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "bad.ref.1", baseScope, t0, 1, "1")
	badRef.RecordRef = "unknown-prefix:123"
	if _, err := host.RecordChange(ctx, badRef); !contract.IsKind(err, contract.ErrKindDenied) || !contract.IsReason(err, contract.ReasonRejected) {
		t.Fatalf("expected ErrKindDenied/ReasonRejected for bad ref prefix, got %v", err)
	}
	badWF := baseScope
	badWF.Workflow = "unregistered-wf"
	badWFFact := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "bad.wf.1", badWF, t0, 1, "1")
	if _, err := host.RecordChange(ctx, badWFFact); !contract.IsReason(err, contract.ReasonMissingReference) {
		t.Fatalf("expected ReasonMissingReference for unregistered workflow, got %v", err)
	}

	// 2 tenants x 2 consumers (review vs provenance on same swarm) = 4 independent scopes.
	scopes := []trigger.ConsumerScope{
		{Tenant: "tenant-alpha", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview},
		{Tenant: "tenant-alpha", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerProvenance},
		{Tenant: "tenant-beta", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview},
		{Tenant: "tenant-beta", Application: "nectere", Subject: "swm-shared", Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerProvenance},
	}

	// Interleave unrelated experiment traffic + 100 unique facts + 100 exact duplicate retries.
	var firstSeqByID = make(map[string]uint64)
	for round := 0; round < 25; round++ {
		if round%5 == 0 {
			expEv := makeFact(t, trigger.TopicJobSettled, "nectere-feed", fmt.Sprintf("exp.interleave.%d", round), "camp-noise", int64(round+1), "e", t0.Add(time.Duration(round)*time.Second))
			if _, err := host.RecordFact(ctx, expEv); err != nil {
				t.Fatalf("RecordFact(interleave %d): %v", round, err)
			}
		}
		for sIdx, sc := range scopes {
			topic := trigger.TopicReviewChanged
			src := "nectere-review"
			ref := fmt.Sprintf("nectere:rev-%d-%d", sIdx, round)
			if sc.Consumer == trigger.ConsumerProvenance {
				topic = trigger.TopicProvenanceChanged
				src = "nectere-provenance"
				ref = fmt.Sprintf("vestigium:prov-%d-%d", sIdx, round)
			}
			id := fmt.Sprintf("burst.s%d.r%02d", sIdx, round)
			f := trigger.ChangeFact{
				Topic:         topic,
				Namespace:     trigger.DefaultChangeNamespace,
				Source:        src,
				ID:            id,
				OccurredAt:    t0.Add(time.Duration(round*10+sIdx) * time.Millisecond),
				Scope:         sc,
				RecordRef:     ref,
				PayloadDigest: contract.Digest(strings.Repeat(fmt.Sprintf("%x", (round+sIdx)%15+1), 64)),
				Revision:      func(v int64) *int64 { return &v }(int64(round + 1)),
			}

			rec1, err := host.RecordChange(ctx, f)
			if err != nil {
				t.Fatalf("RecordChange(%s): %v", id, err)
			}
			if rec1.Duplicate {
				t.Fatalf("unexpected Duplicate=true on first record %s", id)
			}
			// Only the first record per key emits a wake while prior wake is still pending.
			if round == 0 && !rec1.WakeTriggered {
				t.Fatalf("expected WakeTriggered=true on first fact for scope %d", sIdx)
			}
			if round > 0 && rec1.WakeTriggered {
				t.Fatalf("expected <=1 outstanding wake per scope %d on round %d", sIdx, round)
			}
			firstSeqByID[id] = rec1.Record.Seq

			// Exact duplicate retry returns prior fact seq and emits nothing.
			dupRec, err := host.RecordChange(ctx, f)
			if err != nil {
				t.Fatalf("RecordChange(dup %s): %v", id, err)
			}
			if !dupRec.Duplicate || dupRec.Record.Seq != rec1.Record.Seq || dupRec.WakeTriggered {
				t.Fatalf("unexpected dup receipt for %s: %+v", id, dupRec)
			}

			// Conflicting bytes under same identity must fail closed once per scope.
			if round == 0 {
				conflict := f
				conflict.PayloadDigest = contract.Digest(strings.Repeat("0", 64))
				if _, err := host.RecordChange(ctx, conflict); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonEventConflict) {
					t.Fatalf("expected ErrKindConflict/ReasonEventConflict for %s, got %v", id, err)
				}
			}
		}
	}

	// Verify all 4 keys exist independently and have 25 facts pending before drain.
	for i, sc := range scopes {
		st, ok, err := host.LookupScopedWake(ctx, sc)
		if err != nil || !ok {
			t.Fatalf("LookupScopedWake(%d) = (%+v, %v, %v)", i, st, ok, err)
		}
		if st.FactCount != 25 || st.PendingFacts != 25 || st.ActiveGeneration != 1 || st.SuppressedWakes != 24 {
			t.Fatalf("scope %d pre-drain state mismatch: %+v", i, st)
		}
	}

	drainOut, err := host.Drain(ctx)
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if drainOut.Completed < 5 {
		t.Fatalf("expected 4 scoped wakes + 1 experiment wake completed, got %+v", drainOut)
	}

	observedByScope := make(map[string]int)
	for _, call := range scopedExec.snapshotCalls() {
		observedByScope[call.ScopeKey] += len(call.Facts)
	}
	for i, sc := range scopes {
		sk, _ := sc.CorrelationKey()
		if observedByScope[sk] != 25 {
			t.Fatalf("scope %d (%s) observed %d facts, want 25", i, sk, observedByScope[sk])
		}
		st, ok, err := host.LookupScopedWake(ctx, sc)
		if err != nil || !ok || st.Dirty || st.PendingFacts != 0 || st.AckedThroughSeq != st.HighestFactSeq || st.AckedFactCount != 25 {
			t.Fatalf("scope %d post-drain state mismatch: (%+v, %v, %v)", i, st, ok, err)
		}
	}
	scopedExec.mu.Lock()
	for sk, maxAct := range scopedExec.maxInFlight {
		if maxAct > 1 {
			scopedExec.mu.Unlock()
			t.Fatalf("scope %s exceeded <=1 concurrent wake: maxInFlight=%d", sk, maxAct)
		}
	}
	scopedExec.mu.Unlock()
}

func TestReadChangesBoundedCursorsAndBlockedLocation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(t.TempDir(), "bounded_reads.db")

	exec := newFakeScopedExecutor(clk.Now)
	host, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
		DBPath:                    dbPath,
		Clock:                     clk,
		IncludeExperimentWorkflow: true,
		TargetExecutors: map[string]contract.Executor{
			trigger.DefaultTargetID:       newFakeHostExecutor(clk.Now),
			trigger.DefaultChangeTargetID: exec,
		},
	})
	if err != nil {
		t.Fatalf("OpenWakePort: %v", err)
	}

	targetScope := trigger.ConsumerScope{
		Tenant:      "tenant-read",
		Application: "nectere",
		Subject:     "swm-read",
		Workflow:    trigger.DefaultChangeWorkflowID,
		Consumer:    trigger.ConsumerReview,
	}
	noiseScope := trigger.ConsumerScope{
		Tenant:      "tenant-read",
		Application: "nectere",
		Subject:     "swm-noise",
		Workflow:    trigger.DefaultChangeWorkflowID,
		Consumer:    trigger.ConsumerProvenance,
	}

	// Positive-cap parameter validation.
	for _, badReq := range []trigger.ScopedReadRequest{
		{Scope: targetScope, AfterSeq: 0, ThroughSeq: 10, MaxRows: 0, MaxScannedRecords: 10, MaxBytes: 1024},
		{Scope: targetScope, AfterSeq: 0, ThroughSeq: 10, MaxRows: 10, MaxScannedRecords: 0, MaxBytes: 1024},
		{Scope: targetScope, AfterSeq: 0, ThroughSeq: 10, MaxRows: 10, MaxScannedRecords: 10, MaxBytes: 0},
		{Scope: targetScope, AfterSeq: 10, ThroughSeq: 5, MaxRows: 10, MaxScannedRecords: 10, MaxBytes: 1024},
		{Scope: targetScope, AfterSeq: 0, ThroughSeq: 10, MaxRows: 10, MaxScannedRecords: 10, MaxBytes: 1024, Topic: "bad.topic"},
	} {
		if _, err := host.ReadChanges(ctx, badReq); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid for badReq=%+v, got %v", badReq, err)
		}
	}

	// Write 800 unrelated noise rows interleaved with 5 target rows.
	var targetSeqs []uint64
	var maxSeq uint64
	for i := 0; i < 805; i++ {
		if i == 10 || i == 210 || i == 410 || i == 610 || i == 804 {
			idx := len(targetSeqs)
			f := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", fmt.Sprintf("tgt.%d", idx), targetScope, t0.Add(time.Duration(i)*time.Millisecond), int64(idx+1), "a")
			rec, err := host.RecordChange(ctx, f, trigger.WithDeferWake(true))
			if err != nil {
				t.Fatalf("RecordChange(tgt.%d): %v", idx, err)
			}
			targetSeqs = append(targetSeqs, rec.Record.Seq)
			maxSeq = rec.Record.Seq
		} else {
			nf := makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", fmt.Sprintf("noise.%d", i), noiseScope, t0.Add(time.Duration(i)*time.Millisecond), 1, "b")
			rec, err := host.RecordChange(ctx, nf, trigger.WithDeferWake(true))
			if err != nil {
				t.Fatalf("RecordChange(noise.%d): %v", i, err)
			}
			maxSeq = rec.Record.Seq
		}
	}

	// Page-size 1 read across fixed [0, maxSeq] using ScanCursor; measured scanned total == 5!
	cursor := uint64(0)
	var pagedSeqs []uint64
	totalScanned := 0
	for {
		res, err := host.ReadChanges(ctx, trigger.ScopedReadRequest{
			Scope:             targetScope,
			AfterSeq:          cursor,
			ThroughSeq:        maxSeq,
			MaxRows:           1,
			MaxScannedRecords: 100,
			MaxBytes:          64 * 1024,
		})
		if err != nil {
			t.Fatalf("ReadChanges(page cursor=%d): %v", cursor, err)
		}
		totalScanned += res.ScannedRecords
		for _, r := range res.Records {
			pagedSeqs = append(pagedSeqs, r.Record.Seq)
		}
		if res.ScanCursor <= cursor {
			t.Fatalf("ScanCursor failed to advance: before=%d after=%d", cursor, res.ScanCursor)
		}
		cursor = res.ScanCursor
		if !res.HasMore {
			if cursor != maxSeq || res.StoppedBy != "boundary" {
				t.Fatalf("expected final boundary at %d, got cursor=%d stoppedBy=%q", maxSeq, cursor, res.StoppedBy)
			}
			break
		}
		if res.StoppedBy != "max_rows" {
			t.Fatalf("expected StoppedBy=max_rows, got %q", res.StoppedBy)
		}
	}
	if len(pagedSeqs) != 5 || totalScanned != 5 || fmt.Sprint(pagedSeqs) != fmt.Sprint(targetSeqs) {
		t.Fatalf("pagedSeqs=%v totalScanned=%d want seqs=%v scanned=5", pagedSeqs, totalScanned, targetSeqs)
	}

	// MaxScannedRecords cap stops cleanly and keeps AckedThroughSeq untouched at 0.
	scanBounded, err := host.ReadChanges(ctx, trigger.ScopedReadRequest{
		Scope:             targetScope,
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxRows:           100,
		MaxScannedRecords: 2,
		MaxBytes:          64 * 1024,
	})
	if err != nil || !scanBounded.HasMore || scanBounded.StoppedBy != "max_scanned_records" || scanBounded.ScannedRecords != 2 || scanBounded.ScanCursor != targetSeqs[1] {
		t.Fatalf("MaxScannedRecords read = (%+v, err=%v)", scanBounded, err)
	}
	stCheck, _, _ := host.LookupScopedWake(ctx, targetScope)
	if stCheck.AckedThroughSeq != 0 {
		t.Fatalf("ReadChanges must not advance AckedThroughSeq, got %d", stCheck.AckedThroughSeq)
	}

	// MaxBytes cap: tight byte budget accepts 1 row then stops with StoppedBy=max_bytes.
	firstByteSize := scanBounded.BytesRead / 2
	byteBounded, err := host.ReadChanges(ctx, trigger.ScopedReadRequest{
		Scope:             targetScope,
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxRows:           10,
		MaxScannedRecords: 10,
		MaxBytes:          firstByteSize + 50,
	})
	if err != nil || !byteBounded.HasMore || byteBounded.StoppedBy != "max_bytes" || len(byteBounded.Records) != 1 || byteBounded.ScanCursor != targetSeqs[0] {
		t.Fatalf("MaxBytes partial read = (%+v, err=%v)", byteBounded, err)
	}
	// Oversized single row fails closed with BlockedRecordError at exact first seq without advancing ScanCursor.
	oversizeRes, err := host.ReadChanges(ctx, trigger.ScopedReadRequest{
		Scope:             targetScope,
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxRows:           10,
		MaxScannedRecords: 10,
		MaxBytes:          10,
	})
	locOver, hasLoc := trigger.BlockedLocationOf(err)
	if !hasLoc || locOver.Seq != targetSeqs[0] || !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) || oversizeRes.ScanCursor != 0 {
		t.Fatalf("expected BlockedRecordError at seq %d for oversized row, got res=%+v err=%v", targetSeqs[0], oversizeRes, err)
	}

	if err := host.Close(); err != nil {
		t.Fatalf("Close before corrupting DB: %v", err)
	}

	// Inject corrupt JSON at targetSeqs[2] directly in SQLite and verify ReadChanges & AcknowledgeScoped fail closed.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	corruptSeq := targetSeqs[2]
	if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET envelope_json = '{bad-json' WHERE seq = ?`, int64(corruptSeq)); err != nil {
		rawDB.Close()
		t.Fatalf("UPDATE journal corrupt: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
		DBPath:   dbPath,
		Clock:    clk,
		Executor: exec,
	})
	if err != nil {
		t.Fatalf("OpenWakePort(host2): %v", err)
	}
	defer host2.Close()

	blockedRes, err := host2.ReadChanges(ctx, trigger.ScopedReadRequest{
		Scope:             targetScope,
		AfterSeq:          0,
		ThroughSeq:        maxSeq,
		MaxRows:           10,
		MaxScannedRecords: 10,
		MaxBytes:          64 * 1024,
	})
	loc, hasBlocked := trigger.BlockedLocationOf(err)
	if !hasBlocked || loc.Seq != corruptSeq || blockedRes.StoppedBy != "blocked" || blockedRes.ScanCursor != targetSeqs[1] || len(blockedRes.Records) != 2 {
		t.Fatalf("expected BlockedRecordError at seq %d stopping cursor at %d, got res=%+v err=%v",
			corruptSeq, targetSeqs[1], blockedRes, err)
	}

	// Wake generation 1 so DeliveredThroughSeq covers maxSeq, then attempt AcknowledgeScoped past corruptSeq -> must refuse!
	if _, err := host2.WakeConsumer(ctx, targetScope); err != nil {
		t.Fatalf("WakeConsumer: %v", err)
	}
	if _, err := host2.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
		Scope:      targetScope,
		Generation: 1,
		ThroughSeq: maxSeq,
		ReceiptRef: trigger.FormatScopedAckReceipt(blockedRes.ScopeKey, 1, maxSeq, "should-block"),
	}); err == nil {
		t.Fatalf("AcknowledgeScoped unexpectedly succeeded across corrupt record at seq %d", corruptSeq)
	} else if ackLoc, ok := trigger.BlockedLocationOf(err); !ok || ackLoc.Seq != corruptSeq {
		t.Fatalf("expected BlockedRecordError at seq %d during AcknowledgeScoped, got %v", corruptSeq, err)
	}
	stAfterBlocked, _, _ := host2.LookupScopedWake(ctx, targetScope)
	if stAfterBlocked.AckedThroughSeq != 0 {
		t.Fatalf("AckedThroughSeq advanced across corrupt record: got %d", stAfterBlocked.AckedThroughSeq)
	}
}

func TestAcknowledgeScopedPrefixFencingAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)

	t.Run("ack_prefix_validation_and_writer_fencing", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		exec := newFakeScopedExecutor(clk.Now)
		exec.ackOnDrain = false
		dbPath := filepath.Join(t.TempDir(), "ack_fence.db")

		host, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort: %v", err)
		}
		defer host.Close()
		exec.host = host

		sc := trigger.ConsumerScope{
			Tenant: "t-ack", Application: "nectere", Subject: "swm-ack",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		other := trigger.ConsumerScope{
			Tenant: "t-ack", Application: "nectere", Subject: "swm-other",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerProvenance,
		}
		sk, _ := sc.CorrelationKey()

		// Record sc facts interleaved with other scope (seq gaps: s1, s2, s3 are non-contiguous).
		s1, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "a.1", sc, t0, 1, "1"), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordChange(a.1): %v", err)
		}
		if _, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", "o.1", other, t0, 1, "9"), trigger.WithDeferWake(true)); err != nil {
			t.Fatalf("RecordChange(o.1): %v", err)
		}
		s2, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "a.2", sc, t0.Add(time.Second), 2, "2"), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordChange(a.2): %v", err)
		}
		if _, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", "o.2", other, t0.Add(2*time.Second), 2, "8"), trigger.WithDeferWake(true)); err != nil {
			t.Fatalf("RecordChange(o.2): %v", err)
		}
		s3, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "a.3", sc, t0.Add(3*time.Second), 3, "3"), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordChange(a.3): %v", err)
		}

		// Ack before any wake delivery must be refused.
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-pre",
		}); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected ErrKindInvalid before first wake, got %v", err)
		}

		// Wake consumer at gen=1 delivering through s3.
		w1, err := host.WakeConsumer(ctx, sc)
		if err != nil || !w1.Emitted || w1.WakeGeneration != 1 || w1.ThroughSeq != s3.Record.Seq {
			t.Fatalf("WakeConsumer(gen=1) = (%+v, %v)", w1, err)
		}

		// Reject zero seq, out-of-window seq, future gen, stale gen 0, empty receipt, bad receipt ref.
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: 0, ReceiptRef: "rcpt-0",
		}); !contract.IsKind(err, contract.ErrKindInvalid) {
			t.Fatalf("expected invalid on zero seq, got %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s3.Record.Seq + 1, ReceiptRef: "rcpt-over",
		}); !contract.IsReason(err, contract.ReasonInvalidTransition) {
			t.Fatalf("expected ReasonInvalidTransition outside delivered window, got %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 2, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-fut",
		}); !contract.IsReason(err, contract.ReasonInvalidTransition) {
			t.Fatalf("expected ReasonInvalidTransition on future gen, got %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: " ",
		}); !contract.IsReason(err, contract.ReasonMissingReference) {
			t.Fatalf("expected ReasonMissingReference on blank receipt, got %v", err)
		}

		// Fence writer-a on gen=1; writer-b must be rejected as stale writer.
		if _, err := host.FenceScopedWriter(ctx, sc, 2, "writer-a"); err == nil {
			t.Fatalf("expected future fence rejection")
		}
		if _, err := host.FenceScopedWriter(ctx, sc, 1, "writer-a"); err != nil {
			t.Fatalf("FenceScopedWriter(writer-a): %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-b", WriterID: "writer-b",
		}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch for fenced writer-b, got %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-empty", WriterID: "",
		}); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ErrKindConflict/ReasonStaleEpoch for empty WriterID while fenced, got %v", err)
		}
		stFenced, _, err := host.LookupScopedWake(ctx, sc)
		if err != nil || stFenced.AckedThroughSeq != 0 || stFenced.LastAckReceipt != "" || stFenced.ActiveWriterID != "writer-a" {
			t.Fatalf("rejected empty-writer ack mutated state: (%+v, %v)", stFenced, err)
		}

		// Prefix ack through s2 (counts 2 facts across seq gap, 1 remains pending).
		rcpt2 := trigger.FormatScopedAckReceipt(sk, 1, s2.Record.Seq, "prefix")
		ack2, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s2.Record.Seq, ReceiptRef: rcpt2, WriterID: "writer-a",
		})
		if err != nil || ack2.Duplicate || !ack2.Dirty || ack2.WakeState.AckedFactCount != 2 || ack2.WakeState.PendingFacts != 1 {
			t.Fatalf("unexpected prefix ack2: (%+v, %v)", ack2, err)
		}
		// Exact replay succeeds as idempotent duplicate; conflicting receipt fails.
		ack2Dup, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s2.Record.Seq, ReceiptRef: rcpt2, WriterID: "writer-a",
		})
		if err != nil || !ack2Dup.Duplicate || ack2Dup.ReceiptRef != rcpt2 {
			t.Fatalf("unexpected idempotent replay ack2Dup: (%+v, %v)", ack2Dup, err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s2.Record.Seq, ReceiptRef: "conflicting-rcpt", WriterID: "writer-a",
		}); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
			t.Fatalf("expected ReasonReceiptMismatch, got %v", err)
		}
		// Backwards ack < AckedThroughSeq refused.
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-back", WriterID: "writer-a",
		}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch on backwards seq, got %v", err)
		}

		// Settle W1 and emit W2 (gen=2) on a new fact; gen=1 becomes stale.
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s3.Record.Seq, ReceiptRef: "rcpt-3", WriterID: "writer-a",
		}); err != nil {
			t.Fatalf("AcknowledgeScoped(s3): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			t.Fatalf("Drain(W1): %v", err)
		}
		s4, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "a.4", sc, t0.Add(4*time.Second), 4, "4"))
		if err != nil || !s4.WakeTriggered || s4.Wake == nil || s4.Wake.WakeGeneration != 2 {
			t.Fatalf("expected W2 gen=2 on a.4, got (%+v, %v)", s4, err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s4.Record.Seq, ReceiptRef: "rcpt-stale-gen",
		}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch on stale gen=1, got %v", err)
		}
		if s4.WakeState.ActiveWriterID != "" {
			t.Fatalf("expected ActiveWriterID reset on new gen=2, got %q", s4.WakeState.ActiveWriterID)
		}
	})

	t.Run("writer_fence_survives_drain_and_blocks_empty_writer", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		exec := newFakeScopedExecutor(clk.Now)
		exec.ackOnDrain = false
		exec.encodeAckRef = false
		dbPath := filepath.Join(t.TempDir(), "fence_drain.db")

		host, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort: %v", err)
		}
		exec.host = host

		sc := trigger.ConsumerScope{
			Tenant: "t-fence", Application: "nectere", Subject: "swm-fence",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}

		// Gen 1: emit W1 covering s1..s2, fence writer-a, then Drain with non-auto-ack executor.
		s1, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "f.1", sc, t0, 1, "1"), trigger.WithDeferWake(true))
		if err != nil {
			_ = host.Close()
			t.Fatalf("RecordChange(f.1): %v", err)
		}
		s2, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "f.2", sc, t0.Add(time.Second), 2, "2"))
		if err != nil || !s2.WakeTriggered || s2.Wake == nil || s2.Wake.WakeGeneration != 1 {
			_ = host.Close()
			t.Fatalf("RecordChange(f.2) = (%+v, %v)", s2, err)
		}
		if _, err := host.FenceScopedWriter(ctx, sc, 1, "writer-a"); err != nil {
			_ = host.Close()
			t.Fatalf("FenceScopedWriter(writer-a): %v", err)
		}
		if _, err := host.Drain(ctx); err != nil {
			_ = host.Close()
			t.Fatalf("Drain(W1): %v", err)
		}

		stAfterW1, ok, err := host.LookupScopedWake(ctx, sc)
		if err != nil || !ok || stAfterW1.WakeActive || stAfterW1.ActiveGeneration != 1 || stAfterW1.ActiveWriterID != "writer-a" || !stAfterW1.Dirty || stAfterW1.AckedThroughSeq != 0 {
			_ = host.Close()
			t.Fatalf("fence lost or state mutated after non-auto-ack Drain(W1): (%+v, %v, %v)", stAfterW1, ok, err)
		}
		for _, rogue := range []string{"writer-b", ""} {
			if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
				Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-rogue", WriterID: rogue,
			}); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonStaleEpoch) {
				_ = host.Close()
				t.Fatalf("expected ReasonStaleEpoch for writer %q after Drain(W1), got %v", rogue, err)
			}
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s2.Record.Seq, ReceiptRef: "rcpt-a-2", WriterID: "writer-a",
		}); err != nil {
			_ = host.Close()
			t.Fatalf("AcknowledgeScoped(writer-a, s2): %v", err)
		}

		// Gen 2: nextGen clears ActiveWriterID; fence writer-b and verify an un-attributed
		// formatted wake receipt (encodeAckRef=true) does NOT auto-ack past writer-b's fence.
		s3, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "f.3", sc, t0.Add(2*time.Second), 3, "3"))
		if err != nil || !s3.WakeTriggered || s3.Wake == nil || s3.Wake.WakeGeneration != 2 || s3.WakeState.ActiveWriterID != "" {
			_ = host.Close()
			t.Fatalf("RecordChange(f.3) = (%+v, %v)", s3, err)
		}
		if _, err := host.FenceScopedWriter(ctx, sc, 2, "writer-b"); err != nil {
			_ = host.Close()
			t.Fatalf("FenceScopedWriter(writer-b): %v", err)
		}
		exec.mu.Lock()
		exec.encodeAckRef = true
		exec.mu.Unlock()
		if _, err := host.Drain(ctx); err != nil {
			_ = host.Close()
			t.Fatalf("Drain(W2): %v", err)
		}
		stAfterW2, ok, err := host.LookupScopedWake(ctx, sc)
		if err != nil || !ok || stAfterW2.WakeActive || stAfterW2.ActiveGeneration != 2 || stAfterW2.ActiveWriterID != "writer-b" || !stAfterW2.Dirty || stAfterW2.AckedThroughSeq != s2.Record.Seq {
			_ = host.Close()
			t.Fatalf("un-attributed receipt bypassed writer-b fence on Drain(W2): (%+v, %v, %v)", stAfterW2, ok, err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 2, ThroughSeq: s3.Record.Seq, ReceiptRef: "rcpt-empty-2", WriterID: "",
		}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			_ = host.Close()
			t.Fatalf("expected ReasonStaleEpoch for empty writer on gen 2, got %v", err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 2, ThroughSeq: s3.Record.Seq, ReceiptRef: "rcpt-b-3", WriterID: "writer-b",
		}); err != nil {
			_ = host.Close()
			t.Fatalf("AcknowledgeScoped(writer-b, s3): %v", err)
		}

		// Gen 3: implicit pin via AcknowledgeScoped rejects empty WriterID across restart;
		// Gen 4 remains valid for empty WriterID when ActiveWriterID is unset.
		s4, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "f.4", sc, t0.Add(3*time.Second), 4, "4"))
		if err != nil || s4.Wake == nil || s4.Wake.WakeGeneration != 3 {
			_ = host.Close()
			t.Fatalf("RecordChange(f.4) = (%+v, %v)", s4, err)
		}
		if _, err := host.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 3, ThroughSeq: s4.Record.Seq, ReceiptRef: "rcpt-c-4", WriterID: "writer-c",
		}); err != nil {
			_ = host.Close()
			t.Fatalf("AcknowledgeScoped(writer-c, s4): %v", err)
		}
		if err := host.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		defer host2.Close()
		exec.host = host2

		if _, err := host2.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 3, ThroughSeq: s4.Record.Seq, ReceiptRef: "rcpt-c-4", WriterID: "",
		}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
			t.Fatalf("expected ReasonStaleEpoch for empty writer replay after implicit pin & restart, got %v", err)
		}
		if _, err := host2.Drain(ctx); err != nil {
			t.Fatalf("Drain(W3): %v", err)
		}
		s5, err := host2.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "f.5", sc, t0.Add(4*time.Second), 5, "5"))
		if err != nil || s5.Wake == nil || s5.Wake.WakeGeneration != 4 || s5.WakeState.ActiveWriterID != "" {
			t.Fatalf("RecordChange(f.5) = (%+v, %v)", s5, err)
		}
		if _, err := host2.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 4, ThroughSeq: s5.Record.Seq, ReceiptRef: "rcpt-unfenced-5", WriterID: "",
		}); err != nil {
			t.Fatalf("expected unfenced empty WriterID to succeed when ActiveWriterID is empty, got %v", err)
		}
	})

	t.Run("fact_during_inflight_wake_triggers_followup", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		exec := newFakeScopedExecutor(clk.Now)
		dbPath := filepath.Join(t.TempDir(), "inflight_followup.db")

		host, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort: %v", err)
		}
		defer host.Close()
		exec.host = host

		sc := trigger.ConsumerScope{
			Tenant: "t-flow", Application: "nectere", Subject: "swm-flow",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerProvenance,
		}

		var injected bool
		exec.mu.Lock()
		exec.onStart = func(ctx context.Context, _ contract.Command, _ trigger.ConsumerScope, gen uint64) {
			if gen == 1 && !injected {
				injected = true
				_, _ = host.RecordChange(ctx, makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", "flow.2", sc, t0.Add(time.Second), 2, "2"))
			}
		}
		exec.mu.Unlock()

		if _, err := host.RecordChange(ctx, makeChangeFact(trigger.TopicProvenanceChanged, "nectere-provenance", "flow.1", sc, t0, 1, "1")); err != nil {
			t.Fatalf("RecordChange(flow.1): %v", err)
		}
		drainOut, err := host.Drain(ctx)
		if err != nil {
			t.Fatalf("Drain: %v", err)
		}
		if drainOut.Completed != 2 {
			t.Fatalf("expected W1 + follow-up W2 (2 completions), got %+v", drainOut)
		}
		st, ok, err := host.LookupScopedWake(ctx, sc)
		if err != nil || !ok || st.Dirty || st.PendingFacts != 0 || st.ActiveGeneration != 2 || st.AckedFactCount != 2 {
			t.Fatalf("expected converged state after follow-up wake, got (%+v, %v, %v)", st, ok, err)
		}
	})

	t.Run("crash_after_dirty_and_ack_loss_converge", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		exec := newFakeScopedExecutor(clk.Now)
		fc := testkit.NewFaultController()
		dbPath := filepath.Join(t.TempDir(), "crash_converge.db")

		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:    dbPath,
			Clock:     clk,
			Executor:  exec,
			CrashHook: fc,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		exec.host = host1

		sc := trigger.ConsumerScope{
			Tenant: "t-crash", Application: "nectere", Subject: "swm-crash",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}

		// Window 1: Dirty mark commits atomically with fact, then crash fires BEFORE wake emission.
		fc.ArmOnce(contract.FaultAfterAppend)
		_, err = host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "c.1", sc, t0, 1, "1"))
		if !testkit.IsInjectedCrash(err) {
			_ = host1.Close()
			t.Fatalf("expected FaultAfterAppend crash, got %v", err)
		}
		_ = host1.Close()

		// Recover emits the missing wake and converges.
		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		exec.host = host2
		rec1, err := host2.Recover(ctx)
		if err != nil || rec1.Drain.Completed != 1 {
			_ = host2.Close()
			t.Fatalf("Recover(window1) = (%+v, %v)", rec1, err)
		}
		st1, ok, err := host2.LookupScopedWake(ctx, sc)
		if err != nil || !ok || st1.Dirty || st1.PendingFacts != 0 || st1.AckedFactCount != 1 {
			_ = host2.Close()
			t.Fatalf("unexpected window1 state: (%+v, %v, %v)", st1, ok, err)
		}

		// Window 2: Wake completes cleanly in executor BEFORE host writes explicit ack (ack loss),
		// returning plain non-auto-acked OutputRef. Drain holds scope without spinning; restart + ack converges!
		exec.mu.Lock()
		exec.ackOnDrain = false
		exec.encodeAckRef = false
		exec.mu.Unlock()
		r2, err := host2.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "c.2", sc, t0.Add(time.Second), 2, "2"))
		if err != nil {
			_ = host2.Close()
			t.Fatalf("RecordChange(c.2): %v", err)
		}
		if _, err := host2.Drain(ctx); err != nil {
			_ = host2.Close()
			t.Fatalf("Drain(ack-loss): %v", err)
		}
		_ = host2.Close()

		host3, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host3): %v", err)
		}
		defer host3.Close()
		exec.host = host3

		stBeforeAck, ok, err := host3.LookupScopedWake(ctx, sc)
		if err != nil || !ok || !stBeforeAck.Dirty || stBeforeAck.PendingFacts != 1 {
			t.Fatalf("expected c.2 still dirty/pending on restart after ack loss, got (%+v, %v, %v)", stBeforeAck, ok, err)
		}
		sk, _ := sc.CorrelationKey()
		if _, err := host3.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope:      sc,
			Generation: stBeforeAck.ActiveGeneration,
			ThroughSeq: r2.Record.Seq,
			ReceiptRef: trigger.FormatScopedAckReceipt(sk, stBeforeAck.ActiveGeneration, r2.Record.Seq, "recovered-ack"),
		}); err != nil {
			t.Fatalf("AcknowledgeScoped(after restart): %v", err)
		}
		rec2, err := host3.Recover(ctx)
		if err != nil {
			t.Fatalf("Recover(window2): %v", err)
		}
		_ = rec2
		stFinal, ok, err := host3.LookupScopedWake(ctx, sc)
		if err != nil || !ok || stFinal.Dirty || stFinal.PendingFacts != 0 || stFinal.AckedFactCount != 2 {
			t.Fatalf("expected clean convergence after restart ack+recover, got (%+v, %v, %v)", stFinal, ok, err)
		}
	})
}

func TestAutoAckPrefixValidationOnPolicyTighteningAndMalformedRows(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	assertDirtyRowPresent := func(t *testing.T, dbPath, scopeKey string, want bool) {
		t.Helper()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer db.Close()
		var cnt int
		key := "trigger.scoped.dirty.v1:" + trigger.DefaultChangeNamespace + ":" + scopeKey
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runtime_state WHERE key = ?`, key).Scan(&cnt); err != nil {
			t.Fatalf("query dirty key %q: %v", key, err)
		}
		if (cnt > 0) != want {
			t.Fatalf("dirty key %q present=%v, want %v", key, cnt > 0, want)
		}
	}

	t.Run("full_receipt_policy_tightening", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "autoack_full_policy.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-pol", Application: "nectere", Subject: "swm-pol-full",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, err := sc.CorrelationKey()
		if err != nil {
			t.Fatalf("CorrelationKey: %v", err)
		}

		exec1 := newFakeScopedExecutor(clk.Now)
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           exec1,
			AllowedRefPrefixes: []string{"nectere:", "legacy:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		makeRefFact := func(id, ref string, occ time.Time, rev int64, dig string) trigger.ChangeFact {
			f := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", id, sc, occ, rev, dig)
			f.RecordRef = ref
			return f
		}
		s1, err := host1.RecordChange(ctx, makeRefFact("f.1", "nectere:f.1", t0, 1, "1"), trigger.WithDeferWake(true))
		if err != nil {
			_ = host1.Close()
			t.Fatalf("RecordChange(s1): %v", err)
		}
		s2, err := host1.RecordChange(ctx, makeRefFact("f.2", "legacy:f.2", t0.Add(time.Second), 2, "2"))
		if err != nil || !s2.WakeTriggered {
			_ = host1.Close()
			t.Fatalf("RecordChange(s2) = (%+v, %v)", s2, err)
		}
		if err := host1.Close(); err != nil {
			t.Fatalf("Close(host1): %v", err)
		}

		// Reopen with narrower AllowedRefPrefixes excluding s2 ("legacy:f.2"),
		// and let an executor emit an unfenced full receipt through s2.Seq.
		exec2 := newFakeScopedExecutor(clk.Now)
		exec2.ackOnDrain = false
		exec2.encodeAckRef = true
		exec2.skipRead = true
		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           exec2,
			AllowedRefPrefixes: []string{"nectere:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		exec2.host = host2
		if _, err := host2.Drain(ctx); err == nil {
			_ = host2.Close()
			t.Fatalf("Drain unexpectedly auto-acked across tightened AllowedRefPrefixes")
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s2.Record.Seq {
			_ = host2.Close()
			t.Fatalf("expected BlockedRecordError at seq %d, got %v", s2.Record.Seq, err)
		}
		st2, ok, err := host2.LookupScopedWake(ctx, sc)
		if err != nil || !ok || st2.AckedThroughSeq != 0 || st2.AckedFactCount != 0 || st2.LastAckReceipt != "" || !st2.Dirty {
			_ = host2.Close()
			t.Fatalf("auto-ack mutated state on blocked full receipt: (%+v, %v, %v)", st2, ok, err)
		}
		_ = host2.Close()
		assertDirtyRowPresent(t, dbPath, sk, true)

		// Reopen read-only to confirm durable state stayed unadvanced and dirty.
		hostRO, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			ReadOnly:           true,
			AllowedRefPrefixes: []string{"nectere:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(hostRO): %v", err)
		}
		stRO, ok, err := hostRO.LookupScopedWake(ctx, sc)
		_ = hostRO.Close()
		if err != nil || !ok || stRO.AckedThroughSeq != 0 || stRO.LastAckReceipt != "" || !stRO.Dirty {
			t.Fatalf("reopen RO showed altered state on blocked full receipt: (%+v, %v, %v)", stRO, ok, err)
		}

		// Explicit ack strictly before s2 succeeds; Drain still blocks at s2 and retains s1 progress.
		exec4 := newFakeScopedExecutor(clk.Now)
		exec4.ackOnDrain = false
		exec4.encodeAckRef = true
		exec4.skipRead = true
		host4, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           exec4,
			AllowedRefPrefixes: []string{"nectere:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host4): %v", err)
		}
		if _, err := host4.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-s1-ok",
		}); err != nil {
			_ = host4.Close()
			t.Fatalf("AcknowledgeScoped(s1): %v", err)
		}
		if _, err := host4.Drain(ctx); err == nil {
			_ = host4.Close()
			t.Fatalf("Drain unexpectedly passed blocked s2 after s1 ack")
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s2.Record.Seq {
			_ = host4.Close()
			t.Fatalf("expected BlockedRecordError at seq %d, got %v", s2.Record.Seq, err)
		}
		st4, ok, err := host4.LookupScopedWake(ctx, sc)
		_ = host4.Close()
		if err != nil || !ok || st4.AckedThroughSeq != s1.Record.Seq || !st4.Dirty {
			t.Fatalf("expected retained progress at s1 and dirty=true, got (%+v, %v, %v)", st4, ok, err)
		}

		// Widening policy back lets the existing succeeded receipt settle cleanly.
		exec5 := newFakeScopedExecutor(clk.Now)
		host5, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           exec5,
			AllowedRefPrefixes: []string{"nectere:", "legacy:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host5): %v", err)
		}
		if _, err := host5.Drain(ctx); err != nil {
			_ = host5.Close()
			t.Fatalf("Drain after widening policy: %v", err)
		}
		st5, ok, err := host5.LookupScopedWake(ctx, sc)
		_ = host5.Close()
		if err != nil || !ok || st5.AckedThroughSeq != s2.Record.Seq || st5.AckedFactCount != 2 || st5.Dirty || st5.WakeActive {
			t.Fatalf("expected clean settlement after widening policy, got (%+v, %v, %v)", st5, ok, err)
		}
		assertDirtyRowPresent(t, dbPath, sk, false)
	})

	t.Run("partial_receipt_policy_tightening", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "autoack_partial_policy.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-pol", Application: "nectere", Subject: "swm-pol-part",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           newFakeScopedExecutor(clk.Now),
			AllowedRefPrefixes: []string{"nectere:", "legacy:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		makeRefFact := func(id, ref string, occ time.Time, rev int64, dig string) trigger.ChangeFact {
			f := makeChangeFact(trigger.TopicReviewChanged, "nectere-review", id, sc, occ, rev, dig)
			f.RecordRef = ref
			return f
		}
		if _, err := host1.RecordChange(ctx, makeRefFact("p.1", "nectere:p.1", t0, 1, "1"), trigger.WithDeferWake(true)); err != nil {
			t.Fatalf("RecordChange(p.1): %v", err)
		}
		s2, err := host1.RecordChange(ctx, makeRefFact("p.2", "legacy:p.2", t0.Add(time.Second), 2, "2"), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordChange(p.2): %v", err)
		}
		if s3, err := host1.RecordChange(ctx, makeRefFact("p.3", "nectere:p.3", t0.Add(2*time.Second), 3, "3")); err != nil || !s3.WakeTriggered {
			t.Fatalf("RecordChange(p.3) = (%+v, %v)", s3, err)
		}
		_ = host1.Close()

		exec2 := newFakeScopedExecutor(clk.Now)
		exec2.ackOnDrain = false
		exec2.encodeAckRef = true
		exec2.skipRead = true
		exec2.overrideAckSeq = s2.Record.Seq // partial receipt strictly below s3.Seq
		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			Executor:           exec2,
			AllowedRefPrefixes: []string{"nectere:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		if _, err := host2.Drain(ctx); err == nil {
			_ = host2.Close()
			t.Fatalf("Drain unexpectedly auto-acked partial receipt across blocked s2")
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s2.Record.Seq {
			_ = host2.Close()
			t.Fatalf("expected BlockedRecordError at seq %d, got %v", s2.Record.Seq, err)
		}
		_ = host2.Close()
		assertDirtyRowPresent(t, dbPath, sk, true)

		host3, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:             dbPath,
			Clock:              clk,
			ReadOnly:           true,
			AllowedRefPrefixes: []string{"nectere:"},
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host3): %v", err)
		}
		st3, ok, err := host3.LookupScopedWake(ctx, sc)
		_ = host3.Close()
		if err != nil || !ok || st3.AckedThroughSeq != 0 || st3.LastAckReceipt != "" || !st3.Dirty {
			t.Fatalf("reopen RO after blocked partial receipt: (%+v, %v, %v)", st3, ok, err)
		}
	})

	t.Run("full_receipt_malformed_json_row", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "autoack_full_malformed.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-mal", Application: "nectere", Subject: "swm-mal-full",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		exec1 := newFakeScopedExecutor(clk.Now)
		exec1.ackOnDrain = false
		exec1.encodeAckRef = true
		exec1.skipRead = true
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec1,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		if _, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "m.1", sc, t0, 1, "1"), trigger.WithDeferWake(true)); err != nil {
			t.Fatalf("RecordChange(m.1): %v", err)
		}
		s2, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "m.2", sc, t0.Add(time.Second), 2, "2"))
		if err != nil || !s2.WakeTriggered {
			t.Fatalf("RecordChange(m.2) = (%+v, %v)", s2, err)
		}
		_ = host1.Close()

		// Corrupt m.2 inside exec2.onStart (after the engine's journal router has
		// already advanced past m.2 and matched the wake, before auto-ack settles).
		var corruptErr error
		exec2 := newFakeScopedExecutor(clk.Now)
		exec2.ackOnDrain = false
		exec2.encodeAckRef = true
		exec2.skipRead = true
		exec2.onStart = func(ctx context.Context, _ contract.Command, _ trigger.ConsumerScope, _ uint64) {
			rawDB, oerr := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
			if oerr != nil {
				corruptErr = oerr
				return
			}
			defer rawDB.Close()
			_, corruptErr = rawDB.ExecContext(ctx, `UPDATE journal SET envelope_json = '{bad-json' WHERE seq = ?`, int64(s2.Record.Seq))
		}
		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec2,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		drainErr := func() error {
			_, derr := host2.Drain(ctx)
			return derr
		}()
		if corruptErr != nil {
			_ = host2.Close()
			t.Fatalf("corrupt m.2 in onStart: %v", corruptErr)
		}
		if drainErr == nil {
			_ = host2.Close()
			t.Fatalf("Drain unexpectedly auto-acked full receipt across malformed row")
		} else if loc, ok := trigger.BlockedLocationOf(drainErr); !ok || loc.Seq != s2.Record.Seq {
			_ = host2.Close()
			t.Fatalf("expected BlockedRecordError at seq %d, got %v", s2.Record.Seq, drainErr)
		}
		_ = host2.Close()
		assertDirtyRowPresent(t, dbPath, sk, true)

		host3, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host3): %v", err)
		}
		st3, ok, err := host3.LookupScopedWake(ctx, sc)
		_ = host3.Close()
		if err != nil || !ok || st3.AckedThroughSeq != 0 || !st3.Dirty {
			t.Fatalf("reopen RO after malformed full receipt: (%+v, %v, %v)", st3, ok, err)
		}
	})

	t.Run("partial_receipt_invalid_change_fact_payload", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "autoack_partial_badfact.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-mal", Application: "nectere", Subject: "swm-mal-part",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		exec1 := newFakeScopedExecutor(clk.Now)
		exec1.ackOnDrain = false
		exec1.encodeAckRef = true
		exec1.skipRead = true
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec1,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		if _, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "b.1", sc, t0, 1, "1"), trigger.WithDeferWake(true)); err != nil {
			t.Fatalf("RecordChange(b.1): %v", err)
		}
		s2, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "b.2", sc, t0.Add(time.Second), 2, "2"), trigger.WithDeferWake(true))
		if err != nil {
			t.Fatalf("RecordChange(b.2): %v", err)
		}
		if s3, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "b.3", sc, t0.Add(2*time.Second), 3, "3")); err != nil || !s3.WakeTriggered {
			t.Fatalf("RecordChange(b.3) = (%+v, %v)", s3, err)
		}
		_ = host1.Close()

		// Replace s2 with valid outer JSON & matching content_digest, but invalid
		// ExtractChangeFact payload (missing required fields / unsupported version).
		badEv := s2.Record.Event
		badEv.Data = map[string]any{"scope_version": "v999"}
		badDig, err := contract.EventContentDigest(badEv)
		if err != nil {
			t.Fatalf("EventContentDigest: %v", err)
		}
		badRaw, err := json.Marshal(badEv)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET envelope_json = ?, content_digest = ? WHERE seq = ?`, string(badRaw), string(badDig), int64(s2.Record.Seq)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("update bad fact row: %v", err)
		}
		_ = rawDB.Close()

		exec2 := newFakeScopedExecutor(clk.Now)
		exec2.ackOnDrain = false
		exec2.encodeAckRef = true
		exec2.skipRead = true
		exec2.overrideAckSeq = s2.Record.Seq // partial receipt strictly below s3.Seq
		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec2,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		if _, err := host2.Drain(ctx); err == nil {
			_ = host2.Close()
			t.Fatalf("Drain silently skipped invalid ExtractChangeFact row in partial receipt")
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s2.Record.Seq {
			_ = host2.Close()
			t.Fatalf("expected BlockedRecordError at seq %d, got %v", s2.Record.Seq, err)
		}
		_ = host2.Close()
		assertDirtyRowPresent(t, dbPath, sk, true)

		host3, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host3): %v", err)
		}
		st3, ok, err := host3.LookupScopedWake(ctx, sc)
		_ = host3.Close()
		if err != nil || !ok || st3.AckedThroughSeq != 0 || !st3.Dirty {
			t.Fatalf("reopen RO after invalid-fact partial receipt: (%+v, %v, %v)", st3, ok, err)
		}
	})
}

func TestCountReconciliationOnMissingAndMisindexedRows(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)

	readDurableScopedState := func(t *testing.T, dbPath, scopeKey string) (trigger.ScopedWakeState, bool) {
		t.Helper()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer db.Close()

		var rawWake string
		wakeKey := "trigger.scoped.wake.v1:" + trigger.DefaultChangeNamespace + ":" + scopeKey
		if err := db.QueryRowContext(ctx, `SELECT value FROM runtime_state WHERE key = ?`, wakeKey).Scan(&rawWake); err != nil {
			t.Fatalf("query wake key %q: %v", wakeKey, err)
		}
		var st trigger.ScopedWakeState
		if err := json.Unmarshal([]byte(rawWake), &st); err != nil {
			t.Fatalf("unmarshal wake state: %v", err)
		}

		var dirtyCnt int
		dirtyKey := "trigger.scoped.dirty.v1:" + trigger.DefaultChangeNamespace + ":" + scopeKey
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runtime_state WHERE key = ?`, dirtyKey).Scan(&dirtyCnt); err != nil {
			t.Fatalf("query dirty key %q: %v", dirtyKey, err)
		}
		return st, dirtyCnt > 0
	}

	t.Run("explicit_and_auto_full_ack_misindexed_topic", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "misindexed_full.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-rec", Application: "nectere", Subject: "swm-mis-full",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		exec1 := newFakeScopedExecutor(clk.Now)
		exec1.ackOnDrain = false
		exec1.encodeAckRef = true
		exec1.skipRead = true
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec1,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		s1, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "c.1", sc, t0, 1, "1"))
		if err != nil || !s1.WakeTriggered {
			_ = host1.Close()
			t.Fatalf("RecordChange(c.1) = (%+v, %v)", s1, err)
		}

		// First test explicit AcknowledgeScoped after corrupting indexed journal.topic
		// while leaving envelope_json completely intact.
		rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			_ = host1.Close()
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET topic = 'unrelated.topic' WHERE seq = ?`, int64(s1.Record.Seq)); err != nil {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("corrupt topic: %v", err)
		}
		_ = rawDB.Close()

		if _, err := host1.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-explicit-misindexed",
		}); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on explicit misindexed ack, got %v", err)
		}

		// Now let Drain run the executor so it produces a valid full receipt,
		// and confirm automatic settlement also fails closed on count mismatch.
		if _, err := host1.Drain(ctx); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on auto-ack misindexed row, got %v", err)
		}
		_ = host1.Close()

		// Reopen read-only and verify LookupScopedWake projection rejects corrupt
		// state AND durable state remains unadvanced & dirty.
		hostRO, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(hostRO): %v", err)
		}
		if _, _, err := hostRO.LookupScopedWake(ctx, sc); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = hostRO.Close()
			t.Fatalf("expected ReasonCorruptState on RO LookupScopedWake projection, got %v", err)
		}
		_ = hostRO.Close()

		durable, hasDirtyKey := readDurableScopedState(t, dbPath, sk)
		if durable.AckedThroughSeq != 0 || durable.AckedFactCount != 0 || durable.LastAckReceipt != "" || !durable.Dirty || !hasDirtyKey {
			t.Fatalf("durable state mutated on misindexed row: state=%+v hasDirtyKey=%v", durable, hasDirtyKey)
		}
	})

	t.Run("explicit_full_ack_deleted_journal_row", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "missing_row_full.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-rec", Application: "nectere", Subject: "swm-del-full",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: newFakeScopedExecutor(clk.Now),
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		s1, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "d.1", sc, t0, 1, "1"))
		if err != nil || !s1.WakeTriggered {
			_ = host1.Close()
			t.Fatalf("RecordChange(d.1) = (%+v, %v)", s1, err)
		}
		_ = host1.Close()

		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `DELETE FROM journal WHERE seq = ?`, int64(s1.Record.Seq)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("DELETE journal row: %v", err)
		}
		_ = rawDB.Close()

		host2, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: newFakeScopedExecutor(clk.Now),
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host2): %v", err)
		}
		if _, err := host2.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-deleted-row",
		}); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host2.Close()
			t.Fatalf("expected ReasonCorruptState on missing journal row, got %v", err)
		}
		_ = host2.Close()

		durable, hasDirtyKey := readDurableScopedState(t, dbPath, sk)
		if durable.AckedThroughSeq != 0 || durable.AckedFactCount != 0 || !durable.Dirty || !hasDirtyKey {
			t.Fatalf("durable state mutated on missing journal row: state=%+v hasDirtyKey=%v", durable, hasDirtyKey)
		}
	})

	t.Run("delivered_window_and_newer_fact_reconciliation", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "window_reconcile.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-rec", Application: "nectere", Subject: "swm-win-rec",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		exec1 := newFakeScopedExecutor(clk.Now)
		exec1.ackOnDrain = false
		exec1.encodeAckRef = true
		exec1.skipRead = true
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec1,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		s1, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "w.1", sc, t0, 1, "1"), trigger.WithDeferWake(true))
		if err != nil {
			_ = host1.Close()
			t.Fatalf("RecordChange(w.1): %v", err)
		}
		s2, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "w.2", sc, t0.Add(time.Second), 2, "2"))
		if err != nil || !s2.WakeTriggered || s2.Wake == nil || s2.Wake.ThroughSeq != s2.Record.Seq {
			_ = host1.Close()
			t.Fatalf("RecordChange(w.2) = (%+v, %v)", s2, err)
		}
		// Queue w.3 while W1 is active so HighestFactSeq > DeliveredThroughSeq (w.2.Seq).
		s3, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "w.3", sc, t0.Add(2*time.Second), 3, "3"))
		if err != nil {
			_ = host1.Close()
			t.Fatalf("RecordChange(w.3): %v", err)
		}

		// Misindex w.2 inside the delivered window, then attempt partial ack at w.1.
		rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			_ = host1.Close()
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET topic = 'unrelated.topic' WHERE seq = ?`, int64(s2.Record.Seq)); err != nil {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("misindex w.2: %v", err)
		}
		if _, err := host1.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-partial-w1",
		}); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on partial ack with misindexed w.2, got %v", err)
		}

		// Restore w.2 topic and instead misindex newer fact w.3 (beyond DeliveredThroughSeq).
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET topic = ? WHERE seq = ?`, trigger.TopicReviewChanged, int64(s2.Record.Seq)); err != nil {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("restore w.2: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET topic = 'unrelated.topic' WHERE seq = ?`, int64(s3.Record.Seq)); err != nil {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("misindex w.3: %v", err)
		}
		_ = rawDB.Close()

		if _, err := host1.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s2.Record.Seq, ReceiptRef: "rcpt-deliv-w2",
		}); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on delivered-window ack with misindexed newer w.3, got %v", err)
		}
		if _, err := host1.Drain(ctx); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on auto-ack with misindexed newer w.3, got %v", err)
		}
		_ = host1.Close()

		hostRO, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(hostRO): %v", err)
		}
		if _, _, err := hostRO.LookupScopedWake(ctx, sc); !contract.IsKind(err, contract.ErrKindPermanent) || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = hostRO.Close()
			t.Fatalf("expected ReasonCorruptState on RO LookupScopedWake with misindexed newer w.3, got %v", err)
		}
		_ = hostRO.Close()

		durable, hasDirtyKey := readDurableScopedState(t, dbPath, sk)
		if durable.AckedThroughSeq != 0 || durable.AckedFactCount != 0 || durable.LastAckReceipt != "" || !durable.Dirty || !hasDirtyKey {
			t.Fatalf("durable state mutated on misindexed newer w.3: state=%+v hasDirtyKey=%v", durable, hasDirtyKey)
		}
	})

	t.Run("swapped_between_valid_change_topics", func(t *testing.T) {
		clk := testkit.NewFakeClock(t0)
		dbPath := filepath.Join(t.TempDir(), "swapped_valid_topic.db")
		sc := trigger.ConsumerScope{
			Tenant: "t-rec", Application: "nectere", Subject: "swm-swap-valid",
			Workflow: trigger.DefaultChangeWorkflowID, Consumer: trigger.ConsumerReview,
		}
		sk, _ := sc.CorrelationKey()

		exec1 := newFakeScopedExecutor(clk.Now)
		exec1.ackOnDrain = false
		exec1.encodeAckRef = true
		exec1.skipRead = true
		host1, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			Executor: exec1,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(host1): %v", err)
		}
		s1, err := host1.RecordChange(ctx, makeChangeFact(trigger.TopicReviewChanged, "nectere-review", "swap.1", sc, t0, 1, "1"))
		if err != nil || !s1.WakeTriggered {
			_ = host1.Close()
			t.Fatalf("RecordChange(swap.1) = (%+v, %v)", s1, err)
		}

		// Corrupt ONLY indexed journal.topic from review.changed -> provenance.changed
		// (both valid ChangeFactTopics) while leaving envelope_json and content_digest intact.
		rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			_ = host1.Close()
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `UPDATE journal SET topic = ? WHERE seq = ?`, trigger.TopicProvenanceChanged, int64(s1.Record.Seq)); err != nil {
			_ = rawDB.Close()
			_ = host1.Close()
			t.Fatalf("swap topic: %v", err)
		}
		_ = rawDB.Close()

		// Filtered scan on TopicProvenanceChanged and unfiltered ReadChanges must
		// both block at s1.Seq with ReasonCorruptState without advancing ScanCursor.
		for _, topicFilter := range []string{"", trigger.TopicProvenanceChanged} {
			readRes, rerr := host1.ReadChanges(ctx, trigger.ScopedReadRequest{
				Scope:             sc,
				Topic:             topicFilter,
				AfterSeq:          0,
				ThroughSeq:        s1.Record.Seq,
				MaxRows:           10,
				MaxScannedRecords: 10,
				MaxBytes:          64 * 1024,
			})
			loc, blocked := trigger.BlockedLocationOf(rerr)
			if !blocked || loc.Seq != s1.Record.Seq || !contract.IsReason(rerr, contract.ReasonCorruptState) || readRes.ScanCursor != 0 || len(readRes.Records) != 0 {
				_ = host1.Close()
				t.Fatalf("ReadChanges(topic=%q) expected blocked ReasonCorruptState at seq %d, got res=%+v err=%v", topicFilter, s1.Record.Seq, readRes, rerr)
			}
		}

		// Explicit AcknowledgeScoped must reject with BlockedRecordError (ReasonCorruptState).
		if _, err := host1.AcknowledgeScoped(ctx, trigger.ScopedAckRequest{
			Scope: sc, Generation: 1, ThroughSeq: s1.Record.Seq, ReceiptRef: "rcpt-swap-explicit",
		}); err == nil || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on explicit swapped-topic ack, got %v", err)
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s1.Record.Seq {
			_ = host1.Close()
			t.Fatalf("expected BlockedRecordError at seq %d on explicit ack, got %v", s1.Record.Seq, err)
		}

		// Automatic settlement via Drain must also fail closed at s1.Seq.
		if _, err := host1.Drain(ctx); err == nil || !contract.IsReason(err, contract.ReasonCorruptState) {
			_ = host1.Close()
			t.Fatalf("expected ReasonCorruptState on auto-ack swapped-topic row, got %v", err)
		} else if loc, ok := trigger.BlockedLocationOf(err); !ok || loc.Seq != s1.Record.Seq {
			_ = host1.Close()
			t.Fatalf("expected BlockedRecordError at seq %d on auto-ack, got %v", s1.Record.Seq, err)
		}
		_ = host1.Close()

		// Reopen read-only: LookupScopedWake projection must retain unadvanced progress
		// and Dirty=true, and durable SQLite state must remain untouched.
		hostRO, err := trigger.OpenWakePort(ctx, trigger.WakeConfig{
			DBPath:   dbPath,
			Clock:    clk,
			ReadOnly: true,
		})
		if err != nil {
			t.Fatalf("OpenWakePort(hostRO): %v", err)
		}
		stRO, ok, err := hostRO.LookupScopedWake(ctx, sc)
		_ = hostRO.Close()
		if err != nil || !ok || stRO.AckedThroughSeq != 0 || stRO.AckedFactCount != 0 || stRO.LastAckReceipt != "" || !stRO.Dirty {
			t.Fatalf("RO LookupScopedWake projected progress on swapped-topic row: (%+v, %v, %v)", stRO, ok, err)
		}

		durable, hasDirtyKey := readDurableScopedState(t, dbPath, sk)
		if durable.AckedThroughSeq != 0 || durable.AckedFactCount != 0 || durable.LastAckReceipt != "" || !durable.Dirty || !hasDirtyKey {
			t.Fatalf("durable state mutated on swapped-topic row: state=%+v hasDirtyKey=%v", durable, hasDirtyKey)
		}
	})
}

package comlink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

func genEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

type twoPeerFixture struct {
	clk        *testkit.FakeClock
	link       *LocalLink
	peerA      *PeerNode
	peerB      *PeerNode
	pubA       ed25519.PublicKey
	privA      ed25519.PrivateKey
	pubB       ed25519.PublicKey
	privB      ed25519.PrivateKey
	dbA        string
	dbB        string
	polDigest  contract.Digest
	remoteExec *testkit.ScriptedExecutor
	t0         time.Time
}

func newTwoPeerFixture(t *testing.T, maxGapSpan uint64) *twoPeerFixture {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	pubA, privA := genEd25519(t)
	pubB, privB := genEd25519(t)
	link := NewLocalLink()
	dir := t.TempDir()
	dbA := filepath.Join(dir, "peer-a.db")
	dbB := filepath.Join(dir, "peer-b.db")
	polDig, err := contract.CanonicalDigest("m4-preview-policy")
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}
	remoteExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())

	f := &twoPeerFixture{
		clk:        clk,
		link:       link,
		pubA:       pubA,
		privA:      privA,
		pubB:       pubB,
		privB:      privB,
		dbA:        dbA,
		dbB:        dbB,
		polDigest:  polDig,
		remoteExec: remoteExec,
		t0:         t0,
	}
	f.openPeers(t, ctx, maxGapSpan, t0.Add(24*time.Hour))
	t.Cleanup(func() {
		if f.peerA != nil {
			_ = f.peerA.Close()
		}
		if f.peerB != nil {
			_ = f.peerB.Close()
		}
	})
	return f
}

func (f *twoPeerFixture) openPeers(t *testing.T, ctx context.Context, maxGapSpan uint64, authExp time.Time) {
	t.Helper()
	if f.peerA != nil {
		_ = f.peerA.Close()
	}
	if f.peerB != nil {
		_ = f.peerB.Close()
	}
	caps := PeerCapabilities{
		SupportsDispatch:        true,
		SupportsEventExport:     true,
		SupportsVerifiedReceipt: true,
		VerifyLevels:            []contract.VerifyLevel{contract.VerifyAccepted},
	}
	initEpoch := []EpochRecord{{
		Namespace:     "demo",
		ResourceID:    "demo",
		HomeAuthority: "peer-a",
		Epoch:         1,
		UpdatedAt:     f.t0,
	}}
	var err error
	f.peerA, err = Open(ctx, Config{
		Enabled:       true,
		LocalPeerID:   "peer-a",
		SigningKey:    f.privA,
		DBPath:        f.dbA,
		Clock:         f.clk,
		MaxGapSpan:    maxGapSpan,
		InitialEpochs: initEpoch,
		Peers: map[string]PeerRegistration{
			"peer-b": {
				ID:                "peer-b",
				Audience:          "aud-demo",
				PublicKey:         f.pubB,
				AllowedNamespaces: []string{"demo"},
				ExportTopics:      []string{"build.accepted"},
				AllowedTargets:    []string{"test"},
				MaxHops:           3,
				AuthExpiresAt:     authExp,
				Capabilities:      caps,
			},
		},
		Wire: f.link,
	})
	if err != nil {
		t.Fatalf("Open peer-a: %v", err)
	}
	f.peerB, err = Open(ctx, Config{
		Enabled:       true,
		LocalPeerID:   "peer-b",
		SigningKey:    f.privB,
		DBPath:        f.dbB,
		Clock:         f.clk,
		MaxGapSpan:    maxGapSpan,
		InitialEpochs: initEpoch,
		Peers: map[string]PeerRegistration{
			"peer-a": {
				ID:                "peer-a",
				Audience:          "aud-demo",
				PublicKey:         f.pubA,
				AllowedNamespaces: []string{"demo"},
				ExportTopics:      []string{"build.accepted"},
				AllowedTargets:    []string{"test"},
				MaxHops:           3,
				AuthExpiresAt:     authExp,
				Capabilities:      caps,
			},
		},
		LocalExecutors: map[string]contract.Executor{
			"test": f.remoteExec,
		},
		Wire: f.link,
	})
	if err != nil {
		t.Fatalf("Open peer-b: %v", err)
	}
	f.link.Register(f.peerA)
	f.link.Register(f.peerB)
}

func (f *twoPeerFixture) makeDispatchFrame(t *testing.T, id string, seq uint64, epoch uint64, hop int) contract.FederationFrame {
	t.Helper()
	k, err := contract.HashCanonical("test_fed_dispatch", id)
	if err != nil {
		t.Fatalf("HashCanonical: %v", err)
	}
	runK, err := contract.HashCanonical("test_fed_run", id)
	if err != nil {
		t.Fatalf("HashCanonical run: %v", err)
	}
	artDig, err := contract.CanonicalDigest("artifact-" + id)
	if err != nil {
		t.Fatalf("CanonicalDigest: %v", err)
	}
	return contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-a",
		DestinationPeer: "peer-b",
		Namespace:       "demo",
		Source:          "eventum.federation",
		Seq:             seq,
		Key:             k,
		ParentKey:       runK,
		HopBudget:       hop,
		PolicyDigest:    f.polDigest,
		ExpiresAt:       contract.FormatUTC(f.t0.Add(2 * time.Hour)),
		Epoch:           epoch,
		Audience:        "aud-demo",
		ArtifactRefs: map[string]contract.ArtifactRef{
			"build_art": {Ref: "ref://art/" + id, Digest: artDig, Audience: "aud-demo"},
		},
		Payload: map[string]any{
			"target_id": "test",
			"pipeline":  "test-v1",
			"run_key":   string(runK),
			"step_id":   "test",
			"iteration": int64(0),
			"attempt":   int64(1),
		},
	}
}

func TestDisabledByDefaultFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	node, err := Open(ctx, Config{}) // Enabled defaults to false!
	if err != nil {
		t.Fatalf("Open disabled node: %v", err)
	}
	if node.Enabled() {
		t.Fatalf("expected Enabled() == false by default")
	}
	if _, err := node.SendFrame(ctx, contract.FederationFrame{}); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("SendFrame when disabled: want ReasonCapabilityMissing, got %v", err)
	}
	if _, err := node.ReceiveSignedFrame(ctx, SignedFrame{}); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("ReceiveSignedFrame when disabled: want ReasonCapabilityMissing, got %v", err)
	}
	if _, err := node.PollReceipts(ctx, 0, 10); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("PollReceipts when disabled: want ReasonCapabilityMissing, got %v", err)
	}
	if _, err := NewRemoteExecutor(node, "peer-b", "demo", 1); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("NewRemoteExecutor when disabled: want ReasonCapabilityMissing, got %v", err)
	}
}

func TestLostAckDuplicateReorderedAndBoundedGapRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoPeerFixture(t, 64)

	// 1. Lost ack on seq 1: peer-b commits inbox & starts test:1 once; retry returns Duplicate=true and zero second start.
	f.link.DropNextAck("peer-a", "peer-b", 1)
	fr1 := f.makeDispatchFrame(t, "job-1", 1, 1, 2)
	if _, err := f.peerA.SendFrame(ctx, fr1); !contract.IsKind(err, contract.ErrKindUnknown) {
		t.Fatalf("expected ErrKindUnknown on lost ack, got %v", err)
	}
	if got := len(f.remoteExec.AllStarts()); got != 1 {
		t.Fatalf("expected 1 remote start after inbox commit, got %d", got)
	}
	ack1, err := f.peerA.SendFrame(ctx, fr1)
	if err != nil || !ack1.Duplicate || ack1.InboxSeq != 1 {
		t.Fatalf("expected duplicate ack for retry of exact same key, got ack=%+v err=%v", ack1, err)
	}
	if got := len(f.remoteExec.AllStarts()); got != 1 {
		t.Fatalf("duplicate retry launched second remote job: starts=%d", got)
	}

	// 2. Drop seq 2 (creates gap), deliver seq 3 & 4 out of order (4 before 3).
	f.link.DropNextSend("peer-a", "peer-b", 1)
	fr2 := f.makeDispatchFrame(t, "job-2", 2, 1, 2)
	if _, err := f.peerA.SendFrame(ctx, fr2); err == nil {
		t.Fatalf("expected error on dropped seq 2")
	}

	f.link.BufferNextSends("peer-a", "peer-b", 2)
	fr3 := f.makeDispatchFrame(t, "job-3", 3, 1, 2)
	fr4 := f.makeDispatchFrame(t, "job-4", 4, 1, 2)
	_, _ = f.peerA.SendFrame(ctx, fr3)
	_, _ = f.peerA.SendFrame(ctx, fr4)

	// Deliver seq 4 then seq 3 (reordered!). Contiguous cursor MUST remain 1 while seq 2 is missing!
	acks, err := f.link.FlushBufferedReverse(ctx, "peer-a", "peer-b")
	if err != nil || len(acks) != 2 {
		t.Fatalf("FlushBufferedReverse: acks=%+v err=%v", acks, err)
	}
	cur, err := f.peerB.CursorStatusForOrigin(ctx, "peer-a")
	if err != nil {
		t.Fatalf("CursorStatusForOrigin: %v", err)
	}
	if cur.LastContiguousSeq != 1 || len(cur.ReceivedAboveCursor) != 2 {
		t.Fatalf("expected contiguous cursor=1 with [3,4] above cursor, got %+v", cur)
	}

	// 3. ReconnectAndSync resends missing gap seq 2 (and confirms 3 & 4 idempotently) -> contiguous cursor jumps to 4!
	syncRep, err := f.peerA.ReconnectAndSync(ctx, "peer-b")
	if err != nil {
		t.Fatalf("ReconnectAndSync: %v", err)
	}
	if syncRep.RemoteContiguous != 1 || syncRep.AckedFrames < 1 {
		t.Fatalf("unexpected sync report: %+v", syncRep)
	}
	cur2, err := f.peerB.CursorStatusForOrigin(ctx, "peer-a")
	if err != nil {
		t.Fatalf("CursorStatusForOrigin after sync: %v", err)
	}
	if cur2.LastContiguousSeq != 4 || len(cur2.ReceivedAboveCursor) != 0 {
		t.Fatalf("expected contiguous cursor=4 with 0 gaps, got %+v", cur2)
	}
	if got := len(f.remoteExec.AllStarts()); got != 4 {
		t.Fatalf("expected exact 4 distinct remote jobs (zero duplicates), got %d", got)
	}

	// 4. Conflicting payload under existing Key MUST fail closed with ReasonEventConflict.
	conflictFr := fr1
	conflictFr.Payload = map[string]any{
		"target_id": "test",
		"pipeline":  "tampered-v2",
		"run_key":   string(fr1.ParentKey),
		"step_id":   "test",
	}
	signedConflict, err := SignFrame(conflictFr, f.privA)
	if err != nil {
		t.Fatalf("SignFrame conflict: %v", err)
	}
	if _, err := f.peerB.ReceiveSignedFrame(ctx, signedConflict); !contract.IsReason(err, contract.ReasonEventConflict) {
		t.Fatalf("expected ReasonEventConflict on conflicting payload under same key, got %v", err)
	}
}

func TestAuthDisclosureHopBudgetAndManualEpochTransfer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoPeerFixture(t, 64)

	// 1. Credential and raw Vestigium graph payloads MUST fail closed.
	credFr := f.makeDispatchFrame(t, "cred-leak", 1, 1, 1)
	credFr.Payload["token"] = "secret_value"
	if _, err := f.peerA.SendFrame(ctx, credFr); !contract.IsReason(err, contract.ReasonUnauthorized) {
		t.Fatalf("expected credential key rejected with ReasonUnauthorized, got %v", err)
	}
	graphFr := f.makeDispatchFrame(t, "graph-leak", 1, 1, 1)
	graphFr.Payload["note"] = "embedded vestigium/v1 graph dump"
	if _, err := f.peerA.SendFrame(ctx, graphFr); !contract.IsReason(err, contract.ReasonUnauthorized) {
		t.Fatalf("expected raw graph substring rejected with ReasonUnauthorized, got %v", err)
	}

	// 2. Cross-audience artifact ref rejected.
	audFr := f.makeDispatchFrame(t, "aud-mismatch", 1, 1, 1)
	ref := audFr.ArtifactRefs["build_art"]
	ref.Audience = "foreign-aud"
	audFr.ArtifactRefs["build_art"] = ref
	if _, err := f.peerA.SendFrame(ctx, audFr); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch on foreign artifact audience, got %v", err)
	}

	// 3. Forged namespace rejected on destination peer even if signed by valid key.
	forgedNS := f.makeDispatchFrame(t, "forged-ns", 1, 1, 1)
	forgedNS.Namespace = "foreign"
	signedNS, err := SignFrame(forgedNS, f.privA)
	if err != nil {
		t.Fatalf("SignFrame forgedNS: %v", err)
	}
	if _, err := f.peerB.ReceiveSignedFrame(ctx, signedNS); !contract.IsReason(err, contract.ReasonNamespaceDenied) {
		t.Fatalf("expected ReasonNamespaceDenied on forged namespace, got %v", err)
	}

	// 4. Tampered Ed25519 signature rejected fail-closed.
	okFr := f.makeDispatchFrame(t, "tamper-sig", 1, 1, 1)
	signedOK, err := SignFrame(okFr, f.privA)
	if err != nil {
		t.Fatalf("SignFrame okFr: %v", err)
	}
	badSig := signedOK
	// Always change the first byte, including when it is already zero.
	firstByte := "00"
	if signedOK.SignatureHex[:2] == firstByte {
		firstByte = "01"
	}
	badSig.SignatureHex = firstByte + signedOK.SignatureHex[2:]
	if _, err := f.peerB.ReceiveSignedFrame(ctx, badSig); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("expected ReasonProofInvalid on tampered signature, got %v", err)
	}

	// 5. Hop budget 0 cannot be forwarded by intermediary.
	zeroHop := f.makeDispatchFrame(t, "zero-hop", 1, 1, 0)
	signedZero, err := SignFrame(zeroHop, f.privA)
	if err != nil {
		t.Fatalf("SignFrame zeroHop: %v", err)
	}
	if _, err := f.peerB.ForwardFrame(ctx, signedZero, "peer-a"); !contract.IsReason(err, contract.ReasonHopBudgetExceeded) {
		t.Fatalf("expected ReasonHopBudgetExceeded when forwarding hop_budget=0, got %v", err)
	}

	// 6. Manual epoch transfer refuses undrained owner & clock advance never steals authority.
	f.clk.AdvanceSeconds(3600) // Advance 1h -> peer-a MUST remain home authority!
	ep, ok, err := f.peerA.CurrentEpoch(ctx, "demo", "demo")
	if err != nil || !ok || ep.HomeAuthority != "peer-a" || ep.Epoch != 1 {
		t.Fatalf("clock advance altered home authority: ep=%+v ok=%v err=%v", ep, ok, err)
	}
	if _, err := f.peerA.TransferEpoch(ctx, EpochTransferRequest{
		Namespace:        "demo",
		ResourceID:       "demo",
		NewHomeAuthority: "peer-b",
		NewEpoch:         2,
		Operator:         "op",
		Justification:    "undrained attempt",
	}); !contract.IsReason(err, contract.ReasonInvalidTransition) {
		t.Fatalf("expected undrained TransferEpoch rejected, got %v", err)
	}
	if _, err := f.peerA.DrainForTransfer(ctx, "demo", "demo", "op", "planned handover"); err != nil {
		t.Fatalf("DrainForTransfer peer-a: %v", err)
	}
	if _, err := f.peerB.DrainForTransfer(ctx, "demo", "demo", "op", "planned handover"); err != nil {
		t.Fatalf("DrainForTransfer peer-b: %v", err)
	}
	if _, err := f.peerA.TransferEpoch(ctx, EpochTransferRequest{
		Namespace:        "demo",
		ResourceID:       "demo",
		NewHomeAuthority: "peer-b",
		NewEpoch:         2,
		Operator:         "op",
		Justification:    "manual epoch handover",
	}); err != nil {
		t.Fatalf("TransferEpoch peer-a: %v", err)
	}
	if _, err := f.peerB.TransferEpoch(ctx, EpochTransferRequest{
		Namespace:        "demo",
		ResourceID:       "demo",
		NewHomeAuthority: "peer-b",
		NewEpoch:         2,
		Operator:         "op",
		Justification:    "manual epoch handover",
	}); err != nil {
		t.Fatalf("TransferEpoch peer-b: %v", err)
	}
	// Stale epoch 1 frame from old owner MUST fail closed with ReasonStaleEpoch!
	staleFr := f.makeDispatchFrame(t, "stale-ep1", 2, 1, 1)
	signedStale, err := SignFrame(staleFr, f.privA)
	if err != nil {
		t.Fatalf("SignFrame staleFr: %v", err)
	}
	if _, err := f.peerB.ReceiveSignedFrame(ctx, signedStale); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected ReasonStaleEpoch on old epoch 1 frame after transfer to epoch 2, got %v", err)
	}

	// 7. Expired authorization fails closed.
	f.clk.Set(f.t0.Add(25 * time.Hour))
	expFr := f.makeDispatchFrame(t, "expired-auth", 3, 2, 1)
	if _, err := f.peerA.SendFrame(ctx, expFr); !contract.IsReason(err, contract.ReasonPeerAuthExpired) {
		t.Fatalf("expected ReasonPeerAuthExpired after auth expiry, got %v", err)
	}
}

func TestRestartPersistenceAndConcurrentDuplicateDelivery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoPeerFixture(t, 64)

	// Send frame 1 while partitioned (committed to peer-a outbox on disk, acked=0).
	f.link.SetPartitioned("peer-a", "peer-b", true)
	fr1 := f.makeDispatchFrame(t, "restart-1", 1, 1, 2)
	if _, err := f.peerA.SendFrame(ctx, fr1); !contract.IsKind(err, contract.ErrKindUnknown) {
		t.Fatalf("expected ErrKindUnknown while partitioned, got %v", err)
	}

	// Close & reopen BOTH peers' SQLite stores -> outbox survives restart!
	f.openPeers(t, ctx, 64, f.t0.Add(24*time.Hour))
	f.link.SetPartitioned("peer-a", "peer-b", false)

	rep, err := f.peerA.ReconnectAndSync(ctx, "peer-b")
	if err != nil || rep.AckedFrames != 1 {
		t.Fatalf("ReconnectAndSync after peer restart: rep=%+v err=%v", rep, err)
	}

	// Complete remote job, emit signed receipt, restart both peers again, verify replayable receipts & inbox dedup.
	if _, err := f.remoteExec.Accept("test:1"); err != nil {
		t.Fatalf("Accept test:1: %v", err)
	}
	if emitted, err := f.peerB.ReconcileRemoteJobs(ctx); err != nil || emitted != 1 {
		t.Fatalf("ReconcileRemoteJobs: emitted=%d err=%v", emitted, err)
	}

	f.openPeers(t, ctx, 64, f.t0.Add(24*time.Hour))
	recsA, err := f.peerA.PollReceipts(ctx, 0, 10)
	if err != nil || len(recsA) != 1 {
		t.Fatalf("PollReceipts after restart on peer-a: %+v err=%v", recsA, err)
	}
	recsB, err := f.peerB.PollReceipts(ctx, 0, 10)
	if err != nil || len(recsB) != 1 {
		t.Fatalf("PollReceipts after restart on peer-b: %+v err=%v", recsB, err)
	}

	// Concurrent duplicate deliveries of a new signed frame MUST start at most 1 remote job!
	fr2 := f.makeDispatchFrame(t, "conc-2", 2, 1, 2)
	signed2, err := SignFrame(fr2, f.privA)
	if err != nil {
		t.Fatalf("SignFrame fr2: %v", err)
	}
	const workers = 8
	errCh := make(chan error, workers)
	dupCh := make(chan bool, workers)
	for i := 0; i < workers; i++ {
		go func() {
			ack, rerr := f.peerB.ReceiveSignedFrame(ctx, signed2)
			errCh <- rerr
			dupCh <- ack.Duplicate
		}()
	}
	nonDup := 0
	for i := 0; i < workers; i++ {
		if rerr := <-errCh; rerr != nil {
			t.Fatalf("concurrent ReceiveSignedFrame failed: %v", rerr)
		}
		if !<-dupCh {
			nonDup++
		}
	}
	if nonDup != 1 {
		t.Fatalf("expected exactly 1 non-duplicate inbox commit among %d concurrent deliveries, got %d", workers, nonDup)
	}
	if got := len(f.remoteExec.AllStarts()); got != 2 {
		t.Fatalf("expected exactly 2 total remote starts (restart-1 + conc-2), got %d", got)
	}
}

type failOnceStartExecutor struct {
	inner      contract.Executor
	remaining  atomic.Int32
	startCalls atomic.Int32
}

func (e *failOnceStartExecutor) Capabilities(ctx context.Context) (contract.ExecutorCapabilities, error) {
	return e.inner.Capabilities(ctx)
}
func (e *failOnceStartExecutor) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	e.startCalls.Add(1)
	if e.remaining.Add(-1) >= 0 {
		return "", contract.NewError(contract.ErrKindTransient, contract.ReasonFailed, "injected transient executor start failure")
	}
	return e.inner.Start(ctx, cmd)
}
func (e *failOnceStartExecutor) Lookup(ctx context.Context, key contract.Key) (contract.Observation, error) {
	return e.inner.Lookup(ctx, key)
}
func (e *failOnceStartExecutor) Inspect(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	return e.inner.Inspect(ctx, h)
}
func (e *failOnceStartExecutor) Cancel(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	return e.inner.Cancel(ctx, h)
}
func (e *failOnceStartExecutor) Verify(ctx context.Context, expected contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	return e.inner.Verify(ctx, expected, obs)
}

// TestTransientExecutorStartFailureRecoversOnRetryWithSingleJob verifies that if
// fed_inbox commits and exec.Start fails transiently on attempt 1, sender retry
// (where commitInbox returns dup=true) still idempotently launches the remote
// job exactly once, and subsequent duplicates launch zero additional jobs.
func TestTransientExecutorStartFailureRecoversOnRetryWithSingleJob(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	pubA, privA := genEd25519(t)
	pubB, privB := genEd25519(t)
	link := NewLocalLink()
	dir := t.TempDir()
	polDig, _ := contract.CanonicalDigest("fail-once-policy")

	baseExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	flakyExec := &failOnceStartExecutor{inner: baseExec}
	flakyExec.remaining.Store(1)

	caps := PeerCapabilities{
		SupportsDispatch:        true,
		SupportsEventExport:     true,
		SupportsVerifiedReceipt: true,
		VerifyLevels:            []contract.VerifyLevel{contract.VerifyAccepted},
	}
	initEpoch := []EpochRecord{{Namespace: "demo", ResourceID: "demo", HomeAuthority: "peer-a", Epoch: 1, UpdatedAt: t0}}
	authExp := t0.Add(24 * time.Hour)

	peerA, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-a", SigningKey: privA, DBPath: filepath.Join(dir, "a.db"),
		Clock: clk, InitialEpochs: initEpoch, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-b": {ID: "peer-b", Audience: "aud-demo", PublicKey: pubB, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-a: %v", err)
	}
	defer func() { _ = peerA.Close() }()

	peerB, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-b", SigningKey: privB, DBPath: filepath.Join(dir, "b.db"),
		Clock: clk, InitialEpochs: initEpoch, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-a": {ID: "peer-a", Audience: "aud-demo", PublicKey: pubA, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
		},
		LocalExecutors: map[string]contract.Executor{"test": flakyExec},
	})
	if err != nil {
		t.Fatalf("Open peer-b: %v", err)
	}
	defer func() { _ = peerB.Close() }()
	link.Register(peerA)
	link.Register(peerB)

	k, _ := contract.HashCanonical("flaky_dispatch", "1")
	rk, _ := contract.HashCanonical("flaky_run", "1")
	fr := contract.FederationFrame{
		Schema: contract.SchemaFederationV1, FrameKind: "dispatch",
		OriginAuthority: "peer-a", DestinationPeer: "peer-b", Namespace: "demo",
		Source: "eventum.federation", Seq: 1, Key: k, ParentKey: rk,
		HopBudget: 1, PolicyDigest: polDig, ExpiresAt: contract.FormatUTC(t0.Add(2 * time.Hour)),
		Epoch: 1, Audience: "aud-demo",
		Payload: map[string]any{"target_id": "test", "pipeline": "test-v1", "run_key": string(rk), "step_id": "test", "iteration": int64(0), "attempt": int64(1)},
	}

	// Attempt 1: commitInbox commits fed_inbox, then flakyExec.Start fails transiently -> NO ack returned.
	if _, err := peerA.SendFrame(ctx, fr); !contract.IsKind(err, contract.ErrKindTransient) {
		t.Fatalf("expected transient error from attempt 1 exec.Start, got %v", err)
	}
	if len(baseExec.AllStarts()) != 0 {
		t.Fatalf("expected 0 committed starts after failed attempt 1, got %d", len(baseExec.AllStarts()))
	}

	// Attempt 2 via ReconnectAndSync (retry path where commitInbox returns dup=true):
	// MUST recover and launch the job ONCE!
	syncRep, err := peerA.ReconnectAndSync(ctx, "peer-b")
	if err != nil || syncRep.AckedFrames != 1 {
		t.Fatalf("expected ReconnectAndSync to recover and ack frame, got rep=%+v err=%v", syncRep, err)
	}
	if len(baseExec.AllStarts()) != 1 {
		t.Fatalf("expected exact 1 remote start after retry recovery, got %d", len(baseExec.AllStarts()))
	}
	jobs, err := peerB.RemoteJobs(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].EffectKey != k {
		t.Fatalf("expected 1 durable remote job record, got %+v err=%v", jobs, err)
	}

	// Attempt 3 (explicit duplicate SendFrame): returns dup ack with ZERO additional exec.Start calls!
	ack3, err := peerA.SendFrame(ctx, fr)
	if err != nil || !ack3.Duplicate {
		t.Fatalf("expected duplicate ack on attempt 3, got ack=%+v err=%v", ack3, err)
	}
	if len(baseExec.AllStarts()) != 1 || flakyExec.startCalls.Load() != 2 {
		t.Fatalf("attempt 3 must not re-invoke exec.Start: baseStarts=%d totalCalls=%d", len(baseExec.AllStarts()), flakyExec.startCalls.Load())
	}
}

// TestBoundedMultiHopForwardingAToBToCAndExpiredOriginRejected proves positive
// bounded 2-hop forwarding (A -> B -> C) preserving Home OriginAuthority and
// tamper-evident OriginProof chain, plus strict rejection of expired origin
// authz, tampered relay payload/hop inflation, and hop exhaustion.
func TestBoundedMultiHopForwardingAToBToCAndExpiredOriginRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	pubA, privA := genEd25519(t)
	pubB, privB := genEd25519(t)
	pubC, privC := genEd25519(t)
	link := NewLocalLink()
	dir := t.TempDir()
	polDig, _ := contract.CanonicalDigest("multihop-policy")
	execC := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())

	caps := PeerCapabilities{
		SupportsDispatch:        true,
		SupportsEventExport:     true,
		SupportsVerifiedReceipt: true,
		VerifyLevels:            []contract.VerifyLevel{contract.VerifyAccepted},
	}
	initEpoch := []EpochRecord{{Namespace: "demo", ResourceID: "demo", HomeAuthority: "peer-a", Epoch: 1, UpdatedAt: t0}}
	// Origin peer-a expires at +1h; relay peer-b and worker peer-c remain valid until +24h.
	originExp := t0.Add(1 * time.Hour)
	longExp := t0.Add(24 * time.Hour)

	peerA, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-a", SigningKey: privA, DBPath: filepath.Join(dir, "a.db"),
		Clock: clk, InitialEpochs: initEpoch, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-b": {ID: "peer-b", Audience: "aud-demo", PublicKey: pubB, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: longExp, Capabilities: caps},
			"peer-c": {ID: "peer-c", Audience: "aud-demo", PublicKey: pubC, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: longExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-a: %v", err)
	}
	defer func() { _ = peerA.Close() }()

	peerB, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-b", SigningKey: privB, DBPath: filepath.Join(dir, "b.db"),
		Clock: clk, InitialEpochs: initEpoch, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-a": {ID: "peer-a", Audience: "aud-demo", PublicKey: pubA, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: originExp, Capabilities: caps},
			"peer-c": {ID: "peer-c", Audience: "aud-demo", PublicKey: pubC, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: longExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-b: %v", err)
	}
	defer func() { _ = peerB.Close() }()

	peerC, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-c", SigningKey: privC, DBPath: filepath.Join(dir, "c.db"),
		Clock: clk, InitialEpochs: initEpoch, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-a": {ID: "peer-a", Audience: "aud-demo", PublicKey: pubA, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: originExp, Capabilities: caps},
			"peer-b": {ID: "peer-b", Audience: "aud-demo", PublicKey: pubB, AllowedNamespaces: []string{"demo"}, AllowedTargets: []string{"test"}, MaxHops: 4, AuthExpiresAt: longExp, Capabilities: caps},
		},
		LocalExecutors: map[string]contract.Executor{"test": execC},
	})
	if err != nil {
		t.Fatalf("Open peer-c: %v", err)
	}
	defer func() { _ = peerC.Close() }()
	link.Register(peerA)
	link.Register(peerB)
	link.Register(peerC)

	// 1. Positive 2-hop dispatch: A signs frame (hop_budget=2) for B -> B forwards to C (hop_budget=1) -> C executes test:1 ONCE!
	k1, _ := contract.HashCanonical("hop2_dispatch", "1")
	rk1, _ := contract.HashCanonical("hop2_run", "1")
	fr1 := contract.FederationFrame{
		Schema: contract.SchemaFederationV1, FrameKind: "dispatch",
		OriginAuthority: "peer-a", DestinationPeer: "peer-b", Namespace: "demo",
		Source: "eventum.federation", Seq: 1, Key: k1, ParentKey: rk1,
		HopBudget: 2, PolicyDigest: polDig, ExpiresAt: contract.FormatUTC(t0.Add(4 * time.Hour)),
		Epoch: 1, Audience: "aud-demo",
		Payload: map[string]any{"target_id": "test", "pipeline": "test-v1", "run_key": string(rk1), "step_id": "test", "iteration": int64(0), "attempt": int64(1)},
	}
	signedAB, err := SignFrame(fr1, privA)
	if err != nil {
		t.Fatalf("SignFrame A->B: %v", err)
	}
	ackBC, err := peerB.ForwardFrame(ctx, signedAB, "peer-c")
	if err != nil {
		t.Fatalf("ForwardFrame A->B->C failed: %v", err)
	}
	if ackBC.Key != k1 || ackBC.OriginAuthority != "peer-a" || ackBC.DestinationPeer != "peer-c" {
		t.Fatalf("unexpected 2-hop ack: %+v", ackBC)
	}
	if got := len(execC.AllStarts()); got != 1 {
		t.Fatalf("expected 1 remote start on peer-c via 2-hop relay, got %d", got)
	}
	// Verify peer-c contiguous cursor advanced for relay peer-b!
	curC, err := peerC.CursorStatusForOrigin(ctx, "peer-b")
	if err != nil || curC.LastContiguousSeq != 1 {
		t.Fatalf("expected peer-c cursor for relay peer-b == 1, got %+v err=%v", curC, err)
	}

	// 2. Tampered relay trying NOT to decrement hop_budget (2 -> 2) MUST be rejected by peer-c!
	badHopFrame := fr1
	badHopFrame.DestinationPeer = "peer-c"
	badHopFrame.HopBudget = 2 // did not decrement!
	badHopKey, _ := contract.HashCanonical("hop2_bad_hop", "1")
	badHopFrame.Key = badHopKey
	badSigned, err := SignRelayedFrame(badHopFrame, "peer-b", signedAB, privB)
	if err != nil {
		t.Fatalf("SignRelayedFrame badHop: %v", err)
	}
	if _, err := peerC.ReceiveSignedFrame(ctx, badSigned); !contract.IsReason(err, contract.ReasonHopBudgetExceeded) {
		t.Fatalf("expected ReasonHopBudgetExceeded when relay failed to decrement hop_budget, got %v", err)
	}

	// 3. Relayed frame with stripped OriginProof MUST fail closed with ReasonProofMissing!
	noProof := badSigned
	noProof.OriginProof = nil
	if _, err := peerC.ReceiveSignedFrame(ctx, noProof); !contract.IsReason(err, contract.ReasonProofMissing) {
		t.Fatalf("expected ReasonProofMissing when origin_proof stripped, got %v", err)
	}

	// 3b. Spoofing attempt: peer-b signs RawJSON claiming origin_authority="peer-a" while
	//     setting envelope Frame.OriginAuthority="peer-b" (RelayPeer=="") MUST fail closed!
	spoofPayload := fr1
	spoofPayload.DestinationPeer = "peer-c"
	spoofKey, _ := contract.HashCanonical("hop2_spoof_origin", "1")
	spoofPayload.Key = spoofKey
	spoofRaw, spoofDig, err := CanonicalFrameBytes(spoofPayload)
	if err != nil {
		t.Fatalf("CanonicalFrameBytes spoof: %v", err)
	}
	spoofSignedByB, err := SignFrame(spoofPayload, privB)
	if err != nil {
		t.Fatalf("SignFrame spoof: %v", err)
	}
	spoofEnvelope := SignedFrame{
		Frame:        contract.FederationFrame{OriginAuthority: "peer-b"},
		FrameDigest:  spoofDig,
		SignatureHex: spoofSignedByB.SignatureHex,
		RawJSON:      spoofRaw,
	}
	if _, err := peerC.ReceiveSignedFrame(ctx, spoofEnvelope); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("expected ReasonProofInvalid when peer-b spoofs peer-a via mismatched envelope/RawJSON, got %v", err)
	}

	// 4. Advance clock past peer-a's AuthExpiresAt (+1h) while peer-c is still valid (+24h):
	//    peer-b MUST refuse to relay expired origin peer-a!
	clk.Set(t0.Add(2 * time.Hour))
	k2, _ := contract.HashCanonical("hop2_expired_origin", "2")
	fr2 := fr1
	fr2.Key = k2
	fr2.Seq = 2
	signedExpiredOrigin, err := SignFrame(fr2, privA)
	if err != nil {
		t.Fatalf("SignFrame expired origin: %v", err)
	}
	if _, err := peerB.ForwardFrame(ctx, signedExpiredOrigin, "peer-c"); !contract.IsReason(err, contract.ReasonPeerAuthExpired) {
		t.Fatalf("expected ReasonPeerAuthExpired when forwarding frame from expired origin peer-a, got %v", err)
	}
}

// TestPerDestinationOutboxSeqAndResourceSpecificEpochTransfer verifies:
// (1) multi-destination outbox allocates strictly contiguous per-destination seqs
// without false gaps, and (2) resource-specific TransferEpoch enforces stale epoch
// rejection for frames referencing that resource_id/graph_id.
func TestPerDestinationOutboxSeqAndResourceSpecificEpochTransfer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	pubA, privA := genEd25519(t)
	pubB, privB := genEd25519(t)
	pubC, privC := genEd25519(t)
	link := NewLocalLink()
	dir := t.TempDir()
	polDig, _ := contract.CanonicalDigest("multi-dest-policy")
	authExp := t0.Add(24 * time.Hour)
	caps := PeerCapabilities{SupportsDispatch: true, SupportsEventExport: true, SupportsVerifiedReceipt: true, VerifyLevels: []contract.VerifyLevel{contract.VerifyAccepted}}
	initEpochs := []EpochRecord{
		{Namespace: "demo", ResourceID: "demo", HomeAuthority: "peer-a", Epoch: 1, UpdatedAt: t0},
		{Namespace: "demo", ResourceID: "release", HomeAuthority: "peer-a", Epoch: 1, UpdatedAt: t0},
	}

	peerA, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-a", SigningKey: privA, DBPath: filepath.Join(dir, "a.db"),
		Clock: clk, InitialEpochs: initEpochs, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-b": {ID: "peer-b", Audience: "aud-demo", PublicKey: pubB, AllowedNamespaces: []string{"demo"}, ExportTopics: []string{"build.accepted"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
			"peer-c": {ID: "peer-c", Audience: "aud-demo", PublicKey: pubC, AllowedNamespaces: []string{"demo"}, ExportTopics: []string{"build.accepted"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-a: %v", err)
	}
	defer func() { _ = peerA.Close() }()

	peerB, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-b", SigningKey: privB, DBPath: filepath.Join(dir, "b.db"),
		Clock: clk, InitialEpochs: initEpochs, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-a": {ID: "peer-a", Audience: "aud-demo", PublicKey: pubA, AllowedNamespaces: []string{"demo"}, ExportTopics: []string{"build.accepted"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-b: %v", err)
	}
	defer func() { _ = peerB.Close() }()

	peerC, err := Open(ctx, Config{
		Enabled: true, LocalPeerID: "peer-c", SigningKey: privC, DBPath: filepath.Join(dir, "c.db"),
		Clock: clk, InitialEpochs: initEpochs, Wire: link,
		Peers: map[string]PeerRegistration{
			"peer-a": {ID: "peer-a", Audience: "aud-demo", PublicKey: pubA, AllowedNamespaces: []string{"demo"}, ExportTopics: []string{"build.accepted"}, MaxHops: 2, AuthExpiresAt: authExp, Capabilities: caps},
		},
	})
	if err != nil {
		t.Fatalf("Open peer-c: %v", err)
	}
	defer func() { _ = peerC.Close() }()
	link.Register(peerA)
	link.Register(peerB)
	link.Register(peerC)

	mkEvent := func(dest, id string, epoch uint64, resID string) contract.FederationFrame {
		k, _ := contract.HashCanonical("multi_ev", dest, id)
		p := map[string]any{"topic": "build.accepted"}
		if resID != "" {
			p["resource_id"] = resID
		}
		return contract.FederationFrame{
			Schema: contract.SchemaFederationV1, FrameKind: "event",
			OriginAuthority: "peer-a", DestinationPeer: dest, Namespace: "demo",
			Source: "eventum.federation", Seq: 1, Key: k, HopBudget: 1,
			PolicyDigest: polDig, ExpiresAt: contract.FormatUTC(t0.Add(2 * time.Hour)),
			Epoch: epoch, Audience: "aud-demo", Payload: p,
		}
	}

	// Send A->B (#1), A->C (#1), A->B (#2): peer-b cursor MUST advance contiguously to 2 with ZERO false gaps!
	if _, err := peerA.SendFrame(ctx, mkEvent("peer-b", "b1", 1, "release")); err != nil {
		t.Fatalf("SendFrame b1: %v", err)
	}
	if _, err := peerA.SendFrame(ctx, mkEvent("peer-c", "c1", 1, "release")); err != nil {
		t.Fatalf("SendFrame c1: %v", err)
	}
	if _, err := peerA.SendFrame(ctx, mkEvent("peer-b", "b2", 1, "release")); err != nil {
		t.Fatalf("SendFrame b2: %v", err)
	}
	curB, err := peerB.CursorStatusForOrigin(ctx, "peer-a")
	if err != nil || curB.LastContiguousSeq != 2 || len(curB.ReceivedAboveCursor) != 0 {
		t.Fatalf("expected peer-b contiguous cursor=2 with 0 false gaps, got %+v err=%v", curB, err)
	}
	curC, err := peerC.CursorStatusForOrigin(ctx, "peer-a")
	if err != nil || curC.LastContiguousSeq != 1 || len(curC.ReceivedAboveCursor) != 0 {
		t.Fatalf("expected peer-c contiguous cursor=1 with 0 false gaps, got %+v err=%v", curC, err)
	}

	// Drain & transfer ONLY resource "release" to epoch 2 on peer-a & peer-b:
	// stale epoch 1 frame referencing resource_id="release" MUST fail closed with ReasonStaleEpoch!
	if _, err := peerA.DrainForTransfer(ctx, "demo", "release", "op", "transfer release graph"); err != nil {
		t.Fatalf("DrainForTransfer release A: %v", err)
	}
	if _, err := peerB.DrainForTransfer(ctx, "demo", "release", "op", "transfer release graph"); err != nil {
		t.Fatalf("DrainForTransfer release B: %v", err)
	}
	if _, err := peerA.TransferEpoch(ctx, EpochTransferRequest{Namespace: "demo", ResourceID: "release", NewHomeAuthority: "peer-a", NewEpoch: 2, Operator: "op", Justification: "bump release epoch"}); err != nil {
		t.Fatalf("TransferEpoch release A: %v", err)
	}
	if _, err := peerB.TransferEpoch(ctx, EpochTransferRequest{Namespace: "demo", ResourceID: "release", NewHomeAuthority: "peer-a", NewEpoch: 2, Operator: "op", Justification: "bump release epoch"}); err != nil {
		t.Fatalf("TransferEpoch release B: %v", err)
	}
	if _, err := peerA.SendFrame(ctx, mkEvent("peer-b", "b3-stale", 1, "release")); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected ReasonStaleEpoch for resource_id=release epoch 1 after transfer to epoch 2, got %v", err)
	}
	if _, err := peerA.SendFrame(ctx, mkEvent("peer-b", "b3-ep2", 2, "release")); err != nil {
		t.Fatalf("expected epoch 2 frame for resource_id=release to succeed, got %v", err)
	}
}

type failFetchReceiptsWire struct {
	WireTransport
	failErr error
}

func (w *failFetchReceiptsWire) FetchReceipts(ctx context.Context, fromPeer, toPeer string, afterSeq uint64, limit int) ([]SignedFrame, error) {
	if w.failErr != nil {
		return nil, w.failErr
	}
	return w.WireTransport.FetchReceipts(ctx, fromPeer, toPeer, afterSeq, limit)
}

// TestRemoteExecutorVerifyStrictPinsFreshnessAndAudienceScoping proves that
// RemoteExecutor.Verify enforces every core pin fail-closed (no empty-pin or
// Iteration==0 bypass), validates RequiredLevel against peer capabilities,
// preserves TargetContentDigest/EvidenceNode/InputFingerprint end-to-end,
// rejects missing/invalid completed_at and NotAfter expiry, and scopes
// workflow-local PredecessorRefs while rejecting foreign audiences fail-closed.
func TestRemoteExecutorVerifyStrictPinsFreshnessAndAudienceScoping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newTwoPeerFixture(t, 4)

	remExec, err := NewRemoteExecutor(fx.peerA, "peer-b", "demo", 2)
	if err != nil {
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	targetDig, _ := contract.CanonicalDigest("target-content-v1")
	inpFP, _ := contract.CanonicalDigest("input-fp-v1")
	artDig, _ := contract.CanonicalDigest("pred-artifact-v1")
	runKey, _ := contract.HashCanonical("verify_strict_run", "1")
	effKey, _ := contract.HashCanonical("verify_strict_eff", "1")

	// 1. PredecessorRef with foreign audience MUST fail closed with ReasonAudienceMismatch.
	foreignCmd := contract.Command{
		EffectKey:        effKey,
		RunKey:           runKey,
		Namespace:        "demo",
		StepID:           "test",
		Iteration:        0,
		MemberID:         "test",
		Attempt:          1,
		Target:           contract.TargetSpec{ID: "test", Pipeline: "test-v1", ContentDigest: targetDig, Verify: contract.VerifyAccepted},
		EvidenceNode:     "ev-node-1",
		InputFingerprint: inpFP,
		PredecessorRefs: map[string]contract.ArtifactRef{
			"lint": {Ref: "art:lint:1", Digest: artDig, Audience: "foreign-aud"},
		},
		DeadlineAt:   fx.t0.Add(2 * time.Hour),
		PolicyDigest: fx.polDigest,
		LeaseEpoch:   1,
	}
	if _, err := remExec.Start(ctx, foreignCmd); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch for foreign-audience predecessor ref, got %v", err)
	}

	// 2. PredecessorRef with authorized workflow namespace ("demo") is scoped to reg.Audience ("aud-demo") and succeeds.
	validCmd := foreignCmd
	validCmd.PredecessorRefs = map[string]contract.ArtifactRef{
		"lint": {Ref: "art:lint:1", Digest: artDig, Audience: "demo"},
	}
	handle, err := remExec.Start(ctx, validCmd)
	if err != nil {
		t.Fatalf("RemoteExecutor.Start with same-namespace predecessor ref: %v", err)
	}
	if _, err := fx.remoteExec.Accept("test:1"); err != nil {
		t.Fatalf("execB.Accept: %v", err)
	}
	if n, err := fx.peerB.ReconcileRemoteJobs(ctx); err != nil || n != 1 {
		t.Fatalf("peerB.ReconcileRemoteJobs: n=%d err=%v", n, err)
	}
	obs, err := remExec.Inspect(ctx, handle)
	if err != nil || obs.Status != contract.EffectCompleted || len(obs.RawProof) == 0 {
		t.Fatalf("remExec.Inspect: obs=%+v err=%v", obs, err)
	}

	basePins := contract.Pins{
		Namespace:           "demo",
		RunKey:              runKey,
		EffectKey:           effKey,
		StepID:              "test",
		Iteration:           0,
		Attempt:             1,
		Handle:              handle,
		TargetID:            "test",
		Pipeline:            "test-v1",
		TargetContentDigest: targetDig,
		EvidenceNode:        "ev-node-1",
		InputFingerprint:    inpFP,
		RequiredLevel:       contract.VerifyAccepted,
		PolicyDigest:        fx.polDigest,
		NotAfter:            fx.t0.Add(1 * time.Hour),
	}

	// 3. Complete pins MUST verify cleanly (proving TargetContentDigest, EvidenceNode, InputFingerprint preserved end-to-end).
	ev, err := remExec.Verify(ctx, basePins, obs)
	if err != nil || !ev.Verified || ev.Level != contract.VerifyAccepted || ev.NodeID != "ev-node-1" || ev.InputFingerprint != inpFP {
		t.Fatalf("Verify complete pins failed: ev=%+v err=%v", ev, err)
	}

	// 4. Empty core pins MUST fail closed with ErrKindInvalid / ReasonReceiptMismatch.
	incompleteCases := []struct {
		name   string
		mutate func(*contract.Pins)
	}{
		{"empty_namespace", func(p *contract.Pins) { p.Namespace = "" }},
		{"empty_run_key", func(p *contract.Pins) { p.RunKey = "" }},
		{"empty_effect_key", func(p *contract.Pins) { p.EffectKey = "" }},
		{"empty_step_id", func(p *contract.Pins) { p.StepID = "" }},
		{"zero_attempt", func(p *contract.Pins) { p.Attempt = 0 }},
		{"empty_handle", func(p *contract.Pins) { p.Handle = "" }},
		{"empty_target_id", func(p *contract.Pins) { p.TargetID = "" }},
		{"empty_pipeline", func(p *contract.Pins) { p.Pipeline = "" }},
		{"empty_policy_digest", func(p *contract.Pins) { p.PolicyDigest = "" }},
	}
	for _, tc := range incompleteCases {
		p := basePins
		tc.mutate(&p)
		if _, err := remExec.Verify(ctx, p, obs); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonReceiptMismatch) {
			t.Fatalf("%s: expected ErrKindInvalid/ReasonReceiptMismatch, got %v", tc.name, err)
		}
	}

	// 5. Observation Handle / EffectKey / OutputDigest cross-checks MUST fail closed.
	badObsHandle := obs
	badObsHandle.Handle = formatRemoteHandle("peer-b", runKey)
	if _, err := remExec.Verify(ctx, basePins, badObsHandle); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on obs.Handle mismatch, got %v", err)
	}
	badObsDig := obs
	badObsDig.OutputDigest, _ = contract.CanonicalDigest("different-output")
	if _, err := remExec.Verify(ctx, basePins, badObsDig); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on obs.OutputDigest mismatch, got %v", err)
	}

	// 6. Optional pin mismatches (TargetContentDigest, EvidenceNode, InputFingerprint) MUST fail closed.
	wrongTargetDig := basePins
	wrongTargetDig.TargetContentDigest, _ = contract.CanonicalDigest("wrong-target")
	if _, err := remExec.Verify(ctx, wrongTargetDig, obs); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch on TargetContentDigest mismatch, got %v", err)
	}

	// 7. RequiredLevel unsupported by peer capabilities (peer-b advertises only VerifyAccepted) MUST fail closed.
	unsupportedLevel := basePins
	unsupportedLevel.RequiredLevel = contract.VerifyCompleted
	if _, err := remExec.Verify(ctx, unsupportedLevel, obs); !contract.IsReason(err, contract.ReasonCapabilityMissing) {
		t.Fatalf("expected ReasonCapabilityMissing for unsupported VerifyLevel, got %v", err)
	}

	// Helper to forge a valid peer-b-signed receipt with custom payload overrides.
	signCustomReceipt := func(override map[string]any) contract.Observation {
		outDig, _ := contract.CanonicalDigest("custom-out")
		payload := map[string]any{
			"effect_key":            string(effKey),
			"run_key":               string(runKey),
			"target_id":             "test",
			"pipeline":              "test-v1",
			"target_content_digest": string(targetDig),
			"step_id":               "test",
			"iteration":             int64(0),
			"attempt":               int64(1),
			"handle":                string(handle),
			"status":                ReceiptStatusAccepted,
			"verify_level":          string(contract.VerifyAccepted),
			"receipt_ref":           "rcpt-custom-1",
			"output_digest":         string(outDig),
			"completed_at":          contract.FormatUTC(fx.t0),
			"node_id":               "ev-node-1",
			"input_fingerprint":     string(inpFP),
		}
		for k, v := range override {
			if v == nil {
				delete(payload, k)
			} else {
				payload[k] = v
			}
		}
		rk, _ := contract.HashCanonical("custom_rcpt", fmt.Sprintf("%v", override))
		sf, serr := SignFrame(contract.FederationFrame{
			Schema: contract.SchemaFederationV1, FrameKind: "receipt",
			OriginAuthority: "peer-b", DestinationPeer: "peer-a", Namespace: "demo",
			Source: "eventum.federation", Seq: 99, Key: rk, ParentKey: effKey,
			HopBudget: 1, PolicyDigest: fx.polDigest,
			ExpiresAt: contract.FormatUTC(fx.t0.Add(2 * time.Hour)),
			Epoch:     1, Audience: "aud-demo", Payload: payload,
		}, fx.privB)
		if serr != nil {
			t.Fatalf("SignFrame custom receipt: %v", serr)
		}
		rawProof, _ := json.Marshal(sf)
		return contract.Observation{
			Handle:       handle,
			EffectKey:    effKey,
			Status:       contract.EffectCompleted,
			ObservedAt:   fx.clk.Now(),
			NodeID:       "ev-node-1",
			OutputDigest: outDig,
			RawProof:     rawProof,
		}
	}

	// 8. Iteration == 0 MUST NOT be bypassed: signed receipt with iteration=5 vs expected.Iteration=0 MUST fail!
	iterMismatchObs := signCustomReceipt(map[string]any{"iteration": int64(5)})
	if _, err := remExec.Verify(ctx, basePins, iterMismatchObs); !contract.IsReason(err, contract.ReasonReceiptMismatch) {
		t.Fatalf("expected ReasonReceiptMismatch when receipt iteration=5 vs expected.Iteration=0, got %v", err)
	}

	// 9. VerifyCompleted receipt MUST fail with ReasonVerifyLevelLow when RequiredLevel == VerifyAccepted.
	lowLevelObs := signCustomReceipt(map[string]any{"status": ReceiptStatusCompleted, "verify_level": string(contract.VerifyCompleted)})
	if _, err := remExec.Verify(ctx, basePins, lowLevelObs); !contract.IsReason(err, contract.ReasonVerifyLevelLow) {
		t.Fatalf("expected ReasonVerifyLevelLow for VerifyCompleted receipt under VerifyAccepted requirement, got %v", err)
	}

	// 10. Missing or invalid completed_at MUST fail closed with ReasonProofInvalid (never default to now()).
	missingCompObs := signCustomReceipt(map[string]any{"completed_at": nil})
	if _, err := remExec.Verify(ctx, basePins, missingCompObs); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("expected ReasonProofInvalid when completed_at omitted, got %v", err)
	}
	badCompObs := signCustomReceipt(map[string]any{"completed_at": "not-a-timestamp"})
	if _, err := remExec.Verify(ctx, basePins, badCompObs); !contract.IsReason(err, contract.ReasonProofInvalid) {
		t.Fatalf("expected ReasonProofInvalid when completed_at malformed, got %v", err)
	}

	// 11. NotAfter freshness deadline: completed_at > NotAfter OR now > NotAfter MUST fail with ReasonProofExpired.
	lateCompObs := signCustomReceipt(map[string]any{"completed_at": contract.FormatUTC(fx.t0.Add(2 * time.Hour))})
	if _, err := remExec.Verify(ctx, basePins, lateCompObs); !contract.IsReason(err, contract.ReasonProofExpired) {
		t.Fatalf("expected ReasonProofExpired when completed_at > NotAfter, got %v", err)
	}
	fx.clk.Set(fx.t0.Add(90 * time.Minute))
	if _, err := remExec.Verify(ctx, basePins, obs); !contract.IsReason(err, contract.ReasonProofExpired) {
		t.Fatalf("expected ReasonProofExpired when now > NotAfter, got %v", err)
	}
}

// TestReconnectAndSyncReceiptCursorBeyondMaxGapSpanAndFetchError proves:
// (1) durable per-peer receipt cursor advances across live pushes and bounded
// reconnect pulls so receipts beyond MaxGapSpan (receipt_seq > MaxGapSpan) are
// NEVER lost behind duplicate earlier pages, and (2) FetchReceipts errors are
// propagated fail-closed instead of silently swallowed.
func TestReconnectAndSyncReceiptCursorBeyondMaxGapSpanAndFetchError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newTwoPeerFixture(t, 2) // MaxGapSpan == 2!

	remExec, err := NewRemoteExecutor(fx.peerA, "peer-b", "demo", 2)
	if err != nil {
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	startJob := func(idx int) (contract.Key, contract.Key, contract.Handle) {
		rk, _ := contract.HashCanonical("rcpt_cursor_run", fmt.Sprintf("%d", idx))
		ek, _ := contract.HashCanonical("rcpt_cursor_eff", fmt.Sprintf("%d", idx))
		h, err := remExec.Start(ctx, contract.Command{
			EffectKey:    ek,
			RunKey:       rk,
			Namespace:    "demo",
			StepID:       "test",
			Iteration:    idx,
			MemberID:     "test",
			Attempt:      1,
			Target:       contract.TargetSpec{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
			DeadlineAt:   fx.t0.Add(4 * time.Hour),
			PolicyDigest: fx.polDigest,
			LeaseEpoch:   1,
		})
		if err != nil {
			t.Fatalf("Start job %d: %v", idx, err)
		}
		return rk, ek, h
	}

	// 1. Complete jobs 1 & 2 cleanly BEFORE partition (receipt_seq 1, 2 pushed live).
	for i := 1; i <= 2; i++ {
		startJob(i)
		if _, err := fx.remoteExec.Accept(contract.Handle(fmt.Sprintf("test:%d", i))); err != nil {
			t.Fatalf("Accept test:%d: %v", i, err)
		}
	}
	if n, err := fx.peerB.ReconcileRemoteJobs(ctx); err != nil || n != 2 {
		t.Fatalf("ReconcileRemoteJobs (1..2): n=%d err=%v", n, err)
	}
	curA, err := fx.peerA.CursorStatusForOrigin(ctx, "peer-b")
	if err != nil || curA.PendingReceiptCursor != 2 {
		t.Fatalf("expected peer-a PendingReceiptCursor==2 after contiguous live receipt pushes, got %+v err=%v", curA, err)
	}

	// 2. Dispatch jobs 3, 4, 5 while connected, then PARTITION before they complete!
	rk3, ek3, h3 := startJob(3)
	_, _, _ = startJob(4)
	rk5, ek5, h5 := startJob(5)

	fx.link.SetPartitioned("peer-a", "peer-b", true)
	for i := 3; i <= 5; i++ {
		if _, err := fx.remoteExec.Accept(contract.Handle(fmt.Sprintf("test:%d", i))); err != nil {
			t.Fatalf("Accept test:%d while partitioned: %v", i, err)
		}
	}
	if n, err := fx.peerB.ReconcileRemoteJobs(ctx); err != nil || n != 3 {
		t.Fatalf("ReconcileRemoteJobs (3..5 while partitioned): n=%d err=%v", n, err)
	}

	// 3. ReconnectAndSync while partitioned MUST fail closed (never swallow error).
	if _, err := fx.peerA.ReconnectAndSync(ctx, "peer-b"); err == nil {
		t.Fatalf("expected ReconnectAndSync to fail while partitioned")
	}

	// 4. Heal partition:
	//    Pass 1 (MaxGapSpan=2) fetches strictly after cursor 2 -> ingests receipts 3 & 4, sets GapSpanTruncated=true, advances cursor to 4!
	fx.link.SetPartitioned("peer-a", "peer-b", false)
	rep1, err := fx.peerA.ReconnectAndSync(ctx, "peer-b")
	if err != nil {
		t.Fatalf("ReconnectAndSync pass 1: %v", err)
	}
	if rep1.ReceiptsIngested != 2 || !rep1.GapSpanTruncated {
		t.Fatalf("expected pass 1 ReceiptsIngested=2 GapSpanTruncated=true, got %+v", rep1)
	}
	curA1, err := fx.peerA.CursorStatusForOrigin(ctx, "peer-b")
	if err != nil || curA1.PendingReceiptCursor != 4 {
		t.Fatalf("expected PendingReceiptCursor==4 after pass 1, got %+v err=%v", curA1, err)
	}
	// Pass 2 (after cursor 4) ingests receipt 5 with GapSpanTruncated=false and advances cursor to 5!
	rep2, err := fx.peerA.ReconnectAndSync(ctx, "peer-b")
	if err != nil {
		t.Fatalf("ReconnectAndSync pass 2: %v", err)
	}
	if rep2.ReceiptsIngested != 1 || rep2.GapSpanTruncated {
		t.Fatalf("expected pass 2 ReceiptsIngested=1 GapSpanTruncated=false, got %+v", rep2)
	}
	curA2, err := fx.peerA.CursorStatusForOrigin(ctx, "peer-b")
	if err != nil || curA2.PendingReceiptCursor != 5 {
		t.Fatalf("expected PendingReceiptCursor==5 after bounded pass 2, got %+v err=%v", curA2, err)
	}
	// Verify jobs 3 and 5 (both beyond MaxGapSpan==2) inspect and verify cleanly on Home!
	obs3, err := remExec.Inspect(ctx, h3)
	if err != nil || obs3.Status != contract.EffectCompleted {
		t.Fatalf("Inspect job 3 after pass 2: obs=%+v err=%v", obs3, err)
	}
	if _, err := remExec.Verify(ctx, contract.Pins{
		Namespace: "demo", RunKey: rk3, EffectKey: ek3, StepID: "test",
		Iteration: 3, Attempt: 1, Handle: h3, TargetID: "test", Pipeline: "test-v1",
		RequiredLevel: contract.VerifyAccepted, PolicyDigest: fx.polDigest,
	}, obs3); err != nil {
		t.Fatalf("Verify job 3 receipt: %v", err)
	}
	obs5, err := remExec.Inspect(ctx, h5)
	if err != nil || obs5.Status != contract.EffectCompleted {
		t.Fatalf("Inspect job 5: obs=%+v err=%v", obs5, err)
	}
	if _, err := remExec.Verify(ctx, contract.Pins{
		Namespace: "demo", RunKey: rk5, EffectKey: ek5, StepID: "test",
		Iteration: 5, Attempt: 1, Handle: h5, TargetID: "test", Pipeline: "test-v1",
		RequiredLevel: contract.VerifyAccepted, PolicyDigest: fx.polDigest,
	}, obs5); err != nil {
		t.Fatalf("Verify job 5 receipt: %v", err)
	}

	// 5. Verify isolated FetchReceipts error (when QueryCursor succeeds) is NEVER swallowed by ReconnectAndSync!
	origWire := fx.peerA.wire
	fx.peerA.wire = &failFetchReceiptsWire{
		WireTransport: origWire,
		failErr:       contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "simulated FetchReceipts failure"),
	}
	defer func() { fx.peerA.wire = origWire }()
	if _, err := fx.peerA.ReconnectAndSync(ctx, "peer-b"); !contract.IsReason(err, contract.ReasonDispatchUnknown) {
		t.Fatalf("expected ReconnectAndSync to propagate FetchReceipts error fail-closed, got %v", err)
	}
}

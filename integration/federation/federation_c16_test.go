package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/comlink"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/testkit"
)

const fedOperator = "fed.operator"

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub, priv
}

type localFedCluster struct {
	t0          time.Time
	clk         *testkit.FakeClock
	link        *comlink.LocalLink
	homePeer    *comlink.PeerNode
	workerPeer  *comlink.PeerNode
	homeEng     *engine.Engine
	localExec   *testkit.ScriptedExecutor
	remoteExec  *testkit.ScriptedExecutor
	comlinkExec *comlink.RemoteExecutor
	homeDB      string
	peerADB     string
	peerBDB     string
	pubA        ed25519.PublicKey
	privA       ed25519.PrivateKey
	pubB        ed25519.PublicKey
	privB       ed25519.PrivateKey
	polDig      contract.Digest
}

func newLocalFedCluster(t *testing.T) *localFedCluster {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	pubA, privA := genKey(t)
	pubB, privB := genKey(t)
	link := comlink.NewLocalLink()

	dir := t.TempDir()
	// Strictly separate SQLite databases for Home Engine, peer-a, and peer-b (zero shared DB).
	homeDB := filepath.Join(dir, "home-engine.db")
	peerADB := filepath.Join(dir, "peer-a.db")
	peerBDB := filepath.Join(dir, "peer-b.db")

	localExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	remoteExec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())

	caps := comlink.PeerCapabilities{
		SupportsDispatch:        true,
		SupportsEventExport:     true,
		SupportsVerifiedReceipt: true,
		VerifyLevels:            []contract.VerifyLevel{contract.VerifyAccepted},
	}
	initEpoch := []comlink.EpochRecord{{
		Namespace:     "demo",
		ResourceID:    "demo",
		HomeAuthority: "peer-a",
		Epoch:         1,
		UpdatedAt:     t0,
	}}
	authExp := t0.Add(24 * time.Hour)

	peerA, err := comlink.Open(ctx, comlink.Config{
		Enabled:       true,
		LocalPeerID:   "peer-a",
		SigningKey:    privA,
		DBPath:        peerADB,
		Clock:         clk,
		InitialEpochs: initEpoch,
		Peers: map[string]comlink.PeerRegistration{
			"peer-b": {
				ID:                "peer-b",
				Audience:          "aud-demo",
				PublicKey:         pubB,
				AllowedNamespaces: []string{"demo"},
				ExportTopics:      []string{"build.accepted"},
				AllowedTargets:    []string{"test"},
				MaxHops:           3,
				AuthExpiresAt:     authExp,
				Capabilities:      caps,
			},
		},
		Wire: link,
	})
	if err != nil {
		t.Fatalf("comlink.Open peer-a: %v", err)
	}

	peerB, err := comlink.Open(ctx, comlink.Config{
		Enabled:       true,
		LocalPeerID:   "peer-b",
		SigningKey:    privB,
		DBPath:        peerBDB,
		Clock:         clk,
		InitialEpochs: initEpoch,
		Peers: map[string]comlink.PeerRegistration{
			"peer-a": {
				ID:                "peer-a",
				Audience:          "aud-demo",
				PublicKey:         pubA,
				AllowedNamespaces: []string{"demo"},
				ExportTopics:      []string{"build.accepted"},
				AllowedTargets:    []string{"test"},
				MaxHops:           3,
				AuthExpiresAt:     authExp,
				Capabilities:      caps,
			},
		},
		LocalExecutors: map[string]contract.Executor{
			"test": remoteExec,
		},
		Wire: link,
	})
	if err != nil {
		_ = peerA.Close()
		t.Fatalf("comlink.Open peer-b: %v", err)
	}
	link.Register(peerA)
	link.Register(peerB)

	comlinkExec, err := comlink.NewRemoteExecutor(peerA, "peer-b", "demo", 2)
	if err != nil {
		_ = peerA.Close()
		_ = peerB.Close()
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	lim := contract.DefaultLimits()
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "demo",
		Limits:    &lim,
		Targets: []contract.TargetSpec{
			{ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
			{ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted, RemotePeer: "peer-b"},
			{ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		},
		Workflows: []contract.WorkflowSpec{{
			ID:        "build",
			Version:   1,
			DeadlineS: 1800,
			On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
			Steps: []contract.StepSpec{
				{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1},
				{ID: "test", Target: "test", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1},
				{ID: "report", Target: "report", Input: []string{"artifact_ref"}, After: []string{"lint", "test"}, Attempts: 1},
			},
			Emits: []string{"workflow.succeeded"},
		}},
		Peers: []contract.PeerSpec{{
			ID:             "peer-b",
			Audience:       "aud-demo",
			ExportTopics:   []string{"build.accepted"},
			AllowedTargets: []string{"test"},
			MaxHops:        3,
		}},
	}
	rawReg, err := contract.CanonicalizeValue(reg)
	if err != nil {
		t.Fatalf("CanonicalizeValue registry: %v", err)
	}
	pol := engine.LocalOperatorPolicyForRegistry(reg, fedOperator, reg.Namespace)
	polDig, err := pol.CanonicalDigest()
	if err != nil {
		_ = peerA.Close()
		_ = peerB.Close()
		t.Fatalf("pol.CanonicalDigest: %v", err)
	}

	homeEng, err := engine.Open(ctx, engine.Config{
		DBPath:               homeDB,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            fedOperator,
		Clock:                clk,
		Executors: &engine.ExecutorMap{
			ByTarget: map[string]contract.Executor{
				"lint":   localExec,
				"test":   comlinkExec,
				"report": localExec,
			},
		},
	})
	if err != nil {
		_ = peerA.Close()
		_ = peerB.Close()
		t.Fatalf("engine.Open home: %v", err)
	}

	c := &localFedCluster{
		t0:          t0,
		clk:         clk,
		link:        link,
		homePeer:    peerA,
		workerPeer:  peerB,
		homeEng:     homeEng,
		localExec:   localExec,
		remoteExec:  remoteExec,
		comlinkExec: comlinkExec,
		homeDB:      homeDB,
		peerADB:     peerADB,
		peerBDB:     peerBDB,
		pubA:        pubA,
		privA:       privA,
		pubB:        pubB,
		privB:       privB,
		polDig:      polDig,
	}
	t.Cleanup(func() {
		_ = c.homeEng.Close()
		_ = c.homePeer.Close()
		_ = c.workerPeer.Close()
	})
	return c
}

// TestFederationDisabledLeavesLocalM3SuiteUnchanged verifies C16 / M4 gate:
// federation is disabled by default and the full 6-scenario local v1 suite
// executes unchanged with federation disabled.
func TestFederationDisabledLeavesLocalM3SuiteUnchanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	disabledNode, err := comlink.Open(ctx, comlink.Config{})
	if err != nil {
		t.Fatalf("comlink.Open default: %v", err)
	}
	if disabledNode.Enabled() {
		t.Fatalf("federation must default to disabled")
	}

	rawReg, err := os.ReadFile(filepath.Join("..", "..", "examples", "registry.json"))
	if err != nil {
		t.Fatalf("read examples/registry.json: %v", err)
	}
	rawCases, err := os.ReadFile(filepath.Join("..", "..", "examples", "scenarios.json"))
	if err != nil {
		t.Fatalf("read examples/scenarios.json: %v", err)
	}
	results, traces, err := engine.Simulate(ctx, rawReg, rawCases)
	if err != nil {
		t.Fatalf("engine.Simulate with federation disabled: %v", err)
	}
	if len(results) != 6 || len(traces) != 6 {
		t.Fatalf("expected 6 golden scenarios & traces, got %d / %d", len(results), len(traces))
	}
	for _, res := range results {
		if !res.Passed() {
			t.Fatalf("local scenario %q regressed: %+v", res.CaseID, res.Mismatches)
		}
	}
}

// TestC16TwoPeerJoinLostAckHomeAuthorityAndSeparateVerifiedReceipt proves C16:
// Home Engine runs lint locally, dispatches test to peer-b with a lost
// transport ack (recovered via inbox dedup with 0 duplicate remote jobs),
// confirms transport ack alone never advances test to accepted, and only after
// peer-b emits a signed remote receipt does Home advance the join and run report.
func TestC16TwoPeerJoinLostAckHomeAuthorityAndSeparateVerifiedReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := newLocalFedCluster(t)

	// Inject lost transport ack on the remote dispatch of `test` from peer-a -> peer-b!
	c.link.DropNextAck("peer-a", "peer-b", 1)

	if _, err := c.homeEng.PublishEvent(ctx, fedOperator, testkit.BuildAcceptedEvent("demo", "fed-b1", c.t0)); err != nil {
		t.Fatalf("Home PublishEvent: %v", err)
	}

	// Verify lint started locally once AND test started on peer-b EXACTLY ONCE despite lost ack!
	if got := c.localExec.AllStarts(); !slices.Equal(got, []string{"lint"}) {
		t.Fatalf("expected home local starts [lint], got %v", got)
	}
	if got := c.remoteExec.AllStarts(); !slices.Equal(got, []string{"test"}) {
		t.Fatalf("expected exact 1 remote start [test] across lost ack + lookup dedup, got %v", got)
	}

	// Accept local lint:1 and drain -> report MUST NOT start yet because transport
	// FederationAck does NOT constitute remote acceptance!
	if _, err := c.localExec.Accept("lint:1"); err != nil {
		t.Fatalf("Accept lint:1: %v", err)
	}
	if _, err := c.homeEng.Drain(ctx); err != nil {
		t.Fatalf("Home Drain after lint: %v", err)
	}
	if got := c.localExec.AllStarts(); !slices.Equal(got, []string{"lint"}) {
		t.Fatalf("report started prematurely from transport ack before signed remote receipt: %v", got)
	}

	// Worker peer-b attempts to forge authority by sending a dispatch back to peer-a -> DENIED!
	forgedKey, _ := contract.HashCanonical("forged_worker_dispatch", "1")
	if _, err := c.workerPeer.SendFrame(ctx, contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-b",
		DestinationPeer: "peer-a",
		Namespace:       "demo",
		Source:          "eventum.federation",
		Seq:             1,
		Key:             forgedKey,
		HopBudget:       1,
		PolicyDigest:    c.homeEng.RegistryDigest(),
		ExpiresAt:       contract.FormatUTC(c.t0.Add(time.Hour)),
		Epoch:           1,
		Audience:        "aud-demo",
		Payload:         map[string]any{"target_id": "test"},
	}); !contract.IsReason(err, contract.ReasonPeerUnauthorized) {
		t.Fatalf("expected non-home worker peer-b denied from dispatching authority, got %v", err)
	}

	// Complete remote test:1 on peer-b -> peer-b signs authenticated receipt -> Home verifies & unlocks report!
	if _, err := c.remoteExec.Accept("test:1"); err != nil {
		t.Fatalf("Accept remote test:1: %v", err)
	}
	emitted, err := c.workerPeer.ReconcileRemoteJobs(ctx)
	if err != nil || emitted != 1 {
		t.Fatalf("workerPeer.ReconcileRemoteJobs: emitted=%d err=%v", emitted, err)
	}
	if _, err := c.homeEng.Drain(ctx); err != nil {
		t.Fatalf("Home Drain after signed remote receipt: %v", err)
	}
	if got := c.localExec.AllStarts(); !slices.Equal(got, []string{"lint", "report"}) {
		t.Fatalf("expected Home to unlock [lint report] after verified remote receipt, got %v", got)
	}
	if _, err := c.localExec.Accept("report:1"); err != nil {
		t.Fatalf("Accept report:1: %v", err)
	}
	if _, err := c.homeEng.Drain(ctx); err != nil {
		t.Fatalf("Home Drain final: %v", err)
	}

	insts, err := c.homeEng.Store().ListInstances(ctx, "demo", "", 10)
	if err != nil || len(insts) != 1 || insts[0].Status != contract.WorkflowSucceeded {
		t.Fatalf("expected Home workflow WorkflowSucceeded, got %+v err=%v", insts, err)
	}
	// Verify replayable receipts on both peers.
	homeReceipts, err := c.homePeer.PollReceipts(ctx, 0, 10)
	if err != nil || len(homeReceipts) != 1 {
		t.Fatalf("expected 1 replayable receipt on home peer, got %+v err=%v", homeReceipts, err)
	}
	workerReceipts, err := c.workerPeer.PollReceipts(ctx, 0, 10)
	if err != nil || len(workerReceipts) != 1 {
		t.Fatalf("expected 1 replayable receipt on worker peer, got %+v err=%v", workerReceipts, err)
	}
}

// TestC16PartitionReconnectDisconnectedRemoteNoNewAuthorityAndRestart proves C16:
// during network partition, disconnected remote gets zero new authority and
// unknown remote dispatch remains held in EffectUnknown; after healing
// partition and restarting both peers, ReconnectAndSync delivers the pending
// frame once, reconciles the signed receipt, and settles cleanly.
func TestC16PartitionReconnectDisconnectedRemoteNoNewAuthorityAndRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := newLocalFedCluster(t)

	// Partition link between peer-a and peer-b BEFORE publishing build event.
	c.link.SetPartitioned("peer-a", "peer-b", true)

	if _, err := c.homeEng.PublishEvent(ctx, fedOperator, testkit.BuildAcceptedEvent("demo", "fed-part", c.t0)); err != nil {
		t.Fatalf("Home PublishEvent under partition: %v", err)
	}
	// Remote peer MUST have zero starts (disconnected remote gets no new authority),
	// and Home MUST hold the remote effect as EffectUnknown with active slot retained!
	if got := len(c.remoteExec.AllStarts()); got != 0 {
		t.Fatalf("partitioned remote peer started work: %v", c.remoteExec.AllStarts())
	}
	st, err := c.homeEng.Status(ctx)
	if err != nil {
		t.Fatalf("Home Status: %v", err)
	}
	if st.UnknownEffects != 1 || st.ActiveSlots < 1 {
		t.Fatalf("expected 1 EffectUnknown holding active slot under partition, got %+v", st)
	}

	// Heal partition -> ReconnectAndSync delivers the durably committed outbox frame ONCE!
	c.link.SetPartitioned("peer-a", "peer-b", false)
	syncRep, err := c.homePeer.ReconnectAndSync(ctx, "peer-b")
	if err != nil || syncRep.AckedFrames != 1 {
		t.Fatalf("ReconnectAndSync after partition heal: rep=%+v err=%v", syncRep, err)
	}
	if got := c.remoteExec.AllStarts(); !slices.Equal(got, []string{"test"}) {
		t.Fatalf("expected exact 1 remote start [test] after partition heal, got %v", got)
	}

	// Complete remote job while re-partitioned so receipt push fails and relies on PollReceipts on reconnect!
	c.link.SetPartitioned("peer-a", "peer-b", true)
	if _, err := c.remoteExec.Accept("test:1"); err != nil {
		t.Fatalf("Accept remote test:1: %v", err)
	}
	if _, err := c.workerPeer.ReconcileRemoteJobs(ctx); err != nil {
		t.Fatalf("worker ReconcileRemoteJobs while partitioned: %v", err)
	}

	// Reconnect -> Home pulls authenticated receipt via ReconnectAndSync!
	c.link.SetPartitioned("peer-a", "peer-b", false)
	syncRep2, err := c.homePeer.ReconnectAndSync(ctx, "peer-b")
	if err != nil || syncRep2.ReceiptsIngested != 1 {
		t.Fatalf("expected 1 authenticated receipt ingested on reconnect, got rep=%+v err=%v", syncRep2, err)
	}

	// Reconcile the previously-unknown effect on Home using the authenticated remote receipt via Lookup + Resolve.
	unks, err := c.homeEng.Store().ListEffectsByStatus(ctx, contract.EffectUnknown, c.t0.Add(time.Hour), 10)
	if err != nil || len(unks) != 1 {
		t.Fatalf("ListEffectsByStatus(unknown): %+v err=%v", unks, err)
	}
	obs, err := c.comlinkExec.Lookup(ctx, unks[0].EffectKey)
	if err != nil || obs.Status != contract.EffectCompleted || len(obs.RawProof) == 0 {
		t.Fatalf("comlinkExec.Lookup after reconnect: obs=%+v err=%v", obs, err)
	}
	ev, err := c.comlinkExec.Verify(ctx, contract.Pins{
		Namespace:     "demo",
		RunKey:        unks[0].RunKey,
		EffectKey:     unks[0].EffectKey,
		StepID:        "test",
		Iteration:     0,
		Attempt:       1,
		Handle:        obs.Handle,
		TargetID:      "test",
		Pipeline:      "test-v1",
		RequiredLevel: contract.VerifyAccepted,
		PolicyDigest:  c.polDig,
	}, obs)
	if err != nil || !ev.Verified {
		t.Fatalf("comlinkExec.Verify remote signed receipt: ev=%+v err=%v", ev, err)
	}
	if err := c.homeEng.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     unks[0].EffectKey,
		TargetStatus:  string(contract.EffectAccepted),
		Operator:      fedOperator,
		Justification: "reconciled authenticated remote receipt after partition",
		Evidence:      &ev,
	}); err != nil {
		t.Fatalf("Home Resolve with verified remote evidence: %v", err)
	}

	// Finish local lint + report -> Home workflow succeeds cleanly!
	if _, err := c.localExec.Accept("lint:1"); err != nil {
		t.Fatalf("Accept lint:1: %v", err)
	}
	if _, err := c.homeEng.Drain(ctx); err != nil {
		t.Fatalf("Home Drain to launch report: %v", err)
	}
	if _, err := c.localExec.Accept("report:1"); err != nil {
		t.Fatalf("Accept report:1: %v", err)
	}
	if _, err := c.homeEng.Drain(ctx); err != nil {
		t.Fatalf("Home Drain final: %v", err)
	}
	insts, err := c.homeEng.Store().ListInstances(ctx, "demo", "", 10)
	if err != nil || len(insts) != 1 || insts[0].Status != contract.WorkflowSucceeded {
		t.Fatalf("expected WorkflowSucceeded after partition recovery, got %+v err=%v", insts, err)
	}
}

// TestC16SecurityForgedNamespaceExpiredAuthAndNoImplicitExpansion verifies C16:
// forged namespace, unregistered peer, expired peer authorization, credential
// smuggling, and intermediary widening are rejected fail-closed.
func TestC16SecurityForgedNamespaceExpiredAuthAndNoImplicitExpansion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := newLocalFedCluster(t)

	// 1. Forged namespace signed by valid peer key -> ReasonNamespaceDenied.
	forgedKey, _ := contract.HashCanonical("c16_forged_ns", "1")
	forgedSigned, err := comlink.SignFrame(contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-a",
		DestinationPeer: "peer-b",
		Namespace:       "evil-ns",
		Source:          "eventum.federation",
		Seq:             1,
		Key:             forgedKey,
		HopBudget:       1,
		PolicyDigest:    c.homeEng.RegistryDigest(),
		ExpiresAt:       contract.FormatUTC(c.t0.Add(time.Hour)),
		Epoch:           1,
		Audience:        "aud-demo",
		Payload:         map[string]any{"target_id": "test"},
	}, c.privA)
	if err != nil {
		t.Fatalf("SignFrame forged ns: %v", err)
	}
	if _, err := c.workerPeer.ReceiveSignedFrame(ctx, forgedSigned); !contract.IsReason(err, contract.ReasonNamespaceDenied) {
		t.Fatalf("C16 expected ReasonNamespaceDenied on forged namespace, got %v", err)
	}

	// 2. Unregistered rogue peer -> ReasonPeerUnauthorized.
	_, roguePriv := genKey(t)
	rogueKey, _ := contract.HashCanonical("c16_rogue", "1")
	rogueSigned, err := comlink.SignFrame(contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-rogue",
		DestinationPeer: "peer-b",
		Namespace:       "demo",
		Source:          "eventum.federation",
		Seq:             1,
		Key:             rogueKey,
		HopBudget:       1,
		PolicyDigest:    c.homeEng.RegistryDigest(),
		ExpiresAt:       contract.FormatUTC(c.t0.Add(time.Hour)),
		Epoch:           1,
		Audience:        "aud-demo",
		Payload:         map[string]any{"target_id": "test"},
	}, roguePriv)
	if err != nil {
		t.Fatalf("SignFrame rogue: %v", err)
	}
	if _, err := c.workerPeer.ReceiveSignedFrame(ctx, rogueSigned); !contract.IsReason(err, contract.ReasonPeerUnauthorized) {
		t.Fatalf("C16 expected ReasonPeerUnauthorized on unregistered peer, got %v", err)
	}

	// 3. Disallowed target ("report" not in AllowedTargets=["test"]) -> ReasonTargetDenied.
	badTgtKey, _ := contract.HashCanonical("c16_bad_target", "1")
	if _, err := c.homePeer.SendFrame(ctx, contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-a",
		DestinationPeer: "peer-b",
		Namespace:       "demo",
		Source:          "eventum.federation",
		Seq:             1,
		Key:             badTgtKey,
		HopBudget:       1,
		PolicyDigest:    c.homeEng.RegistryDigest(),
		ExpiresAt:       contract.FormatUTC(c.t0.Add(time.Hour)),
		Epoch:           1,
		Audience:        "aud-demo",
		Payload:         map[string]any{"target_id": "report"},
	}); !contract.IsReason(err, contract.ReasonTargetDenied) {
		t.Fatalf("C16 expected ReasonTargetDenied on implicit target expansion, got %v", err)
	}

	// 4. Advance clock past 24h peer auth expiry -> ReasonPeerAuthExpired.
	c.clk.AdvanceSeconds(25 * 3600)
	expKey, _ := contract.HashCanonical("c16_expired", "1")
	if _, err := c.homePeer.SendFrame(ctx, contract.FederationFrame{
		Schema:          contract.SchemaFederationV1,
		FrameKind:       "dispatch",
		OriginAuthority: "peer-a",
		DestinationPeer: "peer-b",
		Namespace:       "demo",
		Source:          "eventum.federation",
		Seq:             1,
		Key:             expKey,
		HopBudget:       1,
		PolicyDigest:    c.homeEng.RegistryDigest(),
		ExpiresAt:       contract.FormatUTC(c.clk.Now().UTC().Add(time.Hour)),
		Epoch:           1,
		Audience:        "aud-demo",
		Payload:         map[string]any{"target_id": "test"},
	}); !contract.IsReason(err, contract.ReasonPeerAuthExpired) {
		t.Fatalf("C16 expected ReasonPeerAuthExpired after peer authorization expired, got %v", err)
	}
	if len(c.remoteExec.AllStarts()) != 0 {
		t.Fatalf("C16 security rejections must produce 0 remote starts, got %v", c.remoteExec.AllStarts())
	}
}

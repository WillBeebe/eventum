package supervisor

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/internal/testkit"
)

const (
	testObDispatch = "1111111111111111111111111111111111111111111111111111111111111111"
	testObAccord   = "2222222222222222222222222222222222222222222222222222222222222222"
	testObReview   = "3333333333333333333333333333333333333333333333333333333333333333"
)

func boolPtr(v bool) *bool { return &v }

func TestReconcilerShadowModeZeroMutationsAcrossAllWatchers(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "shadow.db")
	t0 := time.Date(2030, 4, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       "swm-root",
		Status:        "active",
		Depth:         0,
		RootSwarmID:   "swm-root",
		ChildSwarmIDs: []string{"swm-child"},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       "swm-child",
		Status:        "waiting",
		Paused:        true,
		Depth:         1,
		RootSwarmID:   "swm-root",
		ParentSwarmID: "swm-root",
	})
	port.SetLineageEdges([]nectere.WatchLineageEdge{
		{
			RootSwarmID:         "swm-root",
			ParentSwarmID:       "swm-root",
			ChildSwarmID:        "swm-child",
			Depth:               1,
			DelegationGrantHash: "sha256:grant-shadow",
		},
	})
	// 1. dispatchwatch unmatchable
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		Transport:       "remote_comlink",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	// 2. accordwatch incapable voter
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:  testObAccord,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	// 3. reviewwatch confirmed loss
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ConfirmedLoss: true,
		ProbeEligible: true,
	})

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: true, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = true
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Tick 1 at t0.
	res1, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick 1: %v", err)
	}
	if !res1.ShadowMode || res1.SwarmsObserved != 2 || res1.ObligationsChecked != 3 {
		t.Fatalf("unexpected Tick 1 result: %+v", res1)
	}

	// Advance clock by 200s (>180s treewatch stall & >60s dispatch unmatchable).
	clk.Advance(200 * time.Second)
	res2, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick 2: %v", err)
	}
	if res2.EffectsDispatched != 0 || res2.DecisionsLogged == 0 {
		t.Fatalf("expected shadow decisions logged with 0 dispatches, got %+v", res2)
	}

	// Shadow mode invariant: ZERO WatchPort mutation calls!
	if len(port.ProbeCalls()) != 0 || len(port.EscalateCalls()) != 0 || len(port.ReconnectCalls()) != 0 {
		t.Fatalf("shadow mode invoked WatchPort mutations! probes=%d escalates=%d reconnects=%d",
			len(port.ProbeCalls()), len(port.EscalateCalls()), len(port.ReconnectCalls()))
	}

	// Verify decision_log contains shadow entries across watchers and passes offline hash verification.
	decs, err := st.ListDecisions(ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	seenWatchers := make(map[WatcherKind]bool)
	for _, d := range decs {
		seenWatchers[d.Watcher] = true
		if d.Dispatched {
			t.Fatalf("shadow mode decision must have Dispatched=false: %+v", d)
		}
	}
	for _, want := range []WatcherKind{WatcherReviewWatch, WatcherDispatchWatch, WatcherAccordWatch, WatcherTreeWatch, WatcherBridgeWatch} {
		if !seenWatchers[want] {
			t.Fatalf("expected shadow decisions from watcher %q, saw %+v", want, seenWatchers)
		}
	}

	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyLog failed: rep=%+v err=%v", rep, err)
	}
}

func TestReconcilerActiveModeAllWatchersDedupAndFailureIndependence(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "active.db")
	t0 := time.Date(2030, 4, 2, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-bad-403",
		Status:  "active",
		Depth:   0,
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-good",
		Status:  "active",
		Depth:   0,
	})
	// Force 403 Forbidden when probing swm-bad-403, and verify 403 is NEVER swallowed
	// while swm-good continues executing independently!
	port.UpsertObligation("swm-bad-403", nectere.WatchObligation{
		ObligationID:  testObAccord,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	port.UpsertObligation("swm-good", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	port.UpsertObligation("swm-good", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ProbeEligible: true,
	})
	port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
		if swarmID == "swm-bad-403" {
			return nectere.WatchEscalateResult{}, true, nectere.NewWatchPortError(
				http.StatusForbidden, "forbidden_scope", contract.ErrKindDenied, contract.ReasonUnauthorized, "scope denied", 0)
		}
		return nectere.WatchEscalateResult{}, false, nil
	})

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = false
	cfg.PerSwarmRatePerMin = 10
	cfg.GlobalRatePerMin = 20
	cfg.DispatchPolicy = dispatchwatch.Policy{
		UnmatchableThreshold: 60 * time.Second,
		BaseBackoff:          30 * time.Second,
		BackoffMultiplier:    2,
	}
	cfg.AccordPolicy = accordwatch.DefaultPolicyConfig()
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Tick 1 at t0:
	// - swm-bad-403 accordwatch emits escalate_attention -> gets 403 Forbidden (NOT swallowed!)
	// - bridgewatch triggers ReconnectBridge
	// - swm-good dispatchwatch enters observing; reviewwatch starts silent timer
	res1, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick 1 returned unexpected fatal err: %v", err)
	}
	if res1.SwarmErrors["swm-bad-403"] == "" || len(res1.Errors) == 0 {
		t.Fatalf("expected 403 error on swm-bad-403 to be surfaced in TickResult, got %+v", res1)
	}
	if len(port.ReconnectCalls()) != 1 {
		t.Fatalf("expected 1 ReconnectBridge call, got %d", len(port.ReconnectCalls()))
	}

	// Verify 403 recorded in outbox and attempt_latches (dead-lettered, never retried/bypassed).
	badOutbox, err := st.ListOutboxBySwarm(ctx, "swm-bad-403")
	if err != nil || len(badOutbox) != 1 || badOutbox[0].Status != OutboxRejected403 || badOutbox[0].LastHTTPStatus != 403 {
		t.Fatalf("expected OutboxRejected403 for swm-bad-403, got %+v err=%v", badOutbox, err)
	}

	// Advance +61s: swm-good dispatchwatch (>60s) AND reviewwatch (>30s) BOTH fire probes despite swm-bad-403!
	clk.Advance(61 * time.Second)
	res2, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick 2: %v", err)
	}
	if len(port.ProbeCalls()) < 2 {
		t.Fatalf("expected probes on swm-good (dispatch + review), got %d probes (%+v)", len(port.ProbeCalls()), port.ProbeCalls())
	}
	if res2.EffectsDispatched < 2 {
		t.Fatalf("expected >=2 dispatched effects in Tick 2, got %+v", res2)
	}

	// Running another tick immediately must deduplicate EffectKeys (zero duplicate probes/reconnects).
	probesBefore := len(port.ProbeCalls())
	reconnectsBefore := len(port.ReconnectCalls())
	_, err = rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick 3: %v", err)
	}
	if len(port.ProbeCalls()) != probesBefore {
		t.Fatalf("expected deduplicated probes, went from %d to %d", probesBefore, len(port.ProbeCalls()))
	}
	if len(port.ReconnectCalls()) != reconnectsBefore {
		t.Fatalf("expected deduplicated bridge reconnects, went from %d to %d", reconnectsBefore, len(port.ReconnectCalls()))
	}
}

func TestReconciler409ConflictNotSwallowedAndPausedSuppressesMutations(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conflict_pause.db")
	t0 := time.Date(2030, 4, 3, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-409", Status: "active"})
	port.UpsertObligation("swm-409", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         2,
		State:         "pending",
		ConfirmedLoss: true,
		ProbeEligible: true,
	})
	// Inject 409 Conflict via ProbeHook on WatchPort.
	port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
		return nectere.WatchProbeResult{}, true, nectere.NewWatchPortError(
			http.StatusConflict, "stale_epoch", contract.ErrKindConflict, contract.ReasonStaleEpoch, "epoch changed", 0)
	})

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = false
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// First test Paused=true suppresses WatchPort mutations.
	if _, err := st.SetPaused(ctx, true, clk.Now()); err != nil {
		t.Fatalf("SetPaused(true): %v", err)
	}
	resPaused, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick paused: %v", err)
	}
	if !resPaused.Paused || resPaused.EffectsDispatched != 0 {
		t.Fatalf("expected paused tick with 0 dispatches, got %+v", resPaused)
	}

	// Resume -> now 409 Conflict triggers and MUST be recorded in outbox as OutboxConflict409 + surfaced.
	if _, err := st.SetPaused(ctx, false, clk.Now()); err != nil {
		t.Fatalf("SetPaused(false): %v", err)
	}
	// Reset reviewwatch state by advancing generation on obligation or running fresh obligation ID.
	port.UpsertObligation("swm-409", nectere.WatchObligation{
		ObligationID:  testObDispatch,
		Class:         "task_lease",
		Generation:    1,
		Epoch:         2,
		State:         "pending",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	_, _ = rec.Tick(ctx) // enters observing at t0
	clk.Advance(61 * time.Second)
	resConflict, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("Tick conflict: %v", err)
	}
	if resConflict.SwarmErrors["swm-409"] == "" {
		t.Fatalf("expected 409 Conflict surfaced in SwarmErrors, got %+v", resConflict)
	}
	outbox, err := st.ListOutboxBySwarm(ctx, "swm-409")
	if err != nil || len(outbox) == 0 || outbox[0].Status != OutboxConflict409 || outbox[0].LastHTTPStatus != 409 {
		t.Fatalf("expected OutboxConflict409 recorded in outbox, got %+v err=%v", outbox, err)
	}
}

func TestControlUnixSocketServerAndClient(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket peer credentials require Unix")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockDir, err := os.MkdirTemp("", "evsup-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "u", "control.sock")

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "ctrl.db")
	clk := testkit.NewFakeClock(time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC))

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: true, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	_ = st.SaveSwarmSnapshot(ctx, SwarmSummary{
		SwarmID:         "swm-ctrl-1",
		Status:          "active",
		ObligationCount: 1,
		LastSeenAt:      clk.Now().Format(sqliteTimeFormat),
	})
	_, _ = st.AppendDecision(ctx, DecisionLogEntry{
		Tick:       1,
		SwarmID:    "swm-ctrl-1",
		Watcher:    WatcherDispatchWatch,
		Action:     "observing",
		ReasonCode: "dispatch_unmatchable",
		Shadow:     true,
	})

	srv, err := ListenUnix(st, sockPath, clk)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- srv.Serve(ctx)
	}()

	// Verify directory 0700 and socket 0600.
	dirInfo, err := os.Stat(filepath.Dir(sockPath))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir perm = %v err=%v, want 0700", dirInfo.Mode().Perm(), err)
	}
	sockInfo, err := os.Stat(sockPath)
	if err != nil || sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm = %v err=%v, want 0600", sockInfo.Mode().Perm(), err)
	}

	cli, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	statRep, err := cli.Status(ctx)
	if err != nil || !statRep.ShadowMode || statRep.Paused || statRep.TrackedSwarms != 1 {
		t.Fatalf("Status: got %+v err=%v", statRep, err)
	}

	ctrl, err := cli.Pause(ctx)
	if err != nil || !ctrl.Paused {
		t.Fatalf("Pause: got %+v err=%v", ctrl, err)
	}
	ctrl, err = cli.SetShadow(ctx, false)
	if err != nil || ctrl.ShadowMode {
		t.Fatalf("SetShadow(false): got %+v err=%v", ctrl, err)
	}
	ctrl, err = cli.Resume(ctx)
	if err != nil || ctrl.Paused {
		t.Fatalf("Resume: got %+v err=%v", ctrl, err)
	}

	exp, err := cli.Explain(ctx, "swm-ctrl-1")
	if err != nil || exp.SwarmID != "swm-ctrl-1" || len(exp.RecentDecisions) != 1 {
		t.Fatalf("Explain: got %+v err=%v", exp, err)
	}
	if _, err := cli.Explain(ctx, "swm-missing"); !contract.IsReason(err, contract.ReasonNotFound) {
		t.Fatalf("Explain missing swarm: expected ReasonNotFound, got %v", err)
	}

	// Refuse symlink socket path on ListenUnix.
	symSock := filepath.Join(sockDir, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := ListenUnix(st, symSock, clk); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink on symlink socket, got %v", err)
	}

	cancel()
	if err := <-srvErr; err != nil {
		t.Fatalf("Serve exit err: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %q removed on shutdown, stat err=%v", sockPath, err)
	}
}

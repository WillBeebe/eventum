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
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/eventum/treewatch"
)

const (
	testObDispatch    = "1111111111111111111111111111111111111111111111111111111111111111"
	testObAccord      = "2222222222222222222222222222222222222222222222222222222222222222"
	testObReview      = "3333333333333333333333333333333333333333333333333333333333333333"
	testObAccordLocal = "5555555555555555555555555555555555555555555555555555555555555555"
	testObLineageDL   = "6666666666666666666666666666666666666666666666666666666666666666"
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
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           2,
		State:           "pending",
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

func countProbesForObligation(calls []nectere.RecordedWatchProbe, swarmID, obID string) int {
	n := 0
	for _, c := range calls {
		if c.SwarmID == swarmID && c.Request.ObligationID == obID {
			n++
		}
	}
	return n
}

func countEscalatesForSwarm(calls []nectere.RecordedWatchEscalate, swarmID string) int {
	n := 0
	for _, c := range calls {
		if c.SwarmID == swarmID {
			n++
		}
	}
	return n
}

func countEscalatesWithParent(calls []nectere.RecordedWatchEscalate, swarmID, parentID string) int {
	n := 0
	for _, c := range calls {
		if c.SwarmID == swarmID && c.Request.ParentSwarmID == parentID {
			n++
		}
	}
	return n
}

func TestReconcilerPauseAcrossBackoffWindowsFreezesAllWatchersThenResumes(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "pause_resume.db")
	t0 := time.Date(2030, 8, 1, 10, 0, 0, 0, time.UTC)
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
			DelegationGrantHash: "sha256:grant-pause-test",
		},
	})
	// 1. dispatchwatch unmatchable (threshold >60s, backoff 30s -> 60s -> 120s).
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
	// 2. accordwatch incapable voter (immediate escalate, backoff 600s).
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:  testObAccord,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	// 3. accordwatch local capable voter (threshold >300s, backoff 60s -> 180s -> 600s).
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:  testObAccordLocal,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(true),
	})
	// 4. reviewwatch silent assignment (initial 30s, backoff 60s -> 120s).
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ProbeEligible: true,
	})
	// 5. dead_letter obligation so treewatch lineage emits child_stall_advisory (>180s).
	port.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID: testObLineageDL,
		Class:        "task_lease",
		Generation:   1,
		Epoch:        1,
		State:        "dead_letter",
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
	cfg.PerSwarmRatePerMin = 100
	cfg.GlobalRatePerMin = 100
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Pause active daemon BEFORE any dispatch and tick across 4+ backoff windows (1800s total).
	if _, err := st.SetPaused(ctx, true, clk.Now()); err != nil {
		t.Fatalf("SetPaused(true): %v", err)
	}

	pauseSteps := []time.Duration{
		0,
		65 * time.Second,
		75 * time.Second,  // +140s
		120 * time.Second, // +260s
		140 * time.Second, // +400s
		700 * time.Second, // +1100s
		700 * time.Second, // +1800s
	}
	for i, step := range pauseSteps {
		if step > 0 {
			clk.Advance(step)
		}
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("paused tick %d: %v", i+1, err)
		}
		if !res.Paused || res.EffectsDispatched != 0 || res.DeadLetteredCount != 0 {
			t.Fatalf("paused tick %d must dispatch 0 effects and latch 0 dead-letters, got %+v", i+1, res)
		}
	}

	// Zero WatchPort mutations across all paused ticks.
	if len(port.ProbeCalls()) != 0 || len(port.EscalateCalls()) != 0 || len(port.ReconnectCalls()) != 0 {
		t.Fatalf("paused active daemon called WatchPort! probes=%d escalates=%d reconnects=%d",
			len(port.ProbeCalls()), len(port.EscalateCalls()), len(port.ReconnectCalls()))
	}

	// Verify active durable watcher_states and active reviewwatch store were NOT mutated/dead-lettered while paused.
	var dwState dispatchwatch.State
	if _, err := st.LoadWatcherState(ctx, "dw|swm-child|"+testObDispatch, &dwState); err != nil {
		t.Fatalf("LoadWatcherState dw: %v", err)
	}
	if dwState.AttemptCount != 0 || dwState.ProbeCount != 0 || dwState.Escalated || dwState.DeadLettered {
		t.Fatalf("dispatchwatch advanced while paused: %+v", dwState)
	}

	var awIncap accordwatch.State
	if _, err := st.LoadWatcherState(ctx, "aw|swm-child|"+testObAccord, &awIncap); err != nil {
		t.Fatalf("LoadWatcherState aw incapable: %v", err)
	}
	if awIncap.AttemptCount != 0 || awIncap.Escalated || awIncap.Latched {
		t.Fatalf("accordwatch incapable advanced while paused: %+v", awIncap)
	}

	var awLocal accordwatch.State
	if _, err := st.LoadWatcherState(ctx, "aw|swm-child|"+testObAccordLocal, &awLocal); err != nil {
		t.Fatalf("LoadWatcherState aw local: %v", err)
	}
	if awLocal.AttemptCount != 0 || awLocal.ProbeCount != 0 || awLocal.Escalated || awLocal.Latched {
		t.Fatalf("accordwatch local advanced while paused: %+v", awLocal)
	}

	var lineageState treewatch.LineageState
	if _, err := st.LoadWatcherState(ctx, "tw_lineage", &lineageState); err != nil {
		t.Fatalf("LoadWatcherState tw_lineage: %v", err)
	}
	if tr := lineageState.Children["swm-child"]; tr.DeadLetterEscalated || tr.AdvisoryCount != 0 || tr.HasEmittedAdvisory {
		t.Fatalf("treewatch lineage advanced while paused: %+v", tr)
	}

	var bridgeState treewatch.BridgeWatchState
	if _, err := st.LoadWatcherState(ctx, "tw_bridge", &bridgeState); err != nil {
		t.Fatalf("LoadWatcherState tw_bridge: %v", err)
	}
	if btr := bridgeState.Bridges[GlobalBridgeID]; btr.FailedAttempts != 0 || btr.InFlightEffectKey != "" || btr.Escalated {
		t.Fatalf("bridgewatch advanced while paused: %+v", btr)
	}

	rwObs, err := st.ReviewWatchStore().ListObligations(ctx, "swm-child")
	if err != nil {
		t.Fatalf("ListObligations active reviewwatch: %v", err)
	}
	for _, ob := range rwObs {
		if ob.ProbeCount != 0 || len(ob.SentProbeIDs) != 0 || ob.State == reviewwatch.StateNeedsAttention {
			t.Fatalf("reviewwatch advanced while paused: %+v", ob)
		}
	}

	// Resume active daemon -> all watchers MUST now dispatch their WatchPort probes/escalations/reconnects!
	if _, err := st.SetPaused(ctx, false, clk.Now()); err != nil {
		t.Fatalf("SetPaused(false): %v", err)
	}
	clk.Advance(5 * time.Second)
	resResume, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("resume tick 1: %v", err)
	}
	if resResume.Paused || resResume.EffectsDispatched < 6 {
		t.Fatalf("expected >=6 dispatched effects on resume (dispatch+accordLocal+review probes, accordIncap+lineage escalates, bridge reconnect), got %+v", resResume)
	}

	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObDispatch); got != 1 {
		t.Fatalf("expected dispatchwatch probe 1 on resume, got %d", got)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObAccordLocal); got != 1 {
		t.Fatalf("expected accordwatch local probe 1 on resume, got %d", got)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObReview); got != 1 {
		t.Fatalf("expected reviewwatch probe 1 on resume, got %d", got)
	}
	if got := countEscalatesWithParent(port.EscalateCalls(), "swm-child", "swm-root"); got < 2 {
		t.Fatalf("expected accordwatch incapable + treewatch lineage escalations on resume, got %d (%+v)", got, port.EscalateCalls())
	}
	if got := len(port.ReconnectCalls()); got != 1 {
		t.Fatalf("expected bridgewatch reconnect attempt 1 on resume, got %d", got)
	}

	// Continue advancing post-resume to confirm subsequent probe 2 + escalation budgets remain intact.
	clk.Advance(65 * time.Second) // dispatch probe 2 (+30s), accord probe 2 (+60s), review probe 2 (+60s), bridge records attempt 1 failed
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("resume tick 2: %v", err)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObDispatch); got != 2 {
		t.Fatalf("expected dispatchwatch probe 2 post-resume, got %d", got)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObAccordLocal); got != 2 {
		t.Fatalf("expected accordwatch local probe 2 post-resume, got %d", got)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-child", testObReview); got != 2 {
		t.Fatalf("expected reviewwatch probe 2 post-resume, got %d", got)
	}

	clk.Advance(200 * time.Second) // dispatch escalate (+60s), accord escalate (+180s), review escalate (+120s), bridge reconnect attempt 2 (+30s)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("resume tick 3: %v", err)
	}
	if got := len(port.ReconnectCalls()); got != 2 {
		t.Fatalf("expected bridgewatch reconnect attempt 2 post-resume, got %d", got)
	}
	if got := countEscalatesForSwarm(port.EscalateCalls(), "swm-child"); got < 5 {
		t.Fatalf("expected dispatch+accordLocal+review escalations post-resume (total >=5), got %d", got)
	}

	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyLog after pause/resume failed: rep=%+v err=%v", rep, err)
	}
}

func TestReconcilerMidFlightPausePreservesRemainingBudget(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "midflight_pause.db")
	t0 := time.Date(2030, 8, 2, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-mid", Status: "active"})
	port.UpsertObligation("swm-mid", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		Transport:       "remote_comlink",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	port.UpsertObligation("swm-mid", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ProbeEligible: true,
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
	cfg.PerSwarmRatePerMin = 100
	cfg.GlobalRatePerMin = 100
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Active ticks to dispatch attempt 1 on dispatchwatch, reviewwatch, and bridgewatch.
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	clk.Advance(65 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if countProbesForObligation(port.ProbeCalls(), "swm-mid", testObDispatch) != 1 ||
		countProbesForObligation(port.ProbeCalls(), "swm-mid", testObReview) != 1 ||
		len(port.ReconnectCalls()) != 1 {
		t.Fatalf("expected attempt 1 dispatched before pause: probes=%+v reconnects=%d", port.ProbeCalls(), len(port.ReconnectCalls()))
	}

	// Pause mid-flight and tick across 4+ backoff windows.
	if _, err := st.SetPaused(ctx, true, clk.Now()); err != nil {
		t.Fatalf("SetPaused(true): %v", err)
	}
	for _, adv := range []time.Duration{40 * time.Second, 150 * time.Second, 400 * time.Second, 600 * time.Second} {
		clk.Advance(adv)
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("mid-flight paused tick: %v", err)
		}
		if res.EffectsDispatched != 0 || res.DeadLetteredCount != 0 {
			t.Fatalf("expected 0 dispatches/dead-letters during mid-flight pause, got %+v", res)
		}
	}

	// Verify WatchPort call counts stayed frozen during pause.
	if countProbesForObligation(port.ProbeCalls(), "swm-mid", testObDispatch) != 1 ||
		countProbesForObligation(port.ProbeCalls(), "swm-mid", testObReview) != 1 ||
		len(port.ReconnectCalls()) != 1 ||
		len(port.EscalateCalls()) != 0 {
		t.Fatalf("WatchPort mutated during mid-flight pause: probes=%d escalates=%d reconnects=%d",
			len(port.ProbeCalls()), len(port.EscalateCalls()), len(port.ReconnectCalls()))
	}

	// Resume and verify remaining probe 2 + escalations + bridge reconnects dispatch!
	if _, err := st.SetPaused(ctx, false, clk.Now()); err != nil {
		t.Fatalf("SetPaused(false): %v", err)
	}
	clk.Advance(5 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("post-resume tick 1: %v", err)
	}
	if countProbesForObligation(port.ProbeCalls(), "swm-mid", testObDispatch) != 2 ||
		countProbesForObligation(port.ProbeCalls(), "swm-mid", testObReview) != 2 {
		t.Fatalf("expected probe 2 dispatched on resume for dispatch & review, got probes=%+v", port.ProbeCalls())
	}

	clk.Advance(130 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("post-resume tick 2: %v", err)
	}
	if len(port.ReconnectCalls()) != 2 {
		t.Fatalf("expected bridgewatch reconnect attempt 2 post-resume, got %d", len(port.ReconnectCalls()))
	}
	if countEscalatesForSwarm(port.EscalateCalls(), "swm-mid") < 2 {
		t.Fatalf("expected dispatchwatch + reviewwatch escalations post-resume, got %+v", port.EscalateCalls())
	}
}

func TestReconcilerShadowToActiveIsolationForReviewWatchAndAllWatchers(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "shadow_to_active.db")
	t0 := time.Date(2030, 8, 3, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-s2a", Status: "active"})
	port.UpsertObligation("swm-s2a", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ProbeEligible: true,
	})
	port.UpsertObligation("swm-s2a", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		Transport:       "remote_comlink",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	port.UpsertObligation("swm-s2a", nectere.WatchObligation{
		ObligationID:  testObAccord,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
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
	cfg.PerSwarmRatePerMin = 100
	cfg.GlobalRatePerMin = 100
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Run in default --shadow mode through ALL probe & escalation windows (exhausts shadow reviewwatch ProbeCount=2 -> StateNeedsAttention).
	for _, adv := range []time.Duration{
		0,
		35 * time.Second,  // shadow review probe 1
		65 * time.Second,  // +100s: shadow review probe 2, dispatch probe 1
		130 * time.Second, // +230s: shadow review StateNeedsAttention, dispatch probe 2
		200 * time.Second, // +430s: shadow dispatch escalate
		400 * time.Second, // +830s: shadow dispatch dead-letter, accord dead-letter, bridge escalate
	} {
		if adv > 0 {
			clk.Advance(adv)
		}
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("shadow tick: %v", err)
		}
		if !res.ShadowMode || res.EffectsDispatched != 0 {
			t.Fatalf("expected shadow tick with 0 dispatches, got %+v", res)
		}
	}

	// Shadow mode invariant: ZERO WatchPort mutations.
	if len(port.ProbeCalls()) != 0 || len(port.EscalateCalls()) != 0 || len(port.ReconnectCalls()) != 0 {
		t.Fatalf("shadow mode called WatchPort: probes=%d escalates=%d reconnects=%d",
			len(port.ProbeCalls()), len(port.EscalateCalls()), len(port.ReconnectCalls()))
	}

	// Verify shadow reviewwatch exhausted its probes into StateNeedsAttention...
	shadowObs, err := st.ShadowReviewWatchStore().ListObligations(ctx, "swm-s2a")
	if err != nil || len(shadowObs) != 1 {
		t.Fatalf("expected 1 shadow reviewwatch obligation, got %+v err=%v", shadowObs, err)
	}
	if shadowObs[0].ProbeCount != 2 || len(shadowObs[0].SentProbeIDs) != 2 || shadowObs[0].State != reviewwatch.StateNeedsAttention {
		t.Fatalf("expected shadow reviewwatch ProbeCount=2, SentProbeIDs=2, State=needs_attention; got %+v", shadowObs[0])
	}
	// ...while active reviewwatch store remains completely untouched (ProbeCount=0 / empty)!
	activeObsBefore, err := st.ReviewWatchStore().ListObligations(ctx, "swm-s2a")
	if err != nil {
		t.Fatalf("ListObligations active before shadow off: %v", err)
	}
	if len(activeObsBefore) != 0 {
		t.Fatalf("shadow mode polluted active reviewwatch store: %+v", activeObsBefore)
	}

	// Toggle `eventum supervisor shadow off`!
	if _, err := st.SetShadowMode(ctx, false, clk.Now()); err != nil {
		t.Fatalf("SetShadowMode(false): %v", err)
	}

	// Active Tick 1: reviewwatch MUST start at ProbeCount=0 and dispatch silent probe 1!
	clk.Advance(5 * time.Second)
	resAct1, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("active tick 1: %v", err)
	}
	if resAct1.ShadowMode || resAct1.EffectsDispatched < 4 {
		t.Fatalf("expected active tick 1 to dispatch review probe 1 + dispatch probe 1 + accord escalate + bridge reconnect, got %+v", resAct1)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-s2a", testObReview); got != 1 {
		t.Fatalf("expected active reviewwatch silent probe 1 after shadow off, got %d", got)
	}
	activeObs1, err := st.ReviewWatchStore().ListObligations(ctx, "swm-s2a")
	if err != nil || len(activeObs1) != 1 || activeObs1[0].ProbeCount != 1 {
		t.Fatalf("expected active reviewwatch ProbeCount=1 after first active probe, got %+v err=%v", activeObs1, err)
	}

	// Active Tick 2 (+65s): reviewwatch dispatches silent probe 2!
	clk.Advance(65 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("active tick 2: %v", err)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-s2a", testObReview); got != 2 {
		t.Fatalf("expected active reviewwatch silent probe 2 after shadow off, got %d", got)
	}
	activeObs2, err := st.ReviewWatchStore().ListObligations(ctx, "swm-s2a")
	if err != nil || len(activeObs2) != 1 || activeObs2[0].ProbeCount != 2 {
		t.Fatalf("expected active reviewwatch ProbeCount=2 after second active probe, got %+v err=%v", activeObs2, err)
	}

	// Active Tick 3 (+125s): reviewwatch exhausts probes and dispatches EscalateSwarm!
	escBefore := countEscalatesForSwarm(port.EscalateCalls(), "swm-s2a")
	clk.Advance(125 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("active tick 3: %v", err)
	}
	activeObs3, err := st.ReviewWatchStore().ListObligations(ctx, "swm-s2a")
	if err != nil || len(activeObs3) != 1 || activeObs3[0].State != reviewwatch.StateNeedsAttention {
		t.Fatalf("expected active reviewwatch State=needs_attention after probes exhausted, got %+v err=%v", activeObs3, err)
	}
	if countEscalatesForSwarm(port.EscalateCalls(), "swm-s2a") <= escBefore {
		t.Fatalf("expected active reviewwatch escalation after probes exhausted, escalates=%+v", port.EscalateCalls())
	}

	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyLog after shadow->active transition failed: rep=%+v err=%v", rep, err)
	}
}

func TestReconcilerRateLimitPreservesReviewWatchProbeBudget(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "ratelimit_rw.db")
	t0 := time.Date(2030, 8, 4, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-rl", Status: "active"})
	// Put an accord incapable voter ahead of reviewwatch to consume the 1/min swarm token on Tick 1.
	port.UpsertObligation("swm-rl", nectere.WatchObligation{
		ObligationID:  testObAccord,
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	port.UpsertObligation("swm-rl", nectere.WatchObligation{
		ObligationID:  testObReview,
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ProbeEligible: true,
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
	cfg.PerSwarmRatePerMin = 1
	cfg.GlobalRatePerMin = 6
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Tick 1 at t0: accord escalate consumes the 1/min swarm token; reviewwatch schedules probe at t0+30s.
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	// Tick 2 at t0+35s: reviewwatch probe 1 is due, but swarm bucket needs 60s to refill -> rate-limited!
	clk.Advance(35 * time.Second)
	resRL, err := rec.Tick(ctx)
	if err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if resRL.RateLimitedCount == 0 || countProbesForObligation(port.ProbeCalls(), "swm-rl", testObReview) != 0 {
		t.Fatalf("expected reviewwatch probe 1 rate-limited at +35s, got res=%+v probes=%+v", resRL, port.ProbeCalls())
	}
	obsRL, err := st.ReviewWatchStore().ListObligations(ctx, "swm-rl")
	if err != nil || len(obsRL) != 1 || obsRL[0].ProbeCount != 0 {
		t.Fatalf("rate-limited reviewwatch must preserve ProbeCount=0, got %+v err=%v", obsRL, err)
	}

	// Tick 3 at t0+65s: token refilled -> reviewwatch probe 1 MUST now dispatch!
	clk.Advance(30 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 3: %v", err)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-rl", testObReview); got != 1 {
		t.Fatalf("expected reviewwatch probe 1 to dispatch after token refill, got %d", got)
	}
}

func TestReconciler_E1_E2_LocalLeaseUnstartedAndHeldFrontierIdle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "e1_e2.db")
	t0 := time.Date(2030, 5, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
	// Swarm 1: local_lease_unstarted with LeasedAtUnix set to t0.
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-local", Status: "active", Depth: 0})
	port.UpsertObligation("swm-local", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      2,
		Epoch:           3,
		State:           "running",
		LeaseActive:     true,
		MemberWorking:   false,
		LeasedAtUnix:    t0.Unix(),
		EligibleWorkers: 1,
	})

	// Swarm 2: held_frontier_idle via snapshot HeldReadyCount only (synthesized swarm-level obligation).
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-held-synth", Status: "waiting", Depth: 0})
	port.SetHeldReadyCount("swm-held-synth", 2)

	// Swarm 3: held_frontier_idle via explicit held_ready obligation.
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-held-explicit", Status: "waiting", Depth: 0})
	port.UpsertObligation("swm-held-explicit", nectere.WatchObligation{
		ObligationID:    testObAccordLocal,
		Class:           "held_task",
		Generation:      1,
		Epoch:           4,
		State:           "waiting_hold",
		HeldReady:       true,
		EligibleWorkers: 0,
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
	cfg.PerSwarmRatePerMin = 20
	cfg.GlobalRatePerMin = 50
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Tick 1 at t0: observing, zero probes/escalates.
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if len(port.ProbeCalls()) != 0 || len(port.EscalateCalls()) != 0 {
		t.Fatalf("at t0 expected 0 probes/escalates, got probes=%d esc=%d", len(port.ProbeCalls()), len(port.EscalateCalls()))
	}

	// Advance +45s: local_lease_unstarted fires Probe 1; held swarms still observing (<60s).
	clk.Advance(45 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick +45s: %v", err)
	}
	if got := countProbesForObligation(port.ProbeCalls(), "swm-local", testObDispatch); got != 1 {
		t.Fatalf("at +45s expected 1 probe on swm-local, got %d", got)
	}
	if len(port.EscalateCalls()) != 0 {
		t.Fatalf("at +45s expected 0 escalates, got %+v", port.EscalateCalls())
	}

	// Advance +15s (total +60s): BOTH held swarms skip probe and escalate directly with E1 metadata!
	clk.Advance(15 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick +60s: %v", err)
	}
	escs := port.EscalateCalls()
	if len(escs) != 2 {
		t.Fatalf("at +60s expected 2 held_frontier_idle escalations, got %+v", escs)
	}
	if countProbesForObligation(port.ProbeCalls(), "swm-held-explicit", testObAccordLocal) != 0 {
		t.Fatalf("held_frontier_idle must skip probe_dispatch")
	}
	for _, e := range escs {
		if e.Request.ReasonCode != string(dispatchwatch.ReasonHeldFrontierIdle) || e.Request.Watcher != string(WatcherDispatchWatch) {
			t.Fatalf("unexpected held escalation metadata: %+v", e)
		}
		if e.Request.Generation == nil || e.Request.Epoch == nil || e.Request.Attempt == nil || *e.Request.Attempt != 1 {
			t.Fatalf("expected non-nil Generation/Epoch/Attempt=1 on E1 escalation, got %+v", e.Request)
		}
		if e.SwarmID == "swm-held-explicit" && e.Request.ObligationID != testObAccordLocal {
			t.Fatalf("expected explicit obligation_id=%s, got %q", testObAccordLocal, e.Request.ObligationID)
		}
		if e.SwarmID == "swm-held-synth" && e.Request.ObligationID != obligationIDForKey("held_frontier:swm-held-synth") {
			t.Fatalf("unexpected synth obligation_id=%q", e.Request.ObligationID)
		}
	}

	// Advance through local_lease_unstarted Probe 2 (+15s -> +75s) and Escalate (+60s -> +135s).
	clk.Advance(15 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick +75s: %v", err)
	}
	clk.Advance(60 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick +135s: %v", err)
	}
	var foundLocalEsc bool
	for _, e := range port.EscalateCalls() {
		if e.SwarmID == "swm-local" {
			foundLocalEsc = true
			if e.Request.ReasonCode != string(dispatchwatch.ReasonLocalLeaseUnstarted) ||
				e.Request.ObligationID != testObDispatch ||
				e.Request.Watcher != string(WatcherDispatchWatch) ||
				e.Request.Generation == nil || *e.Request.Generation != 2 ||
				e.Request.Epoch == nil || *e.Request.Epoch != 3 ||
				e.Request.Attempt == nil || *e.Request.Attempt != 3 {
				t.Fatalf("unexpected E1 metadata on local_lease_unstarted escalate: %+v", e.Request)
			}
		}
	}
	if !foundLocalEsc {
		t.Fatalf("expected local_lease_unstarted escalation on swm-local, got %+v", port.EscalateCalls())
	}

	// Also verify TargetEscalate omits non-hex obligation_id (e.g. ControlSwarmID) end-to-end.
	tickRes := TickResult{SwarmErrors: make(map[string]string)}
	dispatched, rateLimited := rec.handleActionEmission(ctx, 99, "swm-local", ControlSwarmID, 0, 0,
		WatcherSupervisor, "escalate_attention", "supervisor_escalated", "eff-nonhex-esc", TargetEscalate, "",
		nil, false, false, clk.Now(), &tickRes)
	if !dispatched || rateLimited {
		t.Fatalf("expected non-hex escalation to dispatch, got dispatched=%v rateLimited=%v errs=%v", dispatched, rateLimited, tickRes.Errors)
	}
	var foundNonHex bool
	for _, e := range port.EscalateCalls() {
		if e.Request.ReasonCode == "supervisor_escalated" && e.Request.Watcher == string(WatcherSupervisor) {
			foundNonHex = true
			if e.Request.ObligationID != "" {
				t.Fatalf("expected empty obligation_id for synthetic non-hex key, got %q", e.Request.ObligationID)
			}
		}
	}
	if !foundNonHex {
		t.Fatalf("expected synthetic non-hex escalation call to be recorded")
	}
}

func TestReconciler_E2_HeldFrontierMixedActiveLeaseAndReset(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "held_mixed.db")
	t0 := time.Date(2030, 5, 2, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	// Verify countActiveLeases counts LeaseActive OR legacy running/active/leased once per non-terminal row.
	gotCount := countActiveLeases([]nectere.WatchObligation{
		{Class: "task_lease", State: "assigned", LeaseActive: true, MemberWorking: true},
		{Class: "task_lease", State: "running", LeaseActive: true, MemberWorking: true},
		{Class: "task_lease", State: "active"},
		{Class: "task_lease", State: "completed", LeaseActive: true},
		{Class: "task_lease", State: "waiting_hold", HeldReady: true},
	})
	if gotCount != 3 {
		t.Fatalf("countActiveLeases = %d, want 3", gotCount)
	}

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})

	// Swarm A (synthetic held): HeldReadyCount=1 with active non-legacy-state lease (State=assigned, LeaseActive=true, MemberWorking=true).
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-mixed-synth", Status: "active", Depth: 0})
	port.SetHeldReadyCount("swm-mixed-synth", 1)
	port.UpsertObligation("swm-mixed-synth", nectere.WatchObligation{
		ObligationID:    testObDispatch,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "assigned",
		LeaseActive:     true,
		MemberWorking:   true,
		EligibleWorkers: 1,
	})

	// Swarm B (explicit held): waiting_hold HeldReady=true alongside active State=assigned lease.
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-mixed-explicit", Status: "active", Depth: 0})
	port.UpsertObligation("swm-mixed-explicit", nectere.WatchObligation{
		ObligationID:    testObAccord,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "assigned",
		LeaseActive:     true,
		MemberWorking:   true,
		EligibleWorkers: 1,
	})
	port.UpsertObligation("swm-mixed-explicit", nectere.WatchObligation{
		ObligationID:    testObAccordLocal,
		Class:           "held_task",
		Generation:      1,
		Epoch:           1,
		State:           "waiting_hold",
		HeldReady:       true,
		EligibleWorkers: 0,
	})

	// Swarm C (synthetic transient clear): HeldReadyCount=1 at t0, cleared to 0 at +30s, returns to 1 at +70s.
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-held-reset", Status: "waiting", Depth: 0})
	port.SetHeldReadyCount("swm-held-reset", 1)

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig()
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = false
	cfg.PerSwarmRatePerMin = 20
	cfg.GlobalRatePerMin = 50
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// T=0: observe all three swarms.
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=0: %v", err)
	}

	// T=+30s: clear HeldReadyCount on Swarm C so its timer must reset.
	clk.Advance(30 * time.Second)
	port.SetHeldReadyCount("swm-held-reset", 0)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=30s: %v", err)
	}

	// T=+60s: NO held escalation on any swarm (A & B have active LeaseActive=true work; C cleared).
	clk.Advance(30 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=60s: %v", err)
	}
	if len(port.EscalateCalls()) != 0 {
		t.Fatalf("at T=60s expected 0 escalations while work is active, got %+v", port.EscalateCalls())
	}

	// T=+70s: Swarm C becomes held again; must wait a fresh 60s (until T=130s).
	// Also complete the active leases on Swarm A & B at T=70s; they must wait a fresh 60s (until T=130s).
	clk.Advance(10 * time.Second)
	port.SetHeldReadyCount("swm-held-reset", 1)
	port.UpsertObligation("swm-mixed-synth", nectere.WatchObligation{
		ObligationID: testObDispatch, Class: "task_lease", Generation: 1, Epoch: 1, State: "completed", EligibleWorkers: 1,
	})
	port.UpsertObligation("swm-mixed-explicit", nectere.WatchObligation{
		ObligationID: testObAccord, Class: "task_lease", Generation: 1, Epoch: 1, State: "completed", EligibleWorkers: 1,
	})
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=70s: %v", err)
	}
	if len(port.EscalateCalls()) != 0 {
		t.Fatalf("at T=70s expected 0 immediate escalations after becoming idle/re-held, got %+v", port.EscalateCalls())
	}

	// T=+129s (59s idle): still 0 escalations.
	clk.Advance(59 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=129s: %v", err)
	}
	if len(port.EscalateCalls()) != 0 {
		t.Fatalf("at T=129s expected 0 escalations (59s idle), got %+v", port.EscalateCalls())
	}

	// T=+130s (60s idle): all 3 swarms escalate held_frontier_idle once each.
	clk.Advance(1 * time.Second)
	if _, err := rec.Tick(ctx); err != nil {
		t.Fatalf("tick T=130s: %v", err)
	}
	if got := len(port.EscalateCalls()); got != 3 {
		t.Fatalf("at T=130s expected 3 held_frontier_idle escalations, got %d (%+v)", got, port.EscalateCalls())
	}
}

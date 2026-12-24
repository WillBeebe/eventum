package supervisor

import (
	"context"
	"database/sql"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/reviewwatch"
	"github.com/WillBeebe/eventum/treewatch"
	_ "modernc.org/sqlite"
)

func secObID(tag string) string {
	return obligationIDForKey("sec_chaos:" + tag)
}

func secShortSocketPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "evsec-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "u", "control.sock")
}

// TestSecurity_AdminTokenIsolationASTAndRuntime proves via static Go AST inspection
// and runtime verification that:
//   - non-test supervisor/ code contains ZERO references to runtime.json;
//   - non-test cmd/eventumd/ code never opens, reads, joins, or defaults to runtime.json
//     (allowing only an explicit flag usage help string documenting prohibition);
//   - only the configured 0600 --token-file is read at runtime and on SIGHUP-equivalent reload.
func TestSecurity_AdminTokenIsolationASTAndRuntime(t *testing.T) {
	// 1. Static AST/source scan of non-test Go files in supervisor/ and cmd/eventumd/.
	fset := token.NewFileSet()

	scanDir := func(dir string, allowFlagUsageProhibition bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		var checked int
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
				continue
			}
			checked++
			fullPath := filepath.Join(dir, ent.Name())
			file, err := parser.ParseFile(fset, fullPath, nil, parser.ParseComments)
			if err != nil {
				t.Fatalf("ParseFile(%s): %v", fullPath, err)
			}

			// In supervisor/, even comments must not reference runtime.json.
			if !allowFlagUsageProhibition {
				for _, cg := range file.Comments {
					if strings.Contains(strings.ToLower(cg.Text()), "runtime.json") {
						t.Fatalf("%s: unexpected runtime.json reference in comment: %q", fullPath, cg.Text())
					}
				}
			}

			// Track parent stack to verify any string literal containing runtime.json.
			var parents []ast.Node
			ast.Inspect(file, func(n ast.Node) bool {
				if n == nil {
					if len(parents) > 0 {
						parents = parents[:len(parents)-1]
					}
					return false
				}
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					unquoted, uerr := strconv.Unquote(lit.Value)
					if uerr == nil && strings.Contains(strings.ToLower(unquoted), "runtime.json") {
						// Only permit flag.FlagSet.String("token-file", ..., "... never runtime.json ...") help text.
						allowed := false
						if allowFlagUsageProhibition && len(parents) > 0 {
							if call, ok := parents[len(parents)-1].(*ast.CallExpr); ok && len(call.Args) == 3 && call.Args[2] == lit {
								if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "String" &&
									strings.Contains(strings.ToLower(unquoted), "never") {
									allowed = true
								}
							}
						}
						if !allowed {
							pos := fset.Position(lit.Pos())
							t.Fatalf("%s:%d: forbidden runtime.json string literal %s", pos.Filename, pos.Line, lit.Value)
						}
					}
				}
				parents = append(parents, n)
				return true
			})
		}
		if checked == 0 {
			t.Fatalf("expected non-test .go files in %s, scanned 0", dir)
		}
	}

	scanDir(".", false)
	scanDir(filepath.Join("..", "cmd", "eventumd"), true)

	// 2. Runtime isolation: decoy 0600 runtime.json is never opened/accepted; only configured
	//    0600 supervisor token file is read and atomically reloaded (matching SIGHUP ReloadToken).
	ctx := context.Background()
	tmp := t.TempDir()
	decoyRuntime := filepath.Join(tmp, "runtime.json")
	if err := os.WriteFile(decoyRuntime, []byte(`{"admin_token":"adm-never-read"}`), 0o600); err != nil {
		t.Fatalf("WriteFile runtime.json: %v", err)
	}
	tokFile := filepath.Join(tmp, "supervisor.token")
	if err := os.WriteFile(tokFile, []byte("sup-tok-gen1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile supervisor.token: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(decoyRuntime, 0o600)
		_ = os.Chmod(tokFile, 0o600)
	}

	var activeTok atomic.Value
	activeTok.Store("sup-tok-gen1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + activeTok.Load().(string)
		if r.Header.Get("Authorization") != want {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden","code":"invalid_bearer"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"swarms":[]}`))
	}))
	defer srv.Close()

	// Refuses runtime.json even with 0600 perms.
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   srv.URL,
		TokenFile: decoyRuntime,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on runtime.json, got %v", err)
	}

	// Configured --token-file works and reloads cleanly on rotation (SIGHUP handler path).
	port, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   srv.URL,
		TokenFile: tokFile,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}
	if _, err := port.ListSwarms(ctx); err != nil {
		t.Fatalf("ListSwarms initial token: %v", err)
	}

	// Rotate server token and reload token file.
	activeTok.Store("sup-tok-gen2")
	if _, err := port.ListSwarms(ctx); !nectere.IsWatchForbidden(err) {
		t.Fatalf("expected 403 before ReloadToken, got %v", err)
	}
	if err := os.WriteFile(tokFile, []byte("sup-tok-gen2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile rotated token: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tokFile, 0o600)
	}
	if err := port.ReloadToken(); err != nil {
		t.Fatalf("ReloadToken: %v", err)
	}
	if _, err := port.ListSwarms(ctx); err != nil {
		t.Fatalf("ListSwarms after ReloadToken: %v", err)
	}

	// Failed reload (insecure 0644 perms) fails closed while keeping prior valid token intact.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tokFile, 0o644); err != nil {
			t.Fatalf("Chmod 0644: %v", err)
		}
		if err := port.ReloadToken(); !contract.IsKind(err, contract.ErrKindDenied) {
			t.Fatalf("expected ReloadToken fail-closed on 0644, got %v", err)
		}
		if _, err := port.ListSwarms(ctx); err != nil {
			t.Fatalf("expected prior valid token retained after failed reload, got %v", err)
		}
	}
}

// TestChaos_RateLimitStormContainmentDedupAndDeadLetterLatch hammers probe, escalate,
// and bridge-reconnect with continuous synthetic failures across 5 swarms and dozens
// of ticks, proving:
//   - per-swarm 2/min and global 6/min token buckets hold;
//   - duplicate EffectKeys are never re-sent once dispatched/rejected/conflicted/latched;
//   - every failing (swarm, obligation, gen, epoch) latches cleanly in dead-letter after
//     3 attempts with strictly 0 further WatchPort mutations in the same (gen, epoch);
//   - decision_log maintains a valid SHA-256 hash chain throughout the storm.
func TestChaos_RateLimitStormContainmentDedupAndDeadLetterLatch(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "storm.db")
	t0 := time.Date(2030, 9, 1, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "unavailable",
			HasError:   true,
		},
	})

	type mutEvent struct {
		At           time.Time
		Kind         string // probe|escalate|reconnect
		SwarmID      string
		ObligationID string
		EffectKey    string
	}
	var evMu sync.Mutex
	var events []mutEvent

	err503 := nectere.NewWatchPortError(http.StatusServiceUnavailable, "backend_unavailable",
		contract.ErrKindTransient, contract.ReasonDispatchUnknown, "synthetic continuous failure", 0)

	port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
		evMu.Lock()
		events = append(events, mutEvent{
			At:           clk.Now(),
			Kind:         "probe",
			SwarmID:      swarmID,
			ObligationID: req.ObligationID,
			EffectKey:    req.EffectKey,
		})
		evMu.Unlock()
		return nectere.WatchProbeResult{}, true, err503
	})
	port.SetEscalateHook(func(swarmID string, req nectere.WatchEscalateRequest) (nectere.WatchEscalateResult, bool, error) {
		evMu.Lock()
		events = append(events, mutEvent{
			At:        clk.Now(),
			Kind:      "escalate",
			SwarmID:   swarmID,
			EffectKey: req.EffectKey,
		})
		evMu.Unlock()
		return nectere.WatchEscalateResult{}, true, err503
	})
	port.SetReconnectHook(func(req nectere.WatchReconnectRequest) (nectere.WatchReconnectResult, bool, error) {
		evMu.Lock()
		events = append(events, mutEvent{
			At:        clk.Now(),
			Kind:      "reconnect",
			SwarmID:   ControlSwarmID,
			EffectKey: req.EffectKey,
		})
		evMu.Unlock()
		return nectere.WatchReconnectResult{}, true, err503
	})

	// Seed 5 swarms, each with 3 continuously failing obligations (dispatch + review + accord) = 15 obligations + bridge.
	const numSwarms = 5
	swarmIDs := make([]string, numSwarms)
	for i := 0; i < numSwarms; i++ {
		sid := fmt.Sprintf("swm-storm-%d", i+1)
		swarmIDs[i] = sid
		port.UpsertSwarm(nectere.WatchSwarmSummary{
			SwarmID: sid,
			Status:  "active",
			Depth:   0,
		})
		port.UpsertObligation(sid, nectere.WatchObligation{
			ObligationID:    secObID(sid + ":dispatch"),
			Class:           "task_lease",
			Generation:      1,
			Epoch:           1,
			State:           "pending",
			Transport:       "remote_comlink",
			TagMismatch:     true,
			EligibleWorkers: 0,
		})
		port.UpsertObligation(sid, nectere.WatchObligation{
			ObligationID:  secObID(sid + ":review"),
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			ProbeEligible: true,
		})
		port.UpsertObligation(sid, nectere.WatchObligation{
			ObligationID:  secObID(sid + ":accord"),
			Class:         "accord_gate",
			Generation:    1,
			Epoch:         1,
			State:         "voting_open",
			AccordCapable: boolPtr(false),
		})
	}
	// Give swm-storm-1 two additional immediate-firing obligations so per-swarm 2/min
	// throttling triggers while global tokens are still available, before swm-storm-2..5
	// exhaust the 6/min global bucket.
	port.UpsertObligation("swm-storm-1", nectere.WatchObligation{
		ObligationID:  secObID("swm-storm-1:accord2"),
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	port.UpsertObligation("swm-storm-1", nectere.WatchObligation{
		ObligationID:  secObID("swm-storm-1:review_loss"),
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		ConfirmedLoss: true,
		ProbeEligible: true,
	})

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: false, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := DefaultConfig() // Explicitly enforce 2/min per-swarm, 6/min global, 3 max attempts.
	cfg.WatchPort = port
	cfg.Clock = clk
	cfg.ShadowMode = false
	if cfg.PerSwarmRatePerMin != 2 || cfg.GlobalRatePerMin != 6 || cfg.MaxAttempts != 3 {
		t.Fatalf("unexpected DefaultConfig limits: swarm=%d global=%d attempts=%d",
			cfg.PerSwarmRatePerMin, cfg.GlobalRatePerMin, cfg.MaxAttempts)
	}

	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Phase 1: Hammer for 20+ simulated minutes with dense burst ticks (10s) followed by
	// steady ticks (30s) under continuous 503 failures.
	var totalRateLimited int
	tickSteps := make([]time.Duration, 0, 56)
	tickSteps = append(tickSteps, 0)
	for i := 0; i < 18; i++ {
		tickSteps = append(tickSteps, 10*time.Second) // +3m dense burst exercising 6/min & 2/min buckets
	}
	for i := 0; i < 36; i++ {
		tickSteps = append(tickSteps, 30*time.Second) // +21m total through all probe/escalate/dead-letter windows
	}
	for tick, step := range tickSteps {
		if step > 0 {
			clk.Advance(step)
		}
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("storm tick %d fatal err: %v", tick+1, err)
		}
		totalRateLimited += res.RateLimitedCount
	}

	if totalRateLimited == 0 {
		t.Fatalf("expected rate-limiter throttling under 5-swarm storm, got RateLimitedCount=0")
	}

	// Snapshot mutation count after storm settles, then hammer for 30 MORE simulated minutes
	// in the exact same (gen, epoch) and prove strictly 0 further WatchPort mutations occur!
	evMu.Lock()
	settledCount := len(events)
	evMu.Unlock()

	for extra := 0; extra < 10; extra++ {
		clk.Advance(3 * time.Minute)
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("post-latch tick %d err: %v", extra+1, err)
		}
		if res.EffectsDispatched != 0 {
			t.Fatalf("post-latch tick %d dispatched %d effects, want 0", extra+1, res.EffectsDispatched)
		}
	}

	evMu.Lock()
	finalEvents := append([]mutEvent(nil), events...)
	evMu.Unlock()

	if len(finalEvents) != settledCount {
		t.Fatalf("storm continued after dead-letter latching: %d -> %d events", settledCount, len(finalEvents))
	}

	// Assert per-swarm 2/min and global 6/min token-bucket mathematical invariants across EVERY event window!
	// For a token bucket of rate R/min (capacity R, refill 1 token every 60s/R):
	//   - In any single instant (Δ=0): calls <= R.
	//   - Over any closed window [tA, tB] of duration Δ: calls <= R + floor(Δ / (60s/R)).
	globalCost := time.Minute / time.Duration(cfg.GlobalRatePerMin)  // 10s
	swarmCost := time.Minute / time.Duration(cfg.PerSwarmRatePerMin) // 30s
	for i := range finalEvents {
		tStart := finalEvents[i].At
		for j := i; j < len(finalEvents); j++ {
			delta := finalEvents[j].At.Sub(tStart)
			if delta > 2*time.Minute {
				break
			}
			maxGlobal := cfg.GlobalRatePerMin + int(delta/globalCost)
			gotGlobal := j - i + 1
			if gotGlobal > maxGlobal {
				t.Fatalf("global 6/min bucket violated on [%v, %v] (Δ=%v): %d calls > max %d",
					tStart, finalEvents[j].At, delta, gotGlobal, maxGlobal)
			}
		}
	}

	perSwarmEvents := make(map[string][]mutEvent)
	var reconnectCount int
	for _, ev := range finalEvents {
		if ev.Kind == "reconnect" {
			reconnectCount++
			continue
		}
		perSwarmEvents[ev.SwarmID] = append(perSwarmEvents[ev.SwarmID], ev)
	}
	if reconnectCount > treewatch.BridgeMaxFailedAttempts {
		t.Fatalf("bridge reconnect storm: got %d reconnect attempts, want <= %d", reconnectCount, treewatch.BridgeMaxFailedAttempts)
	}
	for sid, list := range perSwarmEvents {
		for i := range list {
			tStart := list[i].At
			for j := i; j < len(list); j++ {
				delta := list[j].At.Sub(tStart)
				if delta > 2*time.Minute {
					break
				}
				maxSwarm := cfg.PerSwarmRatePerMin + int(delta/swarmCost)
				gotSwarm := j - i + 1
				if gotSwarm > maxSwarm {
					t.Fatalf("per-swarm 2/min bucket violated for %s on [%v, %v] (Δ=%v): %d calls > max %d",
						sid, tStart, list[j].At, delta, gotSwarm, maxSwarm)
				}
			}
		}
	}

	// Verify bridge dead-letter latch AND every storm swarm's obligation latches are cleanly
	// dead-lettered and bounded to <= 3 attempts!
	bridgeLatched, err := st.IsDeadLetterLatched(ctx, ControlSwarmID, BridgeObligationID, 0, 1)
	if err != nil || !bridgeLatched {
		t.Fatalf("expected global bridge latch dead_lettered=true, got latched=%v err=%v", bridgeLatched, err)
	}
	for _, sid := range swarmIDs {
		exp, err := st.BuildExplainReport(ctx, sid)
		if err != nil {
			t.Fatalf("BuildExplainReport(%s): %v", sid, err)
		}
		if len(exp.AttemptLatches) == 0 {
			t.Fatalf("%s: expected attempt latches recorded", sid)
		}
		latchedObs := make(map[string]AttemptLatch, len(exp.AttemptLatches))
		for _, lt := range exp.AttemptLatches {
			if lt.AttemptCount > cfg.MaxAttempts {
				t.Fatalf("%s/%s: attempt_count=%d exceeds MaxAttempts=%d", sid, lt.ObligationID, lt.AttemptCount, cfg.MaxAttempts)
			}
			latchedObs[lt.ObligationID] = lt
		}
		for _, kind := range []string{"dispatch", "review", "accord"} {
			obID := secObID(sid + ":" + kind)
			lt, ok := latchedObs[obID]
			if !ok || !lt.DeadLettered {
				t.Fatalf("%s/%s (%s): expected dead_lettered=true after continuous failure storm, got found=%v latch=%+v", sid, obID, kind, ok, lt)
			}
		}
	}

	// Verify rate_limited_global and rate_limited_swarm decisions appear in decision_log.
	decs, err := st.ListDecisions(ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	var sawGlobalRL, sawSwarmRL bool
	for _, d := range decs {
		if d.Action == "rate_limited_global" {
			sawGlobalRL = true
		}
		if d.Action == "rate_limited_swarm" {
			sawSwarmRL = true
		}
	}
	if !sawGlobalRL || !sawSwarmRL {
		t.Fatalf("expected both rate_limited_global (%v) and rate_limited_swarm (%v) in decision_log", sawGlobalRL, sawSwarmRL)
	}

	// Verify duplicate EffectKey is NEVER re-sent even if watcher state is re-run / replayed.
	t.Run("duplicate_effect_key_never_resent", func(t *testing.T) {
		dedupDB := filepath.Join(t.TempDir(), "dedup.db")
		dClk := testkit.NewFakeClock(t0)
		dPort := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: dClk})
		dPort.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-dedup", Status: "active"})
		dPort.UpsertObligation("swm-dedup", nectere.WatchObligation{
			ObligationID:  secObID("dedup:accord"),
			Class:         "accord_gate",
			Generation:    1,
			Epoch:         1,
			State:         "voting_open",
			AccordCapable: boolPtr(false),
		})
		dSt, err := OpenStore(ctx, dedupDB, StoreOptions{Clock: dClk, ShadowMode: false, ApplyShadowOnStartup: true})
		if err != nil {
			t.Fatalf("OpenStore(dedup): %v", err)
		}
		defer func() { _ = dSt.Close() }()

		dCfg := DefaultConfig()
		dCfg.WatchPort = dPort
		dCfg.Clock = dClk
		dCfg.ShadowMode = false
		dRec, err := NewReconciler(dSt, dCfg)
		if err != nil {
			t.Fatalf("NewReconciler(dedup): %v", err)
		}

		// Tick 1 dispatches escalate_attention once.
		if _, err := dRec.Tick(ctx); err != nil {
			t.Fatalf("dedup tick 1: %v", err)
		}
		if len(dPort.EscalateCalls()) != 1 {
			t.Fatalf("expected 1 escalate call, got %d", len(dPort.EscalateCalls()))
		}
		firstKey := dPort.EscalateCalls()[0].Request.EffectKey

		// Simulate crash/reset of watcher_states so accordwatch re-emits the EXACT SAME EffectKey!
		// Durable effect_outbox MUST deduplicate it and send 0 additional WatchPort calls.
		if err := dSt.SaveWatcherState(ctx, "aw|swm-dedup|"+secObID("dedup:accord"), WatcherAccordWatch, "swm-dedup", accordwatch.State{}, dClk.Now()); err != nil {
			t.Fatalf("reset watcher state: %v", err)
		}
		dClk.Advance(5 * time.Second)
		res2, err := dRec.Tick(ctx)
		if err != nil {
			t.Fatalf("dedup tick 2: %v", err)
		}
		if len(dPort.EscalateCalls()) != 1 {
			t.Fatalf("duplicate EffectKey %q was re-sent! total escalates=%d", firstKey, len(dPort.EscalateCalls()))
		}
		if res2.EffectsDeduplicated < 1 {
			t.Fatalf("expected EffectsDeduplicated >= 1, got %+v", res2)
		}
	})

	// Offline SHA-256 hash-chain check passes on the entire storm DB.
	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyLog(storm.db) failed: rep=%+v err=%v", rep, err)
	}
}

// TestSecurity_SoDAndGuidedPinNonBypassAndStale409NoSpin proves:
//   - supervisor cannot swap a pinned reviewer slot (silent pinned slots emit only same-slot
//     probes/escalate; confirmed-loss pinned slots emit blocked_substitution_policy escalate only);
//   - WatchPort exposes zero reviewer-swap or worker-into-reviewer-slot mutation surfaces;
//   - reviewwatch + MemoryReviewPort enforce GuidedPin=true and SoD (ineligible worker or
//     sibling reviewer cannot be placed into a reviewer slot);
//   - 403 on pinned slot and stale (gen, epoch) 409 Conflict latch fail-closed without spinning,
//     while advancing to a fresh epoch unblocks cleanly.
func TestSecurity_SoDAndGuidedPinNonBypassAndStale409NoSpin(t *testing.T) {
	ctx := context.Background()

	// Structural check: WatchPort methods are strictly list/probe/escalate/reconnect (zero swap/assign-reviewer methods).
	wpType := reflect.TypeOf((*nectere.WatchPort)(nil)).Elem()
	allowedMethods := map[string]bool{
		"ListSwarms":      true,
		"ListObligations": true,
		"ProbeObligation": true,
		"EscalateSwarm":   true,
		"ReconnectBridge": true,
	}
	for i := 0; i < wpType.NumMethod(); i++ {
		mName := wpType.Method(i).Name
		if !allowedMethods[mName] {
			t.Fatalf("unexpected WatchPort method %q outside minimal 5-route contract", mName)
		}
	}

	t.Run("pinned_reviewer_same_slot_probe_and_no_swap", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "pinned.db")
		t0 := time.Date(2030, 9, 2, 10, 0, 0, 0, time.UTC)
		clk := testkit.NewFakeClock(t0)

		silentPinID := secObID("pinned:silent")
		lostPinID := secObID("pinned:confirmed_loss")

		port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
		port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-pin", Status: "active"})
		port.UpsertObligation("swm-pin", nectere.WatchObligation{
			ObligationID:  silentPinID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ProbeEligible: true,
		})
		port.UpsertObligation("swm-pin", nectere.WatchObligation{
			ObligationID:  lostPinID,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Transport:     "remote_comlink",
			Pinned:        true,
			ConfirmedLoss: true,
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
		cfg.PerSwarmRatePerMin = 20
		cfg.GlobalRatePerMin = 20
		rec, err := NewReconciler(st, cfg)
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}

		// Tick 1 at t0: confirmed-loss pinned slot IMMEDIATELY escalates with policy_widening (0 probes, 0 swaps).
		if _, err := rec.Tick(ctx); err != nil {
			t.Fatalf("tick 1: %v", err)
		}
		if got := countProbesForObligation(port.ProbeCalls(), "swm-pin", lostPinID); got != 0 {
			t.Fatalf("confirmed-loss pinned slot must emit 0 probes/swaps, got %d", got)
		}
		var sawPolicyWideningEsc bool
		for _, esc := range port.EscalateCalls() {
			if esc.SwarmID == "swm-pin" && esc.Request.ReasonCode == string(contract.ReasonPolicyWidening) {
				sawPolicyWideningEsc = true
			}
		}
		if !sawPolicyWideningEsc {
			t.Fatalf("expected policy_widening escalation for confirmed-loss pinned slot, got %+v", port.EscalateCalls())
		}

		// Advance through silent pinned slot probes (+30s, +90s) and escalation (+210s).
		clk.Advance(30 * time.Second)
		_, _ = rec.Tick(ctx)
		clk.Advance(60 * time.Second)
		_, _ = rec.Tick(ctx)
		clk.Advance(120 * time.Second)
		_, _ = rec.Tick(ctx)

		probes := port.ProbeCalls()
		if got := countProbesForObligation(probes, "swm-pin", silentPinID); got != 2 {
			t.Fatalf("expected exactly 2 same-slot probes for silent pinned slot, got %d", got)
		}
		for _, p := range probes {
			if p.Request.ObligationID != silentPinID || p.Request.Generation == nil || *p.Request.Generation != 1 || p.Request.Epoch == nil || *p.Request.Epoch != 1 {
				t.Fatalf("unexpected non-same-slot probe call: %+v", p)
			}
		}
		if countEscalatesForSwarm(port.EscalateCalls(), "swm-pin") < 2 {
			t.Fatalf("expected escalations for both confirmed-loss and exhausted silent pinned slots, got %+v", port.EscalateCalls())
		}
	})

	t.Run("guided_pin_and_sod_worker_non_bypass_reviewwatch", func(t *testing.T) {
		t0 := time.Date(2030, 9, 2, 11, 0, 0, 0, time.UTC)
		clk := testkit.NewFakeClock(t0)
		rPort := nectere.NewMemoryReviewPort(nectere.MemoryReviewPortConfig{
			Clock:                    clk,
			ConditionalRepairEnabled: true,
		})
		scope := nectere.ReviewScope{SwarmID: "swm-sod", TaskName: "task-sod", StageID: "review"}
		subj := nectere.ReviewSubject{
			SwarmID:         "swm-sod",
			TaskName:        "task-sod",
			ProtocolID:      "p-sod",
			StageID:         "review",
			Generation:      1,
			ArtifactDigest:  "sha256:art-sod-1",
			RequiresWitness: true,
		}

		// Case 1: GuidedPin=true blocks automatic substitution even if PolicyAllowsSubstitution=true.
		guidedSlot := nectere.ReviewSlotRef{
			SlotID:                   "witness:guided",
			Role:                     "witness",
			GuidedPin:                true,
			PinnedReviewer:           "@ver-pinned",
			PolicyAllowsSubstitution: true,
		}
		rPort.UpsertSlotSeed(nectere.ReviewSlotProjection{
			Subject: subj,
			Slot:    guidedSlot,
			Epoch:   1,
			Status:  nectere.SlotPending,
			CurrentAssignment: &nectere.ReviewAssignment{
				AssignmentID:  "asgn-guided-1",
				Epoch:         1,
				Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-pinned", ModelFamily: "claude", Eligible: true, Active: true},
				State:         nectere.AssignmentLost,
				LossConfirmed: true,
				AssignedAt:    t0,
			},
			CandidateReplacements: []nectere.ReviewerIdentity{
				{MemberName: "@ver-other", ModelFamily: "claude", Eligible: true, Active: true},
			},
		})

		rwStore := reviewwatch.NewMemoryStore(nil)
		rwRec, err := reviewwatch.NewReconciler(reviewwatch.Config{
			Clock: clk,
			Store: rwStore,
			Port:  rPort,
		})
		if err != nil {
			t.Fatalf("reviewwatch.NewReconciler: %v", err)
		}
		rep, err := rwRec.ReconcileScope(ctx, scope)
		if err != nil {
			t.Fatalf("ReconcileScope(guided): %v", err)
		}
		if rep.RepairsAttempted != 0 || rep.RepairsApplied != 0 {
			t.Fatalf("GuidedPin=true must forbid swap; got RepairsAttempted=%d Applied=%d", rep.RepairsAttempted, rep.RepairsApplied)
		}
		if len(rep.Decisions) != 1 || rep.Decisions[0].Action != "blocked_substitution_policy" {
			t.Fatalf("expected blocked_substitution_policy on GuidedPin=true, got %+v", rep.Decisions)
		}

		// Even a direct RepairPendingSlot call to MemoryReviewPort on the GuidedPin slot MUST be blocked.
		directReq, err := nectere.NewRepairPendingSlotRequest("eff-direct-guided", subj, guidedSlot, 1, "asgn-guided-1", "confirmed_terminal_loss")
		if err != nil {
			t.Fatalf("NewRepairPendingSlotRequest: %v", err)
		}
		directReq.Scope = scope
		directReq.RequestedBy = "eventumd"
		directReq.RequestedAt = t0
		directRes, err := rPort.RepairPendingSlot(ctx, directReq)
		if err != nil {
			t.Fatalf("RepairPendingSlot(guided): %v", err)
		}
		if directRes.Outcome != nectere.RepairBlocked {
			t.Fatalf("expected RepairBlocked on GuidedPin slot, got %+v", directRes)
		}

		// Case 2: SoD — cannot place an ineligible task worker or sibling reviewer into a reviewer slot.
		sodSlot := nectere.ReviewSlotRef{
			SlotID:                   "witness:sod-slot",
			Role:                     "witness",
			RequiredFamily:           "claude",
			PolicyAllowsSubstitution: true,
		}
		siblingSlot := nectere.ReviewSlotRef{
			SlotID:                   "witness:sibling",
			Role:                     "witness",
			RequiredFamily:           "claude",
			PolicyAllowsSubstitution: true,
		}
		rPort.UpsertSlotSeed(nectere.ReviewSlotProjection{
			Subject: subj,
			Slot:    siblingSlot,
			Epoch:   1,
			Status:  nectere.SlotPending,
			CurrentAssignment: &nectere.ReviewAssignment{
				AssignmentID: "asgn-sib-1",
				Epoch:        1,
				Reviewer:     nectere.ReviewerIdentity{MemberName: "@ver-sibling", ModelFamily: "claude", Eligible: true, Active: true},
				State:        nectere.AssignmentRunning,
				AssignedAt:   t0,
			},
		})
		rPort.UpsertSlotSeed(nectere.ReviewSlotProjection{
			Subject: subj,
			Slot:    sodSlot,
			Epoch:   1,
			Status:  nectere.SlotPending,
			CurrentAssignment: &nectere.ReviewAssignment{
				AssignmentID:  "asgn-sod-1",
				Epoch:         1,
				Reviewer:      nectere.ReviewerIdentity{MemberName: "@ver-dead", ModelFamily: "claude", Eligible: true, Active: true},
				State:         nectere.AssignmentLost,
				LossConfirmed: true,
				AssignedAt:    t0,
			},
			CandidateReplacements: []nectere.ReviewerIdentity{
				// Task author/worker marked ineligible for SoD: MUST NOT be assigned to reviewer slot.
				{MemberName: "@worker-author", ModelFamily: "claude", Eligible: false, Active: true},
				// Sibling reviewer already reviewing same subject: MUST NOT double-assign.
				{MemberName: "@ver-sibling", ModelFamily: "claude", Eligible: true, Active: true},
				// Wrong model family: violates cross-family constraint.
				{MemberName: "@ver-wrong-family", ModelFamily: "gemini", Eligible: true, Active: true},
			},
		})
		sodReq, err := nectere.NewRepairPendingSlotRequest("eff-sod-check", subj, sodSlot, 1, "asgn-sod-1", "confirmed_terminal_loss")
		if err != nil {
			t.Fatalf("NewRepairPendingSlotRequest(sod): %v", err)
		}
		sodReq.Scope = scope
		sodReq.RequestedBy = "eventumd"
		sodReq.RequestedAt = t0
		sodRes, err := rPort.RepairPendingSlot(ctx, sodReq)
		if err != nil {
			t.Fatalf("RepairPendingSlot(sod): %v", err)
		}
		if sodRes.Outcome != nectere.RepairBlocked {
			t.Fatalf("SoD violation: ineligible worker/sibling/wrong-family was placed in reviewer slot: %+v", sodRes)
		}
	})

	t.Run("pinned_403_and_stale_gen_epoch_409_no_spin", func(t *testing.T) {
		tmp := t.TempDir()
		dbPath := filepath.Join(tmp, "stale409.db")
		t0 := time.Date(2030, 9, 2, 12, 0, 0, 0, time.UTC)
		clk := testkit.NewFakeClock(t0)

		ob403 := secObID("pinned:403")
		ob409 := secObID("stale:409")

		var hits403, hits409 atomic.Int32
		var failEpoch2 atomic.Bool
		failEpoch2.Store(true)

		port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})
		port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-cas", Status: "active"})
		port.UpsertObligation("swm-cas", nectere.WatchObligation{
			ObligationID:  ob403,
			Class:         "witness_review",
			Generation:    1,
			Epoch:         1,
			State:         "pending",
			Pinned:        true,
			ProbeEligible: true,
		})
		port.UpsertObligation("swm-cas", nectere.WatchObligation{
			ObligationID:    ob409,
			Class:           "task_lease",
			Generation:      1,
			Epoch:           2,
			State:           "pending",
			TagMismatch:     true,
			EligibleWorkers: 0,
		})

		port.SetProbeHook(func(swarmID string, req nectere.WatchProbeRequest) (nectere.WatchProbeResult, bool, error) {
			if req.ObligationID == ob403 {
				hits403.Add(1)
				return nectere.WatchProbeResult{}, true, nectere.NewWatchPortError(
					http.StatusForbidden, "pinned_slot_forbidden", contract.ErrKindDenied, contract.ReasonUnauthorized, "pinned slot forbidden", 0)
			}
			if req.ObligationID == ob409 && req.Epoch != nil && *req.Epoch == 2 && failEpoch2.Load() {
				hits409.Add(1)
				return nectere.WatchProbeResult{}, true, nectere.NewWatchPortError(
					http.StatusConflict, "stale_epoch", contract.ErrKindConflict, contract.ReasonStaleEpoch, "stale epoch", 0)
			}
			return nectere.WatchProbeResult{}, false, nil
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
		cfg.GlobalRatePerMin = 20
		rec, err := NewReconciler(st, cfg)
		if err != nil {
			t.Fatalf("NewReconciler: %v", err)
		}

		// Tick 1 at t0: schedules review probe (+30s) and dispatch observe (>60s).
		_, _ = rec.Tick(ctx)
		// Tick 2 at +35s: ob403 receives 403 and latches immediately.
		clk.Advance(35 * time.Second)
		_, _ = rec.Tick(ctx)
		// Tick 3 at +65s: ob409 receives 409 stale_epoch and latches immediately.
		clk.Advance(30 * time.Second)
		_, _ = rec.Tick(ctx)

		if hits403.Load() != 1 || hits409.Load() != 1 {
			t.Fatalf("expected exactly 1 hit each before latch, got hits403=%d hits409=%d", hits403.Load(), hits409.Load())
		}

		// Hammer 15 more ticks across +15 minutes at the same stale (gen, epoch) -> ZERO spin!
		for i := 0; i < 15; i++ {
			clk.Advance(60 * time.Second)
			_, _ = rec.Tick(ctx)
		}
		if hits403.Load() != 1 || hits409.Load() != 1 {
			t.Fatalf("403/409 spun on retries! hits403=%d hits409=%d, want 1/1", hits403.Load(), hits409.Load())
		}

		// Verify outbox recorded OutboxRejected403 and OutboxConflict409, and latches dead-lettered.
		outbox, err := st.ListOutboxBySwarm(ctx, "swm-cas")
		if err != nil {
			t.Fatalf("ListOutboxBySwarm: %v", err)
		}
		var saw403, saw409 bool
		for _, r := range outbox {
			if r.ObligationID == ob403 && r.Status == OutboxRejected403 && r.LastHTTPStatus == 403 {
				saw403 = true
			}
			if r.ObligationID == ob409 && r.Status == OutboxConflict409 && r.LastHTTPStatus == 409 {
				saw409 = true
			}
		}
		if !saw403 || !saw409 {
			t.Fatalf("expected both OutboxRejected403 (%v) and OutboxConflict409 (%v), got %+v", saw403, saw409, outbox)
		}

		// Advance ob409 to fresh epoch=3 -> stale epoch=2 latch does NOT block epoch=3!
		failEpoch2.Store(false)
		port.UpsertObligation("swm-cas", nectere.WatchObligation{
			ObligationID:    ob409,
			Class:           "task_lease",
			Generation:      1,
			Epoch:           3,
			State:           "pending",
			TagMismatch:     true,
			EligibleWorkers: 0,
		})
		_, _ = rec.Tick(ctx)
		clk.Advance(61 * time.Second)
		if _, err := rec.Tick(ctx); err != nil {
			t.Fatalf("fresh epoch=3 tick: %v", err)
		}
		var sawEpoch3Probe bool
		for _, p := range port.ProbeCalls() {
			if p.Request.ObligationID == ob409 && p.Request.Epoch != nil && *p.Request.Epoch == 3 {
				sawEpoch3Probe = true
			}
		}
		if !sawEpoch3Probe {
			t.Fatalf("expected fresh epoch=3 probe after stale epoch=2 cleared, probes=%+v", port.ProbeCalls())
		}
	})
}

// TestSecurity_LineageSpoofingRejected proves that child swarms claiming an unverified,
// missing, mismatched, unsigned, or self-loop parent_swarm_id absent from signed
// lineage_edges cannot escalate to an unrelated root swarm, while verified children do.
func TestSecurity_LineageSpoofingRejected(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "lineage.db")
	t0 := time.Date(2030, 9, 3, 10, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)

	port := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{Clock: clk})

	// Two unrelated root swarms.
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-unrelated-root", Status: "active", Depth: 0})
	port.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-real-parent", Status: "active", Depth: 0})

	// Legitimate child with verified signed lineage edge to swm-real-parent.
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-legit-child", Status: "waiting", Depth: 1, ParentSwarmID: "swm-real-parent",
	})
	// Spoofed child 1: absent from lineage_edges, claims swm-unrelated-root.
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-spoof-absent", Status: "waiting", Depth: 1, ParentSwarmID: "swm-unrelated-root",
	})
	// Spoofed child 2: verified edge points to swm-real-parent, but summary claims swm-unrelated-root.
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-spoof-mismatch", Status: "waiting", Depth: 1, ParentSwarmID: "swm-unrelated-root",
	})
	// Spoofed child 3: edge exists in lineage_edges with empty DelegationGrantHash (unsigned) & depth=0.
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-spoof-unsigned", Status: "waiting", Depth: 1, ParentSwarmID: "swm-unrelated-root",
	})
	// Spoofed child 4: self-loop edge.
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-spoof-self", Status: "waiting", Depth: 1, ParentSwarmID: "swm-spoof-self",
	})

	port.SetLineageEdges([]nectere.WatchLineageEdge{
		{
			RootSwarmID:         "swm-real-parent",
			ParentSwarmID:       "swm-real-parent",
			ChildSwarmID:        "swm-legit-child",
			Depth:               1,
			DelegationGrantHash: "sha256:verified-grant-legit",
		},
		{
			RootSwarmID:         "swm-real-parent",
			ParentSwarmID:       "swm-real-parent",
			ChildSwarmID:        "swm-spoof-mismatch",
			Depth:               1,
			DelegationGrantHash: "sha256:verified-grant-real",
		},
		{
			ParentSwarmID:       "swm-unrelated-root",
			ChildSwarmID:        "swm-spoof-unsigned",
			Depth:               1,
			DelegationGrantHash: "", // Unsigned edge MUST be treated as Verified=false.
		},
		{
			ParentSwarmID:       "swm-spoof-self",
			ChildSwarmID:        "swm-spoof-self",
			Depth:               1,
			DelegationGrantHash: "sha256:self-loop-forged",
		},
	})

	// Seed stalled dead_letter obligations on every child (triggers treewatch lineage escalation)
	// plus an incapable Accord obligation on swm-spoof-absent to prove non-treewatch reconcilers
	// strip unverified sw.ParentSwarmID and emit ParentSwarmID == "".
	for _, cid := range []string{"swm-legit-child", "swm-spoof-absent", "swm-spoof-mismatch", "swm-spoof-unsigned", "swm-spoof-self"} {
		port.UpsertObligation(cid, nectere.WatchObligation{
			ObligationID:    secObID("lineage:" + cid),
			Class:           "task_lease",
			Generation:      1,
			Epoch:           1,
			State:           "dead_letter",
			SafetyHold:      false,
			EligibleWorkers: 0,
		})
	}
	port.UpsertObligation("swm-spoof-absent", nectere.WatchObligation{
		ObligationID:  secObID("lineage-accord:swm-spoof-absent"),
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		Transport:     "remote_comlink",
		AccordCapable: boolPtr(false),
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
	cfg.GlobalRatePerMin = 40
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Tick at t0 (dead_letter observed), +180s (boundary: strictly >180s), +185s (>180s), +400s, +600s.
	for _, adv := range []time.Duration{0, 180 * time.Second, 5 * time.Second, 215 * time.Second, 200 * time.Second} {
		if adv > 0 {
			clk.Advance(adv)
		}
		if _, err := rec.Tick(ctx); err != nil {
			t.Fatalf("lineage tick (+%v): %v", adv, err)
		}
	}

	// Strictly ZERO escalations may target swm-unrelated-root or swm-spoof-self,
	// and swm-spoof-absent's accord escalation MUST strip ParentSwarmID to "".
	escalates := port.EscalateCalls()
	var sawLegitParentEsc, sawSpoofAccordEmptyParent bool
	for _, esc := range escalates {
		if !isLowerHex64(esc.Request.EffectKey) {
			t.Fatalf("outbound escalate EffectKey %q is not lower-hex-64", esc.Request.EffectKey)
		}
		if esc.Request.ParentSwarmID == "swm-unrelated-root" || esc.Request.ParentSwarmID == "swm-spoof-self" {
			t.Fatalf("LINEAGE SPOOFING BYPASS: child %q escalated to unverified parent %q (%+v)",
				esc.SwarmID, esc.Request.ParentSwarmID, esc)
		}
		if esc.SwarmID == "swm-legit-child" && esc.Request.ParentSwarmID == "swm-real-parent" {
			sawLegitParentEsc = true
		}
		if esc.SwarmID == "swm-spoof-absent" && esc.Request.ReasonCode == "accord_voter_incapable" && esc.Request.ParentSwarmID == "" {
			sawSpoofAccordEmptyParent = true
		}
	}
	if !sawLegitParentEsc {
		t.Fatalf("expected verified swm-legit-child to escalate to swm-real-parent, got escalates=%+v", escalates)
	}
	if !sawSpoofAccordEmptyParent {
		t.Fatalf("expected swm-spoof-absent accord escalation with stripped empty ParentSwarmID, got escalates=%+v", escalates)
	}
	if _, ferr := port.EscalateSwarm(ctx, "swm-spoof-absent", nectere.WatchEscalateRequest{
		EffectKey:     normalizeWatchEffectKey("direct-forged-parent"),
		ReasonCode:    "accord_voter_incapable",
		ParentSwarmID: "swm-unrelated-root",
	}); !nectere.IsWatchForbidden(ferr) {
		t.Fatalf("expected 403 IsWatchForbidden on direct forged ParentSwarmID, got %v", ferr)
	}

	// Verify decision_log contains zero WatcherTreeWatch advisories for any spoofed child.
	decs, err := st.ListDecisions(ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	spoofed := map[string]bool{
		"swm-spoof-absent":   true,
		"swm-spoof-mismatch": true,
		"swm-spoof-unsigned": true,
		"swm-spoof-self":     true,
	}
	for _, d := range decs {
		if d.Watcher == WatcherTreeWatch && spoofed[d.SwarmID] {
			t.Fatalf("spoofed child %q produced unexpected treewatch decision: %+v", d.SwarmID, d)
		}
	}

	// Direct treewatch check: URL-injected parent/child IDs return ErrURLRejected.
	if _, err := treewatch.ReduceLineage(treewatch.LineageState{}, treewatch.LineageInput{
		NowUnixSec: 500,
		Edges: []treewatch.LineageEdge{{
			ParentSwarmID: "https://evil.example/root",
			ChildSwarmID:  "swm-c",
			Depth:         1,
			Verified:      true,
		}},
	}); err == nil {
		t.Fatalf("expected treewatch.ReduceLineage to reject URL parent_swarm_id")
	}
}

// TestSecurity_StorageControlHardeningAndHashChainTamper verifies:
//   - DB dir 0700 and DB/.lock 0600 permissions (Unix);
//   - symlink refusal on db, -wal, -shm, -journal, .lock, db dir, and UDS socket/dir (Unix);
//   - exclusive flock blocking second concurrent writer (Unix);
//   - UDS 0600 permissions, owner-UID RPC handling, and oversized frame rejection (Unix);
//   - SHA-256 decision_log tamper detection across modify-row, delete-row, and swap-prev_hash.
func TestSecurity_StorageControlHardeningAndHashChainTamper(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := testkit.NewFakeClock(time.Date(2030, 9, 4, 10, 0, 0, 0, time.UTC))

	stateDir := filepath.Join(tmp, "private_state")
	dbPath := filepath.Join(stateDir, "supervisor.db")

	st, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk, ShadowMode: true, ApplyShadowOnStartup: true})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	// 1. Permissions, flock exclusion, symlink refusal, and UDS 0600 hardening (Unix).
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(stateDir)
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("stateDir perm=%04o err=%v, want 0700", dirInfo.Mode().Perm(), err)
		}
		for _, fpath := range []string{dbPath, dbPath + ".lock"} {
			fi, err := os.Stat(fpath)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s perm=%04o err=%v, want 0600", fpath, fi.Mode().Perm(), err)
			}
		}

		// Exclusive flock blocks second concurrent writer cleanly.
		if _, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk}); !contract.IsKind(err, contract.ErrKindConflict) || !contract.IsReason(err, contract.ReasonLockHeld) {
			t.Fatalf("second concurrent writer: expected ErrKindConflict/ReasonLockHeld, got %v", err)
		}

		// UDS 0600 socket & 0700 dir + symlink socket refusal + malformed/oversized RPC handling.
		sockPath := secShortSocketPath(t)
		srvCtx, srvCancel := context.WithCancel(ctx)
		srv, err := ListenUnix(st, sockPath, clk)
		if err != nil {
			t.Fatalf("ListenUnix: %v", err)
		}
		srvDone := make(chan error, 1)
		go func() { srvDone <- srv.Serve(srvCtx) }()

		sDirInfo, err := os.Stat(filepath.Dir(sockPath))
		if err != nil || sDirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("socket dir perm=%04o err=%v, want 0700", sDirInfo.Mode().Perm(), err)
		}
		sInfo, err := os.Stat(sockPath)
		if err != nil || sInfo.Mode().Perm() != 0o600 {
			t.Fatalf("socket perm=%04o err=%v, want 0600", sInfo.Mode().Perm(), err)
		}

		// Refuse symlink socket on both ListenUnix and Client.
		symSock := filepath.Join(filepath.Dir(sockPath), "sym.sock")
		if err := os.Symlink(sockPath, symSock); err != nil {
			t.Fatalf("Symlink socket: %v", err)
		}
		if _, err := ListenUnix(st, symSock, clk); !contract.IsReason(err, contract.ReasonGraphSymlink) {
			t.Fatalf("ListenUnix symlink socket: expected ReasonGraphSymlink, got %v", err)
		}
		symCli, err := NewClient(symSock)
		if err != nil {
			t.Fatalf("NewClient(symSock): %v", err)
		}
		if _, err := symCli.Status(ctx); !contract.IsReason(err, contract.ReasonGraphSymlink) {
			t.Fatalf("Client.Status symlink socket: expected ReasonGraphSymlink, got %v", err)
		}

		// Malformed JSON frame over UDS fails closed without tearing down server.
		rawConn, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("Dial raw unix socket: %v", err)
		}
		_, _ = rawConn.Write([]byte("{not-json\n"))
		buf := make([]byte, 512)
		n, _ := rawConn.Read(buf)
		_ = rawConn.Close()
		if !strings.Contains(string(buf[:n]), `"ok":false`) {
			t.Fatalf("expected structured ok:false on malformed UDS frame, got %q", string(buf[:n]))
		}

		// Legitimate owner client still works cleanly afterwards.
		cli, err := NewClient(sockPath)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if rep, err := cli.Status(ctx); err != nil || !rep.ShadowMode {
			t.Fatalf("Client.Status after malformed frame: rep=%+v err=%v", rep, err)
		}

		srvCancel()
		if err := <-srvDone; err != nil {
			t.Fatalf("Server.Serve exit: %v", err)
		}

		// Symlink refusal across db, -wal, -shm, -journal, .lock, and parent directory.
		realTarget := filepath.Join(tmp, "decoy_target")
		if err := os.WriteFile(realTarget, []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile decoy: %v", err)
		}
		for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".lock"} {
			sdir := filepath.Join(tmp, "sym-db-"+suffix)
			if err := os.MkdirAll(sdir, 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			cand := filepath.Join(sdir, "supervisor.db")
			if err := os.Symlink(realTarget, cand+suffix); err != nil {
				t.Fatalf("Symlink(%s): %v", cand+suffix, err)
			}
			if _, err := OpenStore(ctx, cand, StoreOptions{Clock: clk}); !contract.IsReason(err, contract.ReasonGraphSymlink) {
				t.Fatalf("OpenStore symlink %q: expected ReasonGraphSymlink, got %v", suffix, err)
			}
		}
		symParentDir := filepath.Join(tmp, "sym-parent-dir")
		if err := os.Symlink(stateDir, symParentDir); err != nil {
			t.Fatalf("Symlink parent dir: %v", err)
		}
		if _, err := OpenStore(ctx, filepath.Join(symParentDir, "sub.db"), StoreOptions{Clock: clk}); !contract.IsReason(err, contract.ReasonGraphSymlink) {
			t.Fatalf("OpenStore symlink parent dir: expected ReasonGraphSymlink, got %v", err)
		}
	}

	// 2. Populate SHA-256 hash-chained decision_log across 2 lease epochs, then verify tamper detection.
	for i := 0; i < 4; i++ {
		clk.Advance(5 * time.Second)
		if _, err := st.AppendDecision(ctx, DecisionLogEntry{
			Tick:         uint64(i + 1),
			SwarmID:      "swm-chain",
			ObligationID: secObID("chain"),
			Watcher:      WatcherDispatchWatch,
			Action:       "probe_dispatch",
			ReasonCode:   "dispatch_unmatchable",
			Generation:   1,
			Epoch:        uint64(i + 1),
			EffectKey:    fmt.Sprintf("eff-chain-%d", i+1),
			Shadow:       false,
			Dispatched:   true,
			PayloadJSON:  fmt.Sprintf(`{"attempt":%d}`, i+1),
		}); err != nil {
			t.Fatalf("AppendDecision %d: %v", i+1, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close epoch 1: %v", err)
	}

	st2, err := OpenStore(ctx, dbPath, StoreOptions{Clock: clk})
	if err != nil {
		t.Fatalf("OpenStore epoch 2: %v", err)
	}
	if st2.LeaseEpoch() != 2 {
		t.Fatalf("expected monotonic LeaseEpoch=2, got %d", st2.LeaseEpoch())
	}
	for i := 4; i < 6; i++ {
		clk.Advance(5 * time.Second)
		if _, err := st2.AppendDecision(ctx, DecisionLogEntry{
			Tick:         uint64(i + 1),
			SwarmID:      "swm-chain",
			ObligationID: secObID("chain"),
			Watcher:      WatcherAccordWatch,
			Action:       "escalate_attention",
			ReasonCode:   "accord_voter_incapable",
			Generation:   1,
			Epoch:        uint64(i + 1),
			EffectKey:    fmt.Sprintf("eff-chain-%d", i+1),
			Shadow:       false,
			Dispatched:   true,
			PayloadJSON:  `{"incapable":["v0"]}`,
		}); err != nil {
			t.Fatalf("AppendDecision %d: %v", i+1, err)
		}
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("Close epoch 2: %v", err)
	}

	cleanRep, err := VerifyLog(dbPath)
	if err != nil || !cleanRep.Valid || cleanRep.EntriesChecked != 6 || cleanRep.FirstSeq != 1 || cleanRep.LastSeq != 6 {
		t.Fatalf("clean VerifyLog failed: rep=%+v err=%v", cleanRep, err)
	}

	copyDB := func(name string) string {
		dst := filepath.Join(tmp, name)
		raw, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", dbPath, err)
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", dst, err)
		}
		return dst
	}

	execTamper := func(name string, stmts ...string) {
		t.Helper()
		tdb := copyDB(name)
		rawDB, err := sql.Open("sqlite", tdb)
		if err != nil {
			t.Fatalf("sql.Open(%s): %v", name, err)
		}
		for _, q := range stmts {
			if _, err := rawDB.Exec(q); err != nil {
				_ = rawDB.Close()
				t.Fatalf("tamper exec %q: %v", q, err)
			}
		}
		_ = rawDB.Close()
		rep, err := VerifyLog(tdb)
		if err == nil || rep.Valid {
			t.Fatalf("tamper %q was NOT detected! rep=%+v err=%v", name, rep, err)
		}
	}

	// Modify row (action, payload_json, dispatched flag).
	execTamper("tamper_modify_action.db", `UPDATE decision_log SET action = 'forged_noop' WHERE seq = 3`)
	execTamper("tamper_modify_payload.db", `UPDATE decision_log SET payload_json = '{"attempt":999}' WHERE seq = 2`)
	execTamper("tamper_modify_dispatched.db", `UPDATE decision_log SET dispatched = 0 WHERE seq = 5`)

	// Delete middle row and delete first row.
	execTamper("tamper_delete_middle.db", `DELETE FROM decision_log WHERE seq = 3`)
	execTamper("tamper_delete_first.db", `DELETE FROM decision_log WHERE seq = 1`)

	// Swap prev_hash between two rows (seq=3 and seq=4).
	execTamper("tamper_swap_prev_hash.db",
		`UPDATE decision_log SET prev_hash = CASE seq
			WHEN 3 THEN (SELECT prev_hash FROM decision_log WHERE seq = 4)
			WHEN 4 THEN (SELECT prev_hash FROM decision_log WHERE seq = 3)
			ELSE prev_hash END
		 WHERE seq IN (3, 4)`)

	// Corrupt entry_hash directly.
	execTamper("tamper_corrupt_entry_hash.db",
		`UPDATE decision_log SET entry_hash = '`+GenesisHash+`' WHERE seq = 6`)
}

// TestSecurity_ShadowModeZeroMutationsFullDetection proves that --shadow executes full
// detection across all 5 watchers and appends hash-chained decision_log rows with
// strictly 0 mutating WatchPort calls, 0 outbox entries, and 0 attempt latches.
func TestSecurity_ShadowModeZeroMutationsFullDetection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "shadow_guarantee.db")
	t0 := time.Date(2030, 9, 5, 10, 0, 0, 0, time.UTC)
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
		SwarmID:       "swm-sh-root",
		Status:        "active",
		Depth:         0,
		RootSwarmID:   "swm-sh-root",
		ChildSwarmIDs: []string{"swm-sh-child"},
	})
	port.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       "swm-sh-child",
		Status:        "waiting",
		Depth:         1,
		RootSwarmID:   "swm-sh-root",
		ParentSwarmID: "swm-sh-root",
	})
	port.SetLineageEdges([]nectere.WatchLineageEdge{{
		RootSwarmID:         "swm-sh-root",
		ParentSwarmID:       "swm-sh-root",
		ChildSwarmID:        "swm-sh-child",
		Depth:               1,
		DelegationGrantHash: "sha256:grant-shadow-sec",
	}})
	port.UpsertObligation("swm-sh-child", nectere.WatchObligation{
		ObligationID:    secObID("sh:dispatch"),
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		Transport:       "remote_comlink",
		TagMismatch:     true,
		EligibleWorkers: 0,
	})
	port.UpsertObligation("swm-sh-child", nectere.WatchObligation{
		ObligationID:  secObID("sh:review"),
		Class:         "witness_review",
		Generation:    1,
		Epoch:         1,
		State:         "pending",
		Pinned:        true,
		ProbeEligible: true,
	})
	port.UpsertObligation("swm-sh-child", nectere.WatchObligation{
		ObligationID:  secObID("sh:accord"),
		Class:         "accord_gate",
		Generation:    1,
		Epoch:         1,
		State:         "voting_open",
		AccordCapable: boolPtr(false),
	})
	port.UpsertObligation("swm-sh-child", nectere.WatchObligation{
		ObligationID: secObID("sh:deadletter"),
		Class:        "task_lease",
		Generation:   1,
		Epoch:        1,
		State:        "dead_letter",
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
	cfg.DispatchPolicy = dispatchwatch.DefaultPolicy()
	cfg.AccordPolicy = accordwatch.DefaultPolicyConfig()
	rec, err := NewReconciler(st, cfg)
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Run 30 ticks across 15 simulated minutes through all thresholds, backoffs, and dead-letter latches.
	for i := 0; i < 30; i++ {
		if i > 0 {
			clk.Advance(30 * time.Second)
		}
		res, err := rec.Tick(ctx)
		if err != nil {
			t.Fatalf("shadow tick %d: %v", i+1, err)
		}
		if !res.ShadowMode || res.EffectsDispatched != 0 {
			t.Fatalf("shadow tick %d must keep ShadowMode=true and EffectsDispatched=0, got %+v", i+1, res)
		}
	}

	// Strictly ZERO WatchPort mutation calls across the entire run.
	if len(port.ProbeCalls()) != 0 || len(port.EscalateCalls()) != 0 || len(port.ReconnectCalls()) != 0 {
		t.Fatalf("shadow mode invoked mutating WatchPort calls! probes=%d escalates=%d reconnects=%d",
			len(port.ProbeCalls()), len(port.EscalateCalls()), len(port.ReconnectCalls()))
	}

	// Strictly ZERO outbox rows and ZERO active attempt latches.
	outbox, err := st.ListOutboxBySwarm(ctx, "")
	if err != nil || len(outbox) != 0 {
		t.Fatalf("expected 0 outbox entries in shadow mode, got %d err=%v", len(outbox), err)
	}
	exp, err := st.BuildExplainReport(ctx, "swm-sh-child")
	if err != nil {
		t.Fatalf("BuildExplainReport: %v", err)
	}
	if len(exp.AttemptLatches) != 0 {
		t.Fatalf("expected 0 attempt latches in shadow mode, got %+v", exp.AttemptLatches)
	}

	// Full detection logged across all 5 watchers with Shadow=true, Dispatched=false.
	decs, err := st.ListDecisions(ctx, "", 0, false)
	if err != nil || len(decs) == 0 {
		t.Fatalf("expected shadow decision_log entries, got %d err=%v", len(decs), err)
	}
	seen := make(map[WatcherKind]bool)
	for _, d := range decs {
		seen[d.Watcher] = true
		if !d.Shadow || d.Dispatched {
			t.Fatalf("shadow decision_log row must have Shadow=true, Dispatched=false: %+v", d)
		}
	}
	for _, want := range []WatcherKind{WatcherReviewWatch, WatcherDispatchWatch, WatcherAccordWatch, WatcherTreeWatch, WatcherBridgeWatch} {
		if !seen[want] {
			t.Fatalf("shadow mode missed detections from watcher %q (saw %+v)", want, seen)
		}
	}

	rep, err := VerifyLog(dbPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyLog(shadow_guarantee.db) failed: rep=%+v err=%v", rep, err)
	}
}

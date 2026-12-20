// Package bench provides reproducible M3 qualification scale measurements and
// Go benchmarks for Eventum (10,000 inputs, 100 subscriptions, 1,000-claim
// Vestigium DAG) recording throughput, p50/p95/p99 decision & timer lag, peak
// memory, DB/WAL disk growth, recovery latency, and hard correctness gates
// (docs/conformance.md §M3).
package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/maintenance"
	"github.com/WillBeebe/eventum/internal/reducer"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/internal/timers"
	"github.com/WillBeebe/vestigium"
)

// ScaleConfig controls the dimensions of a reproducible M3 scale run.
// DefaultScaleConfig matches docs/conformance.md §M3 (10,000 inputs,
// 100 subscriptions, 1,000-claim DAG).
type ScaleConfig struct {
	Inputs          int
	Subscriptions   int
	Claims          int
	ActiveCap       int
	TimerSamples    int
	DecisionSamples int
	WorkDir         string
}

// DefaultScaleConfig returns the normative M3 qualification dimensions.
func DefaultScaleConfig(workDir string) ScaleConfig {
	return ScaleConfig{
		Inputs:          10000,
		Subscriptions:   100,
		Claims:          1000,
		ActiveCap:       16,
		TimerSamples:    200,
		DecisionSamples: 1000,
		WorkDir:         workDir,
	}
}

// ScaleReport records reproducible M3 throughput, latency percentiles, memory,
// DB/WAL growth, recovery duration, environment/dependency pins, and hard
// correctness gates.
type ScaleReport struct {
	GoVersion      string            `json:"go_version"`
	GOOS           string            `json:"goos"`
	GOARCH         string            `json:"goarch"`
	NumCPU         int               `json:"num_cpu"`
	ModuleVersions map[string]string `json:"module_versions"`

	InputsCount        int `json:"inputs_count"`
	SubscriptionsCount int `json:"subscriptions_count"`
	ClaimsCount        int `json:"claims_count"`
	MatchedDeliveries  int `json:"matched_deliveries"`

	IngestDurationMS        float64 `json:"ingest_duration_ms"`
	IngestThroughputOpsSec  float64 `json:"ingest_throughput_ops_sec"`
	FanOutDurationMS        float64 `json:"fanout_duration_ms"`
	FanOutThroughputOpsSec  float64 `json:"fanout_throughput_ops_sec"`
	DecisionThroughputOpsS  float64 `json:"decision_throughput_ops_sec"`
	DecisionLagP50US        float64 `json:"decision_lag_p50_us"`
	DecisionLagP95US        float64 `json:"decision_lag_p95_us"`
	DecisionLagP99US        float64 `json:"decision_lag_p99_us"`
	TimerLagP50US           float64 `json:"timer_lag_p50_us"`
	TimerLagP95US           float64 `json:"timer_lag_p95_us"`
	TimerLagP99US           float64 `json:"timer_lag_p99_us"`
	DAGBuildMS              float64 `json:"dag_build_ms"`
	DAGObserveMS            float64 `json:"dag_observe_ms"`
	DAGPlanMS               float64 `json:"dag_plan_ms"`
	DAGReconcileMS          float64 `json:"dag_reconcile_ms"`
	DAGSelectiveStaleClaims int     `json:"dag_selective_stale_claims"`
	DAGReadyFrontierClaims  int     `json:"dag_ready_frontier_claims"`

	PeakHeapAllocBytes uint64  `json:"peak_heap_alloc_bytes"`
	TotalAllocBytes    uint64  `json:"total_alloc_bytes"`
	DBBytes            int64   `json:"db_bytes"`
	WALBytes           int64   `json:"wal_bytes"`
	TotalDiskBytes     int64   `json:"total_disk_bytes"`
	RecoveryDurationMS float64 `json:"recovery_duration_ms"`

	// Hard M3 correctness gates (all must hold zero violations).
	LostInputs         int `json:"lost_inputs"`
	UnauthorizedWrites int `json:"unauthorized_writes"`
	DuplicateRepairs   int `json:"duplicate_repairs"`
	MaxObservedActive  int `json:"max_observed_active"`
	ConfiguredActive   int `json:"configured_active"`
}

// CollectModuleVersions reads pinned dependency versions from runtime/debug.
func CollectModuleVersions() map[string]string {
	out := make(map[string]string)
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return out
	}
	out["main"] = bi.Main.Path
	for _, dep := range bi.Deps {
		switch dep.Path {
		case "modernc.org/sqlite", "github.com/WillBeebe/vestigium", "golang.org/x/sys":
			out[dep.Path] = dep.Version
		}
	}
	return out
}

// BuildLayeredVestigiumDAG creates a deterministic 4-layer Vestigium DAG with
// exactly totalClaims claims (10 roots -> 90 layer-1 -> 300 layer-2 -> rest
// layer-3) saved at graphPath, returning all root claim IDs.
func BuildLayeredVestigiumDAG(graphPath string, totalClaims int, at time.Time) ([]string, error) {
	if totalClaims < 10 {
		totalClaims = 10
	}
	vg := vestigium.New()
	atUTC := at.UTC()
	ttl := 24 * time.Hour

	roots := make([]string, 0, 10)
	l1 := make([]string, 0, 90)
	l2 := make([]string, 0, 300)

	addClaim := func(id string, deps []string) error {
		evDig := string(contract.FixtureEvidenceDigest(id, 1))
		_, err := vg.Add(vestigium.ClaimInput{
			ID:             id,
			Statement:      "Qualification claim " + id,
			EvidenceSHA256: evDig,
			Author:         "bench",
			Confidence:     0.95,
			Expiry:         atUTC.Add(ttl),
			Dependencies:   deps,
		}, atUTC)
		return err
	}

	rootCount := min(10, totalClaims)
	for i := 0; i < rootCount; i++ {
		id := fmt.Sprintf("root-%02d", i)
		if err := addClaim(id, nil); err != nil {
			return nil, err
		}
		roots = append(roots, id)
	}

	remaining := totalClaims - len(roots)
	l1Count := min(90, remaining)
	for i := 0; i < l1Count; i++ {
		id := fmt.Sprintf("l1-%03d", i)
		parent := roots[i%len(roots)]
		if err := addClaim(id, []string{parent}); err != nil {
			return nil, err
		}
		l1 = append(l1, id)
	}

	remaining -= len(l1)
	l2Count := min(300, remaining)
	for i := 0; i < l2Count; i++ {
		id := fmt.Sprintf("l2-%03d", i)
		parent := l1[i%len(l1)]
		if err := addClaim(id, []string{parent}); err != nil {
			return nil, err
		}
		l2 = append(l2, id)
	}

	remaining -= len(l2)
	for i := 0; i < remaining; i++ {
		id := fmt.Sprintf("l3-%04d", i)
		parent := l2[i%len(l2)]
		if err := addClaim(id, []string{parent}); err != nil {
			return nil, err
		}
	}

	if err := os.MkdirAll(filepath.Dir(graphPath), 0o700); err != nil {
		return nil, err
	}
	if err := vestigium.Save(graphPath, vg); err != nil {
		return nil, err
	}
	return roots, nil
}

// RunScaleQualification executes the complete M3 workload (inputs, subscriptions,
// pure reducer decision latencies, durable timer scan latencies, 1,000-claim
// Vestigium DAG observe/plan/reconcile, disk/memory measurement, and cold
// restart recovery) with zero wall-clock sleeps.
func RunScaleQualification(ctx context.Context, cfg ScaleConfig) (ScaleReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Inputs <= 0 {
		cfg.Inputs = 10000
	}
	if cfg.Subscriptions <= 0 {
		cfg.Subscriptions = 100
	}
	if cfg.Claims <= 0 {
		cfg.Claims = 1000
	}
	if cfg.ActiveCap <= 0 {
		cfg.ActiveCap = 16
	}
	if cfg.TimerSamples <= 0 {
		cfg.TimerSamples = 200
	}
	if cfg.DecisionSamples <= 0 {
		cfg.DecisionSamples = 1000
	}
	if cfg.WorkDir == "" {
		return ScaleReport{}, fmt.Errorf("WorkDir is required")
	}

	var memStart, memPeak runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&memStart)
	recordPeak := func() {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > memPeak.HeapAlloc {
			memPeak.HeapAlloc = m.HeapAlloc
		}
		if m.TotalAlloc > memPeak.TotalAlloc {
			memPeak.TotalAlloc = m.TotalAlloc
		}
	}

	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(t0)
	dbPath := filepath.Join(cfg.WorkDir, "scale.db")
	st, err := store.Open(ctx, dbPath, store.Options{Clock: clk})
	if err != nil {
		return ScaleReport{}, fmt.Errorf("open scale store: %w", err)
	}
	defer func() {
		if st != nil {
			_ = st.Close()
		}
	}()

	const principal = "bench.operator"
	topics := make([]string, cfg.Subscriptions)
	for i := 0; i < cfg.Subscriptions; i++ {
		topics[i] = fmt.Sprintf("bench.topic.t%03d", i)
	}
	pol := authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal: principal,
				Capabilities: []contract.Capability{
					contract.CapPublish,
					contract.CapSubscribe,
					contract.CapStart,
					contract.CapReadEvidence,
					contract.CapMutateClaim,
					contract.CapAdminister,
					contract.CapRedrive,
				},
				Namespaces: []string{"scale"},
				Sources:    []string{"bench"},
				Targets:    []string{"check-claim", "worker"},
				Topics:     topics,
				Graphs:     []string{"scale-dag"},
				Audiences:  []string{"scale"},
			},
		},
	}
	az, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		return ScaleReport{}, err
	}
	polDig, err := pol.CanonicalDigest()
	if err != nil {
		return ScaleReport{}, err
	}

	lim := contract.DefaultLimits()
	lim.Active = cfg.ActiveCap
	lim.MaxPendingDeliveries = cfg.Inputs + 1000
	rtr, err := router.New(router.Config{
		Store:      st,
		Authorizer: az,
		Clock:      clk,
		Limits:     lim,
		BatchSize:  2500,
		Audience:   "scale",
	})
	if err != nil {
		return ScaleReport{}, err
	}

	// Register 100 subscriptions partitioned across 100 distinct topics.
	subs := make([]contract.SubscriptionSpec, cfg.Subscriptions)
	for i := 0; i < cfg.Subscriptions; i++ {
		subs[i] = contract.SubscriptionSpec{
			Namespace:      "scale",
			SubscriptionID: fmt.Sprintf("sub-%03d", i),
			Version:        1,
			DefinitionID:   fmt.Sprintf("wf-%03d", i),
			Source:         "bench",
			Topic:          topics[i],
			ActiveFromSeq:  1,
		}
	}
	if err := rtr.ActivateCompiledRegistry(ctx, subs, 1); err != nil {
		return ScaleReport{}, fmt.Errorf("activate %d subscriptions: %w", cfg.Subscriptions, err)
	}

	// Verify unauthorized publish fails closed (UnauthorizedWrites == 0 gate).
	unauthWrites := 0
	if _, uerr := rtr.AppendEvent(ctx, router.IngressRequest{
		Principal: "untrusted.caller",
		Event: contract.Event{
			Schema:     contract.SchemaEventV1,
			Namespace:  "scale",
			Source:     "bench",
			ID:         "unauth-0",
			Type:       topics[0],
			OccurredAt: contract.FormatUTC(t0),
		},
		Audience: "scale",
	}); uerr == nil {
		unauthWrites++
	}

	// 1. Ingest cfg.Inputs (10,000) real events into durable SQLite WAL journal.
	ingestStart := time.Now()
	for i := 0; i < cfg.Inputs; i++ {
		ev := contract.Event{
			Schema:     contract.SchemaEventV1,
			Namespace:  "scale",
			Source:     "bench",
			ID:         fmt.Sprintf("in-%06d", i),
			Type:       topics[i%cfg.Subscriptions],
			Subject:    fmt.Sprintf("s-%03d", i%cfg.Subscriptions),
			OccurredAt: contract.FormatUTC(t0),
			Data:       map[string]any{"artifact_ref": fmt.Sprintf("art-%d", i), "seq_hint": int64(i)},
		}
		rec, err := rtr.AppendEvent(ctx, router.IngressRequest{
			Principal: principal,
			Event:     ev,
			Audience:  "scale",
		})
		if err != nil {
			return ScaleReport{}, fmt.Errorf("ingest input %d: %w", i, err)
		}
		if rec.Duplicate {
			return ScaleReport{}, fmt.Errorf("unexpected duplicate at input %d", i)
		}
	}
	ingestDur := time.Since(ingestStart)
	recordPeak()

	latestSeq, err := st.LatestSeq(ctx)
	if err != nil {
		return ScaleReport{}, err
	}
	lostInputs := cfg.Inputs - int(latestSeq)
	if lostInputs < 0 {
		lostInputs = 0
	}

	// 2. Fan out all 10,000 events across all 100 subscriptions until cursors catch up.
	fanStart := time.Now()
	totalMatched := 0
	for {
		fr, ferr := rtr.FanOutAll(ctx, "scale")
		if ferr != nil {
			return ScaleReport{}, fmt.Errorf("FanOutAll: %w", ferr)
		}
		totalMatched += fr.MatchedDeliveries
		if fr.EventsScanned == 0 && fr.MatchedDeliveries == 0 {
			break
		}
	}
	fanDur := time.Since(fanStart)
	if totalMatched != cfg.Inputs {
		lostInputs += absInt(cfg.Inputs - totalMatched)
	}
	recordPeak()

	// 3. Measure pure WorkflowReducer decision throughput & p50/p95/p99 latencies.
	decLagsUS, decTotalDur, err := measureReducerDecisions(cfg.DecisionSamples, t0, polDig)
	if err != nil {
		return ScaleReport{}, err
	}
	recordPeak()

	// 4. Measure durable Scheduler timer scan/fire p50/p95/p99 latencies.
	timerLagsUS, err := measureTimerScanLags(ctx, st, clk, polDig, cfg.TimerSamples)
	if err != nil {
		return ScaleReport{}, err
	}
	recordPeak()

	// 5. Build, observe, plan, and selectively reconcile a real 1,000-claim Vestigium DAG.
	graphPath := filepath.Join(cfg.WorkDir, "scale-dag.json")
	dagBuildStart := time.Now()
	roots, err := BuildLayeredVestigiumDAG(graphPath, cfg.Claims, t0)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("build %d-claim DAG: %w", cfg.Claims, err)
	}
	dagBuildDur := time.Since(dagBuildStart)

	// Revise 1 root claim (roots[0]) to propagate staleness strictly along its 100-claim branch.
	vg, err := vestigium.Load(graphPath)
	if err != nil {
		return ScaleReport{}, err
	}
	newEv := string(contract.FixtureEvidenceDigest(roots[0], 2))
	revTime := t0.Add(time.Minute)
	if _, err := vg.Revise(vestigium.ClaimRevision{
		ID:             roots[0],
		EvidenceSHA256: &newEv,
		Expiry:         ptrTime(revTime.Add(24 * time.Hour)),
	}, revTime); err != nil {
		return ScaleReport{}, fmt.Errorf("revise root %s: %w", roots[0], err)
	}
	if err := vestigium.Save(graphPath, vg); err != nil {
		return ScaleReport{}, err
	}

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{
		Namespace:    "scale",
		GraphID:      "scale-dag",
		Epoch:        1,
		StorageAlias: "scale-dag-local",
		ResolvedPath: graphPath,
	}

	obsStart := time.Now()
	snap, err := obs.Observe(ctx, ref, revTime)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("observe %d-claim DAG: %w", cfg.Claims, err)
	}
	obsDur := time.Since(obsStart)

	bindings := make(map[string]contract.MaintenanceSpec, len(snap.Claims))
	for cid := range snap.Claims {
		bindings[cid] = contract.MaintenanceSpec{
			Graph:     "scale-dag",
			Claim:     cid,
			Target:    "check-claim",
			Node:      "verify",
			TTLS:      86400,
			Attempts:  2,
			DeadlineS: 1800,
		}
	}

	planStart := time.Now()
	planRep, err := observe.PlanOffline(snap, bindings)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("PlanOffline %d-claim DAG: %w", cfg.Claims, err)
	}
	planDur := time.Since(planStart)

	planner, err := maintenance.New(maintenance.Config{
		Store:        st,
		Observer:     obs,
		PolicyDigest: polDig,
		Principal:    principal,
	})
	if err != nil {
		return ScaleReport{}, err
	}
	recStart := time.Now()
	recRes, err := planner.Reconcile(ctx, ref, bindings, revTime)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("Planner.Reconcile %d-claim DAG: %w", cfg.Claims, err)
	}
	// Second reconcile at identical state MUST produce zero duplicate eligible dispatches!
	recRes2, err := planner.Reconcile(ctx, ref, bindings, revTime)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("second Reconcile: %w", err)
	}
	recDur := time.Since(recStart)
	dupRepairs := 0
	seenRKeys := make(map[contract.Key]struct{}, len(recRes.EligibleDispatches))
	for _, d := range recRes.EligibleDispatches {
		if _, exists := seenRKeys[d.RepairKey]; exists {
			dupRepairs++
		}
		seenRKeys[d.RepairKey] = struct{}{}
	}
	if len(recRes2.EligibleDispatches) != len(recRes.EligibleDispatches) {
		dupRepairs += absInt(len(recRes2.EligibleDispatches) - len(recRes.EligibleDispatches))
	}
	for _, d := range recRes2.EligibleDispatches {
		if _, exists := seenRKeys[d.RepairKey]; !exists {
			dupRepairs++
		}
	}
	storedRepairs, err := st.ListRepairs(ctx, "scale", "scale-dag", 1)
	if err != nil {
		return ScaleReport{}, err
	}
	byClaim := make(map[string]int, len(storedRepairs))
	for _, r := range storedRepairs {
		byClaim[r.ClaimID]++
		if byClaim[r.ClaimID] > 1 {
			dupRepairs++
		}
	}
	recordPeak()

	// 6. Exercise bounded configured concurrency gate (ActiveCap) non-trivially
	//    by submitting 2*ActiveCap workflow runs against a real Engine + SQLite store.
	maxObservedActive, err := measureBoundedConcurrency(ctx, filepath.Join(cfg.WorkDir, "scale-concurrency.db"), clk, cfg.ActiveCap)
	if err != nil {
		return ScaleReport{}, fmt.Errorf("measureBoundedConcurrency: %w", err)
	}
	recordPeak()

	// Measure on-disk DB + WAL size BEFORE closing store.
	dbBytes, walBytes := measureDBAndWALBytes(dbPath)

	// 7. Measure cold reopen + Engine.RecoverOnStartup latency.
	if err := st.Close(); err != nil {
		return ScaleReport{}, err
	}
	st = nil

	recOpenStart := time.Now()
	eng, err := engine.Open(ctx, engine.Config{
		DBPath:    dbPath,
		Policy:    &pol,
		Principal: principal,
		Clock:     clk,
		Executors: engine.DisabledExecutorResolver{},
	})
	if err != nil {
		return ScaleReport{}, fmt.Errorf("reopen engine for recovery timing: %w", err)
	}
	if _, err := eng.RecoverOnStartup(ctx); err != nil {
		_ = eng.Close()
		return ScaleReport{}, fmt.Errorf("RecoverOnStartup: %w", err)
	}
	statusRep, err := eng.Status(ctx)
	_ = eng.Close()
	if err != nil {
		return ScaleReport{}, err
	}
	if statusRep.ActiveSlots > maxObservedActive {
		maxObservedActive = statusRep.ActiveSlots
	}
	recoveryDur := time.Since(recOpenStart)
	recordPeak()

	return ScaleReport{
		GoVersion:               runtime.Version(),
		GOOS:                    runtime.GOOS,
		GOARCH:                  runtime.GOARCH,
		NumCPU:                  runtime.NumCPU(),
		ModuleVersions:          CollectModuleVersions(),
		InputsCount:             cfg.Inputs,
		SubscriptionsCount:      cfg.Subscriptions,
		ClaimsCount:             len(snap.Claims),
		MatchedDeliveries:       totalMatched,
		IngestDurationMS:        float64(ingestDur.Microseconds()) / 1000.0,
		IngestThroughputOpsSec:  float64(cfg.Inputs) / ingestDur.Seconds(),
		FanOutDurationMS:        float64(fanDur.Microseconds()) / 1000.0,
		FanOutThroughputOpsSec:  float64(totalMatched) / fanDur.Seconds(),
		DecisionThroughputOpsS:  float64(cfg.DecisionSamples) / decTotalDur.Seconds(),
		DecisionLagP50US:        percentileFloat(decLagsUS, 50),
		DecisionLagP95US:        percentileFloat(decLagsUS, 95),
		DecisionLagP99US:        percentileFloat(decLagsUS, 99),
		TimerLagP50US:           percentileFloat(timerLagsUS, 50),
		TimerLagP95US:           percentileFloat(timerLagsUS, 95),
		TimerLagP99US:           percentileFloat(timerLagsUS, 99),
		DAGBuildMS:              float64(dagBuildDur.Microseconds()) / 1000.0,
		DAGObserveMS:            float64(obsDur.Microseconds()) / 1000.0,
		DAGPlanMS:               float64(planDur.Microseconds()) / 1000.0,
		DAGReconcileMS:          float64(recDur.Microseconds()) / 1000.0,
		DAGSelectiveStaleClaims: len(planRep.StaleSet),
		DAGReadyFrontierClaims:  len(planRep.ReadyFrontier),
		PeakHeapAllocBytes:      memPeak.HeapAlloc,
		TotalAllocBytes:         memPeak.TotalAlloc - memStart.TotalAlloc,
		DBBytes:                 dbBytes,
		WALBytes:                walBytes,
		TotalDiskBytes:          dbBytes + walBytes,
		RecoveryDurationMS:      float64(recoveryDur.Microseconds()) / 1000.0,
		LostInputs:              lostInputs,
		UnauthorizedWrites:      unauthWrites,
		DuplicateRepairs:        dupRepairs,
		MaxObservedActive:       maxObservedActive,
		ConfiguredActive:        cfg.ActiveCap,
	}, nil
}

func measureReducerDecisions(samples int, t0 time.Time, polDig contract.Digest) ([]float64, time.Duration, error) {
	red := reducer.New()
	wf := contract.WorkflowSpec{
		ID:        "bench-wf",
		Version:   1,
		DeadlineS: 1800,
		On:        &contract.EventTriggerSpec{Source: "bench", Type: "build.accepted"},
		Steps: []contract.StepSpec{
			{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1},
			{ID: "test", Target: "test", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1},
			{ID: "report", Target: "report", Input: []string{"artifact_ref"}, After: []string{"lint", "test"}, Attempts: 1},
		},
	}
	targets := map[string]contract.TargetSpec{
		"lint":   {ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
		"test":   {ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
		"report": {ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
	}
	lags := make([]float64, 0, samples)
	totalStart := time.Now()
	for i := 0; i < samples; i++ {
		ev := testkit.BuildAcceptedEvent("scale", fmt.Sprintf("dec-%d", i), t0)
		ek, err := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
		if err != nil {
			return nil, 0, err
		}
		cd, err := contract.EventContentDigest(ev)
		if err != nil {
			return nil, 0, err
		}
		jrec := contract.JournalRecord{
			Seq:           uint64(i + 1),
			Kind:          contract.JournalFact,
			EventKey:      ek,
			ContentDigest: cd,
			Event:         ev,
			RecordedAt:    t0,
			Principal:     "bench",
			PolicyDigest:  polDig,
		}
		s := time.Now()
		if _, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          t0,
			PolicyDigest: polDig,
			Definition:   wf,
			Targets:      targets,
			TriggerEvent: &jrec,
		}); err != nil {
			return nil, 0, err
		}
		lags = append(lags, float64(time.Since(s).Nanoseconds())/1000.0)
	}
	return lags, time.Since(totalStart), nil
}

func measureTimerScanLags(ctx context.Context, st *store.SQLiteStore, clk *testkit.FakeClock, polDig contract.Digest, samples int) ([]float64, error) {
	now := clk.Now().UTC()
	sched := timers.NewScheduler(st, clk, polDig,
		timers.WithBatchLimit(64),
		timers.WithHandler(func(ctx context.Context, tf contract.TimerFiring) error {
			return st.CancelTimersForOwner(ctx, "scale", tf.Kind, tf.OwnerKey)
		}),
	)
	for i := 0; i < samples; i++ {
		owner := fmt.Sprintf("bench-timer-%04d", i)
		due := now.Add(time.Duration(i+1) * time.Second)
		if _, err := sched.ArmOneShot(ctx, "scale", contract.TimerWorkflowEnd, owner, 1, due, ""); err != nil {
			return nil, err
		}
	}
	lags := make([]float64, 0, samples)
	for i := 0; i < samples; i++ {
		clk.AdvanceSeconds(1)
		s := time.Now()
		res, err := sched.Scan(ctx, clk.Now().UTC())
		if err != nil {
			return nil, err
		}
		if len(res.Firings) != 1 {
			return nil, fmt.Errorf("expected 1 timer firing at tick %d, got %d", i+1, len(res.Firings))
		}
		lags = append(lags, float64(time.Since(s).Nanoseconds())/1000.0)
	}
	return lags, nil
}

func measureBoundedConcurrency(ctx context.Context, dbPath string, clk *testkit.FakeClock, activeCap int) (int, error) {
	lim := contract.LimitsSpec{
		Active:      activeCap,
		DailyStarts: activeCap * 4,
		RootStarts:  activeCap * 4,
		Depth:       16,
	}
	reg := contract.Registry{
		Schema:    contract.SchemaRegistryV1,
		Namespace: "scale",
		Limits:    &lim,
		Targets:   []contract.TargetSpec{{ID: "worker", Pipeline: "worker-v1", Verify: contract.VerifyAccepted}},
		Workflows: []contract.WorkflowSpec{{
			ID:        "burst",
			Version:   1,
			DeadlineS: 600,
			On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
			Steps:     []contract.StepSpec{{ID: "run", Target: "worker", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1}},
		}},
	}
	rawReg, err := contract.CanonicalizeValue(reg)
	if err != nil {
		return 0, err
	}
	const principal = "bench.operator"
	pol := engine.LocalOperatorPolicyForRegistry(reg, principal, reg.Namespace)
	exec := testkit.NewScriptedExecutor(clk, nil, testkit.IdempotentExecutorConfig())
	eng, err := engine.Open(ctx, engine.Config{
		DBPath:               dbPath,
		RawRegistry:          rawReg,
		AllowOfflineRegistry: true,
		Policy:               &pol,
		Principal:            principal,
		Clock:                clk,
		Executors:            &engine.ExecutorMap{ByTarget: map[string]contract.Executor{"worker": exec}},
	})
	if err != nil {
		return 0, err
	}
	defer func() { _ = eng.Close() }()

	maxActive := 0
	totalRuns := activeCap * 2
	now := clk.Now().UTC()
	for i := 0; i < totalRuns; i++ {
		if _, err := eng.PublishEvent(ctx, principal, testkit.BuildAcceptedEvent("scale", fmt.Sprintf("conc-%03d", i), now)); err != nil {
			return maxActive, err
		}
		st, err := eng.Status(ctx)
		if err != nil {
			return maxActive, err
		}
		if st.ActiveSlots > maxActive {
			maxActive = st.ActiveSlots
		}
	}
	// Drain all runs to completion in batches while tracking peak concurrency.
	for iter := 0; iter < 8; iter++ {
		unres, err := eng.Store().ListUnresolvedEffects(ctx)
		if err != nil {
			return maxActive, err
		}
		if len(unres) == 0 {
			break
		}
		for _, u := range unres {
			if u.Handle != "" {
				if _, err := exec.Accept(u.Handle); err != nil {
					return maxActive, err
				}
			}
		}
		if _, err := eng.Drain(ctx); err != nil {
			return maxActive, err
		}
		st, err := eng.Status(ctx)
		if err != nil {
			return maxActive, err
		}
		if st.ActiveSlots > maxActive {
			maxActive = st.ActiveSlots
		}
	}
	insts, err := eng.Store().ListInstances(ctx, "scale", "", totalRuns+10)
	if err != nil {
		return maxActive, err
	}
	succeeded := 0
	for _, in := range insts {
		if in.Status == contract.WorkflowSucceeded {
			succeeded++
		}
	}
	if succeeded != totalRuns {
		return maxActive, fmt.Errorf("bounded concurrency burst expected %d succeeded workflows, got %d", totalRuns, succeeded)
	}
	return maxActive, nil
}

func measureDBAndWALBytes(dbPath string) (int64, int64) {
	var dbB, walB int64
	if info, err := os.Stat(dbPath); err == nil {
		dbB = info.Size()
	}
	if info, err := os.Stat(dbPath + "-wal"); err == nil {
		walB = info.Size()
	}
	return dbB, walB
}

func percentileFloat(samples []float64, pct float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := slices.Clone(samples)
	slices.Sort(cp)
	idx := int(float64(len(cp)-1) * (pct / 100.0))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func ptrTime(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}

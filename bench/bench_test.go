package bench

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
)

// TestScaleQualificationM3 runs the full M3 scale qualification profile
// (10,000 inputs, 100 subscriptions, 1,000-claim Vestigium DAG) against real
// on-disk SQLite and real Vestigium files, asserting every hard correctness
// gate and logging structured reproducible JSON measurements (docs/conformance.md §M3).
func TestScaleQualificationM3(t *testing.T) {
	ctx := context.Background()
	cfg := DefaultScaleConfig(t.TempDir())
	if testing.Short() || raceDetectorEnabled {
		// Under -short or -race (where pure-Go modernc.org/sqlite carries ~8x race
		// instrumentation overhead), run a bounded multi-layer workload exercising all
		// code paths and hard M3 correctness gates quickly; non-race go test,
		// CGO_ENABLED=0 go test, and BenchmarkScaleQualification10kInputs run the full
		// 10,000 inputs / 100 subscriptions / 1,000-claim DAG profile.
		cfg.Inputs = 500
		cfg.Subscriptions = 25
		cfg.Claims = 200
		cfg.TimerSamples = 25
		cfg.DecisionSamples = 100
	}

	rep, err := RunScaleQualification(ctx, cfg)
	if err != nil {
		t.Fatalf("RunScaleQualification: %v", err)
	}

	// Hard M3 correctness gates:
	if rep.LostInputs != 0 {
		t.Fatalf("hard gate failed: lost_inputs=%d (want 0)", rep.LostInputs)
	}
	if rep.UnauthorizedWrites != 0 {
		t.Fatalf("hard gate failed: unauthorized_writes=%d (want 0)", rep.UnauthorizedWrites)
	}
	if rep.DuplicateRepairs != 0 {
		t.Fatalf("hard gate failed: duplicate_repairs=%d (want 0)", rep.DuplicateRepairs)
	}
	if rep.MaxObservedActive <= 0 || rep.MaxObservedActive > rep.ConfiguredActive {
		t.Fatalf("hard gate failed: max_observed_active=%d (want 1..%d)", rep.MaxObservedActive, rep.ConfiguredActive)
	}
	if rep.ClaimsCount != cfg.Claims {
		t.Fatalf("expected %d observed claims in DAG, got %d", cfg.Claims, rep.ClaimsCount)
	}
	if rep.SubscriptionsCount != cfg.Subscriptions {
		t.Fatalf("expected %d subscriptions, got %d", cfg.Subscriptions, rep.SubscriptionsCount)
	}
	if rep.MatchedDeliveries != cfg.Inputs {
		t.Fatalf("expected %d matched deliveries, got %d", cfg.Inputs, rep.MatchedDeliveries)
	}
	// Selective propagation check: revising 1 of 10 roots must leave 90% of the
	// 1,000-claim DAG untouched (only ~99 descendants stale, 9 depth-1 ready).
	if rep.DAGSelectiveStaleClaims <= 0 || rep.DAGSelectiveStaleClaims >= cfg.Claims/2 {
		t.Fatalf("expected selective staleness propagation on 1/10 branch, got stale=%d of %d", rep.DAGSelectiveStaleClaims, cfg.Claims)
	}
	if rep.DAGReadyFrontierClaims == 0 {
		t.Fatalf("expected non-empty ready frontier after revising root-00")
	}

	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal ScaleReport: %v", err)
	}
	t.Logf("M3_SCALE_QUALIFICATION_REPORT:\n%s", string(raw))
}

func BenchmarkScaleQualification10kInputs(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	var last ScaleReport
	for i := 0; i < b.N; i++ {
		cfg := DefaultScaleConfig(b.TempDir())
		rep, err := RunScaleQualification(ctx, cfg)
		if err != nil {
			b.Fatalf("RunScaleQualification: %v", err)
		}
		if rep.LostInputs != 0 || rep.UnauthorizedWrites != 0 || rep.DuplicateRepairs != 0 {
			b.Fatalf("hard correctness gate failed: %+v", rep)
		}
		last = rep
	}
	b.ReportMetric(last.IngestThroughputOpsSec, "ingest_ops/s")
	b.ReportMetric(last.FanOutThroughputOpsSec, "fanout_ops/s")
	b.ReportMetric(last.DecisionLagP99US, "decision_p99_us")
	b.ReportMetric(last.TimerLagP99US, "timer_p99_us")
	b.ReportMetric(last.DAGObserveMS, "dag1k_observe_ms")
	b.ReportMetric(float64(last.TotalDiskBytes), "disk_bytes")
	b.ReportMetric(last.RecoveryDurationMS, "recovery_ms")
}

func BenchmarkObserveAndPlan1000ClaimDAG(b *testing.B) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	graphPath := filepath.Join(b.TempDir(), "dag1k.json")
	if _, err := BuildLayeredVestigiumDAG(graphPath, 1000, t0); err != nil {
		b.Fatalf("BuildLayeredVestigiumDAG: %v", err)
	}
	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{
		Namespace:    "scale",
		GraphID:      "scale-dag",
		Epoch:        1,
		ResolvedPath: graphPath,
	}
	snap0, err := obs.Observe(ctx, ref, t0)
	if err != nil {
		b.Fatalf("warmup Observe: %v", err)
	}
	bindings := make(map[string]contract.MaintenanceSpec, len(snap0.Claims))
	for cid := range snap0.Claims {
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

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap, err := obs.Observe(ctx, ref, t0)
		if err != nil {
			b.Fatalf("Observe: %v", err)
		}
		if _, err := observe.PlanOffline(snap, bindings); err != nil {
			b.Fatalf("PlanOffline: %v", err)
		}
	}
}

func BenchmarkDecisionReducerThroughput(b *testing.B) {
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	polDig, _ := contract.CanonicalDigest("bench-policy")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lags, _, err := measureReducerDecisions(100, t0, polDig)
		if err != nil {
			b.Fatalf("measureReducerDecisions: %v", err)
		}
		b.ReportMetric(percentileFloat(lags, 50), "p50_us")
		b.ReportMetric(percentileFloat(lags, 99), "p99_us")
	}
}

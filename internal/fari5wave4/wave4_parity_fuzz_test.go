package fari5wave4_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	rmpfari "github.com/WillBeebe/eventum/internal/fari5wave4/rmp"
	tadfari "github.com/WillBeebe/eventum/internal/fari5wave4/tad"
)

func TestTadFariCronMisfireAuthzAndFairnessCap(t *testing.T) {
	cs, err := tadfari.TryParseCron("0 0 29 2 *")
	if err != nil || !cs.Ok {
		t.Fatalf("TryParseCron leap day failed: err=%v spec=%+v", err, cs)
	}
	tStart := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	tEnd := time.Date(2028, 12, 31, 23, 59, 0, 0, time.UTC).Unix()
	if got := tadfari.CronCountBetween(cs, tStart, 0, tEnd); got != 2 {
		t.Fatalf("leap day count 2024..2028 = %d, want 2", got)
	}
	bigStep, err := tadfari.TryParseCron("10-20/9223372036854775807 * * * *")
	if err != nil || !bigStep.Ok {
		t.Fatalf("large step cron rejected: err=%v spec=%+v", err, bigStep)
	}
	if tadfari.ParseCron("0 0 15 * 1").Ok {
		t.Fatalf("simultaneous dom+dow must be rejected")
	}
	cs5 := tadfari.ParseCron("*/5 * * * *")
	due := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	now := time.Date(2026, 6, 1, 0, 30, 0, 0, time.UTC).Unix()
	plan := tadfari.PlanCronMisfire(cs5, due, 0, now, 0, "catch_up", 3)
	if !plan.Ok || len(plan.EmittedSecs) != 3 || plan.DroppedCount != 4 {
		t.Fatalf("unexpected misfire plan: %+v", plan)
	}

	// #82 Dispatch fairness: cap 4096 passes and matches independent round-robin oracle; cap+1 (4097) returns explicit error
	eff4096 := make([]tadfari.EffectSortItem, 4096)
	for i := range eff4096 {
		eff4096[i] = tadfari.EffectSortItem{
			OrigIdx: int64(i), Namespace: fmt.Sprintf("ns-%02d", i%8),
			NotBeforeSec: int64(i), EffectKey: fmt.Sprintf("k-%05d", i),
		}
	}
	ord4096, err := tadfari.TryOrderFairRoundRobin(eff4096, "ns-02")
	if err != nil || len(ord4096) != 4096 {
		t.Fatalf("4096 fair round-robin at cap failed: err=%v len=%d", err, len(ord4096))
	}
	want4096 := refOrderFairRoundRobin(eff4096, "ns-02")
	if !slices.Equal(ord4096, want4096) {
		t.Fatalf("4096 fair round-robin order diverged from reference oracle")
	}
	eff4097 := append(append([]tadfari.EffectSortItem(nil), eff4096...), tadfari.EffectSortItem{OrigIdx: 4096, Namespace: "ns-00", EffectKey: "extra"})
	if _, err := tadfari.TryOrderFairRoundRobin(eff4097, "ns-02"); err == nil {
		t.Fatalf("4097 effects (cap+1) must return explicit error")
	}

	base := []tadfari.GrantItem{{Principal: "p1", Capabilities: []string{"publish"}, Namespaces: []string{"ns1"}, Sources: []string{"s1"}, Topics: []string{"app.ev"}}}
	wider := []tadfari.GrantItem{{Principal: "p1", Capabilities: []string{"publish", "administer"}, Namespaces: []string{"ns1"}}}
	if nr := tadfari.NarrowAuthzPolicy(base, wider); nr.Ok || nr.Reason != "policy_widening" {
		t.Fatalf("expected policy_widening, got %+v", nr)
	}
}

func TestRmpFariBlockersCapAndRegressions(t *testing.T) {
	// Blocker #4: "waiting_dependency" is active; "waiting_dep" is NOT
	if !rmpfari.IsActiveJobStatus("waiting_dependency") {
		t.Fatalf("waiting_dependency MUST be classified as active job status")
	}
	if rmpfari.IsActiveJobStatus("waiting_dep") {
		t.Fatalf("waiting_dep must NOT be treated as active job status")
	}

	// Blocker #5: Quarantine 256-byte IDs + >4096 edges pass; cap+1 (257-byte ID / 2049 claims) returns explicit error
	id256a := "a" + strings.Repeat("c", 255)
	id256b := "b" + strings.Repeat("c", 255)
	q256, err := rmpfari.TryComputeQuarantinedSet([]string{id256a, id256b}, []bool{true, false}, []string{id256b}, []string{id256a}, nil)
	if err != nil || len(q256) != 2 {
		t.Fatalf("256-byte claim IDs in quarantine must pass: err=%v q=%v", err, q256)
	}
	if _, err := rmpfari.TryComputeQuarantinedSet([]string{strings.Repeat("z", 257)}, []bool{true}, nil, nil, nil); err == nil {
		t.Fatalf("257-byte claim ID (cap+1) must return explicit error")
	}
	c2049 := make([]string, 2049)
	r2049 := make([]bool, 2049)
	for i := range c2049 {
		c2049[i] = fmt.Sprintf("c%04d", i)
	}
	if _, err := rmpfari.TryComputeQuarantinedSet(c2049, r2049, nil, nil, nil); err == nil {
		t.Fatalf("2049 claims (cap+1) must return explicit error")
	}

	// Blocker #6: 30 dependencies of 25 bytes hashed via deps_sha -> zero false rollback; real mutation detected!
	deps := make([]string, 30)
	for i := range deps {
		deps[i] = fmt.Sprintf("dep-claim-%015d", i) // 25 bytes each -> 750+ bytes joined
	}
	h1 := sha256.Sum256([]byte(strings.Join(deps, "\x00")))
	sha1 := hex.EncodeToString(h1[:])
	item := rmpfari.ClaimSnapItem{Id: id256a, Revision: 1, EvidenceSha: "abc", DepsSha: sha1}
	if rb, err := rmpfari.TryCheckPersistedRollback([]rmpfari.ClaimSnapItem{item}, []rmpfari.ClaimSnapItem{item}); err != nil || !rb.Ok {
		t.Fatalf("30-dep claim via deps_sha must not trigger false rollback: err=%v rb=%+v", err, rb)
	}
	mutated := item
	mutated.DepsSha = strings.Repeat("f", 64)
	if rb, err := rmpfari.TryCheckPersistedRollback([]rmpfari.ClaimSnapItem{item}, []rmpfari.ClaimSnapItem{mutated}); err != nil || rb.Ok || rb.Reason != "graph_rollback" {
		t.Fatalf("mutated deps_sha at unchanged revision must return graph_rollback: err=%v rb=%+v", err, rb)
	}

	// Blocker #7: Unbounded blocked_reason (>256 bytes) handled cleanly via has_blocked_reason=true -> UseCallerBlocked=true
	repOut, err := rmpfari.TryClassifyRepairOutcome("blocked", "waiting_dependency", false, "", true, false)
	if err != nil || !repOut.NeedsAttention || repOut.State != "needs_attention" || !repOut.UseCallerBlocked {
		t.Fatalf("blocked repair outcome must preserve caller blocked_reason and set needs_attention: err=%v out=%+v", err, repOut)
	}

	// #82 Confirmed-loss guard accepts boolean presence flags (no length cap on pinned rev / assign ID)
	clgPin, err := rmpfari.TryEvalConfirmedLossGuard(false, false, false, true, true, 1, true, true, false)
	if err != nil || clgPin.Action != "blocked_substitution_policy" || !clgPin.NeedsAttention {
		t.Fatalf("pinned confirmed loss guard failed: err=%v out=%+v", err, clgPin)
	}
	clgProceed, err := rmpfari.TryEvalConfirmedLossGuard(false, false, false, false, true, 1, true, true, false)
	if err != nil || clgProceed.Branch != "proceed" || clgProceed.RepairReasonCode != "explicit_release" {
		t.Fatalf("unpinned confirmed loss guard failed: err=%v out=%+v", err, clgProceed)
	}

	// #82 merge_waiters at cap (2049) passes, cap+1 (2050) returns explicit error
	w2049 := make([]string, 2049)
	for i := range w2049 {
		w2049[i] = fmt.Sprintf("waiter-%04d", i)
	}
	mw, err := rmpfari.TryMergeWaiters(w2049, nil)
	if err != nil || len(mw) != 2049 {
		t.Fatalf("2049 waiters at cap must pass: err=%v len=%d", err, len(mw))
	}
	w2050 := append(append([]string(nil), w2049...), "waiter-2049")
	if _, err := rmpfari.TryMergeWaiters(w2050, nil); err == nil {
		t.Fatalf("2050 waiters (cap+1) must return explicit error")
	}

	// #157/#163 Declared string-list item sizes (cap vs cap+1) across rmp & tad
	if _, err := rmpfari.TryIndexUniqueIds([]string{strings.Repeat("a", 128)}); err != nil {
		t.Fatalf("128B ID in TryIndexUniqueIds must pass: %v", err)
	}
	if _, err := rmpfari.TryIndexUniqueIds([]string{strings.Repeat("a", 129)}); err == nil {
		t.Fatalf("129B ID in TryIndexUniqueIds (cap+1) must fail")
	}
	if _, err := rmpfari.TryMergeWaiters([]string{strings.Repeat("w", 512)}, nil); err != nil {
		t.Fatalf("512B waiter in TryMergeWaiters must pass: %v", err)
	}
	if _, err := rmpfari.TryMergeWaiters([]string{strings.Repeat("w", 513)}, nil); err == nil {
		t.Fatalf("513B waiter in TryMergeWaiters (cap+1) must fail")
	}
	if _, err := rmpfari.TryRequiredStepBlocked([]bool{false}, []string{strings.Repeat("s", 32)}, []string{strings.Repeat("r", 128)}); err != nil {
		t.Fatalf("32B status / 128B reason in TryRequiredStepBlocked must pass: %v", err)
	}
	if _, err := rmpfari.TryRequiredStepBlocked([]bool{false}, []string{strings.Repeat("s", 33)}, []string{"r"}); err == nil {
		t.Fatalf("33B status in TryRequiredStepBlocked (cap+1) must fail")
	}
	if _, err := rmpfari.TryRequiredStepBlocked([]bool{false}, []string{"failed"}, []string{strings.Repeat("r", 129)}); err == nil {
		t.Fatalf("129B reason in TryRequiredStepBlocked (cap+1) must fail")
	}
	if _, err := rmpfari.TryHasValidApproval([]string{strings.Repeat("d", 64)}, []bool{true}, []string{strings.Repeat("s", 32)}); err != nil {
		t.Fatalf("64B decision / 32B sig status in TryHasValidApproval must pass: %v", err)
	}
	if _, err := rmpfari.TryHasValidApproval([]string{strings.Repeat("d", 65)}, []bool{true}, []string{"valid"}); err == nil {
		t.Fatalf("65B decision in TryHasValidApproval (cap+1) must fail")
	}
	if _, err := rmpfari.TryHasValidApproval([]string{"approve"}, []bool{true}, []string{strings.Repeat("s", 33)}); err == nil {
		t.Fatalf("33B sig status in TryHasValidApproval (cap+1) must fail")
	}
	if _, err := rmpfari.TryAggregateEvidenceCounts(nil, nil, nil, nil, []string{strings.Repeat("i", 256)}, []string{strings.Repeat("v", 32)}); err != nil {
		t.Fatalf("256B sig_id / 32B sig_status in TryAggregateEvidenceCounts must pass: %v", err)
	}
	if _, err := rmpfari.TryAggregateEvidenceCounts(nil, nil, nil, nil, []string{strings.Repeat("i", 257)}, []string{"valid"}); err == nil {
		t.Fatalf("257B sig_id in TryAggregateEvidenceCounts (cap+1) must fail")
	}
	if _, err := rmpfari.TryAggregateEvidenceCounts(nil, nil, nil, nil, []string{"v1"}, []string{strings.Repeat("v", 33)}); err == nil {
		t.Fatalf("33B sig_status in TryAggregateEvidenceCounts (cap+1) must fail")
	}
	if _, err := tadfari.TryNextRrNamespaceIdx([]string{strings.Repeat("n", 256)}, "m"); err != nil {
		t.Fatalf("256B ns in TryNextRrNamespaceIdx must pass: %v", err)
	}
	if _, err := tadfari.TryNextRrNamespaceIdx([]string{strings.Repeat("n", 257)}, "m"); err == nil {
		t.Fatalf("257B ns in TryNextRrNamespaceIdx (cap+1) must fail")
	}

	// #82 aggregate_evidence_counts at 4096 passes (exact counts including invalid sigs), 4097 returns explicit error
	sigIDs := make([]string, 4096)
	sigSt := make([]string, 4096)
	for i := range sigIDs {
		sigIDs[i] = fmt.Sprintf("v-%04d", i)
		if i%2 == 0 {
			sigSt[i] = "valid"
		} else {
			sigSt[i] = "invalid"
		}
	}
	agg, err := rmpfari.TryAggregateEvidenceCounts(nil, nil, nil, nil, sigIDs, sigSt)
	if err != nil || agg.SigTotal != 4096 || agg.SigValid != 2048 || agg.SigInvalid != 2048 {
		t.Fatalf("4096 evidence records at cap failed: err=%v agg=%+v", err, agg)
	}
	if _, err := rmpfari.TryAggregateEvidenceCounts(nil, nil, nil, nil, append(sigIDs, "extra"), append(sigSt, "valid")); err == nil {
		t.Fatalf("4097 evidence records (cap+1) must return explicit error")
	}

	// New reducer input/DAG validators: cap 1024 vs 1025 + non-ASCII UTF-8 + cycle detection
	if res, err := rmpfari.TryValidateScalarString("Café-日本語-🚀-"+strings.Repeat("a", 1000), true); err != nil || !res.Ok {
		t.Fatalf("valid non-ASCII scalar string rejected: err=%v res=%+v", err, res)
	}
	if _, err := rmpfari.TryValidateScalarString(strings.Repeat("a", 1025), true); err == nil {
		t.Fatalf("1025-byte scalar string (cap+1) must return explicit error")
	}
	if res, _ := rmpfari.TryValidateScalarString("foo/../bar", true); res.Ok {
		t.Fatalf("path traversal in scalar string must be rejected")
	}
	if cyc, err := rmpfari.TryValidateWorkflowDefDag(1, 60, []string{"s1", "s2"}, []string{"t1", "t1"}, []string{"t1"}, []string{"s1", "s2"}, []string{"s2", "s1"}); err != nil || cyc.Ok || cyc.Reason != "cycle_detected" {
		t.Fatalf("workflow DAG cycle must be detected: err=%v res=%+v", err, cyc)
	}
}

// Independent Go reference oracles for differential fuzzing.
func refValidCapability(c string) bool {
	switch c {
	case "publish", "subscribe", "start", "read_evidence", "mutate_claim", "administer", "redrive":
		return true
	default:
		return false
	}
}

func refCleanSegments(p string) []string {
	cleaned := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	if cleaned == "." || cleaned == "/" {
		return nil
	}
	cleaned = strings.Trim(cleaned, "/")
	if cleaned == "" {
		return nil
	}
	return strings.Split(cleaned, "/")
}

func refPathOverlap(a, b string) bool {
	pa, pb := refCleanSegments(a), refCleanSegments(b)
	lim := len(pa)
	if len(pb) < lim {
		lim = len(pb)
	}
	for i := 0; i < lim; i++ {
		if pa[i] != pb[i] {
			return false
		}
	}
	return true
}

func refValidateScalarString(v string) (bool, string) {
	if v == ".." || strings.Contains(v, "../") || strings.Contains(v, `..\`) || strings.HasSuffix(v, "/..") || strings.HasSuffix(v, `\..`) {
		return false, "invalid_id"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false, "invalid_id"
		}
	}
	return true, ""
}

func refOrderFairRoundRobin(items []tadfari.EffectSortItem, lastNS string) []int64 {
	byNS := map[string][]tadfari.EffectSortItem{}
	for _, it := range items {
		byNS[it.Namespace] = append(byNS[it.Namespace], it)
	}
	nsList := make([]string, 0, len(byNS))
	for ns := range byNS {
		nsList = append(nsList, ns)
		slices.SortFunc(byNS[ns], func(a, b tadfari.EffectSortItem) int {
			if a.NotBeforeSec != b.NotBeforeSec {
				if a.NotBeforeSec < b.NotBeforeSec {
					return -1
				}
				return 1
			}
			if a.NotBeforeNsec != b.NotBeforeNsec {
				if a.NotBeforeNsec < b.NotBeforeNsec {
					return -1
				}
				return 1
			}
			if a.EffectKey != b.EffectKey {
				return strings.Compare(a.EffectKey, b.EffectKey)
			}
			if a.OrigIdx < b.OrigIdx {
				return -1
			}
			if a.OrigIdx > b.OrigIdx {
				return 1
			}
			return 0
		})
	}
	slices.Sort(nsList)
	start := 0
	if lastNS != "" {
		start = len(nsList)
		for i, ns := range nsList {
			if ns > lastNS {
				start = i
				break
			}
		}
		if start == len(nsList) {
			start = 0
		}
	}
	rotated := append(append([]string(nil), nsList[start:]...), nsList[:start]...)
	out := make([]int64, 0, len(items))
	for round := 0; len(out) < len(items); round++ {
		for _, ns := range rotated {
			if round < len(byNS[ns]) {
				out = append(out, byNS[ns][round].OrigIdx)
			}
		}
	}
	return out
}

func FuzzEventumWave4Adapters(f *testing.F) {
	f.Add("publish", "a/b", "a/b/c", "Café-日本語-ok")
	f.Add("subscribe", "x/y", "x/yz", "ok_scalar")
	f.Add("start", "a/b", "a/b", "scalar")
	f.Add("read_evidence", "a", "b", "scalar")
	f.Add("mutate_claim", "a/./b", "a/b/c", "has\x00ctrl")
	f.Add("administer", "a/b", "a/b", "scalar")
	f.Add("redrive", "a/b", "a/b", "scalar")
	f.Add("trigger", "a/b", "a/b", "scalar")
	f.Add("manage_schedules", "a/b", "a/b", "scalar")
	f.Add("query", "a/b", "a/b", "scalar")
	f.Add("resolve", "a/b", "a/b", "scalar")
	f.Add("unknown", "x/y", "x/yz", "bad/../path")
	f.Add("", "", "", "..")
	f.Fuzz(func(t *testing.T, capName, p1, p2, scalar string) {
		if utf8.ValidString(capName) && len(capName) <= 64 {
			got, err := tadfari.TryValidCapability(capName)
			if err != nil {
				t.Fatalf("TryValidCapability unexpected err: %v", err)
			}
			if want := refValidCapability(capName); got != want {
				t.Fatalf("ValidCapability(%q) = %v, want %v", capName, got, want)
			}
		}
		if utf8.ValidString(p1) && utf8.ValidString(p2) && len(p1) <= 256 && len(p2) <= 256 &&
			!strings.Contains(p1, "..") && !strings.Contains(p2, "..") {
			got, err := rmpfari.TryPathOverlap(p1, p2)
			if err != nil {
				t.Fatalf("TryPathOverlap unexpected err: %v", err)
			}
			if want := refPathOverlap(p1, p2); got != want {
				t.Fatalf("PathOverlap(%q, %q) = %v, want %v", p1, p2, got, want)
			}
		}
		if utf8.ValidString(scalar) && len(scalar) <= 1024 {
			got, err := rmpfari.TryValidateScalarString(scalar, true)
			if err != nil {
				t.Fatalf("TryValidateScalarString unexpected err: %v", err)
			}
			wOk, wReason := refValidateScalarString(scalar)
			if got.Ok != wOk || (!wOk && got.Reason != wReason) {
				t.Fatalf("ValidateScalarString(%q) = %+v, want ok=%v reason=%q", scalar, got, wOk, wReason)
			}
		}
	})
}

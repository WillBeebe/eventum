# Eventum · Local v1 Qualification Report (E17 · M3)

This document records the measured **local v1 (M0–M3, C01–C15)** qualification evidence, release-gate results, least-privilege CI configuration, reproducible M3 scale baselines, explicit live capability gaps, and remaining operational risks on the merged `github.com/WillBeebe/eventum` tree (`E00`–`E17`), satisfying [conformance.md](conformance.md), [operations.md](operations.md), and [IMPLEMENTATION.md](../IMPLEMENTATION.md).

**Release discipline notice:**
* **No release tag or distribution artifact** has been created or published.
* **Zero live external workloads, network services, or credentials** were invoked during qualification or CI.
* **M4 two-peer federation (`C16` / `E18`) is out of scope and disabled** in local v1. Passing M3 does **not** claim M4 federation readiness (see [conformance.md](conformance.md)).
* Every unsupported live companion capability is explicitly documented below and enforced fail-closed; fake-only verification is never presented as live readiness.

---

## 1. Test Environment & Pinned Dependency Baseline

| Dimension | Recorded Value |
| --- | --- |
| Qualification date (UTC) | `2026-12-20` |
| Go toolchain | `go1.27.4 linux/amd64` |
| Go module directive | `go 1.26.0` ([go.mod](../go.mod)) |
| OS / Kernel | `Linux x86_64 (amd64)` |
| CPU | `24` vCPUs, `Intel(R) Xeon(R) CPU @ 2.20GHz` |
| Base repository HEAD | `b23ab60e72545147c8eafedccafc6b93a02c6873` (merged `E00`–`E17` working tree) |
| Module integrity | `go mod verify` -> `all modules verified` (`go.mod` / `go.sum` frozen since `E00`) |

### Pinned Direct Dependencies & Inspected Companions

| Component | Pinned Version | Verification Basis |
| --- | --- | --- |
| `modernc.org/sqlite` | `v1.64.0` | Pure-Go SQLite (`CGO_ENABLED=0` + `-race`), WAL + `synchronous=FULL` + `foreign_keys=ON` ([go.mod](../go.mod)) |
| `github.com/WillBeebe/vestigium` | `v0.0.0-20261214010247-e5575d0e89dd` | Public Go API only (`vestigium/v1`), verified in [compatibility.md](compatibility.md) |
| `golang.org/x/sys` | `v0.49.0` | `unix.Flock`, `O_NOFOLLOW`, Unix socket `SO_PEERCRED` |
| Local `dag-ctl` CLI (companion) | `1.25.0` | Inspected offline contract in [compatibility.md](compatibility.md); never invoked live in CI |
| GitHub Actions `actions/checkout` | `11bd71901bbe5b1630ceea73d27597364c9af683` (`v4.2.2`) | Pinned by immutable commit SHA in [ci.yml](../.github/workflows/ci.yml) |
| GitHub Actions `actions/setup-go` | `d35c59abb061a4a6fb18e82ac0862c26744d6ab5` (`v5.5.0`) | Pinned by immutable commit SHA in [ci.yml](../.github/workflows/ci.yml) |

---

## 2. Merged-Tree Release Gate Execution

All commands below were executed from the repository root (`eventum/`) on the integrated `E00`–`E17` module (21 Go packages; 20 packages with test suites plus `internal/store/storetest` conformance helper package).

| Release Gate Command | Result | Observed Output / Duration |
| --- | --- | --- |
| `python3 plan/check.py` | **PASS** | `18 local tickets + 1 preview; 16 checks; dependency and ownership checks passed`; `6 scenario references and registry DAGs checked`; `Local documentation links checked` |
| `go mod verify` | **PASS** | `all modules verified` |
| `gofmt -l .` | **PASS** | Clean (`0` unformatted files) |
| `go vet ./...` | **PASS** | Clean (`exit=0`) |
| `go vet -tags depcheck ./...` | **PASS** | Clean (`exit=0`; pinned `modernc.org/sqlite`, `vestigium`, `golang.org/x/sys` verified) |
| `GOOS=darwin go vet ./...` | **PASS** | Clean (`exit=0`) |
| `GOOS=windows go vet ./...` | **PASS** | Clean (`exit=0`) |
| `go build ./...` | **PASS** | Clean (`exit=0`) |
| `go test -count=1 -v ./...` | **PASS** | `20/20` test packages PASS (`1m45s`, includes full 10,000/100/1,000 `TestScaleQualificationM3`) |
| `go test -count=1 -race ./...` | **PASS** | `20/20` test packages PASS, zero data races (`1m08s`; `bench` uses race-bounded `500/25/200` profile) |
| `CGO_ENABLED=0 go test -count=1 ./...` | **PASS** | `20/20` test packages PASS (`2m06s`, pure-Go SQLite + full 10,000/100/1,000 `TestScaleQualificationM3`) |
| `go run ./cmd/eventum validate --registry examples/registry.json --offline` | **PASS** | `valid=true`, `compiler_version=eventum.compiler/v1`, `registry_digest=cb81e3edaa2d5f7678b1c0e74d18e04f4e3727ef461b6646b6e05a703bc5af7b`, `7` unresolved aliases reported distinctly |
| `go run ./cmd/eventum simulate --cases examples/scenarios.json` | **PASS** | `6/6` golden scenarios (`join`, `moving-input`, `expiry`, `revocation`, `after-write`, `guard`), `Mismatches: null` |
| Fuzz smoke (`-fuzztime=2s`, all 6 targets) | **PASS** | `264,404` total fuzz executions across `contract`, `internal/timers`, `integration/qualification` (`37s`, `0` panics/failures) |
| Benchmark smoke (`-benchtime=2x`, `./bench/...`) | **PASS** | `BenchmarkObserveAndPlan1000ClaimDAG` & `BenchmarkDecisionReducerThroughput` PASS (`5.41s`) |

### Per-Package Test Matrix

| Package | `go test -count=1` | `go test -race -count=1` | `CGO_ENABLED=0 go test -count=1` |
| --- | --- | --- | --- |
| `adapter/nectere` | PASS (`0.118s`) | PASS (`6.301s`) | PASS (`0.155s`) |
| `adapter/vestigium/apply` | PASS (`4.911s`) | PASS (`10.231s`) | PASS (`5.672s`) |
| `adapter/vestigium/observe` | PASS (`0.903s`) | PASS (`3.599s`) | PASS (`0.355s`) |
| `bench` | PASS (`102.698s`, full 10k/100/1k) | PASS (`40.169s`, race 500/25/200) | PASS (`116.401s`, full 10k/100/1k) |
| `cmd/eventum` | PASS (`6.238s`) | PASS (`22.135s`) | PASS (`8.818s`) |
| `contract` | PASS (`0.162s`) | PASS (`1.156s`) | PASS (`0.067s`) |
| `integration/maintenance` | PASS (`10.972s`) | PASS (`41.752s`) | PASS (`18.938s`) |
| `integration/qualification` | PASS (`5.929s`) | PASS (`41.685s`) | PASS (`9.518s`) |
| `internal/admin` | PASS (`2.042s`) | PASS (`5.314s`) | PASS (`2.609s`) |
| `internal/authz` | PASS (`0.162s`) | PASS (`1.062s`) | PASS (`0.109s`) |
| `internal/dispatch` | PASS (`5.252s`) | PASS (`13.604s`) | PASS (`7.762s`) |
| `internal/engine` | PASS (`14.435s`) | PASS (`65.865s`) | PASS (`22.423s`) |
| `internal/guards` | PASS (`1.919s`) | PASS (`5.099s`) | PASS (`2.486s`) |
| `internal/maintenance` | PASS (`5.956s`) | PASS (`15.750s`) | PASS (`8.708s`) |
| `internal/reducer` | PASS (`2.425s`) | PASS (`11.643s`) | PASS (`3.896s`) |
| `internal/registry` | PASS (`0.161s`) | PASS (`1.344s`) | PASS (`0.124s`) |
| `internal/router` | PASS (`2.291s`) | PASS (`6.510s`) | PASS (`2.880s`) |
| `internal/store` | PASS (`2.750s`) | PASS (`6.868s`) | PASS (`3.616s`) |
| `internal/store/storetest` | helper pkg (`[no test files]`) | helper pkg (`[no test files]`) | helper pkg (`[no test files]`) |
| `internal/testkit` | PASS (`0.133s`) | PASS (`1.473s`) | PASS (`0.111s`) |
| `internal/timers` | PASS (`0.130s`) | PASS (`1.459s`) | PASS (`0.094s`) |

### Fuzz Smoke Results (`-fuzztime=2s` per target)

| Package | Fuzz Target | Executions | Rate | New Interesting | Duration | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `contract` | `FuzzCanonicalizeJSON` | `95,401` | `31,772/s` | `23` (total `188`) | `3.154s` | **PASS** |
| `contract` | `FuzzDecodeEvent` | `66,308` | `22,057/s` | `80` (total `100`) | `3.074s` | **PASS** |
| `internal/timers` | `FuzzParseCron` | `60,640` | `20,213/s` | `7` (total `157`) | `3.259s` | **PASS** |
| `integration/qualification` | `FuzzEventCodecAndCanonicalization` | `19,731` | `6,577/s` | `30` (total `119`) | `3.100s` | **PASS** |
| `integration/qualification` | `FuzzRegistryCodecAndCompiler` | `20,936` | `6,978/s` | `25` (total `91`) | `3.119s` | **PASS** |
| `integration/qualification` | `FuzzReducerSequences` | `1,488` | `496/s` | `32` (total `55`) | `3.371s` | **PASS** |

### Golden Scenario CLI Simulation Digests (`examples/scenarios.json`)

Executed via `go run ./cmd/eventum simulate --cases examples/scenarios.json` (`0` mismatches) and corroborated on real temporary Vestigium graphs in `integration/maintenance` (`TestGoldenScenariosAllSix_RealVestigiumAndCapableRevocation`, `7.25s`):

| Scenario | Steps | Mismatches | Final Trace State Digest (`eventum.trace/v1`) | Backing Claim Store in Integration Test |
| --- | --- | --- | --- | --- |
| `join` | `7` | `0` | `8cd6f3c31256cffcd7073ee794a7eb929de1c691e919cb6436c613dc18682e9d` | Real temp Vestigium JSON + SQLite |
| `moving-input` | `8` | `0` | `74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b` | Real temp Vestigium JSON + SQLite (`cost` untouched) |
| `expiry` | `4` | `0` | `74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b` | Real temp Vestigium JSON + SQLite |
| `revocation` | `2` | `0` | `d1a60561d8ad3c6e69d9fd918853b502c363d7f6af7cb5b27a0e4cbbc57a97c2` | Capable `testkit.FakeClaimPort` (live `vestigium/v1` fails closed) |
| `after-write` | `4` | `0` | `74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b` | Real temp Vestigium JSON + SQLite (`postimage_observed`) |
| `guard` | `3` | `0` | `73b131c796e2f8c452d08e5fd0edd0768c0ecf1083a54b388a9526e542ee2238` | Real temp Vestigium JSON + SQLite |

---

## 3. Conformance Matrix (C01–C15 Local v1, Plus C16 Scope Boundary)

Every local v1 row (`C01`–`C15`) in [conformance.md](conformance.md) passed on the merged tree using isolated temporary directories, real on-disk `modernc.org/sqlite` databases, injected deterministic clocks, and zero `time.Sleep`.

| ID | Status | Primary Verification Tests | Observed Evidence |
| --- | --- | --- | --- |
| **C01** | **PASS** | `integration/qualification`: `TestConformanceC01IngressIdempotencyConflictAndIsolation`; `internal/router`: `TestC01_IngressIdempotencyConflictAndNamespaceIsolation`; `contract`: `TestCanonicalizeJSON_RFC8785UTF16Order`, `TestPinnedKeyVectors` | 100 shuffled-key redeliveries -> `1` committed identity & receipt; conflicting content audited (`event_conflict`) with zero raw payload leak; duplicate JSON keys rejected (`duplicate_key`); distinct namespaces never collide. |
| **C02** | **PASS** | `integration/qualification`: `TestSubprocessSIGKILLCrashBoundariesAndPrefixReplayC02C07`; `internal/engine`: `TestCrashRecoveryDeterminismC02`; `internal/router`: `TestC02_CrashRecoveryAcrossAppendAndFanOut` | Real OS `SIGKILL` subprocess crashes across `before_append`, `after_append`, `before_cursor_commit`, `after_cursor_commit`, `before_reducer_commit`, `after_reducer_commit` on on-disk SQLite; recovery yields identical intents & `1..LatestSeq` isolated prefix replay equality. |
| **C03** | **PASS** | `integration/qualification`: `TestConformanceC03CutoverBackfillAndIsolatedReplay`; `internal/engine`: `TestIsolatedReplayAndTamperDetectionC03`, `TestSubscriptionCutoverAndBackfillC03`, `TestReplayExactInt64ScalarsInEventDataAndMatch` | v1->v2 cutover at exact journal barrier (no gap/overlap, pinned v1 still settles); backfill dry-run writes `0` rows; isolated replay with disabled executor matches every prefix trace digest (`1..LatestSeq`) including exact `int64` scalars. |
| **C04** | **PASS** | `integration/qualification`: `TestConformanceC04ConcurrentJoinsAndLateAttemptRejection`; `internal/reducer`: `TestWorkflowReducer_JoinIsolationAndPinChecks_C04`, `TestWorkflowReducer_RejectedMemberNeverUnlocksSink_C04`, `TestWorkflowReducer_PropertyReplayEquality_C03_C04` | Concurrent builds (`b42`, `b43`, `b44`) never cross-join; terminal step failure blocks `report`; exactly `1` `report` per accepted build; stale/wrong-attempt receipts rejected. |
| **C05** | **PASS** | `integration/qualification`: `TestConformanceC05TimersCronOutageRollbackAndLeapDay`; `internal/timers`: `TestPlanCronMisfire_250MissedTicks_C05`, `TestScheduler_ClockRollbackHaltsReportsSkewAndPreventsRefire_C05`, `TestParseCron_LargeStepNoSignedOverflow` | 250 missed hourly ticks -> `skip=0`, `coalesce=1` (`dropped=249`), `catch_up(100)=100` (`dropped=150`); repeat scan dedup; leap day `2032-02-29T00:00:00Z` fires at exact equality (no early fire); 5m clock rollback halts (`clock_regression`, `skew=5m`); obsolete generation ignored. |
| **C06** | **PASS** | `integration/qualification`: `TestConformanceC06C07C08QuotasDeadlinesRetriesAndRedrive`; `internal/dispatch`: `TestC06_AdmissionCapsFairRoundRobinRestartAndUTCReset`; `internal/engine`: `TestCapacityAndDailyQuotaWithRestartWindowResetCancelC06` | 20 starts under `active=4`, `daily_starts=5` enforce cap across restart and UTC midnight reset; fair queue resumes pending starts; unresolved slots retained; zero double charge. |
| **C07** | **PASS** | `integration/qualification`: `TestSubprocessSIGKILLCrashBoundariesAndPrefixReplayC02C07` (`after_sending_no_handle_idempotent`, `after_accept_no_handle_idempotent_dedup`, `after_accept_no_handle_non_idempotent_unknown`), `TestConformanceC06C07C08QuotasDeadlinesRetriesAndRedrive`; `internal/engine`: `TestResolveUnknownAntiForgeryReceiptAndApplyIntentC07C14` | Real OS `SIGKILL` after adapter accept before handle save: `1` logical start with idempotent/lookup adapter; otherwise `EffectUnknown`, slot held, redrive blocked (`dispatch_unknown`), reconciled only with verified receipt; stale lease epoch rejected (`stale_epoch`). |
| **C08** | **PASS** | `integration/qualification`: `TestConformanceC06C07C08QuotasDeadlinesRetriesAndRedrive/c08_deadline_retries_dead_letter_redrive`; `internal/engine`: `TestDeadLetterRedriveDryRunMonotonicGenAndNoAutoRedriveC08`; `internal/reducer`: `TestWorkflowReducer_RetriesDeadlinesCancellationUnknownAndPermanentErrors_C08` | Deadline (`WorkflowTimedOut`) and cancel (`WorkflowCancelled`) immutable on late acceptance; permanent error never retries; transient retries follow backoff to `retries_exhausted` dead letter with lineage; restart never auto-redrives; dry-run writes nothing; confirmed redrive increments monotonic generation. |
| **C09** | **PASS** | `integration/maintenance`: `TestGoldenScenariosAllSix_RealVestigiumAndCapableRevocation`, `TestMaintenanceCoalescingManualNegativeHoldAndUnrelatedCost_C09`; `internal/maintenance`: `TestPlanner_DiamondGraphAndSelectiveFrontier_C09`; `integration/qualification`: `TestConformanceC09C10C11C12AllSixGoldenScenarios` | `moving-input` executes only eligible frontier; superseded results cannot write; unrelated revisions do not obsolete in-flight work; `cost` remains untouched; manual/unbound branches stay visibly blocked. |
| **C10** | **PASS** | `integration/maintenance`: `TestExpiryEqualityObsoleteTimerAndSilentExternalSafetySweep_C10`; `internal/maintenance`: `TestPlanner_ExpiryEqualityAndNegativeNoRetryAfterRestart_C10`, `TestPlanner_SafetySweepArmedAndReplaced_C10` | `expiry` triggers at exact equality (`now >= expiry`); obsolete timer cannot launch fresh claim; safety sweep detects silent external graph edits. |
| **C11** | **PASS** | `integration/qualification`: `TestSubprocessSIGKILLTwoStoreVestigiumApplyC11`, `TestConformanceC09C10C11C12AllSixGoldenScenarios`; `adapter/vestigium/apply`: `TestCrashRecovery_AllBoundaries_C11`, `TestCrashRecovery_QuarantineMissingCorruptSymlinkRollbackRevoked_C11_C12` | Real OS `SIGKILL` at `before_graph_commit`, `after_graph_commit`, `after_apply_recorded` on real temporary Vestigium JSON graphs -> exact revision `2` (zero double-increment), `postimage_observed` recovery, full `1..LatestSeq` prefix replay equality; missing/corrupt graph never creates empty file; conflicting external write enters `apply_unknown`. |
| **C12** | **PASS (Capable Fake + Live Fail-Closed)** | `integration/maintenance`: `TestGoldenScenariosAllSix_RealVestigiumAndCapableRevocation`, `TestRevocationFailClosedUnionPolicyOutputFencingAndNectereAdapter_C12`; `internal/guards`: `TestEvaluateGuard_RevokedTargetAndRevokedAncestorQuarantine_C12`, `TestFenceOutput_ReadOnlyDriftExpiryRevocationRollbackAndUnrelatedClaim_C09_C12`; `adapter/nectere`: `TestVerifyStrictPinsAndSignedFixture_C04_C08_C12` | Shared guard waiters coalesce onto `1` repair, resume after rescan, fence stale read-only outputs; forged/mismatched handoff digests & unsupported verify levels rejected; live `vestigium/v1` revocation fails closed (`capability_missing`) while capable fake proves full `revocation` scenario. |
| **C13** | **PASS** | `integration/qualification`: `TestSubprocessLockContentionBothOrdersAndSIGKILLC13`, `TestConformanceC09C10C11C12AllSixGoldenScenarios`; `adapter/vestigium/observe`: `TestSchedulerLockCompetitionBothOrdersAndReadOnlyIsolation_C13`, `TestOfflinePlanAndRecheckPlanParity` | Real cross-process `<graph>.recheck.lock` contention verified in both acquisition orders + kernel flock release on child `SIGKILL`; missing `SchedulerLockCompat` blocks live compilation (`capability_missing`); offline plan parity verified without holding locks over agent calls. |
| **C14** | **PASS** | `integration/qualification`: `TestConformanceC14SecurityInjectionOverloadAndTelemetry`; `internal/authz`: `TestMatrixAuthorizer_SeparatedCapabilitiesAndC14`; `internal/engine`: `TestUnixSocketServerAuthAndLifecycleC14`, `TestOverloadDiskAndJournalThresholdsPreserveCompletionHeadroomC14C15`; `internal/admin`: `TestBoundedTelemetrySanitizationAndAlertsC14` | Forged internal topics, foreign namespaces, oversize envelopes (`>64KiB`), path-injection IDs, and over-depth loops fail closed; full journal (`overloaded`) & low disk (`disk_full`) preserve completion/cancel/pause headroom; bounded telemetry & sanitized audits leak zero secrets/raw payloads. |
| **C15** | **PASS** | `integration/qualification`: `TestConformanceC15BackupRestoreIncompatibleSchemaAndWatcherHandover`; `internal/admin`: `TestBackupVerifyAndPausedRestoreWithActiveHandlesAndGraphsC15`, `TestRestoreRejectsNewerSchemaAndInterruptedMigrationC15`, `TestWatcherAdoptionAndRollbackHandoverC13C15`; `cmd/eventum`: `TestCLIAdminBackupRestoreRedriveResolveMetricsC07C08C14C15` | Consistent offline SQLite backup + graph/epoch/registry/watermark manifest; paused restore with unresolved handles emits `0` spurious sends; newer schema (`user_version=99`) and interrupted migrations (`user_version=0` with tables) fail closed (`schema_incompatible`); safe watcher adoption and rollback handover verified. |
| **Randomized + Minimizer** | **PASS** | `integration/qualification`: `TestRandomizedScheduleInvariantsAndReplay` (`seeds {101, 202, 303, 404}`, 45 steps each), `TestDeltaDebuggingMinimizerShrinksFailingTrace` | Zero invariant violations (active cap, terminal immutability, single report, zero lost inputs, isolated replay equivalence); `ddmin` shrinks 32-step noisy trace to exact 3-step minimal reproducer. |
| **C16** | **OUT OF SCOPE (M4)** | Not enabled in local v1 (`E18` gated separately after `E17`) | Federation transport is disabled in local v1; M3 passage makes zero claim of M4 availability. |

---

## 4. Reproducible M3 Scale & Performance Baselines

Recorded via `go test -count=1 -v ./bench/...` (`TestScaleQualificationM3` in [bench_test.go](../bench/bench_test.go) calling `RunScaleQualification` in [scale.go](../bench/scale.go)) against real on-disk `modernc.org/sqlite v1.64.0` (`WAL` + `synchronous=FULL` + `foreign_keys=ON`) and a real 4-layer `1,000`-claim `vestigium` JSON DAG.

**Important:** These figures are measured single-host reference baselines established before making any SLO commitment (see [conformance.md](conformance.md)).

### Full M3 Profile (`10,000` Inputs · `100` Subscriptions · `1,000`-Claim DAG)

| Metric | Merged-Tree Full Run (`go test -v ./...`) | Uncontended Standalone Run (`go test -v ./bench/...`) |
| --- | --- | --- |
| Workload dimensions | `10,000` inputs, `100` subs, `1,000` claims, `10,000` matched deliveries | `10,000` inputs, `100` subs, `1,000` claims, `10,000` matched deliveries |
| Durable journal ingest (`synchronous=FULL`) | `32,733.62 ms` (`305.50 ops/s`) | `24,938.85 ms` (`400.98 ops/s`) |
| Fan-out across 100 subscriptions | `60,581.23 ms` (`165.07 matched_deliveries/s`) | `57,589.77 ms` (`173.64 matched_deliveries/s`) |
| Pure reducer decision throughput (`1,000` samples) | `1,768.67 ops/s` | `2,518.38 ops/s` |
| Decision lag `p50` / `p95` / `p99` | `425.23 us` / `1,141.94 us` / `2,418.30 us` | `289.69 us` / `582.24 us` / `1,207.73 us` |
| Durable timer scan+fire lag `p50` / `p95` / `p99` (`200` samples) | `3,943.58 us` / `6,754.20 us` / `8,560.51 us` | `3,143.19 us` / `6,232.81 us` / `9,485.23 us` |
| 1,000-claim Vestigium DAG build | `1,541.58 ms` | `1,637.15 ms` |
| 1,000-claim Vestigium DAG observe | `108.44 ms` | `216.79 ms` |
| 1,000-claim offline plan (`observe.PlanOffline`) | `0.165 ms` | `0.174 ms` |
| 1,000-claim selective reconcile (2x idempotent pass) | `2,152.19 ms` (`stale=99/1000`, `ready_frontier=9`) | `2,145.95 ms` (`stale=99/1000`, `ready_frontier=9`) |
| Peak heap allocated (`PeakHeapAllocBytes`) | `5.59 MiB` (`5,865,240 B`) | `7.07 MiB` (`7,409,344 B`) |
| SQLite DB / WAL / Total on-disk footprint | `14.19 MB` / `4.47 MB` / `18.66 MB` (`18,658,752 B`) | `14.19 MB` / `4.47 MB` / `18.66 MB` (`18,658,752 B`) |
| Cold reopen + `Engine.RecoverOnStartup` | `81.78 ms` | `84.10 ms` |

### Hard M3 Correctness Gates

| Gate | Requirement | Observed | Status |
| --- | --- | --- | --- |
| Lost acknowledged inputs (`lost_inputs`) | `0` | `0` | **PASS** |
| Unauthorized writes (`unauthorized_writes`) | `0` | `0` | **PASS** |
| Duplicate committed repairs (`duplicate_repairs`) | `0` | `0` | **PASS** |
| Bounded configured concurrency (`max_observed_active`) | `1..16` (`<= configured_active=16`) | `16` (32-run burst capped strictly at `16`) | **PASS** |
| Selective 1/10 branch propagation | `0 < stale < 500`, `ready_frontier > 0` | `stale=99/1000`, `ready_frontier=9` | **PASS** |

### Microbenchmark Smoke (`go test -count=1 -run=^$ -bench=... -benchtime=2x ./bench/...`)

* `BenchmarkObserveAndPlan1000ClaimDAG-24`: `285.93 ms/op`, `32.30 MB/op`, `406,717 allocs/op` (`105.96 ms/op` uncontended)
* `BenchmarkDecisionReducerThroughput-24` (100 decisions/op): `83.89 ms/op`, `440.0 p50_us`, `2,812 p99_us`, `11.12 MB/op` (`46.64 ms/op`, `321.4 p50_us`, `1,149 p99_us` uncontended)
* Reproducible full 10k benchmark command: `go test -count=1 -run=^$ -bench=BenchmarkScaleQualification10kInputs -benchtime=1x ./bench/...`

---

## 5. Least-Privilege CI Workflow

[ci.yml](../.github/workflows/ci.yml) enforces local v1 gates on `push` (`main`), `pull_request`, and `workflow_dispatch` with:

* **Zero write permissions & zero secrets:** top-level `permissions: {}` with job-scoped `permissions: { contents: read }`, `persist-credentials: false`, no `secrets.*`, and no tag/release automation.
* **Immutable pins:** `runs-on: ubuntu-24.04`, `actions/checkout` and `actions/setup-go` pinned by full 40-hex commit SHA, Go version loaded from [go.mod](../go.mod), `GOWORK: "off"`, and `GOFLAGS: "-mod=readonly"`.
* **Four isolated jobs:** `plan-and-static` (`plan/check.py`, `go mod verify`, `gofmt`, `go vet` across linux/`depcheck`/darwin/windows, `go build`), `test-and-race` (`go test -count=1 ./...` and `go test -race -count=1 ./...`), `test-cgo-disabled` (`CGO_ENABLED=0 go test -count=1 ./...`), and `fuzz-and-bench-smoke` (`-fuzztime=5s` across all 6 fuzzers plus benchmark smoke).

---

## 6. Explicit Capability Gaps & Unsupported Live Paths

Consistent with [compatibility.md](compatibility.md), live adapters report exact `ExecutorCapabilities` and `ClaimCapabilities` and fail closed rather than silently downgrading safety guarantees:

| Capability / Path | Live Status | Enforcement & Qualification Basis |
| --- | --- | --- |
| Vestigium live claim revocation (`Revoked` state, `Revoke` API) | **Unsupported** in `vestigium@v0.0.0-20261214010247-e5575d0e89dd` (`ClaimCapabilities.Revocation=false`) | Registries requiring live revocation fail closed (`capability_missing`). Full revocation & branch quarantine semantics are verified against `testkit.FakeClaimPort` (`revocation` scenario, `C12`). |
| Nectere `dag-ctl@1.25.0` receiver-side idempotent start & `LookupByKey` | **Unsupported** (`IdempotentStart=false`, `LookupByKey=false`) | Crashes between remote send and handle commit transition to `EffectUnknown`, retain active slots, block `redrive` (`dispatch_unknown`), and require verified operator `eventum resolve` (`C07`). |
| Nectere `dag-ctl@1.25.0` remote cancellation guarantee | **Best-effort only** (`CancelGuarantee=false`) | Eventum records cancel intent, preserves unresolved slot accounting, and rejects late output into cancelled runs (`C08`). |
| Nectere cryptographic DAG-node Nexum handoff verification | **Unavailable via public CLI/library** (`dag-ctl@1.25.0` has no public DAG-node handoff verifier) | Live targets requesting `verify: "accepted"` without an explicit `ProofVerifier` fail closed (`capability_missing`). Process exit / completion is never promoted to `accepted` (`C12`). |
| Irreversible target destination commit preconditions | **Unsupported** in default adapters (`SupportsPrecondition=false`) | Registries binding `effect_mode: "irreversible"` without precondition capability fail closed (`precondition_required`, `C12`). |
| Non-Unix scheduler lock compatibility & peer credentials | **Linux verified; non-Unix unverified at runtime** | `GOOS=darwin` and `GOOS=windows` pass `go vet ./...`, but live `<graph>.recheck.lock` parity (`O_NOFOLLOW` + `flock`) and Unix socket `SO_PEERCRED` are runtime-verified only on Linux; hosts lacking `SchedulerLockCompat` refuse live adoption (`C13`). |
| M4 two-peer Comlink federation (`C16`, `E18`) | **Disabled / not part of local v1** | Requires separate opt-in authorization, routing/disclosure/authority-transfer review, and `C16` verification (`E18`). |

---

## 7. Remaining Risks & Operational Caveats

1. **Per-subscription sequential fan-out scan cost (`O(subscriptions x events)`):** At `10,000` journal events across `100` subscriptions, full fan-out took `57.6s`–`60.6s` (`165`–`174 matched_deliveries/s`) because each subscription scans journal records in sequence order. Local v1 meets correctness gates with zero lost inputs, but workloads with higher subscription fan-out should add topic-indexed cursor scans before promising high-throughput SLOs.
2. **Single-writer SQLite `synchronous=FULL` fsync ceiling:** Observed durable ingest throughput is `305`–`401 ops/s` on local SSD under strict per-transaction durability (`WAL` + `synchronous=FULL`). Operators must configure `--max-journal-bytes` and `--min-disk-free` headroom thresholds on `eventum serve` to prevent disk exhaustion while preserving completion/cancellation headroom (`C14`, `C15`).
3. **Manual recovery on clock rollback & ambiguous external effects:** Wall-clock regression halts guarded dispatch and timers fail-closed (`clock_regression`) until trusted monotonic UTC time catches up (`C05`). Similarly, `EffectUnknown` and `apply_unknown` states intentionally hold slots or quarantine target claims until an operator runs `eventum resolve` with verified evidence (`C07`, `C11`).
4. **No automatic journal compaction in v1:** Per [operations.md](operations.md), local v1 retains journal and dedup keys indefinitely (`18.66 MB` for 10,000 events + 100 subscriptions + 1,000-claim maintenance state) so replay and idempotency remain exact; archival and truncation require explicit operator policy.
5. **Cross-OS runtime validation:** While pure-Go `CGO_ENABLED=0` and cross-platform `go vet` (`darwin`, `windows`) pass cleanly, live subprocess `SIGKILL`, `flock`, and `SO_PEERCRED` runtime behavior was executed on `linux/amd64` only.

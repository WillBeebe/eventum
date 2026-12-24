# Eventum: Agent Brief

> Durable graph-of-graphs orchestration and evidence-maintained knowledge for Catena (`github.com/WillBeebe/eventum`, newest tag `v0.3.0`, which Nectere 2.5.2 uses; Catena 1.0.1 uses `v0.1.0`).

## Core Semantics

Eventum separates two distinct operator intents in an explicit, operator-owned `eventum.registry/v1` JSON contract:

1. **React once per fact:** Durable event ingress (RFC 8785 JCS canonicalization + deduplication), parallel workflow steps, correlation joins, and UTC cron schedules (`skip`, `coalesce`, `catch_up`) with fail-closed `clock_regression` halts.
2. **Maintain a condition:** Selective frontier revalidation of a local `vestigium/v1` evidence DAG, `moving-input` stale-result supersession fencing, two-store `SIGKILL` recovery (`postimage_observed`), and `requires_fresh` workflow guards.

## The Thinking Loop & 15-Second Review Watch

- In Nectere 2, the thinking loop (`TurnLoop`, `internal/turnloop/*`) runs after every model turn (and five other triggers) without calling a model, committing its decision row, sorted `action_outbox` rows, and swarm cursor in one SQLite WAL transaction (`CommitDecisionAndOutbox`) before calling any actuator.
- Eventum (`reviewwatch` + `adapter/nectere/review_port.go`) runs **beside** the thinking loop inside `dag-runner` (`cmd/dag-runner/eventum_reconciler.go`), not inside it: a 15-second sweep over `<data>/eventum/reviewwatch.db`, reading pages of 128 events up to 4,096 retained events, falling back to `SnapshotReviews` on cursor gaps, and persisting conditional repair intents before `LookupRepair`.
- `reviewwatch` never blocks review submission or settlement; disable it with `NECTERE_DISABLE_EVENTUM_RECONCILER=1`. Since `v0.1.1` it skips the write when a sweep finds nothing, retires obligations from older generations, and has `PruneDecisionLogs`.

## Hard Architectural Boundaries

- **Single authority, pure Go, embedded SQLite WAL:** `CGO_ENABLED=0`, 5 direct dependencies (`modernc.org/sqlite v1.64.0`, `vestigium v0.1.0`, `nexum/v3 v3.10.0`, `mater v0.3.0`, `golang.org/x/sys v0.49.0`). Zero external broker, hosted service, model key, or GPU required.
- **Events carry data, never executable instructions:** Pipelines, verification rules, quotas, and budgets live strictly in the operator-owned registry.
- **Process completion is never evidence of acceptance:** Targets requiring `verify: "accepted"` fail closed unless an explicit `ProofVerifier` verifies the signed handoff.
- **Conformance scope:** Local v1 conformance gates `C01`–`C15` pass 15 of 15 (including real OS `SIGKILL` crash tests across all 11 `FaultPoint` boundaries plus cross-process `flock`). Gate `C16` (M4 two-peer Comlink federation, `adapter/comlink`) is an opt-in preview disabled by default (`Config.Enabled == false` fails closed with `unsupported` / `capability_missing`).
- **Memoria & Cogitamus remain strictly advisory:** Eventum's kernel has zero dependency on predictive memory or model routing. No independent security audit has been completed, and the independent two-person pilot is still outstanding.

## Quick Verification Commands

```sh
# Offline registry validation and 6-scenario golden trace simulation
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json

# Build and verify the static site (self-hosted fonts, live scenario digest parity)
go run ./site
go test -count=1 ./site

# Full conformance (C01-C15), crash, race, and pure-Go suites
go test -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...
```

## CLI Subcommands (19)

- **Validate & plan:** `validate`, `simulate`, `plan`
- **Daemon & ingress:** `serve`, `publish`, `pause`, `resume`
- **Inspect & replay:** `status`, `metrics`, `explain`, `replay`, `export-handles`
- **Recovery & admin:** `cancel`, `dead list`, `redrive`, `resolve`, `backfill`, `backup`, `restore`

## Documentation & Links

- Homepage: `https://eventum.fyi/` · Engineering: `https://eventum.fyi/engineering.html`
- Repository: `https://github.com/WillBeebe/eventum` · Newest tag: `https://github.com/WillBeebe/eventum/tree/v0.3.0`
- Thinking loop: `https://eventum.fyi/#loop` · `https://nectere.fyi/#loop`
- Qualification & Capability Gaps: `docs/qualification.md`, `docs/compatibility.md`, `docs/federation.md`

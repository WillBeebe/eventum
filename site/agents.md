# Eventum — Agent Brief

> Durable graph-of-graphs orchestration and evidence-maintained knowledge for Catena (`github.com/WillBeebe/eventum`).

## Core Semantics

Eventum separates two distinct operator intents in an explicit, operator-owned `eventum.registry/v1` JSON contract:

1. **React once per fact:** Durable event ingress (RFC 8785 JCS canonicalization + deduplication), parallel workflow steps, correlation joins, and UTC cron schedules (`skip`, `coalesce`, `catch_up`) with fail-closed `clock_regression` halts.
2. **Maintain a condition:** Selective frontier revalidation of a local `vestigium/v1` evidence DAG, `moving-input` stale-result supersession fencing, two-store `SIGKILL` recovery (`postimage_observed`), and `requires_fresh` workflow guards.

## Hard Architectural Boundaries

- **Single authority, pure Go, embedded SQLite WAL:** `CGO_ENABLED=0`, `modernc.org/sqlite v1.64.0` (`WAL` + `synchronous=FULL` + `foreign_keys=ON`), `vestigium`, `golang.org/x/sys`. Zero external broker, hosted service, model key, or GPU required.
- **Events carry data, never executable instructions:** Pipelines, verification rules, quotas, and budgets live strictly in the operator-owned registry.
- **Process completion is never evidence of acceptance:** Targets requiring `verify: "accepted"` fail closed unless an explicit `ProofVerifier` verifies the signed handoff.
- **Two-peer federation (`E18` / `C16`) is disabled by default:** `adapter/comlink` (`eventum.federation/v1`) is an opt-in local preview (`Enabled=false` fails closed with `capability_missing`).
- **Memoria & Cogitamus remain strictly advisory:** Eventum's kernel has zero dependency on predictive memory or model routing; any future advisory recommendation is recorded before use and can never confer permissions or overwrite evidence.

## Quick Verification Commands

```sh
# Offline registry validation and 6-scenario golden trace simulation
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json

# Full conformance (C01-C15), crash, race, and pure-Go suites
go test -count=1 ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...
```

## CLI Subcommands (19)

- **Validate & plan:** `validate`, `simulate`, `plan`
- **Daemon & ingress:** `serve`, `publish`, `pause`, `resume`
- **Inspect & replay:** `status`, `metrics`, `explain`, `replay`, `export-handles`
- **Recovery & admin:** `cancel`, `dead list`, `redrive`, `resolve`, `backfill`, `backup`, `restore`

## Documentation & Links

- Repository: `https://github.com/WillBeebe/eventum`
- Catena Collection: `https://catena.fyi/` · Atlas: `https://catena.fyi/eventum/`
- Vestigium Evidence DAG: `https://vestigium.fyi/` · Nectere: `https://nectere.fyi/` · Nexum: `https://nexum.fyi/`
- Qualification & Capability Gaps: `docs/qualification.md`, `docs/compatibility.md`, `docs/federation.md`

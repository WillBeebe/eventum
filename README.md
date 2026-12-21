<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Eventum" />
</p>

<h1 align="center">Eventum</h1>

<p align="center">
  <em>ē·ven·tum</em> (Lat. “event, outcome”) — <strong>The escapement.</strong><br />
  Durable SQLite WAL orchestration across restarts, crashes, and moving inputs.
</p>

<p align="center">
  <a href="https://eventum.fyi/">eventum.fyi</a> ·
  <a href="https://catena.fyi/eventum/">Catena Atlas</a> ·
  <a href="DESIGN.md">Design Spec</a> ·
  <a href="docs/runtime.md">Runtime</a> ·
  <a href="docs/vestigium.md">Vestigium Integration</a> ·
  <a href="docs/operations.md">Operations</a> ·
  <a href="docs/conformance.md">Conformance (C01–C15)</a> ·
  <a href="docs/qualification.md">Qualification Report</a> ·
  <a href="docs/federation.md">M4 Federation Preview</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-dark.svg" width="840" alt="Eventum dark header plate: The escapement — ochre industrial chronograph dial with ten teeth and signal red hand" />
  </picture>
</p>

---

> **Ten changes came in while you were away. How many jobs do you owe?**
>
> If you promised an audit for every change, ten.
>
> If you promised to keep the release assessment current, you owe one up-to-date answer.
>
> Now stop the process halfway through. Start it again. Eventum keeps track of which promise you made and what remains to be done.

**Eventum** (`github.com/WillBeebe/eventum`) is a local, single-authority Go library and daemon (`cmd/eventum`) for coordinating independent agent graphs and evidence-backed maintenance plans without a broker, hosted service, model API key, or standing coordinator.

> [!NOTE]
> **Catena Core Ecosystem · Local v1 Qualified (`E00`–`E17` · `M0`–`M3` · `C01`–`C15`) + Opt-In M4 Federation Preview (`E18` · `C16`, disabled by default)** · Go `1.26+` · Pure Go (`CGO_ENABLED=0`) · 3 direct dependencies (`modernc.org/sqlite`, `vestigium`, `golang.org/x/sys`). No release tag has been cut yet; live companion capability gaps fail closed and are documented in [`docs/qualification.md`](docs/qualification.md) and [`docs/compatibility.md`](docs/compatibility.md).

## Two Operator Semantics

Ten changes to a source repository can require ten independent audit reports, yet only **one** up-to-date refresh of a release assessment. An event log alone cannot infer which behavior an operator wants, so Eventum makes both explicit in an operator-owned [`eventum.registry/v1`](schemas/registry.v1.schema.json) file:

1. **React once per fact (Workflows, Joins & UTC Cron).** Publish a build fact once (or 100 times with shuffled JSON keys): Eventum deduplicates via RFC 8785 JCS canonicalization, starts `lint` and `test` in parallel, survives crashes and restarts, joins strictly by correlation key, and launches `report` exactly once when both accept.
2. **Maintain a condition (Selective Vestigium Repair & Guards).** Observe a [`vestigium/v1`](https://vestigium.fyi/) evidence DAG on disk. When `source` advances `7 → 8 → 9` mid-flight, Eventum schedules only the affected frontier (`check-build`, `check-compat`), marks stale rev-8 completions as **`superseded`** rather than applying them, leaves unrelated `cost` untouched at revision `1`, and holds guarded workflows (`requires_fresh`) until `assessment` is verified against current evidence.

```sh
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json
```

```json
{"case":"join",         "steps":7,"mismatches":null,"digest":"8cd6f3c31256cffc…"}
{"case":"moving-input", "steps":8,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"expiry",       "steps":4,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"revocation",   "steps":2,"mismatches":null,"digest":"d1a60561d8ad3c6e…"}
{"case":"after-write",  "steps":4,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"guard",        "steps":3,"mismatches":null,"digest":"73b131c796e2f8c4…"}
```

<sub>All six golden scenarios in [`examples/scenarios.json`](examples/scenarios.json) replay offline with `0` mismatches and deterministic `eventum.trace/v1` digests.</sub>

## Architecture & Engineering Blueprints

The repository ships a standalone static showcase and 4-plate interactive drafting board under [`site/`](site) (`index.html` with a live 6-scenario trace simulator + `engineering.html` with `DWG CAT-EVT-001` through `004` in Cyanotype, Vellum Diazo, Mechanics 1962, and Slate CAD themes, built offline via `go run ./site`):

| Blueprint / Subsystem | Verified Implementation & Invariants | Source |
| :--- | :--- | :--- |
| **`CAT-EVT-001` · Ingress, Journal & Pure Reducer** | RFC 8785 JCS canonicalization (`FuzzCanonicalizeJSON`), duplicate-key rejection, `SQLite WAL` + `synchronous=FULL` + `foreign_keys=ON`, deterministic pure reducer (`2,518 ops/s`, `p50 290 µs`), UTC cron misfire policies (`skip` / `coalesce` / `catch_up`) with `clock_regression` halt, fair `active`/`daily_starts` admission, outbox-before-dispatch | [`contract/jcs.go`](contract/jcs.go) · [`internal/store/store.go`](internal/store/store.go) · [`internal/reducer/reducer.go`](internal/reducer/reducer.go) · [`internal/timers/`](internal/timers) · [`internal/dispatch/`](internal/dispatch) |
| **`CAT-EVT-002` · Vestigium Selective Repair & Fencing** | Keeps event graph and evidence DAG strictly separate; observes `vestigium/v1` via `<graph>.recheck.lock` (`O_NOFOLLOW` + `flock`, never held across agent execution); `moving-input` supersession fencing; two-store crash recovery (`postimage_observed` after `SIGKILL` post-commit); `requires_fresh` workflow guards | [`internal/maintenance/planner.go`](internal/maintenance/planner.go) · [`adapter/vestigium/observe/`](adapter/vestigium/observe) · [`adapter/vestigium/apply/`](adapter/vestigium/apply) · [`internal/guards/`](internal/guards) |
| **`CAT-EVT-003` · Crash Matrix (`C01`–`C15`) & Scale** | Real OS `SIGKILL` subprocess crashes across journal, cursor, reducer, adapter-accept, lock-contention, and graph-commit boundaries; `1..LatestSeq` isolated prefix replay equality; `ddmin` trace minimizer (`32 → 3` steps); `264,404` fuzz executions across 6 targets (`0` panics) | [`integration/qualification/`](integration/qualification) · [`integration/maintenance/`](integration/maintenance) · [`bench/scale.go`](bench/scale.go) · [`internal/admin/`](internal/admin) |
| **`CAT-EVT-004` · M4 Two-Peer Federation (`C16`, Opt-In)** | Disabled by default (`Enabled=false` fails closed); isolated per-peer SQLite WAL (`EVF4`), Ed25519 `SignedFrame` (`eventum.federation/v1`), disclosure firewall (`ValidateFrameDisclosure`), transport `FederationAck` ≠ verified signed `receipt`, monotonic `hop_budget` (`A→B→C`), explicit `DrainForTransfer` + `TransferEpoch` | [`adapter/comlink/`](adapter/comlink) · [`integration/federation/`](integration/federation) · [`docs/federation.md`](docs/federation.md) |

## Measured Qualification Baselines (`M3` · `10k / 100 / 1k`)

Recorded in [`docs/qualification.md`](docs/qualification.md) on real on-disk `modernc.org/sqlite v1.64.0` (`WAL` + `synchronous=FULL`) and a 4-layer `1,000`-claim `vestigium` DAG (`go test -count=1 ./bench/...`):

| Measurement | Observed Baseline | Hard Gate |
| :--- | :--- | :--- |
| Conformance matrix (`C01`–`C15`) | **15/15 PASS** (`20/20` Go test packages pass under `-count=1`, `-race`, and `CGO_ENABLED=0`) | `0` lost inputs, `0` unauthorized writes, `0` duplicate repairs |
| Pure reducer decision throughput | **`2,518 ops/s`** (`p50 289.7 µs` · `p95 582.2 µs` · `p99 1.21 ms`) | Deterministic `1..LatestSeq` replay parity |
| 1,000-claim offline revalidation plan (`PlanOffline`) | **`0.174 ms`** (`stale=99/1000`, `ready_frontier=9`, unrelated branches untouched) | Selective 1/10 branch propagation |
| Durable journal ingest (`synchronous=FULL`, 10k events) | **`401 ops/s`** (`24.94 s` uncontended; `305.5 ops/s` under full-suite contention) | Zero lost acknowledged inputs across `SIGKILL` |
| Footprint & cold recovery | **`5.59–7.07 MiB`** peak heap · **`18.66 MB`** SQLite + WAL · **`81.8–84.1 ms`** cold reopen | Bounded telemetry & disk headroom (`--min-disk-free`) |
| Fuzz smoke (`6` targets, `-fuzztime=2s`) | **`264,404` executions** (`0` panics / failures) | JCS, event codec, cron, registry compiler, reducer |

## Boundaries Within Catena

| Component | Owns | Explicitly Does Not Own |
| :--- | :--- | :--- |
| **Eventum** *(this repo)* | Durable journal, subscriptions, UTC schedules, correlation joins, admission quotas, outbox retries, operator history, and dispatch decisions | Evidence truth, agent selection inside a graph, secret storage, or dynamic untrusted code execution |
| **[Vestigium](https://vestigium.fyi/)** | Claims, revisions, dependency snapshots, expiry, provenance, revocation semantics, and topological revalidation order (zero Eventum import) | Workflow subscriptions, timers, retries, or dispatch queues |
| **[Nectere](https://nectere.fyi/)** | Execution of registered graphs, multi-host swarms, leased workspaces, and witness collection | Cross-graph durable subscriptions or long-lived evidence maintenance schedules |
| **[Nexum](https://nexum.fyi/)** | Cryptographic agreement acceptance, leases, Accords, and offline-verifiable handoffs (`accepted` ≠ eternal freshness) | Time-triggered re-evaluation or event correlation |
| **[Comlink](https://comlink.fyi/)** | Encrypted peer transport for opt-in M4 federation envelopes (`E18` preview; disabled by default) | Home workflow authority or shared cross-host database state |
| **[Memoria](https://fari.fyi/memoria/) & [Cogitamus](https://cogitamus.fyi/)** | Strictly advisory, content-addressed SHA-256 count snapshots & recommendations recorded before use (future optional adapters; zero kernel dependency) | Permissions, verification gates, or overwriting evidence |

## Quickstart & CLI Reference

Requires Go `1.26+` (no hosted service, model key, or CGO required):

```sh
# 1. Validate the example registry and run all 6 deterministic golden scenarios
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json

# 2. Run the full test suite (pure Go, race detector, and static site checks)
go test -count=1 ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...

# 3. Build and preview the static website + 4-theme engineering blueprints locally
go run ./site
python3 -m http.server 8090 --bind 127.0.0.1 --directory site/dist
```

<details>
<summary><strong>All 19 <code>eventum</code> CLI subcommands &amp; explicit live capability boundaries</strong></summary>

- **Validation & planning:** `validate`, `simulate`, `plan`
- **Daemon & ingress:** `serve`, `publish`, `pause`, `resume`
- **Inspection & replay:** `status`, `metrics`, `explain`, `replay`, `export-handles`
- **Operator recovery & maintenance:** `cancel`, `dead list`, `redrive`, `resolve`, `backfill`, `backup`, `restore`

**Fail-closed live companion boundaries (see [`docs/compatibility.md`](docs/compatibility.md) & [`docs/qualification.md`](docs/qualification.md)):**
- Live `vestigium@v0.0.0-20261214010247-e5575d0e89dd` does not expose `Revoke` (`ClaimCapabilities.Revocation=false`); registries requiring live revocation fail closed with `capability_missing` (full revocation semantics are verified with `testkit.FakeClaimPort`).
- Live `dag-ctl@1.25.0` does not provide receiver-side idempotent start, `LookupByKey`, guaranteed remote cancel, or a public CLI DAG-node Nexum handoff verifier; Eventum refuses silent fallback and requires explicit verified `ProofVerifier` / operator `eventum resolve`.
- M4 two-peer federation (`adapter/comlink`) is strictly opt-in (`Enabled=false` by default) and requires a dedicated live Comlink transport binding plus completion of the security checklist in [`docs/federation.md`](docs/federation.md).

</details>

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| [`cmd/eventum/`](cmd/eventum) | Local CLI and Unix-socket daemon (`19` subcommands, `SO_PEERCRED` auth, headroom guards). |
| [`contract/`](contract) | Frozen v1 ports, RFC 8785 JCS canonicalization, deterministic key vectors, reason codes, and clock interface. |
| [`internal/`](internal) | `store` (SQLite WAL), `router`, `reducer`, `timers`, `dispatch`, `maintenance`, `guards`, `authz`, `admin`, `engine`, `registry`, `testkit`. |
| [`adapter/`](adapter) | `vestigium/observe`, `vestigium/apply`, `nectere`, and opt-in M4 preview `comlink`. |
| [`integration/`](integration) & [`bench/`](bench) | `C01`–`C16` conformance, real `SIGKILL` subprocess crash tests, `ddmin` minimizer, and `10k / 100 / 1k` scale qualification. |
| [`schemas/`](schemas) & [`examples/`](examples) | JSON Schemas (`event`, `registry`, `scenarios`, `trace`, `federation`) and offline golden fixtures. |
| [`site/`](site) & [`vercel.json`](vercel.json) | Zero-dependency Go static site (`index.html`, `engineering.html`, `agents.md`) ready for repo-root Vercel auto-deploy. |
| [`DESIGN.md`](DESIGN.md) · [`docs/`](docs) | Full specification ([runtime](docs/runtime.md), [vestigium](docs/vestigium.md), [operations](docs/operations.md), [conformance](docs/conformance.md), [qualification](docs/qualification.md), [compatibility](docs/compatibility.md), [federation](docs/federation.md)). |

---

<p align="center">
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://vestigium.fyi/">Vestigium</a> ·
  <a href="https://catena.fyi/engineering.html">Blueprints</a>
</p>

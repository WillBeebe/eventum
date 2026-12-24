<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" alt="Eventum. A black clock wheel with numbered teeth, one of them red, and the number 10 at its centre." />
  </picture>
</h1>

<p align="center">
  <em>ē·ven·tum</em> (Lat. “event, outcome”): <strong>The escapement.</strong><br />
  It remembers what you promised, and what’s left to do, even when the power goes out.
</p>

<p align="center">
  <a href="https://eventum.fyi/">Overview</a> ·
  <a href="https://eventum.fyi/engineering.html">Engineering</a> ·
  <a href="https://eventum.fyi/#loop">The Thinking Loop</a> ·
  <a href="https://github.com/WillBeebe/eventum/tree/v0.3.0">Tag v0.3.0</a> ·
  <a href="DESIGN.md">Design Spec</a> ·
  <a href="docs/runtime.md">Runtime</a> ·
  <a href="docs/vestigium.md">Vestigium Integration</a> ·
  <a href="docs/operations.md">Operations</a> ·
  <a href="docs/conformance.md">Conformance (C01–C15)</a> ·
  <a href="docs/qualification.md">Qualification Report</a> ·
  <a href="docs/federation.md">M4 Federation Preview (C16)</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="https://catena.fyi/">Catena</a>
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
> **Catena Core Ecosystem · Local v1 Qualified (`E00`–`E17` · `M0`–`M3` · `C01`–`C15` 15/15 PASS) + Opt-In M4 Federation Preview (`E18` · `C16`, disabled by default)** · Newest tag [`v0.3.0`](https://github.com/WillBeebe/eventum/tree/v0.3.0), with no GitHub release yet. Nectere 2.5.2 uses it too. Catena 1.0.1 uses [`v0.1.0`](https://github.com/WillBeebe/eventum/tree/v0.1.0) · Go `1.26+` · Pure Go (`CGO_ENABLED=0`) · 4 direct dependencies (`modernc.org/sqlite`, `vestigium`, `nexum/v3`, `golang.org/x/sys`). No independent security audit has been completed, and the independent two-person pilot is still outstanding. Live companion capability gaps fail closed and are documented in [`docs/qualification.md`](docs/qualification.md) and [`docs/compatibility.md`](docs/compatibility.md).

## Two Operator Semantics

Ten changes to a source repository can require ten independent audit reports, yet only **one** up-to-date refresh of a release assessment. An event log alone cannot infer which behavior an operator wants, so Eventum makes both explicit in an operator-owned [`eventum.registry/v1`](schemas/registry.v1.schema.json) file:

1. **React once per fact (Workflows, Joins & UTC Cron).** Publish a build fact once (or 100 times with shuffled JSON keys): Eventum deduplicates via RFC 8785 JCS canonicalization, starts `lint` and `test` in parallel, survives crashes and restarts, joins strictly by correlation key, and launches `report` exactly once when both accept.
2. **Maintain a condition (Selective Vestigium Repair & Guards).** Observe a [`vestigium/v1`](https://vestigium.fyi/) evidence DAG on disk. When `source` advances `7 → 8 → 9` mid-flight, Eventum schedules only the affected frontier (`check-build`, `check-compat`), marks stale rev-8 completions as **`superseded`** rather than applying them, leaves unrelated `cost` untouched at revision `1`, and holds guarded workflows (`requires_fresh`) until `assessment` is verified against current evidence.

```sh
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json
```

The command prints the full trace as JSON. In short:

```json
{"case":"join",         "steps":7,"mismatches":null,"digest":"8cd6f3c31256cffc…"}
{"case":"moving-input", "steps":8,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"expiry",       "steps":4,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"revocation",   "steps":2,"mismatches":null,"digest":"d1a60561d8ad3c6e…"}
{"case":"after-write",  "steps":4,"mismatches":null,"digest":"74234e98afe7498f…"}
{"case":"guard",        "steps":3,"mismatches":null,"digest":"73b131c796e2f8c4…"}
```

<sub>All six golden scenarios in [`examples/scenarios.json`](examples/scenarios.json) replay offline with `0` mismatches and deterministic `eventum.trace/v1` digests.</sub>

## The thinking loop, and the watch beside it

When an agent finishes a turn, [Nectere 2](https://nectere.fyi/#loop) stops to think. Plain rules decide what happens next, not another model, and the decision is saved before anything is done about it. Eventum doesn’t do that thinking. It keeps watch over the reviews next to it. Every 15 seconds it looks for one that got stuck, or an update it never heard about. If the watch itself stops, reviews carry on without it. [Try to make it miss one](https://eventum.fyi/#loop).

In detail: the loop (`TurnLoop`) commits its decision row, sorted `action_outbox` rows and swarm cursor in one SQLite WAL transaction before acting. Eventum adds [`reviewwatch/`](reviewwatch) and [`adapter/nectere/review_port.go`](adapter/nectere/review_port.go), which run **beside** the thinking loop inside `dag-runner` on a 15-second sweep over `<data>/eventum/reviewwatch.db` (pages of 128 events up to 4,096 retained events, `SnapshotReviews` on cursor gaps, conditional slot repair, and crash recovery). It never blocks review submission or settlement, and can be disabled with `NECTERE_DISABLE_EVENTUM_RECONCILER=1`. `v0.1.1` skips the write when a sweep finds nothing, retires obligations from older generations, and adds `PruneDecisionLogs`. See [the two side by side](https://eventum.fyi/engineering.html#loop).

## Architecture & Engineering Guide

The repository ships a standalone static site under [`site/`](site) built offline with pure Go (`go run ./site`): a plain-language [homepage](https://eventum.fyi/) (a clock you can stop, the 15-second review watch, six bad days to step through, the tests, and a note for your agent) and a deep [engineering page](https://eventum.fyi/engineering.html) with self-hosted fonts and 26 source-cited notes:

| Section / Subsystem | Verified Implementation & Invariants | Source |
| :--- | :--- | :--- |
| **`CAT-EVT-001` · Ingress, Journal & Pure Reducer** | RFC 8785 JCS canonicalization (`FuzzCanonicalizeJSON`), duplicate-key rejection, `SQLite WAL` + `synchronous=FULL` + `foreign_keys=ON`, deterministic pure reducer (`2,518 ops/s`, `p50 290 µs`), UTC cron misfire policies (`skip` / `coalesce` / `catch_up`) with `clock_regression` halt, fair `active`/`daily_starts` admission, outbox-before-dispatch | [`contract/jcs.go`](contract/jcs.go) · [`internal/store/store.go`](internal/store/store.go) · [`internal/reducer/reducer.go`](internal/reducer/reducer.go) · [`internal/timers/`](internal/timers) · [`internal/dispatch/`](internal/dispatch) |
| **`CAT-EVT-002` · Vestigium Selective Repair & Fencing** | Keeps event graph and evidence DAG strictly separate; observes `vestigium/v1` via `<graph>.recheck.lock` (`O_NOFOLLOW` + `flock`, never held across agent execution); `moving-input` supersession fencing; two-store crash recovery (`postimage_observed` after `SIGKILL` post-commit); `requires_fresh` workflow guards | [`internal/maintenance/planner.go`](internal/maintenance/planner.go) · [`adapter/vestigium/observe/`](adapter/vestigium/observe) · [`adapter/vestigium/apply/`](adapter/vestigium/apply) · [`internal/guards/`](internal/guards) |
| **`CAT-EVT-003` · Crash Matrix (`C01`–`C15`) & Scale** | Real OS `SIGKILL` subprocess crashes across all 11 `FaultPoint` boundaries (`before_append`..`after_apply_recorded`, including `after_sending_before_handle` and `after_accept_before_handle`) plus cross-process `flock` contention; `1..LatestSeq` isolated prefix replay equality; `ddmin` minimizer (`32 → 3` steps); `264,404` fuzz runs across 6 targets (`0` panics) | [`contract/types.go`](contract/types.go) · [`integration/qualification/`](integration/qualification) · [`integration/maintenance/`](integration/maintenance) · [`bench/scale.go`](bench/scale.go) · [`internal/admin/`](internal/admin) |
| **`CAT-EVT-004` · M4 Two-Peer Federation (`C16`, Opt-In)** | Disabled by default (`Enabled=false` fails closed); isolated per-peer SQLite WAL (`EVF4`), Ed25519 `SignedFrame` (`eventum.federation/v1`), disclosure firewall (`ValidateFrameDisclosure`), transport `FederationAck` ≠ verified signed `receipt`, monotonic `hop_budget` (`A→B→C`), explicit `DrainForTransfer` + `TransferEpoch` | [`adapter/comlink/`](adapter/comlink) · [`integration/federation/`](integration/federation) · [`docs/federation.md`](docs/federation.md) |

## Measured Qualification Baselines (`M3` · `10k / 100 / 1k`)

Recorded in [`docs/qualification.md`](docs/qualification.md) on real on-disk `modernc.org/sqlite v1.64.0` (`WAL` + `synchronous=FULL`) and a 4-layer `1,000`-claim `vestigium` DAG (`go test -count=1 ./bench/...`):

| Measurement | Observed Baseline | Hard Gate |
| :--- | :--- | :--- |
| Conformance matrix (`C01`–`C15`) | **15/15 PASS** (plus opt-in preview `C16`, disabled by default; 20 test packages at M3 qualification, 43 Go packages in current tree) | `0` lost inputs, `0` unauthorized writes, `0` duplicate repairs |
| Pure reducer decision throughput | **`2,518 ops/s`** (`p50 289.7 µs` · `p95 582.2 µs` · `p99 1.21 ms`) | Deterministic `1..LatestSeq` replay parity |
| 1,000-claim offline revalidation plan (`PlanOffline`) | **`0.174 ms`** (`stale=99/1000`, `ready_frontier=9`, unrelated branches untouched) | Selective 1/10 branch propagation |
| Durable journal ingest (`synchronous=FULL`, 10k events) | **`401 ops/s`** (`24.94 s` uncontended; `305.5 ops/s` under full-suite contention) | Zero lost acknowledged inputs across `SIGKILL` |
| Footprint & cold recovery | **`5.59–7.07 MiB`** peak heap · **`18.66 MB`** SQLite + WAL · **`81.8–84.1 ms`** cold reopen | Bounded telemetry & disk headroom (`--min-disk-free`) |
| Fuzz smoke (`6` targets, `-fuzztime=2s`) | **`264,404` executions** (`0` panics / failures) | JCS, event codec, cron, registry compiler, reducer |

## Boundaries Within Catena

| Component | Owns | Explicitly Does Not Own |
| :--- | :--- | :--- |
| **Eventum** *(this repo)* | Durable journal, subscriptions, UTC schedules, correlation joins, admission quotas, outbox retries, `reviewwatch` observer, operator history, and dispatch decisions | Evidence truth, agent selection inside a graph, secret storage, or dynamic untrusted code execution |
| **[Vestigium](https://vestigium.fyi/)** | Claims, revisions, dependency snapshots, expiry, provenance, revocation semantics, and topological revalidation order (zero Eventum import) | Workflow subscriptions, timers, retries, or dispatch queues |
| **[Nectere](https://nectere.fyi/)** | Execution of registered graphs, multi-host swarms, leased workspaces, TurnLoop reasoning, and witness collection | Cross-graph durable subscriptions or long-lived evidence maintenance schedules |
| **[Nexum](https://nexum.fyi/)** | Cryptographic agreement acceptance, leases, Accords, and offline-verifiable handoffs (`accepted` ≠ eternal freshness) | Time-triggered re-evaluation or event correlation |
| **[Fari](https://fari.fyi/)** | Typed message grammar, policy rules (`policy.fari`), and bounded four-track timelines | Durable SQLite journaling, cron scheduling, or external workflow orchestration |
| **[Comlink](https://comlink.fyi/)** | Encrypted peer transport for opt-in M4 federation envelopes (`E18` preview; disabled by default) | Home workflow authority or shared cross-host database state |
| **[Memoria](https://fari.fyi/memoria/) & [Cogitamus](https://cogitamus.fyi/)** | Strictly advisory, content-addressed SHA-256 count snapshots & recommendations recorded before use (zero Eventum kernel dependency) | Permissions, verification gates, or overwriting evidence |

## Quickstart & CLI Reference

Requires Go `1.26+` (no hosted service, model key, or CGO required):

```sh
# 1. Validate the example registry and run all 6 deterministic golden scenarios
go run ./cmd/eventum validate --registry examples/registry.json --offline
go run ./cmd/eventum simulate --cases examples/scenarios.json

# 2. Build and test the static website locally
go run ./site
go test -count=1 ./site

# 3. Run the full test suite (pure Go, race detector, and static site checks)
go test -count=1 ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...

# 4. Preview site/dist locally
python3 -m http.server 8090 --bind 127.0.0.1 --directory site/dist
```

<details>
<summary><strong>All 19 <code>eventum</code> CLI subcommands &amp; explicit live capability boundaries</strong></summary>

- **Validation & planning:** `validate`, `simulate`, `plan`
- **Daemon & ingress:** `serve`, `publish`, `pause`, `resume`
- **Inspection & replay:** `status`, `metrics`, `explain`, `replay`, `export-handles`
- **Operator recovery & maintenance:** `cancel`, `dead list`, `redrive`, `resolve`, `backfill`, `backup`, `restore`

**Fail-closed live companion boundaries (see [`docs/compatibility.md`](docs/compatibility.md) & [`docs/qualification.md`](docs/qualification.md)):**
- Live `vestigium/v1` does not expose `Revoke` (`ClaimCapabilities.Revocation=false`); registries requiring live revocation fail closed with `capability_missing` (full revocation semantics are verified with `testkit.FakeClaimPort`).
- Live `dag-ctl@1.25.0` does not provide receiver-side idempotent start, `LookupByKey`, guaranteed remote cancel, or a public CLI DAG-node Nexum handoff verifier; Eventum refuses silent fallback and requires explicit verified `ProofVerifier` / operator `eventum resolve`.
- M4 two-peer federation (`adapter/comlink`) is strictly opt-in (`Enabled=false` by default) and requires a dedicated live Comlink transport binding plus completion of the security checklist in [`docs/federation.md`](docs/federation.md).

</details>

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| [`cmd/eventum/`](cmd/eventum) | Local CLI and Unix-socket daemon (`19` subcommands, `SO_PEERCRED` auth, headroom guards). |
| [`contract/`](contract) | Frozen v1 ports, RFC 8785 JCS canonicalization, deterministic key vectors, reason codes, and clock interface. |
| [`reviewwatch/`](reviewwatch) | Durable 15-second review obligation observer and conditional slot repair engine (since `v0.1.0`). |
| [`internal/`](internal) | `store` (SQLite WAL), `router`, `reducer`, `timers`, `dispatch`, `maintenance`, `guards`, `authz`, `admin`, `engine`, `registry`, `testkit`. |
| [`adapter/`](adapter) | `vestigium/observe`, `vestigium/apply`, `vestigium/signed`, `nectere` (executor + review port), and opt-in M4 preview `comlink`. |
| [`integration/`](integration) & [`bench/`](bench) | `C01`–`C15` local conformance, `C16` opt-in federation preview, real `SIGKILL` subprocess crash tests, `ddmin` minimizer, and `10k / 100 / 1k` scale qualification. |
| [`schemas/`](schemas) & [`examples/`](examples) | JSON Schemas (`event`, `registry`, `scenarios`, `trace`, `federation`) and offline golden fixtures. |
| [`site/`](site) & [`vercel.json`](vercel.json) | Zero-dependency Go static site (`index.html`, `engineering.html`, `agents.md`, self-hosted `fonts/`) ready for repo-root Vercel auto-deploy. |
| [`DESIGN.md`](DESIGN.md) · [`docs/`](docs) | Full specification ([runtime](docs/runtime.md), [vestigium](docs/vestigium.md), [operations](docs/operations.md), [conformance](docs/conformance.md), [qualification](docs/qualification.md), [compatibility](docs/compatibility.md), [federation](docs/federation.md)). |

---

<p align="center">
  <a href="https://eventum.fyi/">Overview</a> ·
  <a href="https://eventum.fyi/engineering.html">Engineering</a> ·
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://cogitamus.fyi/">Cogitamus</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/memoria/">Memoria</a>
</p>

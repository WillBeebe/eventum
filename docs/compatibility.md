# Eventum · Companion Compatibility Baseline (E00)

This document records the verified dependency pins, inspected public APIs, CLI surfaces, and explicit capability gaps established at `E00` for [DESIGN.md](../DESIGN.md), [runtime.md](runtime.md), [vestigium.md](vestigium.md), [operations.md](operations.md), and [conformance.md](conformance.md).

No `internal/` packages from companion repositories (`nectere`, `nexum`, `vestigium`) are imported by Eventum. Package `contract` builds with 100% pure Go standard library dependencies; pinned external module checksums are retained in [go.mod](../go.mod) and [go.sum](../go.sum) via `//go:build depcheck`.

## 1. Pinned Runtime and Module Baseline

| Component | Pinned Version | Verification Basis | Notes |
| --- | --- | --- | --- |
| Go language directive | `go 1.26.0` | `go.mod` (tested with `go1.27.4 linux/amd64`) | Pure Go builds verified with `CGO_ENABLED=0` and `-race` |
| SQLite driver | `modernc.org/sqlite v1.64.0` | Cached in `GOMODCACHE`, verified with `go vet -tags depcheck` | Pure Go `database/sql` driver, no CGo required |
| Evidence graph library | `github.com/WillBeebe/vestigium v0.0.0-20261214010247-e5575d0e89dd` | `go doc github.com/WillBeebe/vestigium` | Public Go API only (`SchemaVersion = "vestigium/v1"`) |
| POSIX locking / peer cred | `golang.org/x/sys v0.49.0` | Cached in `GOMODCACHE`, `unix.Flock` / `O_NOFOLLOW` | Scheduler lock compatibility and Unix socket peer checks |
| RFC 8785 JCS canonicalizer | In-module `contract` (pure stdlib) | RFC 8785 §3.2.2.2 & §3.2.3 unit + fuzz tests | Zero third-party codec dependencies |
| Local Nectere CLI | `dag-ctl 1.25.0` | Installed local `dag-ctl` binary (`$DAG_CTL`) | Invoked via safe `exec.CommandContext` argv, never a shell |

## 2. Capability Matrix (Live vs. Fake vs. Unavailable)

Eventum enforces fail-closed capability negotiation. A fake adapter in `internal/testkit` exercises every invariant in CI, while live adapters report exact `ExecutorCapabilities` and `ClaimCapabilities` and refuse activation (`capability_missing` / `unsupported`) whenever a required safety guarantee is absent.

| Capability | Live Status | Fake (`testkit`) | Unavailable / Fail-Closed Impact |
| --- | --- | --- | --- |
| Embedded SQLite WAL, `synchronous=FULL`, FK, backup (`modernc.org/sqlite v1.64.0`) | **Live** | **Live (temp dir SQLite)** | None; refuses incompatible future schema versions |
| Vestigium explicit-time graph load, `RevalidationQueue(now)`, `StaleAt`, `SummaryAt`, `Provenance` | **Live** | **Fake** | None; read-only planning works offline without locks |
| Vestigium short cross-process writer lock (`vestigium.Update`, `.<base>.lock`, `flock(LOCK_EX)`, `O_NOFOLLOW`) | **Live** | **Fake** | `Update` calls `OpenOrCreate` internally; Eventum E12 MUST reject missing/empty graphs before and inside the callback so recovery never creates an empty file |
| Vestigium scheduler lock compatibility (`<graph>.recheck.lock`, `O_NOFOLLOW`, `flock(LOCK_EX\|LOCK_NB)`) | **Live (Unix)** | **Fake** | Verified against `dag-ctl recheck` convention; non-Unix platforms without proven lock parity refuse live adoption (`capability_missing`) |
| Vestigium claim revocation (`Revoked` state, `Revoke` API, `ReasonRevoked`) | **Unavailable** | **Fake (full revocation + branch quarantine)** | Absent in `vestigium@v0.0.0-20261214010247-e5575d0e89dd` (`vestigium/v1`); `ClaimCapabilities.Revocation = false`. Graphs requiring live revocation (`require_revocation: true`) fail closed with `capability_missing` |
| Vestigium persisted graph ID / epoch metadata | **Unavailable in file format** | **Fake** | `PersistedGraph` contains only `schema` and `claims`; Eventum tracks `(namespace, graph_id, graph_epoch)` and identity pins in SQLite |
| Nectere `dag-ctl run`, `status --json`, `cancel`, `runs`, `list --json`, `validate` | **Live (CLI)** | **Fake (scripted)** | Requires authenticated local `dag-runner` sidecar; never invoked in CI unit/conformance runs |
| Nectere `dag-ctl recheck --plan` offline comparison oracle | **Live (CLI, offline)** | **Fake** | Read-only comparison oracle for E09/E14 plan parity; never used as an execution engine alongside Eventum |
| Nectere receiver-side idempotent start / `Lookup(effectKey)` | **Unavailable** | **Fake (both idempotent and non-idempotent modes)** | `dag-ctl run` (`POST /api/runs`) accepts only `pipeline_id`/`pipeline_path`, `inputs`, `workspace_uris` — no request/effect key and no lookup-by-key endpoint. `IdempotentStart = false`, `LookupByKey = false`. Ambiguous sends enter `unknown`, hold slots, and require operator reconciliation |
| Nectere remote cancellation guarantee | **Unavailable (best-effort only)** | **Fake (configurable)** | `dag-ctl cancel <run_id>` requests best-effort cancellation (`CancelGuarantee = false`). Eventum tracks unresolved handles and rejects late output into cancelled runs |
| Nectere cryptographic DAG-node Nexum handoff verification | **Unavailable via public CLI/library** | **Fake + offline signed fixture** | `dag-ctl status <run_id> --json` exposes node status/outcome/output/handoff fields for structural & SHA-256 checks, but `nexumledger.VerifyUpstreamInput` is internal to `nectere` and `dag-ctl` has no standalone DAG-node handoff verification command (only `dag-ctl swarm verify <swarm_id>` for swarms). Live targets requiring `verify: "accepted"` without a verified handoff proof surface remain gated (`capability_missing`); process completion is NEVER promoted to `accepted` |
| Irreversible target destination commit precondition | **Unavailable in default adapters** | **Fake (configurable)** | `SupportsPrecondition = false` on live `dag-ctl`; registries binding `effect_mode: "irreversible"` without a precondition-capable adapter fail closed (`precondition_required`) |
| Comlink two-peer federation (`E18`, M4 preview) | **Unavailable in v1 (M0–M3)** | **Local two-peer test transport (M4 only)** | Opt-in preview gated separately after `E17`; disabled by default in M0–M3 |

## 3. Inspected Public APIs

### 3.1 `github.com/WillBeebe/vestigium@v0.0.0-20261214010247-e5575d0e89dd`

Verified via `go doc github.com/WillBeebe/vestigium`:

* Constants & errors: `SchemaVersion` (`"vestigium/v1"`), `ReasonExpired`, `ReasonUpstreamRevised`, `ReasonUpstreamExpired`, `ReasonUpstreamStale`, `ErrInvalidInput`, `ErrInvalidTime`, `ErrDuplicateClaim`, `ErrClaimNotFound`, `ErrMissingReference`, `ErrCycle`, `ErrUnsupportedSchema`, `ErrCorruptGraph`.
* Graph lifecycle & inspection: `New()`, `Load(path)`, `OpenOrCreate(path)`, `Save(path, g)`, `Update(path, fn)`, `MarshalJSONGraph(g)`, `UnmarshalJSONGraph(data)`.
* Graph methods: `Len()`, `Clone()`, `Get(id)`, `List()`, `Add(ClaimInput, now)`, `Revise(ClaimRevision, now)`, `Validate()`, `RevalidationQueue(now)`, `StaleAt(now)`, `SummaryAt(now)`, `Provenance(id, now)`.
* Digest helpers: `DigestBytes`, `DigestString`, `DigestFile`, `NormalizeSHA256`.
* Locking behavior: `Save` and `Update` acquire an in-process mutex plus `flock(LOCK_EX)` on `.<base>.lock` in the canonical parent directory using `O_NOFOLLOW` (rejecting symlinks), write a temp file, `Sync`, `Rename`, and sync the parent directory.
* Confirmed gaps in this version: no claim revocation field or API, no graph-level epoch/identity header, and `Update` falls back to `OpenOrCreate` when a file is absent (mitigated by Eventum checking file existence before `Update` and rejecting missing targets inside the callback).

### 3.2 Local `dag-ctl 1.25.0` CLI

Verified via installed `dag-ctl` CLI:

* `dag-ctl run <pipeline_id_or_path> [--input k=v] [--workspace uri] [--wait] [--json]` — starts a run via `POST /api/runs`, prints `{"run":{"run_id":...,"status":...}}`. No idempotency key flag.
* `dag-ctl status <run_id> [--json]` — returns `GET /api/runs/<run_id>` JSON snapshot (`run.status`, `run.nodes`).
* `dag-ctl cancel <run_id>` — sends `POST /api/runs/<run_id>/cancel` (best-effort).
* `dag-ctl recheck --graph FILE --bindings FILE --plan` — offline read-only plan (`agent-report/v1` JSON), no sidecar call or graph writes.
* `dag-ctl recheck --graph FILE --bindings FILE [--watch]` — acquires `<graph>.recheck.lock` via `open(..., O_RDWR|O_CREAT|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW, 0600)` + `flock(fd, LOCK_EX|LOCK_NB)`. Separate from Vestigium's short writer lock `.<base>.lock`.

## 4. Frozen Key Derivation Test Vectors (`contract`)

All stable keys hash the UTF-8 RFC 8785 (JCS) canonical JSON array `[domain, components...]` with SHA-256 (lowercase hex). Pinned in `contract/keys_test.go`:

| Vector | Canonical Input / Rule | Pinned SHA-256 Hex |
| --- | --- | --- |
| `event` (`demo`) | `["event","demo","builds","build-42-accepted"]` | `815c4c5c41ae448db9c4463d4577564aef3fbe40e863fcfc6483e3b5c81e8f8f` |
| `event` (`other`) | `["event","other","builds","build-42-accepted"]` | `c014dabd3a68858881aeb4cc473a7e6d03b845329454d5701df690ad34022435` |
| `delivery` | `["delivery","<event_demo>","audit",1]` | `c6a1c4b57f5e17a2652deeeca03dfce76cd3288ba26f44929e4a4da2c24e42ae` |
| `run` | `["run","demo","audit",1,"<delivery>"]` | `3b0a33d56578fbfbf636bac1f4aa3338995c01eecec63a594fd18044d76103ef` |
| `effect` | `["effect","<run>","lint",0,"lint",1]` | `9e0248fada3b1a5c10a49c9ba35c83e82bcdaf6f3908bf5e76e48f65dd1776f7` |
| `occurrence` | `["occurrence","demo","daily",1,"2030-01-01T09:00:00Z"]` | `5b413d9add9f953f3068c3a0ba4c9730e6c2853e5ab35addda5a1c82d6af3cb5` |
| `snapshot` (`build` + `source`) | `["snapshot","release",1,"build",[<sorted build,source pins>]]` | `1fda565bc6d16e7eefcb1e6feded4cbef987526bf7fee91471cfd6f1a4b243cd` |
| `repair` | `["repair","demo","release",1,"build","<snapshot>","<binding>",0]` | `b9c5a0dee8f804c2ec191008df58d4cc369d41aed91788c1812a29f11d1c9b22` |
| Non-ASCII + key reorder event digest | `eventum.event/v1` with UTF-16 key order (`a`, `€`, `日本語`, `😀`, `דּ`) and `/<>&` literals | `5e628e8d3dcecfa5150f46c73d0c3fe0fdee70da4b9be7ef32334f437e7f6446` |

# Ports, safety and operations

## Implementation seams

Use one Go module `github.com/WillBeebe/eventum`. Keep the kernel free of Nectere, model and networking dependencies. Adapters implement ports; the daemon is the composition root. The following signatures describe required behavior; M0 freezes concrete types, error codes and fixtures in `contract/` before parallel implementation.

```go
// Pure: now, observed facts and pinned policy are explicit inputs.
Reduce(State, Input) (Decision, error)
// Safe to call in simulation. No external effects in Tx.
Commit(ctx context.Context, expected Version, decision Decision) (Receipt, error)
// Executor port, selected by a trusted immutable target.
Capabilities(ctx context.Context) (Capabilities, error)
Start(ctx context.Context, cmd Command) (Handle, error)
Lookup(ctx context.Context, key EffectKey) (Observation, error)
Inspect(ctx context.Context, h Handle) (Observation, error)
Cancel(ctx context.Context, h Handle) (Observation, error)
Verify(ctx context.Context, expected Pins, obs Observation) (Evidence, error)
// Claim port: Observe includes statuses, queue, pins and earliest expiry.
Observe(ctx context.Context, g GraphRef, at time.Time) (Snapshot, error)
Apply(ctx context.Context, intent ApplyIntent) (ApplyOutcome, error)
```

**Receipt levels.** An executor returns `submitted`, `running`, `completed`, `rejected`, `failed`, `cancelled` or `unknown`. Only the verifier may promote a completion to `accepted`. V1 examples require verified handoffs. An explicitly registered low-risk completion-only adapter may emit `effect.completed` but cannot satisfy an acceptance join, evidence binding or guard. Error taxonomy: `invalid`, `denied`, `not_started`, `transient`, `unknown`, `conflict`, `unsupported`, `permanent`. Every timeout after a possible send is `unknown`, not automatically `transient`.

### Nectere adapter

Start with an in-process deterministic fake and an offline receipt fixture. For live support pin compatible public versions and publish a tested capability matrix. Existing entry points include `dag-ctl run`, `status`, `cancel` and `recheck --plan`. A swarm may be wrapped in an approved pipeline. Do not infer request-key support, lookup-by-key, direct swarm creation, or proof verification from the existence of a CLI command. Do not use a shell; pass an argument vector, allowlist inputs, bound output and validate machine-readable responses. No user-supplied paths. Execution identities, workspace mapping and credentials belong to the adapter. If public CLI output cannot establish acceptance, require a supported verification interface or keep that path disabled. Never parse human prose as evidence.

| Failure window | Required behavior |
| --- | --- |
| Before `sending` commit | Nothing sent; pending command is safe to claim. |
| After `sending`, before handle saved | Query by stable key if supported. Resubmit only with receiver-side durable idempotency or a definitive no-start guarantee; otherwise `unknown`, hold slot, require resolution. |
| Handle saved; restart or lost callback | Inspect the same handle. Authenticate callbacks, correlate epochs and keep periodic bounded reconciliation for dropped notifications. |
| Old lease returns after new epoch | Record as a late observation; never let an old epoch commit state. Reconcile with the active owner. |
| No remote cancellation guarantee | Record cancellation requested, continue accounting for outstanding work, never accept its late output into a cancelled run. |

### Registration and ingress

V1 exposes an embedded Go API and local CLI over an owner-only Unix socket in a private directory. Validate peer identity; one trusted local operator by default. No public HTTP endpoint, remote shell, arbitrary URL, ambient agent credential inheritance or plugin loading from payloads. A registered adapter may wrap an API with a fixed endpoint, scoped credentials and a closed request schema. Incoming webhooks and general-purpose API connectors are later adapters, not kernel features.

The [registry example](../examples/registry.json) is desired configuration. `targets` bind symbolic IDs to versioned operator-managed pipeline registrations, including an immutable content digest resolved at activation. `graphs` name local storage aliases resolved separately. No host paths or secrets in portable definitions. `after` names required accepted steps. `input` is an allowlisted map of scalar data fields to forward; predecessor artifacts are opaque references keyed by step ID. `requires_fresh` and `on_stale` use the [claim guard](vestigium.md). `maintenance` is one row per target claim. Require exact schemas and reject unavailable targets, paths, adapters or verifier levels *before live activation*. Offline validation reports unresolved external aliases distinctly. M0 records defaults and a normalized configuration digest. Changing content under a pinned alias is an error, not an implicit upgrade.

**Capability checks:** separate publish, subscribe, start, read-evidence, mutate-claim, administer and redrive. Check authenticated namespace, source, topic, target and graph ownership at ingress and again at dispatch. A configuration may narrow but cannot widen runtime grants. Reserved internal prefixes `eventum.`, `vestigium.`, `workflow.`, `effect.` and `timer.` are emitted only by their registered authority. A generic producer cannot claim a verification result. Validate reference audience on every hop. Reject private content in events; use opaque scoped references. Keep journal, WAL, backups, logs and socket private. Never log raw payloads, prompts or credentials. Use synthetic public fixtures only.

## Operator surface (planned)

| Command | Required output / effect |
| --- | --- |
| `eventum validate --registry examples/registry.json --offline` | Pinned normalized plan, unresolved aliases, errors; no writes or network. |
| `eventum simulate --cases examples/scenarios.json` | Expected vs actual traces, zero live effects; nonzero on mismatch. |
| `eventum plan --graph release --at 2030-01-01T09:01:00Z` | Ordered stale set, ready frontier, manual/blocked reasons and estimated starts. |
| `eventum serve --config <local-config>` | Open validated registry, acquire ownership, reconcile pending sends and applies before enabling new starts. |
| `eventum publish --file <event>` | Committed sequence or conflict, not a promise of completion. |
| `eventum explain --run <id>` | Causal chain, versions, pending prerequisites, budgets, deadlines, handles, proof refs, supersession reason. |
| `eventum pause` / `eventum resume` | Suspend new sends; continue recording completions, expiries and revocations. Recheck before resuming. |
| `eventum replay --through <seq>` | Isolated digest comparison; never a live dispatch. |
| `eventum dead list` / `eventum redrive --key <id> --dry-run` | Reason and scope; require explicit confirmation + justification for mutation. |
| `eventum resolve --effect <id> --receipt <ref>` | Reconcile unknown outcomes with trusted evidence; never a free-form success override. |

### Runbook

1. **Adopt:** inventory active runs, stop the old watcher deliberately, compare offline plans, acquire exclusive scheduler ownership, import or resolve existing handles, run in observation-only mode, then enable one repeatable check. Roll back by pausing, draining, exporting unresolved handles, releasing the lock and only then restarting the previous watcher. Do not run two writers as a migration strategy.
2. **Recover:** on startup validate store and graph epochs, recover sending/unknown effects and prepared applies, reconcile observations, rebuild overdue timers, then admit work. On shutdown stop admissions, flush committed facts, close handles without implying remote cancellation and release ownership last. Fail closed on disk-full, corruption, lost authority or incompatible schema.
3. **Back up:** pause, drain or inventory external work, use a consistent SQLite backup and separately record graph snapshots, epochs, registry digests and journal watermark. Restore isolated and paused. Check for later remote work and evidence revisions before assigning new epochs. Never replay old sends against production. V1 retains journal and dedup keys; size limits, archive policy and operator action precede any deletion. No automatic truncation.
4. **Observe:** export counts by bounded status/adapter/reason, oldest delivery age, timer lateness, queue depth, live slots, unknown effects, stale age, superseded work, dead letters, last successful sweep and disk headroom. Put IDs in authorized traces, never metric labels. Alert on unknown effects, missed freshness deadlines, graph rollback, verification failure or sustained lag. Show last known observation and evaluation time, not an unsupported green status.

## Federation preview · M4, gated separately

One logical catalog, no multi-primary store. Keep a home authority per namespace/graph and a pinned destination per effect. Register peer identity, capabilities and exportable topics explicitly. Use an existing authenticated Comlink connection where supported. Send a versioned frame with origin authority, namespace, source identity, sequence, event/effect key, parent, hop budget, destination, policy digest, expiry and scoped artifact references. Never forward credentials or raw graph files. An intermediary cannot widen permissions or reset hops.

Origin commits outbox before send; destination authenticates, checks audience/epoch and commits inbox uniqueness before acknowledgment. Lost acknowledgment → resend same key. Duplicate frame → return original receipt. Reconnect via last contiguous acknowledged cursor plus bounded gap recovery. Remote acceptance is a separate authenticated receipt, not the transport acknowledgment. Home authority alone advances joins, budgets and evidence. A disconnected remote gets no new authority; unknown results remain pending. Manual migration requires a drained old owner and an explicit new epoch, not clock-based lease takeover.

Prove with two local test peers, dropped replies, partitions, forged namespace, reordered completion and duplicate delivery before enabling any external peer. Keep JSON as the reference. A Fari codec or transition evaluator must match the same versioned traces and error semantics before use. No model or remote peer is required to make a local scheduling decision.

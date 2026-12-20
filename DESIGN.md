# Eventum · durable orchestration for independent graphs

**Status: proposed v1 design, not shipped behavior.** Start with the [implementation queue](IMPLEMENTATION.md) for assignments. The first release is a local, single-authority controller. Cross-host routing is a separate compatibility milestone, not a prerequisite for running a graph.

## The promise

Give an operator two ways to express intent:

1. **React once per fact.** When a build is accepted, run two independent analyses. When both are accepted for *that build*, launch the report graph. The graphs need not share a process, conversation or parent swarm.
2. **Maintain a condition.** Keep the release assessment backed by current evidence. If a dependency changes, recheck only the affected claims, in dependency order. If the original agents disappear, the obligation remains. If evidence is unavailable, show the unmet condition; do not claim success.

These are different semantics. Ten changes can mean ten audit reports but only one useful refresh of the latest assessment. An event log alone cannot infer which behavior the operator wants.

## Decision record

| Decision | Consequence and rejected alternative |
| --- | --- |
| One logical namespace, many independently ordered instances | No globally locked state, no global clock, no distributed transaction across agents. A single authority owns each workflow instance and each managed graph. |
| Keep the event graph and evidence DAG separate | A workflow may repeat with a bound. A claim may not depend on itself. Do not mirror Vestigium's invalidation algorithm in a trigger DSL. |
| Journal facts; persist commands before attempting work | A crash cannot erase an acknowledged input. Replay reconstructs decisions, never invokes a model, republishes a request or reads today's evidence. |
| Delivery at least once; identity at the receiver | Never promise exactly-once external effects. Ambiguous non-idempotent starts stop for reconciliation. |
| Go library and local daemon, embedded SQLite, JSON contracts first | No broker, hosted service, model, GPU or standing coordinator required. Fari can encode the same transitions after parity tests. No second implementation of policy. |
| Operator-owned registry, not executable messages | An event supplies data, not commands, pipeline paths, prompts, credentials, verification rules or permissions. |
| Build a graph-of-graphs controller, not another task executor | Use Nectere for work within a graph and Nexum for verified handoffs. A graph can be replaced for future runs without rewriting prior history. |

## Boundaries

```text
 trusted producers    schedules     local operator
         └─────────────────┴───────────────┘
                           ↓
               ingress / capability checks
                           ↓
   ┌──────────────────── Eventum ────────────────────┐
   │ journal → durable subscriptions → transitions   │
   │    ↑         timers / joins / quotas      ↓     │
   │    └──── observations  ←  adapters  ←  outbox   │
   └─────────────────────────────┬───────────────────┘
                 ┌───────────────┴────────────────┐
                 ↓                                ↓
       Vestigium adapter                    Nectere adapter
       observe, plan, CAS              run / inspect / cancel
                 ↓                                ↓
       evidence DAG on disk             graphs, swarms, Nexum
```

* **Eventum** owns subscriptions, time, correlation, waiting, delivery, retries, budgets, cancellation, operator history and the decision to dispatch. It owns neither evidence truth nor agent selection within a graph.
* **Vestigium** owns claims, revisions, dependency snapshots, expiry, provenance, revocation where supported and revalidation order. It remains useful offline, with no Eventum import or mandatory schema change. A stale claim is unsupported, not necessarily false.
* **Nectere** executes registered graphs, including graphs containing Nexum swarms. **Nexum** establishes acceptance under the configured policy, not eternal freshness. A completed process is not evidence of acceptance.
* **Comlink** can later carry authorized envelopes between peers. **Memoria** observations and **Cogitamus** recommendations can later inform routing, never confer permissions or overwrite evidence. A recommendation is recorded before use. No such dependencies in the kernel.

## A worked decision

At 09:00 a release assessment depends on both a build and a compatibility report. Both depend on source revision 7. Cost is independent. At 09:01 a trusted writer records revision 8. Vestigium identifies build, compatibility and assessment as stale. Eventum starts the first two checks subject to capacity. Neither can unlock assessment on its own.

At 09:02 build finishes. At 09:03 source moves to 9 while compatibility is still running. Its accepted result for 8 is **superseded**, not failed and not applied. Build is stale again. Only when both inputs have been refreshed against 9 can assessment run. Cost was never dispatched. A release request that was waiting on assessment must recheck current evidence at dispatch; it cannot treat the old completion event as permission.

That is the minimum useful end-to-end demonstration. The [example traces](examples/scenarios.json) also cover a crash, a duplicate, expiry without a publisher and a revoked root.

## Delivery boundaries

| Milestone | Operator-visible outcome | Explicit exclusions |
| --- | --- | --- |
| M0 · contracts | Validate a registry and run deterministic traces offline. | No live execution. |
| M1 · local runtime | Publish a fact, start registered graphs, join by correlation key, schedule UTC jobs, restart and explain decisions. | No arbitrary HTTP listener, dynamic code or shared database across hosts. |
| M2 · maintained knowledge | Inspect a dry-run plan; selectively recheck with verified evidence; hold and resume guarded graphs. | No automatic unrevocation, unverified refresh, or irreversible release as a demo. |
| M3 · operational v1 | Crash suite, safe adoption from the existing watcher, diagnostics, backup/restore and bounded resource operation. | No multi-writer failover or silent fallback to a less capable adapter. |
| M4 · federation preview | Route one graph to a known remote peer, survive duplicate delivery and reconnect. | Not required for v1; no consensus service, transparent ownership migration or internet broker. |

## Navigating the specification

1. [Runtime and storage](docs/runtime.md) — identity, subscription durability, state transitions, timers, admission, joins and dispatch.
2. [Maintained knowledge](docs/vestigium.md) — selective repair, guards, stale-result fencing and cross-store recovery.
3. [Integration and operations](docs/operations.md) — adapter contracts, trust boundaries, operator commands, deployment and federation.
4. [Conformance](docs/conformance.md) — observable pass/fail conditions, fault injection and release evidence.
5. [Implementation handoff](IMPLEMENTATION.md) — ownership, dependencies, freeze points and stop conditions; [machine-readable queue](plan/tasks.json).

All event names, examples, ports and commands in this repository specify the proposed interface unless explicitly marked existing. No changes in companion repositories are authorized by this plan.

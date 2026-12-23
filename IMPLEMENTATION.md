# Eventum implementation handoff

**Assignment:** implement [DESIGN.md](DESIGN.md) in this repository, starting at `E00`. This is a plan, not an existing runtime. Do not create the README, website, branding, releases or changes to sibling projects. Do not invoke real agent workloads, publish data, provision infrastructure or enable remote access as part of the build. Use synthetic local fixtures. Keep changes independently reviewable.

## Dispatcher instructions

1. Read the [task queue](plan/tasks.json). Each row is one work order. `needs` means **merged and accepted**, never merely submitted. `owns` is exclusive write scope; read any public contract. `checks` refers to [conformance](docs/conformance.md). `done` is in addition to the common gates below. Issue only tasks with all predecessors accepted. Start with `E00` alone. Stop after `E17` unless federation preview has been separately requested.
2. At `E00`, freeze shared ports, reason codes, normalized registry, event schema, key vectors, clock, fake handles and the trace vocabulary. Compile the contracts and tests before scheduling dependent work. Keep interfaces narrow. If a worker needs a different contract, send a failing example to the contract owner; do not invent a private variant. Only the integration owner changes shared wiring, module files or migration order after freeze. Queue proposed dependency changes there; no concurrent edits to module files.
3. Give each worker a clean branch based on the last accepted dependency, the work order, relevant spec sections and the common gates. Prefer a test first. Each worker owns package-local tests. Keep orchestration inside Eventum. Executors can be swapped behind the ports. Avoid creating a second DAG executor, global lock service, agent prompt engine or secret store.
4. Integrate in topological order. Record accepted ticket IDs, commit hashes, test commands, observed outputs, unresolved risks and capability gaps in the implementation tracker. Unlock downstream tasks only after checking the diff and running tests. Never mark a live integration complete from fake-only tests. Do not alter a fixture to hide a failing invariant.
5. If a sibling API is missing, deliver the test and disabled adapter with a precise capability-gap report. Keep offline work moving. Never relax verification, dispatch ownership or unknown-outcome handling to unblock a milestone. Report `blocked`, not `done`, for the unmet gate.

### Copyable work order

```text
Implement <ID> from plan/tasks.json, only within its owns paths. Read DESIGN.md,
IMPLEMENTATION.md, the referenced spec and the applicable conformance rows.
Confirm the dependency commits and public contracts before editing. Add a failing
case first; implement the narrowest complete behavior. Use deterministic fakes,
not live services. Return: ID, changed paths, commands and observed results,
trace or receipt evidence, remaining gaps and a suggested next ready ticket.
Do not edit shared contracts, other repositories, README or site. Stop for a
contract conflict, missing proof capability or an unsafe external effect.
```

## Milestone reviews

| Gate | Demonstration | Must not be deferred |
| --- | --- | --- |
| M0 | Validate both example documents and show a reproducible key vector and offline fixture decoder. | Explicit errors, schema/version ownership and deterministic fake clock. |
| M1 | Publish one build fact twice; run lint and test, restart, launch exactly one report. Show a UTC occurrence, replay and an ambiguous dispatch. | Durable admission, no mixed joins and no blind retries. |
| M2 | Modify source twice mid-flight. Produce the correct assessment without touching cost. Kill after the graph write. Show the same target revision on recovery. | Real graph library, proof verification, watcher exclusion and supersession. |
| M3 | Demonstrate backup, restore paused, operator resolution and the complete fault matrix. | Explicit unsupported features, measured limits and no live service dependency in CI. |
| M4 | Optional: two test peers reconnect; duplicate handoff cannot start a second job. | Separate opt-in, peer authorization and no shared database. |

**Critical path:** contract → durable transitions → dispatch and verified evidence → conditional graph apply → guarded workflow → crash suite. The queue also allows early offline adapter work so a missing capability is discovered before the integration gate. Milestones indicate release gates, not a ban on starting independent prerequisites early.

## Common definition of done

* Scope is respected, no hidden network dependency, no real credentials or private examples, new failures use stable reason codes, migration and rollback covered where relevant.
* Tests prove positive, duplicate, restart and denied paths as applicable. Package-local tests plus the [release commands](docs/conformance.md) pass. Document unsupported targets explicitly, including missing live verification surfaces.
* `go run ./plan/check` validates the plan structure and fixtures without running a trace execution. It is **not** a runtime test. The eventual simulator must independently execute the traces rather than reading expected values as decisions.
* Public API changes require a versioning decision and test vectors. Performance claims require measurements. Federation, adaptive scheduling and codecs are not shortcuts around the v1 gates.

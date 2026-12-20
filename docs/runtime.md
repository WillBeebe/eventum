# Runtime contract · v1

Normative for M0–M3. All durations use positive integer seconds, timestamps UTC RFC 3339 with up to nanosecond precision. Use an injected clock. Numbers in event data are signed integers within the exact JSON interoperable range; no floats. Reject duplicate keys, unknown contract fields, invalid UTF-8, trailing data and unsupported versions. Reject rather than truncate. Maximum envelope 64 KiB, nesting 16, topic 128 ASCII bytes, IDs 1–128 ASCII letters, digits, period, underscore or hyphen. Topic segments are lowercase identifiers separated by dots. Payloads are references and bounded scalar metadata, not blobs.

## 1. Fact and identity

```json
{
  "schema":"eventum.event/v1", "namespace":"demo", "source":"builds",
  "id":"build-42-accepted", "type":"build.accepted", "subject":"build-42",
  "occurred_at":"2030-01-01T09:00:00Z", "correlation":"build-42",
  "data":{"artifact_ref":"art-42"}
}
```

The authenticated principal must be permitted to use the namespace, source, topic and reference. `source` is a registered alias, never self-authenticating. The authority assigns `seq`, `recorded_at`, principal and policy digest. External callers cannot set internal causation, depth, budgets or system topics. For derived events record the parent sequence(s), root ID, hop count and pinned versions. `occurred_at` is informational; it cannot advance timers or backdate a join. An append receipt returns the original sequence on identical redelivery; same `(namespace,source,id)` with different content is a conflict and an audit record. Acknowledge only after commit.

**Stable keys.** Hash the UTF-8 RFC 8785 canonical JSON array of domain tag and ordered components with SHA-256, lowercase hex. No ambiguous string concatenation. Canonicalize validated objects before hashing; preserve array order unless a set is explicitly sorted. Pin test vectors for non-ASCII data and key reordering. The journal sequence is scoped to an authority, not a network timestamp.

| Key | Inputs after domain tag |
| --- | --- |
| `event` | namespace, source, id |
| `delivery` | event key, subscription ID, immutable version |
| `run` | namespace, definition ID, version, triggering delivery key (or scheduled occurrence key) |
| `effect` | run key, logical step, iteration, member ID, semantic attempt |
| `occurrence` | namespace, schedule ID, version, nominal UTC instant |
| `repair` | namespace, graph ID, graph epoch, claim ID, input fingerprint, binding digest, explicit redrive generation |

Transport attempts reuse the effect key. Only a **known terminal failure** under an explicit retry policy may create another semantic attempt. A claim repair uses its repair key as the run identity, independent of how many observations prompted it.

## 2. Persistence and execution loop

Use Go 1.26, `database/sql` and a pinned pure-Go SQLite driver. Local filesystem, one daemon owner, one serialized writer, WAL, `synchronous=FULL`, foreign keys enabled per connection, bounded busy timeout. Use short immediate write transactions. Never hold SQLite during network, process or Vestigium I/O. Use migrations with an application ID, schema version and tested backup; refuse newer databases. Suggested minimum logical tables (every logical key includes namespace unless authority-wide):

| Table | Key / index | Durable contents |
| --- | --- | --- |
| journal | authority seq PK; unique source/id per namespace | validated envelope, content digest, decision inputs, lineage, recorded time |
| definitions | kind/id/version; unique digest per id | immutable registry, capabilities, compiler version, activation and retirement sequence |
| cursors, deliveries | subscription/version; delivery key unique | next sequence, activation boundary, due, attempts, status, error |
| instances, members | run key; run/step/iteration/member | pinned definition, input refs, state version, accepted receipt refs, deadline, reason |
| timers | timer key; index state/due/key | kind, owner, generation, due, nominal occurrence, misfire policy |
| effects | effect key; index status/not_before/key | target digest, intent, lease owner/epoch/until, external handle, outcome |
| reservations | scope/window/effect | admission charge, running slot, released flag |
| observations, repairs, apply_intents | graph/epoch/claim; repair key; apply key | snapshot, edge state, desired fingerprint, expected before/after, receipts |
| dead_letters, audit | delivery or effect key/generation; seq | reason code, operator, provenance, redrive link, no raw secret payload |

The journal records accepted external facts **and** internal observations/decisions needed for replay. Derived tables are materialized state. Decisions record the exact ordered inputs, evaluated time, policy/compiler digest, observed external state and resulting commands. No hidden model calls or wall clock reads in reducers.

1. **Subscribe.** Activate an immutable version at a sequence barrier. Default to future facts only. Explicit backfill requires an authorized range and a dry run. Route exact topics and conjunctive scalar equality only. No code, regex, templates or path evaluation. Persist non-overlapping active ranges for replacements. Existing runs remain pinned; disabled versions admit no new starts. Route replies by effect key to their owning instance even after a version change.
2. **Fan out.** For each subscription scan committed sequences in order in bounded batches. Insert matching deliveries and advance the cursor in one transaction. A crash repeats neither a committed decision nor skips a match. Unmatched rows advance the cursor. Delivery failure does not stall the cursor. Separate subscriptions are independent. No ordering among unrelated executions.
3. **Reduce.** Serialize changes to an instance by expected version. In one transaction consume a pending delivery, record the decision, update state, enqueue effects/timers and append derived facts. On conflict reload and re-evaluate. Late terminal inputs are journaled as ignored. There is no publish-before-commit window.
4. **Dispatch.** Recheck live permissions, guards and limits. Reserve capacity and record `sending` with a fenced epoch before calling the adapter. Commit result separately, conditional on that epoch. An expired lease is not proof that a remote operation stopped. See [adapter recovery](operations.md).
5. **Replay.** Fold recorded inputs in sequence with pinned reducers in isolated storage. Compare state and intent digests at checkpoints; fail on missing versions or mismatches. Do not dispatch, acknowledge live cursors, read current definitions or change the original run. Live reconciliation after restart is a different command.

## 3. Workflow and effect state

A definition has exactly one event or schedule trigger, a finite graph of named steps, explicit dependencies, registered targets, positive deadlines and bounds. Compile before activation. Reject missing references, duplicate step IDs, cyclic `after` edges, unbounded recursion, joins across namespaces and incompatible input contracts. V1 permits a bounded retry of a step, not arbitrary backward edges. A future explicit loop must consume a durable iteration budget. Validate cross-definition topic cycles or reject them; retain runtime depth limits even for dynamically observed paths.

| Current | Input | Next / effect |
| --- | --- | --- |
| absent | admitted trigger | `waiting`; snapshot input, members and deadline |
| waiting | prerequisites fresh and all dependencies accepted | `ready`; enqueue each eligible step once |
| waiting | stale guard | stay waiting, attach to shared repair, arm deadline |
| waiting / ready | revoked guard or permanent policy denial | `blocked` with reason, no dispatch |
| ready | first start confirmed | `running`; persist handle |
| running | required member accepted | record once, advance newly enabled steps; remain running until all required sinks accepted |
| running | all sinks accepted | `succeeded`; emit one terminal fact |
| nonterminal | retryable known failure | delay only failed step within policy; otherwise `failed` |
| nonterminal | ambiguous external outcome | `uncertain`; suppress further dependent work, reconcile by key |
| uncertain | matching trusted receipt or operator resolution | restore recorded step state or close with audited failure; never infer success from timeout |
| nonterminal | cancel or deadline | stop new starts; request cancellation of active handles; `cancelled` or `timed_out` with unresolved handles tracked separately |

Terminal states are immutable. Cancellation never undoes work already done; unknown outstanding effects keep their slots until resolved. Redrive creates a linked generation, not a rewrite. A waiting guard is re-evaluated on dependency change and deadline; do not create an agent to wait.

**Join rule.** Freeze expected member IDs from the definition per run. The receipt must match namespace, run, step, iteration, semantic attempt, exact effect key, target version and expected output contract. A unique accepted receipt contributes once. Duplicate, foreign or stale attempts cannot satisfy the barrier. `all` is the only v1 policy. An exhausted required member fails the join, blocks descendants and cancels optional outstanding work best-effort. A failed child is never counted as a successful completion. Do not join by topic or user-supplied correlation alone.

**Effect state.** `pending → sending → submitted → accepted | rejected | failed`; `sending` may instead enter `unknown`. Only a proved no-start or idempotent adapter permits transport retry with the same key. A recorded handle is inspected, not started again. Emit `effect.accepted` only at the configured evidence level. `workflow.succeeded` carries the run key and registered definition ID, never grants acceptance for a different target.

## 4. Time, admission and poison events

* Support one-shot UTC and five-field UTC cron (minute/hour/day/month/weekday; numeric values, `*`, lists, ranges, positive steps; Sunday 0; refuse simultaneous constrained day and weekday). Persist next nominal firing, not a sleeping process. Fire at `now >= due`, tie-break by timer key. Atomically journal the occurrence, consume the timer generation and compute the next nominal time. `skip` discards missed minutes, `coalesce` emits the latest due instant once, `catch_up` emits the newest N in chronological order and records dropped count. Require N ≤ 100. One-shot deadlines and claim expiry are never skipped. Duplicate scans or clock rollback cannot refire an occurrence. Stop guarded execution on detected clock regression until a trusted time catches up; report skew.
* All admissions check namespace, target and root limits in one writer transaction. Default per namespace: 4 active effects, 100 starts per UTC day, depth 16, 256 derived starts per root, max 32 steps per definition. Explicitly opt in to larger limits. Count a new semantic attempt once, never a transport retry. Recover reservations on restart. Pending work waits without running a worker. Persist fair round-robin namespace selection; within each namespace order by due time then key. Urgent revocations and cancellation are not queued behind starts.
* Limit pending deliveries and journal bytes by configuration. On overload reject new ingress before acknowledgment with a retryable reason; reserve headroom for completion and shutdown. Do not evict acknowledged work. Budget exhaustion emits `admission.deferred` once per window, then resumes on capacity or reset, subject to deadline.
* Retry only classified transient errors. Default retry delays 1, 2, 4 seconds, bounded by deadline; persist due time. Invalid inputs reject before ingestion. Permanent delivery errors or exhausted retries enter a dead letter with stable reason, originating keys and minimal diagnostics. Backfill/redrive require operator intent, a dry-run count and bounded range. Never redrive an ambiguous external effect as a fresh start.

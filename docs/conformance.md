# Conformance and release gates

These are requirements, **not recorded test results**. Implement the harness before live adapters. Every case runs from a new private temporary directory and injected clock. No live agents, web service, ambient credentials or wall-clock sleeps in CI. Record run key, target, decision reason, attempt, input pins, journal sequence, receipt refs and final state digest. A green process exit alone is not acceptance.

## Fixture semantics

Use [registry](../examples/registry.json) with deterministic local fake registrations. [Scenarios](../examples/scenarios.json) is a trace language for the harness, not a writable execution API. Each case begins fresh at `at`, with all dependency snapshots current and no pending work. Build revision 7 by applying six source revisions **before** adding descendants. TTLs are relative to `at`. For deterministic evidence use digest of UTF-8 `claimID:revision` in the fixture; fake receipt pins include run handles. Activate schedules strictly after `at`; `trigger_daily` injects a unique due occurrence through the scheduler test port without advancing time. Drain ready work to quiescence after each action, without advancing time or auto-completing external work.

* `publish` injects the runtime example `build.accepted` with the given event ID. `revise` and `revoke` use a trusted fixture writer then give a change hint. `sweep` forces a rescan. `advance` advances by exactly `seconds` and drains eligible timers. `restart` reopens durable storage, preserving fake external handles and graph state.
* `accept` returns the same trusted receipt on repeat. Handles use `target:ordinal` starting at 1 per target per case. `crash` stops exactly at the named fault before the normal acknowledgment path. Reopen only on `restart`.
* `expect.starts` is the exact sorted multiset of **new external starts since the previous step**, including unexpected duplicates. `stale` and `quarantined` are exact sorted current sets; `revisions` is a partial mapping. `workflow` refers to the triggered workflow, `outcome` to the specified operation or recovered intent. Omitted assertions are unconstrained. Unsupported revocation must block live activation, not turn the fixture green by skipping it; exercise a capable fake regardless.

## Mandatory test matrix

| ID | Inject | Required observation |
| --- | --- | --- |
| C01 | Same envelope 100 times, reordered JSON keys, conflicting content under same ID, duplicate object keys | One committed identity and receipt, conflict audited, malformed JSON rejected. Distinct namespaces never collide. |
| C02 | Crash before and after append, fan-out cursor commit and reducer commit | Reopening produces the same intents as uninterrupted execution; every committed match accounted for once per subscription. |
| C03 | Replace a subscription at a sequence barrier; backfill dry run; replay with network disabled | No gap or overlap, pinned old instances still settle, dry run writes nothing, replay emits zero external calls and identical digest. |
| C04 | `join` plus concurrent build 43 and late result from wrong attempt | No cross-run join, one report per fully accepted build. Terminal failure never unlocks report. |
| C05 | Repeat timer scan, clock rollback, UTC date change, outage through 250 occurrences, cancelled generation | No duplicate keys, observed skip/coalesce/catch-up counts 0/1/N for missed instants, no early expiry, expired generation ignored. |
| C06 | Submit 20 starts with cap 4 and daily cap 5, then restart, reset window and cancel | At most 4 active, 5 distinct starts before reset, fair pending work resumes, unresolved slots retained, no double charge. |
| C07 | Kill between adapter acceptance and handle persistence with and without receiver dedup | One logical start when supported; otherwise `unknown`, zero blind retries. A late lease cannot overwrite a newer owner. |
| C08 | Deadline, cancellation race, permanent input error, transient failures through limit | Terminal state is immutable. Correct retry times, dead-letter reason and lineage, no automatic redrive on restart. |
| C09 | `moving-input`, burst of hints, concurrent unrelated revision, unbound parent, rejected upstream | Only eligible branches run. Old results cannot write, unrelated changes do not obsolete useful work, manual branches remain visibly blocked. |
| C10 | `expiry`, renewed claim with old timer outstanding, external edit without notification | Trigger at equality, obsolete timer cannot launch a fresh claim, safety sweep discovers missed state. |
| C11 | `after-write`, crash before write, after write, after recording success, and conflicting external writer | Never increment twice, never overwrite newer evidence. Restore from missing/corrupt graph cannot create an empty graph. |
| C12 | `revocation`, `guard`, expiry during a run, permission revoked in queue, wrong handoff digest, unsupported proof level | No unauthorized dispatch or refresh. Waiters coalesce, resume after rescanning, late stale result superseded. |
| C13 | Competing watcher in both acquisition orders; fail second process; restart first owner | No dual dispatch. Missing lock compatibility disables live automation. No locks held over agent calls. |
| C14 | Forged internal source, foreign namespace, prompt/path injection, over-depth loop, oversize event, full journal | Fail closed, no privileged operation, no sensitive payload in telemetry; completion headroom preserved. |
| C15 | Backup/restore with active work, newer schema, interrupted migration, disk-full | No accepting writes on incompatible state. Restore paused, outstanding handles accounted for, clean rollback path documented. |
| C16 | Two peers, lost ack, duplicate and reordered frames, partition and reconnect, expired authorization | No duplicate remote job, only home owner advances workflow, no implicit permission expansion. M4 only. |

## Evidence required for a release

* For every implementation change: format, `go vet ./...`, `go test ./...` and `go test -race ./...` on a supported runner. Also run `CGO_ENABLED=0 go test ./...` separately. Include seed and minimized trace for state-machine failures. Fuzz codecs and reducer sequences; verify prefix replay equivalence after each injected crash. Run subprocess crash tests with actual on-disk SQLite, not only mocks.
* M1: C01–C08, relevant C14, and `join` against fake executors. M2: C09–C13 and all six traces, parity with the existing offline recheck plan for supported cases, a pinned compatibility report, and a local fixture demonstrating verified acceptance. A mock alone cannot certify a live adapter.
* M3: repeat C01–C15, publish test environment and version pins, record throughput, p50/p95/p99 decision and timer lag, peak memory, DB/WAL growth and recovery time for 10,000 inputs, 100 subscriptions and a 1,000-claim DAG. Hard correctness gates: zero lost acknowledged inputs, zero unauthorized writes, zero duplicate committed repairs, bounded configured concurrency. Establish performance baselines before promising an SLO.
* M4: C16 plus the M3 suite unchanged with federation disabled. Require a separate review of routing, disclosure and authority transfer. Never present M4 as available because M3 passed.

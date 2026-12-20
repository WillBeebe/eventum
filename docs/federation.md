# Eventum · M4 Opt-In Federation Preview (E18 · C16)

**Status: Opt-in local two-peer preview — disabled by default.**

This document specifies Eventum's M4 federation preview implemented in [types.go](../adapter/comlink/types.go), [envelope.go](../adapter/comlink/envelope.go), [store.go](../adapter/comlink/store.go), [peer.go](../adapter/comlink/peer.go), [executor.go](../adapter/comlink/executor.go), and [wire.go](../adapter/comlink/wire.go), verified by [federation_c16_test.go](../integration/federation/federation_c16_test.go) against [operations.md](operations.md) and [conformance.md](conformance.md).

**Hard scope boundaries:**
* Federation is **strictly disabled by default** (`comlink.Config.Enabled == false`). Calling any active transport, forwarding, receipt-polling, remote-executor, or epoch-transfer operation when disabled fails closed with `unsupported` / `capability_missing`.
* **No production peer enrollment**, **no transparent failover**, **no clock-based lease takeover**, and **no multi-primary or shared database** across peers.
* Passing M3 (`C01`–`C15`) in [qualification.md](qualification.md) never implies M4 availability, and enabling M4 preview requires explicit separate authorization and completion of the security review checklist below.

---

## 1. Architecture & Protocol Contract

### 1.1 Single Home Authority, Isolated Per-Peer Persistence

Each peer owns a **strictly separate local SQLite WAL store** (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, distinct `ApplicationID = 0x45564634` `"EVF4"`, `0700` directory / `0600` file, symlink rejected):

* `fed_outbox`: durable outbound frames committed **before** wire delivery (`outbox-before-send`), keyed uniquely by `frame_key` with strictly contiguous per-destination `dest_seq` and persisted `SignedFrame` relay proof envelopes.
* `fed_inbox`: durable inbound frames committed uniquely by `(origin_peer, frame_key)` **before** returning `contract.FederationAck` (`inbox-uniqueness-before-ack`).
* `fed_peer_cursors`: per-origin `last_contiguous_seq` watermark that advances only across contiguous sequences (never skipping missing gaps during reordered delivery).
* `fed_receipts`: replayable Ed25519-signed remote execution receipts (separate from transport `FederationAck`), served in order via `PeerTransport.PollReceipts`.
* `fed_epochs`: authoritative `(namespace, resource_id) -> (home_authority, epoch, drained)` table enforcing monotonic epochs and explicit manual handover.
* `fed_remote_jobs`: remote-side job table keyed by `effect_key` guaranteeing at most one remote job launch per logical effect key across retries, duplicates, and reordered deliveries.
* `fed_audit`: secret-free security and epoch-transfer audit log.

Home authority alone owns workflow state, join advancement, active/daily concurrency budgets, and evidence acceptance. A remote worker peer executes pinned local targets and returns cryptographically signed receipt frames; it cannot directly advance home joins, budgets, or Vestigium claims.

### 1.2 Authenticated Wire Envelope (`eventum.federation/v1`)

All frames use RFC 8785 JCS canonical JSON conforming strictly to [federation.v1.schema.json](../schemas/federation.v1.schema.json) (`contract.FederationFrame`, `contract.DecodeFederationFrame`):

* Required fields: `schema` (`eventum.federation/v1`), `frame_kind` (`dispatch`, `event`, `ack`, `receipt`), `origin_authority`, `destination_peer`, `namespace`, `source`, `seq`, `key`, `hop_budget`, `policy_digest`, `expires_at` (UTC RFC 3339), `epoch`, `audience`.
* Optional fields: `parent_key`, audience-scoped `artifact_refs`, bounded scalar `payload`.
* **Authentication (`SignedFrame`):** every frame is signed with the origin peer's Ed25519 private key over `"eventum.federation.sig/v1\x00" || canonical_jcs_json(frame)`. Destination peers verify the signature against the explicitly registered `PeerRegistration.PublicKey` before admitting any frame; unregistered peers or tampered signatures fail closed (`peer_unauthorized` / `proof_invalid`).
* **Disclosure guardrail (`ValidateFrameDisclosure`):** rejects forbidden credential keys (`token`, `secret`, `password`, `api_key`, `authorization`, `private_key`, `cookie`, etc.), raw graph keys (`raw_graph`, `graph_json`, `claims`, `db_path`), sensitive value patterns (`bearer `, `-----begin `, `vestigium/v1`, `/etc/`, `../`), and any `ArtifactRef` whose `audience` differs from the pinned peer audience (`audience_mismatch` / `unauthorized`).

### 1.3 Delivery, Reconnect, Forwarding & Epoch Transfer Invariants

1. **Outbox-before-send & lost-ack recovery:** `PeerNode.SendFrame` commits the signed frame to `fed_outbox` before touching `WireTransport`. If the return `FederationAck` is lost, `fed_outbox` retains `acked=0`; retrying or re-syncing sends the exact same `Key`. The destination's `fed_inbox` uniqueness constraint returns the original `FederationAck` (`Duplicate: true`, identical `InboxSeq`) without starting a second remote job. Conflicting content under an existing `Key` fails closed (`event_conflict`).
2. **Transport ack vs. verified remote receipt:** `contract.FederationAck` confirms durable remote inbox persistence only. `RemoteExecutor.Start` transitions a home effect to `EffectSubmitted` (never `EffectAccepted`) and scopes authorized workflow-local predecessor `ArtifactRef`s (empty or matching `cmd.Namespace`) to `reg.Audience` while rejecting any foreign-audience predecessor ref fail-closed (`audience_mismatch`). Only after the destination peer executes the job, verifies it locally, signs a separate `frame_kind: "receipt"` frame, and Home `RemoteExecutor.Verify` enforces the Ed25519 signature, peer capability `RequiredLevel`, non-empty core `contract.Pins` (`Namespace`, `RunKey`, `EffectKey`, `StepID`, unconditional `Iteration` including `0`, `Attempt >= 1`, `Handle`, `TargetID`, `Pipeline`, `PolicyDigest`), optional pin bindings (`TargetContentDigest`, `EvidenceNode`, `InputFingerprint`), observation cross-checks (`Handle`, `EffectKey`, `OutputDigest`), strict UTC `completed_at`, and `NotAfter` freshness deadline does Home promote the step to `EffectAccepted`.
3. **Partition, reordering & bounded gap recovery:** During a partition, `RemoteExecutor.Start` / `Lookup` return `ErrKindUnknown` (`dispatch_unknown`), Home retains the active slot in `EffectUnknown`, and the disconnected remote peer receives zero new authority. Out-of-order deliveries commit to `fed_inbox` while holding `last_contiguous_seq` below any missing gap. On reconnect, `ReconnectAndSync` queries `PeerCursorStatus`, resends at most `MaxGapSpan` unacked/gap frames per pass, pulls replayable signed receipts strictly after the persisted per-peer receipt cursor (`last_receipt_seq` / `PendingReceiptCursor`, bounded by `MaxGapSpan` per pass with destination-scoped filtering and fail-closed `FetchReceipts` error propagation), and never stalls behind earlier duplicate pages beyond `MaxGapSpan`.
4. **Bounded hop forwarding:** `PeerNode.ForwardFrame` verifies the full incoming Ed25519 signature chain and origin/next-hop `AuthExpiresAt`, rejects `hop_budget == 0` (`hop_budget_exceeded`), strictly decrements `hop_budget` by `1` (capped by `nextPeer.MaxHops`), preserves `OriginAuthority` and all immutable frame/payload fields, signs the decremented hop as `RelayPeer`, and attaches the tamper-evident `OriginProof` parent chain. Receiving peers validate the full proof chain (`VerifyRelayChain`) and reject any hop inflation, stripped proof, expired origin, or widened namespace/audience/target/topic/policy/expiry.
5. **Explicit manual epoch transfer:** Clock progression never steals or transfers home authority. Transfer requires explicit operator `DrainForTransfer` (refused if any unacked outbox rows remain) followed by `TransferEpoch` with a strictly greater `NewEpoch > CurrentEpoch` and audit justification. Both namespace-level and explicit `resource_id`/`graph_id` epochs are enforced; stale-epoch frames fail closed with `stale_epoch`.

---

## 2. Observed C16 Verification & Local v1 Non-Regression

Verified inside `eventum/` via `gofmt`, `go vet ./...` (`linux`, `darwin`, `windows`), `go test -count=1 -v`, `go test -count=1 -race -v`, and `CGO_ENABLED=0 go test -count=1 -v`:

| Scenario / Invariant | Package & Test | Observed Result |
| --- | --- | --- |
| Disabled by default + unchanged local M3 6-scenario suite | `adapter/comlink`: `TestDisabledByDefaultFailsClosed`; `integration/federation`: `TestFederationDisabledLeavesLocalM3SuiteUnchanged` | **PASS** — default `Enabled=false` rejects all federation calls (`capability_missing`); all 6 golden scenarios in [scenarios.json](../examples/scenarios.json) pass with `0` mismatches. |
| Two-peer join (`lint` local, `test` remote, `report` local), lost ack, inbox dedup, home-only authority, separate signed receipt | `integration/federation`: `TestC16TwoPeerJoinLostAckHomeAuthorityAndSeparateVerifiedReceipt` | **PASS** — lost ack recovered with `1` remote start (zero duplicate jobs); transport ack alone never unlocked `report`; worker peer denied dispatching authority (`peer_unauthorized`); signed remote receipt verified by Home unlocked `report` once. |
| Dropped frame, duplicate & reordered frames, contiguous cursor & bounded gap recovery, conflicting key rejection | `adapter/comlink`: `TestLostAckDuplicateReorderedAndBoundedGapRecovery` | **PASS** — seq `4` before `3` with seq `2` dropped held contiguous cursor at `1`; `ReconnectAndSync` closed gap `1 -> 4` with `4` unique remote jobs; conflicting content rejected (`event_conflict`). |
| Network partition, disconnected remote gets zero authority, reconnect + receipt pull + verified Home reconcile | `integration/federation`: `TestC16PartitionReconnectDisconnectedRemoteNoNewAuthorityAndRestart` | **PASS** — partitioned remote launched `0` jobs; Home held slot in `EffectUnknown`; reconnect delivered once, pulled signed receipt via `PollReceipts`, verified pins, and settled workflow to `WorkflowSucceeded`. |
| Forged namespace, unregistered peer, tampered Ed25519 signature, expired authz, credential/raw-graph disclosure, hop exhaustion, no target widening | `adapter/comlink`: `TestAuthDisclosureHopBudgetAndManualEpochTransfer`; `integration/federation`: `TestC16SecurityForgedNamespaceExpiredAuthAndNoImplicitExpansion` | **PASS** — all rejected fail-closed (`namespace_denied`, `peer_unauthorized`, `proof_invalid`, `peer_auth_expired`, `unauthorized`, `audience_mismatch`, `target_denied`, `hop_budget_exceeded`). |
| Manual epoch transfer refuses undrained owner & clock takeover; stale epoch rejected | `adapter/comlink`: `TestAuthDisclosureHopBudgetAndManualEpochTransfer` | **PASS** — 1h clock advance preserved `peer-a@1`; undrained transfer rejected; post-drain transfer to `peer-b@2` rejected stale epoch `1` (`stale_epoch`). |
| Peer SQLite restart persistence & 8-way concurrent duplicate delivery | `adapter/comlink`: `TestRestartPersistenceAndConcurrentDuplicateDelivery` | **PASS** — outbox, inbox dedup, and replayable receipts survived store reopen; 8 concurrent identical deliveries produced `1` inbox commit and `1` remote start under `-race`. |
| Transient `exec.Start` failure after inbox commit recovers cleanly on retry | `adapter/comlink`: `TestTransientExecutorStartFailureRecoversOnRetryWithSingleJob` | **PASS** — attempt 1 failed transiently after `fed_inbox` commit; retry (`dup=true`) idempotently started the remote job once; attempt 3 launched `0` extra starts. |
| Positive 2-hop bounded forwarding (`A -> B -> C`), tamper/proof/expired-origin rejection, per-destination seqs & resource epoch transfer | `adapter/comlink`: `TestBoundedMultiHopForwardingAToBToCAndExpiredOriginRejected`, `TestPerDestinationOutboxSeqAndResourceSpecificEpochTransfer` | **PASS** — `A -> B -> C` executed `test:1` once with `hop_budget` `2 -> 1` and intact `OriginProof`; non-decremented hop, stripped proof, envelope spoof, and expired origin failed closed; multi-destination outbox stayed contiguous with `0` false gaps and resource-specific epoch transfer rejected stale epoch `1`. |
| Strict `RemoteExecutor.Verify` pins, capability verify levels, `Iteration=0`, `completed_at`, `NotAfter` expiry & predecessor audience scoping | `adapter/comlink`: `TestRemoteExecutorVerifyStrictPinsFreshnessAndAudienceScoping` | **PASS** — empty core pins, `Iteration=0` mismatch, unsupported/low `VerifyLevel`, `TargetContentDigest`/obs mismatches, missing/malformed `completed_at`, `NotAfter` expiry, and foreign-audience predecessor refs all failed closed; same-namespace predecessor ref and full pins verified cleanly. |
| Durable per-peer receipt cursor beyond `MaxGapSpan` & fail-closed `FetchReceipts` error propagation | `adapter/comlink`: `TestReconnectAndSyncReceiptCursorBeyondMaxGapSpanAndFetchError` | **PASS** — with `MaxGapSpan=2`, receipts `1..2` advanced cursor contiguously to `2`; partitioned receipts `3..5` recovered across bounded passes (`2 -> 4 -> 5`, `GapSpanTruncated=true` then `false`); isolated `FetchReceipts` errors propagated fail-closed. |

---

## 3. Explicit Gaps Before Any Live Integration

Per [tasks.json](../plan/tasks.json) (`E18`), the following gaps are reported explicitly rather than requesting premature core integration changes:

1. **Live Comlink transport binding:** M4 preview exercises two local peers over in-process `LocalLink`. Connecting across hosts requires a dedicated authenticated Comlink transport implementation (mutual TLS or signed Comlink stream framing, bounded frame sizes, connection timeouts, and peer-identity pinning) with zero ambient credential inheritance.
2. **Peer key management & revocation:** `PeerRegistration.PublicKey` and `AuthExpiresAt` are explicitly supplied in configuration. Live multi-host deployment requires out-of-band operator key distribution, overlapping rotation windows, and immediate peer revocation without weakening offline replay verification.
3. **Inherited live adapter limitations:** Remote execution backed by live `dag-ctl 1.25.0` inherits every gap documented in [compatibility.md](compatibility.md) (no receiver idempotency key, best-effort cancel only, no public CLI/library cryptographic DAG-node handoff verifier, no irreversible commit preconditions, and no Vestigium claim revocation).
4. **Daemon & CLI opt-in surface:** `eventum serve` and `cmd/eventum` intentionally do **not** expose peer enrollment or remote dispatch flags in local v1 (`M0`–`M3`). Wiring opt-in flags into `internal/engine` and `cmd/eventum` is deferred until separate M4 authorization.
5. **Optional non-JSON codecs:** RFC 8785 canonical JSON (`eventum.federation/v1`) is the sole reference encoding. Any future Fari binary codec or evaluator must prove byte-for-byte trace and error-code parity against JSON before adoption.

---

## 4. Mandatory M4 Security Review Checklist (Routing, Disclosure & Authority Transfer)

Before authorizing any live peer enrollment beyond local two-peer testing, reviewers MUST verify every item below:

### Routing & Peer Identity
- [ ] Federation remains disabled by default; opt-in requires explicit operator configuration and registered peer allowlists (no dynamic peer discovery).
- [ ] Every peer enforces exact Ed25519 (or mTLS-pinned) sender identity, destination match, and pinned audience equality on every hop.
- [ ] Outbox-before-send and inbox-uniqueness-before-ack are verified across real process crashes (`SIGKILL`) on both peers' separate SQLite stores.
- [ ] Bounded hop forwarding decrements `hop_budget` monotonically and rejects `0`; intermediaries cannot widen namespace, audience, target, topic, policy digest, or expiry.

### Disclosure & Data Minimization
- [ ] No credentials, bearer tokens, private keys, ambient environment variables, or raw Vestigium graph files ever cross peer boundaries.
- [ ] All forwarded artifact references are opaque, digest-pinned, and scoped strictly to the destination peer's pinned audience.
- [ ] Telemetry and audit logs remain bounded-label and secret-free across cross-peer errors and rejections.

### Authority Transfer & Failure Semantics
- [ ] Home authority alone advances workflow joins, concurrency/daily budgets, and Vestigium claim mutations; remote peers never hold multi-primary write authority.
- [ ] Transport `FederationAck` is never conflated with verified execution acceptance; remote acceptance requires a separate cryptographically verified receipt matching exact `contract.Pins`.
- [ ] Disconnected or partitioned remote peers gain zero new authority; unknown dispatches retain active slots until reconciled.
- [ ] Epoch transfer is strictly manual after draining the prior owner with zero unacked outbox entries; stale-epoch frames fail closed with `stale_epoch` and zero clock-based takeover exists.

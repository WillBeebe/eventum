// Package treewatch implements Eventum's standalone, pure, deterministic
// Eventumd Supervisor Phase 1 state machines for:
//
//  1. Lineage Escalator: observes ONLY verified parent<->child swarm edges
//     (depth >= 1) and emits at most one rate-limited, strictly typed
//     child_stall_advisory to the verified parent_swarm_id when a child holds
//     unresolved attention or dead_letter for >180s, or has a waiting
//     coordinator with zero progress on open obligations for >180s. Dead-letter
//     state latches and never silently unlatches on transient snapshots.
//  2. BridgeWatch: monitors bridge availability and online peer count while
//     remote tasks are active, emitting bridge_reconnect effects with
//     deterministic backoff (30s -> 120s -> 300s) and escalating after 3 failed
//     attempts. Accepts zero URLs.
//
// Purity guarantees:
//   - Zero LLM calls, zero free-text fields, zero URLs.
//   - Zero I/O and zero wall-clock (time.Now) calls inside Reduce.
//   - Self-contained types with zero external module dependencies.
//   - Deterministic SHA-256 EffectKeys for every emitted effect.
package treewatch

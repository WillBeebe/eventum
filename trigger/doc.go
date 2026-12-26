// Package trigger exposes Eventum's minimal public local trigger, coalesced
// campaign wakeup, delivery/ack lookup, and crash-replay port.
//
// It reuses Eventum's strict eventum.event/v1 envelope, eventum.registry/v1
// workflow compilation, fail-closed MatrixAuthorizer, durable SQLite journal
// and outbox, and contract.Executor verification semantics without introducing
// any external broker, cron scan across all campaigns, or reverse dependency on
// consumer packages such as Ada.
//
// Every distinct experiment fact is persisted losslessly to the journal along
// with atomic O(1) per-campaign readiness state inside the same SQLite write
// transaction. Redundant readiness wakeups are coalesced per campaign into at
// most one active wake at a time until drained or acknowledged.
package trigger

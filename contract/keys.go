package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Domain tags for stable SHA-256 key derivation (docs/runtime.md §1,
// docs/vestigium.md).
const (
	DomainEvent      = "event"
	DomainDelivery   = "delivery"
	DomainRun        = "run"
	DomainEffect     = "effect"
	DomainOccurrence = "occurrence"
	DomainRepair     = "repair"
	DomainSnapshot   = "snapshot"
	DomainTimer      = "timer"
	DomainApply      = "apply"
)

// HashCanonical hashes the UTF-8 RFC 8785 canonical JSON array
// [domain, components...] using SHA-256 and returns lowercase hex.
func HashCanonical(domain string, components ...any) (Key, error) {
	if domain == "" {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "key domain tag must not be empty")
	}
	arr := make([]any, 0, len(components)+1)
	arr = append(arr, domain)
	arr = append(arr, components...)
	canon, err := CanonicalizeValue(arr)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return Key(hex.EncodeToString(sum[:])), nil
}

// EventKey derives the stable identity key for an external or internal event:
// sha256(jcs(["event", namespace, source, id])).
func EventKey(namespace, source, id string) (Key, error) {
	if err := ValidateID(namespace); err != nil {
		return "", err
	}
	if err := ValidateID(source); err != nil {
		return "", err
	}
	if err := ValidateID(id); err != nil {
		return "", err
	}
	return HashCanonical(DomainEvent, namespace, source, id)
}

// DeliveryKey derives the stable identity key for a subscription delivery:
// sha256(jcs(["delivery", eventKey, subscriptionID, version])).
func DeliveryKey(eventKey Key, subscriptionID string, version uint64) (Key, error) {
	if err := ValidateKey(eventKey); err != nil {
		return "", err
	}
	if err := ValidateID(subscriptionID); err != nil {
		return "", err
	}
	if version == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "subscription version must be >= 1")
	}
	return HashCanonical(DomainDelivery, string(eventKey), subscriptionID, version)
}

// RunKey derives the stable identity key for a workflow run:
// sha256(jcs(["run", namespace, definitionID, version, triggerKey])).
func RunKey(namespace, definitionID string, version uint64, triggerKey Key) (Key, error) {
	if err := ValidateID(namespace); err != nil {
		return "", err
	}
	if err := ValidateID(definitionID); err != nil {
		return "", err
	}
	if version == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "definition version must be >= 1")
	}
	if err := ValidateKey(triggerKey); err != nil {
		return "", err
	}
	return HashCanonical(DomainRun, namespace, definitionID, version, string(triggerKey))
}

// EffectKey derives the stable identity key for an external effect attempt:
// sha256(jcs(["effect", runKey, stepID, iteration, memberID, attempt])).
// Transport retries reuse the same EffectKey; only a known terminal failure
// under an explicit retry policy increments semantic attempt.
func EffectKey(runKey Key, stepID string, iteration int, memberID string, attempt int) (Key, error) {
	if err := ValidateKey(runKey); err != nil {
		return "", err
	}
	if err := ValidateID(stepID); err != nil {
		return "", err
	}
	if iteration < 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "iteration must be >= 0")
	}
	if err := ValidateID(memberID); err != nil {
		return "", err
	}
	if attempt < 1 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "semantic attempt must be >= 1")
	}
	return HashCanonical(DomainEffect, string(runKey), stepID, iteration, memberID, attempt)
}

// OccurrenceKey derives the stable identity key for a scheduled occurrence:
// sha256(jcs(["occurrence", namespace, scheduleID, version, nominalUTC])).
func OccurrenceKey(namespace, scheduleID string, version uint64, nominalUTC time.Time) (Key, error) {
	if err := ValidateID(namespace); err != nil {
		return "", err
	}
	if err := ValidateID(scheduleID); err != nil {
		return "", err
	}
	if version == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "schedule version must be >= 1")
	}
	if nominalUTC.IsZero() {
		return "", NewError(ErrKindInvalid, ReasonInvalidTimestamp, "nominal UTC instant must be non-zero")
	}
	return HashCanonical(DomainOccurrence, namespace, scheduleID, version, FormatUTC(nominalUTC))
}

// RepairKey derives the stable shared identity key for a Vestigium claim repair:
// sha256(jcs(["repair", namespace, graphID, graphEpoch, claimID,
// inputFingerprint, bindingDigest, redriveGen])).
func RepairKey(namespace, graphID string, graphEpoch uint64, claimID string, inputFingerprint, bindingDigest Digest, redriveGen uint64) (Key, error) {
	if err := ValidateID(namespace); err != nil {
		return "", err
	}
	if err := ValidateID(graphID); err != nil {
		return "", err
	}
	if graphEpoch == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "graph epoch must be >= 1")
	}
	if err := ValidateID(claimID); err != nil {
		return "", err
	}
	if err := ValidateDigest(inputFingerprint); err != nil {
		return "", err
	}
	if err := ValidateDigest(bindingDigest); err != nil {
		return "", err
	}
	return HashCanonical(DomainRepair, namespace, graphID, graphEpoch, claimID, string(inputFingerprint), string(bindingDigest), redriveGen)
}

// TimerKey derives the stable identity key for a persisted timer generation:
// sha256(jcs(["timer", namespace, kind, ownerKey, generation])).
func TimerKey(namespace string, kind TimerKind, ownerKey string, generation uint64) (Key, error) {
	if err := ValidateID(namespace); err != nil {
		return "", err
	}
	if kind == "" {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "timer kind must not be empty")
	}
	if ownerKey == "" {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "timer owner key must not be empty")
	}
	return HashCanonical(DomainTimer, namespace, string(kind), ownerKey, generation)
}

// ApplyKey derives the stable identity key for a two-store conditional apply
// intent: sha256(jcs(["apply", repairKey, targetClaimID, preimageDigest, attempt])).
func ApplyKey(repairKey Key, targetClaimID string, preimageDigest Digest, attempt int) (Key, error) {
	if err := ValidateKey(repairKey); err != nil {
		return "", err
	}
	if err := ValidateID(targetClaimID); err != nil {
		return "", err
	}
	if err := ValidateDigest(preimageDigest); err != nil {
		return "", err
	}
	if attempt < 1 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "apply attempt must be >= 1")
	}
	return HashCanonical(DomainApply, string(repairKey), targetClaimID, string(preimageDigest), attempt)
}

// DepSnapshotPin captures one upstream dependency snapshot inside a ClaimPinEntry.
type DepSnapshotPin struct {
	DepID          string `json:"dep_id"`
	Revision       uint64 `json:"revision"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// ClaimPinEntry is the canonical per-claim record hashed by SnapshotFingerprint.
// It excludes observed wall time, queue position, unrelated claims, and mutable
// diagnostics (docs/vestigium.md).
type ClaimPinEntry struct {
	ID                  string           `json:"id"`
	Revision            uint64           `json:"revision"`
	EvidenceSHA256      string           `json:"evidence_sha256"`
	ExpiryUTC           string           `json:"expiry_utc"`
	Revoked             bool             `json:"revoked"`
	Dependencies        []string         `json:"dependencies"`
	DependencySnapshots []DepSnapshotPin `json:"dependency_snapshots"`
}

// SnapshotFingerprint derives the canonical input fingerprint for a claim and
// all of its transitive ancestors (docs/vestigium.md):
// sha256(jcs(["snapshot", graphID, graphEpoch, targetID, sortedEntries])).
// Claim IDs, dependency IDs, and dependency snapshots are sorted by UTF-8 bytes.
func SnapshotFingerprint(graphID string, graphEpoch uint64, targetID string, entries []ClaimPinEntry) (Digest, error) {
	if err := ValidateID(graphID); err != nil {
		return "", err
	}
	if graphEpoch == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "graph epoch must be >= 1")
	}
	if err := ValidateID(targetID); err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "", NewError(ErrKindInvalid, ReasonInvalidID, "snapshot fingerprint requires at least the target claim")
	}

	normalized := make([]ClaimPinEntry, len(entries))
	seen := make(map[string]struct{}, len(entries))
	hasTarget := false
	for i, e := range entries {
		if err := ValidateID(e.ID); err != nil {
			return "", err
		}
		if _, dup := seen[e.ID]; dup {
			return "", NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate claim %q in snapshot entries", e.ID))
		}
		seen[e.ID] = struct{}{}
		if e.ID == targetID {
			hasTarget = true
		}
		if e.Revision == 0 {
			return "", NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("claim %q revision must be >= 1", e.ID))
		}
		if err := ValidateDigest(Digest(e.EvidenceSHA256)); err != nil {
			return "", err
		}
		expTime, err := ParseUTC(e.ExpiryUTC)
		if err != nil {
			return "", err
		}
		deps := slices.Clone(e.Dependencies)
		if deps == nil {
			deps = []string{}
		}
		slices.SortFunc(deps, strings.Compare)

		snaps := slices.Clone(e.DependencySnapshots)
		if snaps == nil {
			snaps = []DepSnapshotPin{}
		}
		for _, snap := range snaps {
			if err := ValidateID(snap.DepID); err != nil {
				return "", err
			}
			if snap.Revision == 0 {
				return "", NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("dependency snapshot %q revision must be >= 1", snap.DepID))
			}
			if err := ValidateDigest(Digest(snap.EvidenceSHA256)); err != nil {
				return "", err
			}
		}
		slices.SortFunc(snaps, func(a, b DepSnapshotPin) int {
			return strings.Compare(a.DepID, b.DepID)
		})

		normalized[i] = ClaimPinEntry{
			ID:                  e.ID,
			Revision:            e.Revision,
			EvidenceSHA256:      e.EvidenceSHA256,
			ExpiryUTC:           FormatUTC(expTime),
			Revoked:             e.Revoked,
			Dependencies:        deps,
			DependencySnapshots: snaps,
		}
	}
	if !hasTarget {
		return "", NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("target claim %q missing from snapshot entries", targetID))
	}
	slices.SortFunc(normalized, func(a, b ClaimPinEntry) int {
		return strings.Compare(a.ID, b.ID)
	})

	k, err := HashCanonical(DomainSnapshot, graphID, graphEpoch, targetID, normalized)
	if err != nil {
		return "", err
	}
	return Digest(k), nil
}

// FixtureEvidenceDigest computes the deterministic conformance fixture evidence
// digest defined in docs/conformance.md: sha256(UTF-8 "<claimID>:<revision>").
func FixtureEvidenceDigest(claimID string, revision uint64) Digest {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", claimID, revision)))
	return Digest(hex.EncodeToString(sum[:]))
}

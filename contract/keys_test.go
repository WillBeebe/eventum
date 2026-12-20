package contract

import (
	"testing"
	"time"
)

// Pinned SHA-256 test vectors independently verified against RFC 8785 JCS.
// Any unintended change to key canonicalization or domain tags breaks these.
const (
	vecEventKey         = Key("815c4c5c41ae448db9c4463d4577564aef3fbe40e863fcfc6483e3b5c81e8f8f")
	vecEventKeyOtherNS  = Key("c014dabd3a68858881aeb4cc473a7e6d03b845329454d5701df690ad34022435")
	vecDeliveryKey      = Key("c6a1c4b57f5e17a2652deeeca03dfce76cd3288ba26f44929e4a4da2c24e42ae")
	vecRunKey           = Key("3b0a33d56578fbfbf636bac1f4aa3338995c01eecec63a594fd18044d76103ef")
	vecEffectKey        = Key("9e0248fada3b1a5c10a49c9ba35c83e82bcdaf6f3908bf5e76e48f65dd1776f7")
	vecOccurrenceKey    = Key("5b413d9add9f953f3068c3a0ba4c9730e6c2853e5ab35addda5a1c82d6af3cb5")
	vecSrc7Digest       = Digest("f3b88522580be6bd011352167ec2e04cb8c2deedd2ba97ff0782d36dc615503d")
	vecBld1Digest       = Digest("ac9d2f4763a020fbdf830f4644d28154af91f4161fd20179ee753e8a328a731b")
	vecSnapshotFP       = Digest("1fda565bc6d16e7eefcb1e6feded4cbef987526bf7fee91471cfd6f1a4b243cd")
	vecBindingDigest    = Digest("d9cfc13d96438496b56ad95eec92d7cf0d41d3692c9e96a4c8ac9f0cff1b68f2")
	vecRepairKey        = Key("b9c5a0dee8f804c2ec191008df58d4cc369d41aed91788c1812a29f11d1c9b22")
	vecNonASCIIEventDig = Digest("5e628e8d3dcecfa5150f46c73d0c3fe0fdee70da4b9be7ef32334f437e7f6446")
)

func TestPinnedKeyVectors(t *testing.T) {
	evKey, err := EventKey("demo", "builds", "build-42-accepted")
	if err != nil || evKey != vecEventKey {
		t.Fatalf("EventKey = %q (err=%v), want %q", evKey, err, vecEventKey)
	}

	evKeyOther, err := EventKey("other", "builds", "build-42-accepted")
	if err != nil || evKeyOther != vecEventKeyOtherNS {
		t.Fatalf("EventKey(other) = %q (err=%v), want %q", evKeyOther, err, vecEventKeyOtherNS)
	}
	if evKey == evKeyOther {
		t.Fatal("distinct namespaces collided on EventKey")
	}

	delKey, err := DeliveryKey(evKey, "audit", 1)
	if err != nil || delKey != vecDeliveryKey {
		t.Fatalf("DeliveryKey = %q (err=%v), want %q", delKey, err, vecDeliveryKey)
	}

	runKey, err := RunKey("demo", "audit", 1, delKey)
	if err != nil || runKey != vecRunKey {
		t.Fatalf("RunKey = %q (err=%v), want %q", runKey, err, vecRunKey)
	}

	effKey, err := EffectKey(runKey, "lint", 0, "lint", 1)
	if err != nil || effKey != vecEffectKey {
		t.Fatalf("EffectKey = %q (err=%v), want %q", effKey, err, vecEffectKey)
	}

	nominal := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	occKey, err := OccurrenceKey("demo", "daily", 1, nominal)
	if err != nil || occKey != vecOccurrenceKey {
		t.Fatalf("OccurrenceKey = %q (err=%v), want %q", occKey, err, vecOccurrenceKey)
	}
	// Non-UTC location representing the same instant must hash identically.
	occKeyTZ, err := OccurrenceKey("demo", "daily", 1, nominal.In(time.FixedZone("EST", -5*3600)))
	if err != nil || occKeyTZ != occKey {
		t.Fatalf("OccurrenceKey timezone normalization mismatch: %q vs %q (err=%v)", occKeyTZ, occKey, err)
	}

	src7 := FixtureEvidenceDigest("source", 7)
	if src7 != vecSrc7Digest {
		t.Fatalf("FixtureEvidenceDigest(source,7) = %q, want %q", src7, vecSrc7Digest)
	}
	bld1 := FixtureEvidenceDigest("build", 1)
	if bld1 != vecBld1Digest {
		t.Fatalf("FixtureEvidenceDigest(build,1) = %q, want %q", bld1, vecBld1Digest)
	}

	// Pass entries in unsorted order; SnapshotFingerprint must normalize deterministically.
	entries := []ClaimPinEntry{
		{
			ID:                  "source",
			Revision:            7,
			EvidenceSHA256:      string(src7),
			ExpiryUTC:           "2030-01-08T09:00:00Z",
			Revoked:             false,
			Dependencies:        nil,
			DependencySnapshots: nil,
		},
		{
			ID:             "build",
			Revision:       1,
			EvidenceSHA256: string(bld1),
			ExpiryUTC:      "2030-01-02T09:00:00Z",
			Revoked:        false,
			Dependencies:   []string{"source"},
			DependencySnapshots: []DepSnapshotPin{
				{DepID: "source", Revision: 7, EvidenceSHA256: string(src7)},
			},
		},
	}
	fp, err := SnapshotFingerprint("release", 1, "build", entries)
	if err != nil || fp != vecSnapshotFP {
		t.Fatalf("SnapshotFingerprint = %q (err=%v), want %q", fp, err, vecSnapshotFP)
	}

	bindingDig, err := CanonicalJSONDigest([]byte(`{"graph":"release","claim":"build"}`))
	if err != nil || bindingDig != vecBindingDigest {
		t.Fatalf("bindingDigest = %q (err=%v), want %q", bindingDig, err, vecBindingDigest)
	}

	repKey, err := RepairKey("demo", "release", 1, "build", fp, bindingDig, 0)
	if err != nil || repKey != vecRepairKey {
		t.Fatalf("RepairKey = %q (err=%v), want %q", repKey, err, vecRepairKey)
	}
}

func TestPinnedNonASCIIAndKeyReorderingEventVector(t *testing.T) {
	rawA := []byte(`{
		"type":"build.accepted",
		"subject":"build-42",
		"source":"builds",
		"schema":"eventum.event/v1",
		"occurred_at":"2030-01-01T09:00:00Z",
		"namespace":"demo",
		"id":"build-42-accepted",
		"correlation":"build-42",
		"data":{
			"\ufb33":true,
			"日本語":-42,
			"\ud83d\ude00":"smile",
			"€":"café\/ok<>&",
			"a":1
		}
	}`)
	rawB := []byte(`{
		"schema":"eventum.event/v1",
		"namespace":"demo",
		"source":"builds",
		"id":"build-42-accepted",
		"type":"build.accepted",
		"subject":"build-42",
		"occurred_at":"2030-01-01T09:00:00.000000000Z",
		"correlation":"build-42",
		"data":{
			"a":1,
			"€":"café/ok<>&",
			"日本語":-42,
			"😀":"smile",
			"דּ":true
		}
	}`)

	evA, err := DecodeEvent(rawA)
	if err != nil {
		t.Fatalf("DecodeEvent(rawA) failed: %v", err)
	}
	evB, err := DecodeEvent(rawB)
	if err != nil {
		t.Fatalf("DecodeEvent(rawB) failed: %v", err)
	}

	digA, err := EventContentDigest(evA)
	if err != nil {
		t.Fatalf("EventContentDigest(evA) failed: %v", err)
	}
	digB, err := EventContentDigest(evB)
	if err != nil {
		t.Fatalf("EventContentDigest(evB) failed: %v", err)
	}
	if digA != vecNonASCIIEventDig {
		t.Fatalf("digA = %q, want pinned vector %q", digA, vecNonASCIIEventDig)
	}
	if digA != digB {
		t.Fatalf("reordered keys / normalized timestamp produced different digests: %q vs %q", digA, digB)
	}
}

func TestKeyDerivationValidationErrors(t *testing.T) {
	if _, err := EventKey("demo/bad", "builds", "id1"); !IsReason(err, ReasonInvalidID) {
		t.Fatalf("expected invalid id, got %v", err)
	}
	if _, err := DeliveryKey("not-a-hex-key", "sub", 1); !IsReason(err, ReasonInvalidID) {
		t.Fatalf("expected invalid key, got %v", err)
	}
	if _, err := DeliveryKey(vecEventKey, "sub", 0); !IsReason(err, ReasonInvalidID) {
		t.Fatalf("expected version >= 1 error, got %v", err)
	}
	if _, err := EffectKey(vecRunKey, "lint", 0, "lint", 0); !IsReason(err, ReasonInvalidID) {
		t.Fatalf("expected attempt >= 1 error, got %v", err)
	}
	if _, err := OccurrenceKey("demo", "daily", 1, time.Time{}); !IsReason(err, ReasonInvalidTimestamp) {
		t.Fatalf("expected zero timestamp error, got %v", err)
	}
	if _, err := SnapshotFingerprint("release", 1, "missing", []ClaimPinEntry{{
		ID:             "source",
		Revision:       1,
		EvidenceSHA256: string(vecSrc7Digest),
		ExpiryUTC:      "2030-01-01T09:00:00Z",
	}}); !IsReason(err, ReasonMissingReference) {
		t.Fatalf("expected missing target claim error, got %v", err)
	}
}

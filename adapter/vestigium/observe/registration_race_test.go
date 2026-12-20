package observe

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/vestigium"
)

func TestGraphRegistry_ObserveRegisteredTOCTOURollbackRace(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 5, 1, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "release.graph.json")

	g := vestigium.New()
	ev1 := string(contract.FixtureEvidenceDigest("source", 1))
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "source",
		Statement:      "source claim",
		EvidenceSHA256: ev1,
		Author:         "ci",
		Dependencies:   []string{},
		Confidence:     1.0,
		Expiry:         t0.Add(time.Hour),
	}, t0); err != nil {
		t.Fatalf("g.Add: %v", err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("vestigium.Save: %v", err)
	}

	obs := New(Config{})
	reg := NewGraphRegistry(obs)
	caps := contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true, Revocation: true}
	if _, err := reg.Register(ctx, "demo", contract.GraphSpec{
		ID: "release", Epoch: 1, StorageAlias: "release-store",
	}, graphPath, false, &caps); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Synchronize Goroutine A right after reading rev 1 while unlocked, advance the
	// graph on disk to rev 2 and observe rev 2 in Goroutine B, then release A.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	reg.mu.Lock()
	reg.afterObserveHook = func(s contract.Snapshot) {
		if s.Claims["source"].Revision == 1 {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
	}
	reg.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		_, err := reg.ObserveRegistered(ctx, "demo", "release", t0)
		errCh <- err
	}()

	<-entered
	ev2 := string(contract.FixtureEvidenceDigest("source", 2))
	if err := vestigium.Update(graphPath, func(cur *vestigium.Graph) error {
		exp := t0.Add(2 * time.Hour)
		_, err := cur.Revise(vestigium.ClaimRevision{ID: "source", EvidenceSHA256: &ev2, Expiry: &exp}, t0.Add(time.Second))
		return err
	}); err != nil {
		t.Fatalf("vestigium.Update rev 2: %v", err)
	}
	snap2, err := reg.ObserveRegistered(ctx, "demo", "release", t0.Add(time.Second))
	if err != nil || snap2.Claims["source"].Revision != 2 {
		t.Fatalf("concurrent rev 2 ObserveRegistered = (rev=%d, err=%v)", snap2.Claims["source"].Revision, err)
	}
	close(release)

	if err := <-errCh; !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("stale concurrent rev 1 commit expected ReasonGraphRollback, got %v", err)
	}
	got, ok := reg.Get("demo", "release")
	if !ok || got.LastSnapshot == nil || got.LastSnapshot.Claims["source"].Revision != 2 {
		t.Fatalf("LastSnapshot regressed: %+v", got.LastSnapshot)
	}

	// Concurrent epoch replacement during ObserveRegistered must fail closed rather than leaking stale epoch 1.
	enteredEpoch := make(chan struct{})
	releaseEpoch := make(chan struct{})
	var onceEpoch sync.Once
	reg.mu.Lock()
	reg.afterObserveHook = func(_ contract.Snapshot) {
		onceEpoch.Do(func() {
			close(enteredEpoch)
			<-releaseEpoch
		})
	}
	reg.mu.Unlock()

	errEpochCh := make(chan error, 1)
	go func() {
		_, err := reg.ObserveRegistered(ctx, "demo", "release", t0.Add(2*time.Second))
		errEpochCh <- err
	}()
	<-enteredEpoch
	if _, err := reg.Register(ctx, "demo", contract.GraphSpec{
		ID: "release", Epoch: 2, StorageAlias: "release-store",
	}, graphPath, false, &caps); err != nil {
		t.Fatalf("Register epoch 2: %v", err)
	}
	close(releaseEpoch)
	if err := <-errEpochCh; !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("stale epoch 1 ObserveRegistered expected ReasonGraphRollback, got %v", err)
	}
}

// TestGraphRegistry_HardeningInvariants verifies same-epoch Spec update and InputFingerprint rollback checks.

func TestGraphRegistry_HardeningInvariants(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2031, 5, 2, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "harden.graph.json")

	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "source",
		Statement:      "s",
		EvidenceSHA256: string(contract.FixtureEvidenceDigest("source", 1)),
		Author:         "ci",
		Dependencies:   []string{},
		Confidence:     1.0,
		Expiry:         t0.Add(time.Hour),
	}, t0); err != nil {
		t.Fatalf("g.Add: %v", err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("vestigium.Save: %v", err)
	}

	reg := NewGraphRegistry(New(Config{}))
	caps := contract.ClaimCapabilities{Adapter: "vestigium", ReadOnlyPlan: true, Revocation: true}
	if _, err := reg.Register(ctx, "demo", contract.GraphSpec{
		ID: "harden", Epoch: 1, StorageAlias: "harden-store", RequireRevocation: false,
	}, graphPath, false, &caps); err != nil {
		t.Fatalf("Register #1: %v", err)
	}
	r2, err := reg.Register(ctx, "demo", contract.GraphSpec{
		ID: "harden", Epoch: 1, StorageAlias: "harden-store", RequireRevocation: true,
	}, graphPath, false, &caps)
	if err != nil || !r2.Spec.RequireRevocation {
		t.Fatalf("same-epoch Register should update Spec.RequireRevocation: (%+v, err=%v)", r2, err)
	}

	// CheckRollback must reject Dependencies or Expiry tampering even when Revision/EvidenceSHA256/CreatedAt match.
	snap1 := contract.Snapshot{
		Graph: contract.GraphRef{GraphID: "harden", Epoch: 1},
		Claims: map[string]contract.ClaimView{
			"source": {
				ID:             "source",
				Revision:       1,
				EvidenceSHA256: contract.FixtureEvidenceDigest("source", 1),
				Expiry:         t0.Add(time.Hour),
				Dependencies:   []string{"root"},
				CreatedAt:      t0,
			},
		},
	}
	snapDepTamper := snap1
	snapDepTamper.Claims = map[string]contract.ClaimView{
		"source": {
			ID:             "source",
			Revision:       1,
			EvidenceSHA256: contract.FixtureEvidenceDigest("source", 1),
			Expiry:         t0.Add(time.Hour),
			Dependencies:   []string{"evil-dep"},
			CreatedAt:      t0,
		},
	}
	if err := CheckRollback(snap1, snapDepTamper); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback on Dependencies mutation at unchanged revision, got %v", err)
	}
	snapExpTamper := snap1
	snapExpTamper.Claims = map[string]contract.ClaimView{
		"source": {
			ID:             "source",
			Revision:       1,
			EvidenceSHA256: contract.FixtureEvidenceDigest("source", 1),
			Expiry:         t0.Add(2 * time.Hour),
			Dependencies:   []string{"root"},
			CreatedAt:      t0,
		},
	}
	if err := CheckRollback(snap1, snapExpTamper); !contract.IsReason(err, contract.ReasonGraphRollback) {
		t.Fatalf("expected ReasonGraphRollback on Expiry mutation at unchanged revision, got %v", err)
	}
}

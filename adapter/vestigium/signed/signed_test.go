package signed_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	vsbridge "github.com/WillBeebe/eventum/adapter/vestigium/signed"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
	nexcontract "github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/vestigium"
	vsigned "github.com/WillBeebe/vestigium/signed"
)

func testID(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("EVENTUM SIGNED BRIDGE TEST: sign " + label))
	enc := sha256.Sum256([]byte("EVENTUM SIGNED BRIDGE TEST: enc " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(enc[:])
	if err != nil {
		t.Fatal(err)
	}
	return nex.Identity{Signing: ed25519.NewKeyFromSeed(sig[:]), Encryption: priv.Bytes()}
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type staticExecutor struct {
	completedAt time.Time
	outputDig   contract.Digest
}

func (e staticExecutor) Capabilities(context.Context) (contract.ExecutorCapabilities, error) {
	return contract.ExecutorCapabilities{Adapter: "signed-test-exec", Version: "1", VerifyLevels: []contract.VerifyLevel{contract.VerifyAccepted}}, nil
}
func (e staticExecutor) Start(context.Context, contract.Command) (contract.Handle, error) {
	return "", nil
}
func (e staticExecutor) Lookup(context.Context, contract.Key) (contract.Observation, error) {
	return contract.Observation{}, nil
}
func (e staticExecutor) Inspect(context.Context, contract.Handle) (contract.Observation, error) {
	return contract.Observation{}, nil
}
func (e staticExecutor) Cancel(context.Context, contract.Handle) (contract.Observation, error) {
	return contract.Observation{}, nil
}
func (e staticExecutor) Verify(_ context.Context, pins contract.Pins, obs contract.Observation) (contract.Evidence, error) {
	return contract.Evidence{
		Verified:         true,
		Level:            contract.VerifyAccepted,
		ReceiptRef:       "receipt:" + string(obs.Handle),
		Handle:           obs.Handle,
		EffectKey:        pins.EffectKey,
		RunKey:           pins.RunKey,
		NodeID:           pins.EvidenceNode,
		OutputDigest:     e.outputDig,
		CompletedAt:      e.completedAt,
		VerifiedAt:       e.completedAt,
		PolicyVersion:    "v1",
		PolicyDigest:     pins.PolicyDigest,
		InputFingerprint: pins.InputFingerprint,
	}, nil
}

type phaseAuth struct {
	service attest.TimeService
	onBegin func()
	onEnd   func()
}

func (p phaseAuth) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error) {
	p.onBegin()
	return p.service.Begin(ctx, profile, intent)
}

func (p phaseAuth) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error) {
	p.onEnd()
	return p.service.Finish(ctx, challenge, packet)
}

func TestSignedBridgeApplyChainRevocationAndHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "eventum.db")
	graphPath := filepath.Join(dir, "release.json")

	const (
		domain   = "lab.example"
		ns       = "prod"
		graphID  = "release-graph"
		author   = "eventum-author"
		audience = "eventum.example"
	)

	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	tApply := time.Date(2026, 12, 20, 12, 3, 15, 0, time.UTC)
	tRotate := time.Date(2026, 12, 20, 12, 4, 0, 0, time.UTC)
	tRevoke := time.Date(2026, 12, 20, 12, 5, 0, 0, time.UTC)
	tClockExp := time.Date(2026, 12, 20, 12, 10, 0, 0, time.UTC)
	tAudit := time.Date(2026, 12, 20, 12, 40, 0, 0, time.UTC)
	tLogExp := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)

	// Set up Nexum trust log with claim_author delegation and subsequent rotation.
	keyLog, err := trust.NewFileKeyLog(filepath.Join(dir, "floors"))
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := nexcontract.NewLocalSigner(testID(t, "root"))
	rootPub, _ := rootSigner.Public()
	author1ID := testID(t, "author1")
	author1Pub, _ := author1ID.Public()
	author2ID := testID(t, "author2")
	author2Pub, _ := author2ID.Public()

	e1, err := keyLog.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "1", Previous: shaHex(nil), Op: "delegate",
		Next: &trust.Delegation{
			Principal: author, Role: "claim_author", Scope: graphID, Key: author1Pub,
			NotBefore: t1.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1Hash, _ := e1.TryPacketHash()
	h1 := trust.Head{Sequence: "1", Hash: h1Hash}
	cp1, err := keyLog.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h1, Expires: tLogExp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}
	anchor1 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: time.Hour}
	snap1, err := trust.ReplayPinned(b1, anchor1, tApply)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 2-claim Vestigium graph (source -> build) and initialize signed tips.
	g := vestigium.New()
	cSource, err := g.Add(vestigium.ClaimInput{
		ID: "source", Statement: "pinned source commit",
		EvidenceSHA256: string(contract.FixtureEvidenceDigest("source", 1)),
		Author:         author, Confidence: 1.0, Expiry: tLogExp,
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	cBuild, err := g.Add(vestigium.ClaimInput{
		ID: "build", Statement: "reproduced release binary",
		EvidenceSHA256: string(contract.FixtureEvidenceDigest("build", 1)),
		Author:         author, Dependencies: []string{"source"}, Confidence: 0.95, Expiry: tLogExp,
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatal(err)
	}

	tips, err := vsigned.NewFileTipStore(filepath.Join(dir, "tips"))
	if err != nil {
		t.Fatal(err)
	}
	initOpts := vsigned.SignOptions{
		Identity: author1ID, View: snap1, Principal: author, Audience: audience, Lifetime: 30 * time.Minute, Now: t1,
	}
	if _, err := tips.Create(ctx, graphID, cSource, initOpts); err != nil {
		t.Fatal(err)
	}
	envBuild1, err := tips.Create(ctx, graphID, cBuild, initOpts)
	if err != nil {
		t.Fatal(err)
	}

	// Set up Eventum SQLiteStore + Applier wired with signed RevocationChecker.
	st, err := store.Open(ctx, dbPath, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	clk := testkit.NewFakeClock(tApply)
	applier, err := apply.New(apply.Config{
		Store:       st,
		Clock:       clk,
		Revocations: vsbridge.NewRevocationChecker(tips),
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := vsbridge.NewBridge(applier, tips)
	if err != nil {
		t.Fatal(err)
	}

	// Verify all tips initially match the mutable graph.
	if verifiedTips, err := bridge.VerifyGraphTips(graphPath, graphID); err != nil || len(verifiedTips) != 2 {
		t.Fatalf("VerifyGraphTips failed: %d err=%v", len(verifiedTips), err)
	}

	// Set up 2-of-3 time authorities for day-1 historical bracketing of the apply.
	clockNow := tApply.Add(-5 * time.Second)
	tp := attest.TimePolicy{
		Schema: attest.TimePolicySchema, FariSHA256: attest.PolicySHA256, Quorum: "2", MaxSpanMS: "30000",
	}
	var auths []attest.TimeAuthority
	for i := 1; i <= 3; i++ {
		name := "clock-" + strconv.Itoa(i)
		s, _ := nexcontract.NewLocalSigner(testID(t, name))
		pub, _ := s.Public()
		tp.Authorities = append(tp.Authorities, attest.Authority{
			Operator: name, Key: pub,
			From: t1.Format(time.RFC3339Nano), Until: tClockExp.Format(time.RFC3339Nano), ErrorMS: "250",
		})
		if i <= 2 {
			auths = append(auths, phaseAuth{
				service: attest.TimeService{Signer: s, Clock: func() (time.Time, error) { return clockNow, nil }},
				onBegin: func() { clockNow = tApply.Add(-5 * time.Second) },
				onEnd:   func() { clockNow = tApply.Add(5 * time.Second) },
			})
		}
	}
	slices.SortFunc(tp.Authorities, func(a, b attest.Authority) int { return strings.Compare(a.Key.ID(), b.Key.ID()) })

	// Execute a verified Eventum ApplySigned on "build" (rev 1 -> rev 2).
	buildPin, ancPins, err := observe.BuildClaimPins(g, "build", tApply)
	if err != nil {
		t.Fatal(err)
	}
	entries := append([]contract.ClaimPinEntry{buildPin}, ancPins...)
	fp, err := contract.SnapshotFingerprint(graphID, 1, "build", entries)
	if err != nil {
		t.Fatal(err)
	}
	policyDig := contract.FixtureEvidenceDigest("policy", 1)
	binding := contract.MaintenanceSpec{Graph: graphID, Claim: "build", Node: "repro-node", TTLS: 3600}
	bindingDig, _ := contract.CanonicalDigest(binding)
	ref := contract.GraphRef{Namespace: ns, GraphID: graphID, Epoch: 1, ResolvedPath: graphPath}
	repairKey := contract.Key(shaHex([]byte("repair:build:1")))
	handle := contract.Handle("handle-build-1")
	newOutDig := contract.FixtureEvidenceDigest("build", 2)

	res, err := bridge.ApplySigned(ctx, apply.ApplyRequest{
		Executor:            staticExecutor{completedAt: tApply, outputDig: newOutDig},
		Pins:                contract.Pins{Namespace: ns, RunKey: contract.Key(shaHex([]byte("run:build:1"))), EffectKey: contract.Key(shaHex([]byte("eff:build:1"))), Handle: handle, PolicyDigest: policyDig, InputFingerprint: fp, EvidenceNode: "repro-node", RequiredLevel: contract.VerifyAccepted},
		Observation:         contract.Observation{Handle: handle, Status: contract.EffectCompleted, ObservedAt: tApply},
		RecordedHandle:      handle,
		RepairKey:           repairKey,
		Attempt:             1,
		Graph:               ref,
		ClaimID:             "build",
		ExpectedPreimage:    buildPin,
		ExpectedAncestors:   ancPins,
		ExpectedFingerprint: fp,
		Binding:             binding,
		BindingDigest:       bindingDig,
		PolicyDigest:        policyDig,
		ProposedAuthor:      author,
		WriteTime:           tApply,
	}, vsigned.SignOptions{
		Identity:        author1ID,
		View:            snap1,
		Principal:       author,
		Audience:        audience,
		Lifetime:        5 * time.Minute,
		Now:             tApply,
		TimePolicy:      &tp,
		TimeAuthorities: auths,
	})
	if err != nil {
		t.Fatalf("ApplySigned failed: %v", err)
	}
	if res.Apply.Outcome.Status != contract.ApplyApplied || res.Envelope == nil || res.Envelope.Revision != 2 || res.Envelope.Previous != envBuild1.PacketID {
		t.Fatalf("unexpected ApplySigned result: %+v", res)
	}

	// Graph tips remain consistent after apply.
	if _, err := bridge.VerifyClaimTip(graphPath, graphID, "build"); err != nil {
		t.Fatalf("VerifyClaimTip after ApplySigned failed: %v", err)
	}

	// Rotate author1 -> author2 at head 2, then cryptographically tombstone ancestor "source".
	e2, err := keyLog.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "2", Previous: h1Hash, Op: "rotate", Target: author1Pub.ID(),
		Next: &trust.Delegation{
			Principal: author, Role: "claim_author", Scope: graphID, Key: author2Pub,
			NotBefore: tRotate.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	h2Hash, _ := e2.TryPacketHash()
	h2 := trust.Head{Sequence: "2", Hash: h2Hash}
	cp2, err := keyLog.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h2, Expires: tLogExp.Format(time.RFC3339Nano),
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp2)
	if err != nil {
		t.Fatal(err)
	}
	anchor2 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h2, MaxAge: time.Hour}
	snap2, err := trust.ReplayPinned(b2, anchor2, tRevoke)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := bridge.RevokeClaim(ctx, graphID, "source", vsigned.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke, RevokeReason: "upstream source compromised",
	}); err != nil {
		t.Fatalf("RevokeClaim(source) failed: %v", err)
	}

	// Subsequent Eventum repair on descendant "build" MUST be blocked by RevocationChecker!
	g2, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatal(err)
	}
	buildPin2, ancPins2, err := observe.BuildClaimPins(g2, "build", tRevoke)
	if err != nil {
		t.Fatal(err)
	}
	entries2 := append([]contract.ClaimPinEntry{buildPin2}, ancPins2...)
	fp2, _ := contract.SnapshotFingerprint(graphID, 1, "build", entries2)
	clk.Set(tRevoke)
	handle2 := contract.Handle("handle-build-2")
	_, err = bridge.ApplySigned(ctx, apply.ApplyRequest{
		Executor:            staticExecutor{completedAt: tRevoke, outputDig: contract.FixtureEvidenceDigest("build", 3)},
		Pins:                contract.Pins{Namespace: ns, RunKey: contract.Key(shaHex([]byte("run:build:2"))), EffectKey: contract.Key(shaHex([]byte("eff:build:2"))), Handle: handle2, PolicyDigest: policyDig, InputFingerprint: fp2, EvidenceNode: "repro-node", RequiredLevel: contract.VerifyAccepted},
		Observation:         contract.Observation{Handle: handle2, Status: contract.EffectCompleted, ObservedAt: tRevoke},
		RecordedHandle:      handle2,
		RepairKey:           contract.Key(shaHex([]byte("repair:build:2"))),
		Attempt:             1,
		Graph:               ref,
		ClaimID:             "build",
		ExpectedPreimage:    buildPin2,
		ExpectedAncestors:   ancPins2,
		ExpectedFingerprint: fp2,
		Binding:             binding,
		BindingDigest:       bindingDig,
		PolicyDigest:        policyDig,
		ProposedAuthor:      author,
		WriteTime:           tRevoke,
	}, vsigned.SignOptions{
		Identity: author2ID, View: snap2, Principal: author, Audience: audience, Lifetime: 5 * time.Minute, Now: tRevoke,
	})
	if contract.ReasonOf(err) != contract.ReasonClaimRevoked {
		t.Fatalf("expected ReasonClaimRevoked when ancestor tombstoned, got err=%v (reason=%s)", err, contract.ReasonOf(err))
	}

	// Earlier rev 2 signed claim-change (from now-retired author1) remains historically verifiable at tAudit!
	hist, cc, err := vsigned.VerifyHistorical(
		*res.Envelope, b2, anchor2,
		attest.TimePins{Policy: tp, RootOperator: "admin", SignerOperator: "eventum-ops", AsOf: tAudit.Add(-time.Minute), MaxAge: 2 * time.Minute},
		graphID, "build", author, audience, time.Minute, tAudit,
	)
	if err != nil || hist.Witnesses != 2 || cc.Op != "replace" || cc.Revision != "2" {
		t.Fatalf("historical verification of Eventum claim-change failed: hist=%+v cc=%+v err=%v", hist, cc, err)
	}
}

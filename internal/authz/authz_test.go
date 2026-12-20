package authz_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
)

func basePolicy() authz.Policy {
	return authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:    "ci-publisher",
				Capabilities: []contract.Capability{contract.CapPublish, contract.CapSubscribe},
				Namespaces:   []string{"demo"},
				Sources:      []string{"builds"},
				Topics:       []string{"build.accepted"},
				Audiences:    []string{"demo"},
			},
			{
				Principal:    "dispatcher",
				Capabilities: []contract.Capability{contract.CapStart, contract.CapReadEvidence, contract.CapMutateClaim},
				Namespaces:   []string{"demo"},
				Targets:      []string{"lint", "test", "report"},
				Graphs:       []string{"release"},
				Audiences:    []string{"demo"},
			},
			{
				Principal: "eventum.authority",
				Capabilities: []contract.Capability{
					contract.CapPublish, contract.CapSubscribe, contract.CapStart,
					contract.CapReadEvidence, contract.CapMutateClaim,
				},
				Namespaces:          []string{"demo"},
				Sources:             []string{"eventum.authority"},
				Topics:              []string{contract.TopicEffectAccepted, contract.TopicWorkflowSucceeded, contract.TopicVestigiumClaimRevised},
				Targets:             []string{"lint", "test", "report"},
				Graphs:              []string{"release"},
				Audiences:           []string{"demo"},
				IsInternalAuthority: true,
			},
			{
				Principal:    "operator",
				Capabilities: []contract.Capability{contract.CapAdminister, contract.CapRedrive},
				Namespaces:   []string{"demo"},
				Audiences:    []string{"demo"},
			},
		},
	}
}

func TestMatrixAuthorizer_SeparatedCapabilitiesAndC14(t *testing.T) {
	ctx := context.Background()
	a, err := authz.NewMatrixAuthorizer(basePolicy())
	if err != nil {
		t.Fatalf("NewMatrixAuthorizer: %v", err)
	}
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)

	// Allowed external publish.
	evOK := contract.Event{
		Schema: contract.SchemaEventV1, Namespace: "demo", Source: "builds",
		ID: "b42", Type: "build.accepted", OccurredAt: contract.FormatUTC(t0),
		Data: map[string]any{"artifact_ref": "art-42"},
	}
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evOK, false, 0, 16, "demo"); err != nil {
		t.Fatalf("allowed publish failed: %v", err)
	}

	// Foreign namespace MUST fail closed.
	evForeignNS := evOK
	evForeignNS.Namespace = "prod"
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evForeignNS, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonNamespaceDenied) {
		t.Fatalf("expected ReasonNamespaceDenied, got %v", err)
	}

	// Ungranted source MUST fail closed.
	evBadSrc := evOK
	evBadSrc.Source = "other-ci"
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evBadSrc, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonSourceDenied) {
		t.Fatalf("expected ReasonSourceDenied, got %v", err)
	}

	// Forged internal source MUST fail closed even if granted to external caller.
	evForgedSrc := evOK
	evForgedSrc.Source = "eventum.authority"
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evForgedSrc, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonSourceDenied) {
		t.Fatalf("expected ReasonSourceDenied on forged internal source, got %v", err)
	}

	// Spoofed reserved topics MUST fail closed for non-internal callers (all 5 prefixes + admission.deferred).
	for _, topic := range []string{
		"eventum.health",
		"vestigium.claim.revised",
		"workflow.succeeded",
		"effect.accepted",
		"timer.fired",
		"admission.deferred",
	} {
		evRes := evOK
		evRes.Type = topic
		if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evRes, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonReservedTopic) {
			t.Fatalf("expected ReasonReservedTopic for %q, got %v", topic, err)
		}
		// Even with internal=true flag, non-internal principal MUST be denied.
		if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evRes, true, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonReservedTopic) {
			t.Fatalf("expected ReasonReservedTopic for non-internal principal with internal=true on %q, got %v", topic, err)
		}
	}

	// Genuine internal authority emitting granted reserved topic succeeds.
	evInt := evOK
	evInt.Source = "eventum.authority"
	evInt.Type = contract.TopicEffectAccepted
	if err := a.AuthorizeEventIngress(ctx, "eventum.authority", evInt, true, 1, 16, "demo"); err != nil {
		t.Fatalf("internal authority publish failed: %v", err)
	}

	// Internal authority CANNOT emit ungranted reserved topic or ungranted internal source.
	evUngrantedIntTopic := evInt
	evUngrantedIntTopic.Type = contract.TopicTimerFired
	if err := a.AuthorizeEventIngress(ctx, "eventum.authority", evUngrantedIntTopic, true, 1, 16, "demo"); !contract.IsReason(err, contract.ReasonTopicDenied) {
		t.Fatalf("expected ReasonTopicDenied for internal authority on ungranted topic, got %v", err)
	}
	evUngrantedIntSrc := evInt
	evUngrantedIntSrc.Source = "vestigium.reconciler"
	if err := a.AuthorizeEventIngress(ctx, "eventum.authority", evUngrantedIntSrc, true, 1, 16, "demo"); !contract.IsReason(err, contract.ReasonSourceDenied) {
		t.Fatalf("expected ReasonSourceDenied for internal authority on ungranted source, got %v", err)
	}

	// Non-internal principal asserting internal=true on a normal granted topic MUST fail closed.
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evOK, true, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonUnauthorized) {
		t.Fatalf("expected ReasonUnauthorized when external principal asserts internal=true, got %v", err)
	}

	// CapSubscribe enforces topic and source allowlists (no bypass for internal authority).
	if err := a.Authorize(ctx, contract.AuthzRequest{Principal: "ci-publisher", Capability: contract.CapSubscribe, Namespace: "demo", Source: "builds", Topic: "build.accepted"}); err != nil {
		t.Fatalf("valid CapSubscribe failed: %v", err)
	}
	if err := a.Authorize(ctx, contract.AuthzRequest{Principal: "ci-publisher", Capability: contract.CapSubscribe, Namespace: "demo", Source: "builds"}); !contract.IsReason(err, contract.ReasonTopicDenied) {
		t.Fatalf("expected ReasonTopicDenied for CapSubscribe without topic, got %v", err)
	}
	if err := a.Authorize(ctx, contract.AuthzRequest{Principal: "eventum.authority", Capability: contract.CapSubscribe, Namespace: "demo", Topic: "ungranted.topic"}); !contract.IsReason(err, contract.ReasonTopicDenied) {
		t.Fatalf("expected ReasonTopicDenied for internal authority subscribing to ungranted topic, got %v", err)
	}

	// PolicyDigest mismatch fails with ReasonStaleEpoch.
	if err := a.Authorize(ctx, contract.AuthzRequest{
		Principal: "operator", Capability: contract.CapAdminister, Namespace: "demo",
		PolicyDigest: contract.FixtureEvidenceDigest("stale", 1),
	}); !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected ReasonStaleEpoch on stale PolicyDigest, got %v", err)
	}

	// DecodeAndAuthorizeEventIngress strictly decodes and authorizes JSON payloads.
	validRaw := []byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b43","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","data":{"artifact_ref":"art-43"}}`)
	if _, err := a.DecodeAndAuthorizeEventIngress(ctx, "ci-publisher", validRaw, false, 0, 16, "demo"); err != nil {
		t.Fatalf("DecodeAndAuthorizeEventIngress(valid): %v", err)
	}
	dupKeyRaw := []byte(`{"schema":"eventum.event/v1","namespace":"demo","namespace":"demo","source":"builds","id":"b43","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`)
	if _, err := a.DecodeAndAuthorizeEventIngress(ctx, "ci-publisher", dupKeyRaw, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonDuplicateKey) {
		t.Fatalf("expected ReasonDuplicateKey on duplicate JSON key, got %v", err)
	}
	floatRaw := []byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b43","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","data":{"score":1.5}}`)
	if _, err := a.DecodeAndAuthorizeEventIngress(ctx, "ci-publisher", floatRaw, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonFloatNotAllowed) {
		t.Fatalf("expected ReasonFloatNotAllowed on float event data, got %v", err)
	}

	// Over-depth loop rejected fail-closed (C14).
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evOK, false, 17, 16, "demo"); !contract.IsReason(err, contract.ReasonDepthExceeded) {
		t.Fatalf("expected ReasonDepthExceeded, got %v", err)
	}

	// Oversize event rejected fail-closed (C14).
	evHuge := evOK
	evHuge.Data = map[string]any{"blob": strings.Repeat("x", contract.MaxEnvelopeBytes)}
	if err := a.AuthorizeEventIngress(ctx, "ci-publisher", evHuge, false, 0, 16, "demo"); !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) {
		t.Fatalf("expected ReasonEnvelopeTooLarge, got %v", err)
	}

	// Separated capabilities: publisher cannot administer, redrive, start, or mutate claims.
	for _, capName := range []contract.Capability{contract.CapStart, contract.CapReadEvidence, contract.CapMutateClaim, contract.CapAdminister, contract.CapRedrive} {
		if err := a.Authorize(ctx, contract.AuthzRequest{Principal: "ci-publisher", Capability: capName, Namespace: "demo", TargetID: "lint", GraphID: "release"}); !contract.IsReason(err, contract.ReasonUnauthorized) {
			t.Fatalf("expected ReasonUnauthorized for ci-publisher on %q, got %v", capName, err)
		}
	}

	// Audience validation on every hop.
	ref := contract.ArtifactRef{Ref: "art:lint:1", Digest: contract.FixtureEvidenceDigest("lint", 1), Audience: "demo"}
	if err := authz.ValidateReferenceAudience(ref, "demo"); err != nil {
		t.Fatalf("ValidateReferenceAudience(valid): %v", err)
	}
	if err := authz.ValidateReferenceAudience(ref, "other"); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch, got %v", err)
	}
	badRef := ref
	badRef.Ref = "../etc/passwd"
	if err := authz.ValidateReferenceAudience(badRef, "demo"); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected path traversal rejection on artifact ref, got %v", err)
	}
	absRef := ref
	absRef.Ref = "/etc/passwd"
	if err := authz.ValidateReferenceAudience(absRef, "demo"); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected host absolute path rejection on artifact ref, got %v", err)
	}
	utf8Ref := ref
	utf8Ref.Ref = "art:\xffbad"
	if err := authz.ValidateReferenceAudience(utf8Ref, "demo"); !contract.IsReason(err, contract.ReasonInvalidUTF8) {
		t.Fatalf("expected invalid UTF-8 rejection on artifact ref, got %v", err)
	}
	if err := authz.ValidateReferenceAudience(ref, ""); !contract.IsReason(err, contract.ReasonAudienceMismatch) {
		t.Fatalf("expected ReasonAudienceMismatch on empty expected audience, got %v", err)
	}

	// Invalid capability in policy rejected by NewMatrixAuthorizer.
	if _, err := authz.NewMatrixAuthorizer(authz.Policy{
		Grants: []authz.PrincipalGrant{{
			Principal:    "bad",
			Capabilities: []contract.Capability{"god_mode"},
			Namespaces:   []string{"demo"},
		}},
	}); !contract.IsReason(err, contract.ReasonInvalidID) {
		t.Fatalf("expected ReasonInvalidID on bogus capability, got %v", err)
	}
}

func TestNarrowPolicy_RejectsAllWidening(t *testing.T) {
	base := basePolicy()

	// Valid narrowing subset succeeds and produces deterministic digest.
	narrow := authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal:    "dispatcher",
				Capabilities: []contract.Capability{contract.CapStart},
				Namespaces:   []string{"demo"},
				Targets:      []string{"lint"},
				Audiences:    []string{"demo"},
			},
		},
	}
	got, err := authz.NarrowPolicy(base, narrow)
	if err != nil {
		t.Fatalf("NarrowPolicy(valid subset): %v", err)
	}
	if len(got.Grants) != 1 || len(got.Grants[0].Targets) != 1 || got.Grants[0].Targets[0] != "lint" {
		t.Fatalf("unexpected narrowed policy: %+v", got)
	}

	widenings := []struct {
		name    string
		overlay authz.Policy
	}{
		{
			name: "new_principal",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "rogue", Capabilities: []contract.Capability{contract.CapPublish}, Namespaces: []string{"demo"}},
			}},
		},
		{
			name: "extra_capability",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "ci-publisher", Capabilities: []contract.Capability{contract.CapAdminister}, Namespaces: []string{"demo"}},
			}},
		},
		{
			name: "extra_namespace",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "ci-publisher", Capabilities: []contract.Capability{contract.CapPublish}, Namespaces: []string{"demo", "prod"}},
			}},
		},
		{
			name: "extra_source",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "ci-publisher", Capabilities: []contract.Capability{contract.CapPublish}, Namespaces: []string{"demo"}, Sources: []string{"builds", "forged"}},
			}},
		},
		{
			name: "extra_topic",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "ci-publisher", Capabilities: []contract.Capability{contract.CapPublish}, Namespaces: []string{"demo"}, Topics: []string{"effect.accepted"}},
			}},
		},
		{
			name: "extra_target",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "dispatcher", Capabilities: []contract.Capability{contract.CapStart}, Namespaces: []string{"demo"}, Targets: []string{"lint", "deploy-prod"}},
			}},
		},
		{
			name: "extra_graph",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "dispatcher", Capabilities: []contract.Capability{contract.CapReadEvidence}, Namespaces: []string{"demo"}, Graphs: []string{"secret-graph"}},
			}},
		},
		{
			name: "extra_audience",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "dispatcher", Capabilities: []contract.Capability{contract.CapStart}, Namespaces: []string{"demo"}, Audiences: []string{"external"}},
			}},
		},
		{
			name: "escalate_internal_authority",
			overlay: authz.Policy{Grants: []authz.PrincipalGrant{
				{Principal: "ci-publisher", Capabilities: []contract.Capability{contract.CapPublish}, Namespaces: []string{"demo"}, IsInternalAuthority: true},
			}},
		},
	}

	for _, tc := range widenings {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := authz.NarrowPolicy(base, tc.overlay); !contract.IsReason(err, contract.ReasonPolicyWidening) {
				t.Fatalf("NarrowPolicy(%s) = %v, want ReasonPolicyWidening", tc.name, err)
			}
		})
	}
}

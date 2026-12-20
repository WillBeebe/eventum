package testkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Generator produces reproducible synthetic events, commands, JSON edge-case
// variants, and randomized schedules from an explicit seed.
type Generator struct {
	seed uint64
	rng  *rand.Rand
	seq  uint64
}

// NewGenerator creates a deterministic Generator seeded with seed.
func NewGenerator(seed int64) *Generator {
	s1 := uint64(seed)
	s2 := s1 ^ 0x9e3779b97f4a7c15
	if s2 == 0 {
		s2 = 0x517cc1b727220a95
	}
	return &Generator{
		seed: s1,
		rng:  rand.New(rand.NewPCG(s1, s2)),
	}
}

// Seed returns the generator's seed.
func (g *Generator) Seed() int64 {
	return int64(g.seed)
}

// IntN returns a deterministic integer in [0, n).
func (g *Generator) IntN(n int) int {
	return g.rng.IntN(n)
}

// Perm returns a deterministic permutation of [0, n).
func (g *Generator) Perm(n int) []int {
	return g.rng.Perm(n)
}

// NextID returns a deterministic valid contract ID with the given prefix.
func (g *Generator) NextID(prefix string) string {
	g.seq++
	return fmt.Sprintf("%s-%04d-%06x", prefix, g.seq, g.rng.Uint32()&0xffffff)
}

// BuildAcceptedEvent constructs the canonical conformance build.accepted event
// (docs/runtime.md §1, docs/conformance.md) for namespace, eventID, and occurredAt.
func BuildAcceptedEvent(namespace, eventID string, occurredAt time.Time) contract.Event {
	if namespace == "" {
		namespace = "demo"
	}
	return contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   namespace,
		Source:      "builds",
		ID:          eventID,
		Type:        "build.accepted",
		Subject:     eventID,
		OccurredAt:  contract.FormatUTC(occurredAt),
		Correlation: eventID,
		Data: map[string]any{
			"artifact_ref": "art-" + eventID,
		},
	}
}

// RandomEvent generates a valid synthetic contract.Event with deterministic
// scalar metadata for property and stress testing.
func (g *Generator) RandomEvent(namespace, source, topic string, occurredAt time.Time) contract.Event {
	id := g.NextID("evt")
	return contract.Event{
		Schema:      contract.SchemaEventV1,
		Namespace:   namespace,
		Source:      source,
		ID:          id,
		Type:        topic,
		Subject:     id,
		OccurredAt:  contract.FormatUTC(occurredAt),
		Correlation: id,
		Data: map[string]any{
			"artifact_ref": "art-" + id,
			"attempt_hint": int64(g.rng.IntN(100)),
			"flag":         g.rng.IntN(2) == 1,
		},
	}
}

// ReorderedEventJSON encodes ev as valid JSON with its top-level keys shuffled
// deterministically by g, for testing C01 idempotency across key orderings.
func (g *Generator) ReorderedEventJSON(ev contract.Event) ([]byte, error) {
	type kv struct {
		k string
		v any
	}
	fields := []kv{
		{"schema", ev.Schema},
		{"namespace", ev.Namespace},
		{"source", ev.Source},
		{"id", ev.ID},
		{"type", ev.Type},
		{"occurred_at", ev.OccurredAt},
	}
	if ev.Subject != "" {
		fields = append(fields, kv{"subject", ev.Subject})
	}
	if ev.Correlation != "" {
		fields = append(fields, kv{"correlation", ev.Correlation})
	}
	if ev.Data != nil {
		fields = append(fields, kv{"data", ev.Data})
	}
	perm := g.rng.Perm(len(fields))
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, idx := range perm {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(fields[idx].k)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(fields[idx].v)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// ConflictingEvent clones ev with identical (namespace, source, id) identity
// but altered payload content for C01 conflict testing.
func ConflictingEvent(ev contract.Event, altArtifactRef string) contract.Event {
	out := ev
	data := make(map[string]any, len(ev.Data)+1)
	for k, v := range ev.Data {
		data[k] = v
	}
	data["artifact_ref"] = altArtifactRef
	out.Data = data
	return out
}

// DuplicateKeyEventJSON produces a deliberately malformed JSON envelope with a
// duplicate top-level "id" key for C01 strict-codec rejection testing.
func DuplicateKeyEventJSON(ev contract.Event) []byte {
	return []byte(fmt.Sprintf(
		`{"schema":%q,"namespace":%q,"source":%q,"id":%q,"id":%q,"type":%q,"occurred_at":%q}`,
		ev.Schema, ev.Namespace, ev.Source, ev.ID, ev.ID, ev.Type, ev.OccurredAt,
	))
}

// CommandFixture builds a deterministic valid contract.Command with real
// derived RunKey and EffectKey for unit and adapter tests.
func CommandFixture(namespace, defID, stepID string, target contract.TargetSpec, attempt int, at time.Time) (contract.Command, error) {
	evKey, err := contract.EventKey(namespace, "builds", "evt-"+defID)
	if err != nil {
		return contract.Command{}, err
	}
	delKey, err := contract.DeliveryKey(evKey, defID, 1)
	if err != nil {
		return contract.Command{}, err
	}
	runKey, err := contract.RunKey(namespace, defID, 1, delKey)
	if err != nil {
		return contract.Command{}, err
	}
	effKey, err := contract.EffectKey(runKey, stepID, 0, stepID, attempt)
	if err != nil {
		return contract.Command{}, err
	}
	polDig, err := contract.CanonicalDigest(map[string]any{"namespace": namespace, "def": defID})
	if err != nil {
		return contract.Command{}, err
	}
	return contract.Command{
		EffectKey:    effKey,
		RunKey:       runKey,
		Namespace:    namespace,
		StepID:       stepID,
		Iteration:    0,
		MemberID:     stepID,
		Attempt:      attempt,
		Target:       target,
		Inputs:       map[string]any{"artifact_ref": "art-1"},
		DeadlineAt:   at.UTC().Add(30 * time.Minute),
		PolicyDigest: polDig,
		LeaseEpoch:   1,
	}, nil
}

// PinsForCommand constructs exact verification Pins for cmd and handle.
func PinsForCommand(cmd contract.Command, handle contract.Handle) contract.Pins {
	level := cmd.Target.Verify
	if level == "" {
		level = contract.VerifyAccepted
	}
	return contract.Pins{
		Namespace:           cmd.Namespace,
		RunKey:              cmd.RunKey,
		EffectKey:           cmd.EffectKey,
		StepID:              cmd.StepID,
		Iteration:           cmd.Iteration,
		Attempt:             cmd.Attempt,
		Handle:              handle,
		TargetID:            cmd.Target.ID,
		Pipeline:            cmd.Target.Pipeline,
		TargetContentDigest: cmd.Target.ContentDigest,
		EvidenceNode:        cmd.EvidenceNode,
		RequiredLevel:       level,
		InputFingerprint:    cmd.InputFingerprint,
		PolicyDigest:        cmd.PolicyDigest,
	}
}

// LoadExampleSuite reads and strictly decodes examples/registry.json and
// examples/scenarios.json from eventumRoot, validating all cross-references.
func LoadExampleSuite(eventumRoot string) (contract.Registry, contract.ScenarioSuite, error) {
	scenPath := filepath.Join(eventumRoot, "examples", "scenarios.json")
	scenRaw, err := os.ReadFile(scenPath)
	if err != nil {
		return contract.Registry{}, contract.ScenarioSuite{}, fmt.Errorf("read scenarios.json: %w", err)
	}
	suite, err := contract.DecodeScenarios(scenRaw)
	if err != nil {
		return contract.Registry{}, contract.ScenarioSuite{}, fmt.Errorf("decode scenarios.json: %w", err)
	}
	regPath := filepath.Join(eventumRoot, "examples", suite.Registry)
	regRaw, err := os.ReadFile(regPath)
	if err != nil {
		return contract.Registry{}, contract.ScenarioSuite{}, fmt.Errorf("read %s: %w", suite.Registry, err)
	}
	reg, err := contract.DecodeRegistry(regRaw)
	if err != nil {
		return contract.Registry{}, contract.ScenarioSuite{}, fmt.Errorf("decode %s: %w", suite.Registry, err)
	}
	if err := contract.ValidateScenariosWithRegistry(suite, reg); err != nil {
		return contract.Registry{}, contract.ScenarioSuite{}, err
	}
	return reg, suite, nil
}

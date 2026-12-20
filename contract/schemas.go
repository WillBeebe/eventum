package contract

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Schema identifiers for versioned Eventum v1 documents.
const (
	SchemaEventV1      = "eventum.event/v1"
	SchemaRegistryV1   = "eventum.registry/v1"
	SchemaScenariosV1  = "eventum.scenarios/v1"
	SchemaTraceV1      = "eventum.trace/v1"
	SchemaFederationV1 = "eventum.federation/v1"
	CompilerVersionV1  = "eventum.compiler/v1"
)

// Event is the strict external fact ingress envelope (eventum.event/v1).
// Authority-assigned metadata (seq, recorded_at, principal, lineage) is stored
// separately in JournalRecord so external callers cannot spoof internal fields.
type Event struct {
	Schema      string         `json:"schema"`
	Namespace   string         `json:"namespace"`
	Source      string         `json:"source"`
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Subject     string         `json:"subject,omitempty"`
	OccurredAt  string         `json:"occurred_at"`
	Correlation string         `json:"correlation,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// DecodeEvent strictly parses and validates an eventum.event/v1 JSON envelope.
// Rejects payloads > 64 KiB, nesting > 16, invalid UTF-8, duplicate keys,
// unknown or wrong-case fields, floats, out-of-range integers, trailing data,
// unsupported schema versions, and invalid identifiers/topics/timestamps.
func DecodeEvent(raw []byte) (Event, error) {
	var ev Event
	val, err := decodeStrictJSON(raw, DefaultEventJSONOptions(), &ev)
	if err != nil {
		return Event{}, err
	}
	if err := validateEventJSONAST(val); err != nil {
		return Event{}, err
	}
	// Repopulate Data from the strict AST so all integers remain exact int64.
	if dataVal, ok := findObjectMember(val, "data"); ok {
		if dataVal.Kind != jcsObject {
			return Event{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "event data must be a JSON object")
		}
		ev.Data = toNativeValue(dataVal).(map[string]any)
	}
	if err := ValidateEvent(ev); err != nil {
		return Event{}, err
	}
	return ev, nil
}

func validateEventJSONAST(root jcsValue) error {
	for _, opt := range []string{"subject", "correlation"} {
		if fv, ok := findObjectMember(root, opt); ok {
			if fv.Kind != jcsString || fv.Str == "" {
				return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("event %s must be a non-empty string when present", opt))
			}
		}
	}
	return nil
}

// ValidateEvent checks all field-level invariants of an Event.
func ValidateEvent(ev Event) error {
	if ev.Schema != SchemaEventV1 {
		return NewError(ErrKindInvalid, ReasonUnsupportedSchema, fmt.Sprintf("unsupported event schema %q, want %q", ev.Schema, SchemaEventV1))
	}
	if err := ValidateID(ev.Namespace); err != nil {
		return err
	}
	if err := ValidateID(ev.Source); err != nil {
		return err
	}
	if err := ValidateID(ev.ID); err != nil {
		return err
	}
	if err := ValidateTopic(ev.Type); err != nil {
		return err
	}
	if ev.Subject != "" {
		if err := ValidateID(ev.Subject); err != nil {
			return err
		}
	}
	if ev.Correlation != "" {
		if err := ValidateID(ev.Correlation); err != nil {
			return err
		}
	}
	if _, err := ParseUTC(ev.OccurredAt); err != nil {
		return err
	}
	if ev.Data != nil {
		if _, err := CanonicalizeValue(ev.Data); err != nil {
			return err
		}
	}
	canon, err := CanonicalizeValue(ev)
	if err != nil {
		return err
	}
	if len(canon) > MaxEnvelopeBytes {
		return NewError(ErrKindInvalid, ReasonEnvelopeTooLarge, fmt.Sprintf("canonical event size %d exceeds max %d bytes", len(canon), MaxEnvelopeBytes))
	}
	return nil
}

// EventContentDigest returns the canonical RFC 8785 SHA-256 content digest of a
// validated Event. Identical logical events with reordered JSON keys yield the
// exact same digest; differing content yields a different digest.
func EventContentDigest(ev Event) (Digest, error) {
	if err := ValidateEvent(ev); err != nil {
		return "", err
	}
	norm := ev
	if t, err := ParseUTC(ev.OccurredAt); err == nil {
		norm.OccurredAt = FormatUTC(t)
	}
	return CanonicalDigest(norm)
}

// Registry is the operator-owned desired orchestration configuration
// (eventum.registry/v1).
type Registry struct {
	Schema      string            `json:"schema"`
	Namespace   string            `json:"namespace"`
	Limits      *LimitsSpec       `json:"limits,omitempty"`
	Targets     []TargetSpec      `json:"targets"`
	Graphs      []GraphSpec       `json:"graphs,omitempty"`
	Workflows   []WorkflowSpec    `json:"workflows,omitempty"`
	Maintenance []MaintenanceSpec `json:"maintenance,omitempty"`
	Peers       []PeerSpec        `json:"peers,omitempty"`
}

// LimitsSpec configures bounded admission and safety limits for a namespace.
type LimitsSpec struct {
	Active               int   `json:"active"`
	DailyStarts          int   `json:"daily_starts"`
	RootStarts           int   `json:"root_starts"`
	Depth                int   `json:"depth"`
	MaxSteps             int   `json:"max_steps,omitempty"`
	MaxPendingDeliveries int   `json:"max_pending_deliveries,omitempty"`
	MaxJournalBytes      int64 `json:"max_journal_bytes,omitempty"`
}

// DefaultLimits returns the normative v1 defaults from docs/runtime.md §4.
func DefaultLimits() LimitsSpec {
	return LimitsSpec{
		Active:               DefaultActiveLimit,
		DailyStarts:          DefaultDailyStarts,
		RootStarts:           DefaultRootStarts,
		Depth:                DefaultMaxDepth,
		MaxSteps:             DefaultMaxSteps,
		MaxPendingDeliveries: 10000,
		MaxJournalBytes:      64 * 1024 * 1024,
	}
}

// TargetSpec binds a symbolic target ID to a registered pipeline alias.
type TargetSpec struct {
	ID                   string      `json:"id"`
	Pipeline             string      `json:"pipeline"`
	Verify               VerifyLevel `json:"verify"`
	Adapter              string      `json:"adapter,omitempty"`
	ContentDigest        Digest      `json:"content_digest,omitempty"`
	EffectMode           EffectMode  `json:"effect_mode,omitempty"`
	RequiresPrecondition bool        `json:"requires_precondition,omitempty"`
	RemotePeer           string      `json:"remote_peer,omitempty"`
}

// GraphSpec registers a Vestigium evidence graph by portable storage alias.
type GraphSpec struct {
	ID                string   `json:"id"`
	Epoch             uint64   `json:"epoch"`
	StorageAlias      string   `json:"storage_alias"`
	ExpectedIdentity  string   `json:"expected_identity,omitempty"`
	AllowedWriters    []string `json:"allowed_writers,omitempty"`
	SweepIntervalS    int64    `json:"sweep_interval_s,omitempty"`
	RequireRevocation bool     `json:"require_revocation,omitempty"`
}

// WorkflowSpec defines a versioned finite workflow graph with exactly one trigger.
type WorkflowSpec struct {
	ID        string            `json:"id"`
	Version   uint64            `json:"version"`
	DeadlineS int64             `json:"deadline_s"`
	On        *EventTriggerSpec `json:"on,omitempty"`
	Schedule  *ScheduleSpec     `json:"schedule,omitempty"`
	Steps     []StepSpec        `json:"steps"`
	Emits     []string          `json:"emits,omitempty"`
}

// EventTriggerSpec matches an exact source, exact topic, and optional
// conjunctive scalar equality predicates on event data.
type EventTriggerSpec struct {
	Source string         `json:"source"`
	Type   string         `json:"type"`
	Match  map[string]any `json:"match,omitempty"`
}

// ScheduleSpec defines a UTC five-field cron schedule or one-shot UTC instant.
type ScheduleSpec struct {
	Cron         string        `json:"cron,omitempty"`
	At           string        `json:"at,omitempty"`
	Zone         string        `json:"zone"`
	Misfire      MisfirePolicy `json:"misfire,omitempty"`
	CatchUpLimit int           `json:"catch_up_limit,omitempty"`
}

// StepSpec defines one step in a workflow DAG.
type StepSpec struct {
	ID            string     `json:"id"`
	Target        string     `json:"target"`
	Input         []string   `json:"input"`
	After         []string   `json:"after"`
	Attempts      int        `json:"attempts,omitempty"`
	RetryDelaysS  []int64    `json:"retry_delays_s,omitempty"`
	DeadlineS     int64      `json:"deadline_s,omitempty"`
	Optional      bool       `json:"optional,omitempty"`
	RequiresFresh *GuardSpec `json:"requires_fresh,omitempty"`
}

// GuardSpec declares a requires_fresh freshness precondition on a step.
type GuardSpec struct {
	Graph         string       `json:"graph"`
	Claims        []string     `json:"claims"`
	OnStale       GuardOnStale `json:"on_stale"`
	WaitDeadlineS int64        `json:"wait_deadline_s,omitempty"`
}

// MaintenanceSpec binds one Vestigium (graph, claim) pair to an approved
// verification target and evidence node.
type MaintenanceSpec struct {
	Graph        string      `json:"graph"`
	Claim        string      `json:"claim"`
	Target       string      `json:"target"`
	Node         string      `json:"node"`
	TTLS         int64       `json:"ttl_s"`
	Attempts     int         `json:"attempts"`
	DeadlineS    int64       `json:"deadline_s"`
	Verify       VerifyLevel `json:"verify,omitempty"`
	Concurrency  int         `json:"concurrency,omitempty"`
	RetryDelaysS []int64     `json:"retry_delays_s,omitempty"`
}

// PeerSpec registers an opt-in M4 federation peer (unused in M0-M3).
type PeerSpec struct {
	ID             string   `json:"id"`
	Audience       string   `json:"audience"`
	ExportTopics   []string `json:"export_topics"`
	AllowedTargets []string `json:"allowed_targets,omitempty"`
	MaxHops        int      `json:"max_hops,omitempty"`
}

// UnresolvedAlias identifies a portable symbolic target pipeline or graph
// storage alias that requires local host resolution before live activation.
type UnresolvedAlias struct {
	Kind  string `json:"kind"` // "pipeline" or "storage_alias"
	ID    string `json:"id"`
	Alias string `json:"alias"`
}

// NormalizedRegistry is the deterministic, defaults-applied canonical registry
// along with its RFC 8785 SHA-256 digest and unresolved host aliases.
type NormalizedRegistry struct {
	Registry          Registry          `json:"registry"`
	CompilerVersion   string            `json:"compiler_version"`
	Digest            Digest            `json:"digest"`
	UnresolvedAliases []UnresolvedAlias `json:"unresolved_aliases"`
}

// DecodeRegistry strictly decodes and validates an eventum.registry/v1 JSON document.
func DecodeRegistry(raw []byte) (Registry, error) {
	var reg Registry
	val, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), &reg)
	if err != nil {
		return Registry{}, err
	}
	if err := validateRegistryJSONAST(val); err != nil {
		return Registry{}, err
	}
	// Preserve exact int64 inside workflow on.match predicates.
	if wfsVal, ok := findObjectMember(val, "workflows"); ok && wfsVal.Kind == jcsArray {
		for i, wfVal := range wfsVal.Array {
			if i >= len(reg.Workflows) {
				break
			}
			if onVal, ok := findObjectMember(wfVal, "on"); ok && onVal.Kind == jcsObject {
				if matchVal, ok := findObjectMember(onVal, "match"); ok && matchVal.Kind == jcsObject {
					reg.Workflows[i].On.Match = toNativeValue(matchVal).(map[string]any)
				}
			}
		}
	}
	if _, err := NormalizeRegistry(reg); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

// validateRegistryJSONAST enforces JSON-level constraints from
// schemas/registry.v1.schema.json that Go zero-value unmarshaling alone cannot
// distinguish (explicit 0 on minimum>=1 fields, omitted required arrays, and
// schedule.at vs misfire/catch_up_limit exclusivity).
func validateRegistryJSONAST(root jcsValue) error {
	if _, ok := findObjectMember(root, "targets"); !ok {
		return NewError(ErrKindInvalid, ReasonInvalidRegistry, "registry targets field is required")
	}
	if limVal, ok := findObjectMember(root, "limits"); ok {
		for _, f := range []string{"active", "daily_starts", "root_starts", "depth", "max_steps", "max_pending_deliveries"} {
			if err := requireIntMinIfPresent(limVal, f, 1, ReasonInvalidRegistry, "limits."+f); err != nil {
				return err
			}
		}
		if err := requireIntMinIfPresent(limVal, "max_journal_bytes", MaxEnvelopeBytes, ReasonInvalidRegistry, "limits.max_journal_bytes"); err != nil {
			return err
		}
	}
	if targetsVal, ok := findObjectMember(root, "targets"); ok && targetsVal.Kind == jcsArray {
		for i, tVal := range targetsVal.Array {
			for _, opt := range []string{"adapter", "content_digest", "effect_mode", "remote_peer"} {
				if fv, exists := findObjectMember(tVal, opt); exists && (fv.Kind != jcsString || fv.Str == "") {
					return NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("targets[%d].%s must be non-empty when present", i, opt))
				}
			}
		}
	}
	if graphsVal, ok := findObjectMember(root, "graphs"); ok && graphsVal.Kind == jcsArray {
		for i, gVal := range graphsVal.Array {
			if err := requireIntMinIfPresent(gVal, "epoch", 1, ReasonInvalidRegistry, fmt.Sprintf("graphs[%d].epoch", i)); err != nil {
				return err
			}
			if err := requireIntMinIfPresent(gVal, "sweep_interval_s", 1, ReasonInvalidDuration, fmt.Sprintf("graphs[%d].sweep_interval_s", i)); err != nil {
				return err
			}
			if fv, exists := findObjectMember(gVal, "expected_identity"); exists && (fv.Kind != jcsString || fv.Str == "") {
				return NewError(ErrKindInvalid, ReasonInvalidID, fmt.Sprintf("graphs[%d].expected_identity must be non-empty when present", i))
			}
		}
	}
	if wfsVal, ok := findObjectMember(root, "workflows"); ok && wfsVal.Kind == jcsArray {
		for i, wfVal := range wfsVal.Array {
			if schedVal, ok := findObjectMember(wfVal, "schedule"); ok && schedVal.Kind == jcsObject {
				_, hasAt := findObjectMember(schedVal, "at")
				_, hasMisfire := findObjectMember(schedVal, "misfire")
				_, hasCatchUp := findObjectMember(schedVal, "catch_up_limit")
				if hasAt && (hasMisfire || hasCatchUp) {
					return NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflows[%d].schedule with 'at' must not set misfire or catch_up_limit", i))
				}
				if hasCatchUp {
					if err := requireIntRangeIfPresent(schedVal, "catch_up_limit", 1, MaxCatchUpLimit, ReasonInvalidCron, fmt.Sprintf("workflows[%d].schedule.catch_up_limit", i)); err != nil {
						return err
					}
				}
			}
			if stepsVal, ok := findObjectMember(wfVal, "steps"); ok && stepsVal.Kind == jcsArray {
				for j, stVal := range stepsVal.Array {
					for _, req := range []string{"id", "target", "input", "after"} {
						if _, exists := findObjectMember(stVal, req); !exists {
							return NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflows[%d].steps[%d] missing required field %q", i, j, req))
						}
					}
					if err := requireIntMinIfPresent(stVal, "attempts", 1, ReasonInvalidRegistry, fmt.Sprintf("workflows[%d].steps[%d].attempts", i, j)); err != nil {
						return err
					}
					if err := requireIntMinIfPresent(stVal, "deadline_s", 1, ReasonInvalidDuration, fmt.Sprintf("workflows[%d].steps[%d].deadline_s", i, j)); err != nil {
						return err
					}
					if guardVal, exists := findObjectMember(stVal, "requires_fresh"); exists && guardVal.Kind == jcsObject {
						if err := requireIntMinIfPresent(guardVal, "wait_deadline_s", 1, ReasonInvalidDuration, fmt.Sprintf("workflows[%d].steps[%d].requires_fresh.wait_deadline_s", i, j)); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	if maintVal, ok := findObjectMember(root, "maintenance"); ok && maintVal.Kind == jcsArray {
		for i, mVal := range maintVal.Array {
			if err := requireIntMinIfPresent(mVal, "concurrency", 1, ReasonInvalidRegistry, fmt.Sprintf("maintenance[%d].concurrency", i)); err != nil {
				return err
			}
			if fv, exists := findObjectMember(mVal, "verify"); exists && (fv.Kind != jcsString || fv.Str == "") {
				return NewError(ErrKindInvalid, ReasonVerifyLevelLow, fmt.Sprintf("maintenance[%d].verify must be non-empty when present", i))
			}
		}
	}
	if peersVal, ok := findObjectMember(root, "peers"); ok && peersVal.Kind == jcsArray {
		for i, pVal := range peersVal.Array {
			for _, req := range []string{"id", "audience", "export_topics"} {
				if _, exists := findObjectMember(pVal, req); !exists {
					return NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("peers[%d] missing required field %q", i, req))
				}
			}
			if err := requireIntRangeIfPresent(pVal, "max_hops", 1, DefaultMaxDepth, ReasonInvalidRegistry, fmt.Sprintf("peers[%d].max_hops", i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// NormalizeRegistry validates r, applies deterministic v1 defaults, sorts
// canonical collections and sets, computes its RFC 8785 SHA-256 digest, and
// enumerates unresolved symbolic aliases.
func NormalizeRegistry(r Registry) (NormalizedRegistry, error) {
	if r.Schema != SchemaRegistryV1 {
		return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonUnsupportedSchema, fmt.Sprintf("unsupported registry schema %q, want %q", r.Schema, SchemaRegistryV1))
	}
	if err := ValidateID(r.Namespace); err != nil {
		return NormalizedRegistry{}, err
	}

	limits := DefaultLimits()
	if r.Limits != nil {
		if r.Limits.Active != 0 {
			limits.Active = r.Limits.Active
		}
		if r.Limits.DailyStarts != 0 {
			limits.DailyStarts = r.Limits.DailyStarts
		}
		if r.Limits.RootStarts != 0 {
			limits.RootStarts = r.Limits.RootStarts
		}
		if r.Limits.Depth != 0 {
			limits.Depth = r.Limits.Depth
		}
		if r.Limits.MaxSteps != 0 {
			limits.MaxSteps = r.Limits.MaxSteps
		}
		if r.Limits.MaxPendingDeliveries != 0 {
			limits.MaxPendingDeliveries = r.Limits.MaxPendingDeliveries
		}
		if r.Limits.MaxJournalBytes != 0 {
			limits.MaxJournalBytes = r.Limits.MaxJournalBytes
		}
	}
	if limits.Active < 1 || limits.DailyStarts < 1 || limits.RootStarts < 1 || limits.Depth < 1 || limits.MaxSteps < 1 || limits.MaxPendingDeliveries < 1 || limits.MaxJournalBytes < MaxEnvelopeBytes {
		return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, "registry limits must be positive integers")
	}

	if r.Targets == nil {
		return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, "registry targets list is required")
	}
	targetMap := make(map[string]TargetSpec, len(r.Targets))
	normTargets := make([]TargetSpec, 0, len(r.Targets))
	var unresolved []UnresolvedAlias
	for _, t := range r.Targets {
		if err := ValidateID(t.ID); err != nil {
			return NormalizedRegistry{}, err
		}
		if err := ValidateID(t.Pipeline); err != nil {
			return NormalizedRegistry{}, err
		}
		if !t.Verify.Valid() {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("target %q has invalid verify level %q", t.ID, t.Verify))
		}
		if t.Adapter != "" {
			if err := ValidateID(t.Adapter); err != nil {
				return NormalizedRegistry{}, err
			}
		}
		if t.ContentDigest != "" {
			if err := ValidateDigest(t.ContentDigest); err != nil {
				return NormalizedRegistry{}, err
			}
		}
		if t.EffectMode == "" {
			t.EffectMode = EffectModeRepeatable
		} else if !t.EffectMode.Valid() {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("target %q has invalid effect_mode %q", t.ID, t.EffectMode))
		}
		if t.RemotePeer != "" {
			if err := ValidateID(t.RemotePeer); err != nil {
				return NormalizedRegistry{}, err
			}
		}
		if _, dup := targetMap[t.ID]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate target id %q", t.ID))
		}
		targetMap[t.ID] = t
		normTargets = append(normTargets, t)
		if t.ContentDigest == "" {
			unresolved = append(unresolved, UnresolvedAlias{Kind: "pipeline", ID: t.ID, Alias: t.Pipeline})
		}
	}
	slices.SortFunc(normTargets, func(a, b TargetSpec) int { return strings.Compare(a.ID, b.ID) })

	graphMap := make(map[string]GraphSpec, len(r.Graphs))
	normGraphs := make([]GraphSpec, 0, len(r.Graphs))
	seenAliases := make(map[string]string, len(r.Graphs))
	for _, g := range r.Graphs {
		if err := ValidateID(g.ID); err != nil {
			return NormalizedRegistry{}, err
		}
		if g.Epoch == 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("graph %q epoch must be >= 1", g.ID))
		}
		if err := ValidateID(g.StorageAlias); err != nil {
			return NormalizedRegistry{}, err
		}
		if g.ExpectedIdentity != "" {
			if err := ValidateID(g.ExpectedIdentity); err != nil {
				return NormalizedRegistry{}, err
			}
		}
		if prev, dup := seenAliases[g.StorageAlias]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate storage_alias %q on graphs %q and %q", g.StorageAlias, prev, g.ID))
		}
		seenAliases[g.StorageAlias] = g.ID
		if g.SweepIntervalS == 0 {
			g.SweepIntervalS = DefaultSweepInterval
		} else if g.SweepIntervalS < 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("graph %q sweep_interval_s must be positive", g.ID))
		}
		writers := slices.Clone(g.AllowedWriters)
		if writers != nil {
			for _, w := range writers {
				if err := ValidateID(w); err != nil {
					return NormalizedRegistry{}, err
				}
			}
			slices.Sort(writers)
			writers = slices.Compact(writers)
		}
		g.AllowedWriters = writers
		if _, dup := graphMap[g.ID]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate graph id %q", g.ID))
		}
		graphMap[g.ID] = g
		normGraphs = append(normGraphs, g)
		unresolved = append(unresolved, UnresolvedAlias{Kind: "storage_alias", ID: g.ID, Alias: g.StorageAlias})
	}
	slices.SortFunc(normGraphs, func(a, b GraphSpec) int { return strings.Compare(a.ID, b.ID) })

	// Validate workflows.
	seenWF := make(map[string]struct{}, len(r.Workflows))
	normWorkflows := make([]WorkflowSpec, 0, len(r.Workflows))
	for _, wf := range r.Workflows {
		if err := ValidateID(wf.ID); err != nil {
			return NormalizedRegistry{}, err
		}
		if wf.Version == 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q version must be >= 1", wf.ID))
		}
		wfKey := fmt.Sprintf("%s@%d", wf.ID, wf.Version)
		if _, dup := seenWF[wfKey]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate workflow %q version %d", wf.ID, wf.Version))
		}
		seenWF[wfKey] = struct{}{}
		if wf.DeadlineS <= 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("workflow %q deadline_s must be positive", wf.ID))
		}
		hasOn := wf.On != nil
		hasSched := wf.Schedule != nil
		if hasOn == hasSched {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q must declare exactly one of 'on' or 'schedule'", wf.ID))
		}
		if hasOn {
			if err := ValidateID(wf.On.Source); err != nil {
				return NormalizedRegistry{}, err
			}
			if err := ValidateTopic(wf.On.Type); err != nil {
				return NormalizedRegistry{}, err
			}
			for mk, mv := range wf.On.Match {
				if err := ValidateID(mk); err != nil {
					return NormalizedRegistry{}, err
				}
				switch v := mv.(type) {
				case string, bool, int, int64:
					if iv, ok := v.(int64); ok && (iv < MinSafeInt || iv > MaxSafeInt) {
						return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonIntOutOfRange, "match integer out of safe range")
					}
				default:
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q match key %q must be a scalar string, int, or bool", wf.ID, mk))
				}
			}
		}
		if hasSched {
			if wf.Schedule.Zone != "UTC" {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q schedule zone must be UTC, got %q", wf.ID, wf.Schedule.Zone))
			}
			hasCron := wf.Schedule.Cron != ""
			hasAt := wf.Schedule.At != ""
			if hasCron == hasAt {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q schedule must set exactly one of 'cron' or 'at'", wf.ID))
			}
			if hasAt {
				if wf.Schedule.Misfire != "" || wf.Schedule.CatchUpLimit != 0 {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q one-shot 'at' schedule must not set misfire or catch_up_limit", wf.ID))
				}
				if _, err := ParseUTC(wf.Schedule.At); err != nil {
					return NormalizedRegistry{}, err
				}
			}
			if hasCron {
				if !wf.Schedule.Misfire.Valid() {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q has invalid misfire policy %q", wf.ID, wf.Schedule.Misfire))
				}
				if wf.Schedule.Misfire == MisfireCatchUp {
					if wf.Schedule.CatchUpLimit == 0 {
						wf.Schedule.CatchUpLimit = MaxCatchUpLimit
					}
					if wf.Schedule.CatchUpLimit < 1 || wf.Schedule.CatchUpLimit > MaxCatchUpLimit {
						return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q catch_up_limit must be in [1, %d]", wf.ID, MaxCatchUpLimit))
					}
				} else if wf.Schedule.CatchUpLimit != 0 {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("workflow %q catch_up_limit is only valid for misfire=catch_up", wf.ID))
				}
				if err := validateCronFiveFieldShape(wf.Schedule.Cron); err != nil {
					return NormalizedRegistry{}, err
				}
			}
		}
		if len(wf.Steps) == 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q must define at least one step", wf.ID))
		}
		if len(wf.Steps) > limits.MaxSteps {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q has %d steps, exceeds max %d", wf.ID, len(wf.Steps), limits.MaxSteps))
		}

		stepMap := make(map[string]StepSpec, len(wf.Steps))
		normSteps := make([]StepSpec, 0, len(wf.Steps))
		for _, st := range wf.Steps {
			if err := ValidateID(st.ID); err != nil {
				return NormalizedRegistry{}, err
			}
			if _, dup := stepMap[st.ID]; dup {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("workflow %q duplicate step id %q", wf.ID, st.ID))
			}
			if _, ok := targetMap[st.Target]; !ok {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("workflow %q step %q references unknown target %q", wf.ID, st.ID, st.Target))
			}
			if st.Input == nil {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q step %q input list is required", wf.ID, st.ID))
			}
			st.Input = slices.Clone(st.Input)
			seenInput := make(map[string]struct{}, len(st.Input))
			for _, f := range st.Input {
				if err := ValidateID(f); err != nil {
					return NormalizedRegistry{}, err
				}
				if _, dup := seenInput[f]; dup {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("workflow %q step %q duplicate input %q", wf.ID, st.ID, f))
				}
				seenInput[f] = struct{}{}
			}
			slices.Sort(st.Input)

			if st.After == nil {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q step %q after list is required", wf.ID, st.ID))
			}
			st.After = slices.Clone(st.After)
			slices.Sort(st.After)

			if st.Attempts < 0 {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q step %q attempts must be >= 1", wf.ID, st.ID))
			}
			if st.Attempts == 0 {
				st.Attempts = 1
			}
			if st.DeadlineS < 0 {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("workflow %q step %q deadline_s must be positive", wf.ID, st.ID))
			}
			for _, d := range st.RetryDelaysS {
				if d <= 0 {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("workflow %q step %q retry delay must be positive", wf.ID, st.ID))
				}
			}
			if st.RequiresFresh != nil {
				gcopy := *st.RequiresFresh
				if _, ok := graphMap[gcopy.Graph]; !ok {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("workflow %q step %q guard references unknown graph %q", wf.ID, st.ID, gcopy.Graph))
				}
				if len(gcopy.Claims) == 0 {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q step %q guard requires at least one claim", wf.ID, st.ID))
				}
				gcopy.Claims = slices.Clone(gcopy.Claims)
				seenClaims := make(map[string]struct{}, len(gcopy.Claims))
				for _, cid := range gcopy.Claims {
					if err := ValidateID(cid); err != nil {
						return NormalizedRegistry{}, err
					}
					if _, dup := seenClaims[cid]; dup {
						return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("workflow %q step %q duplicate guard claim %q", wf.ID, st.ID, cid))
					}
					seenClaims[cid] = struct{}{}
				}
				slices.Sort(gcopy.Claims)
				if !gcopy.OnStale.Valid() {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q step %q invalid on_stale %q", wf.ID, st.ID, gcopy.OnStale))
				}
				if gcopy.WaitDeadlineS < 0 {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("workflow %q step %q wait_deadline_s must be positive", wf.ID, st.ID))
				}
				st.RequiresFresh = &gcopy
			}
			stepMap[st.ID] = st
			normSteps = append(normSteps, st)
		}
		// Check step 'after' references, no duplicates, and acyclic DAG.
		deps := make(map[string][]string, len(normSteps))
		for _, st := range normSteps {
			seenAfter := make(map[string]struct{}, len(st.After))
			for _, a := range st.After {
				if a == st.ID {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonCycleDetected, fmt.Sprintf("workflow %q step %q cannot depend on itself", wf.ID, st.ID))
				}
				if _, dup := seenAfter[a]; dup {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("workflow %q step %q duplicate after %q", wf.ID, st.ID, a))
				}
				seenAfter[a] = struct{}{}
				if _, ok := stepMap[a]; !ok {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("workflow %q step %q references unknown after step %q", wf.ID, st.ID, a))
				}
			}
			deps[st.ID] = st.After
		}
		if err := detectDAGCycle(deps); err != nil {
			return NormalizedRegistry{}, err
		}
		slices.SortFunc(normSteps, func(a, b StepSpec) int { return strings.Compare(a.ID, b.ID) })
		wf.Steps = normSteps
		if wf.Emits != nil {
			wf.Emits = slices.Clone(wf.Emits)
			for _, topic := range wf.Emits {
				if err := ValidateTopic(topic); err != nil {
					return NormalizedRegistry{}, err
				}
			}
			slices.Sort(wf.Emits)
		}
		normWorkflows = append(normWorkflows, wf)
	}
	slices.SortFunc(normWorkflows, func(a, b WorkflowSpec) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if a.Version < b.Version {
			return -1
		}
		if a.Version > b.Version {
			return 1
		}
		return 0
	})

	// Validate maintenance bindings.
	seenMaint := make(map[string]struct{}, len(r.Maintenance))
	normMaint := make([]MaintenanceSpec, 0, len(r.Maintenance))
	for _, m := range r.Maintenance {
		if _, ok := graphMap[m.Graph]; !ok {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("maintenance references unknown graph %q", m.Graph))
		}
		if err := ValidateID(m.Claim); err != nil {
			return NormalizedRegistry{}, err
		}
		t, ok := targetMap[m.Target]
		if !ok {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("maintenance for claim %q references unknown target %q", m.Claim, m.Target))
		}
		if t.Verify != VerifyAccepted {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonVerifyLevelLow, fmt.Sprintf("maintenance claim %q target %q must require verify=accepted", m.Claim, m.Target))
		}
		if err := ValidateID(m.Node); err != nil {
			return NormalizedRegistry{}, err
		}
		if m.TTLS <= 0 || m.DeadlineS <= 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("maintenance for claim %q requires positive ttl_s and deadline_s", m.Claim))
		}
		if m.Attempts < 1 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("maintenance for claim %q requires attempts >= 1", m.Claim))
		}
		if m.Verify == "" {
			m.Verify = VerifyAccepted
		} else if m.Verify != VerifyAccepted {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonVerifyLevelLow, fmt.Sprintf("maintenance for claim %q verify must be accepted", m.Claim))
		}
		if m.Concurrency == 0 {
			m.Concurrency = 1
		} else if m.Concurrency < 0 {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("maintenance for claim %q concurrency must be >= 1", m.Claim))
		}
		for _, d := range m.RetryDelaysS {
			if d <= 0 {
				return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidDuration, fmt.Sprintf("maintenance for claim %q retry delay must be positive", m.Claim))
			}
		}
		pairKey := m.Graph + "\x00" + m.Claim
		if _, dup := seenMaint[pairKey]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate maintenance binding for (%q, %q)", m.Graph, m.Claim))
		}
		seenMaint[pairKey] = struct{}{}
		normMaint = append(normMaint, m)
	}
	slices.SortFunc(normMaint, func(a, b MaintenanceSpec) int {
		if c := strings.Compare(a.Graph, b.Graph); c != 0 {
			return c
		}
		return strings.Compare(a.Claim, b.Claim)
	})

	// Validate optional M4 peers.
	seenPeers := make(map[string]struct{}, len(r.Peers))
	normPeers := make([]PeerSpec, 0, len(r.Peers))
	for _, p := range r.Peers {
		if err := ValidateID(p.ID); err != nil {
			return NormalizedRegistry{}, err
		}
		if err := ValidateID(p.Audience); err != nil {
			return NormalizedRegistry{}, err
		}
		if p.ExportTopics == nil {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("peer %q export_topics list is required", p.ID))
		}
		if _, dup := seenPeers[p.ID]; dup {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonDuplicateKey, fmt.Sprintf("duplicate peer id %q", p.ID))
		}
		seenPeers[p.ID] = struct{}{}
		p.ExportTopics = slices.Clone(p.ExportTopics)
		for _, topic := range p.ExportTopics {
			if err := ValidateTopic(topic); err != nil {
				return NormalizedRegistry{}, err
			}
		}
		slices.Sort(p.ExportTopics)
		if p.AllowedTargets != nil {
			p.AllowedTargets = slices.Clone(p.AllowedTargets)
			for _, tid := range p.AllowedTargets {
				if _, ok := targetMap[tid]; !ok {
					return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonMissingReference, fmt.Sprintf("peer %q references unknown target %q", p.ID, tid))
				}
			}
			slices.Sort(p.AllowedTargets)
		}
		if p.MaxHops == 0 {
			p.MaxHops = DefaultMaxDepth
		} else if p.MaxHops < 1 || p.MaxHops > DefaultMaxDepth {
			return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("peer %q max_hops out of [1, %d]", p.ID, DefaultMaxDepth))
		}
		normPeers = append(normPeers, p)
	}
	slices.SortFunc(normPeers, func(a, b PeerSpec) int { return strings.Compare(a.ID, b.ID) })

	if unresolved == nil {
		unresolved = []UnresolvedAlias{}
	}
	slices.SortFunc(unresolved, func(a, b UnresolvedAlias) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})

	normReg := Registry{
		Schema:      SchemaRegistryV1,
		Namespace:   r.Namespace,
		Limits:      &limits,
		Targets:     normTargets,
		Graphs:      normGraphs,
		Workflows:   normWorkflows,
		Maintenance: normMaint,
		Peers:       normPeers,
	}
	digest, err := CanonicalDigest(normReg)
	if err != nil {
		return NormalizedRegistry{}, err
	}
	return NormalizedRegistry{
		Registry:          normReg,
		CompilerVersion:   CompilerVersionV1,
		Digest:            digest,
		UnresolvedAliases: unresolved,
	}, nil
}

// validateCronFiveFieldShape performs E00 syntactic screening of the 5-field
// UTC cron subset (minute/hour/day/month/weekday; rejects simultaneous
// constrained day-of-month and day-of-week). Full schedule evaluation lives in E05.
func validateCronFiveFieldShape(expr string) error {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("cron %q must have exactly 5 fields", expr))
	}
	if fields[2] != "*" && fields[4] != "*" {
		return NewError(ErrKindInvalid, ReasonInvalidCron, fmt.Sprintf("cron %q cannot constrain both day-of-month and weekday", expr))
	}
	return nil
}

// decodeStrictJSON parses raw with parseStrictJSON, verifies exact
// case-sensitive struct field keys (rejecting unknown or wrong-case keys and
// disallowed nulls), and unmarshals into dst.
func decodeStrictJSON(raw []byte, opts StrictJSONOptions, dst any) (jcsValue, error) {
	val, err := parseStrictJSON(raw, opts)
	if err != nil {
		return jcsValue{}, err
	}
	rt := reflect.TypeOf(dst)
	if rt == nil || rt.Kind() != reflect.Pointer {
		return jcsValue{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "decode destination must be a non-nil pointer")
	}
	if err := verifyStrictKeys(val, rt.Elem()); err != nil {
		return jcsValue{}, err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return jcsValue{}, WrapError(ErrKindInvalid, ReasonInvalidJSON, "strict JSON decode failed", err)
	}
	return val, nil
}

// verifyStrictKeys ensures every JSON object mapped to a Go struct contains
// only exact-case declared JSON tag names (preventing encoding/json's
// case-insensitive field matching and rejecting unknown fields and nulls).
func verifyStrictKeys(val jcsValue, rt reflect.Type) error {
	for rt.Kind() == reflect.Pointer {
		if val.Kind == jcsNull {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("null is not allowed for %s", rt.Elem().String()))
		}
		rt = rt.Elem()
	}
	switch rt.Kind() {
	case reflect.Interface:
		return nil
	case reflect.Struct:
		if val.Kind != jcsObject {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON object for %s", rt.Name()))
		}
		allowed := make(map[string]reflect.Type, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, _, skip := parseJSONTag(sf)
			if skip {
				continue
			}
			allowed[name] = sf.Type
		}
		for _, m := range val.Members {
			ft, ok := allowed[m.Key]
			if !ok {
				return NewError(ErrKindInvalid, ReasonUnknownField, fmt.Sprintf("unknown or non-canonical JSON field %q in %s", m.Key, rt.Name()))
			}
			if err := verifyStrictKeys(m.Value, ft); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if val.Kind != jcsArray {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON array for %s", rt.String()))
		}
		for _, elem := range val.Array {
			if err := verifyStrictKeys(elem, rt.Elem()); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if val.Kind != jcsObject {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("expected JSON object for %s", rt.String()))
		}
		for _, m := range val.Members {
			if err := verifyStrictKeys(m.Value, rt.Elem()); err != nil {
				return err
			}
		}
		return nil
	default:
		if val.Kind == jcsNull {
			return NewError(ErrKindInvalid, ReasonInvalidJSON, fmt.Sprintf("null is not allowed for scalar type %s", rt.String()))
		}
		return nil
	}
}

func findObjectMember(v jcsValue, key string) (jcsValue, bool) {
	if v.Kind != jcsObject {
		return jcsValue{}, false
	}
	for _, m := range v.Members {
		if m.Key == key {
			return m.Value, true
		}
	}
	return jcsValue{}, false
}

func requireIntMinIfPresent(obj jcsValue, key string, minVal int64, reason ReasonCode, label string) error {
	fv, exists := findObjectMember(obj, key)
	if !exists {
		return nil
	}
	if fv.Kind != jcsInt || fv.Int < minVal {
		return NewError(ErrKindInvalid, reason, fmt.Sprintf("%s must be an integer >= %d", label, minVal))
	}
	return nil
}

func requireIntRangeIfPresent(obj jcsValue, key string, minVal, maxVal int64, reason ReasonCode, label string) error {
	fv, exists := findObjectMember(obj, key)
	if !exists {
		return nil
	}
	if fv.Kind != jcsInt || fv.Int < minVal || fv.Int > maxVal {
		return NewError(ErrKindInvalid, reason, fmt.Sprintf("%s must be an integer in [%d, %d]", label, minVal, maxVal))
	}
	return nil
}

// detectDAGCycle runs deterministic 3-color DFS over an adjacency map (node -> deps).
func detectDAGCycle(adj map[string][]string) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	nodes := make([]string, 0, len(adj))
	for k := range adj {
		nodes = append(nodes, k)
	}
	slices.Sort(nodes)
	state := make(map[string]int, len(adj))

	var dfs func(id string) error
	dfs = func(id string) error {
		state[id] = visiting
		deps := slices.Clone(adj[id])
		slices.Sort(deps)
		for _, dep := range deps {
			switch state[dep] {
			case visiting:
				return NewError(ErrKindInvalid, ReasonCycleDetected, fmt.Sprintf("dependency cycle detected involving %q -> %q", id, dep))
			case unvisited:
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}
		state[id] = visited
		return nil
	}

	for _, id := range nodes {
		if state[id] == unvisited {
			if err := dfs(id); err != nil {
				return err
			}
		}
	}
	return nil
}

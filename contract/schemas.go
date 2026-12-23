package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/WillBeebe/eventum/contract/internal/fariregistry"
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
	root, err := decodeStrictJSON(raw, DefaultEventJSONOptions(), "", &ev)
	if err != nil {
		return Event{}, err
	}
	if s, present := root["subject"]; present {
		str, ok := s.(string)
		if !ok || str == "" {
			return Event{}, NewError(ErrKindInvalid, ReasonInvalidID, "event subject must be a non-empty string when present")
		}
	}
	if c, present := root["correlation"]; present {
		str, ok := c.(string)
		if !ok || str == "" {
			return Event{}, NewError(ErrKindInvalid, ReasonInvalidID, "event correlation must be a non-empty string when present")
		}
	}
	// Repopulate Data from exact int64 map.
	if dataVal, ok := root["data"]; ok {
		dm, isMap := dataVal.(map[string]any)
		if !isMap {
			return Event{}, NewError(ErrKindInvalid, ReasonInvalidJSON, "event data must be a JSON object")
		}
		ev.Data = dm
	}
	if err := validateEventFields(ev); err != nil {
		return Event{}, err
	}
	return ev, nil
}

func validateEventFields(ev Event) error {
	res, err := fariregistry.TryValidateEventEnvelope(fariregistry.EventInput{
		Schema:      ev.Schema,
		Namespace:   ev.Namespace,
		Source:      ev.Source,
		Id:          ev.ID,
		EvType:      ev.Type,
		Subject:     ev.Subject,
		OccurredAt:  ev.OccurredAt,
		Correlation: ev.Correlation,
	})
	if err != nil {
		return WrapError(ErrKindInvalid, ReasonInvalidID, "event validation failed", err)
	}
	if !res.Ok {
		return NewError(ErrKindInvalid, ReasonCode(res.Reason), res.Message)
	}
	return nil
}

// ValidateEvent checks all field-level invariants of an Event.
func ValidateEvent(ev Event) error {
	if err := validateEventFields(ev); err != nil {
		return err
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
	if err := validateEventFields(ev); err != nil {
		return "", err
	}
	norm := ev
	if t, err := ParseUTC(ev.OccurredAt); err == nil {
		norm.OccurredAt = FormatUTC(t)
	}
	canon, err := CanonicalizeValue(norm)
	if err != nil {
		return "", err
	}
	if len(canon) > MaxEnvelopeBytes {
		return "", NewError(ErrKindInvalid, ReasonEnvelopeTooLarge, fmt.Sprintf("canonical event size %d exceeds max %d bytes", len(canon), MaxEnvelopeBytes))
	}
	sum := sha256.Sum256(canon)
	return Digest(hex.EncodeToString(sum[:])), nil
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
	root, err := decodeStrictJSON(raw, DefaultDocumentJSONOptions(), "registry", &reg)
	if err != nil {
		return Registry{}, err
	}
	// Preserve exact int64 inside workflow on.match predicates.
	if wfsRaw, ok := root["workflows"].([]any); ok {
		for i, wfItem := range wfsRaw {
			if i >= len(reg.Workflows) {
				break
			}
			wfObj, ok := wfItem.(map[string]any)
			if !ok {
				continue
			}
			if onObj, ok := wfObj["on"].(map[string]any); ok {
				if matchObj, ok := onObj["match"].(map[string]any); ok {
					reg.Workflows[i].On.Match = matchObj
				}
			}
		}
	}
	if _, err := NormalizeRegistry(reg); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

// NormalizeRegistry validates r, applies deterministic v1 defaults, sorts
// canonical collections and sets, computes its RFC 8785 SHA-256 digest, and
// enumerates unresolved symbolic aliases.
func NormalizeRegistry(r Registry) (NormalizedRegistry, error) {
	inp, err := toFariRegistryInput(r)
	if err != nil {
		return NormalizedRegistry{}, err
	}
	out, err := fariregistry.TryNormalizeRegistry(inp)
	if err != nil {
		return NormalizedRegistry{}, WrapError(ErrKindInvalid, ReasonInvalidRegistry, "registry normalization failed", err)
	}
	if !out.Ok {
		return NormalizedRegistry{}, NewError(ErrKindInvalid, ReasonCode(out.Reason), out.Message)
	}
	normReg := fromFariNormalizedRegistry(r, out)
	digest, err := CanonicalDigest(normReg)
	if err != nil {
		return NormalizedRegistry{}, err
	}
	unresolved := make([]UnresolvedAlias, len(out.UnresolvedAliases))
	for i, ua := range out.UnresolvedAliases {
		unresolved[i] = UnresolvedAlias{Kind: ua.Kind, ID: ua.Id, Alias: ua.Alias}
	}
	return NormalizedRegistry{
		Registry:          normReg,
		CompilerVersion:   CompilerVersionV1,
		Digest:            digest,
		UnresolvedAliases: unresolved,
	}, nil
}

func nonNilStrings(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return slices.Clone(xs)
}

func optNilInt64s(xs []int64) []int64 {
	if len(xs) == 0 {
		return nil
	}
	return slices.Clone(xs)
}

func toFariRegistryInput(r Registry) (fariregistry.RegistryInput, error) {
	if len(r.Targets) > 256 || len(r.Graphs) > 64 || len(r.Workflows) > 128 || len(r.Maintenance) > 128 || len(r.Peers) > 64 {
		return fariregistry.RegistryInput{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, "registry collection exceeds supported v1 bound")
	}
	var lim fariregistry.LimitsSpec
	if r.Limits != nil {
		lim = fariregistry.LimitsSpec{
			Active:               int64(r.Limits.Active),
			DailyStarts:          int64(r.Limits.DailyStarts),
			RootStarts:           int64(r.Limits.RootStarts),
			Depth:                int64(r.Limits.Depth),
			MaxSteps:             int64(r.Limits.MaxSteps),
			MaxPendingDeliveries: int64(r.Limits.MaxPendingDeliveries),
			MaxJournalBytes:      r.Limits.MaxJournalBytes,
		}
	}
	targets := make([]fariregistry.TargetSpec, len(r.Targets))
	for i, t := range r.Targets {
		targets[i] = fariregistry.TargetSpec{
			Id:                   t.ID,
			Pipeline:             t.Pipeline,
			Verify:               string(t.Verify),
			Adapter:              t.Adapter,
			ContentDigest:        string(t.ContentDigest),
			EffectMode:           string(t.EffectMode),
			RequiresPrecondition: t.RequiresPrecondition,
			RemotePeer:           t.RemotePeer,
		}
	}
	graphs := make([]fariregistry.GraphSpec, len(r.Graphs))
	for i, g := range r.Graphs {
		graphs[i] = fariregistry.GraphSpec{
			Id:                g.ID,
			Epoch:             g.Epoch,
			StorageAlias:      g.StorageAlias,
			ExpectedIdentity:  g.ExpectedIdentity,
			HasAllowedWriters: g.AllowedWriters != nil,
			AllowedWriters:    slices.Clone(g.AllowedWriters),
			SweepIntervalS:    g.SweepIntervalS,
			RequireRevocation: g.RequireRevocation,
		}
	}
	workflows := make([]fariregistry.WorkflowSpec, len(r.Workflows))
	for i, wf := range r.Workflows {
		if len(wf.Steps) > 64 {
			return fariregistry.RegistryInput{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q steps exceed max 64", wf.ID))
		}
		var fOn fariregistry.EventTriggerSpec
		if wf.On != nil {
			mkeys := make([]string, 0, len(wf.On.Match))
			for mk, mv := range wf.On.Match {
				switch v := mv.(type) {
				case string, bool, int:
				case int64:
					if v < MinSafeInt || v > MaxSafeInt {
						return fariregistry.RegistryInput{}, NewError(ErrKindInvalid, ReasonIntOutOfRange, "match integer out of safe range")
					}
				default:
					return fariregistry.RegistryInput{}, NewError(ErrKindInvalid, ReasonInvalidRegistry, fmt.Sprintf("workflow %q match key %q must be a scalar string, int, or bool", wf.ID, mk))
				}
				mkeys = append(mkeys, mk)
			}
			slices.Sort(mkeys)
			fOn = fariregistry.EventTriggerSpec{Source: wf.On.Source, EvType: wf.On.Type, MatchKeys: mkeys}
		}
		var fSched fariregistry.ScheduleSpec
		if wf.Schedule != nil {
			fSched = fariregistry.ScheduleSpec{
				Cron:         wf.Schedule.Cron,
				At:           wf.Schedule.At,
				Zone:         wf.Schedule.Zone,
				Misfire:      string(wf.Schedule.Misfire),
				CatchUpLimit: int64(wf.Schedule.CatchUpLimit),
			}
		}
		steps := make([]fariregistry.StepSpec, len(wf.Steps))
		for j, st := range wf.Steps {
			var fg fariregistry.GuardSpec
			if st.RequiresFresh != nil {
				fg = fariregistry.GuardSpec{
					Graph:         st.RequiresFresh.Graph,
					Claims:        nonNilStrings(st.RequiresFresh.Claims),
					OnStale:       string(st.RequiresFresh.OnStale),
					WaitDeadlineS: st.RequiresFresh.WaitDeadlineS,
				}
			}
			steps[j] = fariregistry.StepSpec{
				Id:               st.ID,
				Target:           st.Target,
				HasInput:         st.Input != nil,
				Input:            nonNilStrings(st.Input),
				HasAfter:         st.After != nil,
				After:            nonNilStrings(st.After),
				Attempts:         int64(st.Attempts),
				RetryDelaysS:     slices.Clone(st.RetryDelaysS),
				DeadlineS:        st.DeadlineS,
				Optional:         st.Optional,
				HasRequiresFresh: st.RequiresFresh != nil,
				RequiresFresh:    fg,
			}
		}
		workflows[i] = fariregistry.WorkflowSpec{
			OrigIndex:   uint64(i),
			Id:          wf.ID,
			Version:     wf.Version,
			DeadlineS:   wf.DeadlineS,
			HasOn:       wf.On != nil,
			On:          fOn,
			HasSchedule: wf.Schedule != nil,
			Schedule:    fSched,
			Steps:       steps,
			HasEmits:    wf.Emits != nil,
			Emits:       slices.Clone(wf.Emits),
		}
	}
	maint := make([]fariregistry.MaintenanceSpec, len(r.Maintenance))
	for i, m := range r.Maintenance {
		maint[i] = fariregistry.MaintenanceSpec{
			Graph:        m.Graph,
			Claim:        m.Claim,
			Target:       m.Target,
			Node:         m.Node,
			TtlS:         m.TTLS,
			Attempts:     int64(m.Attempts),
			DeadlineS:    m.DeadlineS,
			Verify:       string(m.Verify),
			Concurrency:  int64(m.Concurrency),
			RetryDelaysS: slices.Clone(m.RetryDelaysS),
		}
	}
	peers := make([]fariregistry.PeerSpec, len(r.Peers))
	for i, p := range r.Peers {
		peers[i] = fariregistry.PeerSpec{
			Id:                p.ID,
			Audience:          p.Audience,
			HasExportTopics:   p.ExportTopics != nil,
			ExportTopics:      nonNilStrings(p.ExportTopics),
			HasAllowedTargets: p.AllowedTargets != nil,
			AllowedTargets:    slices.Clone(p.AllowedTargets),
			MaxHops:           int64(p.MaxHops),
		}
	}
	return fariregistry.RegistryInput{
		Schema:      r.Schema,
		Namespace:   r.Namespace,
		HasLimits:   r.Limits != nil,
		Limits:      lim,
		HasTargets:  r.Targets != nil,
		Targets:     targets,
		Graphs:      graphs,
		Workflows:   workflows,
		Maintenance: maint,
		Peers:       peers,
	}, nil
}

func fromFariNormalizedRegistry(orig Registry, out fariregistry.NormalizeRegistryOutcome) Registry {
	limits := LimitsSpec{
		Active:               int(out.Limits.Active),
		DailyStarts:          int(out.Limits.DailyStarts),
		RootStarts:           int(out.Limits.RootStarts),
		Depth:                int(out.Limits.Depth),
		MaxSteps:             int(out.Limits.MaxSteps),
		MaxPendingDeliveries: int(out.Limits.MaxPendingDeliveries),
		MaxJournalBytes:      out.Limits.MaxJournalBytes,
	}
	targets := make([]TargetSpec, len(out.Targets))
	for i, t := range out.Targets {
		targets[i] = TargetSpec{
			ID:                   t.Id,
			Pipeline:             t.Pipeline,
			Verify:               VerifyLevel(t.Verify),
			Adapter:              t.Adapter,
			ContentDigest:        Digest(t.ContentDigest),
			EffectMode:           EffectMode(t.EffectMode),
			RequiresPrecondition: t.RequiresPrecondition,
			RemotePeer:           t.RemotePeer,
		}
	}
	graphs := make([]GraphSpec, len(out.Graphs))
	for i, g := range out.Graphs {
		var writers []string
		if g.HasAllowedWriters {
			writers = nonNilStrings(g.AllowedWriters)
		}
		graphs[i] = GraphSpec{
			ID:                g.Id,
			Epoch:             g.Epoch,
			StorageAlias:      g.StorageAlias,
			ExpectedIdentity:  g.ExpectedIdentity,
			AllowedWriters:    writers,
			SweepIntervalS:    g.SweepIntervalS,
			RequireRevocation: g.RequireRevocation,
		}
	}
	workflows := make([]WorkflowSpec, len(out.Workflows))
	for i, nw := range out.Workflows {
		var onPtr *EventTriggerSpec
		if nw.HasOn {
			var matchCopy map[string]any
			if int(nw.OrigIndex) < len(orig.Workflows) && orig.Workflows[nw.OrigIndex].On != nil {
				matchCopy = orig.Workflows[nw.OrigIndex].On.Match
			}
			onPtr = &EventTriggerSpec{Source: nw.On.Source, Type: nw.On.EvType, Match: matchCopy}
		}
		var schedPtr *ScheduleSpec
		if nw.HasSchedule {
			schedPtr = &ScheduleSpec{
				Cron:         nw.Schedule.Cron,
				At:           nw.Schedule.At,
				Zone:         nw.Schedule.Zone,
				Misfire:      MisfirePolicy(nw.Schedule.Misfire),
				CatchUpLimit: int(nw.Schedule.CatchUpLimit),
			}
		}
		steps := make([]StepSpec, len(nw.Steps))
		for j, ns := range nw.Steps {
			var guardPtr *GuardSpec
			if ns.HasRequiresFresh {
				guardPtr = &GuardSpec{
					Graph:         ns.RequiresFresh.Graph,
					Claims:        nonNilStrings(ns.RequiresFresh.Claims),
					OnStale:       GuardOnStale(ns.RequiresFresh.OnStale),
					WaitDeadlineS: ns.RequiresFresh.WaitDeadlineS,
				}
			}
			steps[j] = StepSpec{
				ID:            ns.Id,
				Target:        ns.Target,
				Input:         nonNilStrings(ns.Input),
				After:         nonNilStrings(ns.After),
				Attempts:      int(ns.Attempts),
				RetryDelaysS:  optNilInt64s(ns.RetryDelaysS),
				DeadlineS:     ns.DeadlineS,
				Optional:      ns.Optional,
				RequiresFresh: guardPtr,
			}
		}
		var emits []string
		if nw.HasEmits {
			emits = nonNilStrings(nw.Emits)
		}
		workflows[i] = WorkflowSpec{
			ID:        nw.Id,
			Version:   nw.Version,
			DeadlineS: nw.DeadlineS,
			On:        onPtr,
			Schedule:  schedPtr,
			Steps:     steps,
			Emits:     emits,
		}
	}
	maint := make([]MaintenanceSpec, len(out.Maintenance))
	for i, m := range out.Maintenance {
		maint[i] = MaintenanceSpec{
			Graph:        m.Graph,
			Claim:        m.Claim,
			Target:       m.Target,
			Node:         m.Node,
			TTLS:         m.TtlS,
			Attempts:     int(m.Attempts),
			DeadlineS:    m.DeadlineS,
			Verify:       VerifyLevel(m.Verify),
			Concurrency:  int(m.Concurrency),
			RetryDelaysS: optNilInt64s(m.RetryDelaysS),
		}
	}
	peers := make([]PeerSpec, len(out.Peers))
	for i, p := range out.Peers {
		var allowed []string
		if p.HasAllowedTargets {
			allowed = nonNilStrings(p.AllowedTargets)
		}
		peers[i] = PeerSpec{
			ID:             p.Id,
			Audience:       p.Audience,
			ExportTopics:   nonNilStrings(p.ExportTopics),
			AllowedTargets: allowed,
			MaxHops:        int(p.MaxHops),
		}
	}
	return Registry{
		Schema:      SchemaRegistryV1,
		Namespace:   out.Namespace,
		Limits:      &limits,
		Targets:     targets,
		Graphs:      graphs,
		Workflows:   workflows,
		Maintenance: maint,
		Peers:       peers,
	}
}

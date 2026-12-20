package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/apply"
	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/guards"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	defaultPrincipal  = "eventum.local"
	defaultOwnerID    = "eventum.engine"
	defaultLeaseDur   = 30 * time.Second
	defaultBatchLim   = 64
	defaultMaxBackf   = uint64(1000)
	defaultMaxDrain   = 256
	defKindRegistry   = "registry"
	defKindWorkflow   = "workflow"
	defKindTarget     = "target"
	defKindTargetPin  = "target_pin"
	defKindReducerIn  = "reducer_input"
	defKindRepairMeta = "repair_meta"
	defKindGuardPins  = "guard_pins"
	runtimeKeyRegDig  = "registry_digest"
	runtimeKeyNS      = "namespace"
	runtimeKeyPaused  = "paused"
)

// ExecutorMap maps target IDs or pipeline names to registered Executor
// adapters, failing closed when a target has no registered implementation.
type ExecutorMap struct {
	ByTarget   map[string]contract.Executor
	ByPipeline map[string]contract.Executor
}

// ResolveExecutor resolves an immutable TargetSpec to a registered Executor.
func (m *ExecutorMap) ResolveExecutor(target contract.TargetSpec) (contract.Executor, error) {
	if m != nil {
		if ex, ok := m.ByTarget[target.ID]; ok && ex != nil {
			return ex, nil
		}
		if ex, ok := m.ByPipeline[target.Pipeline]; ok && ex != nil {
			return ex, nil
		}
	}
	return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		fmt.Sprintf("no executor registered for target %q (pipeline %q)", target.ID, target.Pipeline))
}

// Config configures an Engine runtime backed by SQLiteStore, Router, Scheduler,
// WorkflowReducer, and Dispatcher.
type Config struct {
	DBPath               string
	ReadOnly             bool
	Store                *store.SQLiteStore
	RawRegistry          []byte
	Bindings             *registry.HostBindings
	AllowOfflineRegistry bool
	CutoverSeq           uint64

	Policy     *authz.Policy
	Authorizer *authz.MatrixAuthorizer
	Principal  string
	OwnerID    string

	Clock     contract.Clock
	CrashHook contract.CrashHook

	Executors             dispatch.ExecutorResolver
	Guard                 contract.GuardPort
	Claims                contract.ClaimPort
	Graphs                map[string]contract.GraphRef
	RequireRevocation     bool
	AcquireSchedulerLocks bool
	SweepIntervalS        int
	MaxWaitDeadlineS      int64
	ValidateUnionPolicy   bool
	TargetCapabilities    guards.CapabilityProvider
	Audience              string
	LeaseDuration         time.Duration
	BatchLimit            int
	RetryDelaysS          []int64
	MaxBackfillSpan       uint64
	MaxDrainIters         int
	MaxJournalBytes       int64
	MinDiskFreeBytes      uint64
	DiskFreeFn            func(path string) (uint64, error)
}

// StepSummary reports work completed in a single deterministic Engine.StepOnce pass.
type StepSummary struct {
	TimersFired     int
	FanOutMatched   int
	DeliveriesDone  int
	DeadLettered    int
	GuardsEvaluated int
	Reconciles      int
	Applied         int
	SyncedHandles   int
	NoticesApplied  int
	Dispatch        dispatch.TickReport
}

func (s StepSummary) madeProgress() bool {
	if s.TimersFired > 0 || s.DeliveriesDone > 0 || s.DeadLettered > 0 || s.GuardsEvaluated > 0 || s.Reconciles > 0 || s.Applied > 0 || s.SyncedHandles > 0 || s.NoticesApplied > 0 {
		return true
	}
	d := s.Dispatch
	return d.Cancel.PendingCancelled > 0 ||
		d.Cancel.ActiveCancelled > 0 ||
		d.Recovery.Accepted > 0 ||
		d.Recovery.Completed > 0 ||
		d.Recovery.Rejected > 0 ||
		d.Recovery.Failed > 0 ||
		d.Recovery.Cancelled > 0 ||
		d.Recovery.MarkedUnknown > 0 ||
		d.Recovery.Resubmitted > 0 ||
		d.Recovery.HandlesRecovered > 0 ||
		d.Dispatch.Started > 0 ||
		d.Dispatch.NotStarted > 0 ||
		d.Dispatch.ExpiredPending > 0 ||
		d.Dispatch.DeniedAuthz > 0 ||
		d.Dispatch.DeniedDepth > 0 ||
		d.Dispatch.BlockedGuard > 0 ||
		d.Dispatch.MarkedUnknown > 0
}

// DrainSummary accumulates progress across Drain iterations until quiescence.
type DrainSummary struct {
	Iterations    int
	TimersFired   int
	Deliveries    int
	DeadLettered  int
	Reconciles    int
	Applied       int
	Notices       int
	Starts        int
	Accepted      int
	Completed     int
	Failed        int
	Rejected      int
	Cancelled     int
	MarkedUnknown int
	Paused        bool
	Halted        bool
	HaltReason    contract.ReasonCode
}

// RecoverySummary reports startup reconciliation and catch-up counts.
type RecoverySummary struct {
	Paused        bool                    `json:"paused"`
	Halted        bool                    `json:"halted"`
	Recovery      dispatch.RecoveryReport `json:"recovery"`
	ApplyOutcomes []apply.RecoveryOutcome `json:"apply_outcomes,omitempty"`
	Drain         DrainSummary            `json:"drain"`
}

// PlanOptions configures strictly read-only offline Vestigium maintenance planning
// (zero locks, zero mutations, zero network or executor calls).
type PlanOptions struct {
	RawRegistry []byte
	Bindings    *registry.HostBindings
	GraphID     string
	GraphPath   string
	GraphEpoch  uint64
	At          time.Time
	Observer    *observe.Observer
}

// ReplayOptions controls isolated historical replay (docs/operations.md, C03).
type ReplayOptions struct {
	SourceDBPath   string
	ThroughSeq     uint64
	CaseID         string
	Seed           int64
	Clock          contract.Clock
	RegistryDigest contract.Digest
}

// TraceOptions controls deterministic TraceDocument construction from SQLite.
type TraceOptions struct {
	CaseID         string
	Seed           int64
	ThroughSeq     uint64
	RegistryDigest contract.Digest
}

// LocalOperatorPolicy returns a least-privilege operator grant policy for a
// single local owner principal in namespace without wildcard patterns.
func LocalOperatorPolicy(namespace, principal, source, audience string) authz.Policy {
	if namespace == "" {
		namespace = "default"
	}
	if source == "" {
		source = "builds"
	}
	if audience == "" {
		audience = namespace
	}
	return authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal: principal,
				Capabilities: []contract.Capability{
					contract.CapPublish,
					contract.CapSubscribe,
					contract.CapStart,
					contract.CapReadEvidence,
					contract.CapMutateClaim,
					contract.CapAdminister,
					contract.CapRedrive,
				},
				Namespaces: []string{namespace},
				Sources:    []string{source},
				Targets:    []string{"lint", "test", "report"},
				Topics:     []string{"build.accepted"},
				Graphs:     []string{"release"},
				Audiences:  []string{audience},
			},
		},
	}
}

// LocalOperatorPolicyForRegistry constructs an explicit, zero-wildcard operator
// authorization policy scoped strictly to reg's declared sources, topics, targets,
// and graphs.
func LocalOperatorPolicyForRegistry(reg contract.Registry, principal, audience string) authz.Policy {
	ns := reg.Namespace
	if ns == "" {
		ns = "default"
	}
	if audience == "" {
		audience = ns
	}
	srcSet := map[string]struct{}{}
	topSet := map[string]struct{}{}
	tgtSet := map[string]struct{}{}
	grSet := map[string]struct{}{}
	for _, t := range reg.Targets {
		if t.ID != "" {
			tgtSet[t.ID] = struct{}{}
		}
	}
	for _, g := range reg.Graphs {
		if g.ID != "" {
			grSet[g.ID] = struct{}{}
		}
	}
	for _, w := range reg.Workflows {
		if w.On != nil {
			if w.On.Source != "" {
				srcSet[w.On.Source] = struct{}{}
			}
			if w.On.Type != "" {
				topSet[w.On.Type] = struct{}{}
			}
		}
		for _, em := range w.Emits {
			if em != "" {
				topSet[em] = struct{}{}
			}
		}
	}
	if len(srcSet) == 0 {
		srcSet["builds"] = struct{}{}
	}
	if len(topSet) == 0 {
		topSet["build.accepted"] = struct{}{}
	}
	return authz.Policy{
		Grants: []authz.PrincipalGrant{
			{
				Principal: principal,
				Capabilities: []contract.Capability{
					contract.CapPublish,
					contract.CapSubscribe,
					contract.CapStart,
					contract.CapReadEvidence,
					contract.CapMutateClaim,
					contract.CapAdminister,
					contract.CapRedrive,
				},
				Namespaces: []string{ns},
				Sources:    sortedMapKeys(srcSet),
				Targets:    sortedMapKeys(tgtSet),
				Topics:     sortedMapKeys(topSet),
				Graphs:     sortedMapKeys(grSet),
				Audiences:  []string{audience},
			},
		},
	}
}

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// ValidateRegistry performs schema, AST, and compiler validation on a
// raw eventum.registry/v1 JSON document. When bindings is nil, offline checks run.
func ValidateRegistry(raw []byte, bindings *registry.HostBindings, prevPins *registry.PinnedAliases) (contract.ValidateReport, *registry.CompiledRegistry, error) {
	if bindings == nil {
		comp, err := registry.CompileOffline(raw)
		if err != nil {
			return contract.ValidateReport{
				Valid:           false,
				Offline:         true,
				CompilerVersion: contract.CompilerVersionV1,
				Errors:          []string{err.Error()},
			}, nil, err
		}
		return comp.ValidateReport(), comp, nil
	}
	comp, err := registry.CompileLive(raw, *bindings, prevPins)
	if err != nil {
		return contract.ValidateReport{
			Valid:           false,
			Offline:         false,
			CompilerVersion: contract.CompilerVersionV1,
			Errors:          []string{err.Error()},
		}, nil, err
	}
	return comp.ValidateReport(), comp, nil
}

// RPC operation identifiers over the owner-only local Unix socket.
const (
	RPCOpStatus       = "status"
	RPCOpPause        = "pause"
	RPCOpResume       = "resume"
	RPCOpPublish      = "publish"
	RPCOpExplain      = "explain"
	RPCOpCancel       = "cancel"
	RPCOpDeadList     = "dead_list"
	RPCOpRedrive      = "redrive"
	RPCOpResolve      = "resolve"
	RPCOpBackfill     = "backfill"
	RPCOpPlan         = "plan"
	RPCOpBackup       = "backup"
	RPCOpJournalBytes = "journal_bytes"
	RPCOpShutdown     = "shutdown"
)

// RPCRequest is a bounded typed control-plane request sent over the Unix socket.
type RPCRequest struct {
	Op      string          `json:"op"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// RPCError serializes a structured Eventum error cleanly across the socket.
type RPCError struct {
	Kind    contract.ErrorKind  `json:"kind,omitempty"`
	Reason  contract.ReasonCode `json:"reason,omitempty"`
	Message string              `json:"message"`
}

// RPCResponse is a bounded typed response from the local Unix socket server.
type RPCResponse struct {
	OK      bool            `json:"ok"`
	Error   *RPCError       `json:"error,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// AdminRequest carries explicit operator & justification for pause/resume/cancel.
type AdminRequest struct {
	Operator      string `json:"operator"`
	Justification string `json:"justification"`
	Namespace     string `json:"namespace,omitempty"`
	RunKey        string `json:"run_key,omitempty"`
}

// PublishParams carries parameters for RPC publish (validates against strict event envelope).
type PublishParams struct {
	Principal string          `json:"principal,omitempty"`
	RawEvent  json.RawMessage `json:"event"`
}

// PublishResult returns durable ingress & post-drain summary for CLI callers.
type PublishResult struct {
	Ingress router.IngressReceipt `json:"ingress"`
	Drain   DrainSummary          `json:"drain"`
}

// ExplainParams identifies the workflow run to explain.
type ExplainParams struct {
	RunKey contract.Key `json:"run_key"`
}

// DeadListParams scopes dead-letter listing.
type DeadListParams struct {
	Namespace string `json:"namespace,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// PlanParams requests a read-only Vestigium maintenance plan over the socket.
type PlanParams struct {
	GraphID string `json:"graph_id"`
	At      string `json:"at,omitempty"`
}

// BackupParams requests an authorized consistent SQLite backup over the socket.
type BackupParams struct {
	DestPath      string `json:"dest_path"`
	Operator      string `json:"operator,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// JournalBytesResult returns exact canonical journal envelope byte usage.
type JournalBytesResult struct {
	JournalBytes int64 `json:"journal_bytes"`
}

type noopContextKey struct{}

func cloneTargets(src map[string]contract.TargetSpec) map[string]contract.TargetSpec {
	out := make(map[string]contract.TargetSpec, len(src))
	maps.Copy(out, src)
	return out
}

func validateNonEmptyPrincipal(p string) string {
	if p == "" {
		return defaultPrincipal
	}
	return p
}

// DisabledExecutorResolver fails closed whenever Replay/offline paths attempt execution.
type DisabledExecutorResolver struct{}

// ResolveExecutor always returns an error proving external execution is disabled.
func (DisabledExecutorResolver) ResolveExecutor(target contract.TargetSpec) (contract.Executor, error) {
	return nil, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		fmt.Sprintf("external executor disabled in isolated/offline mode for target %q", target.ID))
}

func ensureContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func unmarshalExactInts(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
}

func normalizeAnyMapInts(m map[string]any) {
	for k, v := range m {
		m[k] = normalizeAnyValue(v)
	}
}

func normalizeAnyValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return n
		}
		return x
	case map[string]any:
		normalizeAnyMapInts(x)
		return x
	case []any:
		for i := range x {
			x[i] = normalizeAnyValue(x[i])
		}
		return x
	default:
		return v
	}
}

func normalizeWorkflowSpecInts(wf *contract.WorkflowSpec) {
	if wf != nil && wf.On != nil && len(wf.On.Match) > 0 {
		normalizeAnyMapInts(wf.On.Match)
	}
}

func normalizeCompiledRegistryInts(comp *registry.CompiledRegistry) {
	if comp == nil {
		return
	}
	for i := range comp.Normalized.Registry.Workflows {
		normalizeWorkflowSpecInts(&comp.Normalized.Registry.Workflows[i])
	}
	for k, wf := range comp.Workflows {
		normalizeWorkflowSpecInts(&wf)
		comp.Workflows[k] = wf
	}
	for k, wf := range comp.WorkflowsByVersion {
		normalizeWorkflowSpecInts(&wf)
		comp.WorkflowsByVersion[k] = wf
	}
	for i := range comp.Subscriptions {
		if len(comp.Subscriptions[i].Match) > 0 {
			normalizeAnyMapInts(comp.Subscriptions[i].Match)
		}
	}
}

func normalizeReducerInputInts(in *contract.ReducerInput) {
	if in == nil {
		return
	}
	normalizeWorkflowSpecInts(&in.Definition)
	if in.TriggerEvent != nil && len(in.TriggerEvent.Event.Data) > 0 {
		normalizeAnyMapInts(in.TriggerEvent.Event.Data)
	}
}

func decodeWorkflowSpecJSON(data []byte) (contract.WorkflowSpec, error) {
	var wf contract.WorkflowSpec
	if err := unmarshalExactInts(data, &wf); err != nil {
		return contract.WorkflowSpec{}, err
	}
	normalizeWorkflowSpecInts(&wf)
	return wf, nil
}

func decodeCompiledRegistryJSON(data []byte) (*registry.CompiledRegistry, error) {
	var comp registry.CompiledRegistry
	if err := unmarshalExactInts(data, &comp); err != nil {
		return nil, err
	}
	normalizeCompiledRegistryInts(&comp)
	return &comp, nil
}

func decodeReducerInputJSON(data []byte) (contract.ReducerInput, error) {
	var in contract.ReducerInput
	if err := unmarshalExactInts(data, &in); err != nil {
		return contract.ReducerInput{}, err
	}
	normalizeReducerInputInts(&in)
	return in, nil
}

func decisionIncludedAtSeq(preSeq uint64, derivedCount int, limit uint64) bool {
	if limit == 0 {
		return true
	}
	if preSeq > limit {
		return false
	}
	if derivedCount > 0 && preSeq+1 > limit {
		return false
	}
	return true
}

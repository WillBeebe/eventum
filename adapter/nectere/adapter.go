package nectere

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

const (
	defaultMaxOutputBytes = 1 << 20 // 1 MiB bounded stdout/stderr cap
	maxAllowedInputs      = 64
	maxInputValueBytes    = 1024
)

// Runner executes a concrete binary with an explicit argument vector (never a
// shell) and returns bounded output bytes.
type Runner interface {
	Run(ctx context.Context, binary string, args []string) ([]byte, error)
}

// ExecRunner executes OS subprocesses via exec.CommandContext (zero shell) with
// bounded stdout and stderr buffers.
type ExecRunner struct {
	MaxOutputBytes int
	Env            []string // optional explicit environment; nil uses filtered minimal env
}

// Run executes binary with argv directly and enforces bounded stdout/stderr.
func (r ExecRunner) Run(ctx context.Context, binary string, args []string) ([]byte, error) {
	if binary == "" {
		return nil, &exec.Error{Name: binary, Err: exec.ErrNotFound}
	}
	limit := r.MaxOutputBytes
	if limit <= 0 {
		limit = defaultMaxOutputBytes
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	if r.Env != nil {
		cmd.Env = slices.Clone(r.Env)
	} else {
		cmd.Env = minimalSubprocessEnv()
	}
	var stdout, stderr cappedBuffer
	stdout.max = limit
	stderr.max = limit
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if stdout.overflow || stderr.overflow {
		return nil, contract.NewError(contract.ErrKindUnknown, contract.ReasonEnvelopeTooLarge,
			fmt.Sprintf("command output exceeded %d byte bound", limit))
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.buf.String())
		}
		return stdout.buf.Bytes(), &execRunError{err: err, msg: msg}
	}
	return stdout.buf.Bytes(), nil
}

type execRunError struct {
	err error
	msg string
}

func (e *execRunError) Error() string {
	if e.msg != "" {
		return fmt.Sprintf("%v: %s", e.err, e.msg)
	}
	return e.err.Error()
}

func (e *execRunError) Unwrap() error { return e.err }

// minimalSubprocessEnv constructs a non-nil, strictly allowlisted environment
// containing only non-credential execution essentials so ambient agent tokens and
// cloud credentials are never inherited by subprocesses (docs/operations.md).
func minimalSubprocessEnv() []string {
	allow := []string{"PATH", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR"}
	env := make([]string, 0, len(allow)+1)
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "LC_ALL=C")
	return env
}

type cappedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		b.overflow = true
		return 0, io.ErrShortBuffer
	}
	return b.buf.Write(p)
}

// Config configures a fail-closed Nectere Executor adapter.
type Config struct {
	BinaryPath   string
	Version      string
	Runner       Runner
	Clock        contract.Clock
	Catalog      *TargetCatalog
	Verifier     ProofVerifier
	Capabilities *contract.ExecutorCapabilities
}

// Adapter implements contract.Executor over pinned Nectere `dag-ctl` subcommands
// (run, status --json, cancel) and strict handoff evidence verification.
type Adapter struct {
	mu           sync.RWMutex
	binary       string
	version      string
	runner       Runner
	clock        contract.Clock
	catalog      *TargetCatalog
	verifier     ProofVerifier
	capabilities contract.ExecutorCapabilities
	knownStarts  map[contract.Key]contract.Handle
}

// New constructs a Nectere Adapter with fail-closed capability defaults.
func New(cfg Config) (*Adapter, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	runner := cfg.Runner
	if runner == nil {
		runner = ExecRunner{MaxOutputBytes: defaultMaxOutputBytes}
	}
	ver := cfg.Version
	if ver == "" {
		ver = DefaultCLIVersion
	}
	caps := LiveCapabilities(ver, cfg.Verifier != nil)
	if cfg.Capabilities != nil {
		caps = *cfg.Capabilities
	}
	return &Adapter{
		binary:       cfg.BinaryPath,
		version:      ver,
		runner:       runner,
		clock:        clk,
		catalog:      cfg.Catalog,
		verifier:     cfg.Verifier,
		capabilities: caps,
		knownStarts:  make(map[contract.Key]contract.Handle),
	}, nil
}

// Capabilities reports the negotiated ExecutorCapabilities for this adapter.
func (a *Adapter) Capabilities(ctx context.Context) (contract.ExecutorCapabilities, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return contract.ExecutorCapabilities{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "capabilities canceled", err)
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := a.capabilities
	out.VerifyLevels = slices.Clone(a.capabilities.VerifyLevels)
	if a.capabilities.UnavailableReasons != nil {
		out.UnavailableReasons = make(map[string]string, len(a.capabilities.UnavailableReasons))
		for k, v := range a.capabilities.UnavailableReasons {
			out.UnavailableReasons[k] = v
		}
	}
	return out, nil
}

// Start resolves cmd.Target against the approved TargetCatalog, validates all
// allowlisted scalar inputs, and starts execution via argument vector (never shell).
// Timeouts or ambiguous post-invocation failures fail closed with ErrKindUnknown.
func (a *Adapter) Start(ctx context.Context, cmd contract.Command) (contract.Handle, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", contract.WrapError(contract.ErrKindNotStarted, contract.ReasonCancelled, "start canceled before dispatch", err)
		}
	}
	if err := contract.ValidateKey(cmd.EffectKey); err != nil {
		return "", err
	}
	if err := contract.ValidateKey(cmd.RunKey); err != nil {
		return "", err
	}
	if err := contract.ValidateID(cmd.Namespace); err != nil {
		return "", err
	}
	if err := contract.ValidateID(cmd.StepID); err != nil {
		return "", err
	}
	if cmd.Attempt < 1 {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "command attempt must be >= 1")
	}

	caps, err := a.Capabilities(ctx)
	if err != nil {
		return "", err
	}
	resolved, err := a.catalog.Resolve(cmd.Target, caps)
	if err != nil {
		return "", err
	}

	args, err := buildRunArgs(resolved, cmd)
	if err != nil {
		return "", err
	}

	raw, runErr := a.runner.Run(ctx, a.binary, args)
	if runErr != nil {
		return "", classifyStartError(runErr)
	}
	handle, err := parseRunHandleJSON(raw)
	if err != nil {
		// Process exited cleanly after launch without a valid parseable handle:
		// treat as unknown outcome because live IdempotentStart=false (C07).
		return "", contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"start output ambiguous after invocation", err)
	}

	a.mu.Lock()
	a.knownStarts[cmd.EffectKey] = handle
	a.mu.Unlock()
	return handle, nil
}

// Lookup reports execution state by EffectKey only when LookupByKey is
// supported. Live dag-ctl lacks lookup-by-key, so default calls fail closed
// with ErrKindUnsupported / ReasonCapabilityMissing (docs/compatibility.md).
func (a *Adapter) Lookup(ctx context.Context, key contract.Key) (contract.Observation, error) {
	if err := contract.ValidateKey(key); err != nil {
		return contract.Observation{}, err
	}
	caps, err := a.Capabilities(ctx)
	if err != nil {
		return contract.Observation{}, err
	}
	if !caps.LookupByKey {
		return contract.Observation{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			"nectere adapter does not support remote lookup by effect_key without durable receiver dedup")
	}
	a.mu.RLock()
	h, ok := a.knownStarts[key]
	a.mu.RUnlock()
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing,
			fmt.Sprintf("no handle recorded for effect_key %q", key))
	}
	return a.Inspect(ctx, h)
}

// Inspect invokes `dag-ctl status <handle> --json` cleanly via argv and translates
// machine-readable status JSON into an unverified Observation. Completed status
// never self-promotes to EffectAccepted.
func (a *Adapter) Inspect(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	if err := contract.ValidateHandle(h); err != nil {
		return contract.Observation{}, err
	}
	if strings.HasPrefix(string(h), "-") {
		return contract.Observation{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid handle prefix '-'")
	}
	raw, err := a.runner.Run(ctx, a.binary, []string{"status", string(h), "--json"})
	if err != nil {
		return contract.Observation{}, classifyInspectError(err)
	}
	return parseStatusObservationJSON(h, a.clock.Now().UTC(), raw)
}

// Cancel sends a best-effort cancellation request (`dag-ctl cancel <handle>`)
// and queries status cleanly. Because CancelGuarantee=false, remote cancellation
// failures or uncertainty return ErrKindUnknown rather than claiming terminal stop.
func (a *Adapter) Cancel(ctx context.Context, h contract.Handle) (contract.Observation, error) {
	if err := contract.ValidateHandle(h); err != nil {
		return contract.Observation{}, err
	}
	if strings.HasPrefix(string(h), "-") {
		return contract.Observation{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid handle prefix '-'")
	}
	if _, err := a.runner.Run(ctx, a.binary, []string{"cancel", string(h)}); err != nil {
		return contract.Observation{}, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"remote cancel uncertain", err)
	}
	obs, err := a.Inspect(ctx, h)
	if err != nil {
		return contract.Observation{}, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"post-cancel status inspect uncertain", err)
	}
	return obs, nil
}

func buildRunArgs(resolved ResolvedTarget, cmd contract.Command) ([]string, error) {
	if len(cmd.Inputs) > maxAllowedInputs {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			fmt.Sprintf("inputs count %d exceeds cap %d", len(cmd.Inputs), maxAllowedInputs))
	}
	args := []string{"run", resolved.Binding.PipelineRef, "--json"}

	keys := make([]string, 0, len(cmd.Inputs))
	for k := range cmd.Inputs {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		if err := contract.ValidateID(k); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("invalid command input key %q", k), err)
		}
		valStr, err := formatScalarInput(cmd.Inputs[k])
		if err != nil {
			return nil, err
		}
		args = append(args, "--input", k+"="+valStr)
	}
	for _, ws := range resolved.Workspaces {
		args = append(args, "--workspace", ws)
	}
	return args, nil
}

func formatScalarInput(v any) (string, error) {
	switch x := v.(type) {
	case string:
		if !utf8.ValidString(x) {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "input contains invalid UTF-8")
		}
		if len(x) > maxInputValueBytes {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "input exceeds scalar length cap")
		}
		if containsControlOrTraversal(x) {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "input contains control char or path traversal")
		}
		return x, nil
	case int:
		v64 := int64(x)
		if v64 < contract.MinSafeInt || v64 > contract.MaxSafeInt {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "int input outside JSON safe range")
		}
		return strconv.FormatInt(v64, 10), nil
	case int64:
		if x < contract.MinSafeInt || x > contract.MaxSafeInt {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonIntOutOfRange, "int64 input outside JSON safe range")
		}
		return strconv.FormatInt(x, 10), nil
	case bool:
		return strconv.FormatBool(x), nil
	default:
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON,
			fmt.Sprintf("unsupported non-scalar command input type %T", v))
	}
}

var cliJSONOptions = contract.StrictJSONOptions{
	MaxBytes:            4 << 20,
	MaxDepth:            contract.MaxNestingDepth,
	RejectFloats:        false,
	RequireSafeInt:      false,
	RejectDuplicateKeys: true,
}

func parseRunHandleJSON(raw []byte) (contract.Handle, error) {
	if err := contract.ValidateStrictJSON(raw, cliJSONOptions); err != nil {
		return "", err
	}
	var resp struct {
		Run struct {
			RunID  string `json:"run_id"`
			Status string `json:"status"`
		} `json:"run"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	h := contract.Handle(strings.TrimSpace(resp.Run.RunID))
	if err := contract.ValidateHandle(h); err != nil {
		return "", err
	}
	if strings.HasPrefix(string(h), "-") {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid handle prefix '-'")
	}
	return h, nil
}

type statusJSONEnvelope struct {
	Run struct {
		RunID        string              `json:"run_id"`
		Status       string              `json:"status"`
		EffectKey    string              `json:"effect_key,omitempty"`
		NodeID       string              `json:"node_id,omitempty"`
		TaskID       string              `json:"task_id,omitempty"`
		CompletedAt  string              `json:"completed_at,omitempty"`
		ErrorKind    string              `json:"error_kind,omitempty"`
		Reason       string              `json:"reason,omitempty"`
		Message      string              `json:"message,omitempty"`
		OutputDigest string              `json:"output_digest,omitempty"`
		OutputRef    string              `json:"output_ref,omitempty"`
		ResultHash   string              `json:"result_hash,omitempty"`
		HandoffDig   string              `json:"handoff_digest,omitempty"`
		HeadDigest   string              `json:"head_digest,omitempty"`
		RawProof     json.RawMessage     `json:"raw_proof,omitempty"`
		Nodes        []statusJSONNodeRow `json:"nodes,omitempty"`
	} `json:"run"`
}

type statusJSONNodeRow struct {
	NodeID       string `json:"node_id"`
	TaskID       string `json:"task_id,omitempty"`
	Status       string `json:"status"`
	Outcome      string `json:"outcome,omitempty"`
	OutputDigest string `json:"output_digest,omitempty"`
	OutputRef    string `json:"output_ref,omitempty"`
	ResultHash   string `json:"result_hash,omitempty"`
	HandoffDig   string `json:"handoff_digest,omitempty"`
}

func parseStatusObservationJSON(expectedHandle contract.Handle, now time.Time, raw []byte) (contract.Observation, error) {
	if err := contract.ValidateStrictJSON(raw, cliJSONOptions); err != nil {
		return contract.Observation{}, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"invalid status JSON", err)
	}
	var env statusJSONEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return contract.Observation{}, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			"decode status JSON", err)
	}
	if strings.TrimSpace(env.Run.RunID) == "" || contract.Handle(env.Run.RunID) != expectedHandle {
		return contract.Observation{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("status run_id %q mismatches inspected handle %q", env.Run.RunID, expectedHandle))
	}
	effStatus, ok := mapRunStatus(env.Run.Status)
	if !ok {
		return contract.Observation{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			fmt.Sprintf("unrecognized run status %q", env.Run.Status))
	}
	obs := contract.Observation{
		Handle:        expectedHandle,
		EffectKey:     contract.Key(env.Run.EffectKey),
		NodeID:        env.Run.NodeID,
		TaskID:        env.Run.TaskID,
		Status:        effStatus,
		ObservedAt:    now,
		OutputDigest:  contract.Digest(env.Run.OutputDigest),
		OutputRef:     env.Run.OutputRef,
		ResultHash:    contract.Digest(env.Run.ResultHash),
		HandoffDigest: contract.Digest(env.Run.HandoffDig),
		HeadDigest:    contract.Digest(env.Run.HeadDigest),
		RawProof:      slices.Clone(env.Run.RawProof),
		ErrorKind:     contract.ErrorKind(env.Run.ErrorKind),
		Reason:        contract.ReasonCode(env.Run.Reason),
		Message:       env.Run.Message,
	}
	if env.Run.CompletedAt != "" {
		t, err := contract.ParseUTC(env.Run.CompletedAt)
		if err != nil {
			return contract.Observation{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid,
				"invalid status completed_at", err)
		}
		obs.CompletedAt = &t
	}

	var probeNode string
	if len(env.Run.RawProof) > 0 {
		var probe struct {
			EvidenceNode string `json:"evidence_node"`
		}
		if json.Unmarshal(env.Run.RawProof, &probe) == nil {
			probeNode = probe.EvidenceNode
		}
	}
	if obs.NodeID != "" && probeNode != "" && obs.NodeID != probeNode {
		return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
			fmt.Sprintf("status node_id %q mismatches raw_proof evidence_node %q", obs.NodeID, probeNode))
	}

	if len(env.Run.Nodes) > 0 {
		targetNode := obs.NodeID
		if targetNode == "" {
			targetNode = probeNode
		}
		var chosen statusJSONNodeRow
		if targetNode != "" {
			found := 0
			for _, n := range env.Run.Nodes {
				if n.NodeID == targetNode {
					chosen = n
					found++
				}
			}
			if found == 0 {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("evidence node %q not found in run nodes", targetNode))
			}
			if found > 1 {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("duplicate node_id %q in run nodes", targetNode))
			}
		} else {
			chosen = env.Run.Nodes[len(env.Run.Nodes)-1]
		}

		if strings.TrimSpace(chosen.Status) != "" {
			nodeStatus, ok := mapRunStatus(chosen.Status)
			if !ok {
				return contract.Observation{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
					fmt.Sprintf("unrecognized node %q status %q", chosen.NodeID, chosen.Status))
			}
			if obs.Status == contract.EffectCompleted && nodeStatus != contract.EffectCompleted {
				obs.Status = nodeStatus
			}
		}
		if strings.TrimSpace(chosen.Outcome) != "" {
			outcomeStatus, ok := mapRunStatus(chosen.Outcome)
			if !ok {
				return contract.Observation{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
					fmt.Sprintf("unrecognized node %q outcome %q", chosen.NodeID, chosen.Outcome))
			}
			if obs.Status == contract.EffectCompleted && outcomeStatus != contract.EffectCompleted {
				obs.Status = outcomeStatus
			}
		}

		if obs.NodeID == "" {
			obs.NodeID = chosen.NodeID
		}
		if chosen.TaskID != "" {
			if obs.TaskID != "" && obs.TaskID != chosen.TaskID {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("status task_id %q mismatches node task_id %q", obs.TaskID, chosen.TaskID))
			}
			obs.TaskID = chosen.TaskID
		}
		if chosen.OutputDigest != "" {
			if obs.OutputDigest != "" && obs.OutputDigest != contract.Digest(chosen.OutputDigest) {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("status output_digest %q mismatches node output_digest %q", obs.OutputDigest, chosen.OutputDigest))
			}
			obs.OutputDigest = contract.Digest(chosen.OutputDigest)
		}
		if chosen.OutputRef != "" {
			if obs.OutputRef != "" && obs.OutputRef != chosen.OutputRef {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("status output_ref %q mismatches node output_ref %q", obs.OutputRef, chosen.OutputRef))
			}
			obs.OutputRef = chosen.OutputRef
		}
		if chosen.ResultHash != "" {
			if obs.ResultHash != "" && obs.ResultHash != contract.Digest(chosen.ResultHash) {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("status result_hash %q mismatches node result_hash %q", obs.ResultHash, chosen.ResultHash))
			}
			obs.ResultHash = contract.Digest(chosen.ResultHash)
		}
		if chosen.HandoffDig != "" {
			if obs.HandoffDigest != "" && obs.HandoffDigest != contract.Digest(chosen.HandoffDig) {
				return contract.Observation{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonReceiptMismatch,
					fmt.Sprintf("status handoff_digest %q mismatches node handoff_digest %q", obs.HandoffDigest, chosen.HandoffDig))
			}
			obs.HandoffDigest = contract.Digest(chosen.HandoffDig)
		}
	}
	return obs, nil
}

// mapRunStatus maps external Nectere status strings strictly into unverified
// EffectStatus values; completion NEVER promotes directly to EffectAccepted.
func mapRunStatus(s string) (contract.EffectStatus, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "submitted":
		return contract.EffectSubmitted, true
	case "queued", "pending", "running":
		return contract.EffectRunning, true
	case "completed", "succeeded", "passed", "accepted":
		return contract.EffectCompleted, true
	case "rejected":
		return contract.EffectRejected, true
	case "failed", "error":
		return contract.EffectFailed, true
	case "cancelled", "canceled":
		return contract.EffectCancelled, true
	case "unknown":
		return contract.EffectUnknown, true
	default:
		return "", false
	}
}

func classifyStartError(err error) error {
	var execErr *exec.Error
	if errors.As(err, &execErr) || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return contract.WrapError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing,
			"dag-ctl binary missing or unexecutable before start", err)
	}
	var ce *contract.Error
	if errors.As(err, &ce) {
		return err
	}
	var runErr *execRunError
	if errors.As(err, &runErr) {
		low := strings.ToLower(runErr.msg)
		if strings.Contains(low, "not found") && strings.Contains(low, "pipeline") {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonUnresolvedAlias,
				"approved pipeline not found in runner", err)
		}
	}
	// Any timeout, signal, or transport ambiguity after process launch MUST classify
	// as ErrKindUnknown because live IdempotentStart=false (docs/operations.md, C07).
	return contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
		"ambiguous start failure without receiver dedup", err)
}

func classifyInspectError(err error) error {
	var execErr *exec.Error
	if errors.As(err, &execErr) || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonExternalHandleMissing,
			"dag-ctl binary unavailable for inspect", err)
	}
	var runErr *execRunError
	if errors.As(err, &runErr) {
		low := strings.ToLower(runErr.msg)
		if strings.Contains(low, "run not found") || strings.Contains(low, "404") {
			return contract.WrapError(contract.ErrKindNotStarted, contract.ReasonExternalHandleMissing,
				"run handle not found", err)
		}
	}
	return contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
		"inspect status uncertain", err)
}

package dispatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

const (
	runtimeKeyPaused         = "paused"
	runtimeKeyRRLastNS       = "dispatch_rr_last_ns"
	runtimeKeyClockHWM       = "dispatch_clock_hwm"
	runtimeKeyDeferredPrefix = "admission_deferred:"
	runtimeKeyActiveWinPref  = "admission_active_window:"
	runtimeKeyRetryPrefix    = "dispatch_retry:"
)

// DefaultRetryDelaysS are the default transient retry backoff delays in whole
// seconds per docs/runtime.md §4 (1s, 2s, 4s), always bounded by deadline.
var DefaultRetryDelaysS = []int64{1, 2, 4}

// NextRetryAt computes the next retry UTC instant for 0-based retryIndex using
// customDelaysS (defaulting to DefaultRetryDelaysS = [1, 2, 4] seconds),
// strictly bounded by deadline. Returns (zero, false) when retryIndex < 0,
// delay <= 0, or now+delay reaches or exceeds a non-zero deadline.
func NextRetryAt(now, deadline time.Time, retryIndex int, customDelaysS []int64) (time.Time, bool) {
	if retryIndex < 0 {
		return time.Time{}, false
	}
	delays := customDelaysS
	if len(delays) == 0 {
		delays = DefaultRetryDelaysS
	}
	idx := retryIndex
	if idx >= len(delays) {
		idx = len(delays) - 1
	}
	delayS := delays[idx]
	if delayS <= 0 {
		return time.Time{}, false
	}
	nextAt := now.UTC().Add(time.Duration(delayS) * time.Second)
	if !deadline.IsZero() && !nextAt.Before(deadline.UTC()) {
		return time.Time{}, false
	}
	return nextAt, true
}

// orderFairRoundRobin groups pending effects by namespace, preserves
// deterministic (NotBefore ASC, EffectKey ASC) order within each namespace,
// rotates namespaces strictly after lastNS, and interleaves 1 effect per
// namespace per round (docs/runtime.md §4).
func orderFairRoundRobin(effects []contract.EffectRecord, lastNS string) []contract.EffectRecord {
	if len(effects) <= 1 {
		return slices.Clone(effects)
	}
	byNS := make(map[string][]contract.EffectRecord)
	for _, eff := range effects {
		byNS[eff.Namespace] = append(byNS[eff.Namespace], eff)
	}
	namespaces := make([]string, 0, len(byNS))
	for ns := range byNS {
		namespaces = append(namespaces, ns)
		slices.SortFunc(byNS[ns], compareEffectDue)
	}
	slices.SortFunc(namespaces, strings.Compare)

	// Rotate so the namespace immediately after lastNS goes first.
	startIdx := 0
	if lastNS != "" {
		for i, ns := range namespaces {
			if ns > lastNS {
				startIdx = i
				break
			}
		}
	}
	rotated := make([]string, 0, len(namespaces))
	rotated = append(rotated, namespaces[startIdx:]...)
	rotated = append(rotated, namespaces[:startIdx]...)

	out := make([]contract.EffectRecord, 0, len(effects))
	for round := 0; len(out) < len(effects); round++ {
		progressed := false
		for _, ns := range rotated {
			list := byNS[ns]
			if round < len(list) {
				out = append(out, list[round])
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

func compareEffectDue(a, b contract.EffectRecord) int {
	if !a.NotBefore.Equal(b.NotBefore) {
		if a.NotBefore.Before(b.NotBefore) {
			return -1
		}
		return 1
	}
	return strings.Compare(string(a.EffectKey), string(b.EffectKey))
}

// emitAdmissionDeferredOnce emits an internal `admission.deferred` journal fact
// at most once per (namespace, scope, windowToken) per docs/runtime.md §4.
// Root-scoped windows are keyed per root digest so distinct roots never
// overwrite each other's dedup state or trigger spurious event conflicts.
func (d *Dispatcher) emitAdmissionDeferredOnce(ctx context.Context, ns, scope, windowToken string, reason contract.ReasonCode, now time.Time) {
	stateKey := runtimeKeyDeferredPrefix + ns + ":" + scope
	if scope == "root" {
		stateKey = runtimeKeyDeferredPrefix + ns + ":root:" + sha256Hex(windowToken)
	}
	if lastToken, ok, err := d.store.GetRuntimeState(ctx, stateKey); err == nil && ok && lastToken == windowToken {
		return
	}
	evID := deferredEventID(scope, windowToken)
	ev := contract.Event{
		Schema:     contract.SchemaEventV1,
		Namespace:  ns,
		Source:     "eventum.authority",
		ID:         evID,
		Type:       contract.TopicAdmissionDeferred,
		OccurredAt: contract.FormatUTC(now),
		Data: map[string]any{
			"scope":  scope,
			"window": windowToken,
			"reason": string(reason),
		},
	}
	if _, _, err := d.store.AppendEvent(ctx, ev, "eventum.authority", d.policyDigest, contract.EventLineage{}, true, now); err == nil {
		_ = d.store.SetRuntimeState(ctx, stateKey, windowToken, now)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// deferredEventID builds a deterministic, collision-free event ID <= 128 bytes.
// Short lossless ASCII-ID tokens are used verbatim; tokens containing non-ID
// characters or exceeding contract.MaxIDLen are hashed with SHA-256.
func deferredEventID(scope, windowToken string) string {
	prefix := "deferred-" + scope + "-"
	candidate := prefix + windowToken
	if windowToken != "" && len(candidate) <= contract.MaxIDLen && contract.ValidateID(candidate) == nil {
		return candidate
	}
	return prefix + sha256Hex(windowToken)
}

func (d *Dispatcher) loadRetryState(ctx context.Context, effectKey contract.Key) (attempts int, notBefore time.Time) {
	raw, ok, err := d.store.GetRuntimeState(ctx, runtimeKeyRetryPrefix+string(effectKey))
	if err != nil || !ok || raw == "" {
		return 0, time.Time{}
	}
	countStr, tsStr, found := strings.Cut(raw, "|")
	if !found {
		return 0, time.Time{}
	}
	n, err := strconv.Atoi(countStr)
	if err != nil || n < 0 {
		return 0, time.Time{}
	}
	ts, err := contract.ParseUTC(tsStr)
	if err != nil {
		return n, time.Time{}
	}
	return n, ts
}

func (d *Dispatcher) saveRetryState(ctx context.Context, effectKey contract.Key, attempts int, nextAt, now time.Time) error {
	val := fmt.Sprintf("%d|%s", attempts, nextAt.UTC().Format("2006-01-02T15:04:05.000000000Z"))
	return d.store.SetRuntimeState(ctx, runtimeKeyRetryPrefix+string(effectKey), val, now)
}

func (d *Dispatcher) clearRetryState(ctx context.Context, effectKey contract.Key, now time.Time) {
	if raw, ok, err := d.store.GetRuntimeState(ctx, runtimeKeyRetryPrefix+string(effectKey)); err == nil && ok && raw != "" {
		_ = d.store.SetRuntimeState(ctx, runtimeKeyRetryPrefix+string(effectKey), "", now)
	}
}

// activeSaturationWindow returns the current active-capacity saturation window
// identifier for ns, incrementing whenever a subsequent start succeeds so a
// later saturation wave emits one fresh admission.deferred event.
func (d *Dispatcher) activeSaturationWindow(ctx context.Context, ns string) string {
	val, ok, err := d.store.GetRuntimeState(ctx, runtimeKeyActiveWinPref+ns)
	if err != nil || !ok || val == "" {
		return "1"
	}
	return val
}

func (d *Dispatcher) advanceActiveSaturationWindow(ctx context.Context, ns string, now time.Time) {
	stateKey := runtimeKeyDeferredPrefix + ns + ":active"
	lastDeferred, ok, err := d.store.GetRuntimeState(ctx, stateKey)
	if err != nil || !ok || lastDeferred == "" {
		return
	}
	cur := d.activeSaturationWindow(ctx, ns)
	if cur != lastDeferred {
		return
	}
	n, err := strconv.ParseUint(cur, 10, 64)
	if err != nil {
		n = 1
	}
	_ = d.store.SetRuntimeState(ctx, runtimeKeyActiveWinPref+ns, strconv.FormatUint(n+1, 10), now)
}

// decodeEffectCommand unmarshals rec.CommandJSON preserving exact int64 scalars
// in Inputs and backfilling core identity fields from rec when absent.
func decodeEffectCommand(rec contract.EffectRecord) (contract.EffectCommand, error) {
	var cmd contract.EffectCommand
	if len(rec.CommandJSON) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rec.CommandJSON))
		dec.UseNumber()
		if err := dec.Decode(&cmd); err != nil {
			return contract.EffectCommand{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("decode effect %s command_json", rec.EffectKey), err)
		}
		normalizeMapInts(cmd.Inputs)
	}
	if cmd.EffectKey == "" {
		cmd.EffectKey = rec.EffectKey
	}
	if cmd.RunKey == "" {
		cmd.RunKey = rec.RunKey
	}
	if cmd.Namespace == "" {
		cmd.Namespace = rec.Namespace
	}
	if cmd.StepID == "" {
		cmd.StepID = rec.StepID
	}
	if cmd.MemberID == "" {
		cmd.MemberID = rec.MemberID
	}
	if cmd.Attempt == 0 {
		cmd.Attempt = rec.Attempt
	}
	if cmd.Target.ID == "" {
		cmd.Target.ID = rec.TargetID
	}
	if cmd.Target.ContentDigest == "" {
		cmd.Target.ContentDigest = rec.TargetDigest
	}
	if cmd.Target.Verify == "" {
		cmd.Target.Verify = contract.VerifyAccepted
	}
	if cmd.DeadlineAt.IsZero() {
		cmd.DeadlineAt = rec.DeadlineAt
	}
	if cmd.NotBefore.IsZero() {
		cmd.NotBefore = rec.NotBefore
	}
	return cmd, nil
}

func normalizeMapInts(m map[string]any) {
	for k, v := range m {
		m[k] = normalizeAnyInt(v)
	}
}

func normalizeAnyInt(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return n
		}
		return x
	case map[string]any:
		normalizeMapInts(x)
		return x
	case []any:
		for i := range x {
			x[i] = normalizeAnyInt(x[i])
		}
		return x
	default:
		return v
	}
}

func buildExecutorCommand(rec contract.EffectRecord, ec contract.EffectCommand, pins map[string]contract.ClaimPin, leaseEpoch uint64, policyDigest contract.Digest) contract.Command {
	claimPins := ec.ClaimPins
	if len(pins) > 0 {
		claimPins = pins
	}
	return contract.Command{
		EffectKey:       rec.EffectKey,
		RunKey:          rec.RunKey,
		Namespace:       rec.Namespace,
		StepID:          rec.StepID,
		Iteration:       rec.Iteration,
		MemberID:        rec.MemberID,
		Attempt:         rec.Attempt,
		Target:          ec.Target,
		Inputs:          ec.Inputs,
		PredecessorRefs: ec.PredecessorRefs,
		ClaimPins:       claimPins,
		DeadlineAt:      ec.DeadlineAt,
		PolicyDigest:    policyDigest,
		LeaseEpoch:      leaseEpoch,
	}
}

func buildVerifyPins(rec contract.EffectRecord, ec contract.EffectCommand, handle contract.Handle, policyDigest contract.Digest) contract.Pins {
	reqLevel := ec.Target.Verify
	if reqLevel == "" {
		reqLevel = contract.VerifyAccepted
	}
	return contract.Pins{
		Namespace:           rec.Namespace,
		RunKey:              rec.RunKey,
		EffectKey:           rec.EffectKey,
		StepID:              rec.StepID,
		Iteration:           rec.Iteration,
		Attempt:             rec.Attempt,
		Handle:              handle,
		TargetID:            ec.Target.ID,
		Pipeline:            ec.Target.Pipeline,
		TargetContentDigest: ec.Target.ContentDigest,
		RequiredLevel:       reqLevel,
		PolicyDigest:        policyDigest,
		NotAfter:            ec.DeadlineAt,
	}
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/reducer"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
	"github.com/WillBeebe/eventum/internal/store"
	"github.com/WillBeebe/eventum/internal/testkit"
)

type replayClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *replayClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return c.now.UTC()
}

func (c *replayClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

// Replay re-executes recorded journal facts and historical reducer inputs in
// a completely isolated temporary SQLite store with external executors and
// network disabled, verifying every state/intent digest (docs/operations.md, C03).
func Replay(ctx context.Context, opts ReplayOptions) (contract.TraceDocument, error) {
	ctx = ensureContext(ctx)
	if strings.TrimSpace(opts.SourceDBPath) == "" {
		return contract.TraceDocument{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "replay requires non-empty SourceDBPath")
	}
	if err := ensureNonSymlinkPath(opts.SourceDBPath); err != nil {
		return contract.TraceDocument{}, err
	}

	readClk := opts.Clock
	if readClk == nil {
		readClk = contract.SystemClock{}
	}

	srcStore, err := store.Open(ctx, opts.SourceDBPath, store.Options{
		ReadOnly: true,
		Clock:    readClk,
	})
	if err != nil {
		return contract.TraceDocument{}, err
	}
	defer func() { _ = srcStore.Close() }()

	tmpDir, err := os.MkdirTemp("", "eventum-replay-*")
	if err != nil {
		return contract.TraceDocument{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create isolated replay dir", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return contract.TraceDocument{}, err
	}

	replayDBPath := filepath.Join(tmpDir, "replay.db")
	ns, _, err := srcStore.GetRuntimeState(ctx, runtimeKeyNS)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	regDigStr, _, err := srcStore.GetRuntimeState(ctx, runtimeKeyRegDig)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	regDigest := opts.RegistryDigest
	if regDigest == "" {
		regDigest = contract.Digest(regDigStr)
	}

	var compiled *registry.CompiledRegistry
	var regRow *store.DefinitionRow
	if ns != "" && regDigest != "" {
		row, ok, gerr := srcStore.GetDefinition(ctx, defKindRegistry, ns, string(regDigest), 1)
		if gerr != nil {
			return contract.TraceDocument{}, gerr
		}
		if ok {
			comp, uerr := decodeCompiledRegistryJSON(row.PayloadJSON)
			if uerr != nil {
				return contract.TraceDocument{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode persisted registry for replay", uerr)
			}
			compiled = comp
			cp := row
			regRow = &cp
		}
	}

	limits := contract.DefaultLimits()
	if compiled != nil && compiled.Normalized.Registry.Limits != nil {
		limits = *compiled.Normalized.Registry.Limits
	}

	rClk := &replayClock{}
	replayStore, err := store.Open(ctx, replayDBPath, store.Options{Clock: rClk})
	if err != nil {
		return contract.TraceDocument{}, err
	}
	defer func() { _ = replayStore.Close() }()

	if ns != "" {
		if err := replayStore.SetRuntimeState(ctx, runtimeKeyNS, ns, rClk.Now()); err != nil {
			return contract.TraceDocument{}, err
		}
	}
	if regDigest != "" {
		if err := replayStore.SetRuntimeState(ctx, runtimeKeyRegDig, string(regDigest), rClk.Now()); err != nil {
			return contract.TraceDocument{}, err
		}
	}
	if regRow != nil {
		if err := replayStore.SaveDefinition(ctx, *regRow); err != nil {
			return contract.TraceDocument{}, err
		}
	}

	srcLatestSeq, err := srcStore.LatestSeq(ctx)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	limitSeq := opts.ThroughSeq
	if limitSeq == 0 {
		limitSeq = srcLatestSeq
	}

	pol := LocalOperatorPolicy(ns, defaultPrincipal, "builds", ns)
	if compiled != nil {
		pol = LocalOperatorPolicyForRegistry(compiled.Normalized.Registry, defaultPrincipal, ns)
	}
	az, err := authz.NewMatrixAuthorizer(pol)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	replayRouter, err := router.New(router.Config{
		Store:      replayStore,
		Authorizer: az,
		Clock:      rClk,
		Limits:     limits,
		Audience:   ns,
	})
	if err != nil {
		return contract.TraceDocument{}, err
	}
	if ns != "" {
		subs, serr := srcStore.ListSubscriptions(ctx, ns)
		if serr != nil {
			return contract.TraceDocument{}, serr
		}
		for _, sub := range subs {
			var initCursor uint64
			if sub.ActiveFromSeq > 0 {
				initCursor = sub.ActiveFromSeq - 1
			}
			if err := replayStore.UpsertSubscription(ctx, sub, initCursor, rClk.Now()); err != nil {
				return contract.TraceDocument{}, err
			}
		}
	}

	journal, err := readJournalThrough(ctx, srcStore, limitSeq)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	var nonCommitEvents []contract.JournalRecord
	for _, rec := range journal {
		if rec.Kind != contract.JournalDecision {
			nonCommitEvents = append(nonCommitEvents, rec)
		}
	}

	red := reducer.New()
	instances, err := srcStore.ListInstances(ctx, ns, "", 10000)
	if err != nil {
		return contract.TraceDocument{}, err
	}
	sort.Slice(instances, func(i, j int) bool {
		return instances[i].RunKey < instances[j].RunKey
	})

	type replayItem struct {
		inst      contract.WorkflowState
		wf        contract.WorkflowSpec
		dec       contract.Decision
		inRow     store.DefinitionRow
		savedIn   contract.ReducerInput
		activeSeq uint64
	}
	var items []replayItem
	wfSaved := make(map[string]bool)
	for _, inst := range instances {
		if limitSeq > 0 && inst.TriggerSeq > limitSeq {
			continue
		}
		decs, err := srcStore.ListDecisions(ctx, inst.RunKey)
		if err != nil {
			return contract.TraceDocument{}, err
		}
		wf, err := loadWorkflowFromAnyStore(ctx, srcStore, compiled, inst.Namespace, inst.DefinitionID, inst.DefinitionVersion)
		if err != nil {
			return contract.TraceDocument{}, err
		}
		wfKey := fmt.Sprintf("%s/%s@%d", inst.Namespace, wf.ID, wf.Version)
		if !wfSaved[wfKey] {
			wfSaved[wfKey] = true
			wfJSON, err := contract.CanonicalizeValue(wf)
			if err != nil {
				return contract.TraceDocument{}, err
			}
			wfDig, err := contract.CanonicalDigest(wf)
			if err != nil {
				return contract.TraceDocument{}, err
			}
			if err := replayStore.SaveDefinition(ctx, store.DefinitionRow{
				Kind:        defKindWorkflow,
				Namespace:   inst.Namespace,
				DefID:       wf.ID,
				Version:     wf.Version,
				Digest:      wfDig,
				PayloadJSON: wfJSON,
			}); err != nil {
				return contract.TraceDocument{}, err
			}
		}
		for _, recDec := range decs {
			inDefID := fmt.Sprintf("%s@%d:%s", recDec.RunKey, recDec.ToVersion, recDec.InputDigest)
			inRow, ok, gerr := srcStore.GetDefinition(ctx, defKindReducerIn, inst.Namespace, inDefID, 1)
			if gerr != nil {
				return contract.TraceDocument{}, gerr
			}
			if !ok {
				return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
					fmt.Sprintf("missing recorded reducer input %s for isolated replay", inDefID))
			}
			if !decisionIncludedAtSeq(inRow.ActiveFromSeq, len(recDec.DerivedEvents), limitSeq) {
				continue
			}
			savedIn, uerr := decodeReducerInputJSON(inRow.PayloadJSON)
			if uerr != nil {
				return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
					fmt.Sprintf("corrupt recorded reducer input %s: %v", inDefID, uerr))
			}
			items = append(items, replayItem{
				inst:      inst,
				wf:        wf,
				dec:       recDec,
				inRow:     inRow,
				savedIn:   savedIn,
				activeSeq: inRow.ActiveFromSeq,
			})
		}
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].activeSeq != items[j].activeSeq {
			return items[i].activeSeq < items[j].activeSeq
		}
		if !items[i].dec.EvaluatedAt.Equal(items[j].dec.EvaluatedAt) {
			return items[i].dec.EvaluatedAt.Before(items[j].dec.EvaluatedAt)
		}
		if items[i].dec.RunKey != items[j].dec.RunKey {
			return items[i].dec.RunKey < items[j].dec.RunKey
		}
		return items[i].dec.ToVersion < items[j].dec.ToVersion
	})

	statesByRun := make(map[contract.Key]contract.WorkflowState, len(instances))
	extIdx := 0
	itemIdx := 0
	for extIdx < len(nonCommitEvents) || itemIdx < len(items) {
		replaySeq, err := replayStore.LatestSeq(ctx)
		if err != nil {
			return contract.TraceDocument{}, err
		}
		if extIdx < len(nonCommitEvents) && nonCommitEvents[extIdx].Seq == replaySeq+1 {
			rec := nonCommitEvents[extIdx]
			extIdx++
			rClk.Set(rec.RecordedAt)
			principal := rec.Principal
			if principal == "" {
				principal = defaultPrincipal
			}
			if _, _, aerr := replayStore.AppendEvent(ctx, rec.Event, principal, rec.PolicyDigest, rec.Lineage, rec.Internal, rec.RecordedAt); aerr != nil {
				return contract.TraceDocument{}, aerr
			}
			if ns != "" {
				if _, ferr := replayRouter.FanOutAll(ctx, ns); ferr != nil {
					return contract.TraceDocument{}, ferr
				}
			}
			continue
		}

		if itemIdx < len(items) {
			it := items[itemIdx]
			if extIdx >= len(nonCommitEvents) || it.activeSeq < nonCommitEvents[extIdx].Seq {
				itemIdx++
				curState := statesByRun[it.inst.RunKey]
				if curState.StateVersion == 0 && curState.TriggerKey == "" && it.inst.TriggerKey != "" {
					curState.TriggerKey = it.inst.TriggerKey
				}
				rClk.Set(it.dec.EvaluatedAt)
				if err := replayStore.SaveDefinition(ctx, it.inRow); err != nil {
					return contract.TraceDocument{}, err
				}
				savedIn := it.savedIn
				savedIn.Definition = it.wf
				targets, terr := hydrateTargetsForReplay(ctx, srcStore, curState, savedIn)
				if terr != nil {
					return contract.TraceDocument{}, terr
				}
				savedIn.Targets = targets

				recomputed, rerr := red.Reduce(curState, savedIn)
				if rerr != nil {
					return contract.TraceDocument{}, contract.WrapError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
						fmt.Sprintf("replay reduction failed for %s@v%d", it.dec.RunKey, it.dec.ToVersion), rerr)
				}
				if recomputed.InputDigest != it.dec.InputDigest ||
					recomputed.StateDigest != it.dec.StateDigest ||
					recomputed.IntentsDigest != it.dec.IntentsDigest {
					return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
						fmt.Sprintf("replay digest mismatch on %s v%d: state (%s vs %s) intents (%s vs %s)",
							it.dec.RunKey, it.dec.ToVersion, recomputed.StateDigest, it.dec.StateDigest,
							recomputed.IntentsDigest, it.dec.IntentsDigest))
				}
				if _, cerr := replayStore.Commit(ctx, curState.StateVersion, recomputed); cerr != nil {
					return contract.TraceDocument{}, cerr
				}
				statesByRun[it.inst.RunKey] = recomputed.NextState
				continue
			}
		}

		if extIdx < len(nonCommitEvents) {
			rec := nonCommitEvents[extIdx]
			extIdx++
			rClk.Set(rec.RecordedAt)
			principal := rec.Principal
			if principal == "" {
				principal = defaultPrincipal
			}
			if _, _, aerr := replayStore.AppendEvent(ctx, rec.Event, principal, rec.PolicyDigest, rec.Lineage, rec.Internal, rec.RecordedAt); aerr != nil {
				return contract.TraceDocument{}, aerr
			}
			if ns != "" {
				if _, ferr := replayRouter.FanOutAll(ctx, ns); ferr != nil {
					return contract.TraceDocument{}, ferr
				}
			}
		}
	}

	replayTrace, err := BuildTraceDocument(ctx, replayStore, TraceOptions{
		CaseID:         opts.CaseID,
		Seed:           opts.Seed,
		ThroughSeq:     limitSeq,
		RegistryDigest: regDigest,
	})
	if err != nil {
		return contract.TraceDocument{}, err
	}
	if err := contract.ValidateTrace(replayTrace); err != nil {
		return contract.TraceDocument{}, err
	}

	srcTrace, err := BuildTraceDocument(ctx, srcStore, TraceOptions{
		CaseID:         opts.CaseID,
		Seed:           opts.Seed,
		ThroughSeq:     limitSeq,
		RegistryDigest: regDigest,
	})
	if err != nil {
		return contract.TraceDocument{}, err
	}
	if mm := testkit.MatchTrace(srcTrace, replayTrace); len(mm) > 0 {
		return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
			fmt.Sprintf("replay trace mismatch against source: %v", mm))
	}
	if opts.ThroughSeq == 0 || opts.ThroughSeq >= srcLatestSeq {
		for _, srcInst := range instances {
			liveDig, err := contract.CanonicalDigest(srcInst)
			if err != nil {
				return contract.TraceDocument{}, err
			}
			repInst, ok, gerr := replayStore.GetInstance(ctx, srcInst.RunKey)
			if gerr != nil {
				return contract.TraceDocument{}, gerr
			}
			if !ok {
				return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
					fmt.Sprintf("replay missing live instance %s", srcInst.RunKey))
			}
			repDig, err := contract.CanonicalDigest(repInst)
			if err != nil {
				return contract.TraceDocument{}, err
			}
			if repDig != liveDig {
				return contract.TraceDocument{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReplayDigestMismatch,
					fmt.Sprintf("replay instance %s digest %s != live %s", srcInst.RunKey, repDig, liveDig))
			}
		}
	}
	return replayTrace, nil
}

func readJournalThrough(ctx context.Context, st *store.SQLiteStore, maxSeq uint64) ([]contract.JournalRecord, error) {
	var out []contract.JournalRecord
	var after uint64
	for {
		batch, err := st.ReadJournal(ctx, after, 500)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return out, nil
		}
		for _, r := range batch {
			if maxSeq > 0 && r.Seq > maxSeq {
				return out, nil
			}
			out = append(out, r)
			after = r.Seq
		}
		if maxSeq > 0 && after >= maxSeq {
			return out, nil
		}
		if len(batch) < 500 {
			return out, nil
		}
	}
}

func loadWorkflowFromAnyStore(ctx context.Context, st *store.SQLiteStore, comp *registry.CompiledRegistry, ns, id string, ver uint64) (contract.WorkflowSpec, error) {
	if comp != nil {
		if wf, ok := comp.LookupWorkflow(id, ver); ok {
			return wf, nil
		}
	}
	row, ok, err := st.GetDefinition(ctx, defKindWorkflow, ns, id, ver)
	if err != nil {
		return contract.WorkflowSpec{}, err
	}
	if !ok {
		return contract.WorkflowSpec{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
			fmt.Sprintf("replay missing pinned workflow %s@%d", id, ver))
	}
	wf, err := decodeWorkflowSpecJSON(row.PayloadJSON)
	if err != nil {
		return contract.WorkflowSpec{}, err
	}
	return wf, nil
}

func hydrateTargetsForReplay(ctx context.Context, st *store.SQLiteStore, curState contract.WorkflowState, in contract.ReducerInput) (map[string]contract.TargetSpec, error) {
	if len(in.Targets) > 0 && len(curState.Members) == 0 {
		return in.Targets, nil
	}
	targets := make(map[string]contract.TargetSpec, len(in.Definition.Steps))
	maps.Copy(targets, in.Targets)
	for _, m := range curState.Members {
		if m.TargetID == "" || m.TargetContentDigest == "" {
			continue
		}
		if row, ok, err := st.GetDefinition(ctx, defKindTargetPin, curState.Namespace, string(m.TargetContentDigest), 1); err == nil && ok {
			var tgt contract.TargetSpec
			if uerr := json.Unmarshal(row.PayloadJSON, &tgt); uerr == nil {
				targets[m.TargetID] = tgt
			}
		}
	}
	return targets, nil
}

func ensureNonSymlinkPath(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("path %q does not exist", p))
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("refusing symlink path %q", p))
	}
	return nil
}

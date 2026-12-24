// Package observe implements Eventum's read-only Vestigium evidence graph
// observation, canonical input fingerprinting, capability negotiation, graph
// registration, offline planning, and cross-process scheduler lock ownership
// (docs/vestigium.md, docs/compatibility.md, C09, C10, C13).
//
// It uses ONLY the public github.com/WillBeebe/vestigium API and never mutates
// persisted graph files or starts external agents.
package observe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/vestigium"
)

const (
	// AdapterName identifies the live Vestigium observer adapter.
	AdapterName = "vestigium"

	// PinnedVestigiumVersion is the pinned module version verified in
	// docs/compatibility.md.
	PinnedVestigiumVersion = "v0.0.0-20261223164444-607203a56326"
)

// Config configures Observer capability reporting. Zero values report the exact
// verified live capabilities of the pinned vestigium/v1 module and host OS.
type Config struct {
	// ConditionalApplySupported should be set to true only by a wrapper (such
	// as E12's conditional apply adapter) that implements ClaimStore.Apply.
	ConditionalApplySupported bool
	// LockCompatOverride, when non-nil, overrides host OS scheduler lock
	// capability detection (useful for fail-closed capability tests).
	LockCompatOverride *bool
}

// Observer performs strictly read-only explicit-time evaluation of persisted
// Vestigium graphs and manages exclusive cross-process scheduler ownership via
// `<graph>.recheck.lock`.
type Observer struct {
	cfg Config
}

// Compile-time checks.
var (
	_ contract.ClaimStore      = (*Observer)(nil)
	_ contract.SchedulerLocker = (*Observer)(nil)
)

// New constructs a read-only Vestigium Observer with cfg.
func New(cfg Config) *Observer {
	return &Observer{cfg: cfg}
}

// Capabilities reports the verified capabilities of the pinned vestigium/v1
// library and host scheduler lock compatibility, including native claim
// revocation.
func (o *Observer) Capabilities(_ context.Context) (contract.ClaimCapabilities, error) {
	lockCompat := schedulerLockSupported()
	if o != nil && o.cfg.LockCompatOverride != nil {
		lockCompat = *o.cfg.LockCompatOverride
	}
	condApply := o != nil && o.cfg.ConditionalApplySupported

	unavail := map[string]string{}
	if !lockCompat {
		unavail["scheduler_lock_compat"] = "cross-process <graph>.recheck.lock compatibility is unproven on this platform"
	}
	if !condApply {
		unavail["conditional_apply"] = "read-only observer does not perform conditional graph mutations"
	}
	writerLock := schedulerLockSupported()
	if !writerLock {
		unavail["writer_lock"] = "cross-process flock writer lock unavailable on this platform"
	}

	return contract.ClaimCapabilities{
		Adapter:             AdapterName,
		Version:             PinnedVestigiumVersion,
		ReadOnlyPlan:        true,
		WriterLock:          writerLock,
		SchedulerLockCompat: lockCompat,
		ConditionalApply:    condApply,
		Revocation:          true,
		UnavailableReasons:  unavail,
	}, nil
}

// NegotiateActivation verifies that caps satisfies all safety requirements for
// live automation of spec. Missing safety features fail closed with
// ErrKindUnsupported / ReasonCapabilityMissing without affecting offline
// read-only planning.
func NegotiateActivation(spec contract.GraphSpec, hasMaintenance bool, caps contract.ClaimCapabilities) error {
	if !caps.ReadOnlyPlan {
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("graph %q adapter %q lacks read_only_plan capability", spec.ID, caps.Adapter))
	}
	if spec.RequireRevocation && !caps.Revocation {
		reason := caps.UnavailableReasons["revocation"]
		if reason == "" {
			reason = "claim revocation unsupported by adapter"
		}
		return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
			fmt.Sprintf("graph %q requires revocation but %q cannot provide it: %s", spec.ID, caps.Adapter, reason))
	}
	if hasMaintenance {
		if !caps.WriterLock {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("graph %q has maintenance bindings but adapter %q lacks writer_lock", spec.ID, caps.Adapter))
		}
		if !caps.SchedulerLockCompat {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("graph %q has maintenance bindings but adapter %q lacks verified scheduler_lock_compat", spec.ID, caps.Adapter))
		}
		if !caps.ConditionalApply {
			return contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
				fmt.Sprintf("graph %q has maintenance bindings but adapter %q lacks conditional_apply", spec.ID, caps.Adapter))
		}
	}
	return nil
}

// Observe performs a strictly read-only explicit-time evaluation of the
// Vestigium graph file referenced by g.ResolvedPath at explicit UTC timestamp
// at. It never acquires scheduler or writer locks, never modifies the file, and
// never initializes a missing graph file (docs/vestigium.md).
func (o *Observer) Observe(ctx context.Context, g contract.GraphRef, at time.Time) (contract.Snapshot, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return contract.Snapshot{}, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "observe canceled", err)
		}
	}
	if at.IsZero() {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "observe requires non-zero explicit UTC timestamp")
	}
	canonicalPath, err := ValidateGraphPath(g.ResolvedPath)
	if err != nil {
		return contract.Snapshot{}, err
	}
	vg, err := loadVestigiumGraph(canonicalPath)
	if err != nil {
		return contract.Snapshot{}, err
	}
	caps, err := o.Capabilities(ctx)
	if err != nil {
		return contract.Snapshot{}, err
	}
	ref := g
	ref.ResolvedPath = canonicalPath
	return ObserveGraph(vg, ref, at.UTC(), caps)
}

// Apply on the read-only Observer always fails closed with ErrKindUnsupported /
// ReasonCapabilityMissing; conditional mutations belong to adapter/vestigium/apply.
func (o *Observer) Apply(_ context.Context, _ contract.ApplyIntent) (contract.ApplyOutcome, error) {
	return contract.ApplyOutcome{}, contract.NewError(contract.ErrKindUnsupported, contract.ReasonCapabilityMissing,
		"adapter/vestigium/observe is strictly read-only; use adapter/vestigium/apply for conditional mutations")
}

// Provenance inspects the full upstream lineage, dependency snapshots,
// staleness causes, and downstream dependents of claimID at explicit UTC time
// at without acquiring locks or mutating the graph file.
func (o *Observer) Provenance(ctx context.Context, g contract.GraphRef, claimID string, at time.Time) (*vestigium.ProvenanceReport, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonCancelled, "provenance canceled", err)
		}
	}
	if at.IsZero() {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "provenance requires non-zero explicit UTC timestamp")
	}
	if err := contract.ValidateID(claimID); err != nil {
		return nil, err
	}
	canonicalPath, err := ValidateGraphPath(g.ResolvedPath)
	if err != nil {
		return nil, err
	}
	vg, err := loadVestigiumGraph(canonicalPath)
	if err != nil {
		return nil, err
	}
	rep, err := vg.Provenance(claimID, at.UTC())
	if err != nil {
		return nil, mapVestigiumError(err, "vestigium provenance")
	}
	return &rep, nil
}

// ObserveGraph evaluates an already-loaded *vestigium.Graph at a single
// explicit UTC instant using only public Vestigium APIs (SummaryAt,
// RevalidationQueue, Provenance), computing canonical input fingerprints,
// reason fingerprints, graph digest, and earliest future expiry.
func ObserveGraph(vg *vestigium.Graph, ref contract.GraphRef, at time.Time, caps contract.ClaimCapabilities) (contract.Snapshot, error) {
	if vg == nil {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "nil vestigium graph")
	}
	if at.IsZero() {
		return contract.Snapshot{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, "observe requires non-zero explicit UTC timestamp")
	}
	if err := contract.ValidateID(ref.GraphID); err != nil {
		return contract.Snapshot{}, err
	}
	epoch := ref.Epoch
	if epoch == 0 {
		epoch = 1
	}
	atUTC := at.UTC()

	if err := vg.Validate(); err != nil {
		return contract.Snapshot{}, mapVestigiumError(err, "validate vestigium graph")
	}
	summary, err := vg.SummaryAt(atUTC)
	if err != nil {
		return contract.Snapshot{}, mapVestigiumError(err, "vestigium SummaryAt")
	}
	vQueue, err := vg.RevalidationQueue(atUTC)
	if err != nil {
		return contract.Snapshot{}, mapVestigiumError(err, "vestigium RevalidationQueue")
	}

	queueByID := make(map[string]vestigium.RevalidationItem, len(vQueue))
	for _, qi := range vQueue {
		queueByID[qi.ClaimID] = qi
	}

	byID := make(map[string]vestigium.Claim, len(summary))
	pinByID := make(map[string]contract.ClaimPinEntry, len(summary))
	for _, cs := range summary {
		byID[cs.Claim.ID] = cs.Claim
		pinByID[cs.Claim.ID] = ClaimPinEntryFromVestigium(cs.Claim)
	}

	views := make(map[string]contract.ClaimView, len(summary))
	allPins := make([]contract.ClaimPinEntry, 0, len(summary))
	var earliest *time.Time

	for _, cs := range summary {
		c := cs.Claim
		targetPin := pinByID[c.ID]
		allPins = append(allPins, targetPin)

		ancIDs := collectTransitiveAncestors(byID, c.ID)
		entries := make([]contract.ClaimPinEntry, 0, len(ancIDs)+1)
		entries = append(entries, targetPin)
		for _, aid := range ancIDs {
			entries = append(entries, pinByID[aid])
		}
		fp, err := contract.SnapshotFingerprint(ref.GraphID, epoch, c.ID, entries)
		if err != nil {
			return contract.Snapshot{}, err
		}

		revoked, revokedReason := claimRevocationInfo(cs)
		reasons := convertStaleReasons(cs.StaleReasons)
		reasonFP, err := reasonFingerprint(cs.Expired, revoked, reasons)
		if err != nil {
			return contract.Snapshot{}, err
		}

		var blocking []string
		if qi, ok := queueByID[c.ID]; ok && len(qi.BlockingDependencies) > 0 {
			blocking = slices.Clone(qi.BlockingDependencies)
			slices.Sort(blocking)
			blocking = slices.Compact(blocking)
		}

		expUTC := c.Expiry.UTC()
		if !revoked && expUTC.After(atUTC) {
			if earliest == nil || expUTC.Before(*earliest) {
				u := expUTC
				earliest = &u
			}
		}

		views[c.ID] = contract.ClaimView{
			ID:                   c.ID,
			Statement:            c.Statement,
			Revision:             c.Revision,
			EvidenceSHA256:       contract.Digest(c.EvidenceSHA256),
			Author:               c.Author,
			Confidence:           c.Confidence,
			Expiry:               expUTC,
			CreatedAt:            c.CreatedAt.UTC(),
			UpdatedAt:            c.UpdatedAt.UTC(),
			Depth:                cs.Depth,
			Stale:                cs.Stale,
			Expired:              cs.Expired,
			Revoked:              revoked,
			RevokedReason:        revokedReason,
			Dependencies:         slices.Clone(targetPin.Dependencies),
			DependencySnapshots:  convertDepSnapshotsMap(c.DependencySnapshots),
			StaleReasons:         reasons,
			BlockingDependencies: blocking,
			InputFingerprint:     fp,
			ReasonFingerprint:    reasonFP,
		}
	}

	slices.SortFunc(allPins, func(a, b contract.ClaimPinEntry) int {
		return strings.Compare(a.ID, b.ID)
	})
	graphDig, err := contract.CanonicalDigest(allPins)
	if err != nil {
		return contract.Snapshot{}, err
	}

	queue := make([]contract.RevalidationEntry, 0, len(vQueue))
	for i, qi := range vQueue {
		v := views[qi.ClaimID]
		queue = append(queue, contract.RevalidationEntry{
			Priority:             i + 1,
			ClaimID:              qi.ClaimID,
			Depth:                qi.Depth,
			Revision:             qi.Revision,
			Expiry:               qi.Expiry.UTC(),
			Expired:              qi.Expired,
			Revoked:              qi.Revoked || v.Revoked,
			Reasons:              slices.Clone(v.StaleReasons),
			BlockingDependencies: slices.Clone(v.BlockingDependencies),
		})
	}

	outRef := ref
	outRef.Epoch = epoch
	return contract.Snapshot{
		Graph:          outRef,
		ObservedAt:     atUTC,
		GraphDigest:    graphDig,
		Claims:         views,
		Queue:          queue,
		EarliestExpiry: earliest,
		Capabilities:   caps,
	}, nil
}

// ClaimPinEntryFromVestigium converts a vestigium.Claim into the canonical
// ClaimPinEntry hashed by contract.SnapshotFingerprint (excluding observed
// time, queue position, unrelated claims, and mutable diagnostics).
func ClaimPinEntryFromVestigium(c vestigium.Claim) contract.ClaimPinEntry {
	deps := slices.Clone(c.Dependencies)
	if deps == nil {
		deps = []string{}
	}
	slices.Sort(deps)

	snaps := make([]contract.DepSnapshotPin, 0, len(c.DependencySnapshots))
	for depID, ds := range c.DependencySnapshots {
		snaps = append(snaps, contract.DepSnapshotPin{
			DepID:          depID,
			Revision:       ds.Revision,
			EvidenceSHA256: ds.EvidenceSHA256,
		})
	}
	slices.SortFunc(snaps, func(a, b contract.DepSnapshotPin) int {
		return strings.Compare(a.DepID, b.DepID)
	})

	return contract.ClaimPinEntry{
		ID:                  c.ID,
		Revision:            c.Revision,
		EvidenceSHA256:      c.EvidenceSHA256,
		ExpiryUTC:           contract.FormatUTC(c.Expiry.UTC()),
		Revoked:             c.Revoked || c.Verdict == "revoked",
		Dependencies:        deps,
		DependencySnapshots: snaps,
	}
}

// BuildClaimPins extracts the canonical target ClaimPinEntry and sorted
// transitive ancestor ClaimPinEntries for claimID using Vestigium's public
// Provenance and Get operations.
func BuildClaimPins(vg *vestigium.Graph, claimID string, at time.Time) (contract.ClaimPinEntry, []contract.ClaimPinEntry, error) {
	if vg == nil {
		return contract.ClaimPinEntry{}, nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "nil vestigium graph")
	}
	prov, err := vg.Provenance(claimID, at.UTC())
	if err != nil {
		return contract.ClaimPinEntry{}, nil, mapVestigiumError(err, "vestigium provenance")
	}
	target := ClaimPinEntryFromVestigium(prov.Claim)
	ancestors := make([]contract.ClaimPinEntry, 0, len(prov.Ancestors))
	for _, anc := range prov.Ancestors {
		c, ok := vg.Get(anc.ID)
		if !ok {
			return contract.ClaimPinEntry{}, nil, contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt,
				fmt.Sprintf("provenance ancestor %q missing from graph", anc.ID))
		}
		ancestors = append(ancestors, ClaimPinEntryFromVestigium(c))
	}
	slices.SortFunc(ancestors, func(a, b contract.ClaimPinEntry) int {
		return strings.Compare(a.ID, b.ID)
	})
	return target, ancestors, nil
}

// ValidateGraphPath verifies raw is a clean, absolute, existing local regular
// file with no symlink destination or path traversal, and returns its canonical
// path with resolved parent directory (docs/vestigium.md).
func ValidateGraphPath(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8, "graph path contains invalid UTF-8")
	}
	if strings.ContainsRune(raw, 0) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "graph path contains NUL byte")
	}
	if strings.TrimSpace(raw) == "" {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphMissing, "graph path must not be empty")
	}
	if strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, string(filepath.Separator)) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q must be a file, not a directory", raw))
	}
	if !filepath.IsAbs(raw) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q must be absolute", raw))
	}
	for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
		if part == ".." {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("graph path %q contains disallowed '..'", raw))
		}
	}
	info, err := os.Lstat(raw)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", contract.NewError(contract.ErrKindPermanent, contract.ReasonGraphMissing, fmt.Sprintf("graph file %q does not exist", raw))
		}
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "stat graph path", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink graph destination %q", raw))
	}
	if !info.Mode().IsRegular() {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphCorrupt, fmt.Sprintf("graph path %q is not a regular file", raw))
	}
	resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(raw))
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, "resolve graph parent directory", err)
	}
	return filepath.Join(resolvedDir, filepath.Base(raw)), nil
}

func loadVestigiumGraph(canonicalPath string) (*vestigium.Graph, error) {
	vg, err := vestigium.Load(canonicalPath)
	if err != nil {
		return nil, mapVestigiumError(err, fmt.Sprintf("load vestigium graph %q", canonicalPath))
	}
	return vg, nil
}

func mapVestigiumError(err error, op string) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphMissing, op, err)
	case errors.Is(err, vestigium.ErrInvalidTime):
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidTimestamp, op, err)
	case errors.Is(err, vestigium.ErrClaimNotFound), errors.Is(err, vestigium.ErrMissingReference):
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonMissingReference, op, err)
	case errors.Is(err, vestigium.ErrCycle):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, op, err)
	case errors.Is(err, vestigium.ErrExpired):
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonClaimExpired, op, err)
	case errors.Is(err, vestigium.ErrInvalidSignature), errors.Is(err, vestigium.ErrTamperedCapsule):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonProofInvalid, op, err)
	case errors.Is(err, vestigium.ErrUnsupportedSchema), errors.Is(err, vestigium.ErrCorruptGraph), errors.Is(err, vestigium.ErrInvalidInput):
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, op, err)
	default:
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonGraphCorrupt, op, err)
	}
}

func claimRevocationInfo(cs vestigium.ClaimStatus) (bool, string) {
	c := cs.Claim
	revoked := cs.Revoked || c.Revoked || c.Verdict == "revoked"
	var fallbackReason string
	for _, r := range cs.StaleReasons {
		switch r.Kind {
		case vestigium.ReasonRevoked:
			revoked = true
			if fallbackReason == "" {
				if r.Detail != "" {
					fallbackReason = r.Detail
				} else {
					fallbackReason = "revoked"
				}
			}
		case vestigium.ReasonUpstreamRevoked:
			revoked = true
			if fallbackReason == "" {
				fallbackReason = "upstream_revoked:" + r.SourceID
			}
		}
	}
	if !revoked {
		return false, ""
	}
	if c.RevocationReason != "" {
		return true, c.RevocationReason
	}
	if fallbackReason != "" {
		return true, fallbackReason
	}
	return true, "revoked"
}

func convertDepSnapshotsMap(in map[string]vestigium.DependencySnapshot) map[string]contract.DepSnapshotPin {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]contract.DepSnapshotPin, len(in))
	for depID, ds := range in {
		out[depID] = contract.DepSnapshotPin{
			DepID:          depID,
			Revision:       ds.Revision,
			EvidenceSHA256: ds.EvidenceSHA256,
		}
	}
	return out
}

func convertStaleReasons(in []vestigium.StaleReason) []contract.ClaimStaleReason {
	if len(in) == 0 {
		return nil
	}
	out := make([]contract.ClaimStaleReason, 0, len(in))
	for _, r := range in {
		out = append(out, contract.ClaimStaleReason{
			Kind:     string(r.Kind),
			SourceID: r.SourceID,
			ViaID:    r.ViaID,
			Detail:   r.Detail,
		})
	}
	slices.SortFunc(out, func(a, b contract.ClaimStaleReason) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := strings.Compare(a.SourceID, b.SourceID); c != 0 {
			return c
		}
		return strings.Compare(a.ViaID, b.ViaID)
	})
	deduped := out[:0]
	for _, r := range out {
		if len(deduped) > 0 && deduped[len(deduped)-1].Kind == r.Kind &&
			deduped[len(deduped)-1].SourceID == r.SourceID && deduped[len(deduped)-1].ViaID == r.ViaID {
			continue
		}
		deduped = append(deduped, r)
	}
	return slices.Clone(deduped)
}

func collectTransitiveAncestors(byID map[string]vestigium.Claim, claimID string) []string {
	seen := make(map[string]struct{})
	var walk func(string)
	walk = func(id string) {
		c, ok := byID[id]
		if !ok {
			return
		}
		for _, dep := range c.Dependencies {
			if _, dup := seen[dep]; !dup {
				seen[dep] = struct{}{}
				walk(dep)
			}
		}
	}
	walk(claimID)
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.SortFunc(out, strings.Compare)
	return out
}

func reasonFingerprint(expired, revoked bool, reasons []contract.ClaimStaleReason) (contract.Digest, error) {
	type canonicalReason struct {
		Kind     string `json:"kind"`
		SourceID string `json:"source_id"`
		ViaID    string `json:"via_id,omitempty"`
	}
	canon := make([]canonicalReason, 0, len(reasons))
	for _, r := range reasons {
		canon = append(canon, canonicalReason{
			Kind:     r.Kind,
			SourceID: r.SourceID,
			ViaID:    r.ViaID,
		})
	}
	return contract.CanonicalDigest(map[string]any{
		"expired": expired,
		"revoked": revoked,
		"reasons": canon,
	})
}

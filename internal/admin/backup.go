package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	backupDBFilename        = "eventum.db"
	backupManifestFilename  = "manifest.json"
	backupInventoryFilename = "inventory.json"
	backupGraphsFilename    = "graphs.json"
	maxBackupMetadataBytes  = 4 << 20
)

// ExportUnresolvedHandles builds a deterministic, secret-free inventory of all
// unresolved external effects, prepared/unknown Vestigium apply intents, and
// non-terminal shared claim repairs for backup/restore and watcher handover.
func ExportUnresolvedHandles(
	ctx context.Context,
	st *store.SQLiteStore,
	namespace string,
	graphs map[string]contract.GraphRef,
	at time.Time,
) (HandleInventory, error) {
	if st == nil {
		return HandleInventory{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "store must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}

	if namespace == "" {
		ns, ok, err := st.GetRuntimeState(ctx, "namespace")
		if err != nil {
			return HandleInventory{}, err
		}
		if ok {
			namespace = ns
		}
	}
	pausedVal, pausedOK, err := st.GetRuntimeState(ctx, "paused")
	if err != nil {
		return HandleInventory{}, err
	}
	watermark, err := st.LatestSeq(ctx)
	if err != nil {
		return HandleInventory{}, err
	}

	rawEffects, err := st.ListUnresolvedEffects(ctx)
	if err != nil {
		return HandleInventory{}, err
	}
	effects := make([]UnresolvedEffectSummary, 0, len(rawEffects))
	for _, eff := range rawEffects {
		if namespace != "" && eff.Namespace != namespace {
			continue
		}
		effects = append(effects, UnresolvedEffectSummary{
			EffectKey:       eff.EffectKey,
			RunKey:          eff.RunKey,
			Namespace:       eff.Namespace,
			StepID:          eff.StepID,
			Attempt:         eff.Attempt,
			TargetID:        eff.TargetID,
			Status:          eff.Status,
			Handle:          eff.Handle,
			CancelRequested: eff.CancelReq,
			Reason:          eff.Reason,
			DeadlineAt:      eff.DeadlineAt.UTC(),
			UpdatedAt:       eff.UpdatedAt.UTC(),
		})
	}
	slices.SortFunc(effects, func(a, b UnresolvedEffectSummary) int {
		return strings.Compare(string(a.EffectKey), string(b.EffectKey))
	})

	rawApplies, err := st.ListUnresolvedApplyIntents(ctx, namespace, "")
	if err != nil {
		return HandleInventory{}, err
	}
	applies := make([]UnresolvedApplySummary, 0, len(rawApplies))
	type graphEpochKey struct {
		ns    string
		gid   string
		epoch uint64
	}
	seenGraphs := make(map[graphEpochKey]struct{})
	for _, a := range rawApplies {
		applies = append(applies, UnresolvedApplySummary{
			ApplyKey:        a.ApplyKey,
			RepairKey:       a.RepairKey,
			Namespace:       a.Namespace,
			GraphID:         a.GraphID,
			GraphEpoch:      a.GraphEpoch,
			ClaimID:         a.ClaimID,
			Status:          a.Status,
			PreimageDigest:  a.PreimageDigest,
			PostimageDigest: a.PostimageDigest,
			Reason:          a.Reason,
			UpdatedAt:       a.UpdatedAt.UTC(),
		})
		seenGraphs[graphEpochKey{ns: a.Namespace, gid: a.GraphID, epoch: a.GraphEpoch}] = struct{}{}
	}
	slices.SortFunc(applies, func(a, b UnresolvedApplySummary) int {
		return strings.Compare(string(a.ApplyKey), string(b.ApplyKey))
	})

	for gid, ref := range graphs {
		ns := ref.Namespace
		if ns == "" {
			ns = namespace
		}
		ep := ref.Epoch
		if ep == 0 {
			ep = 1
		}
		if ns != "" && gid != "" {
			seenGraphs[graphEpochKey{ns: ns, gid: gid, epoch: ep}] = struct{}{}
		}
	}

	graphKeys := make([]graphEpochKey, 0, len(seenGraphs))
	for k := range seenGraphs {
		graphKeys = append(graphKeys, k)
	}
	slices.SortFunc(graphKeys, func(a, b graphEpochKey) int {
		if a.ns != b.ns {
			return strings.Compare(a.ns, b.ns)
		}
		if a.gid != b.gid {
			return strings.Compare(a.gid, b.gid)
		}
		if a.epoch < b.epoch {
			return -1
		}
		if a.epoch > b.epoch {
			return 1
		}
		return 0
	})

	repairs := make([]ActiveRepairSummary, 0)
	for _, gk := range graphKeys {
		rows, rerr := st.ListRepairs(ctx, gk.ns, gk.gid, gk.epoch)
		if rerr != nil {
			return HandleInventory{}, rerr
		}
		for _, r := range rows {
			if isTerminalRepairStatus(r.Status) {
				continue
			}
			repairs = append(repairs, ActiveRepairSummary{
				RepairKey:  r.RepairKey,
				Namespace:  r.Namespace,
				GraphID:    r.GraphID,
				GraphEpoch: r.GraphEpoch,
				ClaimID:    r.ClaimID,
				Status:     r.Status,
				EffectKey:  r.EffectKey,
				Handle:     r.Handle,
				Attempt:    r.Attempt,
				Reason:     r.Reason,
				UpdatedAt:  r.UpdatedAt.UTC(),
			})
		}
	}
	slices.SortFunc(repairs, func(a, b ActiveRepairSummary) int {
		return strings.Compare(string(a.RepairKey), string(b.RepairKey))
	})

	return HandleInventory{
		Schema:           HandleInventorySchemaV1,
		ExportedAt:       at,
		Namespace:        namespace,
		Paused:           pausedOK && pausedVal == "true",
		JournalWatermark: watermark,
		Effects:          effects,
		ApplyIntents:     applies,
		Repairs:          repairs,
		TotalUnresolved:  len(effects) + len(applies),
	}, nil
}

func isTerminalRepairStatus(status string) bool {
	switch status {
	case "applied", "superseded", "failed", "cancelled":
		return true
	default:
		return false
	}
}

// Backup creates a consistent offline SQLite snapshot via VACUUM INTO alongside
// verified Vestigium graph file snapshots, unresolved handle inventory, and an
// atomic eventum.backup/v1 manifest (docs/operations.md §Runbook 3, C15).
func Backup(ctx context.Context, opts BackupOptions) (BackupBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(opts.DestDir) == "" {
		return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "backup destination directory must not be empty")
	}
	clk := opts.Clock
	if clk == nil {
		clk = contract.SystemClock{}
	}
	now := clk.Now().UTC()

	destAbs, err := filepath.Abs(opts.DestDir)
	if err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve backup destination dir", err)
	}
	if err := rejectSymlinkPath(destAbs); err != nil {
		return BackupBundle{}, err
	}
	destExisted := false
	if info, serr := os.Lstat(destAbs); serr == nil {
		destExisted = true
		if !info.IsDir() {
			return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("backup destination %q exists and is not a directory", destAbs))
		}
		for _, sentinel := range []string{backupManifestFilename, backupDBFilename} {
			if _, eerr := os.Lstat(filepath.Join(destAbs, sentinel)); eerr == nil {
				return BackupBundle{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
					fmt.Sprintf("backup destination %q already contains %s", destAbs, sentinel))
			}
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat backup destination", serr)
	}

	st := opts.Store
	ownsStore := false
	if st == nil {
		if strings.TrimSpace(opts.DBPath) == "" {
			return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "backup requires Store or DBPath")
		}
		opened, oerr := store.Open(ctx, opts.DBPath, store.Options{
			Clock:    clk,
			ReadOnly: !opts.PauseBeforeBackup,
		})
		if oerr != nil {
			return BackupBundle{}, oerr
		}
		st = opened
		ownsStore = true
		defer func() {
			if ownsStore {
				_ = st.Close()
			}
		}()
	}

	ns := opts.Namespace
	if ns == "" {
		if storedNS, ok, nerr := st.GetRuntimeState(ctx, "namespace"); nerr != nil {
			return BackupBundle{}, nerr
		} else if ok {
			ns = storedNS
		}
	}

	if opts.Authorizer != nil {
		op := strings.TrimSpace(opts.Operator)
		if op == "" {
			return BackupBundle{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "backup requires non-empty operator identity")
		}
		if err := opts.Authorizer.Authorize(ctx, contract.AuthzRequest{
			Principal:    op,
			Capability:   contract.CapAdminister,
			Namespace:    ns,
			PolicyDigest: opts.PolicyDigest,
		}); err != nil {
			return BackupBundle{}, err
		}
	}

	schemaInfo, err := st.SchemaInfo(ctx)
	if err != nil {
		return BackupBundle{}, err
	}
	if schemaInfo.ApplicationID != store.ApplicationID || schemaInfo.SchemaVersion != store.CurrentSchemaVersion {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("refusing backup of incompatible store (app_id=0x%08x version=%d)", schemaInfo.ApplicationID, schemaInfo.SchemaVersion))
	}

	if opts.PauseBeforeBackup {
		if err := st.SetRuntimeState(ctx, "paused", "true", now); err != nil {
			return BackupBundle{}, err
		}
		detail := SanitizeDiagnostic(opts.Justification, 180)
		if detail == "" {
			detail = "paused prior to backup"
		}
		if err := st.AppendAudit(ctx, contract.AuditRecord{
			Namespace:  ns,
			Principal:  nonEmptyOperator(opts.Operator),
			Action:     "backup_pause",
			Reason:     contract.ReasonPaused,
			Detail:     detail,
			RecordedAt: now,
		}); err != nil {
			return BackupBundle{}, err
		}
	}

	if err := os.MkdirAll(destAbs, 0o700); err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create backup dir", err)
	}
	if err := os.Chmod(destAbs, 0o700); err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "chmod backup dir", err)
	}
	committedManifest := false
	var createdFiles []string
	defer func() {
		if committedManifest {
			return
		}
		for i := len(createdFiles) - 1; i >= 0; i-- {
			_ = os.Remove(createdFiles[i])
		}
		if !destExisted {
			_ = os.RemoveAll(destAbs)
		}
	}()

	dbDest := filepath.Join(destAbs, backupDBFilename)
	dbManifest, err := st.Backup(ctx, dbDest)
	if err != nil {
		return BackupBundle{}, err
	}
	createdFiles = append(createdFiles, dbDest)

	// Open the newly backed-up SQLite file read-only so inventory, watermark, and
	// registry digest are guaranteed consistent with the exact snapshot bytes.
	snapStore, err := store.Open(ctx, dbDest, store.Options{
		Clock:    clk,
		ReadOnly: true,
	})
	if err != nil {
		return BackupBundle{}, err
	}
	inv, invErr := ExportUnresolvedHandles(ctx, snapStore, ns, opts.Graphs, now)
	regDig := opts.RegistryDigest
	if invErr == nil && regDig == "" {
		if rd, ok, rerr := snapStore.GetRuntimeState(ctx, "registry_digest"); rerr != nil {
			invErr = rerr
		} else if ok && rd != "" {
			regDig = contract.Digest(rd)
		}
	}
	_ = snapStore.Close()
	if invErr != nil {
		return BackupBundle{}, invErr
	}

	// Snapshot each registered local Vestigium graph file independently (never
	// holding graph locks across SQLite writes) and compute canonical digests on
	// the exact copied snapshot bytes.
	graphIDs := make([]string, 0, len(opts.Graphs))
	for gid := range opts.Graphs {
		graphIDs = append(graphIDs, gid)
	}
	slices.Sort(graphIDs)

	var graphRecords map[string]GraphSnapshotRecord
	var graphEpochs map[string]uint64
	var graphDigests map[string]contract.Digest
	var graphsPath string

	if len(graphIDs) > 0 {
		graphsDir := filepath.Join(destAbs, "graphs")
		if err := os.MkdirAll(graphsDir, 0o700); err != nil {
			return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create backup graphs dir", err)
		}
		graphRecords = make(map[string]GraphSnapshotRecord, len(graphIDs))
		graphEpochs = make(map[string]uint64, len(graphIDs))
		graphDigests = make(map[string]contract.Digest, len(graphIDs))
		obs := observe.New(observe.Config{})

		for _, gid := range graphIDs {
			ref := opts.Graphs[gid]
			if err := contract.ValidateID(gid); err != nil {
				return BackupBundle{}, err
			}
			canonPath, err := observe.ValidateGraphPath(ref.ResolvedPath)
			if err != nil {
				return BackupBundle{}, err
			}
			relFile := filepath.ToSlash(filepath.Join("graphs", gid+".json"))
			dstGraph := filepath.Join(destAbs, filepath.FromSlash(relFile))
			fileDigest, err := copyFileAtomicPrivate(canonPath, dstGraph)
			if err != nil {
				return BackupBundle{}, err
			}
			createdFiles = append(createdFiles, dstGraph)
			ep := ref.Epoch
			if ep == 0 {
				ep = 1
			}
			refCopy := ref
			refCopy.GraphID = gid
			if refCopy.Namespace == "" {
				refCopy.Namespace = inv.Namespace
			}
			refCopy.Epoch = ep
			refCopy.ResolvedPath = dstGraph

			snap, err := obs.Observe(ctx, refCopy, now)
			if err != nil {
				return BackupBundle{}, err
			}
			graphEpochs[gid] = ep
			graphDigests[gid] = snap.GraphDigest
			graphRecords[gid] = GraphSnapshotRecord{
				GraphID:         gid,
				Namespace:       refCopy.Namespace,
				Epoch:           ep,
				StorageAlias:    ref.StorageAlias,
				SourcePath:      canonPath,
				BackupFile:      relFile,
				FileSHA256:      fileDigest,
				CanonicalDigest: snap.GraphDigest,
				ClaimCount:      len(snap.Claims),
				StaleCount:      len(snap.Queue),
				ObservedAt:      now,
			}
		}

		graphsPath = filepath.Join(destAbs, backupGraphsFilename)
		if err := writeJSONAtomicPrivate(graphsPath, graphRecords); err != nil {
			return BackupBundle{}, err
		}
		createdFiles = append(createdFiles, graphsPath)
	}

	inventoryPath := filepath.Join(destAbs, backupInventoryFilename)
	if err := writeJSONAtomicPrivate(inventoryPath, inv); err != nil {
		return BackupBundle{}, err
	}
	createdFiles = append(createdFiles, inventoryPath)

	manifest := contract.BackupManifest{
		Schema:           BackupSchemaV1,
		CreatedAt:        now,
		DatabasePath:     backupDBFilename,
		DatabaseSHA256:   dbManifest.DatabaseSHA256,
		SchemaVersion:    schemaInfo.SchemaVersion,
		JournalWatermark: inv.JournalWatermark,
		RegistryDigest:   regDig,
		GraphEpochs:      graphEpochs,
		GraphDigests:     graphDigests,
		UnresolvedCount:  inv.TotalUnresolved,
		PausedOnRestore:  true,
	}
	manifestPath := filepath.Join(destAbs, backupManifestFilename)
	if err := writeJSONAtomicPrivate(manifestPath, manifest); err != nil {
		return BackupBundle{}, err
	}
	committedManifest = true

	return BackupBundle{
		Manifest:      manifest,
		BackupDir:     destAbs,
		ManifestPath:  manifestPath,
		DatabaseFile:  dbDest,
		InventoryPath: inventoryPath,
		GraphsPath:    graphsPath,
		Graphs:        graphRecords,
		Inventory:     inv,
	}, nil
}

// VerifyBackup validates a backup directory's manifest, SQLite file SHA-256,
// SQLite schema/integrity/migration checksums, and any snapshotted Vestigium
// graph files fail-closed before restore (C15).
func VerifyBackup(ctx context.Context, backupDir string) (BackupBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(backupDir) == "" {
		return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "backup directory must not be empty")
	}
	dirAbs, err := filepath.Abs(backupDir)
	if err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve backup dir", err)
	}
	if err := rejectSymlinkPath(dirAbs); err != nil {
		return BackupBundle{}, err
	}
	info, err := os.Lstat(dirAbs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("backup dir %q not found", dirAbs))
		}
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat backup dir", err)
	}
	if !info.IsDir() {
		return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("backup path %q is not a directory", dirAbs))
	}

	manifestPath := filepath.Join(dirAbs, backupManifestFilename)
	rawManifest, err := readBoundedNonSymlink(manifestPath, maxBackupMetadataBytes)
	if err != nil {
		return BackupBundle{}, err
	}
	var manifest contract.BackupManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode backup manifest", err)
	}
	if manifest.Schema != BackupSchemaV1 {
		return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnsupportedSchema,
			fmt.Sprintf("unsupported backup manifest schema %q", manifest.Schema))
	}
	if !manifest.PausedOnRestore {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			"backup manifest must require paused_on_restore=true")
	}
	if manifest.SchemaVersion < 1 || manifest.SchemaVersion > store.CurrentSchemaVersion {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("backup manifest schema_version %d incompatible with supported version %d", manifest.SchemaVersion, store.CurrentSchemaVersion))
	}
	if err := contract.ValidateDigest(manifest.DatabaseSHA256); err != nil {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "invalid backup database_sha256", err)
	}
	if manifest.DatabasePath != backupDBFilename {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("invalid backup database_path %q (expected %q)", manifest.DatabasePath, backupDBFilename))
	}

	dbFile := filepath.Join(dirAbs, backupDBFilename)
	if err := rejectSymlinkPath(dbFile); err != nil {
		return BackupBundle{}, err
	}
	actualDBDig, err := sha256RegularFile(dbFile)
	if err != nil {
		return BackupBundle{}, err
	}
	if actualDBDig != manifest.DatabaseSHA256 {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			fmt.Sprintf("backup SQLite checksum mismatch: got %s want %s", actualDBDig, manifest.DatabaseSHA256))
	}

	// Open SQLite backup read-only to verify PRAGMA quick_check, application_id,
	// schema version, interrupted migration guard, and migration checksums.
	roStore, err := store.Open(ctx, dbFile, store.Options{ReadOnly: true})
	if err != nil {
		return BackupBundle{}, err
	}
	sInfo, sErr := roStore.SchemaInfo(ctx)
	_ = roStore.Close()
	if sErr != nil {
		return BackupBundle{}, sErr
	}
	if sInfo.SchemaVersion != manifest.SchemaVersion {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonSchemaIncompatible,
			fmt.Sprintf("backup SQLite schema_version %d mismatches manifest %d", sInfo.SchemaVersion, manifest.SchemaVersion))
	}

	var inv HandleInventory
	invPath := filepath.Join(dirAbs, backupInventoryFilename)
	if _, serr := os.Lstat(invPath); serr == nil {
		rawInv, ierr := readBoundedNonSymlink(invPath, maxBackupMetadataBytes)
		if ierr != nil {
			return BackupBundle{}, ierr
		}
		if err := json.Unmarshal(rawInv, &inv); err != nil {
			return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode backup inventory", err)
		}
		if inv.Schema != HandleInventorySchemaV1 {
			return BackupBundle{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnsupportedSchema,
				fmt.Sprintf("unsupported handle inventory schema %q", inv.Schema))
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat backup inventory", serr)
	}

	var graphs map[string]GraphSnapshotRecord
	graphsPath := filepath.Join(dirAbs, backupGraphsFilename)
	needGraphs := len(manifest.GraphDigests) > 0 || len(manifest.GraphEpochs) > 0
	if _, serr := os.Lstat(graphsPath); serr == nil {
		rawGraphs, gerr := readBoundedNonSymlink(graphsPath, maxBackupMetadataBytes)
		if gerr != nil {
			return BackupBundle{}, gerr
		}
		if err := json.Unmarshal(rawGraphs, &graphs); err != nil {
			return BackupBundle{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "decode backup graphs metadata", err)
		}
	} else if needGraphs {
		return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			"backup manifest lists graph snapshots but graphs.json is missing")
	} else {
		graphsPath = ""
	}

	obs := observe.New(observe.Config{})
	checkAt := manifest.CreatedAt.UTC()
	if checkAt.IsZero() {
		checkAt = time.Now().UTC()
	}
	for gid, wantCanonDig := range manifest.GraphDigests {
		rec, ok := graphs[gid]
		if !ok {
			return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("backup graph %q missing from graphs.json", gid))
		}
		if !isSafeRelativeGraphBackupPath(rec.BackupFile) {
			return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("unsafe backup graph file path %q for graph %q", rec.BackupFile, gid))
		}
		gPath := filepath.Join(dirAbs, filepath.FromSlash(rec.BackupFile))
		if err := rejectSymlinkPath(gPath); err != nil {
			return BackupBundle{}, err
		}
		actualFileDig, err := sha256RegularFile(gPath)
		if err != nil {
			return BackupBundle{}, err
		}
		if actualFileDig != rec.FileSHA256 {
			return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("backup graph %q file SHA-256 mismatch: got %s want %s", gid, actualFileDig, rec.FileSHA256))
		}
		ep := manifest.GraphEpochs[gid]
		if ep == 0 {
			ep = rec.Epoch
		}
		if ep == 0 {
			ep = 1
		}
		snap, err := obs.Observe(ctx, contract.GraphRef{
			Namespace:    rec.Namespace,
			GraphID:      gid,
			Epoch:        ep,
			ResolvedPath: gPath,
		}, checkAt)
		if err != nil {
			return BackupBundle{}, err
		}
		if snap.GraphDigest != wantCanonDig {
			return BackupBundle{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("backup graph %q canonical digest mismatch: got %s want %s", gid, snap.GraphDigest, wantCanonDig))
		}
	}

	return BackupBundle{
		Manifest:      manifest,
		BackupDir:     dirAbs,
		ManifestPath:  manifestPath,
		DatabaseFile:  dbFile,
		InventoryPath: invPath,
		GraphsPath:    graphsPath,
		Graphs:        graphs,
		Inventory:     inv,
	}, nil
}

// Restore verifies BackupDir fail-closed, restores SQLite into a brand-new
// isolated file in paused mode (runtime_state["paused"]="true"), optionally
// restores verified Vestigium graph snapshots into clean paths, and returns the
// opened paused store plus exact unresolved handle inventory without emitting
// any external sends (docs/operations.md §Runbook 3, C15).
func Restore(ctx context.Context, opts RestoreOptions) (*store.SQLiteStore, RestoreReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(opts.DestDBPath) == "" {
		return nil, RestoreReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "restore destination DB path must not be empty")
	}
	if opts.StoreOptions.ReadOnly {
		return nil, RestoreReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnauthorized, "restore requires writable StoreOptions")
	}

	clk := opts.Clock
	if clk == nil {
		if opts.StoreOptions.Clock != nil {
			clk = opts.StoreOptions.Clock
		} else {
			clk = contract.SystemClock{}
		}
	}
	now := clk.Now().UTC()

	bundle, err := VerifyBackup(ctx, opts.BackupDir)
	if err != nil {
		return nil, RestoreReport{}, err
	}

	ns := opts.Namespace
	if ns == "" {
		ns = bundle.Inventory.Namespace
	}
	if opts.Authorizer != nil {
		op := strings.TrimSpace(opts.Operator)
		if op == "" {
			return nil, RestoreReport{}, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "restore requires non-empty operator identity")
		}
		if err := opts.Authorizer.Authorize(ctx, contract.AuthzRequest{
			Principal:    op,
			Capability:   contract.CapAdminister,
			Namespace:    ns,
			PolicyDigest: opts.PolicyDigest,
		}); err != nil {
			return nil, RestoreReport{}, err
		}
	}

	// Pre-validate every requested graph destination BEFORE writing any file.
	restoreGraphIDs := make([]string, 0, len(opts.RestoreGraphs))
	for gid := range opts.RestoreGraphs {
		restoreGraphIDs = append(restoreGraphIDs, gid)
	}
	slices.Sort(restoreGraphIDs)
	for _, gid := range restoreGraphIDs {
		if _, ok := bundle.Graphs[gid]; !ok {
			return nil, RestoreReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonMissingReference,
				fmt.Sprintf("requested restore graph %q not present in backup", gid))
		}
		dst := strings.TrimSpace(opts.RestoreGraphs[gid])
		if dst == "" {
			return nil, RestoreReport{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				fmt.Sprintf("empty restore destination path for graph %q", gid))
		}
		if err := rejectSymlinkPath(dst); err != nil {
			return nil, RestoreReport{}, err
		}
		if _, serr := os.Lstat(dst); serr == nil {
			return nil, RestoreReport{}, contract.NewError(contract.ErrKindConflict, contract.ReasonVersionConflict,
				fmt.Sprintf("restore graph destination %q already exists", dst))
		} else if !errors.Is(serr, os.ErrNotExist) {
			return nil, RestoreReport{}, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "stat restore graph dest", serr)
		}
	}

	storeOpts := opts.StoreOptions
	storeOpts.Clock = clk
	restoredStore, err := store.RestorePaused(ctx, bundle.DatabaseFile, opts.DestDBPath, bundle.Manifest.DatabaseSHA256, storeOpts)
	if err != nil {
		return nil, RestoreReport{}, err
	}

	restoredGraphs := make(map[string]string, len(restoreGraphIDs))
	cleanupAll := func() {
		_ = restoredStore.Close()
		_ = os.Remove(opts.DestDBPath)
		_ = os.Remove(opts.DestDBPath + "-wal")
		_ = os.Remove(opts.DestDBPath + "-shm")
		for _, p := range restoredGraphs {
			_ = os.Remove(p)
		}
	}

	graphRefsForInv := make(map[string]contract.GraphRef, len(bundle.Graphs))
	for gid, rec := range bundle.Graphs {
		graphRefsForInv[gid] = contract.GraphRef{
			Namespace:    rec.Namespace,
			GraphID:      gid,
			Epoch:        rec.Epoch,
			StorageAlias: rec.StorageAlias,
		}
	}
	for _, gid := range restoreGraphIDs {
		rec := bundle.Graphs[gid]
		srcPath := filepath.Join(bundle.BackupDir, filepath.FromSlash(rec.BackupFile))
		dstAbs, aerr := filepath.Abs(opts.RestoreGraphs[gid])
		if aerr != nil {
			cleanupAll()
			return nil, RestoreReport{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve restore graph path", aerr)
		}
		dig, cerr := copyFileAtomicPrivate(srcPath, dstAbs)
		if cerr != nil {
			cleanupAll()
			return nil, RestoreReport{}, cerr
		}
		if dig != rec.FileSHA256 {
			cleanupAll()
			return nil, RestoreReport{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
				fmt.Sprintf("restored graph %q checksum mismatch", gid))
		}
		restoredGraphs[gid] = dstAbs
	}

	schemaInfo, err := restoredStore.SchemaInfo(ctx)
	if err != nil {
		cleanupAll()
		return nil, RestoreReport{}, err
	}

	detail := SanitizeDiagnostic(opts.Justification, 180)
	if detail == "" {
		detail = fmt.Sprintf("restored paused watermark=%d unresolved=%d", bundle.Manifest.JournalWatermark, bundle.Manifest.UnresolvedCount)
	}
	if err := restoredStore.AppendAudit(ctx, contract.AuditRecord{
		Namespace:  ns,
		Principal:  nonEmptyOperator(opts.Operator),
		Action:     "backup_restored_paused",
		Reason:     contract.ReasonPaused,
		Detail:     detail,
		RecordedAt: now,
	}); err != nil {
		cleanupAll()
		return nil, RestoreReport{}, err
	}

	inv, err := ExportUnresolvedHandles(ctx, restoredStore, ns, graphRefsForInv, now)
	if err != nil {
		cleanupAll()
		return nil, RestoreReport{}, err
	}
	if !inv.Paused {
		cleanupAll()
		return nil, RestoreReport{}, contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState,
			"restored store failed paused invariant check")
	}

	return restoredStore, RestoreReport{
		Manifest:       bundle.Manifest,
		DatabasePath:   restoredStore.Path(),
		RestoredGraphs: restoredGraphs,
		Paused:         true,
		SchemaInfo:     schemaInfo,
		Inventory:      inv,
	}, nil
}

func isSafeRelativeGraphBackupPath(rel string) bool {
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if !strings.HasPrefix(clean, "graphs/") || strings.Contains(clean, "..") {
		return false
	}
	base := strings.TrimPrefix(clean, "graphs/")
	return base != "" && !strings.Contains(base, "/")
}

func rejectSymlinkPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, fmt.Sprintf("lstat %q", path), err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink path %q", path))
	}
	return nil
}

func readBoundedNonSymlink(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("file %q not found", path))
		}
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "lstat file", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink file %q", path))
	}
	if !info.Mode().IsRegular() {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("path %q is not a regular file", path))
	}
	if info.Size() > maxBytes {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("file %q exceeds %d bytes", path, maxBytes))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "read file", err)
	}
	return b, nil
}

func sha256RegularFile(path string) (contract.Digest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("file %q not found", path))
		}
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "lstat file", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink file %q", path))
	}
	if !info.Mode().IsRegular() {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("file %q is not regular", path))
	}
	f, err := os.Open(path)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "open file for hash", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonCorruptState, "hash file", err)
	}
	return contract.Digest(hex.EncodeToString(h.Sum(nil))), nil
}

func copyFileAtomicPrivate(srcPath, dstPath string) (contract.Digest, error) {
	if err := rejectSymlinkPath(srcPath); err != nil {
		return "", err
	}
	if err := rejectSymlinkPath(dstPath); err != nil {
		return "", err
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create target directory", err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonNotFound, "open source file", err)
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(dir, ".eventum-copy-*.tmp")
	if err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create temp copy file", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), src); err != nil {
		_ = tmp.Close()
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "copy file bytes", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "sync temp copy file", err)
	}
	if err := tmp.Close(); err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "close temp copy file", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "chmod temp copy file", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "rename temp copy file", err)
	}
	cleanup = false
	syncDir(dir)
	return contract.Digest(hex.EncodeToString(h.Sum(nil))), nil
}

func writeJSONAtomicPrivate(dstPath string, v any) error {
	if err := rejectSymlinkPath(dstPath); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal json file", err)
	}
	data = append(data, '\n')
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create json dir", err)
	}
	tmp, err := os.CreateTemp(dir, ".eventum-json-*.tmp")
	if err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create temp json file", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "write json file", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "sync json file", err)
	}
	if err := tmp.Close(); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "close json file", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "chmod json file", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "rename json file", err)
	}
	cleanup = false
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
}

func nonEmptyOperator(op string) string {
	op = strings.TrimSpace(op)
	if op == "" {
		return "eventum.local"
	}
	return op
}

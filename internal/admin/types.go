// Package admin implements operator-only Eventum operational recovery,
// consistent offline SQLite + Vestigium backup/restore, unresolved external
// handle inventory export, bounded-cardinality telemetry/diagnostics, and
// safe watcher adoption / rollback handover (docs/operations.md, C06-C08, C14, C15).
package admin

import (
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/store"
)

const (
	// BackupSchemaV1 identifies the Eventum backup manifest schema.
	BackupSchemaV1 = "eventum.backup/v1"
	// HandleInventorySchemaV1 identifies the exported unresolved handle inventory schema.
	HandleInventorySchemaV1 = "eventum.handles/v1"
)

// BackupOptions configures consistent offline SQLite + graph snapshot backup.
type BackupOptions struct {
	Store             *store.SQLiteStore
	DBPath            string
	DestDir           string
	Graphs            map[string]contract.GraphRef
	Namespace         string
	RegistryDigest    contract.Digest
	Operator          string
	Justification     string
	Authorizer        contract.Authorizer
	PolicyDigest      contract.Digest
	Clock             contract.Clock
	PauseBeforeBackup bool
}

// GraphSnapshotRecord captures one backed-up Vestigium graph file alongside its
// verified epoch, file SHA-256, and canonical claim-pin digest.
type GraphSnapshotRecord struct {
	GraphID         string          `json:"graph_id"`
	Namespace       string          `json:"namespace"`
	Epoch           uint64          `json:"epoch"`
	StorageAlias    string          `json:"storage_alias,omitempty"`
	SourcePath      string          `json:"source_path"`
	BackupFile      string          `json:"backup_file"`
	FileSHA256      contract.Digest `json:"file_sha256"`
	CanonicalDigest contract.Digest `json:"canonical_digest"`
	ClaimCount      int             `json:"claim_count"`
	StaleCount      int             `json:"stale_count"`
	ObservedAt      time.Time       `json:"observed_at"`
}

// UnresolvedEffectSummary describes one unresolved external effect for operator
// handover or post-restore reconciliation (never embeds raw payloads or secrets).
type UnresolvedEffectSummary struct {
	EffectKey       contract.Key          `json:"effect_key"`
	RunKey          contract.Key          `json:"run_key"`
	Namespace       string                `json:"namespace"`
	StepID          string                `json:"step_id"`
	Attempt         int                   `json:"attempt"`
	TargetID        string                `json:"target_id"`
	Status          contract.EffectStatus `json:"status"`
	Handle          contract.Handle       `json:"handle,omitempty"`
	CancelRequested bool                  `json:"cancel_requested,omitempty"`
	Reason          contract.ReasonCode   `json:"reason,omitempty"`
	DeadlineAt      time.Time             `json:"deadline_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
}

// UnresolvedApplySummary describes one apply_prepared or apply_unknown intent.
type UnresolvedApplySummary struct {
	ApplyKey        contract.Key         `json:"apply_key"`
	RepairKey       contract.Key         `json:"repair_key"`
	Namespace       string               `json:"namespace"`
	GraphID         string               `json:"graph_id"`
	GraphEpoch      uint64               `json:"graph_epoch"`
	ClaimID         string               `json:"claim_id"`
	Status          contract.ApplyStatus `json:"status"`
	PreimageDigest  contract.Digest      `json:"preimage_digest"`
	PostimageDigest contract.Digest      `json:"postimage_digest"`
	Reason          contract.ReasonCode  `json:"reason,omitempty"`
	UpdatedAt       time.Time            `json:"updated_at"`
}

// ActiveRepairSummary describes one non-terminal shared claim repair record.
type ActiveRepairSummary struct {
	RepairKey  contract.Key        `json:"repair_key"`
	Namespace  string              `json:"namespace"`
	GraphID    string              `json:"graph_id"`
	GraphEpoch uint64              `json:"graph_epoch"`
	ClaimID    string              `json:"claim_id"`
	Status     string              `json:"status"`
	EffectKey  contract.Key        `json:"effect_key,omitempty"`
	Handle     contract.Handle     `json:"handle,omitempty"`
	Attempt    int                 `json:"attempt"`
	Reason     contract.ReasonCode `json:"reason,omitempty"`
	UpdatedAt  time.Time           `json:"updated_at"`
}

// HandleInventory records all outstanding external handles, apply intents, and
// active repairs at a point in time for backup/restore and watcher handover.
type HandleInventory struct {
	Schema           string                    `json:"schema"`
	ExportedAt       time.Time                 `json:"exported_at"`
	Namespace        string                    `json:"namespace"`
	Paused           bool                      `json:"paused"`
	JournalWatermark uint64                    `json:"journal_watermark"`
	Effects          []UnresolvedEffectSummary `json:"effects"`
	ApplyIntents     []UnresolvedApplySummary  `json:"apply_intents"`
	Repairs          []ActiveRepairSummary     `json:"repairs"`
	TotalUnresolved  int                       `json:"total_unresolved"`
}

// BackupBundle describes a verified backup directory written by Backup.
type BackupBundle struct {
	Manifest      contract.BackupManifest        `json:"manifest"`
	BackupDir     string                         `json:"backup_dir"`
	ManifestPath  string                         `json:"manifest_path"`
	DatabaseFile  string                         `json:"database_file"`
	InventoryPath string                         `json:"inventory_path"`
	GraphsPath    string                         `json:"graphs_path,omitempty"`
	Graphs        map[string]GraphSnapshotRecord `json:"graphs,omitempty"`
	Inventory     HandleInventory                `json:"inventory"`
}

// RestoreOptions configures isolated paused restore from a verified BackupBundle.
type RestoreOptions struct {
	BackupDir     string
	DestDBPath    string
	RestoreGraphs map[string]string // optional graphID -> destination regular file path (must not exist)
	Namespace     string
	Operator      string
	Justification string
	Authorizer    contract.Authorizer
	PolicyDigest  contract.Digest
	Clock         contract.Clock
	StoreOptions  store.Options
}

// RestoreReport summarizes a completed isolated paused restore.
type RestoreReport struct {
	Manifest       contract.BackupManifest `json:"manifest"`
	DatabasePath   string                  `json:"database_path"`
	RestoredGraphs map[string]string       `json:"restored_graphs,omitempty"`
	Paused         bool                    `json:"paused"`
	SchemaInfo     contract.SchemaInfo     `json:"schema_info"`
	Inventory      HandleInventory         `json:"inventory"`
}

// MetricsOptions configures alert thresholds for bounded telemetry snapshots.
type MetricsOptions struct {
	MinDiskFreeBytes  uint64
	MaxJournalBytes   int64
	MaxStaleAgeWarnS  int64
	MaxTimerLagWarnS  int64
	ClockRegressed    bool
	ClockSkewS        int64
	DiskFreeThreshold bool
}

// MetricAlert represents one bounded operational alert condition (zero dynamic IDs).
type MetricAlert struct {
	Code     string              `json:"code"`
	Severity string              `json:"severity"` // "warning" | "critical"
	Reason   contract.ReasonCode `json:"reason"`
	Summary  string              `json:"summary"`
}

// MetricsSnapshot holds bounded-cardinality runtime metrics and alerts.
type MetricsSnapshot struct {
	EvaluatedAt        time.Time         `json:"evaluated_at"`
	LastSweepAt        *time.Time        `json:"last_sweep_at,omitempty"`
	Paused             bool              `json:"paused"`
	JournalWatermark   uint64            `json:"journal_watermark"`
	JournalBytes       int64             `json:"journal_bytes"`
	MaxJournalBytes    int64             `json:"max_journal_bytes,omitempty"`
	DiskFreeBytes      uint64            `json:"disk_free_bytes,omitempty"`
	MinDiskFreeBytes   uint64            `json:"min_disk_free_bytes,omitempty"`
	PendingDeliveries  int               `json:"pending_deliveries"`
	OldestDeliveryAgeS int64             `json:"oldest_delivery_age_s"`
	QueueDepth         int               `json:"queue_depth"`
	ActiveSlots        int               `json:"active_slots"`
	UnknownEffects     int               `json:"unknown_effects"`
	DeadLetters        int               `json:"dead_letters"`
	SupersededCount    int               `json:"superseded_count"`
	MaxStaleAgeS       int64             `json:"max_stale_age_s"`
	TimerLatenessS     int64             `json:"timer_lateness_s"`
	EffectsByStatus    map[string]int    `json:"effects_by_status"`
	Capabilities       map[string]string `json:"capabilities"`
	Alerts             []MetricAlert     `json:"alerts"`
}

// PlanParityReport compares Eventum's offline PlanReport against Vestigium's
// `dag-ctl recheck --plan` projection prior to watcher adoption.
type PlanParityReport struct {
	GraphID        string                      `json:"graph_id"`
	GraphEpoch     uint64                      `json:"graph_epoch"`
	EvaluatedAt    time.Time                   `json:"evaluated_at"`
	ParityOK       bool                        `json:"parity_ok"`
	EventumPlan    contract.PlanReport         `json:"eventum_plan"`
	RecheckProject []observe.RecheckParityItem `json:"recheck_projection"`
	Mismatches     []string                    `json:"mismatches,omitempty"`
}

// AdoptOptions configures safe watcher adoption from `dag-ctl recheck`
// (docs/operations.md §Runbook 1).
type AdoptOptions struct {
	RawRegistry   []byte
	Bindings      *registry.HostBindings
	GraphID       string
	GraphPath     string
	GraphEpoch    uint64
	At            time.Time
	Store         *store.SQLiteStore
	DBPath        string
	Namespace     string
	Operator      string
	Justification string
	Authorizer    contract.Authorizer
	PolicyDigest  contract.Digest
	Observer      *observe.Observer
}

// AdoptReport captures pre-adoption plan parity, exclusive lock acquisition,
// initial graph digest, and existing unresolved handles. Callers MUST release
// Lock (or transfer ownership cleanly) when done.
type AdoptReport struct {
	Parity      PlanParityReport       `json:"parity"`
	GraphRef    contract.GraphRef      `json:"graph_ref"`
	GraphDigest contract.Digest        `json:"graph_digest"`
	LockPath    string                 `json:"lock_path"`
	Lock        contract.SchedulerLock `json:"-"`
	Inventory   *HandleInventory       `json:"inventory,omitempty"`
	ObservedAt  time.Time              `json:"observed_at"`
}

// RollbackOptions configures safe handover back to the previous watcher
// (docs/operations.md §Runbook 1: pause -> drain -> export handles -> close & release lock last).
type RollbackOptions struct {
	Operator         string
	Justification    string
	InventoryOutPath string
	DrainBeforeClose bool
	VerifyLockFree   bool
	Observer         *observe.Observer
}

// RollbackReport records the completed handover back to the previous watcher.
type RollbackReport struct {
	Paused           bool            `json:"paused"`
	Inventory        HandleInventory `json:"inventory"`
	InventoryPath    string          `json:"inventory_path,omitempty"`
	ReleasedGraphs   []string        `json:"released_graphs"`
	LockVerifiedFree bool            `json:"lock_verified_free"`
	HandedBackAt     time.Time       `json:"handed_back_at"`
}

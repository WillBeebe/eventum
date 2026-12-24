package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/accordwatch"
	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/dispatchwatch"
	"github.com/WillBeebe/eventum/treewatch"
)

const (
	// DefaultTickInterval is the default supervisor reconciliation interval.
	DefaultTickInterval = 5 * time.Second

	// DefaultPerSwarmRatePerMin caps WatchPort mutations per swarm per minute.
	DefaultPerSwarmRatePerMin = 2

	// DefaultGlobalRatePerMin caps WatchPort mutations globally per minute.
	DefaultGlobalRatePerMin = 6

	// DefaultMaxAttempts caps dispatch attempts per (swarm, obligation, gen, epoch).
	DefaultMaxAttempts = 3

	// DefaultReviewProbeInitial is the default silent probe interval for reviewwatch.
	DefaultReviewProbeInitial = 30 * time.Second

	// DefaultReviewMaxProbes bounds reviewwatch silent probes per assignment.
	DefaultReviewMaxProbes = 2

	// GenesisHash is the 64-zero prev_hash of decision_log seq=1.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// GlobalBridgeID identifies the singleton host-level Comlink bridge tracked by BridgeWatch.
	GlobalBridgeID = "comlink_bridge"

	// ControlSwarmID is the sentinel swarm_id used for daemon-level control log entries.
	ControlSwarmID = "__supervisor__"

	// BridgeObligationID is the 64-hex synthetic obligation key for global bridge latches.
	BridgeObligationID = "0000000000000000000000000000000000000000000000000000000000000001"
)

// WatcherKind identifies which Phase 1 watch state machine produced a decision.
type WatcherKind string

const (
	WatcherReviewWatch   WatcherKind = "reviewwatch"
	WatcherDispatchWatch WatcherKind = "dispatchwatch"
	WatcherAccordWatch   WatcherKind = "accordwatch"
	WatcherTreeWatch     WatcherKind = "treewatch"
	WatcherBridgeWatch   WatcherKind = "bridgewatch"
	WatcherSupervisor    WatcherKind = "supervisor"
)

// OutboxStatus identifies the durable state of an outbound WatchPort effect.
type OutboxStatus string

const (
	OutboxPending     OutboxStatus = "pending"
	OutboxDispatched  OutboxStatus = "dispatched"
	OutboxDeadLetter  OutboxStatus = "dead_letter"
	OutboxRejected403 OutboxStatus = "rejected_403"
	OutboxNotFound404 OutboxStatus = "not_found_404"
	OutboxConflict409 OutboxStatus = "conflict_409"
)

// TargetKind identifies which WatchPort mutation route an outbox record targets.
type TargetKind string

const (
	TargetProbe           TargetKind = "probe"
	TargetEscalate        TargetKind = "escalate"
	TargetBridgeReconnect TargetKind = "bridge_reconnect"
)

// DefaultDBPath returns ~/.local/state/eventumd/supervisor.db.
func DefaultDBPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve user home directory for default db path", err)
	}
	return filepath.Join(home, ".local", "state", "eventumd", "supervisor.db"), nil
}

// DefaultSocketPath returns $XDG_RUNTIME_DIR/eventumd/control.sock or an
// owner-scoped fallback in the OS temp directory when XDG_RUNTIME_DIR is unset.
func DefaultSocketPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		return filepath.Join(xdg, "eventumd", "control.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("eventumd-%d", os.Geteuid()), "control.sock")
}

// Config configures the Supervisor store, rate limits, policies, and reconciler.
type Config struct {
	DBPath               string
	WatchPort            nectere.WatchPort
	Clock                contract.Clock
	ShadowMode           bool
	ApplyShadowOnStartup bool
	Interval             time.Duration
	PerSwarmRatePerMin   int
	GlobalRatePerMin     int
	MaxAttempts          int
	DispatchPolicy       dispatchwatch.Policy
	AccordPolicy         accordwatch.PolicyConfig
	TreePolicy           treewatch.LineageConfig
	ReviewProbeInitial   time.Duration
	ReviewMaxProbes      int
	BusyTimeoutMS        int
}

// DefaultConfig returns a Config initialized with safe defaults (ShadowMode=true).
func DefaultConfig() Config {
	return Config{
		ShadowMode:           true,
		ApplyShadowOnStartup: true,
		Interval:             DefaultTickInterval,
		PerSwarmRatePerMin:   DefaultPerSwarmRatePerMin,
		GlobalRatePerMin:     DefaultGlobalRatePerMin,
		MaxAttempts:          DefaultMaxAttempts,
		DispatchPolicy:       dispatchwatch.DefaultPolicy(),
		AccordPolicy:         accordwatch.DefaultPolicyConfig(),
		TreePolicy: treewatch.LineageConfig{
			StallThresholdSec:   treewatch.DefaultStallThresholdSec,
			AdvisoryCooldownSec: treewatch.DefaultAdvisoryCooldownSec,
		},
		ReviewProbeInitial: DefaultReviewProbeInitial,
		ReviewMaxProbes:    DefaultReviewMaxProbes,
		BusyTimeoutMS:      5000,
	}
}

func (c *Config) normalize() {
	if c.Clock == nil {
		c.Clock = contract.SystemClock{}
	}
	if c.Interval <= 0 {
		c.Interval = DefaultTickInterval
	}
	if c.PerSwarmRatePerMin <= 0 {
		c.PerSwarmRatePerMin = DefaultPerSwarmRatePerMin
	}
	if c.GlobalRatePerMin <= 0 {
		c.GlobalRatePerMin = DefaultGlobalRatePerMin
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	if c.ReviewProbeInitial <= 0 {
		c.ReviewProbeInitial = DefaultReviewProbeInitial
	}
	if c.ReviewMaxProbes <= 0 {
		c.ReviewMaxProbes = DefaultReviewMaxProbes
	}
	if c.BusyTimeoutMS <= 0 {
		c.BusyTimeoutMS = 5000
	}
}

// ControlState represents persisted daemon control flags and tick watermark.
type ControlState struct {
	LeaseEpoch    uint64 `json:"lease_epoch"`
	Paused        bool   `json:"paused"`
	ShadowMode    bool   `json:"shadow_mode"`
	TickCount     uint64 `json:"tick_count"`
	LastTickAt    string `json:"last_tick_at,omitempty"`
	LastTickError string `json:"last_tick_error,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

// DecisionLogEntry is one immutable append-only row in decision_log.
type DecisionLogEntry struct {
	Seq          uint64      `json:"seq"`
	PrevHash     string      `json:"prev_hash"`
	EntryHash    string      `json:"entry_hash"`
	RecordedAt   string      `json:"recorded_at"`
	LeaseEpoch   uint64      `json:"lease_epoch"`
	Tick         uint64      `json:"tick"`
	SwarmID      string      `json:"swarm_id"`
	ObligationID string      `json:"obligation_id"`
	Watcher      WatcherKind `json:"watcher"`
	Action       string      `json:"action"`
	ReasonCode   string      `json:"reason_code,omitempty"`
	Generation   uint64      `json:"generation"`
	Epoch        uint64      `json:"epoch"`
	EffectKey    string      `json:"effect_key,omitempty"`
	Shadow       bool        `json:"shadow"`
	Dispatched   bool        `json:"dispatched"`
	PayloadJSON  string      `json:"payload_json"`
}

// VerifyLogReport describes the result of offline hash-chain verification.
type VerifyLogReport struct {
	DBPath         string `json:"db_path"`
	Valid          bool   `json:"valid"`
	EntriesChecked uint64 `json:"entries_checked"`
	FirstSeq       uint64 `json:"first_seq"`
	LastSeq        uint64 `json:"last_seq"`
	GenesisHash    string `json:"genesis_hash"`
	TipHash        string `json:"tip_hash"`
	Error          string `json:"error,omitempty"`
}

// OutboxRecord represents one deduplicated, attempt-bounded effect outbox item.
type OutboxRecord struct {
	EffectKey      string       `json:"effect_key"`
	SwarmID        string       `json:"swarm_id"`
	ObligationID   string       `json:"obligation_id"`
	Generation     uint64       `json:"generation"`
	Epoch          uint64       `json:"epoch"`
	Watcher        WatcherKind  `json:"watcher"`
	Action         string       `json:"action"`
	TargetKind     TargetKind   `json:"target_kind"`
	Status         OutboxStatus `json:"status"`
	AttemptCount   int          `json:"attempt_count"`
	LastHTTPStatus int          `json:"last_http_status,omitempty"`
	LastErrorCode  string       `json:"last_error_code,omitempty"`
	PayloadJSON    string       `json:"payload_json"`
	CreatedAt      string       `json:"created_at"`
	UpdatedAt      string       `json:"updated_at"`
}

// AttemptLatch tracks bounded attempt counts and dead-letter state for (swarm, obligation, gen, epoch).
type AttemptLatch struct {
	SwarmID        string `json:"swarm_id"`
	ObligationID   string `json:"obligation_id"`
	Generation     uint64 `json:"generation"`
	Epoch          uint64 `json:"epoch"`
	AttemptCount   int    `json:"attempt_count"`
	DeadLettered   bool   `json:"dead_lettered"`
	LastHTTPStatus int    `json:"last_http_status,omitempty"`
	LastErrorCode  string `json:"last_error_code,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

// SwarmSummary summarizes the last observed state for one swarm.
type SwarmSummary struct {
	SwarmID         string `json:"swarm_id"`
	Status          string `json:"status"`
	Paused          bool   `json:"paused"`
	Depth           int    `json:"depth"`
	ParentSwarmID   string `json:"parent_swarm_id,omitempty"`
	BridgeState     string `json:"bridge_state,omitempty"`
	ObligationCount int    `json:"obligation_count"`
	LastSeenAt      string `json:"last_seen_at"`
}

// StatusReport is returned by `eventum supervisor status`.
type StatusReport struct {
	LeaseEpoch         uint64             `json:"lease_epoch"`
	Paused             bool               `json:"paused"`
	ShadowMode         bool               `json:"shadow_mode"`
	TickCount          uint64             `json:"tick_count"`
	LastTickAt         string             `json:"last_tick_at,omitempty"`
	LastTickError      string             `json:"last_tick_error,omitempty"`
	TrackedSwarms      int                `json:"tracked_swarms"`
	ActiveOutboxCount  int                `json:"active_outbox_count"`
	DeadLetterCount    int                `json:"dead_letter_count"`
	DecisionLogCount   uint64             `json:"decision_log_count"`
	DecisionLogTipHash string             `json:"decision_log_tip_hash"`
	Swarms             []SwarmSummary     `json:"swarms,omitempty"`
	RecentDecisions    []DecisionLogEntry `json:"recent_decisions,omitempty"`
}

// ExplainReport is returned by `eventum supervisor explain --swarm <id>`.
type ExplainReport struct {
	SwarmID         string                 `json:"swarm_id"`
	LeaseEpoch      uint64                 `json:"lease_epoch"`
	Paused          bool                   `json:"paused"`
	ShadowMode      bool                   `json:"shadow_mode"`
	Swarm           *SwarmSummary          `json:"swarm,omitempty"`
	RecentDecisions []DecisionLogEntry     `json:"recent_decisions,omitempty"`
	OutboxEntries   []OutboxRecord         `json:"outbox_entries,omitempty"`
	AttemptLatches  []AttemptLatch         `json:"attempt_latches,omitempty"`
	WatcherStates   map[string]interface{} `json:"watcher_states,omitempty"`
}

// TickResult summarizes one deterministic supervisor reconciliation tick.
type TickResult struct {
	Tick                uint64            `json:"tick"`
	LeaseEpoch          uint64            `json:"lease_epoch"`
	ShadowMode          bool              `json:"shadow_mode"`
	Paused              bool              `json:"paused"`
	SwarmsObserved      int               `json:"swarms_observed"`
	ObligationsChecked  int               `json:"obligations_checked"`
	DecisionsLogged     int               `json:"decisions_logged"`
	EffectsDispatched   int               `json:"effects_dispatched"`
	EffectsDeduplicated int               `json:"effects_deduplicated"`
	RateLimitedCount    int               `json:"rate_limited_count"`
	DeadLetteredCount   int               `json:"dead_lettered_count"`
	SwarmErrors         map[string]string `json:"swarm_errors,omitempty"`
	Errors              []string          `json:"errors,omitempty"`
}

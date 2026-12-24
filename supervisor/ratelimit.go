package supervisor

import (
	"context"
	"sync"
	"time"
)

const globalBucketKey = "__global__"

type tokenBucket struct {
	capacity     int
	tokenCostNS  int64
	maxCreditNS  int64
	creditNS     int64
	lastRefillNS int64
	initialized  bool
}

type bucketSnapshot struct {
	key          string
	creditNS     int64
	lastRefillNS int64
}

func newTokenBucket(ratePerMin int) *tokenBucket {
	if ratePerMin <= 0 {
		ratePerMin = 1
	}
	cost := int64(time.Minute) / int64(ratePerMin)
	maxCredit := cost * int64(ratePerMin)
	return &tokenBucket{
		capacity:    ratePerMin,
		tokenCostNS: cost,
		maxCreditNS: maxCredit,
		creditNS:    maxCredit,
	}
}

func (b *tokenBucket) refill(now time.Time) {
	nowNS := now.UTC().UnixNano()
	if !b.initialized {
		b.initialized = true
		b.creditNS = b.maxCreditNS
		b.lastRefillNS = nowNS
		return
	}
	if nowNS <= b.lastRefillNS {
		// Clamp clock regression cleanly without refilling backwards.
		return
	}
	elapsed := nowNS - b.lastRefillNS
	b.creditNS += elapsed
	if b.creditNS > b.maxCreditNS {
		b.creditNS = b.maxCreditNS
	}
	b.lastRefillNS = nowNS
}

func (b *tokenBucket) canTake(now time.Time) bool {
	b.refill(now)
	return b.creditNS >= b.tokenCostNS
}

func (b *tokenBucket) take(now time.Time) bool {
	b.refill(now)
	if b.creditNS < b.tokenCostNS {
		return false
	}
	b.creditNS -= b.tokenCostNS
	return true
}

// RateLimiter enforces deterministic per-swarm and global token buckets using
// caller-supplied timestamps (zero wall-clock calls inside).
// When bound to a Store, bucket state persists across restarts.
type RateLimiter struct {
	mu             sync.Mutex
	perSwarmPerMin int
	globalPerMin   int
	global         *tokenBucket
	perSwarm       map[string]*tokenBucket
	store          *Store
}

// NewRateLimiter constructs a deterministic token-bucket RateLimiter.
// Defaults to 2/min per swarm and 6/min globally when <= 0.
func NewRateLimiter(perSwarmPerMin, globalPerMin int, store *Store) *RateLimiter {
	if perSwarmPerMin <= 0 {
		perSwarmPerMin = DefaultPerSwarmRatePerMin
	}
	if globalPerMin <= 0 {
		globalPerMin = DefaultGlobalRatePerMin
	}
	return &RateLimiter{
		perSwarmPerMin: perSwarmPerMin,
		globalPerMin:   globalPerMin,
		global:         newTokenBucket(globalPerMin),
		perSwarm:       make(map[string]*tokenBucket),
		store:          store,
	}
}

func (r *RateLimiter) getSwarmBucketLocked(ctx context.Context, swarmID string) (*tokenBucket, error) {
	if b, ok := r.perSwarm[swarmID]; ok {
		return b, nil
	}
	b := newTokenBucket(r.perSwarmPerMin)
	if r.store != nil {
		credit, lastNS, found, err := r.store.LoadRateBucket(ctx, "swarm:"+swarmID)
		if err != nil {
			return nil, err
		}
		if found {
			b.creditNS = min(credit, b.maxCreditNS)
			b.lastRefillNS = lastNS
			b.initialized = true
		}
	}
	r.perSwarm[swarmID] = b
	return b, nil
}

func (r *RateLimiter) ensureGlobalLoadedLocked(ctx context.Context) error {
	if r.global.initialized || r.store == nil {
		return nil
	}
	credit, lastNS, found, err := r.store.LoadRateBucket(ctx, globalBucketKey)
	if err != nil {
		return err
	}
	if found {
		r.global.creditNS = min(credit, r.global.maxCreditNS)
		r.global.lastRefillNS = lastNS
		r.global.initialized = true
	}
	return nil
}

// Allow checks and atomically consumes 1 token from BOTH the global bucket and
// the per-swarm bucket at caller-supplied timestamp now. Neither bucket is
// decremented if the other denies.
func (r *RateLimiter) Allow(ctx context.Context, swarmID string, now time.Time) (allowed bool, scope string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.ensureGlobalLoadedLocked(ctx); err != nil {
		return false, "", err
	}
	sb, err := r.getSwarmBucketLocked(ctx, swarmID)
	if err != nil {
		return false, "", err
	}

	if !r.global.canTake(now) {
		return false, "global", nil
	}
	if !sb.canTake(now) {
		return false, "swarm", nil
	}

	_ = r.global.take(now)
	_ = sb.take(now)

	if r.store != nil {
		updates := []bucketSnapshot{
			{key: globalBucketKey, creditNS: r.global.creditNS, lastRefillNS: r.global.lastRefillNS},
			{key: "swarm:" + swarmID, creditNS: sb.creditNS, lastRefillNS: sb.lastRefillNS},
		}
		if err := r.store.SaveRateBuckets(ctx, updates, now); err != nil {
			return true, "", err
		}
	}
	return true, "", nil
}

// AllowGlobal checks and consumes 1 token from the global bucket only (used for
// host-level bridge reconnects that are not scoped to a single swarm).
func (r *RateLimiter) AllowGlobal(ctx context.Context, now time.Time) (allowed bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.ensureGlobalLoadedLocked(ctx); err != nil {
		return false, err
	}
	if !r.global.take(now) {
		return false, nil
	}
	if r.store != nil {
		updates := []bucketSnapshot{
			{key: globalBucketKey, creditNS: r.global.creditNS, lastRefillNS: r.global.lastRefillNS},
		}
		if err := r.store.SaveRateBuckets(ctx, updates, now); err != nil {
			return true, err
		}
	}
	return true, nil
}

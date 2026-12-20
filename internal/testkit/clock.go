// Package testkit provides deterministic offline fixtures, fake clock, seeded
// generators, crash injection hooks, port fakes (ScriptedExecutor,
// FakeClaimPort, FakeGuardPort), and scenario/trace matchers for Eventum.
//
// Nothing in testkit invokes live services, sleeps on wall-clock time, or
// returns expected trace assertions as simulated state.
package testkit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// FakeClock is a thread-safe injectable UTC clock supporting deterministic
// advancement and clock-rollback injection (C05, C10).
type FakeClock struct {
	mu            sync.Mutex
	now           time.Time
	highWaterMark time.Time
	regressed     bool
}

// NewFakeClock creates a FakeClock initialized to start normalized to UTC.
func NewFakeClock(start time.Time) *FakeClock {
	t := start.UTC()
	return &FakeClock{
		now:           t,
		highWaterMark: t,
	}
}

// Now returns the current injected UTC timestamp.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by positive duration d (non-positive
// durations are ignored; use Rollback or Set to inject backwards time jumps).
// If the clock was regressed and reaches or exceeds HighWaterMark, Regressed clears.
func (c *FakeClock) Advance(d time.Duration) time.Time {
	if d <= 0 {
		return c.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d).UTC()
	if !c.now.Before(c.highWaterMark) {
		c.highWaterMark = c.now
		c.regressed = false
	}
	return c.now
}

// AdvanceSeconds moves the clock forward by the given number of whole seconds.
func (c *FakeClock) AdvanceSeconds(seconds int64) time.Time {
	return c.Advance(time.Duration(seconds) * time.Second)
}

// Set sets the clock directly to t (normalized to UTC). If t precedes the
// observed high-water mark, Regressed becomes true until time catches up.
func (c *FakeClock) Set(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := t.UTC()
	c.now = u
	if u.Before(c.highWaterMark) {
		c.regressed = true
	} else {
		c.highWaterMark = u
		c.regressed = false
	}
	return c.now
}

// Rollback injects a backwards clock jump of duration d (> 0) for C05 clock
// regression testing.
func (c *FakeClock) Rollback(d time.Duration) time.Time {
	if d <= 0 {
		return c.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(-d).UTC()
	if c.now.Before(c.highWaterMark) {
		c.regressed = true
	}
	return c.now
}

// HighWaterMark returns the highest UTC timestamp ever observed by this clock.
func (c *FakeClock) HighWaterMark() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.highWaterMark
}

// Regressed reports whether Now() is currently behind HighWaterMark().
func (c *FakeClock) Regressed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.regressed
}

// Skew returns HighWaterMark() - Now() when regressed, or 0 otherwise.
func (c *FakeClock) Skew() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.regressed {
		return 0
	}
	return c.highWaterMark.Sub(c.now)
}

// ErrInjectedCrash is the sentinel error returned by FaultController when an
// armed crash boundary fires.
var ErrInjectedCrash = errors.New("testkit: injected crash")

// InjectedCrashError carries the exact FaultPoint that triggered a simulated crash.
type InjectedCrashError struct {
	Point contract.FaultPoint
}

func (e *InjectedCrashError) Error() string {
	return fmt.Sprintf("%s at %s", ErrInjectedCrash.Error(), e.Point)
}

func (e *InjectedCrashError) Unwrap() error {
	return ErrInjectedCrash
}

// IsInjectedCrash reports whether err (or any wrapped error) is an injected crash.
func IsInjectedCrash(err error) bool {
	return errors.Is(err, ErrInjectedCrash)
}

// CrashPointOf extracts the FaultPoint from an injected crash error.
func CrashPointOf(err error) (contract.FaultPoint, bool) {
	var ce *InjectedCrashError
	if errors.As(err, &ce) {
		return ce.Point, true
	}
	return "", false
}

type faultRule struct {
	remaining int // -1 means always fail until disarmed
}

// FaultController implements contract.CrashHook for deterministic fault injection
// before or after durability boundaries (C02, C07, C11).
type FaultController struct {
	mu        sync.Mutex
	rules     map[contract.FaultPoint]*faultRule
	triggered []contract.FaultPoint
	visited   []contract.FaultPoint
}

// NewFaultController returns an unarmed FaultController.
func NewFaultController() *FaultController {
	return &FaultController{
		rules: make(map[contract.FaultPoint]*faultRule),
	}
}

// ArmOnce arms a single-shot crash at point. After firing once, the rule disarms
// so subsequent recovery passes proceed cleanly.
func (f *FaultController) ArmOnce(point contract.FaultPoint) {
	f.ArmCount(point, 1)
}

// ArmCount arms n consecutive crashes at point.
func (f *FaultController) ArmCount(point contract.FaultPoint, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n <= 0 {
		delete(f.rules, point)
		return
	}
	f.rules[point] = &faultRule{remaining: n}
}

// ArmAlways arms a persistent crash at point until Disarm or Reset is called.
func (f *FaultController) ArmAlways(point contract.FaultPoint) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules[point] = &faultRule{remaining: -1}
}

// Disarm removes any armed fault rule for point.
func (f *FaultController) Disarm(point contract.FaultPoint) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rules, point)
}

// Reset clears all armed rules and recorded history.
func (f *FaultController) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.rules)
	f.triggered = nil
	f.visited = nil
}

// OnFaultPoint records the boundary visit and returns *InjectedCrashError if
// point is currently armed.
func (f *FaultController) OnFaultPoint(_ context.Context, point contract.FaultPoint) error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.visited = append(f.visited, point)
	rule, ok := f.rules[point]
	if !ok {
		return nil
	}
	if rule.remaining > 0 {
		rule.remaining--
		if rule.remaining == 0 {
			delete(f.rules, point)
		}
	}
	f.triggered = append(f.triggered, point)
	return &InjectedCrashError{Point: point}
}

// Triggered returns a copy of all fault points that fired a crash, in order.
func (f *FaultController) Triggered() []contract.FaultPoint {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.triggered)
}

// Visited returns a copy of all fault boundaries crossed, in order.
func (f *FaultController) Visited() []contract.FaultPoint {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.visited)
}

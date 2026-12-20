//go:build unix

package observe_test

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/vestigium/observe"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/vestigium"
	"golang.org/x/sys/unix"
)

// TestHelperCompetingWatcher runs in a child subprocess when invoked with
// EVENTUM_OBSERVE_WATCHER_HELPER=1, acquiring <graph>.recheck.lock using the
// exact syscalls of `dag-ctl recheck` (O_NOFOLLOW + flock(LOCK_EX|LOCK_NB))
// to test cross-process lock competition in both acquisition orders (C13).
func TestHelperCompetingWatcher(t *testing.T) {
	if os.Getenv("EVENTUM_OBSERVE_WATCHER_HELPER") != "1" {
		return
	}
	graphPath := os.Getenv("EVENTUM_OBSERVE_GRAPH")
	mode := os.Getenv("EVENTUM_OBSERVE_MODE") // "try" or "hold"
	lockPath := graphPath + ".recheck.lock"

	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		os.Exit(10)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	defer f.Close()
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		os.Exit(11)
	}
	if mode == "try" {
		_ = unix.Flock(fd, unix.LOCK_UN)
		os.Exit(0)
	}
	_, _ = os.Stdout.WriteString("LOCKED\n")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = unix.Flock(fd, unix.LOCK_UN)
	os.Exit(0)
}

func TestSchedulerLockCompetitionBothOrdersAndReadOnlyIsolation_C13(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "release.json")
	buildReleaseFixtureGraph(t, graphPath, t0)

	obs := observe.New(observe.Config{})
	ref := contract.GraphRef{Namespace: "demo", GraphID: "release", Epoch: 1, StorageAlias: "rel", ResolvedPath: graphPath}

	spawnWatcher := func(mode string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCompetingWatcher$")
		cmd.Env = append(os.Environ(),
			"EVENTUM_OBSERVE_WATCHER_HELPER=1",
			"EVENTUM_OBSERVE_GRAPH="+graphPath,
			"EVENTUM_OBSERVE_MODE="+mode,
		)
		return cmd
	}

	// Order 1: Eventum acquires scheduler lock FIRST -> competing watcher subprocess FAILS!
	lk1, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("AcquireSchedulerLock (Order 1): %v", err)
	}
	if lk1.Path() != observe.LockPath(graphPath) {
		t.Fatalf("unexpected lock path %q", lk1.Path())
	}
	if _, err := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonLockHeld) {
		t.Fatalf("expected ReasonLockHeld on second acquire, got %v", err)
	}
	if err := spawnWatcher("try").Run(); err == nil {
		t.Fatal("competing watcher unexpectedly acquired scheduler lock held by Eventum")
	}
	// Vestigium short writer lock (.<base>.lock) MUST remain independent and NOT deadlock while scheduler lock is held!
	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		ev := string(contract.FixtureEvidenceDigest("side", 2))
		exp := t0.Add(86400 * time.Second)
		_, err := g.Revise(vestigium.ClaimRevision{ID: "side", EvidenceSHA256: &ev, Expiry: &exp}, t0.Add(time.Minute))
		return err
	}); err != nil {
		t.Fatalf("vestigium.Update failed while scheduler lock held: %v", err)
	}
	if err := lk1.Release(); err != nil {
		t.Fatalf("Release #1: %v", err)
	}
	if err := lk1.Release(); err != nil {
		t.Fatalf("Release #2 (idempotent): %v", err)
	}
	if err := spawnWatcher("try").Run(); err != nil {
		t.Fatalf("watcher failed after Eventum released lock: %v", err)
	}

	// Order 2: Competing watcher subprocess acquires scheduler lock FIRST -> Eventum FAILS with ReasonLockHeld,
	// while read-only Observe and PlanGraphFile STILL SUCCEED without touching the lock!
	holder := spawnWatcher("hold")
	stdin, err := holder.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := holder.Start(); err != nil {
		t.Fatalf("Start competing watcher: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = holder.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "LOCKED\n" {
		t.Fatalf("competing watcher failed to lock: line=%q err=%v", line, err)
	}

	if _, err := obs.AcquireSchedulerLock(ctx, graphPath); !contract.IsReason(err, contract.ReasonLockHeld) {
		t.Fatalf("expected ReasonLockHeld while competing watcher holds lock, got %v", err)
	}
	if _, err := obs.Observe(ctx, ref, t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("read-only Observe failed while scheduler lock held by watcher: %v", err)
	}
	if _, err := observe.PlanGraphFile(ctx, obs, ref, t0.Add(2*time.Minute), nil); err != nil {
		t.Fatalf("read-only PlanGraphFile failed while scheduler lock held by watcher: %v", err)
	}

	// Release competing watcher -> Eventum acquires cleanly!
	_, _ = stdin.Write([]byte("release\n"))
	_ = stdin.Close()
	if err := holder.Wait(); err != nil {
		t.Fatalf("competing watcher clean exit failed: %v", err)
	}
	lk2, err := obs.AcquireSchedulerLock(ctx, graphPath)
	if err != nil {
		t.Fatalf("AcquireSchedulerLock after watcher exit: %v", err)
	}
	_ = lk2.Release()

	// Symlink scheduler lock file MUST be refused fail-closed with ReasonGraphSymlink.
	symGraph := filepath.Join(dir, "sym-lock-graph.json")
	buildReleaseFixtureGraph(t, symGraph, t0)
	decoy := filepath.Join(dir, "decoy")
	_ = os.WriteFile(decoy, []byte("x"), 0o600)
	if err := os.Symlink(decoy, observe.LockPath(symGraph)); err != nil {
		t.Fatalf("Symlink lock: %v", err)
	}
	if _, err := obs.AcquireSchedulerLock(ctx, symGraph); !contract.IsReason(err, contract.ReasonGraphSymlink) {
		t.Fatalf("expected ReasonGraphSymlink on symlink lock file, got %v", err)
	}
}

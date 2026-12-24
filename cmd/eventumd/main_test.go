package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/internal/testkit"
	"github.com/WillBeebe/eventum/supervisor"
)

func shortSockPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "evd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "s", "control.sock")
}

func TestEventumdFlagsLoopbackAndRuntimeJSONRefusal(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "sup.db")
	sockPath := shortSockPath(t)

	tokFile := filepath.Join(tmp, "supervisor_token")
	if err := os.WriteFile(tokFile, []byte("tok-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile token: %v", err)
	}
	_ = os.Chmod(tokFile, 0o600)

	// 1. Default is --shadow=true; --active sets shadow=false; conflicting flags fail.
	cfgDef, err := parseFlags([]string{"--db", dbPath, "--socket", sockPath, "--watch-url", "http://127.0.0.1:8080", "--token-file", tokFile})
	if err != nil || !cfgDef.shadowMode {
		t.Fatalf("expected default shadowMode=true, got %+v err=%v", cfgDef, err)
	}
	cfgAct, err := parseFlags([]string{"--db", dbPath, "--socket", sockPath, "--watch-url", "http://127.0.0.1:8080", "--token-file", tokFile, "--active"})
	if err != nil || cfgAct.shadowMode {
		t.Fatalf("expected --active to set shadowMode=false, got %+v err=%v", cfgAct, err)
	}
	if _, err := parseFlags([]string{"--db", dbPath, "--socket", sockPath, "--shadow=true", "--active"}); err == nil {
		t.Fatalf("expected mutually exclusive error for --shadow=true --active")
	}

	// 2. Non-loopback watch-url refused.
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{
		"--db", dbPath, "--socket", sockPath,
		"--watch-url", "http://example.com:8080",
		"--token-file", tokFile,
	}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("expected non-loopback watch-url to fail")
	}

	// 3. runtime.json explicitly refused even at 0600!
	runtimeJSON := filepath.Join(tmp, "runtime.json")
	_ = os.WriteFile(runtimeJSON, []byte(`{"token":"never"}`), 0o600)
	_ = os.Chmod(runtimeJSON, 0o600)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{
		"--db", dbPath, "--socket", sockPath,
		"--watch-url", "http://127.0.0.1:8080",
		"--token-file", runtimeJSON,
	}, &out, &errBuf, nil); code == 0 {
		t.Fatalf("expected runtime.json token file to be refused")
	}

	// 4. Symlink token-file refused.
	if runtime.GOOS != "windows" {
		symTok := filepath.Join(tmp, "sym_token")
		if err := os.Symlink(tokFile, symTok); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run(ctx, []string{
			"--db", dbPath, "--socket", sockPath,
			"--watch-url", "http://127.0.0.1:8080",
			"--token-file", symTok,
		}, &out, &errBuf, nil); code == 0 {
			t.Fatalf("expected symlink token file to be refused")
		}
	}
}

func TestEventumdSIGHUPReloadAndGracefulShutdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket & SIGHUP require Unix")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	sockPath := shortSockPath(t)
	tokPath := filepath.Join(tmp, "supervisor_token")
	if err := os.WriteFile(tokPath, []byte("tok-v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile token: %v", err)
	}
	_ = os.Chmod(tokPath, 0o600)

	backend := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{})
	backend.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID: "swm-live-1",
		Status:  "active",
	})

	var activeToken atomic.Value
	activeToken.Store("tok-v1")
	var validRequests atomic.Int64
	var authMu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMu.Lock()
		want := "Bearer " + activeToken.Load().(string)
		authMu.Unlock()
		if r.Header.Get("Authorization") != want {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden","code":"invalid_bearer"}`))
			return
		}
		validRequests.Add(1)
		nectere.NewWatchPortHandler(backend, activeToken.Load().(string)).ServeHTTP(w, r)
	}))
	defer srv.Close()

	clk := testkit.NewFakeClock(time.Date(2030, 6, 1, 10, 0, 0, 0, time.UTC))
	readyCh := make(chan string, 1)
	var outBuf, errBuf safeBuffer
	doneCh := make(chan int, 1)

	go func() {
		doneCh <- run(ctx, []string{
			"--db", dbPath,
			"--socket", sockPath,
			"--watch-url", srv.URL,
			"--token-file", tokPath,
			"--interval", "30ms",
			"--shadow",
		}, &outBuf, &errBuf, &daemonHooks{
			clock:   clk,
			readyCh: readyCh,
		})
	}()

	select {
	case bound := <-readyCh:
		if bound != sockPath {
			t.Fatalf("bound socket %q != %q", bound, sockPath)
		}
	case code := <-doneCh:
		t.Fatalf("eventumd exited prematurely code=%d stderr=%s", code, errBuf.String())
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for eventumd startup")
	}

	// Verify WatchPort requests succeed and control socket responds cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for validRequests.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if validRequests.Load() < 2 {
		t.Fatalf("expected WatchPort polling ticks, got %d requests", validRequests.Load())
	}

	cli, err := supervisor.NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	stRep, err := cli.Status(ctx)
	if err != nil || !stRep.ShadowMode || stRep.TrackedSwarms != 1 {
		t.Fatalf("unexpected daemon Status: %+v err=%v", stRep, err)
	}

	// Rotate token on server and atomically reload via SIGHUP!
	authMu.Lock()
	activeToken.Store("tok-v2")
	authMu.Unlock()
	if err := os.WriteFile(tokPath, []byte("tok-v2\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tok-v2: %v", err)
	}
	_ = os.Chmod(tokPath, 0o600)
	if err := sendSelfSIGHUP(); err != nil {
		t.Fatalf("sendSelfSIGHUP: %v", err)
	}

	waitReload := time.Now().Add(3 * time.Second)
	for !strings.Contains(errBuf.String(), "SIGHUP token reloaded") && time.Now().Before(waitReload) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(errBuf.String(), "SIGHUP token reloaded") {
		t.Fatalf("expected SIGHUP reload confirmation, got stderr=%s", errBuf.String())
	}

	before := validRequests.Load()
	waitTick := time.Now().Add(3 * time.Second)
	for validRequests.Load() <= before && time.Now().Before(waitTick) {
		time.Sleep(20 * time.Millisecond)
	}
	if validRequests.Load() <= before {
		t.Fatalf("expected successful WatchPort requests with reloaded tok-v2")
	}

	// Fail-closed SIGHUP on insecure 0644 token file must keep tok-v2 alive!
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatalf("Chmod 0644: %v", err)
	}
	if err := sendSelfSIGHUP(); err != nil {
		t.Fatalf("sendSelfSIGHUP 2: %v", err)
	}
	waitFail := time.Now().Add(3 * time.Second)
	for !strings.Contains(errBuf.String(), "SIGHUP token reload failed closed") && time.Now().Before(waitFail) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(errBuf.String(), "SIGHUP token reload failed closed") {
		t.Fatalf("expected fail-closed SIGHUP message, got stderr=%s", errBuf.String())
	}
	before2 := validRequests.Load()
	waitTick2 := time.Now().Add(3 * time.Second)
	for validRequests.Load() <= before2 && time.Now().Before(waitTick2) {
		time.Sleep(20 * time.Millisecond)
	}
	if validRequests.Load() <= before2 {
		t.Fatalf("expected prior valid token tok-v2 to keep working after failed SIGHUP reload")
	}

	// Graceful shutdown removes socket and releases exclusive flock.
	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected clean exit code 0, got %d stderr=%s", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for eventumd graceful shutdown")
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %q removed on shutdown, err=%v", sockPath, err)
	}

	// Verify flock released cleanly by opening Store directly.
	st2, err := supervisor.OpenStore(context.Background(), dbPath, supervisor.StoreOptions{})
	if err != nil {
		t.Fatalf("OpenStore after daemon shutdown: %v", err)
	}
	var readyLine map[string]any
	if err := json.Unmarshal([]byte(strings.Split(strings.TrimSpace(outBuf.String()), "\n")[0]), &readyLine); err != nil || readyLine["status"] != "serving" {
		t.Fatalf("unexpected ready stdout line: %s err=%v", outBuf.String(), err)
	}
	_ = st2.Close()
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

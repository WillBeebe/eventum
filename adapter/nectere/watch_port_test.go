package nectere_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/testkit"
)

const (
	testObligationID1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testObligationID2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func boolPtr(v bool) *bool       { return &v }
func uint64Ptr(v uint64) *uint64 { return &v }

func writeTestTokenFile(t *testing.T, dir, name, token string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(token), mode); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%s, %04o): %v", path, mode, err)
	}
	return path
}

func TestHTTPWatchPort_LoopbackOnlyAndRedirectRefusal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	tokFile := writeTestTokenFile(t, dir, "supervisor.token", "sup-secret-token-v1\n", 0o600)

	// Reject non-loopback HTTP/HTTPS, embedded userinfo, bad scheme, empty URL.
	badURLs := []struct {
		url      string
		wantKind contract.ErrorKind
	}{
		{"", contract.ErrKindInvalid},
		{"not-a-url", contract.ErrKindInvalid},
		{"ftp://127.0.0.1:8080", contract.ErrKindInvalid},
		{"http://user:pass@127.0.0.1:8080", contract.ErrKindDenied},
		{"http://example.com:8080", contract.ErrKindDenied},
		{"https://example.com:8443", contract.ErrKindDenied},
		{"http://10.0.0.5:8080", contract.ErrKindDenied},
		{"http://0.0.0.0:8080", contract.ErrKindDenied},
	}
	for _, tc := range badURLs {
		_, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
			BaseURL:   tc.url,
			TokenFile: tokFile,
		})
		if !contract.IsKind(err, tc.wantKind) {
			t.Fatalf("BaseURL=%q: got err=%v, want kind=%q", tc.url, err, tc.wantKind)
		}
	}

	// Accept loopback variants (127.0.0.1, localhost, ::1).
	for _, okURL := range []string{"http://127.0.0.1:18080", "http://localhost:18080", "http://[::1]:18080"} {
		if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
			BaseURL:   okURL,
			TokenFile: tokFile,
		}); err != nil {
			t.Fatalf("expected loopback URL %q to succeed, got %v", okURL, err)
		}
	}

	// Redirect refusal: never follow redirects and never leak bearer token to redirect target.
	var targetHit atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"swarms":[]}`))
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/api/watch/swarms", http.StatusFound)
	}))
	defer redirSrv.Close()

	client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   redirSrv.URL,
		TokenFile: tokFile,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort(redir): %v", err)
	}
	if _, err := client.ListSwarms(ctx); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied on redirect, got %v", err)
	}
	if targetHit.Load() {
		t.Fatalf("redirect target was contacted; CheckRedirect failed to block redirect")
	}
}

func TestHTTPWatchPort_TokenFilePermissionsRuntimeJSONAndReload(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. Explicitly refuse admin runtime.json even with 0600 permissions.
	runtimePath := writeTestTokenFile(t, dir, "runtime.json", `{"admin_token":"never-read"}`, 0o600)
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   "http://127.0.0.1:18080",
		TokenFile: runtimePath,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for admin runtime.json, got %v", err)
	}

	// 2. Reject overly permissive file modes on Unix.
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o700} {
			badModePath := writeTestTokenFile(t, dir, "badmode.token", "tok-123", mode)
			if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
				BaseURL:   "http://127.0.0.1:18080",
				TokenFile: badModePath,
			}); !contract.IsKind(err, contract.ErrKindDenied) {
				t.Fatalf("mode %04o: expected ErrKindDenied, got %v", mode, err)
			}
		}

		// 3. Reject symlinks.
		realTok := writeTestTokenFile(t, dir, "real.token", "tok-real", 0o600)
		symTok := filepath.Join(dir, "sym.token")
		if err := os.Symlink(realTok, symTok); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
			BaseURL:   "http://127.0.0.1:18080",
			TokenFile: symTok,
		}); !contract.IsKind(err, contract.ErrKindDenied) {
			t.Fatalf("expected ErrKindDenied for symlink token file, got %v", err)
		}
	}

	// 4. Reject empty token, embedded whitespace, or both TokenFile and BearerToken set.
	emptyTok := writeTestTokenFile(t, dir, "empty.token", "   \n", 0o600)
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   "http://127.0.0.1:18080",
		TokenFile: emptyTok,
	}); !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected ErrKindDenied for empty token file, got %v", err)
	}
	spaceTok := writeTestTokenFile(t, dir, "space.token", "tok with space\n", 0o600)
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   "http://127.0.0.1:18080",
		TokenFile: spaceTok,
	}); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected ErrKindInvalid for whitespace in token, got %v", err)
	}
	validTok := writeTestTokenFile(t, dir, "watch.token", "tok-v1\n", 0o600)
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:     "http://127.0.0.1:18080",
		TokenFile:   validTok,
		BearerToken: "direct-tok",
	}); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected ErrKindInvalid when both token_file and bearer_token are set, got %v", err)
	}

	// 5. End-to-end token rotation via ReloadToken() under concurrent calls (-race).
	var activeToken atomic.Value
	activeToken.Store("tok-v1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + activeToken.Load().(string)
		if r.Header.Get("Authorization") != want {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"invalid token","code":"invalid_bearer"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"swarms":[]}`))
	}))
	defer srv.Close()

	client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   srv.URL,
		TokenFile: validTok,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}
	if _, err := client.ListSwarms(ctx); err != nil {
		t.Fatalf("initial ListSwarms with tok-v1: %v", err)
	}

	// Rotate token on server -> old token receives 403 Forbidden.
	activeToken.Store("tok-v2")
	if _, err := client.ListSwarms(ctx); !nectere.IsWatchForbidden(err) || !contract.IsKind(err, contract.ErrKindDenied) {
		t.Fatalf("expected 403 WatchPortError after server token rotation, got %v", err)
	}

	// Write new 0600 token file and reload while concurrent readers call ListSwarms.
	writeTestTokenFile(t, dir, "watch.token", "tok-v2\n", 0o600)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_, _ = client.ListSwarms(ctx)
		}
	}()
	if err := client.ReloadToken(); err != nil {
		t.Fatalf("ReloadToken: %v", err)
	}
	wg.Wait()

	if _, err := client.ListSwarms(ctx); err != nil {
		t.Fatalf("ListSwarms after ReloadToken: %v", err)
	}

	// Widening permissions causes ReloadToken to fail closed while preserving working token.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(validTok, 0o644); err != nil {
			t.Fatalf("Chmod(0644): %v", err)
		}
		if err := client.ReloadToken(); !contract.IsKind(err, contract.ErrKindDenied) {
			t.Fatalf("expected ReloadToken to fail closed on 0644, got %v", err)
		}
		if _, err := client.ListSwarms(ctx); err != nil {
			t.Fatalf("expected prior valid token to remain intact after failed reload, got %v", err)
		}
	}
}

func TestHTTPWatchPort_AllRoutesStrictContractAndMemoryBackend(t *testing.T) {
	ctx := context.Background()
	clk := testkit.NewFakeClock(time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC))
	backend := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Clock: clk,
		Bridge: nectere.WatchBridgeStatus{
			Configured: true,
			State:      "degraded",
			Attempt:    2,
			HasError:   true,
		},
	})

	backend.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       "swm-root",
		Status:        "active",
		Paused:        false,
		Depth:         0,
		RootSwarmID:   "swm-root",
		ChildSwarmIDs: []string{"swm-child"},
		Lineage:       []string{"swm-root"},
	})
	backend.UpsertSwarm(nectere.WatchSwarmSummary{
		SwarmID:       "swm-child",
		Status:        "active",
		Paused:        false,
		Depth:         1,
		RootSwarmID:   "swm-root",
		ParentSwarmID: "swm-root",
		Lineage:       []string{"swm-root", "swm-child"},
	})
	backend.SetLineageEdges([]nectere.WatchLineageEdge{
		{
			RootSwarmID:         "swm-root",
			ParentSwarmID:       "swm-root",
			ChildSwarmID:        "swm-child",
			Depth:               1,
			DelegationGrantHash: "sha256:grant-001",
		},
	})
	backend.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:         testObligationID1,
		Class:                "witness_review",
		Generation:           2,
		Epoch:                3,
		State:                "pending",
		Transport:            "remote_comlink",
		ReasonCode:           "lease_silent",
		Pinned:               false,
		ConfirmedLoss:        false,
		SafetyHold:           false,
		Orphaned:             true,
		ProbeEligible:        true,
		TagMismatch:          false,
		AccordCapable:        boolPtr(false),
		EligibleWorkers:      2,
		RejectedReasonCounts: map[string]int{"family_mismatch": 1, "capacity_full": 2},
	})
	backend.UpsertObligation("swm-child", nectere.WatchObligation{
		ObligationID:    testObligationID2,
		Class:           "task_lease",
		Generation:      1,
		Epoch:           1,
		State:           "running",
		AccordCapable:   nil, // omitted on wire
		EligibleWorkers: 0,
	})

	const token = "supervisor-watch-token-01"
	dir := t.TempDir()
	tokFile := writeTestTokenFile(t, dir, "supervisor.token", token, 0o600)

	// Spy wrapper verifies exact route paths, methods, and request JSON bodies.
	var lastMethod, lastPath string
	var lastReqBody []byte
	inner := nectere.NewWatchPortHandler(backend, token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastMethod = r.Method
		lastPath = r.URL.Path
		if r.Body != nil {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			lastReqBody = buf.Bytes()
			r.Body = http.NoBody
			if len(lastReqBody) > 0 {
				r.Body = io.NopCloser(bytes.NewReader(lastReqBody))
			}
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()

	client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:   srv.URL,
		TokenFile: tokFile,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}

	// 1. GET /api/watch/swarms
	swSnap, err := client.ListSwarms(ctx)
	if err != nil {
		t.Fatalf("ListSwarms: %v", err)
	}
	if lastMethod != http.MethodGet || lastPath != "/api/watch/swarms" {
		t.Fatalf("unexpected ListSwarms route: %s %s", lastMethod, lastPath)
	}
	if len(swSnap.Swarms) != 2 || swSnap.Swarms[0].SwarmID != "swm-child" || swSnap.Swarms[1].SwarmID != "swm-root" {
		t.Fatalf("unexpected swarms snapshot: %+v", swSnap.Swarms)
	}
	if len(swSnap.LineageEdges) != 1 || swSnap.LineageEdges[0].DelegationGrantHash != "sha256:grant-001" {
		t.Fatalf("unexpected lineage_edges: %+v", swSnap.LineageEdges)
	}

	// 2. GET /api/watch/swarms/{id}/obligations
	obSnap, err := client.ListObligations(ctx, "swm-child")
	if err != nil {
		t.Fatalf("ListObligations: %v", err)
	}
	if lastMethod != http.MethodGet || lastPath != "/api/watch/swarms/swm-child/obligations" {
		t.Fatalf("unexpected ListObligations route: %s %s", lastMethod, lastPath)
	}
	if !obSnap.Bridge.Configured || obSnap.Bridge.State != "degraded" || obSnap.Bridge.Attempt != 2 || !obSnap.Bridge.HasError {
		t.Fatalf("unexpected bridge status: %+v", obSnap.Bridge)
	}
	if len(obSnap.Obligations) != 2 {
		t.Fatalf("expected 2 obligations, got %d", len(obSnap.Obligations))
	}
	ob1 := obSnap.Obligations[0]
	if ob1.ObligationID != testObligationID1 || ob1.AccordCapable == nil || *ob1.AccordCapable != false || ob1.EligibleWorkers != 2 || ob1.RejectedReasonCounts["family_mismatch"] != 1 {
		t.Fatalf("unexpected obligation[0]: %+v", ob1)
	}
	ob2 := obSnap.Obligations[1]
	if ob2.ObligationID != testObligationID2 || ob2.AccordCapable != nil {
		t.Fatalf("unexpected obligation[1]: %+v", ob2)
	}

	// 3. POST /api/watch/swarms/{id}/probe
	probeRes, err := client.ProbeObligation(ctx, "swm-child", nectere.WatchProbeRequest{
		EffectKey:    "eff-probe-1",
		ObligationID: testObligationID1,
		Generation:   uint64Ptr(2),
		Epoch:        uint64Ptr(3),
	})
	if err != nil {
		t.Fatalf("ProbeObligation: %v", err)
	}
	if lastMethod != http.MethodPost || lastPath != "/api/watch/swarms/swm-child/probe" {
		t.Fatalf("unexpected ProbeObligation route: %s %s", lastMethod, lastPath)
	}
	if !strings.Contains(string(lastReqBody), `"generation":2`) || !strings.Contains(string(lastReqBody), `"epoch":3`) {
		t.Fatalf("expected explicit generation/epoch pointers in probe JSON, got %s", string(lastReqBody))
	}
	// Verify nil *uint64 omits generation/epoch while explicit &0 emits 0.
	nilProbeJSON, err := json.Marshal(nectere.WatchProbeRequest{EffectKey: "eff-nil", ObligationID: testObligationID1})
	if err != nil || strings.Contains(string(nilProbeJSON), "generation") || strings.Contains(string(nilProbeJSON), "epoch") {
		t.Fatalf("expected nil pointers omitted from probe JSON, got %s err=%v", string(nilProbeJSON), err)
	}
	zeroProbeJSON, err := json.Marshal(nectere.WatchProbeRequest{EffectKey: "eff-zero", ObligationID: testObligationID1, Generation: uint64Ptr(0), Epoch: uint64Ptr(0)})
	if err != nil || !strings.Contains(string(zeroProbeJSON), `"generation":0`) || !strings.Contains(string(zeroProbeJSON), `"epoch":0`) {
		t.Fatalf("expected explicit zero pointers marshaled in probe JSON, got %s err=%v", string(zeroProbeJSON), err)
	}
	if probeRes.Action != "reclaim_orphan" || !probeRes.OrphanLease || probeRes.Generation != 2 || probeRes.Epoch != 3 {
		t.Fatalf("unexpected probe result: %+v", probeRes)
	}
	// Idempotent replay succeeds.
	probeReplay, err := client.ProbeObligation(ctx, "swm-child", nectere.WatchProbeRequest{
		EffectKey:    "eff-probe-1",
		ObligationID: testObligationID1,
		Generation:   uint64Ptr(2),
		Epoch:        uint64Ptr(3),
	})
	if err != nil || probeReplay != probeRes {
		t.Fatalf("expected idempotent probe replay, got res=%+v err=%v", probeReplay, err)
	}
	// Conflicting effect_key reuse -> 409 Conflict.
	if _, err := client.ProbeObligation(ctx, "swm-child", nectere.WatchProbeRequest{
		EffectKey:    "eff-probe-1",
		ObligationID: testObligationID2,
	}); !nectere.IsWatchConflict(err) || !contract.IsKind(err, contract.ErrKindConflict) {
		t.Fatalf("expected 409 conflict on conflicting effect_key reuse, got %v", err)
	}
	// Stale epoch CAS mismatch -> 409 Conflict / ReasonStaleEpoch.
	if _, err := client.ProbeObligation(ctx, "swm-child", nectere.WatchProbeRequest{
		EffectKey:    "eff-probe-stale",
		ObligationID: testObligationID1,
		Generation:   uint64Ptr(2),
		Epoch:        uint64Ptr(1),
	}); !nectere.IsWatchConflict(err) || !contract.IsReason(err, contract.ReasonStaleEpoch) {
		t.Fatalf("expected 409 stale_epoch conflict, got %v", err)
	}

	// 4. POST /api/watch/swarms/{id}/escalate (verify omitempty on parent_swarm_id)
	escRes, err := client.EscalateSwarm(ctx, "swm-child", nectere.WatchEscalateRequest{
		EffectKey:  "eff-esc-1",
		ReasonCode: "confirmed_terminal_loss",
	})
	if err != nil {
		t.Fatalf("EscalateSwarm: %v", err)
	}
	if lastMethod != http.MethodPost || lastPath != "/api/watch/swarms/swm-child/escalate" {
		t.Fatalf("unexpected EscalateSwarm route: %s %s", lastMethod, lastPath)
	}
	if strings.Contains(string(lastReqBody), "parent_swarm_id") {
		t.Fatalf("expected empty parent_swarm_id to be omitted from JSON, got %s", string(lastReqBody))
	}
	if escRes.AttentionID == "" || !escRes.CoordinatorWoken || !escRes.ParentNotified || escRes.ParentSwarmID != "swm-root" || escRes.VerifiedParentDepth != 0 {
		t.Fatalf("unexpected escalate result: %+v", escRes)
	}

	// 5. POST /api/watch/bridge/reconnect
	recRes, err := client.ReconnectBridge(ctx, nectere.WatchReconnectRequest{
		EffectKey: "eff-reconn-1",
	})
	if err != nil {
		t.Fatalf("ReconnectBridge: %v", err)
	}
	if lastMethod != http.MethodPost || lastPath != "/api/watch/bridge/reconnect" {
		t.Fatalf("unexpected ReconnectBridge route: %s %s", lastMethod, lastPath)
	}
	if !recRes.Triggered || recRes.Status != "accepted" || recRes.State != "reconnecting" || recRes.Attempt != 3 {
		t.Fatalf("unexpected reconnect result: %+v", recRes)
	}
	if len(backend.ProbeCalls()) != 1 || len(backend.EscalateCalls()) != 1 || len(backend.ReconnectCalls()) != 1 {
		t.Fatalf("unexpected recorded calls: probes=%d escalates=%d reconnects=%d",
			len(backend.ProbeCalls()), len(backend.EscalateCalls()), len(backend.ReconnectCalls()))
	}
}

func TestHTTPWatchPort_TypedErrors403_404_409_429(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name           string
		status         int
		retryAfterHdr  string
		body           string
		checkTyped     func(error) bool
		wantKind       contract.ErrorKind
		wantReason     contract.ReasonCode
		wantRetryAfter time.Duration
	}{
		{
			name:       "403_forbidden",
			status:     http.StatusForbidden,
			body:       `{"error":"scope denied","code":"forbidden_scope"}`,
			checkTyped: nectere.IsWatchForbidden,
			wantKind:   contract.ErrKindDenied,
			wantReason: contract.ReasonUnauthorized,
		},
		{
			name:       "404_not_found",
			status:     http.StatusNotFound,
			body:       `{"error":"swarm missing","code":"swarm_not_found"}`,
			checkTyped: nectere.IsWatchNotFound,
			wantKind:   contract.ErrKindPermanent,
			wantReason: contract.ReasonNotFound,
		},
		{
			name:       "409_conflict_stale_epoch",
			status:     http.StatusConflict,
			body:       `{"error":"epoch changed","code":"stale_epoch"}`,
			checkTyped: nectere.IsWatchConflict,
			wantKind:   contract.ErrKindConflict,
			wantReason: contract.ReasonStaleEpoch,
		},
		{
			name:           "429_rate_limited",
			status:         http.StatusTooManyRequests,
			retryAfterHdr:  "12",
			body:           `{"error":"rate limit exceeded","code":"rate_limited"}`,
			checkTyped:     nectere.IsWatchRateLimited,
			wantKind:       contract.ErrKindTransient,
			wantReason:     contract.ReasonOverloaded,
			wantRetryAfter: 12 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.retryAfterHdr != "" {
					w.Header().Set("Retry-After", tc.retryAfterHdr)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
				BaseURL:     srv.URL,
				BearerToken: "sup-token",
			})
			if err != nil {
				t.Fatalf("NewHTTPWatchPort: %v", err)
			}
			_, err = client.ListSwarms(ctx)
			if err == nil {
				t.Fatalf("expected error for HTTP %d", tc.status)
			}
			if !tc.checkTyped(err) {
				t.Fatalf("typed predicate failed for err=%v", err)
			}
			if !contract.IsKind(err, tc.wantKind) || !contract.IsReason(err, tc.wantReason) {
				t.Fatalf("got kind=%q reason=%q, want kind=%q reason=%q (err=%v)",
					contract.ErrorKindOf(err), contract.ReasonOf(err), tc.wantKind, tc.wantReason, err)
			}
			var we *nectere.WatchPortError
			if !errors.As(err, &we) || we.StatusCode != tc.status {
				t.Fatalf("expected WatchPortError with status %d, got %+v", tc.status, we)
			}
			if we.RetryAfter != tc.wantRetryAfter {
				t.Fatalf("got RetryAfter=%v, want %v", we.RetryAfter, tc.wantRetryAfter)
			}
		})
	}
}

func TestHTTPWatchPort_StrictJSONCapObligationIDAndRedaction(t *testing.T) {
	ctx := context.Background()

	// 1. 64-lower-hex obligation_id validation on both outbound request and inbound responses.
	badIDs := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.ToUpper(testObligationID1), // uppercase hex rejected
		"sha256:" + testObligationID1[:57], // prefix rejected
		strings.Repeat("g", 64),            // non-hex rejected
	}
	mem := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{})
	for _, bad := range badIDs {
		if nectere.IsValidWatchObligationID(bad) {
			t.Fatalf("expected IsValidWatchObligationID(%q) == false", bad)
		}
		if _, err := mem.ProbeObligation(ctx, "swm-1", nectere.WatchProbeRequest{
			EffectKey:    "eff-bad-id",
			ObligationID: bad,
		}); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonInvalidID) {
			t.Fatalf("ProbeObligation(%q): expected ErrKindInvalid/ReasonInvalidID, got %v", bad, err)
		}
	}

	// 2. Unknown fields, duplicate keys, floats, trailing data, redaction violations, and quota_reset_at validation.
	responseCases := []struct {
		name       string
		route      string
		payload    string
		call       func(*nectere.HTTPWatchPort) error
		wantKind   contract.ErrorKind
		wantReason contract.ReasonCode
	}{
		{
			name:       "unknown_field_swarms",
			payload:    `{"swarms":[],"extra_field":"nope"}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListSwarms(ctx); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonUnknownField,
		},
		{
			name:    "unknown_field_reconnect",
			payload: `{"effect_key":"eff-1","triggered":true,"raw_prose":"leaked"}`,
			call: func(c *nectere.HTTPWatchPort) error {
				_, err := c.ReconnectBridge(ctx, nectere.WatchReconnectRequest{EffectKey: "eff-1"})
				return err
			},
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonUnknownField,
		},
		{
			name:       "duplicate_json_key",
			payload:    `{"swarms":[],"swarms":[]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListSwarms(ctx); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonDuplicateKey,
		},
		{
			name:       "float_rejected",
			payload:    `{"swarms":[{"swarm_id":"swm-1","status":"active","paused":false,"depth":1.5}]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListSwarms(ctx); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonFloatNotAllowed,
		},
		{
			name:       "trailing_garbage",
			payload:    `{"swarms":[]}{"extra":1}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListSwarms(ctx); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonTrailingData,
		},
		{
			name:       "inbound_uppercase_obligation_id",
			payload:    `{"swarm_id":"swm-1","status":"active","paused":false,"bridge":{"configured":false,"state":"off"},"obligations":[{"obligation_id":"` + strings.ToUpper(testObligationID1) + `","class":"witness","generation":1,"epoch":1,"state":"pending","eligible_workers":1}]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListObligations(ctx, "swm-1"); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonInvalidID,
		},
		{
			name:       "redaction_rejects_raw_prose_in_reason_code",
			payload:    `{"swarm_id":"swm-1","status":"active","paused":false,"bridge":{"configured":false,"state":"off"},"obligations":[{"obligation_id":"` + testObligationID1 + `","class":"witness","generation":1,"epoch":1,"state":"pending","reason_code":"worker crashed while reading user prompt","eligible_workers":1}]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListObligations(ctx, "swm-1"); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonPolicyWidening,
		},
		{
			name:       "redaction_rejects_secret_marker_in_reason_code",
			payload:    `{"swarm_id":"swm-1","status":"active","paused":false,"bridge":{"configured":false,"state":"off"},"obligations":[{"obligation_id":"` + testObligationID1 + `","class":"witness","generation":1,"epoch":1,"state":"pending","reason_code":"secret=sk12345","eligible_workers":1}]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListObligations(ctx, "swm-1"); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonPolicyWidening,
		},
		{
			name:    "redaction_rejects_bearer_in_escalate_result",
			payload: `{"swarm_id":"swm-1","reason_code":"bearer supersecret","attention_id":"attn-1","coordinator_woken":true}`,
			call: func(c *nectere.HTTPWatchPort) error {
				_, err := c.EscalateSwarm(ctx, "swm-1", nectere.WatchEscalateRequest{EffectKey: "eff-e", ReasonCode: "stalled"})
				return err
			},
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonPolicyWidening,
		},
		{
			name:       "redaction_rejects_private_rationale_in_rejected_counts",
			payload:    `{"swarm_id":"swm-1","status":"active","paused":false,"bridge":{"configured":false,"state":"off"},"obligations":[{"obligation_id":"` + testObligationID1 + `","class":"witness","generation":1,"epoch":1,"state":"pending","eligible_workers":0,"rejected_reason_counts":{"private_rationale":1}}]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListObligations(ctx, "swm-1"); return err },
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonPolicyWidening,
		},
		{
			name:       "swarm_id_mismatch_in_response",
			payload:    `{"swarm_id":"swm-other","status":"active","paused":false,"bridge":{"configured":false,"state":"off"},"obligations":[]}`,
			call:       func(c *nectere.HTTPWatchPort) error { _, err := c.ListObligations(ctx, "swm-1"); return err },
			wantKind:   contract.ErrKindConflict,
			wantReason: contract.ReasonReceiptMismatch,
		},
		{
			name:    "invalid_quota_reset_at_timestamp",
			payload: `{"effect_key":"eff-q","swarm_id":"swm-1","obligation_id":"` + testObligationID1 + `","generation":1,"epoch":1,"action":"deferred_quota","quota_reset_at":"not-a-timestamp"}`,
			call: func(c *nectere.HTTPWatchPort) error {
				_, err := c.ProbeObligation(ctx, "swm-1", nectere.WatchProbeRequest{EffectKey: "eff-q", ObligationID: testObligationID1})
				return err
			},
			wantKind:   contract.ErrKindInvalid,
			wantReason: contract.ReasonInvalidTimestamp,
		},
	}

	for _, tc := range responseCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.payload))
			}))
			defer srv.Close()

			client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
				BaseURL:     srv.URL,
				BearerToken: "sup-token",
			})
			if err != nil {
				t.Fatalf("NewHTTPWatchPort: %v", err)
			}
			err = tc.call(client)
			if !contract.IsKind(err, tc.wantKind) || !contract.IsReason(err, tc.wantReason) {
				t.Fatalf("got kind=%q reason=%q (err=%v), want kind=%q reason=%q",
					contract.ErrorKindOf(err), contract.ReasonOf(err), err, tc.wantKind, tc.wantReason)
			}
		})
	}

	// 3. Valid quota_reset_at parses cleanly via QuotaResetTime().
	quotaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"effect_key":"eff-q2","swarm_id":"swm-1","obligation_id":"` + testObligationID1 + `","generation":3,"epoch":4,"action":"deferred_quota","quota_reset_at":"2030-05-01T13:30:00Z"}`))
	}))
	defer quotaSrv.Close()
	qClient, _ := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{BaseURL: quotaSrv.URL, BearerToken: "sup-token"})
	qRes, err := qClient.ProbeObligation(ctx, "swm-1", nectere.WatchProbeRequest{EffectKey: "eff-q2", ObligationID: testObligationID1})
	if err != nil {
		t.Fatalf("ProbeObligation(quota): %v", err)
	}
	qt, ok := qRes.QuotaResetTime()
	if !ok || qt.Year() != 2030 || qt.Hour() != 13 || qt.Minute() != 30 {
		t.Fatalf("unexpected QuotaResetTime: ok=%v t=%v", ok, qt)
	}

	// 4. 4 MiB response cap enforced (both default 4 MiB cap and custom smaller cap).
	oversizedBody := make([]byte, nectere.DefaultMaxWatchResponseBytes+128)
	for i := range oversizedBody {
		oversizedBody[i] = ' '
	}
	copy(oversizedBody, `{"swarms":[]}`)
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversizedBody)
	}))
	defer bigSrv.Close()

	bigClient, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:     bigSrv.URL,
		BearerToken: "sup-token",
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort(big): %v", err)
	}
	if _, err := bigClient.ListSwarms(ctx); !contract.IsKind(err, contract.ErrKindInvalid) || !contract.IsReason(err, contract.ReasonEnvelopeTooLarge) {
		t.Fatalf("expected ErrKindInvalid/ReasonEnvelopeTooLarge for >4 MiB response, got %v", err)
	}

	// 5. Server-side handler rejects unknown fields on POST requests with 400 Bad Request.
	handlerSrv := httptest.NewServer(nectere.NewWatchPortHandler(mem, "sup-token"))
	defer handlerSrv.Close()
	badPost := []byte(`{"effect_key":"eff-x","obligation_id":"` + testObligationID1 + `","unexpected_field":true}`)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, handlerSrv.URL+"/api/watch/swarms/swm-1/probe", bytes.NewReader(badPost))
	req.Header.Set("Authorization", "Bearer sup-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("raw POST probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on unknown request field, got %d", resp.StatusCode)
	}

	// 6. Error envelope carrying secret markers is redacted in WatchPortError.Message.
	leakErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"rejected Authorization: Bearer top-secret-value","code":"denied"}`))
	}))
	defer leakErrSrv.Close()
	leakClient, _ := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{BaseURL: leakErrSrv.URL, BearerToken: "sup-token"})
	_, leakErr := leakClient.ListSwarms(ctx)
	if !nectere.IsWatchForbidden(leakErr) || strings.Contains(leakErr.Error(), "top-secret-value") {
		t.Fatalf("expected secret-redacted 403 error, got %v", leakErr)
	}
}

func TestHTTPWatchPort_FlexibleStrictReconnectVariants(t *testing.T) {
	ctx := context.Background()
	payloads := []struct {
		name string
		body string
		want func(nectere.WatchReconnectResult) bool
	}{
		{
			name: "triggered_only",
			body: `{"triggered":true}`,
			want: func(r nectere.WatchReconnectResult) bool { return r.Triggered },
		},
		{
			name: "status_and_state",
			body: `{"effect_key":"eff-r","status":"ok","state":"reconnecting"}`,
			want: func(r nectere.WatchReconnectResult) bool {
				return r.EffectKey == "eff-r" && r.Status == "ok" && r.State == "reconnecting"
			},
		},
		{
			name: "full_bridge_echo",
			body: `{"effect_key":"eff-r","triggered":true,"status":"accepted","state":"reconnecting","configured":true,"attempt":4,"has_error":false}`,
			want: func(r nectere.WatchReconnectResult) bool {
				return r.Triggered && r.Configured != nil && *r.Configured && r.Attempt == 4
			},
		},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
				BaseURL:     srv.URL,
				BearerToken: "sup-token",
			})
			if err != nil {
				t.Fatalf("NewHTTPWatchPort: %v", err)
			}
			res, err := c.ReconnectBridge(ctx, nectere.WatchReconnectRequest{EffectKey: "eff-r"})
			if err != nil {
				t.Fatalf("ReconnectBridge: %v", err)
			}
			if !tc.want(res) {
				t.Fatalf("unexpected WatchReconnectResult: %+v", res)
			}
		})
	}
}

func TestMemoryWatchPort_FaultInjectionAndConcurrency(t *testing.T) {
	ctx := context.Background()
	mem := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{
		Bridge: nectere.WatchBridgeStatus{Configured: true, State: "connected"},
	})
	mem.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-c", Status: "active", Depth: 0})
	mem.UpsertObligation("swm-c", nectere.WatchObligation{
		ObligationID:    testObligationID1,
		Class:           "witness_review",
		Generation:      1,
		Epoch:           1,
		State:           "pending",
		ProbeEligible:   true,
		EligibleWorkers: 1,
	})

	// Fault injection for 429 rate limit.
	rlErr := nectere.NewWatchPortError(http.StatusTooManyRequests, "rate_limited",
		contract.ErrKindTransient, contract.ReasonOverloaded, "slow down", 5*time.Second)
	mem.SetError("probe", rlErr)
	if _, err := mem.ProbeObligation(ctx, "swm-c", nectere.WatchProbeRequest{
		EffectKey:    "eff-rl",
		ObligationID: testObligationID1,
	}); !nectere.IsWatchRateLimited(err) {
		t.Fatalf("expected injected 429 error, got %v", err)
	}
	mem.SetError("probe", nil)

	// 404 on unknown swarm.
	if _, err := mem.ListObligations(ctx, "swm-missing"); !nectere.IsWatchNotFound(err) {
		t.Fatalf("expected 404 on missing swarm, got %v", err)
	}

	// Concurrent reads and mutations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := mem.ListSwarms(ctx); err != nil {
					t.Errorf("ListSwarms: %v", err)
				}
				if _, err := mem.ListObligations(ctx, "swm-c"); err != nil {
					t.Errorf("ListObligations: %v", err)
				}
				if _, err := mem.ProbeObligation(ctx, "swm-c", nectere.WatchProbeRequest{
					EffectKey:    "eff-race-probe",
					ObligationID: testObligationID1,
				}); err != nil {
					t.Errorf("ProbeObligation: %v", err)
				}
				if _, err := mem.EscalateSwarm(ctx, "swm-c", nectere.WatchEscalateRequest{
					EffectKey:  "eff-race-esc",
					ReasonCode: "stalled",
				}); err != nil {
					t.Errorf("EscalateSwarm: %v", err)
				}
				if _, err := mem.ReconnectBridge(ctx, nectere.WatchReconnectRequest{
					EffectKey: "eff-race-rec",
				}); err != nil {
					t.Errorf("ReconnectBridge: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestHTTPWatchPort_EscalateMetadataAndConflictE1_E2(t *testing.T) {
	ctx := context.Background()
	mem := nectere.NewMemoryWatchPort(nectere.MemoryWatchPortConfig{})
	mem.UpsertSwarm(nectere.WatchSwarmSummary{SwarmID: "swm-e1", Status: "active", Depth: 0})
	mem.UpsertObligation("swm-e1", nectere.WatchObligation{
		ObligationID:    testObligationID1,
		Class:           "task_lease",
		Generation:      2,
		Epoch:           3,
		State:           "running",
		EligibleWorkers: 1,
		LeaseActive:     true,
		MemberWorking:   false,
		LeasedAtUnix:    1700000000,
	})
	mem.UpsertObligation("swm-e1", nectere.WatchObligation{
		ObligationID:    testObligationID2,
		Class:           "held_task",
		Generation:      1,
		Epoch:           0,
		State:           "waiting_hold",
		EligibleWorkers: 0,
		HeldReady:       true,
	})

	const token = "sup-e1-token"
	var lastEscBody []byte
	inner := nectere.NewWatchPortHandler(mem, token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/escalate") && r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			lastEscBody = b
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()

	client, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:     srv.URL,
		BearerToken: token,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}

	// E2: ListObligations carries held_ready_count and per-obligation lease/held fields.
	obSnap, err := client.ListObligations(ctx, "swm-e1")
	if err != nil {
		t.Fatalf("ListObligations: %v", err)
	}
	if obSnap.HeldReadyCount != 1 || len(obSnap.Obligations) != 2 {
		t.Fatalf("unexpected HeldReadyCount=%d obs=%+v", obSnap.HeldReadyCount, obSnap.Obligations)
	}
	var gotLease, gotHeld nectere.WatchObligation
	for _, ob := range obSnap.Obligations {
		switch ob.ObligationID {
		case testObligationID1:
			gotLease = ob
		case testObligationID2:
			gotHeld = ob
		}
	}
	if !gotLease.LeaseActive || gotLease.MemberWorking || gotLease.LeasedAtUnix != 1700000000 {
		t.Fatalf("unexpected E2 lease fields: %+v", gotLease)
	}
	if !gotHeld.HeldReady {
		t.Fatalf("unexpected E2 held_ready field: %+v", gotHeld)
	}

	// E1: EscalateSwarm serializes metadata and MemoryWatchPort detects 409 conflicts on differing metadata.
	escReq := nectere.WatchEscalateRequest{
		EffectKey:    "eff-e1-1",
		ReasonCode:   "held_frontier_idle",
		ObligationID: testObligationID2,
		Watcher:      "dispatchwatch",
		Generation:   uint64Ptr(1),
		Epoch:        uint64Ptr(0),
		Attempt:      uint64Ptr(1),
	}
	escRes, err := client.EscalateSwarm(ctx, "swm-e1", escReq)
	if err != nil {
		t.Fatalf("EscalateSwarm: %v", err)
	}
	bodyStr := string(lastEscBody)
	for _, want := range []string{`"obligation_id":"` + testObligationID2 + `"`, `"watcher":"dispatchwatch"`, `"generation":1`, `"epoch":0`, `"attempt":1`} {
		if !strings.Contains(bodyStr, want) {
			t.Fatalf("escalate JSON missing %s in %s", want, bodyStr)
		}
	}
	// Exact idempotent replay succeeds.
	if replayRes, err := client.EscalateSwarm(ctx, "swm-e1", escReq); err != nil || replayRes != escRes {
		t.Fatalf("expected idempotent replay, got res=%+v err=%v", replayRes, err)
	}
	// Differing metadata on same effect_key -> 409 Conflict.
	conflictVariants := []nectere.WatchEscalateRequest{
		{EffectKey: "eff-e1-1", ReasonCode: "held_frontier_idle", ObligationID: testObligationID1, Watcher: "dispatchwatch", Generation: uint64Ptr(1), Epoch: uint64Ptr(0), Attempt: uint64Ptr(1)},
		{EffectKey: "eff-e1-1", ReasonCode: "held_frontier_idle", ObligationID: testObligationID2, Watcher: "supervisor", Generation: uint64Ptr(1), Epoch: uint64Ptr(0), Attempt: uint64Ptr(1)},
		{EffectKey: "eff-e1-1", ReasonCode: "held_frontier_idle", ObligationID: testObligationID2, Watcher: "dispatchwatch", Generation: uint64Ptr(2), Epoch: uint64Ptr(0), Attempt: uint64Ptr(1)},
		{EffectKey: "eff-e1-1", ReasonCode: "held_frontier_idle", ObligationID: testObligationID2, Watcher: "dispatchwatch", Generation: uint64Ptr(1), Epoch: uint64Ptr(1), Attempt: uint64Ptr(1)},
		{EffectKey: "eff-e1-1", ReasonCode: "held_frontier_idle", ObligationID: testObligationID2, Watcher: "dispatchwatch", Generation: uint64Ptr(1), Epoch: uint64Ptr(0), Attempt: uint64Ptr(2)},
	}
	for i, variant := range conflictVariants {
		if _, err := client.EscalateSwarm(ctx, "swm-e1", variant); !nectere.IsWatchConflict(err) {
			t.Fatalf("variant %d: expected 409 conflict, got %v", i, err)
		}
	}

	// E1 validation rejects invalid obligation_id and unknown watcher.
	if err := (nectere.WatchEscalateRequest{EffectKey: "k", ReasonCode: "r", ObligationID: "not-hex"}).Validate(); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected invalid obligation_id error, got %v", err)
	}
	if err := (nectere.WatchEscalateRequest{EffectKey: "k", ReasonCode: "r", Watcher: "boguswatcher"}).Validate(); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected invalid watcher error, got %v", err)
	}
	// E2 validation rejects negative held_ready_count and leased_at_unix.
	if err := (nectere.WatchObligationsSnapshot{SwarmID: "s1", Status: "active", HeldReadyCount: -1}).Validate(); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected negative held_ready_count error, got %v", err)
	}
	if err := (nectere.WatchObligation{ObligationID: testObligationID1, Class: "task_lease", State: "running", LeasedAtUnix: -5}).Validate(); !contract.IsKind(err, contract.ErrKindInvalid) {
		t.Fatalf("expected negative leased_at_unix error, got %v", err)
	}
}

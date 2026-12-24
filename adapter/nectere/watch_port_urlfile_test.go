package nectere_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
)

func TestHTTPWatchPort_URLFileReloadAndRejections(t *testing.T) {
	ctx := context.Background()
	tok := strings.Repeat("a", 64)
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "supervisor.token")
	if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var hits1, hits2 atomic.Int32
	srvHandler := func(counter *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"swarms":[]}`))
		})
	}
	s1 := httptest.NewServer(srvHandler(&hits1))
	defer s1.Close()
	s2 := httptest.NewServer(srvHandler(&hits2))
	defer s2.Close()

	// Reject runtime.json, symlink, loose perms, and mutual exclusion with BaseURL.
	rtFile := filepath.Join(tmp, "runtime.json")
	if err := os.WriteFile(rtFile, []byte(s1.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{URLFile: rtFile, TokenFile: tokFile}); err == nil {
		t.Fatal("expected runtime.json URLFile to be rejected")
	}

	urlFile := filepath.Join(tmp, "supervisor.url")
	if err := os.WriteFile(urlFile, []byte(s1.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{BaseURL: s1.URL, URLFile: urlFile, TokenFile: tokFile}); err == nil {
		t.Fatal("expected BaseURL + URLFile together to be rejected")
	}
	if runtime.GOOS != "windows" {
		sym := filepath.Join(tmp, "link.url")
		if err := os.Symlink(urlFile, sym); err != nil {
			t.Fatal(err)
		}
		if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{URLFile: sym, TokenFile: tokFile}); err == nil {
			t.Fatal("expected symlink URLFile to be rejected")
		}
		loose := filepath.Join(tmp, "loose.url")
		if err := os.WriteFile(loose, []byte(s1.URL+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{URLFile: loose, TokenFile: tokFile}); err == nil {
			t.Fatal("expected 0644 URLFile to be rejected")
		}
	}

	port, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{URLFile: urlFile, TokenFile: tokFile})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}
	if _, err := port.ListSwarms(ctx); err != nil {
		t.Fatalf("ListSwarms s1: %v", err)
	}
	if hits1.Load() != 1 || hits2.Load() != 0 {
		t.Fatalf("hits after s1 = (%d,%d), want (1,0)", hits1.Load(), hits2.Load())
	}

	// Atomically rotate supervisor.url to s2 and bump mtime.
	if err := os.WriteFile(urlFile, []byte(s2.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(urlFile, future, future)

	if _, err := port.ListSwarms(ctx); err != nil {
		t.Fatalf("ListSwarms s2: %v", err)
	}
	if hits1.Load() != 1 || hits2.Load() != 1 {
		t.Fatalf("hits after rotation = (%d,%d), want (1,1)", hits1.Load(), hits2.Load())
	}
}

func TestHTTPWatchPort_ClientTimeoutReturnsDeadlineExceeded(t *testing.T) {
	tok := strings.Repeat("b", 64)
	done := make(chan struct{})
	defer close(done)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()

	port, err := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
		BaseURL:        slow.URL,
		BearerToken:    tok,
		RequestTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPWatchPort: %v", err)
	}
	_, err = port.ListSwarms(context.Background())
	if !contract.IsReason(err, contract.ReasonDeadlineExceeded) {
		t.Fatalf("expected ReasonDeadlineExceeded on client timeout, got %v", err)
	}
}

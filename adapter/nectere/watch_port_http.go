package nectere

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/eventum/contract"
)

const (
	defaultHTTPWatchTimeout = 15 * time.Second
)

// HTTPWatchPortConfig configures the loopback-only authenticated WatchPort v2.1 HTTP client.
type HTTPWatchPortConfig struct {
	BaseURL          string
	URLFile          string // optional path to 0600 token-free supervisor.url file (never admin runtime.json)
	TokenFile        string // path to 0600 supervisor bearer token file (never admin runtime.json)
	BearerToken      string // optional direct token when TokenFile is empty (for tests)
	HTTPClient       *http.Client
	MaxResponseBytes int64 // defaults to and capped at DefaultMaxWatchResponseBytes (4 MiB)
	RequestTimeout   time.Duration
}

// HTTPWatchPort implements WatchPort over a loopback-only authenticated HTTP endpoint.
type HTTPWatchPort struct {
	baseURL          *url.URL
	urlFile          string
	urlModTime       time.Time
	urlSize          int64
	tokenFile        string
	tokenMu          sync.RWMutex
	bearerToken      string
	httpClient       *http.Client
	maxResponseBytes int64
}

var _ WatchPort = (*HTTPWatchPort)(nil)

type watchErrorEnvelope struct {
	Error             string              `json:"error"`
	Code              string              `json:"code,omitempty"`
	Kind              contract.ErrorKind  `json:"kind,omitempty"`
	Reason            contract.ReasonCode `json:"reason,omitempty"`
	ReasonCode        string              `json:"reason_code,omitempty"`
	RetryAfterSeconds int                 `json:"retry_after_seconds,omitempty"`
}

// NewHTTPWatchPort validates config and builds a loopback-only HTTPWatchPort that
// fails closed on non-loopback hosts, embedded URL credentials, redirects,
// admin runtime.json paths, or overly permissive token file modes.
func NewHTTPWatchPort(cfg HTTPWatchPortConfig) (*HTTPWatchPort, error) {
	rawURL := strings.TrimSpace(cfg.BaseURL)
	urlFile := strings.TrimSpace(cfg.URLFile)
	if rawURL != "" && urlFile != "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"watch port accepts either base_url or url_file, not both")
	}
	var (
		u          *url.URL
		urlModTime time.Time
		urlSize    int64
		err        error
	)
	if urlFile != "" {
		u, urlModTime, urlSize, err = readWatchURLFile(urlFile)
		if err != nil {
			return nil, err
		}
	} else {
		u, err = parseWatchBaseURL(rawURL)
		if err != nil {
			return nil, err
		}
	}

	tokenFile := strings.TrimSpace(cfg.TokenFile)
	directToken := strings.TrimSpace(cfg.BearerToken)
	if tokenFile != "" && directToken != "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"watch port accepts either token_file or bearer_token, not both")
	}

	var token string
	if tokenFile != "" {
		loaded, err := readWatchTokenFile(tokenFile)
		if err != nil {
			return nil, err
		}
		token = loaded
	} else {
		if directToken == "" {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				"watch port supervisor bearer token or token_file is required")
		}
		if err := validateWatchBearerToken(directToken); err != nil {
			return nil, err
		}
		token = directToken
	}

	maxBytes := cfg.MaxResponseBytes
	if maxBytes <= 0 || maxBytes > DefaultMaxWatchResponseBytes {
		maxBytes = DefaultMaxWatchResponseBytes
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultHTTPWatchTimeout
	}

	var clonedClient http.Client
	if cfg.HTTPClient != nil {
		clonedClient = *cfg.HTTPClient
	}
	if clonedClient.Timeout == 0 {
		clonedClient.Timeout = timeout
	}
	clonedClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "redirects forbidden on authenticated watch port")
	}

	return &HTTPWatchPort{
		baseURL:          u,
		urlFile:          urlFile,
		urlModTime:       urlModTime,
		urlSize:          urlSize,
		tokenFile:        tokenFile,
		bearerToken:      token,
		httpClient:       &clonedClient,
		maxResponseBytes: maxBytes,
	}, nil
}

// ReloadToken re-reads and validates the configured 0600 supervisor token file
// (and optional url_file) and atomically rotates the in-memory values on success.
func (c *HTTPWatchPort) ReloadToken() error {
	if c == nil || c.tokenFile == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"watch port has no token_file configured for reload")
	}
	loaded, err := readWatchTokenFile(c.tokenFile)
	if err != nil {
		return err
	}
	var (
		loadedURL *url.URL
		modTime   time.Time
		size      int64
	)
	if c.urlFile != "" {
		loadedURL, modTime, size, err = readWatchURLFile(c.urlFile)
		if err != nil {
			return err
		}
	}
	c.tokenMu.Lock()
	c.bearerToken = loaded
	if loadedURL != nil {
		c.baseURL = loadedURL
		c.urlModTime = modTime
		c.urlSize = size
	}
	c.tokenMu.Unlock()
	return nil
}

func (c *HTTPWatchPort) currentBaseURL() url.URL {
	if c.urlFile != "" {
		if info, err := os.Lstat(filepath.Clean(c.urlFile)); err == nil && info.Mode().IsRegular() {
			c.tokenMu.RLock()
			changed := !info.ModTime().Equal(c.urlModTime) || info.Size() != c.urlSize
			c.tokenMu.RUnlock()
			if changed {
				if u, mt, sz, rerr := readWatchURLFile(c.urlFile); rerr == nil {
					c.tokenMu.Lock()
					c.baseURL = u
					c.urlModTime = mt
					c.urlSize = sz
					c.tokenMu.Unlock()
				}
			}
		}
	}
	c.tokenMu.RLock()
	u := *c.baseURL
	c.tokenMu.RUnlock()
	return u
}

func (c *HTTPWatchPort) currentToken() string {
	c.tokenMu.RLock()
	tok := c.bearerToken
	c.tokenMu.RUnlock()
	return tok
}

func parseWatchBaseURL(raw string) (*url.URL, error) {
	rawURL := strings.TrimSpace(raw)
	if rawURL == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "watch port base_url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "watch port base_url must be a valid absolute URL")
	}
	if u.User != nil {
		return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "watch port base_url must not contain embedded userinfo credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unsupported watch port URL scheme %q", u.Scheme))
	}
	if !isLoopbackHost(u.Hostname()) {
		return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			fmt.Sprintf("watch port requires loopback host, refusing %q", u.Hostname()))
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func readWatchURLFile(path string) (*url.URL, time.Time, int64, error) {
	if path == "" || !utf8.ValidString(path) || containsControlOrTraversal(path) {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid watch port url_file path")
	}
	cleaned := filepath.Clean(path)
	if strings.EqualFold(filepath.Base(cleaned), "runtime.json") {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port refuses admin runtime.json; configure a dedicated token-free 0600 supervisor.url file")
	}
	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return nil, time.Time{}, 0, contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"stat watch port url file", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port url file must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port url file must be a regular file")
	}
	f, err := os.Open(cleaned)
	if err != nil {
		return nil, time.Time{}, 0, contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"open watch port url file", err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, 0, contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"fstat watch port url file", err)
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port url file changed or is not a regular file")
	}
	if runtime.GOOS != "windows" {
		perm := finfo.Mode().Perm()
		if perm != 0o600 && perm != 0o400 {
			return nil, time.Time{}, 0, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("watch port url file must have 0600 (or 0400) permissions, got %04o", perm))
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil {
		return nil, time.Time{}, 0, contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"read watch port url file", err)
	}
	if len(raw) > 512 {
		return nil, time.Time{}, 0, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			"watch port url file exceeds maximum size")
	}
	u, err := parseWatchBaseURL(string(raw))
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	return u, finfo.ModTime(), finfo.Size(), nil
}

func readWatchTokenFile(path string) (string, error) {
	if path == "" || !utf8.ValidString(path) || containsControlOrTraversal(path) {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "invalid watch port token_file path")
	}
	cleaned := filepath.Clean(path)
	if strings.EqualFold(filepath.Base(cleaned), "runtime.json") {
		return "", contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port refuses admin runtime.json; configure a dedicated 0600 supervisor token file")
	}
	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"stat watch port token file", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port token file must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return "", contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port token file must be a regular file")
	}
	f, err := os.Open(cleaned)
	if err != nil {
		return "", contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"open watch port token file", err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return "", contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"fstat watch port token file", err)
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return "", contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port token file changed or is not a regular file")
	}
	if runtime.GOOS != "windows" {
		perm := finfo.Mode().Perm()
		if perm != 0o600 && perm != 0o400 {
			return "", contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("watch port token file must have 0600 (or 0400) permissions, got %04o", perm))
		}
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxWatchTokenBytes+1))
	if err != nil {
		return "", contract.WrapError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"read watch port token file", err)
	}
	if len(raw) > maxWatchTokenBytes {
		return "", contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			"watch port token file exceeds maximum token size")
	}
	tok := strings.TrimSpace(string(raw))
	if err := validateWatchBearerToken(tok); err != nil {
		return "", err
	}
	return tok, nil
}

func validateWatchBearerToken(tok string) error {
	if tok == "" {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
			"watch port supervisor bearer token is empty")
	}
	if !utf8.ValidString(tok) {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidUTF8,
			"watch port supervisor bearer token contains invalid UTF-8")
	}
	if len(tok) > maxWatchTokenBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge,
			"watch port supervisor bearer token exceeds maximum length")
	}
	for _, r := range tok {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				"watch port supervisor bearer token contains control or whitespace characters")
		}
	}
	return nil
}

// ListSwarms invokes GET /api/watch/swarms.
func (c *HTTPWatchPort) ListSwarms(ctx context.Context) (WatchSwarmsSnapshot, error) {
	status, hdr, raw, err := c.doJSON(ctx, http.MethodGet, "/api/watch/swarms", "", nil)
	if err != nil {
		return WatchSwarmsSnapshot{}, err
	}
	if status != http.StatusOK {
		return WatchSwarmsSnapshot{}, classifyWatchHTTPError(status, hdr, raw)
	}
	var out WatchSwarmsSnapshot
	if err := decodeWatchJSONStrict(raw, int(c.maxResponseBytes), &out); err != nil {
		return WatchSwarmsSnapshot{}, err
	}
	if err := out.Validate(); err != nil {
		return WatchSwarmsSnapshot{}, err
	}
	return out, nil
}

// ListObligations invokes GET /api/watch/swarms/{id}/obligations.
func (c *HTTPWatchPort) ListObligations(ctx context.Context, swarmID string) (WatchObligationsSnapshot, error) {
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	rawPath := "/api/watch/swarms/" + swarmID + "/obligations"
	escPath := "/api/watch/swarms/" + url.PathEscape(swarmID) + "/obligations"
	status, hdr, raw, err := c.doJSON(ctx, http.MethodGet, rawPath, escPath, nil)
	if err != nil {
		return WatchObligationsSnapshot{}, err
	}
	if status != http.StatusOK {
		return WatchObligationsSnapshot{}, classifyWatchHTTPError(status, hdr, raw)
	}
	var out WatchObligationsSnapshot
	if err := decodeWatchJSONStrict(raw, int(c.maxResponseBytes), &out); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	if err := out.Validate(); err != nil {
		return WatchObligationsSnapshot{}, err
	}
	if out.SwarmID != swarmID {
		return WatchObligationsSnapshot{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("obligations snapshot swarm_id %q mismatches requested %q", out.SwarmID, swarmID))
	}
	return out, nil
}

// ProbeObligation invokes POST /api/watch/swarms/{id}/probe.
func (c *HTTPWatchPort) ProbeObligation(ctx context.Context, swarmID string, req WatchProbeRequest) (WatchProbeResult, error) {
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchProbeResult{}, err
	}
	if err := req.Validate(); err != nil {
		return WatchProbeResult{}, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return WatchProbeResult{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal watch probe request", err)
	}
	rawPath := "/api/watch/swarms/" + swarmID + "/probe"
	escPath := "/api/watch/swarms/" + url.PathEscape(swarmID) + "/probe"
	status, hdr, raw, err := c.doJSON(ctx, http.MethodPost, rawPath, escPath, body)
	if err != nil {
		return WatchProbeResult{}, err
	}
	if status != http.StatusOK {
		return WatchProbeResult{}, classifyWatchHTTPError(status, hdr, raw)
	}
	var out WatchProbeResult
	if err := decodeWatchJSONStrict(raw, int(c.maxResponseBytes), &out); err != nil {
		return WatchProbeResult{}, err
	}
	if err := out.Validate(); err != nil {
		return WatchProbeResult{}, err
	}
	if out.SwarmID != swarmID {
		return WatchProbeResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("probe response swarm_id %q mismatches requested %q", out.SwarmID, swarmID))
	}
	if out.ObligationID != req.ObligationID {
		return WatchProbeResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			"probe response obligation_id mismatches requested obligation_id")
	}
	if out.EffectKey != "" && out.EffectKey != req.EffectKey {
		return WatchProbeResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			"probe response effect_key mismatches requested effect_key")
	}
	return out, nil
}

// EscalateSwarm invokes POST /api/watch/swarms/{id}/escalate.
func (c *HTTPWatchPort) EscalateSwarm(ctx context.Context, swarmID string, req WatchEscalateRequest) (WatchEscalateResult, error) {
	if err := ValidateWatchSwarmID(swarmID); err != nil {
		return WatchEscalateResult{}, err
	}
	if err := req.Validate(); err != nil {
		return WatchEscalateResult{}, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return WatchEscalateResult{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal watch escalate request", err)
	}
	rawPath := "/api/watch/swarms/" + swarmID + "/escalate"
	escPath := "/api/watch/swarms/" + url.PathEscape(swarmID) + "/escalate"
	status, hdr, raw, err := c.doJSON(ctx, http.MethodPost, rawPath, escPath, body)
	if err != nil {
		return WatchEscalateResult{}, err
	}
	if status != http.StatusOK {
		return WatchEscalateResult{}, classifyWatchHTTPError(status, hdr, raw)
	}
	var out WatchEscalateResult
	if err := decodeWatchJSONStrict(raw, int(c.maxResponseBytes), &out); err != nil {
		return WatchEscalateResult{}, err
	}
	if err := out.Validate(); err != nil {
		return WatchEscalateResult{}, err
	}
	if out.SwarmID != swarmID {
		return WatchEscalateResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("escalate response swarm_id %q mismatches requested %q", out.SwarmID, swarmID))
	}
	if out.EffectKey != "" && out.EffectKey != req.EffectKey {
		return WatchEscalateResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			"escalate response effect_key mismatches requested effect_key")
	}
	return out, nil
}

// ReconnectBridge invokes POST /api/watch/bridge/reconnect.
func (c *HTTPWatchPort) ReconnectBridge(ctx context.Context, req WatchReconnectRequest) (WatchReconnectResult, error) {
	if err := req.Validate(); err != nil {
		return WatchReconnectResult{}, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return WatchReconnectResult{}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal watch reconnect request", err)
	}
	status, hdr, raw, err := c.doJSON(ctx, http.MethodPost, "/api/watch/bridge/reconnect", "", body)
	if err != nil {
		return WatchReconnectResult{}, err
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return WatchReconnectResult{}, classifyWatchHTTPError(status, hdr, raw)
	}
	var out WatchReconnectResult
	if err := decodeWatchJSONStrict(raw, int(c.maxResponseBytes), &out); err != nil {
		return WatchReconnectResult{}, err
	}
	if err := out.Validate(); err != nil {
		return WatchReconnectResult{}, err
	}
	if out.EffectKey != "" && out.EffectKey != req.EffectKey {
		return WatchReconnectResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			"reconnect response effect_key mismatches requested effect_key")
	}
	return out, nil
}

func (c *HTTPWatchPort) doJSON(ctx context.Context, method, pathPart, escapedPathPart string, body []byte) (int, http.Header, []byte, error) {
	base := c.currentBaseURL()
	targetURL := base
	targetURL.Path = base.Path + pathPart
	if escapedPathPart != "" && escapedPathPart != pathPart {
		targetURL.RawPath = base.EscapedPath() + escapedPathPart
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return 0, nil, nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "construct watch port request", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.currentToken())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		var ce *contract.Error
		if errors.As(err, &ce) {
			return 0, nil, nil, ce
		}
		var ne net.Error
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			return 0, nil, nil, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDeadlineExceeded, "watch port HTTP request timed out or interrupted", err)
		}
		return 0, nil, nil, contract.WrapError(contract.ErrKindTransient, contract.ReasonDispatchUnknown, "watch port HTTP transport failure", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "read watch port HTTP body", err)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return resp.StatusCode, resp.Header, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "watch port response exceeds cap")
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func classifyWatchHTTPError(status int, hdr http.Header, raw []byte) error {
	var env watchErrorEnvelope
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	code := strings.TrimSpace(env.Code)
	if code == "" {
		code = strings.TrimSpace(env.ReasonCode)
	}
	if code != "" && validateWatchCode("error.code", code) != nil {
		code = ""
	}
	msg := sanitizeWatchErrorMessage(env.Error)
	if msg == "" {
		msg = fmt.Sprintf("watch port HTTP status %d", status)
	}
	retryAfter := parseRetryAfter(hdr, env.RetryAfterSeconds)

	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonUnauthorized
		}
		return NewWatchPortError(status, code, contract.ErrKindDenied, reason, msg, 0)
	case http.StatusNotFound:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonNotFound
		}
		return NewWatchPortError(status, code, contract.ErrKindPermanent, reason, msg, 0)
	case http.StatusConflict:
		reason := env.Reason
		if reason == "" {
			switch strings.ToLower(code) {
			case "stale_epoch":
				reason = contract.ReasonStaleEpoch
			case "effect_key_conflict", "receipt_mismatch":
				reason = contract.ReasonReceiptMismatch
			default:
				reason = contract.ReasonVersionConflict
			}
		}
		return NewWatchPortError(status, code, contract.ErrKindConflict, reason, msg, 0)
	case http.StatusTooManyRequests:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonOverloaded
		}
		return NewWatchPortError(status, code, contract.ErrKindTransient, reason, msg, retryAfter)
	case http.StatusBadRequest:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonInvalidID
		}
		return NewWatchPortError(status, code, contract.ErrKindInvalid, reason, msg, 0)
	case http.StatusNotImplemented:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonCapabilityMissing
		}
		return NewWatchPortError(status, code, contract.ErrKindUnsupported, reason, msg, 0)
	case http.StatusServiceUnavailable:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonDispatchUnknown
		}
		return NewWatchPortError(status, code, contract.ErrKindTransient, reason, msg, retryAfter)
	default:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonDispatchUnknown
		}
		return NewWatchPortError(status, code, contract.ErrKindUnknown, reason, msg, 0)
	}
}

func sanitizeWatchErrorMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return ""
	}
	if !utf8.ValidString(msg) {
		return "watch port error (invalid utf-8 redacted)"
	}
	if len(msg) > maxReviewReasonBytes {
		msg = msg[:maxReviewReasonBytes]
	}
	if validateReasonRef("error", msg) != nil {
		return "watch port error (redacted)"
	}
	if _, bad := containsWatchSecretMarker(msg); bad {
		return "watch port error (redacted)"
	}
	return msg
}

func parseRetryAfter(hdr http.Header, fallbackSeconds int) time.Duration {
	if hdr != nil {
		if raw := strings.TrimSpace(hdr.Get("Retry-After")); raw != "" {
			if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
				return time.Duration(secs) * time.Second
			}
			if t, err := http.ParseTime(raw); err == nil {
				if d := time.Until(t); d > 0 {
					return d
				}
			}
		}
	}
	if fallbackSeconds > 0 {
		return time.Duration(fallbackSeconds) * time.Second
	}
	return 0
}

func decodeWatchJSONStrict(raw []byte, maxBytes int, dst any) error {
	if maxBytes <= 0 || maxBytes > DefaultMaxWatchResponseBytes {
		maxBytes = DefaultMaxWatchResponseBytes
	}
	opts := contract.StrictJSONOptions{
		MaxBytes:            maxBytes,
		MaxDepth:            contract.MaxNestingDepth,
		RejectFloats:        true,
		RequireSafeInt:      false,
		RejectDuplicateKeys: true,
	}
	if err := contract.ValidateStrictJSON(raw, opts); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		reason := contract.ReasonInvalidJSON
		if strings.Contains(err.Error(), "unknown field") {
			reason = contract.ReasonUnknownField
		}
		return contract.WrapError(contract.ErrKindInvalid, reason, "decode watch port JSON", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonTrailingData, "trailing data after JSON payload")
	}
	return nil
}

// NewWatchPortHandler serves WatchPort over the exact WatchPort v2.1 HTTP routes
// with constant-time supervisor bearer authentication and strict JSON request decoding.
func NewWatchPortHandler(port WatchPort, bearerToken string) http.Handler {
	mux := http.NewServeMux()
	authorize := func(w http.ResponseWriter, r *http.Request) bool {
		if bearerToken == "" {
			writeWatchPortError(w, NewWatchPortError(http.StatusForbidden, "token_unconfigured", contract.ErrKindDenied, contract.ReasonUnauthorized, "watch port supervisor token not configured", 0))
			return false
		}
		token := extractBearer(r.Header.Get("Authorization"))
		if token == "" {
			writeWatchPortError(w, NewWatchPortError(http.StatusUnauthorized, "missing_bearer", contract.ErrKindDenied, contract.ReasonUnauthorized, "missing bearer token", 0))
			return false
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(bearerToken)) != 1 {
			writeWatchPortError(w, NewWatchPortError(http.StatusForbidden, "invalid_bearer", contract.ErrKindDenied, contract.ReasonUnauthorized, "invalid supervisor bearer token", 0))
			return false
		}
		return true
	}

	readStrictBody := func(w http.ResponseWriter, r *http.Request, dst any) bool {
		raw, err := io.ReadAll(io.LimitReader(r.Body, DefaultMaxWatchResponseBytes+1))
		if err != nil {
			writeWatchPortError(w, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "read body", err))
			return false
		}
		if int64(len(raw)) > DefaultMaxWatchResponseBytes {
			writeWatchPortError(w, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "request body too large"))
			return false
		}
		if err := decodeWatchJSONStrict(raw, DefaultMaxWatchResponseBytes, dst); err != nil {
			writeWatchPortError(w, err)
			return false
		}
		return true
	}

	mux.HandleFunc("GET /api/watch/swarms", func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		snap, err := port.ListSwarms(r.Context())
		if err != nil {
			writeWatchPortError(w, err)
			return
		}
		writePortJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("GET /api/watch/swarms/{id}/obligations", func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		swarmID := r.PathValue("id")
		snap, err := port.ListObligations(r.Context(), swarmID)
		if err != nil {
			writeWatchPortError(w, err)
			return
		}
		writePortJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/watch/swarms/{id}/probe", func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		var req WatchProbeRequest
		if !readStrictBody(w, r, &req) {
			return
		}
		res, err := port.ProbeObligation(r.Context(), r.PathValue("id"), req)
		if err != nil {
			writeWatchPortError(w, err)
			return
		}
		writePortJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/watch/swarms/{id}/escalate", func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		var req WatchEscalateRequest
		if !readStrictBody(w, r, &req) {
			return
		}
		res, err := port.EscalateSwarm(r.Context(), r.PathValue("id"), req)
		if err != nil {
			writeWatchPortError(w, err)
			return
		}
		writePortJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/watch/bridge/reconnect", func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		var req WatchReconnectRequest
		if !readStrictBody(w, r, &req) {
			return
		}
		res, err := port.ReconnectBridge(r.Context(), req)
		if err != nil {
			writeWatchPortError(w, err)
			return
		}
		writePortJSON(w, http.StatusOK, res)
	})

	return mux
}

func writeWatchPortError(w http.ResponseWriter, err error) {
	status := httpStatusForError(err)
	env := watchErrorEnvelope{
		Error:  err.Error(),
		Kind:   contract.ErrorKindOf(err),
		Reason: contract.ReasonOf(err),
	}
	var we *WatchPortError
	if errors.As(err, &we) {
		if we.StatusCode > 0 {
			status = we.StatusCode
		}
		env.Code = we.Code
		if we.Message != "" {
			env.Error = we.Message
		}
		if we.RetryAfter > 0 {
			secs := int(we.RetryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			env.RetryAfterSeconds = secs
		}
	}
	writePortJSON(w, status, env)
}

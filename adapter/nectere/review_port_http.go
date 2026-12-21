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
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

const (
	// HeaderReviewPrincipal identifies the least-privilege caller principal on Watch & Repair Port requests.
	HeaderReviewPrincipal = "X-Nectere-Principal"
	// HeaderReviewSwarmID scopes Watch & Repair Port requests to an explicit swarm.
	HeaderReviewSwarmID = "X-Nectere-Swarm-ID"

	// DefaultMaxReviewResponseBytes caps HTTP responses read by HTTPReviewClient.
	DefaultMaxReviewResponseBytes = 4 << 20 // 4 MiB
	defaultHTTPReviewTimeout      = 15 * time.Second
)

// HTTPReviewConfig configures the authenticated HTTP/local Watch & Repair Port client.
type HTTPReviewConfig struct {
	BaseURL                 string
	BearerToken             string
	CallerPrincipal         string
	AllowRemoteInsecureHTTP bool
	HTTPClient              *http.Client
	MaxResponseBytes        int64
	RequestTimeout          time.Duration
}

// HTTPReviewClient implements ReviewPort over an authenticated HTTP/local endpoint.
type HTTPReviewClient struct {
	baseURL          *url.URL
	bearerToken      string
	callerPrincipal  string
	httpClient       *http.Client
	maxResponseBytes int64
}

type portErrorEnvelope struct {
	Error  string              `json:"error"`
	Kind   contract.ErrorKind  `json:"kind,omitempty"`
	Reason contract.ReasonCode `json:"reason,omitempty"`
}

// NewHTTPReviewClient validates config and builds an HTTPReviewClient that
// fails closed on missing credentials, embedded URL credentials, or redirects.
func NewHTTPReviewClient(cfg HTTPReviewConfig) (*HTTPReviewClient, error) {
	rawURL := strings.TrimSpace(cfg.BaseURL)
	if rawURL == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "review port base_url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "review port base_url must be a valid absolute URL")
	}
	if u.User != nil {
		return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "review port base_url must not contain embedded userinfo credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !cfg.AllowRemoteInsecureHTTP && !isLoopbackHost(u.Hostname()) {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized,
				fmt.Sprintf("refusing insecure remote http scheme for review port host %q", u.Hostname()))
		}
	default:
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unsupported review port URL scheme %q", u.Scheme))
	}
	if strings.TrimSpace(cfg.BearerToken) == "" {
		return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "review port bearer_token is required")
	}
	if strings.TrimSpace(cfg.CallerPrincipal) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonUnauthorized, "review port caller_principal is required")
	}
	if err := validatePortToken("caller_principal", cfg.CallerPrincipal, maxReviewIDBytes); err != nil {
		return nil, err
	}
	maxBytes := cfg.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReviewResponseBytes
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultHTTPReviewTimeout
	}
	baseClient := cfg.HTTPClient
	var clonedClient http.Client
	if baseClient != nil {
		clonedClient = *baseClient
	}
	if clonedClient.Timeout == 0 {
		clonedClient.Timeout = timeout
	}
	clonedClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "redirects forbidden on authenticated review port")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return &HTTPReviewClient{
		baseURL:          u,
		bearerToken:      cfg.BearerToken,
		callerPrincipal:  cfg.CallerPrincipal,
		httpClient:       &clonedClient,
		maxResponseBytes: maxBytes,
	}, nil
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *HTTPReviewClient) ReviewCapabilities(ctx context.Context) (ReviewPortCapabilities, error) {
	var out ReviewPortCapabilities
	status, raw, err := c.doJSON(ctx, http.MethodGet, "/api/review-port/capabilities", "", nil)
	if err != nil {
		return ReviewPortCapabilities{}, err
	}
	if status != http.StatusOK {
		return ReviewPortCapabilities{}, classifyHTTPError(status, raw)
	}
	if err := decodeReviewJSONStrict(raw, &out); err != nil {
		return ReviewPortCapabilities{}, err
	}
	return out, nil
}

func (c *HTTPReviewClient) ObserveReviews(ctx context.Context, scope ReviewScope, afterCursor ReviewCursor) (ObserveReviewsResponse, error) {
	scope = c.withPrincipal(scope)
	if err := scope.Validate(); err != nil {
		return ObserveReviewsResponse{}, err
	}
	if _, err := ParseReviewCursorSeq(afterCursor); err != nil {
		return ObserveReviewsResponse{}, err
	}
	q := url.Values{}
	encodeScopeQuery(q, scope)
	if afterCursor != "" {
		q.Set("after_cursor", string(afterCursor))
	}
	status, raw, err := c.doJSON(ctx, http.MethodGet, "/api/review-port/reviews?"+q.Encode(), scope.SwarmID, nil)
	if err != nil {
		return ObserveReviewsResponse{}, err
	}
	if status != http.StatusOK {
		return ObserveReviewsResponse{}, classifyHTTPError(status, raw)
	}
	var out ObserveReviewsResponse
	if err := decodeReviewJSONStrict(raw, &out); err != nil {
		return ObserveReviewsResponse{}, err
	}
	return out, nil
}

func (c *HTTPReviewClient) SnapshotReviews(ctx context.Context, scope ReviewScope) (ReviewSnapshot, error) {
	scope = c.withPrincipal(scope)
	if err := scope.Validate(); err != nil {
		return ReviewSnapshot{}, err
	}
	q := url.Values{}
	encodeScopeQuery(q, scope)
	status, raw, err := c.doJSON(ctx, http.MethodGet, "/api/review-port/reviews/snapshot?"+q.Encode(), scope.SwarmID, nil)
	if err != nil {
		return ReviewSnapshot{}, err
	}
	if status != http.StatusOK {
		return ReviewSnapshot{}, classifyHTTPError(status, raw)
	}
	var out ReviewSnapshot
	if err := decodeReviewJSONStrict(raw, &out); err != nil {
		return ReviewSnapshot{}, err
	}
	if err := ValidateSnapshotRedacted(out); err != nil {
		return ReviewSnapshot{}, err
	}
	return out, nil
}

func (c *HTTPReviewClient) RepairPendingSlot(ctx context.Context, req RepairPendingSlotRequest) (RepairPendingSlotResult, error) {
	req.Scope = c.withPrincipal(req.Scope)
	if req.RequestedBy == "" {
		req.RequestedBy = c.callerPrincipal
	}
	if err := req.Validate(); err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal repair request", err)
	}
	status, raw, err := c.doJSON(ctx, http.MethodPost, "/api/review-port/repairs", req.Scope.SwarmID, body)
	if err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, err
	}
	if status != http.StatusOK {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, classifyHTTPError(status, raw)
	}
	var out RepairPendingSlotResult
	if err := decodeReviewJSONStrict(raw, &out); err != nil {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, contract.WrapError(contract.ErrKindUnknown, contract.ReasonInvalidJSON, "malformed repair response", err)
	}
	if expDig, derr := req.CanonicalDigest(); derr == nil && out.CanonicalDigest != "" && out.CanonicalDigest != expDig {
		return RepairPendingSlotResult{EffectKey: req.EffectKey, Outcome: RepairUnknown}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch, "repair response canonical digest mismatch")
	}
	return out, nil
}

func (c *HTTPReviewClient) LookupRepair(ctx context.Context, scope ReviewScope, effectKey string, expectedCanonicalDigest string) (RepairLookupResult, error) {
	scope = c.withPrincipal(scope)
	if err := scope.Validate(); err != nil {
		return RepairLookupResult{}, err
	}
	if strings.TrimSpace(effectKey) == "" {
		return RepairLookupResult{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "effect_key is required")
	}
	if err := validatePortToken("effect_key", effectKey, maxReviewIDBytes); err != nil {
		return RepairLookupResult{}, err
	}
	if err := validatePortToken("expected_canonical_digest", expectedCanonicalDigest, maxReviewIDBytes); err != nil {
		return RepairLookupResult{}, err
	}
	q := url.Values{}
	encodeScopeQuery(q, scope)
	if expectedCanonicalDigest != "" {
		q.Set("expected_digest", expectedCanonicalDigest)
	}
	path := "/api/review-port/repairs/" + url.PathEscape(effectKey) + "?" + q.Encode()
	status, raw, err := c.doJSON(ctx, http.MethodGet, path, scope.SwarmID, nil)
	if err != nil {
		return RepairLookupResult{}, err
	}
	if status == http.StatusNotFound {
		return RepairLookupResult{Found: false, EffectKey: effectKey}, nil
	}
	if status != http.StatusOK {
		return RepairLookupResult{}, classifyHTTPError(status, raw)
	}
	var out RepairLookupResult
	if err := decodeReviewJSONStrict(raw, &out); err != nil {
		return RepairLookupResult{}, err
	}
	if expectedCanonicalDigest != "" && out.Found && out.CanonicalDigest != "" && out.CanonicalDigest != expectedCanonicalDigest {
		return RepairLookupResult{}, contract.NewError(contract.ErrKindConflict, contract.ReasonReceiptMismatch,
			fmt.Sprintf("repair %q canonical digest mismatch: got %q, want %q", effectKey, out.CanonicalDigest, expectedCanonicalDigest))
	}
	return out, nil
}

func (c *HTTPReviewClient) withPrincipal(scope ReviewScope) ReviewScope {
	if scope.CallerPrincipal == "" {
		scope.CallerPrincipal = c.callerPrincipal
	}
	return scope
}

func encodeScopeQuery(q url.Values, scope ReviewScope) {
	if scope.Namespace != "" {
		q.Set("namespace", scope.Namespace)
	}
	if scope.SwarmID != "" {
		q.Set("swarm_id", scope.SwarmID)
	}
	if scope.TaskName != "" {
		q.Set("task_name", scope.TaskName)
	}
	if scope.GoalID != "" {
		q.Set("goal_id", scope.GoalID)
	}
	if scope.ProtocolID != "" {
		q.Set("protocol_id", scope.ProtocolID)
	}
	if scope.StageID != "" {
		q.Set("stage_id", scope.StageID)
	}
}

func (c *HTTPReviewClient) doJSON(ctx context.Context, method, pathAndQuery, swarmID string, body []byte) (int, []byte, error) {
	targetURL := *c.baseURL
	pathPart, rawQuery, hasQuery := strings.Cut(pathAndQuery, "?")
	targetURL.Path = c.baseURL.Path + pathPart
	if hasQuery {
		targetURL.RawQuery = rawQuery
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return 0, nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "construct review port request", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	req.Header.Set(HeaderReviewPrincipal, c.callerPrincipal)
	if swarmID != "" {
		req.Header.Set(HeaderReviewSwarmID, swarmID)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		var ce *contract.Error
		if errors.As(err, &ce) {
			return 0, nil, ce
		}
		if ctx.Err() != nil {
			return 0, nil, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDeadlineExceeded, "review port HTTP request interrupted", err)
		}
		return 0, nil, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "review port HTTP transport failure", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, contract.WrapError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown, "read review port HTTP body", err)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return resp.StatusCode, nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "review port response exceeds cap")
	}
	return resp.StatusCode, raw, nil
}

func classifyHTTPError(status int, raw []byte) error {
	var env portErrorEnvelope
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &env)
	}
	msg := env.Error
	if msg == "" {
		msg = fmt.Sprintf("review port HTTP status %d", status)
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonUnauthorized
		}
		return contract.NewError(contract.ErrKindDenied, reason, msg)
	case http.StatusConflict:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonReceiptMismatch
		}
		return contract.NewError(contract.ErrKindConflict, reason, msg)
	case http.StatusBadRequest:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonInvalidID
		}
		return contract.NewError(contract.ErrKindInvalid, reason, msg)
	case http.StatusNotFound:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonNotFound
		}
		return contract.NewError(contract.ErrKindPermanent, reason, msg)
	case http.StatusNotImplemented:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonCapabilityMissing
		}
		return contract.NewError(contract.ErrKindUnsupported, reason, msg)
	case http.StatusServiceUnavailable, http.StatusTooManyRequests:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonDispatchUnknown
		}
		return contract.NewError(contract.ErrKindTransient, reason, msg)
	default:
		reason := env.Reason
		if reason == "" {
			reason = contract.ReasonDispatchUnknown
		}
		return contract.NewError(contract.ErrKindUnknown, reason, msg)
	}
}

var reviewJSONOptions = contract.StrictJSONOptions{
	MaxBytes:            DefaultMaxReviewResponseBytes,
	MaxDepth:            contract.MaxNestingDepth,
	RejectFloats:        false,
	RequireSafeInt:      false,
	RejectDuplicateKeys: true,
}

func decodeReviewJSONStrict(raw []byte, dst any) error {
	if err := contract.ValidateStrictJSON(raw, reviewJSONOptions); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonUnknownField, "decode review port JSON", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonTrailingData, "trailing data after JSON payload")
	}
	return nil
}

// ReviewHTTPAuth validates caller authentication and least-privilege swarm scoping
// on the server side of NewReviewPortHandler.
type ReviewHTTPAuth struct {
	BearerToken              string
	AllowedPrincipals        map[string][]string // principal -> allowed swarm IDs ("*" means any explicit swarm)
	AllowAnyPrincipalForTest bool                // explicit test-only opt-in to bypass fail-closed denial when AllowedPrincipals is empty
}

// NewReviewPortHandler serves ReviewPort over authenticated local/HTTP routes.
func NewReviewPortHandler(port ReviewPort, auth ReviewHTTPAuth) http.Handler {
	mux := http.NewServeMux()
	authorize := func(w http.ResponseWriter, r *http.Request, swarmID string) (string, bool) {
		token := extractBearer(r.Header.Get("Authorization"))
		if auth.BearerToken == "" || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(auth.BearerToken)) != 1 {
			writePortError(w, http.StatusUnauthorized, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "invalid or missing bearer token"))
			return "", false
		}
		principal := strings.TrimSpace(r.Header.Get(HeaderReviewPrincipal))
		if principal == "" {
			writePortError(w, http.StatusUnauthorized, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "missing principal header"))
			return "", false
		}
		if len(auth.AllowedPrincipals) == 0 {
			if !auth.AllowAnyPrincipalForTest {
				writePortError(w, http.StatusForbidden, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "principal allowlist is empty; failing closed"))
				return "", false
			}
		} else {
			allowedSwarms, ok := auth.AllowedPrincipals[principal]
			if !ok {
				writePortError(w, http.StatusForbidden, contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, "principal not allowlisted"))
				return "", false
			}
			if swarmID != "" && !containsSwarm(allowedSwarms, swarmID) {
				writePortError(w, http.StatusForbidden, contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch, "principal lacks scope for swarm"))
				return "", false
			}
		}
		if hdrSwarm := strings.TrimSpace(r.Header.Get(HeaderReviewSwarmID)); hdrSwarm != "" && swarmID != "" && hdrSwarm != swarmID {
			writePortError(w, http.StatusForbidden, contract.NewError(contract.ErrKindDenied, contract.ReasonAudienceMismatch, "swarm header mismatch"))
			return "", false
		}
		return principal, true
	}

	mux.HandleFunc("GET /api/review-port/capabilities", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authorize(w, r, strings.TrimSpace(r.URL.Query().Get("swarm_id"))); !ok {
			return
		}
		caps, err := port.ReviewCapabilities(r.Context())
		if err != nil {
			writePortError(w, httpStatusForError(err), err)
			return
		}
		writePortJSON(w, http.StatusOK, caps)
	})

	mux.HandleFunc("GET /api/review-port/reviews", func(w http.ResponseWriter, r *http.Request) {
		scope := scopeFromQuery(r.URL.Query())
		principal, ok := authorize(w, r, scope.SwarmID)
		if !ok {
			return
		}
		scope.CallerPrincipal = principal
		resp, err := port.ObserveReviews(r.Context(), scope, ReviewCursor(r.URL.Query().Get("after_cursor")))
		if err != nil {
			writePortError(w, httpStatusForError(err), err)
			return
		}
		writePortJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/review-port/reviews/snapshot", func(w http.ResponseWriter, r *http.Request) {
		scope := scopeFromQuery(r.URL.Query())
		principal, ok := authorize(w, r, scope.SwarmID)
		if !ok {
			return
		}
		scope.CallerPrincipal = principal
		snap, err := port.SnapshotReviews(r.Context(), scope)
		if err != nil {
			writePortError(w, httpStatusForError(err), err)
			return
		}
		writePortJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/review-port/repairs", func(w http.ResponseWriter, r *http.Request) {
		hdrSwarm := strings.TrimSpace(r.Header.Get(HeaderReviewSwarmID))
		principal, ok := authorize(w, r, hdrSwarm)
		if !ok {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, DefaultMaxReviewResponseBytes+1))
		if err != nil {
			writePortError(w, http.StatusBadRequest, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "read body", err))
			return
		}
		if int64(len(raw)) > DefaultMaxReviewResponseBytes {
			writePortError(w, http.StatusBadRequest, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "request body too large"))
			return
		}
		var req RepairPendingSlotRequest
		if err := decodeReviewJSONStrict(raw, &req); err != nil {
			writePortError(w, http.StatusBadRequest, err)
			return
		}
		if _, ok := authorize(w, r, req.Scope.SwarmID); !ok {
			return
		}
		req.Scope.CallerPrincipal = principal
		if req.RequestedBy == "" {
			req.RequestedBy = principal
		}
		res, err := port.RepairPendingSlot(r.Context(), req)
		if err != nil {
			writePortError(w, httpStatusForError(err), err)
			return
		}
		writePortJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /api/review-port/repairs/{effect_key}", func(w http.ResponseWriter, r *http.Request) {
		scope := scopeFromQuery(r.URL.Query())
		principal, ok := authorize(w, r, scope.SwarmID)
		if !ok {
			return
		}
		scope.CallerPrincipal = principal
		effectKey := r.PathValue("effect_key")
		expDig := r.URL.Query().Get("expected_digest")
		res, err := port.LookupRepair(r.Context(), scope, effectKey, expDig)
		if err != nil {
			writePortError(w, httpStatusForError(err), err)
			return
		}
		if !res.Found {
			writePortError(w, http.StatusNotFound, contract.NewError(contract.ErrKindPermanent, contract.ReasonNotFound, "repair effect_key not found"))
			return
		}
		writePortJSON(w, http.StatusOK, res)
	})

	return mux
}

func scopeFromQuery(q url.Values) ReviewScope {
	return ReviewScope{
		Namespace:  q.Get("namespace"),
		SwarmID:    q.Get("swarm_id"),
		TaskName:   q.Get("task_name"),
		GoalID:     q.Get("goal_id"),
		ProtocolID: q.Get("protocol_id"),
		StageID:    q.Get("stage_id"),
	}
}

func extractBearer(hdr string) string {
	kind, val, ok := strings.Cut(strings.TrimSpace(hdr), " ")
	if !ok || !strings.EqualFold(kind, "Bearer") {
		return ""
	}
	return strings.TrimSpace(val)
}

func containsSwarm(allowed []string, target string) bool {
	for _, s := range allowed {
		if s == "*" || s == target {
			return true
		}
	}
	return false
}

func httpStatusForError(err error) int {
	switch contract.ErrorKindOf(err) {
	case contract.ErrKindDenied:
		return http.StatusForbidden
	case contract.ErrKindInvalid:
		return http.StatusBadRequest
	case contract.ErrKindConflict:
		return http.StatusConflict
	case contract.ErrKindUnsupported:
		return http.StatusNotImplemented
	case contract.ErrKindPermanent:
		if contract.IsReason(err, contract.ReasonNotFound) {
			return http.StatusNotFound
		}
		return http.StatusUnprocessableEntity
	case contract.ErrKindTransient:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func writePortJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePortError(w http.ResponseWriter, status int, err error) {
	env := portErrorEnvelope{
		Error:  err.Error(),
		Kind:   contract.ErrorKindOf(err),
		Reason: contract.ReasonOf(err),
	}
	writePortJSON(w, status, env)
}

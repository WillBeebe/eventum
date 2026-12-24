package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

const (
	maxControlLineBytes    = 1 << 20 // 1 MiB bounded local IPC frame
	maxUnixSocketPathBytes = 103     // fits Linux (108) and BSD/Darwin (104) sun_path including NUL

	RPCOpStatus  = "status"
	RPCOpPause   = "pause"
	RPCOpResume  = "resume"
	RPCOpShadow  = "shadow"
	RPCOpExplain = "explain"
)

// RPCRequest is a bounded typed control-plane request sent over the Unix socket.
type RPCRequest struct {
	Op      string          `json:"op"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// RPCError serializes a structured Eventum error cleanly across the Unix socket.
type RPCError struct {
	Kind    contract.ErrorKind  `json:"kind,omitempty"`
	Reason  contract.ReasonCode `json:"reason,omitempty"`
	Message string              `json:"message"`
}

// RPCResponse is a bounded typed response from the local Unix socket server.
type RPCResponse struct {
	OK      bool            `json:"ok"`
	Error   *RPCError       `json:"error,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// ShadowParams sets shadow mode on or off.
type ShadowParams struct {
	Shadow bool `json:"shadow"`
}

// ExplainParams identifies the swarm ID for explain.
type ExplainParams struct {
	SwarmID string `json:"swarm_id"`
}

// Server exposes supervisor control operations exclusively over a local
// owner-only Unix domain socket (0700 parent dir, 0600 socket, peer UID check,
// zero exposed TCP listeners).
type Server struct {
	store      *Store
	clock      contract.Clock
	socketPath string
	ownerUID   int

	mu        sync.Mutex
	listener  net.Listener
	closing   bool
	closed    bool
	closeOnce sync.Once
	doneCh    chan struct{}
	wg        sync.WaitGroup
}

// ListenUnix validates ownership/permissions, creates a private 0700 socket
// directory, binds a 0600 Unix stream socket (refusing symlinks), and returns
// a ready control Server.
func ListenUnix(store *Store, socketPath string, clk contract.Clock) (*Server, error) {
	if store == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor socket server requires non-nil Store")
	}
	if strings.TrimSpace(socketPath) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor socket path must not be empty")
	}
	if clk == nil {
		clk = contract.SystemClock{}
	}
	absSock, err := filepath.Abs(socketPath)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidID, "resolve socket path", err)
	}
	if len(absSock) > maxUnixSocketPathBytes {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unix socket path %q length %d exceeds %d-byte sun_path limit", absSock, len(absSock), maxUnixSocketPathBytes))
	}

	ownerUID := os.Geteuid()
	dir := filepath.Dir(absSock)
	if err := ensurePrivateDir(dir, "supervisor socket directory"); err != nil {
		return nil, err
	}

	if info, lerr := os.Lstat(absSock); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
				fmt.Sprintf("refusing symlink socket %q", absSock))
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld,
				fmt.Sprintf("non-socket file already exists at %q", absSock))
		}
		if err := verifyPathOwner(info, ownerUID, "supervisor socket"); err != nil {
			return nil, err
		}
		if probeConn, derr := (&net.Dialer{Timeout: 100 * time.Millisecond}).Dial("unix", absSock); derr == nil {
			_ = probeConn.Close()
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld,
				fmt.Sprintf("socket %q already actively served", absSock))
		}
		if rerr := os.Remove(absSock); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, rerr
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, lerr
	}

	ln, err := net.Listen("unix", absSock)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonLockHeld, "listen supervisor unix socket", err)
	}
	if err := os.Chmod(absSock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(absSock)
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized, "chmod supervisor socket 0600", err)
	}

	return &Server{
		store:      store,
		clock:      clk,
		socketPath: absSock,
		ownerUID:   ownerUID,
		listener:   ln,
		doneCh:     make(chan struct{}),
	}, nil
}

// Addr returns the bound Unix socket path.
func (s *Server) Addr() string { return s.socketPath }

// Done returns a channel closed once Shutdown finishes.
func (s *Server) Done() <-chan struct{} { return s.doneCh }

// Serve accepts authenticated owner connections until ctx is cancelled or Shutdown is called.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	stopDone := make(chan struct{})
	defer close(stopDone)

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Shutdown(context.Background())
		case <-stopDone:
		}
	}()

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closing := s.closing || s.closed
			s.mu.Unlock()
			if closing || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		s.mu.Lock()
		closing := s.closing || s.closed
		if !closing {
			s.wg.Add(1)
		}
		s.mu.Unlock()
		if closing {
			_ = conn.Close()
			continue
		}

		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

// Shutdown stops accepting new connections, drains active handlers, and removes the socket file.
func (s *Server) Shutdown(_ context.Context) error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		ln := s.listener
		s.mu.Unlock()

		if ln != nil {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				closeErr = err
			}
		}
		s.wg.Wait()
		_ = os.Remove(s.socketPath)

		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.doneCh)
	})
	return closeErr
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	// Verify peer UID before reading or processing any command.
	if err := verifyUnixPeerCred(conn, s.ownerUID); err != nil {
		writeRPCError(conn, err)
		return
	}

	br := bufio.NewReader(io.LimitReader(conn, maxControlLineBytes))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		writeRPCError(conn, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "read rpc request", err))
		return
	}
	if len(line) == 0 {
		writeRPCError(conn, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "empty rpc request"))
		return
	}
	if len(line) >= maxControlLineBytes && !strings.HasSuffix(string(line), "\n") {
		writeRPCError(conn, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "rpc request exceeds 1MiB limit"))
		return
	}

	var req RPCRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeRPCError(conn, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode rpc request", err))
		return
	}

	payload, herr := s.dispatchRPC(ctx, req)
	if herr != nil {
		writeRPCError(conn, herr)
		return
	}
	writeRPCResult(conn, payload)
}

func (s *Server) dispatchRPC(ctx context.Context, req RPCRequest) (any, error) {
	now := s.clock.Now().UTC()
	switch req.Op {
	case RPCOpStatus:
		return s.store.BuildStatusReport(ctx)

	case RPCOpPause:
		st, err := s.store.SetPaused(ctx, true, now)
		if err != nil {
			return nil, err
		}
		_, _ = s.store.AppendDecision(ctx, DecisionLogEntry{
			RecordedAt:  now.Format(sqliteTimeFormat),
			Tick:        st.TickCount,
			SwarmID:     ControlSwarmID,
			Watcher:     WatcherSupervisor,
			Action:      "control_paused",
			ReasonCode:  "operator_pause",
			Shadow:      st.ShadowMode,
			Dispatched:  false,
			PayloadJSON: `{"paused":true}`,
		})
		return st, nil

	case RPCOpResume:
		st, err := s.store.SetPaused(ctx, false, now)
		if err != nil {
			return nil, err
		}
		_, _ = s.store.AppendDecision(ctx, DecisionLogEntry{
			RecordedAt:  now.Format(sqliteTimeFormat),
			Tick:        st.TickCount,
			SwarmID:     ControlSwarmID,
			Watcher:     WatcherSupervisor,
			Action:      "control_resumed",
			ReasonCode:  "operator_resume",
			Shadow:      st.ShadowMode,
			Dispatched:  false,
			PayloadJSON: `{"paused":false}`,
		})
		return st, nil

	case RPCOpShadow:
		var p ShadowParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode shadow params", err)
		}
		st, err := s.store.SetShadowMode(ctx, p.Shadow, now)
		if err != nil {
			return nil, err
		}
		act := "control_shadow_off"
		if p.Shadow {
			act = "control_shadow_on"
		}
		_, _ = s.store.AppendDecision(ctx, DecisionLogEntry{
			RecordedAt:  now.Format(sqliteTimeFormat),
			Tick:        st.TickCount,
			SwarmID:     ControlSwarmID,
			Watcher:     WatcherSupervisor,
			Action:      act,
			ReasonCode:  "operator_shadow_toggle",
			Shadow:      st.ShadowMode,
			Dispatched:  false,
			PayloadJSON: mustPayloadJSON(map[string]any{"shadow_mode": p.Shadow}),
		})
		return st, nil

	case RPCOpExplain:
		var p ExplainParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode explain params", err)
		}
		return s.store.BuildExplainReport(ctx, strings.TrimSpace(p.SwarmID))

	default:
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unknown supervisor rpc operation %q", req.Op))
	}
}

func writeRPCResult(w io.Writer, v any) {
	var raw json.RawMessage
	if v != nil {
		b, _ := json.Marshal(v)
		raw = b
	}
	resp, _ := json.Marshal(RPCResponse{OK: true, Payload: raw})
	_, _ = w.Write(append(resp, '\n'))
}

func writeRPCError(w io.Writer, err error) {
	resp := RPCResponse{
		OK: false,
		Error: &RPCError{
			Kind:    contract.ErrorKindOf(err),
			Reason:  contract.ReasonOf(err),
			Message: err.Error(),
		},
	}
	b, _ := json.Marshal(resp)
	_, _ = w.Write(append(b, '\n'))
}

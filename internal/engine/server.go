package engine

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
	"github.com/WillBeebe/eventum/internal/router"
)

const (
	maxRPCLineBytes        = 1 << 20 // 1 MiB bounded local IPC frame
	maxUnixSocketPathBytes = 103     // fits Linux (108) and BSD/Darwin (104) sockaddr_un.sun_path including NUL
)

// Server exposes Engine operations exclusively over a local owner-only Unix
// domain socket (private 0700 directory, 0600 socket, peer UID check).
type Server struct {
	engine     *Engine
	socketPath string
	ownerUID   int

	mu         sync.Mutex
	listener   net.Listener
	closed     bool
	closing    bool
	closeOnce  sync.Once
	doneCh     chan struct{}
	wg         sync.WaitGroup
	onShutdown func()
}

// ListenUnix validates ownership/permissions, creates a private 0700 socket
// directory, binds a 0600 Unix stream socket, and returns a ready Server.
func ListenUnix(engine *Engine, socketPath string) (*Server, error) {
	if engine == nil {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "socket server requires non-nil Engine")
	}
	if strings.TrimSpace(socketPath) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "socket path must not be empty")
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
	if err := ensurePrivateOwnerDir(dir, ownerUID); err != nil {
		return nil, err
	}

	if info, lerr := os.Lstat(absSock); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("refusing symlink socket %q", absSock))
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld, fmt.Sprintf("non-socket file already exists at %q", absSock))
		}
		if err := verifyPathOwner(info, ownerUID, "socket"); err != nil {
			return nil, err
		}
		// Probe if an active daemon is already listening before cleaning up stale socket.
		if probeConn, derr := (&net.Dialer{Timeout: 100 * time.Millisecond}).Dial("unix", absSock); derr == nil {
			_ = probeConn.Close()
			return nil, contract.NewError(contract.ErrKindConflict, contract.ReasonLockHeld, fmt.Sprintf("socket %q already actively served", absSock))
		}
		if rerr := os.Remove(absSock); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, rerr
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, lerr
	}

	ln, err := net.Listen("unix", absSock)
	if err != nil {
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonLockHeld, "listen unix socket", err)
	}
	if err := os.Chmod(absSock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(absSock)
		return nil, contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized, "chmod socket 0600", err)
	}

	return &Server{
		engine:     engine,
		socketPath: absSock,
		ownerUID:   ownerUID,
		listener:   ln,
		doneCh:     make(chan struct{}),
	}, nil
}

// Addr returns the bound Unix socket path.
func (s *Server) Addr() string { return s.socketPath }

// Done returns a channel closed once Shutdown completes.
func (s *Server) Done() <-chan struct{} { return s.doneCh }

// Serve accepts authenticated owner connections until ctx is cancelled or
// Shutdown is invoked.
func (s *Server) Serve(ctx context.Context) error {
	ctx = ensureContext(ctx)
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

// Shutdown cleanly stops accepting new RPCs, drains active handlers, removes
// the Unix socket file, and closes Engine without cancelling remote work.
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
		if s.engine != nil {
			if err := s.engine.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.doneCh)
	})
	return closeErr
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	if err := verifyUnixPeerCred(conn, s.ownerUID); err != nil {
		writeRPCError(conn, err)
		return
	}

	br := bufio.NewReader(io.LimitReader(conn, maxRPCLineBytes))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		writeRPCError(conn, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "read rpc request", err))
		return
	}
	if len(line) == 0 {
		writeRPCError(conn, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "empty rpc request"))
		return
	}
	if len(line) >= maxRPCLineBytes && !strings.HasSuffix(string(line), "\n") {
		writeRPCError(conn, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "rpc request exceeds 1MiB limit"))
		return
	}

	var req RPCRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeRPCError(conn, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode rpc request", err))
		return
	}

	resPayload, triggerShutdown, herr := s.dispatchRPC(ctx, req)
	if herr != nil {
		writeRPCError(conn, herr)
		return
	}
	writeRPCResult(conn, resPayload)
	if triggerShutdown {
		go func() {
			_ = s.Shutdown(context.Background())
		}()
	}
}

func (s *Server) dispatchRPC(ctx context.Context, req RPCRequest) (any, bool, error) {
	switch req.Op {
	case RPCOpStatus:
		st, err := s.engine.Status(ctx)
		return st, false, err

	case RPCOpPause:
		var p AdminRequest
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &p); err != nil {
				return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode pause payload", err)
			}
		}
		err := s.engine.Pause(ctx, p.Operator, p.Justification)
		return map[string]bool{"paused": true}, false, err

	case RPCOpResume:
		var p AdminRequest
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &p); err != nil {
				return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode resume payload", err)
			}
		}
		dr, err := s.engine.Resume(ctx, p.Operator, p.Justification)
		return dr, false, err

	case RPCOpPublish:
		var p PublishParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode publish payload", err)
		}
		res, err := s.engine.PublishRaw(ctx, p.Principal, p.RawEvent)
		return res, false, err

	case RPCOpExplain:
		var p ExplainParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode explain payload", err)
		}
		rep, err := s.engine.Explain(ctx, p.RunKey)
		return rep, false, err

	case RPCOpCancel:
		var p AdminRequest
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode cancel payload", err)
		}
		err := s.engine.CancelRun(ctx, contract.Key(p.RunKey), p.Operator, p.Justification)
		return map[string]bool{"cancelled": true}, false, err

	case RPCOpDeadList:
		var p DeadListParams
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &p); err != nil {
				return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode dead_list payload", err)
			}
		}
		dls, err := s.engine.ListDeadLetters(ctx, p.Namespace, p.Limit)
		return dls, false, err

	case RPCOpRedrive:
		var p contract.RedriveRequest
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode redrive payload", err)
		}
		res, err := s.engine.Redrive(ctx, p)
		return res, false, err

	case RPCOpResolve:
		var p contract.OperatorResolution
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode resolve payload", err)
		}
		err := s.engine.Resolve(ctx, p)
		return map[string]bool{"resolved": true}, false, err

	case RPCOpBackfill:
		var p router.BackfillRequest
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode backfill payload", err)
		}
		res, err := s.engine.Backfill(ctx, p)
		return res, false, err

	case RPCOpPlan:
		var p PlanParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode plan payload", err)
		}
		var at time.Time
		if strings.TrimSpace(p.At) != "" {
			parsed, perr := contract.ParseUTC(p.At)
			if perr != nil {
				return nil, false, perr
			}
			at = parsed
		}
		rep, err := s.engine.Plan(ctx, p.GraphID, at)
		return rep, false, err

	case RPCOpBackup:
		var p BackupParams
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return nil, false, contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode backup payload", err)
		}
		man, err := s.engine.BackupTo(ctx, p.DestPath, p.Operator, p.Justification)
		return man, false, err

	case RPCOpJournalBytes:
		jb, err := s.engine.JournalBytes(ctx)
		return JournalBytesResult{JournalBytes: jb}, false, err

	case RPCOpShutdown:
		return map[string]bool{"stopping": true}, true, nil

	default:
		return nil, false, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, fmt.Sprintf("unknown rpc operation %q", req.Op))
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

func ensurePrivateOwnerDir(dir string, ownerUID int) error {
	if err := ensureDirPathComponentsSafe(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonDiskFull, "create private socket dir", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return contract.WrapError(contract.ErrKindPermanent, contract.ReasonUnauthorized, "chmod socket dir 0700", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("socket dir %q must be a real non-symlink directory", dir))
	}
	if info.Mode().Perm()&0o077 != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonUnauthorized, fmt.Sprintf("socket dir %q has insecure permissions %04o", dir, info.Mode().Perm()))
	}
	return verifyPathOwner(info, ownerUID, "socket directory")
}

func ensureDirPathComponentsSafe(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("refusing symlink socket dir %q", dir))
	}
	return nil
}

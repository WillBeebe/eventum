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
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
)

// Client communicates with an owner-only eventumd Unix domain socket Server.
type Client struct {
	socketPath string
	ownerUID   int
	timeout    time.Duration
}

// NewClient constructs a bounded Unix-socket client for eventumd control RPCs.
func NewClient(socketPath string) (*Client, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "supervisor socket path must not be empty")
	}
	return &Client{
		socketPath: socketPath,
		ownerUID:   os.Geteuid(),
		timeout:    15 * time.Second,
	}, nil
}

// Call executes one typed JSON-line RPC over the owner-only Unix domain socket.
func (c *Client) Call(ctx context.Context, op string, reqPayload any, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	info, err := os.Lstat(c.socketPath)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonNotFound, "stat supervisor unix socket", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonGraphSymlink,
			fmt.Sprintf("refusing symlink supervisor socket %q", c.socketPath))
	}
	if err := verifyPathOwner(info, c.ownerUID, "supervisor socket"); err != nil {
		return err
	}

	var rawReq json.RawMessage
	if reqPayload != nil {
		b, merr := json.Marshal(reqPayload)
		if merr != nil {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal supervisor rpc payload", merr)
		}
		rawReq = b
	}
	line, err := json.Marshal(RPCRequest{Op: op, Payload: rawReq})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if len(line) > maxControlLineBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "supervisor rpc request exceeds 1MiB limit")
	}

	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonNotStarted, "dial supervisor unix socket", err)
	}
	defer func() { _ = conn.Close() }()

	if err := verifyUnixPeerCred(conn, c.ownerUID); err != nil {
		return err
	}
	if c.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(c.timeout))
	}
	if _, err := conn.Write(line); err != nil {
		return err
	}

	br := bufio.NewReader(io.LimitReader(conn, maxControlLineBytes))
	respBytes, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var resp RPCResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode supervisor rpc response", err)
	}
	if !resp.OK {
		if resp.Error == nil {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "supervisor rpc failed with empty error")
		}
		return contract.NewError(resp.Error.Kind, resp.Error.Reason, resp.Error.Message)
	}
	if out != nil && len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, out); err != nil {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode supervisor rpc payload", err)
		}
	}
	return nil
}

// Status queries live daemon control state, swarm summaries, and recent decisions.
func (c *Client) Status(ctx context.Context) (StatusReport, error) {
	var out StatusReport
	err := c.Call(ctx, RPCOpStatus, nil, &out)
	return out, err
}

// Pause pauses side-effect dispatching while keeping observation active.
func (c *Client) Pause(ctx context.Context) (ControlState, error) {
	var out ControlState
	err := c.Call(ctx, RPCOpPause, nil, &out)
	return out, err
}

// Resume resumes side-effect dispatching.
func (c *Client) Resume(ctx context.Context) (ControlState, error) {
	var out ControlState
	err := c.Call(ctx, RPCOpResume, nil, &out)
	return out, err
}

// SetShadow toggles shadow mode on or off at runtime.
func (c *Client) SetShadow(ctx context.Context, shadow bool) (ControlState, error) {
	var out ControlState
	err := c.Call(ctx, RPCOpShadow, ShadowParams{Shadow: shadow}, &out)
	return out, err
}

// Explain returns persisted decision log, outbox, latches, and watcher states for swarmID.
func (c *Client) Explain(ctx context.Context, swarmID string) (ExplainReport, error) {
	var out ExplainReport
	err := c.Call(ctx, RPCOpExplain, ExplainParams{SwarmID: swarmID}, &out)
	return out, err
}

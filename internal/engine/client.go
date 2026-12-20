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
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/router"
)

// Client talks to an owner-only local Eventum Unix domain socket Server.
type Client struct {
	socketPath string
	ownerUID   int
	timeout    time.Duration
}

// NewClient constructs a bounded Unix-socket client verifying path & peer UID.
func NewClient(socketPath string) (*Client, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "socket path must not be empty")
	}
	return &Client{
		socketPath: socketPath,
		ownerUID:   os.Geteuid(),
		timeout:    15 * time.Second,
	}, nil
}

// Call sends one typed RPC request over the owner-only Unix socket and decodes out.
func (c *Client) Call(ctx context.Context, op string, reqPayload any, out any) error {
	ctx = ensureContext(ctx)
	info, err := os.Lstat(c.socketPath)
	if err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonNotFound, "stat unix socket", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("refusing symlink socket %q", c.socketPath))
	}
	if err := verifyPathOwner(info, c.ownerUID, "socket"); err != nil {
		return err
	}

	var rawReq json.RawMessage
	if reqPayload != nil {
		b, merr := json.Marshal(reqPayload)
		if merr != nil {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "marshal rpc payload", merr)
		}
		rawReq = b
	}
	line, err := json.Marshal(RPCRequest{Op: op, Payload: rawReq})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if len(line) > maxRPCLineBytes {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, "rpc request exceeds 1MiB limit")
	}

	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return contract.WrapError(contract.ErrKindTransient, contract.ReasonNotStarted, "dial unix socket", err)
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

	br := bufio.NewReader(io.LimitReader(conn, maxRPCLineBytes))
	respBytes, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var resp RPCResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode rpc response", err)
	}
	if !resp.OK {
		if resp.Error == nil {
			return contract.NewError(contract.ErrKindPermanent, contract.ReasonCorruptState, "rpc failed with empty error")
		}
		return contract.NewError(resp.Error.Kind, resp.Error.Reason, resp.Error.Message)
	}
	if out != nil && len(resp.Payload) > 0 {
		if err := json.Unmarshal(resp.Payload, out); err != nil {
			return contract.WrapError(contract.ErrKindInvalid, contract.ReasonInvalidJSON, "decode rpc payload", err)
		}
	}
	return nil
}

// Status queries runtime status.
func (c *Client) Status(ctx context.Context) (contract.StatusReport, error) {
	var out contract.StatusReport
	err := c.Call(ctx, RPCOpStatus, nil, &out)
	return out, err
}

// Pause pauses new admissions on the running daemon.
func (c *Client) Pause(ctx context.Context, operator, justification string) error {
	return c.Call(ctx, RPCOpPause, AdminRequest{Operator: operator, Justification: justification}, nil)
}

// Resume unpauses admissions and drains ready work.
func (c *Client) Resume(ctx context.Context, operator, justification string) (DrainSummary, error) {
	var out DrainSummary
	err := c.Call(ctx, RPCOpResume, AdminRequest{Operator: operator, Justification: justification}, &out)
	return out, err
}

// Publish submits raw JSON event bytes over the authenticated local socket.
func (c *Client) Publish(ctx context.Context, principal string, rawEvent []byte) (PublishResult, error) {
	var out PublishResult
	err := c.Call(ctx, RPCOpPublish, PublishParams{Principal: principal, RawEvent: rawEvent}, &out)
	return out, err
}

// Explain inspects durable workflow state for runKey.
func (c *Client) Explain(ctx context.Context, runKey contract.Key) (contract.ExplainReport, error) {
	var out contract.ExplainReport
	err := c.Call(ctx, RPCOpExplain, ExplainParams{RunKey: runKey}, &out)
	return out, err
}

// Cancel requests operator cancellation of runKey.
func (c *Client) Cancel(ctx context.Context, runKey contract.Key, operator, justification string) error {
	return c.Call(ctx, RPCOpCancel, AdminRequest{RunKey: string(runKey), Operator: operator, Justification: justification}, nil)
}

// DeadList retrieves dead-lettered items.
func (c *Client) DeadList(ctx context.Context, namespace string, limit int) ([]contract.DeadLetterRecord, error) {
	var out []contract.DeadLetterRecord
	err := c.Call(ctx, RPCOpDeadList, DeadListParams{Namespace: namespace, Limit: limit}, &out)
	return out, err
}

// Redrive inspects or re-enqueues dead letters.
func (c *Client) Redrive(ctx context.Context, req contract.RedriveRequest) (contract.RedriveResult, error) {
	var out contract.RedriveResult
	err := c.Call(ctx, RPCOpRedrive, req, &out)
	return out, err
}

// Resolve submits an operator resolution for an EffectUnknown step.
func (c *Client) Resolve(ctx context.Context, res contract.OperatorResolution) error {
	return c.Call(ctx, RPCOpResolve, res, nil)
}

// Backfill invokes authorized bounded backfill.
func (c *Client) Backfill(ctx context.Context, req router.BackfillRequest) (router.BackfillResult, error) {
	var out router.BackfillResult
	err := c.Call(ctx, RPCOpBackfill, req, &out)
	return out, err
}

// Plan requests a strictly read-only Vestigium maintenance plan over the socket.
func (c *Client) Plan(ctx context.Context, graphID string, at time.Time) (contract.PlanReport, error) {
	var atStr string
	if !at.IsZero() {
		atStr = contract.FormatUTC(at.UTC())
	}
	var out contract.PlanReport
	err := c.Call(ctx, RPCOpPlan, PlanParams{GraphID: graphID, At: atStr}, &out)
	return out, err
}

// Backup requests an authorized consistent SQLite backup over the socket.
func (c *Client) Backup(ctx context.Context, destPath, operator, justification string) (contract.BackupManifest, error) {
	var out contract.BackupManifest
	err := c.Call(ctx, RPCOpBackup, BackupParams{
		DestPath:      destPath,
		Operator:      operator,
		Justification: justification,
	}, &out)
	return out, err
}

// JournalBytes queries exact canonical journal envelope byte usage over the socket.
func (c *Client) JournalBytes(ctx context.Context) (int64, error) {
	var out JournalBytesResult
	err := c.Call(ctx, RPCOpJournalBytes, nil, &out)
	return out.JournalBytes, err
}

// Shutdown requests graceful server stop over the owner-only Unix socket.
func (c *Client) Shutdown(ctx context.Context) error {
	return c.Call(ctx, RPCOpShutdown, nil, nil)
}

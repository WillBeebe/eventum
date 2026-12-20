package comlink

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/WillBeebe/eventum/contract"
)

// Compile-time check that *LocalLink satisfies WireTransport.
var _ WireTransport = (*LocalLink)(nil)

type linkDir struct {
	from string
	to   string
}

type bufferedDelivery struct {
	from   string
	to     string
	signed SignedFrame
}

// LocalLink is an in-process deterministic two-peer WireTransport for M4
// preview and C16 fault testing (lost acks, dropped sends, reordered frames,
// partitions, and reconnects) with zero network sockets or wall-clock sleeps.
type LocalLink struct {
	mu           sync.Mutex
	peers        map[string]*PeerNode
	partitioned  map[linkDir]bool
	dropAckCount map[linkDir]int
	dropSndCount map[linkDir]int
	bufCount     map[linkDir]int
	buffered     map[linkDir][]bufferedDelivery
	deliveredLog []SignedFrame
}

// NewLocalLink constructs an empty local two-peer test link.
func NewLocalLink() *LocalLink {
	return &LocalLink{
		peers:        make(map[string]*PeerNode),
		partitioned:  make(map[linkDir]bool),
		dropAckCount: make(map[linkDir]int),
		dropSndCount: make(map[linkDir]int),
		bufCount:     make(map[linkDir]int),
		buffered:     make(map[linkDir][]bufferedDelivery),
	}
}

// Register attaches a local PeerNode to the link.
func (l *LocalLink) Register(node *PeerNode) {
	if node == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.peers[node.ID()] = node
}

// SetPartitioned partitions or reconnects communication in both directions
// between peerA and peerB.
func (l *LocalLink) SetPartitioned(peerA, peerB string, partitioned bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.partitioned[linkDir{peerA, peerB}] = partitioned
	l.partitioned[linkDir{peerB, peerA}] = partitioned
}

// DropNextAck causes the next count deliveries from -> to to reach to's inbox
// and commit, then drop the return FederationAck so origin observes ErrKindUnknown.
func (l *LocalLink) DropNextAck(from, to string, count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropAckCount[linkDir{from, to}] += count
}

// DropNextSend drops the next count frames from -> to before reaching to.
func (l *LocalLink) DropNextSend(from, to string, count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropSndCount[linkDir{from, to}] += count
}

// BufferNextSends intercepts the next count frames from -> to without
// delivering them immediately, so the caller can flush them reordered.
func (l *LocalLink) BufferNextSends(from, to string, count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bufCount[linkDir{from, to}] += count
}

// FlushBufferedReverse delivers all buffered frames on from -> to in reverse
// order to exercise out-of-order arrival and contiguous cursor tracking.
func (l *LocalLink) FlushBufferedReverse(ctx context.Context, from, to string) ([]contract.FederationAck, error) {
	l.mu.Lock()
	dir := linkDir{from, to}
	items := slices.Clone(l.buffered[dir])
	delete(l.buffered, dir)
	dest := l.peers[to]
	l.mu.Unlock()

	if dest == nil {
		return nil, contract.NewError(contract.ErrKindTransient, contract.ReasonNotFound, fmt.Sprintf("peer %q not registered on link", to))
	}
	slices.Reverse(items)
	acks := make([]contract.FederationAck, 0, len(items))
	for _, it := range items {
		ack, err := dest.ReceiveSignedFrame(ctx, it.signed)
		if err != nil {
			return acks, err
		}
		acks = append(acks, ack)
	}
	return acks, nil
}

// Deliver implements WireTransport.Deliver.
func (l *LocalLink) Deliver(ctx context.Context, fromPeer, toPeer string, signed SignedFrame) (contract.FederationAck, error) {
	l.mu.Lock()
	dir := linkDir{fromPeer, toPeer}
	if l.partitioned[dir] {
		l.mu.Unlock()
		return contract.FederationAck{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			fmt.Sprintf("link partitioned between %q and %q", fromPeer, toPeer))
	}
	if l.dropSndCount[dir] > 0 {
		l.dropSndCount[dir]--
		l.mu.Unlock()
		return contract.FederationAck{}, contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown,
			fmt.Sprintf("simulated dropped frame %s -> %s", fromPeer, toPeer))
	}
	if l.bufCount[dir] > 0 {
		l.bufCount[dir]--
		l.buffered[dir] = append(l.buffered[dir], bufferedDelivery{from: fromPeer, to: toPeer, signed: signed})
		l.mu.Unlock()
		return contract.FederationAck{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			fmt.Sprintf("frame buffered for out-of-order delivery %s -> %s", fromPeer, toPeer))
	}
	dropAck := false
	if l.dropAckCount[dir] > 0 {
		l.dropAckCount[dir]--
		dropAck = true
	}
	dest := l.peers[toPeer]
	l.deliveredLog = append(l.deliveredLog, signed)
	l.mu.Unlock()

	if dest == nil {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindTransient, contract.ReasonNotFound,
			fmt.Sprintf("destination peer %q unreachable on local link", toPeer))
	}
	ack, err := dest.ReceiveSignedFrame(ctx, signed)
	if err != nil {
		return contract.FederationAck{}, err
	}
	if dropAck {
		return contract.FederationAck{}, contract.NewError(contract.ErrKindUnknown, contract.ReasonDispatchUnknown,
			fmt.Sprintf("simulated lost FederationAck from %q to %q after durable inbox commit", toPeer, fromPeer))
	}
	return ack, nil
}

// QueryCursor implements WireTransport.QueryCursor.
func (l *LocalLink) QueryCursor(ctx context.Context, fromPeer, toPeer string) (PeerCursorStatus, error) {
	l.mu.Lock()
	if l.partitioned[linkDir{fromPeer, toPeer}] {
		l.mu.Unlock()
		return PeerCursorStatus{}, contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown,
			fmt.Sprintf("link partitioned between %q and %q", fromPeer, toPeer))
	}
	dest := l.peers[toPeer]
	l.mu.Unlock()
	if dest == nil {
		return PeerCursorStatus{}, contract.NewError(contract.ErrKindTransient, contract.ReasonNotFound,
			fmt.Sprintf("peer %q unreachable", toPeer))
	}
	return dest.CursorStatusForOrigin(ctx, fromPeer)
}

// FetchReceipts implements WireTransport.FetchReceipts.
func (l *LocalLink) FetchReceipts(ctx context.Context, fromPeer, toPeer string, afterSeq uint64, limit int) ([]SignedFrame, error) {
	l.mu.Lock()
	if l.partitioned[linkDir{fromPeer, toPeer}] {
		l.mu.Unlock()
		return nil, contract.NewError(contract.ErrKindTransient, contract.ReasonDispatchUnknown,
			fmt.Sprintf("link partitioned between %q and %q", fromPeer, toPeer))
	}
	dest := l.peers[toPeer]
	l.mu.Unlock()
	if dest == nil {
		return nil, contract.NewError(contract.ErrKindTransient, contract.ReasonNotFound,
			fmt.Sprintf("peer %q unreachable", toPeer))
	}
	return dest.PollSignedReceiptsForPeer(ctx, fromPeer, afterSeq, limit)
}

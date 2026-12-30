package quic

import (
	"context"
	"runtime"
	"sync"

	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/utils/ringbuffer"
	"github.com/apernet/quic-go/internal/wire"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent      chan struct{} // used to notify Add that a datagram was dequeued

	rcvMx       sync.Mutex
	yieldOnFull bool
	yielded     bool
	rcvQueue    ringbuffer.RingBuffer[[]byte]
	alloc       func(int) []byte
	rcvd        chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	for {
		if h.closeErr != nil {
			h.sendMx.Unlock()
			return h.closeErr
		}
		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			h.sendQueue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		h.sendMx.Unlock()
		select {
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// EnableDatagramReceiveYield gives an active consumer a chance to drain a
// burst on a single CPU before dropping a datagram. It does not wait for
// a read or increase the queue capacity.
func (c *Conn) EnableDatagramReceiveYield() {
	if q := c.datagramQueue; q != nil {
		q.rcvMx.Lock()
		q.yieldOnFull = true
		q.rcvMx.Unlock()
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	var queued bool
	h.rcvMx.Lock()
	// The connection loop is the only producer. Drop the mutex before
	// yielding and recheck capacity afterwards. Without reader progress
	// a full queue only yields once, even if more packets keep arriving.
	if h.rcvQueue.Len() == maxDatagramRcvQueueLen && h.yieldOnFull && !h.yielded {
		h.yielded = true
		h.rcvMx.Unlock()
		runtime.Gosched()
		h.rcvMx.Lock()
	}
	if h.rcvQueue.Len() < maxDatagramRcvQueueLen {
		n := len(f.Data)
		var data []byte
		if h.alloc != nil {
			data = h.alloc(n)
		}
		if len(data) != n || data == nil {
			data = make([]byte, n)
		}
		copy(data, f.Data)
		h.rcvQueue.PushBack(data[:n:n])
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()
	if !queued && h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		h.rcvMx.Lock()
		if !h.rcvQueue.Empty() {
			data := h.rcvQueue.PopFront()
			h.yielded = false
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	// Called by the connection loop after it has stopped packing packets.
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	h.closeErr = e
	close(h.closed)
	for !h.sendQueue.Empty() {
		releaseDatagram(h.sendQueue.PopFront().ReleasePayload())
	}
}

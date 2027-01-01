package quic

import "sync"

// SetDatagramAllocator sets a per-connection receive allocator. Each returned
// slice must be exclusively owned by the queue and then by the ReceiveDatagram
// caller. The allocator must not block or call back into the connection.
// Returning nil selects the normal allocation path.
func (c *Conn) SetDatagramAllocator(alloc func(int) []byte) {
	if q := c.datagramQueue; q != nil {
		q.rcvMx.Lock()
		q.alloc = alloc
		q.rcvMx.Unlock()
	}
}

const datagramBufferSize = 1280

var datagramSendPool = sync.Pool{New: func() any { return new([datagramBufferSize]byte) }}

func copyDatagram(p []byte) ([]byte, bool) {
	var b []byte
	if len(p) >= datagramBufferSize/2 && len(p) <= datagramBufferSize {
		b = datagramSendPool.Get().(*[datagramBufferSize]byte)[:len(p)]
	} else {
		b = make([]byte, len(p))
	}
	copy(b, p)
	return b, cap(b) == datagramBufferSize
}

func releaseDatagram(b []byte) {
	if cap(b) == datagramBufferSize {
		datagramSendPool.Put((*[datagramBufferSize]byte)(b[:datagramBufferSize]))
	}
}

// DatagramReceiveBacklog estimates how much work is still on its way to
// ReceiveDatagram. Read the input queue first, so a packet moving between
// queues may be counted twice. Never hold both locks at once.
func (c *Conn) DatagramReceiveBacklog() int {
	c.receivedPackets.mx.Lock()
	n := c.receivedPackets.main.Len()+c.receivedPackets.side.Len()
	c.receivedPackets.mx.Unlock()
	if q := c.datagramQueue; q != nil {
		q.rcvMx.Lock()
		n += q.rcvQueue.Len()
		q.rcvMx.Unlock()
	}
	return n
}

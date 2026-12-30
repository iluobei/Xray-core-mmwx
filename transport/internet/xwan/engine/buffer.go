package xwan

import "sync"

// Both ends own their queued stream data. The application can reuse its
// write buffer immediately, and FEC can retire a packet even with a slow reader.
// The box mutex protects all queue operations.
type byteQueue struct{ first, last *chunk }

type chunk struct {
	next   *chunk
	lo, hi int
	data   [4096 - 24]byte
}

var chunkPool = sync.Pool{New: func() any { return new(chunk) }}

func (q *byteQueue) write(p []byte) {
	for len(p) > 0 {
		c := q.last
		if c == nil || c.hi == len(c.data) {
			c = chunkPool.Get().(*chunk)
			if q.last == nil {
				q.first = c
			} else {
				q.last.next = c
			}
			q.last = c
		}
		n := copy(c.data[c.hi:], p)
		c.hi += n
		p = p[n:]
	}
}

func (q *byteQueue) pop() {
	c := q.first
	q.first = c.next
	if q.first == nil {
		q.last = nil
	}
	c.next, c.lo, c.hi = nil, 0, 0
	chunkPool.Put(c)
}

func (q *byteQueue) read(p []byte) (n int) {
	for q.first != nil && n < len(p) {
		c := q.first
		k := copy(p[n:], c.data[c.lo:c.hi])
		c.lo += k
		n += k
		if c.lo == c.hi {
			q.pop()
		}
	}
	return
}

func (q *byteQueue) reset() {
	for q.first != nil {
		q.pop()
	}
}

// Only a full original can stay in the decoder history. QUIC calls this
// allocator before queuing. Other sizes use ordinary owned byte slices.
var receivePackets = sync.Pool{New: func() any { return new([maxDatagram]byte) }}

func allocateDatagram(n int) []byte {
	if n != maxDatagram {
		return nil
	}
	return receivePackets.Get().(*[maxDatagram]byte)[:]
}

// The sender owns a symbol until its entire block has been confirmed.
var sendSymbols = sync.Pool{New: func() any { return new([symbolSize]byte) }}

// A block is private to tx until its final retirement. Reset timestamps,
// acknowledgements and repair state as well as all symbol references.
var sendBlocks = sync.Pool{New: func() any { return new(txBlock) }}

func (b *txBlock) release() {
	if b == nil {
		return
	}
	for i := range b.sym {
		s := &b.sym[i]
		if cap(s.data) == symbolSize {
			sendSymbols.Put((*[symbolSize]byte)(s.data[:symbolSize]))
		}
	}
	*b = txBlock{}
	sendBlocks.Put(b)
}

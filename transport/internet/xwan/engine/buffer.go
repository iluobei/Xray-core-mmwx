package xwan

import "sync"

// The send queue copies writes before the application reuses the
// buffer. A box's mutex protects its queues.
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

// Full originals may be shared by the decoder and a stream. QUIC calls this
// allocator before queuing. Other sizes use ordinary owned byte slices.
var receivePackets = sync.Pool{New: func() any { return new([maxDatagram]byte) }}

func allocateDatagram(n int) []byte {
	if n != maxDatagram {
		return nil
	}
	return receivePackets.Get().(*[maxDatagram]byte)[:]
}

// The sender owns a symbol until its entire block has been confirmed.
// Allocate incrementally in eight-packet pages. A page never spans two
// acknowledgement blocks and is returned only after all of its slots retire.
// The skipped byte plus the seven-byte header aligns each payload
// to eight bytes. Retransmission writes only the header.
type sendPage [8][maxDatagram + 1]byte

var sendPages = sync.Pool{New: func() any { return new(sendPage) }}

func (b *txBlock) packet(i int) []byte {
	page := &b.pages[i/len(sendPage{})]
	if *page == nil {
		*page = sendPages.Get().(*sendPage)
	}
	return (*page)[i%len(sendPage{})][1:]
}

// A block is private to tx until its final retirement. Reset timestamps,
// acknowledgements and repair state as well as all symbol references.
var sendBlocks = sync.Pool{New: func() any { return new(txBlock) }}

func (b *txBlock) release() {
	if b == nil {
		return
	}
	for _, p := range b.pages {
		if p != nil {
			sendPages.Put(p)
		}
	}
	*b = txBlock{}
	sendBlocks.Put(b)
}

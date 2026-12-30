package xwan

import (
	"sync"
	"sync/atomic"
)

// A full symbol can carry at most one record larger than half a symbol.
// Only share near-full records so that tiny writes can't pin whole packets.
// The decoder reads the original, immutable symbol. The inbox changes only
// the slice header as the application reads. Either owner may finish first.
type receivePart struct {
	next     *receivePart
	data     []byte
	packet   *[maxDatagram]byte
	chunk    *chunk
	released atomic.Bool
}

var receiveParts = sync.Pool{New: func() any { return new(receivePart) }}

func (p *receivePart) release() {
	if p.packet != nil {
		if !p.released.Swap(true) {
			return
		}
		p.released.Store(false)
		receivePackets.Put(p.packet)
		p.packet = nil
	} else {
		chunkPool.Put(p.chunk)
		p.chunk = nil
	}
	p.data = nil
	receiveParts.Put(p)
}

func (h *slidingHistEntry) shareable(data []byte) bool {
	return len(data) > 1024 && h != nil && h.packet != nil && h.shared == nil
}

type receiveQueue struct{ first, last *receivePart }

func (q *receiveQueue) join(t receiveQueue) {
	if t.first == nil {
		return
	}
	if q.last == nil {
		q.first = t.first
	} else {
		q.last.next = t.first
	}
	q.last = t.last
}

func (q *receiveQueue) appendPart() *receivePart {
	p := receiveParts.Get().(*receivePart)
	q.join(receiveQueue{p, p})
	return p
}

func (q *receiveQueue) write(b []byte, h *slidingHistEntry) {
	// After a short record, use the space we already own. Alternating
	// tiny and full writes must not leave one almost empty chunk per pair.
	if p := q.last; p != nil && p.chunk != nil && len(b) <= cap(p.data)-len(p.data) {
		p.data = append(p.data, b...)
		return
	}
	if h.shareable(b) {
		p := q.appendPart()
		p.data, p.packet = b[:len(b):len(b)], h.packet
		h.shared = p
		return
	}
	for len(b) > 0 {
		p := q.last
		if p == nil || p.chunk == nil || len(p.data) == cap(p.data) {
			p = q.appendPart()
			p.chunk = chunkPool.Get().(*chunk)
			p.data = p.chunk.data[:0]
		}
		n := min(len(b), cap(p.data)-len(p.data))
		p.data = append(p.data, b[:n]...)
		b = b[n:]
	}
}

func (q *receiveQueue) pop() {
	p := q.first
	q.first = p.next
	if q.first == nil {
		q.last = nil
	}
	p.next = nil
	p.release()
}

func (q *receiveQueue) read(b []byte) (n int) {
	for q.first != nil && n < len(b) {
		p := q.first
		k := copy(b[n:], p.data)
		p.data = p.data[k:]
		n += k
		if len(p.data) == 0 {
			q.pop()
		}
	}
	return
}

func (q *receiveQueue) reset() {
	for q.first != nil {
		q.pop()
	}
}

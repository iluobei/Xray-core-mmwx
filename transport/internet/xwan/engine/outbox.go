package xwan

import (
	"os"
	"sync"
	"sync/atomic"
)

const (
	sendBuffer = 512 << 10 // what one stream may hold that has not been sent yet
	// A writer that waits goes on once this much has been sent. It is little because Xray cuts a
	// half-closed connection that shows no activity for a second.
	sendStep = 32 << 10
	// Keep full writer headroom for a few busy streams. The others can
	// still refill one step while a second step is being transmitted.
	wideBuffers  = 4
	sharedBuffer = 2 * sendStep
)

// outbox holds what the streams have to send through the engine, which takes it a symbol at a
// time, from each stream in turn.
type outbox struct {
	mu          sync.Mutex
	streams     map[uint64]*outStream
	tail        *outStream // last ready stream in a circular FIFO, tail.next is first
	wide        int        // nonempty streams using the larger buffer
	stuck       bool       // but for the connection's credit
	sent, limit uint64     // bytes of data of all streams, and how many the receiver allows
	first       uint64     // how many it allows a stream before it has said so
	wake        chan struct{}
	other       atomic.Int64 // bytes that went out besides the engine and have not been paced yet
	err         error
}

func newOutbox(limit, first uint64) *outbox {
	return &outbox{streams: make(map[uint64]*outStream), limit: limit, first: first, wake: make(chan struct{}, 1)}
}

type outStream struct {
	box     *outbox
	id      uint64
	chunks  byteQueue
	size    int
	off     uint64
	limit   uint64
	wide    bool
	ended   bool
	aborted bool
	code    uint64
	next    *outStream // nil unless in the ready queue
	err     error
	done    func() // called once nothing more will be sent
	room    chan struct{}
	writing sync.Mutex
	dead    deadline
}

func (o *outbox) open(id uint64, done func()) *outStream {
	s := &outStream{box: o, id: id, limit: o.first, done: done, room: make(chan struct{}, 1)}
	o.mu.Lock()
	defer o.mu.Unlock()
	if s.err = o.err; s.err == nil {
		o.streams[id] = s
	}
	return s
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// may tells whether the stream has something to send, the connection's credit aside.
func (s *outStream) may() bool {
	return s.err == nil && (s.aborted || s.size > 0 && s.off < s.limit || s.size == 0 && s.ended)
}

func (s *outStream) push() {
	if s.next != nil || !s.may() {
		return
	}
	o := s.box
	if o.tail == nil {
		s.next = s
	} else {
		s.next = o.tail.next
		o.tail.next = s
	}
	o.tail = s
	o.stuck = false
	signal(o.wake)
}

// pop unlinks the first ready stream. The caller holds o.mu.
func (o *outbox) pop() {
	s := o.tail.next
	if s == o.tail {
		o.tail = nil
	} else {
		o.tail.next = s.next
	}
	s.next = nil
}

// A busy stream keeps its allowance until drained. A new stream must
// not move an existing writer's wake-up point further away.
func (s *outStream) capacity() int {
	if s.wide {
		return sendBuffer
	}
	return sharedBuffer
}

func (s *outStream) releaseBuffer() {
	if s.wide {
		s.box.wide--
		s.wide = false
	}
}

// finish forgets the stream.
func (s *outStream) finish(err error) {
	if s.err != nil {
		return
	}
	s.chunks.reset()
	s.releaseBuffer()
	s.err, s.size = err, 0
	delete(s.box.streams, s.id)
	signal(s.room)
	go s.done()
}

func (s *outStream) Write(p []byte) (n int, err error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	for {
		s.box.mu.Lock()
		if s.err != nil || s.ended {
			err = s.err
			if s.ended {
				err = os.ErrClosed
			}
			s.box.mu.Unlock()
			return n, err
		}
		if n < len(p) && !s.wide && s.box.wide < wideBuffers {
			s.wide = true
			s.box.wide++
		}
		if take := min(len(p)-n, s.capacity()-s.size); take > 0 {
			s.add(p[n : n+take])
			n += take
			s.push()
		}
		s.box.mu.Unlock()
		if n == len(p) {
			return n, nil
		}
		select {
		case <-s.room:
		case <-s.dead.wait():
			return n, os.ErrDeadlineExceeded
		}
	}
}

func (s *outStream) add(p []byte) {
	s.size += len(p)
	s.chunks.write(p)
}

// end lets the stream end after what has been written.
func (s *outStream) end() {
	s.box.mu.Lock()
	defer s.box.mu.Unlock()
	if !s.ended {
		s.ended = true
		signal(s.room)
		s.push()
	}
}

// abort drops what has not been sent and tells the receiver so. A stream that has ended is left
// alone: all of it still arrives.
func (s *outStream) abort(code uint64) {
	s.box.mu.Lock()
	defer s.box.mu.Unlock()
	if s.err == nil && !s.ended {
		s.chunks.reset()
		s.releaseBuffer()
		s.ended, s.aborted, s.code, s.size = true, true, code, 0
		signal(s.room)
		s.push()
		// An already queued stream may be waiting on connection credit.
		// RESET consumes no credit, so it must wake the writer as well.
		if s.box.stuck {
			s.box.stuck = false
			signal(s.box.wake)
		}
	}
}

// drop is for a receiver that wants no more.
func (s *outStream) drop(err error) {
	s.box.mu.Lock()
	defer s.box.mu.Unlock()
	s.finish(err)
}

// put appends one record to a symbol.
func (s *outStream) put(b []byte) []byte {
	if s.aborted {
		b = appendRecordHead(b, s.id, recordReset, s.code)
		s.finish(os.ErrClosed)
		return b
	}
	start := len(b)
	b = appendRecordHead(b, s.id, recordData, s.off)
	n := min(uint64(s.size), s.limit-s.off, s.box.limit-s.box.sent, uint64(symbolSize-len(b)-2))
	last := s.ended && n == uint64(s.size)
	if n == 0 && !last {
		return b[:start]
	}
	if last {
		b = appendRecordHead(b[:start], s.id, recordEnd, s.off)
	}
	b = be.AppendUint16(b, uint16(n))
	s.off += n
	s.box.sent += n
	s.size -= int(n)
	b = append(b, make([]byte, int(n))...)
	s.chunks.read(b[len(b)-int(n):])
	// Notify only on crossing the refill threshold. The signal is buffered.
	if threshold := s.capacity() - sendStep; s.size <= threshold && s.size+int(n) > threshold {
		signal(s.room)
	}
	if s.size == 0 {
		s.releaseBuffer()
	}
	if last {
		s.finish(os.ErrClosed)
	}
	return b
}

func (o *outbox) waiting() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.tail != nil && !o.stuck
}

// fill appends records to an empty symbol until it is full or nothing is left.
func (o *outbox) fill(b []byte) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	// Visit each stream at most once, even if all lack connection credit.
	last := o.tail
	for o.tail != nil && symbolSize-len(b) > maxRecordHead {
		s := o.tail.next
		if s.may() {
			b = s.put(b)
		}
		if s.may() {
			o.tail = s
		} else {
			o.pop()
		}
		if s == last {
			break
		}
	}
	o.stuck = len(b) == 0
	return b
}

// credit takes what the receiver allows: to stream id-1, or for 0 to all together.
func (o *outbox) credit(id, limit uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id == 0 {
		if limit > o.limit {
			o.limit, o.stuck = limit, false
			signal(o.wake)
		}
	} else if s := o.streams[id-1]; s != nil && limit > s.limit {
		s.limit = limit
		s.push()
	}
}

func (o *outbox) fail(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
	for o.tail != nil {
		o.pop()
	}
	for _, s := range o.streams {
		s.finish(err)
	}
}

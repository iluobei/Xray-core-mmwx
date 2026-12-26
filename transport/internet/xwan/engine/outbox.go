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
)

// outbox holds what the streams have to send through the engine, which takes it a symbol at a
// time, from each stream in turn.
type outbox struct {
	mu          sync.Mutex
	streams     map[uint64]*outStream
	ready       []*outStream // that have something to send and may
	stuck       bool         // but for the connection's credit
	sent, limit uint64       // bytes of data of all streams, and how many the receiver allows
	first       uint64       // how many it allows a stream before it has said so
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
	chunks  [][]byte
	size    int
	off     uint64
	limit   uint64
	ended   bool
	aborted bool
	code    uint64
	queued  bool // it is in box.ready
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
	if !s.queued && s.may() {
		s.queued = true
		s.box.ready = append(s.box.ready, s)
		s.box.stuck = false
		signal(s.box.wake)
	}
}

// finish forgets the stream.
func (s *outStream) finish(err error) {
	if s.err != nil {
		return
	}
	s.err, s.chunks, s.size = err, nil, 0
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
		if take := min(len(p)-n, sendBuffer-s.size); take > 0 {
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
	if k := len(s.chunks) - 1; k >= 0 && cap(s.chunks[k])-len(s.chunks[k]) >= len(p) {
		s.chunks[k] = append(s.chunks[k], p...)
		return
	}
	s.chunks = append(s.chunks, append(make([]byte, 0, max(len(p), 2048)), p...))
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
		s.ended, s.aborted, s.code, s.chunks, s.size = true, true, code, nil, 0
		signal(s.room)
		s.push()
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
	for n > 0 {
		c := s.chunks[0]
		k := min(n, uint64(len(c)))
		b, n = append(b, c[:k]...), n-k
		if s.chunks[0] = c[k:]; k == uint64(len(c)) {
			s.chunks = s.chunks[1:]
		}
	}
	if s.size <= sendBuffer-sendStep {
		signal(s.room)
	}
	if last {
		s.finish(os.ErrClosed)
	}
	return b
}

func (o *outbox) waiting() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.ready) > 0 && !o.stuck
}

// fill appends records to an empty symbol until it is full or nothing is left.
func (o *outbox) fill(b []byte) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	for n := len(o.ready); n > 0 && symbolSize-len(b) > maxRecordHead; n-- {
		s := o.ready[0]
		o.ready = o.ready[1:]
		if s.may() {
			b = s.put(b)
		}
		if s.queued = s.may(); s.queued {
			o.ready = append(o.ready, s)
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
	o.err, o.ready = err, nil
	for _, s := range o.streams {
		s.finish(err)
	}
}

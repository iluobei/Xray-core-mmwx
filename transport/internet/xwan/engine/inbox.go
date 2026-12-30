package xwan

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sync"
)

// inbox puts what the engine brings back into streams, and allows the sender as much more as
// has been read.
type inbox struct {
	mu            sync.Mutex
	streams       map[uint64]*inStream
	window, first uint64 // how much may wait to be read: of all streams, and of one
	came, read    uint64 // bytes of data of all streams
	limit         uint64
	grants        map[uint64]uint64 // not sent yet: by stream + 1, 0 for the connection
	wake          chan struct{}
	err           error
}

func newInbox(window, first uint64) *inbox {
	return &inbox{streams: make(map[uint64]*inStream), window: window, first: first, limit: window,
		grants: make(map[uint64]uint64), wake: make(chan struct{}, 1)}
}

type inStream struct {
	box       *inbox
	id        uint64
	ready     receiveQueue          // in order, not read yet
	ahead     map[uint64]pendingRun // by starting offset
	lastAhead uint64                // start of the most recent run
	next      uint64                // the offset at which ready ends
	read      uint64
	limit     uint64
	end       uint64 // the stream's length, once it is known
	ended     bool
	err       error
	more      chan struct{}
	answered  bool // the first byte, which tells whether there is a connection, has been read
	answering sync.Mutex
	dead      deadline
}

func (x *inbox) open(id uint64) *inStream {
	s := &inStream{box: x, id: id, limit: x.first, more: make(chan struct{}, 1)}
	x.mu.Lock()
	defer x.mu.Unlock()
	s.err = x.err
	x.streams[id] = s
	return s
}

// symbol accepts borrowed input. Only symbolFrom can share an owned packet.
func (x *inbox) symbol(b []byte) error { return x.symbolFrom(b, nil) }

func (x *inbox) symbolFrom(b []byte, h *slidingHistEntry) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	for {
		r, rest, ok, err := nextRecord(b)
		if !ok {
			return err
		}
		b = rest
		if x.came += uint64(len(r.data)); x.came > x.limit {
			return errFrame
		}
		s := x.streams[r.stream]
		if s == nil {
			x.consume(uint64(len(r.data))) // it has been closed
			continue
		}
		if err := s.takeFrom(r, h); err != nil {
			return err
		}
	}
}

// On a lossy path a single hole can put many full records out of order.
// For borrowed input keep a copy until the hole closes. Pool only near-full
// records so a large number of small writes cannot pin whole symbols.
var reorderSymbols = sync.Pool{New: func() any { return new([symbolSize]byte) }}

func copyAhead(data []byte) []byte {
	if len(data) <= 1024 || len(data) > symbolSize {
		return bytes.Clone(data)
	}
	buf := reorderSymbols.Get().(*[symbolSize]byte)
	return buf[:copy(buf[:], data)]
}

func releaseAhead(data []byte) {
	if cap(data) == symbolSize && len(data) > 1024 {
		reorderSymbols.Put((*[symbolSize]byte)(data[:symbolSize]))
	}
}

// Keep a single reordered record compact. When full records keep arriving
// past the same hole, enqueue owned packets or copy borrowed bytes.
// Short, disjoint records must not pin a whole chunk each.
type pendingRun struct {
	first []byte
	rest  receiveQueue
	size  uint64
}

func (r *pendingRun) release() {
	releaseAhead(r.first)
	r.rest.reset()
}

func (s *inStream) hold(offset uint64, data []byte, h *slidingHistEntry) error {
	if s.ahead == nil {
		s.ahead = make(map[uint64]pendingRun)
	}
	if old, ok := s.ahead[offset]; ok {
		// Replacing the first record must never discard the rest of its run.
		if old.first == nil && old.rest.first != nil {
			// Never overwrite a shared FEC source with a conflicting duplicate.
			if !bytes.Equal(old.rest.first.data, data) {
				return errFrame
			}
			return nil
		}
		if len(old.first) != len(data) {
			return errFrame
		}
		copy(old.first, data)
		return nil
	}
	if len(data) > 1024 {
		if r, ok := s.ahead[s.lastAhead]; ok && r.size > 1024 && s.lastAhead+r.size == offset {
			r.rest.write(data, h)
			r.size += uint64(len(data))
			s.ahead[s.lastAhead] = r
			return nil
		}
	}
	run := pendingRun{size: uint64(len(data))}
	if h.shareable(data) {
		run.rest.write(data, h)
	} else {
		run.first = copyAhead(data)
	}
	s.ahead[offset] = run
	s.lastAhead = offset
	return nil
}

func (s *inStream) take(r record) error { return s.takeFrom(r, nil) }

func (s *inStream) takeFrom(r record, h *slidingHistEntry) error {
	if r.kind == recordReset {
		if s.err == nil {
			s.err = fmt.Errorf("xwan: stream reset by the other end (%d)", r.offset)
		}
		signal(s.more)
		return nil
	}
	if r.offset+uint64(len(r.data)) > s.limit {
		return errFrame
	}
	if r.kind == recordEnd {
		s.end, s.ended = r.offset+uint64(len(r.data)), true
	}
	if r.offset != s.next {
		if err := s.hold(r.offset, r.data, h); err != nil {
			return err
		}
	} else if len(r.data) > 0 {
		s.ready.write(r.data, h)
		s.next += uint64(len(r.data))
		for len(s.ahead) > 0 {
			d, ok := s.ahead[s.next]
			if !ok {
				break
			}
			delete(s.ahead, s.next)
			s.ready.write(d.first, nil)
			releaseAhead(d.first)
			s.ready.join(d.rest)
			s.next += d.size
		}
	}
	if s.ready.first != nil || s.ended && s.next == s.end {
		signal(s.more)
	}
	return nil
}

// silent tells whether nothing has come for the stream, which is still wanted.
func (s *inStream) silent() bool {
	s.box.mu.Lock()
	defer s.box.mu.Unlock()
	return s.err == nil && s.next == 0 && len(s.ahead) == 0 && !s.ended
}

// consume makes room for n more bytes on the connection.
func (x *inbox) consume(n uint64) {
	x.read += n
	if limit := x.read + x.window; limit-x.limit >= x.window/4 {
		x.limit, x.grants[0] = limit, limit
		signal(x.wake)
	}
}

func (s *inStream) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.box.mu.Lock()
		n = s.ready.read(p)
		if n > 0 {
			s.read += uint64(n)
			s.box.consume(uint64(n))
			if limit := s.read + s.box.first; !s.ended && limit-s.limit >= s.box.first/4 {
				s.limit, s.box.grants[s.id+1] = limit, limit
				signal(s.box.wake)
			}
		} else if err = s.err; err == nil && s.ended && s.next == s.end {
			err = io.EOF
		}
		if s.ready.first != nil || err != nil {
			signal(s.more) // for a second reader
		}
		s.box.mu.Unlock()
		if n > 0 || err != nil {
			return n, err
		}
		select {
		case <-s.more:
		case <-s.dead.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// close forgets the stream. What still comes for it is dropped.
func (s *inStream) close() {
	x := s.box
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.streams[s.id] != s {
		return
	}
	delete(x.streams, s.id)
	delete(x.grants, s.id+1)
	left := s.next - s.read
	for _, d := range s.ahead {
		left += d.size
		d.release()
	}
	x.consume(left)
	s.ready.reset()
	s.ahead, s.err = nil, os.ErrClosed
	signal(s.more)
}

func (x *inbox) fail(err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.err = err
	for _, s := range x.streams {
		if s.err == nil {
			s.err = err
		}
		signal(s.more)
	}
}

// granted appends what the sender has not been told yet, in varints: stream + 1 and limit.
func (x *inbox) granted(b []byte) []byte {
	x.mu.Lock()
	defer x.mu.Unlock()
	for id, limit := range x.grants {
		b = appendVarint(appendVarint(b, id), limit)
	}
	clear(x.grants)
	return b
}

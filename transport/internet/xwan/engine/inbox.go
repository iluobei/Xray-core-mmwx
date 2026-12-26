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
	ready     [][]byte          // in order, not read yet
	ahead     map[uint64][]byte // by offset: what lies before has not come yet
	next      uint64            // the offset at which ready ends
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
	s := &inStream{box: x, id: id, limit: x.first, ahead: make(map[uint64][]byte), more: make(chan struct{}, 1)}
	x.mu.Lock()
	defer x.mu.Unlock()
	s.err = x.err
	x.streams[id] = s
	return s
}

// symbol takes what one symbol holds. It keeps parts of b.
func (x *inbox) symbol(b []byte) error {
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
		if err := s.take(r); err != nil {
			return err
		}
	}
}

func (s *inStream) take(r record) error {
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
	if len(r.data) > 0 && len(r.data) < symbolSize/4 {
		r.data = bytes.Clone(r.data) // rather than keep the whole symbol for it
	}
	if r.offset != s.next {
		s.ahead[r.offset] = r.data
	} else if d := r.data; len(d) > 0 {
		for ; d != nil; d = s.ahead[s.next] {
			delete(s.ahead, s.next)
			s.ready = append(s.ready, d)
			s.next += uint64(len(d))
		}
	}
	if len(s.ready) > 0 || s.ended && s.next == s.end {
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
		for len(s.ready) > 0 && n < len(p) {
			k := copy(p[n:], s.ready[0])
			n += k
			if s.ready[0] = s.ready[0][k:]; len(s.ready[0]) == 0 {
				s.ready = s.ready[1:]
			}
		}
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
		if len(s.ready) > 0 || err != nil {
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
		left += uint64(len(d))
	}
	x.consume(left)
	s.ready, s.ahead, s.err = nil, nil, os.ErrClosed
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

package xwan

import (
	"os"
	"sync"
	"testing"
)

func TestOutboxQueueSingleStream(t *testing.T) {
	box := newOutbox(100, 1)
	s := box.open(0, func() {})
	if _, err := s.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"a", "b", "c"} {
		switch i {
		case 1:
			box.credit(1, 100)
		case 2:
			if _, err := s.Write([]byte(want)); err != nil {
				t.Fatal(err)
			}
			s.end()
		}
		if !box.waiting() {
			t.Fatalf("stream did not wake for %q", want)
		}
		r, rest, ok, err := nextRecord(box.fill(nil))
		if err != nil || !ok || len(rest) != 0 || string(r.data) != want || r.offset != uint64(i) || (r.kind == recordEnd) != (i == 2) {
			t.Fatalf("record for %q: %+v, err %v", want, r, err)
		}
		if box.waiting() || box.tail != nil || s.next != nil {
			t.Fatalf("stream still queued after %q", want)
		}
	}
}

func TestOutboxQueueConcurrentRoundRobin(t *testing.T) {
	box := newOutbox(1<<20, 1<<20)
	var streams [32]*outStream
	var wg sync.WaitGroup
	payload := make([]byte, 2*symbolSize)
	for i := range streams {
		streams[i] = box.open(uint64(i), func() {})
		wg.Add(1)
		go func(s *outStream) {
			defer wg.Done()
			// A second write while already queued must not add another entry.
			for j := 0; j < 2; j++ {
				if _, err := s.Write(payload); err != nil {
					t.Error(err)
					return
				}
			}
		}(streams[i])
	}
	wg.Wait()

	buf := make([]byte, 0, symbolSize)
	var order [len(streams)]uint64
	var seen [len(streams)]bool
	for round := 0; round < 3; round++ {
		for i := range order {
			r, rest, ok, err := nextRecord(box.fill(buf))
			if err != nil || !ok || len(rest) != 0 || len(r.data) == 0 || r.stream >= uint64(len(streams)) {
				t.Fatalf("invalid record at round %d index %d, err %v", round, i, err)
			}
			if round == 0 {
				if seen[r.stream] {
					t.Fatalf("stream %d got a second turn early", r.stream)
				}
				seen[r.stream], order[i] = true, r.stream
			} else if r.stream != order[i] {
				t.Fatalf("round %d index %d: stream %d, want %d", round, i, r.stream, order[i])
			}
		}
	}
	streams[order[0]].drop(os.ErrClosed)
	r, _, ok, err := nextRecord(box.fill(buf))
	if err != nil || !ok || r.stream != order[1] || streams[order[0]].next != nil {
		t.Fatal("did not skip and release the dropped head")
	}
	streams[order[2]].drop(os.ErrClosed)
	box.fail(os.ErrClosed)
	if box.tail != nil || len(box.streams) != 0 {
		t.Fatal("failed outbox retained streams")
	}
	for i, s := range streams {
		if s.next != nil || s.chunks.first != nil {
			t.Fatalf("stream %d retained queue links or buffered data", i)
		}
	}
}

func TestOutboxQueueBlockedRotation(t *testing.T) {
	box := newOutbox(0, 100)
	const count = 32
	for i := 0; i < count; i++ {
		s := box.open(uint64(i), func() {})
		if _, err := s.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// No connection credit means a full queue rotation without consuming
	// data. This isolates queue allocations from chunk pool activity.
	buf := make([]byte, 0, symbolSize)
	if n := testing.AllocsPerRun(100, func() {
		for i := 0; i < 4; i++ {
			if len(box.fill(buf)) != 0 {
				t.Fatal("sent without credit")
			}
		}
	}); n != 0 {
		t.Fatalf("queue rotation allocated %g times per run", n)
	}
	if box.waiting() {
		t.Fatal("blocked outbox still waiting")
	}
	box.credit(0, count)
	if !box.waiting() {
		t.Fatal("credit did not wake blocked outbox")
	}
	b := box.fill(buf)
	for i := 0; i < count; i++ {
		r, rest, ok, err := nextRecord(b)
		if err != nil || !ok || r.stream != uint64(i) || len(r.data) != 1 || r.data[0] != byte(i) {
			t.Fatalf("record %d after credit: %+v, err %v", i, r, err)
		}
		b = rest
	}
	if len(b) != 0 || box.tail != nil {
		t.Fatal("outbox did not drain")
	}
}

func TestOutboxBufferAllowances(t *testing.T) {
	box := newOutbox(1<<30, 1<<30)
	block := make([]byte, sendBuffer)
	var streams [32]*outStream
	for i := range streams {
		s := box.open(uint64(i), func() {})
		streams[i] = s
		n := sharedBuffer
		if i < wideBuffers {
			n = sendBuffer
		}
		if got, err := s.Write(block[:n]); got != n || err != nil || s.capacity() != n {
			t.Fatalf("stream %d got %d, cap %d, err %v", i, got, s.capacity(), err)
		}
	}
	if box.wide != wideBuffers {
		t.Fatal("wrong number of full buffers")
	}
	// Aborting a stream and then sending its reset releases its slot once.
	streams[0].abort(1)
	streams[1].drop(os.ErrClosed)
	if box.wide != wideBuffers-2 {
		t.Fatal("did not release both slots")
	}
	for _, s := range streams[wideBuffers : wideBuffers+2] {
		if _, err := s.Write(block[:sendStep]); err != nil || !s.wide {
			t.Fatal("could not use a released slot")
		}
	}
	buf := make([]byte, 0, symbolSize)
	for box.waiting() {
		box.fill(buf)
	}
	if box.wide != 0 {
		t.Fatalf("retained %d slots", box.wide)
	}
	for _, s := range streams[2:] {
		s.end()
	}
	for box.waiting() {
		box.fill(buf)
	}
	if box.wide != 0 || len(box.streams) != 0 {
		t.Fatal("buffer or stream leak after close")
	}
}

func TestOutboxSmallWriterProgress(t *testing.T) {
	box := newOutbox(1<<30, 1<<30)
	for i := 0; i < wideBuffers; i++ {
		s := box.open(uint64(i), func() {})
		if _, err := s.Write(make([]byte, sendBuffer)); err != nil {
			t.Fatal(err)
		}
	}
	s := box.open(100, func() {})
	if _, err := s.Write(make([]byte, sharedBuffer)); err != nil {
		t.Fatal(err)
	}
	if s.wide {
		t.Fatal("expected the smaller allowance")
	}
	buf := make([]byte, 0, symbolSize)
	for s.size > sharedBuffer-sendStep {
		box.fill(buf)
	}
	select {
	case <-s.room:
	default:
		t.Fatal("small writer not notified after one step")
	}
	box.fail(os.ErrClosed)
	if box.wide != 0 {
		t.Fatal("failed outbox retained slots")
	}
}

func TestOutboxAbortWithoutCredit(t *testing.T) {
	box := newOutbox(0, 100)
	s := box.open(0, func() {})
	if _, err := s.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-box.wake:
	default:
		t.Fatal("missing initial wake")
	}
	if len(box.fill(nil)) > 0 || box.waiting() {
		t.Fatal("expected pending data blocked on connection credit")
	}
	s.abort(9)
	select {
	case <-box.wake:
	default:
		t.Fatal("RESET did not wake the sender")
	}
	if !box.waiting() {
		t.Fatal("RESET waiting for connection credit")
	}
	r, rest, ok, err := nextRecord(box.fill(nil))
	if !ok || err != nil || r.kind != recordReset || len(rest) != 0 || box.waiting() || box.sent != 0 || box.wide != 0 {
		t.Fatalf("invalid RESET: %+v, err %v", r, err)
	}
}

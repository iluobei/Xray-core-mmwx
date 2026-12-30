package xwan

import (
	"bytes"
	"io"
	"math/rand"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestInboxOrder(t *testing.T) {
	for _, mode := range []string{"holes", "shuffled"} {
		t.Run(mode, func(t *testing.T) {
			const count = 256
			rng := rand.New(rand.NewSource(901))
			sizes := []int{1, 17, 1023, 1024, 1025, 1104, 1144}
			var off [count + 1]int
			for i := 0; i < count; i++ {
				n := 1144
				if mode == "shuffled" || i > 66 && i < 98 {
					n = sizes[rng.Intn(len(sizes))]
				}
				off[i+1] = off[i] + n
			}
			want := noise(off[count], 312)
			box := newInbox(uint64(len(want)), uint64(len(want)))
			s := box.open(0)
			defer s.close()
			s.dead.set(time.Now().Add(2 * time.Second))
			defer s.dead.set(time.Time{})
			var scratch [symbolSize]byte
			send := func(i, kind int) {
				t.Helper()
				r := record{kind: kind, offset: uint64(off[i])}
				if i < count {
					r.data = scratch[:copy(scratch[:], want[off[i]:off[i+1]])]
				}
				if err := s.take(r); err != nil {
					t.Fatalf("record %d: %v", i, err)
				}
				// The decoder can immediately reuse its entire symbol.
				for j := range scratch {
					scratch[j] = byte(i + j)
				}
			}
			buf := make([]byte, 16381)
			read := 0
			readTo := func(end int) {
				t.Helper()
				for read < end {
					n := min(end-read, 1+rng.Intn(len(buf)))
					if _, err := io.ReadFull(s, buf[:n]); err != nil || !bytes.Equal(buf[:n], want[read:read+n]) {
						t.Fatalf("read at %d, length %d: err=%v", read, n, err)
					}
					read += n
				}
				if box.read != uint64(read) {
					t.Fatalf("connection consumed %d bytes after reading %d", box.read, read)
				}
			}
			if mode == "holes" {
				// Multiple long runs separated by gaps, including a run of
				// short records. The empty end arrives before any gap closes.
				for i := 1; i < count; i++ {
					if i != 65 && i != 98 && i != 165 {
						send(i, recordData)
					}
				}
				if s.silent() {
					t.Fatal("buffered stream reported silent")
				}
				send(count, recordEnd)
				send(98, recordData)
				send(0, recordData)
				readTo(off[65])
				s.dead.set(time.Now())
				if n, err := s.Read(buf); n != 0 || err != os.ErrDeadlineExceeded {
					t.Fatalf("read crossed a hole: n=%d err=%v", n, err)
				}
				s.dead.set(time.Now().Add(2 * time.Second))
				send(165, recordData)
				send(65, recordData)
			} else {
				send(count-1, recordEnd)
				for _, i := range rng.Perm(count - 1) {
					send(i, recordData)
				}
			}
			readTo(len(want))
			if n, err := s.Read(buf); n != 0 || err != io.EOF {
				t.Fatalf("end: n=%d err=%v", n, err)
			}
		})
	}
}

func TestInboxOrderConcurrentClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size, window = 1144, 32 * 1144
		box := newInbox(window, window)
		s := box.open(7)
		// Use symbol for deliveries that race close, so lookup, take and
		// charging connection credit all occur under the inbox mutex.
		deliver := func(i int) {
			b := appendRecordHead(nil, s.id, recordData, uint64(i*size))
			b = be.AppendUint16(b, size)
			if err := box.symbol(append(b, make([]byte, size)...)); err != nil {
				t.Errorf("deliver %d: %v", i, err)
			}
		}
		for i := 0; i < 8; i++ {
			deliver(i)
		}
		if _, err := io.ReadFull(s, make([]byte, window/4)); err != nil {
			t.Fatal(err)
		}
		if box.grants[0] != window+window/4 || box.grants[s.id+1] != window+window/4 {
			t.Fatalf("initial grants: %v", box.grants)
		}
		for i := 9; i < 32; i++ {
			if i != 16 {
				deliver(i)
			}
		}
		go func() {
			if n, err := s.Read(make([]byte, 1)); n != 0 || err != os.ErrClosed {
				t.Errorf("blocked read: n=%d err=%v", n, err)
			}
		}()
		synctest.Wait()
		go s.close()
		go s.close()
		for i := 32; i < 39; i++ {
			deliver(i)
		}
		synctest.Wait()
		deliver(39) // guaranteed to arrive after close
		// Two holes remain. Queued and late bytes each return credit once.
		if box.came != 38*size || box.read != box.came || len(box.grants) != 1 || box.grants[0] < window+30*size {
			t.Fatalf("credit after close: came=%d read=%d grants=%v", box.came, box.read, box.grants)
		}
	})
}

func BenchmarkInboxOrderLongHole(b *testing.B) {
	const streams, queued, size = 32, 64, 1144
	const perStream = (queued + 1) * size
	p, dst := make([]byte, size), make([]byte, perStream)
	b.SetBytes(streams * perStream)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		box := newInbox(streams*perStream, perStream)
		var readers [streams]*inStream
		for id := range readers {
			readers[id] = box.open(uint64(id))
		}
		// Keep every stream's first record missing until all 32 streams
		// have 64 consecutive records buffered beyond the hole.
		for j := 1; j <= queued; j++ {
			for _, s := range readers {
				if err := s.take(record{kind: recordData, offset: uint64(j * size), data: p}); err != nil {
					b.Fatal(err)
				}
			}
		}
		for _, s := range readers {
			if err := s.take(record{kind: recordData, data: p}); err != nil {
				b.Fatal(err)
			}
		}
		for _, s := range readers {
			if _, err := io.ReadFull(s, dst); err != nil {
				b.Fatal(err)
			}
			s.close()
		}
	}
}

func TestPendingRunReplacement(t *testing.T) {
	x := newInbox(65536, 65536)
	s := x.open(1)
	defer s.close()
	a, b := bytes.Repeat([]byte{1}, 1100), bytes.Repeat([]byte{2}, 1100)
	for _, r := range []record{
		{kind: recordData, offset: 1100, data: b}, {kind: recordEnd, offset: 2200, data: b},
		{kind: recordData, offset: 1100, data: a}, {kind: recordData, offset: 0, data: a},
	} {
		if err := s.take(r); err != nil {
			t.Fatal(err)
		}
	}
	if s.next != 3300 {
		t.Fatalf("lost queued suffix, next=%d", s.next)
	}
	out := make([]byte, 3300)
	if _, err := io.ReadFull(s, out); err != nil || !bytes.Equal(out, bytes.Join([][]byte{a, a, b}, nil)) {
		t.Fatal("bad replacement", err)
	}
}

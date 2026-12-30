package xwan

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

// A slow reader must not borrow either a decoder history entry or the
// application's write buffer, even for a record waiting behind a hole.
func TestBufferedStreamOwnership(t *testing.T) {
	box := newInbox(4<<20, 4<<20)
	s := box.open(0)
	want := noise(64<<10, 123)
	send := func(i, j, kind int) {
		data := bytes.Clone(want[i:j])
		if err := s.take(record{kind: kind, offset: uint64(i), data: data}); err != nil {
			t.Fatal(err)
		}
		clear(data)
	}
	send(3000, 5000, recordData)
	send(0, 3000, recordData)
	send(5000, len(want), recordEnd)
	got := make([]byte, len(want))
	for i := 0; i < len(got); i += 87 {
		if _, err := io.ReadFull(s, got[i:min(len(got), i+87)]); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, want) || s.ready.first != nil || s.ready.last != nil {
		t.Fatal("queue contents or release")
	}
	if _, err := s.Read(got); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
}

func TestRetirePacketAfterDecoderWindow(t *testing.T) {
	box := newInbox(4<<20, 4<<20)
	s := box.open(0)
	r := newRx(discard{}, box.symbol)
	r.recycle = true
	const total = slidingMaxSpan * 3
	want := make([]byte, 0, total*800)
	for id := 0; id < total; id++ {
		p := allocateDatagram(maxDatagram)
		clear(p)
		putOriginal(p, uint32(id+1), id)
		rec := appendRecordHead(p[engineHeader:engineHeader], 0, recordData, uint64(len(want)))
		rec = be.AppendUint16(rec, 800)
		b := bytes.Repeat([]byte{byte(id%239 + 1)}, 800)
		copy(p[engineHeader+len(rec):], b)
		want = append(want, b...)
		if err := r.take(p, time.Now()); err != nil {
			t.Fatal(err)
		}
		if id == slidingMaxSpan-1 && r.dec.history[0].packet == nil {
			t.Fatal("released before FEC window")
		}
		if id == slidingMaxSpan && r.dec.history[0].packet != nil {
			t.Fatal("did not release expired packet")
		}
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("slow reader corrupted: %v", err)
	}
}

func TestOutboxOwnershipAndAbort(t *testing.T) {
	box := newOutbox(4<<20, 4<<20)
	s := box.open(1, func() {})
	want := noise(73<<10, 11)
	p := bytes.Clone(want)
	if _, err := s.Write(p); err != nil {
		t.Fatal(err)
	}
	clear(p)
	var got []byte
	for len(got) < len(want) {
		b := box.fill(make([]byte, 0, symbolSize))
		r, _, ok, err := nextRecord(b)
		if err != nil || !ok || len(r.data) == 0 {
			t.Fatal("empty symbol")
		}
		got = append(got, r.data...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("write aliased caller")
	}
	if _, err := s.Write(want); err != nil {
		t.Fatal(err)
	}
	s.abort(1)
	if s.chunks.first != nil || s.size != 0 {
		t.Fatal("queued data after abort")
	}
	box.fail(os.ErrClosed)
}

func BenchmarkStreamQueue(b *testing.B) {
	var q byteQueue
	p := make([]byte, 64<<10)
	buf := make([]byte, symbolSize)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		q.write(p)
		for q.read(buf) > 0 {
		}
	}
}

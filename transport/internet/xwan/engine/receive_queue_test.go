package xwan

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestSharedPacketOwners(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(map[bool]string{false: "decoder first", true: "reader first"}[early], func(t *testing.T) {
			const n = 1130
			box := newInbox(1<<20, 1<<20)
			s := box.open(1)
			defer s.close()
			r := newRx(discard{}, box.symbol)
			r.inbox, r.recycle, r.dec.recycle = box, true, true
			want := noise(n*4, 742)
			send := func(id int) {
				b := allocateDatagram(maxDatagram)
				clear(b)
				putOriginal(b, uint32(id+1), id)
				rec := appendRecordHead(b[engineHeader:engineHeader], 1, recordData, uint64(n*id))
				rec = be.AppendUint16(rec, n)
				if copy(b[engineHeader+len(rec):], want[id*n:][:n]) != n {
					t.Fatal("payload does not fit")
				}
				if err := r.take(b, time.Now()); err != nil {
					t.Fatal(err)
				}
				h := &r.dec.history[r.dec.slot(id)]
				if h.shared == nil || h.shared.packet != h.packet || &h.shared.data[0] != &b[engineHeader+len(rec)] {
					t.Fatal("full record copied")
				}
			}
			send(1)
			send(2)
			h := &r.dec.history[1]
			original := bytes.Clone(h.data[:])
			if err := s.take(record{offset: n, data: bytes.Repeat([]byte{3}, n)}); err != errFrame || !bytes.Equal(h.data[:], original) {
				t.Fatal("duplicate changed FEC input")
			}
			send(0)
			send(3)
			first := r.dec.history[0].shared
			read := func() {
				got := make([]byte, len(want))
				for i := 0; i < len(got); i += 79 {
					if _, err := io.ReadFull(s, got[i:min(i+79, len(got))]); err != nil {
						t.Fatal(err)
					}
				}
				if !bytes.Equal(got, want) {
					t.Fatal("packet recycled before read")
				}
			}
			if early {
				read()
				if !first.released.Load() || !bytes.Equal(h.data[:], original) {
					t.Fatal("decoder lost its reference")
				}
				r.dec.clearBefore(4)
			} else {
				r.dec.clearBefore(4)
				if !first.released.Load() {
					t.Fatal("decoder did not retire")
				}
				read()
			}
		})
	}
}

func TestReceiveQueueMixedAndClose(t *testing.T) {
	box := newInbox(1<<20, 1<<20)
	s := box.open(1)
	var refs []*slidingHistEntry
	var want []byte
	for i, n := range []int{5, 1024, 1025, 4, 1120, 1119, 705, 13, 13, 1124} {
		b := allocateDatagram(maxDatagram)
		p := b[engineHeader:][:n]
		copy(p, noise(n, int64(100+i)))
		h := &slidingHistEntry{packet: (*[maxDatagram]byte)(b)}
		if err := s.takeFrom(record{offset: uint64(len(want)), data: p}, h); err != nil {
			t.Fatal(err)
		}
		want = append(want, p...)
		if h.shared == nil {
			if i == 5 {
				t.Fatal("no shared packet after chunk fills")
			}
			if i == 2 && s.ready.first != s.ready.last {
				t.Fatal("wasted space after a short write")
			}
			clear(b)
			receivePackets.Put(h.packet)
		} else {
			if n <= 1024 || i == 2 {
				t.Fatal("shared a small record or wasted existing capacity")
			}
			refs = append(refs, h)
		}
	}
	got := make([]byte, len(want)-827)
	done := make(chan struct{})
	go func() {
		for _, h := range refs {
			h.shared.release()
		}
		close(done)
	}()
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want[:len(got)]) {
		t.Fatalf("mixed queue: %v", err)
	}
	s.close()
	<-done
	if s.ready.first != nil || s.ready.last != nil || box.read != uint64(len(want)) {
		t.Fatal("incomplete close")
	}
}

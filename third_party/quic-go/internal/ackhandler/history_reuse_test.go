package ackhandler

import (
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"
)

func TestHistoryStorageOptIn(t *testing.T) {
	h := newSentPacketHistory(true)
	for i, p := range []*packet{
		{},
		{StreamFrames: []StreamFrame{{}}},
		{Frames: []Frame{{Frame: &wire.DatagramFrame{}}}},
		{Frames: []Frame{{Frame: &wire.DatagramFrame{Recyclable: true, Pooled: true}}}},
		{Frames: []Frame{{Frame: &wire.DatagramFrame{Recyclable: true}}, {}}},
		{Frames: historyDatagram().Frames, StreamFrames: []StreamFrame{{}}},
	} {
		h.SentPacket(protocol.PacketNumber(i), p)
		if h.storage != nil {
			t.Fatalf("ordinary packet %d enabled storage", i)
		}
	}
	p := &packet{Frames: DatagramFrames(NewOutgoingDatagram())}
	h.SentPacket(6, p)
	if h.storage == nil {
		t.Fatal("sender-owned datagram didn't opt in")
	}
}

func TestHistoryStorageReuse(t *testing.T) {
	h := newSentPacketHistory(true)
	p := historyDatagram()
	const width = 512
	for i := 0; i < width; i++ {
		h.SentPacket(protocol.PacketNumber(i), p)
	}
	var pn protocol.PacketNumber
	n := testing.AllocsPerRun(50, func() {
		for i := 0; i < 2*width; i++ {
			h.DeclareLost(pn)
			h.SentPacket(pn+width, p)
			pn++
		}
	})
	if n != 0 {
		t.Fatalf("steady history allocated %g times", n)
	}
	h.Packets()(func(n protocol.PacketNumber, p *packet) bool { h.DeclareLost(n); return true })
	for i, p := range h.storage {
		if p != nil {
			t.Fatal("stale packet outside active span", i)
		}
	}
}

func TestHistoryAckBeyondGap(t *testing.T) {
	for _, p := range []*packet{{StreamFrames: []StreamFrame{{}}}, historyDatagram()} {
		h := newSentPacketHistory(true)
		h.SkippedPacket(0)
		h.SentPacket(1, p)
		h.SkippedPacket(2)
		for n := protocol.PacketNumber(3); n <= 515; n++ {
			h.SentPacket(n, p)
		}
		for n := protocol.PacketNumber(3); n < 515; n++ {
			if err := h.Remove(n); err != nil {
				t.Fatal(err)
			}
		}
		if h.LowestPacketNumber() != 1 || h.Len() != 515 || h.NumOutstanding() != 2 {
			t.Fatal("head changed across a gap")
		}
		if err := h.Remove(1); err != nil {
			t.Fatal(err)
		}
		if h.LowestPacketNumber() != 515 || h.Len() != 1 || h.NumOutstanding() != 1 {
			t.Fatal("failed to advance past gap")
		}
		h.DeclareLost(515)
		if h.Len() != 0 || h.NumOutstanding() != 0 {
			t.Fatal("history not empty")
		}
	}
}
func BenchmarkHistoryAckBeyondGap(b *testing.B) {
	h, p := newSentPacketHistory(true), historyDatagram()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		start := protocol.PacketNumber(i) * 513
		for n := start; n < start+513; n++ {
			h.SentPacket(n, p)
		}
		for n := start + 1; n < start+513; n++ {
			if err := h.Remove(n); err != nil {
				b.Fatal(err)
			}
		}
		h.DeclareLost(start)
	}
}

package ackhandler

import (
	"fmt"
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"
)

func historyDatagram() *packet {
	return &packet{EncryptionLevel: protocol.Encryption1RTT, Frames: []Frame{{Frame: &wire.DatagramFrame{Recyclable: true}}}}
}

// Alternate ACK and loss from inside Packets. Each batch advances the head
// past real packets and holes. Skips, ACK-only, MTU probes and path probes
// must survive both growth and reuse without becoming outstanding.
func TestHistoryWindowMutations(t *testing.T) {
	h := newSentPacketHistory()
	const width = 131
	var next protocol.PacketNumber = 700
	var expected, probe = map[protocol.PacketNumber]*packet{}, map[protocol.PacketNumber]*packet{}
	var first protocol.PacketNumber = next
	for batch := 0; batch < 100; batch++ {
		for next < first+width {
			pn := next
			next++
			p := historyDatagram()
			switch pn % 23 {
			case 1:
				h.SkippedPacket(pn)
				continue
			case 2:
				p.isPathProbePacket = true
				h.SentPathProbePacket(pn, p)
				probe[pn] = p
			case 3:
				p.IsPathMTUProbePacket = true
				h.SentPacket(pn, p)
			case 4:
				p.Frames = nil
				h.SentPacket(pn, p)
			default:
				h.SentPacket(pn, p)
			}
			expected[pn] = p
		}
		// Leave some holes in the middle, then retire a prefix in iteration.
		for i := first + 31; i < next; i += 17 {
			if p := expected[i]; p != nil && p.Outstanding() {
				h.DeclareLost(i)
				delete(expected, i)
			}
		}
		visited := 0
		previous := protocol.InvalidPacketNumber
		h.Packets()(func(pn protocol.PacketNumber, p *packet) bool {
			if pn <= previous || expected[pn] == nil || p != expected[pn] && !(p.isPathProbePacket && probe[pn] != nil) {
				t.Fatalf("batch %d: wrong packet %d after %d", batch, pn, previous)
			}
			previous = pn
			visited++
			if pn >= first+19 {
				return true
			}
			if probe[pn] != nil {
				if h.RemovePathProbe(pn) != probe[pn] {
					t.Fatal("lost path probe", pn)
				}
				delete(probe, pn)
			}
			if pn%2 == 0 {
				h.DeclareLost(pn)
			} else if err := h.Remove(pn); err != nil {
				t.Fatal(err)
			}
			return true
		})
		if visited != len(expected) {
			t.Fatalf("batch %d: visited %d, want %d", batch, visited, len(expected))
		}
		for stop := first + 19; first < stop; first++ {
			delete(expected, first)
		}
		for expected[first] == nil {
			first++
		}
		var outstanding int
		firstLive := protocol.InvalidPacketNumber
		for pn, p := range expected {
			if p.Outstanding() {
				outstanding++
				if firstLive == protocol.InvalidPacketNumber || pn < firstLive {
					firstLive = pn
				}
			}
		}
		pn, p := h.FirstOutstanding(protocol.PacketNumberSpaceAppData)
		// A trailing skipped packet is recorded separately until the next send.
		end := next
		if (next-1)%23 == 1 {
			end--
		}
		if h.NumOutstanding() != outstanding || h.FirstPacketNumber() != first || h.Len() != int(end-first) || pn != firstLive || p != expected[pn] {
			t.Fatalf("batch %d: first=%d live=%d len=%d outstanding=%d", batch, h.FirstPacketNumber(), pn, h.Len(), h.NumOutstanding())
		}
	}
	h.Packets()(func(pn protocol.PacketNumber, p *packet) bool {
		h.DeclareLost(pn)
		return true
	})
	if h.Len() != 0 || h.HasOutstandingPackets() || h.FirstPacketNumber() != protocol.InvalidPacketNumber {
		t.Fatal("history failed to drain")
	}
	h.SkippedPacket(next)
	h.SentPacket(next+1, historyDatagram())
	if h.FirstPacketNumber() != next+1 || h.Len() != 1 || h.Difference(next+1, next-1) != 1 {
		t.Fatal("reuse after empty")
	}
}

func BenchmarkHistoryWindow(b *testing.B) {
	for _, width := range []int{16, 64, 256, 1024, 4096} {
		b.Run(fmt.Sprintf("DGRAM-%d", width), func(b *testing.B) { benchHistoryWindow(b, width, historyDatagram()) })
	}
	b.Run("stream-256", func(b *testing.B) { benchHistoryWindow(b, 256, &packet{StreamFrames: []StreamFrame{{}}}) })
}

func benchHistoryWindow(b *testing.B, width int, p *packet) {
	h := newSentPacketHistory()
	for i := 0; i < width; i++ {
		h.SentPacket(protocol.PacketNumber(i), p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := h.Remove(protocol.PacketNumber(i)); err != nil {
			b.Fatal(err)
		}
		h.SentPacket(protocol.PacketNumber(i+width), p)
	}
	if h.Len() != width || h.NumOutstanding() != width {
		b.Fatal("wrong final window")
	}
}

func BenchmarkHistoryOpen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		history := newSentPacketHistory()
		if history.Len() != 0 {
			b.Fatal("non-empty history")
		}
	}
}

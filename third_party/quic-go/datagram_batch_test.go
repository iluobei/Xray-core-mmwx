package quic

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
)

type batchPacker struct {
	packer
	t     *testing.T
	sizes []int
	pos   int
}

func (p *batchPacker) AppendPacket(b *packetBuffer, mtu protocol.ByteCount, _ monotime.Time, _ protocol.Version) (shortHeaderPacket, error) {
	if mtu != protocol.MinInitialPacketSize {
		p.t.Fatalf("packer MTU changed to %d", mtu)
	}
	if p.pos == len(p.sizes) {
		return shortHeaderPacket{}, errNothingToPack
	}
	n := p.sizes[p.pos]
	p.pos++
	b.Data = append(b.Data, bytes.Repeat([]byte{byte(p.pos)}, n)...)
	return shortHeaderPacket{Length: protocol.ByteCount(n)}, nil
}

type batchHandler struct {
	ackhandler.SentPacketHandler
	count, switchAt, stopAt int
}

func (h *batchHandler) SentPacket(monotime.Time, protocol.PacketNumber, protocol.PacketNumber, []ackhandler.StreamFrame, []ackhandler.Frame, protocol.EncryptionLevel, protocol.ECN, protocol.ByteCount, bool, bool) {
	h.count++
}
func (h *batchHandler) SendMode(monotime.Time) ackhandler.SendMode {
	if h.count == h.stopAt {
		return ackhandler.SendNone
	}
	return ackhandler.SendAny
}
func (h *batchHandler) ECNMode(bool) protocol.ECN {
	if h.switchAt > 0 && h.count >= h.switchAt {
		return protocol.ECNNon
	}
	return protocol.ECT0
}

func TestDatagramBatching(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		enabled                    bool
		sizes, want                []int
		switchAt, stopAt, occupied int
	}{
		{"default", false, []int{1130, 1130}, []int{1, 1}, 0, 0, 0},
		{"full-size", false, []int{1200, 1200, 1150}, []int{3}, 0, 0, 0},
		{"empty", true, nil, nil, 0, 0, 0},
		{"no-wait", true, []int{1150}, []int{1}, 0, 0, 0},
		{"short-tail", true, []int{1130, 1130, 90, 100, 1050}, []int{3, 1, 1}, 0, 0, 0},
		{"larger-tail", true, []int{1130, 1130, 1170, 1170, 1200, 1000}, []int{2, 2, 2}, 0, 0, 0},
		{"ECN-change", true, []int{1130, 1130, 1130, 1130}, []int{2, 2}, 2, 0, 0},
		{"pacer", true, []int{1130, 1130, 1130}, []int{2}, 0, 2, 0},
		{"last-slot", true, []int{1130, 1130, 1190}, []int{1}, 0, 0, sendQueueCapacity - 1},
		{"two-slots", true, []int{1130, 1130, 1190, 1190}, []int{2, 1}, 0, 0, sendQueueCapacity - 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newSendQueue(nil).(*sendQueue)
			for index := 0; index < tc.occupied; index++ {
				q.queue <- queueEntry{}
			}
			p := &batchPacker{t: t, sizes: tc.sizes}
			h := &batchHandler{switchAt: tc.switchAt, stopAt: tc.stopAt}
			c := &Conn{packer: p, sentPacketHandler: h, sendQueue: q, logger: utils.DefaultLogger, connIDManager: &connIDManager{}, perspective: protocol.PerspectiveServer}
			if tc.enabled {
				c.EnableDatagramBatching()
			}
			if err := c.sendPacketsWithGSO(monotime.Now()); err != nil {
				t.Fatal(err)
			}
			for index := 0; index < tc.occupied; index++ {
				<-q.queue
			}
			var counts []int
			i := 0
			for len(q.queue) > 0 {
				e := <-q.queue
				n := 0
				if e.gsoSize == 0 {
					t.Fatal("zero segment size")
				}
				for rest := e.buf.Data; len(rest) > 0; {
					wantECN := protocol.ECT0
					if tc.switchAt > 0 && i >= tc.switchAt {
						wantECN = protocol.ECNNon
					}
					size := int(e.gsoSize)
					if len(rest) < size {
						size = len(rest)
					}
					if i >= len(tc.sizes) || e.ecn != wantECN || !bytes.Equal(rest[:size], bytes.Repeat([]byte{byte(i + 1)}, tc.sizes[i])) {
						t.Fatalf("packet %d: length %d, ECN %v", i, size, e.ecn)
					}
					rest = rest[size:]
					i++
					n++
				}
				counts = append(counts, n)
				e.buf.Release()
			}
			if !reflect.DeepEqual(counts, tc.want) || p.pos != i || h.count != i {
				t.Fatalf("batches %v, want %v, packed %d, registered %d", counts, tc.want, p.pos, h.count)
			}
		})
	}
}

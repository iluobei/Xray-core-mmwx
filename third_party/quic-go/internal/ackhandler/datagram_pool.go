package ackhandler

import (
	"github.com/apernet/quic-go/internal/wire"
	"sync"
)

// DATAGRAMs are not retransmitted. The payload is detached after packing,
// but accounting and tracing may still consult the descriptor until ACK.
// Abandoned, mixed or lost packets are left to the garbage collector.
var outgoingDatagrams = sync.Pool{New: func() any { return new(wire.DatagramFrame) }}
var datagramLists = sync.Pool{New: func() any { return new([1]Frame) }}

func NewOutgoingDatagram() *wire.DatagramFrame {
	f := outgoingDatagrams.Get().(*wire.DatagramFrame)
	*f = wire.DatagramFrame{DataLenPresent: true, Recyclable: true}
	return f
}

func DatagramFrames(f *wire.DatagramFrame) []Frame {
	list := datagramLists.Get().(*[1]Frame)
	list[0] = Frame{Frame: f}
	return list[:]
}

func recycleDatagramFrames(frames []Frame) {
	if len(frames) != 1 || cap(frames) != 1 || frames[0].Handler != nil {
		return
	}
	f, ok := frames[0].Frame.(*wire.DatagramFrame)
	if !ok || !f.Recyclable || f.Pooled {
		return
	}
	frames[0] = Frame{}
	*f = wire.DatagramFrame{}
	outgoingDatagrams.Put(f)
	datagramLists.Put((*[1]Frame)(frames))
}

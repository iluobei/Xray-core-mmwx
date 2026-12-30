package ackhandler

import (
	"github.com/apernet/quic-go/internal/wire"
	"testing"
)

func TestOwnedDatagramLifetime(t *testing.T) {
	for i := 1; i <= 1500; i++ {
		f := NewOutgoingDatagram()
		if !f.DataLenPresent || !f.Recyclable || f.Pooled || f.DataLen() != 0 {
			t.Fatal("dirty descriptor")
		}
		f.Data = make([]byte, i)
		f.Pooled = true
		list := DatagramFrames(f)
		recycleDatagramFrames(list)
		if list[0].Frame != f || !f.Pooled {
			t.Fatal("returned before serialization")
		}
		if len(f.ReleasePayload()) != i || f.DataLen() != i {
			t.Fatal("lost datagram accounting")
		}
		mixed := append(list, Frame{})
		recycleDatagramFrames(mixed)
		if mixed[0].Frame != f || f.DataLen() != i {
			t.Fatal("recycled a mixed packet")
		}
		p := getPacket()
		p.Frames = list
		putPacket(p)
		if list[0].Frame != nil {
			t.Fatal("reference retained after ack")
		}
	}
	external := &wire.DatagramFrame{Data: []byte("test")}
	plain := []Frame{{Frame: external}}
	recycleDatagramFrames(plain)
	if plain[0].Frame != external || external.DataLen() != 4 {
		t.Fatal("recycled external frame")
	}
}

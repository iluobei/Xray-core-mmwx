package quic

import (
	"bytes"
	"context"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/wire"
	"io"
	"testing"
)

func TestReceiveDatagramOwnership(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	p := wire.NewFrameParser(true, false, false)
	var calls int
	c := &Conn{datagramQueue: q}
	c.SetDatagramAllocator(func(n int) []byte { calls++; return make([]byte, n) })
	for i := 0; i <= maxDatagramRcvQueueLen; i++ {
		raw := []byte{2, byte(i), 42, 99}
		f, n, err := p.ParseDatagramFrame(0x31, raw, protocol.Version1)
		if err != nil || n != 3 || cap(f.Data) != 2 {
			t.Fatalf("parse %d %v", n, err)
		}
		q.HandleDatagramFrame(f)
		for k := range raw {
			raw[k] = 0
		}
	}
	if calls != maxDatagramRcvQueueLen {
		t.Fatal("allocated a dropped packet", calls)
	}
	for i := 0; i < maxDatagramRcvQueueLen; i++ {
		data, err := q.Receive(context.Background())
		if err != nil || !bytes.Equal(data, []byte{byte(i), 42}) {
			t.Fatalf("queue #%d: %x %v", i, data, err)
		}
	}
}
func TestPooledSendOwnership(t *testing.T) {
	for _, n := range []int{0, 1, 639, 640, 1159, 1280, 1281} {
		src := bytes.Repeat([]byte{137}, n)
		f := &wire.DatagramFrame{DataLenPresent: true}
		f.Data, f.Pooled = copyDatagram(src)
		for i := range src {
			src[i] = 1
		}
		before := f.Length(protocol.Version1)
		encoded, err := f.Append(nil, protocol.Version1)
		if err != nil {
			t.Fatal(err)
		}
		data := f.ReleasePayload()
		for i := range data {
			data[i] = 0
		}
		releaseDatagram(data)
		if f.ReleasePayload() != nil || f.Length(protocol.Version1) != before || f.DataLen() != n {
			t.Fatalf("bad ownership or length: %d", n)
		}
		if !bytes.Equal(encoded[len(encoded)-n:], bytes.Repeat([]byte{137}, n)) {
			t.Fatalf("payload alias: %d", n)
		}
	}
}

func TestCloseReleasesPendingDatagrams(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	f := &wire.DatagramFrame{}
	f.Data, f.Pooled = copyDatagram(make([]byte, 1159))
	if err := q.Add(f); err != nil {
		t.Fatal(err)
	}
	q.CloseWithError(io.EOF)
	if f.Data != nil || q.Peek() != nil || q.Add(f) != io.EOF {
		t.Fatal("datagram retained after close")
	}
}

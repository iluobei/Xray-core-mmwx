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
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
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
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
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

func TestDatagramReceiveBacklog(t *testing.T) {
	c := &Conn{}
	if c.DatagramReceiveBacklog() != 0 {
		t.Fatal("empty connection")
	}
	receiver := new(pathReceiver)
	c.receivedPackets.Init(receiver)
	c.receivedPackets.Push(receivedPacket{}, receiver)
	if c.DatagramReceiveBacklog() != 1 {
		t.Fatal("packet not accounted")
	}
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	c.datagramQueue = q
	q.rcvQueue.PushBack([]byte{1})
	q.rcvQueue.PushBack([]byte{2})
	if c.DatagramReceiveBacklog() != 3 {
		t.Fatal("pending datagrams not accounted")
	}
	c.receivedPackets.Pop()
	for i := 1; i <= 2; i++ {
		b, err := q.Receive(context.Background())
		if err != nil || len(b) != 1 || b[0] != byte(i) || c.DatagramReceiveBacklog() != 2-i {
			t.Fatalf("read %d: %x %v", i, b, err)
		}
	}
}

func TestDatagramYieldRequiresReaderProgress(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	c := &Conn{datagramQueue: q}
	data := [1]byte{}
	f := &wire.DatagramFrame{Data: data[:]}
	for i := 0; i < maxDatagramRcvQueueLen; i++ {
		data[0] = byte(i)
		q.HandleDatagramFrame(f)
	}
	q.HandleDatagramFrame(f)
	if q.yieldOnFull || q.yielded {
		t.Fatal("yield enabled by default")
	}
	c.EnableDatagramReceiveYield()
	data[0] = 250
	q.HandleDatagramFrame(f)
	if !q.yielded {
		t.Fatal("missed full queue")
	}
	c.EnableDatagramReceiveYield()
	if !q.yielded {
		t.Fatal("rearmed without a read")
	}
	// A stalled consumer must not create unbounded work or retained data.
	if n := testing.AllocsPerRun(100, func() { q.HandleDatagramFrame(f) }); n != 0 {
		t.Fatalf("allocated on overflow: %g", n)
	}
	if q.rcvQueue.Len() != maxDatagramRcvQueueLen {
		t.Fatal("capacity changed")
	}
	b, err := q.Receive(context.Background())
	if err != nil || len(b) != 1 || b[0] != 0 || q.yielded {
		t.Fatal("first read failed or did not rearm")
	}
	q.HandleDatagramFrame(f)
	if q.yielded {
		t.Fatal("yielded with space available")
	}
	q.HandleDatagramFrame(f)
	if !q.yielded || q.rcvQueue.Len() != maxDatagramRcvQueueLen {
		t.Fatal("overflow after slow read")
	}
	for i := 1; i <= maxDatagramRcvQueueLen; i++ {
		b, err = q.Receive(context.Background())
		want := byte(i)
		if i == maxDatagramRcvQueueLen {
			want = 250
		}
		if err != nil || len(b) != 1 || b[0] != want {
			t.Fatal("out of order", i)
		}
	}
}

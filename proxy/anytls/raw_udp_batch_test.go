package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// The Xray peer uses one bare PSH per datagram, without an inner length.
// Let the actual pipe batch eight writes before either pump gets to read.
func TestRawUDPBatchBoundaries(t *testing.T) {
	var packets [][]byte
	for i := 0; i < 8; i++ {
		packets = append(packets, bytes.Repeat([]byte{byte(i + 1)}, 1024))
	}
	input := func(t *testing.T) *transport.Link {
		t.Helper()
		r, w := pipe.New()
		for _, p := range packets {
			if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(p)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return &transport.Link{Reader: r, Writer: buf.Discard}
	}
	check := func(t *testing.T, i int, payload []byte) {
		t.Helper()
		if i >= len(packets) || !bytes.Equal(payload, packets[i]) {
			t.Fatalf("PSH %d has %d bytes, want one intact 1024-byte datagram at its original index", i, len(payload))
		}
	}
	t.Run("uplink", func(t *testing.T) {
		var out bytes.Buffer
		s := &session{isClient: true, streams: make(map[uint32]*stream), paddingScheme: getDefaultPaddingScheme()}
		s.nextSID.Store(1)
		s.pktCounter.Store(1)
		s.bw = buf.NewBufferedWriter(buf.NewWriter(&out))
		s.fw = newFrameWriter(s.bw)
		st, err := s.openStream(context.Background(), net.UDPDestination(net.LocalHostIP, 18477), input(t))
		if err != nil {
			t.Fatal(err)
		}
		out.Reset()
		st.pumpUplink(s)
		n := 0
		for out.Len() != 0 {
			h := out.Next(7)
			if len(h) != 7 {
				t.Fatal("short frame header")
			}
			size := int(binary.BigEndian.Uint16(h[5:]))
			p := out.Next(size)
			if len(p) != size {
				t.Fatal("short frame body")
			}
			if h[0] == cmdPSH {
				check(t, n, p)
				n++
			}
		}
		if n != len(packets) {
			t.Fatalf("got %d datagrams, want %d", n, len(packets))
		}
	})
	t.Run("downlink", func(t *testing.T) {
		_, p, _ := startHOLSessionWith(t, fakeDispatcher{link: input(t)}, "v=2\nclient=xray\npadding-md5=00")
		p.sendAsync(holUoTOpen(t, 1, "127.0.0.1:18477", 0)...)
		for i := range packets {
			f, ok := p.next(cmdPSH, 1, time.Second)
			if !ok {
				t.Fatalf("missing datagram %d", i)
			}
			check(t, i, f.data)
		}
		if f, ok := p.next(cmdFIN, 1, time.Second); !ok || len(f.data) != 0 {
			t.Fatal("missing FIN")
		}
	})
}

package xwan

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func testUDPControl(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

func testSegmentControl(size uint16) []byte {
	return testUDPControl(unix.IPPROTO_UDP, unix.UDP_SEGMENT, binary.NativeEndian.AppendUint16(nil, size))
}

func TestUDPSegment(t *testing.T) {
	seg := testSegmentControl(1234)
	tos := testUDPControl(unix.IPPROTO_IP, unix.IP_TOS, []byte{2})
	info := testUDPControl(unix.IPPROTO_IP, unix.IP_PKTINFO, make([]byte, unix.SizeofInet4Pktinfo))
	for _, tc := range []struct {
		name     string
		oob      []byte
		at, size int
	}{
		{"none", nil, -1, 0},
		{"other", tos, -1, 0},
		{"alone", seg, 0, 1234},
		{"disabled", testSegmentControl(0), 0, 0},
		{"first", bytes.Join([][]byte{seg, tos}, nil), 0, 1234},
		{"middle", bytes.Join([][]byte{info, seg, tos}, nil), len(info), 1234},
		{"last", bytes.Join([][]byte{info, tos, seg}, nil), len(info) + len(tos), 1234},
		{"wrong level", testUDPControl(unix.IPPROTO_IP, unix.UDP_SEGMENT, []byte{1, 2}), -1, 0},
		{"wrong size", testUDPControl(unix.IPPROTO_UDP, unix.UDP_SEGMENT, []byte{1}), -1, 0},
		{"zero length", make([]byte, unix.CmsgLen(0)), -1, 0},
		{"truncated header", seg[:unix.CmsgLen(0)-1], -1, 0},
		{"truncated data", seg[:unix.CmsgLen(1)], -1, 0},
		{"truncated padding", seg[:len(seg)-1], -1, 0},
	} {
		if at, size := udpSegment(tc.oob); at != tc.at || size != tc.size {
			t.Errorf("%s: got (%d, %d), want (%d, %d)", tc.name, at, size, tc.at, tc.size)
		}
	}
}

func TestSendConnSegmentControls(t *testing.T) {
	info := testUDPControl(unix.IPPROTO_IP, unix.IP_PKTINFO, make([]byte, unix.SizeofInet4Pktinfo))
	tos := testUDPControl(unix.IPPROTO_IP, unix.IP_TOS, []byte{2})
	oob := bytes.Join([][]byte{info, testSegmentControl(1200), tos}, nil)
	want := bytes.Join([][]byte{info, tos}, nil)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	for _, size := range []int{1201, 2400, 2401} {
		c := SendConn(nil).(*sendConn)
		c.flushing = true // inspect the pending batch before a flush can take it
		p := bytes.Repeat([]byte{1}, size)
		input := bytes.Clone(oob)
		n, on, err := c.WriteMsgUDP(p, input, to)
		if err != nil || n != size || on != len(oob) || !bytes.Equal(input, oob) {
			t.Fatalf("write %d: n=%d oob=%d err=%v", size, n, on, err)
		}
		clear(p)
		clear(input)
		b := &c.pending
		if b.n != (size+1199)/1200 || b.size != 1200 || !b.closed || b.takes([]byte{1}, want, to) {
			t.Fatalf("batch for %d: packets=%d size=%d closed=%t", size, b.n, b.size, b.closed)
		}
		if !bytes.Equal(b.oob, want) || !bytes.Equal(b.buf, bytes.Repeat([]byte{1}, size)) {
			t.Fatalf("modified payload or lost neighboring controls for %d", size)
		}
	}
}

func TestSendConnSegmentLoopback(t *testing.T) {
	for _, mode := range []string{"normal", "noGSO"} {
		t.Run(mode, func(t *testing.T) {
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			rx := listen()
			to := rx.LocalAddr().(*net.UDPAddr)
			tx := SendConn(listen()).(*sendConn)
			tx.noGSO = mode == "noGSO"
			var want [][]byte
			for _, lengths := range [][]int{{1200, 1200, 71}, {200}, {700, 700}, {700, 700, 1}, {42}, {900, 21}} {
				var p, oob []byte
				for _, size := range lengths {
					part := bytes.Repeat([]byte{byte(len(want) + 1)}, size)
					want = append(want, part)
					p = append(p, part...)
				}
				if len(lengths) > 1 {
					oob = testSegmentControl(uint16(lengths[0]))
				}
				oob = append(oob, testUDPControl(unix.IPPROTO_IP, unix.IP_TOS, []byte{2})...)
				if n, on, err := tx.WriteMsgUDP(p, oob, to); err != nil || n != len(p) || on != len(oob) {
					t.Fatalf("write %v: n=%d oob=%d err=%v", lengths, n, on, err)
				}
				clear(p)
				clear(oob)
			}
			// Close must drain the final batch before closing the socket.
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			if tx.err != nil || tx.flushing || tx.pending.n != 0 || tx.sending.n != 0 {
				t.Fatalf("flush incomplete or failed: %v", tx.err)
			}
			if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			for i, data := range want {
				n, _, err := rx.ReadFromUDP(buf)
				if err != nil || !bytes.Equal(buf[:n], data) {
					t.Fatalf("packet %d: got %d bytes, want %d, err=%v", i, n, len(data), err)
				}
			}
			if err := rx.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, _, err := rx.ReadFromUDP(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unexpected extra packet: n=%d err=%v", n, err)
			}
		})
	}
}

func TestSendConnDoesNotMixZones(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 443, Zone: "en0"}
	b := *a
	b.Zone = "en1"
	if sameAddr(a, &b) {
		t.Fatal("mixed different IPv6 zones")
	}
}

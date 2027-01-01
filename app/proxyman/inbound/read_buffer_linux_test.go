package inbound

import (
	"context"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

func TestMieruReceiveBufferLinux(t *testing.T) {
	open := func(s *internet.SocketConfig, opts ...HubOption) *Hub {
		t.Helper()
		h, err := ListenUDP(context.Background(), net.LocalHostIP, 0, &internet.MemoryStreamConfig{SocketSettings: s}, opts...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { h.Close() })
		return h
	}
	size := func(h *Hub) int {
		t.Helper()
		c, err := h.udpConn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var n int
		var sockErr error
		if err = c.Control(func(fd uintptr) { n, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) }); err != nil || sockErr != nil {
			t.Fatal(err, sockErr)
		}
		return n
	}
	normal := open(nil)
	initial := size(normal)
	if cap(normal.Receive()) != 256 {
		t.Fatal("default hub capacity changed")
	}
	const target = 2 << 20
	opts := []HubOption{HubCapacity(1024), HubReadBuffer(target)}
	burst := open(nil, opts...)
	// Use the same kernel as the reference. No assumptions about sysctl values.
	if initial < target {
		if err := normal.udpConn.SetReadBuffer(target); err != nil {
			t.Skip(err)
		}
	}
	if size(burst) != size(normal) || cap(burst.Receive()) != 1024 {
		t.Fatalf("rcvbuf=%d want %d, packets=%d", size(burst), size(normal), cap(burst.Receive()))
	}
	small := open(nil, HubReadBuffer(1))
	if size(small) != initial {
		t.Fatal("larger system buffer was reduced")
	}
	cfg := &internet.SocketConfig{CustomSockopt: []*internet.CustomSockopt{{Level: strconv.Itoa(unix.SOL_SOCKET), Opt: strconv.Itoa(unix.SO_RCVBUF), Type: "int", Value: "32768"}}}
	if size(open(cfg, opts...)) != size(open(cfg)) {
		t.Fatal("overwrote explicit receive buffer")
	}
}

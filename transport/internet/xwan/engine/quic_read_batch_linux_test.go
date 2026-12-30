//go:build linux && !android && (amd64 || arm64)

package xwan

import (
	"bytes"
	"errors"
	"math/bits"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func quicTestSocket(t *testing.T, family string) *net.UDPConn {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 1)
	if family == "udp6" {
		ip = net.IPv6loopback
	}
	c, err := net.ListenUDP(family, &net.UDPAddr{IP: ip})
	if err != nil {
		if family == "udp6" {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func quicTestSend(t *testing.T, c *net.UDPConn, dst net.Addr, p []byte) {
	t.Helper()
	n, err := c.WriteToUDP(p, dst.(*net.UDPAddr))
	if err != nil || n != len(p) {
		t.Fatalf("write %d/%d: %v", n, len(p), err)
	}
}

func TestQUICReadBatch(t *testing.T) {
	for _, family := range []string{"udp4", "udp6"} {
		t.Run(family, func(t *testing.T) {
			udp := quicTestSocket(t, family)
			senders := [2]*net.UDPConn{quicTestSocket(t, family), quicTestSocket(t, family)}
			f := FeedbackConn(udp, 0).(*feedbackConn)
			defer f.Close()
			f.queued.Store(0)
			if err := f.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			sizes := []int{1201, 1200, 0, 1, 999, 1000, quicReadSize, quicReadSize + 3, 1243, 19}
			for i, size := range sizes {
				quicTestSend(t, senders[i%2], udp.LocalAddr(), bytes.Repeat([]byte{byte(i + 1)}, size))
			}
			p := make([]byte, quicReadSize)
			var first net.Addr
			for i, size := range sizes {
				n, addr, err := f.ReadFromQUIC(p)
				if err != nil || addr == nil || addr.String() != senders[i%2].LocalAddr().String() || n != min(size, len(p)) || !bytes.Equal(p[:n], bytes.Repeat([]byte{byte(i + 1)}, n)) {
					t.Fatalf("packet %d: %v bytes peer %v err %v", i, n, addr, err)
				}
				if i == 0 {
					first = addr
					if b := f.reader.batch; b == nil || b.n < 2 || b.iov[0].Base != nil {
						t.Fatal("expected multiple datagrams, no retained caller buffer")
					}
				}
				if n >= 1000 {
					if f.queued.Load() != 1 {
						t.Fatal("incorrect per-packet accounting", f.queued.Load())
					}
					f.took()
				}
				if f.queued.Load() != 0 {
					t.Fatal("prefetched packets counted early")
				}
				clear(p)
			}
			if first.String() != senders[0].LocalAddr().String() {
				t.Fatal("mutated old peer address")
			}
		})
	}
}

func TestQUICReadBatchDeadlineClose(t *testing.T) {
	udp := quicTestSocket(t, "udp4")
	sender := quicTestSocket(t, "udp4")
	f := FeedbackConn(udp, 0).(*feedbackConn)
	f.queued.Store(0)
	p := make([]byte, quicReadSize)
	if err := f.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ReadFromQUIC(p); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("timeout:", err)
	}
	if err := f.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	quicTestSend(t, sender, udp.LocalAddr(), []byte("once"))
	if n, _, err := f.ReadFromQUIC(p); err != nil || string(p[:n]) != "once" {
		t.Fatal("single read:", err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := f.ReadFromQUIC(p); done <- err }()
	time.Sleep(5 * time.Millisecond)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) || f.reader.batch != nil {
			t.Fatal("closing reader:", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("blocked read")
	}
}

type unsupportedQUICRead struct {
	syscall.RawConn
	batch *quicUDPBatch
}

func (u unsupportedQUICRead) Read(func(uintptr) bool) error { u.batch.err = unix.ENOSYS; return nil }

func TestQUICReadBatchBypass(t *testing.T) {
	udp := quicTestSocket(t, "udp4")
	sender := quicTestSocket(t, "udp4")
	f := FeedbackConn(udp, 0).(*feedbackConn)
	defer f.Close()
	if err := f.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, quicReadSize)
	for i := 0; i < 5; i++ {
		quicTestSend(t, sender, udp.LocalAddr(), []byte{byte(i)})
	}
	read := func(i int, fn func([]byte) (int, net.Addr, error), b []byte) {
		n, _, err := fn(b)
		if err != nil || n != 1 || b[0] != byte(i) || f.reader.batch != nil {
			t.Fatalf("bypass %d: %v n=%d", i, err, n)
		}
	}
	read(0, f.ReadFromQUIC, p)
	f.queued.Store(0)
	read(1, f.ReadFromQUIC, p[:8])
	read(2, f.ReadFrom, p)
	f.reader.batch = quicUDPBatches.Get().(*quicUDPBatch)
	f.reader.raw = unsupportedQUICRead{batch: f.reader.batch}
	read(3, f.ReadFromQUIC, p)
	if !f.reader.disabled {
		t.Fatal("unsupported syscall retried")
	}
	read(4, f.ReadFromQUIC, p)
}

func TestQUICReadBatchZone(t *testing.T) {
	var r quicUDPReader
	a := unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: bits.ReverseBytes16(5243), Scope_id: 2147483647, Addr: [16]byte{0xfe, 0x80, 15: 1}}
	if v := r.peer(&a, unix.SizeofSockaddrInet6); v.String() != "[fe80::1%2147483647]:5243" {
		t.Fatal(v)
	}
	if nic, err := net.InterfaceByName("lo"); err == nil {
		a.Scope_id = uint32(nic.Index)
		if v := r.peer(&a, unix.SizeofSockaddrInet6); v.Addr().Zone() != "lo" {
			t.Fatal(v)
		}
	}
	a.Scope_id = 0
	if v := r.peer(&a, unix.SizeofSockaddrInet6); v.Addr().Zone() != "" {
		t.Fatal(v)
	}
}

func TestQUICReadBatchBufferedDeadline(t *testing.T) {
	udp := quicTestSocket(t, "udp4")
	sender := quicTestSocket(t, "udp4")
	f := FeedbackConn(udp, 0).(*feedbackConn)
	defer f.Close()
	f.queued.Store(0)
	p := make([]byte, quicReadSize)
	for i := 0; i < 2; i++ {
		quicTestSend(t, sender, udp.LocalAddr(), []byte{byte(i)})
	}
	if _, _, err := f.ReadFromQUIC(p); err != nil {
		t.Fatal(err)
	}
	if b := f.reader.batch; b == nil || b.n != 2 {
		t.Fatal("missing second packet")
	}
	if err := f.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ReadFromQUIC(p); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("timeout:", err)
	}
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := f.ReadFromQUIC(p); err != nil || n != 1 || p[0] != 1 {
		t.Fatal("lost buffered packet", err)
	}
}

func TestQUICReadBatchAllocations(t *testing.T) {
	udp := quicTestSocket(t, "udp4")
	sender := quicTestSocket(t, "udp4")
	f := FeedbackConn(udp, 0).(*feedbackConn)
	defer f.Close()
	f.queued.Store(0)
	p := make([]byte, quicReadSize)
	src := make([]byte, 1200)
	dst := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := f.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	roundTrip := func() {
		for i := 0; i < quicReadBatch; i++ {
			if _, err := sender.WriteToUDPAddrPort(src, dst); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < quicReadBatch; i++ {
			if n, _, err := f.ReadFromQUIC(p); err != nil || n != len(src) {
				t.Fatal("read:", err)
			}
			f.took()
		}
	}
	if n := testing.AllocsPerRun(25, roundTrip); n != 0 {
		t.Fatalf("warm UDP batch: %g allocations", n)
	}
}

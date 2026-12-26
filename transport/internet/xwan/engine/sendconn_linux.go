package xwan

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	gsoMaxPackets = 64
	gsoMaxBytes   = 65000 // of one UDP datagram before the kernel splits it
)

// SendConn wraps a server's UDP socket before quic-go gets it. quic-go batches only packets
// that fill the path MTU exactly, which ones with a DATAGRAM frame never do, so every one of
// them costs a system call. SendConn collects the packets that are ready together and has
// the kernel split them (UDP GSO). A packet that is alone is sent at once.
func SendConn(conn *net.UDPConn) net.PacketConn {
	c := &sendConn{UDPConn: conn}
	c.taken.L = &c.mu
	return c
}

type sendConn struct {
	*net.UDPConn
	mu               sync.Mutex
	taken            sync.Cond // pending was taken over, or flush ended
	pending, sending sendBatch
	flushing         bool
	noGSO            bool // only flush uses it
	err              error
	errAddr          *net.UDPAddr // whose packet it was: quic-go closes the connection that gets it
}

// sendBatch holds packets of the same length, back to back; only the last may be shorter.
type sendBatch struct {
	buf, oob []byte
	addr     *net.UDPAddr
	size, n  int
	closed   bool
}

func (b *sendBatch) takes(p, oob []byte, addr *net.UDPAddr) bool {
	return b.n == 0 || !b.closed && len(p) <= b.size && b.n < gsoMaxPackets && len(b.buf)+len(p) <= gsoMaxBytes &&
		bytes.Equal(oob, b.oob) && sameAddr(addr, b.addr)
}

func sameAddr(a, b *net.UDPAddr) bool { return a.Port == b.Port && a.IP.Equal(b.IP) }

// WriteTo is for a wrapper that alters packets, such as obfs.PacketConn.
func (c *sendConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	to, ok := addr.(*net.UDPAddr)
	if !ok {
		return c.UDPConn.WriteTo(p, addr)
	}
	n, _, err := c.WriteMsgUDP(p, nil, to)
	return n, err
}

// WriteMsgUDP queues a packet. A failed write is reported by the next call for that address.
func (c *sendConn) WriteMsgUDP(p, oob []byte, addr *net.UDPAddr) (int, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.pending.takes(p, oob, addr) {
		c.taken.Wait()
	}
	if err := c.err; err != nil && sameAddr(addr, c.errAddr) {
		c.err = nil
		return 0, 0, err
	}
	b := &c.pending
	if b.n == 0 {
		b.oob, b.addr, b.size = append(b.oob[:0], oob...), addr, len(p)
		b.closed = segmented(oob) // a batch quic-go made itself
	}
	b.buf = append(b.buf, p...)
	b.n++
	b.closed = b.closed || len(p) < b.size
	if !c.flushing {
		c.flushing = true
		go c.flush()
	}
	return len(p), len(oob), nil
}

// segmented tells whether oob asks the kernel to split the packet.
func segmented(oob []byte) bool {
	for len(oob) >= unix.CmsgLen(0) {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_SEGMENT {
			return true
		}
		n := unix.CmsgSpace(int(h.Len) - unix.CmsgLen(0))
		if n <= 0 || n > len(oob) {
			return false
		}
		oob = oob[n:]
	}
	return false
}

func (c *sendConn) flush() {
	c.mu.Lock()
	for c.pending.n > 0 {
		c.pending, c.sending = c.sending, c.pending
		c.taken.Broadcast()
		c.mu.Unlock()
		err := c.send(&c.sending)
		if errors.Is(err, syscall.EPERM) { // Linux may refuse the first write of a socket, golang.org/issue/63322
			err = c.send(&c.sending)
		}
		c.mu.Lock()
		c.sending.buf, c.sending.n = c.sending.buf[:0], 0
		if err != nil && !errors.Is(err, syscall.EMSGSIZE) { // that was a probe of the path MTU
			c.err, c.errAddr = err, c.sending.addr
		}
	}
	c.flushing = false
	c.taken.Broadcast()
	c.mu.Unlock()
}

func (c *sendConn) send(b *sendBatch) error {
	gso := b.n > 1 && !c.noGSO
	if gso {
		at := len(b.oob)
		oob := append(b.oob, make([]byte, unix.CmsgSpace(2))...)
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[at]))
		h.Level, h.Type = unix.IPPROTO_UDP, unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(oob[at+unix.CmsgLen(0):], uint16(b.size))
		_, _, err := c.UDPConn.WriteMsgUDP(b.buf, oob, b.addr)
		if !errors.Is(err, syscall.EIO) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.EMSGSIZE) {
			return err
		}
	}
	if b.n == 1 {
		_, _, err := c.UDPConn.WriteMsgUDP(b.buf, b.oob, b.addr)
		return err
	}
	var failed error
	for rest := b.buf; len(rest) > 0; {
		n := min(len(rest), b.size)
		if _, _, err := c.UDPConn.WriteMsgUDP(rest[:n], b.oob, b.addr); err != nil {
			failed = err
		}
		rest = rest[n:]
	}
	if gso && failed == nil {
		c.noGSO = true // the same packets went out one by one: this interface cannot do it
	}
	return failed
}

// Close sends what is still queued first.
func (c *sendConn) Close() error {
	c.mu.Lock()
	for c.flushing {
		c.taken.Wait()
	}
	c.mu.Unlock()
	return c.UDPConn.Close()
}

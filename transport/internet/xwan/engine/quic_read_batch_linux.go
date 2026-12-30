//go:build linux && !android && (amd64 || arm64)

package xwan

import (
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the dedicated QUIC reader uses this size. If the transport changes it,
// fall back to the ordinary UDP read instead of truncating larger packets.
const quicReadSize = 1452
const quicReadBatch = 8

type quicUDPReader struct {
	mu       sync.Mutex
	raw      syscall.RawConn
	batch    *quicUDPBatch
	disabled bool
	deadline atomic.Bool
	scope    uint32
	zone     string
}

// Linux mmsghdr on amd64 and arm64 (little endian).
type quicMMsg struct {
	h unix.Msghdr
	n uint32
	_ uint32
}

// Slot zero points at the caller's buffer during the system call only.
// Further slots hold independent data until ReadFromQUIC consumes them.
type quicUDPBatch struct {
	msg    [quicReadBatch]quicMMsg
	iov    [quicReadBatch]unix.Iovec
	from   [quicReadBatch]unix.RawSockaddrInet6
	data   [quicReadBatch - 1][quicReadSize]byte
	read   func(uintptr) bool
	err    syscall.Errno
	pos, n int
}

var quicUDPBatches = sync.Pool{New: func() any {
	b := new(quicUDPBatch)
	b.read = b.receive
	for i := range b.msg {
		b.msg[i].h.Name = (*byte)(unsafe.Pointer(&b.from[i]))
		b.msg[i].h.Iov = &b.iov[i]
		b.msg[i].h.Iovlen = 1
		b.iov[i].Len = quicReadSize
		if i != 0 {
			b.iov[i].Base = &b.data[i-1][0]
		}
	}
	return b
}}

func (b *quicUDPBatch) receive(fd uintptr) bool {
	for {
		n, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&b.msg[0])), quicReadBatch, unix.MSG_DONTWAIT, 0, 0)
		switch e {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return false // let RawConn.Read poll, respecting deadlines and close
		case 0:
			b.n = int(n)
			return true
		default:
			b.err = e
			return true
		}
	}
}

func (r *quicUDPReader) peer(from *unix.RawSockaddrInet6, n uint32) netip.AddrPort {
	port := bits.ReverseBytes16(from.Port)
	switch {
	case from.Family == unix.AF_INET && n >= unix.SizeofSockaddrInet4:
		v4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(from))
		return netip.AddrPortFrom(netip.AddrFrom4(v4.Addr), port)
	case from.Family == unix.AF_INET6 && n >= unix.SizeofSockaddrInet6:
		ip := netip.AddrFrom16(from.Addr)
		if id := from.Scope_id; id != 0 {
			if id != r.scope {
				r.scope = id
				if nic, err := net.InterfaceByIndex(int(id)); err == nil {
					r.zone = nic.Name
				} else {
					r.zone = strconv.FormatUint(uint64(id), 10)
				}
			}
			ip = ip.WithZone(r.zone)
		}
		return netip.AddrPortFrom(ip, port)
	default:
		return netip.AddrPort{}
	}
}

func (r *quicUDPReader) release() {
	if b := r.batch; b != nil {
		b.pos, b.n, b.err = 0, 0, 0
		r.batch = nil
		r.raw = nil
		quicUDPBatches.Put(b)
	}
}

// A deadline can expire between delivery of two packets from the same read.
// With a deadline active, let netpoll check it without reading another packet.
func (f *feedbackConn) SetReadDeadline(t time.Time) error {
	err := f.PacketConn.SetReadDeadline(t)
	if err == nil {
		f.reader.deadline.Store(!t.IsZero())
	}
	return err
}

func (f *feedbackConn) SetDeadline(t time.Time) error {
	err := f.PacketConn.SetDeadline(t)
	if err == nil {
		f.reader.deadline.Store(!t.IsZero())
	}
	return err
}

// Do not hold the reader mutex while closing the socket: its raw read may
// be waiting for that very close. Never return a buffer in use to the pool.
func (f *feedbackConn) Close() error {
	err := f.PacketConn.Close()
	r := &f.reader
	r.mu.Lock()
	r.disabled = true
	r.release()
	r.mu.Unlock()
	return err
}

func (f *feedbackConn) readAddrPort(udp *net.UDPConn, p []byte) (int, netip.AddrPort, error) {
	r := &f.reader
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.batch
	if b == nil || b.pos == b.n {
		if r.disabled || len(p) != quicReadSize || f.queued.Load() < 0 {
			return udp.ReadFromUDPAddrPort(p)
		}
		if b == nil {
			raw, err := udp.SyscallConn()
			if err != nil {
				r.disabled = true
				return udp.ReadFromUDPAddrPort(p)
			}
			r.raw = raw
			b = quicUDPBatches.Get().(*quicUDPBatch)
			r.batch = b
		}
		for i := range b.msg {
			b.msg[i].h.Namelen = unix.SizeofSockaddrInet6
			b.msg[i].h.Flags = 0
		}
		b.pos, b.n, b.err = 0, 0, 0
		b.iov[0].Base = &p[0]
		err := r.raw.Read(b.read)
		b.iov[0].Base = nil
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		switch b.err {
		case unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM, unix.EACCES, unix.EINVAL:
			// Unsupported syscall or sandbox. No packets were consumed.
			r.disabled = true
			r.release()
			return udp.ReadFromUDPAddrPort(p)
		case 0:
			if b.n == 0 {
				return 0, netip.AddrPort{}, unix.EIO
			}
		default:
			return 0, netip.AddrPort{}, &net.OpError{Op: "read", Net: "udp", Addr: udp.LocalAddr(), Err: os.NewSyscallError("recvmmsg", b.err)}
		}
	} else if r.deadline.Load() {
		if err := r.raw.Read(func(uintptr) bool { return true }); err != nil {
			return 0, netip.AddrPort{}, err
		}
	}
	i := b.pos
	b.pos++
	key := r.peer(&b.from[i], b.msg[i].h.Namelen)
	if !key.IsValid() {
		return 0, netip.AddrPort{}, unix.EAFNOSUPPORT
	}
	n := min(int(b.msg[i].n), quicReadSize)
	if i != 0 {
		n = copy(p, b.data[i-1][:n])
	}
	return n, key, nil
}

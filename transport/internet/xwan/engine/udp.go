package xwan

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

const (
	maxUDPPayload = 65535
	udpQueue      = 512 // packets one session may hold that have not been read
)

// Addr is the address of a target, which may be a host name.
type Addr string

func (Addr) Network() string  { return "udp" }
func (a Addr) String() string { return string(a) }

// udpMux carries UDP sessions in datagrams: unprotected, as the application expects of UDP.
//
//	[0]    0xc0
//	[1:5]  session
//	[5:7]  packet, so that its parts are told from others
//	[7]    which part this is
//	[8]    how many there are
//	varint length of the address, the address, the data
type udpMux struct {
	send   func([]byte) error
	accept func(*PacketConn) // for a session the other end begins; nil: there are none
	idle   time.Duration     // after which such a session ends

	mu       sync.Mutex
	sessions map[uint32]*PacketConn
	last     uint32
	err      error
}

// PacketConn is one UDP session, which reaches any address.
type PacketConn struct {
	mux    *udpMux
	id     uint32
	in     chan udpPacket
	closed chan struct{}
	once   sync.Once
	timer  *time.Timer // ends an idle session
	dead   deadline

	parts     [][]byte // of the packet that is coming in
	packet    uint16
	have      int
	writing   sync.Mutex
	nextWrite uint16
	local     net.Addr
}

type udpPacket struct {
	addr string
	data []byte
}

func (m *udpMux) open(id uint32) *PacketConn {
	c := &PacketConn{mux: m, id: id, in: make(chan udpPacket, udpQueue), closed: make(chan struct{}), local: Addr("")}
	m.sessions[id] = c
	return c
}

// dial begins a session.
func (m *udpMux) dial() (*PacketConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	for m.last++; m.sessions[m.last] != nil; m.last++ {
	}
	return m.open(m.last), nil
}

func (m *udpMux) take(b []byte) {
	if len(b) < udpHeader+1 {
		return
	}
	id := be.Uint32(b[1:])
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.sessions[id]
	if c == nil {
		if m.accept == nil || m.err != nil {
			return
		}
		c = m.open(id)
		c.timer = time.AfterFunc(m.idle, func() { c.Close() })
		go m.accept(c)
	}
	c.active()
	n, k := varint(b[udpHeader:])
	if rest := b[udpHeader+k:]; k == 0 || n > uint64(len(rest)) {
		return
	}
	addr, data := string(b[udpHeader+k:][:n]), b[udpHeader+k+int(n):]
	part, parts, packet := int(b[7]), int(b[8]), be.Uint16(b[5:])
	if part >= parts {
		return
	}
	if parts > 1 {
		if packet != c.packet || parts != len(c.parts) {
			c.packet, c.parts, c.have = packet, make([][]byte, parts), 0
		}
		if c.parts[part] != nil {
			return
		}
		c.parts[part] = data
		if c.have++; c.have < parts {
			return
		}
		data = nil
		for _, p := range c.parts {
			data = append(data, p...)
		}
		c.parts = nil
	}
	select {
	case c.in <- udpPacket{addr, data}:
	default: // nobody reads it: dropped, as by any UDP socket
	}
}

func (c *PacketConn) active() {
	if c.timer != nil {
		c.timer.Reset(c.mux.idle)
	}
}

func (m *udpMux) fail(err error) {
	m.mu.Lock()
	all := m.sessions
	m.sessions, m.err = nil, err
	m.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, addr, err := c.ReadPacket()
	if err != nil {
		return 0, nil, err
	}
	return copy(b, data), Addr(addr), nil
}

// ReadPacket is ReadFrom without a copy. The data is the caller's.
func (c *PacketConn) ReadPacket() (data []byte, addr string, err error) {
	select {
	case p := <-c.in:
		return p.data, p.addr, nil
	default:
	}
	select {
	case p := <-c.in:
		return p.data, p.addr, nil
	case <-c.closed:
		return nil, "", net.ErrClosed
	case <-c.dead.wait():
		return nil, "", os.ErrDeadlineExceeded
	}
}

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	if len(b) > maxUDPPayload {
		return 0, errTooLong
	}
	c.active()
	c.writing.Lock()
	defer c.writing.Unlock()
	c.nextWrite++
	to := addr.String()
	head := make([]byte, udpHeader, udpHeader+2+len(to)+len(b))
	head[0] = kindUDP
	be.PutUint32(head[1:], c.id)
	be.PutUint16(head[5:], c.nextWrite)
	head[8] = 1
	head = append(appendVarint(head, uint64(len(to))), to...)
	err := c.mux.send(append(head, b...))
	var large *quic.DatagramTooLargeError
	if !errors.As(err, &large) {
		return len(b), err
	}
	room := int(large.MaxDatagramPayloadSize) - len(head)
	parts := 0
	if room > 0 {
		parts = (len(b) + room - 1) / room
	}
	if parts == 0 || parts > 255 {
		return 0, errTooLong
	}
	head[8] = byte(parts)
	for i := range parts {
		head[7] = byte(i)
		if err := c.mux.send(append(head[:len(head):len(head)], b[i*room:min(len(b), (i+1)*room)]...)); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (c *PacketConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		if c.timer != nil {
			c.timer.Stop()
		}
		c.mux.mu.Lock()
		delete(c.mux.sessions, c.id)
		c.mux.mu.Unlock()
	})
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr                { return c.local }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { c.dead.set(t); return nil }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *PacketConn) SetDeadline(t time.Time) error      { c.dead.set(t); return nil }

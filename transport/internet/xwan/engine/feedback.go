package xwan

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// FeedbackConn wraps a client's dedicated download UDP socket before quic.Transport
// starts. By applying bounded <=4.8ms backpressure to small outgoing packets scaled
// to measured downlink throughput, quic-go naturally coalesces bursts of pure ACKs
// into compact ACK frames without modifying quic-go or inspecting ciphertext.
//
// Large packets (>=1200B, e.g. QUIC Initial / PMTUD) and sends after >40ms silence
// (handshakes, blackout probes, 0-RTT resume) bypass spacing with zero delay.
func FeedbackConn(conn net.PacketConn, budgetBPS int64) net.PacketConn {
	f := &feedbackConn{PacketConn: conn, meter: feedbackMeter{limit: budgetBPS}, room: make(chan struct{}, 1)}
	f.queued.Store(notQueued)
	return f
}

type backlogReader interface{ DatagramReceiveBacklog() int }

type feedbackConn struct {
	backlog atomic.Pointer[backlogReader]
	net.PacketConn
	mu     sync.Mutex
	meter  feedbackMeter
	peer   atomic.Pointer[feedbackPeer]
	reader quicUDPReader

	queued    atomic.Int64               // packets handed to quic-go whose datagram the receiver has not taken yet
	waiting   atomic.Bool                // it has taken all there were
	room      chan struct{}              // it has caught up
	roomTimer atomic.Pointer[time.Timer] // recycled only after it has stopped or fired
	known     atomic.Bool                // the path has worked: a packet has arrived
	failing   atomic.Int64               // since when every write has failed, ns; 0 if the last one did not
}

const (
	// quic-go silently drops datagrams while 128 wait for ReceiveDatagram, and packets
	// while 256 wait for its run loop. Stay below both: what the receiver has no time
	// for waits in the socket buffer, which holds thousands.
	maxQueued = 96
	notQueued = -1 << 40 // no receiver: nothing to wait for
)

// feedbackAddr leads from a quic.Conn back to the socket it reads from.
type feedbackAddr struct {
	net.Addr
	conn *feedbackConn
}

func (f *feedbackConn) LocalAddr() net.Addr { return feedbackAddr{f.PacketConn.LocalAddr(), f} }

// hold waits for the receiver to catch up. After 50 ms without room one packet goes
// through all the same: a stalled reader must not cost the connection.
func (f *feedbackConn) hold() {
	if f.queued.Load() < maxQueued {
		return
	}
	idle := false
	timer := f.roomTimer.Swap(nil)
	for begin := time.Now(); f.queued.Load() >= maxQueued && time.Since(begin) < 50*time.Millisecond; {
		if timer == nil {
			timer = time.NewTimer(time.Millisecond)
		} else {
			timer.Reset(time.Millisecond)
		}
		select {
		case <-f.room:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
			was := idle
			if idle = f.waiting.Load(); idle && was {
				f.reconcile()
			}
		}
	}
	if timer != nil {
		f.roomTimer.Store(timer)
	}
}

// took notes that the receiver has taken one datagram.
func (f *feedbackConn) took() {
	switch n := f.queued.Add(-1); {
	case n < 0:
		f.queued.Store(0)
	case n == maxQueued/2:
		select {
		case f.room <- struct{}{}:
		default:
		}
	}
}

type feedbackMeter struct {
	start, last, next       time.Time
	received, target, limit int64
}

func (m *feedbackMeter) observe(now time.Time, n int) {
	if n < 1000 {
		return
	}
	if m.last.IsZero() || now.Sub(m.last) > 100*time.Millisecond {
		m.start, m.next, m.received, m.target = now, time.Time{}, 0, 0
	}
	m.last = now
	m.received += int64(n + 28)
	dt := now.Sub(m.start)
	if dt < 20*time.Millisecond {
		return
	}
	rate := m.received * 8_000_000 / dt.Microseconds()
	// Scales smoothly from ~274 kbps (at 20 Mbps) to ~421 kbps (at 100 Mbps)
	// and ~475 kbps (at 300 Mbps): ample room for D1 progress reports + coalesced ACKs
	// while cutting pure-ACK packet volume by >90% on high-BDP and thin-uplink paths.
	want := 110_000 + rate/(72+rate/400_000)
	if m.limit > 0 {
		want = min(want, m.limit)
	}
	if want < m.target {
		want = (want + 3*m.target) / 4
	}
	m.target = want
	m.start, m.received = now, 0
}

func (m *feedbackMeter) wait(now time.Time, n int) time.Duration {
	const bound = 4800 * time.Microsecond
	if m.target == 0 || now.Sub(m.last) > 40*time.Millisecond || n >= 1200 {
		m.next = time.Time{}
		return 0
	}
	wait := min(bound, max(0, m.next.Sub(now)))
	spacing := min(bound, time.Duration(int64(n+28)*8e9/m.target))
	m.next = now.Add(max(-400*time.Microsecond, min(bound, m.next.Sub(now))) + spacing)
	return wait
}

func (f *feedbackConn) ReadFrom(b []byte) (int, net.Addr, error) {
	f.hold()
	n, a, err := f.PacketConn.ReadFrom(b)
	f.received(n)
	return n, a, err
}

type feedbackPeer struct {
	key  netip.AddrPort
	addr *net.UDPAddr
}

// ReadFromQUIC is for the transport's read-only use. Public PacketConn
// reads still give callers their own addresses. Don't bypass ReadFrom on
// wrappers (e.g. obfuscation). Never mutate an address on peer migration.
func (f *feedbackConn) ReadFromQUIC(b []byte) (int, net.Addr, error) {
	udp, ok := f.PacketConn.(*net.UDPConn)
	if !ok {
		return f.ReadFrom(b)
	}
	f.hold()
	n, key, err := f.readAddrPort(udp, b)
	f.received(n)
	if !key.IsValid() {
		return n, nil, err
	}
	p := f.peer.Load()
	if p == nil || p.key != key {
		p = &feedbackPeer{key: key, addr: net.UDPAddrFromAddrPort(key)}
		f.peer.Store(p)
	}
	return n, p.addr, err
}

func (f *feedbackConn) received(n int) {
	if n > 0 && !f.known.Load() {
		f.known.Store(true)
	}
	if n >= 1000 {
		f.queued.Add(1)
		f.mu.Lock()
		f.meter.observe(time.Now(), n)
		f.mu.Unlock()
	}
}

func (f *feedbackConn) WriteTo(b []byte, a net.Addr) (int, error) {
	f.mu.Lock()
	wait := f.meter.wait(time.Now(), len(b))
	f.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
	n, err := f.PacketConn.WriteTo(b, a)
	if err == nil {
		f.failing.Store(0)
	} else if f.known.Load() && !errors.Is(err, net.ErrClosed) {
		// quic-go gives up the connection over any failed write. A Wi-Fi link that is
		// gone for a moment is no reason for that: the packet is lost, no more.
		now := time.Now().UnixNano()
		if f.failing.CompareAndSwap(0, now) || now-f.failing.Load() < int64(2*time.Second) {
			return len(b), nil
		}
	}
	return n, err
}

func (f *feedbackConn) SetReadBuffer(n int) error {
	if c, ok := f.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(n)
	}
	return nil
}

func (f *feedbackConn) SetWriteBuffer(n int) error {
	if c, ok := f.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(n)
	}
	return nil
}

// Two idle timer ticks can also mean the consumer has not been scheduled.
// Retire only excess credit for packets without a datagram, such as probes.
// Recheck the counter to preserve a concurrent dequeue or shutdown.
func (f *feedbackConn) reconcile() {
	old := f.queued.Load()
	if old < maxQueued {
		return
	}
	var left int64
	if p := f.backlog.Load(); p != nil {
		left = int64((*p).DatagramReceiveBacklog())
	}
	if left < old {
		f.queued.CompareAndSwap(old, left)
	}
}

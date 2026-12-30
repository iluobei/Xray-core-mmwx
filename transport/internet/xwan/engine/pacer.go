package xwan

import (
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	cc "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// wireRate is what a configured rate comes to on the wire. As in Hysteria, it does not
// count IP and UDP headers.
func wireRate(bps int64) int64 { return bps * (1280 + 28) / 1280 }

// paceCatchUp bounds how far behind schedule either pacer may be and still send
// the missed packets, so a late timer costs a short burst instead of lost rate.
const paceCatchUp = 10 * time.Millisecond

// Above batchRate the pacer releases packets in batches of a millisecond's worth, normally 32 at
// most, and then pauses. A timer for every packet would cost a small server more than the
// packet, and leave its other goroutines waiting: with one core, Go looks at its sockets
// only when nothing else is left to run. After a delay a batch is twice as large until the
// schedule is met again, so the lost rate comes back without one long burst.
const (
	batchRate    = 50_000_000
	batchTime    = time.Millisecond
	batchPackets = 32
)

// pacer is the congestion control of a connection whose sending rate autoRate finds.
type pacer struct {
	rtt              cc.RTTStatsProvider
	mtu              cc.ByteCount
	next             monotime.Time
	batch            time.Duration // above batchRate: what the present batch adds up to at this rate
	batchFrom, pause monotime.Time // when it began; no packet leaves before pause
	pilot            *autoRate
	full             atomic.Bool
	acked            atomic.Int64 // when the last acknowledgement came, ns
	room             chan struct{}
}

func (p *pacer) blocked() bool         { return p.full.Load() }
func (p *pacer) wake() <-chan struct{} { return p.room }

func (p *pacer) lastAck() time.Time {
	ns := p.acked.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (p *pacer) SetRTTStatsProvider(s cc.RTTStatsProvider) { p.rtt = s }
func (p *pacer) SetMaxDatagramSize(n cc.ByteCount)         { p.mtu = max(1200, n) }
func (p *pacer) HasPacingBudget(t monotime.Time) bool      { return t >= p.next && t >= p.pause }
func (p *pacer) TimeUntilSend(cc.ByteCount) monotime.Time  { return max(p.next, p.pause) }

func (p *pacer) OnPacketSent(t monotime.Time, _ cc.ByteCount, _ cc.PacketNumber, n cc.ByteCount, isRetransmittable bool) {
	if !isRetransmittable {
		// Pure QUIC ACKs bypass HasPacingBudget; never let them push p.next into the
		// future. On the client that would block the receiver's SendDatagram. On the
		// server the sender's own pacer already runs at exactly this rate, so every
		// ACK counted here backs datagrams up in quic-go's send queue, which reads as
		// a forward queue that grows a few ms per second.
		return
	}
	// Faster than the sender hands packets over, or what once piled up in quic-go's
	// queue would stand there and read as a queue on the path: 32 packets of a rate that
	// has just been given up are gone in 60 ms, however low the new one is.
	r := p.pilot.rate.Load()*21/20 + 5_000_000
	pktDur := time.Duration(int64(n+28) * 8e9 / r)
	next := max(t.Add(-paceCatchUp), p.next).Add(pktDur)
	if capT := t.Add(max(25*time.Millisecond, 2*pktDur)); next > capT {
		next = capT
	}
	p.next = next
	if r <= batchRate {
		return
	}
	batch := p.batchDuration(pktDur, r, t.Sub(next))
	if p.batch == 0 {
		p.batchFrom = t
	}
	p.batch += pktDur
	if next > t || p.batch >= 2*batch {
		// Sending the batch may have taken longer than it lasts: pause all the same.
		p.pause = max(p.batchFrom.Add(batch), max(t, monotime.Now()).Add(batch/4))
		p.batch = 0
	}
}

// A late wakeup can cost more than the entire 32-packet interval on
// a fast path. Only enlarge batches while several intervals behind on
// a short path, with either a configured target or low measured loss.
// Neither the pacing clock nor the 1 ms limit gets additional credit.
func (p *pacer) batchDuration(pkt time.Duration, rate int64, lag time.Duration) time.Duration {
	if rate >= 500e6 && lag >= 3*batchTime && p.rtt != nil && (p.pilot.given > 0 || p.pilot.loss.Load() <= 10) {
		if rtt := p.rtt.MinRTT(); rtt > 0 && rtt < autoLoop/2 {
			return min(batchTime, 80*pkt)
		}
	}
	return min(batchTime, batchPackets*pkt)
}

func (p *pacer) CanSend(inFlight cc.ByteCount) bool {
	// When nothing has been acknowledged for long, the path may be gone. The sender then sends
	// a probe now and again. Those must get out, however much was in flight.
	ok := inFlight < p.GetCongestionWindow() || unheard(p.lastAck(), p.rtt)
	prev := p.full.Swap(!ok)
	if ok && prev {
		select {
		case p.room <- struct{}{}:
		default:
		}
	}
	return ok
}

func unheard(last time.Time, rtt cc.RTTStatsProvider) bool {
	return !last.IsZero() && time.Since(last) > rtt.SmoothedRTT()+250*time.Millisecond
}

func (p *pacer) GetCongestionWindow() cc.ByteCount {
	minimum := p.rtt.MinRTT()
	b := max(10*time.Millisecond, min(minimum, time.Second))
	room := b + min(350*time.Millisecond, max(120*time.Millisecond, b/2))
	var smooth time.Duration
	if !p.pilot.busy.Load() {
		// Without a queue a longer round trip can be a change in the path.
		smooth = min(p.rtt.SmoothedRTT(), time.Second)
		room = max(room, smooth+max(80*time.Millisecond, b/2))
	}
	peak := max(p.pilot.rate.Load(), p.pilot.peak.Load())
	window := peak * int64(room) / 8e9
	if minimum > 0 && minimum < 40*time.Millisecond {
		// On a short path the usual 120 ms allowance can fill the entire
		// bottleneck queue. Allow for ACK scheduling and a change of path,
		// without reducing small windows or constraining the initial probe.
		budget := max(minimum+16*time.Millisecond, 4*minimum, smooth+4*time.Millisecond)
		window = min(window, max(2<<20, peak*int64(budget)/8e9))
	}
	return max(16*p.mtu, cc.ByteCount(window))
}

func (p *pacer) OnPacketAcked(_ cc.PacketNumber, _ cc.ByteCount, _ cc.ByteCount, _ monotime.Time) {
	p.acked.Store(time.Now().UnixNano())
	if p.full.Swap(false) {
		select {
		case p.room <- struct{}{}:
		default:
		}
	}
}

func (*pacer) OnCongestionEvent(cc.PacketNumber, cc.ByteCount, cc.ByteCount) {}
func (*pacer) OnRetransmissionTimeout(bool)                                  {}
func (*pacer) MaybeExitSlowStart()                                           {}
func (*pacer) InSlowStart() bool                                             { return false }
func (*pacer) InRecovery() bool                                              { return false }

// newStreamPacer prepares the controller for the reliable sender.
func newStreamPacer(c *quic.Conn, given int64) (*autoRate, *pacer) {
	a := newAutoRate(newForwardClock(), func() time.Duration { return c.ConnectionStats().MinRTT })
	a.given = float64(wireRate(min(given, autoMax)))
	p := &pacer{pilot: a, mtu: 1200, room: make(chan struct{}, 1)}
	return a, p
}

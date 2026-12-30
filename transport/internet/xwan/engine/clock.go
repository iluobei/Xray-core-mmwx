package xwan

import "time"

type sentStamp struct {
	serial, us uint32
	idle       uint32 // µs without anything to send until then
	sent       uint32 // bytes on the wire up to and including this packet, as the receiver counts them
}

// forwardClock aligns sender and receiver monotonic clocks to isolate forward
// queuing delay (extra OWD) without clock sync.
// Uses a two-window rolling minimum (60s epochs) to resist long-lived clock drift.
type forwardClock struct {
	origin        time.Time
	ring          []sentStamp
	sent          uint32
	last, recvUs  uint32
	curMin        int64
	prevMin       int64
	minEpochStart uint32
	hasMin        bool
	hasPrevMin    bool
	resumed       bool // nothing came for so long that recvUs tells nothing
}

func newForwardClock() *forwardClock {
	return &forwardClock{ring: make([]sentStamp, 1024)}
}

func (c *forwardClock) mark(id uint32, size int, idle time.Duration, now time.Time) {
	if n := uint32(len(c.ring)); id-c.last >= n && n < maxWindow {
		bigger := make([]sentStamp, 2*n)
		for _, s := range c.ring {
			if s.serial != 0 {
				bigger[s.serial&(2*n-1)] = s
			}
		}
		c.ring = bigger
	}
	c.sent += uint32(size + 52)
	*c.stamp(id) = sentStamp{id, uint32(now.Sub(c.origin).Microseconds()), uint32(idle.Microseconds()), c.sent}
}

func (c *forwardClock) stamp(id uint32) *sentStamp { return &c.ring[id&uint32(len(c.ring)-1)] }

// observe takes one receiver report. It returns the forward delay above its minimum, and
// false for a report that is out of date.
func (c *forwardClock) observe(id, us, total uint32) (extra time.Duration, ok bool) {
	if id <= c.last || int32(us-c.recvUs) < 0 && !c.resumed {
		return 0, false
	}
	s := *c.stamp(id)
	if s.serial != id {
		return 0, false
	}
	delta := int64(int32(us - s.us)) // both clocks go round after 71.6 minutes
	if !c.hasMin {
		c.curMin = delta
		c.minEpochStart = us
		c.hasMin = true
	} else {
		if us-c.minEpochStart >= 60_000_000 {
			c.prevMin = c.curMin
			c.hasPrevMin = true
			c.curMin = delta
			c.minEpochStart = us
		} else if delta < c.curMin {
			c.curMin = delta
		}
	}
	minDelta := c.curMin
	if c.hasPrevMin && c.prevMin < minDelta {
		minDelta = c.prevMin
	}

	c.last, c.recvUs, c.resumed = id, us, false
	return time.Duration(delta-minDelta) * time.Microsecond, true
}

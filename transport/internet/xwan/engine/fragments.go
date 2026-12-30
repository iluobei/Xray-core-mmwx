package xwan

import (
	"slices"
	"sync/atomic"
	"time"
)

// A packet number is scoped to a session, direction and address. Only
// fragmented packets use this storage. All fields except udpRetained are
// protected by udpMux.mu. A deadline always runs from the first fragment.
const (
	udpFragmentTTL  = 250 * time.Millisecond
	udpGroupLimit   = 32
	udpSessionBytes = 128 << 10
	udpMuxBytes     = 2 << 20
	udpProcessBytes = 16 << 20
)

var udpRetained atomic.Int64

type udpGroup struct {
	until  time.Time
	addr   string
	packet uint16
	count  int
	bytes  int
	parts  [][]byte // nil after delivery, to ignore duplicates in this window
}

// ReceiveDatagram transfers a private, packet-sized slice. Charge the entire
// retained packet, including its address and the widest possible varint.
func (g *udpGroup) retained() int {
	return g.bytes + g.count*(udpHeader+8+len(g.addr)) + 24*len(g.parts)
}
func (g *udpGroup) cost() int { return 96 + len(g.addr) + g.retained() }

type udpFragments struct {
	groups []udpGroup
	used   int
}
type udpBudget struct {
	used                        int
	active                      map[*PacketConn]struct{}
	timer                       *time.Timer
	expired, rejected, overflow uint64
}

func (c *PacketConn) reserve(n int) bool {
	b := &c.mux.fragments
	if c.fragments.used+n <= udpSessionBytes && b.used+n <= udpMuxBytes {
		if udpRetained.Add(int64(n)) <= udpProcessBytes {
			b.used += n
			c.fragments.used += n
			return true
		}
		udpRetained.Add(-int64(n))
	}
	b.rejected++
	return false
}

func (c *PacketConn) release(n int) {
	c.fragments.used -= n
	c.mux.fragments.used -= n
	udpRetained.Add(-int64(n))
}

func (c *PacketConn) removeGroup(i int) {
	f := &c.fragments
	c.release(f.groups[i].cost())
	f.groups = slices.Delete(f.groups, i, i+1)
}

func (c *PacketConn) expire(now time.Time) {
	f := &c.fragments
	for len(f.groups) > 0 && !now.Before(f.groups[0].until) {
		if f.groups[0].parts != nil {
			c.mux.fragments.expired++
		}
		c.removeGroup(0)
	}
}

// One timer per mux, and only while it has fragments. This also releases
// the process budget when the last fragment is lost and no more arrive.
func (m *udpMux) sweep() {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := &m.fragments
	now := time.Now()
	next := now.Add(udpFragmentTTL)
	for c := range b.active {
		c.expire(now)
		if len(c.fragments.groups) == 0 {
			c.fragments = udpFragments{}
			delete(b.active, c)
		} else if until := c.fragments.groups[0].until; until.Before(next) {
			next = until
		}
	}
	if len(b.active) == 0 {
		b.timer = nil
		b.active = nil
	} else {
		b.timer.Reset(time.Until(next))
	}
}

func (c *PacketConn) join(now time.Time, addr string, packet uint16, part, parts int, data []byte) []byte {
	if parts < 2 || parts > 255 || part < 0 || part >= parts || len(data) == 0 || len(data) > maxUDPPayload || len(addr) > maxAddress {
		return nil
	}
	c.expire(now)
	charge := udpHeader + 8 + len(addr) + len(data)
	f, b := &c.fragments, &c.mux.fragments
	index, done := -1, -1
	for i := range f.groups {
		g := &f.groups[i]
		if g.packet == packet && g.addr == addr {
			index = i
			break
		}
		if g.parts == nil && done < 0 {
			done = i
		}
	}
	if index < 0 {
		if len(f.groups) >= udpGroupLimit {
			if done < 0 {
				b.rejected++
				return nil
			}
			c.removeGroup(done)
		}
		g := udpGroup{until: now.Add(udpFragmentTTL), addr: addr, packet: packet}
		if !c.reserve(g.cost() + 24*parts + charge) {
			return nil
		}
		g.parts = make([][]byte, parts)
		index = len(f.groups)
		f.groups = append(f.groups, g)
		if b.active == nil {
			b.active = make(map[*PacketConn]struct{})
		}
		b.active[c] = struct{}{}
		if b.timer == nil {
			b.timer = time.AfterFunc(udpFragmentTTL, c.mux.sweep)
		}
	} else {
		g := &f.groups[index]
		if len(g.parts) != parts || g.parts[part] != nil {
			return nil
		}
		if g.bytes+len(data) > maxUDPPayload {
			c.removeGroup(index)
			b.rejected++
			return nil
		}
		// A missing tail can hold nearly 64 KiB until expiry. Including
		// headers, two jumbo packets then exceed the session budget. On a
		// continuation discard the oldest partial data, keeping its key so
		// late pieces cannot claim the space again.
		if f.used+charge > udpSessionBytes {
			for i := 0; i <= index && f.used+charge > udpSessionBytes; i++ {
				old := &f.groups[i]
				if old.parts == nil {
					continue
				}
				c.release(old.retained())
				old.count, old.bytes, old.parts = 0, 0, nil
				b.rejected++
				if i == index {
					return nil
				}
			}
		}
		if !c.reserve(charge) {
			return nil
		}
	}
	g := &f.groups[index]
	g.parts[part] = data
	g.bytes += len(data)
	g.count++
	if g.count != parts {
		return nil
	}
	out := make([]byte, 0, g.bytes)
	for _, p := range g.parts {
		out = append(out, p...)
	}
	c.release(g.retained())
	g.count, g.bytes, g.parts = 0, 0, nil
	return out
}

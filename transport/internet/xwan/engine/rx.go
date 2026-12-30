package xwan

import (
	"context"
	"math/bits"
	mrand "math/rand/v2"
	"time"
)

// rx is the receiving end of the engine. It hands every symbol on as soon as it arrives or can
// be worked out, in whatever order that is, and tells the sender what is missing.
type rx struct {
	path    Path
	deliver func([]byte) error // takes a symbol; must not change or block on it

	recycle    bool   // only for owned QUIC buffers
	inbox      *inbox // may share immutable data with the decoder
	dec        *slidingDecoder
	got        [maxWindow / blockSize]uint64 // which symbols have arrived, by block
	base, high int
	track      arrivalTracker
	behind     bool // no equations are kept
	err        error

	reported uint32 // the newest serial when the last report was sent
	told     int    // and base
	last     time.Time
	buf      []byte
	holes    []hole // scratch for the next report, used only by the receive loop
}

// tooLate is how long a packet has waited to be decoded when decoding cannot keep up.
const tooLate = 100 * time.Millisecond

func newRx(path Path, deliver func([]byte) error) *rx {
	return &rx{path: path, deliver: deliver, dec: new(slidingDecoder), track: newArrivalTracker(time.Now())}
}

// wide is a serial of which 26 bits came in.
func (r *rx) wide(low uint32) uint32 {
	return uint32(widen(int(low), int(r.track.latest), serialMask))
}

func (r *rx) has(id int) bool {
	return id < r.base || r.got[id/blockSize%len(r.got)]>>(id%blockSize)&1 != 0
}

// symbol is called by the decoder once for each.
func (r *rx) symbol(id int, b []byte) {
	if r.has(id) {
		return
	}
	r.got[id/blockSize%len(r.got)] |= 1 << (id % blockSize)
	r.high = max(r.high, id+1)
	var err error
	if r.inbox != nil {
		err = r.inbox.symbolFrom(b, &r.dec.history[r.dec.slot(id)])
	} else {
		err = r.deliver(b)
	}
	if err != nil && r.err == nil {
		r.err = err
	}
}

// advance moves base past all that has arrived.
func (r *rx) advance() {
	for r.base < r.high {
		w := &r.got[r.base/blockSize%len(r.got)]
		at := r.base % blockSize
		r.base += bits.TrailingZeros64(^(*w >> at))
		if r.base%blockSize != 0 || *w>>at&1 == 0 {
			break
		}
		*w = 0
	}
	r.dec.clearBefore(r.base - slidingMaxSpan)
}

// hurry makes the receiver do without checks while decoding cannot keep up: the sender then sends
// again what is missing. Otherwise it would not recover. The more equations there are, the longer
// each packet takes, and those there is no room for meanwhile are lost, which makes for more.
func (r *rx) hurry(behind bool) {
	if behind && !r.behind {
		r.dec.forget()
	}
	r.behind = behind
}

// take handles one datagram of the engine.
func (r *rx) take(b []byte, now time.Time) error {
	if len(b) < engineHeader {
		return errFrame
	}
	// Checks, duplicates and rejected packets are not kept by the decoder.
	// UDP data goes directly to udpMux and never enters this path.
	var owned *[maxDatagram]byte
	if r.recycle && len(b) == maxDatagram {
		owned = (*[maxDatagram]byte)(b)
		defer func() {
			if owned != nil {
				receivePackets.Put(owned)
			}
		}()
	}
	switch b[0] & kindMask {
	case kindOriginal:
		serial := r.wide(be.Uint32(b) & serialMask)
		id := widen(int(b[4])<<16|int(b[5])<<8|int(b[6]), r.base+maxWindow/2, symbolMask)
		r.track.take(serial, len(b), now)
		if id < r.base {
			return nil
		}
		if id >= r.base+maxWindow-blockSize {
			return errFrame
		}
		if !r.has(id) {
			r.dec.originalPacket(id, padded(b[engineHeader:]), owned, r.symbol)
			owned = nil
		}
	case kindCheck:
		low, end, span, sparse := checkHeader(b, r.base)
		serial := r.wide(low)
		if int(r.track.latest)-int(serial) >= endMask-maxWindow {
			return nil // so late that its numbers may stand for other symbols
		}
		r.track.take(serial, len(b), now)
		if end <= r.base {
			return nil
		}
		if end > r.base+maxWindow-blockSize || end < span {
			return errFrame
		}
		r.high = max(r.high, end)
		if r.behind {
			return nil
		}
		r.dec.check(serial, end, span, sparse, r.base, padded(b[engineHeader:]), r.symbol)
	default: // a probe
		if len(b) < probeHeader {
			return errFrame
		}
		next := int(be.Uint32(b[4:]))
		if next > r.base+maxWindow-blockSize {
			return errFrame
		}
		r.track.take(r.wide(be.Uint32(b)&serialMask), len(b), now)
		r.high = max(r.high, next)
	}
	r.advance()
	return r.err
}

// padded is a payload with the zeros that were left out.
func padded(b []byte) []byte {
	if len(b) >= symbolSize {
		return b[:symbolSize:symbolSize]
	}
	p := make([]byte, symbolSize)
	copy(p, b)
	return p
}

func (r *rx) report(now time.Time) error {
	rep := report{base: r.base, high: r.high, echo: r.track.latest, arrival: r.track.stamp, total: r.track.arrived,
		quiet: now.Sub(r.track.last), loss: r.track.loss, run: r.track.run, reorder: r.track.seenReorder, holes: r.holes[:0]}
	for g := r.base / blockSize; g*blockSize < r.high && len(rep.holes) < maxHoles; g++ {
		mask := ^r.got[g%len(r.got)]
		if g == r.base/blockSize {
			mask &= ^uint64(0) << (r.base % blockSize)
		}
		if n := r.high - g*blockSize; n < blockSize {
			mask &= 1<<n - 1
		}
		if mask = r.dec.need(g, mask); mask != 0 {
			rep.holes = append(rep.holes, hole{g, mask})
		}
	}
	pad := mrand.IntN(minPad)
	if r.track.loss < 200 { // else room matters more than looks
		pad += minPad
	}
	r.buf = rep.encode(r.buf, pad)
	r.holes = rep.holes
	r.last, r.reported, r.told = now, r.track.latest, r.base
	return r.path.SendDatagram(r.buf)
}

// interval is how long after a report the next one is due, 0 if none is.
func (r *rx) interval(now time.Time) time.Duration {
	open := r.high > r.base
	// A late packet may fill the last hole without being the newest.
	if r.track.latest == r.reported && r.base == r.told {
		switch quiet := now.Sub(r.track.last); {
		case !open:
			return 0 // the sender asks if it has missed the last one
		case quiet < 4*time.Second:
			return 20 * time.Millisecond
		case quiet < 12*time.Second:
			return 50 * time.Millisecond
		default:
			return 200 * time.Millisecond
		}
	}
	least, _, _ := r.path.RTT()
	switch {
	case r.track.loss >= 200:
		return clampDur(max(20*time.Millisecond, least)/16, 16*time.Millisecond, 32*time.Millisecond)
	case !open:
		return 22 * time.Millisecond
	case r.track.run >= 4:
		return 10 * time.Millisecond
	}
	return 14 * time.Millisecond
}

func (r *rx) run(ctx context.Context, input <-chan arrival) error {
	tick := time.NewTicker(4 * time.Millisecond)
	defer tick.Stop()
	done := ctx.Done()
	ticking := true
	for {
		select {
		case <-done:
			return ctx.Err()
		case <-tick.C:
			now := time.Now()
			if r.track.latest == 0 {
				continue
			}
			switch wait := r.interval(now); {
			case wait == 0:
				tick.Stop()
				ticking = false
			case now.Sub(r.last) >= wait:
				if err := r.report(now); err != nil {
					return err
				}
			}
		case in := <-input:
			at := r.track.start.Add(in.since)
			r.hurry(time.Since(at) >= tooLate)
			before, known := r.track.last, r.track.loss >= 0
			if err := r.take(in.data, at); err != nil {
				return err
			}
			if !ticking {
				tick.Reset(4 * time.Millisecond)
				ticking = true
			}
			// The first packet after a pause is reported at once, and so is the first loss rate:
			// at a high rate a queue has built up before the next report, and would pass for
			// the path's own delay.
			if (before.IsZero() || at.Sub(before) >= 400*time.Millisecond || !known && r.track.loss >= 0) &&
				at.Sub(r.last) >= 6*time.Millisecond {
				if err := r.report(at); err != nil {
					return err
				}
			}
		}
	}
}

func clampDur(v, lo, hi time.Duration) time.Duration { return min(hi, max(lo, v)) }

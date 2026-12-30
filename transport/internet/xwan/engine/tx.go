package xwan

import (
	"context"
	"math"
	"math/bits"
	mrand "math/rand/v2"
	"time"
)

// Path is what the engine needs of a QUIC connection.
type Path interface {
	SendDatagram([]byte) error
	RTT() (least, smoothed, deviation time.Duration)
}

// gate is the congestion controller of the connection as the engine sees it.
type gate interface {
	blocked() bool // the window is full
	wake() <-chan struct{}
	lastAck() time.Time
}

const flushAfter = 4 * time.Millisecond // nothing more to send for so long: what was sent gets its last checks

// QUIC puts small datagrams that wait together into one packet. A check that shares it with
// what it protects is lost with it, so it follows a small one at a distance.
const (
	smallPacket = 700
	apart       = time.Millisecond
)

type txSymbol struct {
	size   uint16 // bytes of payload, without the zero padding
	serial uint32 // that of the last packet that may bring it
	at     time.Time
}

type txBlock struct {
	pages   [blockSize / len(sendPage{})]*sendPage
	sym     [blockSize]txSymbol
	serial  uint32 // that of the last packet that may bring any of it
	queued  uint64 // symbols that wait to be sent again
	repairs int
}

// txItem waits to be sent ahead of new data: symbol id once more, or a check over the span
// symbols before id.
type txItem struct {
	id, span int
	mask     uint64 // for a check over one block: what it is to make up for
	last     bool   // a check for the end of what there was to send
}

// tx is the sending end of the engine. It fills symbols with whatever the streams have, sends
// them at the rate the controller finds, adds checks for the path's own loss and repairs what
// is still missing.
type tx struct {
	path   Path
	gate   gate
	rate   *autoRate
	box    *outbox
	window int // symbols that may be unconfirmed
	stats  *Stats
	known  memory

	gf                   gfKernel
	blocks               map[int]*txBlock
	base, next           int
	floor                int // no new check goes further back
	flushed              int // symbols before this have had their last checks
	serial               uint32
	checkRate, checkSpan int
	credit               int // per mille of a check
	urgent               []txItem
	state                report
	reports              int
	lossAvg              float64 // the loss rate over the last 32 reports, faster when it falls
	runAvg               float64

	started   bool
	paceNext  time.Time
	heard     time.Time // when the last report came
	resumed   time.Time // when something was last sent with nothing unconfirmed
	sent      time.Time
	small     bool      // that was a small packet
	probes    int       // sent since anything else was
	dry       time.Time // since when there has been no new data; zero: there is some
	idleSince time.Time // since when there has been nothing to send at all
	idle      time.Duration
	buf       [maxDatagram]byte
}

// packet accounts for one that has just been sent.
func (t *tx) packet(size int) {
	now := time.Now()
	idle := t.idle
	if !t.idleSince.IsZero() {
		idle += now.Sub(t.idleSince)
	}
	t.rate.clock.mark(t.serial, size, idle, now)
	t.sent, t.small = now, size < smallPacket
	t.stats.Packets.Add(1)
	t.pace(now, size+52+int(t.box.other.Swap(0)))
}

func (t *tx) pace(now time.Time, wire int) {
	lead := now.Add(-paceCatchUp)
	if t.paceNext.Before(lead) {
		t.paceNext = lead
	}
	t.paceNext = t.paceNext.Add(time.Duration(int64(wire) * 8e9 / max(autoFloor, t.rate.current())))
}

func (t *tx) paceWait() time.Duration {
	if t.gate.blocked() {
		return 3 * time.Millisecond
	}
	if d := time.Until(t.paceNext); d >= 1200*time.Microsecond {
		return min(d, 8*time.Millisecond)
	}
	if t.small && len(t.urgent) > 0 && t.urgent[0].span > 0 {
		return max(0, apart-time.Since(t.sent))
	}
	return 0
}

func (t *tx) sendSymbol(id int) error {
	b := t.blocks[id/blockSize]
	s := &b.sym[id%blockSize]
	t.serial++
	p := b.packet(id % blockSize)
	putOriginal(p, t.serial, id)
	n := engineHeader + int(s.size)
	if err := t.path.SendDatagram(p[:n]); err != nil {
		return err
	}
	t.packet(n)
	t.probes = 0
	s.serial, s.at, b.serial = t.serial, t.sent, t.serial
	return nil
}

// sendCheck sends a check over the span symbols before end, or as many of them as are not yet
// confirmed. A sparse one takes in a quarter of them.
func (t *tx) sendCheck(end, span int, sparse bool) error {
	start := max(t.base, end-span)
	if sparse {
		start += (end - start) % sparseUnit
	}
	if start >= end {
		return nil
	}
	t.serial++
	payload := t.buf[engineHeader:]
	clear(payload)
	n := 0
	for id := start; id < end; {
		b := t.blocks[id/blockSize]
		for stop := min(end, id-id%blockSize+blockSize); id < stop; id++ {
			if c := slidingCoeff(t.serial, end-1-id, sparse); c != 0 {
				i := id % blockSize
				data := b.packet(i)[engineHeader:][:b.sym[i].size]
				t.gf.addScaled(payload, data, c)
				n = max(n, len(data))
			}
		}
	}
	putCheck(t.buf[:], t.serial, end, end-start, sparse)
	if err := t.path.SendDatagram(t.buf[:engineHeader+n]); err != nil {
		return err
	}
	t.packet(engineHeader + n)
	t.probes = 0
	return nil
}

func (t *tx) sendProbe() error {
	t.serial++
	b := t.buf[:probeHeader+minPad+mrand.IntN(maxPad-minPad)]
	clear(b)
	be.PutUint32(b, kindControl<<24|t.serial&serialMask)
	be.PutUint32(b[4:], uint32(t.next))
	if err := t.path.SendDatagram(b); err != nil {
		return err
	}
	t.packet(len(b))
	t.probes++
	return nil
}

func (t *tx) stepUrgent(most int) error {
	for sent := 0; sent < most && len(t.urgent) > 0; {
		if sent > 0 && t.paceWait() > 0 {
			return nil
		}
		it := t.urgent[0]
		t.urgent = t.urgent[1:]
		if it.span == 0 {
			if it.id < t.base {
				continue
			}
			t.blocks[it.id/blockSize].queued &^= 1 << (it.id % blockSize)
			if err := t.sendSymbol(it.id); err != nil {
				return err
			}
			t.stats.Repairs.Add(1)
		} else {
			if it.id <= t.base {
				continue
			}
			if err := t.sendCheck(it.id, it.span, false); err != nil {
				return err
			}
			if it.last {
				t.stats.Checks.Add(1)
			} else {
				t.stats.Repairs.Add(1)
			}
			if b := t.blocks[(it.id-1)/blockSize]; it.mask != 0 {
				b.serial = t.serial
				for m := it.mask; m != 0; m &= m - 1 {
					s := &b.sym[bits.TrailingZeros64(m)]
					s.serial, s.at = t.serial, t.sent
				}
			}
		}
		sent++
	}
	return nil
}

// stepNew sends new symbols, and after each the checks that fall due.
func (t *tx) stepNew(most int) error {
	// Reports are processed by this same goroutine between bursts.
	rate, span := t.checkRate, t.checkSpan
	for sent := 0; sent < most && t.next-t.base < t.window; {
		if sent > 0 && t.paceWait() > 0 {
			return nil
		}
		id := t.next
		b := t.blocks[id/blockSize]
		if b == nil {
			b = sendBlocks.Get().(*txBlock)
			t.blocks[id/blockSize] = b
		}
		p := b.packet(id % blockSize)
		data := t.box.fill(p[engineHeader:engineHeader])
		if len(data) == 0 {
			return nil
		}
		var now time.Time
		if t.next == t.base || !t.started {
			now = time.Now()
		}
		if t.next == t.base {
			t.resumed = now
		}
		t.dry = time.Time{}
		if !t.started {
			t.started = true
			least, _, _ := t.path.RTT()
			t.rate.start(now, least)
		}
		b.sym[id%blockSize].size = uint16(len(data))
		t.next++
		if err := t.sendSymbol(id); err != nil {
			return err
		}

		sent++
		// Many checks over long spans are most of the work at a high rate. There a loss does
		// not wait long for a check that takes it in.
		sparse := rate >= 100 && t.rate.current() >= sparseFrom
		for t.credit += rate; t.credit >= 1000; t.credit -= 1000 {
			if err := t.sendCheck(t.next, min(span, t.next-t.floor), sparse); err != nil {
				return err
			}
			t.stats.Checks.Add(1)
			sent++
		}
	}
	return nil
}

// Use the loss and RTT of the same report for every repair it triggers.
// At most one RTT sample is needed per report, even with many holes.
func (t *tx) refreshBudget(least time.Duration) {
	rate, span := slidingBudget(t.state.loss, t.state.run)
	loss := min(600, t.state.loss)
	if loss > 0 {
		if need := (1000*loss + 999 - loss) / (1000 - loss); rate > need {
			scale := min(1, max(0, float64(least-60*time.Millisecond)/float64(240*time.Millisecond)))
			rate = need + int(scale*float64(rate-need))
		}
		// The oldest hole holds back both the history and the sender's
		// unacknowledged blocks. Spend a small extra margin only if the
		// receiver is already many packets past a gap on a fast short path.
		if least > 0 && least <= 100*time.Millisecond && t.rate.rate.Load() >= sparseFrom && t.state.high-t.state.base >= 4*blockSize && loss <= 80 && t.state.run < 4 {
			span = min(span, 96)
			if loss >= 8 && loss <= 35 && t.state.run <= 1 {
				rate += min(loss, 18)
			}
		}
	}
	t.checkRate, t.checkSpan = rate, span
}

// unknownLoss is assumed at the end of what there was to send until the first loss rate comes. A
// small answer on a new connection would otherwise wait a round trip for one lost packet.
const unknownLoss = 0.1

// flush protects the end of what there was to send: a loss there would have no later check to
// make up for it, and cost a round trip.
func (t *tx) flush() {
	start := max(t.base, t.flushed, t.floor)
	n := t.next - start
	t.flushed = t.next
	p, run := min(0.60, max(float64(t.state.loss)/1000, t.lossAvg)), int(math.Ceil(max(float64(t.state.run), t.runAvg)))
	if t.state.loss < 0 {
		p = unknownLoss
	}
	if float64(n)*p < 0.05 {
		return
	}
	rate := t.checkRate
	span := min(n, 256)
	count := binomialParity(span, p, 2.3) - span*rate/1000
	if run >= 4 {
		count += min(span, 3*run, 42)
	}
	for range max(1, count) {
		t.urgent = append(t.urgent, txItem{id: t.next, span: span, last: true})
	}
	// Further back a shortfall is as costly now. A few wide checks pool what is missing there.
	for end := t.next - span/2; end-start > span/2; end -= slidingMaxSpan / 2 {
		w := min(slidingMaxSpan, end-start)
		sigma := math.Sqrt(float64(w)*p*(1-p)*float64(max(1, run))) / (1 - p)
		for range max(2, int(math.Ceil(1.5*sigma))) {
			t.urgent = append(t.urgent, txItem{id: end, span: w, last: true})
		}
	}
}

// take handles a report.
func (t *tx) take(msg []byte) error {
	// The previous holes have already been applied to the repair queue.
	t.state.holes = t.state.holes[:0]
	r, err := parseReportInto(msg, t.next, t.serial, t.state.holes)
	if err != nil {
		return err
	}
	if r.base < t.base || r.echo < t.state.echo {
		return nil
	}
	now := time.Now()
	t.heard = now
	for g := t.base / blockSize; g < r.base/blockSize; g++ {
		t.blocks[g].release()
		delete(t.blocks, g)
	}
	t.base = r.base
	if r.loss < 0 {
		r.loss, r.run = t.state.loss, t.state.run
	}
	t.rate.observe(r.echo, r.arrival, r.total, r.loss <= 0 && len(r.holes) == 0)
	r.loss = min(r.loss, int(t.rate.loss.Load()))
	t.state = r
	t.follow(r.loss, r.run)

	if len(t.urgent) != 0 {
		t.prune()
	}
	least, _, _ := t.path.RTT()
	t.refreshBudget(least)
	if r.quiet > max(400*time.Millisecond, least*3/4) {
		t.floor = t.next // checks over what an outage took would help nobody
	}
	stamp := t.rate.clock.stamp(r.echo)
	if stamp.serial != r.echo {
		return nil
	}
	seen := t.rate.clock.origin.Add(time.Duration(stamp.us) * time.Microsecond)
	for _, h := range r.holes {
		b := t.blocks[h.block]
		var lost uint64
		for m := h.mask &^ b.queued; m != 0; m &= m - 1 {
			i := bits.TrailingZeros64(m)
			if t.lost(h.block*blockSize+i, b, r, seen, least) {
				lost |= 1 << i
			}
		}
		if lost != 0 {
			t.repair(h.block, b, lost)
		}
	}
	return nil
}

// lost tells whether a missing symbol has to be sent again: a packet has arrived that left a
// good while after it, and no check on its way will make up for it. seen is when the newest
// packet that has arrived had left. While new data follows, a block waits as a whole: what the
// checks don't make up for is then sent again in one go.
func (t *tx) lost(id int, b *txBlock, r report, seen time.Time, least time.Duration) bool {
	s := &b.sym[id%blockSize]
	last := s.serial
	if t.dry.IsZero() {
		last = b.serial
	}
	if r.echo <= last {
		return false
	}
	after := int(r.echo - last)
	if rate, span := t.checkRate, t.checkSpan; t.dry.IsZero() && rate > 0 && id >= t.next-span+blockSize && r.quiet < least/4 {
		grace := 112
		if r.run >= 4 {
			grace = 148
		} else if r.loss >= 250 {
			grace = 128
		}
		return after >= grace
	}
	margin := max(3, 2*r.reorder+3, int(min(48, t.rate.rate.Load()/10_000_000*3/2)))
	return after >= margin || seen.Sub(s.at) >= clampDur(least/8, 4*time.Millisecond, 20*time.Millisecond)
}

// repair queues the lost symbols of a block once more, which costs no arithmetic, and checks
// over the block, each of which makes up for any of them that gets lost again. How many follows
// from the loss rate: they seldom fall short, and hardly ever once they have.
func (t *tx) repair(g int, b *txBlock, lost uint64) {
	need := bits.OnesCount64(lost)
	p := t.lossAvg
	if t.reports == 0 {
		p = float64(need) / blockSize
	}
	extra := spareRepairs(need, p, b.repairs > 0 || !t.dry.IsZero())
	b.repairs++
	b.queued |= lost
	for m := lost; m != 0; m &= m - 1 {
		t.urgent = append(t.urgent, txItem{id: g*blockSize + bits.TrailingZeros64(m)})
	}
	end := min(t.next, (g+1)*blockSize)
	for range extra {
		t.urgent = append(t.urgent, txItem{id: end, span: end - g*blockSize, mask: lost})
	}
}

// Report holes are strictly ordered and bounded by maxHoles. A binary
// search avoids a temporary map for every report with pending repairs.
func (r *report) missing(block int) uint64 {
	lo, hi := 0, len(r.holes)
	for lo < hi {
		mid := (lo + hi) / 2
		h := r.holes[mid]
		switch {
		case h.block < block:
			lo = mid + 1
		case h.block > block:
			hi = mid
		default:
			return h.mask
		}
	}
	return 0
}

// prune drops what is no longer needed from the queue.
func (t *tx) prune() {
	kept := t.urgent[:0]
	for _, it := range t.urgent {
		switch {
		case it.last:
			if it.id <= t.base {
				continue
			}
		case it.span > 0:
			if g := (it.id - 1) / blockSize; it.id <= t.base || t.state.missing(g)&it.mask == 0 {
				continue
			}
		case it.id < t.base:
			continue
		case it.id < t.state.high && t.state.missing(it.id/blockSize)>>(it.id%blockSize)&1 == 0:
			t.blocks[it.id/blockSize].queued &^= 1 << (it.id % blockSize)
			continue
		}
		kept = append(kept, it)
	}
	t.urgent = kept
}

// follow averages the loss rate the receiver reports.
func (t *tx) follow(loss, run int) {
	if loss < 0 {
		return
	}
	t.reports = min(32, t.reports+1)
	p, gain := float64(loss)/1000, 1/float64(t.reports)
	if p < t.lossAvg {
		gain = min(1, 4*gain)
	}
	t.lossAvg += (p - t.lossAvg) * gain
	t.runAvg += (float64(run) - t.runAvg) * gain
}

// silence is for how long nothing has come from the receiver, 0 while that is no wonder. Until
// something does, nothing but probes is sent.
func (t *tx) silence(now time.Time) time.Duration {
	if t.next == t.base {
		return 0
	}
	least, _, _ := t.path.RTT()
	limit := clampDur(least/4, 145*time.Millisecond, 180*time.Millisecond)
	switch {
	case t.state.loss >= 250:
		limit = 320 * time.Millisecond
	case t.state.loss >= 120 && t.state.run >= 8:
		limit = 240 * time.Millisecond
	}
	last := t.resumed.Add(max(20*time.Millisecond, least))
	for _, at := range [...]time.Time{t.heard, t.gate.lastAck()} {
		if at.After(last) {
			last = at
		}
	}
	if d := now.Sub(last); d > limit {
		return d
	}
	return 0
}

func (t *tx) run(ctx context.Context, reports <-chan []byte) error {
	t.blocks, t.state.loss, t.idleSince = make(map[int]*txBlock), -1, time.Now()
	defer func() {
		for _, b := range t.blocks {
			b.release()
		}
	}()
	if t.known.rate > 0 {
		t.state.loss, t.state.run, t.rate.known = t.known.loss, t.known.run, t.known.rate
		least, _, _ := t.path.RTT()
		t.refreshBudget(least)
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		// Of several reports that wait only the newest tells anything.
		var newest []byte
		for more := true; more; {
			select {
			case b := <-reports:
				if newest == nil || len(b) >= reportHeader && be.Uint32(b[12:]) >= be.Uint32(newest[12:]) {
					newest = b
				}
			default:
				more = false
			}
		}
		if newest != nil {
			if err := t.take(newest); err != nil {
				return err
			}
		}
		if t.serial > maxSerial || t.next > maxSymbol {
			return errUsedUp
		}

		now := time.Now()
		silence := t.silence(now)
		silent := silence > 0
		full := t.next-t.base >= t.window
		more := !full && t.box.waiting()
		if !more && !full && t.dry.IsZero() {
			t.dry = now
		}
		wait := time.Hour
		if !silent && (len(t.urgent) > 0 || more) {
			if !t.idleSince.IsZero() {
				idle := now.Sub(t.idleSince)
				t.idle, t.idleSince = t.idle+idle, time.Time{}
				if more && t.started {
					t.rate.begin(idle)
				}
			}
			if wait = t.paceWait(); wait == 0 {
				var err error
				if len(t.urgent) > 0 {
					err = t.stepUrgent(4)
				} else {
					err = t.stepNew(12)
				}
				if err != nil {
					return err
				}
				continue
			}
		} else {
			if !silent && !full && t.idleSince.IsZero() {
				t.idleSince = now
			}
			if t.flushed < t.next && !full && !silent {
				if wait = flushAfter - now.Sub(t.dry); wait <= 0 {
					t.flush()
					continue
				}
			}
			if t.next > t.base {
				least, _, _ := t.path.RTT()
				every := clampDur(least/10, 25*time.Millisecond, 50*time.Millisecond)
				if silent { // the receiver may be gone for good
					every = clampDur(silence/32, 75*time.Millisecond, time.Second)
				} else if t.state.loss >= 200 {
					every = 15 * time.Millisecond
				} else if !full {
					// The first probe shows whether the end has got lost. More only make up for
					// its own loss, and the receiver answers each: that adds up over small messages.
					every <<= min(t.probes, 4)
				}
				due := every - now.Sub(t.sent)
				if due <= 0 {
					if err := t.sendProbe(); err != nil {
						return err
					}
					continue
				}
				wait = min(wait, due)
			}
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case b := <-reports:
			if err := t.take(b); err != nil {
				return err
			}
		case <-t.box.wake:
		case <-t.gate.wake():
		case <-timer.C:
		}
	}
}

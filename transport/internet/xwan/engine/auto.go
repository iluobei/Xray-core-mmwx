package xwan

import (
	"math"
	"sync/atomic"
	"time"
)

const (
	autoFloor  = 384_000
	autoMax    = 2_000_000_000
	autoPacket = 1300 // bytes of a typical packet

	autoResume = 1.6                   // maximum lead over recent delivery until fresh feedback
	autoFirst  = 480                   // packets in the first round trip
	autoLoop   = 50 * time.Millisecond // the shortest time in which a change is taken to show
	autoGrow   = 1.0                   // growth per loop until the first queue
	autoAgain  = 0.5                   // and after a probe has found more
	autoProbe  = 0.25                  // how much more a probe sends
	autoGap    = 40 * time.Millisecond // nothing arrives for longer: the path is stalled, which says nothing about its rate
	autoSway   = 0.3                   // by how much a configured rate goes up and down in the first round trip
	autoDip    = 0.85                  // how much of what gets through is sent while a loss is being examined

	autoLossy = 0.6 // more loss than that is never taken to be the path's own

	autoTarget = 12 * time.Millisecond // our queue at capacity
	autoSlow   = 10e6                  // the rate at which that is twice as long
	autoGain   = 0.35                  // how much of a queue's excess is let out per loop
	autoPush   = 2                     // packets per loop sent on top while the queue is not too long, so that no flow gets stuck at a small share
	autoJump   = 10 * time.Millisecond // a queue that ends growth
	autoWait   = time.Second           // for how long the first growth does not give in to a queue
	autoIdle   = 10 * time.Second      // after so long without anything to send the path may be another
	autoStand  = 6                     // for how many loops a queue has to stand before it is put to the test
)

// autoMark is the path at one receiver report: when the newest packet seen had left and
// when it came in, what had been sent and what had arrived by then, and the forward
// delay above its minimum. All between two marks is exact: no clock is compared with the
// other end's, and no acknowledgement's own delay gets in.
type autoMark struct {
	left, came uint32 // µs
	idle       uint32 // µs in which there had been nothing to send until then
	sent, got  uint32 // bytes
	extra      time.Duration
	queue      time.Duration // what of that is a queue
}

// autoLevel is what became of the packets sent at about one rate.
type autoLevel struct {
	rate, sent, got float64
	reports, lossy  int           // how many reports it took, and how many of them showed more loss than the path's own
	took            time.Duration // receiver time
}

func (l *autoLevel) add(rate, sent, got, keep float64) {
	l.sent, l.got = l.sent*keep+sent, l.got*keep+got
	l.rate += (rate - l.rate) * sent / l.sent
}

func (l *autoLevel) loss() float64 {
	if l.sent == 0 {
		return 0
	}
	return max(0, 1-l.got/l.sent)
}

// autoRate finds the rate of a path and follows it. A configured rate is its upper limit,
// and is held until the path has proved to carry less.
type autoRate struct {
	clock      *forwardClock
	minRTT     func() time.Duration
	rate       atomic.Int64
	peak       atomic.Int64 // the rate, or what it was a loop ago if that was more than twice as much: what may be in flight
	busy       atomic.Bool  // there is a queue
	probeStart bool         // spend more of the resumed flight up front
	loss       atomic.Int64 // the path's own loss, per mille

	marks   [128]autoMark
	n       int
	started time.Time
	since   time.Duration // receiver time since the start
	base    time.Duration
	least   float64       // the lowest rate to start at
	first   float64       // the rate at the start
	known   float64       // what the path carried before this connection, 0 if that is not known
	began   uint32        // when that was, sender's clock
	run     time.Duration // what since was then
	best    [2]float64    // highest delivery rate in this epoch and the one before
	epoch   time.Duration
	floor   time.Duration // forward delay that is not our queue
	debt    time.Duration // what a stall of the path has added to it and may still take to go
	clear   time.Duration // for how long there has been no queue but for that
	owed    time.Duration // growing: time that does not count until all that was sent in it has come through
	depth   time.Duration // how long a queue the path holds before it drops
	full    time.Duration // the queue when the loss under examination began
	burst   float64       // how much more the loss varies than if each packet were lost on its own
	block   autoLevel     // what burst is measured by
	clean   float64       // what arrived per second when last no more was lost than the path's own

	boost   float64 // growth per loop; 0: at capacity
	round   uint32  // growing: when the round began, receiver's clock
	reached float64 // best then, or when the probe began
	wait    float64 // loops between probes
	probeAt uint32  // when the next one is due, receiver's clock
	probe   window
	stood   time.Duration // at capacity: for how long the queue has been too long
	tested  time.Duration // how long it was when put to the test: half as much is sent then, which must shorten it
	test    window
	broken  float64  // at capacity: the growth that a queue has just ended, 0 once that queue is gone or has lasted
	stopped uint32   // when it did, receiver's clock
	top     autoMark // its longest
	early   bool     // it came in the first round
	was     float64  // the rate it ended
	keeps   bool     // that rate is kept for the time being
	lost    float64  // the loss until then

	// A short-path startup gain lasts at most one feedback interval. It is
	// independent of the normal rate, which continues to follow delivery.
	quickBase  int64
	quickUntil uint32

	flight uint32        // when the first report since the start came, sender's clock
	sway   [2]autoLevel  // at the start: what was sent at the lower rate and at the higher one
	own    autoLevel     // recent loss without a queue
	ref    autoLevel     // the highest rate known to be delivered but for the path's own loss
	next   autoLevel     // a higher one under test
	odd    time.Duration // for how long more has been lost than is known to be the path's own
	dip    uint32        // since when less is sent to see whether less gets lost, sender's clock; 0: it is not
	before autoLevel     // the loss before that
	chance uint32        // when one was last put down to chance, sender's clock
	less   float64       // the rate in the dip
	proved float64       // the highest loss that stayed when less was sent
	cap    float64       // what the path lets through without a queue, dropping the rest
	capEnd time.Duration // until when that is not questioned
	capFor time.Duration // how long the last verdict was held
	cutAt  uint32        // when that was, sender's clock: what had left before says nothing about the lower rate

	given  float64       // the configured rate, 0 if none
	proven bool          // the path has been found to carry less than that
	short  time.Duration // for how long it has looked like it
	came   float64       // best delivery rate when that began, or last rose
}

// window is a stretch of what was sent, by the sender's clock in µs. 0: not begun, not ended.
type window struct{ from, to uint32 }

// inside returns the first and the last mark of what was sent in w, nil if there are no two.
func (a *autoRate) inside(w window) (from, to *autoMark) {
	for i := 0; i < min(a.n, 127); i++ {
		k := a.mark(i)
		if int32(k.left-w.from) < 0 {
			break
		}
		if int32(k.left-w.to) <= 0 {
			from = k
			if to == nil {
				to = k
			}
		}
	}
	if from == to {
		return nil, nil
	}
	return from, to
}

func newAutoRate(clock *forwardClock, minRTT func() time.Duration) *autoRate {
	a := &autoRate{clock: clock, minRTT: minRTT, boost: autoGrow, first: 4e6, depth: time.Second, burst: 6}
	a.loss.Store(1000)
	a.rate.Store(int64(a.first))
	return a
}

func (a *autoRate) start(t time.Time, rtt time.Duration) {
	a.clock.origin, a.started = t, t
	if rtt > 0 {
		a.base = max(rtt, autoLoop)
		// Keep the 60 Mbps ceiling. On paths just above one feedback
		// loop, allow enough data for a delivery sample before a short
		// transfer pauses. Retain the smaller flight on very long paths.
		packets := float64(autoFirst)
		if a.given == 0 && mediumRTT(rtt) {
			packets = 600
		}
		a.first = min(60e6, max(3e6, packets*autoPacket*8*math.Ln2/a.base.Seconds()))
	}
	if a.given > 0 {
		a.first, a.known = a.given, 0
	}
	a.least = a.first
	a.first = max(a.first, a.known/2) // as after a long time without use
	a.rate.Store(int64(a.first))
}

// current is the pacing rate. Until the first report it doubles every loop. A configured one
// goes up and down instead, for a loop longer: a loss that comes from sending too much does so
// with it.
func (a *autoRate) current() int64 {
	if a.quickBase != 0 && int32(a.now()-a.quickUntil) >= 0 {
		a.endQuick()
	}
	if a.base == 0 {
		return a.rate.Load()
	}
	if a.given > 0 && a.dip == 0 && !a.proven && (a.flight == 0 || a.since-a.run < a.base*3) {
		if now := a.now(); a.sways(now) {
			return int64(float64(a.rate.Load()) * (1 - autoSway + 2*autoSway*float64(a.swayed(now))))
		}
	}
	// No need to read the clock for every paced packet after startup.
	if a.flight == 0 && (a.given == 0 || a.proven) {
		if x := float64(a.now()-a.began) / 1e6 / a.base.Seconds(); x < 1.3 {
			a.set(a.beforeFeedback(x))
		}
	}
	return a.rate.Load()
}

func mediumRTT(rtt time.Duration) bool { return rtt > autoLoop && rtt <= 150*time.Millisecond }

// A resumed flight already carries a lead over delivery. Doubling it again
// before the first report can put several RTTs of bytes into a narrow queue.
func (a *autoRate) beforeFeedback(loops float64) float64 {
	next := a.first * math.Exp2(loops)
	if best := max(a.best[0], a.best[1]); a.given == 0 && mediumRTT(a.base) && best > 0 {
		// Sample capacity early, then back off before the report returns.
		// Averaged over one RTT this sends less than 1.77 times recent
		// delivery. The first report ends the probe even if it comes early.
		if a.probeStart {
			if loops < 0.42 {
				return best * 2.65
			}
			return best * 1.12
		}
		next = min(next, max(a.first, autoResume*best))
	}
	return next
}

// sways tells whether a configured rate went up and down when that left. With much loss a round
// trip may bring too few reports to tell the two apart.
func (a *autoRate) sways(left uint32) bool {
	return a.flight == 0 || a.since-a.run < a.base*3 && int32(left-a.flight) < int32(a.base.Microseconds())
}

// swayed tells whether what left then went at the lower rate (0) or at the higher one (1).
func (a *autoRate) swayed(left uint32) int { return int(left/uint32(a.base.Microseconds()/4)) & 1 }

// swayLoss is how much more was lost at the higher rate than at the lower one, of a loss of p in
// all, and by how much that may be off.
func (a *autoRate) swayLoss(p float64) (by, off float64) {
	low, high := &a.sway[0], &a.sway[1]
	if low.sent == 0 || high.sent == 0 {
		return 0, 1
	}
	return high.loss() - low.loss(), math.Sqrt(p * (1 - p) * autoPacket * (1/low.sent + 1/high.sent))
}

// mark is the i-th newest report.
func (a *autoRate) mark(i int) *autoMark { return &a.marks[(a.n-1-i)&127] }

func (a *autoRate) now() uint32 { return uint32(time.Since(a.started).Microseconds()) }

// endQuick withdraws only the extra startup gain. A fresh report must earn it
// again. No extension on silence, a stale echo, an idle sender or a queue.
func (a *autoRate) endQuick() {
	if a.quickBase != 0 {
		a.rate.Store(min(a.quickBase, a.rate.Load()))
		a.quickBase = 0
	}
}

func (a *autoRate) quickStart(prev, m *autoMark, rtt time.Duration) {
	if a.given != 0 || a.known != 0 || a.base == 0 || rtt <= 0 || 2*rtt >= autoLoop ||
		a.since-a.run > 5*autoLoop || a.boost != autoGrow || a.wait != 0 || a.dip != 0 || a.capFor != 0 || a.capEnd > a.since ||
		a.debt > 0 || max(prev.queue, m.queue) > autoTarget/3 {
		return
	}
	left, came := m.left-prev.left, m.came-prev.came
	sent, got := m.sent-prev.sent, m.got-prev.got
	span := max(left, came)
	if min(left, came) < 10_000 || span >= uint32(autoGap.Microseconds()) ||
		m.idle-prev.idle > left/8 || sent < 32*autoPacket || got != sent {
		return
	}
	now := a.now()
	if now-m.left >= uint32(autoGap.Microseconds()) {
		return
	}
	// The slower clock bounds delivery even if several reports came at once.
	// Use only this clean interval, never credit saved up across a stall.
	delivered := float64(got) * 8e6 / float64(span)
	period := max(24*time.Millisecond, 2*rtt)
	gain := min(1.75, math.Exp2(float64(min(left, came))/float64(period.Microseconds())))
	base := a.rate.Load()
	if next := min(autoMax, delivered*gain); next > float64(base) {
		a.quickBase, a.quickUntil = base, now+uint32(autoGap.Microseconds())
		a.set(next)
	}
}

func (a *autoRate) observe(id, us, total uint32, clean bool) {
	extra, ok := a.clock.observe(id, us, total)
	if !ok {
		if !clean {
			a.endQuick()
		}
		return
	}
	a.endQuick()
	st := *a.clock.stamp(id)
	if a.flight == 0 && int32(st.us-a.began) < 0 {
		return // it is about what was sent before the start
	}
	m := autoMark{left: st.us, came: us, idle: st.idle, sent: st.sent, got: total, extra: extra}
	if a.n > 0 && us-a.mark(0).came > 400_000 {
		a.n = 0 // an outage says nothing about the rate
	}
	a.n++
	*a.mark(0) = m
	if a.flight == 0 {
		a.flight = max(1, a.now())
	}
	if a.n < 2 {
		a.round, a.floor = us, min(a.floor, extra)
		return
	}
	prev := *a.mark(1)
	step := time.Duration(us-prev.came) * time.Microsecond
	a.since += step
	still := max(autoGap, a.base/6) // on a long path one lost report leaves a gap of 72 ms
	rtt := a.minRTT()
	loop := max(rtt, autoLoop)
	span := uint32(max(loop/2, 50*time.Millisecond).Microseconds())
	calmSpan := uint32(max(2*loop, 250*time.Millisecond).Microseconds())
	first := 0
	gap := uint32(0)                         // the longest time in the window in which nothing arrived
	low, recent, calm := extra, extra, extra // the lowest delay in the window, the last 30 ms and calmSpan
	for i := 1; i < min(a.n, 127); i++ {
		k := a.mark(i)
		age := us - k.came
		if age <= 30_000 || i == 1 {
			recent = min(recent, k.extra)
		}
		if first == 0 {
			low, gap = min(low, k.extra), max(gap, a.mark(i-1).came-k.came)
			if age >= span {
				first = i
			}
		}
		calm = min(calm, k.extra)
		if age >= calmSpan {
			break
		}
	}
	if first == 0 {
		first = min(a.n, 127) - 1
	}
	// While nothing arrives, on a path say that stalls for 100 ms several times a second, the
	// delay grows by as much. The path then gets that long to catch up. What is left of the
	// delay is a queue.
	a.debt = max(0, a.debt-step)
	if step >= still {
		a.debt += step
	}
	f := a.mark(first)
	ds, dr := float64(m.left-f.left)/1e6, float64(us-f.came)/1e6
	if dr < 0.010 || m.sent == f.sent {
		return
	}
	in := float64(m.sent-f.sent) * 8 / max(ds, 0.001)

	a.count(float64(m.sent-prev.sent), float64(m.got-prev.got))
	if a.given > 0 && a.sways(m.left) {
		a.sway[a.swayed(prev.left+(m.left-prev.left)/2)].add(in, float64(m.sent-prev.sent), float64(m.got-prev.got), 1)
	}
	over := a.over(f, &m)
	a.floor = min(a.floor, extra)
	if a.boost > 0 && a.wait == 0 && !over && (a.given == 0 || calm-a.floor < autoTarget) {
		a.floor = calm // below capacity no part of the delay is ours
	}
	a.debt = min(a.debt, extra-a.floor)
	stands := max(0, recent-a.floor-a.debt)
	queue := max(prev.extra, extra) - a.floor
	m.queue = max(0, extra-a.floor-a.debt)
	a.mark(0).queue = m.queue
	if !over {
		a.depth = max(a.depth, queue)
	}
	target := a.target()
	if int32(prev.left-a.cutAt) >= 0 {
		a.cutAt = prev.left // or it would lie ahead once the clock has gone half round
	}
	if queue <= min(target+3*time.Millisecond, max(3*time.Millisecond, a.depth*3/4)) && a.cutAt == prev.left {
		a.weigh(in, float64(m.sent-prev.sent), float64(m.got-prev.got), step, loop, us)
	}
	if m.idle-f.idle > (m.left-f.left)/8 {
		// The application had less to send than the path carries, which says nothing about the path.
		a.best[0] = max(a.best[0], a.delivered(f, &m))
		canGrow := clean && !over && queue <= autoTarget/3 && a.dip == 0
		a.pause(us, step, loop)
		// A preceding idle interval can keep the long sample application
		// limited despite a full flight since the last report.
		if canGrow {
			a.quickStart(&prev, &m, rtt)
		}
		return
	}
	a.examine(f, &m, in, over, float64(m.got-prev.got) < float64(m.sent-prev.sent)*(1-a.pathLoss()), step, loop)
	c := a.delivered(f, &m)
	if !over {
		a.clean = float64(m.got-f.got) * 8e6 / float64(max(m.left-f.left, us-f.came))
	}
	chance := over && queue >= 2*autoTarget // which of several flows a full queue drops
	if !chance || a.best[0]+a.best[1] == 0 {
		a.best[0] = max(a.best[0], c)
	}
	// What gets through at a rate lowered to let a queue out, or to examine a loss, says
	// nothing about what could.
	letOut := stands > target && ds > dr*1.2 || a.dip != 0 && a.less < autoMax
	if in >= float64(a.rate.Load())*0.7 && !letOut {
		a.epoch += min(step, autoGap)
	}
	last := max(5*loop, 500*time.Millisecond)
	if stands > target {
		last = last * 2 / 5
	}
	if a.epoch >= last {
		a.epoch = 0
		a.best = [2]float64{c, a.best[0]}
	}
	// A confirmed drop: the queue is deep and still growing over the whole window.
	deep := low-a.floor-a.debt >= target+30*time.Millisecond
	if deep && dr > ds*1.1 && ds > dr/8 && !chance && gap < uint32(still.Microseconds()) {
		a.best = [2]float64{c, c}
	}
	// Where a configured rate comes through in full, what looks like a queue is a path that has
	// become longer.
	full := a.given > 0 && !a.proven && max(a.best[0], a.best[1]) >= a.given*(1-a.pathLoss())*0.9
	a.busy.Store(deep && !full)
	fell := m.extra <= prev.extra-8*time.Millisecond // a stall ended: what piled up is on its way out by itself
	if a.given > 0 && !fell && a.trust(low, c, step, us, loop) {
		// The configured payload rate can fit while the repair traffic on
		// top of it does not. Drain only a persistent, measured queue and
		// leave the configured ceiling and congestion verdict intact.
		if a.debt == 0 && step < still && a.dip == 0 && !over && m.queue > target && stands > target &&
			c >= a.given*0.70 && m.sent-f.sent > 64*autoPacket && ds > 0 && (dr > ds*1.025 && m.queue > prev.queue ||
			a.pathLoss() > 0.01 && dr > ds*0.94 && m.queue < 2*loop) {
			a.set(c * max(0.82, 1-0.45*float64(stands-target)/float64(loop)))
		}

		return
	}

	// Growing ends when the delay jumps or when more is sent and no more comes in.
	if best := max(a.best[0], a.best[1]); a.dip != 0 && a.less < autoMax {
		// The answer tells how to go on.
	} else if a.boost > 0 {
		// A queue of ours takes more than has come through before.
		if step >= still {
			a.round += uint32(step.Microseconds()) // nothing could show
		}
		jumped, over := stands >= autoJump && in >= best*1.08, time.Duration(int32(us-a.round))*time.Microsecond >= loop*5/4
		switch {
		case jumped || over && best < a.reached*1.25:
			a.stop(&m, loop)
		case over:
			a.boost, a.round, a.reached = max(a.boost, autoGrow), us, best
		}
	} else {
		if stands > target/3 || over {
			a.clear = 0
		} else {
			a.clear += step
		}
		a.hold(&m, recent, stands, over, step, loop)
	}
	a.owed += step
	if fell {
		return
	}
	best := max(a.best[0], a.best[1])
	rate := best * max(0.5, 1+autoGain*float64(target-stands)/float64(loop))
	if stands <= target {
		rate += autoPush * autoPacket * 8 / loop.Seconds()
	}
	switch {
	case a.boost > 0:
		grown := float64(a.rate.Load())
		if extra-a.floor <= autoTarget {
			grown *= math.Pow(1+a.boost, min(a.owed, loop).Seconds()/loop.Seconds())
			a.owed = 0
		}
		// Only accelerate the first few reports. When delivery is fast,
		// require send and receive intervals to agree. Slower ramps need
		// a longer history, so a compressed ACK cannot trigger a jump.
		limit := a.growthLimit(loop)
		if a.given == 0 && mediumRTT(loop) && a.boost == autoGrow && a.n <= 10 && step < still &&
			a.debt == 0 && a.capFor == 0 && a.dip == 0 && !over && max(m.queue, prev.queue) <= autoTarget/6 {
			switch {
			case a.n <= 7 && step > 0 && max(m.queue, prev.queue) < autoTarget/6 && m.queue <= prev.queue+time.Millisecond/2 &&
				m.sent-f.sent > 128*autoPacket && c >= max(0.9*best, 90e6) &&
				dr <= ds*1.018 && dr >= ds*0.88 && dr <= loop.Seconds()*0.66:
				limit = 2.65
				grown = max(grown, c*limit)
			case a.n >= 4 && c >= max(best*0.95, a.first*0.75, 50e6) && m.sent-f.sent >= 192*autoPacket &&
				dr <= ds*1.015 && m.came-a.mark(3).came >= 15000 && m.queue <= a.mark(3).queue+time.Millisecond/2:
				limit = 2.55
				grown = max(grown, c*limit)
			}
		}
		rate = max(rate, min(grown, best*limit))
		// A short, fresh sample can see the queue rising a full RTT before
		// the standing-queue test stops growth. Ease off for this report only.
		if a.given == 0 && a.debt == 0 && step > 0 && step < still &&
			m.queue > autoTarget/8 && m.queue-prev.queue >= time.Millisecond/2 &&
			m.sent-prev.sent > 64*autoPacket && ds > 0 && dr > ds*1.05 {
			rate = min(rate, c)
		}
	case a.waits(f, &m):
		rate = max(rate, a.was)
	case a.test.from != 0 && int32(a.now()-a.test.to) < 0:
		rate = best / 2
	case a.probe.from != 0 && a.probe.to == 0:
		rate = a.reached * (1 + autoProbe)
	}
	// A rising queue can invalidate the peak from the previous
	// epoch. Use the current window until the backlog starts falling.
	if a.given == 0 && loop > autoLoop && a.debt == 0 && step < still && m.queue > target &&
		m.queue >= prev.queue && dr > ds*1.08 && m.sent-f.sent > 96*autoPacket && !over {
		rate = min(rate, c*max(0.65, 1-float64(m.queue-target)/float64(2*loop)))
		a.keeps = false
	}
	if a.capEnd > a.since {
		a.cap += autoPacket * 8 / loop.Seconds() * step.Seconds() / loop.Seconds()
		rate = min(rate, a.cap)
	}
	a.set(rate)
	a.peak.Store(int64(max(float64(a.rate.Load()), float64(a.peak.Load())*math.Pow(2, -step.Seconds()/loop.Seconds()))))
	if clean && !over && !letOut && !deep && queue <= autoTarget/3 {
		a.quickStart(&prev, &m, rtt)
	}
}

// pause leaves the rate as it is while the application does not use it.
func (a *autoRate) pause(us uint32, step, loop time.Duration) {
	a.round += uint32(step.Microseconds())
	a.probe, a.test, a.probeAt = window{}, window{}, us+uint32(loop.Microseconds())
	a.clear, a.owed, a.stood, a.short, a.odd = 0, 0, 0, 0, 0
	if a.dip != 0 { // no answer will come
		a.dip = 0
		if a.given > 0 && !a.proven {
			a.set(a.limit())
		} else {
			a.set(max(a.best[0], a.best[1]))
		}
	}
}

// A long feedback loop can already have almost another doubling in
// flight by the time a queue shows up. Limit the lead over delivery.
func (a *autoRate) growthLimit(loop time.Duration) float64 {
	if a.given == 0 && loop > autoLoop {
		return 2.4
	}
	return 3.4
}

// begin prepares for sending again after the application had nothing to send for that long.
// While the path's rate is not known yet the first round trip counts as that of a start: the rate
// doubles from what has come through so far. After a long time the path may be another. That
// is a start too, from half of what the path carried.
func (a *autoRate) begin(idle time.Duration) {
	a.endQuick()
	if idle < a.base {
		return
	}
	best := max(a.best[0], a.best[1])
	first := max(a.least, a.known/2, best)
	// Brief gaps between requests can interrupt an otherwise clear ramp.
	// Keep part of its lead, bounded by recent delivery on this connection.
	if a.given == 0 && a.known == 0 && idle < min(10*a.base, time.Second) &&
		a.boost > 0 && a.wait == 0 && a.capFor == 0 && a.dip == 0 && a.debt == 0 &&
		a.n > 1 && a.mark(0).queue < autoTarget/3 {
		lead, resume := autoResume, float64(a.rate.Load())
		// Allow a little more than the last pacing rate only after two
		// clear reports and a usable loss estimate on the current path.
		switch {
		case mediumRTT(a.base) && best >= 60e6 && a.boost == autoGrow &&
			max(a.mark(0).queue, a.mark(1).queue) <= autoTarget/6 && a.loss.Load() <= 100:
			lead, resume = autoResume, resume*1.35
		case !mediumRTT(a.base) && best > 64e6 && a.mark(0).queue == 0 && a.boost == autoGrow:
			lead = 2.2
		}
		first = max(first, min(resume, best*lead))
	}
	if idle > autoIdle {
		first = max(a.least, float64(a.rate.Load())/2)
		a.clock.resumed, a.cutAt = true, a.now()
		a.best, a.epoch, a.depth, a.clean = [2]float64{}, 0, time.Second, 0
		a.boost, a.wait, a.reached, a.broken = autoGrow, 0, 0, 0
		a.clear, a.owed, a.stood, a.probe, a.test = 0, 0, 0, window{}, window{}
		a.dip, a.odd, a.capEnd, a.capFor = 0, 0, 0, 0
	}
	if a.boost == 0 || a.wait != 0 {
		return
	}
	a.probeStart = a.given == 0 && a.known == 0 && mediumRTT(a.base) && idle < min(10*a.base, time.Second) &&
		a.boost == autoGrow && a.capFor == 0 && a.dip == 0 && a.debt < time.Millisecond && a.n >= 2 &&
		max(a.mark(0).queue, a.mark(1).queue) < autoTarget/4 && best >= 50e6
	a.n, a.flight, a.began, a.run, a.sway = 0, 0, a.now(), a.since, [2]autoLevel{}
	if a.given == 0 || a.proven {
		a.first = first
		a.set(first)
	}
}

// pathLoss is the path's own loss: what is lost without a queue, as far as it has been seen to
// stay when less is sent. Any other loss may be an overflow, of this flow's making or not.
func (a *autoRate) pathLoss() float64 { return min(a.own.loss(), a.proved+0.05) }

// count measures burst by how much the loss differs from one block of packets to the next.
func (a *autoRate) count(sent, got float64) {
	b := &a.block
	b.sent, b.got = b.sent+sent, b.got+got
	if b.sent < 50*autoPacket {
		return
	}
	loss := b.loss()
	if p := (b.rate + loss) / 2; b.reports > 0 && 0 < p && p < 1 { // rate: the last block's loss
		ratio := (loss - b.rate) * (loss - b.rate) / 2 / (p * (1 - p) * autoPacket / b.sent)
		a.burst = max(1, a.burst+(min(ratio, 40)-a.burst)/float64(min(b.reports+3, 16)))
	}
	*b = autoLevel{rate: loss, reports: b.reports + 1}
}

// noise is by how much a loss of p is likely to be off when measured with that many bytes.
func (a *autoRate) noise(p, sent float64) float64 {
	return math.Sqrt(p * (1 - p) * a.burst * autoPacket / sent)
}

// over tells whether more was lost between two marks than the path's own loss explains.
func (a *autoRate) over(f, m *autoMark) bool {
	out, got := float64(m.sent-f.sent), float64(m.got-f.got)
	p := a.pathLoss()
	return 1-got/out > p+max(0.05, 2*a.noise(p, out))
}

// waits tells whether to keep sending although a queue has ended the first growth. Many a path
// takes a few hundred ms to get up to speed and queues what comes meanwhile. One that really is
// that slow drops it before long: more is lost than before there was a queue.
func (a *autoRate) waits(f, m *autoMark) bool {
	// After a clear ramp, a growing queue can outlive the loss sample.
	// Drop both the hold and the saved growth step: restoring the latter
	// as soon as this queue drains would refill the same bottleneck.
	if a.given == 0 && mediumRTT(a.base) && m.queue > 2*autoTarget && a.debt == 0 {
		a.keeps, a.broken = false, 0
		return false
	}
	out, got := float64(m.sent-f.sent), float64(m.got-f.got)
	if a.broken == 0 || m.came-a.stopped >= uint32(autoWait.Microseconds()) || 1-got/out > a.lost+max(0.05, 3*a.noise(a.lost, out)) {
		a.keeps = false
	}
	return a.keeps
}

// delivered is the rate at which the bottleneck passed on what left between two marks.
func (a *autoRate) delivered(f, m *autoMark) float64 {
	out, got := float64(m.sent-f.sent), float64(m.got-f.got)
	if a.over(f, m) {
		p := a.pathLoss()
		out = got / (1 - p + 2*math.Sqrt(p*(1-p)*autoPacket/out)) // some of it never got past the bottleneck
	}
	c := out * 8e6 / float64(max(m.left-f.left, m.came-f.came))
	if a.capEnd > a.since {
		c = min(c, a.cap)
	}
	return c
}

// target is the queue to keep at capacity. The slower of two flows takes the longer one: what
// stands is the same for both, so the one gains and the other gives way until they are even.
func (a *autoRate) target() time.Duration {
	t := time.Duration(float64(autoTarget) * min(5, 1+autoSlow/max(a.best[0], a.best[1], 1)))
	return max(autoTarget, min(t, a.depth*6/10))
}

// settle ends growth.
func (a *autoRate) settle(us uint32, loop time.Duration) {
	a.boost, a.wait, a.probe, a.broken, a.clear, a.stood, a.test = 0, 1, window{}, 0, 0, 0, window{}
	a.probeAt = us + uint32(loop.Microseconds())
}

// stop ends growth because of a queue or of what a full one drops.
func (a *autoRate) stop(m *autoMark, loop time.Duration) {
	grown, first := a.boost, a.reached == 0
	a.settle(m.came, loop)
	if m.extra-a.floor >= autoJump {
		a.broken, a.stopped, a.top, a.early, a.was = grown, m.came, *m, first, float64(a.rate.Load())
		a.keeps, a.lost = first, a.own.loss()
	}
}

// grow begins growth.
func (a *autoRate) grow(boost float64, m *autoMark, loop time.Duration) {
	// The first round starts when the growth shows.
	a.boost, a.round, a.reached = boost, m.came+uint32(loop.Microseconds()), max(a.best[0], a.best[1])
	a.clear, a.owed, a.stood, a.probe, a.test = 0, 0, 0, window{}, window{}
}

// hold is one step at capacity: now and then a probe tells whether there is more.
func (a *autoRate) hold(m *autoMark, recent, stands time.Duration, over bool, step, loop time.Duration) {
	trip, now := uint32(loop.Microseconds()), a.now()
	best := max(a.best[0], a.best[1])
	switch {
	case a.broken == 0:
	case m.extra >= a.top.extra:
		a.top = *m
	case recent-a.floor <= autoTarget/4 || a.early && recent-a.floor <= autoTarget:
		// That queue is gone. In the first round it says little: many a path takes a few
		// hundred ms to get up to speed. Later on, if it went as only a path of twice this
		// capacity can have carried it off, the path was just stalled. Then carry on as before.
		boost, went := a.broken, a.top.extra-m.extra
		took := time.Duration(float64(m.sent-a.top.sent) * 8e9 / best)
		could := time.Duration(m.left-a.top.left)*time.Microsecond - took
		a.broken = 0
		if a.early || went > max(0, could)+took/2+autoJump {
			a.grow(boost, m, loop)
			a.set(max(a.was, float64(a.rate.Load())))
			return
		}
	}
	// A full loop without a queue is enough to resume a cautious
	// probe when the loss estimate is stable and no dip is in progress.
	clearFor := loop * 3 / 2
	if a.given == 0 && mediumRTT(loop) && a.debt == 0 && m.queue < autoTarget/6 && a.dip == 0 && !over && a.loss.Load() <= 110 {
		clearFor = loop
	}
	if a.clear >= clearFor && a.capFor == 0 {
		// What is sent leaves no queue behind: the path carries more.
		a.grow(autoAgain, m, loop)
		return
	}
	switch {
	case a.test.from != 0:
		if int32(m.left-a.test.to) < 0 {
			return
		}
		least := m.queue
		for i := 1; i < min(a.n, 127) && int32(a.mark(i).left-a.test.from) >= 0; i++ {
			least = min(least, a.mark(i).queue)
		}
		if a.tested-least < min(a.tested, loop/2)/2 {
			a.floor += least // it is the path's own delay
		}
		a.test, a.stood = window{}, 0
	case over || stands <= a.target()*3/2:
		a.stood = 0
	default:
		if a.stood += step; a.stood >= autoStand*loop && a.dip == 0 && a.probe.from == 0 {
			a.test, a.tested = window{now, now + trip}, stands
			return
		}
	}
	switch {
	case a.probe.from == 0:
		// It waits for our queue to be gone.
		if int32(m.came-a.probeAt) >= 0 && stands <= a.target()*3/2 && a.capEnd <= a.since {
			a.probe, a.reached = window{from: now}, best
		}
	case a.probe.to == 0:
		if now-a.probe.from >= trip {
			a.probe.to = now
		}
	case int32(m.left-a.probe.to) >= 0:
		from, to := a.inside(a.probe)
		a.probe = window{}
		a.wait = min(8, 2*a.wait)
		a.probeAt = m.came + uint32(a.wait*float64(trip))
		switch {
		case from == nil || a.delivered(from, to) < a.reached*(1+autoProbe/2):
		case stands > autoTarget && a.dip == 0 && m.queue <= from.queue:
			// Growth would wait for that delay to go. It may not be ours: more was sent, and it is no longer.
			a.test, a.tested = window{now, now + trip}, stands
		default:
			a.grow(autoAgain, m, loop)
		}
	}
}

// weigh keeps the path's own loss. It is called while no queue stands that could have
// overflowed. A path that drops the excess without one gives itself away when loss
// follows the rate.
func (a *autoRate) weigh(in, sent, got float64, step, loop time.Duration, us uint32) {
	a.own.add(in, sent, got, max(0, 1-step.Seconds()/max(0.5, 4*loop.Seconds())))
	a.tell()
	if a.own.sent >= 100*autoPacket {
		a.proved = min(a.proved, a.own.loss()+max(0.05, 3*a.noise(a.own.loss(), a.own.sent))) // what has gone was not the path's own, or is no more
	}

	known := a.ref.sent >= 100*autoPacket
	if known && in >= a.ref.rate*1.15 {
		a.next.add(in, sent, got, 1)
		p := a.ref.loss()
		all := 1 - (1-p)*a.ref.rate/a.next.rate // the loss if no more got through than before
		need := (all - p) / 2
		a.next.reports++
		a.next.took += step
		if sent > 0 && 1-got/sent > p+need {
			a.next.lossy++
		}
		// Loss comes in bursts, so packets are no independent samples. A policer drops
		// in every report, a burst shows in one or two.
		sure := a.next.reports >= 6 && a.next.took >= loop/2 &&
			need*need >= 9*max(p*(1-p), 0.03)*a.burst*autoPacket*(1/a.ref.sent+1/a.next.sent)
		switch {
		case sure && a.next.loss() > p+need && a.next.lossy*3 >= a.next.reports*2:
			a.police(a.next.rate*(1-a.next.loss()), max(a.best[0], a.best[1])*0.85, us, loop)
		case sure || a.next.sent > 4*a.ref.sent:
			a.ref, a.next = a.next, autoLevel{}
		}
		return
	}
	a.next = autoLevel{}
	a.ref.add(in, sent, got, max(0, 1-step.Seconds()/2))
}

// tell passes the path's own loss on to the sender, which adds parity for it.
func (a *autoRate) tell() {
	p := a.own.loss()
	a.loss.Store(int64(math.Ceil(1000 * (p + 2*math.Sqrt(max(p*(1-p), 0.001)*autoPacket/(a.own.sent+autoPacket))))))
}

// examine finds out what an unknown loss means: whether it depends on how much is sent. While
// the rate grows that shows by itself, and a configured rate that nothing speaks against yet is
// raised to make up for the loss. Otherwise less is sent for a while than has been getting
// through, not counting what the path is known to lose. If the loss goes away, the path was
// overrun, by this flow or together with others, who see the same loss and do the same. If it
// stays it is the path's own.
func (a *autoRate) examine(f, m *autoMark, in float64, over, lossy bool, step, loop time.Duration) {
	now := a.now()
	if a.broken != 0 {
		if m.came-a.stopped < uint32(4*loop.Microseconds()) || a.waits(f, m) { // the queue that has just ended growth is known to be too much
			a.dip, a.odd = 0, 0
			return
		}
		if !a.early {
			a.broken = 0
		}
	}
	if a.dip == 0 {
		// A burst of losses shows in one report or two, an overflow in all. A report that comes
		// late, after a stall, is still only one.
		if m.sent-f.sent < 40*autoPacket { // too few to tell
			for i := 0; i < min(a.n, 127)-1 && m.sent-f.sent < 40*autoPacket; i++ {
				if k := a.mark(i); int32(k.left-f.left) < 0 {
					f = k
				}
			}
			in, over = float64(m.sent-f.sent)*8e6/float64(max(1, m.left-f.left)), a.over(f, m)
		}
		if !over || !lossy || m.sent-f.sent < 40*autoPacket || float64(m.got-f.got) >= float64(m.sent-f.sent)*(0.95-a.proved) {
			a.odd = max(0, a.odd-step)
		} else if a.odd += min(step, loop/6); a.odd >= loop/2 && (a.given == 0 || a.proven || a.proved == 0 || a.odd >= loop*5/4) {
			a.before = autoLevel{rate: in, sent: float64(m.sent - f.sent), got: float64(m.got - f.got)}
			a.dip, a.full = now, 0
			for i := 0; a.mark(i) != f; i++ {
				a.full = max(a.full, a.mark(i).queue)
			}
			a.less = a.lower(m, in, loop)
			empty := a.full < autoTarget/2
			if a.given > 0 {
				// It does not come from the queue either if as much was lost before there was one.
				p, usual := a.before.loss(), a.own.loss()
				empty = empty || a.own.sent >= 100*autoPacket && p <= usual+max(0.05, 3*a.noise(usual, a.before.sent))
				// Much may be several flows on a short queue, which is full before the first packet is in.
				by, off := a.swayLoss(p)
				empty = empty && !a.proven && p < 0.55
				if empty && p >= 0.3 && by+off >= 0.12 {
					if by-off < 0.12 && (off == 1 || int32(m.left-a.flight) < 0) && a.sways(m.left) { // the rest will tell
						a.dip = 0
						return
					}
					empty = false
				}
			}
			never := a.before.loss() > autoLossy+3*a.noise(autoLossy, a.before.sent) // so much is an overflow
			if !never && (a.given == 0 && a.boost > 0 || empty && a.capFor == 0) {
				a.less = autoMax
				if a.given == 0 && a.boost == 0 {
					a.grow(autoAgain, m, loop)
				}
			}
		}
		return
	}
	since := window{from: a.dip + uint32(loop.Microseconds()/4), to: now}
	if a.less == autoMax {
		if a.boost == 0 && (a.given == 0 || a.proven) { // growth has ended, or the configured rate been given up, without an answer
			a.dip, a.less = now, a.lower(m, in, loop)
			return
		}
		if a.given == 0 {
			if in < a.before.rate*1.4 {
				return
			}
			since.from = f.left
		}
	}
	from, to := a.inside(since)
	if from == nil {
		return
	}
	out := float64(to.sent - from.sent)
	p, q := a.before.loss(), max(0, 1-float64(to.got-from.got)/out)                       // late ones may have come in on top
	full := max(a.pathLoss(), 1-(1-p)*a.before.rate/(out*8e6/float64(to.left-from.left))) // the loss if no more can get through
	mid := (p + full) / 2
	took := time.Duration(now-a.dip) * time.Microsecond
	if clear := math.Abs(q-mid) >= 2*a.noise(mid, out); (out < 40*autoPacket || !clear && (out < 400*autoPacket || took < 3*loop)) && took < 2*time.Second {
		return
	}
	began := a.dip
	a.dip, a.odd = 0, 0
	own, least := (q > mid) == (p > full), q
	filled := a.full >= autoTarget && a.less < autoMax && m.queue >= a.full*3/4
	switch {
	case filled && q > p: // others keep the queue full
		own = false
	case a.full < 2*autoTarget: // nothing has filled up, so chance may have had a part in it
		least -= 2 * a.noise(q, out)
	}
	if own && least < autoLossy {
		q = min(q, autoLossy)
		a.proved = max(a.proved, q)
		a.own, a.ref = autoLevel{sent: out, got: out * (1 - q)}, a.before
		a.tell()
		return
	}
	usual := a.own.loss()
	if !filled && a.full < max(autoTarget, a.depth*3/4) && began-a.chance > uint32(4*loop.Microseconds()) &&
		p-usual < 4*a.noise(usual, a.before.sent) && usual-q < 3*a.noise(usual, out) {
		// The queue has held more, and by what the path usually loses both may have been
		// chance. If it was overrun, that shows again at once.
		a.chance, a.proved = now, max(a.proved, min(q, autoLossy))
		return
	}
	through := a.less / autoDip * (1 - a.proved)
	a.proven, a.short, a.depth, a.proved = true, 0, a.full, min(a.proved, q)
	if !filled {
		a.proved = max(a.proved, q-max(0, full)-2*a.noise(q, out))
	}
	switch {
	case a.less == autoMax:
		through = a.through(m, loop)
	case q > a.proved+0.05: // even that was too much
		through = a.less * (1 - q)
	}
	a.clean = 0 // it has served; what is measured from now on counts
	if a.depth < 2*autoTarget {
		a.ref = autoLevel{}
		if a.less < autoMax {
			a.ref = autoLevel{rate: a.less, sent: out, got: out * (1 - a.proved)}
		}
		a.police(through, 0, m.came, loop)
		return
	}
	through /= 1 - a.proved
	a.best = [2]float64{through, through}
	if a.boost > 0 {
		a.stop(m, loop)
	}
}

// lower is the rate at which to examine a loss: less than has been getting through. While the
// path stalls next to nothing does. Then the share that arrived of what was sent has to tell.
func (a *autoRate) lower(m *autoMark, in float64, loop time.Duration) float64 {
	got := max(a.through(m, loop), min(in*(1-a.before.loss()), in/2))
	return got / (1 - a.proved) * autoDip
}

// through is how much per second has come through while the path dropped the
// excess. What comes through a full queue in a short time is for chance to decide if there are
// several flows. What came through while it was filling is not.
func (a *autoRate) through(m *autoMark, back time.Duration) float64 {
	if a.full >= 2*autoTarget && a.clean > 0 {
		return a.clean
	}
	i := 1
	for i < min(a.n, 127)-1 && m.came-a.mark(i).came < uint32(back.Microseconds()) {
		i++
	}
	f := a.mark(i)
	took := float64(max(m.left-f.left, m.came-f.came))
	c := float64(m.got-f.got) * 8e6 / took
	best, sent := max(a.best[0], a.best[1]), float64(m.sent-f.sent)*8e6/took
	if c < best && 0 < sent && sent < best {
		c = min(best, c*best/sent) // it could not let through what was not sent
	}
	return c
}

// police sets the rate to what gets through a path that drops the rest, or to least: that
// may be less than the path carries when it is not overrun.
func (a *autoRate) police(through, least float64, us uint32, loop time.Duration) {
	if a.given > 0 && !a.proven {
		a.proven, a.short = true, 0
		if a.proved == 0 {
			// It has never been sent less, so no loss is known to be its own.
			least, a.ref = 0, autoLevel{}
		}
	}
	a.cap = max(least, through/(1-a.ref.loss()))
	if a.since > a.capEnd+2*time.Second {
		a.capFor = 0
	}
	a.capFor = min(8*time.Second, max(time.Second/4, 2*a.capFor))
	a.capEnd = a.since + a.capFor
	a.best = [2]float64{a.cap, a.cap}
	a.own, a.next, a.cutAt = a.ref, autoLevel{}, a.now()
	a.settle(us, loop)
}

// trust holds a configured rate until the path has proved to carry less: a queue has stood
// for 250 ms while less than that came in, and what comes in has stopped rising. Four in
// ten transfers begin with a few hundred ms in which the path only gets up to speed, and a
// hop may stall for up to 200 ms at any time. The window bounds what piles up meanwhile.
func (a *autoRate) trust(low time.Duration, c float64, step time.Duration, us uint32, loop time.Duration) bool {
	limit := a.limit()
	if a.proven {
		if float64(a.rate.Load()) < limit*0.98 || low > autoTarget {
			a.short = 0
		} else if a.short += step; a.short >= time.Second {
			a.proven, a.short, a.came = false, 0, 0
		}
		return false
	}
	switch {
	case low < autoTarget || c >= a.given*0.9:
		a.short, a.came = 0, 0
	case c > a.came*1.2:
		a.short, a.came = 0, c
	default:
		a.short += min(step, autoGap)
	}
	if a.short < 250*time.Millisecond {
		a.set(limit)
		a.peak.Store(a.rate.Load())
		return true
	}
	a.proven, a.short = true, 0
	a.best = [2]float64{c, c}
	a.settle(us, loop)
	return false
}

// set changes the rate.
func (a *autoRate) set(r float64) {
	if a.given > 0 {
		r = min(r, a.limit())
	}
	if a.dip != 0 {
		r = min(r, a.less)
	}
	a.rate.Store(int64(min(autoMax, max(autoFloor, r))))
}

// limit is the highest rate at a configured one. That is what is to arrive: the path's own
// loss, and the parity and repairs it takes, come on top, for at most 40% loss.
func (a *autoRate) limit() float64 {
	p := a.pathLoss()
	if a.dip != 0 && a.less == autoMax { // examined by making up for it: does more get through?
		p = max(p, a.before.loss())
	}
	p = min(p, 0.4)
	return a.given * min((1+min(p, 0.06))/(1-p), 1/0.6)
}

package xwan

import (
	"testing"
	"time"
)

func TestAutomaticResume(t *testing.T) {
	const rtt = 80 * time.Millisecond
	for _, tc := range []struct {
		name string
		set  func(*autoRate)
		idle time.Duration
		want int64
	}{
		{"short", nil, 150 * time.Millisecond, 220e6},
		{"clear reports", func(a *autoRate) { a.loss.Store(50) }, 150 * time.Millisecond, 240e6},
		{"bounded pace", func(a *autoRate) { a.loss.Store(100); a.rate.Store(120e6) }, 150 * time.Millisecond, 162e6},
		{"last report queued", func(a *autoRate) { a.loss.Store(50); a.marks[1].queue = 3 * time.Millisecond }, 150 * time.Millisecond, 160e6},
		{"previous report queued", func(a *autoRate) { a.loss.Store(50); a.marks[0].queue = 3 * time.Millisecond }, 150 * time.Millisecond, 220e6},
		{"excess loss", func(a *autoRate) { a.loss.Store(101) }, 150 * time.Millisecond, 220e6},
		{"long loop", func(a *autoRate) { a.loss.Store(50); a.base = 151 * time.Millisecond }, 180 * time.Millisecond, 220e6},
		{"short loop", func(a *autoRate) { a.loss.Store(50); a.base = autoLoop }, 150 * time.Millisecond, 220e6},
		{"throttled", func(a *autoRate) { a.loss.Store(50); a.capFor = time.Second }, 150 * time.Millisecond, 100e6},
		{"waiting", func(a *autoRate) { a.loss.Store(50); a.wait = 1 }, 150 * time.Millisecond, 250e6},
		{"lower delivery", func(a *autoRate) { a.best[0] = 50e6 }, 150 * time.Millisecond, 80e6},
		{"slight queue", func(a *autoRate) { a.marks[1].queue = time.Millisecond }, 150 * time.Millisecond, 160e6},
		{"probing", func(a *autoRate) { a.boost = autoAgain }, 150 * time.Millisecond, 160e6},
		{"rate below lead", func(a *autoRate) { a.rate.Store(120e6) }, 150 * time.Millisecond, 120e6},
		{"queued", func(a *autoRate) { a.marks[1].queue = autoTarget }, 150 * time.Millisecond, 100e6},
		{"stalled", func(a *autoRate) { a.debt = time.Millisecond }, 150 * time.Millisecond, 100e6},
		{"limited", func(a *autoRate) { a.capFor = time.Second }, 150 * time.Millisecond, 100e6},
		{"unconfirmed", func(a *autoRate) { a.n = 1 }, 150 * time.Millisecond, 100e6},
		{"recalled", func(a *autoRate) { a.known = 100e6 }, 150 * time.Millisecond, 100e6},
		{"old", nil, time.Second, 100e6},
		{"outage", nil, autoIdle + time.Second, 125e6},
		{"manual", func(a *autoRate) { a.given = 250e6 }, 150 * time.Millisecond, 250e6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAutoRate(newForwardClock(), func() time.Duration { return rtt })
			a.start(time.Now(), rtt)
			a.n = 2
			a.best[0] = 100e6
			a.rate.Store(250e6)
			if tc.set != nil {
				tc.set(a)
			}
			a.begin(tc.idle)
			if got := a.rate.Load(); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestAutomaticQueueGrowth(t *testing.T) {
	const rtt = 80 * time.Millisecond
	for _, tc := range []struct {
		name  string
		queue time.Duration
		given float64
		slow  bool
	}{
		{"clear", 0, 0, false}, {"rising", 6 * time.Millisecond, 0, true}, {"small", time.Millisecond, 0, false}, {"manual", 6 * time.Millisecond, 300e6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAutoRate(newForwardClock(), func() time.Duration { return rtt })
			a.given = tc.given
			now := time.Now()
			a.start(now, rtt)
			a.rate.Store(300e6)
			for i := uint32(1); i <= 2; i++ {
				a.clock.mark(i, 250000-52, 0, now.Add(time.Duration(i)*20*time.Millisecond))
				us := i * 20000
				if i == 2 {
					us += uint32(tc.queue.Microseconds())
				}
				a.observe(i, us, 250000*i, true)
			}
			if got := a.rate.Load(); (got < 110e6) != tc.slow {
				t.Fatalf("unexpected rate %d", got)
			}
			if tc.given > 0 && a.rate.Load() != int64(a.given) {
				t.Fatal("manual rate changed")
			}
		})
	}
}

func TestInitialFlight(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		rtt   time.Duration
		given float64
		want  int64
	}{
		{0, 0, 4000000},
		{40 * ms, 0, 60000000},
		{autoLoop, 0, 60000000},
		{80 * ms, 0, 54065480},
		{100 * ms, 0, 43252384},
		{150 * ms, 0, 28834922},
		{150*ms + 1, 0, 23067938},
		{80 * ms, 32000000, 32000000},
		{80 * ms, 1000000000, 1000000000},
	} {
		a := newAutoRate(newForwardClock(), func() time.Duration { return tc.rtt })
		a.given = tc.given
		a.start(time.Now(), tc.rtt)
		if got := a.rate.Load(); got != tc.want {
			t.Errorf("RTT %s, given %v, got %d, want %d", tc.rtt, tc.given, got, tc.want)
		}
	}
}

func TestAutomaticWaitRelease(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name             string
		rtt, queue, debt time.Duration
		given            float64
		keep             bool
	}{
		{"startup queue", 80 * ms, 2*autoTarget + 1, 0, 0, false},
		{"at threshold", 80 * ms, 2 * autoTarget, 0, 0, true},
		{"stall", 80 * ms, 3 * autoTarget, ms, 0, true},
		{"manual", 80 * ms, 3 * autoTarget, 0, 200e6, true},
		{"short", autoLoop, 3 * autoTarget, 0, 0, true},
		{"long", 150*ms + 1, 3 * autoTarget, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := autoRate{base: tc.rtt, given: tc.given, debt: tc.debt, keeps: true, broken: autoGrow}
			m := autoMark{sent: 64 * autoPacket, got: 64 * autoPacket, queue: tc.queue}
			if a.waits(&autoMark{}, &m) != tc.keep || a.keeps != tc.keep || (a.broken != 0) != tc.keep {
				t.Fatalf("keeps=%t broken=%v", a.keeps, a.broken)
			}
		})
	}
}

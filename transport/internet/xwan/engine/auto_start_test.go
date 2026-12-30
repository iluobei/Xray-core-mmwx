package xwan

import (
	"testing"
	"time"
)

func TestQuickStartDelivery(t *testing.T) {
	for _, end := range []string{"silence", "idle", "loss", "queue"} {
		t.Run(end, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				const rtt = 2 * time.Millisecond
				a := newAutoRate(newForwardClock(), func() time.Duration { return rtt })
				a.start(time.Now(), rtt)
				if got := a.current(); got != int64(a.first) {
					t.Fatalf("initial rate %d, want %v", got, a.first)
				}
				a.clock.mark(1, autoPacket-52, 0, time.Now())
				a.observe(1, 100, autoPacket, true)
				if a.quickBase != 0 {
					t.Fatal("first report is only a position")
				}
				time.Sleep(24 * time.Millisecond)
				for i := uint32(2); i <= 139; i++ {
					a.clock.mark(i, autoPacket-52, 0, time.Now())
				}
				a.observe(139, 24100, 139*autoPacket, true)
				base := a.quickBase
				if got := a.current(); base == 0 || got <= base || got > 138*autoPacket*8*1000/24*7/4 {
					t.Fatalf("rate %d, ordinary %d", got, base)
				}
				switch end {
				case "silence":
					time.Sleep(30 * time.Millisecond)
					a.observe(139, 24100, 139*autoPacket, true) // replay cannot extend the gain
					time.Sleep(11 * time.Millisecond)
				case "idle":
					a.begin(time.Millisecond)
				case "loss":
					a.observe(139, 24100, 139*autoPacket, false)
				case "queue":
					time.Sleep(20 * time.Millisecond)
					a.clock.mark(140, autoPacket-52, 0, time.Now())
					a.observe(140, 54100, 140*autoPacket, true)
				}
				if got := a.current(); a.quickBase != 0 || end != "queue" && got != base {
					t.Fatalf("gain not withdrawn, rate %d, base %d", got, base)
				}
			})
		})
	}
}

func TestQuickStartLimits(t *testing.T) {
	bubble(t, func(t *testing.T) {
		for _, tc := range []string{"given", "known", "long", "unknown", "missing", "idle", "late", "limited", "queue", "stale"} {
			rtt := 2 * time.Millisecond
			a := newAutoRate(newForwardClock(), func() time.Duration { return rtt })
			a.start(time.Now(), rtt)
			time.Sleep(24 * time.Millisecond)
			m := autoMark{left: 24000, came: 24000, sent: 180000, got: 180000}
			switch tc {
			case "given":
				a.given = 60e6
			case "known":
				a.known = 60e6
			case "long":
				rtt = autoLoop / 2
			case "unknown":
				rtt = 0
			case "missing":
				m.got -= autoPacket
			case "idle":
				m.idle = 5000
			case "late":
				a.since = 6 * autoLoop
			case "limited":
				a.capFor = autoLoop
			case "queue":
				m.queue = 5 * time.Millisecond
			case "stale":
				time.Sleep(autoGap)
			}
			a.quickStart(&autoMark{}, &m, rtt)
			if a.quickBase != 0 || a.rate.Load() != int64(a.first) {
				t.Errorf("%s unexpectedly increased rate", tc)
			}
		}
	})
}

package xwan

import (
	cc "github.com/apernet/quic-go/congestion"
	"testing"
	"time"
)

type pacingRTT struct {
	cc.RTTStatsProvider
	min time.Duration
}

func (s pacingRTT) MinRTT() time.Duration { return s.min }
func TestLatePacingBatch(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name       string
		rtt, lag   time.Duration
		rate, loss int64
		manual     bool
		packets    int
	}{
		{"manual", ms, 4 * ms, 1e9, 1000, true, 80},
		{"auto", ms, 4 * ms, 1e9, 9, false, 80},
		{"not behind", ms, ms, 1e9, 0, true, 32},
		{"no rtt", 0, 5 * ms, 1e9, 0, true, 32},
		{"weak", 80 * ms, 6 * ms, 1e9, 0, true, 32},
		{"measured loss", ms, 4 * ms, 1e9, 50, false, 32},
		{"slow", ms, 4 * ms, 100e6, 0, false, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := new(autoRate)
			if tc.manual {
				a.given = float64(tc.rate)
			}
			a.loss.Store(tc.loss)
			p := pacer{pilot: a, rtt: pacingRTT{min: tc.rtt}}
			for _, cost := range []time.Duration{9 * time.Microsecond, 16 * time.Microsecond, 60 * time.Microsecond} {
				got := p.batchDuration(cost, tc.rate, tc.lag)
				if want := min(time.Millisecond, time.Duration(tc.packets)*cost); got != want {
					t.Fatalf("got %s, want %s", got, want)
				}
			}
		})
	}
}

package xwan

import (
	cc "github.com/apernet/quic-go/congestion"
	"testing"
	"time"
)

type pacingRTT struct {
	cc.RTTStatsProvider
	min, smooth time.Duration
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

func (s pacingRTT) SmoothedRTT() time.Duration { return s.smooth }

func TestFlightWindow(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name        string
		min, smooth time.Duration
		busy        bool
		rate, peak  int64
		want        cc.ByteCount
	}{
		{"unknown", 0, 0, false, 1e9, 0, 16250000},
		{"short", ms, ms, false, 1e9, 0, 2125000},
		{"recent peak", ms, ms, false, 1e9, 2e9, 4250000},
		{"short and slow", ms, ms, false, 100e6, 0, 1625000},
		{"small window", ms, ms, false, 200e6, 0, 2 << 20},
		{"scheduler", 6 * ms, 8 * ms, false, 1e9, 0, 3000000},
		{"path changed", ms, 80 * ms, false, 1e9, 0, 10500000},
		{"queue", ms, 80 * ms, true, 1e9, 0, 2125000},
		{"below boundary", 40*ms - 1, 100 * ms, false, 1e9, 0, 19999999},
		{"boundary", 40 * ms, 100 * ms, false, 1e9, 0, 22500000},
		{"wan", 80 * ms, 80 * ms, false, 1e9, 0, 25000000},
		{"long", 3 * time.Second, 5 * time.Second, false, 2e9, 0, 375000000},
		{"minimum", ms, ms, false, autoFloor, 0, 16 * 1200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := new(autoRate)
			a.rate.Store(tc.rate)
			a.peak.Store(tc.peak)
			a.busy.Store(tc.busy)
			p := pacer{pilot: a, mtu: 1200, rtt: pacingRTT{min: tc.min, smooth: tc.smooth}}
			if got := p.GetCongestionWindow(); got != tc.want {
				t.Fatalf("window = %d, want %d", got, tc.want)
			}
		})
	}
}

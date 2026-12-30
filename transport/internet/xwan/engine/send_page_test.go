package xwan

import (
	"bytes"
	"testing"
	"time"
)

func TestSendPagesIsolated(t *testing.T) {
	b := sendBlocks.Get().(*txBlock)
	defer b.release()
	for i := range b.sym {
		p := b.packet(i)
		if len(p) != maxDatagram || cap(p) != maxDatagram {
			t.Fatalf("slot %d: %d/%d", i, len(p), cap(p))
		}
		for j, page := range b.pages {
			if (page != nil) != (j <= i/len(sendPage{})) {
				t.Fatalf("page %d allocated at symbol %d", j, i)
			}
		}
		putOriginal(p, uint32(i+1), i)
		copy(p[engineHeader:], bytes.Repeat([]byte{byte(i + 1)}, symbolSize))
	}
	// A retransmit replaces the original's serial but not its payload, the
	// data used by a subsequent repair, or either neighbouring packet.
	for i := blockSize - 1; i >= 0; i-- {
		putOriginal(b.packet(i), uint32(3*blockSize-i), i)
	}
	for i := range b.sym {
		p := b.packet(i)
		if be.Uint32(p)&serialMask != uint32(3*blockSize-i) || !bytes.Equal(p[engineHeader:], bytes.Repeat([]byte{byte(i + 1)}, symbolSize)) {
			t.Fatalf("overlap at %d", i)
		}
	}
}

func TestRepairBudgetScope(t *testing.T) {
	x := tx{rate: &autoRate{}}
	const ms = time.Millisecond
	for _, tc := range []struct {
		name               string
		loss, run, backlog int
		rate               int64
		rtt                time.Duration
		short              bool
	}{
		{"unknown", -1, 0, 800, 500e6, 40 * ms, false},
		{"clear", 0, 0, 800, 500e6, 40 * ms, false},
		{"small gap", 20, 1, 255, 500e6, 40 * ms, false},
		{"narrow path", 20, 1, 800, 100e6, 40 * ms, false},
		{"no RTT", 20, 1, 800, 500e6, 0, false},
		{"large RTT", 20, 1, 800, 500e6, 350 * ms, false},
		{"long burst", 50, 6, 800, 500e6, 40 * ms, false},
		{"random loss", 20, 1, 800, 500e6, 40 * ms, true},
		{"short burst", 50, 3, 800, 500e6, 80 * ms, true},
		{"no longer behind", 20, 1, 0, 500e6, 40 * ms, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x.rate.rate.Store(tc.rate)
			x.state = report{base: 500, high: 500 + tc.backlog, loss: tc.loss, run: tc.run}
			x.refreshBudget(tc.rtt)
			rate, span := slidingBudget(tc.loss, tc.run)
			need := 0
			if tc.loss > 0 {
				need = (1000*tc.loss + 999 - tc.loss) / (1000 - tc.loss)
			}
			if tc.rtt <= 60*ms && tc.loss > 0 {
				rate = min(rate, need)
			}
			if !tc.short {
				if x.checkRate != rate || x.checkSpan != span {
					t.Fatalf("got %d/%d want %d/%d", x.checkRate, x.checkSpan, rate, span)
				}
			} else if x.checkSpan >= span || x.checkRate < need || x.checkRate > need+32 {
				t.Fatalf("unsafe budget %d over %d, need %d", x.checkRate, x.checkSpan, need)
			}
		})
	}
}

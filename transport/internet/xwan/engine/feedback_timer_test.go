//go:build go1.25

package xwan

import (
	"testing"
	"time"
)

func TestFeedbackHoldTimer(t *testing.T) {
	bubble(t, func(t *testing.T) {
		f := FeedbackConn(nil, 0).(*feedbackConn)
		f.queued.Store(maxQueued)
		f.waiting.Store(true)
		start := time.Now()
		f.hold()
		timer := f.roomTimer.Load()
		if timer == nil || f.queued.Load() != 0 || time.Since(start) != 2*time.Millisecond {
			t.Fatal("idle reader did not resume")
		}
		f.waiting.Store(false)
		for i := 0; i < 4; i++ {
			f.queued.Store(maxQueued)
			start = time.Now()
			go func() {
				time.Sleep(250 * time.Microsecond)
				for j := 0; j < maxQueued/2; j++ {
					f.took()
				}
			}()
			f.hold()
			if f.roomTimer.Load() != timer || time.Since(start) != 250*time.Microsecond {
				t.Fatal("missed room wake-up or failed to reuse timer")
			}
		}
		f.queued.Store(maxQueued)
		start = time.Now()
		f.hold()
		if time.Since(start) != 50*time.Millisecond || f.roomTimer.Load() != timer {
			t.Fatal("stalled reader passed at wrong time")
		}
	})
}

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

type backlogFunc func() int

func (b backlogFunc) DatagramReceiveBacklog() int { return b() }

func TestFeedbackBacklog(t *testing.T) {
	bubble(t, func(t *testing.T) {
		f := FeedbackConn(nil, 0).(*feedbackConn)
		f.queued.Store(maxQueued)
		f.waiting.Store(true)
		probes := 0
		var reader backlogReader = backlogFunc(func() int {
			probes++
			if probes == 1 {
				return maxQueued
			}
			return maxQueued - 3
		})
		f.backlog.Store(&reader)
		start := time.Now()
		f.hold()
		if probes != 2 || time.Since(start) != 3*time.Millisecond || f.queued.Load() != maxQueued-3 {
			t.Fatalf("pending work discarded: probes %d, elapsed %s, credit %d", probes, time.Since(start), f.queued.Load())
		}
		f.hold()
		if probes != 2 {
			t.Fatal("sampled backlog on a normal read")
		}
	})
}

func TestFeedbackReconcile(t *testing.T) {
	f := FeedbackConn(nil, 0).(*feedbackConn)
	for _, tc := range []struct {
		name   string
		n      int
		during func()
		want   int64
	}{
		{"drained", 0, nil, 0},
		{"both queues", maxQueued + 5, nil, maxQueued},
		{"dequeue", 12, f.took, maxQueued - 1},
		{"shutdown", 0, func() { f.queued.Store(notQueued) }, notQueued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.queued.Store(maxQueued)
			var reader backlogReader = backlogFunc(func() int {
				if tc.during != nil {
					tc.during()
				}
				return tc.n
			})
			f.backlog.Store(&reader)
			f.reconcile()
			if got := f.queued.Load(); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

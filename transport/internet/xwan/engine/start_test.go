package xwan

import (
	"context"
	"testing"
	"time"
)

// TestSmallAnswerWaitsForNoRepair: a lost packet must not cost a small answer on a new connection
// another round trip, though nobody knows yet that the path loses any.
func TestSmallAnswerWaitsForNoRepair(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 200*time.Millisecond, 100e6)
		late := 0
		for range 30 {
			c := l.dial(t, ClientConfig{})
			l.server.setLoss(.05)
			begin := time.Now()
			if err := fetch(c, 50_000); err != nil {
				t.Fatal(err)
			}
			if time.Since(begin) > 300*time.Millisecond {
				late++
			}
			l.server.setLoss(0)
			c.Close()
		}
		if late > 6 {
			t.Errorf("%d of 30 took more than one round trip", late)
		}
	})
}

// TestComesBack: who has just been here does not start from nothing.
func TestComesBack(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 300*time.Millisecond, 200e6)
		var took [3]time.Duration
		for i := range took {
			if i == 2 {
				time.Sleep(recallFor)
			}
			c := l.dial(t, ClientConfig{})
			begin := time.Now()
			if err := fetch(c, 10_000_000); err != nil {
				t.Fatal(err)
			}
			took[i] = time.Since(begin)
			c.Close()
			time.Sleep(time.Second)
		}
		if took[1] > took[0]*4/5 {
			t.Errorf("%v at first, then %v", took[0], took[1])
		}
		if took[2] < took[0]*9/10 {
			t.Errorf("%v at first, and %v when that should have been forgotten", took[0], took[2])
		}
	})
}

func TestMemoriesAreFew(t *testing.T) {
	var m memories
	for i := range 3 * recallMost {
		m.keep(memoryKey{host: string(rune(i))}, memory{rate: 1})
	}
	last := memoryKey{host: string(rune(3*recallMost - 1))}
	if len(m.of) != recallMost || m.recall(last).rate != 1 {
		t.Errorf("%d memories, the last one %v", len(m.of), m.recall(last))
	}
	m.keep(last, memory{rate: 2, loss: -1})
	if m.recall(last).rate != 1 {
		t.Error("replaced by one that knows nothing")
	}
}

// TestPathBecomesLonger: a longer round trip that no queue explains does not slow a connection.
func TestPathBecomesLonger(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 60*time.Millisecond, 200e6)
		c := l.dial(t, ClientConfig{Rate: 100e6})
		if err := fetch(c, 10_000_000); err != nil {
			t.Fatal(err)
		}
		for _, l := range []*link{l.server, l.client} {
			l.mu.Lock()
			l.delay = 250 * time.Millisecond
			l.mu.Unlock()
		}
		if err := fetch(c, 10_000_000); err != nil {
			t.Fatal(err)
		}
		begin := time.Now()
		if err := fetch(c, 40_000_000); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(begin); took > 4500*time.Millisecond {
			t.Errorf("40 MB at 100 Mbps took %v", took)
		}
	})
}

// TestOneClientOfManyAttempts: on a path so long that others have begun when the first attempt is
// through, those do not stay.
func TestOneClientOfManyAttempts(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 800*time.Millisecond, 100e6)
		begin := time.Now()
		c := l.dial(t, ClientConfig{})
		if took := time.Since(begin); took > 1700*time.Millisecond {
			t.Errorf("took %v", took)
		}
		time.Sleep(5 * time.Second)
		open := 0
		for all := len(l.conns); all > 0; all-- {
			if (<-l.conns).Context().Err() == nil {
				open++
			}
		}
		if open != 1 {
			t.Errorf("%d connections are open", open)
		}
		if err := fetch(c, 1000); err != nil {
			t.Error(err)
		}
	})
}

func TestLossyHandshake(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, .4, 250*time.Millisecond, 100e6)
		begin := time.Now()
		for range 30 {
			l.dial(t, ClientConfig{}).Close()
		}
		if mean := time.Since(begin) / 30; mean > 2300*time.Millisecond {
			t.Errorf("took %v on average", mean)
		}
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		begin = time.Now()
		_, err := NewClient(ctx, ClientConfig{Password: "wrong", Congestion: upload}, l.tls(), QUICConfig(), l.dialQUIC)
		if err == nil || ctx.Err() != nil {
			t.Errorf("a wrong password: %v after %v", err, time.Since(begin))
		}
	})
}

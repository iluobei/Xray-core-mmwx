package anytls

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRetire(t *testing.T) {
	c := &Client{stopCleanup: make(chan struct{}), sessions: make(map[uint64]*session), idleSessionCheckInterval: time.Hour, minIdleSession: 2}
	exited := make(chan struct{})
	go func() { defer close(exited); c.cleanupIdleSessions() }()
	for i := uint64(1); i <= 2; i++ {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		s := &session{conn: a, seq: i, client: c}
		s.dieHook = func() { c.sessionsMu.Lock(); delete(c.sessions, i); c.sessionsMu.Unlock() }
		c.sessions[i] = s
	}
	idle, active := c.sessions[1], c.sessions[2]
	c.markSessionIdle(idle)
	c.Close()
	c.Close()
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("cleanup still running")
	}
	if !idle.isClosed() || active.isClosed() {
		t.Fatal("unexpected session state")
	}
	c.markSessionIdle(active)
	if !active.isClosed() || len(c.idleSessions) > 0 || len(c.sessions) > 0 {
		t.Fatal("session survived retirement")
	}
}

func TestStreamCloseHook(t *testing.T) {
	for range 100 {
		st := newStream(1, nil)
		var n atomic.Int32
		var wg sync.WaitGroup
		wg.Go(func() { st.close(nil) })
		wg.Go(func() { st.onDone(func() { n.Add(1) }) })
		wg.Wait()
		st.close(nil)
		if n.Load() != 1 {
			t.Fatalf("completion hook ran %d times", n.Load())
		}
	}
}

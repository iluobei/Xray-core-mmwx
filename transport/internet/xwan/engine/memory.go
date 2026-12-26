package xwan

import (
	"sync"
	"time"
)

const (
	recallFor  = 10 * time.Minute
	recallMost = 1024
)

// A client whose connection has ended, for want of use or because its network went away for a
// while, soon comes back and finds its path much as it left it.
type memory struct {
	rate      float64 // the most that came through, bit/s; 0: there is no memory
	loss, run int     // as in a report
	at        time.Time
}

// memoryKey tells clients apart: many may share an address, and one may change it.
type memoryKey struct{ password, host string }

type memories struct {
	mu sync.Mutex
	of map[memoryKey]memory
}

func (m *memories) recall(k memoryKey) memory {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.of[k]; time.Since(p.at) < recallFor {
		return p
	}
	return memory{}
}

func (m *memories) keep(k memoryKey, p memory) {
	if p.rate == 0 || p.loss < 0 {
		return // too little was sent to tell
	}
	p.at = time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.of == nil {
		m.of = make(map[memoryKey]memory)
	}
	delete(m.of, k)
	for old, q := range m.of {
		if time.Since(q.at) >= recallFor {
			delete(m.of, old)
		}
	}
	for old := range m.of {
		if len(m.of) < recallMost {
			break
		}
		delete(m.of, old)
	}
	m.of[k] = p
}

package xwan

import (
	"bytes"
	"testing"
	"time"
)

func newFragmentSession(t *testing.T) (*PacketConn, time.Time) {
	m := &udpMux{sessions: make(map[uint32]*PacketConn)}
	c := m.open(17)
	t.Cleanup(func() {
		c.Close()
		if m.fragments.used != 0 {
			t.Errorf("leaked %d bytes", m.fragments.used)
		}
	})
	m.mu.Lock()
	t.Cleanup(m.mu.Unlock)
	return c, time.Now()
}
func TestInterleavedFragments(t *testing.T) {
	c, t0 := newFragmentSession(t)
	for _, op := range []struct {
		addr       string
		id         uint16
		i          int
		data, want string
	}{
		{"a", 65535, 1, "b", ""}, {"a", 0, 0, "c", ""}, {"b", 0, 1, "f", ""}, {"a", 0, 0, "z", ""},
		{"a", 0, 1, "d", "cd"}, {"a", 65535, 0, "a", "ab"}, {"b", 0, 0, "e", "ef"},
		{"a", 0, 1, "d", ""}, {"a", 0, 0, "c", ""},
	} {
		if got := string(c.join(t0, op.addr, op.id, op.i, 2, []byte(op.data))); got != op.want {
			t.Fatalf("%v got %q", op, got)
		}
	}
}
func TestFragmentDeadlineAndBounds(t *testing.T) {
	c, now := newFragmentSession(t)
	b := []byte{1}
	c.join(now, "a", 1, 0, 3, b)
	c.join(now.Add(udpFragmentTTL-time.Nanosecond), "a", 1, 1, 3, b)
	if c.join(now.Add(udpFragmentTTL), "a", 1, 2, 3, b) != nil || c.mux.fragments.expired != 1 {
		t.Fatal("deadline was extended")
	}
	now = now.Add(time.Second)
	for i := 0; i < udpGroupLimit+5; i++ {
		c.join(now, "a", uint16(i), 0, 2, b)
	}
	if len(c.fragments.groups) != udpGroupLimit || c.mux.fragments.rejected != 5 {
		t.Fatal("group limit")
	}
	c.expire(now.Add(time.Second))
	if c.fragments.used != 0 {
		t.Fatal("expiry leak")
	}
	big := make([]byte, 34000)
	for i := 0; i < 8; i++ {
		c.join(now, "b", uint16(i), 0, 2, big)
	}
	if c.fragments.used > udpSessionBytes || len(c.fragments.groups) != 3 {
		t.Fatal("byte budget")
	}
	if c.join(now, "b", 0, 1, 2, big) != nil {
		t.Fatal("oversize packet")
	}
}
func TestLostJumboDoesNotBlockNext(t *testing.T) {
	c, now := newFragmentSession(t)
	const room = 1150
	buf := make([]byte, 65507)
	for i := range buf {
		buf[i] = byte(i)
	}
	count := (len(buf) + room - 1) / room
	for id := 1; id <= 3; id++ {
		var got []byte
		for i := range count {
			if id == 1 && i == count-1 {
				break
			}
			got = c.join(now, "a", uint16(id), i, count, buf[i*room:min(len(buf), (i+1)*room)])
			if c.fragments.used > udpSessionBytes {
				t.Fatal("session budget")
			}
		}
		if id != 1 && !bytes.Equal(got, buf) {
			t.Fatalf("lost intact datagram %d behind an incomplete one", id)
		}
	}
	if c.mux.fragments.rejected != 1 || c.fragments.used >= 1024 {
		t.Fatal("stale group retained")
	}
	c.join(now, "a", 1, count-1, count, buf[(count-1)*room:])
	if c.fragments.used >= 1024 {
		t.Fatal("late fragment resurrected abandoned group")
	}
	c.expire(now.Add(udpFragmentTTL))
	if c.fragments.used != 0 {
		t.Fatal("leaked budget")
	}
}

func TestUDPFragmentMTU(t *testing.T) {
	c, now := newFragmentSession(t)
	for _, mtu := range []int{512, 1150, 1410} {
		for _, n := range []int{4600, 9000, 65507} {
			want := make([]byte, n)
			for i := range want {
				want[i] = byte(i*17 + i/255)
			}
			count := (n + mtu - 1) / mtu
			var result []byte
			for i := count - 1; i >= 0; i-- {
				result = c.join(now, "source", uint16(n), i, count, want[i*mtu:min(n, (i+1)*mtu)])
			}
			if !bytes.Equal(result, want) {
				t.Fatalf("size %d mtu %d", n, mtu)
			}
			now = now.Add(time.Second)
		}
	}
}
func TestUDPFragmentBudgetRelease(t *testing.T) {
	m := &udpMux{sessions: make(map[uint32]*PacketConn)}
	m.mu.Lock()
	data := make([]byte, 64000)
	for i := range 40 {
		m.open(uint32(i)).join(time.Now(), "abc", 1, 0, 2, data)
	}
	if m.fragments.used > udpMuxBytes || m.fragments.rejected == 0 {
		t.Error("mux budget")
	}
	m.mu.Unlock()
	m.fail(nil)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fragments.used != 0 || len(m.fragments.active) != 0 {
		t.Fatal("close retained fragments")
	}
}

func TestFragmentRetainedPackets(t *testing.T) {
	c, now := newFragmentSession(t)
	var id uint16
	// Each part has its own backing storage just as in ReceiveDatagram.
	var packets [8][1160]byte
	run := func() {
		id++
		for i := range packets {
			out := c.join(now, "example:443", id, i, len(packets), packets[i][:])
			if (i == len(packets)-1) != (len(out) == len(packets)*len(packets[0])) {
				t.Fatal("incorrect completion")
			}
		}
	}
	for range udpGroupLimit {
		run()
	}
	// A table and the final contiguous output. No per-part copies.
	if got := testing.AllocsPerRun(100, run); got > 2 {
		t.Fatalf("got %g allocations for an eight-part datagram", got)
	}
	baseline := c.fragments.used
	id++
	c.join(now, "example:443", id, 0, 8, packets[0][:])
	if c.fragments.used-baseline < len(packets[0])+udpHeader+len("example:443") {
		t.Fatal("unaccounted header")
	}
	c.expire(now.Add(udpFragmentTTL))
	if c.fragments.used != 0 {
		t.Fatal("budget leak")
	}
}
